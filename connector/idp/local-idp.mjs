// Local test identity provider (IdP), run in-process on 127.0.0.1 only.
//
// WHY THIS EXISTS: LastDayProof's sessionsDevices surface needs signed
// evidence from an external IdP that actually issued sessions/tokens,
// revoked them, and can be re-queried to prove they are dead. No
// Okta/Entra/Google Workspace admin credential exists in this environment,
// so that production run remains NOT proven (docs/EVIDENCE.md). What CAN be
// proven here, honestly, is the full connector protocol against a real
// HTTP identity provider that issues and revokes real artifacts:
//   - OIDC discovery + JWKS (RS256 access tokens, verifiable signatures)
//   - password + refresh_token grants, userinfo, RFC 7662 introspection,
//     RFC 7009 revocation
//   - an admin API (bearer key) to create users, inventory every session /
//     refresh token / trusted device / persistent login / personal access
//     token, and revoke-all + deactivate
// This is a LOCAL TEST IdP. It is not Okta, Entra ID, or Google Workspace,
// it holds only throwaway users created for the proof, and nothing proven
// against it upgrades any live surface from UNVERIFIED. The connector
// (idp-connector.mjs) talks to it over real HTTP exactly as it would talk
// to a production IdP admin API; the vendor-specific endpoint mapping for
// production is documented in docs/CONNECTORS.md and is NOT exercised here.
//
// Secrets discipline: passwords are stored only as scrypt KDF hashes
// (per-user random salt, timing-safe compare — never a fast hash);
// artifact credentials are high-entropy random values stored only as
// SHA-256 lookup digests. Raw credential values are returned exactly once, at
// issuance, to the caller that just authenticated. Inventory responses are
// metadata only (id, type, status, timestamps) — never credential values.
import { createServer } from 'node:http';
import { createHash, generateKeyPairSync, randomBytes, scryptSync,
  sign as cryptoSign, timingSafeEqual } from 'node:crypto';

// Integrity/lookup digest for high-entropy artifact credentials only.
// This is NOT password storage: passwords use scrypt below.
const credentialDigest = s => createHash('sha256').update(String(s)).digest('hex');
// Password KDF (21 Dec 2026, CodeQL js/insufficient-password-hash):
// scrypt N=16384 r=8 p=1, 64-byte output, per-user 16-byte random salt.
const hashPassword = (password, salt) =>
  scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
const passwordMatches = (password, salt, expectedHex) => {
  const given = Buffer.from(hashPassword(password, salt), 'hex');
  const expected = Buffer.from(String(expectedHex || ''), 'hex');
  return given.length === expected.length && timingSafeEqual(given, expected);
};
const b64url = buf => Buffer.from(buf).toString('base64url');
const nowIso = () => new Date().toISOString();

export const IDP_ARTIFACT_TYPES = ['active_session', 'refresh_token',
  'trusted_device', 'persistent_login', 'personal_access_token'];

export function createLocalIdp({ adminKey = randomBytes(32).toString('hex') } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const kid = randomBytes(8).toString('hex');
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' };
  const users = new Map();       // id -> user record (password salted hash only)
  const byUsername = new Map();  // username -> id
  const artifacts = new Map();   // artifact id -> record (credential hash only)
  const byCredentialHash = new Map(); // credentialDigest(credential) -> artifact id
  let issuer = null; // set on listen()

  const issueArtifact = (userId, type, device) => {
    const credential = randomBytes(32).toString('base64url');
    const rec = { id: `art_${randomBytes(9).toString('hex')}`, userId, type,
      credentialHash: credentialDigest(credential), status: 'ACTIVE',
      device: device || null, createdAt: nowIso(), revokedAt: null,
      lastSeenAt: nowIso() };
    artifacts.set(rec.id, rec);
    byCredentialHash.set(rec.credentialHash, rec.id);
    return { rec, credential };
  };
  const findByCredential = credential =>
    artifacts.get(byCredentialHash.get(credentialDigest(credential || ''))) || null;
  const artifactAlive = rec => !!rec && rec.status === 'ACTIVE' &&
    users.get(rec.userId)?.active === true;
  const touch = rec => { rec.lastSeenAt = nowIso(); };

  const signAccessToken = (user, sessionRec) => {
    const iat = Math.floor(Date.now() / 1000);
    const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid }));
    const payload = b64url(JSON.stringify({ iss: issuer, sub: user.id,
      username: user.username, sid: sessionRec.id, jti: randomBytes(9).toString('hex'),
      iat, exp: iat + 300 }));
    const signature = cryptoSign('sha256', Buffer.from(`${header}.${payload}`),
      privateKey).toString('base64url');
    return `${header}.${payload}.${signature}`;
  };
  // Decode (not verify) a JWT we issued; liveness is decided by the session
  // artifact + user state, which is the whole point of introspection: a
  // stateless JWT stays cryptographically valid after revocation until exp,
  // so revocation must be enforced and read back at the IdP, never assumed
  // from the token itself.
  const decodeJwt = token => {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;
    try { return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); }
    catch { return null; }
  };
  // Resolve any bearer credential (access JWT, PAT, persistent login,
  // trusted device, refresh) or session cookie to its artifact record.
  const resolveCredential = credential => {
    const claims = decodeJwt(credential);
    if (claims?.sid) {
      const rec = artifacts.get(claims.sid);
      return rec ? { rec, claims, kind: 'access_token' } : null;
    }
    const rec = findByCredential(credential);
    return rec ? { rec, claims: null, kind: rec.type } : null;
  };

  const send = (res, status, body) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  const readBody = req => new Promise((resolve, reject) => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => {
      if (!data) return resolve({});
      try { return resolve(JSON.parse(data)); } catch { /* form-encoded below */ }
      resolve(Object.fromEntries(new URLSearchParams(data)));
    });
    req.on('error', reject);
  });
  const bearer = req => /^Bearer (.+)$/.exec(req.headers.authorization || '')?.[1] || null;
  const adminOk = req => {
    const given = bearer(req) || '';
    const a = Buffer.from(given), b = Buffer.from(adminKey);
    return a.length === b.length && timingSafeEqual(a, b);
  };
  const publicArtifact = rec => ({ id: rec.id, type: rec.type, status: rec.status,
    device: rec.device, createdAt: rec.createdAt, revokedAt: rec.revokedAt,
    lastSeenAt: rec.lastSeenAt });

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, issuer || 'http://127.0.0.1');
      const path = url.pathname;
      const body = req.method === 'POST' ? await readBody(req) : {};

      if (req.method === 'GET' && path === '/.well-known/openid-configuration')
        return send(res, 200, { issuer,
          token_endpoint: `${issuer}/token`,
          userinfo_endpoint: `${issuer}/userinfo`,
          introspection_endpoint: `${issuer}/introspect`,
          revocation_endpoint: `${issuer}/revoke`,
          jwks_uri: `${issuer}/jwks.json`,
          grant_types_supported: ['password', 'refresh_token'],
          id_token_signing_alg_values_supported: ['RS256'],
          'x-lastdayproof-environment': 'local-test-idp (not production Okta/Entra/Google)' });
      if (req.method === 'GET' && path === '/jwks.json')
        return send(res, 200, { keys: [jwk] });

      // --- Admin API (bearer admin key; 401 without it, no data leaked) ---
      if (path.startsWith('/admin/')) {
        if (!adminOk(req)) return send(res, 401, { error: 'unauthorized' });
        if (req.method === 'POST' && path === '/admin/users') {
          const { username, password } = body;
          if (!username || !password) return send(res, 400, { error: 'username and password required' });
          if (byUsername.has(username)) return send(res, 409, { error: 'username exists' });
          const salt = randomBytes(16).toString('hex');
          const user = { id: `usr_${randomBytes(9).toString('hex')}`, username,
            salt, passwordHash: hashPassword(password, salt), active: true,
            createdAt: nowIso(), deactivatedAt: null };
          users.set(user.id, user); byUsername.set(username, user.id);
          return send(res, 201, { id: user.id, username, active: true });
        }
        const m = /^\/admin\/users\/([^/]+)(\/artifacts|\/revoke-all|\/reactivate|\/issue-artifact)?$/.exec(path);
        const user = m && users.get(decodeURIComponent(m[1]));
        if (!user) return send(res, 404, { error: 'user not found' });
        if (req.method === 'GET' && !m[2])
          return send(res, 200, { id: user.id, username: user.username,
            active: user.active, createdAt: user.createdAt,
            deactivatedAt: user.deactivatedAt });
        if (req.method === 'GET' && m[2] === '/artifacts') {
          const items = [...artifacts.values()].filter(a => a.userId === user.id)
            .map(publicArtifact);
          return send(res, 200, { userId: user.id, items, itemCount: items.length,
            complete: true, inventoryScope: 'all artifacts for user in this IdP' });
        }
        if (req.method === 'POST' && m[2] === '/revoke-all') {
          const at = nowIso();
          user.active = false; user.deactivatedAt = at;
          let revoked = 0;
          for (const rec of artifacts.values())
            if (rec.userId === user.id && rec.status === 'ACTIVE') {
              rec.status = 'REVOKED'; rec.revokedAt = at; revoked++;
            }
          return send(res, 200, { userId: user.id, active: false,
            revokedCount: revoked, revokedAt: at });
        }
        // Resurrection paths (Access Resurrection Detector scenario): an
        // admin/sync silently re-enables the leaver, or mints a fresh
        // artifact for them, AFTER revocation was verified. Admin-key
        // only, exactly like a real IdP admin API; the detector must
        // catch the new artifact at re-check, not be told about it.
        if (req.method === 'POST' && m[2] === '/reactivate') {
          user.active = true; user.deactivatedAt = null;
          return send(res, 200, { userId: user.id, active: true,
            reactivatedAt: nowIso() });
        }
        if (req.method === 'POST' && m[2] === '/issue-artifact') {
          if (!IDP_ARTIFACT_TYPES.includes(body.type))
            return send(res, 400, { error: 'unknown artifact type' });
          if (!user.active)
            return send(res, 409, { error: 'user deactivated; reactivate first' });
          const issued = issueArtifact(user.id, body.type,
            body.device || 'admin-issued');
          return send(res, 201, { id: issued.rec.id, type: body.type,
            credential: issued.credential, createdAt: issued.rec.createdAt,
            note: 'shown once; stored by the IdP only as a hash' });
        }
        return send(res, 404, { error: 'not found' });
      }

      // --- Token endpoint: password + refresh_token grants ---
      if (req.method === 'POST' && path === '/token') {
        if (body.grant_type === 'password') {
          const user = users.get(byUsername.get(body.username));
          const ok = user && user.active &&
            passwordMatches(body.password || '', user.salt, user.passwordHash);
          if (!ok) return send(res, 400, { error: 'invalid_grant',
            error_description: 'invalid credentials or user deactivated' });
          const device = body.device || 'unknown-device';
          const session = issueArtifact(user.id, 'active_session', device);
          const refresh = issueArtifact(user.id, 'refresh_token', device);
          const out = { access_token: signAccessToken(user, session.rec),
            token_type: 'Bearer', expires_in: 300,
            refresh_token: refresh.credential,
            session_credential: session.credential, session_id: session.rec.id };
          // "Remember this device" artifacts, issued only when requested,
          // exactly the long-lived paths that survive a password change.
          if (body.remember_device === true || body.remember_device === 'true') {
            out.device_credential =
              issueArtifact(user.id, 'trusted_device', device).credential;
            out.persistent_credential =
              issueArtifact(user.id, 'persistent_login', device).credential;
          }
          return send(res, 200, out);
        }
        if (body.grant_type === 'refresh_token') {
          const rec = findByCredential(body.refresh_token);
          if (!rec || rec.type !== 'refresh_token' || !artifactAlive(rec))
            return send(res, 400, { error: 'invalid_grant',
              error_description: 'refresh token revoked, unknown, or user deactivated' });
          touch(rec);
          const session = [...artifacts.values()].find(a =>
            a.userId === rec.userId && a.type === 'active_session' && a.status === 'ACTIVE');
          if (!session) return send(res, 400, { error: 'invalid_grant',
            error_description: 'no live session for refresh token' });
          return send(res, 200, { access_token: signAccessToken(users.get(rec.userId), session),
            token_type: 'Bearer', expires_in: 300 });
        }
        return send(res, 400, { error: 'unsupported_grant_type' });
      }

      // --- Personal access token issuance (authenticated user only) ---
      if (req.method === 'POST' && path === '/me/personal-access-tokens') {
        const resolved = resolveCredential(bearer(req));
        if (!resolved || !artifactAlive(resolved.rec))
          return send(res, 401, { error: 'invalid_token' });
        const pat = issueArtifact(resolved.rec.userId, 'personal_access_token',
          body.label || 'personal-access-token');
        return send(res, 201, { id: pat.rec.id, credential: pat.credential,
          note: 'shown once; stored by the IdP only as a hash' });
      }

      // --- Userinfo: bearer (access JWT / PAT / persistent / device) or
      // session cookie. 401 the moment the artifact or user is revoked. ---
      if (req.method === 'GET' && path === '/userinfo') {
        const cookie = /(?:^|;\s*)session=([^;]+)/.exec(req.headers.cookie || '')?.[1];
        const resolved = resolveCredential(bearer(req) || cookie);
        if (!resolved || !artifactAlive(resolved.rec))
          return send(res, 401, { error: 'invalid_token' });
        if (resolved.claims && resolved.claims.exp * 1000 <= Date.now())
          return send(res, 401, { error: 'invalid_token', error_description: 'access token expired' });
        touch(resolved.rec);
        const user = users.get(resolved.rec.userId);
        return send(res, 200, { sub: user.id, username: user.username,
          via: resolved.kind });
      }

      // --- RFC 7662 introspection (admin/client authenticated) ---
      if (req.method === 'POST' && path === '/introspect') {
        if (!adminOk(req)) return send(res, 401, { error: 'unauthorized' });
        const resolved = resolveCredential(body.token);
        if (!resolved) return send(res, 200, { active: false });
        const expired = resolved.claims && resolved.claims.exp * 1000 <= Date.now();
        return send(res, 200, { active: artifactAlive(resolved.rec) && !expired,
          sub: resolved.rec.userId, type: resolved.kind,
          artifact_id: resolved.rec.id, artifact_status: resolved.rec.status,
          ...(resolved.claims ? { exp: resolved.claims.exp } : {}) });
      }

      // --- RFC 7009 revocation of a single artifact ---
      if (req.method === 'POST' && path === '/revoke') {
        const resolved = resolveCredential(body.token);
        if (resolved && resolved.rec.status === 'ACTIVE') {
          resolved.rec.status = 'REVOKED'; resolved.rec.revokedAt = nowIso();
        }
        return send(res, 200, { revoked: true });
      }

      return send(res, 404, { error: 'not found' });
    } catch (e) {
      return send(res, 500, { error: 'server_error', error_description: e.message });
    }
  });

  return {
    adminKey,
    listen: () => new Promise(resolve => server.listen(0, '127.0.0.1', () => {
      issuer = `http://127.0.0.1:${server.address().port}`;
      resolve(issuer);
    })),
    close: () => new Promise(resolve => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    }),
    get issuer() { return issuer; },
  };
}
