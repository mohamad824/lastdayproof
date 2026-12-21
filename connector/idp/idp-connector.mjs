// External IdP connector: inventory -> revoke -> independently re-verify.
//
// This is the connector LastDayProof's sessionsDevices surface always
// needed and never had: instead of signing a hand-shaped JSON export
// (connector/sign-evidence.mjs), it talks HTTP to an identity provider
// that actually issued the subject's session / refresh token / trusted
// device / persistent login / personal access token, reads the inventory
// back (access demonstrably alive = OPEN), revokes everything through the
// IdP admin API, then re-verifies death through independent read-backs
// that do not trust the revoke response:
//   - admin artifact inventory again (every item REVOKED + revokedAt)
//   - GET /userinfo with the access token, the session cookie, and the
//     personal access token (all must return 401)
//   - RFC 7662 introspection of access / refresh / PAT / persistent /
//     device credentials (all must return active:false)
//   - refresh_token grant (must fail invalid_grant)
//   - password grant re-login, when the throwaway password is known
//     (must fail: a deactivated user cannot resurrect access)
// Only then is signed evidence built and passed through the real
// sessionSurface() gate (registered-connector signature + digest +
// subject binding + signed completeness). Verdicts mirror the live
// test-group proof: VERIFIED-REVOKED / OPEN / UNVERIFIED, never SEALED,
// every run issued as hash-chained receipts (OPEN receipt first, then the
// after-revocation receipt chained on it).
//
// Fail-closed rules:
//   - IdP unreachable / timeout / malformed response at any verification
//     step -> UNVERIFIED. A revoke whose effect cannot be read back is
//     not proof of anything.
//   - Any artifact still ACTIVE or any read-back still alive -> OPEN.
//   - Access not demonstrably alive BEFORE revocation -> UNVERIFIED
//     (an after-state alone proves nothing; same principle as the
//     test-group proof's OPEN-before requirement).
//   - Raw credential values are held in memory only, never written to
//     steps, evidence, receipts, or logs (SHA-256 fingerprints only).
//
// Environment honesty: in this repo the connector is exercised against
// connector/idp/local-idp.mjs, a local test IdP. That proves the protocol
// end-to-end; it is NOT a production Okta/Entra/Google Workspace run and
// upgrades no live surface. Production needs the vendor admin-API adapter
// + org admin credential described in docs/CONNECTORS.md.
import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { sessionSurface } from '../../src/core/detectors.js';
import { buildSignedEvidence, completenessFor,
  generateConnectorKeyPair } from '../../src/core/signed-evidence.js';
import { canonical, chainReceipt, integrityDigest, sha256, verifyChain,
  POLICY_VERSION } from '../../src/core/engine.js';
import { buildAccessSnapshot, buildResurrectionReceipt,
  detectResurrection } from '../../src/core/resurrection.js';
import { SESSION_TYPES } from '../../src/core/detectors.js';

export const IDP_CHAIN_ID = 'EXIT-IDP-REVOCATION-PROOF';
export const LOCAL_IDP_SOURCE =
  'local-test-idp (labelled, not production Okta/Entra/Google)';
const fingerprint = credential =>
  credential ? sha256(String(credential)).slice(0, 16) : null;

export class IdpUnreachableError extends Error {}

export function createIdpClient({ baseUrl, adminToken, fetchImpl = fetch,
  timeoutMs = 5000 } = {}) {
  if (!baseUrl) throw new Error('IdP baseUrl required');
  const base = String(baseUrl).replace(/\/$/, '');
  async function call(path, { method = 'GET', admin = false, bearer = null,
    cookie = null, json = null } = {}) {
    let res;
    try {
      res = await fetchImpl(`${base}${path}`, { method,
        signal: AbortSignal.timeout(timeoutMs),
        headers: { Accept: 'application/json',
          ...(json ? { 'Content-Type': 'application/json' } : {}),
          ...(admin ? { Authorization: `Bearer ${adminToken}` } : {}),
          ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
          ...(cookie ? { Cookie: `session=${cookie}` } : {}) },
        ...(json ? { body: JSON.stringify(json) } : {}) });
    } catch (e) {
      throw new IdpUnreachableError(
        `IdP unreachable at ${method} ${path}: ${e.cause?.code || e.name || e.message}`);
    }
    let body = null;
    try { body = await res.json(); } catch { /* handled by caller checks */ }
    return { status: res.status, body };
  }
  const expect = (r, okStatuses, what) => {
    if (!okStatuses.includes(r.status))
      throw Object.assign(new Error(`${what}: HTTP ${r.status}` +
        (r.body?.error ? ` (${r.body.error})` : '')), { status: r.status });
    return r;
  };
  return {
    baseUrl: base,
    discovery: async () => expect(await call('/.well-known/openid-configuration'),
      [200], 'OIDC discovery').body,
    jwks: async () => expect(await call('/jwks.json'), [200], 'JWKS').body,
    inventory: async userId => {
      const r = expect(await call(
        `/admin/users/${encodeURIComponent(userId)}/artifacts`, { admin: true }),
        [200], 'admin artifact inventory');
      if (!Array.isArray(r.body?.items) || r.body.complete !== true ||
          r.body.itemCount !== r.body.items.length)
        throw new Error('admin artifact inventory malformed/incomplete; refusing to attest completeness');
      return r.body;
    },
    userStatus: async userId => expect(await call(
      `/admin/users/${encodeURIComponent(userId)}`, { admin: true }),
      [200], 'admin user status').body,
    revokeAll: async userId => expect(await call(
      `/admin/users/${encodeURIComponent(userId)}/revoke-all`,
      { method: 'POST', admin: true, json: {} }), [200], 'admin revoke-all').body,
    userinfo: credential => call('/userinfo', { bearer: credential }),
    userinfoViaSessionCookie: credential =>
      call('/userinfo', { cookie: credential }),
    introspect: async credential => expect(await call('/introspect',
      { method: 'POST', admin: true, json: { token: credential } }),
      [200], 'token introspection').body,
    refresh: refreshCredential => call('/token', { method: 'POST',
      json: { grant_type: 'refresh_token', refresh_token: refreshCredential } }),
    passwordGrant: (username, password) => call('/token', { method: 'POST',
      json: { grant_type: 'password', username, password } }),
    // Scenario-only admin operations modelling silent resurrection (an
    // admin/sync re-enables the leaver or mints them a fresh artifact
    // after verified revocation). The detector never calls these; it
    // must discover the result from inventory alone.
    reactivate: async userId => expect(await call(
      `/admin/users/${encodeURIComponent(userId)}/reactivate`,
      { method: 'POST', admin: true, json: {} }), [200], 'admin reactivate').body,
    issueArtifact: async (userId, type, device) => expect(await call(
      `/admin/users/${encodeURIComponent(userId)}/issue-artifact`,
      { method: 'POST', admin: true, json: { type, device } }),
      [201], 'admin issue-artifact').body,
  };
}

// Signed access snapshot of the IdP artifact inventory, for the Access
// Resurrection Detector (src/core/resurrection.js). Surface-scoped to
// sessionsDevices with all five artifact types required; completeness is
// attested only from the admin inventory's own complete flag (the client
// refuses malformed/incomplete inventories before this is reached).
export async function takeIdpAccessSnapshot({ baseUrl, adminToken, userId,
  subjectAccountId, connectorId = 'idp-connector', source = LOCAL_IDP_SOURCE,
  privateKey, fetchImpl, now = () => new Date().toISOString(),
  snapshotId = null }) {
  if (!privateKey) throw new Error('connector privateKey required to sign snapshot');
  const client = createIdpClient({ baseUrl, adminToken, fetchImpl });
  const inventory = await client.inventory(userId);
  const takenAt = now();
  return buildAccessSnapshot({
    snapshotId: snapshotId ||
      `idp-snap-${sha256(`${userId}:${takenAt}`).slice(0, 16)}`,
    subjectAccountId, takenAt, source,
    environment: source === LOCAL_IDP_SOURCE ? 'local-test-idp' : 'external-idp',
    connectorId, privateKey,
    surfaces: { sessionsDevices: { status: 'verified',
      requiredTypes: SESSION_TYPES,
      items: inventory.items.map(i => ({ id: i.id, type: i.type,
        status: i.status, device: i.device || null,
        createdAt: i.createdAt || null, revokedAt: i.revokedAt || null,
        lastSeenAt: i.lastSeenAt || null })) } },
    completeness: { method: 'IdP admin artifact inventory (complete list for the user)',
      inventoryScope: `sessionsDevices artifacts for idp-user:${sha256(String(userId)).slice(0, 16)}`,
      attestedAt: takenAt, attestor: connectorId },
  });
}

// One resurrection re-check against a baseline snapshot: take a fresh
// signed snapshot from the IdP and classify it with the temporal
// detector. Receipt is hash-chained on prevHash (e.g. the VERIFIED-REVOKED
// proof receipt). IdP unreachable -> UNVERIFIED receipt, fail-closed.
export async function runIdpResurrectionCheck({ baselineSnapshot,
  trustedConnectors, prevHash = null, exitId = IDP_CHAIN_ID, ...snapshotArgs }) {
  let current = null, failure = null;
  try { current = await takeIdpAccessSnapshot(snapshotArgs); }
  catch (e) { failure = e.message; }
  if (!current) {
    const result = detectResurrection(baselineSnapshot, null,
      { trustedConnectors, prevHash, exitId,
        checkedAt: new Date().toISOString() });
    result.detail =
      `resurrection re-check could not inventory the IdP: ${failure} (fail-closed)`;
    result.receipt = buildResurrectionReceipt(result, prevHash, { exitId });
    return { ...result, error: failure, currentSnapshot: null };
  }
  const result = detectResurrection(baselineSnapshot, current,
    { trustedConnectors, prevHash, exitId });
  return { ...result, currentSnapshot: current, error: null };
}

// Verify an RS256 access token against the IdP JWKS. Used to prove the
// token was genuinely IdP-issued before revocation — and, after
// revocation, to record the honest nuance that the JWT signature still
// verifies (stateless tokens cannot be un-issued); death is proven by
// introspection/userinfo read-backs, never by the token itself.
export function verifyAccessTokenSignature(jwt, jwks) {
  const parts = String(jwt || '').split('.');
  if (parts.length !== 3) return { valid: false, reason: 'not a JWT' };
  let header, claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch { return { valid: false, reason: 'undecodable JWT' }; }
  const jwk = (jwks?.keys || []).find(k => k.kid === header.kid);
  if (!jwk) return { valid: false, reason: `no JWKS key for kid ${header.kid}` };
  let valid = false;
  try {
    valid = cryptoVerify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`),
      createPublicKey({ key: jwk, format: 'jwk' }),
      Buffer.from(parts[2], 'base64url'));
  } catch { valid = false; }
  return { valid, kid: header.kid, sub: claims.sub || null,
    sid: claims.sid || null, exp: claims.exp || null };
}

const evidenceItems = inventory => inventory.items.map(i => ({
  type: i.type, id: i.id, device: i.device || null,
  status: i.status === 'ACTIVE' ? 'ACTIVE'
    : i.status === 'REVOKED' ? 'REVOKED' : 'UNVERIFIED',
  revokedAt: i.revokedAt || null, lastSeenAt: i.lastSeenAt || null }));

export async function runIdpRevocationProof({ baseUrl, adminToken, userId,
  subjectAccountId, artifacts = {}, connectorId = 'idp-connector',
  source = LOCAL_IDP_SOURCE, privateKey, publicKey, fetchImpl,
  now = () => new Date().toISOString(), hooks = {} }) {
  const client = createIdpClient({ baseUrl, adminToken, fetchImpl });
  const keys = privateKey && publicKey ? { privateKey, publicKey }
    : generateConnectorKeyPair();
  const trustedConnectors = [{ connectorId, source,
    surfaces: ['sessionsDevices'], alg: 'ed25519', publicKey: keys.publicKey }];
  const steps = [];
  const step = (action, status, detail) =>
    steps.push({ action, status, detail, at: now() });
  const readbacks = {};
  let before = null, after = null, revokeResult = null, failure = null;
  let beforeEvidence = null, afterEvidence = null, baselineSnapshot = null;

  const sign = (inventory, checkedAt) => buildSignedEvidence({
    connectorId, source, surface: 'sessionsDevices', checkedAt,
    subjectAccountId, items: evidenceItems(inventory),
    privateKey: keys.privateKey,
    completeness: completenessFor(evidenceItems(inventory),
      'IdP admin artifact inventory (complete list for the user) plus ' +
      'independent userinfo/introspection/refresh read-backs per artifact',
      `idp-user:${sha256(String(userId)).slice(0, 16)} artifacts`,
      checkedAt, connectorId) });
  const gate = (evidence, checkedAt) => sessionSurface(evidence, checkedAt,
    { trustedConnectors, subjectAccountId });

  try {
    const discovery = await client.discovery();
    step('OIDC discovery', 200,
      `issuer=${discovery.issuer} environment=${discovery['x-lastdayproof-environment'] || 'unspecified'}`);
    const jwks = await client.jwks();
    if (artifacts.accessToken) {
      const sig = verifyAccessTokenSignature(artifacts.accessToken, jwks);
      readbacks.accessTokenSignatureBefore = sig.valid;
      step('verify access-token RS256 signature against JWKS', sig.valid ? 200 : 401,
        sig.valid ? `valid (kid=${sig.kid}, fingerprint=${fingerprint(artifacts.accessToken)})`
          : `invalid: ${sig.reason}`);
      if (!sig.valid) throw new Error('access token signature does not verify against IdP JWKS');
    }
    // BEFORE: inventory + live read-backs. Access must be demonstrably
    // alive, or a later "revoked" state proves nothing.
    const invBefore = await client.inventory(userId);
    step('admin artifact inventory (before revoke)', 200,
      `${invBefore.itemCount} artifact(s): ` +
      invBefore.items.map(i => `${i.type}=${i.status}`).join(', '));
    const tBefore = now();
    beforeEvidence = sign(invBefore, tBefore);
    before = gate(beforeEvidence, tBefore);
    step('signed-evidence gate (before revoke)', null,
      `sessionsDevices=${before.status} (${before.detail})`);
    if (artifacts.accessToken) {
      const ui = await client.userinfo(artifacts.accessToken);
      readbacks.userinfoAccessBefore = ui.status;
      step('userinfo with access token (before revoke)', ui.status,
        ui.status === 200 ? 'access alive' : 'access NOT alive before revoke');
    }
    if (artifacts.refreshToken) {
      const intro = await client.introspect(artifacts.refreshToken);
      readbacks.introspectRefreshBefore = intro.active;
      step('introspect refresh token (before revoke)', 200,
        `active=${intro.active}`);
      const refreshed = await client.refresh(artifacts.refreshToken);
      readbacks.refreshGrantBefore = refreshed.status;
      step('refresh_token grant (before revoke)', refreshed.status,
        refreshed.status === 200 ? 'new access token minted; refresh path alive'
          : 'refresh path NOT alive before revoke');
      if (refreshed.status === 200 && refreshed.body?.access_token)
        artifacts = { ...artifacts, refreshedAccessToken: refreshed.body.access_token };
    }
    // Alive-before = the authoritative admin inventory shows at least one
    // ACTIVE artifact (gate OPEN). Deliberately NOT "userinfo returned
    // 200": a leaver whose browser session already died but whose PAT /
    // refresh token / trusted device is still ACTIVE is exactly the case
    // this connector must still revoke, not refuse. Individual read-backs
    // are recorded either way.
    if (before.status !== 'open')
      throw new Error('access was not demonstrably alive before revocation ' +
        `(before-state=${before.status}); an after-state alone would ` +
        'prove nothing (UNVERIFIED)');

    // REVOKE at the IdP (admin API), then read everything back.
    revokeResult = await client.revokeAll(userId);
    step('admin revoke-all + deactivate user', 200,
      `revokedCount=${revokeResult.revokedCount} revokedAt=${revokeResult.revokedAt}`);
    await hooks.afterRevoke?.();

    const invAfter = await client.inventory(userId);
    step('admin artifact inventory (after revoke)', 200,
      `${invAfter.itemCount} artifact(s): ` +
      invAfter.items.map(i => `${i.type}=${i.status}`).join(', '));
    const statusAfter = await client.userStatus(userId);
    readbacks.userActiveAfter = statusAfter.active;
    step('admin user status (after revoke)', 200, `active=${statusAfter.active}`);
    const tAfter = now();
    afterEvidence = sign(invAfter, tAfter);
    after = gate(afterEvidence, tAfter);
    // Access Resurrection Detector baseline (t0): signed complete snapshot
    // of the just-verified-dead inventory. Only meaningful when the proof
    // verifies; establishBaseline() re-checks zero-live before any later
    // re-check may classify RESURRECTED.
    baselineSnapshot = buildAccessSnapshot({
      snapshotId: `idp-baseline-${sha256(`${userId}:${tAfter}`).slice(0, 16)}`,
      subjectAccountId, takenAt: tAfter, source,
      environment: source === LOCAL_IDP_SOURCE ? 'local-test-idp' : 'external-idp',
      connectorId, privateKey: keys.privateKey,
      surfaces: { sessionsDevices: { status: 'verified',
        requiredTypes: SESSION_TYPES,
        items: invAfter.items.map(i => ({ id: i.id, type: i.type,
          status: i.status, device: i.device || null,
          createdAt: i.createdAt || null, revokedAt: i.revokedAt || null,
          lastSeenAt: i.lastSeenAt || null })) } },
      completeness: { method: 'IdP admin artifact inventory (complete list for the user) plus independent userinfo/introspection/refresh read-backs per artifact',
        inventoryScope: `sessionsDevices artifacts for idp-user:${sha256(String(userId)).slice(0, 16)}`,
        attestedAt: tAfter, attestor: connectorId },
    });
    step('signed-evidence gate (after revoke)', null,
      `sessionsDevices=${after.status} (${after.detail})`);

    const deadChecks = [];
    const check = async (name, promise, isDead, describe) => {
      const r = await promise;
      readbacks[name] = describe(r);
      deadChecks.push(isDead(r));
      step(name, r?.status ?? 200, describe(r));
    };
    if (artifacts.accessToken)
      await check('userinfo with access token (after revoke)',
        client.userinfo(artifacts.accessToken),
        r => r.status === 401, r => `HTTP ${r.status}`);
    if (artifacts.refreshedAccessToken)
      await check('userinfo with refreshed access token (after revoke)',
        client.userinfo(artifacts.refreshedAccessToken),
        r => r.status === 401, r => `HTTP ${r.status}`);
    if (artifacts.sessionCredential)
      await check('userinfo via session cookie (after revoke)',
        client.userinfoViaSessionCookie(artifacts.sessionCredential),
        r => r.status === 401, r => `HTTP ${r.status}`);
    if (artifacts.patCredential)
      await check('userinfo with personal access token (after revoke)',
        client.userinfo(artifacts.patCredential),
        r => r.status === 401, r => `HTTP ${r.status}`);
    for (const [name, credential] of [
      ['introspect access token (after revoke)', artifacts.accessToken],
      ['introspect refresh token (after revoke)', artifacts.refreshToken],
      ['introspect personal access token (after revoke)', artifacts.patCredential],
      ['introspect persistent login (after revoke)', artifacts.persistentCredential],
      ['introspect trusted device (after revoke)', artifacts.deviceCredential],
      ['introspect session credential (after revoke)', artifacts.sessionCredential],
    ]) if (credential)
      await check(name, client.introspect(credential),
        r => r.active === false, r => `active=${r.active}`);
    if (artifacts.refreshToken)
      await check('refresh_token grant (after revoke)',
        client.refresh(artifacts.refreshToken),
        r => r.status === 400 && r.body?.error === 'invalid_grant',
        r => `HTTP ${r.status} ${r.body?.error || ''}`.trim());
    if (artifacts.username && artifacts.password)
      await check('password grant re-login (after revoke)',
        client.passwordGrant(artifacts.username, artifacts.password),
        r => r.status === 400 && r.body?.error === 'invalid_grant',
        r => `HTTP ${r.status} ${r.body?.error || ''}`.trim());
    if (artifacts.accessToken) {
      // Honest nuance, recorded not hidden: the JWT signature still
      // verifies after revocation. Death is proven by the read-backs
      // above (introspection/userinfo), never by the token itself.
      const sig = verifyAccessTokenSignature(artifacts.accessToken, jwks);
      readbacks.accessTokenSignatureAfter = sig.valid;
      step('verify access-token RS256 signature (after revoke)', null,
        sig.valid
          ? 'signature still verifies (stateless JWT cannot be un-issued); ' +
            'revocation is enforced and proven at introspection/userinfo'
          : 'signature no longer verifies');
    }
    readbacks.allDead = deadChecks.length > 0 && deadChecks.every(Boolean);
  } catch (e) {
    failure = e.message;
    step('proof failure (fail-closed)', e.status || null, e.message);
  }

  const stillOpen = after?.status === 'open' ||
    (revokeResult && readbacks.allDead === false);
  const verified = !failure && before?.status === 'open' && !!revokeResult &&
    after?.status === 'verified' && readbacks.allDead === true &&
    readbacks.userActiveAfter === false;
  const verdict = verified ? 'VERIFIED-REVOKED'
    : stillOpen && !failure ? 'OPEN' : 'UNVERIFIED';

  // Receipts: OPEN (before) chained into the after-revocation receipt.
  // Issued for every run, verified or not; verdict never SEALED; subject
  // and user recorded only as hashes; no credential values anywhere.
  const baseReceipt = {
    exitId: IDP_CHAIN_ID, policyVersion: POLICY_VERSION,
    source, demo: false, surface: 'sessionsDevices',
    environment: source === LOCAL_IDP_SOURCE ? 'local-test-idp' : 'external-idp',
    productionIdp: source !== LOCAL_IDP_SOURCE,
    subjectHash: sha256(String(subjectAccountId)),
    idpUserHash: sha256(String(userId)),
    statement: 'External IdP revocation proof: artifacts inventoried alive ' +
      '(OPEN) via the IdP admin API, revoked at the IdP, then death ' +
      're-verified via admin inventory + userinfo + RFC 7662 introspection ' +
      '+ refresh/re-login read-backs, signed evidence through the ' +
      'sessionsDevices gate. Surface-level proof only: not a person ' +
      'SEALED verdict. ' + (source === LOCAL_IDP_SOURCE
        ? 'Run against a LOCAL TEST IdP, not production Okta/Entra/Google; ' +
          'no live surface is upgraded by this run. '
        : '') +
      'Hash chain proves receipt integrity/order, not source truth.',
  };
  const receipts = [];
  if (before) receipts.push(chainReceipt({ ...baseReceipt,
    verdict: before.status === 'open' ? 'OPEN' : 'UNVERIFIED',
    phase: 'before-revocation', checkTime: before.checkedAt,
    surfaceStatus: before.status, detail: before.detail,
    evidenceDigest: beforeEvidence?.digest || null,
    steps: steps.filter(s => !/after revoke/.test(s.action)),
    readbacks: Object.fromEntries(Object.entries(readbacks)
      .filter(([k]) => /Before$/.test(k))),
  }, null));
  receipts.push(chainReceipt({ ...baseReceipt, verdict,
    phase: 'after-revocation', checkTime: now(),
    surfaceStatus: after?.status || 'unavailable',
    detail: after?.detail || failure || 'proof did not complete',
    evidenceDigest: afterEvidence?.digest || null,
    revokedCount: revokeResult?.revokedCount ?? null,
    steps, readbacks, error: failure,
    // Integrity digest over step/readback metadata only (action,
    // status, detail strings — no credential values are recorded in
    // steps); not password storage.
    evidenceDigestOfSteps: integrityDigest(canonical({ steps, readbacks })),
  }, receipts.at(-1)?.hash || null));

  return { ok: verified, verdict, live: false, demo: false,
    environment: baseReceipt.environment, productionIdp: baseReceipt.productionIdp,
    source, surface: 'sessionsDevices',
    before: before ? { status: before.status, detail: before.detail } : null,
    after: after ? { status: after.status, detail: after.detail } : null,
    readbacks, steps, error: failure,
    evidence: { before: beforeEvidence, after: afterEvidence },
    // t0 baseline for the Access Resurrection Detector; null unless the
    // after-revocation inventory was read. Usable only when verdict is
    // VERIFIED-REVOKED (establishBaseline enforces zero-live at t0).
    baselineSnapshot: verified ? baselineSnapshot : null,
    trustedConnectors,
    receipts, chain: verifyChain(receipts),
    note: source === LOCAL_IDP_SOURCE
      ? 'Local test IdP proof: real HTTP issuance, revocation, and ' +
        'read-back verification against an isolated IdP. NOT production ' +
        'Okta/Entra/Google; sessionsDevices remains UNVERIFIED live and ' +
        'no live person is SEALED by this run.'
      : 'External IdP revocation proof (surface-level, never SEALED).' };
}
