// External IdP connector proof against the LOCAL TEST IdP
// (connector/idp/local-idp.mjs): real HTTP issuance, revocation, and
// independent read-back verification. This proves the connector protocol;
// it is NOT a production Okta/Entra/Google run and upgrades no live
// surface (sessionsDevices stays UNVERIFIED live, docs/EVIDENCE.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createLocalIdp } from '../connector/idp/local-idp.mjs';
import { createIdpClient, runIdpRevocationProof,
  verifyAccessTokenSignature, LOCAL_IDP_SOURCE } from '../connector/idp/idp-connector.mjs';
import { sessionSurface } from '../src/core/detectors.js';
import { verifyChain } from '../src/core/engine.js';

async function setup() {
  const idp = createLocalIdp();
  const baseUrl = await idp.listen();
  const username = `leaver-${randomBytes(4).toString('hex')}@example.invalid`;
  const password = randomBytes(18).toString('base64url');
  const post = async (path, body, headers = {}) => {
    const res = await fetch(`${baseUrl}${path}`, { method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
  const created = await post('/admin/users', { username, password },
    { Authorization: `Bearer ${idp.adminKey}` });
  const login = await post('/token', { grant_type: 'password', username,
    password, device: 'proof-laptop', remember_device: true });
  const pat = await post('/me/personal-access-tokens', { label: 'proof-pat' },
    { Authorization: `Bearer ${login.body.access_token}` });
  const artifacts = { accessToken: login.body.access_token,
    refreshToken: login.body.refresh_token,
    sessionCredential: login.body.session_credential,
    deviceCredential: login.body.device_credential,
    persistentCredential: login.body.persistent_credential,
    patCredential: pat.body.credential, username, password };
  return { idp, baseUrl, userId: created.body.id, artifacts,
    subjectAccountId: `local-test-subject-${created.body.id}` };
}
const run = (s, extra = {}) => runIdpRevocationProof({ baseUrl: s.baseUrl,
  adminToken: s.idp.adminKey, userId: s.userId,
  subjectAccountId: s.subjectAccountId, artifacts: s.artifacts, ...extra });

test('local IdP proof: alive OPEN -> revoke at IdP -> every read-back dead -> VERIFIED-REVOKED, chain ok, never SEALED', async () => {
  const s = await setup();
  try {
    const proof = await run(s);
    assert.equal(proof.environment, 'local-test-idp');
    assert.equal(proof.productionIdp, false);
    assert.equal(proof.source, LOCAL_IDP_SOURCE);
    assert.equal(proof.before.status, 'open');
    assert.equal(proof.after.status, 'verified');
    assert.equal(proof.verdict, 'VERIFIED-REVOKED');
    assert.equal(proof.ok, true);
    assert.equal(proof.readbacks.userinfoAccessBefore, 200);
    assert.equal(proof.readbacks.introspectRefreshBefore, true);
    assert.equal(proof.readbacks.refreshGrantBefore, 200);
    assert.equal(proof.readbacks.userActiveAfter, false);
    assert.equal(proof.readbacks.allDead, true);
    for (const k of ['userinfo with access token (after revoke)',
      'userinfo via session cookie (after revoke)',
      'userinfo with personal access token (after revoke)'])
      assert.equal(proof.readbacks[k], 'HTTP 401', k);
    for (const k of Object.keys(proof.readbacks).filter(k => k.startsWith('introspect')))
      if (k.includes('after')) assert.equal(proof.readbacks[k], 'active=false', k);
    assert.match(proof.readbacks['refresh_token grant (after revoke)'], /invalid_grant/);
    assert.match(proof.readbacks['password grant re-login (after revoke)'], /invalid_grant/);
    // All five session types inventoried and REVOKED in signed evidence.
    const items = proof.evidence.after.payload.items;
    assert.deepEqual(items.map(i => i.type).sort(),
      ['active_session', 'persistent_login', 'personal_access_token',
        'refresh_token', 'trusted_device']);
    assert.ok(items.every(i => i.status === 'REVOKED' && i.revokedAt));
    assert.equal(proof.evidence.after.payload.completeness.complete, true);
    // Receipts: OPEN chained into VERIFIED-REVOKED, chain verifies.
    assert.deepEqual(proof.receipts.map(r => r.verdict),
      ['OPEN', 'VERIFIED-REVOKED']);
    assert.equal(proof.receipts[1].prevHash, proof.receipts[0].hash);
    assert.equal(proof.chain.ok, true);
    assert.ok(proof.receipts.every(r => r.verdict !== 'SEALED' &&
      r.productionIdp === false && r.environment === 'local-test-idp'));
    assert.match(proof.note, /UNVERIFIED live/);
  } finally { await s.idp.close(); }
});

test('JWT nuance: signature verifies before AND after revoke; death is proven by introspection/userinfo, not the token', async () => {
  const s = await setup();
  try {
    const client = createIdpClient({ baseUrl: s.baseUrl, adminToken: s.idp.adminKey });
    const jwks = await client.jwks();
    assert.equal(verifyAccessTokenSignature(s.artifacts.accessToken, jwks).valid, true);
    const proof = await run(s);
    assert.equal(proof.readbacks.accessTokenSignatureBefore, true);
    assert.equal(proof.readbacks.accessTokenSignatureAfter, true);
    assert.equal(proof.verdict, 'VERIFIED-REVOKED');
    // Tampered JWT does not verify. Flip the FIRST signature character:
    // trailing base64url characters can carry only padding bits, so
    // editing the tail sometimes decodes to the identical signature.
    const [h, p, sig] = s.artifacts.accessToken.split('.');
    const tampered = `${h}.${p}.${sig[0] === 'A' ? 'B' : 'A'}${sig.slice(1)}`;
    assert.equal(verifyAccessTokenSignature(tampered, jwks).valid, false);
  } finally { await s.idp.close(); }
});

test('IdP unreachable from the start: UNVERIFIED fail-closed, receipt still issued, nothing verified', async () => {
  const s = await setup();
  await s.idp.close(); // port now dead
  const proof = await run(s);
  assert.equal(proof.verdict, 'UNVERIFIED');
  assert.equal(proof.ok, false);
  assert.match(proof.error, /unreachable/);
  assert.equal(proof.receipts.at(-1).verdict, 'UNVERIFIED');
  assert.equal(proof.chain.ok, true);
});

test('IdP dies AFTER revoke: UNVERIFIED — a revoke that cannot be read back proves nothing', async () => {
  const s = await setup();
  const proof = await run(s, { hooks: { afterRevoke: () => s.idp.close() } });
  assert.equal(proof.before.status, 'open');
  assert.equal(proof.verdict, 'UNVERIFIED');
  assert.equal(proof.ok, false);
  assert.match(proof.error, /unreachable/);
  assert.equal(proof.receipts.at(-1).verdict, 'UNVERIFIED');
});

test('wrong admin token: UNVERIFIED, and the user is NOT actually revoked (no false claim either way)', async () => {
  const s = await setup();
  try {
    const proof = await run(s, { adminToken: 'wrong-admin-token' });
    assert.equal(proof.verdict, 'UNVERIFIED');
    assert.match(proof.error, /HTTP 401/);
    const client = createIdpClient({ baseUrl: s.baseUrl, adminToken: s.idp.adminKey });
    assert.equal((await client.userStatus(s.userId)).active, true);
    assert.equal((await client.userinfo(s.artifacts.accessToken)).status, 200);
  } finally { await s.idp.close(); }
});

test('partial revocation (session only): signed evidence gate stays OPEN — other artifacts still alive', async () => {
  const s = await setup();
  try {
    // Revoke only the session via RFC 7009; refresh/PAT/device/persistent live on.
    await fetch(`${s.baseUrl}/revoke`, { method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: s.artifacts.sessionCredential }) });
    const client = createIdpClient({ baseUrl: s.baseUrl, adminToken: s.idp.adminKey });
    const inventory = await client.inventory(s.userId);
    const byType = Object.fromEntries(inventory.items.map(i => [i.type, i.status]));
    assert.equal(byType.active_session, 'REVOKED');
    assert.equal(byType.refresh_token, 'ACTIVE');
    assert.equal(byType.personal_access_token, 'ACTIVE');
    // The full proof still has to revoke the rest before it can verify;
    // and its before-state correctly reads OPEN, not verified.
    const proof = await run(s);
    assert.equal(proof.before.status, 'open');
    assert.equal(proof.verdict, 'VERIFIED-REVOKED');
  } finally { await s.idp.close(); }
});

test('already-revoked user: UNVERIFIED — access was not demonstrably alive before, after-state alone proves nothing', async () => {
  const s = await setup();
  try {
    const client = createIdpClient({ baseUrl: s.baseUrl, adminToken: s.idp.adminKey });
    await client.revokeAll(s.userId);
    const proof = await run(s);
    assert.equal(proof.verdict, 'UNVERIFIED');
    assert.match(proof.error, /not demonstrably alive before/);
  } finally { await s.idp.close(); }
});

test('evidence from the proof is rejected by the gate for an unregistered connector / wrong subject', async () => {
  const s = await setup();
  try {
    const proof = await run(s);
    const at = new Date().toISOString();
    const unregistered = sessionSurface(proof.evidence.after, at,
      { trustedConnectors: [], subjectAccountId: s.subjectAccountId });
    assert.equal(unregistered.status, 'unavailable');
    const wrongSubject = sessionSurface(proof.evidence.after, at,
      { trustedConnectors: proof.trustedConnectors, subjectAccountId: 'someone-else' });
    assert.equal(wrongSubject.status, 'unavailable');
    const registered = sessionSurface(proof.evidence.after, at,
      { trustedConnectors: proof.trustedConnectors,
        subjectAccountId: s.subjectAccountId });
    assert.equal(registered.status, 'verified');
  } finally { await s.idp.close(); }
});

test('no raw credential value appears in steps, evidence, receipts, or transcript', async () => {
  const s = await setup();
  try {
    const proof = await run(s);
    const serialized = JSON.stringify({ steps: proof.steps,
      readbacks: proof.readbacks, evidence: proof.evidence,
      receipts: proof.receipts, before: proof.before, after: proof.after });
    for (const secret of [s.artifacts.accessToken, s.artifacts.refreshToken,
      s.artifacts.sessionCredential, s.artifacts.deviceCredential,
      s.artifacts.persistentCredential, s.artifacts.patCredential,
      s.artifacts.password, s.idp.adminKey])
      assert.ok(!serialized.includes(secret), 'credential leaked into proof output');
  } finally { await s.idp.close(); }
});

test('receipt tamper breaks the chain; admin endpoints refuse unauthenticated callers', async () => {
  const s = await setup();
  try {
    const proof = await run(s);
    const tampered = proof.receipts.map(r => ({ ...r }));
    tampered[1] = { ...tampered[1], verdict: 'SEALED' };
    assert.equal(verifyChain(tampered).ok, false);
    for (const path of [`/admin/users/${s.userId}`,
      `/admin/users/${s.userId}/artifacts`]) {
      const res = await fetch(`${s.baseUrl}${path}`);
      assert.equal(res.status, 401, path);
    }
    const discovery = await (await fetch(
      `${s.baseUrl}/.well-known/openid-configuration`)).json();
    assert.match(discovery['x-lastdayproof-environment'], /local-test-idp/);
    assert.match(discovery['x-lastdayproof-environment'], /not production/);
  } finally { await s.idp.close(); }
});

test('run-local-proof --check: production preflight reports absent env, exit 2, no values', async () => {
  const { execFileSync } = await import('node:child_process');
  let out = '', status = 0;
  try {
    out = execFileSync('node', ['connector/idp/run-local-proof.mjs', '--check'],
      { encoding: 'utf8', env: { ...process.env, IDP_BASE_URL: '',
        IDP_ADMIN_TOKEN: '', IDP_USER_ID: '', SUBJECT_ACCOUNT_ID: '',
        CONNECTOR_PRIVATE_KEY_PEM: '' } });
  } catch (e) { status = e.status; out = e.stdout; }
  assert.equal(status, 2);
  const report = JSON.parse(out);
  assert.equal(report.ready, false);
  assert.ok(Object.values(report.env).every(v => v === 'absent'));
  assert.match(report.source, /not production Okta/);
});
