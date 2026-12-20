// Access Resurrection Detector (src/core/resurrection.js): temporal
// baseline t0 (signed complete snapshot at verified revocation) vs signed
// re-check snapshots, item by item. Plus the end-to-end scenario against
// the LOCAL TEST IdP (local-test-idp, not production Okta/Entra/Google):
// revoke-all verified -> control clean -> silent new PAT/session ->
// RESURRECTED. No live surface is upgraded by these tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { buildAccessSnapshot, detectResurrection,
  establishBaseline, verifyAccessSnapshot } from '../src/core/resurrection.js';
import { generateConnectorKeyPair } from '../src/core/signed-evidence.js';
import { SESSION_TYPES } from '../src/core/detectors.js';
import { receiptHashValid, verifyChain } from '../src/core/engine.js';
import { createLocalIdp } from '../connector/idp/local-idp.mjs';
import { createIdpClient, runIdpResurrectionCheck,
  runIdpRevocationProof } from '../connector/idp/idp-connector.mjs';

const T0 = '2026-12-20T09:00:00.000Z';
const T1 = '2026-12-20T10:00:00.000Z';
const T2 = '2026-12-20T11:00:00.000Z';
const SUBJECT = 'user:leaver';
const SOURCE = 'test-connector (unit)';
function fixture() {
  const keys = generateConnectorKeyPair();
  const trustedConnectors = [{ connectorId: 'test-connector',
    source: SOURCE, alg: 'ed25519', publicKey: keys.publicKey }];
  const snap = (snapshotId, takenAt, surfaces, extra = {}) =>
    buildAccessSnapshot({ snapshotId, subjectAccountId: SUBJECT, takenAt,
      source: SOURCE, connectorId: 'test-connector',
      privateKey: keys.privateKey, surfaces, ...extra });
  const deadSessions = SESSION_TYPES.map(type =>
    ({ id: `art-${type}`, type, status: 'REVOKED', revokedAt: T0 }));
  const baselineSurfaces = () => ({
    sessionsDevices: { requiredTypes: SESSION_TYPES, items: deadSessions },
    apiTokens: { items: [{ id: 'tok-1', type: 'api_token',
      status: 'revoked', revokedAt: T0 }] },
    groups: { items: [{ id: 'finance-approvers', type: 'group_membership',
      name: 'finance-approvers', status: 'removed', revokedAt: T0 }] },
    shadowIdentities: { items: [] },
    delegatedAccess: { items: [{ id: 'grant-1', type: 'shared_mailbox',
      grantor: 'finance@example.com', grantee: 'leaver@example.com',
      asset: 'mailbox:finance', permission: 'send-as',
      accessPath: 'indirect', status: 'revoked', revokedAt: T0 }] },
  });
  const baseline = snap('baseline-t0', T0, baselineSurfaces());
  const opts = { trustedConnectors, subjectAccountId: SUBJECT };
  return { keys, trustedConnectors, snap, deadSessions, baselineSurfaces,
    baseline, opts };
}

test('baseline: signed complete zero-live snapshot establishes VERIFIED-REVOKED t0', () => {
  const f = fixture();
  const b = establishBaseline(f.baseline, f.opts);
  assert.equal(b.status, 'VERIFIED-REVOKED');
  assert.equal(b.t0, T0);
  assert.deepEqual(b.liveAtBaseline, []);
  assert.ok(b.deadItemKeys.includes('apiTokens:tok-1'));
  assert.equal(verifyAccessSnapshot(f.baseline, f.opts).ok, true);
});

test('resurrection: newly created API token after t0 -> RESURRECTED with per-item finding + chained receipt', () => {
  const f = fixture();
  const surfaces = f.baselineSurfaces();
  surfaces.apiTokens.items.push({ id: 'tok-2', type: 'api_token',
    status: 'ACTIVE', createdAt: T2 });
  const r = detectResurrection(f.baseline, f.snap('recheck-t2', T2, surfaces),
    { ...f.opts, prevHash: 'prev-receipt-hash' });
  assert.equal(r.verdict, 'RESURRECTED');
  assert.equal(r.transition, 'VERIFIED-REVOKED -> RESURRECTED');
  assert.equal(r.findings.length, 1);
  const [finding] = r.findings;
  assert.equal(finding.surface, 'apiTokens');
  assert.equal(finding.id, 'tok-2');
  assert.equal(finding.kind, 'newly-appeared');
  assert.equal(finding.baselineStatus, 'absent-at-baseline');
  assert.equal(finding.baselineSnapshotId, 'baseline-t0');
  assert.equal(finding.firstSeenAt, T2);
  assert.equal(finding.firstSeenSnapshotId, 'recheck-t2');
  assert.equal(r.receipt.verdict, 'RESURRECTED');
  assert.equal(r.receipt.prevHash, 'prev-receipt-hash');
  assert.equal(receiptHashValid(r.receipt), true);
});

test('resurrection: session reactivated (same artifact REVOKED at t0, ACTIVE at re-check)', () => {
  const f = fixture();
  const surfaces = f.baselineSurfaces();
  surfaces.sessionsDevices.items = f.deadSessions.map(i =>
    i.type === 'active_session' ? { ...i, status: 'ACTIVE' } : i);
  const r = detectResurrection(f.baseline, f.snap('recheck', T1, surfaces), f.opts);
  assert.equal(r.verdict, 'RESURRECTED');
  assert.equal(r.findings[0].surface, 'sessionsDevices');
  assert.equal(r.findings[0].type, 'active_session');
  assert.equal(r.findings[0].kind, 'reactivated');
  assert.equal(r.findings[0].baselineStatus, 'REVOKED');
});

test('resurrection: group re-added + new shadow identity + delegated grant back, all named per surface', () => {
  const f = fixture();
  const surfaces = f.baselineSurfaces();
  surfaces.groups.items[0].status = 'ACTIVE';
  surfaces.shadowIdentities.items.push({ id: 'user:leaver-alt',
    type: 'shadow_identity', name: 'Leaver (alt)', active: true,
    status: 'ACTIVE', confidence: 'high', createdAt: T1 });
  surfaces.delegatedAccess.items[0].status = 'active';
  const r = detectResurrection(f.baseline, f.snap('recheck', T1, surfaces), f.opts);
  assert.equal(r.verdict, 'RESURRECTED');
  assert.deepEqual(r.findings.map(x => x.surface).sort(),
    ['delegatedAccess', 'groups', 'shadowIdentities']);
  assert.equal(r.findings.find(x => x.surface === 'groups').kind, 'reactivated');
  assert.equal(r.findings.find(x => x.surface === 'shadowIdentities').kind,
    'newly-appeared');
  assert.match(r.detail, /shadowIdentities/);
});

test('control: clean re-check stays VERIFIED-REVOKED, chain control -> resurrected verifies', () => {
  const f = fixture();
  const control = detectResurrection(f.baseline,
    f.snap('control', T1, f.baselineSurfaces()), f.opts);
  assert.equal(control.verdict, 'VERIFIED-REVOKED');
  assert.deepEqual(control.findings, []);
  const surfaces = f.baselineSurfaces();
  surfaces.apiTokens.items.push({ id: 'tok-9', type: 'api_token',
    status: 'ACTIVE', createdAt: T2 });
  const later = detectResurrection(f.baseline, f.snap('later', T2, surfaces),
    { ...f.opts, prevHash: control.receipt.hash,
      history: [f.snap('control', T1, f.baselineSurfaces())] });
  assert.equal(later.verdict, 'RESURRECTED');
  assert.equal(verifyChain([control.receipt, later.receipt]).ok, true);
});

test('first-seen: history snapshots pin when the item first appeared', () => {
  const f = fixture();
  const withToken = () => { const s = f.baselineSurfaces();
    s.apiTokens.items.push({ id: 'tok-2', type: 'api_token',
      status: 'ACTIVE', createdAt: T1 }); return s; };
  const r = detectResurrection(f.baseline, f.snap('recheck-t2', T2, withToken()),
    { ...f.opts, history: [f.snap('recheck-t1', T1, withToken())] });
  assert.equal(r.findings[0].firstSeenAt, T1);
  assert.equal(r.findings[0].firstSeenSnapshotId, 'recheck-t1');
});

test('never revoked: live at t0 stays OPEN at re-check, never RESURRECTED (even with a new item too)', () => {
  const f = fixture();
  const openSurfaces = f.baselineSurfaces();
  openSurfaces.apiTokens.items[0].status = 'ACTIVE'; // tok-1 never revoked
  const openBaseline = f.snap('baseline-open', T0, openSurfaces);
  assert.equal(establishBaseline(openBaseline, f.opts).status, 'OPEN');
  const laterSurfaces = f.baselineSurfaces();
  laterSurfaces.apiTokens.items[0].status = 'ACTIVE';
  laterSurfaces.apiTokens.items.push({ id: 'tok-new', type: 'api_token',
    status: 'ACTIVE', createdAt: T1 });
  const r = detectResurrection(openBaseline, f.snap('recheck', T1, laterSurfaces),
    f.opts);
  assert.equal(r.verdict, 'OPEN');
  assert.match(r.detail, /never-revoked|never verified revoked/);
  assert.equal(r.findings.find(x => x.id === 'tok-1').kind, 'never-revoked');
});

test('fail-closed: incomplete re-check snapshot -> UNVERIFIED (partial inventory, missing surface, missing type, unknown status)', () => {
  const f = fixture();
  const partial = detectResurrection(f.baseline,
    f.snap('partial', T1, f.baselineSurfaces(),
      { completeness: { complete: false } }), f.opts);
  assert.equal(partial.verdict, 'UNVERIFIED');
  const missingSurfaceSurfaces = f.baselineSurfaces();
  delete missingSurfaceSurfaces.groups;
  const missingSurface = detectResurrection(f.baseline,
    f.snap('missing-surface', T1, missingSurfaceSurfaces), f.opts);
  assert.equal(missingSurface.verdict, 'UNVERIFIED');
  assert.match(missingSurface.detail, /groups/);
  const missingTypeSurfaces = f.baselineSurfaces();
  missingTypeSurfaces.sessionsDevices.items =
    f.deadSessions.filter(i => i.type !== 'trusted_device');
  assert.equal(detectResurrection(f.baseline,
    f.snap('missing-type', T1, missingTypeSurfaces), f.opts).verdict,
    'UNVERIFIED');
  const unknownSurfaces = f.baselineSurfaces();
  unknownSurfaces.apiTokens.items[0].status = 'UNVERIFIED';
  assert.equal(detectResurrection(f.baseline,
    f.snap('unknown', T1, unknownSurfaces), f.opts).verdict, 'UNVERIFIED');
  // A live item inside an incomplete snapshot is unconfirmed, not classified.
  const sneaky = f.baselineSurfaces();
  sneaky.apiTokens.items.push({ id: 'tok-x', type: 'api_token',
    status: 'ACTIVE' });
  const unconfirmed = detectResurrection(f.baseline,
    f.snap('sneaky', T1, sneaky, { completeness: { complete: false } }),
    f.opts);
  assert.equal(unconfirmed.verdict, 'UNVERIFIED');
  assert.equal(unconfirmed.unconfirmedLive[0].id, 'tok-x');
  assert.equal(unconfirmed.unconfirmedLive[0].confirmed, false);
});

test('fail-closed: unsigned, unregistered, tampered, wrong-subject, and out-of-order snapshots -> UNVERIFIED', () => {
  const f = fixture();
  const clean = f.snap('recheck', T1, f.baselineSurfaces());
  const unsigned = { ...clean, signature: null };
  assert.equal(detectResurrection(f.baseline, unsigned, f.opts).verdict,
    'UNVERIFIED');
  assert.equal(detectResurrection(f.baseline, clean,
    { trustedConnectors: [], subjectAccountId: SUBJECT }).verdict,
    'UNVERIFIED');
  const tampered = structuredClone(clean);
  tampered.surfaces.apiTokens.items.push({ id: 'tok-evil', type: 'api_token',
    status: 'ACTIVE', itemKey: 'apiTokens:tok-evil' });
  assert.equal(detectResurrection(f.baseline, tampered, f.opts).verdict,
    'UNVERIFIED');
  const wrongSubject = buildAccessSnapshot({ snapshotId: 'other',
    subjectAccountId: 'user:someone-else', takenAt: T1, source: SOURCE,
    connectorId: 'test-connector', privateKey: f.keys.privateKey,
    surfaces: f.baselineSurfaces() });
  assert.equal(detectResurrection(f.baseline, wrongSubject, f.opts).verdict,
    'UNVERIFIED');
  const outOfOrder = f.snap('old', T0, f.baselineSurfaces());
  assert.equal(detectResurrection(f.baseline, outOfOrder, f.opts).verdict,
    'UNVERIFIED');
  // Unsigned baseline can never ground a RESURRECTED verdict either.
  const surfaces = f.baselineSurfaces();
  surfaces.apiTokens.items.push({ id: 'tok-2', type: 'api_token',
    status: 'ACTIVE' });
  assert.equal(detectResurrection({ ...f.baseline, signature: null },
    f.snap('recheck2', T1, surfaces), f.opts).verdict, 'UNVERIFIED');
});

test('secrets: build strips secret values; a secret-bearing snapshot is rejected', () => {
  const f = fixture();
  const surfaces = f.baselineSurfaces();
  surfaces.apiTokens.items[0].token = 'super-secret-value';
  const snap = f.snap('with-secret', T1, surfaces);
  assert.ok(!JSON.stringify(snap).includes('super-secret-value'));
  const forged = structuredClone(f.snap('clean', T1, f.baselineSurfaces()));
  forged.surfaces.apiTokens.items[0].accessToken = 'leaked';
  assert.equal(verifyAccessSnapshot(forged, f.opts).ok, false);
});

test('tamper: editing a RESURRECTED receipt verdict/findings breaks the chain', () => {
  const f = fixture();
  const surfaces = f.baselineSurfaces();
  surfaces.apiTokens.items.push({ id: 'tok-2', type: 'api_token',
    status: 'ACTIVE', createdAt: T1 });
  const r = detectResurrection(f.baseline, f.snap('recheck', T1, surfaces),
    f.opts);
  assert.equal(verifyChain([r.receipt]).ok, true);
  assert.equal(verifyChain([{ ...r.receipt, verdict: 'VERIFIED-REVOKED' }]).ok,
    false);
  assert.equal(verifyChain([{ ...r.receipt, findings: [] }]).ok, false);
});

// --- End-to-end against the local test IdP ---------------------------------
async function idpSetup() {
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
  return { idp, baseUrl, userId: created.body.id,
    subjectAccountId: `local-test-subject-${created.body.id}`,
    artifacts: { accessToken: login.body.access_token,
      refreshToken: login.body.refresh_token,
      sessionCredential: login.body.session_credential,
      deviceCredential: login.body.device_credential,
      persistentCredential: login.body.persistent_credential,
      patCredential: pat.body.credential, username, password } };
}

test('local-test-idp e2e: VERIFIED-REVOKED baseline -> control clean -> silent PAT+session -> RESURRECTED, chain ok, no credential leak', async () => {
  const s = await idpSetup();
  try {
    const keys = generateConnectorKeyPair();
    const common = { baseUrl: s.baseUrl, adminToken: s.idp.adminKey,
      userId: s.userId, subjectAccountId: s.subjectAccountId };
    const proof = await runIdpRevocationProof({ ...common,
      privateKey: keys.privateKey, publicKey: keys.publicKey,
      artifacts: s.artifacts });
    assert.equal(proof.verdict, 'VERIFIED-REVOKED');
    assert.equal(proof.environment, 'local-test-idp');
    assert.ok(proof.baselineSnapshot, 't0 baseline snapshot issued');
    assert.equal(establishBaseline(proof.baselineSnapshot,
      { trustedConnectors: proof.trustedConnectors }).status,
      'VERIFIED-REVOKED');
    const check = prevHash => runIdpResurrectionCheck({ ...common,
      baselineSnapshot: proof.baselineSnapshot,
      trustedConnectors: proof.trustedConnectors,
      privateKey: keys.privateKey, prevHash });
    const control = await check(proof.receipts.at(-1).hash);
    assert.equal(control.verdict, 'VERIFIED-REVOKED');
    assert.deepEqual(control.findings, []);
    // Silent resurrection: reactivate + mint new PAT and session. The
    // detector is not told; inventory alone must expose both.
    const client = createIdpClient({ baseUrl: s.baseUrl,
      adminToken: s.idp.adminKey });
    await client.reactivate(s.userId);
    const newPat = await client.issueArtifact(s.userId,
      'personal_access_token', 'silent-pat');
    const newSession = await client.issueArtifact(s.userId,
      'active_session', 'silent-session');
    const r = await check(control.receipt.hash);
    assert.equal(r.verdict, 'RESURRECTED');
    assert.equal(r.transition, 'VERIFIED-REVOKED -> RESURRECTED');
    assert.deepEqual(r.findings.map(x => x.id).sort(),
      [newPat.id, newSession.id].sort());
    assert.ok(r.findings.every(x => x.kind === 'newly-appeared' &&
      x.surface === 'sessionsDevices' && x.firstSeenAt &&
      x.baselineSnapshotId === proof.baselineSnapshot.snapshotId));
    const receipts = [...proof.receipts, control.receipt, r.receipt];
    assert.deepEqual(receipts.map(x => x.verdict),
      ['OPEN', 'VERIFIED-REVOKED', 'VERIFIED-REVOKED', 'RESURRECTED']);
    assert.equal(verifyChain(receipts).ok, true);
    const serialized = JSON.stringify({ control, r, receipts,
      baseline: proof.baselineSnapshot });
    for (const secret of [s.artifacts.accessToken, s.artifacts.refreshToken,
      s.artifacts.patCredential, s.artifacts.password, s.idp.adminKey,
      newPat.credential, newSession.credential])
      assert.ok(!serialized.includes(secret), 'credential leaked');
  } finally { await s.idp.close(); }
});

test('local-test-idp: re-check with IdP unreachable -> UNVERIFIED fail-closed receipt', async () => {
  const s = await idpSetup();
  const keys = generateConnectorKeyPair();
  const common = { baseUrl: s.baseUrl, adminToken: s.idp.adminKey,
    userId: s.userId, subjectAccountId: s.subjectAccountId };
  const proof = await runIdpRevocationProof({ ...common,
    privateKey: keys.privateKey, publicKey: keys.publicKey,
    artifacts: s.artifacts });
  assert.equal(proof.verdict, 'VERIFIED-REVOKED');
  await s.idp.close();
  const r = await runIdpResurrectionCheck({ ...common,
    baselineSnapshot: proof.baselineSnapshot,
    trustedConnectors: proof.trustedConnectors,
    privateKey: keys.privateKey, prevHash: proof.receipts.at(-1).hash });
  assert.equal(r.verdict, 'UNVERIFIED');
  assert.match(r.detail, /fail-closed/);
  assert.equal(verifyChain([...proof.receipts, r.receipt]).ok, true);
});
