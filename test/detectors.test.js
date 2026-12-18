import { test } from 'node:test';
import assert from 'node:assert';
import { correlateShadowIdentities, sessionSurface, credentialSurface,
  delegatedSurface, stripSecrets, SESSION_TYPES, payloadDigest, evidenceEnvelope } from '../src/core/detectors.js';
import { generateKeyPairSync, sign, createHmac } from 'node:crypto';
const T = '2026-12-18T12:00:00.000Z';
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
const TRUSTED = [{ connectorId: 'idp-connector', source: 'idp', alg: 'ed25519', keyId: 'k1', publicKey: pubPem },
  { connectorId: 'vault-connector', source: 'secret-manager', alg: 'hmac-sha256', keyId: 'h1', secret: 'test-hmac-secret' },
  { connectorId: 'mail-connector', source: 'mail-admin', alg: 'ed25519', keyId: 'k1', publicKey: pubPem }];
const complete = items => ({ complete: true, method: 'full inventory export',
  inventoryScope: 'all accounts', itemCount: items.length, attestedAt: T, attestor: 'connector' });
// Build properly signed evidence: digest over original payload, signature
// over envelope binding connector+surface+source+checkedAt+digest+payload.
function signed(surface, source, connectorId, items, { completeness = true, subject = '712020:abc', alg = 'ed25519' } = {}) {
  const payload = { subjectAccountId: subject, items,
    ...(completeness ? { completeness: complete(items) } : {}) };
  const ev = { connectorId, source, checkedAt: T, payload, digest: payloadDigest(payload) };
  const envelope = evidenceEnvelope({ ...ev, surface });
  ev.signature = alg === 'ed25519'
    ? { alg, keyId: 'k1', value: sign(null, Buffer.from(envelope), privateKey).toString('base64') }
    : { alg, keyId: 'h1', value: createHmac('sha256', 'test-hmac-secret').update(envelope).digest('hex') };
  return ev;
}
const opts = { trustedConnectors: TRUSTED, subjectAccountId: '712020:abc' };
const emp = { name: 'Rina Prameswari', email: 'rina.prameswari@example.com', accountId: '712020:abc' };
const corr = cands => correlateShadowIdentities(emp, cands, { source: 'atlassian-api', checkedAt: T, searched: ['rina'] });

test('shadow: exact email diff account = high confidence candidate, not same-person conclusion', () => {
  const s = corr([{ accountId: '712020:x', displayName: 'R P', emailAddress: 'rina.prameswari@example.com', active: true }]);
  assert.equal(s.status, 'open');
  const i = s.evidence.identities[0];
  assert.equal(i.confidence, 'high');
  assert.match(i.conclusion, /does not prove same person/);
  assert.ok(i.relationshipEvidence.length && i.source && i.verificationStatus);
});
test('shadow: exact name only = medium; partial token = low -> unavailable review', () => {
  const med = corr([{ accountId: '712020:x', displayName: 'Rina Prameswari', emailAddress: 'other@elsewhere.test', active: true }]);
  assert.equal(med.evidence.identities[0].confidence, 'medium');
  assert.equal(med.status, 'open');
  const low = corr([{ accountId: '712020:y', displayName: 'Rina Other', emailAddress: 'rina@elsewhere.test', active: true }]);
  assert.equal(low.evidence.identities[0].confidence, 'low');
  assert.equal(low.status, 'unavailable'); // similarity alone never concludes
});
test('shadow: inactive candidate and self excluded -> verified', () => {
  const s = corr([{ accountId: '712020:abc', displayName: 'Rina Prameswari', active: true },
    { accountId: '712020:z', displayName: 'Rina Prameswari', emailAddress: 'rina.p2@example.com', active: false }]);
  assert.equal(s.status, 'verified');
  assert.equal(s.evidence.identities[0].verificationStatus, 'inactive-candidate');
});
test('session: ACTIVE item open; all REVOKED verified; missing type UNVERIFIED', () => {
  const mk = items => sessionSurface(signed('sessionsDevices', 'idp', 'idp-connector', items), T, opts);
  const all = SESSION_TYPES.map(type => ({ type, status: 'REVOKED', revokedAt: T }));
  assert.equal(mk(all).status, 'verified');
  assert.equal(mk([...all.slice(1), { type: 'active_session', status: 'ACTIVE' }]).status, 'open');
  assert.equal(mk(all.slice(1)).status, 'unavailable');
  assert.equal(sessionSurface(null, T).status, 'unavailable');
  assert.match(sessionSurface(null, T).detail, /account disabled alone never proves/);
});
test('credential: metadata only, uncertain attribution unavailable, HMAC signed verified', () => {
  const item = { id: 'k1', name: 'deploy-key', type: 'ssh_key', owner: 'rina', status: 'active',
    permission: 'read', location: 'vault/prod', attribution: 'reliable' };
  const mk = items => credentialSurface(
    signed('credentialExposure', 'secret-manager', 'vault-connector', items, { alg: 'hmac-sha256' }), T, opts);
  const s = mk([item]);
  assert.equal(s.status, 'open');
  assert.match(s.detail, /owner=rina/);
  assert.equal(s.evidence.audit.signatureVerified, true);
  assert.equal(mk([{ ...item, attribution: 'uncertain' }]).status, 'unavailable');
  assert.equal(mk([{ ...item, status: 'rotated', rotationProof: 'rotation-42' }]).status, 'verified');
  // Secret value inside payload: rejected outright, never stored.
  const withSecret = signed('credentialExposure', 'secret-manager', 'vault-connector',
    [{ ...item, secretValue: 'TOPSECRET' }], { alg: 'hmac-sha256' });
  const rej = credentialSurface(withSecret, T, opts);
  assert.equal(rej.status, 'unavailable');
  assert.ok(!JSON.stringify(rej).includes('TOPSECRET'));
});
test('delegated: grantor/grantee/asset/permission/expiry, direct vs indirect', () => {
  const item = { type: 'shared_mailbox', grantor: 'finance@example.com', grantee: 'rina.prameswari@example.com',
    asset: 'mailbox:finance', permission: 'send-as', expiresAt: null, accessPath: 'indirect', status: 'active' };
  const mk = items => delegatedSurface(signed('delegatedAccess', 'mail-admin', 'mail-connector', items), T, opts);
  const s = mk([item]);
  assert.equal(s.status, 'open');
  assert.match(s.detail, /\[indirect\] grantor=finance@example\.com/);
  assert.equal(s.evidence.indirect, 1);
  assert.equal(mk([{ ...item, status: 'revoked', revocationProof: 'ticket-7' }]).status, 'verified');
});
test('stripSecrets removes secret-ish fields recursively', () => {
  assert.deepEqual(stripSecrets({ a: 1, password: 'x', nested: { apiKeyValue: 'y', owner: 'r' } }),
    { a: 1, nested: { owner: 'r' } });
});
test('stripSecrets removes apiKey/token/accessToken/key fields', () => {
  assert.deepEqual(stripSecrets({ apiKey: 'y', token: 'z', accessToken: 'a', refreshToken: 'r', key: 'k', name: 'n', owner: 'o' }),
    { name: 'n', owner: 'o' }); });

// --- A: external evidence validation (adversarial) ---
test('A: digest-only evidence (old format) is UNVERIFIED, never verified', () => {
  const old = { source: 'idp', checkedAt: T, digest: 'a'.repeat(64),
    items: SESSION_TYPES.map(type => ({ type, status: 'REVOKED' })) };
  const s = sessionSurface(old, T, opts);
  assert.equal(s.status, 'unavailable');
  assert.match(s.detail, /digest-only evidence rejected/);
});
test('A: tampered payload, forged signature, untrusted connector, wrong subject/surface rejected', () => {
  const items = SESSION_TYPES.map(type => ({ type, status: 'REVOKED' }));
  const good = signed('sessionsDevices', 'idp', 'idp-connector', items);
  assert.equal(sessionSurface(good, T, opts).status, 'verified');
  const tampered = structuredClone(good);
  tampered.payload.items[0].status = 'ACTIVE'; // digest no longer matches payload
  assert.equal(sessionSurface(tampered, T, opts).status, 'unavailable');
  const forged = structuredClone(good);
  forged.signature.value = Buffer.alloc(64, 7).toString('base64');
  const f = sessionSurface(forged, T, opts);
  assert.equal(f.status, 'unavailable'); assert.match(f.detail, /signature verification failed/);
  const untrusted = signed('sessionsDevices', 'idp', 'evil-connector', items);
  assert.match(sessionSurface(untrusted, T, opts).detail, /not a registered trusted connector/);
  const replayed = signed('sessionsDevices', 'idp', 'idp-connector', items, { subject: '712020:other' });
  assert.match(sessionSurface(replayed, T, opts).detail, /subject does not match/);
  // Evidence signed for credentialExposure replayed as sessionsDevices:
  const wrongSurface = signed('credentialExposure', 'idp', 'idp-connector', items);
  assert.equal(sessionSurface(wrongSurface, T, opts).status, 'unavailable');
  // No trusted registry configured at all: fail closed.
  assert.equal(sessionSurface(good, T, {}).status, 'unavailable');
});
// --- B: empty/partial inventory completeness ---
test('B: empty credential/delegated inventory without completeness is UNVERIFIED', () => {
  const cred = credentialSurface(signed('credentialExposure', 'secret-manager', 'vault-connector', [],
    { alg: 'hmac-sha256', completeness: false }), T, opts);
  assert.equal(cred.status, 'unavailable');
  assert.match(cred.detail, /completeness not proven/);
  const del = delegatedSurface(signed('delegatedAccess', 'mail-admin', 'mail-connector', [],
    { completeness: false }), T, opts);
  assert.equal(del.status, 'unavailable');
  // With signed completeness attestation, empty inventory can verify.
  assert.equal(credentialSurface(signed('credentialExposure', 'secret-manager', 'vault-connector', [],
    { alg: 'hmac-sha256' }), T, opts).status, 'verified');
  assert.equal(delegatedSurface(signed('delegatedAccess', 'mail-admin', 'mail-connector', []), T, opts).status, 'verified');
  // Completeness itemCount lying about items: rejected as unproven.
  const lying = signed('credentialExposure', 'secret-manager', 'vault-connector', [], { alg: 'hmac-sha256' });
  lying.payload.completeness.itemCount = 5;
  lying.digest = payloadDigest(lying.payload);
  const env = evidenceEnvelope({ ...lying, surface: 'credentialExposure' });
  lying.signature.value = createHmac('sha256', 'test-hmac-secret').update(env).digest('hex');
  assert.equal(credentialSurface(lying, T, opts).status, 'unavailable');
});
