// Security regressions (21 Dec 2026): bypasses found by adversarial
// review of the shadow exclusion, signed manager attestation, receipt
// chain, and bundle checksum paths. Each test fails on the pre-fix code.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { correlateShadowIdentities } from '../src/core/detectors.js';
import { verifyManagerAttestation, managerAttestationEnvelope }
  from '../src/core/manager-attestation.js';
import { evaluateExit, chainReceipt, verifyChain } from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';
import { bundleCanonicalDigest } from '../src/core/admin-binding.js';

const T = '2026-12-21T05:00:00.000Z';
const leaver = { name: 'Rina Prameswari',
  email: 'rina.prameswari@example.com', accountId: '712020:leaver' };
const known = [{ accountId: '712020:admin', email: 'admin@example.com',
  role: 'revoker' }];

test('shadow: displayName borrowing admin local-part with exposed foreign email is NOT excluded', () => {
  // Pre-fix: knownMatch excluded any candidate whose displayName equalled
  // the known identity local-part, even when Atlassian exposed a
  // different email — a shadow account named "admin" with the leaver's
  // alias email vanished from correlation and SEALED stayed reachable.
  const s = correlateShadowIdentities(leaver,
    [{ accountId: '712020:shadow', displayName: 'admin',
       emailAddress: 'rina.p2@example.com', active: true }],
    { source: 'atlassian-api', checkedAt: T, searched: ['rina'],
      knownIdentities: known });
  assert.equal(s.evidence.knownIdentitiesExcluded.length, 0);
  assert.notEqual(s.status, 'verified');
});

test('shadow: punctuation-lookalike of known email is NOT the known identity', () => {
  // Pre-fix: email match was punctuation-insensitive (norm), so
  // ad.min@example.com claimed the admin@example.com role identity.
  const s = correlateShadowIdentities(leaver,
    [{ accountId: '712020:shadow2', displayName: 'Rina Prameswari',
       emailAddress: 'ad.min@example.com', active: true }],
    { source: 'atlassian-api', checkedAt: T, searched: ['rina'],
      knownIdentities: known });
  assert.equal(s.evidence.knownIdentitiesExcluded.length, 0);
  assert.equal(s.status, 'open'); // exact-name active candidate blocks
});

test('shadow: activated attestor recorded name excluded; name-borrowing lookalike still blocks', () => {
  // 21 Dec 2026 live regression: EXIT-SEALED-TEST re-check fell from
  // SEALED 21/21 to UNVERIFIED 20/21 after the attestor activated
  // their account — Atlassian replaced the invited displayName
  // (email local-part) with the real recorded name
  // "Attester LastDayProof", email still hidden, and the known-role
  // exclusion no longer matched. Exact recorded-name match with a
  // hidden candidate email excludes; everything else still blocks.
  const sealedLeaver = { name: 'mzul7734+sealed-lastdayproof',
    email: 'mzul7734+sealed-lastdayproof@gmail.com',
    accountId: '712020:leaver' };
  const attestorKnown = [{ email: 'mzul7734+attester-lastdayproof@gmail.com',
    displayName: 'Attester LastDayProof', role: 'attestor' }];
  const s = correlateShadowIdentities(sealedLeaver,
    [{ accountId: '712020:attester', displayName: 'Attester LastDayProof',
       active: true }],
    { source: 'atlassian-api', checkedAt: T, searched: ['lastdayproof'],
      knownIdentities: attestorKnown });
  assert.equal(s.status, 'verified');
  assert.equal(s.evidence.knownIdentitiesExcluded.length, 1);
  assert.equal(s.evidence.knownIdentitiesExcluded[0].role, 'attestor');
  assert.match(s.evidence.knownIdentitiesExcluded[0].basis, /recorded on exit record/);
  // Same display name but an exposed foreign email: not excluded.
  const borrow = correlateShadowIdentities(sealedLeaver,
    [{ accountId: '712020:shadow3', displayName: 'Attester LastDayProof',
       emailAddress: 'someone.else@example.com', active: true }],
    { source: 'atlassian-api', checkedAt: T, searched: ['lastdayproof'],
      knownIdentities: attestorKnown });
  assert.equal(borrow.evidence.knownIdentitiesExcluded.length, 0);
  assert.notEqual(borrow.status, 'verified');
  // Similar but not exact recorded name: still blocks.
  const similar = correlateShadowIdentities(sealedLeaver,
    [{ accountId: '712020:shadow4', displayName: 'Attester LastDayProof Jr',
       active: true }],
    { source: 'atlassian-api', checkedAt: T, searched: ['lastdayproof'],
      knownIdentities: attestorKnown });
  assert.equal(similar.evidence.knownIdentitiesExcluded.length, 0);
  assert.equal(similar.status, 'unavailable');
  // Recorded name + leaver's exact email: real duplicate, still blocks.
  const dup = correlateShadowIdentities(sealedLeaver,
    [{ accountId: '712020:shadow5', displayName: 'Attester LastDayProof',
       emailAddress: 'mzul7734+sealed-lastdayproof@gmail.com', active: true }],
    { source: 'atlassian-api', checkedAt: T, searched: ['lastdayproof'],
      knownIdentities: attestorKnown });
  assert.equal(dup.evidence.knownIdentitiesExcluded.length, 0);
  assert.equal(dup.status, 'open');
  // A name-only known entry (no accountId/email) never excludes.
  const nameOnly = correlateShadowIdentities(sealedLeaver,
    [{ accountId: '712020:attester', displayName: 'Attester LastDayProof',
       active: true }],
    { source: 'atlassian-api', checkedAt: T, searched: ['lastdayproof'],
      knownIdentities: [{ displayName: 'Attester LastDayProof', role: 'attestor' }] });
  assert.equal(nameOnly.evidence.knownIdentitiesExcluded.length, 0);
  assert.equal(nameOnly.status, 'unavailable');
});

const makeAttestation = (attestorEmail) => {
  const payload = { exitId: 'EXIT-SEALED-TEST',
    leaverAccountId: 'acct-leaver', leaverEmail: 'leaver@example.com',
    attestorEmail, attestorName: 'Manager', employmentStatus: 'ended',
    lastDay: '2026-12-20T00:00:00.000Z',
    attestedAt: '2026-12-21T04:59:00.000Z', label: 'test-manager' };
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { payload,
    publicKey: publicKey.export({ type: 'spki', format: 'der' })
      .toString('base64'),
    signature: { alg: 'ed25519', value: sign(null,
      Buffer.from(managerAttestationEnvelope(payload)), privateKey)
      .toString('base64') } };
};
const attCtx = { exitId: 'EXIT-SEALED-TEST', leaverAccountId: 'acct-leaver',
  leaverEmail: 'leaver@example.com', revokerId: 'acct-it',
  revokerEmail: 'it@example.com', adminAccountId: 'acct-admin',
  adminEmail: 'admin@example.com', now: Date.parse(T) };

test('manager attestation: revoker/admin signing own attestation rejected by email', () => {
  // Pre-fix: attestorId manager:<email> never equals an Atlassian
  // accountId, so the revoker (or submitting admin) could sign a
  // manager attestation under their own email and fill both roles.
  const byRevoker = verifyManagerAttestation(
    makeAttestation('it@example.com'), attCtx);
  assert.equal(byRevoker.ok, false);
  assert.match(byRevoker.error, /separation of duties/);
  const byAdmin = verifyManagerAttestation(
    makeAttestation('admin@example.com'), attCtx);
  assert.equal(byAdmin.ok, false);
  assert.match(byAdmin.error, /cannot attest as the manager/);
  assert.equal(verifyManagerAttestation(
    makeAttestation('manager@example.com'), attCtx).ok, true);
});

test('receipt chain: empty chain never verifies; truncation needs head check', () => {
  assert.equal(verifyChain([]).ok, false);
  assert.equal(verifyChain(null).ok, false);
  const c1 = chainReceipt(
    evaluateExit(demoRecord('alternate-path-open', T), T).receipt, null);
  const c2 = chainReceipt(
    evaluateExit(demoRecord('alternate-path-revoked', T), T).receipt,
    c1.hash);
  assert.equal(verifyChain([c1, c2]).ok, true);
  // A truncated prefix is internally consistent, so verifiers must ALSO
  // compare the last hash against the recorded head (verify:evidence
  // does); the prefix alone must never be presented as the full chain.
  assert.equal(verifyChain([c1]).ok, true);
  assert.notEqual(c1.hash, c2.hash);
  assert.equal(verifyChain([c2, c1]).ok, false); // reorder rejected
});

test('sealed bundle checksum: one-field tamper changes canonical digest', () => {
  const bundle = { externalEvidence: { sessionsDevices: {
      payload: { subjectAccountId: 'acct-leaver', items: [] },
      digest: 'a'.repeat(64) } },
    trustedConnectors: [{ connectorId: 'c1', publicKey: 'pk' }] };
  const recorded = bundleCanonicalDigest(bundle);
  const tampered = structuredClone(bundle);
  tampered.externalEvidence.sessionsDevices.payload.items =
    [{ type: 'active_session', status: 'REVOKED' }];
  assert.notEqual(bundleCanonicalDigest(tampered), recorded);
  const keySwap = structuredClone(bundle);
  keySwap.trustedConnectors[0].publicKey = 'attacker-key';
  assert.notEqual(bundleCanonicalDigest(keySwap), recorded);
});

test('e2e node:crypto shim: SHA-256 matches node:crypto vectors', async () => {
  const { createHash } = await import('node:crypto');
  const shim = await import('../e2e/mocks/node-crypto.js');
  for (const s of ['', 'abc', 'LastDayProof receipt … ünïcode',
      'x'.repeat(1000), JSON.stringify({ verdict: 'SEALED', n: 21 })])
    assert.equal(shim.createHash('sha256').update(s).digest('hex'),
      createHash('sha256').update(s).digest('hex'));
});
