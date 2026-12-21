import test from 'node:test';
import assert from 'node:assert/strict';
import { bindAdmin, attestationDigest } from '../src/core/admin-binding.js';
import { verifyManagerAttestation, managerAttestationEnvelope }
  from '../src/core/manager-attestation.js';
import { generateKeyPairSync, sign } from 'node:crypto';

const me = { accountId: 'acct-admin', active: true,
  emailAddress: 'Admin@Example.com', displayName: 'Admin' };
const att = { payload: { exitId: 'EXIT-SEALED-TEST' } };
const base = { principal: 'acct-admin', me, exitId: 'EXIT-SEALED-TEST',
  leaverAccountId: 'acct-leaver', attestation: att,
  now: '2026-12-21T05:00:00.000Z' };

test('admin binding: verified active named admin binds with digest', () => {
  const r = bindAdmin(base);
  assert.equal(r.ok, true);
  assert.equal(r.binding.adminEmail, 'admin@example.com');
  assert.equal(r.binding.attestationDigest, attestationDigest(att));
  assert.equal(r.binding.method, 'forge-principal+jira-myself'); });
test('admin binding: mismatch / inactive / unnamed / leaver refused', () => {
  assert.equal(bindAdmin({ ...base, me: { ...me, accountId: 'acct-x' } }).ok, false);
  assert.equal(bindAdmin({ ...base, me: { ...me, active: false } }).ok, false);
  assert.equal(bindAdmin({ ...base, me: { ...me, active: undefined } }).ok, false);
  assert.equal(bindAdmin({ ...base, me: { ...me, emailAddress: '' } }).ok, false);
  assert.equal(bindAdmin({ ...base, me: null }).ok, false);
  assert.equal(bindAdmin({ ...base, leaverAccountId: 'acct-admin' }).ok, false); });
test('digest changes when attestation payload changes', () => {
  assert.notEqual(attestationDigest(att),
    attestationDigest({ payload: { exitId: 'EXIT-OTHER' } })); });

const NOW = Date.parse('2026-12-21T05:00:00.000Z');
const make = (over = {}) => {
  const payload = { exitId: 'EXIT-SEALED-TEST', leaverAccountId: 'acct-leaver',
    leaverEmail: 'leaver@example.com', attestorEmail: 'manager@example.com',
    employmentStatus: 'ended', lastDay: '2026-12-20T00:00:00.000Z',
    attestedAt: '2026-12-21T04:59:00.000Z', ...over };
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { payload,
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    signature: { alg: 'ed25519', value: sign(null,
      Buffer.from(managerAttestationEnvelope(payload)), privateKey).toString('base64') } };
};
const ctx = { exitId: 'EXIT-SEALED-TEST', leaverAccountId: 'acct-leaver',
  leaverEmail: 'leaver@example.com', revokerId: 'acct-admin',
  adminAccountId: 'acct-admin', adminEmail: 'admin@example.com', now: NOW };
test('manager attestation bound to named admin: only that admin registers', () => {
  const a = make({ adminAccountId: 'acct-admin', adminEmail: 'admin@example.com' });
  assert.equal(verifyManagerAttestation(a, ctx).ok, true);
  assert.equal(verifyManagerAttestation(a,
    { ...ctx, adminAccountId: 'acct-other' }).ok, false);
  assert.equal(verifyManagerAttestation(a,
    { ...ctx, adminEmail: 'other@example.com' }).ok, false); });
test('unbound manager attestation still verifies (server binding applies)', () => {
  assert.equal(verifyManagerAttestation(make(), ctx).ok, true); });

test('bundle trust digest: key/evidence swap changes digest; canonical checksum is key-order invariant', async () => {
  const { bundleTrustDigest, bundleCanonicalDigest } =
    await import('../src/core/admin-binding.js');
  const bundle = { externalEvidence: { sessionsDevices: { digest: 'a'.repeat(64) } },
    managerAttestation: att };
  const trusted = [{ connectorId: 'c1', source: 'auth0-management-api',
    surfaces: ['sessionsDevices'], alg: 'ed25519', keyId: null, publicKey: 'KEY1' }];
  const d1 = bundleTrustDigest(bundle, trusted);
  assert.match(d1, /^[0-9a-f]{64}$/);
  assert.notEqual(d1, bundleTrustDigest(bundle,
    [{ ...trusted[0], publicKey: 'KEY2' }]));
  assert.notEqual(d1, bundleTrustDigest(
    { ...bundle, externalEvidence: { sessionsDevices: { digest: 'b'.repeat(64) } } },
    trusted));
  const bound = bindAdmin({ ...base, bundleDigest: d1 });
  assert.equal(bound.binding.bundleDigest, d1);
  assert.match(bound.binding.trustModel, /operator-registered-at-submit/);
  assert.equal(bundleCanonicalDigest({ a: 1, b: { c: 2, d: 3 } }),
    bundleCanonicalDigest({ b: { d: 3, c: 2 }, a: 1 }));
  assert.notEqual(bundleCanonicalDigest({ a: 1 }),
    bundleCanonicalDigest({ a: 2 }));
});
