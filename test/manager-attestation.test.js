import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { verifyManagerAttestation, managerAttestationEnvelope }
  from '../src/core/manager-attestation.js';
const NOW = Date.parse('2026-12-21T05:00:00.000Z');
const make = (over = {}) => {
  const payload = { exitId: 'EXIT-SEALED-TEST', leaverAccountId: 'acct-leaver',
    leaverEmail: 'leaver@example.com', attestorEmail: 'manager@example.com',
    attestorName: 'Manager', employmentStatus: 'ended',
    lastDay: '2026-12-20T00:00:00.000Z', attestedAt: '2026-12-21T04:59:00.000Z',
    label: 'test-manager', ...over };
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { payload,
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    signature: { alg: 'ed25519', value: sign(null,
      Buffer.from(managerAttestationEnvelope(payload)), privateKey).toString('base64') } };
};
const ctx = { exitId: 'EXIT-SEALED-TEST', leaverAccountId: 'acct-leaver',
  leaverEmail: 'leaver@example.com', revokerId: 'acct-it', now: NOW };
test('signed manager attestation verifies without any Atlassian account', () => {
  const r = verifyManagerAttestation(make(), ctx);
  assert.equal(r.ok, true); assert.equal(r.attestorId, 'manager:manager@example.com'); });
test('tampered payload fails signature', () => {
  const a = make(); a.payload.attestorEmail = 'other@example.com';
  assert.equal(verifyManagerAttestation(a, ctx).ok, false); });
test('wrong exit / leaver binding rejected', () => {
  assert.equal(verifyManagerAttestation(make({ exitId: 'EXIT-OTHER' }), ctx).ok, false);
  assert.equal(verifyManagerAttestation(make({ leaverAccountId: 'acct-x' }), ctx).ok, false); });
test('self-attestation and stale attestation rejected', () => {
  assert.equal(verifyManagerAttestation(make({ attestorEmail: 'leaver@example.com' }), ctx).ok, false);
  assert.equal(verifyManagerAttestation(make({ attestedAt: '2026-12-01T00:00:00.000Z' }), ctx).ok, false); });
test('attestor == revoker identity rejected', () => {
  const r = verifyManagerAttestation(make(), { ...ctx, revokerId: 'manager:manager@example.com' });
  assert.equal(r.ok, false); assert.match(r.error, /separation of duties/); });
test('attestation bound to a different leaver email rejected', () => {
  const r = verifyManagerAttestation(
    make({ leaverEmail: 'someone-else@example.com' }), ctx);
  assert.equal(r.ok, false);
  assert.match(r.error, /different leaver email/); });
