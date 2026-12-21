import test from 'node:test';
import assert from 'node:assert/strict';
import { validateSealedBundle, SEALED_SURFACES, validateSeparation, normalizeExitId }
  from '../src/core/sealed-bundle.js';
const bundle = subject => ({ trustedConnectors: [{ connectorId: 'c' }],
  externalEvidence: Object.fromEntries(SEALED_SURFACES.map(s =>
    [s, { connectorId: 'c', signature: { value: 'x' },
      payload: { subjectAccountId: subject, items: [] } }])) });
test('accountId-bound bundle accepted', () =>
  assert.equal(validateSealedBundle(bundle('acct-9'), 'acct-9').ok, true));
test('placeholder-bound bundle rejected', () => {
  const r = validateSealedBundle(bundle('lastdayproof-test-leaver'), 'acct-9');
  assert.equal(r.ok, false); assert.match(r.error, /not acct-9/); });
test('placeholder accountId rejected', () =>
  assert.equal(validateSealedBundle(bundle('x'),
    'lastdayproof-test-leaver').ok, false));
test('missing surface rejected', () => {
  const b = bundle('acct-9'); delete b.externalEvidence.automation;
  assert.match(validateSealedBundle(b, 'acct-9').error, /automation/); });

test('separation: distinct attestor/revoker, neither leaver, accepted', () =>
  assert.equal(validateSeparation({ attestorId: 'mgr', revokerId: 'it', leaverId: 'gone' }).ok, true));
test('separation: same person both roles rejected (old submit bug)', () => {
  const r = validateSeparation({ attestorId: 'principal', revokerId: 'principal', leaverId: 'gone' });
  assert.equal(r.ok, false); assert.match(r.error, /separation of duties/); });
test('separation: self-attestation and self-revocation rejected', () => {
  assert.equal(validateSeparation({ attestorId: 'gone', revokerId: 'it', leaverId: 'gone' }).ok, false);
  assert.equal(validateSeparation({ attestorId: 'mgr', revokerId: 'gone', leaverId: 'gone' }).ok, false);
  assert.equal(validateSeparation({ revokerId: 'it', leaverId: 'gone' }).ok, false); });
test('exitId normalized and validated', () => {
  assert.equal(normalizeExitId(' exit-sealed-test '), 'EXIT-SEALED-TEST');
  assert.equal(normalizeExitId('KAN-4'), null);
  assert.equal(normalizeExitId(''), null); });
