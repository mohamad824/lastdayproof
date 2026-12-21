import test from 'node:test';
import assert from 'node:assert/strict';
import { validateSealedBundle, SEALED_SURFACES }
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
