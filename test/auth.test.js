import { test } from 'node:test';
import assert from 'node:assert/strict';
import { principalOf, isAuthorized, authorizeRecord, authorizeRegistration } from '../src/core/auth.js';

const owned = { id: 'EXIT-1', ownerAccountId: '712020:owner', authorizedAccountIds: ['712020:hr'] };

test('principal comes from trusted context, not payload', () => {
  assert.equal(principalOf({ accountId: '712020:a' }), '712020:a');
  assert.equal(principalOf({}), null);
  assert.equal(principalOf(null), null);
});
test('owner and authorized may inspect; stranger and anonymous may not', () => {
  assert.equal(isAuthorized(owned, '712020:owner'), true);
  assert.equal(isAuthorized(owned, '712020:hr'), true);
  assert.equal(isAuthorized(owned, '712020:stranger'), false);
  assert.equal(isAuthorized(owned, null), false);
  assert.equal(authorizeRecord(owned, '712020:stranger').ok, false);
  assert.match(authorizeRecord(owned, '712020:stranger').error, /Forbidden/);
});
test('demo/seed record without owner stays readable', () => {
  assert.equal(isAuthorized({ id: 'EXIT-DEMO-JUDGE' }, null), true);
});
test('registration requires principal and claims ownership', () => {
  assert.equal(authorizeRegistration(null, null, 'EXIT-2').ok, false);
  const r = authorizeRegistration(null, '712020:owner', 'EXIT-2');
  assert.equal(r.ok, true); assert.equal(r.ownerAccountId, '712020:owner');
});
test('cannot overwrite another principal record; owner can update', () => {
  assert.equal(authorizeRegistration(owned, '712020:stranger', 'EXIT-1').ok, false);
  assert.equal(authorizeRegistration(owned, null, 'EXIT-1').ok, false);
  const r = authorizeRegistration(owned, '712020:owner', 'EXIT-1');
  assert.equal(r.ok, true); assert.equal(r.ownerAccountId, '712020:owner');
});
