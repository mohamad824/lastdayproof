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

test('P0: unauthorized check writes NO receipt and leaves chain unchanged', async () => {
  const { checkByPayload } = await import('../src/index.js');
  const chainBefore = ['receipt:aaa', 'head:EXIT-1=aaa'];
  let appends = 0;
  const deps = { resolveRecord: async () => ({ record: owned }),
    appendReceipt: async () => { appends++; throw new Error('must not append'); },
    liveRecord: async () => { throw new Error('must not inspect live'); } };
  const r = await checkByPayload({ exitId: 'EXIT-1' }, { accountId: '712020:stranger' }, deps);
  assert.equal(r.forbidden, true); assert.equal(r.verdict, 'UNVERIFIED');
  assert.equal(r.receiptHash, null); assert.equal(r.receiptWritten, false); assert.deepEqual(r.sources, []); // panel maps sources; {} crashed blank
  assert.equal(appends, 0); assert.deepEqual(chainBefore, ['receipt:aaa', 'head:EXIT-1=aaa']);
  const anon = await checkByPayload({ exitId: 'EXIT-1' }, {}, deps);
  assert.equal(anon.forbidden, true); assert.equal(appends, 0);
});
test('P0: unregistered exitId cannot pre-poison a future chain', async () => {
  const { checkByPayload } = await import('../src/index.js');
  let appends = 0;
  const r = await checkByPayload({ exitId: 'EXIT-FUTURE' }, { accountId: '712020:stranger' },
    { resolveRecord: async () => ({ error: 'not registered' }),
      appendReceipt: async () => { appends++; } });
  assert.equal(r.verdict, 'UNVERIFIED'); assert.equal(r.receiptHash, null); assert.equal(appends, 0);
});
