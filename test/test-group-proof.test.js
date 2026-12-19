import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runTestGroupProof, buildTestGroupReceipt, TEST_GROUP_PREFIX,
  TEST_GROUP_CHAIN_ID } from '../src/test-group-proof.js';
import { chainReceipt, verifyChain, receiptHashValid } from '../src/core/engine.js';

// Mock Jira shaped like the real group APIs; membership state is real
// state in the mock, so OPEN -> verified is read back, not assumed.
function mockJira({ failCreate = false, memberListLies = false,
  failDelete = false } = {}) {
  const calls = []; let member = false; let deleted = false;
  const requestJira = async (path, options = {}) => {
    calls.push(`${options.method || 'GET'} ${path}`);
    if (path === '/rest/api/3/group' && options.method === 'POST')
      return failCreate ? { status: 403, body: {} }
        : { status: 201, body: { groupId: 'g-1', name: JSON.parse(options.body).name } };
    if (path.startsWith('/rest/api/3/group/user') && options.method === 'POST') {
      assert.equal(JSON.parse(options.body).accountId, 'principal-1');
      member = true; return { status: 201, body: {} };
    }
    if (path.startsWith('/rest/api/3/group/user') && options.method === 'DELETE') {
      member = false; return { status: 200, body: {} };
    }
    if (path.startsWith('/rest/api/3/group/member'))
      return { status: 200, body: { values: (member || memberListLies)
        ? [{ accountId: 'principal-1' }] : [], total: member ? 1 : 0 } };
    if (path.startsWith('/rest/api/3/user/groups'))
      return { status: 200, body: member && !deleted
        ? [{ name: 'site-admins' }, { name: calls.groupName }] : [{ name: 'site-admins' }] };
    if (path.startsWith('/rest/api/3/group?') && options.method === 'DELETE') {
      if (failDelete) return { status: 500, body: {} };
      deleted = true; return { status: 200, body: {} };
    }
    return { status: 404, body: {} };
  };
  requestJira.calls = calls;
  requestJira.state = () => ({ member, deleted });
  return requestJira;
}
function wrappedMock(opts) {
  const inner = mockJira(opts);
  const wrapped = async (path, options) => {
    if (path === '/rest/api/3/group' && options?.method === 'POST')
      inner.calls.groupName = JSON.parse(options.body).name;
    return inner(path, options);
  };
  wrapped.inner = inner;
  return wrapped;
}
test('live test-group proof: member OPEN both reads, removed verified both reads, group deleted, final read absent', async () => {
  const requestJira = wrappedMock();
  const r = await runTestGroupProof({ requestJira, principal: 'principal-1' });
  assert.equal(r.ok, true); assert.equal(r.live, true); assert.equal(r.demo, false);
  assert.ok(r.groupName.startsWith(TEST_GROUP_PREFIX));
  assert.match(r.before, /open/); assert.match(r.after, /verified/);
  assert.match(r.verdict, /VERIFIED-REVOKED/);
  assert.deepEqual(r.reads, { userGroupsBefore: true, groupMembersBefore: true,
    userGroupsAfter: false, groupMembersAfter: false, userGroupsAfterDelete: false });
  assert.equal(r.deleted, true);
  assert.deepEqual(requestJira.inner.state(), { member: false, deleted: true });
  assert.equal(r.steps.length, 9);
  assert.ok(r.steps.every(s => s.status < 400 && s.at));
});
test('403 on create is reported honestly, never verified', async () => {
  const r = await runTestGroupProof({ requestJira: mockJira({ failCreate: true }),
    principal: 'principal-1' });
  assert.equal(r.ok, false);
  assert.match(r.verdict, /UNVERIFIED/);
  assert.match(r.error, /HTTP 403/);
});
test('no principal: refused, no Jira call made', async () => {
  let called = false;
  const r = await runTestGroupProof({
    requestJira: async () => { called = true; }, principal: null });
  assert.equal(r.ok, false); assert.equal(called, false);
});
test('member-list read-back disagreeing after revoke is UNVERIFIED, never verified', async () => {
  const r = await runTestGroupProof({
    requestJira: wrappedMock({ memberListLies: true }), principal: 'principal-1' });
  assert.equal(r.ok, false);
  assert.match(r.verdict, /UNVERIFIED/);
  assert.equal(r.reads.groupMembersAfter, true);
  assert.equal(r.deleted, true); // cleanup still ran
});
test('group delete failure is UNVERIFIED even when membership revoked', async () => {
  const r = await runTestGroupProof({
    requestJira: wrappedMock({ failDelete: true }), principal: 'principal-1' });
  assert.equal(r.ok, false);
  assert.match(r.verdict, /UNVERIFIED/);
  assert.equal(r.deleted, false);
});
test('proof receipt: hash-chained, never SEALED, principal hashed, tamper breaks it', async () => {
  const proof = await runTestGroupProof({
    requestJira: wrappedMock(), principal: 'principal-1' });
  const receipt = buildTestGroupReceipt(proof, 'principal-1', '2026-12-19T12:00:00.000Z');
  assert.equal(receipt.exitId, TEST_GROUP_CHAIN_ID);
  assert.equal(receipt.verdict, 'VERIFIED-REVOKED');
  assert.notEqual(receipt.verdict, 'SEALED');
  assert.equal(receipt.demo, false);
  assert.ok(receipt.principalHash && !JSON.stringify(receipt).includes('principal-1'));
  assert.match(receipt.statement, /no Admin API or IdP/);
  const chained1 = chainReceipt(receipt, null);
  const chained2 = chainReceipt({ ...receipt, groupName: 'lastdayproof-test-2' }, chained1.hash);
  assert.equal(receiptHashValid(chained1), true);
  assert.deepEqual(verifyChain([chained1, chained2]).ok, true);
  const tampered = { ...chained1, verdict: 'SEALED' };
  assert.equal(receiptHashValid(tampered), false);
  assert.equal(verifyChain([tampered, chained2]).ok, false);
});
test('failed proof receipt is UNVERIFIED with the error recorded', async () => {
  const proof = await runTestGroupProof({
    requestJira: mockJira({ failCreate: true }), principal: 'principal-1' });
  const receipt = buildTestGroupReceipt(proof, 'principal-1', '2026-12-19T12:00:00.000Z');
  assert.equal(receipt.verdict, 'UNVERIFIED');
  assert.match(receipt.error, /HTTP 403/);
});
