import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runTestGroupProof, TEST_GROUP_PREFIX } from '../src/test-group-proof.js';

// Mock Jira shaped like the real group APIs; membership state is real
// state in the mock, so OPEN -> verified is read back, not assumed.
function mockJira({ failCreate = false } = {}) {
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
    if (path.startsWith('/rest/api/3/user/groups'))
      return { status: 200, body: member
        ? [{ name: 'site-admins' }, { name: calls.groupName }] : [{ name: 'site-admins' }] };
    if (path.startsWith('/rest/api/3/group?') && options.method === 'DELETE') {
      deleted = true; return { status: 200, body: {} };
    }
    return { status: 404, body: {} };
  };
  requestJira.calls = calls;
  requestJira.state = () => ({ member, deleted });
  return requestJira;
}
test('live test-group proof: member OPEN, removed verified, group deleted', async () => {
  const requestJira = mockJira();
  // The mock needs the generated name to echo membership; capture it from
  // the create call by wrapping.
  const inner = requestJira;
  const wrapped = async (path, options) => {
    if (path === '/rest/api/3/group' && options?.method === 'POST')
      inner.calls.groupName = JSON.parse(options.body).name;
    return inner(path, options);
  };
  const r = await runTestGroupProof({ requestJira: wrapped, principal: 'principal-1' });
  assert.equal(r.ok, true); assert.equal(r.live, true); assert.equal(r.demo, false);
  assert.ok(r.groupName.startsWith(TEST_GROUP_PREFIX));
  assert.match(r.before, /open/); assert.match(r.after, /verified/);
  assert.match(r.verdict, /VERIFIED-REVOKED/);
  assert.deepEqual(inner.state(), { member: false, deleted: true });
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
