// Live revoked-access proof on the caller's own tenant, surface-level:
// create a throwaway test group, add ONLY the signed-in principal, read
// membership back two independent ways (principal's group list AND the
// group's member list; both must show access alive = OPEN), remove the
// principal, read back both ways again (both must show membership gone),
// delete the group, and read the principal's groups once more (group name
// absent). Real access granted and revoked through official Jira APIs; NOT
// a demo scenario and NOT an overall SEALED verdict for a person.
// Safety rails: group name generated server-side with a fixed prefix, the
// only account ever added/removed is the calling principal, no payload
// input is honoured, and cleanup (remove + delete) runs even on failure.
// Requires site administration + manage:jira-configuration; without them
// the Jira API returns 403 and the proof reports that honestly.
// Every completed run (verified or not) is issued as a hash-chained
// receipt on the dedicated EXIT-TEST-GROUP-PROOF chain (see
// buildTestGroupReceipt + the resolver in src/index.js), so the tenant
// receipt can be documented and re-verified with verifyChain. The receipt
// proves integrity/order of the recorded steps, not source truth, and it
// never claims Admin API / IdP evidence: no org-admin or IdP credential
// is used by this proof.
import { canonical, sha256, POLICY_VERSION } from './core/engine.js';

export const TEST_GROUP_PREFIX = 'lastdayproof-test-';
export const TEST_GROUP_CHAIN_ID = 'EXIT-TEST-GROUP-PROOF';

const groupNames = body => (Array.isArray(body) ? body : body?.values || [])
  .map(g => g?.name).filter(Boolean);
const memberIds = body => (Array.isArray(body) ? body : body?.values || [])
  .map(u => u?.accountId).filter(Boolean);

export async function runTestGroupProof({ requestJira, principal, now = () => new Date().toISOString() }) {
  if (!principal) return { ok: false, live: true, demo: false,
    error: 'Signed-in principal required for the live test-group proof.' };
  const stamp = now().replace(/[^0-9]/g, '').slice(0, 14);
  const name = `${TEST_GROUP_PREFIX}${stamp}`;
  const steps = [];
  const step = (action, status, detail) => steps.push({ action, status, detail, at: now() });
  const reads = { userGroupsBefore: null, groupMembersBefore: null,
    userGroupsAfter: null, groupMembersAfter: null, userGroupsAfterDelete: null };
  let groupId = null; let deleted = false; let failure = null;
  const call = async (action, path, options) => {
    const res = await requestJira(path, options);
    const status = res?.status ?? 200;
    let body = res?.body ?? res;
    if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = null; } }
    step(action, status, status < 400 ? 'ok' : `HTTP ${status}`);
    if (status >= 400)
      throw Object.assign(new Error(`${action} failed: HTTP ${status}` +
        (status === 403 ? ' (site administration + manage:jira-configuration required)' : '')), { status });
    return body;
  };
  const json = body => ({ method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(body) });
  const userGroups = action => call(action,
    `/rest/api/3/user/groups?accountId=${encodeURIComponent(principal)}`);
  const groupMembers = action => call(action,
    `/rest/api/3/group/member?groupId=${encodeURIComponent(groupId)}&maxResults=50`);
  try {
    const created = await call('create test group', '/rest/api/3/group', json({ name }));
    groupId = created?.groupId || null;
    if (!groupId) throw new Error('create test group: groupId missing in response');
    await call('add signed-in principal to test group',
      `/rest/api/3/group/user?groupId=${encodeURIComponent(groupId)}`,
      json({ accountId: principal }));
    reads.userGroupsBefore = groupNames(await userGroups(
      'read principal groups (access alive)')).includes(name);
    reads.groupMembersBefore = memberIds(await groupMembers(
      'read test-group members (access alive)')).includes(principal);
    await call('remove principal from test group (revoke)',
      `/rest/api/3/group/user?groupId=${encodeURIComponent(groupId)}&accountId=${encodeURIComponent(principal)}`,
      { method: 'DELETE', headers: { Accept: 'application/json' } });
    reads.userGroupsAfter = groupNames(await userGroups(
      'read principal groups (after revoke)')).includes(name);
    reads.groupMembersAfter = memberIds(await groupMembers(
      'read test-group members (after revoke)')).includes(principal);
    await call('delete test group',
      `/rest/api/3/group?groupId=${encodeURIComponent(groupId)}`,
      { method: 'DELETE', headers: { Accept: 'application/json' } });
    deleted = true;
    reads.userGroupsAfterDelete = groupNames(await userGroups(
      'read principal groups (after group delete)')).includes(name);
  } catch (e) {
    // Best-effort cleanup below; the failure itself is reported, not hidden.
    failure = e.message;
  } finally {
    if (groupId && !deleted) {
      try {
        await requestJira(
          `/rest/api/3/group/user?groupId=${encodeURIComponent(groupId)}&accountId=${encodeURIComponent(principal)}`,
          { method: 'DELETE', headers: { Accept: 'application/json' } });
      } catch { /* already removed */ }
      try {
        const res = await requestJira(
          `/rest/api/3/group?groupId=${encodeURIComponent(groupId)}`,
          { method: 'DELETE', headers: { Accept: 'application/json' } });
        deleted = (res?.status ?? 200) < 400;
        step('delete test group (cleanup)', res?.status ?? 200,
          deleted ? 'ok' : `HTTP ${res.status}`);
      } catch (e) { step('delete test group (cleanup)', null, e.message); }
    }
  }
  // Fail-closed: BOTH independent read-backs must agree before (member) and
  // after (not member), the group must be deleted, and the final read must
  // show the group name absent. Any disagreement or failure is UNVERIFIED.
  const verified = !failure && deleted &&
    reads.userGroupsBefore === true && reads.groupMembersBefore === true &&
    reads.userGroupsAfter === false && reads.groupMembersAfter === false &&
    reads.userGroupsAfterDelete === false;
  const label = v => v === null ? 'unread' : v ? 'open (member)' : 'verified (membership revoked)';
  return { ok: verified, live: true, demo: false, surface: 'groups',
    groupName: name, groupId, deleted, reads,
    before: reads.userGroupsBefore === null && reads.groupMembersBefore === null
      ? 'unread' : label(reads.userGroupsBefore === true && reads.groupMembersBefore === true),
    after: reads.userGroupsAfter === null && reads.groupMembersAfter === null
      ? 'unread' : label(reads.userGroupsAfter === true || reads.groupMembersAfter === true),
    verdict: verified ? 'VERIFIED-REVOKED (groups surface, test group only)'
      : 'UNVERIFIED (proof did not complete; see steps)',
    error: failure, steps,
    note: 'Live tenant proof: real group access granted to the signed-in principal, ' +
      'read back OPEN via principal groups and group members, revoked, read back ' +
      'verified both ways, group deleted, final read absent. Surface-level proof ' +
      'only; it does not seal any person\'s overall exit and uses no Admin API or ' +
      'IdP credential.' };
}

// Receipt issued for every proof run and appended (hash-chained) to the
// EXIT-TEST-GROUP-PROOF chain by the resolver. Verdict is deliberately
// VERIFIED-REVOKED / UNVERIFIED, never SEALED, so no exit-sealing logic
// can mistake a test-group proof for a person's sealed exit. The
// principal is recorded only as a SHA-256 hash (no accountId in the
// receipt), and steps carry action + HTTP status + timestamp so the
// documented receipt can be checked against the tenant run.
export function buildTestGroupReceipt(proof, principal, checkTime) {
  return {
    exitId: TEST_GROUP_CHAIN_ID,
    verdict: proof.ok ? 'VERIFIED-REVOKED' : 'UNVERIFIED',
    checkTime: checkTime || null,
    policyVersion: POLICY_VERSION,
    source: 'live-test-group-proof',
    demo: false,
    surface: 'groups',
    groupName: proof.groupName, groupId: proof.groupId || null,
    deleted: proof.deleted === true,
    before: proof.before, after: proof.after,
    reads: proof.reads || null,
    steps: proof.steps || [],
    error: proof.error || null,
    principalHash: principal ? sha256(String(principal)) : null,
    evidenceDigest: sha256(canonical({ reads: proof.reads || null,
      steps: proof.steps || [], groupName: proof.groupName })),
    statement: 'Live test-group revocation proof on the signed-in tenant: ' +
      'throwaway group created, only the calling principal added, membership ' +
      'read back OPEN via two official Jira APIs, principal removed, both ' +
      'read-backs verified, group deleted, final read absent. Surface-level ' +
      'groups proof only: not a person SEALED verdict, no Admin API or IdP ' +
      'evidence claimed. Hash chain proves receipt integrity/order, not ' +
      'source truth.',
  };
}
