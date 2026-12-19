// Live revoked-access proof on the caller's own tenant, surface-level:
// create a throwaway test group, add ONLY the signed-in principal, read
// membership back (groups surface OPEN for that group), remove the
// principal, read back again (verified: membership gone), delete the group.
// This is real access granted and revoked through official Jira APIs; it is
// NOT a demo scenario and NOT an overall SEALED verdict for a person.
// Safety rails: the group name is generated server-side with a fixed prefix,
// the only account ever added/removed is the calling principal, no payload
// input is honoured, and cleanup (remove + delete) runs even on failure.
// Requires site administration + manage:jira-configuration; without them
// the Jira API returns 403 and the proof reports that honestly.
export const TEST_GROUP_PREFIX = 'lastdayproof-test-';
const groupNames = body => (Array.isArray(body) ? body : body?.values || [])
  .map(g => g?.name).filter(Boolean);
export async function runTestGroupProof({ requestJira, principal, now = () => new Date().toISOString() }) {
  if (!principal) return { ok: false, live: true, demo: false,
    error: 'Signed-in principal required for the live test-group proof.' };
  const stamp = now().replace(/[^0-9]/g, '').slice(0, 14);
  const name = `${TEST_GROUP_PREFIX}${stamp}`;
  const steps = [];
  const step = (action, status, detail) => steps.push({ action, status, detail, at: now() });
  let groupId = null; let memberBefore = null; let memberAfter = null;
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
  try {
    const created = await call('create test group', '/rest/api/3/group', json({ name }));
    groupId = created?.groupId || null;
    if (!groupId) throw new Error('create test group: groupId missing in response');
    await call('add signed-in principal to test group',
      `/rest/api/3/group/user?groupId=${encodeURIComponent(groupId)}`,
      json({ accountId: principal }));
    const before = await call('read principal groups (access alive)',
      `/rest/api/3/user/groups?accountId=${encodeURIComponent(principal)}`);
    memberBefore = groupNames(before).includes(name);
    await call('remove principal from test group (revoke)',
      `/rest/api/3/group/user?groupId=${encodeURIComponent(groupId)}&accountId=${encodeURIComponent(principal)}`,
      { method: 'DELETE', headers: { Accept: 'application/json' } });
    const after = await call('read principal groups (after revoke)',
      `/rest/api/3/user/groups?accountId=${encodeURIComponent(principal)}`);
    memberAfter = groupNames(after).includes(name);
  } catch (e) {
    // Best-effort cleanup below; the failure itself is reported, not hidden.
    var failure = e.message;
  } finally {
    if (groupId) {
      try {
        await requestJira(
          `/rest/api/3/group/user?groupId=${encodeURIComponent(groupId)}&accountId=${encodeURIComponent(principal)}`,
          { method: 'DELETE', headers: { Accept: 'application/json' } });
      } catch { /* already removed */ }
      try {
        const res = await requestJira(
          `/rest/api/3/group?groupId=${encodeURIComponent(groupId)}`,
          { method: 'DELETE', headers: { Accept: 'application/json' } });
        step('delete test group (cleanup)', res?.status ?? 200,
          (res?.status ?? 200) < 400 ? 'ok' : `HTTP ${res.status}`);
      } catch (e) { step('delete test group (cleanup)', null, e.message); }
    }
  }
  const verified = memberBefore === true && memberAfter === false && !failure;
  return { ok: verified, live: true, demo: false, surface: 'groups',
    groupName: name, groupId,
    before: memberBefore === null ? 'unread' : memberBefore ? 'open (member)' : 'not member',
    after: memberAfter === null ? 'unread' : memberAfter ? 'open (still member)' : 'verified (membership revoked)',
    verdict: verified ? 'VERIFIED-REVOKED (groups surface, test group only)'
      : 'UNVERIFIED (proof did not complete; see steps)',
    error: failure || null, steps,
    note: 'Live tenant proof: real group access granted to the signed-in principal, ' +
      'read back OPEN, revoked, read back verified, group deleted. Surface-level ' +
      'proof only; it does not seal any person\'s overall exit.' };
}
