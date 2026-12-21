import { test } from 'node:test';
import assert from 'node:assert';
import { inspectAccess, jiraSearchAll } from '../src/access-connector.js';
import { evaluateExit } from '../src/core/engine.js';
import { baseRecord, demoRecord } from '../src/core/seed.js';
import { GRAPH_QUERY } from '../src/teamwork-graph.js';

test('graph operation name follows [company]_[operation] shape', () => {
  const m = GRAPH_QUERY.match(/query\s+([A-Za-z0-9]+)_([A-Za-z0-9]+)\s*\(/);
  assert.ok(m, 'operation name must contain underscore separator');
  assert.ok(m[1].length >= 3, 'company part >= 3 chars');
  assert.ok(m[2].length >= 4, 'operation part >= 4 chars');
});
const T = '2026-12-18T12:00:00.000Z';
// Fixtures shaped like real Atlassian REST responses.
const jiraOk = async path => {
  if (path.includes('/user?')) return { status: 200, body: { accountId: '712020:abc', active: false, applicationRoles: { items: [] } } };
  if (path.includes('/users/search')) return { status: 200, body: [{ accountId: '712020:abc', displayName: 'Leaver', active: false, accountType: 'atlassian' }] };
  if (path.includes('/user/search')) return { status: 200, body: [{ accountId: '712020:abc', displayName: 'Leaver', active: false }] };
  if (path.includes('/user/groups')) return { status: 200, body: [] };
  if (path.includes('/search')) return { status: 200, body: { issues: [], total: 0, startAt: 0, maxResults: 50 } };
  return { status: 404, body: {} };
};
const confOk = async path => path.includes('/rest/api/search')
  ? { status: 200, body: { results: [], size: 0 } }
  : { status: 200, body: { accountId: '712020:abc', displayName: 'Leaver' } };
const graphEmpty = async () => ({ data: { echo: 'lastdayproof',
  atlassianUserInTeams: { edges: [] }, atlassianUserGoalsAndProjects: { edges: [] } } });

test('real-shaped APIs: readable empty graph is verified, tokens/automation unavailable fail-closed', async () => {
  const { surfaces, unavailable } = await inspectAccess({ requestJira: jiraOk,
    requestConfluence: confOk, requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T });
  assert.equal(surfaces.jira.status, 'verified');
  assert.equal(surfaces.teams.status, 'verified'); // empty but readable != unreadable
  assert.equal(surfaces.apiTokens.status, 'unavailable');
  assert.ok(unavailable.includes('automation'));
  for (const s of Object.values(surfaces)) assert.equal(s.checkedAt, T);
  const rec = { ...baseRecord(), surfaces, unavailable, evidenceAt: T };
  assert.equal(evaluateExit(rec, T, unavailable).verdict, 'UNVERIFIED');
});
test('403 permission failure -> unavailable, never verified', async () => {
  const denied = async () => ({ status: 403, body: { errorMessages: ['Forbidden'] } });
  const { surfaces } = await inspectAccess({ requestJira: denied, requestConfluence: denied,
    requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T });
  assert.equal(surfaces.jira.status, 'unavailable');
  assert.match(surfaces.jira.detail, /permission denied HTTP 403/);
  assert.equal(surfaces.assignedIssues.status, 'unavailable');
});
test('pagination: classic startAt/total walks all pages', async () => {
  const page = async path => {
    const startAt = Number(path.match(/startAt=(\d+)/)[1]);
    const issues = Array.from({ length: startAt === 0 ? 50 : 3 }, (_, i) => ({ key: `KAN-${startAt + i}` }));
    return { status: 200, body: { issues, total: 53, startAt, maxResults: 50 } };
  };
  const { issues, pages } = await jiraSearchAll(page, 'assignee = "x"', T);
  assert.equal(issues.length, 53); assert.equal(pages, 2);
});
test('pagination: nextPageToken shape', async () => {
  let n = 0;
  const page = async () => (++n === 1
    ? { status: 200, body: { issues: [{ key: 'KAN-1' }], nextPageToken: 'tok2' } }
    : { status: 200, body: { issues: [{ key: 'KAN-2' }] } });
  const { issues } = await jiraSearchAll(page, 'watcher = "x"', T);
  assert.equal(issues.length, 2);
});
test('incomplete data -> unavailable fail-closed', async () => {
  const incomplete = async path => path.includes('/user?')
    ? { status: 200, body: { accountId: '712020:abc' } } // active missing
    : jiraOk(path);
  const { surfaces } = await inspectAccess({ requestJira: incomplete, requestConfluence: confOk,
    requestGraph: async () => ({ data: {} }), accountId: '712020:abc', checkedAt: T });
  assert.equal(surfaces.jira.status, 'unavailable');
  assert.equal(surfaces.teams.status, 'unavailable'); // missing edges != empty
});
test('graph team linkage decides verdict OPEN', async () => {
  const graphTeam = async () => ({ data: { echo: 'lastdayproof',
    atlassianUserInTeams: { edges: [{ node: { __typename: 'AtlassianTeam', id: 't1', displayName: 'Finance Operations' } }] },
    atlassianUserGoalsAndProjects: { edges: [{ node: { __typename: 'AtlassianGoal', id: 'g1', name: 'Safe payments', key: 'G-1' } }] } } });
  const { surfaces, unavailable } = await inspectAccess({ requestJira: jiraOk,
    requestConfluence: confOk, requestGraph: graphTeam, accountId: '712020:abc', checkedAt: T });
  assert.equal(surfaces.teams.status, 'open');
  const rec = { ...baseRecord(), surfaces, unavailable, evidenceAt: T };
  assert.equal(evaluateExit(rec, T, unavailable).verdict, 'OPEN');
});
test('RESURRECTED and proof-expired UNVERIFIED verdicts in engine', () => {
  assert.equal(evaluateExit(demoRecord('resurrected',T), T).verdict, 'RESURRECTED');
  assert.equal(evaluateExit(demoRecord('proof-expired',T), T).verdict, 'UNVERIFIED');
});
test('receipt carries per-source status evidence checkedAt', () => {
  const r = evaluateExit(demoRecord('all-revoked',T), T);
  assert.equal(r.receipt.sources.length, 14);
  assert.ok(r.receipt.sources.every(s => s.status && s.checkedAt));
});

const LIVE_SCOPE = { included: ['jira','confluence','groups','assignedIssues','watchers','sharedPages','teams','goals','shadowIdentities'],
  excluded: [{ surface: 'apiTokens', reason: 'no official Forge API for another user tokens; excluded, not checked' },
             { surface: 'automation', reason: 'no official Forge API for automation ownership; excluded, not checked' },
             { surface: 'sessionsDevices', reason: 'no official Forge API for sessions/devices; excluded, not checked' },
             { surface: 'credentialExposure', reason: 'no authorized secret-manager connector; excluded, not checked' },
             { surface: 'delegatedAccess', reason: 'no official Forge API for delegation; excluded, not checked' }] };
test('C baseline: excluding critical surfaces caps at UNVERIFIED, never SEALED', async () => {
  const { surfaces, unavailable } = await inspectAccess({ requestJira: jiraOk,
    requestConfluence: confOk, requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T, scope: LIVE_SCOPE, employee: { name: 'Leaver' } });
  assert.equal(surfaces.apiTokens.status, 'excluded');
  assert.equal(surfaces.apiTokens.checkedAt, null);
  assert.deepEqual(unavailable, []);
  const rec = { ...baseRecord(), surfaces, unavailable, evidenceAt: T, scope: LIVE_SCOPE };
  const r = evaluateExit(rec, T, unavailable);
  assert.equal(r.verdict, 'UNVERIFIED'); // critical baseline cannot be scoped out
  assert.ok(r.failedRules.includes('critical_scope_baseline'));
  assert.deepEqual(r.receipt.scope.excluded.map(e => e.surface), ['apiTokens','automation','sessionsDevices','credentialExposure','delegatedAccess']);
  assert.ok(r.receipt.sources.find(s => s.surface === 'apiTokens').status === 'excluded');
  assert.ok(!r.failedRules.includes('api_tokens_revoked'));
});
test('scope including token/automation -> UNVERIFIED, never SEALED', async () => {
  const { surfaces, unavailable } = await inspectAccess({ requestJira: jiraOk,
    requestConfluence: confOk, requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T });
  const rec = { ...baseRecord(), surfaces, unavailable, evidenceAt: T };
  assert.equal(evaluateExit(rec, T, unavailable).verdict, 'UNVERIFIED');
});
test('unresolved exit record: response/receipt/hash verdict identical UNVERIFIED', () => {
  const rec = { id: 'EXIT-UNKNOWN', source: 'unavailable', employee: null,
    employmentStatus: 'unknown', surfaces: {} };
  const r = evaluateExit(rec, T, []);
  assert.equal(r.verdict, 'UNVERIFIED');
  assert.equal(r.receipt.verdict, 'UNVERIFIED');
  assert.ok(r.receipt.hash);
});
test('pagination cap with more pages -> incomplete, source unavailable not verified', async () => {
  const endless = async path => {
    const startAt = Number(path.match(/startAt=(\d+)/)[1]);
    return { status: 200, body: { issues: Array.from({length:50},(_,i)=>({key:`KAN-${startAt+i}`})),
      total: 5000, startAt, maxResults: 50 } };
  };
  await assert.rejects(() => jiraSearchAll(endless, 'assignee = "x"', T), /incomplete pagination/);
  const jiraEndless = async path => path.includes('/search') ? endless(path) : jiraOk(path);
  const { surfaces } = await inspectAccess({ requestJira: jiraEndless,
    requestConfluence: confOk, requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T });
  assert.equal(surfaces.assignedIssues.status, 'unavailable');
  assert.match(surfaces.assignedIssues.detail, /incomplete pagination/);
});

test('graph Response object parsed via .json(), displayName teams', async () => {
  const graphResp = async () => ({ json: async () => ({ data: { echo: 'lastdayproof',
    atlassianUserInTeams: { edges: [{ node: { __typename: 'AtlassianTeam', id: 't1', displayName: 'Finance Operations' } }] },
    atlassianUserGoalsAndProjects: { edges: [] } } }) });
  const { surfaces } = await inspectAccess({ requestJira: jiraOk,
    requestConfluence: confOk, requestGraph: graphResp, accountId: '712020:abc', checkedAt: T });
  assert.equal(surfaces.teams.status, 'open');
  assert.match(surfaces.teams.detail, /Finance Operations/);
  assert.equal(surfaces.goals.status, 'verified');
});
test('assigned issues keys present in detail and evidence', async () => {
  const jiraAssigned = async path => path.includes('/search')
    ? { status: 200, body: { issues: [{ key: 'KAN-4' }, { key: 'KAN-9' }], total: 2, startAt: 0 } }
    : jiraOk(path);
  const { surfaces } = await inspectAccess({ requestJira: jiraAssigned,
    requestConfluence: confOk, requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T });
  assert.match(surfaces.assignedIssues.detail, /KAN-4, KAN-9/);
  assert.deepEqual(surfaces.assignedIssues.evidence.keys, ['KAN-4', 'KAN-9']);
});
test('sharedPages via /search shape with content titles', async () => {
  const confPages = async path => path.includes('/rest/api/search')
    ? { status: 200, body: { results: [{ content: { id: '1', title: 'SOP page' } }], size: 1 } }
    : confOk(path);
  const { surfaces } = await inspectAccess({ requestJira: jiraOk,
    requestConfluence: confPages, requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T });
  assert.equal(surfaces.sharedPages.status, 'open');
  assert.match(surfaces.sharedPages.detail, /SOP page/);
});
test('shadow identity: active duplicate via user search -> open', async () => {
  const jira = async path => path.includes('/user/search')
    ? { status: 200, body: [
        { accountId: '712020:abc', displayName: 'Rina Prameswari', emailAddress: 'rina.prameswari@example.com', active: false },
        { accountId: '712020:xyz', displayName: 'Rina Prameswari', emailAddress: 'rina.p2@example.com', active: true } ] }
    : jiraOk(path);
  const { surfaces } = await inspectAccess({ requestJira: jira, requestConfluence: confOk,
    requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T,
    employee: { name: 'Rina Prameswari', email: 'rina.prameswari@example.com' } });
  assert.equal(surfaces.shadowIdentities.status, 'open');
  assert.match(surfaces.shadowIdentities.detail, /rina\.p2@example\.com/);
  assert.equal(surfaces.shadowIdentities.evidence.identities[0].confidence, 'medium');
});
test('shadow identity: no duplicate -> verified; sessions/credential/delegated unavailable honest', async () => {
  const jira = async path => path.includes('/user/search')
    ? { status: 200, body: [{ accountId: '712020:abc', displayName: 'Rina Prameswari', active: false }] }
    : jiraOk(path);
  const { surfaces, unavailable } = await inspectAccess({ requestJira: jira, requestConfluence: confOk,
    requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T,
    employee: { name: 'Rina Prameswari', email: 'rina.prameswari@example.com' } });
  assert.equal(surfaces.shadowIdentities.status, 'verified');
  for (const k of ['sessionsDevices','credentialExposure','delegatedAccess']) {
    assert.equal(surfaces[k].status, 'unavailable', k);
    assert.ok(unavailable.includes(k), k);
  }
});
test('external evidence: signed payload verified; digest-only/forged/stale rejected', async () => {
  const { generateKeyPairSync, sign } = await import('node:crypto');
  const { payloadDigest, evidenceEnvelope } = await import('../src/core/detectors.js');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const trusted = [{ connectorId: 'idp-connector', source: 'idp-admin-export', alg: 'ed25519', keyId: 'k1',
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }) }];
  const items = ['active_session','refresh_token','trusted_device','persistent_login','personal_access_token']
    .map(type => ({ type, status: 'REVOKED', revokedAt: T }));
  const payload = { subjectAccountId: '712020:abc', items,
    completeness: { complete: true, method: 'IdP export', inventoryScope: 'all sessions', itemCount: items.length, attestedAt: T } };
  const ev = { connectorId: 'idp-connector', source: 'idp-admin-export', checkedAt: T, payload, digest: payloadDigest(payload) };
  ev.signature = { alg: 'ed25519', keyId: 'k1',
    value: sign(null, Buffer.from(evidenceEnvelope({ ...ev, surface: 'sessionsDevices' })), privateKey).toString('base64') };
  const { surfaces } = await inspectAccess({ requestJira: jiraOk, requestConfluence: confOk,
    requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T, employee: { name: 'Leaver' },
    trustedConnectors: trusted,
    externalEvidence: {
      sessionsDevices: ev,
      credentialExposure: { source: 'secret-manager', checkedAt: T, digest: 'a'.repeat(64), items: [] },
      delegatedAccess: { ...ev, checkedAt: '2026-01-01T00:00:00.000Z' } } });
  assert.equal(surfaces.sessionsDevices.status, 'verified');
  assert.equal(surfaces.sessionsDevices.evidence.audit.signatureVerified, true);
  assert.equal(surfaces.credentialExposure.status, 'unavailable'); // digest-only rejected
  assert.equal(surfaces.delegatedAccess.status, 'unavailable'); // stale/replayed rejected
});

test('shadow pagination: duplicate beyond first 50 is found (page 2)', async () => {
  const { jiraUserSearchAll } = await import('../src/access-connector.js');
  const filler = Array.from({ length: 50 }, (_, i) =>
    ({ accountId: `712020:f${i}`, displayName: `Other ${i}`, active: true }));
  const dup = { accountId: '712020:xyz', displayName: 'Rina Prameswari',
    emailAddress: 'rina.p2@example.com', active: true };
  const paged = async path => {
    const startAt = Number(path.match(/startAt=(\d+)/)[1]);
    return { status: 200, body: startAt === 0 ? filler : startAt === 50 ? [dup] : [] };
  };
  const { users, pages, complete } = await jiraUserSearchAll(paged, 'Rina');
  assert.equal(users.length, 51); assert.equal(pages, 2); assert.equal(complete, true);
  const jira = async path => path.includes('/user/search') ? paged(path) : jiraOk(path);
  const { surfaces } = await inspectAccess({ requestJira: jira, requestConfluence: confOk,
    requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T,
    employee: { name: 'Rina Prameswari', email: 'rina.prameswari@example.com' } });
  assert.equal(surfaces.shadowIdentities.status, 'open');
  assert.match(surfaces.shadowIdentities.detail, /rina\.p2@example\.com/);
  assert.ok(surfaces.shadowIdentities.evidence.searchPages >= 2);
});
test('shadow pagination: endless full pages -> unavailable, never verified', async () => {
  const jira = async path => {
    if (!path.includes('/user/search')) return jiraOk(path);
    const startAt = Number(path.match(/startAt=(\d+)/)[1]);
    return { status: 200, body: Array.from({ length: 50 }, (_, i) =>
      ({ accountId: `712020:u${startAt + i}`, displayName: `User ${startAt + i}`, active: true })) };
  };
  const { surfaces, unavailable } = await inspectAccess({ requestJira: jira,
    requestConfluence: confOk, requestGraph: graphEmpty, accountId: '712020:abc',
    checkedAt: T, employee: { name: 'Rina Prameswari', email: 'rina.prameswari@example.com' } });
  assert.equal(surfaces.shadowIdentities.status, 'unavailable');
  assert.match(surfaces.shadowIdentities.detail, /incomplete user search pagination/);
  assert.ok(unavailable.includes('shadowIdentities'));
});
test('shadow pagination: repeated page (startAt ignored) -> unavailable', async () => {
  const { jiraUserSearchAll } = await import('../src/access-connector.js');
  const same = async () => ({ status: 200, body: Array.from({ length: 50 }, (_, i) =>
    ({ accountId: `712020:s${i}`, displayName: `Same ${i}`, active: true })) });
  await assert.rejects(() => jiraUserSearchAll(same, 'x'), /repeats an earlier page/);
});
test('shadow pagination: exact page multiple ends on empty page, complete', async () => {
  const { jiraUserSearchAll } = await import('../src/access-connector.js');
  const exact = async path => {
    const startAt = Number(path.match(/startAt=(\d+)/)[1]);
    return { status: 200, body: startAt < 100
      ? Array.from({ length: 50 }, (_, i) => ({ accountId: `712020:e${startAt + i}`, active: true }))
      : [] };
  };
  const { users, pages, complete } = await jiraUserSearchAll(exact, 'x');
  assert.equal(users.length, 100); assert.equal(pages, 3); assert.equal(complete, true);
});

test('shadow pagination: >1000 candidates exhaustive, duplicate at 1001 found', async () => {
  const { jiraUserSearchAll } = await import('../src/access-connector.js');
  const total = 1001;
  const paged = async path => {
    const startAt = Number(path.match(/startAt=(\d+)/)[1]);
    const body = Array.from({ length: Math.max(0, Math.min(50, total - startAt)) }, (_, i) =>
      ({ accountId: `712020:c${startAt + i}`, displayName: `Cand ${startAt + i}`, active: true }));
    if (startAt + body.length === total) body[body.length - 1] =
      { accountId: '712020:dup1001', displayName: 'Rina Prameswari', emailAddress: 'rina.dup@example.com', active: true };
    return { status: 200, body };
  };
  const { users, pages, complete } = await jiraUserSearchAll(paged, 'Rina');
  assert.equal(users.length, 1001); assert.equal(pages, 21); assert.equal(complete, true);
  assert.equal(users[1000].accountId, '712020:dup1001');
});

test('shadow directory: inactive duplicate only in all-users directory is disclosed, not hidden', async () => {
  // /user/search is active-only: the dormant duplicate is invisible
  // there. The all-users directory walk must surface it as an
  // inactive candidate in evidence + detail (not access today, so
  // verified stands, but never silently omitted).
  const jira = async path => {
    if (path.includes('/users/search')) return { status: 200, body: [
      { accountId: '712020:abc', displayName: 'Rina Prameswari', active: false, accountType: 'atlassian' },
      { accountId: '712020:dormant', displayName: 'Rina Prameswari', active: false, accountType: 'atlassian' },
      { accountId: '557058:app', displayName: 'LastDayProof', active: true, accountType: 'app' } ] };
    if (path.includes('/user/search')) return { status: 200, body: [
      { accountId: '557058:app', displayName: 'LastDayProof', active: true, accountType: 'app' } ] };
    return jiraOk(path);
  };
  const { surfaces } = await inspectAccess({ requestJira: jira, requestConfluence: confOk,
    requestGraph: graphEmpty, accountId: '712020:abc', checkedAt: T,
    employee: { name: 'Rina Prameswari', email: 'rina.prameswari@example.com' } });
  assert.equal(surfaces.shadowIdentities.status, 'verified');
  assert.match(surfaces.shadowIdentities.detail, /1 inactive candidate\(s\) disclosed/);
  assert.equal(surfaces.shadowIdentities.evidence.directoryCandidates, 3);
  assert.equal(surfaces.shadowIdentities.evidence.appAccountsExcluded.length, 1);
  const dormant = surfaces.shadowIdentities.evidence.identities
    .find(i => i.identity.accountId === '712020:dormant');
  assert.equal(dormant.verificationStatus, 'inactive-candidate');
});
test('shadow directory: unreadable all-users directory -> unavailable, never verified', async () => {
  const jira = async path => path.includes('/users/search')
    ? { status: 403, body: { errorMessages: ['Forbidden'] } }
    : jiraOk(path);
  const { surfaces, unavailable } = await inspectAccess({ requestJira: jira,
    requestConfluence: confOk, requestGraph: graphEmpty,
    accountId: '712020:abc', checkedAt: T, employee: { name: 'Leaver' } });
  assert.equal(surfaces.shadowIdentities.status, 'unavailable');
  assert.match(surfaces.shadowIdentities.detail, /all-users directory incomplete/);
  assert.ok(unavailable.includes('shadowIdentities'));
});
