import { test } from 'node:test';
import assert from 'node:assert';
import { inspectAccess, jiraSearchAll } from '../src/access-connector.js';
import { evaluateExit } from '../src/core/engine.js';
import { baseRecord, demoRecord } from '../src/core/seed.js';
const T = '2026-12-18T12:00:00.000Z';
// Fixtures shaped like real Atlassian REST responses.
const jiraOk = async path => {
  if (path.includes('/user?')) return { status: 200, body: { accountId: '712020:abc', active: false, applicationRoles: { items: [] } } };
  if (path.includes('/user/groups')) return { status: 200, body: [] };
  if (path.includes('/search')) return { status: 200, body: { issues: [], total: 0, startAt: 0, maxResults: 50 } };
  return { status: 404, body: {} };
};
const confOk = async path => path.includes('/content/search')
  ? { status: 200, body: { results: [], size: 0 } }
  : { status: 200, body: { accountId: '712020:abc', displayName: 'Leaver' } };
const graphEmpty = async () => ({ data: {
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
  const graphTeam = async () => ({ data: {
    atlassianUserInTeams: { edges: [{ node: { name: 'Finance Operations' } }] },
    atlassianUserGoalsAndProjects: { edges: [] } } });
  const { surfaces, unavailable } = await inspectAccess({ requestJira: jiraOk,
    requestConfluence: confOk, requestGraph: graphTeam, accountId: '712020:abc', checkedAt: T });
  assert.equal(surfaces.teams.status, 'open');
  const rec = { ...baseRecord(), surfaces, unavailable, evidenceAt: T };
  assert.equal(evaluateExit(rec, T, unavailable).verdict, 'OPEN');
});
test('RESURRECTED and proof-expired UNVERIFIED verdicts in engine', () => {
  assert.equal(evaluateExit(demoRecord('resurrected'), T).verdict, 'RESURRECTED');
  assert.equal(evaluateExit(demoRecord('proof-expired'), T).verdict, 'UNVERIFIED');
});
test('receipt carries per-source status evidence checkedAt', () => {
  const r = evaluateExit(demoRecord('all-revoked'), T);
  assert.equal(r.receipt.sources.length, 10);
  assert.ok(r.receipt.sources.every(s => s.status && s.checkedAt));
});
