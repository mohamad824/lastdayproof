import test from 'node:test'; import assert from 'node:assert';
import { createRequire } from 'node:module';
import { buildRoute } from '../src/forge-route.js';
import { fetchExitContext } from '../src/teamwork-graph.js';
const { route } = createRequire(import.meta.url)('@forge/api');
test('buildRoute: accountId colon encoded, no path manipulation error', () => {
  const r = buildRoute(route, '/rest/api/3/user?accountId=712020%3Aabc-123&expand=applicationRoles,groups');
  assert.equal(r.value, '/rest/api/3/user?accountId=712020%3Aabc-123&expand=applicationRoles%2Cgroups');
});
test('buildRoute: JQL quotes/spaces encoded, pagination token kept', () => {
  const jql = encodeURIComponent('assignee = "712020:abc" AND statusCategory != Done');
  const r = buildRoute(route, `/rest/api/3/search/jql?jql=${jql}&maxResults=50&nextPageToken=tok%2F1`);
  assert.ok(r.value.startsWith('/rest/api/3/search/jql?jql=assignee%20%3D%20'));
  assert.ok(r.value.includes('nextPageToken=tok%2F1'));
});
test('buildRoute: no query path static', () => {
  assert.equal(buildRoute(route, '/rest/api/3/myself').value, '/rest/api/3/myself');
});
test('graph: colon accountId queried as ARI, missing edges unreachable not empty', async () => {
  let vars; const ctx = await fetchExitContext(async (q, v) => { vars = v; return { data: {} }; }, '712020:abc');
  assert.equal(vars.userId, 'ari:cloud:identity::user/712020:abc');
  assert.equal(ctx.status, 'unreachable');
  const empty = await fetchExitContext(async () => ({ data: { echo: 'lastdayproof',
    atlassianUserInTeams: { edges: [] }, atlassianUserGoalsAndProjects: { edges: [] } } }), '712020:abc');
  assert.equal(empty.status, 'empty');
});
