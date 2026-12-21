// Real access connector: official Atlassian REST APIs only.
// Every source returns status verified | open | unavailable, with evidence
// and checkedAt. Unreadable/unsupported sources are unavailable (fail-closed),
// never silently treated as revoked. Hash proves integrity, not source truth;
// this connector is the independent verification against Atlassian sources.
import { parseGraph } from './teamwork-graph.js';
import { correlateShadowIdentities, sessionSurface, credentialSurface, delegatedSurface, inventorySurface } from './core/detectors.js';
import { fetchAllDirectoryUsers } from './core/account-binding.js';
const src = (status, detail, checkedAt, evidence) => ({
  status, access: status === 'verified' ? 'revoked' : status === 'open' ? 'active' : 'unknown',
  detail, source: 'atlassian-api', checkedAt, evidence: evidence || null,
});
async function call(fn, path) {
  const res = await fn(path);
  const status = res?.status ?? 200;
  let body = res?.body ?? res;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = null; } }
  if (status === 401 || status === 403) throw Object.assign(new Error(`permission denied HTTP ${status}`), { status });
  if (status >= 400) throw Object.assign(new Error(`HTTP ${status}`), { status });
  return body;
}
export async function jiraSearchAll(requestJira, jql, checkedAt) {
  // Handles classic startAt/total pagination and new nextPageToken shape.
  const issues = []; let startAt = 0, token = null, pages = 0;
  while (pages < 20) {
    const q = token ? `?jql=${encodeURIComponent(jql)}&maxResults=50&fields=key,summary,status&nextPageToken=${encodeURIComponent(token)}`
      : `?jql=${encodeURIComponent(jql)}&maxResults=50&fields=key,summary,status&startAt=${startAt}`;
    const body = await call(requestJira, `/rest/api/3/search/jql${q}`).catch(async e => {
      if (e.status === 400 || e.status === 404) return call(requestJira, `/rest/api/3/search${q}`);
      throw e;
    });
    if (!body || !Array.isArray(body.issues)) throw new Error('incomplete search response: issues missing');
    issues.push(...body.issues); pages++;
    const hasMore = !!body.nextPageToken ||
      (typeof body.total === 'number' && startAt + body.issues.length < body.total);
    if (!hasMore) return { issues, pages, checkedAt, complete: true };
    if (pages >= 20)
      // Page cap hit with data remaining: inventory is incomplete. Throw so the
      // source reports unavailable, never verified on a partial inventory.
      throw Object.assign(new Error(
        `incomplete pagination: more pages remain after ${pages}-page cap; inventory not exhaustive`),
        { incomplete: true, pages });
    if (body.nextPageToken) { token = body.nextPageToken; continue; }
    startAt += body.issues.length;
  }
  throw Object.assign(new Error('incomplete pagination: page cap reached'),
    { incomplete: true, pages });
}

// Shadow-identity candidate search MUST be exhaustive: Jira user search
// paginates with startAt/maxResults and returns a bare array (no total).
// Walk pages until a short page proves the end. A full page at the page
// cap, a repeated page (server ignoring startAt), or a non-array response
// means the inventory is incomplete -> throw, so the surface reports
// unavailable (UNVERIFIED), never verified on a truncated candidate list
// where a duplicate could hide beyond page 1.
export async function jiraUserSearchAll(requestJira, query, { pageSize = 50, maxPages = 100 } = {}) {
  const users = []; const seenPages = new Set(); let startAt = 0, pages = 0;
  while (pages < maxPages) {
    const body = await call(requestJira,
      `/rest/api/3/user/search?query=${encodeURIComponent(query)}&startAt=${startAt}&maxResults=${pageSize}`);
    if (!Array.isArray(body))
      throw Object.assign(new Error('incomplete user search response: not an array'), { incomplete: true });
    pages++;
    const fingerprint = body.map(u => u?.accountId || '').join(',');
    if (body.length && seenPages.has(fingerprint))
      throw Object.assign(new Error(
        `incomplete user search pagination: page at startAt=${startAt} repeats an earlier page; candidate inventory not exhaustive`),
        { incomplete: true, pages });
    seenPages.add(fingerprint);
    users.push(...body);
    if (body.length < pageSize) return { users, pages, complete: true };
    startAt += body.length;
  }
  throw Object.assign(new Error(
    `incomplete user search pagination: full pages remain after ${maxPages}-page cap (${users.length} candidates); candidate inventory not exhaustive`),
    { incomplete: true, pages });
}

export async function inspectAccess({ requestJira, requestConfluence, requestGraph, accountId, checkedAt, scope, employee, externalEvidence, trustedConnectors, knownIdentities }) {
  const surfaces = {}; const unavailable = [];
  const put = (key, value) => { surfaces[key] = value;
    if (value.status === 'unavailable') unavailable.push(key); };
  const guard = async (key, fn) => { try { put(key, await fn()); }
    catch (e) { put(key, src('unavailable', `${key} unreadable: ${e.message}`, checkedAt, { error: e.message, httpStatus: e.status || null })); } };
  if (!accountId || String(accountId).startsWith('user:')) {
    for (const k of ['jira','confluence','groups','apiTokens','assignedIssues','watchers','sharedPages','teams','goals','automation','shadowIdentities','sessionsDevices','credentialExposure','delegatedAccess'])
      put(k, src('unavailable', 'no real Atlassian accountId bound to exit record', checkedAt));
    return { surfaces, unavailable };
  }
  let user = null;
  await guard('jira', async () => {
    user = await call(requestJira, `/rest/api/3/user?accountId=${encodeURIComponent(accountId)}&expand=applicationRoles,groups`);
    if (!user || typeof user.active !== 'boolean') throw new Error('incomplete user response: active missing');
    const roles = user.applicationRoles?.items?.map(r => r.key) || [];
    return user.active
      ? src('open', `Jira user still active, roles=${roles.join(',') || 'none'}`, checkedAt, { active: true, roles })
      : src('verified', 'Jira user inactive', checkedAt, { active: false, roles });
  });
  await guard('groups', async () => {
    const body = await call(requestJira, `/rest/api/3/user/groups?accountId=${encodeURIComponent(accountId)}`);
    const groups = Array.isArray(body) ? body : body?.values;
    if (!Array.isArray(groups)) throw new Error('incomplete groups response');
    return groups.length
      ? src('open', `${groups.length} group(s): ${groups.map(g => g.name).join(', ')}`, checkedAt, { groups: groups.map(g => g.name) })
      : src('verified', '0 groups', checkedAt, { groups: [] });
  });
  await guard('confluence', async () => {
    if (!requestConfluence) throw new Error('Confluence not connected to this installation');
    const body = await call(requestConfluence, `/wiki/rest/api/user?accountId=${encodeURIComponent(accountId)}`);
    if (!body || !body.accountId) throw new Error('incomplete Confluence user response');
    return user && user.active === false
      ? src('verified', 'Confluence identity present but account inactive in Jira directory', checkedAt, { accountId: body.accountId })
      : src('open', 'Confluence user resolvable and account not proven inactive', checkedAt, { accountId: body.accountId });
  });
  await guard('assignedIssues', async () => {
    const { issues, pages } = await jiraSearchAll(requestJira, `assignee = "${accountId}" AND statusCategory != Done`, checkedAt);
    return issues.length
      ? src('open', `${issues.length} open assigned issue(s) over ${pages} page(s): ${issues.slice(0,5).map(i=>i.key||i.id).join(', ')}`, checkedAt, { count: issues.length, pages, keys: issues.map(i=>i.key||i.id) })
      : src('verified', '0 open assigned issues', checkedAt, { count: 0, pages });
  });
  await guard('watchers', async () => {
    const { issues, pages } = await jiraSearchAll(requestJira, `watcher = "${accountId}" AND statusCategory != Done`, checkedAt);
    return issues.length
      ? src('open', `watching ${issues.length} open issue(s) over ${pages} page(s): ${issues.slice(0,5).map(i=>i.key||i.id).join(', ')}`, checkedAt, { count: issues.length, pages, keys: issues.map(i=>i.key||i.id) })
      : src('verified', '0 open watched issues', checkedAt, { count: 0, pages });
  });
  await guard('sharedPages', async () => {
    if (!requestConfluence) throw new Error('Confluence not connected to this installation');
    const body = await call(requestConfluence,
      `/wiki/rest/api/search?cql=${encodeURIComponent(`type = page AND creator = "${accountId}"`)}&limit=25`);
    if (!body || !Array.isArray(body.results)) throw new Error('incomplete Confluence search response');
    const titles = body.results.map(r => r.content?.title ?? r.title ?? r.content?.id).filter(Boolean);
    return body.results.length
      ? src('open', `${body.results.length} page(s) created by leaver need ownership transfer: ${titles.slice(0,5).join(', ')}`, checkedAt, { count: body.results.length, titles })
      : src('verified', '0 pages created by leaver', checkedAt, { count: 0 });
  });
  // Teamwork Graph is a decision source: team/goal linkage decides verdict.
  // Empty-but-readable (edges arrays present) = verified no access.
  // Missing fields / errors = unavailable, distinguished from empty.
  const graph = await (async () => {
    try {
      const res = await requestGraph(accountId);
      const json = typeof res?.json === 'function' ? await res.json() : res;
      return parseGraph(json);
    } catch (e) { return { error: e.message }; }
  })();
  if (graph.error) {
    put('teams', src('unavailable', `Teamwork Graph unreadable: ${graph.error}`, checkedAt));
    put('goals', src('unavailable', `Teamwork Graph unreadable: ${graph.error}`, checkedAt));
  } else {
    put('teams', graph.teams.length
      ? src('open', `still in team(s): ${graph.teams.join(', ')}`, checkedAt, { teams: graph.teams })
      : src('verified', 'Teamwork Graph readable, 0 teams', checkedAt, { teams: [] }));
    put('goals', graph.goals.length
      ? src('open', `still linked to goal(s)/project(s): ${graph.goals.join(', ')}`, checkedAt, { goals: graph.goals })
      : src('verified', 'Teamwork Graph readable, 0 goals/projects', checkedAt, { goals: [] }));
  }
  // Shadow Identity Detector: Identity Correlation Engine over real Jira
  // user search. Candidates carry evidence + confidence; similarity alone
  // never concludes two accounts are the same person.
  await guard('shadowIdentities', async () => {
    const name = employee?.name || user?.displayName || '';
    const email = employee?.email || user?.emailAddress || '';
    if (!name && !email) throw new Error('no name/email on exit record to search shadow identities');
    const local = String(email).split('@')[0] || '';
    const variants = local ? [local, local.replace(/[._-]/g, ' '), local.replace(/[._-]/g, '')] : [];
    const aliasQueries = (employee?.aliases || []).map(String);
    const queries = [...new Set([email, name, ...variants, ...aliasQueries].filter(Boolean))];
    const found = new Map(); let searchPages = 0;
    for (const q of queries) {
      // Exhaustive pagination per query; incomplete throws -> unavailable.
      const { users, pages } = await jiraUserSearchAll(requestJira, q);
      searchPages += pages;
      for (const u of users) if (u?.accountId) found.set(u.accountId, u);
    }
    // /user/search is ACTIVE-only: an inactive duplicate/alias account
    // is never returned by it, so shadow correlation over active search
    // alone cannot see the exact dormant account that could later be
    // reactivated. Walk the all-users directory (/users/search: active
    // + inactive + deleted) exhaustively and merge; an incomplete
    // directory throws -> unavailable, never verified on a partial
    // candidate inventory. Inactive candidates are disclosed in the
    // evidence/detail; only active candidates block SEALED.
    const directory = await fetchAllDirectoryUsers(
      async (startAt, maxResults) => {
        const res = await requestJira(
          `/rest/api/3/users/search?startAt=${startAt}&maxResults=${maxResults}`);
        const status = res?.status ?? 200;
        let body = res?.body ?? res;
        if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = null; } }
        return { status, users: status < 400 ? body : null };
      });
    if (directory.error)
      throw new Error(`shadow all-users directory incomplete: ${directory.error}`);
    for (const u of directory.users) {
      if (!u?.accountId) continue;
      const prev = found.get(u.accountId);
      // Active-search rows are richer (email); directory rows supply
      // accountType/active for accounts active search cannot see.
      found.set(u.accountId, prev
        ? { ...u, ...prev,
            accountType: prev.accountType || u.accountType,
            active: prev.active ?? u.active }
        : u);
    }
    const result = correlateShadowIdentities(
      { name, email, accountId, aliases: employee?.aliases || [] },
      [...found.values()], { source: 'atlassian-api', checkedAt,
        searched: [...queries, 'users/search (all users incl. inactive)'],
        knownIdentities });
    result.evidence = { ...result.evidence, searchPages,
      directoryPages: directory.pages,
      directoryCandidates: directory.users.length,
      candidatesExamined: found.size,
      pagination: 'exhaustive startAt walk until short page (active search + all-users directory); incomplete would be unavailable' };
    return result;
  });
  // No official Forge/Atlassian API exposes another user's sessions, refresh
  // tokens, trusted devices, secret-manager exposure, or delegation state.
  // These surfaces are unavailable (fail-closed) unless excluded by scope;
  // demo scenarios showing them are labelled demo-scenario, never live proof.
  // Authorized external evidence intake (IdP / secret manager / delegation
  // admin): signed original payload from a registered connector only.
  // Digest alone, forged/stale/replayed evidence, and inventory without
  // completeness proof are unavailable (UNVERIFIED), never verified.
  const opts = { trustedConnectors: trustedConnectors || [], subjectAccountId: accountId };
  put('sessionsDevices', sessionSurface(externalEvidence?.sessionsDevices, checkedAt, opts));
  put('credentialExposure', credentialSurface(externalEvidence?.credentialExposure, checkedAt, opts));
  put('delegatedAccess', delegatedSurface(externalEvidence?.delegatedAccess, checkedAt, opts));
  // No official Forge API lists another user's API tokens or automation
  // rules; an authorized admin connector may prove them under the same
  // signature + completeness rules, otherwise unavailable fail-closed.
  put('apiTokens', externalEvidence?.apiTokens
    ? inventorySurface(externalEvidence.apiTokens, checkedAt, 'apiTokens', 'API tokens', opts)
    : src('unavailable',
      'no official Atlassian API exposes another user\'s API tokens to Forge; requires signed evidence from a registered admin connector', checkedAt));
  put('automation', externalEvidence?.automation
    ? inventorySurface(externalEvidence.automation, checkedAt, 'automation', 'automation rules owned', opts)
    : src('unavailable',
      'no official Atlassian API lists automation/filter/dashboard ownership for another user via Forge; requires signed evidence from a registered admin connector', checkedAt));
  // Scoped SEALED: surfaces outside the record's explicit scope are marked
  // excluded with reason and never claimed checked. In-scope unavailable
  // surfaces stay unavailable and force UNVERIFIED in the engine.
  if (Array.isArray(scope?.included) && scope.included.length) {
    const reasons = {};
    for (const e of scope.excluded || [])
      if (e && typeof e === 'object') reasons[e.surface] = e.reason;
    for (const k of Object.keys(surfaces))
      if (!scope.included.includes(k)) {
        surfaces[k] = { status: 'excluded', access: 'unknown',
          detail: reasons[k] || 'excluded by exit record scope; not checked, no claim made',
          source: 'scope', checkedAt: null, evidence: null };
      }
    return { surfaces, unavailable: unavailable.filter(k => scope.included.includes(k)) };
  }
  return { surfaces, unavailable };
}
