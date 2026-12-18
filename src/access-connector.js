// Real access connector: official Atlassian REST APIs only.
// Every source returns status verified | open | unavailable, with evidence
// and checkedAt. Unreadable/unsupported sources are unavailable (fail-closed),
// never silently treated as revoked. Hash proves integrity, not source truth;
// this connector is the independent verification against Atlassian sources.
import { parseGraph } from './teamwork-graph.js';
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
export async function inspectAccess({ requestJira, requestConfluence, requestGraph, accountId, checkedAt, scope, employee, externalEvidence }) {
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
  // Shadow Identity Detector: real Jira user search for duplicate/alias
  // accounts. Conservative match: different accountId, still active, and
  // (same normalized display name OR email local-part sharing name tokens).
  await guard('shadowIdentities', async () => {
    const name = employee?.name || user?.displayName || '';
    const email = employee?.email || user?.emailAddress || '';
    if (!name && !email) throw new Error('no name/email on exit record to search shadow identities');
    const local = String(email).split('@')[0] || '';
    const variants = local ? [local, local.replace(/[._-]/g, ' '), local.replace(/[._-]/g, '')] : [];
    const queries = [...new Set([email, name, ...variants].filter(Boolean))];
    const found = new Map();
    for (const q of queries) {
      const body = await call(requestJira,
        `/rest/api/3/user/search?query=${encodeURIComponent(q)}&maxResults=50`);
      if (!Array.isArray(body)) throw new Error('incomplete user search response');
      for (const u of body) if (u?.accountId) found.set(u.accountId, u);
    }
    const norm = v => String(v || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    const tokens = String(name).toLowerCase().split(/[^a-z0-9]+/).filter(t => t.length > 2);
    const shadows = [...found.values()].filter(u => u.accountId !== accountId && u.active !== false)
      .filter(u => (name && norm(u.displayName) === norm(name)) ||
        (email && norm(u.emailAddress) === norm(email)) ||
        (tokens.length && tokens.every(t => norm(u.emailAddress).includes(t))));
    return shadows.length
      ? src('open', `${shadows.length} possible shadow identit${shadows.length > 1 ? 'ies' : 'y'} still active: ` +
          shadows.map(u => `${u.displayName || u.accountId}${u.emailAddress ? ' <' + u.emailAddress + '>' : ''}`).join(', '),
          checkedAt, { shadows: shadows.map(u => ({ accountId: u.accountId, displayName: u.displayName || null, emailAddress: u.emailAddress || null })) })
      : src('verified', `user search by ${queries.join(' / ')} found no other active duplicate/alias account`,
          checkedAt, { searched: queries, candidates: found.size });
  });
  // No official Forge/Atlassian API exposes another user's sessions, refresh
  // tokens, trusted devices, secret-manager exposure, or delegation state.
  // These surfaces are unavailable (fail-closed) unless excluded by scope;
  // demo scenarios showing them are labelled demo-scenario, never live proof.
  // Authorized external evidence intake (IdP / secret manager / delegation
  // admin): digest-only, never secret values. Forged/stale evidence is
  // unavailable, never verified.
  const evidenceSurface = (key, label) => {
    const ev = externalEvidence?.[key];
    if (!ev) return src('unavailable',
      `no official Forge API for ${label} of another user and no authorized external evidence supplied`, checkedAt);
    const digestOk = /^[0-9a-f]{64}$/i.test(ev.digest || '');
    const fresh = Number.isFinite(Date.parse(ev.checkedAt)) &&
      Date.parse(checkedAt) - Date.parse(ev.checkedAt) <= 7 * 864e5;
    if (!digestOk || !fresh || !ev.source || !['verified','open'].includes(ev.status))
      return src('unavailable',
        `${label} external evidence rejected: needs sha256 digest, named authorized source, fresh checkedAt, status verified/open`, checkedAt);
    return { status: ev.status, access: ev.status === 'verified' ? 'revoked' : 'active',
      detail: `${label} via authorized ${ev.source}: ${ev.detail || ev.status} (digest-only, no secret stored)`,
      source: ev.source, checkedAt: ev.checkedAt, evidence: { digest: ev.digest } };
  };
  put('sessionsDevices', evidenceSurface('sessionsDevices', 'sessions/refresh tokens/trusted devices'));
  put('credentialExposure', evidenceSurface('credentialExposure', 'credential exposure'));
  put('delegatedAccess', evidenceSurface('delegatedAccess', 'delegation/impersonation/shared-mailbox/proxy access'));
  // No official Forge API lists another user's API tokens or automation rules.
  put('apiTokens', src('unavailable',
    'no official Atlassian API exposes another user\'s API tokens to Forge; requires admin attestation evidence', checkedAt));
  put('automation', src('unavailable',
    'no official Atlassian API lists automation/filter/dashboard ownership for another user via Forge', checkedAt));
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
