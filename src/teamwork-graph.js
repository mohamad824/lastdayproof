// Teamwork Graph: decision source for teams/goals surfaces.
// Real response shape (proven live in FreshMandate): echo self-check,
// AtlassianTeam nodes expose displayName (not name), goals/projects name+key,
// Response must be .json()-parsed by caller.
// Operation name must follow Teamwork Graph shape [company]_[operation]
// (company >= 3 chars, operation >= 4 chars), same shape as FreshMandate's
// proven-live `freshmandate_approverContext`.
export const GRAPH_QUERY = `query lastdayproof_exitContext($userId: ID!) {
  echo(myString: "lastdayproof")
  atlassianUserInTeams(userId: $userId, first: 25) {
    edges { node { __typename ... on AtlassianTeam { id displayName } } }
    pageInfo { hasNextPage endCursor }
  }
  atlassianUserGoalsAndProjects(userId: $userId, first: 25) {
    edges { node { __typename ... on AtlassianGoal { id name key } ... on AtlassianProject { id name key } } }
    pageInfo { hasNextPage endCursor }
  }
}`;
export function parseGraph(json) {
  const data = json?.data ?? json;
  const errors = (json?.errors ?? []).map(e => e?.message ?? String(e));
  if (data?.echo !== 'lastdayproof')
    throw new Error(`Teamwork Graph echo missing/unreadable${errors.length ? ': ' + errors.join('; ') : ''}`);
  const teamEdges = data?.atlassianUserInTeams?.edges;
  const goalEdges = data?.atlassianUserGoalsAndProjects?.edges;
  if (!Array.isArray(teamEdges) || !Array.isArray(goalEdges))
    throw new Error('incomplete Teamwork Graph response: edges missing (unreadable, not empty)');
  return {
    teams: teamEdges.map(e => e?.node?.displayName ?? e?.node?.name ?? e?.node?.id).filter(Boolean),
    goals: goalEdges.map(e => e?.node?.key ? `${e.node.name} (${e.node.key})` : (e?.node?.name ?? e?.node?.id)).filter(Boolean),
  };
}
export async function fetchExitContext(requestGraph, accountId) {
  if (!accountId) return { status: 'not-configured', teams: [], goals: [],
    note: 'No accountId to query Teamwork Graph for.' };
  try {
    const res = await requestGraph(GRAPH_QUERY, { userId: `ari:cloud:identity::user/${accountId}` });
    const json = typeof res?.json === 'function' ? await res.json() : res;
    const { teams, goals } = parseGraph(json);
    if (!teams.length && !goals.length) return { status: 'empty', teams, goals,
      note: 'Teamwork Graph readable (echo ok), no teams or goals linked.' };
    return { status: 'ok', teams, goals, note: `${teams.length} team(s), ${goals.length} goal(s)/project(s) still linked.` };
  } catch (e) {
    return { status: 'unreachable', teams: [], goals: [], note: `Teamwork Graph unreadable: ${e.message}` };
  }
}
export const formatGraphContext = c =>
  `Teamwork Graph [${c.status}]: ${c.note}` +
  (c.teams.length ? ` Teams: ${c.teams.join(', ')}.` : '') +
  (c.goals.length ? ` Goals/projects: ${c.goals.join(', ')}.` : '');
