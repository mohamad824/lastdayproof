// Teamwork Graph context: departed employee's remaining teams/goals.
// Supporting evidence only; deterministic rules decide the verdict.
const QUERY = `query LastDayProofContext($userId: ID!) {
  atlassianUserInTeams(userId: $userId, first: 25) { edges { node { name } } }
  atlassianUserGoalsAndProjects(userId: $userId, first: 25) { edges { node { name key } } }
}`;
export async function fetchExitContext(requestGraph, accountId) {
  if (!accountId) return { status: 'not-configured', teams: [], goals: [],
    note: 'No accountId to query Teamwork Graph for.' };
  try {
    const res = await requestGraph(QUERY, { userId: `ari:cloud:identity::user/${accountId}` });
    const data = res?.data ?? res;
    if (!Array.isArray(data?.atlassianUserInTeams?.edges) ||
        !Array.isArray(data?.atlassianUserGoalsAndProjects?.edges))
      return { status: 'unreachable', teams: [], goals: [],
        note: 'Teamwork Graph response missing edges (unreadable, not empty).' };
    const teams = data.atlassianUserInTeams.edges.map(e => e.node?.name).filter(Boolean);
    const goals = data.atlassianUserGoalsAndProjects.edges
      .map(e => e.node?.key ? `${e.node.name} (${e.node.key})` : e.node?.name).filter(Boolean);
    if (!teams.length && !goals.length) return { status: 'empty', teams, goals,
      note: 'Teamwork Graph returned no teams or goals for this person — consistent with access removed, or read:graph scopes omit rows.' };
    return { status: 'ok', teams, goals, note: `${teams.length} team(s), ${goals.length} goal(s)/project(s) still linked.` };
  } catch (e) {
    return { status: 'unreachable', teams: [], goals: [], note: `Teamwork Graph unreachable: ${e.message}` };
  }
}
export const formatGraphContext = c =>
  `Teamwork Graph [${c.status}]: ${c.note}` +
  (c.teams.length ? ` Teams: ${c.teams.join(', ')}.` : '') +
  (c.goals.length ? ` Goals/projects: ${c.goals.join(', ')}.` : '');
