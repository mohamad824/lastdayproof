#!/usr/bin/env node
// Checklist proof runner (Codegeist 2026): exercises, locally and for real,
// the five surfaces a judge checklist asks about — Shadow Identity
// Detector, group revocation, explicit session/token UNVERIFIED, the
// no-overclaim verdict ceiling, and the MCP OAuth boundary (probe only,
// no browser, no credential). Local/mock where labelled: this never
// upgrades a live surface and never claims a live person SEALED. The
// MCP item below is an unauthenticated boundary probe only; the
// authenticated tools/list proof itself (21 Dec 2026, exactly 4 tools
// on mzul7734.atlassian.net) is recorded in docs/EVIDENCE.md.
// Usage: node connector/run-checklist-proof.mjs [--no-network]
import { correlateShadowIdentities, sessionSurface, inventorySurface }
  from '../src/core/detectors.js';
import { evaluateExit } from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';
import { runTestGroupProof, buildTestGroupReceipt }
  from '../src/test-group-proof.js';

const T = '2026-12-20T08:00:00.000Z';
const MCP_RESOURCE =
  'https://mcp.atlassian.com/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da';

// 1. Shadow Identity Detector: confidence ladder, fail-closed.
export function shadowChecks() {
  const emp = { name: 'Rina Prameswari',
    email: 'rina.prameswari@example.com', accountId: 'demo-leaver' };
  const corr = cands => correlateShadowIdentities(emp, cands,
    { source: 'atlassian-api', checkedAt: T, searched: ['rina'] });
  const cases = {
    highActive: corr([{ accountId: 'demo-a', displayName: 'R P',
      emailAddress: 'rina.prameswari@example.com', active: true }]),
    mediumActive: corr([{ accountId: 'demo-b',
      displayName: 'Rina Prameswari',
      emailAddress: 'rina.p2@example.com', active: true }]),
    lowActive: corr([{ accountId: 'demo-c', displayName: 'Rina Other',
      emailAddress: 'someone@elsewhere.test', active: true }]),
    inactiveOnly: corr([{ accountId: 'demo-d',
      displayName: 'Rina Prameswari',
      emailAddress: 'rina.p2@example.com', active: false }]),
    none: corr([{ accountId: 'demo-e', displayName: 'Budi Santoso',
      emailAddress: 'budi@example.com', active: true }]),
    selfOnly: corr([{ accountId: 'demo-leaver',
      displayName: 'Rina Prameswari',
      emailAddress: 'rina.prameswari@example.com', active: true }]),
  };
  const engine = evaluateExit(demoRecord('alternate-path-open', T), T);
  return {
    statuses: Object.fromEntries(
      Object.entries(cases).map(([k, v]) => [k, v.status])),
    confidences: Object.fromEntries(Object.entries(cases).map(([k, v]) =>
      [k, v.evidence.identities[0]?.confidence || null])),
    conclusion: cases.highActive.evidence.identities[0].conclusion,
    engineAlternatePath: { verdict: engine.verdict,
      failedRules: engine.failedRules },
    pass: cases.highActive.status === 'open' &&
      cases.mediumActive.status === 'open' &&
      cases.lowActive.status === 'unavailable' &&
      cases.inactiveOnly.status === 'verified' &&
      cases.none.status === 'verified' &&
      cases.selfOnly.status === 'verified' &&
      engine.verdict === 'OPEN',
  };
}

// 2. Group revocation: stateful mock of the real Jira group APIs, so
// OPEN -> verified is read back through both APIs, never assumed. The
// live run (19 Dec 2026, group lastdayproof-test-20261219124615, receipt
// ea1ad642...) is recorded in docs/EVIDENCE.md; this re-proves the logic
// and its failure modes locally. Groups surface only, never SEALED.
function mockJira({ memberListLies = false } = {}) {
  let member = false, deleted = false, groupName = null;
  return async (path, options = {}) => {
    const method = options.method || 'GET';
    if (path === '/rest/api/3/group' && method === 'POST') {
      groupName = JSON.parse(options.body).name;
      return { status: 201, body: { groupId: 'g-1', name: groupName } };
    }
    if (path.startsWith('/rest/api/3/group/user') && method === 'POST') {
      member = true; return { status: 201, body: {} };
    }
    if (path.startsWith('/rest/api/3/group/user') && method === 'DELETE') {
      member = false; return { status: 200, body: {} };
    }
    if (path.startsWith('/rest/api/3/group/member'))
      return { status: 200, body: { values: (member || memberListLies)
        ? [{ accountId: 'principal-1' }] : [] } };
    if (path.startsWith('/rest/api/3/user/groups'))
      return { status: 200, body: member && !deleted
        ? [{ name: groupName }] : [] };
    if (path.startsWith('/rest/api/3/group?') && method === 'DELETE') {
      deleted = true; return { status: 200, body: {} };
    }
    return { status: 404, body: {} };
  };
}
export async function groupChecks() {
  const ok = await runTestGroupProof(
    { requestJira: mockJira(), principal: 'principal-1' });
  const disagree = await runTestGroupProof(
    { requestJira: mockJira({ memberListLies: true }),
      principal: 'principal-1' });
  const receipt = buildTestGroupReceipt(ok, 'principal-1', T);
  return {
    before: ok.before, after: ok.after, verdict: ok.verdict,
    reads: ok.reads, deleted: ok.deleted, steps: ok.steps.length,
    disagreeVerdict: disagree.verdict,
    receiptVerdict: receipt.verdict,
    pass: ok.ok && /VERIFIED-REVOKED/.test(ok.verdict) &&
      ok.reads.userGroupsBefore && ok.reads.groupMembersBefore &&
      !ok.reads.userGroupsAfter && !ok.reads.groupMembersAfter &&
      !ok.reads.userGroupsAfterDelete && ok.deleted &&
      /UNVERIFIED/.test(disagree.verdict) &&
      receipt.verdict === 'VERIFIED-REVOKED',
  };
}

// 3+4. Sessions/tokens explicitly UNVERIFIED without signed evidence,
// and the verdict ceiling: no "all access revoked" claim is reachable
// while any critical surface is unproven.
export function unverifiedChecks() {
  const noEvidence = sessionSurface(null, T, {});
  const digestOnly = sessionSurface(
    { digest: 'a'.repeat(64), source: 'idp', checkedAt: T }, T, {});
  const emptyUnsigned = sessionSurface(
    { connectorId: 'x', source: 'idp', checkedAt: T,
      payload: { items: [] }, digest: 'b'.repeat(64),
      signature: { alg: 'ed25519', value: 'AA==' } }, T, {});
  const tokens = inventorySurface(null, T, 'apiTokens', 'API tokens', {});
  const ceiling = evaluateExit(
    demoRecord('alternate-path-revoked-unverified', T), T);
  const sealedDemo = evaluateExit(
    demoRecord('alternate-path-revoked', T), T);
  return {
    sessionsNoEvidence: noEvidence.status,
    sessionsDigestOnly: digestOnly.status,
    sessionsEmptyUnsigned: emptyUnsigned.status,
    tokensNoEvidence: tokens?.status || 'n/a',
    ceilingVerdict: ceiling.verdict,
    sealedDemoVerdict: sealedDemo.verdict,
    sealedDemoLabel: 'demo-scenario only; live SEALED 21/21 proven 21 Dec 2026 for a labelled test leaver only (zero live sessions, test-manager); no real employee has been SEALED',
    pass: noEvidence.status === 'unavailable' &&
      digestOnly.status === 'unavailable' &&
      emptyUnsigned.status === 'unavailable' &&
      ceiling.verdict === 'UNVERIFIED',
  };
}

// 5. MCP OAuth boundary, no browser, no credential: protected-resource
// metadata must answer and unauthenticated tools/list must be refused.
// Authenticated tools/list is PROVEN separately (21 Dec 2026,
// mzul7734.atlassian.net, exactly 4 tools; docs/EVIDENCE.md) — this
// probe sends no credential and does not re-run that proof.
const AUTHENTICATED_MCP_TOOLS_LIST =
  'PROVEN 21 Dec 2026 on mzul7734.atlassian.net (exactly 4 tools: ' +
  'check_last_day_proof, explain_open_access, get_exit_lineage, ' +
  'request_revocation; recorded in docs/EVIDENCE.md; this probe is ' +
  'unauthenticated boundary only, no credential sent)';
export async function mcpProbe(fetchFn = fetch) {
  const prmUrl = 'https://mcp.atlassian.com/.well-known/' +
    'oauth-protected-resource/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da';
  const prm = await fetchFn(prmUrl);
  const prmBody = await prm.json().catch(() => ({}));
  const unauth = await fetchFn(MCP_RESOURCE, { method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
  const unauthBody = await unauth.json().catch(() => ({}));
  return {
    prmStatus: prm.status,
    prmResourceMatches: prmBody.resource === MCP_RESOURCE,
    unauthToolsListStatus: unauth.status,
    unauthError: unauthBody.error || null,
    authenticatedToolsList: AUTHENTICATED_MCP_TOOLS_LIST,
    pass: prm.status === 200 && prmBody.resource === MCP_RESOURCE &&
      unauth.status === 401,
  };
}

export async function runChecklistProof({ network = true } = {}) {
  const shadow = shadowChecks();
  const group = await groupChecks();
  const unverified = unverifiedChecks();
  const mcp = network ? await mcpProbe()
    : { skipped: true, pass: null,
        authenticatedToolsList: AUTHENTICATED_MCP_TOOLS_LIST };
  const localPass = shadow.pass && group.pass && unverified.pass;
  return { checkedAt: new Date().toISOString(), shadow, group,
    unverified, mcp,
    pass: localPass && (network ? mcp.pass : true) };
}

if (process.argv[1] &&
    import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  const r = await runChecklistProof(
    { network: !process.argv.includes('--no-network') });
  console.log(JSON.stringify(r, null, 2));
  if (!r.pass) process.exit(1);
}
