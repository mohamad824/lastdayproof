import { test } from 'node:test';
import assert from 'node:assert/strict';
import { shadowChecks, groupChecks, unverifiedChecks, mcpProbe,
  runChecklistProof } from '../connector/run-checklist-proof.mjs';
import { checkConsistency } from '../connector/check-consistency.mjs';

// Judge-checklist proof: shadow identity, group revocation, explicit
// session/token UNVERIFIED, no-overclaim ceiling, MCP boundary probe.
// Local/mock where labelled; nothing here upgrades a live surface.

test('checklist 1 shadow: high/medium active OPEN, low UNVERIFIED, inactive/none/self verified', () => {
  const s = shadowChecks();
  assert.equal(s.pass, true);
  assert.deepEqual(s.statuses, { highActive: 'open', mediumActive: 'open',
    lowActive: 'unavailable', inactiveOnly: 'verified', none: 'verified',
    selfOnly: 'verified' });
  assert.match(s.conclusion, /does not prove same person/);
  assert.equal(s.engineAlternatePath.verdict, 'OPEN');
  assert.ok(s.engineAlternatePath.failedRules
    .includes('shadow_identities_cleared'));
});

test('checklist 2 group: OPEN both APIs -> removed verified both APIs -> deleted, VERIFIED-REVOKED never SEALED', async () => {
  const g = await groupChecks();
  assert.equal(g.pass, true);
  assert.deepEqual(g.reads, { userGroupsBefore: true,
    groupMembersBefore: true, userGroupsAfter: false,
    groupMembersAfter: false, userGroupsAfterDelete: false });
  assert.equal(g.deleted, true);
  assert.equal(g.receiptVerdict, 'VERIFIED-REVOKED');
  assert.match(g.disagreeVerdict, /UNVERIFIED/);
});

test('checklist 3 sessions/tokens: no evidence, digest-only, empty unsigned all UNVERIFIED', () => {
  const u = unverifiedChecks();
  assert.equal(u.pass, true);
  assert.equal(u.sessionsNoEvidence, 'unavailable');
  assert.equal(u.sessionsDigestOnly, 'unavailable');
  assert.equal(u.sessionsEmptyUnsigned, 'unavailable');
  assert.equal(u.tokensNoEvidence, 'unavailable');
});

test('checklist 4 ceiling: unproven critical surface caps at UNVERIFIED, SEALED is demo-only', () => {
  const u = unverifiedChecks();
  assert.equal(u.ceilingVerdict, 'UNVERIFIED');
  assert.equal(u.sealedDemoVerdict, 'SEALED');
  assert.match(u.sealedDemoLabel, /demo-scenario only/);
  assert.match(u.sealedDemoLabel, /labelled test leaver only/);
  assert.match(u.sealedDemoLabel, /no real employee has been SEALED/);
});

test('checklist 5 MCP probe: PRM 200 resource match, unauth tools/list 401, authenticated PROVEN 21 Dec (4 tools)', async () => {
  const calls = [];
  const fakeFetch = async url => {
    calls.push(url);
    return url.includes('oauth-protected-resource')
      ? { status: 200, json: async () => ({
          resource:
            'https://mcp.atlassian.com/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da' }) }
      : { status: 401, json: async () => ({ error: 'invalid_token' }) };
  };
  const m = await mcpProbe(fakeFetch);
  assert.equal(m.pass, true);
  assert.equal(m.prmStatus, 200);
  assert.equal(m.unauthToolsListStatus, 401);
  assert.match(m.authenticatedToolsList, /PROVEN 21 Dec 2026 on mzul7734\.atlassian\.net \(exactly 4 tools/);
  assert.doesNotMatch(m.authenticatedToolsList, /NOT proven/);
  assert.equal(calls.length, 2);
});

test('checklist runner: full local proof passes without network', async () => {
  const r = await runChecklistProof({ network: false });
  assert.equal(r.pass, true);
  assert.equal(r.shadow.pass, true);
  assert.equal(r.group.pass, true);
  assert.equal(r.unverified.pass, true);
  assert.match(r.mcp.authenticatedToolsList, /PROVEN 21 Dec 2026/);
  assert.doesNotMatch(r.mcp.authenticatedToolsList, /NOT proven/);
});

test('checklist docs guard: check:docs enforces clean-site + no-overclaim wording', () => {
  const r = checkConsistency(process.cwd());
  assert.equal(r.ok, true, r.problems.join('; '));
});
