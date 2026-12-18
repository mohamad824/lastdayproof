// Seed exit record + Judge Demo Mode scenarios (labelled demo-scenario).
const revoked = detail => ({ status: 'verified', access: 'revoked', detail, source: 'demo-scenario', checkedAt: '2026-12-18T09:00:00.000Z' });
const open = detail => ({ status: 'open', access: 'active', detail, source: 'demo-scenario', checkedAt: '2026-12-18T09:00:00.000Z' });

export function baseRecord() {
  return {
    id: 'EXIT-2026-118', source: 'live',
    employee: { name: 'Rina Prameswari', accountId: 'user:rina-p', email: 'rina.prameswari@example.com', department: 'Finance Operations' },
    employmentStatus: 'ended', lastDay: '2026-12-15T17:00:00.000Z',
    evidenceAt: '2026-12-18T09:00:00.000Z',
    attestation: { by: 'user:m-zul', at: '2026-12-16T10:00:00.000Z' }, revokedBy: 'user:it-admin',
    issueKey: 'KAN-4',
    lineage: [
      { at: '2026-12-01T09:00:00.000Z', event: 'offboarding_opened', ref: 'EXIT-2026-118', by: 'user:hr-ops' },
      { at: '2026-12-15T17:00:00.000Z', event: 'last_day', ref: 'user:rina-p', by: 'user:hr-ops' },
      { at: '2026-12-16T10:00:00.000Z', event: 'manager_attested', ref: 'EXIT-2026-118', by: 'user:m-zul' },
    ],
    surfaces: {
      jira: revoked('product access removed'), confluence: revoked('product access removed'),
      groups: revoked('0 groups'), apiTokens: open('1 API token still active'),
      assignedIssues: revoked('0 assigned'), watchers: revoked('0 watching'),
      sharedPages: revoked('0 shared pages'), teams: revoked('0 teams'),
      goals: revoked('ownership transferred'), automation: revoked('0 automation rules, filters, dashboards owned'),
      shadowIdentities: revoked('0 duplicate/alias accounts found'),
      sessionsDevices: revoked('0 active sessions, refresh tokens revoked, 0 trusted devices'),
      credentialExposure: revoked('0 exposed credentials in authorized secret-manager/IdP connector'),
      delegatedAccess: revoked('0 delegations, impersonation, shared mailbox or proxy access'),
    },
  };
}

export const SCENARIOS = {
  'token-open': r => r, // initial: one API token still active -> OPEN
  'all-revoked': r => { r.surfaces.apiTokens = revoked('0 tokens'); return r; },
  'team-still-member': r => { r.surfaces.apiTokens = revoked('0 tokens');
    r.surfaces.teams = open('still in Finance Operations team'); return r; },
  'unreadable-source': r => { r.surfaces.apiTokens = revoked('0 tokens');
    r.surfaces.confluence = { status: 'unavailable', access: 'unknown', detail: 'Confluence unreadable', source: 'demo-scenario', checkedAt: '2026-12-18T09:00:00.000Z' };
    r.unavailable = ['confluence']; return r; },
  'resurrected': r => { r.previouslySealed = true; r.surfaces.apiTokens = open('new API token created after SEALED'); return r; },
  'proof-expired': r => { r.surfaces.apiTokens = revoked('0 tokens');
    r.evidenceAt = '2026-12-01T09:00:00.000Z'; return r; },
  'orphan-automation': r => { r.surfaces.apiTokens = revoked('0 tokens');
    r.surfaces.automation = open('2 filters + 1 dashboard + 1 automation rule still owned by leaver'); return r; },
  'shadow-identity': r => { r.surfaces.apiTokens = revoked('0 tokens');
    r.surfaces.shadowIdentities = open('active duplicate account rina.p2@example.com (different username, same person)'); return r; },
  'session-alive': r => { r.surfaces.apiTokens = revoked('0 tokens');
    r.surfaces.sessionsDevices = open('1 active session + 1 trusted device still valid after last day'); return r; },
  'credential-exposed': r => { r.surfaces.apiTokens = revoked('0 tokens');
    r.surfaces.credentialExposure = open('2 company credentials still linked in authorized secret manager (values never stored)'); return r; },
  'delegated-access': r => { r.surfaces.apiTokens = revoked('0 tokens');
    r.surfaces.delegatedAccess = open('shared mailbox delegation + delegated admin still active'); return r; },
  'reset': r => r,
};
export function demoRecord(key) {
  const r = baseRecord();
  r.id = 'EXIT-DEMO-JUDGE'; r.source = 'demo-scenario';
  r.scenario = SCENARIOS[key] ? key : 'token-open';
  return (SCENARIOS[r.scenario] || SCENARIOS['token-open'])(r);
}
