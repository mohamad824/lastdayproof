// Seed exit record + Judge Demo Mode scenarios (labelled demo-scenario).
const revoked = detail => ({ status: 'verified', access: 'revoked', detail, source: 'demo-scenario', checkedAt: '2026-12-18T09:00:00.000Z' });
const open = detail => ({ status: 'open', access: 'active', detail, source: 'demo-scenario', checkedAt: '2026-12-18T09:00:00.000Z' });
// Demo completeness attestation (labelled demo-scenario): empty inventory
// still needs completeness proof before verified, even in demo.
const demoComplete = itemCount => ({ complete: true, method: 'demo-scenario inventory',
  inventoryScope: 'demo-scenario', itemCount, attestedAt: '2026-12-18T09:00:00.000Z', attestor: 'demo-scenario' });
const tokensRevoked = () => ({ ...revoked('0 tokens, inventory complete (demo)'),
  evidence: { items: [], completeness: demoComplete(0) } });
// Alternate-path sequence (labelled demo): the PRIMARY account is revoked,
// but access survives through a shadow identity still in a privileged
// group plus delegated/shared-mailbox grants. A revocation REQUEST is
// recorded on the record; it is never proof — only re-check evidence is.
const revocationRequest = () => ({ status: 'requested', via: 'Jira comment',
  note: 'Revocation was REQUESTED only. A request is not proof of revocation; the verdict comes from re-check evidence on every surface.' });
const shadowAlternateOpen = () => ({ ...open('primary account revoked, but 1 active shadow-identity candidate still reachable and still in group finance-approvers: Rina Prameswari <rina.p2@example.com> [confidence=high; exact display name + same email local-part pattern; candidate only, human identity review required — alternate path cannot be proven dead]'),
  evidence: { identities: [{ identity: { accountId: 'user:rina-p2', displayName: 'Rina Prameswari', emailAddress: 'rina.p2@example.com', active: true, groups: ['finance-approvers'] },
    relationshipEvidence: ['exact display name, different email (namesakes possible)', 'shadow candidate still in group finance-approvers after primary account was removed from all groups'],
    confidence: 'high', source: 'demo-scenario', verificationStatus: 'active-candidate',
    conclusion: 'candidate only — similarity does not prove same person; OPEN until reviewed and removed' }],
    searched: ['rina.prameswari@example.com'] } });
const delegatedAlternateOpen = () => ({ ...open('primary account revoked, but 2 delegated grants still live: shared_mailbox send-as [indirect], delegated_admin [direct]'),
  evidence: { direct: 1, indirect: 1, items: [
    { type: 'shared_mailbox', grantor: 'finance@example.com', grantee: 'rina.prameswari@example.com', asset: 'mailbox:finance', permission: 'send-as', expiresAt: null, accessPath: 'indirect', status: 'active' },
    { type: 'delegated_admin', grantor: 'it-admin@example.com', grantee: 'rina.prameswari@example.com', asset: 'admin:confluence', permission: 'admin', expiresAt: '2027-01-01T00:00:00.000Z', accessPath: 'direct', status: 'active' } ] } });
const alternatePathOpen = r => {
  r.surfaces.jira = revoked('primary account product access removed (demo)');
  r.surfaces.confluence = revoked('primary account product access removed (demo)');
  r.surfaces.groups = revoked('primary account removed from all groups: 0 groups (demo)');
  r.surfaces.apiTokens = tokensRevoked();
  r.surfaces.shadowIdentities = shadowAlternateOpen();
  r.surfaces.delegatedAccess = delegatedAlternateOpen();
  r.revocationRequest = revocationRequest();
  return r;
};
const alternatePathRevoked = r => {
  alternatePathOpen(r);
  r.surfaces.shadowIdentities = { ...revoked('alternate path closed: shadow candidate disabled, removed from finance-approvers, and re-read verified absent; 0 active duplicate/alias candidates (demo)'),
    evidence: { identities: [], searched: ['rina.prameswari@example.com', 'rina.p2@example.com'] } };
  r.surfaces.delegatedAccess = { ...revoked('alternate path closed: both delegated grants revoked with revocation proof and re-read verified; 0 direct or indirect grants live, inventory complete (demo)'),
    evidence: { direct: 0, indirect: 0, completeness: demoComplete(2), items: [
      { type: 'shared_mailbox', grantor: 'finance@example.com', grantee: 'rina.prameswari@example.com', asset: 'mailbox:finance', permission: 'send-as', expiresAt: null, accessPath: 'indirect', status: 'revoked', revocationProof: 'demo re-check: grant absent from mailbox delegation list' },
      { type: 'delegated_admin', grantor: 'it-admin@example.com', grantee: 'rina.prameswari@example.com', asset: 'admin:confluence', permission: 'admin', expiresAt: '2027-01-01T00:00:00.000Z', accessPath: 'direct', status: 'revoked', revocationProof: 'demo re-check: grant absent from admin delegation list' } ] } };
  return r;
};

export function baseRecord() {
  return {
    id: 'EXIT-2026-118', source: 'live',
    employee: { name: 'Rina Prameswari', accountId: 'user:rina-p', email: 'rina.prameswari@example.com', department: 'Finance Operations' },
    employmentStatus: 'ended', lastDay: '2026-12-15T17:00:00.000Z',
    evidenceAt: '2026-12-18T09:00:00.000Z',
    attestation: { by: 'user:manager', at: '2026-12-16T10:00:00.000Z' }, revokedBy: 'user:it-admin',
    issueKey: 'DEMO-1',
    lineage: [
      { at: '2026-12-01T09:00:00.000Z', event: 'offboarding_opened', ref: 'EXIT-2026-118', by: 'user:hr-ops' },
      { at: '2026-12-15T17:00:00.000Z', event: 'last_day', ref: 'user:rina-p', by: 'user:hr-ops' },
      { at: '2026-12-16T10:00:00.000Z', event: 'manager_attested', ref: 'EXIT-2026-118', by: 'user:manager' },
    ],
    surfaces: {
      jira: revoked('product access removed'), confluence: revoked('product access removed'),
      groups: revoked('0 groups'), apiTokens: open('1 API token still active'),
      assignedIssues: revoked('0 assigned'), watchers: revoked('0 watching'),
      sharedPages: revoked('0 shared pages'), teams: revoked('0 teams'),
      goals: revoked('ownership transferred'), automation: { ...revoked('0 automation rules, filters, dashboards owned, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } },
      shadowIdentities: { ...revoked('identity correlation found no active duplicate/alias candidate'),
        evidence: { identities: [], searched: ['rina.prameswari@example.com'] } },
      sessionsDevices: { ...revoked('all inventoried session types REVOKED via authoritative IdP evidence (demo)'),
        evidence: { completeness: demoComplete(5),
          items: ['active_session','refresh_token','trusted_device','persistent_login','personal_access_token']
            .map(type => ({ type, status: 'REVOKED' })) } },
      credentialExposure: { ...revoked('0 live credentials, inventory complete (demo); metadata only, no secret value stored'),
        evidence: { items: [], completeness: demoComplete(0) } },
      delegatedAccess: { ...revoked('0 direct or indirect delegations with revocation proof, inventory complete (demo)'),
        evidence: { items: [], direct: 0, indirect: 0, completeness: demoComplete(0) } },
    },
  };
}

export const SCENARIOS = {
  'token-open': r => r, // initial: one API token still active -> OPEN
  'all-revoked': r => { r.surfaces.apiTokens = { ...revoked('0 tokens, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } }; return r; },
  'team-still-member': r => { r.surfaces.apiTokens = { ...revoked('0 tokens, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } };
    r.surfaces.teams = open('still in Finance Operations team'); return r; },
  'unreadable-source': r => { r.surfaces.apiTokens = { ...revoked('0 tokens, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } };
    r.surfaces.confluence = { status: 'unavailable', access: 'unknown', detail: 'Confluence unreadable', source: 'demo-scenario', checkedAt: '2026-12-18T09:00:00.000Z' };
    r.unavailable = ['confluence']; return r; },
  'resurrected': r => { r.previouslySealed = true; r.surfaces.apiTokens = open('new API token created after SEALED'); return r; },
  'proof-expired': r => { r.surfaces.apiTokens = { ...revoked('0 tokens, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } };
    r.evidenceAt = '2026-12-01T09:00:00.000Z'; return r; },
  'orphan-automation': r => { r.surfaces.apiTokens = { ...revoked('0 tokens, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } };
    r.surfaces.automation = open('2 filters + 1 dashboard + 1 automation rule still owned by leaver'); return r; },
  'shadow-identity': r => { r.surfaces.apiTokens = { ...revoked('0 tokens, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } };
    r.surfaces.shadowIdentities = { ...open('1 active shadow-identity candidate, not proven same person: Rina Prameswari <rina.p2@example.com> [confidence=medium; exact display name, different email]'),
      evidence: { identities: [{ identity: { accountId: 'user:rina-p2', displayName: 'Rina Prameswari', emailAddress: 'rina.p2@example.com', active: true },
        relationshipEvidence: ['exact display name, different email (namesakes possible)'], confidence: 'medium',
        source: 'demo-scenario', verificationStatus: 'active-candidate',
        conclusion: 'candidate only — similarity does not prove same person' }], searched: ['rina.prameswari@example.com'] } }; return r; },
  'session-alive': r => { r.surfaces.apiTokens = { ...revoked('0 tokens, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } };
    r.surfaces.sessionsDevices = { ...open('ACTIVE active_session, trusted_device via authoritative IdP evidence'),
      evidence: { items: [{ type: 'active_session', status: 'ACTIVE' }, { type: 'trusted_device', status: 'ACTIVE' },
        { type: 'refresh_token', status: 'REVOKED' }, { type: 'persistent_login', status: 'REVOKED' },
        { type: 'personal_access_token', status: 'UNVERIFIED' }] } }; return r; },
  'credential-exposed': r => { r.surfaces.apiTokens = { ...revoked('0 tokens, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } };
    r.surfaces.credentialExposure = { ...open('2 reliably attributed credentials still live (metadata only, no secret value stored)'),
      evidence: { items: [
        { id: 'key-1', name: 'deploy-ssh', type: 'ssh_key', owner: 'rina.prameswari', status: 'active', permission: 'read', location: 'vault/prod', attribution: 'reliable' },
        { id: 'key-2', name: 'ci-api-key', type: 'api_key', owner: 'rina.prameswari', status: 'active', permission: 'write', location: 'secret-manager/ci', attribution: 'reliable' } ] } }; return r; },
  'delegated-access': r => { r.surfaces.apiTokens = { ...revoked('0 tokens, inventory complete (demo)'), evidence: { items: [], completeness: demoComplete(0) } };
    r.surfaces.delegatedAccess = { ...open('2 live grants: shared_mailbox [indirect], delegated_admin [direct]'),
      evidence: { direct: 1, indirect: 1, items: [
        { type: 'shared_mailbox', grantor: 'finance@example.com', grantee: 'rina.prameswari@example.com', asset: 'mailbox:finance', permission: 'send-as', expiresAt: null, accessPath: 'indirect', status: 'active' },
        { type: 'delegated_admin', grantor: 'it-admin@example.com', grantee: 'rina.prameswari@example.com', asset: 'admin:confluence', permission: 'admin', expiresAt: '2027-01-01T00:00:00.000Z', accessPath: 'direct', status: 'active' } ] } }; return r; },
  // Screenshot sequence: main account revoked, alternate path alive.
  // 1) alternate-path-open -> OPEN (19/21): jira/confluence/groups/tokens
  //    verified revoked, shadow identity (in finance-approvers) + delegated
  //    grants still active; the recorded revocation REQUEST proves nothing.
  // 2) alternate-path-resurrected -> RESURRECTED: same alternate path back
  //    after a previous SEALED; old receipt void.
  // 3) alternate-path-revoked -> SEALED (21/21, demo): alternate path
  //    actually revoked AND re-read verified, every critical surface proven.
  // 4) alternate-path-revoked-unverified -> UNVERIFIED (20/21): alternate
  //    path revoked, but sessionsDevices has no signed IdP evidence, so the
  //    honest improvement stops at UNVERIFIED — never SEALED.
  'alternate-path-open': r => alternatePathOpen(r),
  'alternate-path-resurrected': r => { r.previouslySealed = true; return alternatePathOpen(r); },
  'alternate-path-revoked': r => alternatePathRevoked(r),
  'alternate-path-revoked-unverified': r => { alternatePathRevoked(r);
    r.surfaces.sessionsDevices = { status: 'unavailable', access: 'unknown',
      detail: 'no signed IdP session/device evidence: existing sessions, refresh tokens and trusted devices cannot be proven revoked (demo boundary, same as live without IdP credentials)',
      source: 'demo-scenario', checkedAt: '2026-12-18T09:00:00.000Z' };
    r.unavailable = ['sessionsDevices']; return r; },
  // Hash-chain honesty demo: the (labelled demo) source LIES — it reports
  // every surface revoked while ground truth has a live API token. The
  // verdict follows the source (SEALED, wrong) and the receipt chain still
  // VERIFIES, because a hash chain proves receipt integrity/order, NOT
  // source truth. Only independent re-checks catch a wrong source.
  'receipt-valid-source-wrong': r => {
    r.surfaces.apiTokens = { ...revoked('source reported 0 tokens, inventory complete (demo source is WRONG)'),
      evidence: { items: [], completeness: demoComplete(0) } };
    r.groundTruth = { apiTokens: 'open — 1 API token still active in reality (demo ground truth)',
      note: 'Receipt chain VERIFIED proves integrity, not source truth. This SEALED verdict is wrong because the source lied; an independent re-check against the real API is what catches it.' };
    return r; },
  'reset': r => r,
};
// Demo evidence is stamped at run time so Judge Demo Mode stays fresh
// whenever judges open it; only proof-expired is deliberately stale.
export function demoRecord(key, atIso = new Date().toISOString()) {
  const r = baseRecord();
  r.id = 'EXIT-DEMO-JUDGE'; r.source = 'demo-scenario';
  r.scenario = SCENARIOS[key] ? key : 'token-open';
  const rec = (SCENARIOS[r.scenario] || SCENARIOS['token-open'])(r);
  rec.evidenceAt = r.scenario === 'proof-expired'
    ? new Date(Date.parse(atIso) - 17 * 864e5).toISOString() : atIso;
  for (const s of Object.values(rec.surfaces)) { s.checkedAt = atIso;
    if (s.evidence?.completeness) s.evidence.completeness.attestedAt =
      r.scenario === 'proof-expired' ? rec.evidenceAt : atIso; }
  return rec;
}
