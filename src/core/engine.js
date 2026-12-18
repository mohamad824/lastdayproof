// LastDayProof deterministic core. Prove every access died on the last day.
// Zero dependencies. The model explains; these rules decide.
import { createHash } from 'node:crypto';

export const POLICY_VERSION = 'lastdayproof.policy/v2';
export const VERDICTS = ['SEALED','OPEN','UNVERIFIED','RESURRECTED'];

export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}
export const sha256 = s => createHash('sha256').update(s).digest('hex');

// Each surface must report access === 'revoked' from a readable source.
const SURFACES = [
  ['jira_access_revoked', 'jira', 'Jira product access'],
  ['confluence_access_revoked', 'confluence', 'Confluence product access'],
  ['groups_removed', 'groups', 'Group memberships'],
  ['api_tokens_revoked', 'apiTokens', 'API tokens'],
  ['assigned_issues_cleared', 'assignedIssues', 'Assigned issues'],
  ['watchers_removed', 'watchers', 'Issue watchers'],
  ['shared_pages_unshared', 'sharedPages', 'Shared Confluence pages'],
  ['team_memberships_removed', 'teams', 'Teamwork Graph teams'],
  ['goal_ownership_transferred', 'goals', 'Goal ownership'],
  ['automation_rules_disabled', 'automation', 'Automation rules owned'],
];

export function evaluateExit(record, checkTime, unavailableSources = []) {
  const rules = [];
  const add = (key, pass, detail) => rules.push({ key, pass: !!pass, detail });
  const t = checkTime ? Date.parse(checkTime) : NaN;
  add('check_time_supplied', Number.isFinite(t),
    Number.isFinite(t) ? `checked at ${checkTime}` : 'no valid check time supplied');
  add('employment_ended', record?.employmentStatus === 'ended' &&
      Number.isFinite(Date.parse(record?.lastDay)) && Date.parse(record.lastDay) <= t,
    `status=${record?.employmentStatus} lastDay=${record?.lastDay}`);
  add('identity_bound', !!record?.employee?.accountId && !!record?.employee?.name,
    record?.employee ? `${record.employee.name} (${record.employee.accountId})` : 'no employee identity');
  for (const [key, field, label] of SURFACES) {
    const s = record?.surfaces?.[field];
    const status = s?.status || (s?.access === 'revoked' ? 'verified' : s ? 'open' : 'unavailable');
    add(key, status === 'verified',
      s ? `${label}: ${status}${s.detail ? ' — ' + s.detail : ''} [${s.source || 'snapshot'}${s.checkedAt ? ' @ ' + s.checkedAt : ''}]`
        : `${label}: unavailable — no evidence`);
  }
  add('manager_attested', record?.attestation?.by && record.attestation.by !== record?.employee?.accountId,
    record?.attestation ? `attested by ${record.attestation.by}` : 'no manager attestation');
  add('separation_of_duties', !!record?.attestation?.by && !!record?.revokedBy &&
      record.attestation.by !== record.revokedBy && record.revokedBy !== record?.employee?.accountId,
    `revokedBy=${record?.revokedBy} attestedBy=${record?.attestation?.by}`);
  add('evidence_fresh', Number.isFinite(Date.parse(record?.evidenceAt)) &&
      t - Date.parse(record.evidenceAt) <= 7 * 864e5,
    `evidence at ${record?.evidenceAt}`);
  const failed = rules.filter(r => !r.pass);
  // Fail-closed: an unreadable required source can never justify SEALED.
  const surfaceFailed = SURFACES.some(([k, field]) =>
    record?.surfaces?.[field]?.status === 'open' ||
    (record?.surfaces?.[field] && !record.surfaces[field].status && record.surfaces[field].access !== 'revoked'));
  const surfaceUnavailable = SURFACES.some(([, field]) =>
    record?.surfaces?.[field]?.status === 'unavailable') || unavailableSources.length > 0;
  const onlyStaleProof = failed.length === 1 && failed[0].key === 'evidence_fresh';
  let verdict;
  if (!Number.isFinite(t)) verdict = 'UNVERIFIED';
  else if (record?.previouslySealed && surfaceFailed) verdict = 'RESURRECTED';
  else if (onlyStaleProof) verdict = 'UNVERIFIED'; // proof expired: re-proof, never SEALED
  else if (surfaceFailed) verdict = 'OPEN';
  else if (surfaceUnavailable) verdict = 'UNVERIFIED';
  else if (failed.length) verdict = 'OPEN';
  else verdict = 'SEALED';
  const contextHash = sha256(canonical({ record, checkTime, unavailableSources }));
  const receipt = {
    exitId: record?.id, verdict, rules, failedRules: failed.map(r => r.key),
    contextHash, policyVersion: POLICY_VERSION, checkTime: checkTime || null,
    unavailableSources, source: record?.source || 'live',
    evidenceDigest: sha256(canonical(record?.surfaces || {})),
    evidenceAt: record?.evidenceAt || null,
    scope: 'SEALED covers only the verified inventory surfaces in this receipt; hash chain proves integrity, not source truth.',
    scenario: record?.scenario || null,
    sources: Object.entries(record?.surfaces || {}).map(([surface, s]) => ({
      surface, status: s.status || (s.access === 'revoked' ? 'verified' : 'open'),
      detail: s.detail || null, source: s.source || 'snapshot',
      checkedAt: s.checkedAt || null, evidence: s.evidence || null })),
  };
  receipt.hash = sha256(canonical(receipt));
  return { verdict, rules, failedRules: receipt.failedRules, receipt,
    replayBundle: { record, checkTime, unavailableSources } };
}

export function replayDecision(bundle, receipt) {
  const again = evaluateExit(bundle.record, bundle.checkTime, bundle.unavailableSources);
  return { match: again.verdict === receipt.verdict &&
      again.receipt.contextHash === receipt.contextHash &&
      receipt.policyVersion === POLICY_VERSION,
    verdict: again.verdict, contextHash: again.receipt.contextHash };
}

export function chainReceipt(receipt, prevHash) {
  const chained = { ...receipt, prevHash: prevHash || null };
  chained.hash = sha256(canonical({ ...chained, hash: undefined }));
  return chained;
}
export function verifyChain(receipts) {
  let prev = null; const results = [];
  for (const r of receipts) {
    const expect = sha256(canonical({ ...r, hash: undefined }));
    const ok = expect === r.hash && (r.prevHash || null) === prev;
    results.push({ hash: r.hash, verdict: r.verdict, ok });
    prev = r.hash;
  }
  return { ok: results.every(r => r.ok), count: receipts.length, results };
}

// --- Differentiation vs offboarding/IGA automation ---
export const PROOF_TTL_MS = 7 * 864e5;
export const RISK_WEIGHTS = { apiTokens: 100, jira: 90, groups: 80, automation: 70,
  confluence: 60, teams: 50, sharedPages: 40, goals: 30, assignedIssues: 20, watchers: 10 };
export function riskRankedOpen(record) {
  return Object.entries(record?.surfaces || {})
    .filter(([, s]) => s.access !== 'revoked')
    .map(([surface, s]) => ({ surface, risk: RISK_WEIGHTS[surface] || 0, detail: s.detail }))
    .sort((a, b) => b.risk - a.risk);
}
export function proofStatus(receipt, atIso) {
  if (!receipt || receipt.verdict !== 'SEALED') return { status: 'NOT_SEALED' };
  const age = Date.parse(atIso) - Date.parse(receipt.checkTime);
  return age <= PROOF_TTL_MS
    ? { status: 'SEALED_VALID', expiresAt: new Date(Date.parse(receipt.checkTime) + PROOF_TTL_MS).toISOString() }
    : { status: 'PROOF_EXPIRED', note: 'SEALED proof expired; re-proof required. Old receipt cannot be reused.' };
}
// Access Resurrection Watch: recheck after SEALED; any live surface alarms.
export function resurrectionWatch(sealedReceipt, record, checkTime) {
  const now = evaluateExit(record, checkTime, record.unavailable || []);
  if (sealedReceipt?.verdict === 'SEALED' && now.verdict === 'OPEN')
    return { status: 'RESURRECTED', verdict: 'RESURRECTED', failedRules: now.failedRules,
      riskRanked: riskRankedOpen(record),
      note: 'Access came back after SEALED. Alarm: old receipt is void, revoke again and re-proof.' };
  return { status: now.verdict === 'SEALED' ? 'STILL_SEALED' : now.verdict,
    verdict: now.verdict, failedRules: now.failedRules, riskRanked: riskRankedOpen(record) };
}
