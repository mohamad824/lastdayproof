// LastDayProof deterministic core. Fail-closed proof that every
// critical-baseline access surface in scope died on the last day: SEALED
// only when each is verified revoked; unproven is UNVERIFIED, alive OPEN.
// Zero dependencies. The model explains; these rules decide.
import { createHash } from 'node:crypto';

export const POLICY_VERSION = 'lastdayproof.policy/v5';
export const VERDICTS = ['SEALED','OPEN','UNVERIFIED','RESURRECTED'];

export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}
// Integrity digest for receipt/evidence hash-chaining (21 Dec 2026,
// CodeQL js/insufficient-password-hash triage): SHA-256 over canonical
// non-secret evidence/receipt metadata. This is NOT password storage
// and never hashes a password or credential value — secret-bearing
// fields are stripped before evidence reaches the engine
// (stripSecrets in detectors.js), and the only password storage in
// this repo (local test IdP) uses scrypt. A fast hash is the correct
// primitive here: the digest must be deterministic and publicly
// recomputable so any verifier can check receipt integrity/order.
export const integrityDigest = s =>
  createHash('sha256').update(s).digest('hex');
// Back-compat alias for existing importers; same integrity digest.
export const sha256 = integrityDigest;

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
  ['shadow_identities_cleared', 'shadowIdentities', 'Shadow identities (duplicate/alias accounts)'],
  ['sessions_devices_revoked', 'sessionsDevices', 'Sessions, refresh tokens and trusted devices'],
  ['credential_exposure_cleared', 'credentialExposure', 'Credential exposure (secret manager / IdP)'],
  ['delegated_access_removed', 'delegatedAccess', 'Delegated / impersonation / shared-mailbox access'],
];

export const ALL_SURFACES = SURFACES.map(([, field]) => field);
// C: mandatory critical baseline. These identity/access-bearing surfaces can
// NEVER be excluded to obtain SEALED; excluding any caps the verdict at
// UNVERIFIED (or OPEN/RESURRECTED if in-scope access is alive). Only
// non-critical surfaces may be scoped out, transparently, and still seal.
export const CRITICAL_SURFACES = ['jira','confluence','groups','apiTokens','automation',
  'shadowIdentities','sessionsDevices','credentialExposure','delegatedAccess'];
export const NON_CRITICAL_SURFACES = ALL_SURFACES.filter(f => !CRITICAL_SURFACES.includes(f));
// Surfaces proven by external evidence (no Forge API): verified/open claims
// require a signature+digest audit from an authenticated connector, and
// credential/delegated verified additionally requires completeness proof.
// Demo-scenario surfaces are labelled simulation, exempt from signature
// audit but NOT from completeness.
export const EXTERNAL_SURFACES = ['apiTokens','automation','sessionsDevices','credentialExposure','delegatedAccess'];
export function effectiveSurface(record, field) {
  const s = record?.surfaces?.[field];
  if (!s) return s;
  const status = s.status || (s.access === 'revoked' ? 'verified' : 'open');
  if (!EXTERNAL_SURFACES.includes(field) || !['verified','open'].includes(status)) return s;
  const audit = s.evidence?.audit;
  if (s.source !== 'demo-scenario' &&
      !(audit?.signatureVerified === true && audit?.digestVerified === true && audit?.connectorId))
    return { ...s, status: 'unavailable', access: 'unknown',
      detail: `${s.detail || field} — REJECTED: external-evidence claim without signature+digest audit from an authenticated connector (digest alone does not prove origin); UNVERIFIED` };
  if (status === 'verified' && ['credentialExposure','delegatedAccess','sessionsDevices','apiTokens','automation'].includes(field) &&
      s.evidence?.completeness?.complete !== true)
    return { ...s, status: 'unavailable', access: 'unknown',
      detail: `${s.detail || field} — REJECTED: inventory completeness not proven (empty/partial inventory alone proves nothing); UNVERIFIED` };
  return s;
}
// Scoped SEALED: verdict covers ONLY surfaces explicitly in record.scope.included.
// Surfaces outside scope are listed excluded with a reason and are never claimed
// checked. No scope on the record = every surface in scope (fail-closed default),
// so token/automation unavailable then yields UNVERIFIED, never SEALED.
export function normalizeScope(record) {
  const inc = record?.scope?.included;
  if (!Array.isArray(inc) || !inc.length)
    return { included: [...ALL_SURFACES], excluded: [], criticalExcluded: [] };
  const included = ALL_SURFACES.filter(f => inc.includes(f));
  // A scope naming no real surface must never seal vacuously: fail closed
  // by putting every surface back in scope.
  if (!included.length) return { included: [...ALL_SURFACES], excluded: [], criticalExcluded: [] };
  const reasons = {};
  for (const e of record.scope.excluded || [])
    if (e && typeof e === 'object') reasons[e.surface] = e.reason;
  const excluded = ALL_SURFACES.filter(f => !included.includes(f)).map(surface => ({
    surface, status: 'excluded',
    reason: reasons[surface] || 'excluded by exit record scope; not checked, no claim made',
  }));
  const criticalExcluded = CRITICAL_SURFACES.filter(f => !included.includes(f));
  return { included, excluded, criticalExcluded };
}

export function evaluateExit(record, checkTime, unavailableSources = []) {
  const scope = normalizeScope(record);
  unavailableSources = (unavailableSources || []).filter(f => scope.included.includes(f));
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
  add('critical_scope_baseline', scope.criticalExcluded.length === 0,
    scope.criticalExcluded.length === 0
      ? `all critical surfaces in scope (${CRITICAL_SURFACES.join(', ')})`
      : `critical surface(s) excluded: ${scope.criticalExcluded.join(', ')} — SEALED impossible; verdict capped at UNVERIFIED/OPEN. Critical baseline cannot be scoped out`);
  for (const [key, field, label] of SURFACES.filter(([, f]) => scope.included.includes(f))) {
    const s = effectiveSurface(record, field);
    const status = s?.status || (s?.access === 'revoked' ? 'verified' : s ? 'open' : 'unavailable');
    add(key, status === 'verified' && s?.access !== 'active', // inconsistent verified+active never passes
      s ? `${label}: ${status}${s.detail ? ' — ' + s.detail : ''} [${s.source || 'snapshot'}${s.checkedAt ? ' @ ' + s.checkedAt : ''}]`
        : `${label}: unavailable — no evidence`);
  }
  add('manager_attested', record?.attestation?.by && record.attestation.by !== record?.employee?.accountId,
    record?.attestation ? `attested by ${record.attestation.by}` : 'no manager attestation');
  add('separation_of_duties', !!record?.attestation?.by && !!record?.revokedBy &&
      record.attestation.by !== record.revokedBy && record.revokedBy !== record?.employee?.accountId,
    `revokedBy=${record?.revokedBy} attestedBy=${record?.attestation?.by}`);
  add('evidence_fresh', Number.isFinite(Date.parse(record?.evidenceAt)) &&
      Date.parse(record.evidenceAt) <= t &&
      t - Date.parse(record.evidenceAt) <= 7 * 864e5,
    `evidence at ${record?.evidenceAt}`);
  const failed = rules.filter(r => !r.pass);
  // Fail-closed: an unreadable required source can never justify SEALED.
  const inScope = SURFACES.filter(([, f]) => scope.included.includes(f));
  const eff = field => effectiveSurface(record, field);
  const surfaceFailed = inScope.some(([k, field]) =>
    eff(field)?.status === 'open' || eff(field)?.access === 'active' ||
    (eff(field) && !eff(field).status && eff(field).access !== 'revoked'));
  const surfaceUnavailable = inScope.some(([, field]) =>
    !eff(field) || eff(field).status === 'unavailable')
    || unavailableSources.length > 0 || scope.criticalExcluded.length > 0;
  const onlyStaleProof = failed.length === 1 && failed[0].key === 'evidence_fresh';
  let verdict;
  if (!Number.isFinite(t)) verdict = 'UNVERIFIED';
  else if (record?.previouslySealed && surfaceFailed) verdict = 'RESURRECTED';
  else if (onlyStaleProof) verdict = 'UNVERIFIED'; // proof expired: re-proof, never SEALED
  else if (surfaceFailed) verdict = 'OPEN';
  else if (surfaceUnavailable) verdict = 'UNVERIFIED';
  else if (failed.length) verdict = 'OPEN';
  else verdict = 'SEALED';
  const contextHash = integrityDigest(canonical({ record, checkTime, unavailableSources }));
  const receipt = {
    exitId: record?.id, verdict, rules, failedRules: failed.map(r => r.key),
    contextHash, policyVersion: POLICY_VERSION, checkTime: checkTime || null,
    unavailableSources, source: record?.source || 'live',
    evidenceDigest: integrityDigest(canonical(record?.surfaces || {})),
    evidenceAt: record?.evidenceAt || null,
    scope: { included: scope.included, excluded: scope.excluded,
      criticalBaseline: CRITICAL_SURFACES, criticalExcluded: scope.criticalExcluded,
      statement: 'SEALED requires every critical-baseline surface in scope and verified; excluding a critical surface caps the verdict at UNVERIFIED/OPEN. Only non-critical excluded surfaces were not checked and no claim is made about them. External-evidence surfaces require signature+digest audit and inventory-completeness proof. Hash chain proves integrity, not source truth.' },
    scenario: record?.scenario || null,
    sources: [
      ...scope.included.map(surface => { const s = effectiveSurface(record, surface);
        return { surface, status: s?.status || (s?.access === 'revoked' ? 'verified' : s ? 'open' : 'unavailable'),
          detail: s?.detail || 'no evidence', source: s?.source || 'none',
          checkedAt: s?.checkedAt || null, evidence: s?.evidence || null }; }),
      ...scope.excluded.map(e => ({ surface: e.surface, status: 'excluded',
        detail: e.reason, source: 'scope', checkedAt: null, evidence: null })),
    ],
  };
  receipt.hash = integrityDigest(canonical(receipt));
  return { verdict, rules, failedRules: receipt.failedRules, receipt,
    replayBundle: { record, checkTime, unavailableSources } };
}

// Receipt hash integrity: chained receipts hash with prevHash included and
// hash undefined; a fresh evaluateExit receipt hashes without a hash field.
// Accept exactly those two constructions, nothing else.
export function receiptHashValid(receipt) {
  if (!receipt?.hash) return false;
  const { hash, ...rest } = receipt;
  return hash === integrityDigest(canonical({ ...receipt, hash: undefined })) ||
    hash === integrityDigest(canonical(rest));
}
export function replayDecision(bundle, receipt) {
  const again = evaluateExit(bundle.record, bundle.checkTime, bundle.unavailableSources);
  return { match: receiptHashValid(receipt) &&
      again.verdict === receipt.verdict &&
      again.receipt.contextHash === receipt.contextHash &&
      receipt.policyVersion === POLICY_VERSION,
    verdict: again.verdict, contextHash: again.receipt.contextHash };
}

export function chainReceipt(receipt, prevHash) {
  const chained = { ...receipt, prevHash: prevHash || null };
  chained.hash = integrityDigest(canonical({ ...chained, hash: undefined }));
  return chained;
}
export function verifyChain(receipts) {
  // An empty chain proves nothing: never report VERIFIED for zero
  // receipts (a deleted/truncated-to-empty chain must fail closed).
  if (!Array.isArray(receipts) || receipts.length === 0)
    return { ok: false, count: 0, results: [] };
  let prev = null; const results = [];
  for (const r of receipts) {
    const ok = receiptHashValid(r) && (r.prevHash || null) === prev;
    results.push({ hash: r.hash, verdict: r.verdict, ok });
    prev = r.hash;
  }
  return { ok: results.every(r => r.ok), count: receipts.length, results };
}

// --- Differentiation vs offboarding/IGA automation ---
export const PROOF_TTL_MS = 7 * 864e5;
export const RISK_WEIGHTS = { credentialExposure: 110, sessionsDevices: 105, apiTokens: 100, delegatedAccess: 95, shadowIdentities: 92, jira: 90, groups: 80, automation: 70,
  confluence: 60, teams: 50, sharedPages: 40, goals: 30, assignedIssues: 20, watchers: 10 };
export function riskRankedOpen(record) {
  const { included } = normalizeScope(record);
  return Object.keys(record?.surfaces || {})
    .filter(surface => included.includes(surface))
    .map(surface => [surface, effectiveSurface(record, surface)])
    .filter(([, s]) => s && (s.status === 'open' || (!s.status && s.access && s.access !== 'revoked')))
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
