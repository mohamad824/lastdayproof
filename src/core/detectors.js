// Structured evidence model for the four high-differentiation detectors.
// Pure functions: no I/O, no secret values ever accepted or returned.
const norm = v => String(v || '').toLowerCase().replace(/[^a-z0-9]/g, '');
const localPart = email => String(email || '').split('@')[0] || '';
const domain = email => String(email || '').split('@')[1]?.toLowerCase() || '';
const nameTokens = name => String(name || '').toLowerCase().split(/[^a-z0-9]+/).filter(t => t.length > 2);
const SECRET_KEY = /(secret|password|passwd|privatekey|apikey|accesstoken|refreshtoken|authtoken|sessiontoken|credentialvalue|value)$|^token$|^key$/i;

// Recursively strip anything that could carry a secret value. Metadata only:
// owner, status, permission, location, rotation/revocation proof survive.
export function stripSecrets(value) {
  if (Array.isArray(value)) return value.map(stripSecrets);
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (SECRET_KEY.test(k.replace(/[^a-z]/gi, ''))) continue;
    out[k] = stripSecrets(v);
  }
  return out;
}

// --- 1. Identity Correlation Engine -------------------------------------
// Never concludes two accounts are the same person from similarity alone.
// Every candidate carries relationship evidence + confidence + source +
// verification status. High/medium active candidates block SEALED (OPEN,
// pending human identity review); low-confidence similarity is UNVERIFIED
// (needs review, not proof of same person, not proof of absence).
export function correlateShadowIdentities(employee, candidates, { source, checkedAt, searched }) {
  const name = employee?.name || '', email = employee?.email || '';
  const aliases = new Set((employee?.aliases || []).map(a => norm(a)));
  const tokens = nameTokens(name);
  const identities = [];
  for (const u of candidates || []) {
    if (!u?.accountId || u.accountId === employee?.accountId) continue;
    const evidence = [];
    let confidence = null;
    const sameEmail = email && norm(u.emailAddress) === norm(email);
    const sameName = name && norm(u.displayName) === norm(name);
    const aliasHit = aliases.has(norm(u.emailAddress)) || aliases.has(norm(localPart(u.emailAddress))) ||
      aliases.has(norm(u.displayName));
    const localTokens = tokens.length && tokens.every(t => norm(localPart(u.emailAddress)).includes(t));
    const someToken = tokens.some(t => norm(localPart(u.emailAddress)).includes(t) ||
      norm(u.displayName).includes(t));
    if (sameEmail) { evidence.push('exact email match on a different accountId'); confidence = 'high'; }
    if (aliasHit) { evidence.push('matches a known alias recorded on the exit record'); confidence = 'high'; }
    if (sameName && localTokens) {
      evidence.push('exact display name and email local-part contains all name tokens');
      confidence = confidence || 'high';
    } else if (sameName) {
      evidence.push('exact display name, different email (namesakes possible)');
      confidence = confidence || 'medium';
    } else if (localTokens) {
      evidence.push('email local-part contains all name tokens, display name differs');
      confidence = confidence || 'medium';
    } else if (someToken) {
      evidence.push('partial name/email token similarity only');
      confidence = confidence || 'low';
    }
    if (!confidence) continue;
    if (domain(u.emailAddress) && domain(u.emailAddress) === domain(email))
      evidence.push('same email domain as leaver');
    const active = u.active !== false;
    identities.push({
      identity: { accountId: u.accountId, displayName: u.displayName || null,
        emailAddress: u.emailAddress || null, active,
        accountType: u.accountType || null },
      relationshipEvidence: evidence, confidence, source,
      verificationStatus: !active ? 'inactive-candidate'
        : confidence === 'low' ? 'needs-identity-review' : 'active-candidate',
      conclusion: 'candidate only — similarity does not prove same person; human identity review required',
    });
  }
  const blocking = identities.filter(i => i.verificationStatus === 'active-candidate');
  const review = identities.filter(i => i.verificationStatus === 'needs-identity-review');
  const fmt = i => `${i.identity.displayName || i.identity.accountId}` +
    `${i.identity.emailAddress ? ' <' + i.identity.emailAddress + '>' : ''} [confidence=${i.confidence}; ${i.relationshipEvidence.join('; ')}]`;
  if (blocking.length) return { status: 'open', access: 'active', source, checkedAt,
    detail: `${blocking.length} active shadow-identity candidate(s), not proven same person: ${blocking.map(fmt).join(', ')}`,
    evidence: { identities, searched: searched || [] } };
  if (review.length) return { status: 'unavailable', access: 'unknown', source, checkedAt,
    detail: `${review.length} low-confidence identity candidate(s) need human review before SEALED: ${review.map(fmt).join(', ')}`,
    evidence: { identities, searched: searched || [] } };
  return { status: 'verified', access: 'revoked', source, checkedAt,
    detail: `identity correlation over searched ${JSON.stringify(searched || [])} found no active duplicate/alias candidate`,
    evidence: { identities, searched: searched || [] } };
}

// --- Shared authorized-evidence gate -------------------------------------
const digestOk = d => /^[0-9a-f]{64}$/i.test(d || '');
const fresh = (evAt, checkedAt) => Number.isFinite(Date.parse(evAt)) &&
  Date.parse(checkedAt) - Date.parse(evAt) <= 7 * 864e5 &&
  Date.parse(evAt) <= Date.parse(checkedAt);
function gate(ev, checkedAt, label) {
  if (!ev) return `no official Forge API for ${label} of another user and no authorized external evidence supplied`;
  if (!digestOk(ev.digest) || !ev.source || !fresh(ev.checkedAt, checkedAt))
    return `${label} external evidence rejected: needs sha256 digest, named authoritative source, fresh checkedAt`;
  if (!Array.isArray(ev.items))
    return `${label} external evidence rejected: structured items inventory required (a bare status claim is not proof)`;
  return null;
}
const unavailable = (detail, checkedAt, evidence) =>
  ({ status: 'unavailable', access: 'unknown', detail, source: 'none', checkedAt, evidence: evidence || null });

// --- 2. Session & Device Revocation Proof --------------------------------
// REVOKED / ACTIVE / UNVERIFIED per item, from authoritative IdP evidence
// only. A disabled account alone never proves sessions ended.
export const SESSION_TYPES = ['active_session', 'refresh_token', 'trusted_device',
  'persistent_login', 'personal_access_token'];
export function sessionSurface(ev, checkedAt) {
  const label = 'sessions/refresh tokens/trusted devices';
  const bad = gate(ev, checkedAt, label);
  if (bad) return unavailable(bad + '; account disabled alone never proves sessions revoked', checkedAt);
  const items = stripSecrets(ev.items).map(i => ({
    type: i.type || 'unknown', id: i.id || null, device: i.device || null,
    status: ['REVOKED', 'ACTIVE', 'UNVERIFIED'].includes(i.status) ? i.status : 'UNVERIFIED',
    revokedAt: i.revokedAt || null, lastSeenAt: i.lastSeenAt || null,
  }));
  const covered = new Set(items.map(i => i.type));
  const missing = SESSION_TYPES.filter(t => !covered.has(t));
  const active = items.filter(i => i.status === 'ACTIVE');
  const unverified = items.filter(i => i.status === 'UNVERIFIED');
  const base = { source: ev.source, checkedAt: ev.checkedAt,
    evidence: { digest: ev.digest, items, missingTypes: missing } };
  if (active.length) return { ...base, status: 'open', access: 'active',
    detail: `${label} via authoritative ${ev.source}: ACTIVE ${active.map(i => i.type).join(', ')} (digest-only)` };
  if (unverified.length || missing.length) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: UNVERIFIED ${unverified.map(i => i.type).join(', ') || 'none'}; types not inventoried: ${missing.join(', ') || 'none'} — cannot prove revoked` };
  return { ...base, status: 'verified', access: 'revoked',
    detail: `${label} via authoritative ${ev.source}: all inventoried types REVOKED (${SESSION_TYPES.join(', ')})` };
}

// --- 3. Credential Exposure Detector --------------------------------------
// Metadata only: owner, status, permission, storage location, rotation /
// revocation proof. Secret values are stripped and never stored. Only
// reliably attributed credentials decide; uncertain attribution is
// UNVERIFIED, never silently counted either way.
export function credentialSurface(ev, checkedAt) {
  const label = 'credential exposure';
  const bad = gate(ev, checkedAt, label);
  if (bad) return unavailable(bad + '; authorized secret-manager/IdP connector only, secret values never stored', checkedAt);
  const items = stripSecrets(ev.items).map(i => ({
    id: i.id || null, name: i.name || null, type: i.type || 'unknown',
    owner: i.owner || null, status: i.status || 'unknown',
    permission: i.permission || null, location: i.location || null,
    attribution: i.attribution === 'reliable' ? 'reliable' : 'uncertain',
    rotationProof: i.rotationProof || i.revocationProof || null,
  }));
  const live = items.filter(i => i.attribution === 'reliable' &&
    !['revoked', 'rotated', 'disabled'].includes(String(i.status).toLowerCase()));
  const uncertain = items.filter(i => i.attribution !== 'reliable' &&
    !['revoked', 'rotated', 'disabled'].includes(String(i.status).toLowerCase()));
  const unproven = items.filter(i => i.attribution === 'reliable' &&
    ['revoked', 'rotated', 'disabled'].includes(String(i.status).toLowerCase()) && !i.rotationProof);
  const base = { source: ev.source, checkedAt: ev.checkedAt,
    evidence: { digest: ev.digest, items } };
  if (live.length) return { ...base, status: 'open', access: 'active',
    detail: `${label} via authorized ${ev.source}: ${live.length} reliably attributed credential(s) still live: ` +
      live.map(i => `${i.name || i.id} (${i.type}, owner=${i.owner}, permission=${i.permission}, location=${i.location})`).join('; ') +
      ' — metadata only, no secret value stored' };
  if (uncertain.length || unproven.length) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: ${uncertain.length} uncertain-attribution and ${unproven.length} revoked-without-rotation-proof item(s); cannot prove cleared` };
  return { ...base, status: 'verified', access: 'revoked',
    detail: `${label} via authorized ${ev.source}: ${items.length} inventoried credential(s), all revoked/rotated with proof, metadata only` };
}

// --- 4. Delegated Access Detector ------------------------------------------
// Grantor, grantee, asset, permission, expiry, revocation proof; direct vs
// indirect access distinguished so indirect paths are never hidden.
export function delegatedSurface(ev, checkedAt) {
  const label = 'delegation/impersonation/shared-mailbox/proxy access';
  const bad = gate(ev, checkedAt, label);
  if (bad) return unavailable(bad, checkedAt);
  const items = stripSecrets(ev.items).map(i => ({
    type: i.type || 'delegation', grantor: i.grantor || null, grantee: i.grantee || null,
    asset: i.asset || null, permission: i.permission || null,
    expiresAt: i.expiresAt || null, revocationProof: i.revocationProof || null,
    accessPath: i.accessPath === 'indirect' ? 'indirect' : 'direct',
    status: i.status || 'unknown',
  }));
  const now = Date.parse(checkedAt);
  const isDead = i => ['revoked', 'removed', 'disabled'].includes(String(i.status).toLowerCase()) ||
    (i.expiresAt && Date.parse(i.expiresAt) <= now);
  const live = items.filter(i => !isDead(i));
  const unproven = items.filter(i => isDead(i) &&
    !i.revocationProof && !(i.expiresAt && Date.parse(i.expiresAt) <= now));
  const base = { source: ev.source, checkedAt: ev.checkedAt,
    evidence: { digest: ev.digest, items,
      direct: items.filter(i => i.accessPath === 'direct').length,
      indirect: items.filter(i => i.accessPath === 'indirect').length } };
  if (live.length) return { ...base, status: 'open', access: 'active',
    detail: `${label} via ${ev.source}: ${live.length} live grant(s): ` +
      live.map(i => `${i.type} [${i.accessPath}] grantor=${i.grantor} grantee=${i.grantee} asset=${i.asset} permission=${i.permission} expires=${i.expiresAt || 'never'}`).join('; ') };
  if (unproven.length) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: ${unproven.length} grant(s) claimed dead without revocation proof or expiry; cannot prove removed` };
  return { ...base, status: 'verified', access: 'revoked',
    detail: `${label} via ${ev.source}: ${items.length} grant(s) inventoried (${base.evidence.direct} direct, ${base.evidence.indirect} indirect), all revoked/expired with proof` };
}
