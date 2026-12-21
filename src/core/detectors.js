// Structured evidence model for the four high-differentiation detectors.
// Pure functions: no I/O, no secret values ever accepted or returned.
// External evidence is accepted ONLY as a signed original payload from an
// authenticated, registered connector: digest alone proves nothing about
// origin. Verified status additionally requires a completeness attestation
// inside the signed payload (empty inventory alone proves nothing).
import { createHash, createPublicKey, createHmac, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}
// Evidence integrity digest (not password storage): SHA-256 over the
// canonical signed-evidence payload, which is secret-stripped at build
// time (stripSecrets below / buildSignedEvidence). Deterministic and
// publicly recomputable by design so verifiers can check the digest
// inside the signed envelope; authenticity comes from the Ed25519 /
// HMAC signature over that envelope, not from this digest.
export const payloadDigest = payload =>
  createHash('sha256').update(canonical(payload)).digest('hex');
export const evidenceEnvelope = ev => canonical({ connectorId: ev.connectorId, surface: ev.surface,
  source: ev.source, checkedAt: ev.checkedAt, digest: ev.digest, payload: ev.payload });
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
export function correlateShadowIdentities(employee, candidates, { source, checkedAt, searched, knownIdentities }) {
  const name = employee?.name || '', email = employee?.email || '';
  const aliases = new Set((employee?.aliases || []).map(a => norm(a)));
  const tokens = nameTokens(name);
  const identities = [];
  // Known role identities on the exit record (revoker, attestor,
  // submitting admin) are distinct named people, not unknown duplicate
  // accounts: a plus-alias test tenant otherwise flags the admin and
  // the attestor as low-confidence "shadow" candidates purely from the
  // shared mailbox base token, making SEALED unreachable. Exclusion is
  // exact-match only (accountId, exact email, or displayName exactly
  // equal to the known email / its local-part when Atlassian hides the
  // candidate email) and every exclusion is listed in the evidence —
  // never silently dropped. A known identity that is ALSO an exact
  // email match for the leaver still blocks: that is a real duplicate.
  const known = (knownIdentities || []).filter(k => k && (k.accountId || k.email));
  const knownExcluded = [];
  // Non-human app accounts (accountType 'app', e.g. this Forge app's own
  // "LastDayProof" user) are not duplicate/alias people: Jira user search
  // returns them, and a leaver whose invited displayName is the email
  // local-part ("mzul7734+sealed-lastdayproof") token-matches the app
  // name, flagging the app itself as a low-confidence shadow candidate
  // and making SEALED unreachable. App access is governed by the
  // automation/apiTokens/delegated surfaces, not shadow identity.
  // Excluded app accounts are listed in the evidence, never silently
  // dropped; an app account carrying the leaver's exact email or a
  // recorded alias still blocks as a real duplicate path.
  const appExcluded = [];
  const knownMatch = u => {
    for (const k of known) {
      if (k.accountId && u.accountId === k.accountId)
        return { role: k.role || 'known-identity', basis: 'accountId matches known role identity on exit record' };
      const kEmail = String(k.email || '').trim().toLowerCase();
      // Exact email only: punctuation-insensitive matching would let a
      // lookalike mailbox (dots/plus variants on another account) claim
      // the known role identity and skip shadow correlation entirely.
      if (kEmail && u.emailAddress &&
          String(u.emailAddress).trim().toLowerCase() === kEmail)
        return { role: k.role || 'known-identity', basis: 'email matches known role identity on exit record' };
      // Display-name basis is ONLY for when Atlassian hides the
      // candidate email. If an email is exposed and it is not the known
      // identity's exact email, a shadow account cannot borrow the
      // admin's local-part as its display name to be excluded.
      if (kEmail && !u.emailAddress && u.displayName &&
          (norm(u.displayName) === norm(kEmail) ||
           norm(u.displayName) === norm(localPart(kEmail))))
        return { role: k.role || 'known-identity', basis: 'displayName exactly matches known role identity email/local-part (candidate email hidden by Atlassian)' };
      // Recorded displayName basis (21 Dec 2026 regression): an invited
      // attestor's displayName is the email local-part, so the basis
      // above excluded them; once the attestor activates the account
      // Atlassian shows the real name recorded on the exit record
      // (attestation.name, e.g. "Attester LastDayProof") with the email
      // still hidden, and the same known person suddenly blocked SEALED
      // as a low-confidence candidate. Exact recorded-name match only,
      // only when the candidate email is hidden (an exposed foreign
      // email cannot borrow the name), and only for a known identity
      // that also carries an accountId or email on the record — a
      // name-only known entry never excludes anyone.
      if ((k.accountId || kEmail) && k.displayName && !u.emailAddress &&
          u.displayName && norm(u.displayName) === norm(k.displayName))
        return { role: k.role || 'known-identity', basis: 'displayName exactly matches known role identity name recorded on exit record (candidate email hidden by Atlassian)' };
    }
    return null;
  };
  for (const u of candidates || []) {
    if (!u?.accountId || u.accountId === employee?.accountId) continue;
    const km = knownMatch(u);
    if (km && !(email && norm(u.emailAddress) === norm(email))) {
      knownExcluded.push({ accountId: u.accountId,
        displayName: u.displayName || null, emailAddress: u.emailAddress || null,
        active: u.active !== false, role: km.role, basis: km.basis });
      continue;
    }
    const sameEmail = email && norm(u.emailAddress) === norm(email);
    const aliasHit = aliases.has(norm(u.emailAddress)) || aliases.has(norm(localPart(u.emailAddress))) ||
      aliases.has(norm(u.displayName));
    if (String(u.accountType || '').toLowerCase() === 'app' && !sameEmail && !aliasHit) {
      appExcluded.push({ accountId: u.accountId,
        displayName: u.displayName || null, emailAddress: u.emailAddress || null,
        active: u.active !== false, accountType: u.accountType,
        basis: 'non-human app account (accountType=app), not a duplicate/alias person; app access is governed by automation/apiTokens/delegated surfaces' });
      continue;
    }
    const evidence = [];
    let confidence = null;
    const sameName = name && norm(u.displayName) === norm(name);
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
    evidence: { identities, searched: searched || [], knownIdentitiesExcluded: knownExcluded, appAccountsExcluded: appExcluded } };
  if (review.length) return { status: 'unavailable', access: 'unknown', source, checkedAt,
    detail: `${review.length} low-confidence identity candidate(s) need human review before SEALED: ${review.map(fmt).join(', ')}`,
    evidence: { identities, searched: searched || [], knownIdentitiesExcluded: knownExcluded, appAccountsExcluded: appExcluded } };
  const inactive = identities.filter(i => i.verificationStatus === 'inactive-candidate');
  return { status: 'verified', access: 'revoked', source, checkedAt,
    detail: `identity correlation over searched ${JSON.stringify(searched || [])} found no active duplicate/alias candidate` +
      (inactive.length ? ` (${inactive.length} inactive candidate(s) disclosed, not access today, resurrection watch applies: ${inactive.map(fmt).join(', ')})` : '') +
      (knownExcluded.length ? ` (${knownExcluded.length} known role identit${knownExcluded.length === 1 ? 'y' : 'ies'} excluded by exact match, listed in evidence: ${knownExcluded.map(k => `${k.displayName || k.accountId} [${k.role}]`).join(', ')})` : '') +
      (appExcluded.length ? ` (${appExcluded.length} non-human app account(s) excluded, listed in evidence: ${appExcluded.map(k => k.displayName || k.accountId).join(', ')})` : ''),
    evidence: { identities, searched: searched || [], knownIdentitiesExcluded: knownExcluded, appAccountsExcluded: appExcluded } };
}

// --- Shared authorized-evidence gate -------------------------------------
// A: signature verification + authenticated connector identity + digest
// validated against the original payload + origin/integrity audit.
// Trusted connector registry entries: { connectorId, source?, surfaces?,
// alg: 'ed25519'|'hmac-sha256', keyId?, publicKey? (PEM/base64 SPKI DER),
// secret? (HMAC only, supplied in memory/env, never stored in a record) }.
const digestOk = d => /^[0-9a-f]{64}$/i.test(d || '');
// Shared freshness rule (evidence checkedAt and completeness attestedAt):
// valid timestamp, not in the future, at most 7d old at check time.
// Returns the exact problem, or null when fresh — the gate and the
// operator preflight (connector/preflight-five-surfaces.mjs) share this
// so their stale/future diagnoses can never drift apart.
export function freshnessProblem(at, checkedAt, label = 'checkedAt') {
  if (!Number.isFinite(Date.parse(at)))
    return `${label} absent or not a valid timestamp`;
  if (!Number.isFinite(Date.parse(checkedAt)))
    return `check time ${checkedAt} is not a valid timestamp`;
  if (Date.parse(at) > Date.parse(checkedAt))
    return `${label} ${at} is in the future relative to check time ${checkedAt}`;
  if (Date.parse(checkedAt) - Date.parse(at) > 7 * 864e5)
    return `${label} ${at} is stale: older than 7d at check time ${checkedAt}`;
  return null;
}
const fresh = (evAt, checkedAt) => freshnessProblem(evAt, checkedAt) === null;
// Exported for the operator preflight: same secret-field detection the
// gate rejects on, so preflight can name the rejection without ever
// echoing the secret value.
export function hasSecretKey(value) {
  if (Array.isArray(value)) return value.some(hasSecretKey);
  if (!value || typeof value !== 'object') return false;
  return Object.entries(value).some(([k, v]) =>
    SECRET_KEY.test(k.replace(/[^a-z]/gi, '')) || hasSecretKey(v));
}
const sigBytes = v => /^[0-9a-f]+$/i.test(v || '') && v.length % 2 === 0
  ? Buffer.from(v, 'hex') : Buffer.from(String(v || ''), 'base64');
// Exact completeness defects of a signed payload, [] when the attestation
// proves a complete inventory. Single source for the gate below and the
// operator preflight report.
export function completenessProblems(payload, checkedAt) {
  const c = payload?.completeness;
  if (!c || typeof c !== 'object')
    return ['completeness attestation absent from the signed payload'];
  const problems = [];
  if (c.complete !== true) problems.push('completeness.complete is not true');
  if (!c.method) problems.push('completeness.method absent');
  if (!c.inventoryScope) problems.push('completeness.inventoryScope absent');
  const items = Array.isArray(payload.items) ? payload.items : null;
  if (!items) problems.push('payload.items absent or not an array, so completeness.itemCount cannot match the inventory');
  else if (c.itemCount !== items.length)
    problems.push(`completeness.itemCount ${c.itemCount} does not match items length ${items.length}`);
  const stale = freshnessProblem(c.attestedAt, checkedAt, 'completeness.attestedAt');
  if (stale) problems.push(stale);
  return problems;
}
export function verifyExternalEvidence(ev, checkedAt, surface, opts = {}) {
  const fail = reason => ({ ok: false, reason });
  if (!ev) return fail('no authorized external evidence supplied');
  if (!ev.payload || typeof ev.payload !== 'object' || !ev.signature || !ev.connectorId)
    return fail('digest-only evidence rejected: signed original payload from an authenticated connector required (a digest alone does not prove IdP/secret-manager origin)');
  if (hasSecretKey(ev.payload))
    return fail('external evidence rejected: payload contains secret-value fields; metadata-only payloads only, secret values never accepted or stored');
  if (!Array.isArray(ev.payload.items))
    return fail('external evidence rejected: structured items inventory inside the signed payload required');
  if (!digestOk(ev.digest) || ev.digest.toLowerCase() !== payloadDigest(ev.payload))
    return fail('external evidence rejected: digest does not match the original payload');
  if (!ev.source || !fresh(ev.checkedAt, checkedAt))
    return fail('external evidence rejected: needs named authoritative source and fresh checkedAt (not future, <=7d)');
  if (opts.subjectAccountId && ev.payload.subjectAccountId !== opts.subjectAccountId)
    return fail('external evidence rejected: payload subject does not match the exit record employee (replayed evidence for another person)');
  const trusted = (opts.trustedConnectors || []).find(c => c.connectorId === ev.connectorId);
  if (!trusted) return fail(`external evidence rejected: connector ${ev.connectorId} is not a registered trusted connector`);
  if (trusted.source && trusted.source !== ev.source)
    return fail('external evidence rejected: source does not match the registered connector source');
  if (Array.isArray(trusted.surfaces) && trusted.surfaces.length && !trusted.surfaces.includes(surface))
    return fail(`external evidence rejected: connector ${ev.connectorId} is not authorized for surface ${surface}`);
  const alg = ev.signature.alg;
  if (!['ed25519', 'hmac-sha256'].includes(alg) || (trusted.alg && trusted.alg !== alg))
    return fail('external evidence rejected: signature algorithm not allowed for this connector');
  if (trusted.keyId && ev.signature.keyId !== trusted.keyId)
    return fail('external evidence rejected: signature keyId does not match the registered connector key');
  const envelope = evidenceEnvelope({ ...ev, surface });
  let verified = false;
  try {
    if (alg === 'ed25519') {
      const key = String(trusted.publicKey || '').includes('BEGIN')
        ? createPublicKey(trusted.publicKey)
        : createPublicKey({ key: Buffer.from(String(trusted.publicKey || ''), 'base64'), format: 'der', type: 'spki' });
      verified = cryptoVerify(null, Buffer.from(envelope), key, sigBytes(ev.signature.value));
    } else if (trusted.secret) {
      // HMAC-SHA256 signature verification over the evidence envelope
      // (message authentication with the registered connector secret),
      // not password hashing/storage.
      const expected = createHmac('sha256', trusted.secret).update(envelope).digest();
      const given = sigBytes(ev.signature.value);
      verified = given.length === expected.length && timingSafeEqual(given, expected);
    }
  } catch { verified = false; }
  if (!verified) return fail('external evidence rejected: signature verification failed for the registered connector');
  // B: completeness attestation inside the signed payload.
  const c = ev.payload.completeness;
  const completenessOk = completenessProblems(ev.payload, checkedAt).length === 0;
  return { ok: true, items: ev.payload.items, completenessOk,
    completeness: completenessOk ? { complete: true, method: c.method,
      inventoryScope: c.inventoryScope, itemCount: c.itemCount, attestedAt: c.attestedAt,
      attestor: c.attestor || ev.connectorId } : null,
    audit: { connectorId: ev.connectorId, source: ev.source, surface, alg,
      keyId: ev.signature.keyId || trusted.keyId || null, digest: ev.digest.toLowerCase(),
      digestVerified: true, signatureVerified: true,
      subjectAccountId: ev.payload.subjectAccountId || null,
      checkedAt: ev.checkedAt, origin: ev.source } };
}
function gate(ev, checkedAt, label, surface, opts) {
  if (!ev) return { error: `no official Forge API for ${label} of another user and no authorized external evidence supplied` };
  const v = verifyExternalEvidence(ev, checkedAt, surface, opts);
  return v.ok ? v : { error: `${label} ${v.reason}` };
}
const completenessGate = v =>
  v.completenessOk ? null
    : 'inventory completeness not proven: signed completeness attestation (complete, method, inventoryScope, itemCount matching items, fresh attestedAt) required before verified/SEALED; an empty or partial inventory alone proves nothing';
const unavailable = (detail, checkedAt, evidence) =>
  ({ status: 'unavailable', access: 'unknown', detail, source: 'none', checkedAt, evidence: evidence || null });

// --- 2. Session & Device Revocation Proof --------------------------------
// REVOKED / ACTIVE / UNVERIFIED per item, from authoritative IdP evidence
// only. A disabled account alone never proves sessions ended.
export const SESSION_TYPES = ['active_session', 'refresh_token', 'trusted_device',
  'persistent_login', 'personal_access_token'];
export function sessionSurface(ev, checkedAt, opts = {}) {
  const label = 'sessions/refresh tokens/trusted devices';
  const v = gate(ev, checkedAt, label, 'sessionsDevices', opts);
  if (v.error) return unavailable(v.error + '; account disabled alone never proves sessions revoked', checkedAt);
  const items = stripSecrets(v.items).map(i => ({
    type: i.type || 'unknown', id: i.id || null, device: i.device || null,
    status: ['REVOKED', 'ACTIVE', 'UNVERIFIED'].includes(i.status) ? i.status : 'UNVERIFIED',
    revokedAt: i.revokedAt || null, lastSeenAt: i.lastSeenAt || null,
  }));
  const covered = new Set(items.map(i => i.type));
  const missing = SESSION_TYPES.filter(t => !covered.has(t));
  const active = items.filter(i => i.status === 'ACTIVE');
  const unverified = items.filter(i => i.status === 'UNVERIFIED');
  const base = { source: ev.source, checkedAt: ev.checkedAt,
    evidence: { digest: ev.digest, items, missingTypes: missing, audit: v.audit, completeness: v.completeness } };
  if (active.length) return { ...base, status: 'open', access: 'active',
    detail: `${label} via authoritative ${ev.source}: ACTIVE ${active.map(i => i.type).join(', ')} (signed evidence, metadata only)` };
  if (unverified.length || missing.length) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: UNVERIFIED ${unverified.map(i => i.type).join(', ') || 'none'}; types not inventoried: ${missing.join(', ') || 'none'} — cannot prove revoked` };
  const cg = completenessGate(v);
  if (cg) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: all types REVOKED but ${cg}` };
  return { ...base, status: 'verified', access: 'revoked',
    detail: `${label} via authoritative ${ev.source} (connector ${v.audit.connectorId}, signature+digest verified, inventory complete): all inventoried types REVOKED (${SESSION_TYPES.join(', ')})` };
}

// --- 3. Credential Exposure Detector --------------------------------------
// Metadata only: owner, status, permission, storage location, rotation /
// revocation proof. Secret values are stripped and never stored. Only
// reliably attributed credentials decide; uncertain attribution is
// UNVERIFIED, never silently counted either way.
export function credentialSurface(ev, checkedAt, opts = {}) {
  const label = 'credential exposure';
  const v = gate(ev, checkedAt, label, 'credentialExposure', opts);
  if (v.error) return unavailable(v.error + '; authorized secret-manager/IdP connector only, secret values never stored', checkedAt);
  const items = stripSecrets(v.items).map(i => ({
    id: i.id || null, name: i.name || null, type: i.type || 'unknown',
    owner: i.owner || null, status: i.status || 'unknown',
    permission: i.permission || null, location: i.location || null,
    attribution: i.attribution === 'reliable' ? 'reliable' : 'uncertain',
    rotationProof: i.rotationProof || i.revocationProof || null,
  }));
  // 'expired' is dead only with its expiry proof (rotationProof carries
  // expiresAt=... from the Admin API connector); bare expired is unproven.
  const dead = i => ['revoked', 'rotated', 'disabled', 'expired']
    .includes(String(i.status).toLowerCase());
  const live = items.filter(i => i.attribution === 'reliable' && !dead(i));
  const uncertain = items.filter(i => i.attribution !== 'reliable' && !dead(i));
  const unproven = items.filter(i => i.attribution === 'reliable' &&
    dead(i) && !i.rotationProof);
  const base = { source: ev.source, checkedAt: ev.checkedAt,
    evidence: { digest: ev.digest, items, audit: v.audit, completeness: v.completeness } };
  if (live.length) return { ...base, status: 'open', access: 'active',
    detail: `${label} via authorized ${ev.source}: ${live.length} reliably attributed credential(s) still live: ` +
      live.map(i => `${i.name || i.id} (${i.type}, owner=${i.owner}, permission=${i.permission}, location=${i.location})`).join('; ') +
      ' — metadata only, no secret value stored' };
  if (uncertain.length || unproven.length) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: ${uncertain.length} uncertain-attribution and ${unproven.length} revoked-without-rotation-proof item(s); cannot prove cleared` };
  const cg = completenessGate(v);
  if (cg) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: ${items.length} inventoried credential(s) but ${cg}` };
  return { ...base, status: 'verified', access: 'revoked',
    detail: `${label} via authorized ${ev.source} (connector ${v.audit.connectorId}, signature+digest verified, inventory complete): ${items.length} inventoried credential(s), all revoked/rotated with proof, metadata only` };
}

// --- 4. Delegated Access Detector ------------------------------------------
// Grantor, grantee, asset, permission, expiry, revocation proof; direct vs
// indirect access distinguished so indirect paths are never hidden.
export function delegatedSurface(ev, checkedAt, opts = {}) {
  const label = 'delegation/impersonation/shared-mailbox/proxy access';
  const v = gate(ev, checkedAt, label, 'delegatedAccess', opts);
  if (v.error) return unavailable(v.error, checkedAt);
  const items = stripSecrets(v.items).map(i => ({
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
    evidence: { digest: ev.digest, items, audit: v.audit, completeness: v.completeness,
      direct: items.filter(i => i.accessPath === 'direct').length,
      indirect: items.filter(i => i.accessPath === 'indirect').length } };
  if (live.length) return { ...base, status: 'open', access: 'active',
    detail: `${label} via ${ev.source}: ${live.length} live grant(s): ` +
      live.map(i => `${i.type} [${i.accessPath}] grantor=${i.grantor} grantee=${i.grantee} asset=${i.asset} permission=${i.permission} expires=${i.expiresAt || 'never'}`).join('; ') };
  if (unproven.length) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: ${unproven.length} grant(s) claimed dead without revocation proof or expiry; cannot prove removed` };
  const cg = completenessGate(v);
  if (cg) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: ${items.length} grant(s) inventoried but ${cg}` };
  return { ...base, status: 'verified', access: 'revoked',
    detail: `${label} via ${ev.source} (connector ${v.audit.connectorId}, signature+digest verified, inventory complete): ${items.length} grant(s) inventoried (${base.evidence.direct} direct, ${base.evidence.indirect} indirect), all revoked/expired with proof` };
}

// --- Generic signed inventory (API tokens / automation) -------------------
// Critical surfaces with no Forge API can still be proven by an authorized
// admin connector, under exactly the same signature + completeness rules.
export function inventorySurface(ev, checkedAt, surface, label, opts = {}) {
  const v = gate(ev, checkedAt, label, surface, opts);
  if (v.error) return unavailable(v.error, checkedAt);
  const items = stripSecrets(v.items).map(i => ({
    id: i.id || null, name: i.name || null, type: i.type || surface,
    owner: i.owner || null, status: i.status || 'unknown',
    revocationProof: i.revocationProof || null, lastUsedAt: i.lastUsedAt || null }));
  const live = items.filter(i => !['revoked', 'disabled', 'removed', 'expired'].includes(String(i.status).toLowerCase()));
  const unproven = items.filter(i => ['revoked', 'disabled', 'removed'].includes(String(i.status).toLowerCase()) && !i.revocationProof);
  const base = { source: ev.source, checkedAt: ev.checkedAt,
    evidence: { digest: ev.digest, items, audit: v.audit, completeness: v.completeness } };
  if (live.length) return { ...base, status: 'open', access: 'active',
    detail: `${label} via authorized ${ev.source}: ${live.length} live item(s): ${live.map(i => i.name || i.id).join(', ')}` };
  if (unproven.length) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: ${unproven.length} item(s) claimed dead without revocation proof; cannot prove removed` };
  const cg = completenessGate(v);
  if (cg) return { ...base, status: 'unavailable', access: 'unknown',
    detail: `${label} via ${ev.source}: ${items.length} item(s) inventoried but ${cg}` };
  return { ...base, status: 'verified', access: 'revoked',
    detail: `${label} via authorized ${ev.source} (connector ${v.audit.connectorId}, signature+digest verified, inventory complete): ${items.length} item(s), all revoked/expired with proof` };
}
