// Production vendor IdP adapters: Okta / Microsoft Entra ID / Google
// Workspace / Auth0 (docs/CONNECTORS.md, "Production IdP run").
//
// HONESTY LABEL: this adapter is implemented and unit-tested against
// synthetic vendor-shaped fixtures with an injected fetch. It has NOT
// been run against a production Okta/Entra/Google/Auth0 tenant with real org
// admin credentials, and no such run is claimed. Until an operator runs
// it with their own admin credential and submits the signed evidence,
// sessionsDevices (and the other four external surfaces) remain
// UNVERIFIED live. The source labels below name the vendor API only;
// they do not assert that a production run happened.
//
// What the adapter does, per vendor: inventory the leaver through the
// vendor admin API -> revoke (sessions / OAuth grants or tokens /
// account disable) -> read the inventory back -> transform the read-back
// into SESSION_TYPES inventory items -> build evidence in exactly the
// shape the sessionSurface() gate accepts (signed when the operator
// supplies the registered connector private key, otherwise the unsigned
// inventory shape connector/sign-evidence.mjs signs).
//
// Fail-closed rules (same contract as the local IdP connector):
//   - Missing / malformed / unknown-status fields -> UNVERIFIED items,
//     never REVOKED. REVOKED is only ever derived from positive proof:
//     an enumerated item the vendor reports revoked/expired, or a
//     successful vendor revoke call whose documented scope covers the
//     type PLUS a complete read-back showing no live item of that type
//     PLUS the account read back disabled/deprovisioned/suspended.
//   - A disabled/suspended/deprovisioned account ALONE proves nothing
//     about sessions: without the revoke receipt + read-back legs every
//     coverage item stays UNVERIFIED.
//   - Absence of data is not proof: an empty grants/tokens list with no
//     revoke receipt and no disabled read-back is UNVERIFIED, not
//     REVOKED.
//   - Incomplete pagination (next-link/cursor not exhausted, repeated
//     cursor, page cap hit, foreign-origin next link) refuses
//     completeness: no sign-ready evidence is produced.
//   - HTTP errors / timeouts / unreachable vendor -> VendorUnreachable-
//     Error / VendorApiError; the run wrapper converts any failure to an
//     UNVERIFIED verdict with no evidence. A revoke whose effect cannot
//     be read back is not proof of anything.
//   - trusted_device: Entra/Google endpoint sets below cannot prove
//     trusted-device / remember-device / PRT death. Okta can inventory
//     enrolled user devices when includeDevices is enabled; an empty
//     complete read-back after clear-sessions + DEPROVISIONED, or an
//     enumerated DEACTIVATED device, is proof. Otherwise that type is
//     UNVERIFIED unless the operator supplies an explicit per-type
//     proof (additionalProofs.trusted_device: {status:'REVOKED',
//     revokedAt, proof}) from their device inventory. The adapter never
//     fabricates it, so evidence without that proof is correctly
//     rejected by the gate as UNVERIFIED. Auth0 can inventory enrolled
//     device-bound authentication methods (totp/push/guardian/webauthn/
//     passkey); an empty complete read-back plus remembered-browser
//     invalidation plus blocked=true is proof no enrolled device factor
//     remains (not a hardware wipe claim).
//
// Vendor mapping notes (endpoint shapes per vendor documentation as
// recorded in docs/CONNECTORS.md; re-verify before production use):
//   - Okta: GET /api/v1/users/{id} (status), GET .../grants (OAuth
//     grants, Link-header pagination), DELETE .../sessions?
//     oauthTokens=true (clear sessions + revoke OAuth tokens),
//     DELETE .../grants/{grantId}, POST .../lifecycle/deactivate.
//     Auth: `Authorization: SSWS <apiToken>`. Enumerated grants are
//     inventoried as personal_access_token (delegated OAuth access);
//     an operator-supplied sessions list ({id,status,expiresAt}) is
//     inventoried as active_session. Okta has no list-user-sessions
//     endpoint in this adapter, so active_session otherwise rests on
//     the clear-sessions receipt + DEPROVISIONED read-back.
//   - Entra: Graph GET /users/{id} (accountEnabled), GET
//     /users/{id}/oauth2PermissionGrants (@odata.nextLink pagination),
//     DELETE /oauth2PermissionGrants/{id}, POST
//     /users/{id}/revokeSignInSessions (invalidates refresh tokens and
//     session cookies; already-issued access tokens can remain valid
//     until expiry — a documented Microsoft limitation the operator
//     must factor into timing), PATCH /users/{id}
//     {accountEnabled:false}. Auth: `Authorization: Bearer <token>`
//     (Graph). Enumerated grants -> personal_access_token; presence in
//     the list means the grant exists (Graph grants carry no status).
//   - Google: Admin SDK GET /admin/directory/v1/users/{userKey}
//     (suspended), GET .../users/{userKey}/tokens (third-party OAuth
//     tokens), DELETE .../tokens/{clientId}, POST .../signOut (web
//     sessions only — it does NOT revoke OAuth tokens, which is why
//     the adapter deletes every token), PATCH .../users/{userKey}
//     {suspended:true}. Auth: `Authorization: Bearer <token>`.
//     Enumerated tokens -> personal_access_token; presence = ACTIVE.
//   - Auth0: Management API GET /api/v2/users/{id} (blocked), GET
//     .../sessions + GET .../refresh-tokens (checkpoint pagination;
//     Enterprise-plan endpoints per Auth0 docs checked 21 Dec 2026 — a
//     Free tenant past its trial is expected to answer 403
//     feature_not_enabled, which fails closed UNVERIFIED here), GET
//     /api/v2/grants?user_id= (consent grants -> personal_access_token),
//     GET .../authentication-methods (device-bound factors ->
//     trusted_device; password/email methods are not devices and are
//     ignored). Revoke: DELETE each grant, DELETE .../refresh-tokens,
//     DELETE .../sessions (session deletion alone leaves refresh tokens
//     alive, so both are required; both are async/eventually
//     consistent, so a read-back still listing items stays OPEN), POST
//     .../multifactor/actions/invalidate-remember-browser, optional
//     per-method DELETE of device-bound factors, PATCH {blocked:true}.
//     Auth: `Authorization: Bearer <managementApiToken>`. Already-issued
//     access tokens can remain valid until expiry (Auth0 limitation).
import { createHash } from 'node:crypto';
import { SESSION_TYPES, sessionSurface } from '../../src/core/detectors.js';
import { buildSignedEvidence, completenessFor }
  from '../../src/core/signed-evidence.js';
import { IdpUnreachableError } from './idp-connector.mjs';

export const VENDOR_SOURCES = {
  okta: 'okta-admin-api',
  entra: 'microsoft-entra-graph',
  google: 'google-workspace-admin-sdk',
  auth0: 'auth0-management-api',
};
const VENDORS = Object.keys(VENDOR_SOURCES);
const MAX_PAGES = 50;

export class VendorUnreachableError extends IdpUnreachableError {}
export class VendorApiError extends Error {
  constructor(message, status = null) { super(message); this.status = status; }
}
export class VendorIncompleteError extends Error {}

const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
const parseable = v => typeof v === 'string' && Number.isFinite(Date.parse(v));
const hash16 = v => createHash('sha256').update(String(v)).digest('hex').slice(0, 16);
const item = (type, id, status, { revokedAt = null, lastSeenAt = null,
  device = null, proof = null } = {}) =>
  ({ type, id: id || null, device, status, revokedAt, lastSeenAt, proof });
// A revoke receipt only counts as a proof leg when the vendor call
// succeeded AND carries a parseable timestamp. Anything else is absent.
const receiptAt = r => (isObj(r) && r.ok === true && parseable(r.at)) ? r.at : null;
const latest = (...ats) => ats.filter(Boolean).sort().at(-1) || null;

// Explicit operator-supplied per-type proof (e.g. a device-inventory
// export for trusted_device). Strictly validated: REVOKED + timestamp +
// a named proof, or it proves nothing.
function additionalProofItem(vendor, type, proof) {
  if (!isObj(proof)) return null;
  if (proof.status !== 'REVOKED' || !parseable(proof.revokedAt) ||
      typeof proof.proof !== 'string' || !proof.proof.trim())
    return item(type, `${vendor}:${type}:additional-proof`, 'UNVERIFIED',
      { proof: 'operator-supplied additional proof malformed ' +
        '(needs status REVOKED, revokedAt, and a named proof); fail-closed' });
  return item(type, proof.id || `${vendor}:${type}:additional-proof`,
    'REVOKED', { revokedAt: proof.revokedAt, device: proof.device || null,
      proof: proof.proof });
}

// Assemble the final item list: enumerated items as-is, plus exactly one
// coverage item for every SESSION_TYPE not enumerated. Coverage status
// comes from the vendor transformer's proof legs; the default is
// UNVERIFIED (absence of enumeration is never REVOKED by itself).
function assemble(vendor, enumerated, coverage, additionalProofs) {
  const items = [...enumerated];
  const covered = new Set(items.map(i => i.type));
  for (const type of SESSION_TYPES) {
    if (covered.has(type)) continue;
    const extra = additionalProofItem(vendor, type, additionalProofs?.[type]);
    if (extra) { items.push(extra); continue; }
    const c = coverage[type];
    items.push(c && c.status === 'REVOKED' && parseable(c.revokedAt)
      ? item(type, `${vendor}:${type}:coverage`, 'REVOKED',
          { revokedAt: c.revokedAt, proof: c.proof })
      : item(type, `${vendor}:${type}:coverage`, 'UNVERIFIED',
          { proof: c?.proof || 'no vendor proof for this type in the ' +
            'read-back; a disabled account alone never proves sessions revoked' }));
  }
  return items;
}

function finish(vendor, { userIdForScope, accountState, items, complete,
  method, problems }) {
  return { vendor, source: VENDOR_SOURCES[vendor], accountState, items,
    problems,
    completeness: { complete: complete === true && problems.length === 0,
      method,
      inventoryScope: `sessionsDevices artifacts for ${vendor}-user:` +
        hash16(userIdForScope ?? 'unknown'),
      itemCount: items.length } };
}
const paginationProblem = (pagination, problems) => {
  if (!isObj(pagination) || pagination.complete !== true ||
      pagination.nextLink || pagination.nextCursor || pagination.nextPageToken)
    problems.push('pagination incomplete or unattested; completeness refused');
};

// --- Pure transformers ---------------------------------------------------
// Input: vendor-shaped API responses + revoke receipts from the revoke
// step + pagination attestation from the client. Output: SESSION_TYPES
// items + completeness. No I/O, no credentials, metadata only.

const OKTA_STATUSES = ['STAGED', 'PROVISIONED', 'ACTIVE', 'RECOVERY',
  'PASSWORD_EXPIRED', 'LOCKED_OUT', 'SUSPENDED', 'DEPROVISIONED'];
export function transformOktaInventory({ user, grants, sessions = null,
  devices = null, revokeReceipts = {}, pagination, additionalProofs } = {}) {
  const problems = [];
  paginationProblem(pagination, problems);
  const userOk = isObj(user) && typeof user.id === 'string' && user.id &&
    OKTA_STATUSES.includes(user.status);
  if (!userOk) problems.push('Okta user missing/malformed or unknown status');
  const deprovisioned = userOk && user.status === 'DEPROVISIONED';
  const accountState = !userOk ? 'unknown'
    : deprovisioned ? 'disabled' : 'enabled';
  if (!Array.isArray(grants)) problems.push('Okta grants list missing/malformed');
  if (sessions !== null && !Array.isArray(sessions))
    problems.push('Okta sessions list malformed');
  if (devices !== null && !Array.isArray(devices))
    problems.push('Okta devices list malformed');
  const enumerated = [];
  for (const g of Array.isArray(grants) ? grants : []) {
    if (!isObj(g) || typeof g.id !== 'string' || !g.id) {
      enumerated.push(item('personal_access_token', null, 'UNVERIFIED',
        { proof: 'Okta grant entry malformed (no id); fail-closed' }));
    } else if (g.status === 'ACTIVE') {
      enumerated.push(item('personal_access_token', g.id, 'ACTIVE',
        { lastSeenAt: parseable(g.lastUpdated) ? g.lastUpdated : null,
          proof: `Okta OAuth grant ACTIVE (clientId=${g.clientId || 'unknown'})` }));
    } else if (g.status === 'REVOKED' && parseable(g.lastUpdated)) {
      enumerated.push(item('personal_access_token', g.id, 'REVOKED',
        { revokedAt: g.lastUpdated,
          proof: `Okta OAuth grant REVOKED (clientId=${g.clientId || 'unknown'})` }));
    } else {
      enumerated.push(item('personal_access_token', g.id, 'UNVERIFIED',
        { proof: `Okta grant status ${JSON.stringify(g.status ?? null)} ` +
          'unknown or missing revocation timestamp; fail-closed' }));
    }
  }
  for (const s of Array.isArray(sessions) ? sessions : []) {
    if (!isObj(s) || typeof s.id !== 'string' || !s.id) {
      enumerated.push(item('active_session', null, 'UNVERIFIED',
        { proof: 'Okta session entry malformed (no id); fail-closed' }));
    } else if (s.status === 'ACTIVE') {
      enumerated.push(item('active_session', s.id, 'ACTIVE',
        { device: s.device || null,
          lastSeenAt: parseable(s.lastSeenAt) ? s.lastSeenAt : null,
          proof: 'Okta session ACTIVE in supplied session inventory' }));
    } else if (s.status === 'REVOKED' && parseable(s.revokedAt)) {
      enumerated.push(item('active_session', s.id, 'REVOKED',
        { revokedAt: s.revokedAt, device: s.device || null,
          proof: 'Okta session REVOKED in supplied session inventory' }));
    } else if (s.status === 'EXPIRED' && parseable(s.expiresAt)) {
      enumerated.push(item('active_session', s.id, 'REVOKED',
        { revokedAt: s.expiresAt, device: s.device || null,
          proof: 'Okta session EXPIRED at expiresAt (dead by expiry, ' +
            'recorded as revokedAt)' }));
    } else {
      enumerated.push(item('active_session', s.id, 'UNVERIFIED',
        { proof: `Okta session status ${JSON.stringify(s.status ?? null)} ` +
          'unknown or missing timestamp; fail-closed' }));
    }
  }
  for (const entry of Array.isArray(devices) ? devices : []) {
    const d = isObj(entry?.device) ? entry.device : entry;
    if (!isObj(d) || typeof d.id !== 'string' || !d.id) {
      problems.push('Okta device entry malformed (no device id)');
      enumerated.push(item('trusted_device', null, 'UNVERIFIED',
        { proof: 'Okta device entry malformed (no device id); fail-closed' }));
    } else if (d.status === 'ACTIVE' || d.status === 'SUSPENDED') {
      enumerated.push(item('trusted_device', d.id, 'ACTIVE',
        { device: d.profile?.displayName || d.profile?.platform || null,
          proof: `Okta enrolled device ${d.status} in complete user-device inventory` }));
    } else if (d.status === 'DEACTIVATED') {
      enumerated.push(item('trusted_device', d.id, 'REVOKED',
        { revokedAt: parseable(d.lastUpdated) ? d.lastUpdated : receiptAt(revokeReceipts.devicesDeactivated),
          device: d.profile?.displayName || d.profile?.platform || null,
          proof: 'Okta enrolled device DEACTIVATED in complete user-device inventory' }));
    } else {
      enumerated.push(item('trusted_device', d.id, 'UNVERIFIED',
        { proof: `Okta device status ${JSON.stringify(d.status ?? null)} unknown; fail-closed` }));
    }
  }
  const clearAt = receiptAt(revokeReceipts.clearSessions);
  const grantsDeletedAt = receiptAt(revokeReceipts.grantsDeleted);
  const noLiveGrant = Array.isArray(grants) &&
    !enumerated.some(i => i.type === 'personal_access_token' &&
      i.status !== 'REVOKED');
  const legs = deprovisioned && clearAt;
  const coverage = {
    active_session: legs ? { status: 'REVOKED', revokedAt: clearAt,
      proof: 'DELETE /users/{id}/sessions?oauthTokens=true succeeded and ' +
        'user read back DEPROVISIONED' } : null,
    refresh_token: legs && noLiveGrant ? { status: 'REVOKED',
      revokedAt: clearAt,
      proof: 'clear-sessions with oauthTokens=true succeeded, complete ' +
        'grants read-back has no live grant, user DEPROVISIONED' } : null,
    persistent_login: legs ? { status: 'REVOKED', revokedAt: clearAt,
      proof: 'Okta sessions cleared (session cookie invalidated) and user ' +
        'read back DEPROVISIONED' } : null,
    personal_access_token: deprovisioned && noLiveGrant &&
        (clearAt || grantsDeletedAt)
      ? { status: 'REVOKED', revokedAt: latest(clearAt, grantsDeletedAt),
          proof: 'complete grants read-back has no live grant after ' +
            'grant deletion / oauthTokens=true clear, user DEPROVISIONED' }
      : null,
    trusted_device: deprovisioned && clearAt && Array.isArray(devices) &&
        devices.length === 0
      ? { status: 'REVOKED', revokedAt: clearAt,
          proof: 'complete Okta user-device inventory read back empty after ' +
            'clear-sessions and user DEPROVISIONED; no enrolled trusted device remains linked' }
      : null,
  };
  const items = assemble('okta', enumerated, coverage, additionalProofs);
  return finish('okta', { userIdForScope: user?.id, accountState, items,
    complete: problems.length === 0, problems,
    method: 'Okta admin API inventory (GET user + complete grants list) ' +
      'with revoke receipts and post-revoke read-back' });
}

export function transformEntraInventory({ user, oauth2PermissionGrants,
  revokeReceipts = {}, pagination, additionalProofs } = {}) {
  const problems = [];
  paginationProblem(pagination, problems);
  const userOk = isObj(user) && typeof user.id === 'string' && user.id &&
    typeof user.accountEnabled === 'boolean';
  if (!userOk) problems.push('Entra user missing/malformed or accountEnabled not boolean');
  const disabled = userOk && user.accountEnabled === false;
  const accountState = !userOk ? 'unknown' : disabled ? 'disabled' : 'enabled';
  if (!Array.isArray(oauth2PermissionGrants))
    problems.push('Entra oauth2PermissionGrants list missing/malformed');
  const enumerated = [];
  for (const g of Array.isArray(oauth2PermissionGrants)
      ? oauth2PermissionGrants : []) {
    if (!isObj(g) || typeof g.id !== 'string' || !g.id ||
        typeof g.clientId !== 'string' || !g.clientId) {
      enumerated.push(item('personal_access_token',
        isObj(g) && typeof g.id === 'string' ? g.id : null, 'UNVERIFIED',
        { proof: 'Entra oauth2PermissionGrant entry malformed ' +
          '(id/clientId required); fail-closed' }));
    } else {
      // Graph grants carry no status field: presence in the complete
      // list means the delegated grant exists.
      enumerated.push(item('personal_access_token', g.id, 'ACTIVE',
        { proof: `Entra oauth2PermissionGrant present (clientId=${g.clientId}, ` +
          `scope=${g.scope || 'unspecified'})` }));
    }
  }
  const revokeAt = receiptAt(revokeReceipts.revokeSignInSessions);
  const grantsDeletedAt = receiptAt(revokeReceipts.grantsDeleted);
  const noLiveGrant = Array.isArray(oauth2PermissionGrants) &&
    enumerated.every(i => i.status === 'REVOKED');
  const legs = disabled && revokeAt;
  const coverage = {
    active_session: legs ? { status: 'REVOKED', revokedAt: revokeAt,
      proof: 'Graph revokeSignInSessions succeeded (session cookies ' +
        'invalidated) and accountEnabled read back false; already-issued ' +
        'access tokens may live until expiry (Microsoft limitation)' } : null,
    refresh_token: legs && noLiveGrant ? { status: 'REVOKED',
      revokedAt: revokeAt,
      proof: 'revokeSignInSessions invalidates refresh tokens, complete ' +
        'grants read-back empty, accountEnabled=false' } : null,
    persistent_login: legs ? { status: 'REVOKED', revokedAt: revokeAt,
      proof: 'revokeSignInSessions invalidates persistent session cookies ' +
        'and accountEnabled read back false' } : null,
    personal_access_token: disabled && noLiveGrant &&
        (grantsDeletedAt || revokeAt)
      ? { status: 'REVOKED', revokedAt: latest(grantsDeletedAt, revokeAt),
          proof: 'complete oauth2PermissionGrants read-back empty after ' +
            'grant deletion, accountEnabled=false' }
      : null,
    trusted_device: null, // revokeSignInSessions does not prove PRT/device death
  };
  const items = assemble('entra', enumerated, coverage, additionalProofs);
  return finish('entra', { userIdForScope: user?.id, accountState, items,
    complete: problems.length === 0, problems,
    method: 'Microsoft Graph inventory (GET user + complete ' +
      'oauth2PermissionGrants list) with revoke receipts and read-back' });
}

export function transformGoogleInventory({ user, tokens,
  revokeReceipts = {}, pagination, additionalProofs } = {}) {
  const problems = [];
  paginationProblem(pagination, problems);
  const userOk = isObj(user) &&
    (typeof user.id === 'string' && user.id ||
     typeof user.primaryEmail === 'string' && user.primaryEmail) &&
    typeof user.suspended === 'boolean';
  if (!userOk) problems.push('Google user missing/malformed or suspended not boolean');
  const suspended = userOk && user.suspended === true;
  const accountState = !userOk ? 'unknown' : suspended ? 'disabled' : 'enabled';
  if (!Array.isArray(tokens)) problems.push('Google tokens list missing/malformed');
  const enumerated = [];
  for (const t of Array.isArray(tokens) ? tokens : []) {
    if (!isObj(t) || typeof t.clientId !== 'string' || !t.clientId) {
      enumerated.push(item('personal_access_token', null, 'UNVERIFIED',
        { proof: 'Google token entry malformed (no clientId); fail-closed' }));
    } else {
      enumerated.push(item('personal_access_token', t.clientId, 'ACTIVE',
        { proof: 'Google third-party OAuth token present ' +
          `(${t.displayText || t.clientId})` }));
    }
  }
  const signOutAt = receiptAt(revokeReceipts.signOut);
  const tokensDeletedAt = receiptAt(revokeReceipts.tokensDeleted);
  const noLiveToken = Array.isArray(tokens) &&
    enumerated.every(i => i.status === 'REVOKED');
  const coverage = {
    active_session: suspended && signOutAt ? { status: 'REVOKED',
      revokedAt: signOutAt,
      proof: 'Admin SDK signOut succeeded and user read back suspended' }
      : null,
    // signOut alone does NOT revoke OAuth tokens: refresh_token and
    // personal_access_token additionally require the token-deletion
    // receipt plus a complete empty tokens read-back.
    refresh_token: suspended && tokensDeletedAt && noLiveToken
      ? { status: 'REVOKED', revokedAt: tokensDeletedAt,
          proof: 'every inventoried OAuth token deleted, complete tokens ' +
            'read-back empty, user suspended' } : null,
    persistent_login: suspended && signOutAt ? { status: 'REVOKED',
      revokedAt: signOutAt,
      proof: 'signOut ended web/persistent sessions and user read back ' +
        'suspended' } : null,
    personal_access_token: suspended && tokensDeletedAt && noLiveToken
      ? { status: 'REVOKED', revokedAt: tokensDeletedAt,
          proof: 'complete tokens read-back empty after token deletion, ' +
            'user suspended' } : null,
    trusted_device: null, // no device endpoint in this adapter
  };
  const items = assemble('google', enumerated,
    coverage, additionalProofs);
  return finish('google', { userIdForScope: user?.id || user?.primaryEmail,
    accountState, items, complete: problems.length === 0, problems,
    method: 'Google Admin SDK inventory (GET user + complete tokens ' +
      'list) with revoke receipts and post-revoke read-back' });
}


// Auth0 authentication-method types bound to an enrolled device/factor.
// password/email/email-verification/recovery-code/phone are known
// non-device methods: they neither prove nor disprove a trusted device,
// so they are ignored for trusted_device (never silently counted).
export const AUTH0_DEVICE_METHOD_TYPES = ['totp', 'push', 'guardian',
  'webauthn-roaming', 'webauthn-platform', 'passkey'];
const AUTH0_NON_DEVICE_METHOD_TYPES = ['password', 'email',
  'email-verification', 'recovery-code', 'phone'];

export function transformAuth0Inventory({ user, sessions, refreshTokens,
  grants, authenticationMethods = null, revokeReceipts = {}, pagination,
  additionalProofs } = {}) {
  const problems = [];
  paginationProblem(pagination, problems);
  const userOk = isObj(user) && typeof user.user_id === 'string' &&
    user.user_id && typeof user.blocked === 'boolean';
  if (!userOk)
    problems.push('Auth0 user missing/malformed or blocked not boolean');
  const blocked = userOk && user.blocked === true;
  const accountState = !userOk ? 'unknown' : blocked ? 'disabled' : 'enabled';
  for (const [name, list] of [['sessions', sessions],
      ['refreshTokens', refreshTokens], ['grants', grants]])
    if (!Array.isArray(list)) problems.push(`Auth0 ${name} list missing/malformed`);
  if (authenticationMethods !== null && !Array.isArray(authenticationMethods))
    problems.push('Auth0 authenticationMethods list malformed');
  const enumerated = [];
  for (const sess of Array.isArray(sessions) ? sessions : []) {
    if (!isObj(sess) || typeof sess.id !== 'string' || !sess.id) {
      enumerated.push(item('active_session', null, 'UNVERIFIED',
        { proof: 'Auth0 session entry malformed (no id); fail-closed' }));
    } else {
      // Presence in the complete sessions list means the Auth0 session
      // exists; there is no per-session status field to trust instead.
      enumerated.push(item('active_session', sess.id, 'ACTIVE',
        { lastSeenAt: parseable(sess.last_interacted_at)
            ? sess.last_interacted_at
            : parseable(sess.updated_at) ? sess.updated_at : null,
          proof: 'Auth0 session present in complete user-sessions list' +
            (Array.isArray(sess.clients) && sess.clients[0]?.client_id
              ? ` (client_id=${sess.clients[0].client_id})` : '') }));
    }
  }
  for (const t of Array.isArray(refreshTokens) ? refreshTokens : []) {
    if (!isObj(t) || typeof t.id !== 'string' || !t.id) {
      enumerated.push(item('refresh_token', null, 'UNVERIFIED',
        { proof: 'Auth0 refresh-token entry malformed (no id); fail-closed' }));
    } else {
      enumerated.push(item('refresh_token', t.id, 'ACTIVE',
        { lastSeenAt: parseable(t.last_exchanged_at) ? t.last_exchanged_at
            : parseable(t.updated_at) ? t.updated_at : null,
          proof: 'Auth0 refresh token present in complete user ' +
            `refresh-tokens list (client_id=${t.client_id || 'unknown'}, ` +
            `rotating=${t.rotating === true})` }));
    }
  }
  for (const g of Array.isArray(grants) ? grants : []) {
    const clientId = isObj(g) ? (g.clientID || g.client_id) : null;
    if (!isObj(g) || typeof g.id !== 'string' || !g.id || !clientId) {
      enumerated.push(item('personal_access_token',
        isObj(g) && typeof g.id === 'string' ? g.id : null, 'UNVERIFIED',
        { proof: 'Auth0 grant entry malformed (id/clientID required); ' +
            'fail-closed' }));
    } else {
      enumerated.push(item('personal_access_token', g.id, 'ACTIVE',
        { proof: `Auth0 consent grant present (clientID=${clientId}, ` +
            `audience=${g.audience || 'unspecified'})` }));
    }
  }
  for (const m of Array.isArray(authenticationMethods)
      ? authenticationMethods : []) {
    if (!isObj(m) || typeof m.id !== 'string' || !m.id ||
        typeof m.type !== 'string' || !m.type) {
      enumerated.push(item('trusted_device', null, 'UNVERIFIED',
        { proof: 'Auth0 authentication-method entry malformed ' +
            '(id/type required); fail-closed' }));
    } else if (AUTH0_NON_DEVICE_METHOD_TYPES.includes(m.type)) {
      continue; // known non-device method: not trusted-device evidence
    } else if (!AUTH0_DEVICE_METHOD_TYPES.includes(m.type)) {
      enumerated.push(item('trusted_device', m.id, 'UNVERIFIED',
        { proof: `Auth0 authentication-method type ${JSON.stringify(m.type)} ` +
            'unknown; fail-closed' }));
    } else if (m.confirmed === true) {
      enumerated.push(item('trusted_device', m.id, 'ACTIVE',
        { device: m.name || m.credential_device_type || null,
          lastSeenAt: parseable(m.last_auth_at) ? m.last_auth_at : null,
          proof: `Auth0 enrolled device-bound authentication method ` +
            `${m.type} confirmed` }));
    } else {
      enumerated.push(item('trusted_device', m.id, 'UNVERIFIED',
        { proof: `Auth0 authentication method ${m.type} confirmed=` +
            `${JSON.stringify(m.confirmed ?? null)}; only confirmed=true ` +
            'is ACTIVE and only an empty read-back is REVOKED' }));
    }
  }
  const sessionsAt = latest(receiptAt(revokeReceipts.deleteSessions),
    receiptAt(revokeReceipts.revokeAccess));
  const refreshAt = latest(receiptAt(revokeReceipts.deleteRefreshTokens),
    receiptAt(revokeReceipts.revokeAccess));
  const grantsAt = receiptAt(revokeReceipts.grantsDeleted);
  const rememberAt = receiptAt(revokeReceipts.invalidateRememberBrowser);
  const methodsAt = receiptAt(revokeReceipts.authenticationMethodsDeleted);
  const noLive = type => !enumerated.some(i => i.type === type &&
    i.status !== 'REVOKED');
  const coverage = {
    active_session: blocked && sessionsAt && Array.isArray(sessions) &&
        noLive('active_session')
      ? { status: 'REVOKED', revokedAt: sessionsAt,
          proof: 'DELETE /users/{id}/sessions succeeded, complete ' +
            'sessions read-back empty, user read back blocked=true; ' +
            'already-issued access tokens may live until expiry' } : null,
    refresh_token: blocked && refreshAt && Array.isArray(refreshTokens) &&
        noLive('refresh_token')
      ? { status: 'REVOKED', revokedAt: refreshAt,
          proof: 'DELETE /users/{id}/refresh-tokens succeeded, complete ' +
            'refresh-tokens read-back empty, user blocked=true' } : null,
    persistent_login: blocked && rememberAt && sessionsAt &&
        Array.isArray(sessions) && noLive('active_session')
      ? { status: 'REVOKED', revokedAt: latest(rememberAt, sessionsAt),
          proof: 'remembered browsers invalidated for all factors, ' +
            'sessions deleted and read back empty, user blocked=true' }
      : null,
    personal_access_token: blocked && grantsAt && Array.isArray(grants) &&
        noLive('personal_access_token')
      ? { status: 'REVOKED', revokedAt: grantsAt,
          proof: 'every inventoried consent grant deleted, complete ' +
            'grants read-back empty, user blocked=true' } : null,
    trusted_device: blocked && rememberAt &&
        Array.isArray(authenticationMethods) && noLive('trusted_device')
      ? { status: 'REVOKED', revokedAt: latest(rememberAt, methodsAt),
          proof: 'complete authentication-methods read-back has no ' +
            'enrolled device-bound factor (totp/push/guardian/webauthn/' +
            'passkey), remembered browsers invalidated, user ' +
            'blocked=true; this proves no enrolled device factor ' +
            'remains, not a hardware wipe' } : null,
  };
  const items = assemble('auth0', enumerated, coverage, additionalProofs);
  return finish('auth0', { userIdForScope: user?.user_id, accountState,
    items, complete: problems.length === 0, problems,
    method: 'Auth0 Management API inventory (GET user + complete ' +
      'sessions/refresh-tokens/grants/authentication-methods lists) ' +
      'with revoke receipts and post-revoke read-back' });
}

const TRANSFORMERS = { okta: transformOktaInventory,
  entra: transformEntraInventory, google: transformGoogleInventory,
  auth0: transformAuth0Inventory };
export function transformVendorInventory(vendor, input) {
  if (!TRANSFORMERS[vendor]) throw new Error(`unknown vendor: ${vendor}`);
  return TRANSFORMERS[vendor](input);
}

// --- HTTP clients (fetch injected; never run against a real vendor in
// this repo's tests) -----------------------------------------------------

function httpClient({ vendor, baseUrl, authHeader, fetchImpl = fetch,
  timeoutMs = 10000 }) {
  if (!baseUrl) throw new Error(`${vendor} baseUrl required`);
  if (!authHeader) throw new Error(`${vendor} admin credential required`);
  const base = String(baseUrl).replace(/\/$/, '');
  const origin = new URL(base).origin;
  async function call(pathOrUrl, { method = 'GET', json = null,
    okStatuses = [200] } = {}) {
    const url = /^https?:\/\//.test(pathOrUrl) ? pathOrUrl
      : `${base}${pathOrUrl}`;
    if (new URL(url).origin !== origin)
      throw new VendorIncompleteError(
        `${vendor} refused foreign-origin URL (pagination next link ` +
        'outside the vendor origin); completeness refused');
    let res;
    try {
      res = await fetchImpl(url, { method,
        signal: AbortSignal.timeout(timeoutMs),
        headers: { Accept: 'application/json', Authorization: authHeader,
          ...(json ? { 'Content-Type': 'application/json' } : {}) },
        ...(json ? { body: JSON.stringify(json) } : {}) });
    } catch (e) {
      throw new VendorUnreachableError(
        `${vendor} unreachable at ${method} ${new URL(url).pathname}: ` +
        `${e.cause?.code || e.name || e.message}`);
    }
    let body = null, raw = '';
    try {
      raw = typeof res.text === 'function' ? await res.text() : '';
      if (!raw && typeof res.json === 'function' && res.text === undefined)
        body = await res.json();
      else if (raw) body = JSON.parse(raw);
    } catch {
      if (okStatuses.includes(res.status) && raw)
        throw new VendorApiError(
          `${vendor} malformed JSON at ${method} ${new URL(url).pathname}`,
          res.status);
    }
    if (!okStatuses.includes(res.status)) {
      const detail = body?.errorSummary || body?.error?.message ||
        body?.error_description || body?.message ||
        (typeof body?.error === 'string' ? body.error : null);
      const code = body?.errorCode || body?.error_code;
      throw new VendorApiError(
        `${vendor} ${method} ${new URL(url).pathname}: HTTP ${res.status}` +
        (detail ? ` (${String(detail).slice(0, 200)}` +
          `${code ? `, ${String(code).slice(0, 80)}` : ''})` : ''), res.status);
    }
    return { status: res.status, body,
      headers: res.headers || { get: () => null } };
  }
  // Follow a paginated list to exhaustion or refuse completeness:
  // repeated cursor, page cap, or a next link we cannot follow all
  // throw VendorIncompleteError instead of attesting a partial list.
  async function collect(firstPath, pageOf) {
    const seen = new Set();
    const all = [];
    let next = firstPath;
    for (let page = 0; next; page++) {
      if (page >= MAX_PAGES || seen.has(next))
        throw new VendorIncompleteError(
          `${vendor} pagination did not terminate cleanly ` +
          `(page=${page}, repeated=${seen.has(next)}); completeness refused`);
      seen.add(next);
      const r = await call(next);
      const { items, next: following } = pageOf(r);
      if (!Array.isArray(items))
        throw new VendorApiError(`${vendor} list page malformed`, r.status);
      all.push(...items);
      next = following || null;
    }
    return { items: all, pagination: { complete: true, pages: seen.size } };
  }
  return { call, collect, baseUrl: base };
}
const linkNext = headers => {
  const link = headers?.get?.('link') || headers?.get?.('Link') || '';
  const m = /<([^>]+)>\s*;\s*rel="next"/.exec(link);
  return m ? m[1] : null;
};
const enc = encodeURIComponent;

export function createOktaClient({ baseUrl, apiToken, fetchImpl,
  timeoutMs, includeDevices = false, deactivateDevices = false,
  now = () => new Date().toISOString() } = {}) {
  const http = httpClient({ vendor: 'okta', baseUrl,
    authHeader: apiToken ? `SSWS ${apiToken}` : null, fetchImpl, timeoutMs });
  const getUser = async userId =>
    (await http.call(`/api/v1/users/${enc(userId)}`)).body;
  const listGrants = userId => http.collect(
    `/api/v1/users/${enc(userId)}/grants`,
    r => ({ items: Array.isArray(r.body) ? r.body : null,
      next: linkNext(r.headers) }));
  const listDevices = userId => http.collect(
    `/api/v1/users/${enc(userId)}/devices`,
    r => ({ items: Array.isArray(r.body) ? r.body : null,
      next: linkNext(r.headers) }));
  const inventory = async userId => {
    const user = await getUser(userId);
    const grants = await listGrants(userId);
    if (!includeDevices)
      return { user, grants: grants.items, pagination: grants.pagination };
    const devices = await listDevices(userId);
    return { user, grants: grants.items, devices: devices.items,
      pagination: { complete: grants.pagination.complete &&
        devices.pagination.complete,
        pages: grants.pagination.pages + devices.pagination.pages } };
  };
  const revoke = async (userId, before) => {
    const receipts = {};
    let deleted = 0;
    for (const g of before?.grants || []) {
      if (!g?.id || g.status === 'REVOKED') continue;
      await http.call(`/api/v1/users/${enc(userId)}/grants/${enc(g.id)}`,
        { method: 'DELETE', okStatuses: [204, 200] });
      deleted++;
    }
    receipts.grantsDeleted = { ok: true, at: now(), count: deleted };
    await http.call(
      `/api/v1/users/${enc(userId)}/sessions?oauthTokens=true`,
      { method: 'DELETE', okStatuses: [204, 200] });
    receipts.clearSessions = { ok: true, at: now() };
    if (includeDevices && deactivateDevices) {
      let deactivated = 0;
      for (const entry of before?.devices || []) {
        const d = entry?.device || entry;
        if (!d?.id || d.status === 'DEACTIVATED') continue;
        await http.call(`/api/v1/devices/${enc(d.id)}/lifecycle/deactivate`,
          { method: 'POST', json: {}, okStatuses: [204, 200] });
        deactivated++;
      }
      receipts.devicesDeactivated = { ok: true, at: now(), count: deactivated };
    }
    await http.call(`/api/v1/users/${enc(userId)}/lifecycle/deactivate`,
      { method: 'POST', json: {}, okStatuses: [200] });
    receipts.deactivate = { ok: true, at: now() };
    return receipts;
  };
  return { vendor: 'okta', source: VENDOR_SOURCES.okta, getUser,
    listGrants, listDevices, inventory, revoke };
}

export function createEntraClient({ baseUrl = 'https://graph.microsoft.com/v1.0',
  accessToken, fetchImpl, timeoutMs,
  now = () => new Date().toISOString() } = {}) {
  const http = httpClient({ vendor: 'entra', baseUrl,
    authHeader: accessToken ? `Bearer ${accessToken}` : null,
    fetchImpl, timeoutMs });
  const getUser = async userId => (await http.call(
    `/users/${enc(userId)}?$select=id,accountEnabled,userPrincipalName,displayName`)).body;
  const listGrants = userId => http.collect(
    `/users/${enc(userId)}/oauth2PermissionGrants`,
    r => ({ items: Array.isArray(r.body?.value) ? r.body.value : null,
      next: r.body?.['@odata.nextLink'] || null }));
  const inventory = async userId => {
    const user = await getUser(userId);
    const grants = await listGrants(userId);
    return { user, oauth2PermissionGrants: grants.items,
      pagination: grants.pagination };
  };
  const revoke = async (userId, before) => {
    const receipts = {};
    let deleted = 0;
    for (const g of before?.oauth2PermissionGrants || []) {
      if (!g?.id) continue;
      await http.call(`/oauth2PermissionGrants/${enc(g.id)}`,
        { method: 'DELETE', okStatuses: [204, 200] });
      deleted++;
    }
    receipts.grantsDeleted = { ok: true, at: now(), count: deleted };
    const r = await http.call(`/users/${enc(userId)}/revokeSignInSessions`,
      { method: 'POST', json: {}, okStatuses: [200] });
    if (r.body?.value !== true)
      throw new VendorApiError(
        'entra revokeSignInSessions did not return value=true', r.status);
    receipts.revokeSignInSessions = { ok: true, at: now() };
    await http.call(`/users/${enc(userId)}`, { method: 'PATCH',
      json: { accountEnabled: false }, okStatuses: [204, 200] });
    receipts.disable = { ok: true, at: now() };
    return receipts;
  };
  return { vendor: 'entra', source: VENDOR_SOURCES.entra, getUser,
    listGrants, inventory, revoke };
}

export function createGoogleClient({ baseUrl = 'https://admin.googleapis.com',
  accessToken, fetchImpl, timeoutMs,
  now = () => new Date().toISOString() } = {}) {
  const http = httpClient({ vendor: 'google', baseUrl,
    authHeader: accessToken ? `Bearer ${accessToken}` : null,
    fetchImpl, timeoutMs });
  const userPath = userKey =>
    `/admin/directory/v1/users/${enc(userKey)}`;
  const getUser = async userKey => (await http.call(userPath(userKey))).body;
  const listTokens = userKey => http.collect(`${userPath(userKey)}/tokens`,
    r => ({ // Admin SDK omits `items` on an empty list.
      items: Array.isArray(r.body?.items) ? r.body.items
        : isObj(r.body) && !r.body.error ? [] : null,
      next: r.body?.nextPageToken
        ? `${userPath(userKey)}/tokens?pageToken=${enc(r.body.nextPageToken)}`
        : null }));
  const inventory = async userKey => {
    const user = await getUser(userKey);
    const tokens = await listTokens(userKey);
    return { user, tokens: tokens.items, pagination: tokens.pagination };
  };
  const revoke = async (userKey, before) => {
    const receipts = {};
    let deleted = 0;
    for (const t of before?.tokens || []) {
      if (!t?.clientId) continue;
      await http.call(`${userPath(userKey)}/tokens/${enc(t.clientId)}`,
        { method: 'DELETE', okStatuses: [204, 200] });
      deleted++;
    }
    receipts.tokensDeleted = { ok: true, at: now(), count: deleted };
    await http.call(`${userPath(userKey)}/signOut`,
      { method: 'POST', json: {}, okStatuses: [200, 204] });
    receipts.signOut = { ok: true, at: now() };
    await http.call(userPath(userKey), { method: 'PATCH',
      json: { suspended: true }, okStatuses: [200] });
    receipts.suspend = { ok: true, at: now() };
    return receipts;
  };
  return { vendor: 'google', source: VENDOR_SOURCES.google, getUser,
    listTokens, inventory, revoke };
}


export function createAuth0Client({ baseUrl, domain, accessToken, fetchImpl,
  timeoutMs, includeAuthenticationMethods = true,
  deleteAuthenticationMethods = false,
  now = () => new Date().toISOString() } = {}) {
  const raw = String(baseUrl || domain || '').replace(/\/$/, '');
  const http = httpClient({ vendor: 'auth0',
    baseUrl: raw && !/^https?:\/\//.test(raw) ? `https://${raw}` : raw,
    authHeader: accessToken ? `Bearer ${accessToken}` : null,
    fetchImpl, timeoutMs });
  const userPath = userId => `/api/v2/users/${enc(userId)}`;
  const getUser = async userId => (await http.call(userPath(userId))).body;
  // Checkpoint pagination (sessions / refresh-tokens): follow `next`
  // cursor via `from` until absent; collect() refuses repeats/caps.
  const checkpoint = (path, key) => http.collect(`${path}?take=100`,
    r => ({ items: Array.isArray(r.body?.[key]) ? r.body[key] : null,
      next: r.body?.next
        ? `${path}?take=100&from=${enc(r.body.next)}` : null }));
  const listSessions = userId =>
    checkpoint(`${userPath(userId)}/sessions`, 'sessions');
  const listRefreshTokens = userId =>
    checkpoint(`${userPath(userId)}/refresh-tokens`, 'tokens');
  // Grants use page/per_page; include_totals=true is required so
  // completeness is proven against the vendor total, never assumed from
  // a short page. A missing/malformed total refuses completeness.
  const listGrants = userId => {
    let total = null, seen = 0;
    return http.collect(
      `/api/v2/grants?user_id=${enc(userId)}&per_page=100&page=0` +
        '&include_totals=true',
      r => {
        if (!isObj(r.body) || !Array.isArray(r.body.grants) ||
            !Number.isInteger(r.body.total) || r.body.total < 0)
          throw new VendorIncompleteError(
            'auth0 grants page missing grants/total; completeness refused');
        if (total === null) total = r.body.total;
        if (r.body.total !== total)
          throw new VendorIncompleteError(
            'auth0 grants total changed mid-pagination; completeness refused');
        seen += r.body.grants.length;
        if (seen > total)
          throw new VendorIncompleteError(
            'auth0 grants returned more than the attested total; ' +
            'completeness refused');
        const page = Number.isInteger(r.body.start) && r.body.limit > 0
          ? Math.floor(r.body.start / r.body.limit) : null;
        return { items: r.body.grants,
          next: seen < total
            ? `/api/v2/grants?user_id=${enc(userId)}&per_page=100` +
              `&page=${(page ?? 0) + 1}&include_totals=true`
            : null };
      });
  };
  const listAuthenticationMethods = async userId => {
    const r = await http.call(`${userPath(userId)}/authentication-methods`);
    if (!Array.isArray(r.body))
      throw new VendorApiError(
        'auth0 authentication-methods list malformed', r.status);
    return { items: r.body, pagination: { complete: true, pages: 1 } };
  };
  const inventory = async userId => {
    const user = await getUser(userId);
    const sessions = await listSessions(userId);
    const refreshTokens = await listRefreshTokens(userId);
    const grants = await listGrants(userId);
    const methods = includeAuthenticationMethods
      ? await listAuthenticationMethods(userId) : null;
    const pages = [sessions, refreshTokens, grants, methods]
      .filter(Boolean).reduce((n, l) => n + l.pagination.pages, 0);
    return { user, sessions: sessions.items,
      refreshTokens: refreshTokens.items, grants: grants.items,
      authenticationMethods: methods ? methods.items : null,
      pagination: { complete: true, pages } };
  };
  const revoke = async (userId, before) => {
    const receipts = {};
    let deleted = 0;
    for (const g of before?.grants || []) {
      if (!g?.id) continue;
      await http.call(`/api/v2/grants/${enc(g.id)}`,
        { method: 'DELETE', okStatuses: [204, 200] });
      deleted++;
    }
    receipts.grantsDeleted = { ok: true, at: now(), count: deleted };
    // Refresh tokens first: deleting sessions alone leaves them alive.
    await http.call(`${userPath(userId)}/refresh-tokens`,
      { method: 'DELETE', okStatuses: [202, 204, 200] });
    receipts.deleteRefreshTokens = { ok: true, at: now() };
    await http.call(`${userPath(userId)}/sessions`,
      { method: 'DELETE', okStatuses: [202, 204, 200] });
    receipts.deleteSessions = { ok: true, at: now() };
    await http.call(
      `${userPath(userId)}/multifactor/actions/invalidate-remember-browser`,
      { method: 'POST', json: {}, okStatuses: [204, 200, 202] });
    receipts.invalidateRememberBrowser = { ok: true, at: now() };
    if (includeAuthenticationMethods && deleteAuthenticationMethods) {
      let removed = 0;
      for (const m of before?.authenticationMethods || []) {
        // Only device-bound factors: never delete password/email methods.
        if (!m?.id || !AUTH0_DEVICE_METHOD_TYPES.includes(m.type)) continue;
        await http.call(
          `${userPath(userId)}/authentication-methods/${enc(m.id)}`,
          { method: 'DELETE', okStatuses: [204, 200] });
        removed++;
      }
      receipts.authenticationMethodsDeleted =
        { ok: true, at: now(), count: removed };
    }
    await http.call(userPath(userId), { method: 'PATCH',
      json: { blocked: true }, okStatuses: [200] });
    receipts.block = { ok: true, at: now() };
    return receipts;
  };
  return { vendor: 'auth0', source: VENDOR_SOURCES.auth0, getUser,
    listSessions, listRefreshTokens, listGrants,
    listAuthenticationMethods, inventory, revoke };
}

const CLIENTS = { okta: createOktaClient, entra: createEntraClient,
  google: createGoogleClient, auth0: createAuth0Client };
export function createVendorClient(vendor, opts) {
  if (!CLIENTS[vendor]) throw new Error(`unknown vendor: ${vendor}`);
  return CLIENTS[vendor](opts);
}

// --- Evidence -------------------------------------------------------------
// Unsigned shape = exactly what connector/sign-evidence.mjs consumes.
// With the operator's registered connector privateKey, returns signed
// evidence in the shape sessionSurface() verifies. Incomplete inventory
// refuses to produce either (completeness is never attested partially).
export function buildVendorEvidence({ vendor, connectorId, subjectAccountId,
  checkedAt, inventory, privateKey = null }) {
  if (!VENDORS.includes(vendor)) throw new Error(`unknown vendor: ${vendor}`);
  if (!connectorId || !subjectAccountId || !parseable(checkedAt))
    throw new Error('connectorId, subjectAccountId, parseable checkedAt required');
  if (!inventory?.completeness?.complete)
    throw new VendorIncompleteError(
      `${vendor} inventory completeness refused ` +
      `(${(inventory?.problems || ['incomplete']).join('; ')}); ` +
      'no sign-ready evidence produced');
  const source = VENDOR_SOURCES[vendor];
  const unsignedEvidence = { connectorId, source, surface: 'sessionsDevices',
    subjectAccountId, items: inventory.items,
    completeness: { method: inventory.completeness.method,
      inventoryScope: inventory.completeness.inventoryScope } };
  const evidence = privateKey ? buildSignedEvidence({ connectorId, source,
    surface: 'sessionsDevices', checkedAt, subjectAccountId,
    items: inventory.items, privateKey,
    completeness: completenessFor(inventory.items,
      inventory.completeness.method, inventory.completeness.inventoryScope,
      checkedAt, connectorId) }) : unsignedEvidence;
  return { vendor, source, signed: !!privateKey, evidence, unsignedEvidence };
}
export const vendorTrustedConnector = (vendor, connectorId, publicKey) =>
  ({ connectorId, source: VENDOR_SOURCES[vendor],
    surfaces: ['sessionsDevices'], alg: 'ed25519', publicKey });

// --- Inventory -> revoke -> read-back run ----------------------------------
// Any vendor failure (unreachable, HTTP error, malformed, incomplete
// pagination) aborts fail-closed: verdict UNVERIFIED, evidence null.
// An incomplete BEFORE inventory aborts before any revoke call, so the
// adapter never revokes blind and then claims completeness it never had.
export async function runVendorRevocation(vendor, { client, userId,
  subjectAccountId, connectorId = `${vendor}-idp-connector`,
  privateKey = null, publicKey = null, additionalProofs,
  now = () => new Date().toISOString(), ...clientOpts } = {}) {
  const c = client || createVendorClient(vendor, { now, ...clientOpts });
  const steps = [];
  const step = (action, detail) => steps.push({ action, detail, at: now() });
  const base = { vendor, source: VENDOR_SOURCES[vendor], live: false,
    surface: 'sessionsDevices', steps,
    note: 'Vendor adapter run; production status depends entirely on ' +
      'the operator credential/tenant used. This repo has never run it ' +
      'against production Okta/Entra/Google/Auth0.' };
  try {
    const beforeRaw = await c.inventory(userId);
    const before = transformVendorInventory(vendor, beforeRaw);
    step('inventory (before revoke)',
      `account=${before.accountState} items=` +
      before.items.map(i => `${i.type}=${i.status}`).join(', '));
    if (!before.completeness.complete)
      throw new VendorIncompleteError(
        `before-inventory completeness refused (${before.problems.join('; ')}); ` +
        'aborting before revoke');
    const receipts = await c.revoke(userId, beforeRaw);
    step('revoke at vendor', Object.keys(receipts).join(', '));
    const afterRaw = await c.inventory(userId);
    const after = transformVendorInventory(vendor,
      { ...afterRaw, revokeReceipts: receipts, additionalProofs });
    step('inventory read-back (after revoke)',
      `account=${after.accountState} items=` +
      after.items.map(i => `${i.type}=${i.status}`).join(', '));
    const checkedAt = now();
    const built = buildVendorEvidence({ vendor, connectorId,
      subjectAccountId, checkedAt, inventory: after, privateKey });
    let gate = null, verdict;
    if (privateKey && publicKey) {
      gate = sessionSurface(built.evidence, checkedAt,
        { trustedConnectors: [vendorTrustedConnector(vendor, connectorId,
            publicKey)],
          subjectAccountId });
      verdict = gate.status === 'verified' ? 'VERIFIED-REVOKED'
        : gate.status === 'open' ? 'OPEN' : 'UNVERIFIED';
    } else {
      verdict = after.items.some(i => i.status === 'ACTIVE') ? 'OPEN'
        : after.items.every(i => i.status === 'REVOKED')
          ? 'VERIFIED-REVOKED' : 'UNVERIFIED';
    }
    return { ...base, ok: verdict === 'VERIFIED-REVOKED', verdict,
      gateChecked: !!gate,
      gate: gate ? { status: gate.status, detail: gate.detail } : null,
      before: { accountState: before.accountState, items: before.items },
      after: { accountState: after.accountState, items: after.items },
      receipts, signed: built.signed, evidence: built.evidence,
      unsignedEvidence: built.unsignedEvidence, error: null };
  } catch (e) {
    step('failure (fail-closed)', e.message);
    return { ...base, ok: false, verdict: 'UNVERIFIED', gateChecked: false,
      gate: null, before: null, after: null, receipts: null,
      signed: false, evidence: null, unsignedEvidence: null,
      error: e.message };
  }
}
export const runOktaRevocation = opts => runVendorRevocation('okta', opts);
export const runEntraRevocation = opts => runVendorRevocation('entra', opts);
export const runGoogleRevocation = opts => runVendorRevocation('google', opts);
export const runAuth0Revocation = opts => runVendorRevocation('auth0', opts);
