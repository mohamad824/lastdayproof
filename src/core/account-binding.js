// Binding a leaver email to a real Atlassian accountId.
//
// Jira user search matches the query server-side (including against the
// email), but privacy settings routinely hide `emailAddress` in the
// response — especially for invited/suspended users. Requiring the
// returned emailAddress therefore made binding impossible for exactly
// the suspended leaver the SEALED path exists for.
//
// Binding rule (fail-closed): a user binds only when
//   1. the returned emailAddress exactly matches (case-insensitive), or
//   2. the user's accountId equals the subjectAccountId that ALL five
//      signed bundle surfaces agree on AND that accountId appears in
//      the server-side search results for the leaver email query, or
//   3. that same bundle subject appears in the all-users directory
//      (GET /rest/api/3/users/search, which includes inactive and
//      deleted accounts) AND a verified signed manager attestation
//      binds the searched leaver email to that accountId.
// Case 2/3 never trust a caller-supplied accountId on its own: the id
// must come from signed evidence and Atlassian's own directory must
// return that same account.
//
// Why case 3 exists: GET /rest/api/3/user/search only finds ACTIVE
// users, so a suspended leaver — exactly who the SEALED path exists
// for — is never returned by it, no matter the query. The all-users
// directory does return inactive accounts, but it does not expose
// emailAddress, so directory presence alone cannot bind an email to
// an accountId; the signed attestation supplies that binding and is
// verified before the directory row is accepted.
import { SEALED_SURFACES } from './sealed-bundle.js';

export function bundleSubjectAccountId(bundle) {
  const ids = SEALED_SURFACES.map(s =>
    bundle?.externalEvidence?.[s]?.payload?.subjectAccountId || null);
  if (ids.some(id => !id)) return null;
  return ids.every(id => id === ids[0]) ? ids[0] : null;
}

export function selectBoundUser(users, email, expectedAccountId = null) {
  const addr = String(email || '').trim().toLowerCase();
  const list = (Array.isArray(users) ? users : []).filter(u => u?.accountId);
  const byEmail = list.find(u =>
    String(u.emailAddress || '').toLowerCase() === addr);
  if (byEmail) {
    if (expectedAccountId && byEmail.accountId !== expectedAccountId)
      return { error: `email ${addr} resolves to accountId ` +
        `${byEmail.accountId}, but the signed bundle is bound to ` +
        `${expectedAccountId}; refusing to bind` };
    return { user: byEmail, boundBy: 'emailAddress' };
  }
  if (expectedAccountId) {
    const byBundle = list.find(u => u.accountId === expectedAccountId);
    if (byBundle) return { user: byBundle, boundBy: 'bundle+search' };
    return { error: `accountId ${expectedAccountId} from the signed ` +
      `bundle was not returned by Jira user search for ${addr}; ` +
      'accountId cannot be bound (emailAddress hidden and search ' +
      'did not confirm the bundle subject)' };
  }
  return { error: `no Jira user with email ${addr}; ` +
    'accountId cannot be bound' };
}

// Canonical user binding: after a search row binds, the canonical
// record (GET /rest/api/3/user?accountId=) must confirm the SAME
// identity. A canonical record naming a different accountId, or
// exposing a different emailAddress than the one searched, refuses
// the bind — search matches display names too, so a bundle subject
// appearing in results is not proof the searched email is that
// account when Atlassian itself exposes a conflicting email.
// A missing/error canonical body leaves the search row standing
// (canonical:false); callers must then fail closed on any field
// the search row does not prove (notably `active`).
export function mergeCanonicalUser(boundUser, canonical, email) {
  if (!canonical || typeof canonical !== 'object' || !canonical.accountId)
    return { user: boundUser, canonical: false };
  if (canonical.accountId !== boundUser.accountId)
    return { error: `canonical user record accountId ` +
      `${canonical.accountId} does not match bound accountId ` +
      `${boundUser.accountId}; refusing to bind` };
  const addr = String(email || '').trim().toLowerCase();
  const canonicalEmail =
    String(canonical.emailAddress || '').trim().toLowerCase();
  if (canonicalEmail && addr && canonicalEmail !== addr)
    return { error: `canonical user record email ${canonicalEmail} ` +
      `does not match searched email ${addr}; refusing to bind` };
  return { user: { ...boundUser, ...canonical }, canonical: true };
}

// `active` is tri-state in practice: search rows for invited or
// suspended accounts may omit it. Unknown is never active (attestor/
// revoker) and never inactive (leaver) — both fail closed.
export function activeState(user) {
  if (user?.active === true) return 'active';
  if (user?.active === false) return 'inactive';
  return 'unknown';
}

// All-users directory binding (inactive leaver). `users` is the full
// paginated GET /rest/api/3/users/search listing (active + inactive +
// deleted). Email conflict anywhere refuses; a directory row whose
// email is hidden binds only with a verified signed email binding.
export function selectDirectoryBoundUser(users, email,
  expectedAccountId = null, { signedEmailBinding = false } = {}) {
  const addr = String(email || '').trim().toLowerCase();
  const list = (Array.isArray(users) ? users : []).filter(u => u?.accountId);
  const byEmail = list.find(u =>
    String(u.emailAddress || '').trim().toLowerCase() === addr && addr);
  if (byEmail) {
    if (expectedAccountId && byEmail.accountId !== expectedAccountId)
      return { error: `email ${addr} resolves to accountId ` +
        `${byEmail.accountId} in the all-users directory, but the ` +
        `signed bundle is bound to ${expectedAccountId}; refusing to bind` };
    return { user: byEmail, boundBy: 'users-search-email' };
  }
  if (!expectedAccountId)
    return { error: `no user with email ${addr} in the all-users ` +
      'directory; accountId cannot be bound' };
  const byId = list.find(u => u.accountId === expectedAccountId);
  if (!byId)
    return { error: `accountId ${expectedAccountId} from the signed ` +
      'bundle was not returned by Jira users/search (all users, ' +
      `including inactive) for ${addr}; accountId cannot be bound` };
  const rowEmail = String(byId.emailAddress || '').trim().toLowerCase();
  if (rowEmail && rowEmail !== addr)
    return { error: `all-users directory email ${rowEmail} for ` +
      `accountId ${expectedAccountId} does not match searched email ` +
      `${addr}; refusing to bind` };
  if (rowEmail === addr && addr)
    return { user: byId, boundBy: 'users-search-email' };
  if (!signedEmailBinding)
    return { error: `accountId ${expectedAccountId} is in the ` +
      'all-users directory, but users/search does not expose its ' +
      `emailAddress and no verified signed attestation binds ${addr} ` +
      'to that accountId; refusing to bind' };
  return { user: byId,
    boundBy: 'bundle+users-search+signed-attestation' };
}

// Exhaustive all-users directory walk. fetchPage(startAt, maxResults)
// resolves { status, users }. A short page ends the walk; HTTP error,
// non-array body, a repeated page (server ignoring startAt), or full
// pages at the cap are errors — never bind on a truncated directory
// where the leaver (or a conflicting email) could hide past page 1.
export async function fetchAllDirectoryUsers(fetchPage,
  { pageSize = 200, maxPages = 50 } = {}) {
  const users = []; const seen = new Set(); let startAt = 0;
  for (let page = 0; page < maxPages; page++) {
    let res;
    try { res = await fetchPage(startAt, pageSize); }
    catch (e) { return { error: `users/search failed: ${e.message}` }; }
    if (!res || res.status >= 400)
      return { error: `users/search HTTP ${res?.status ?? 'unknown'}` };
    if (!Array.isArray(res.users))
      return { error: 'users/search response is not an array; ' +
        'directory inventory incomplete' };
    const fingerprint = res.users.map(u => u?.accountId || '').join(',');
    if (res.users.length && seen.has(fingerprint))
      return { error: 'users/search pagination repeats a page; ' +
        'directory inventory not exhaustive' };
    seen.add(fingerprint);
    users.push(...res.users);
    if (res.users.length < pageSize)
      return { users, pages: page + 1, complete: true };
    startAt += res.users.length;
  }
  return { error: `users/search still returning full pages after ` +
    `${maxPages}-page cap (${users.length} users); directory ` +
    'inventory not exhaustive' };
}
