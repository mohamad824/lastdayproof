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
//      the server-side search results for the leaver email query.
// Case 2 never trusts a caller-supplied accountId on its own: the id
// must come from signed evidence and Atlassian's own search for the
// email must return that same account.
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
