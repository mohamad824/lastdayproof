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
