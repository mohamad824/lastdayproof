// Exit-record authorization. The acting principal comes from the trusted
// Forge invocation context (context.accountId), never from caller payload.
// A registered record is owned by its registering principal; only the owner
// or explicitly authorized accountIds may register-overwrite, inspect,
// monitor, or request revocation for it. Demo/seed records carry no owner
// and stay readable (labelled demo-scenario), but cannot be claimed by
// registering over a real owned record.
export const principalOf = context => context?.accountId || null;

export function isAuthorized(record, principal) {
  if (!record?.ownerAccountId) return true; // demo/seed, no owner
  if (!principal) return false;
  return principal === record.ownerAccountId ||
    (record.authorizedAccountIds || []).includes(principal);
}

export function authorizeRecord(record, principal, action = 'inspect') {
  if (isAuthorized(record, principal)) return { ok: true };
  return { ok: false,
    error: `Forbidden: principal ${principal || 'anonymous'} is not authorized to ${action} exit record ${record?.id}. Only its owner or authorized accountIds may.` };
}

// Registration: requires a trusted principal; first registration claims
// ownership; overwriting another principal's record is forbidden.
export function authorizeRegistration(existing, principal, exitId) {
  if (!principal)
    return { ok: false, error: 'Forbidden: no trusted principal (context.accountId); cannot register exit records anonymously.' };
  if (existing?.ownerAccountId && !isAuthorized(existing, principal))
    return { ok: false, error: `Forbidden: exit record ${exitId} is owned by another principal; cannot overwrite it.` };
  return { ok: true, ownerAccountId: existing?.ownerAccountId || principal };
}
