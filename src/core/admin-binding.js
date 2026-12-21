// Binding admin attestation: the signed-in admin who submits a SEALED
// bundle is bound server-side to the exact attestation they register.
// The Forge principal alone is an opaque id; Jira /myself must confirm
// that same accountId, active, with an email — otherwise nothing is
// stored. The binding records a digest of the manager attestation
// envelope (or the account-attestor identity) plus exit/leaver, so the
// admin cannot later swap the attestation under the same record
// without the digest changing. It does not prove the admin holds any
// particular org-admin role; it proves which verified active account
// attested, at submit time, to this exact exit statement.
import { createHash } from 'node:crypto';
import { canonical } from './detectors.js';
import { managerAttestationEnvelope } from './manager-attestation.js';

export const attestationDigest = attestation =>
  createHash('sha256').update(attestation?.payload
    ? managerAttestationEnvelope(attestation.payload)
    : canonical({ type: 'account-attestation', attestation })).digest('hex');

// me = Jira /rest/api/3/myself body for the signed-in principal.
export function bindAdmin({ principal, me, exitId, leaverAccountId,
  attestation, now = new Date().toISOString() } = {}) {
  if (!principal) return { ok: false, error: 'admin binding: signed-in principal required' };
  if (!me || typeof me !== 'object')
    return { ok: false, error: 'admin binding: /myself did not confirm the submitting admin; refusing to register attestation unbound' };
  if (me.accountId !== principal)
    return { ok: false, error: 'admin binding: /myself accountId does not match the Forge principal; refusing' };
  if (me.active !== true)
    return { ok: false, error: 'admin binding: submitting admin is not verified active; refusing' };
  const email = String(me.emailAddress || '').trim().toLowerCase();
  if (!email.includes('@'))
    return { ok: false, error: 'admin binding: /myself exposed no admin email; refusing to bind an unnamed admin' };
  if (principal === leaverAccountId)
    return { ok: false, error: 'admin binding: submitting admin is the leaver; self-sealing refused' };
  return { ok: true, binding: {
    adminAccountId: principal, adminEmail: email,
    adminName: me.displayName || email, exitId, leaverAccountId,
    attestationDigest: attestationDigest(attestation),
    method: 'forge-principal+jira-myself', boundAt: now } };
}
