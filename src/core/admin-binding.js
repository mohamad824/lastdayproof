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

// Bundle trust digest: connector public keys arrive inside the bundle
// (operator-registered at submit, trust-on-first-use). That trust root
// must never be silent: the submitting admin is bound to the exact
// trustedConnectors + per-surface evidence digests + attestation, so
// swapping a connector key or evidence envelope under the same record
// changes this digest. It proves which verified admin registered
// these exact trust roots; it does not by itself prove a key belongs
// to a real vendor — that registration decision is the operator's and
// is now explicit and auditable instead of implicit.
export const bundleTrustDigest = (bundle, trustedConnectors) =>
  createHash('sha256').update(canonical({
    trustedConnectors: (trustedConnectors || []).map(c => ({
      connectorId: c.connectorId, source: c.source || null,
      surfaces: c.surfaces || [], alg: c.alg, keyId: c.keyId || null,
      publicKey: c.publicKey })),
    evidenceDigests: Object.fromEntries(
      Object.entries(bundle?.externalEvidence || {})
        .map(([k, v]) => [k, v?.digest || null])),
    attestationDigest: attestationDigest(
      bundle?.managerAttestation || null),
  })).digest('hex');

// Canonical bundle checksum for paste transport: sha256 of the
// canonical JSON of the parsed bundle. Key order/whitespace in the
// pasted text do not matter; any content change does.
export const bundleCanonicalDigest = bundle =>
  createHash('sha256').update(canonical(bundle)).digest('hex');

// me = Jira /rest/api/3/myself body for the signed-in principal.
export function bindAdmin({ principal, me, exitId, leaverAccountId,
  attestation, bundleDigest = null, now = new Date().toISOString() } = {}) {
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
    bundleDigest,
    trustModel: bundleDigest
      ? 'operator-registered-at-submit: admin bound to exact connector keys + evidence digests (bundleDigest)'
      : null,
    method: 'forge-principal+jira-myself', boundAt: now } };
}
