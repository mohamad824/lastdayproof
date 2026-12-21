// Signed manager attestation: the attestor (manager) does NOT need an
// Atlassian account, a password, or a login card. They hold an Ed25519
// key; the public key is operator-registered in the bundle and the
// attestation payload is signed over the exact exit being sealed.
// Trust scope, stated plainly: verification proves the holder of the
// registered manager key signed this exit/leaver/employment statement
// and that the attestor identity differs from revoker and leaver. It
// does not by itself prove the key holder is a real-world manager —
// that binding is the operator's key-registration decision, exactly as
// with trustedConnectors. Test attestations must be labelled test.
import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { canonical } from './detectors.js';

export const managerAttestationEnvelope = payload =>
  canonical({ type: 'manager-attestation', payload });

const DAY = 864e5;
export function verifyManagerAttestation(att, { exitId, leaverAccountId,
  leaverEmail, revokerId, revokerEmail = null, adminAccountId = null,
  adminEmail = null, now = Date.now() } = {}) {
  const p = att?.payload;
  if (!p || typeof p !== 'object')
    return { ok: false, error: 'managerAttestation.payload required' };
  const email = String(p.attestorEmail || '').trim().toLowerCase();
  if (!email.includes('@'))
    return { ok: false, error: 'manager attestation: attestorEmail required' };
  if (leaverEmail && email === String(leaverEmail).toLowerCase())
    return { ok: false, error: 'manager attestation: attestor is the leaver; self-attestation cannot seal' };
  if (p.exitId !== exitId)
    return { ok: false, error: `manager attestation bound to exit ${p.exitId || 'nothing'}, not ${exitId}` };
  // Optional admin binding inside the signed payload: when the manager
  // named the admin who may register this attestation, only that admin
  // (verified server-side) can submit it — a copied bundle cannot be
  // registered by a different admin.
  if (p.adminAccountId && adminAccountId && p.adminAccountId !== adminAccountId)
    return { ok: false, error: 'manager attestation bound to a different admin accountId' };
  if (p.adminEmail && adminEmail &&
      String(p.adminEmail).toLowerCase() !== String(adminEmail).toLowerCase())
    return { ok: false, error: 'manager attestation bound to a different admin email' };
  if (leaverEmail &&
      String(p.leaverEmail || '').trim().toLowerCase() !==
        String(leaverEmail).trim().toLowerCase())
    return { ok: false, error: 'manager attestation bound to a different leaver email' };
  if (p.leaverAccountId !== leaverAccountId)
    return { ok: false, error: 'manager attestation bound to a different leaver accountId' };
  if (p.employmentStatus !== 'ended' || !Number.isFinite(Date.parse(p.lastDay)) ||
      Date.parse(p.lastDay) > now)
    return { ok: false, error: 'manager attestation must state employmentStatus=ended with a past lastDay' };
  const at = Date.parse(p.attestedAt);
  if (!Number.isFinite(at) || at > now + 5 * 60e3 || now - at > 7 * DAY)
    return { ok: false, error: 'manager attestation attestedAt must be fresh (<=7 days, not future)' };
  if (att.signature?.alg !== 'ed25519' || !att.signature?.value || !att.publicKey)
    return { ok: false, error: 'manager attestation needs ed25519 signature + publicKey' };
  let valid = false;
  try {
    const key = String(att.publicKey).includes('BEGIN')
      ? createPublicKey(att.publicKey)
      : createPublicKey({ key: Buffer.from(String(att.publicKey), 'base64'),
          format: 'der', type: 'spki' });
    valid = cryptoVerify(null, Buffer.from(managerAttestationEnvelope(p)),
      key, Buffer.from(String(att.signature.value), 'base64'));
  } catch { valid = false; }
  if (!valid)
    return { ok: false, error: 'manager attestation signature does not verify' };
  const attestorId = `manager:${email}`;
  if (revokerId && attestorId === revokerId)
    return { ok: false, error: 'attestor and revoker are the same identity; separation of duties requires two distinct people' };
  // The signed attestorId (manager:<email>) never equals an Atlassian
  // accountId, so identity comparison alone lets the revoker (or the
  // submitting admin) sign their own manager attestation under their
  // own email and fill both roles. Compare emails too: attestor must
  // be a different person from revoker and from the submitting admin.
  if (revokerEmail && email === String(revokerEmail).trim().toLowerCase())
    return { ok: false, error: 'attestor email is the revoker email; separation of duties requires two distinct people' };
  if (adminEmail && email === String(adminEmail).trim().toLowerCase())
    return { ok: false, error: 'attestor email is the submitting admin email; the admin cannot attest as the manager' };
  return { ok: true, attestorId, attestorEmail: email,
    attestorName: p.attestorName || email, attestedAt: p.attestedAt,
    lastDay: p.lastDay, label: p.label || null,
    adminAccountId: p.adminAccountId || null,
    adminEmail: p.adminEmail || null };
}
