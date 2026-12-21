// SEALED evidence bundle binding: every external surface must be signed
// for the SAME real Atlassian accountId as the exit record employee.
// Placeholder subjects (e.g. a labelled test binding) can never seal a
// person: they are rejected here before anything is stored.
export const SEALED_SURFACES = ['sessionsDevices','apiTokens','automation',
  'credentialExposure','delegatedAccess'];
export function validateSealedBundle(bundle, accountId) {
  if (!accountId || String(accountId).startsWith('user:') ||
      accountId === 'lastdayproof-test-leaver')
    return { ok: false, error: 'real Atlassian accountId required; ' +
      'placeholder subjects cannot seal a person' };
  const ev = bundle?.externalEvidence;
  if (!ev || typeof ev !== 'object')
    return { ok: false, error: 'bundle.externalEvidence required' };
  for (const s of SEALED_SURFACES) {
    const e = ev[s];
    if (!e?.payload || !e?.signature || !e?.connectorId)
      return { ok: false, error: `missing signed evidence: ${s}` };
    if (e.payload.subjectAccountId !== accountId)
      return { ok: false, error: `${s} bound to ` +
        `${e.payload.subjectAccountId || 'nothing'}, not ${accountId}` };
  }
  const trusted = bundle.trustedConnectors ||
    (bundle.trustedConnector ? [bundle.trustedConnector] : []);
  if (!trusted.length)
    return { ok: false, error: 'bundle.trustedConnectors required' };
  return { ok: true, surfaces: SEALED_SURFACES };
}

// Separation of duties: attestor (manager) and revoker (IT) must be two
// distinct real accountIds, neither of them the leaver. One principal
// filling both roles can never seal — rejected before anything stored.
export function validateSeparation({ attestorId, revokerId, leaverId } = {}) {
  if (!attestorId) return { ok: false, error: 'attestor (manager) accountId required; separation of duties needs a named attestor distinct from the revoker' };
  if (!revokerId) return { ok: false, error: 'revoker accountId required; separation of duties needs a named revoker distinct from the attestor' };
  if (attestorId === revokerId)
    return { ok: false, error: 'attestor and revoker are the same account; separation of duties requires two distinct people' };
  if (attestorId === leaverId)
    return { ok: false, error: 'attestor is the leaver; self-attestation cannot seal' };
  if (revokerId === leaverId)
    return { ok: false, error: 'revoker is the leaver; self-revocation cannot seal' };
  return { ok: true };
}
export function normalizeExitId(raw) {
  const exitId = String(raw || '').trim().toUpperCase();
  return /^EXIT-[A-Z0-9][A-Z0-9-]*$/.test(exitId) ? exitId : null;
}
