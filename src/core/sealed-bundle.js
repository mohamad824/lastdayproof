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
