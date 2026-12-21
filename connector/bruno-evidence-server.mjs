#!/usr/bin/env node
// Local evidence-check API for the Bruno collection in bruno/.
// Serves read-only JSON computed by the REAL core engine/detectors
// over labelled demo-scenario records and ephemeral signed evidence.
// No Atlassian tenant, Forge KVS, Auth0 tenant, secret, or token is
// contacted or required: this is a local judge-reproduction surface,
// not live proof (live proof: docs/EVIDENCE.md).
//   npm run bruno:serve            # http://127.0.0.1:8791
//   bru run bruno --env local      # with Bruno CLI installed
//   npm run test:bruno             # same checks, no Bruno CLI needed
import { createServer } from 'node:http';
import { evaluateExit, chainReceipt, verifyChain, resurrectionWatch }
  from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';
import { correlateShadowIdentities } from '../src/core/detectors.js';

const T = () => new Date().toISOString();
const sealed = () => demoRecord('alternate-path-revoked', T());

export function evidenceChecks() {
  const at = T();
  const sealedOut = evaluateExit(sealed(), at);
  const openOut = evaluateExit(demoRecord('alternate-path-open', at), at);
  const c1 = chainReceipt(openOut.receipt, null);
  const c2 = chainReceipt(sealedOut.receipt, c1.hash);
  const back = sealed();
  back.previouslySealed = true;
  back.surfaces.apiTokens = { ...back.surfaces.apiTokens,
    status: 'open', access: 'active' };
  const incomplete = sealed();
  delete incomplete.surfaces.sessionsDevices;
  const leaver = { name: 'sealed-lastdayproof',
    email: 'sealed-lastdayproof@example.com',
    accountId: 'user:leaver' };
  const corr = cands => correlateShadowIdentities(leaver, cands,
    { source: 'bruno-evidence-server (labelled local check)',
      checkedAt: at, searched: ['lastdayproof'] });
  const appOnly = corr([{ accountId: 'app:lastdayproof',
    displayName: 'LastDayProof', accountType: 'app', active: true }]);
  const humanNamesake = corr([{ accountId: 'user:human',
    displayName: 'LastDayProof', accountType: 'atlassian',
    active: true }]);
  const shadowDup = corr([{ accountId: 'user:dup',
    displayName: 'Other',
    emailAddress: 'sealed-lastdayproof@example.com',
    active: true }]);
  const surfaceStatus = (out, field) =>
    out.receipt.sources.find(s => s.surface === field)?.status;
  return {
    '/health': { ok: true, service: 'lastdayproof-evidence-checks',
      scope: 'local labelled checks over real core engine; not live Atlassian proof' },
    '/evidence/chain': {
      ok: verifyChain([c1, c2]).ok,
      verdicts: [c1.verdict, c2.verdict],
      tamperRejected: verifyChain([c1, { ...c2, verdict: 'OPEN' }]).ok === false,
      emptyChainRejected: verifyChain([]).ok === false,
    },
    '/evidence/surfaces': {
      ok: sealedOut.verdict === 'SEALED',
      verdict: sealedOut.verdict,
      passed: sealedOut.rules.filter(r => r.pass).length,
      total: sealedOut.rules.length,
      surfaces: Object.fromEntries(
        ['apiTokens', 'sessionsDevices', 'delegatedAccess', 'groups',
         'shadowIdentities', 'credentialExposure', 'automation']
          .map(f => [f, surfaceStatus(sealedOut, f)])),
      alternatePathOpenVerdict: openOut.verdict,
      alternatePathFailedRules: openOut.failedRules,
    },
    '/evidence/shadow': {
      ok: appOnly.status === 'verified' &&
        humanNamesake.status === 'unavailable' &&
        shadowDup.status === 'open',
      appAccount: { status: appOnly.status,
        appAccountsExcluded: appOnly.evidence.appAccountsExcluded
          .map(a => a.displayName) },
      humanNamesake: { status: humanNamesake.status,
        appAccountsExcluded: humanNamesake.evidence.appAccountsExcluded.length },
      shadowDuplicate: { status: shadowDup.status,
        confidence: shadowDup.evidence.identities[0]?.confidence },
    },
    '/evidence/resurrection': {
      ok: resurrectionWatch(c2, back, at).verdict === 'RESURRECTED',
      verdict: resurrectionWatch(c2, back, at).verdict,
      stillSealedControl: resurrectionWatch(c2,
        demoRecord('alternate-path-revoked', at), at).status,
    },
    '/evidence/incomplete': {
      ok: evaluateExit(incomplete, at).verdict === 'UNVERIFIED',
      missingSessionsVerdict: evaluateExit(incomplete, at).verdict,
      proofExpiredVerdict:
        evaluateExit(demoRecord('proof-expired', at), at).verdict,
      neverSealed: true,
    },
  };
}

export function startEvidenceServer(port = 8791) {
  const server = createServer((req, res) => {
    const checks = evidenceChecks();
    const body = checks[new URL(req.url, 'http://127.0.0.1').pathname];
    res.writeHead(body ? 200 : 404,
      { 'content-type': 'application/json' });
    res.end(JSON.stringify(body || { ok: false, error: 'not found',
      endpoints: Object.keys(checks) }, null, 2));
  });
  return new Promise(resolve =>
    server.listen(port, '127.0.0.1', () => resolve(server)));
}

if (process.argv[1] &&
    import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  const port = Number(process.env.BRUNO_EVIDENCE_PORT || 8791);
  const server = await startEvidenceServer(port);
  console.log(`LastDayProof evidence checks (local, labelled): ` +
    `http://127.0.0.1:${server.address().port}/health`);
}
