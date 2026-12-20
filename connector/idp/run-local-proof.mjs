#!/usr/bin/env node
// End-to-end external IdP revocation proof against a LOCAL TEST IdP.
//
//   node connector/idp/run-local-proof.mjs           run the proof
//   node connector/idp/run-local-proof.mjs --check   production preflight
//
// Default run: starts connector/idp/local-idp.mjs on 127.0.0.1 (ephemeral
// port), creates a throwaway user through the admin API, logs in as that
// user (session + refresh token + trusted device + persistent login),
// mints a personal access token, then runs the IdP connector:
// inventory alive (OPEN) -> revoke-all at the IdP -> independent
// userinfo/introspection/refresh/re-login read-backs -> signed evidence
// through the real sessionsDevices gate -> hash-chained receipts.
// Prints the transcript as JSON (fingerprints/hashes only, never a
// credential value) and exits 0 only on VERIFIED-REVOKED.
//
// HONEST LABEL: this is a local test IdP, not production Okta/Entra/Google
// Workspace. It proves the connector protocol end-to-end; it does not
// upgrade sessionsDevices (or any surface) from UNVERIFIED live, and it
// seals no person. The production run needs an org admin credential and
// the vendor admin-API adapter — see --check and docs/CONNECTORS.md.
import { randomBytes } from 'node:crypto';
import { createLocalIdp } from './local-idp.mjs';
import { runIdpRevocationProof, LOCAL_IDP_SOURCE } from './idp-connector.mjs';

if (process.argv.includes('--check')) {
  const REQUIRED = ['IDP_BASE_URL', 'IDP_ADMIN_TOKEN', 'IDP_USER_ID',
    'SUBJECT_ACCOUNT_ID', 'CONNECTOR_PRIVATE_KEY_PEM'];
  const report = { connector: 'idp-connector', source: LOCAL_IDP_SOURCE,
    productionRun: 'requires an org admin credential for the production ' +
      'IdP (Okta/Entra/Google) plus the vendor admin-API adapter mapping ' +
      'in docs/CONNECTORS.md; the local test IdP run needs no credential',
    env: Object.fromEntries(REQUIRED.map(k =>
      [k, process.env[k] ? 'present' : 'absent'])),
    ready: REQUIRED.every(k => process.env[k]) };
  console.log(JSON.stringify(report, null, 2));
  process.exit(report.ready ? 0 : 2);
}

const idp = createLocalIdp();
const baseUrl = await idp.listen();
try {
  const username = `lastdayproof-test-${Date.now()}@example.invalid`;
  const password = randomBytes(18).toString('base64url');
  const admin = { Authorization: `Bearer ${idp.adminKey}`,
    'Content-Type': 'application/json' };
  const created = await (await fetch(`${baseUrl}/admin/users`, { method: 'POST',
    headers: admin, body: JSON.stringify({ username, password }) })).json();
  const login = await (await fetch(`${baseUrl}/token`, { method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ grant_type: 'password', username, password,
      device: 'proof-laptop', remember_device: true }) })).json();
  const pat = await (await fetch(`${baseUrl}/me/personal-access-tokens`,
    { method: 'POST', headers: { 'Content-Type': 'application/json',
        Authorization: `Bearer ${login.access_token}` },
      body: JSON.stringify({ label: 'proof-pat' }) })).json();
  if (!created.id || !login.access_token || !pat.credential)
    throw new Error('local IdP setup failed (user/login/PAT issuance)');

  const proof = await runIdpRevocationProof({
    baseUrl, adminToken: idp.adminKey, userId: created.id,
    // Throwaway subject binding for the local proof; in production this is
    // the leaver's Atlassian accountId from the exit record.
    subjectAccountId: `local-test-subject-${created.id}`,
    artifacts: { accessToken: login.access_token,
      refreshToken: login.refresh_token,
      sessionCredential: login.session_credential,
      deviceCredential: login.device_credential,
      persistentCredential: login.persistent_credential,
      patCredential: pat.credential, username, password },
  });
  console.log(JSON.stringify({
    environment: proof.environment, productionIdp: proof.productionIdp,
    source: proof.source, surface: proof.surface, verdict: proof.verdict,
    before: proof.before, after: proof.after, readbacks: proof.readbacks,
    steps: proof.steps, error: proof.error,
    receipts: proof.receipts.map(r => ({ phase: r.phase, verdict: r.verdict,
      hash: r.hash, prevHash: r.prevHash, evidenceDigest: r.evidenceDigest })),
    chain: proof.chain, note: proof.note,
  }, null, 2));
  process.exitCode = proof.ok ? 0 : 1;
} finally {
  await idp.close();
}
