#!/usr/bin/env node
// Access Resurrection Detector end-to-end against a LOCAL TEST IdP.
//
//   node connector/idp/run-resurrection-proof.mjs
//
// Sequence (real HTTP throughout, throwaway user):
//   1. user logs in (session + refresh + trusted device + persistent
//      login) and mints a personal access token — access alive.
//   2. IdP connector revokes everything and re-verifies death through
//      independent read-backs -> VERIFIED-REVOKED, and issues the signed
//      t0 baseline snapshot (zero live items, complete inventory).
//   3. Control re-check: fresh signed snapshot, nothing changed ->
//      VERIFIED-REVOKED (no false resurrection).
//   4. Silent resurrection: an admin reactivates the leaver and mints a
//      new personal access token + a new session — the detector is NOT
//      told; it must discover both from inventory alone.
//   5. Re-check -> RESURRECTED with per-item findings (what came back,
//      newly-appeared vs reactivated, first-seen snapshot/time), receipt
//      hash-chained on the VERIFIED-REVOKED proof receipts.
// Exits 0 only if control stays VERIFIED-REVOKED and step 5 is
// RESURRECTED with both new artifacts named.
//
// HONEST LABEL: local-test-idp, not production Okta/Entra/Google. This
// proves the temporal detector protocol; it upgrades no live surface
// (sessionsDevices remains UNVERIFIED live) and seals no person.
import { randomBytes } from 'node:crypto';
import { createLocalIdp } from './local-idp.mjs';
import { createIdpClient, runIdpResurrectionCheck,
  runIdpRevocationProof } from './idp-connector.mjs';
import { generateConnectorKeyPair } from '../../src/core/signed-evidence.js';
import { verifyChain } from '../../src/core/engine.js';

const idp = createLocalIdp();
const baseUrl = await idp.listen();
try {
  const username = `lastdayproof-leaver-${Date.now()}@example.invalid`;
  const password = randomBytes(18).toString('base64url');
  const admin = { Authorization: `Bearer ${idp.adminKey}`,
    'Content-Type': 'application/json' };
  const post = async (path, body, headers = {}) => {
    const res = await fetch(`${baseUrl}${path}`, { method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
  const created = (await post('/admin/users', { username, password }, admin)).body;
  const login = (await post('/token', { grant_type: 'password', username,
    password, device: 'proof-laptop', remember_device: true })).body;
  const pat = (await post('/me/personal-access-tokens', { label: 'proof-pat' },
    { Authorization: `Bearer ${login.access_token}` })).body;
  if (!created.id || !login.access_token || !pat.credential)
    throw new Error('local IdP setup failed (user/login/PAT issuance)');

  const keys = generateConnectorKeyPair();
  const subjectAccountId = `local-test-subject-${created.id}`;
  const common = { baseUrl, adminToken: idp.adminKey, userId: created.id,
    subjectAccountId };
  const proof = await runIdpRevocationProof({ ...common,
    privateKey: keys.privateKey, publicKey: keys.publicKey,
    artifacts: { accessToken: login.access_token,
      refreshToken: login.refresh_token,
      sessionCredential: login.session_credential,
      deviceCredential: login.device_credential,
      persistentCredential: login.persistent_credential,
      patCredential: pat.credential, username, password } });
  if (proof.verdict !== 'VERIFIED-REVOKED' || !proof.baselineSnapshot)
    throw new Error(`revocation proof did not verify: ${proof.verdict} ${proof.error || ''}`);

  const check = prevHash => runIdpResurrectionCheck({ ...common,
    baselineSnapshot: proof.baselineSnapshot,
    trustedConnectors: proof.trustedConnectors,
    privateKey: keys.privateKey, prevHash });

  // Control: nothing changed since t0.
  const control = await check(proof.receipts.at(-1).hash);

  // Silent resurrection: reactivate + mint a new PAT and a new session.
  // Credential values stay in this process and are never printed.
  const client = createIdpClient({ baseUrl, adminToken: idp.adminKey });
  await client.reactivate(created.id);
  const newPat = await client.issueArtifact(created.id,
    'personal_access_token', 'silent-pat');
  const newSession = await client.issueArtifact(created.id,
    'active_session', 'silent-session');
  const resurrected = await check(control.receipt.hash);

  const receipts = [...proof.receipts, control.receipt, resurrected.receipt];
  const chain = verifyChain(receipts);
  const foundTypes = resurrected.findings.map(f => f.type).sort();
  const ok = control.verdict === 'VERIFIED-REVOKED' &&
    resurrected.verdict === 'RESURRECTED' && chain.ok &&
    foundTypes.includes('personal_access_token') &&
    foundTypes.includes('active_session') &&
    resurrected.findings.every(f => f.kind === 'newly-appeared');
  console.log(JSON.stringify({
    environment: 'local-test-idp', productionIdp: false,
    detector: 'access-resurrection-detector', surface: 'sessionsDevices',
    revocationProof: { verdict: proof.verdict,
      baselineSnapshotId: proof.baselineSnapshot.snapshotId,
      baselineDigest: proof.baselineSnapshot.digest,
      t0: proof.baselineSnapshot.takenAt },
    controlRecheck: { verdict: control.verdict, detail: control.detail,
      snapshotId: control.currentSnapshot?.snapshotId },
    silentResurrection: { issuedArtifactIds: [newPat.id, newSession.id],
      note: 'admin reactivated leaver and minted new PAT + session; ' +
        'detector discovered them from inventory alone' },
    resurrectionRecheck: { verdict: resurrected.verdict,
      transition: resurrected.transition, detail: resurrected.detail,
      findings: resurrected.findings },
    receipts: receipts.map(r => ({ verdict: r.verdict,
      transition: r.transition || r.phase || null,
      hash: r.hash, prevHash: r.prevHash })),
    chain,
    note: 'Local test IdP only (local-test-idp, not production ' +
      'Okta/Entra/Google); sessionsDevices remains UNVERIFIED live; ' +
      'no live person is SEALED. Surface-scoped temporal proof.',
  }, null, 2));
  process.exitCode = ok ? 0 : 1;
} finally {
  await idp.close();
}
