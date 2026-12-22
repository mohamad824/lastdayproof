import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Button, Code, Heading, Inline, Lozenge, SectionMessage, Spinner, Stack, Text, TextArea, Textfield } from '@forge/react';
import { invoke, view } from '@forge/bridge';

const appearance = { SEALED: 'success', OPEN: 'removed', UNVERIFIED: 'moved', RESURRECTED: 'removed' };
const banner = { SEALED: 'success', OPEN: 'error', UNVERIFIED: 'warning', RESURRECTED: 'error' };
const meaning = {
  SEALED: 'Every critical-baseline surface is in scope and reports revoked. Only non-critical excluded surfaces below were not checked; critical surfaces can never be scoped out to obtain SEALED.',
  OPEN: 'Access is still alive after the last day. Revoke the failing surfaces below.',
  UNVERIFIED: 'A required source could not be read, or proof expired, so LastDayProof fails closed — never SEALED on snapshot alone.',
  RESURRECTED: 'Access came back after SEALED. The old proof is void; revoke again and re-proof.',
};
const SCENARIOS = [
  ['token-open', 'API token still active → OPEN'],
  ['all-revoked', 'All revoked → SEALED'],
  ['team-still-member', 'Still in a team → OPEN'],
  ['unreadable-source', 'Unreadable source → UNVERIFIED'],
  ['resurrected', 'Access resurrects → RESURRECTED'],
  ['proof-expired', 'Proof expired → UNVERIFIED'],
  ['orphan-automation', 'Orphan automation → OPEN'],
  ['shadow-identity', 'Shadow identity → OPEN'],
  ['session-alive', 'Session/device alive → OPEN'],
  ['credential-exposed', 'Credential exposed → OPEN'],
  ['delegated-access', 'Delegated access → OPEN'],
  ['receipt-valid-source-wrong', 'Valid receipt, wrong source → chain VERIFIED, verdict wrong'],
  ['reset', 'Reset demo'],
];
// Alternate-path story, kept apart from the flat scenario list so the order
// and the expected verdict are obvious at a glance. Main story: 1 → 2.
// Branches: 1b (path returns after SEALED) and 2b (honest UNVERIFIED ceiling).
const ALTERNATE_PATH = [
  ['alternate-path-open', '1', 'OPEN',
    'Step 1 — Main account revoked, alternate path alive',
    'Primary Jira/Confluence/groups/tokens verified revoked, but a shadow identity (still in finance-approvers) plus delegated/shared-mailbox grants are still live. The recorded revocation request proves nothing. Expect OPEN (19/21).'],
  ['alternate-path-revoked', '2', 'SEALED',
    'Step 2 — Alternate path revoked, then re-checked (demo-scenario only)',
    'DEMO ONLY — this Step 2 SEALED is demo-scenario only, not the live one. Live SEALED 21/21 was proven 21 Dec 2026 for a labelled test leaver only (Auth0 test artifacts, zero live sessions, test-manager attestation, receipt d688b5f9…); no real employee has been SEALED. Without signed external evidence, sessionsDevices/apiTokens/automation/credentialExposure/delegatedAccess stay UNVERIFIED live for a real exit (branch 2b). In this labelled demo, shadow candidate disabled and removed, delegated grants revoked with proof, every critical surface proven. Expect SEALED (21/21, demo only).'],
  ['alternate-path-resurrected', '1b', 'RESURRECTED',
    'Branch 1b — Same alternate path returns after SEALED',
    'Access came back after a previous SEALED, so the old proof is void. Expect RESURRECTED (19/21).'],
  ['alternate-path-revoked-unverified', '2b', 'UNVERIFIED',
    'Branch 2b — Alternate path revoked, sessions unproven',
    'Alternate path revoked as in Step 2, but no signed session/device evidence, so the honest verdict stops short. Expect UNVERIFIED (20/21) — never SEALED.'],
];

const App = () => {
  const [moduleKey, setModuleKey] = useState('');
  const [result, setResult] = useState(null);
  const [proof, setProof] = useState(null);
  const [chain, setChain] = useState(null);
  const [detector, setDetector] = useState(null);
  const [sealedEmail, setSealedEmail] = useState('');
  const [sealedBundle, setSealedBundle] = useState('');
  const [exitId, setExitId] = useState('EXIT-SEALED-TEST');
  const [attestorEmail, setAttestorEmail] = useState('');
  const [revokedByEmail, setRevokedByEmail] = useState('');
  const [bundleSha256, setBundleSha256] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => { view.getContext().then(c => setModuleKey(c.moduleKey || '')); }, []);
  const run = async (key, payload) => { setBusy(true);
    try { setResult(await invoke(key, payload)); }
    catch (e) { setResult({ ok: false, error: String(e?.message || e) }); }
    finally { setBusy(false); } };
  const isPanel = moduleKey === 'lastdayproof-panel';
  return (
    <Stack space="space.200">
      <Heading size="large">LastDayProof</Heading>
      <Text>Prove every critical-baseline access surface in scope died on the last day.</Text>
      <Text>Fail-closed: SEALED only when each surface in scope is verified revoked; anything unreadable or unproven is UNVERIFIED, anything still alive is OPEN.</Text>
      <Inline space="space.100">
        <Lozenge appearance="inprogress">Intelligence: Rovo · MCP · Teamwork Graph</Lozenge>
        <Lozenge appearance="moved">Control: deterministic rules</Lozenge>
        <Lozenge appearance="success">Trust: hash-chained receipt</Lozenge>
      </Inline>
      <Textfield placeholder="exitId (e.g. EXIT-SEALED-TEST)" value={exitId} onChange={e => setExitId(e.target.value)} />
      <Button appearance="primary" isDisabled={busy} onClick={() => run('runCheck', { exitId })}>
        Check exit seal
      </Button>
      {!isPanel && (
        <Stack space="space.100">
          <Heading size="medium">Live connector check (real Atlassian account)</Heading>
          <Text>Registers EXIT-LIVE-CHECK for the currently signed-in account (identity resolved server-side from the trusted Forge principal and Jira /myself; no identity is hardcoded) and inspects it via official Atlassian APIs. Shadow Identity Correlation Engine searches real Jira users and reports candidates with relationship evidence and high/medium/low confidence — similarity alone never proves same person. Session/device, credential, delegated, API-token, and automation surfaces need signed evidence from a registered connector: original payload, digest matching the payload, Ed25519/HMAC signature verified, and a signed inventory-completeness attestation — a digest alone, an empty inventory alone, or a disabled account alone proves nothing and yields UNVERIFIED. Critical baseline (jira, confluence, groups, apiTokens, automation, shadowIdentities, sessionsDevices, credentialExposure, delegatedAccess) is always in scope; excluding a critical surface caps the verdict at UNVERIFIED/OPEN, never SEALED. Demo scenarios for those are labelled demo-scenario.</Text>
          <Button isDisabled={busy} onClick={() => run('runLiveCheck')}>
            Run live connector check
          </Button>
          <Text>Signed-connector demo (labelled, not a real IdP): generates an ephemeral Ed25519 connector keypair server-side, registers the public key, signs demo session/credential/delegated/token/automation inventories, and verifies them through the production signature + completeness gate on the live check. Proves the signed-evidence path end-to-end; real proof needs your IdP/admin connector (docs/CONNECTORS.md).</Text>
          <Button isDisabled={busy} onClick={() => run('runSignedConnectorDemo')}>
            Run signed-connector demo (labelled)
          </Button>
          <Heading size="medium">SEALED: submit accountId-bound evidence</Heading>
          <Text>Leaver email is resolved server-side to the real Atlassian accountId; the leaver must already be inactive/suspended. Paste the signed 5-surface bundle JSON (externalEvidence + trustedConnectors) generated with SUBJECT_ACCOUNT_ID set to that accountId. Placeholder-bound evidence is rejected; verdict comes from the live re-check. Separation of duties: the attestor (manager) and revoker (IT) must be two distinct people, neither the leaver — one person in both roles is rejected before anything is stored. The attestor needs no Atlassian account or password: either name an active attestor account by email, or include a signed managerAttestation (Ed25519, operator-registered public key) in the bundle and leave attestor email blank; the signature is verified server-side over this exit, leaver, and employment-ended statement. Your admin identity is bound server-side via Jira /myself (verified active, named) and stored with a digest of the exact attestation — unbound registration is refused. Revoker defaults to you (the signed-in principal who performed the revocation); fill revoker email only if someone else revoked. The exitId above is the record registered and re-checked; Check exit seal inspects that same exitId.</Text>
          <Textfield placeholder="leaver email" value={sealedEmail} onChange={e => setSealedEmail(e.target.value)} />
          <Textfield placeholder="attestor (manager) email — distinct from revoker" value={attestorEmail} onChange={e => setAttestorEmail(e.target.value)} />
          <Textfield placeholder="revoker email (blank = you, the signed-in principal)" value={revokedByEmail} onChange={e => setRevokedByEmail(e.target.value)} />
          <TextArea placeholder="signed bundle JSON" value={sealedBundle} onChange={e => setSealedBundle(e.target.value)} />
          <Textfield placeholder="bundle canonical SHA-256 checksum (optional, exact when supplied)" value={bundleSha256} onChange={e => setBundleSha256(e.target.value)} />
          <Button isDisabled={busy} onClick={() => run('submitSealedBundle', { exitId, email: sealedEmail, attestorEmail, revokedByEmail, bundle: sealedBundle, bundleSha256 })}>
            Submit bundle + re-check SEALED
          </Button>
          <Heading size="medium">Live revoked-access proof (real tenant, not demo)</Heading>
          <Text>Creates a throwaway group named lastdayproof-test-* on this site, adds only you (the signed-in principal), reads membership back two ways (your group list and the group's member list; groups surface OPEN), removes you, reads back both ways again (verified: membership revoked), deletes the group, and reads your groups once more (name absent). Every run issues a hash-chained receipt on the EXIT-TEST-GROUP-PROOF chain — document the receipt hash below. Needs site administration; a 403 is reported honestly. Surface-level proof only — it does not seal any person's overall exit, no account is deleted, and no Admin API or IdP credential is used or claimed.</Text>
          <Button isDisabled={busy} onClick={async () => { setBusy(true);
            try { setProof(await invoke('runTestGroupProof')); } finally { setBusy(false); } }}>
            Run live test-group revocation proof
          </Button>
          {proof && (
            <Stack space="space.050">
              <Text>Test group {proof.groupName}: before={proof.before} after={proof.after}</Text>
              <Text>{proof.verdict}{proof.error ? ` — ${proof.error}` : ''}</Text>
              {proof.reads && <Text>Reads: userGroupsBefore={String(proof.reads.userGroupsBefore)} groupMembersBefore={String(proof.reads.groupMembersBefore)} userGroupsAfter={String(proof.reads.userGroupsAfter)} groupMembersAfter={String(proof.reads.groupMembersAfter)} afterDelete={String(proof.reads.userGroupsAfterDelete)} deleted={String(proof.deleted)}</Text>}
              {proof.steps?.map((s, n) => <Text key={n}>{s.at} {s.action}: {s.detail}</Text>)}
              {proof.receiptWritten
                ? <Text>Receipt chain {proof.receiptChainId} receipt <Code>{proof.receiptHash}</Code> prev <Code>{proof.receiptPrevHash || 'null (first receipt)'}</Code> verdict {proof.receiptVerdict}. Document this hash; verifyChain on {proof.receiptChainId} re-verifies the chain.</Text>
                : <Text>Receipt NOT written{proof.receiptError ? `: ${proof.receiptError}` : ''} — the steps above are the only record of this run.</Text>}
              <Text>{proof.note}</Text>
            </Stack>)}
          <Heading size="medium">Session/device API boundary (official Atlassian APIs)</Heading>
          <Text>No official Forge or Admin API lists another user's active sessions, refresh tokens, or trusted devices, and none proves they were revoked. Atlassian Administration can log out devices for managed accounts in its UI, but that action has no API read-back LastDayProof can verify, a device logout is not permanent (the account can sign in again), and a disabled account alone never proves sessions ended. The Admin API Access API lists org API tokens (read:tokens:admin, organization API key) but Atlassian states Forge and OAuth2 apps cannot access it, so connector/atlassian-admin.mjs runs outside Forge as an org admin and signs metadata-only evidence. Session/device, credential, and delegation proof therefore requires signed evidence from your IdP/admin connector (Okta/Entra/Google/secret-manager export) through the signature + completeness gate; without it those surfaces stay UNVERIFIED and SEALED is impossible.</Text>
          <Heading size="medium">Five external surfaces — live status for a real employee: UNVERIFIED (all five) without signed evidence</Heading>
          <Text>Live SEALED 21/21 was proven 21 Dec 2026 for a labelled test leaver only (Auth0 test artifacts, zero live sessions, test-manager attestation, receipt d688b5f9…); no real employee has been SEALED. Each surface below is UNVERIFIED live for a real employee until signed evidence bound to that person is submitted and re-checked; the five were verified live only for the labelled test leaver above. Demo SEALED states below are labelled demo-scenario only. Operator runbook per surface: docs/CONNECTORS.md.</Text>
          <Text>sessionsDevices — live UNVERIFIED. Why: no signed IdP session/device inventory has been submitted. Official API: none in Forge/Admin lists another user's sessions, refresh tokens, or trusted devices or proves revocation (Admin device logout is UI-only, no read-back). Prove it: IdP admin exports per-type inventory (active_session, refresh_token, trusted_device, persistent_login, personal_access_token; status REVOKED + revokedAt), signs with connector/sign-evidence.mjs, registers connector public key, submits externalEvidence, re-checks.</Text>
          <Text>apiTokens — live UNVERIFIED. Why: no organization API key run has been performed. Official API: yes, outside Forge only — Admin API Access GET /admin/api-access/v1/orgs/&#123;orgId&#125;/api-tokens (read:tokens:admin); Atlassian states Forge/OAuth2 cannot access it. Prove it: org admin runs connector/atlassian-admin.mjs with ATLASSIAN_ADMIN_API_KEY + SUBJECT_ACCOUNT_ID + CONNECTOR_PRIVATE_KEY_PEM, submits its signed output as externalEvidence, re-checks.</Text>
          <Text>automation — live UNVERIFIED. Why: no signed automation/filter/dashboard ownership inventory has been submitted. Official API: none in Forge lists automation/filter/dashboard ownership for another user. Prove it: site admin exports owned rules/filters/dashboards (status revoked/disabled/removed + revocationProof each), signs via connector/sign-evidence.mjs, submits externalEvidence, re-checks.</Text>
          <Text>credentialExposure — live UNVERIFIED. Why: no signed secret-manager/credential inventory has been submitted (the Admin token connector can also sign token-derived credential items, but it has not been run live). Official API: none in Forge lists another user's secret-manager items. Prove it: secret-manager admin exports metadata only (owner, status, permission, location, attribution, rotation/revocation proof — never secret values), signs, submits, re-checks.</Text>
          <Text>delegatedAccess — live UNVERIFIED. Why: no signed delegation/shared-mailbox inventory has been submitted. Official API: none in Forge lists delegation, impersonation, shared-mailbox, or proxy grants for another user. Prove it: mailbox/IdP admin exports grants (grantor, grantee, asset, permission, expiry, accessPath direct/indirect, revocationProof), signs, submits, re-checks.</Text>
        </Stack>
      )}
      {!isPanel && (
        <Stack space="space.100">
          <Heading size="medium">Revocation requests — read this first</Heading>
          <Text>Requesting revocation only posts a Jira comment asking IT/HR to revoke access (status: requested). LastDayProof does NOT revoke access automatically, and a requested status is NOT proof that access was revoked. Only a later re-check verdict (SEALED) proves revocation.</Text>
          <Heading size="medium">Hash-chain: integrity, not source truth</Heading>
          <Text>A VERIFIED receipt chain proves receipts were not altered or reordered after issuance. It does NOT prove the source data inside a receipt was true: a receipt built on wrong source data still verifies, and its verdict is still wrong. Source truth comes from independent re-checks against official APIs and signed connector evidence. Try "Valid receipt, wrong source" below: the labelled demo source lies, the verdict seals wrongly, and Verify receipt chain still says VERIFIED.</Text>
          <Heading size="medium">Judge Demo Mode</Heading>
          <Text>Labelled demo-scenario in UI and receipt — every verdict in this section, including Step 2 SEALED, is demo-scenario only and is NOT live proof. Live SEALED 21/21 was proven 21 Dec 2026 for a labelled test leaver only (Auth0 test artifacts, zero live sessions, test-manager attestation, receipt d688b5f9…); no real employee has been SEALED. For a real exit without signed evidence branch 2b (UNVERIFIED) is the honest live ceiling. Start with the alternate-path sequence below: Step 1 (OPEN) → Step 2 (SEALED, demo only) is the main story; branches 1b (RESURRECTED) and 2b (UNVERIFIED) show what happens when access returns or proof is missing. A revocation request is never proof of revocation; only the re-check evidence decides.</Text>
          <Heading size="small">Alternate-path sequence — start here (demo-scenario only)</Heading>
          {ALTERNATE_PATH.map(([key, step, verdict, label, detail]) => (
            <Stack key={key} space="space.050">
              <Inline space="space.100">
                <Lozenge appearance={appearance[verdict]}>{`Step ${step} · expect ${verdict}`}</Lozenge>
                <Button appearance={step === '1' || step === '2' ? 'primary' : 'default'} isDisabled={busy}
                  onClick={() => run('runDemoScenario', { scenario: key })}>{label}</Button>
              </Inline>
              <Text>{detail}</Text>
            </Stack>
          ))}
          <Heading size="small">More demo scenarios</Heading>
          <Inline space="space.100">
            {SCENARIOS.map(([key, label]) => (
              <Button key={key} isDisabled={busy}
                onClick={() => run('runDemoScenario', { scenario: key })}>{label}</Button>
            ))}
          </Inline>
          <Button isDisabled={busy} onClick={async () => { setBusy(true);
            try { setChain(await invoke('resurrectionWatch', {})); } finally { setBusy(false); } }}>
            Resurrection Watch: recheck all my registered exits (live)
          </Button>
          <Text>Live watch rechecks every registered real exit record you own through official APIs. Access alive again after SEALED alarms RESURRECTED.</Text>
          <Button isDisabled={busy} onClick={async () => setChain(await invoke('verifyChain', { exitId: 'EXIT-DEMO-JUDGE' }))}>
            Verify receipt chain
          </Button>
          <Heading size="medium">Access Resurrection Detector (temporal)</Heading>
          <Text>Revocation proof decays: a session, token, group membership, delegated grant, or shadow identity can quietly come back after it was verified dead. The detector stores a signed, complete baseline snapshot at the moment revocation was verified (t0, zero live items), then compares each signed re-check snapshot item by item. A live item that was dead at t0 (reactivated) or absent at t0 (newly appeared) is RESURRECTED, with the surface, item, and first-seen snapshot named; access that was already live at t0 is OPEN — never verified revoked, not resurrection; unsigned or incomplete snapshots fail closed UNVERIFIED. Each classification issues a hash-chained receipt (VERIFIED-REVOKED → RESURRECTED). The demo below runs labelled demo-scenario snapshots through the real detector: clean control stays VERIFIED-REVOKED, then a new personal access token, a re-added group, and a new shadow identity are caught as RESURRECTED. Demo only — not live proof. Live SEALED 21/21 was proven 21 Dec 2026 for a labelled test leaver only (Auth0 test artifacts, zero live sessions, test-manager attestation, receipt d688b5f9…); no real employee has been SEALED.</Text>
          <Button isDisabled={busy} onClick={async () => {
            setBusy(true);
            try { setDetector(await invoke('runResurrectionDetectorDemo')); } finally { setBusy(false); } }}>
            Run Access Resurrection Detector demo (labelled)
          </Button>
          {detector && !detector.error && (
            <Stack space="space.050">
              <Text>Baseline t0: {detector.baseline} · Control re-check: {detector.control.verdict} · After silent return: {detector.resurrected.verdict} ({detector.resurrected.transition})</Text>
              <Text>{detector.resurrected.detail}</Text>
              {detector.resurrected.findings.map((f, n) => (
                <Text key={n}>{f.surface}: {f.itemKey} [{f.kind}, first seen {f.firstSeenAt} in {f.firstSeenSnapshotId}]</Text>
              ))}
              <Text>Receipt chain {detector.chain.ok ? 'VERIFIED (integrity only — not source truth)' : 'BROKEN'}: control <Code>{detector.control.receiptHash}</Code> → resurrected <Code>{detector.resurrected.receiptHash}</Code></Text>
              <Text>{detector.note}</Text>
            </Stack>)}
          {detector?.error && <Text>{detector.error}</Text>}
          {chain && chain.count !== undefined && <Text>Receipt chain {chain.ok ? 'VERIFIED (integrity only — not source truth)' : 'BROKEN'}: {chain.count} receipt(s)</Text>}
          {chain && chain.monitored !== undefined && (
            <Stack space="space.100">
              <Text>Monitored {chain.monitored} of {chain.registered} registered exit(s). Resurrected: {chain.resurrected.length ? chain.resurrected.join(', ') : 'none'}</Text>
              {chain.results.map(r => <Text key={r.exitId}>{r.exitId}: {r.status} (verdict {r.verdict})</Text>)}
            </Stack>)}
        </Stack>
      )}
      {busy && <Inline space="space.100"><Spinner /><Text>Running check…</Text></Inline>}
      {result?.error && !result.verdict && (
        <SectionMessage appearance="error" title="Submit/check failed — nothing sealed">
          <Text>{result.error}</Text>
          {result.accountId && <Text>Resolved accountId: {result.accountId}</Text>}
        </SectionMessage>)}
      {result?.verdict && (
        <Stack space="space.100">
          <SectionMessage appearance={banner[result.verdict] || 'warning'} title={`Verdict: ${result.verdict}`}>
            <Text>{meaning[result.verdict] || ''}</Text>
            <Text>{result.passed ?? '?'}/{result.total ?? '?'} rules passed
              {result.failedRules?.length ? ` — failing: ${result.failedRules.join(', ')}` : ''}</Text>
            {result.record?.source === 'demo-scenario' &&
              <Lozenge appearance="moved">DEMO-SCENARIO ONLY — not live proof: {result.record.scenario}</Lozenge>}
            {result.record?.source === 'demo-scenario' && result.verdict === 'SEALED' &&
              <Text>This SEALED is a labelled demo-scenario. Live SEALED 21/21 was proven 21 Dec 2026 for a labelled test leaver only (Auth0 test artifacts, zero live sessions, test-manager attestation, receipt d688b5f9…); no real employee has been SEALED. Without signed external evidence, sessionsDevices, apiTokens, automation, credentialExposure, and delegatedAccess stay UNVERIFIED live for a real exit.</Text>}
          </SectionMessage>
          {result.record?.revocationRequest && (
            <SectionMessage appearance="warning" title="Revocation request ≠ proof of revocation">
              <Text>Request status: {result.record.revocationRequest.status} via {result.record.revocationRequest.via}. {result.record.revocationRequest.note}</Text>
            </SectionMessage>)}
          {(result.rules || []).map(r => (
            <Text key={r.key}>{r.pass ? '✓' : '✗'} {r.key}: {r.detail}</Text>
          ))}
          {(Array.isArray(result.sources) ? result.sources : []).map(s => (
            <Stack key={s.surface} space="space.050">
              <Text>Source {s.surface}: {s.status} [{s.source}{s.checkedAt ? ' @ ' + s.checkedAt : ''}] {s.detail}</Text>
              {s.evidence?.identities?.map((i, n) => (
                <Text key={n}>Candidate {i.identity.displayName || i.identity.accountId} {i.identity.emailAddress || ''} confidence={i.confidence} status={i.verificationStatus} evidence: {(i.relationshipEvidence||[]).join('; ')}. {i.conclusion}</Text>
              ))}
              {s.evidence?.items?.map((i, n) => (
                <Text key={n}>{JSON.stringify(i)}</Text>
              ))}
            </Stack>
          ))}
          {result.record?.groundTruth && <SectionMessage appearance="warning" title="Demo ground truth: source was wrong">
              <Text>{result.record.groundTruth.apiTokens}. {result.record.groundTruth.note}</Text>
            </SectionMessage>}
          {result.scope && <Text>Scope included: {(result.scope.included||[]).join(', ')}</Text>}
          {result.scope?.criticalExcluded?.length > 0 && <Text>Critical baseline excluded: {result.scope.criticalExcluded.join(', ')} — SEALED impossible, verdict capped at UNVERIFIED/OPEN.</Text>}
          {result.scope?.excluded?.map(e => (
            <Text key={e.surface}>Excluded (not checked): {e.surface} — {e.reason}</Text>
          ))}
          <Text>{result.graphContext}</Text>
          <Text>Receipt <Code>{result.receiptHash}</Code></Text>
        </Stack>
      )}
    </Stack>
  );
};
ForgeReconciler.render(<App />);
