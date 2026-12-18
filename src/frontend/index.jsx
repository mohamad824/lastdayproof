import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Button, Code, Heading, Inline, Lozenge, SectionMessage, Spinner, Stack, Text } from '@forge/react';
import { invoke, view } from '@forge/bridge';

const appearance = { SEALED: 'success', OPEN: 'removed', UNVERIFIED: 'moved', RESURRECTED: 'removed' };
const banner = { SEALED: 'success', OPEN: 'error', UNVERIFIED: 'warning', RESURRECTED: 'error' };
const meaning = {
  SEALED: 'Every in-scope access surface reports revoked. Excluded surfaces below were not checked and no claim is made about them.',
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
  ['reset', 'Reset demo'],
];

const App = () => {
  const [moduleKey, setModuleKey] = useState('');
  const [result, setResult] = useState(null);
  const [chain, setChain] = useState(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { view.getContext().then(c => setModuleKey(c.moduleKey || '')); }, []);
  const run = async (key, payload) => { setBusy(true);
    try { setResult(await invoke(key, payload)); } finally { setBusy(false); } };
  const isPanel = moduleKey === 'lastdayproof-panel';
  return (
    <Stack space="space.200">
      <Heading size="large">LastDayProof</Heading>
      <Text>Prove every access died on the last day.</Text>
      <Inline space="space.100">
        <Lozenge appearance="inprogress">Intelligence: Rovo · MCP · Teamwork Graph</Lozenge>
        <Lozenge appearance="moved">Control: deterministic rules</Lozenge>
        <Lozenge appearance="success">Trust: hash-chained receipt</Lozenge>
      </Inline>
      <Button appearance="primary" isDisabled={busy} onClick={() => run('runCheck')}>
        Check exit seal
      </Button>
      {!isPanel && (
        <Stack space="space.100">
          <Heading size="medium">Live connector check (real Atlassian account)</Heading>
          <Text>Registers EXIT-LIVE-CHECK for the real site account and inspects it via official Atlassian APIs. Shadow Identity Correlation Engine searches real Jira users and reports candidates with relationship evidence and high/medium/low confidence — similarity alone never proves same person. Session/device, credential, and delegated surfaces need authoritative structured evidence (REVOKED/ACTIVE/UNVERIFIED, metadata-only credentials, direct vs indirect grants); a disabled account alone never proves sessions revoked. Scope excludes apiTokens/automation/sessionsDevices/credentialExposure/delegatedAccess (no official Forge API for another user, no authorized secret connector); excluded surfaces are listed, never claimed checked. Demo scenarios for those are labelled demo-scenario.</Text>
          <Button isDisabled={busy} onClick={async () => { setBusy(true);
            try {
              await invoke('registerExit', { exitId: 'EXIT-LIVE-CHECK',
                employee: { name: 'M Zul', accountId: '712020:bf4d3ee5-d6e7-4de7-9112-e320cfcf98a0', email: 'mzul7734@gmail.com' },
                employmentStatus: 'ended', lastDay: '2026-12-15T17:00:00.000Z',
                attestation: { by: 'user:hr-ops' }, revokedBy: 'user:it-admin',
                scope: { included: ['jira','confluence','groups','assignedIssues','watchers','sharedPages','teams','goals','shadowIdentities'],
                  excluded: [
                    { surface: 'apiTokens', reason: 'no official Forge API for another user tokens; excluded, not checked' },
                    { surface: 'automation', reason: 'no official Forge API for automation ownership; excluded, not checked' },
                    { surface: 'sessionsDevices', reason: 'no official Forge API for sessions/devices of another user; excluded, not checked' },
                    { surface: 'credentialExposure', reason: 'no authorized secret-manager/IdP connector configured; excluded, not checked, secrets never stored' },
                    { surface: 'delegatedAccess', reason: 'no official Forge API for delegation/impersonation/shared mailbox; excluded, not checked' } ] } });
              setResult(await invoke('runCheck', { exitId: 'EXIT-LIVE-CHECK' }));
            } finally { setBusy(false); } }}>
            Run live connector check
          </Button>
        </Stack>
      )}
      {!isPanel && (
        <Stack space="space.100">
          <Heading size="medium">Revocation requests — read this first</Heading>
          <Text>Requesting revocation only posts a Jira comment asking IT/HR to revoke access (status: requested). LastDayProof does NOT revoke access automatically, and a requested status is NOT proof that access was revoked. Only a later re-check verdict (SEALED) proves revocation.</Text>
          <Heading size="medium">Judge Demo Mode</Heading>
          <Text>Labelled demo-scenario in UI and receipt. Click in any order.</Text>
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
          {chain && chain.count !== undefined && <Text>Receipt chain {chain.ok ? 'VERIFIED' : 'BROKEN'}: {chain.count} receipt(s)</Text>}
          {chain && chain.monitored !== undefined && (
            <Stack space="space.100">
              <Text>Monitored {chain.monitored} of {chain.registered} registered exit(s). Resurrected: {chain.resurrected.length ? chain.resurrected.join(', ') : 'none'}</Text>
              {chain.results.map(r => <Text key={r.exitId}>{r.exitId}: {r.status} (verdict {r.verdict})</Text>)}
            </Stack>)}
        </Stack>
      )}
      {busy && <Spinner />}
      {result && (
        <Stack space="space.100">
          <SectionMessage appearance={banner[result.verdict]} title={`Verdict: ${result.verdict}`}>
            <Text>{meaning[result.verdict]}</Text>
            <Text>{result.passed}/{result.total} rules passed
              {result.failedRules.length ? ` — failing: ${result.failedRules.join(', ')}` : ''}</Text>
            {result.record?.source === 'demo-scenario' &&
              <Lozenge appearance="moved">DEMO-SCENARIO: {result.record.scenario}</Lozenge>}
          </SectionMessage>
          {result.rules.map(r => (
            <Text key={r.key}>{r.pass ? '✓' : '✗'} {r.key}: {r.detail}</Text>
          ))}
          {result.sources?.map(s => (
            <Stack key={s.surface} space="space.050">
              <Text>Source {s.surface}: {s.status} [{s.source}{s.checkedAt ? ' @ ' + s.checkedAt : ''}] {s.detail}</Text>
              {s.evidence?.identities?.map((i, n) => (
                <Text key={n}>Candidate {i.identity.displayName || i.identity.accountId} {i.identity.emailAddress || ''} confidence={i.confidence} status={i.verificationStatus} evidence: {i.relationshipEvidence.join('; ')}. {i.conclusion}</Text>
              ))}
              {s.evidence?.items?.map((i, n) => (
                <Text key={n}>{JSON.stringify(i)}</Text>
              ))}
            </Stack>
          ))}
          {result.scope && <Text>Scope included: {result.scope.included.join(', ')}</Text>}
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
