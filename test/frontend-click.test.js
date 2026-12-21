// Headless UI interaction test (NOT a live-browser click test).
//
// Renders the real src/frontend/index.jsx component tree with
// react-test-renderer: JSX is compiled with the declared Babel devDeps,
// @forge/bridge (invoke/view) and the @forge/react host components are
// mocked, and every rendered button's onClick prop is pressed exactly as
// a click would fire it: alternate-path Step1/2/1b/2b, Check exit seal
// (runCheck), Run live connector check (runLiveCheck), signed-connector
// demo, live test-group proof, Resurrection Watch, Verify receipt chain,
// and the Access Resurrection Detector demo. The mock invoke mirrors the
// production resolvers by running the real engine/seed, the real signed-
// evidence gate, the real test-group proof state machine against a fake
// in-memory Jira, and the real temporal resurrection detector — so invoke
// key+payload and rendered output (including the honest demo-only /
// live-UNVERIFIED labels) are checked end to end. The UI renders no
// local-test-idp label (that label belongs to the local IdP proof in
// docs/EVIDENCE.md); a test below pins that absence so the UI never
// silently claims it. What this does NOT prove: rendering/clicking
// inside the live Atlassian tenant UI (Forge host, real bridge, real
// resolver, real tenant APIs) — live-tenant clicks remain UNVERIFIED and
// still require a live-browser click-through (docs/EVIDENCE.md).
import { test } from 'node:test';
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import React from 'react';
import TestRenderer, { act } from 'react-test-renderer';
import { transformSync } from '@babel/core';
import jsxPlugin from '@babel/plugin-transform-react-jsx';
import { evaluateExit, chainReceipt, verifyChain,
  resurrectionWatch } from '../src/core/engine.js';
import { demoRecord, baseRecord } from '../src/core/seed.js';
import { sessionSurface, credentialSurface, delegatedSurface,
  inventorySurface, SESSION_TYPES } from '../src/core/detectors.js';
import { generateConnectorKeyPair, buildSignedEvidence,
  completenessFor } from '../src/core/signed-evidence.js';
import { buildAccessSnapshot, detectResurrection,
  establishBaseline } from '../src/core/resurrection.js';
import { runTestGroupProof, buildTestGroupReceipt,
  TEST_GROUP_CHAIN_ID } from '../src/test-group-proof.js';

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

const HOST = ['Button', 'Code', 'Heading', 'Inline', 'Lozenge',
  'SectionMessage', 'Spinner', 'Stack', 'Text', 'TextArea', 'Textfield'];

function loadApp(invoke, view) {
  const src = readFileSync(new URL('../src/frontend/index.jsx', import.meta.url), 'utf8');
  const { code } = transformSync(src, {
    plugins: [[jsxPlugin, { runtime: 'classic' }]],
    configFile: false, babelrc: false,
  });
  // Imports are replaced by injected mocks; everything else is the
  // production component code verbatim.
  const body = code.replace(/^import[^;]+;$/gm, '');
  assert.ok(!/^import/m.test(body), 'all imports replaced by mocks');
  const components = Object.fromEntries(HOST.map(name => {
    const C = props => React.createElement(name, props, props?.children);
    C.displayName = name;
    return [name, C];
  }));
  let rendered = null;
  const ForgeReconciler = { render: el => { rendered = el; } };
  const factory = new Function(
    'React', 'ForgeReconciler', ...HOST, 'invoke', 'view',
    `const { useEffect, useState } = React;\n${body}\nreturn App;`);
  const App = factory(React, ForgeReconciler,
    ...HOST.map(n => components[n]), invoke, view);
  assert.ok(rendered, 'ForgeReconciler.render called by module');
  return { App, components };
}

function demoInvoke(calls) {
  return async (key, payload) => {
    calls.push({ key, payload });
    assert.equal(key, 'runDemoScenario');
    const at = new Date().toISOString();
    const record = demoRecord(payload.scenario, at);
    const r = evaluateExit(record, at, record.unavailable || []);
    return { verdict: r.verdict, rules: r.rules, failedRules: r.failedRules,
      passed: r.rules.filter(x => x.pass).length, total: r.rules.length,
      receiptHash: 'headless-test-receipt', sources: [], scope: null,
      graphContext: 'headless test', record };
  };
}

// --- Resolver-shaped mock invoke for the non-scenario buttons ----------
// Shapes mirror src/index.js resolvers; verdicts come from the real
// engine/gate/detector, only the tenant/IdP reads are faked.
const PRINCIPAL = 'user:headless-principal';
const resultFromRecord = (record, at, extra = {}) => {
  const r = evaluateExit(record, at, record.unavailable || []);
  return { verdict: r.verdict, rules: r.rules, failedRules: r.failedRules,
    passed: r.rules.filter(x => x.pass).length, total: r.rules.length,
    receiptHash: r.receipt.hash, sources: r.receipt.sources,
    scope: r.receipt.scope, graphContext: 'headless test', record, ...extra };
};
const verifiedAt = (at, detail, source = 'atlassian-api') =>
  ({ status: 'verified', access: 'revoked', detail, source, checkedAt: at });
const LIVE_SCOPE = ['jira', 'confluence', 'groups', 'apiTokens',
  'assignedIssues', 'watchers', 'sharedPages', 'teams', 'goals',
  'automation', 'shadowIdentities', 'sessionsDevices',
  'credentialExposure', 'delegatedAccess'];
const EXTERNAL = ['sessionsDevices', 'apiTokens', 'automation',
  'credentialExposure', 'delegatedAccess'];
function liveCheckRecord(at) {
  const surfaces = {};
  for (const s of LIVE_SCOPE)
    surfaces[s] = EXTERNAL.includes(s)
      ? { status: 'unavailable', access: 'unknown', source: 'none',
          checkedAt: at,
          detail: `no signed external evidence from a registered connector for ${s}; UNVERIFIED live` }
      : verifiedAt(at, `${s} read via official Atlassian API (headless fake read): revoked`);
  return { id: 'EXIT-LIVE-CHECK', source: 'atlassian-api',
    employee: { name: 'Current user', accountId: PRINCIPAL, email: '' },
    employmentStatus: 'ended',
    lastDay: new Date(Date.parse(at) - 864e5).toISOString(), evidenceAt: at,
    attestation: { by: 'user:hr-ops' }, revokedBy: 'user:it-admin',
    scope: { included: LIVE_SCOPE, excluded: [] }, surfaces };
}
// Mirror of resolver runSignedConnectorDemo: ephemeral Ed25519 keypair,
// labelled demo inventories signed and judged by the production gate.
const DEMO_CONNECTOR_SOURCE =
  'demo-reference-connector (labelled demo, not a real IdP)';
function signedDemoRecord(at) {
  const { publicKey, privateKey } = generateConnectorKeyPair();
  const sign = (surface, items) => buildSignedEvidence({
    connectorId: 'demo-reference-connector', source: DEMO_CONNECTOR_SOURCE,
    surface, checkedAt: at, subjectAccountId: PRINCIPAL, items, privateKey,
    completeness: completenessFor(items,
      'labelled demo inventory (not a real IdP export)', surface, at,
      'demo-reference-connector') });
  const opts = { subjectAccountId: PRINCIPAL, trustedConnectors: [{
    connectorId: 'demo-reference-connector', source: DEMO_CONNECTOR_SOURCE,
    surfaces: EXTERNAL, alg: 'ed25519', keyId: null, publicKey }] };
  const record = liveCheckRecord(at);
  record.id = 'EXIT-SIGNED-DEMO';
  record.surfaces.sessionsDevices = sessionSurface(sign('sessionsDevices',
    SESSION_TYPES.map(type => ({ type, id: `demo-${type}`,
      status: 'REVOKED', revokedAt: at }))), at, opts);
  record.surfaces.credentialExposure = credentialSurface(
    sign('credentialExposure', [{ id: 'demo-cred-1', name: 'demo-service-key',
      type: 'api_key', owner: PRINCIPAL, status: 'rotated', permission: 'read',
      location: 'demo-secret-manager', attribution: 'reliable',
      rotationProof: `rotatedAt=${at}` }]), at, opts);
  record.surfaces.delegatedAccess = delegatedSurface(sign('delegatedAccess',
    [{ type: 'shared_mailbox', grantor: PRINCIPAL, grantee: 'user:teammate',
      asset: 'demo-shared-mailbox', permission: 'send-as', expiresAt: null,
      status: 'revoked', accessPath: 'indirect',
      revocationProof: `removedAt=${at}` }]), at, opts);
  record.surfaces.apiTokens = inventorySurface(
    sign('apiTokens', []), at, 'apiTokens', 'API tokens', opts);
  record.surfaces.automation = inventorySurface(
    sign('automation', []), at, 'automation', 'automation rules owned', opts);
  return record;
}
// Fake in-memory Jira for the real runTestGroupProof state machine.
function fakeJira() {
  let groupName = null; const members = new Set();
  return async (path, options = {}) => {
    const method = options.method || 'GET';
    const body = options.body ? JSON.parse(options.body) : {};
    if (path === '/rest/api/3/group' && method === 'POST') {
      groupName = body.name; return { status: 201, body: { groupId: 'g1' } };
    }
    if (path.startsWith('/rest/api/3/group/user') && method === 'POST') {
      members.add(body.accountId); return { status: 201, body: {} };
    }
    if (path.startsWith('/rest/api/3/group/user') && method === 'DELETE') {
      members.delete(new URLSearchParams(path.split('?')[1]).get('accountId'));
      return { status: 200, body: {} };
    }
    if (path.startsWith('/rest/api/3/user/groups'))
      return { status: 200, body: { values:
        members.has(PRINCIPAL) ? [{ name: groupName }] : [] } };
    if (path.startsWith('/rest/api/3/group/member'))
      return { status: 200, body: { values:
        [...members].map(accountId => ({ accountId })) } };
    if (path.startsWith('/rest/api/3/group?') && method === 'DELETE') {
      groupName = null; members.clear(); return { status: 200, body: {} };
    }
    return { status: 404, body: {} };
  };
}
// Mirror of resolver runResurrectionDetectorDemo (labelled demo snapshots
// through the real temporal detector).
const RESURRECTION_DEMO_SOURCE =
  'demo-scenario resurrection snapshots (labelled demo, not a real IdP)';
function resurrectionDemo(at) {
  const { publicKey, privateKey } = generateConnectorKeyPair();
  const trustedConnectors = [{ connectorId: 'demo-resurrection-connector',
    source: RESURRECTION_DEMO_SOURCE, alg: 'ed25519', publicKey }];
  const t0 = new Date(Date.parse(at) - 3600e3).toISOString();
  const t1 = new Date(Date.parse(at) - 1800e3).toISOString();
  const deadSessions = SESSION_TYPES.map(type => ({ id: `demo-${type}`,
    type, status: 'REVOKED', revokedAt: t0 }));
  const snap = (snapshotId, takenAt, surfaces) => buildAccessSnapshot({
    snapshotId, subjectAccountId: PRINCIPAL, takenAt,
    source: RESURRECTION_DEMO_SOURCE, environment: 'demo-scenario',
    connectorId: 'demo-resurrection-connector', privateKey, surfaces,
    completeness: { method: 'labelled demo inventory (not a real IdP export)',
      inventoryScope: 'sessionsDevices,groups,shadowIdentities (demo)',
      attestedAt: takenAt, attestor: 'demo-resurrection-connector' } });
  const baselineSurfaces = {
    sessionsDevices: { requiredTypes: SESSION_TYPES, items: deadSessions },
    groups: { items: [{ id: 'finance-approvers', type: 'group_membership',
      name: 'finance-approvers', status: 'removed', revokedAt: t0 }] },
    shadowIdentities: { items: [] } };
  const baseline = snap('demo-baseline-t0', t0, baselineSurfaces);
  const opts = { trustedConnectors, subjectAccountId: PRINCIPAL,
    exitId: 'EXIT-DEMO-JUDGE' };
  const control = detectResurrection(baseline,
    snap('demo-recheck-control', t1, baselineSurfaces), opts);
  const resurrected = detectResurrection(baseline,
    snap('demo-recheck-t2', at, {
      sessionsDevices: { requiredTypes: SESSION_TYPES,
        items: [...deadSessions, { id: 'demo-pat-new',
          type: 'personal_access_token', status: 'ACTIVE', createdAt: at }] },
      groups: { items: [{ id: 'finance-approvers', type: 'group_membership',
        name: 'finance-approvers', status: 'ACTIVE' }] },
      shadowIdentities: { items: [{ id: 'demo-shadow-1',
        type: 'shadow_identity', name: 'Demo Leaver (alt)', active: true,
        status: 'ACTIVE', confidence: 'high', createdAt: at }] },
    }), { ...opts, prevHash: control.receipt.hash });
  return { demo: true, source: RESURRECTION_DEMO_SOURCE,
    baseline: establishBaseline(baseline, opts).status,
    control: { verdict: control.verdict, detail: control.detail,
      receiptHash: control.receipt.hash },
    resurrected: { verdict: resurrected.verdict,
      transition: resurrected.transition, detail: resurrected.detail,
      findings: resurrected.findings, receiptHash: resurrected.receipt.hash,
      receiptPrevHash: resurrected.receipt.prevHash },
    chain: verifyChain([control.receipt, resurrected.receipt]),
    note: 'Demo-scenario snapshots signed with an ephemeral demo key; ' +
      'not live proof. Live, sessionsDevices/apiTokens/automation/' +
      'credentialExposure/delegatedAccess remain UNVERIFIED without ' +
      'signed connector evidence for a real exit. Live SEALED 21/21 was proven 21 Dec 2026 for a labelled test leaver only (Auth0 test artifacts, zero live sessions, test-manager attestation, receipt d688b5f9…); no real employee has been SEALED.' };
}

function fullInvoke(calls) {
  return async (key, payload) => {
    calls.push({ key, payload });
    const at = new Date().toISOString();
    switch (key) {
      case 'runCheck': { // resolver default: base record, live-stamped
        const record = baseRecord();
        record.evidenceAt = at;
        for (const s of Object.values(record.surfaces)) s.checkedAt = at;
        return resultFromRecord(record, at);
      }
      case 'runLiveCheck':
        return resultFromRecord(liveCheckRecord(at), at);
      case 'runSignedConnectorDemo':
        return resultFromRecord(signedDemoRecord(at), at,
          { demoConnector: DEMO_CONNECTOR_SOURCE });
      case 'runTestGroupProof': {
        const proof = await runTestGroupProof(
          { requestJira: fakeJira(), principal: PRINCIPAL });
        const receipt = chainReceipt(
          buildTestGroupReceipt(proof, PRINCIPAL, at), null);
        return { ...proof, receiptWritten: true, receiptHash: receipt.hash,
          receiptPrevHash: receipt.prevHash,
          receiptChainId: TEST_GROUP_CHAIN_ID,
          receiptVerdict: receipt.verdict };
      }
      case 'verifyChain': {
        const sealed = evaluateExit(
          demoRecord('alternate-path-revoked', at), at).receipt;
        return verifyChain([chainReceipt(sealed, null)]);
      }
      case 'resurrectionWatch': {
        const sealed = evaluateExit(
          demoRecord('alternate-path-revoked', at), at).receipt;
        const watch = resurrectionWatch(sealed,
          demoRecord('alternate-path-resurrected', at), at);
        return { monitored: 1, registered: 1,
          results: [{ exitId: 'EXIT-DEMO-JUDGE', status: watch.status,
            verdict: watch.verdict }],
          resurrected: watch.status === 'RESURRECTED'
            ? ['EXIT-DEMO-JUDGE'] : [] };
      }
      case 'runResurrectionDetectorDemo':
        return resurrectionDemo(at);
      default:
        throw new Error(`unexpected invoke key ${key}`);
    }
  };
}

const textOf = node => (node.children || [])
  .map(c => (typeof c === 'string' ? c : textOf(c))).join('');
const allText = root => root.findAll(n => typeof n.type === 'string')
  .map(n => `${n.props?.title || ''}\n${textOf(n)}`).join('\n');

async function renderApp(invoke, moduleKey = 'lastdayproof-global-page') {
  const { App, components } = loadApp(invoke,
    { getContext: async () => ({ moduleKey }) });
  let renderer;
  await act(async () => { renderer = TestRenderer.create(React.createElement(App)); });
  return { renderer, root: renderer.root, components };
}
async function click(root, components, label) {
  const button = root.findAllByType(components.Button)
    .find(b => textOf(b).startsWith(label));
  assert.ok(button, `button rendered: ${label}`);
  assert.equal(button.props.isDisabled, false, `${label} enabled`);
  await act(async () => { await button.props.onClick(); });
  return allText(root);
}

const STEPS = [
  ['Step 1 — Main account revoked', 'alternate-path-open', 'OPEN', '19/21'],
  ['Step 2 — Alternate path revoked', 'alternate-path-revoked', 'SEALED', '21/21'],
  ['Branch 1b — Same alternate path returns', 'alternate-path-resurrected', 'RESURRECTED', '19/21'],
  ['Branch 2b — Alternate path revoked, sessions unproven', 'alternate-path-revoked-unverified', 'UNVERIFIED', '20/21'],
];

test('headless click: alternate-path Step1/Step2/1b/2b invoke payload + rendered verdict', async () => {
  const calls = [];
  const { App, components } = loadApp(demoInvoke(calls),
    { getContext: async () => ({ moduleKey: 'lastdayproof-global-page' }) });
  let renderer;
  await act(async () => { renderer = TestRenderer.create(React.createElement(App)); });
  const root = renderer.root;

  // Honesty labels are rendered before any click.
  const before = allText(root);
  assert.match(before, /Five external surfaces — live status for a real employee: UNVERIFIED \(all five\)/);
  for (const s of ['sessionsDevices', 'apiTokens', 'automation',
    'credentialExposure', 'delegatedAccess'])
    assert.match(before, new RegExp(`${s} — live UNVERIFIED`));
  assert.match(before, /Step 2 SEALED, is demo-scenario only and is NOT live proof/);
  assert.match(before, /Live SEALED 21\/21 was proven 21 Dec 2026 for a labelled test leaver only/);
  assert.match(before, /no real employee has been SEALED/);

  for (const [label, scenario, verdict, score] of STEPS) {
    const button = root.findAllByType(components.Button)
      .find(b => textOf(b).startsWith(label));
    assert.ok(button, `button rendered: ${label}`);
    assert.equal(button.props.isDisabled, false);
    const n = calls.length;
    await act(async () => { await button.props.onClick(); });
    assert.equal(calls.length, n + 1, 'one invoke per click');
    assert.deepEqual(calls[n], { key: 'runDemoScenario', payload: { scenario } });
    const after = allText(root);
    assert.match(after, new RegExp(`Verdict: ${verdict}`), `${scenario} renders ${verdict}`);
    assert.ok(after.includes(`${score} rules passed`), `${scenario} renders ${score}`);
    assert.match(after, new RegExp(`DEMO-SCENARIO ONLY — not live proof: ${scenario}`));
    if (verdict === 'SEALED')
      assert.match(after, /This SEALED is a labelled demo-scenario\. Live SEALED 21\/21 was proven 21 Dec 2026 for a labelled test leaver only/);
  }
  await act(async () => { renderer.unmount(); });
});

test('headless click: runCheck / runLiveCheck / runSignedConnectorDemo payloads + rendered verdicts', async () => {
  const calls = [];
  const { renderer, root, components } = await renderApp(fullInvoke(calls));
  const before = allText(root);
  // Honest labels before any click; the UI claims no local-test-idp label.
  assert.match(before, /Signed-connector demo \(labelled, not a real IdP\)/);
  assert.match(before, /Five external surfaces — live status for a real employee: UNVERIFIED \(all five\)/);
  assert.ok(!before.includes('local-test-idp'),
    'UI renders no local-test-idp label (local proof only, docs/EVIDENCE.md)');

  let after = await click(root, components, 'Check exit seal');
  assert.deepEqual(calls.at(-1), { key: 'runCheck', payload: { exitId: 'EXIT-SEALED-TEST' } });
  assert.match(after, /Verdict: OPEN/);
  assert.ok(after.includes('20/21 rules passed'), after.slice(0, 400));
  assert.match(after, /failing: api_tokens_revoked/);
  assert.match(after, /Source apiTokens: open .*1 API token still active/);
  assert.ok(!after.includes('DEMO-SCENARIO ONLY'), 'runCheck is not demo-labelled');

  after = await click(root, components, 'Run live connector check');
  assert.deepEqual(calls.at(-1), { key: 'runLiveCheck', payload: undefined });
  assert.match(after, /Verdict: UNVERIFIED/);
  assert.ok(after.includes('16/21 rules passed'), after.slice(0, 400));
  for (const s of EXTERNAL) {
    assert.match(after, new RegExp(`Source ${s}: unavailable`),
      `${s} rendered unavailable live`);
    assert.match(after, new RegExp(`no signed external evidence from a registered connector for ${s}; UNVERIFIED live`));
  }
  assert.ok(!/Verdict: SEALED/.test(after), 'live ceiling stays UNVERIFIED');

  after = await click(root, components, 'Run signed-connector demo (labelled)');
  assert.deepEqual(calls.at(-1),
    { key: 'runSignedConnectorDemo', payload: undefined });
  assert.match(after, /Verdict: SEALED/);
  assert.ok(after.includes('21/21 rules passed'), after.slice(0, 400));
  for (const s of EXTERNAL)
    assert.match(after, new RegExp(`Source ${s}: verified`),
      `${s} verified through the production gate`);
  // The SEALED is labelled demo in the rendered sources, never as a real IdP.
  assert.ok(after.includes(DEMO_CONNECTOR_SOURCE),
    'rendered sources carry the labelled demo connector source');
  assert.match(after, /signature\+digest verified, inventory complete/);
  await act(async () => { renderer.unmount(); });
});

test('headless click: live test-group proof button payload + rendered proof/receipt', async () => {
  const calls = [];
  const { renderer, root, components } = await renderApp(fullInvoke(calls));
  assert.match(allText(root),
    /Live revoked-access proof \(real tenant, not demo\)/);
  const after = await click(root, components,
    'Run live test-group revocation proof');
  assert.deepEqual(calls.at(-1),
    { key: 'runTestGroupProof', payload: undefined });
  assert.match(after, /Test group lastdayproof-test-\d+: before=open \(member\) after=verified \(membership revoked\)/);
  assert.match(after, /VERIFIED-REVOKED \(groups surface, test group only\)/);
  assert.match(after, /Reads: userGroupsBefore=true groupMembersBefore=true userGroupsAfter=false groupMembersAfter=false afterDelete=false deleted=true/);
  assert.match(after, new RegExp(
    `Receipt chain ${TEST_GROUP_CHAIN_ID} receipt [0-9a-f]{64} prev null \\(first receipt\\) verdict VERIFIED-REVOKED`));
  assert.match(after, /Surface-level proof only; it does not seal any person's overall exit/);
  await act(async () => { renderer.unmount(); });
});

test('headless click: verifyChain / Resurrection Watch / Access Resurrection Detector demo', async () => {
  const calls = [];
  const { renderer, root, components } = await renderApp(fullInvoke(calls));
  const before = allText(root);
  assert.match(before, /Access Resurrection Detector \(temporal\)/);
  assert.match(before, /Demo only — not live proof\. Live SEALED 21\/21 was proven/);

  let after = await click(root, components, 'Verify receipt chain');
  assert.deepEqual(calls.at(-1),
    { key: 'verifyChain', payload: { exitId: 'EXIT-DEMO-JUDGE' } });
  assert.match(after,
    /Receipt chain VERIFIED \(integrity only — not source truth\): 1 receipt\(s\)/);

  after = await click(root, components, 'Resurrection Watch: recheck');
  assert.deepEqual(calls.at(-1), { key: 'resurrectionWatch', payload: {} });
  assert.match(after, /Monitored 1 of 1 registered exit\(s\)\. Resurrected: EXIT-DEMO-JUDGE/);
  assert.match(after, /EXIT-DEMO-JUDGE: RESURRECTED \(verdict RESURRECTED\)/);

  after = await click(root, components,
    'Run Access Resurrection Detector demo (labelled)');
  assert.deepEqual(calls.at(-1),
    { key: 'runResurrectionDetectorDemo', payload: undefined });
  assert.match(after,
    /Baseline t0: VERIFIED-REVOKED · Control re-check: VERIFIED-REVOKED · After silent return: RESURRECTED \(VERIFIED-REVOKED -> RESURRECTED\)/);
  assert.match(after, /sessionsDevices: sessionsDevices:demo-pat-new \[newly-appeared, first seen .* in demo-recheck-t2\]/);
  assert.match(after, /groups: groups:finance-approvers \[reactivated, first seen/);
  assert.match(after, /shadowIdentities: shadowIdentities:demo-shadow-1 \[newly-appeared, first seen/);
  assert.match(after,
    /Receipt chain VERIFIED \(integrity only — not source truth\): control [0-9a-f]{64} → resurrected [0-9a-f]{64}/);
  assert.match(after, /not live proof\. Live SEALED 21\/21 was proven 21 Dec 2026 for a labelled test leaver only/);
  assert.match(after, /no real employee has been SEALED/);
  await act(async () => { renderer.unmount(); });
});

test('headless click: issue panel renders only Check exit seal (no live/demo buttons)', async () => {
  const calls = [];
  const { renderer, root, components } =
    await renderApp(fullInvoke(calls), 'lastdayproof-panel');
  const labels = root.findAllByType(components.Button).map(b => textOf(b));
  assert.deepEqual(labels, ['Check exit seal']);
  const after = await click(root, components, 'Check exit seal');
  assert.deepEqual(calls, [{ key: 'runCheck', payload: { exitId: 'EXIT-SEALED-TEST' } }]);
  assert.match(after, /Verdict: OPEN/);
  await act(async () => { renderer.unmount(); });
});

test('headless click: submit SEALED error renders, UI not blank', async () => {
  const invoke = async () => ({ ok: false, accountId: 'abc123',
    error: 'bundle subjectAccountId mismatch' });
  const { renderer, root, components } = await renderApp(invoke);
  const after = await click(root, components, 'Submit bundle + re-check SEALED');
  assert.match(after, /Submit\/check failed/);
  assert.match(after, /bundle subjectAccountId mismatch/);
  assert.match(after, /Resolved accountId: abc123/);
  await act(async () => { renderer.unmount(); });
});
