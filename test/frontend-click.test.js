// Headless UI interaction test (NOT a live-browser click test).
//
// Renders the real src/frontend/index.jsx component tree with
// react-test-renderer: JSX is compiled with the declared Babel devDeps,
// @forge/bridge (invoke/view) and the @forge/react host components are
// mocked, and the alternate-path buttons' onClick props are pressed
// exactly as a click would fire them. The mock invoke mirrors the
// production runDemoScenario resolver by running the real demoRecord +
// evaluateExit engine, so payload and rendered verdict are both checked
// end to end. What this does NOT prove: rendering/clicking inside the
// live Atlassian tenant UI (Forge host, real bridge, real resolver) —
// that still requires a live-browser click-through (docs/EVIDENCE.md).
import { test } from 'node:test';
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import React from 'react';
import TestRenderer, { act } from 'react-test-renderer';
import { transformSync } from '@babel/core';
import jsxPlugin from '@babel/plugin-transform-react-jsx';
import { evaluateExit } from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

const HOST = ['Button', 'Code', 'Heading', 'Inline', 'Lozenge',
  'SectionMessage', 'Spinner', 'Stack', 'Text'];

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

const textOf = node => (node.children || [])
  .map(c => (typeof c === 'string' ? c : textOf(c))).join('');
const allText = root => root.findAll(n => typeof n.type === 'string')
  .map(n => `${n.props?.title || ''}\n${textOf(n)}`).join('\n');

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
  assert.match(before, /Five external surfaces — live status: UNVERIFIED \(all five\)/);
  for (const s of ['sessionsDevices', 'apiTokens', 'automation',
    'credentialExposure', 'delegatedAccess'])
    assert.match(before, new RegExp(`${s} — live UNVERIFIED`));
  assert.match(before, /Step 2 SEALED, is demo-scenario only and is NOT live proof/);
  assert.match(before, /No live person has been SEALED/);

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
      assert.match(after, /This SEALED is a labelled demo-scenario\. Live, sessionsDevices/);
  }
  await act(async () => { renderer.unmount(); });
});
