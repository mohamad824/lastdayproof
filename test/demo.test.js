import { test } from 'node:test';
import assert from 'node:assert';
import { evaluateExit } from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';
const T='2026-12-18T12:00:00.000Z';
for (const [k,v] of [['token-open','OPEN'],['all-revoked','SEALED'],['team-still-member','OPEN'],['resurrected','RESURRECTED'],['proof-expired','UNVERIFIED'],['reset','OPEN'],['bogus','OPEN']])
  test(`scenario ${k} -> ${v}`,()=>{const r=demoRecord(k);assert.equal(r.source,'demo-scenario');
    assert.equal(evaluateExit(r,T,r.unavailable||[]).verdict,v);});
test('unreadable scenario labelled',()=>{const r=demoRecord('unreadable-source');
  assert.equal(evaluateExit(r,T,r.unavailable).verdict,'UNVERIFIED');assert.equal(r.scenario,'unreadable-source');});
