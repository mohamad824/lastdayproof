import { test } from 'node:test';
import assert from 'node:assert';
import { evaluateExit } from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';
const T='2026-12-18T12:00:00.000Z';
for (const [k,v] of [['token-open','OPEN'],['all-revoked','SEALED'],['team-still-member','OPEN'],['resurrected','RESURRECTED'],['proof-expired','UNVERIFIED'],['alternate-path-open','OPEN'],['alternate-path-resurrected','RESURRECTED'],['alternate-path-revoked','SEALED'],['alternate-path-revoked-unverified','UNVERIFIED'],['reset','OPEN'],['bogus','OPEN']])
  test(`scenario ${k} -> ${v}`,()=>{const r=demoRecord(k,T);assert.equal(r.source,'demo-scenario');
    assert.equal(evaluateExit(r,T,r.unavailable||[]).verdict,v);});
test('unreadable scenario labelled',()=>{const r=demoRecord('unreadable-source',T);
  assert.equal(evaluateExit(r,T,r.unavailable).verdict,'UNVERIFIED');assert.equal(r.scenario,'unreadable-source');});
test('demo evidence stamped at run time, proof-expired stays stale',()=>{
  const at='2027-02-01T12:00:00.000Z';
  assert.equal(evaluateExit(demoRecord('all-revoked',at),at).verdict,'SEALED');
  assert.equal(evaluateExit(demoRecord('proof-expired',at),at).verdict,'UNVERIFIED');});
test('receipt-valid-source-wrong: chain VERIFIES, verdict wrong (integrity != source truth)', async () => {
  const { chainReceipt, verifyChain, receiptHashValid } = await import('../src/core/engine.js');
  const r = demoRecord('receipt-valid-source-wrong', T);
  assert.match(r.groundTruth.apiTokens, /still active/);
  const { verdict, receipt } = evaluateExit(r, T);
  assert.equal(verdict, 'SEALED'); // follows the lying source: wrong verdict
  const chained = chainReceipt(receipt, null);
  assert.equal(receiptHashValid(chained), true);
  assert.equal(verifyChain([chained]).ok, true); // integrity holds despite wrong source
  const tampered = { ...chained, verdict: 'OPEN' };
  assert.equal(verifyChain([tampered]).ok, false); // alteration breaks the chain
});
