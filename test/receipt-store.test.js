import { test } from 'node:test';
import assert from 'node:assert/strict';
import { appendReceiptSerialized } from '../src/receipt-store.js';
import { evaluateExit, chainReceipt, verifyChain } from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';

// In-memory KVS with artificial latency so concurrent appends interleave.
function fakeKv(delayMs = 2) {
  const map = new Map();
  const wait = () => new Promise(r => setTimeout(r, delayMs));
  return {
    map,
    async get(k) { await wait(); return map.get(k); },
    async set(k, v) { await wait(); map.set(k, v); },
  };
}
const build = prevHash => {
  const r = evaluateExit(demoRecord('all-revoked'), new Date().toISOString());
  return { receipt: chainReceipt(r.receipt, prevHash), bundle: r.replayBundle };
};
async function loadChain(kv, exitId) {
  const out = []; let h = await kv.get(`head:${exitId}`);
  while (h) { const r = await kv.get(`receipt:${h}`); if (!r) break; out.unshift(r); h = r.prevHash; }
  return out;
}

test('concurrent appends serialize into one unbroken chain, no fork', async () => {
  const kv = fakeKv();
  const receipts = await Promise.all(
    Array.from({ length: 12 }, () => appendReceiptSerialized(kv, 'EXIT-X', build)));
  assert.equal(new Set(receipts.map(r => r.hash)).size, 12);
  const chain = await loadChain(kv, 'EXIT-X');
  assert.equal(chain.length, 12);
  assert.equal(verifyChain(chain).ok, true);
  // exactly one genesis, each prevHash unique
  assert.equal(chain.filter(r => !r.prevHash).length, 1);
  assert.equal(new Set(chain.map(r => r.prevHash)).size, 12);
});

test('stale head write is detected and rebuilt on current head', async () => {
  const kv = fakeKv(0);
  // Simulate a racing writer: first head verify reads a foreign hash.
  let poisoned = false;
  const origGet = kv.get.bind(kv);
  kv.get = async k => {
    const v = await origGet(k);
    if (k === 'head:EXIT-Y' && v && !poisoned) { poisoned = true; return 'foreign-head'; }
    return v;
  };
  const receipt = await appendReceiptSerialized(kv, 'EXIT-Y', build);
  assert.equal(poisoned, true);
  assert.ok(receipt.prevHash && receipt.prevHash !== 'foreign-head'); // rebuilt on current head, not forked
});

test('lock is released after append', async () => {
  const kv = fakeKv(0);
  await appendReceiptSerialized(kv, 'EXIT-Z', build);
  assert.equal(kv.map.get('receipt-lock:EXIT-Z').owner, null);
});

test('cross-instance concurrency: two independent appenders, one chain, no fork', async () => {
  const { createReceiptAppender } = await import('../src/receipt-store.js');
  const kv = fakeKv(1); // shared KVS, instance-local queues
  const a = createReceiptAppender(), b = createReceiptAppender();
  let n = 0;
  const buildN = prevHash => {
    const r = evaluateExit(demoRecord('all-revoked'),
      new Date(Date.now() + (n++) * 1000).toISOString());
    return { receipt: chainReceipt(r.receipt, prevHash), bundle: r.replayBundle };
  };
  const receipts = await Promise.all([
    ...Array.from({ length: 8 }, () => a.append(kv, 'EXIT-CROSS', buildN)),
    ...Array.from({ length: 8 }, () => b.append(kv, 'EXIT-CROSS', buildN))]);
  assert.equal(new Set(receipts.map(r => r.hash)).size, 16);
  const chain = await loadChain(kv, 'EXIT-CROSS');
  assert.equal(chain.length, 16); assert.equal(verifyChain(chain).ok, true);
  assert.equal(chain.filter(r => !r.prevHash).length, 1);
});
