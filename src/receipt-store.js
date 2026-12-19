// Serialized receipt append for one exit record. Forge KVS plain keys offer
// no compare-and-set, so appends are serialized through a per-exit promise
// queue plus a best-effort cross-instance KVS lock record {owner, expiresAt}
// (re-read to confirm ownership, release only our own record; expiry means a
// crashed holder cannot deadlock the chain). Inside the critical section the
// head is re-read, the receipt is chained on it, written, and the head write
// is verified; a receipt built on a stale head is rebuilt on the current
// head, never forked. Honest limit: without CAS this narrows the race
// window to the lock write/read gap; head-verify/rebuild is the last defence.
// One appender per Forge instance: its queue is instance-local, so
// cross-instance safety rests on the KVS lock + head verify/rebuild.
export function createReceiptAppender() {
  const queues = new Map();
  const withExitLock = (exitId, fn) => {
    const previous = queues.get(exitId) ?? Promise.resolve();
    const run = previous.then(fn, fn);
    queues.set(exitId, run.catch(() => {}));
    return run;
  };
  return { withExitLock,
    append: (kv, exitId, build) => appendWithQueue(kv, exitId, build, withExitLock) };
}
const defaultAppender = createReceiptAppender();
export const withExitLock = defaultAppender.withExitLock;

async function acquireKvLock(kv, exitId) {
  const key = `receipt-lock:${exitId}`;
  const owner = `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  for (let i = 0; i < 20; i += 1) {
    const current = await kv.get(key);
    if (!current || current.expiresAt < Date.now() || current.owner === owner) {
      await kv.set(key, { owner, expiresAt: Date.now() + 10_000 });
      const confirm = await kv.get(key);
      if (confirm?.owner === owner) return { key, owner };
    }
    await new Promise(r => setTimeout(r, 50));
  }
  return null; // proceed under head-verify/rebuild rather than deadlock
}

// kv: { get(key), set(key, value) } injected for tests.
// build(prevHash) -> { receipt, bundle } with receipt already chained on
// prevHash. Head is stored as the hash string at head:<exitId> (existing
// format); a legacy receipt-object head is also understood.
export async function appendReceiptSerialized(kv, exitId, build) {
  return defaultAppender.append(kv, exitId, build);
}
async function appendWithQueue(kv, exitId, build, withExitLock) {
  return withExitLock(exitId, async () => {
    const lock = await acquireKvLock(kv, exitId);
    try {
      for (let attempt = 0; attempt < 5; attempt += 1) {
        const head = await kv.get(`head:${exitId}`);
        const prevHash = typeof head === 'string' ? head : head?.hash || null;
        const { receipt, bundle } = await build(prevHash);
        await kv.set(`receipt:${receipt.hash}`, receipt);
        if (bundle) await kv.set(`replay:${receipt.hash}`, bundle);
        await kv.set(`head:${exitId}`, receipt.hash);
        const verify = await kv.get(`head:${exitId}`);
        const verifyHash = typeof verify === 'string' ? verify : verify?.hash;
        if (verifyHash === receipt.hash) return receipt;
        // Another writer moved the head: rebuild on the new head.
      }
      throw new Error(`Receipt append for ${exitId} could not serialize after 5 attempts.`);
    } finally {
      if (lock) {
        const current = await kv.get(lock.key);
        if (current?.owner === lock.owner)
          await kv.set(lock.key, { owner: null, expiresAt: 0 });
      }
    }
  });
}
