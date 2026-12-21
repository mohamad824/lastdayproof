// Local e2e stand-in for @forge/bridge. invoke() runs the REAL core
// logic (src/core/engine.js evaluateExit over src/core/seed.js demo
// records, hash-chained receipts via chainReceipt/verifyChain) — no
// canned verdicts. It does NOT call Atlassian APIs, Forge KVS, or any
// live tenant: this harness proves the frontend + core behave from a
// user's seat locally, never live Atlassian proof.
import { evaluateExit, chainReceipt, verifyChain, riskRankedOpen }
  from '../../src/core/engine.js';
import { demoRecord } from '../../src/core/seed.js';

export const view = {
  getContext: async () => ({ moduleKey: 'lastdayproof-page',
    harness: 'local-e2e (mocked Forge bridge, real core engine)' }),
};

const chain = [];
function runCheck(record) {
  const at = new Date().toISOString();
  const result = evaluateExit(record, at, record.unavailable || []);
  const receipt = chainReceipt(result.receipt,
    chain.length ? chain[chain.length - 1].hash : null);
  chain.push(receipt);
  return { verdict: result.verdict, rules: result.rules,
    failedRules: result.failedRules,
    passed: result.rules.filter(r => r.pass).length,
    total: result.rules.length, receiptHash: receipt.hash,
    sources: receipt.sources, scope: receipt.scope, record,
    riskRanked: riskRankedOpen(record),
    graphContext: 'Local e2e harness: Teamwork Graph not queried; ' +
      'verdict computed by the real core engine over the labelled ' +
      'demo-scenario record.' };
}

export async function invoke(key, payload = {}) {
  switch (key) {
    case 'runDemoScenario':
      return runCheck(demoRecord(payload.scenario));
    case 'runCheck':
      // Harness equivalent of the resolver demo path: runCheck over the
      // labelled demo record (no live record exists locally).
      return runCheck(demoRecord(payload.scenario || 'token-open'));
    case 'verifyChain':
      return { exitId: payload.exitId || 'EXIT-DEMO-JUDGE',
        ...verifyChain(chain) };
    default:
      throw new Error(`local e2e harness: invoke('${key}') needs the ` +
        'live Forge resolver/Atlassian APIs and is not mocked; ' +
        'nothing was faked');
  }
}
