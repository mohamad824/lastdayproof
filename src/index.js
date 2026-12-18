// LastDayProof — Prove every access died on the last day.
// Intelligence (Rovo/MCP/Teamwork Graph) surfaces, Control decides, Trust proves.
import ResolverModule from '@forge/resolver';
import apiModule, { route } from '@forge/api';
const Resolver = ResolverModule?.default ?? ResolverModule;
const api = apiModule?.default ?? apiModule;
import { kvs } from '@forge/kvs';
import { evaluateExit, replayDecision, chainReceipt, verifyChain, riskRankedOpen, resurrectionWatch, proofStatus } from './core/engine.js';
import { baseRecord, demoRecord } from './core/seed.js';
import { fetchExitContext, formatGraphContext } from './teamwork-graph.js';

const nowIso = () => new Date().toISOString();
const explain = r => r.rules.map(x => `${x.pass ? '✓' : '✗'} ${x.key}: ${x.detail}`).join('\n');

async function appendReceipt(exitId, receipt, bundle) {
  const headKey = `head:${exitId}`;
  const prev = await kvs.get(headKey);
  const chained = chainReceipt(receipt, prev || null);
  await kvs.set(`receipt:${chained.hash}`, chained);
  await kvs.set(`replay:${chained.hash}`, bundle);
  await kvs.set(headKey, chained.hash);
  return chained;
}
async function loadChain(exitId, max = 50) {
  const out = []; let h = await kvs.get(`head:${exitId}`);
  while (h && out.length < max) { const r = await kvs.get(`receipt:${h}`); if (!r) break; out.unshift(r); h = r.prevHash; }
  return out;
}
async function graphFor(context) {
  return fetchExitContext((q, v) => api.asUser().requestTeamworkGraph(q, v), context?.accountId);
}
async function runCheck(record, context) {
  const unavailable = record.unavailable || [];
  const result = evaluateExit(record, nowIso(), unavailable);
  const receipt = await appendReceipt(record.id, result.receipt, result.replayBundle);
  const graph = await graphFor(context).catch(e => ({ status: 'unreachable', teams: [], goals: [], note: e.message }));
  return { verdict: result.verdict, rules: result.rules, failedRules: result.failedRules,
    passed: result.rules.filter(r => r.pass).length, total: result.rules.length,
    receiptHash: receipt.hash, explanation: explain(result),
    graphContext: formatGraphContext(graph), graph, record, riskRanked: riskRankedOpen(record) };
}

const resolver = new Resolver();
resolver.define('getState', async () => ({ record: baseRecord() }));
resolver.define('runCheck', async ({ context }) => runCheck(baseRecord(), context));
resolver.define('runDemoScenario', async ({ payload, context }) =>
  runCheck(demoRecord(payload?.scenario), context));
resolver.define('resurrectionWatch', async ({ payload }) => {
  const chain = await loadChain('EXIT-DEMO-JUDGE');
  const sealed = [...chain].reverse().find(r => r.verdict === 'SEALED');
  return resurrectionWatch(sealed, demoRecord(payload?.scenario || 'resurrected'), nowIso());
});
resolver.define('proofStatus', async () => {
  const chain = await loadChain('EXIT-DEMO-JUDGE');
  const sealed = [...chain].reverse().find(r => r.verdict === 'SEALED');
  return proofStatus(sealed, nowIso());
});
resolver.define('verifyChain', async ({ payload }) => {
  const chain = await loadChain(payload?.exitId || 'EXIT-DEMO-JUDGE');
  return verifyChain(chain);
});
resolver.define('replayReceipt', async ({ payload }) => {
  const bundle = await kvs.get(`replay:${payload?.hash}`);
  const receipt = await kvs.get(`receipt:${payload?.hash}`);
  if (!bundle || !receipt) return { match: false, note: 'Replay bundle not stored for this receipt.' };
  return replayDecision(bundle, receipt);
});
export const handler = resolver.getDefinitions();

async function actionCheck(payload, context) {
  const record = payload?.demo ? demoRecord(payload.scenario) : baseRecord();
  const r = await runCheck(record, context);
  return { verdict: r.verdict, failedRules: r.failedRules.join(',') || 'none',
    receiptHash: r.receiptHash, explanation: r.explanation, graphContext: r.graphContext };
}
export const checkLastDayProof = (payload, context) => actionCheck(payload || {}, context);
export const explainOpenAccess = (payload, context) => actionCheck(payload || {}, context);
export async function getExitLineage(payload) {
  const record = baseRecord();
  const chain = await loadChain(record.id);
  const v = verifyChain(chain);
  return { exitId: record.id, employee: record.employee.name, lastDay: record.lastDay,
    lineage: JSON.stringify(record.lineage),
    receiptVerification: chain.length ? `${v.count} receipt(s), chain ${v.ok ? 'VERIFIED' : 'BROKEN'}` : 'No receipts yet — run a check first.',
    latestReceiptHash: chain.length ? chain[chain.length - 1].hash : 'none' };
}
export async function requestRevocation(payload, context) {
  const r = await runCheck(baseRecord(), context);
  if (r.verdict === 'SEALED') return { verdict: r.verdict, issueKey: payload?.issueKey || 'KAN-4',
    receiptHash: r.receiptHash, explanation: 'Already SEALED; no revocation request posted.' };
  if (r.verdict === 'UNVERIFIED') return { verdict: r.verdict, issueKey: payload?.issueKey || 'KAN-4',
    receiptHash: r.receiptHash, explanation: 'UNVERIFIED fail-closed; fix the unreadable source before requesting revocation.' };
  const issueKey = payload?.issueKey || 'KAN-4';
  try {
    await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ body: { type: 'doc', version: 1, content: [{ type: 'paragraph',
        content: [{ type: 'text', text: `LastDayProof OPEN — access still alive after last day. ${r.explanation} Receipt ${r.receiptHash}` }] }] } }),
    });
  } catch (e) { /* comment best-effort; verdict + receipt are the evidence */ }
  return { verdict: r.verdict, issueKey, receiptHash: r.receiptHash, explanation: r.explanation };
}
