// LastDayProof — Prove every access died on the last day.
// exitId/issueKey determine the record inspected. Live checks inspect real
// access via official Atlassian APIs; demo scenarios are labelled and separate.
import ResolverModule from '@forge/resolver';
import apiModule, { route } from '@forge/api';
const Resolver = ResolverModule?.default ?? ResolverModule;
const api = apiModule?.default ?? apiModule;
import { kvs } from '@forge/kvs';
import { evaluateExit, replayDecision, chainReceipt, verifyChain, riskRankedOpen, resurrectionWatch, proofStatus } from './core/engine.js';
import { baseRecord, demoRecord } from './core/seed.js';
import { inspectAccess } from './access-connector.js';
import { fetchExitContext, formatGraphContext, GRAPH_QUERY } from './teamwork-graph.js';
import { buildRoute } from './forge-route.js';
import { appendReceiptSerialized } from './receipt-store.js';
import { principalOf, authorizeRecord, authorizeRegistration } from './core/auth.js';
import { stripSecrets } from './core/detectors.js';

const nowIso = () => new Date().toISOString();
// Signed-payload evidence only: secret values are never accepted or stored.
// A bare digest/status claim is dropped at intake (it proves no origin);
// verification (signature, digest vs payload, completeness) happens in the
// detector gate at check time against the trusted connector registry.
export function sanitizeEvidence(ev) {
  if (!ev || typeof ev !== 'object') return null;
  const out = {};
  for (const k of ['sessionsDevices','credentialExposure','delegatedAccess','apiTokens','automation']) {
    const e = ev[k]; if (!e?.payload || !e?.signature || !e?.connectorId) continue;
    // stripSecrets on the payload only: it would also strip signature.value.
    out[k] = { connectorId: String(e.connectorId).slice(0, 100),
      source: e.source, checkedAt: e.checkedAt, digest: e.digest,
      payload: stripSecrets({ ...e.payload,
        items: Array.isArray(e.payload.items) ? e.payload.items.slice(0, 100) : e.payload.items }),
      signature: { alg: e.signature.alg, keyId: e.signature.keyId || null,
        value: String(e.signature.value || '').slice(0, 512) } };
  }
  return Object.keys(out).length ? out : null;
}
// Trusted connector registry: only Ed25519 PUBLIC keys are stored on the
// record. HMAC secrets are never stored in KVS/records/receipts; they are
// supplied via the LASTDAYPROOF_HMAC_CONNECTORS Forge env var (JSON array
// of {connectorId, source, surfaces, keyId, secret}) at check time only.
export function sanitizeTrustedConnectors(list) {
  if (!Array.isArray(list)) return [];
  return list.filter(c => c?.connectorId && c.alg === 'ed25519' && c.publicKey)
    .slice(0, 20).map(c => ({ connectorId: String(c.connectorId).slice(0, 100),
      source: c.source || null, surfaces: Array.isArray(c.surfaces) ? c.surfaces.slice(0, 14) : [],
      alg: 'ed25519', keyId: c.keyId || null,
      publicKey: String(c.publicKey).slice(0, 2000) }));
}
function trustedConnectorsFor(record) {
  let hmac = [];
  try { hmac = JSON.parse(process.env.LASTDAYPROOF_HMAC_CONNECTORS || '[]')
    .filter(c => c?.connectorId && c?.secret)
    .map(c => ({ ...c, alg: 'hmac-sha256' })); } catch { hmac = []; }
  return [...(record?.trustedConnectors || []), ...hmac];
}
export const REVOCATION_DISCLAIMER = 'request_revocation only posts a Jira comment REQUESTING revocation (status: requested). It does NOT revoke any access automatically and is NOT proof access was revoked; only a later re-check verdict proves revocation.';
const explain = r => r.rules.map(x => `${x.pass ? '✓' : '✗'} ${x.key}: ${x.detail}`).join('\n');

// Serialized + cross-instance locked append; head re-read and verified
// inside the critical section, stale-head receipts rebuilt, never forked.
async function appendReceipt(exitId, receipt, bundle) {
  return appendReceiptSerialized(kvs, exitId,
    prevHash => ({ receipt: chainReceipt(receipt, prevHash), bundle }));
}
async function loadChain(exitId, max = 50) {
  const out = []; let h = await kvs.get(`head:${exitId}`); if (h && typeof h !== 'string') h = h.hash;
  while (h && out.length < max) { const r = await kvs.get(`receipt:${h}`); if (!r) break; out.unshift(r); h = r.prevHash; }
  return out;
}
// --- Exit record registry: exitId is the identity actually inspected ---
export async function resolveRecord(payload) {
  let exitId = payload?.exitId || null;
  if (!exitId && payload?.issueKey) {
    try {
      const res = await api.asUser().requestJira(route`/rest/api/3/issue/${payload.issueKey}?fields=summary,description`);
      const body = await res.json();
      const text = JSON.stringify(body?.fields || {});
      exitId = text.match(/EXIT-[A-Z0-9-]+/)?.[0] || null;
      if (!exitId) return { error: `Issue ${payload.issueKey} carries no EXIT- record id; cannot determine exit record.` };
    } catch (e) { return { error: `Issue ${payload.issueKey} unreadable: ${e.message}` }; }
  }
  if (!exitId) return { error: 'exitId or issueKey required; no default record is inspected.' };
  const stored = await kvs.get(`exit:${exitId}`);
  if (stored) return { record: stored };
  if (exitId === baseRecord().id) return { record: baseRecord() };
  return { error: `Exit record ${exitId} not registered. Register it first (registerExit) with employee accountId.` };
}
async function liveRecord(record) {
  const checkedAt = nowIso();
  const requestJira = async path => {
    const res = await api.asUser().requestJira(buildRoute(route, path));
    return { status: res.status, body: await res.json().catch(() => null) };
  };
  const requestConfluence = async path => {
    const res = await api.asApp().requestConfluence(buildRoute(route, path));
    return { status: res.status, body: await res.json().catch(() => null) };
  };
  const requestGraph = accountId => api.asUser().requestTeamworkGraph(GRAPH_QUERY,
    { userId: `ari:cloud:identity::user/${accountId}` });
  const { surfaces, unavailable } = await inspectAccess({
    requestJira, requestConfluence, requestGraph,
    accountId: record.employee?.accountId, checkedAt, scope: record.scope, employee: record.employee, externalEvidence: record.externalEvidence, trustedConnectors: trustedConnectorsFor(record) });
  const chain = await loadChain(record.id);
  const previouslySealed = chain.some(r => r.verdict === 'SEALED');
  return { ...record, surfaces, unavailable, evidenceAt: checkedAt, previouslySealed,
    source: 'atlassian-api' };
}
async function runCheck(record, context) {
  const unavailable = record.unavailable || [];
  const result = evaluateExit(record, nowIso(), unavailable);
  const receipt = await appendReceipt(record.id, result.receipt, result.replayBundle);
  const graph = await fetchExitContext((q, v) => api.asUser().requestTeamworkGraph(q, v),
    record.employee?.accountId)
    .catch(e => ({ status: 'unreachable', teams: [], goals: [], note: e.message }));
  return { verdict: result.verdict, rules: result.rules, failedRules: result.failedRules,
    passed: result.rules.filter(r => r.pass).length, total: result.rules.length,
    receiptHash: receipt.hash, explanation: explain(result), sources: receipt.sources,
    scope: receipt.scope, receiptVerdict: receipt.verdict,
    graphContext: formatGraphContext(graph), graph, record, riskRanked: riskRankedOpen(record) };
}
async function checkByPayload(payload, context) {
  if (payload?.demo || payload?.scenario) return runCheck(demoRecord(payload.scenario), context);
  const { record, error } = await resolveRecord(payload || {});
  if (!error) {
    const auth = authorizeRecord(record, principalOf(context), 'inspect');
    if (!auth.ok) {
      const rec = { id: record.id, source: 'unavailable', employee: null,
        employmentStatus: 'unknown', surfaces: {} };
      const r = await runCheck(rec, context);
      return { ...r, forbidden: true, explanation: `${auth.error}\n${r.explanation}` };
    }
  }
  if (error) {
    const rec = { id: payload?.exitId || 'EXIT-UNKNOWN', source: 'unavailable',
      employee: null, employmentStatus: 'unknown', surfaces: {} };
    const r = await runCheck(rec, context);
    // No verdict override: engine, response, receipt and hash all say UNVERIFIED.
    return { ...r, explanation: `${error}\n${r.explanation}` };
  }
  return runCheck(await liveRecord(record), context);
}

const resolver = new Resolver();
resolver.define('getState', async ({ payload, context }) => {
  const { record, error } = await resolveRecord(payload || { exitId: baseRecord().id });
  if (error) return { error };
  const auth = authorizeRecord(record, principalOf(context), 'inspect');
  return auth.ok ? { record } : { error: auth.error, forbidden: true };
});
resolver.define('registerExit', async ({ payload, context }) => {
  if (!payload?.exitId || !payload?.employee?.accountId)
    return { ok: false, error: 'exitId and employee.accountId required' };
  const existing = await kvs.get(`exit:${payload.exitId}`);
  const reg = authorizeRegistration(existing, principalOf(context), payload.exitId);
  if (!reg.ok) return { ok: false, error: reg.error, forbidden: true };
  const record = { id: payload.exitId, employee: payload.employee,
    ownerAccountId: reg.ownerAccountId,
    authorizedAccountIds: payload.authorizedAccountIds || existing?.authorizedAccountIds || [],
    employmentStatus: payload.employmentStatus || 'ended', lastDay: payload.lastDay,
    attestation: payload.attestation || null, revokedBy: payload.revokedBy || null,
    issueKey: payload.issueKey || null, lineage: payload.lineage || [], scope: payload.scope || null,
    externalEvidence: sanitizeEvidence(payload.externalEvidence),
    trustedConnectors: sanitizeTrustedConnectors(payload.trustedConnectors ?? existing?.trustedConnectors) };
  await kvs.set(`exit:${payload.exitId}`, record);
  const index = (await kvs.get('exit-index')) || [];
  if (!index.includes(payload.exitId)) await kvs.set('exit-index', [...index, payload.exitId]);
  return { ok: true, exitId: payload.exitId, ownerAccountId: reg.ownerAccountId };
});
resolver.define('runCheck', async ({ payload, context }) => checkByPayload(payload || { exitId: baseRecord().id }, context));
resolver.define('runDemoScenario', async ({ payload, context }) =>
  runCheck(demoRecord(payload?.scenario), context));
// Live Resurrection Watch: rechecks registered REAL exit records through the
// connector (not only the demo chain). A record previously SEALED whose
// access is alive again alarms RESURRECTED and appends a fresh receipt.
async function monitorRecord(record, context) {
  const chain = await loadChain(record.id);
  const sealed = [...chain].reverse().find(r => r.verdict === 'SEALED');
  const live = await liveRecord(record);
  const watch = resurrectionWatch(sealed, live, nowIso());
  const checked = await runCheck(live, context);
  return { exitId: record.id, previouslySealed: !!sealed, status: watch.status,
    verdict: checked.verdict, failedRules: checked.failedRules,
    receiptHash: checked.receiptHash, riskRanked: watch.riskRanked,
    note: watch.note || null, sources: checked.sources };
}
resolver.define('resurrectionWatch', async ({ payload, context }) => {
  if (payload?.demo || payload?.scenario) {
    const chain = await loadChain('EXIT-DEMO-JUDGE');
    const sealed = [...chain].reverse().find(r => r.verdict === 'SEALED');
    return { demo: true, ...resurrectionWatch(sealed, demoRecord(payload.scenario || 'resurrected'), nowIso()) };
  }
  const principal = principalOf(context);
  if (payload?.exitId) {
    const { record, error } = await resolveRecord(payload);
    if (error) return { error };
    const auth = authorizeRecord(record, principal, 'monitor');
    if (!auth.ok) return { error: auth.error, forbidden: true };
    return monitorRecord(record, context);
  }
  // Monitor every registered real record the caller is authorized for.
  const index = (await kvs.get('exit-index')) || [];
  const results = [];
  for (const exitId of index) {
    const record = await kvs.get(`exit:${exitId}`);
    if (!record || !authorizeRecord(record, principal, 'monitor').ok) continue;
    results.push(await monitorRecord(record, context));
  }
  return { monitored: results.length, registered: index.length, results,
    resurrected: results.filter(r => r.status === 'RESURRECTED').map(r => r.exitId) };
});
resolver.define('proofStatus', async ({ payload, context }) => {
  const exitId = payload?.exitId || 'EXIT-DEMO-JUDGE';
  if (exitId !== 'EXIT-DEMO-JUDGE') {
    const { record, error } = await resolveRecord({ exitId });
    if (error) return { error };
    const auth = authorizeRecord(record, principalOf(context), 'inspect');
    if (!auth.ok) return { error: auth.error, forbidden: true };
  }
  const chain = await loadChain(exitId);
  const sealed = [...chain].reverse().find(r => r.verdict === 'SEALED');
  const s = proofStatus(sealed, nowIso());
  return { exitId, ...(s.status === 'PROOF_EXPIRED' ? { ...s, verdict: 'UNVERIFIED' } : s) };
});
resolver.define('verifyChain', async ({ payload, context }) => {
  const exitId = payload?.exitId || 'EXIT-DEMO-JUDGE';
  if (exitId !== 'EXIT-DEMO-JUDGE') {
    const { record, error } = await resolveRecord({ exitId });
    if (error) return { error };
    const auth = authorizeRecord(record, principalOf(context), 'inspect');
    if (!auth.ok) return { error: auth.error, forbidden: true };
  }
  return verifyChain(await loadChain(exitId));
});
resolver.define('replayReceipt', async ({ payload, context }) => {
  const bundle = await kvs.get(`replay:${payload?.hash}`);
  const receipt = await kvs.get(`receipt:${payload?.hash}`);
  if (!bundle || !receipt) return { match: false, note: 'Replay bundle not stored for this receipt.' };
  // Same authorization as inspect: a receipt for an owned real record may
  // only be replayed by its owner/authorized principals. Demo receipts
  // (no owner) stay readable.
  if (receipt.exitId && receipt.exitId !== 'EXIT-DEMO-JUDGE') {
    const { record, error } = await resolveRecord({ exitId: receipt.exitId });
    if (error) return { match: false, forbidden: true, note: error };
    const auth = authorizeRecord(record, principalOf(context), 'inspect');
    if (!auth.ok) return { match: false, forbidden: true, note: auth.error };
  }
  return replayDecision(bundle, receipt);
});
export const handler = resolver.getDefinitions();

async function actionCheck(payload, context) {
  const r = await checkByPayload(payload || {}, context);
  return { verdict: r.verdict, failedRules: r.failedRules.join(',') || 'none',
    receiptHash: r.receiptHash, explanation: r.explanation, graphContext: r.graphContext };
}
export const checkLastDayProof = (payload, context) => actionCheck(payload || {}, context);
export const explainOpenAccess = (payload, context) => actionCheck(payload || {}, context);
export async function getExitLineage(payload, context) {
  const r = await checkByPayload(payload || {}, context);
  const chain = await loadChain(r.record.id);
  const v = verifyChain(chain);
  return { verdict: r.verdict, failedRules: r.failedRules.join(',') || 'none',
    receiptHash: r.receiptHash, graphContext: r.graphContext,
    explanation: `Exit ${r.record.id} employee=${r.record.employee?.name || 'unknown'} lastDay=${r.record.lastDay || 'unknown'}\n` +
      `Lineage: ${JSON.stringify(r.record.lineage || [])}\n` +
      `Receipt chain: ${chain.length ? `${v.count} receipt(s), ${v.ok ? 'VERIFIED' : 'BROKEN'}` : 'none yet'}\n${r.explanation}` };
}
export async function requestRevocation(payload, context) {
  const r = await checkByPayload(payload || {}, context);
  const issueKey = payload?.issueKey || r.record.issueKey || null;
  const perSurface = r.riskRanked.map(x => ({ surface: x.surface, risk: x.risk,
    action: 'revocation REQUESTED via Jira comment only; not revoked, not proof of revocation', status: 'requested' }));
  if (r.verdict === 'SEALED') return { verdict: r.verdict, revocationStatus: 'not-needed',
    failedRules: 'none', receiptHash: r.receiptHash, graphContext: r.graphContext,
    explanation: `Already SEALED; no revocation requested. ${REVOCATION_DISCLAIMER}` };
  if (r.verdict === 'UNVERIFIED') return { verdict: r.verdict, revocationStatus: 'blocked-unverified',
    failedRules: r.failedRules.join(',') || 'none', receiptHash: r.receiptHash, graphContext: r.graphContext,
    explanation: `UNVERIFIED fail-closed; fix unreadable sources before requesting revocation. ${REVOCATION_DISCLAIMER}` };
  if (!issueKey) return { verdict: r.verdict, revocationStatus: 'failed',
    failedRules: r.failedRules.join(','), receiptHash: r.receiptHash, graphContext: r.graphContext,
    explanation: 'Revocation FAILED: no issueKey to post the revocation request to.' };
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ body: { type: 'doc', version: 1, content: [{ type: 'paragraph',
        content: [{ type: 'text', text: `LastDayProof ${r.verdict} — access still alive after last day. ${r.explanation} Receipt ${r.receiptHash}` }] }] } }),
    });
    if (res.status >= 400) throw new Error(`Jira comment API HTTP ${res.status}`);
    return { verdict: r.verdict, revocationStatus: 'requested', perSurface: JSON.stringify(perSurface),
      failedRules: r.failedRules.join(','), receiptHash: r.receiptHash, graphContext: r.graphContext,
      explanation: `${REVOCATION_DISCLAIMER} Revocation requested on ${issueKey} for: ${perSurface.map(x => x.surface).join(', ')}. Confirmation of actual revocation requires a re-check.\n${r.explanation}` };
  } catch (e) {
    return { verdict: r.verdict, revocationStatus: 'failed',
      perSurface: JSON.stringify(perSurface.map(x => ({ ...x, status: 'failed' }))),
      failedRules: r.failedRules.join(','), receiptHash: r.receiptHash, graphContext: r.graphContext,
      explanation: `${REVOCATION_DISCLAIMER} Revocation request FAILED explicitly: ${e.message}. Nothing was posted; access remains ${r.verdict}.` };
  }
}
