// LastDayProof — fail-closed proof that every critical-baseline access
// surface in scope died on the last day: SEALED only when each is verified
// revoked; anything unproven is UNVERIFIED, anything alive is OPEN.
// exitId/issueKey determine the record inspected. Live checks inspect real
// access via official Atlassian APIs; demo scenarios are labelled and separate.
import ResolverModule from '@forge/resolver';
import apiModule, { route } from '@forge/api';
const Resolver = ResolverModule?.default ?? ResolverModule;
const api = apiModule?.default ?? apiModule;
import { kvs } from '@forge/kvs';
import { evaluateExit, replayDecision, chainReceipt, verifyChain, receiptHashValid, riskRankedOpen, resurrectionWatch, proofStatus } from './core/engine.js';
import { baseRecord, demoRecord } from './core/seed.js';
import { inspectAccess } from './access-connector.js';
import { fetchExitContext, formatGraphContext, GRAPH_QUERY } from './teamwork-graph.js';
import { buildRoute } from './forge-route.js';
import { appendReceiptSerialized } from './receipt-store.js';
import { principalOf, authorizeRecord, authorizeRegistration } from './core/auth.js';
import { stripSecrets, SESSION_TYPES, sessionSurface, credentialSurface,
  delegatedSurface, inventorySurface } from './core/detectors.js';
import { generateConnectorKeyPair, buildSignedEvidence, completenessFor } from './core/signed-evidence.js';
import { runTestGroupProof, buildTestGroupReceipt, TEST_GROUP_CHAIN_ID } from './test-group-proof.js';
import { buildAccessSnapshot, detectResurrection, establishBaseline } from './core/resurrection.js';
import { validateSealedBundle, validateSeparation, normalizeExitId } from './core/sealed-bundle.js';
import { verifyManagerAttestation } from './core/manager-attestation.js';
import { bundleSubjectAccountId, selectBoundUser, selectDirectoryBoundUser,
  fetchAllDirectoryUsers, mergeCanonicalUser, activeState } from './core/account-binding.js';
import { bindAdmin, bundleTrustDigest, bundleCanonicalDigest } from './core/admin-binding.js';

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
// Access Resurrection Detector snapshots: signed, metadata-only. Stored
// verbatim (signature must survive) except secret-bearing fields are
// stripped — which then breaks the digest, so a secret-bearing snapshot
// fails closed at verify time instead of being silently cleaned.
export function sanitizeSnapshot(snap) {
  if (!snap || typeof snap !== 'object' || !snap.signature?.value ||
      !snap.connectorId || !snap.surfaces) return null;
  const surfaces = {};
  for (const [surface, s] of Object.entries(snap.surfaces).slice(0, 14))
    surfaces[surface] = { status: s?.status || 'verified',
      items: Array.isArray(s?.items) ? stripSecrets(s.items).slice(0, 200) : [],
      ...(Array.isArray(s?.requiredTypes)
        ? { requiredTypes: s.requiredTypes.slice(0, 20) } : {}) };
  return { kind: snap.kind, snapshotId: String(snap.snapshotId || '').slice(0, 100),
    subjectAccountId: snap.subjectAccountId, takenAt: snap.takenAt,
    source: snap.source, environment: snap.environment || null,
    connectorId: String(snap.connectorId).slice(0, 100), surfaces,
    completeness: snap.completeness || null, digest: snap.digest,
    signature: { alg: snap.signature.alg, keyId: snap.signature.keyId || null,
      value: String(snap.signature.value || '').slice(0, 512) } };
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
    accountId: record.employee?.accountId, checkedAt, scope: record.scope, employee: record.employee, externalEvidence: record.externalEvidence, trustedConnectors: trustedConnectorsFor(record),
    // Distinct named role identities are not shadow candidates (exact
    // match only, exclusions listed in shadow evidence).
    knownIdentities: [
      { accountId: record.revokedBy, email: record.revokedByEmail,
        displayName: record.revokedByName, role: 'revoker' },
      { accountId: String(record.attestation?.by || '').includes(':') ? null : record.attestation?.by,
        email: record.attestation?.email,
        displayName: record.attestation?.name, role: 'attestor' },
      { accountId: record.adminBinding?.adminAccountId,
        email: record.adminBinding?.adminEmail,
        displayName: record.adminBinding?.adminName, role: 'submitting-admin' },
      { accountId: record.submittedBy, role: 'submitter' },
      { accountId: record.ownerAccountId, role: 'record-owner' },
    ] });
  const chain = await loadChain(record.id);
  const previouslySealed = chain.some(r => r.verdict === 'SEALED');
  return { ...record, surfaces, unavailable, evidenceAt: checkedAt, previouslySealed,
    source: 'atlassian-api' };
}
async function runCheck(record, context, deps = {}) {
  const unavailable = record.unavailable || [];
  const result = evaluateExit(record, nowIso(), unavailable);
  const receipt = await (deps.appendReceipt || appendReceipt)(record.id, result.receipt, result.replayBundle);
  const graph = await fetchExitContext((q, v) => api.asUser().requestTeamworkGraph(q, v),
    record.employee?.accountId)
    .catch(e => ({ status: 'unreachable', teams: [], goals: [], note: e.message }));
  return { verdict: result.verdict, rules: result.rules, failedRules: result.failedRules,
    passed: result.rules.filter(r => r.pass).length, total: result.rules.length,
    receiptHash: receipt.hash, explanation: explain(result), sources: receipt.sources,
    scope: receipt.scope, receiptVerdict: receipt.verdict,
    graphContext: formatGraphContext(graph), graph, record, riskRanked: riskRankedOpen(record) };
}
// P0: a refused check (unauthorized or unregistered record) must NEVER
// write to that exitId's receipt chain. Evaluating in memory only: no
// appendReceipt, no head move, no replay bundle — an unauthorized caller
// cannot inject receipts into, or pre-poison, another record's chain.
export function refusedCheck(exitId, message, forbidden = false) {
  const record = { id: exitId || 'EXIT-UNKNOWN', source: 'unavailable',
    employee: null, employmentStatus: 'unknown', surfaces: {} };
  const result = evaluateExit(record, nowIso(), []);
  return { verdict: 'UNVERIFIED', rules: result.rules, failedRules: result.failedRules,
    passed: result.rules.filter(r => r.pass).length, total: result.rules.length,
    receiptHash: null, receiptWritten: false, forbidden,
    explanation: `${message}\nNo receipt was written: refused checks never touch the receipt chain.\n${explain(result)}`,
    sources: [], scope: null, receiptVerdict: null,
    graphContext: 'Teamwork Graph: not queried for a refused check.', graph: null,
    record, riskRanked: [] };
}
export async function checkByPayload(payload, context, deps = {}) {
  if (payload?.demo || payload?.scenario) return runCheck(demoRecord(payload.scenario), context, deps);
  const { record, error } = await (deps.resolveRecord || resolveRecord)(payload || {});
  if (error) return refusedCheck(payload?.exitId, error);
  const auth = authorizeRecord(record, principalOf(context), 'inspect');
  if (!auth.ok) return refusedCheck(record.id, auth.error, true);
  return runCheck(await (deps.liveRecord || liveRecord)(record), context, deps);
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
  const sep = validateSeparation({ attestorId: payload.attestation?.by,
    revokerId: payload.revokedBy, leaverId: payload.employee.accountId });
  if ((payload.attestation?.by || payload.revokedBy) && !sep.ok)
    return { ok: false, error: sep.error };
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
    resurrectionBaseline: sanitizeSnapshot(payload.resurrectionBaseline ??
      existing?.resurrectionBaseline),
    trustedConnectors: sanitizeTrustedConnectors(payload.trustedConnectors ?? existing?.trustedConnectors) };
  await kvs.set(`exit:${payload.exitId}`, record);
  const index = (await kvs.get('exit-index')) || [];
  if (!index.includes(payload.exitId)) await kvs.set('exit-index', [...index, payload.exitId]);
  return { ok: true, exitId: payload.exitId, ownerAccountId: reg.ownerAccountId };
});
resolver.define('runCheck', async ({ payload, context }) => checkByPayload(payload || { exitId: baseRecord().id }, context));

// Labelled demo connector: ephemeral Ed25519 keypair generated server-side,
// public key registered on EXIT-SIGNED-DEMO, demo inventories signed and
// verified through the exact production gate. Source is labelled demo in UI
// and receipt; this is NOT real IdP evidence. Private key never stored.
export const DEMO_CONNECTOR_SOURCE = 'demo-reference-connector (labelled demo, not a real IdP)';
resolver.define('runSignedConnectorDemo', async ({ context }) => {
  const principal = principalOf(context);
  if (!principal) return { error: 'Signed-in principal required for the signed-connector demo.' };
  const now = nowIso();
  const { publicKey, privateKey } = generateConnectorKeyPair();
  const employee = await currentEmployee(context);
  const subject = principal;
  const sign = (surface, items) => buildSignedEvidence({ connectorId: 'demo-reference-connector',
    source: DEMO_CONNECTOR_SOURCE, surface, checkedAt: now, subjectAccountId: subject,
    items, privateKey, completeness: completenessFor(items,
      'labelled demo inventory (not a real IdP export)', surface, now, 'demo-reference-connector') });
  const record = { id: 'EXIT-SIGNED-DEMO', ownerAccountId: principal, authorizedAccountIds: [],
    employee,
    employmentStatus: 'ended', lastDay: new Date(Date.now() - 864e5).toISOString(),
    attestation: { by: 'user:hr-ops' }, revokedBy: 'user:it-admin', issueKey: null, lineage: [],
    scope: { included: LIVE_SCOPE, excluded: [] },
    trustedConnectors: [{ connectorId: 'demo-reference-connector', source: DEMO_CONNECTOR_SOURCE,
      surfaces: ['sessionsDevices','credentialExposure','delegatedAccess','apiTokens','automation'],
      alg: 'ed25519', keyId: null, publicKey }],
    externalEvidence: sanitizeEvidence({
      sessionsDevices: sign('sessionsDevices', SESSION_TYPES.map(type =>
        ({ type, id: `demo-${type}`, status: 'REVOKED', revokedAt: now }))),
      credentialExposure: sign('credentialExposure', [{ id: 'demo-cred-1', name: 'demo-service-key',
        type: 'api_key', owner: subject, status: 'rotated', permission: 'read',
        location: 'demo-secret-manager', attribution: 'reliable', rotationProof: `rotatedAt=${now}` }]),
      delegatedAccess: sign('delegatedAccess', [{ type: 'shared_mailbox', grantor: subject,
        grantee: 'user:teammate', asset: 'demo-shared-mailbox', permission: 'send-as',
        expiresAt: null, status: 'revoked', accessPath: 'indirect',
        revocationProof: `removedAt=${now}` }]),
      apiTokens: sign('apiTokens', []),
      automation: sign('automation', []),
    }) };
  await kvs.set('exit:EXIT-SIGNED-DEMO', record);
  const index = (await kvs.get('exit-index')) || [];
  if (!index.includes('EXIT-SIGNED-DEMO')) await kvs.set('exit-index', [...index, 'EXIT-SIGNED-DEMO']);
  const r = await runCheck(await liveRecord(record), context);
  return { ...r, demoConnector: DEMO_CONNECTOR_SOURCE };
});

// Identity for live/demo checks is resolved server-side from the trusted
// Forge principal + Jira /myself. No personal identity is hardcoded in
// source: the check inspects whoever is signed in.
async function currentEmployee(context) {
  const principal = principalOf(context);
  if (!principal) return null;
  let me = null;
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/myself`);
    if (res.status < 400) me = await res.json().catch(() => null);
  } catch { me = null; }
  return { name: me?.displayName || 'Current user', accountId: principal,
    email: me?.emailAddress || '' };
}
const LIVE_SCOPE = ['jira','confluence','groups','apiTokens','assignedIssues','watchers','sharedPages','teams','goals','automation','shadowIdentities','sessionsDevices','credentialExposure','delegatedAccess'];
resolver.define('runLiveCheck', async ({ context }) => {
  const employee = await currentEmployee(context);
  if (!employee) return { error: 'Signed-in principal required for the live connector check.' };
  const existing = await kvs.get('exit:EXIT-LIVE-CHECK');
  const reg = authorizeRegistration(existing, employee.accountId, 'EXIT-LIVE-CHECK');
  if (!reg.ok) return { error: reg.error, forbidden: true };
  const record = { id: 'EXIT-LIVE-CHECK', employee, ownerAccountId: reg.ownerAccountId,
    authorizedAccountIds: existing?.authorizedAccountIds || [],
    employmentStatus: 'ended', lastDay: new Date(Date.now() - 864e5).toISOString(),
    attestation: { by: 'user:hr-ops' }, revokedBy: 'user:it-admin', issueKey: null,
    lineage: [], scope: { included: LIVE_SCOPE, excluded: [] },
    externalEvidence: sanitizeEvidence(existing?.externalEvidence),
    trustedConnectors: sanitizeTrustedConnectors(existing?.trustedConnectors) };
  await kvs.set('exit:EXIT-LIVE-CHECK', record);
  const index = (await kvs.get('exit-index')) || [];
  if (!index.includes('EXIT-LIVE-CHECK')) await kvs.set('exit-index', [...index, 'EXIT-LIVE-CHECK']);
  return runCheck(await liveRecord(record), context);
});

// SEALED path: resolve the leaver by email via Jira user search (real
// accountId, never caller-supplied), require inactive, validate the
// signed 5-surface bundle is bound to that accountId, register the exit
// record, then re-check live. Any mismatch fails closed, nothing stored.
resolver.define('submitSealedBundle', async ({ payload, context }) => {
  const principal = principalOf(context);
  if (!principal) return { ok: false, error: 'Signed-in principal required.' };
  const email = String(payload?.email || '').trim().toLowerCase();
  if (!email.includes('@')) return { ok: false, error: 'leaver email required' };
  const attestorEmail = String(payload?.attestorEmail || '').trim().toLowerCase();
  const revokedByEmail = String(payload?.revokedByEmail || '').trim().toLowerCase();
  const exitId = normalizeExitId(payload?.exitId || 'EXIT-SEALED-TEST');
  if (!exitId) return { ok: false, error: 'exitId must look like EXIT-SEALED-TEST' };
  let bundle = payload?.bundle;
  if (typeof bundle === 'string') { try { bundle = JSON.parse(bundle); }
    catch { return { ok: false, error: 'bundle is not valid JSON' }; } }
  // Attestor without an Atlassian account/password/card: a signed
  // manager attestation inside the bundle (Ed25519, operator-registered
  // public key) replaces the attestor-email lookup. Either path must
  // name an attestor distinct from revoker and leaver.
  // Paste-transport checksum (optional but exact when supplied): the
  // canonical SHA-256 of the parsed bundle. A mangled paste is refused
  // here with both digests named, before any lookup or storage —
  // never stored to surface later as an opaque UNVERIFIED.
  const bundleDigest = bundle ? bundleCanonicalDigest(bundle) : null;
  const expectedDigest = String(payload?.bundleSha256 || '').trim().toLowerCase();
  if (expectedDigest && (!/^[0-9a-f]{64}$/.test(expectedDigest) ||
      expectedDigest !== bundleDigest))
    return { ok: false, bundleDigest,
      error: `bundle checksum mismatch (nothing stored): expected canonical SHA-256 ${expectedDigest}, pasted bundle canonical SHA-256 is ${bundleDigest}; re-paste the exact bundle JSON` };
  const bundleTrust = bundle ? bundleTrustDigest(bundle,
    sanitizeTrustedConnectors(bundle.trustedConnectors ||
      (bundle.trustedConnector ? [bundle.trustedConnector] : []))) : null;
  const signedAttestation = bundle?.managerAttestation || null;
  if (!signedAttestation && !attestorEmail.includes('@')) return { ok: false,
    error: 'attestor required: attestor (manager) email, or a signed managerAttestation in the bundle (no Atlassian account needed)' };
  // Atlassian privacy routinely hides emailAddress in user-search
  // results, and GET /rest/api/3/user/search only finds ACTIVE users:
  // a suspended leaver is never returned by it (proven live 21 Dec
  // 2026, three submits). So when the active search cannot bind the
  // bundle subject, fall back to the all-users directory
  // (GET /rest/api/3/users/search, active + inactive + deleted,
  // exhaustively paginated). That directory does not expose
  // emailAddress, so an email-hidden directory row binds only when a
  // verified signed manager attestation binds the searched email to
  // the bundle subject accountId. A caller-supplied accountId alone
  // is never trusted.
  const resolveUser = async (addr, expectedAccountId = null,
    { signedEmailBinding = false } = {}) => {
    const res = await api.asUser().requestJira(route`/rest/api/3/user/search?query=${addr}`);
    if (res.status >= 400) return { error: `user search HTTP ${res.status}` };
    const users = await res.json().catch(() => []);
    let bound = selectBoundUser(users, addr, expectedAccountId);
    if (bound.error && expectedAccountId) {
      const directory = await fetchAllDirectoryUsers(
        async (startAt, maxResults) => {
          const r = await api.asUser().requestJira(
            route`/rest/api/3/users/search?startAt=${startAt}&maxResults=${maxResults}`);
          return { status: r.status,
            users: r.status < 400 ? await r.json().catch(() => null) : null };
        });
      if (directory.error)
        return { error: `${bound.error}; all-users directory ` +
          `fallback failed: ${directory.error}` };
      bound = selectDirectoryBoundUser(directory.users, addr,
        expectedAccountId, { signedEmailBinding });
    }
    if (bound.error) return bound;
    // Confirm identity/active/displayName from the canonical user
    // record; the search row may omit fields for suspended accounts.
    // A canonical record for a different accountId, or exposing a
    // different email than searched, refuses the bind. If the
    // canonical fetch fails, the search row stands and the active
    // checks below fail closed on an unproven `active`.
    let canonicalBody = null;
    try {
      const detail = await api.asUser().requestJira(
        route`/rest/api/3/user?accountId=${bound.user.accountId}`);
      if (detail.status < 400)
        canonicalBody = await detail.json().catch(() => null);
    } catch { /* search row stands; active check below fails closed */ }
    const merged = mergeCanonicalUser(bound.user, canonicalBody, addr);
    if (merged.error) return merged;
    return { user: merged.user, boundBy: bound.boundBy,
      canonical: merged.canonical };
  };
  // Binding admin attestation: the submitting admin is verified via
  // Jira /myself (same accountId as the Forge principal, active, named
  // email) before anything is registered; the binding digest is stored
  // on the record. Unbound attestation registration is refused.
  let me = null;
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/myself`);
    if (res.status < 400) me = await res.json().catch(() => null);
  } catch { me = null; }
  const adminProbe = bindAdmin({ principal, me, exitId,
    leaverAccountId: null, attestation: signedAttestation || attestorEmail,
    bundleDigest: bundleTrust });
  if (!adminProbe.ok) return { ok: false, error: adminProbe.error };
  const admin = adminProbe.binding;
  // Pre-verify the signed attestation against the bundle subject so
  // its email<->accountId binding can unlock the inactive-directory
  // bind; the full verification (incl. revoker separation) still runs
  // below before anything is stored.
  const bundleSubject = bundleSubjectAccountId(bundle);
  const signedEmailBinding = !!(signedAttestation && bundleSubject &&
    verifyManagerAttestation(signedAttestation, { exitId,
      leaverAccountId: bundleSubject, leaverEmail: email,
      revokerId: null, adminAccountId: principal,
      adminEmail: admin.adminEmail }).ok);
  const leaver = await resolveUser(email, bundleSubject,
    { signedEmailBinding });
  if (leaver.error) return { ok: false, error: leaver.error };
  const user = leaver.user;
  if (activeState(user) === 'active') return { ok: false,
    error: `leaver ${email} (${user.accountId}) still active; suspend first` };
  if (activeState(user) !== 'inactive') return { ok: false,
    error: `leaver ${email} (${user.accountId}) inactive status ` +
      'unverified: neither search nor the canonical user record ' +
      'confirmed active=false; refusing to seal' };
  let attestor = null;
  if (!signedAttestation) {
    attestor = await resolveUser(attestorEmail);
    if (attestor.error) return { ok: false, accountId: user.accountId, error: `attestor: ${attestor.error}` };
    if (activeState(attestor.user) !== 'active') return { ok: false, accountId: user.accountId,
      error: `attestor ${attestorEmail} is ${activeState(attestor.user)}; manager attestation needs a verified active attestor` };
  }
  // Revoker defaults to the signed-in principal (who performed the
  // revocation); an explicit revoker email resolves server-side too.
  let revoker = { accountId: principal, emailAddress: admin.adminEmail, displayName: admin.adminName };
  if (revokedByEmail) {
    const r = await resolveUser(revokedByEmail);
    if (r.error) return { ok: false, accountId: user.accountId, error: `revoker: ${r.error}` };
    if (activeState(r.user) !== 'active') return { ok: false, accountId: user.accountId,
      error: `revoker ${revokedByEmail} is ${activeState(r.user)}; revoker must be a verified active account` };
    revoker = r.user;
  }
  let attestation;
  if (signedAttestation) {
    const va = verifyManagerAttestation(signedAttestation, { exitId,
      leaverAccountId: user.accountId, leaverEmail: email,
      revokerId: revoker.accountId,
      revokerEmail: revoker.emailAddress || revokedByEmail || null,
      adminAccountId: principal, adminEmail: admin.adminEmail });
    if (!va.ok) return { ok: false, accountId: user.accountId, error: va.error };
    attestation = { by: va.attestorId, email: va.attestorEmail,
      name: va.attestorName, at: va.attestedAt, method: 'signed-manager-attestation',
      label: va.label, recordedBy: principal };
  } else {
    attestation = { by: attestor.user.accountId, email: attestorEmail,
      name: attestor.user.displayName || attestorEmail, at: nowIso(),
      method: 'atlassian-account', recordedBy: principal };
  }
  const bound = bindAdmin({ principal, me, exitId,
    leaverAccountId: user.accountId,
    attestation: signedAttestation || attestation,
    bundleDigest: bundleTrust });
  if (!bound.ok) return { ok: false, accountId: user.accountId, error: bound.error };
  const sep = validateSeparation({ attestorId: attestation.by,
    revokerId: revoker.accountId, leaverId: user.accountId });
  if (!sep.ok) return { ok: false, accountId: user.accountId, error: sep.error };
  const v = validateSealedBundle(bundle, user.accountId);
  if (!v.ok) return { ok: false, accountId: user.accountId, error: v.error };
  // Verify every external surface through the same detector gates the
  // re-check will use, BEFORE storing anything. A bundle whose
  // sessionsDevices (or any surface) evidence is mangled in paste,
  // stale, digest/signature-invalid, or completeness-unproven is
  // refused here with the exact surface + reason — never stored to
  // surface later as an opaque 19/21.
  const gateOpts = { trustedConnectors: sanitizeTrustedConnectors(
      bundle.trustedConnectors ||
      (bundle.trustedConnector ? [bundle.trustedConnector] : [])),
    subjectAccountId: user.accountId };
  const gateNow = nowIso();
  const gated = {
    sessionsDevices: sessionSurface(bundle.externalEvidence.sessionsDevices, gateNow, gateOpts),
    apiTokens: inventorySurface(bundle.externalEvidence.apiTokens, gateNow, 'apiTokens', 'API tokens', gateOpts),
    automation: inventorySurface(bundle.externalEvidence.automation, gateNow, 'automation', 'automation rules owned', gateOpts),
    credentialExposure: credentialSurface(bundle.externalEvidence.credentialExposure, gateNow, gateOpts),
    delegatedAccess: delegatedSurface(bundle.externalEvidence.delegatedAccess, gateNow, gateOpts),
  };
  const gateFailed = Object.entries(gated)
    .filter(([, s]) => s.status !== 'verified');
  if (gateFailed.length) return { ok: false, accountId: user.accountId,
    error: 'bundle evidence refused at submit (nothing stored): ' +
      gateFailed.map(([k, s]) => `${k}=${s.status}: ${s.detail}`).join(' | ') };
  const existing = await kvs.get(`exit:${exitId}`);
  const reg = authorizeRegistration(existing, principal, exitId);
  if (!reg.ok) return { ok: false, error: reg.error, forbidden: true };
  const record = { id: exitId,
    employee: { name: user.displayName || email, accountId: user.accountId,
      email },
    ownerAccountId: reg.ownerAccountId, authorizedAccountIds: [],
    employmentStatus: 'ended',
    lastDay: new Date(Date.now() - 864e5).toISOString(),
    attestation,
    revokedBy: revoker.accountId,
    revokedByEmail: revoker.emailAddress || revokedByEmail || null,
    revokedByName: revoker.displayName || null,
    submittedBy: principal, adminBinding: bound.binding,
    issueKey: payload?.issueKey || null, lineage: [],
    scope: { included: LIVE_SCOPE, excluded: [] },
    externalEvidence: sanitizeEvidence(bundle.externalEvidence),
    trustedConnectors: sanitizeTrustedConnectors(
      bundle.trustedConnectors ||
      (bundle.trustedConnector ? [bundle.trustedConnector] : [])) };
  await kvs.set(`exit:${exitId}`, record);
  const index = (await kvs.get('exit-index')) || [];
  if (!index.includes(exitId)) await kvs.set('exit-index', [...index, exitId]);
  const checked = await runCheck(await liveRecord(record), context);
  return { ok: true, exitId, accountId: user.accountId,
    attestorAccountId: attestation.by,
    revokerAccountId: revoker.accountId, adminBinding: bound.binding,
    bundleDigest, bundleTrustDigest: bundleTrust,
    ...checked };
});
resolver.define('runDemoScenario', async ({ payload, context }) =>
  runCheck(demoRecord(payload?.scenario), context));
// Live revoked-access proof (not demo): throwaway test group on this tenant,
// principal added (OPEN), removed (verified), group deleted. Payload input
// is ignored by design; only the calling principal is ever touched.
resolver.define('runTestGroupProof', async ({ context }) => {
  const principal = principalOf(context);
  const requestJira = async (path, options) => {
    const res = await api.asUser().requestJira(buildRoute(route, path), options);
    return { status: res.status, body: await res.json().catch(() => null) };
  };
  const proof = await runTestGroupProof({ requestJira, principal });
  if (!principal) return { ...proof, receiptWritten: false, receiptHash: null };
  // Issue a hash-chained receipt for the run (verified or not) on the
  // dedicated test-group chain. A receipt-write failure is reported, never
  // hidden, and never upgrades the verdict.
  try {
    const receipt = await appendReceiptSerialized(kvs, TEST_GROUP_CHAIN_ID,
      prevHash => ({ receipt: chainReceipt(
        buildTestGroupReceipt(proof, principal, nowIso()), prevHash), bundle: null }));
    return { ...proof, receiptWritten: true, receiptHash: receipt.hash,
      receiptPrevHash: receipt.prevHash, receiptChainId: TEST_GROUP_CHAIN_ID,
      receiptVerdict: receipt.verdict };
  } catch (e) {
    return { ...proof, receiptWritten: false, receiptHash: null,
      receiptChainId: TEST_GROUP_CHAIN_ID, receiptError: e.message };
  }
});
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
// Access Resurrection Detector (temporal): compares the record's signed
// t0 baseline snapshot (stored at registerExit, taken when revocation was
// verified) item-by-item with a fresh signed re-check snapshot supplied by
// the connector. RESURRECTED = live item reactivated/newly appeared after
// t0; live-at-t0 = OPEN (never revoked, not resurrection); unsigned or
// incomplete snapshots fail closed UNVERIFIED. Receipt appended to the
// record chain. No new scope: snapshots arrive via the existing
// trusted-connector registry.
resolver.define('runResurrectionDetector', async ({ payload, context }) => {
  const { record, error } = await resolveRecord(payload || {});
  if (error) return { verdict: 'UNVERIFIED', receiptWritten: false, error };
  const auth = authorizeRecord(record, principalOf(context), 'monitor');
  if (!auth.ok) return { verdict: 'UNVERIFIED', receiptWritten: false,
    forbidden: true, error: auth.error };
  if (!record.resurrectionBaseline || !payload?.currentSnapshot)
    return { verdict: 'UNVERIFIED', receiptWritten: false, exitId: record.id,
      detail: 'resurrection detector needs a stored signed t0 baseline ' +
        'snapshot (registerExit resurrectionBaseline) and a signed ' +
        're-check snapshot (currentSnapshot); without both it fails closed' };
  const chain = await loadChain(record.id);
  const result = detectResurrection(record.resurrectionBaseline,
    sanitizeSnapshot(payload.currentSnapshot),
    { trustedConnectors: trustedConnectorsFor(record),
      subjectAccountId: record.employee?.accountId,
      prevHash: chain.at(-1)?.hash || null, exitId: record.id });
  const receipt = await appendReceiptSerialized(kvs, record.id,
    prevHash => ({ receipt: prevHash === (chain.at(-1)?.hash || null)
      ? result.receipt
      : detectResurrection(record.resurrectionBaseline,
          sanitizeSnapshot(payload.currentSnapshot),
          { trustedConnectors: trustedConnectorsFor(record),
            subjectAccountId: record.employee?.accountId,
            prevHash, exitId: record.id }).receipt, bundle: null }));
  return { exitId: record.id, verdict: result.verdict,
    transition: result.transition || null, detail: result.detail,
    findings: result.findings, baseline: result.baseline,
    current: result.current, receiptWritten: true,
    receiptHash: receipt.hash, receiptPrevHash: receipt.prevHash };
});
// Labelled demo of the temporal detector: ephemeral connector key signs a
// t0 baseline (all dead), a clean control re-check, then a re-check where
// a new PAT, a re-added group, and a new shadow identity appeared.
// Demo-scenario snapshots only — not live proof, no person SEALED.
export const RESURRECTION_DEMO_SOURCE =
  'demo-scenario resurrection snapshots (labelled demo, not a real IdP)';
resolver.define('runResurrectionDetectorDemo', async ({ context }) => {
  const principal = principalOf(context);
  if (!principal) return { error: 'Signed-in principal required for the resurrection detector demo.' };
  const { publicKey, privateKey } = generateConnectorKeyPair();
  const trustedConnectors = [{ connectorId: 'demo-resurrection-connector',
    source: RESURRECTION_DEMO_SOURCE, alg: 'ed25519', publicKey }];
  const t0 = new Date(Date.now() - 3600e3).toISOString();
  const t1 = new Date(Date.now() - 1800e3).toISOString();
  const t2 = nowIso();
  const deadSessions = SESSION_TYPES.map(type => ({ id: `demo-${type}`,
    type, status: 'REVOKED', revokedAt: t0 }));
  const snap = (snapshotId, takenAt, surfaces) => buildAccessSnapshot({
    snapshotId, subjectAccountId: principal, takenAt,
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
  const opts = { trustedConnectors, subjectAccountId: principal,
    exitId: 'EXIT-DEMO-JUDGE' };
  const control = detectResurrection(baseline,
    snap('demo-recheck-control', t1, baselineSurfaces), opts);
  const resurrected = detectResurrection(baseline, snap('demo-recheck-t2', t2, {
    sessionsDevices: { requiredTypes: SESSION_TYPES, items: [...deadSessions,
      { id: 'demo-pat-new', type: 'personal_access_token', status: 'ACTIVE',
        createdAt: t2 }] },
    groups: { items: [{ id: 'finance-approvers', type: 'group_membership',
      name: 'finance-approvers', status: 'ACTIVE' }] },
    shadowIdentities: { items: [{ id: 'demo-shadow-1',
      type: 'shadow_identity', name: 'Demo Leaver (alt)', active: true,
      status: 'ACTIVE', confidence: 'high', createdAt: t2 }] },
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
  if (exitId === TEST_GROUP_CHAIN_ID) {
    if (!principalOf(context)) return { ok: false, count: 0, forbidden: true,
      error: 'Signed-in principal required to verify the test-group receipt chain.' };
    return { exitId, ...verifyChain(await loadChain(exitId)) };
  }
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
  if (!receipt) return { match: false, note: 'Receipt not stored for this hash.' };
  // Same authorization as inspect: a receipt for an owned real record may
  // only be replayed by its owner/authorized principals. Demo receipts
  // (no owner) stay readable.
  if (receipt.exitId === TEST_GROUP_CHAIN_ID) {
    if (!principalOf(context)) return { match: false, forbidden: true,
      note: 'Signed-in principal required to replay a test-group receipt.' };
    return { match: receiptHashValid(receipt), verdict: receipt.verdict,
      note: 'Test-group receipt: hash integrity re-verified; steps/reads are ' +
        'in the receipt. Surface-level groups proof, not a person SEALED.' };
  }
  if (receipt.exitId && receipt.exitId !== 'EXIT-DEMO-JUDGE') {
    const { record, error } = await resolveRecord({ exitId: receipt.exitId });
    if (error) return { match: false, forbidden: true, note: error };
    const auth = authorizeRecord(record, principalOf(context), 'inspect');
    if (!auth.ok) return { match: false, forbidden: true, note: auth.error };
  }
  if (!bundle) return { match: false, note: 'Replay bundle not stored for this receipt.' };
  return replayDecision(bundle, receipt);
});
export const handler = resolver.getDefinitions();

async function actionCheck(payload, context) {
  const r = await checkByPayload(payload || {}, context);
  let explanation = r.explanation, resurrectionDetector = null;
  // Temporal detector in Rovo output when the caller supplies a signed
  // re-check snapshot and the record carries a signed t0 baseline. It
  // never overrides the 21-rule verdict; it is reported alongside it.
  if (payload?.currentSnapshot && r.record?.resurrectionBaseline &&
      r.receiptHash) {
    const d = detectResurrection(r.record.resurrectionBaseline,
      sanitizeSnapshot(payload.currentSnapshot),
      { trustedConnectors: trustedConnectorsFor(r.record),
        subjectAccountId: r.record.employee?.accountId,
        exitId: r.record.id });
    resurrectionDetector = d.verdict;
    explanation += `\nAccess Resurrection Detector: ${d.verdict}` +
      `${d.transition ? ` (${d.transition})` : ''} — ${d.detail}`;
  }
  return { verdict: r.verdict, failedRules: r.failedRules.join(',') || 'none',
    receiptHash: r.receiptHash, explanation, graphContext: r.graphContext,
    ...(resurrectionDetector ? { resurrectionDetector } : {}) };
}
export const checkLastDayProof = (payload, context) => actionCheck(payload || {}, context);
export const explainOpenAccess = (payload, context) => actionCheck(payload || {}, context);
export async function getExitLineage(payload, context) {
  const r = await checkByPayload(payload || {}, context);
  if (r.forbidden || !r.receiptHash) return { verdict: r.verdict,
    failedRules: r.failedRules.join(',') || 'none', receiptHash: null,
    graphContext: r.graphContext, explanation: r.explanation };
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
  if (r.forbidden || !r.receiptHash) return { verdict: r.verdict,
    revocationStatus: 'blocked-unverified', failedRules: r.failedRules.join(',') || 'none',
    receiptHash: null, graphContext: r.graphContext,
    explanation: `${r.explanation}\n${REVOCATION_DISCLAIMER}` };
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
