// Access Resurrection Detector — temporal, item-level, fail-closed.
//
// The pre-existing resurrectionWatch (engine.js) only compares verdicts:
// SEALED then OPEN. It cannot say WHAT came back, WHEN it was first seen,
// or whether the access was ever actually revoked in the first place.
// This detector is the temporal machine behind that alarm:
//
//   t0  baseline snapshot, taken when revocation was VERIFIED (signed,
//       complete inventory, zero live items on every in-scope surface)
//   t1..n re-check snapshots (periodic or on demand), same subject,
//       signed by a registered connector, completeness attested
//
// Classification, exactly one of:
//   VERIFIED-REVOKED  baseline verified and re-check still shows no live
//                     item (control case; nothing came back)
//   RESURRECTED       baseline verified, and a live item appeared that was
//                     dead at t0 (reactivated) or absent at t0 (newly
//                     created/appeared: session, token, group membership,
//                     delegated grant, shadow identity, ...). Findings
//                     name surface, item, kind, first-seen snapshot/time.
//   OPEN              access was live at t0 already — never verified
//                     revoked — so live access at re-check is NOT a
//                     resurrection, however new some items look. Calling
//                     it RESURRECTED would fabricate a revocation that
//                     never happened.
//   UNVERIFIED        fail-closed: either snapshot unsigned, unregistered
//                     connector, digest/signature mismatch, wrong subject,
//                     secret-bearing, incomplete inventory (completeness
//                     attestation missing/mismatched, a baseline surface
//                     or required item type missing at re-check, a surface
//                     unavailable, an item of unknown status), or time
//                     order broken (re-check not after baseline).
//
// Snapshots are metadata only; secret values are stripped at build time
// and rejected at verify time. Every classification issues a hash-chained
// receipt (transition VERIFIED-REVOKED -> RESURRECTED included); the chain
// proves receipt integrity/order, not source truth. A snapshot scoped to
// one surface (e.g. sessionsDevices from an IdP connector) proves that
// surface only — never a person SEALED.
import { createHash, createPublicKey, createHmac, timingSafeEqual,
  sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { canonical, chainReceipt, sha256, POLICY_VERSION } from './engine.js';
import { stripSecrets } from './detectors.js';

export const SNAPSHOT_KIND = 'lastdayproof.access-snapshot/v1';
export const RESURRECTION_VERDICTS =
  ['VERIFIED-REVOKED', 'RESURRECTED', 'OPEN', 'UNVERIFIED'];
const SECRET_KEY = /(secret|password|passwd|privatekey|apikey|accesstoken|refreshtoken|authtoken|sessiontoken|credentialvalue|value)$|^token$|^key$/i;
const hasSecretKey = v => Array.isArray(v) ? v.some(hasSecretKey)
  : (!v || typeof v !== 'object') ? false
  : Object.entries(v).some(([k, x]) =>
      SECRET_KEY.test(k.replace(/[^a-z]/gi, '')) || hasSecretKey(x));

// --- Item model -----------------------------------------------------------
// One normalized metadata item per access artifact, whatever the surface:
// session/token/device (sessionsDevices, apiTokens), group membership
// (groups), delegated grant (delegatedAccess), shadow identity
// (shadowIdentities), credential (credentialExposure), automation, ...
const LIVE = new Set(['active', 'live', 'allowed', 'member', 'enabled',
  'granted', 'present']);
const DEAD = new Set(['revoked', 'rotated', 'disabled', 'removed',
  'expired', 'inactive', 'deleted', 'absent', 'deactivated']);
export function itemLiveness(item, atIso) {
  if (!item || typeof item !== 'object') return 'unknown';
  if (item.expiresAt && Number.isFinite(Date.parse(atIso)) &&
      Date.parse(item.expiresAt) <= Date.parse(atIso) &&
      !LIVE.has(String(item.status || '').toLowerCase())) return 'dead';
  const s = String(item.status || '').toLowerCase();
  if (LIVE.has(s) || item.active === true) return 'live';
  if (DEAD.has(s) || item.active === false) return 'dead';
  return 'unknown';
}
export const itemKey = (surface, item) => `${surface}:` + String(
  item?.id || item?.accountId ||
  [item?.type, item?.name, item?.asset, item?.grantee, item?.group,
    item?.emailAddress].filter(Boolean).join('|') || 'unnamed');
function normalizeItem(surface, raw) {
  const i = stripSecrets(raw || {});
  const item = {
    id: i.id || i.accountId || null,
    type: i.type || surface,
    name: i.name || i.displayName || i.group || null,
    status: i.status || (i.active === true ? 'ACTIVE'
      : i.active === false ? 'inactive' : 'unknown'),
    ...(i.active !== undefined ? { active: i.active === true } : {}),
    device: i.device || null,
    accountId: i.accountId || null,
    emailAddress: i.emailAddress || null,
    grantor: i.grantor || null, grantee: i.grantee || null,
    asset: i.asset || null, permission: i.permission || null,
    accessPath: i.accessPath || null,
    confidence: i.confidence || null,
    createdAt: i.createdAt || null, revokedAt: i.revokedAt || null,
    expiresAt: i.expiresAt || null, lastSeenAt: i.lastSeenAt || null,
  };
  item.itemKey = itemKey(surface, item);
  return item;
}
const surfaceItems = (snapshot, surface) =>
  (snapshot?.surfaces?.[surface]?.items || []).map(i => normalizeItem(surface, i));
const allItems = snapshot => Object.keys(snapshot?.surfaces || {})
  .flatMap(surface => surfaceItems(snapshot, surface)
    .map(item => ({ surface, item })));

// --- Snapshot build / sign / verify ---------------------------------------
const snapshotPayload = s => ({
  kind: SNAPSHOT_KIND, snapshotId: s.snapshotId,
  subjectAccountId: s.subjectAccountId, takenAt: s.takenAt,
  source: s.source, environment: s.environment || null,
  surfaces: s.surfaces, completeness: s.completeness,
});
export const snapshotDigest = s =>
  createHash('sha256').update(canonical(snapshotPayload(s))).digest('hex');
const snapshotEnvelope = s => canonical({ connectorId: s.connectorId,
  surface: 'resurrectionSnapshot', source: s.source, takenAt: s.takenAt,
  digest: s.digest, payload: snapshotPayload(s) });

// Build + sign a snapshot. `surfaces`: { [surface]: { status?, items,
// requiredTypes? } }. Completeness is computed from the actual inventory
// (surfaceCount + itemCount) and signed inside the payload; a caller may
// pass complete:false to model an inventory it knows is partial — the
// detector then fails closed instead of trusting it.
export function buildAccessSnapshot({ snapshotId, subjectAccountId, takenAt,
  source, environment = null, connectorId, surfaces, privateKey, hmacSecret,
  keyId = null, completeness = {} }) {
  const cleanSurfaces = {};
  let itemCount = 0;
  for (const [surface, s] of Object.entries(surfaces || {})) {
    const items = (s?.items || []).map(i => normalizeItem(surface, i));
    itemCount += items.length;
    cleanSurfaces[surface] = {
      status: s?.status || 'verified', items,
      ...(Array.isArray(s?.requiredTypes) && s.requiredTypes.length
        ? { requiredTypes: [...s.requiredTypes] } : {}),
    };
  }
  const snapshot = {
    kind: SNAPSHOT_KIND,
    snapshotId: snapshotId || `snap-${sha256(canonical(
      { subjectAccountId, takenAt, source })).slice(0, 16)}`,
    subjectAccountId, takenAt, source, environment, connectorId,
    surfaces: cleanSurfaces,
    completeness: {
      complete: completeness.complete !== false,
      method: completeness.method ||
        'complete access inventory for the subject at snapshot time',
      inventoryScope: completeness.inventoryScope ||
        Object.keys(cleanSurfaces).join(','),
      surfaceCount: Object.keys(cleanSurfaces).length,
      itemCount, attestedAt: completeness.attestedAt || takenAt,
      attestor: completeness.attestor || connectorId,
    },
  };
  snapshot.digest = snapshotDigest(snapshot);
  const envelope = snapshotEnvelope(snapshot);
  snapshot.signature = privateKey
    ? { alg: 'ed25519', keyId,
        value: cryptoSign(null, Buffer.from(envelope), privateKey)
          .toString('base64') }
    : hmacSecret
      ? { alg: 'hmac-sha256', keyId,
          value: createHmac('sha256', hmacSecret).update(envelope)
            .digest('base64') }
      : null;
  return snapshot;
}

const sigBytes = v => /^[0-9a-f]+$/i.test(v || '') && v.length % 2 === 0
  ? Buffer.from(v, 'hex') : Buffer.from(String(v || ''), 'base64');
// Verify origin + integrity + completeness of one snapshot. Returns
// { ok, completenessOk, reason } — ok=false means the snapshot cannot be
// trusted at all; completenessOk=false means it is authentic but its
// inventory is not proven complete. Both fail closed in the detector.
export function verifyAccessSnapshot(snapshot, { trustedConnectors = [],
  subjectAccountId = null } = {}) {
  const fail = reason => ({ ok: false, completenessOk: false, reason });
  const s = snapshot;
  if (!s || typeof s !== 'object') return fail('no access snapshot supplied');
  if (s.kind !== SNAPSHOT_KIND)
    return fail(`snapshot kind is not ${SNAPSHOT_KIND}`);
  if (!s.snapshotId || !s.subjectAccountId || !s.source || !s.connectorId ||
      !Number.isFinite(Date.parse(s.takenAt)))
    return fail('snapshot missing snapshotId/subject/source/connectorId/valid takenAt');
  if (subjectAccountId && s.subjectAccountId !== subjectAccountId)
    return fail('snapshot subject does not match the exit record employee (replayed snapshot for another person)');
  if (hasSecretKey(s.surfaces))
    return fail('snapshot rejected: surfaces contain secret-value fields; metadata only');
  if (!s.surfaces || typeof s.surfaces !== 'object' ||
      !Object.keys(s.surfaces).length)
    return fail('snapshot has no surfaces; an empty snapshot proves nothing');
  for (const [surface, surf] of Object.entries(s.surfaces))
    if (!surf || !Array.isArray(surf.items))
      return fail(`snapshot surface ${surface} has no structured items inventory`);
  if (!/^[0-9a-f]{64}$/i.test(s.digest || '') ||
      s.digest.toLowerCase() !== snapshotDigest(s))
    return fail('snapshot digest does not match its payload (tampered or unsigned construction)');
  if (!s.signature?.value)
    return fail('snapshot is unsigned: a digest alone does not prove origin; signed snapshot from a registered connector required');
  const trusted = trustedConnectors.find(c => c.connectorId === s.connectorId);
  if (!trusted)
    return fail(`connector ${s.connectorId} is not a registered trusted connector`);
  if (trusted.source && trusted.source !== s.source)
    return fail('snapshot source does not match the registered connector source');
  if (Array.isArray(trusted.surfaces) && trusted.surfaces.length &&
      !trusted.surfaces.includes('resurrectionSnapshot') &&
      !Object.keys(s.surfaces).every(f => trusted.surfaces.includes(f)))
    return fail(`connector ${s.connectorId} is not authorized for snapshot surfaces ${Object.keys(s.surfaces).join(',')}`);
  const alg = s.signature.alg;
  if (!['ed25519', 'hmac-sha256'].includes(alg) ||
      (trusted.alg && trusted.alg !== alg))
    return fail('snapshot signature algorithm not allowed for this connector');
  if (trusted.keyId && s.signature.keyId !== trusted.keyId)
    return fail('snapshot signature keyId does not match the registered connector key');
  let verified = false;
  try {
    if (alg === 'ed25519') {
      const key = String(trusted.publicKey || '').includes('BEGIN')
        ? createPublicKey(trusted.publicKey)
        : createPublicKey({ key: Buffer.from(String(trusted.publicKey || ''),
            'base64'), format: 'der', type: 'spki' });
      verified = cryptoVerify(null, Buffer.from(snapshotEnvelope(s)), key,
        sigBytes(s.signature.value));
    } else if (trusted.secret) {
      const expected = createHmac('sha256', trusted.secret)
        .update(snapshotEnvelope(s)).digest();
      const given = sigBytes(s.signature.value);
      verified = given.length === expected.length &&
        timingSafeEqual(given, expected);
    }
  } catch { verified = false; }
  if (!verified)
    return fail('snapshot signature verification failed for the registered connector');
  const c = s.completeness;
  const items = allItems(s);
  const missingTypes = Object.entries(s.surfaces).flatMap(([surface, surf]) =>
    (surf.requiredTypes || [])
      .filter(t => !surf.items.some(i => (i.type || surface) === t))
      .map(t => `${surface}:${t}`));
  const unavailable = Object.entries(s.surfaces)
    .filter(([, surf]) => surf.status === 'unavailable').map(([f]) => f);
  const unknown = items.filter(({ item }) =>
    itemLiveness(item, s.takenAt) === 'unknown')
    .map(({ surface, item }) => item.itemKey || itemKey(surface, item));
  const completenessOk = !!c && c.complete === true && !!c.method &&
    !!c.inventoryScope && c.surfaceCount === Object.keys(s.surfaces).length &&
    c.itemCount === items.length &&
    Number.isFinite(Date.parse(c.attestedAt)) &&
    !missingTypes.length && !unavailable.length && !unknown.length;
  return { ok: true, completenessOk, missingTypes, unavailable, unknown,
    reason: completenessOk ? null
      : 'inventory completeness not proven: signed completeness attestation ' +
        '(complete, method, inventoryScope, surface/item counts matching, ' +
        'attestedAt) plus every required item type inventoried, no ' +
        'unavailable surface, no unknown-status item required' +
        (missingTypes.length ? `; missing types: ${missingTypes.join(', ')}` : '') +
        (unavailable.length ? `; unavailable surfaces: ${unavailable.join(', ')}` : '') +
        (unknown.length ? `; unknown-status items: ${unknown.join(', ')}` : '') };
}

// --- Baseline (t0) ----------------------------------------------------------
// A baseline exists only when revocation was verified at t0: authentic,
// complete, and zero live items. Live items at t0 => OPEN baseline (never
// revoked); anything unproven => UNVERIFIED. Neither can later produce a
// RESURRECTED verdict.
export function establishBaseline(snapshot, opts = {}) {
  const v = verifyAccessSnapshot(snapshot, opts);
  const base = { snapshotId: snapshot?.snapshotId || null,
    digest: snapshot?.digest || null, t0: snapshot?.takenAt || null,
    source: snapshot?.source || null,
    environment: snapshot?.environment || null,
    subjectAccountId: snapshot?.subjectAccountId || null,
    surfaces: Object.keys(snapshot?.surfaces || {}) };
  if (!v.ok) return { status: 'UNVERIFIED', ...base, reason: v.reason,
    liveAtBaseline: [], snapshot };
  if (!v.completenessOk) return { status: 'UNVERIFIED', ...base,
    reason: v.reason, liveAtBaseline: [], snapshot };
  const live = allItems(snapshot)
    .filter(({ item }) => itemLiveness(item, snapshot.takenAt) === 'live')
    .map(({ surface, item }) => ({ surface, itemKey: item.itemKey, id: item.id,
      type: item.type, name: item.name, status: item.status }));
  if (live.length) return { status: 'OPEN', ...base, liveAtBaseline: live,
    reason: `${live.length} live item(s) at baseline t0 (${live.map(i => i.itemKey).join(', ')}): access was never verified revoked, so later live access is OPEN, not resurrection`,
    snapshot };
  return { status: 'VERIFIED-REVOKED', ...base, liveAtBaseline: [],
    deadItemKeys: allItems(snapshot).map(({ item }) => item.itemKey),
    reason: `baseline t0=${snapshot.takenAt}: signed complete inventory, zero live items on ${base.surfaces.join(', ')}`,
    snapshot };
}

// --- Detector ---------------------------------------------------------------
export function detectResurrection(baselineInput, currentSnapshot, opts = {}) {
  const baseline = baselineInput?.snapshot && baselineInput?.status
    ? baselineInput : establishBaseline(baselineInput, opts);
  const checkedAt = opts.checkedAt || currentSnapshot?.takenAt ||
    new Date().toISOString();
  const finish = (verdict, detail, findings = [], extra = {}) => {
    const result = { verdict, status: verdict, detail, findings,
      baseline: { status: baseline.status, snapshotId: baseline.snapshotId,
        digest: baseline.digest, t0: baseline.t0, source: baseline.source,
        environment: baseline.environment, surfaces: baseline.surfaces },
      current: { snapshotId: currentSnapshot?.snapshotId || null,
        digest: currentSnapshot?.digest || null,
        takenAt: currentSnapshot?.takenAt || null,
        source: currentSnapshot?.source || null,
        environment: currentSnapshot?.environment || null },
      subjectAccountId: baseline.subjectAccountId ||
        currentSnapshot?.subjectAccountId || null,
      checkedAt, ...extra };
    result.receipt = buildResurrectionReceipt(result, opts.prevHash || null,
      opts);
    return result;
  };
  if (baseline.status === 'UNVERIFIED')
    return finish('UNVERIFIED',
      `no verified baseline: ${baseline.reason}; resurrection cannot be ` +
      'classified without a signed complete t0 snapshot (fail-closed)');
  const v = verifyAccessSnapshot(currentSnapshot,
    { ...opts, subjectAccountId: baseline.subjectAccountId });
  if (!v.ok)
    return finish('UNVERIFIED',
      `re-check snapshot rejected: ${v.reason} (fail-closed)`);
  if (Date.parse(currentSnapshot.takenAt) <= Date.parse(baseline.t0))
    return finish('UNVERIFIED',
      `re-check snapshot takenAt ${currentSnapshot.takenAt} is not after ` +
      `baseline t0 ${baseline.t0}; temporal order broken (fail-closed)`);
  const missingSurfaces = baseline.surfaces.filter(
    f => !currentSnapshot.surfaces[f]);
  if (!v.completenessOk || missingSurfaces.length) {
    const observed = allItems(currentSnapshot)
      .filter(({ item }) => itemLiveness(item, currentSnapshot.takenAt) === 'live')
      .map(({ surface, item }) => ({ surface, itemKey: item.itemKey, id: item.id,
        type: item.type, status: item.status, confirmed: false }));
    return finish('UNVERIFIED',
      're-check snapshot incomplete: ' +
      [v.completenessOk ? null : v.reason,
        missingSurfaces.length
          ? `baseline surface(s) not re-inventoried: ${missingSurfaces.join(', ')}`
          : null].filter(Boolean).join('; ') +
      ' (fail-closed; live items in an incomplete snapshot are reported ' +
      'unconfirmed, never classified)', [], { unconfirmedLive: observed });
  }
  const baselineByKey = new Map(allItems(baseline.snapshot)
    .map(({ surface, item }) => [item.itemKey, { surface, item }]));
  const liveNow = allItems(currentSnapshot)
    .filter(({ item }) => itemLiveness(item, currentSnapshot.takenAt) === 'live');
  // First-seen across any intermediate re-check snapshots supplied.
  const history = (opts.history || [])
    .filter(h => h && Date.parse(h.takenAt) > Date.parse(baseline.t0) &&
      Date.parse(h.takenAt) < Date.parse(currentSnapshot.takenAt) &&
      verifyAccessSnapshot(h, { ...opts,
        subjectAccountId: baseline.subjectAccountId }).ok)
    .sort((a, b) => Date.parse(a.takenAt) - Date.parse(b.takenAt));
  const firstSeen = key => {
    for (const h of history)
      if (allItems(h).some(({ item }) => item.itemKey === key &&
          itemLiveness(item, h.takenAt) === 'live'))
        return { firstSeenAt: h.takenAt, firstSeenSnapshotId: h.snapshotId };
    return { firstSeenAt: currentSnapshot.takenAt,
      firstSeenSnapshotId: currentSnapshot.snapshotId };
  };
  const findings = liveNow.map(({ surface, item }) => {
    const before = baselineByKey.get(item.itemKey);
    const kind = !before ? 'newly-appeared'
      : itemLiveness(before.item, baseline.t0) === 'live'
        ? 'never-revoked' : 'reactivated';
    return { surface, itemKey: item.itemKey, id: item.id, type: item.type,
      name: item.name, status: item.status, kind,
      createdAt: item.createdAt || null,
      baselineStatus: before ? before.item.status : 'absent-at-baseline',
      baselineSnapshotId: baseline.snapshotId,
      currentSnapshotId: currentSnapshot.snapshotId,
      ...firstSeen(item.itemKey),
      detail: kind === 'reactivated'
        ? `${item.itemKey} was ${before.item.status} at baseline ${baseline.snapshotId} (t0=${baseline.t0}) and is ${item.status} again`
        : kind === 'newly-appeared'
          ? `${item.itemKey} was absent from the complete baseline inventory ${baseline.snapshotId} (t0=${baseline.t0}) and is live now${item.createdAt ? ` (createdAt=${item.createdAt})` : ''}`
          : `${item.itemKey} was already live at baseline t0; never verified revoked` };
  });
  if (baseline.status === 'OPEN') {
    return finish('OPEN',
      `access live at re-check, but baseline was OPEN: ${baseline.reason}. ` +
      'This is never-revoked access, not resurrection.',
      findings, { transition: 'OPEN -> OPEN' });
  }
  if (findings.length) {
    const bySurface = [...new Set(findings.map(f => f.surface))];
    return finish('RESURRECTED',
      `access resurrected after VERIFIED-REVOKED baseline t0=${baseline.t0}: ` +
      `${findings.length} live item(s) on ${bySurface.join(', ')} — ` +
      findings.map(f => `${f.itemKey} [${f.kind}, first seen ${f.firstSeenAt} ` +
        `in snapshot ${f.firstSeenSnapshotId}]`).join('; ') +
      '. Old revocation proof is void for these surfaces; revoke again ' +
      'and establish a new baseline.',
      findings, { transition: 'VERIFIED-REVOKED -> RESURRECTED' });
  }
  return finish('VERIFIED-REVOKED',
    `re-check at ${currentSnapshot.takenAt} against baseline t0=${baseline.t0}: ` +
    `signed complete inventory on ${baseline.surfaces.join(', ')}, zero live ` +
    'items; nothing resurrected.',
    [], { transition: 'VERIFIED-REVOKED -> VERIFIED-REVOKED' });
}

// Hash-chained receipt for one detector classification. Tampering with
// verdict/findings/digests breaks receiptHashValid/verifyChain (engine.js).
export function buildResurrectionReceipt(result, prevHash = null, opts = {}) {
  return chainReceipt({
    exitId: opts.exitId || 'EXIT-RESURRECTION-DETECTOR',
    detector: 'access-resurrection-detector',
    verdict: result.verdict,
    transition: result.transition || null,
    policyVersion: POLICY_VERSION,
    checkTime: result.checkedAt,
    subjectHash: result.subjectAccountId
      ? sha256(String(result.subjectAccountId)) : null,
    baseline: result.baseline, current: result.current,
    findings: result.findings || [],
    ...(result.unconfirmedLive
      ? { unconfirmedLive: result.unconfirmedLive } : {}),
    detail: result.detail,
    source: result.current?.source || result.baseline?.source || null,
    environment: result.current?.environment ||
      result.baseline?.environment || null,
    statement: 'Access Resurrection Detector: signed complete baseline ' +
      'snapshot at verified revocation (t0) compared item-by-item with a ' +
      'signed complete re-check snapshot. RESURRECTED means a live item ' +
      'reactivated or newly appeared after t0; access already live at t0 ' +
      'is OPEN (never revoked), not resurrection; unsigned/incomplete ' +
      'snapshots fail closed UNVERIFIED. Surface-scoped proof only, ' +
      'never a person SEALED. Hash chain proves receipt integrity/order, ' +
      'not source truth.',
  }, prevHash);
}
