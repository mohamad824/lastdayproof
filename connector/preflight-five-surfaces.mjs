#!/usr/bin/env node
// Operator preflight for the five external-evidence surfaces
// (sessionsDevices, apiTokens, automation, credentialExposure,
// delegatedAccess — engine EXTERNAL_SURFACES).
//
// Takes an externalEvidence bundle (JSON) exactly as it would be submitted
// on an exit record and runs each surface through the PRODUCTION gate
// (src/core/detectors.js session/credential/delegated/inventory surfaces:
// signed original payload from a registered trusted connector, digest
// matching the payload, subject binding, fresh checkedAt, signed
// completeness attestation, per-item revocation proof). It reports, per
// surface, READY or exactly what is missing — evidence absent, unsigned,
// completeness absent/mismatched, session types not inventoried, items
// without revocationProof, secret values (rejected, never echoed),
// subject mismatch, stale checkedAt, unregistered connector, live items.
//
// This is a readiness check of SUPPLIED evidence only: it fetches nothing
// from a live IdP/Admin API, seals no exit, and a READY surface here only
// means the bundle would pass the gate at check time. Live, all five
// surfaces stay UNVERIFIED until real signed evidence is submitted and
// re-checked (docs/CONNECTORS.md).
//
// Bundle JSON shape (record-shaped bundles also accepted):
//   { subjectAccountId, trustedConnectors: [{connectorId, source,
//     surfaces, alg: 'ed25519', keyId, publicKey}],
//     externalEvidence: { sessionsDevices: {...}, apiTokens: {...},
//       automation: {...}, credentialExposure: {...},
//       delegatedAccess: {...} } }
// Prefer Ed25519 public keys in trustedConnectors; an HMAC `secret` in a
// bundle file is a live credential — never commit or share such a bundle.
//
// Usage:
//   node connector/preflight-five-surfaces.mjs bundle.json
//   node connector/preflight-five-surfaces.mjs bundle.json --json
//   node connector/preflight-five-surfaces.mjs - --subject <accountId> \
//        --checked-at <ISO>   (bundle on stdin)
// Exit code: 0 only when all five surfaces pass the production gate;
// 1 when any surface is not ready; 2 on usage / unreadable input.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { EXTERNAL_SURFACES } from '../src/core/engine.js';
import { sessionSurface, credentialSurface, delegatedSurface,
  inventorySurface, SESSION_TYPES, hasSecretKey, completenessProblems,
  freshnessProblem } from '../src/core/detectors.js';

// Presentation order for operators; the surface SET is the engine's
// EXTERNAL_SURFACES, so a surface added there appears here (and fails
// closed as unmapped) instead of being silently skipped.
const ORDER = ['sessionsDevices', 'apiTokens', 'automation',
  'credentialExposure', 'delegatedAccess'];
export const PREFLIGHT_SURFACES = [
  ...ORDER.filter(s => EXTERNAL_SURFACES.includes(s)),
  ...EXTERNAL_SURFACES.filter(s => !ORDER.includes(s)),
];

// Same dispatch (and labels) as src/access-connector.js inspectAccess.
const GATES = {
  sessionsDevices: (ev, at, opts) => sessionSurface(ev, at, opts),
  apiTokens: (ev, at, opts) =>
    inventorySurface(ev, at, 'apiTokens', 'API tokens', opts),
  automation: (ev, at, opts) =>
    inventorySurface(ev, at, 'automation', 'automation rules owned', opts),
  credentialExposure: (ev, at, opts) => credentialSurface(ev, at, opts),
  delegatedAccess: (ev, at, opts) => delegatedSurface(ev, at, opts),
};

const itemName = (i, n) => i?.name || i?.id || i?.type || `item[${n}]`;
const lower = v => String(v || '').toLowerCase();

// Per-item defects, mirroring each gate's own dead/live/proof rules so the
// report names the exact items the gate will refuse. The gate result —
// not this list — decides READY; diagnostics only explain a refusal.
function itemProblems(surface, items, checkedAt) {
  const problems = [];
  if (surface === 'sessionsDevices') {
    const covered = new Set(items.map(i => i?.type));
    const missing = SESSION_TYPES.filter(t => !covered.has(t));
    if (missing.length)
      problems.push(`session type(s) not inventoried: ${missing.join(', ')}`);
    for (const [n, i] of items.entries()) {
      const status = ['REVOKED', 'ACTIVE', 'UNVERIFIED'].includes(i?.status)
        ? i.status : 'UNVERIFIED';
      if (status === 'ACTIVE')
        problems.push(`item ${itemName(i, n)} (${i?.type || 'unknown type'}) is ACTIVE — access still live`);
      else if (status === 'UNVERIFIED')
        problems.push(`item ${itemName(i, n)} (${i?.type || 'unknown type'}) status is UNVERIFIED/absent — revocation not proven`);
    }
  } else if (surface === 'credentialExposure') {
    for (const [n, i] of items.entries()) {
      const dead = ['revoked', 'rotated', 'disabled', 'expired']
        .includes(lower(i?.status));
      const reliable = i?.attribution === 'reliable';
      if (reliable && !dead)
        problems.push(`credential ${itemName(i, n)} still live (status=${i?.status || 'unknown'})`);
      else if (!reliable && !dead)
        problems.push(`credential ${itemName(i, n)} has uncertain attribution and is not dead — cannot prove cleared`);
      else if (reliable && dead && !(i?.rotationProof || i?.revocationProof))
        problems.push(`credential ${itemName(i, n)} claimed ${lower(i.status)} without rotationProof/revocationProof`);
    }
  } else if (surface === 'delegatedAccess') {
    const now = Date.parse(checkedAt);
    for (const [n, i] of items.entries()) {
      const expired = i?.expiresAt && Date.parse(i.expiresAt) <= now;
      const dead = ['revoked', 'removed', 'disabled'].includes(lower(i?.status)) || expired;
      if (!dead)
        problems.push(`grant ${itemName(i, n)} (${i?.type || 'delegation'}, ${i?.accessPath === 'indirect' ? 'indirect' : 'direct'}) still live (status=${i?.status || 'unknown'}, expires=${i?.expiresAt || 'never'})`);
      else if (!i?.revocationProof && !expired)
        problems.push(`grant ${itemName(i, n)} (${i?.type || 'delegation'}) claimed dead without revocationProof or expiry`);
    }
  } else { // apiTokens / automation inventory surfaces
    for (const [n, i] of items.entries()) {
      const status = lower(i?.status);
      if (!['revoked', 'disabled', 'removed', 'expired'].includes(status))
        problems.push(`item ${itemName(i, n)} still live (status=${i?.status || 'unknown'})`);
      else if (['revoked', 'disabled', 'removed'].includes(status) && !i?.revocationProof)
        problems.push(`item ${itemName(i, n)} claimed ${status} without revocationProof`);
    }
  }
  return problems;
}

function surfaceProblems(surface, ev, { subjectAccountId, trustedConnectors, checkedAt }) {
  if (!ev || typeof ev !== 'object')
    return [`evidence absent: bundle has no externalEvidence.${surface} — signed connector evidence required, live status stays UNVERIFIED`];
  const problems = [];
  const unsigned = [
    ...(!ev.payload || typeof ev.payload !== 'object' ? ['payload'] : []),
    ...(!ev.signature?.value ? ['signature'] : []),
    ...(!ev.connectorId ? ['connectorId'] : []),
  ];
  if (unsigned.length)
    problems.push(`unsigned/incomplete envelope: missing ${unsigned.join(', ')} — signed original payload from an authenticated connector required (a digest alone does not prove origin)`);
  if (ev.payload && typeof ev.payload === 'object' && hasSecretKey(ev.payload))
    problems.push('secret value detected in payload: rejected — metadata-only payloads only, secret values never accepted, stored, or echoed here');
  if (!ev.source) problems.push('source absent: named authoritative source required');
  const stale = freshnessProblem(ev.checkedAt, checkedAt, 'evidence checkedAt');
  if (stale) problems.push(stale);
  if (!subjectAccountId)
    problems.push('subjectAccountId not supplied (bundle field or --subject): subject binding unchecked, fail-closed');
  else if (ev.payload && ev.payload.subjectAccountId !== subjectAccountId)
    problems.push(`subject mismatch: payload subjectAccountId ${ev.payload.subjectAccountId || '(absent)'} != expected ${subjectAccountId} (replayed evidence for another person is rejected)`);
  if (ev.connectorId) {
    const trusted = (trustedConnectors || [])
      .find(c => c?.connectorId === ev.connectorId);
    if (!trusted)
      problems.push(`connector ${ev.connectorId} is not in the trustedConnectors registry supplied to preflight (register its public key first)`);
    else {
      if (trusted.source && ev.source && trusted.source !== ev.source)
        problems.push(`source ${ev.source} does not match registered connector source ${trusted.source}`);
      if (Array.isArray(trusted.surfaces) && trusted.surfaces.length &&
          !trusted.surfaces.includes(surface))
        problems.push(`connector ${ev.connectorId} is not authorized for surface ${surface} (registered surfaces: ${trusted.surfaces.join(', ')})`);
    }
  }
  const items = ev.payload?.items;
  if (ev.payload && !Array.isArray(items))
    problems.push('payload.items absent or not an array: structured items inventory inside the signed payload required');
  if (ev.payload && typeof ev.payload === 'object')
    problems.push(...completenessProblems(ev.payload, checkedAt));
  if (Array.isArray(items))
    problems.push(...itemProblems(surface, items, checkedAt));
  return problems;
}

// Pure preflight: bundle in, per-surface readiness report out. No I/O.
// opts: { checkedAt (default bundle.checkedAt or now), subjectAccountId,
//         trustedConnectors } — opts win over bundle fields.
export function preflightFiveSurfaces(bundle, opts = {}) {
  const b = bundle && typeof bundle === 'object' ? bundle : {};
  const checkedAt = opts.checkedAt || b.checkedAt || new Date().toISOString();
  const subjectAccountId = opts.subjectAccountId || b.subjectAccountId ||
    b.employee?.accountId || b.subject?.accountId || null;
  const trustedConnectors = opts.trustedConnectors || b.trustedConnectors || [];
  const externalEvidence = b.externalEvidence && typeof b.externalEvidence === 'object'
    ? b.externalEvidence
    : Object.fromEntries(PREFLIGHT_SURFACES
        .filter(s => b[s] && typeof b[s] === 'object').map(s => [s, b[s]]));
  const gateOpts = { trustedConnectors, subjectAccountId };
  const surfaces = {};
  for (const surface of PREFLIGHT_SURFACES) {
    const ev = externalEvidence[surface] || null;
    const gate = GATES[surface]
      ? GATES[surface](ev, checkedAt, gateOpts)
      : { status: 'unavailable', access: 'unknown',
          detail: `no preflight gate mapped for external surface ${surface}; fail-closed` };
    // READY only when the production gate verifies AND the subject
    // binding was actually checked (gate skips it when no subject given).
    const ready = gate.status === 'verified' && !!subjectAccountId;
    let missing = ready ? [] : surfaceProblems(surface, ev,
      { subjectAccountId, trustedConnectors, checkedAt });
    if (!ready && !missing.length) missing = [gate.detail];
    surfaces[surface] = {
      surface, ready,
      status: ready ? 'READY' : gate.status === 'open' ? 'OPEN' : 'UNVERIFIED',
      gateStatus: gate.status, detail: gate.detail, missing,
      audit: gate.evidence?.audit || null,
    };
  }
  const readyCount = Object.values(surfaces).filter(s => s.ready).length;
  return {
    ok: readyCount === PREFLIGHT_SURFACES.length,
    ready: readyCount, total: PREFLIGHT_SURFACES.length,
    checkedAt, subjectAccountId, surfaces,
    note: 'Preflight of supplied signed evidence against the production ' +
      'gate only: nothing was fetched from a live IdP/Admin API and no ' +
      'exit is sealed. Live surfaces stay UNVERIFIED until real signed ' +
      'evidence is submitted on the record and re-checked.',
  };
}

export function formatPreflightReport(report) {
  const lines = [
    `LastDayProof five-surface preflight (checkedAt ${report.checkedAt}, subject ${report.subjectAccountId || '(not supplied)'})`,
  ];
  for (const s of Object.values(report.surfaces)) {
    lines.push(`${s.surface}: ${s.status}${s.ready ? '' : ' — not ready'}`);
    for (const m of s.missing) lines.push(`  missing: ${m}`);
    lines.push(`  gate: ${s.detail}`);
  }
  lines.push(report.ok
    ? `Result: READY (${report.ready}/${report.total}) — all five surfaces pass the production gate.`
    : `Result: NOT READY (${report.ready}/${report.total} ready) — fix the missing items above; do not submit expecting SEALED.`);
  lines.push(report.note);
  return lines.join('\n');
}

const USAGE = 'Usage: node connector/preflight-five-surfaces.mjs <bundle.json|-> [--json] [--subject <accountId>] [--checked-at <ISO>]';

export function runCli(argv, io = {}) {
  const out = io.stdout || (s => console.log(s));
  const err = io.stderr || (s => console.error(s));
  let file = null, json = false;
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') json = true;
    else if (a === '--subject') opts.subjectAccountId = argv[++i];
    else if (a === '--checked-at') opts.checkedAt = argv[++i];
    else if (a === '--help' || a === '-h') { out(USAGE); return 0; }
    else if (a.startsWith('--')) { err(`unknown flag ${a}\n${USAGE}`); return 2; }
    else if (!file) file = a;
    else { err(`unexpected argument ${a}\n${USAGE}`); return 2; }
  }
  if (!file || (opts.subjectAccountId !== undefined && !opts.subjectAccountId) ||
      (opts.checkedAt !== undefined && !Number.isFinite(Date.parse(opts.checkedAt)))) {
    err(USAGE); return 2;
  }
  let bundle;
  try {
    const text = file === '-'
      ? (io.readStdin || (() => readFileSync(0, 'utf8')))()
      : (io.readFile || (p => readFileSync(p, 'utf8')))(file);
    bundle = JSON.parse(text);
  } catch (e) {
    err(`cannot read bundle ${file}: ${e.message}`); return 2;
  }
  const report = preflightFiveSurfaces(bundle, opts);
  out(json ? JSON.stringify(report, null, 2) : formatPreflightReport(report));
  return report.ok ? 0 : 1;
}

if (process.argv[1] &&
    resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname))
  process.exit(runCli(process.argv.slice(2)));
