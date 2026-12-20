// Five-surface operator preflight (connector/preflight-five-surfaces.mjs):
// the bundle is judged by the production detector gate, never by a copy of
// its rules. Demo bundle below is a labelled demo connector with an
// ephemeral key — passing preflight proves evidence readiness only, not a
// live IdP/Admin run and not a SEALED exit.
import { test } from 'node:test';
import assert from 'node:assert';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sign } from 'node:crypto';
import { preflightFiveSurfaces, formatPreflightReport,
  PREFLIGHT_SURFACES } from '../connector/preflight-five-surfaces.mjs';
import { generateConnectorKeyPair, buildSignedEvidence,
  completenessFor } from '../src/core/signed-evidence.js';
import { SESSION_TYPES, payloadDigest,
  evidenceEnvelope } from '../src/core/detectors.js';
import { EXTERNAL_SURFACES } from '../src/core/engine.js';

const SUBJECT = 'user:leaver';
const SOURCE = 'demo-reference-connector (labelled demo, not a real IdP)';
const now = () => new Date().toISOString();

function demoBundle(at = now()) {
  const { publicKey, privateKey } = generateConnectorKeyPair();
  const signSurface = (surface, items, extra = {}) => buildSignedEvidence({
    connectorId: 'demo-reference-connector', source: SOURCE, surface,
    checkedAt: extra.checkedAt || at,
    subjectAccountId: extra.subject || SUBJECT, items, privateKey,
    completeness: extra.completeness === null ? undefined
      : completenessFor(items, 'labelled demo inventory (not a real IdP export)',
          surface, extra.checkedAt || at, 'demo-reference-connector') });
  const items = {
    sessionsDevices: SESSION_TYPES.map(type =>
      ({ type, id: `demo-${type}`, status: 'REVOKED', revokedAt: at })),
    apiTokens: [],
    automation: [{ id: 'rule-1', name: 'demo-rule', type: 'automation_rule',
      owner: SUBJECT, status: 'disabled', revocationProof: `disabledAt=${at}` }],
    credentialExposure: [{ id: 'demo-cred-1', name: 'demo-service-key',
      type: 'api_key', owner: SUBJECT, status: 'rotated', permission: 'read',
      location: 'demo-secret-manager', attribution: 'reliable',
      rotationProof: `rotatedAt=${at}` }],
    delegatedAccess: [{ type: 'shared_mailbox', grantor: SUBJECT,
      grantee: 'user:teammate', asset: 'demo-shared-mailbox',
      permission: 'send-as', expiresAt: null, status: 'revoked',
      accessPath: 'indirect', revocationProof: `removedAt=${at}` }],
  };
  return {
    subjectAccountId: SUBJECT, checkedAt: at, privateKey,
    trustedConnectors: [{ connectorId: 'demo-reference-connector',
      source: SOURCE, surfaces: [...EXTERNAL_SURFACES], alg: 'ed25519',
      keyId: null, publicKey }],
    externalEvidence: Object.fromEntries(
      Object.entries(items).map(([s, i]) => [s, signSurface(s, i)])),
    resign: signSurface, items,
  };
}
const strip = ({ privateKey, resign, items, ...bundle }) => bundle;

test('preflight: empty bundle -> all five UNVERIFIED with per-surface reasons', () => {
  const r = preflightFiveSurfaces({}, { checkedAt: now() });
  assert.equal(r.ok, false);
  assert.equal(r.ready, 0);
  assert.deepEqual(Object.keys(r.surfaces),
    ['sessionsDevices', 'apiTokens', 'automation', 'credentialExposure', 'delegatedAccess']);
  assert.deepEqual([...PREFLIGHT_SURFACES].sort(), [...EXTERNAL_SURFACES].sort());
  for (const s of Object.values(r.surfaces)) {
    assert.equal(s.status, 'UNVERIFIED', s.surface);
    assert.equal(s.ready, false);
    assert.ok(s.missing.some(m => /evidence absent/.test(m)), `${s.surface}: ${s.missing}`);
  }
  assert.match(formatPreflightReport(r), /Result: NOT READY \(0\/5 ready\)/);
});

test('preflight: complete signed demo bundle passes all five gates', () => {
  const r = preflightFiveSurfaces(strip(demoBundle()));
  assert.equal(r.ok, true, formatPreflightReport(r));
  assert.equal(r.ready, 5);
  for (const s of Object.values(r.surfaces)) {
    assert.equal(s.status, 'READY', s.surface);
    assert.deepEqual(s.missing, []);
    assert.equal(s.audit.signatureVerified, true);
    assert.equal(s.audit.digestVerified, true);
  }
  assert.match(formatPreflightReport(r), /Result: READY \(5\/5\)/);
  assert.match(r.note, /nothing was fetched from a live IdP\/Admin API/);
});

test('preflight: one damaged surface fails alone (completeness removed)', () => {
  const b = demoBundle();
  b.externalEvidence.automation =
    b.resign('automation', b.items.automation, { completeness: null });
  const r = preflightFiveSurfaces(strip(b));
  assert.equal(r.ok, false);
  assert.equal(r.ready, 4);
  assert.equal(r.surfaces.automation.status, 'UNVERIFIED');
  assert.ok(r.surfaces.automation.missing
    .some(m => /completeness attestation absent/.test(m)),
    r.surfaces.automation.missing.join('; '));
  for (const s of Object.values(r.surfaces))
    if (s.surface !== 'automation') assert.equal(s.status, 'READY', s.surface);
});

test('preflight diagnostics: missing session type, no revocationProof, subject mismatch, stale checkedAt, unsigned', () => {
  const variants = [
    ['sessionsDevices', b => {
      b.externalEvidence.sessionsDevices = b.resign('sessionsDevices',
        b.items.sessionsDevices.filter(i => i.type !== 'trusted_device'));
    }, /session type\(s\) not inventoried: trusted_device/],
    ['apiTokens', b => {
      b.externalEvidence.apiTokens = b.resign('apiTokens',
        [{ id: 'tok-1', name: 'old-token', status: 'revoked' }]);
    }, /claimed revoked without revocationProof/],
    ['delegatedAccess', b => {
      b.externalEvidence.delegatedAccess = b.resign('delegatedAccess',
        b.items.delegatedAccess, { subject: 'user:someone-else' });
    }, /subject mismatch/],
    ['credentialExposure', b => {
      const stale = new Date(Date.now() - 8 * 864e5).toISOString();
      b.externalEvidence.credentialExposure = b.resign('credentialExposure',
        b.items.credentialExposure, { checkedAt: stale });
    }, /evidence checkedAt .* is stale: older than 7d/],
    ['automation', b => {
      b.externalEvidence.automation = { source: SOURCE, checkedAt: now(),
        digest: 'a'.repeat(64) }; // digest-only, unsigned
    }, /unsigned\/incomplete envelope: missing payload, signature, connectorId/],
  ];
  for (const [surface, damage, reason] of variants) {
    const b = demoBundle();
    damage(b);
    const r = preflightFiveSurfaces(strip(b));
    assert.equal(r.ok, false, surface);
    assert.equal(r.ready, 4, `${surface} alone fails: ${formatPreflightReport(r)}`);
    assert.equal(r.surfaces[surface].status, 'UNVERIFIED', surface);
    assert.ok(r.surfaces[surface].missing.some(m => reason.test(m)),
      `${surface} missing should match ${reason}: ${r.surfaces[surface].missing.join('; ')}`);
  }
});

test('preflight: secret value in payload is rejected and never echoed', () => {
  const b = demoBundle();
  const ev = structuredClone(b.externalEvidence.credentialExposure);
  ev.payload.items[0].secretValue = 'TOPSECRET-DO-NOT-ECHO';
  ev.digest = payloadDigest(ev.payload);
  ev.signature.value = sign(null,
    Buffer.from(evidenceEnvelope({ ...ev, surface: 'credentialExposure' })),
    b.privateKey).toString('base64');
  b.externalEvidence.credentialExposure = ev;
  const r = preflightFiveSurfaces(strip(b));
  assert.equal(r.ok, false);
  assert.equal(r.ready, 4);
  assert.equal(r.surfaces.credentialExposure.status, 'UNVERIFIED');
  assert.ok(r.surfaces.credentialExposure.missing
    .some(m => /secret value detected in payload: rejected/.test(m)));
  assert.ok(!JSON.stringify(r).includes('TOPSECRET-DO-NOT-ECHO'));
  assert.ok(!formatPreflightReport(r).includes('TOPSECRET-DO-NOT-ECHO'));
});

test('preflight CLI: exit 0 only when all five ready; 1 not-ready; 2 bad input', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ldp-preflight-'));
  const cli = new URL('../connector/preflight-five-surfaces.mjs',
    import.meta.url).pathname;
  const good = join(dir, 'good.json');
  writeFileSync(good, JSON.stringify(strip(demoBundle())));
  let run = spawnSync(process.execPath, [cli, good], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.match(run.stdout, /Result: READY \(5\/5\)/);

  const empty = join(dir, 'empty.json');
  writeFileSync(empty, '{}');
  run = spawnSync(process.execPath, [cli, empty], { encoding: 'utf8' });
  assert.equal(run.status, 1);
  for (const s of PREFLIGHT_SURFACES)
    assert.match(run.stdout, new RegExp(`${s}: UNVERIFIED`));
  assert.match(run.stdout, /Result: NOT READY \(0\/5 ready\)/);

  run = spawnSync(process.execPath, [cli, '-', '--json'],
    { input: JSON.stringify(strip(demoBundle())), encoding: 'utf8' });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.equal(JSON.parse(run.stdout).ok, true);

  const bad = join(dir, 'bad.json');
  writeFileSync(bad, 'not json');
  run = spawnSync(process.execPath, [cli, bad], { encoding: 'utf8' });
  assert.equal(run.status, 2);
});
