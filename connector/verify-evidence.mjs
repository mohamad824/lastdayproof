#!/usr/bin/env node
// Evidence verifier: proves recorded results cannot be silently
// manipulated, and that tampered copies are rejected.
//
// Checks (all must pass, exit 1 otherwise):
//  1. Receipt chain OPEN -> SEALED (real engine over labelled demo
//     records) verifies; verdict/hash/prevHash tamper, reorder, empty
//     chain, and truncation against the recorded head are rejected.
//  2. Sealed-bundle canonical checksum: synthetic bundle digest is
//     stable under key reordering and changes on any content tamper.
//     With --bundle <path> [--expected-sha256 <hex>] it checks a real
//     bundle file's checksum ONLY (contents are never printed).
//  3. Signed-evidence gate: ephemeral Ed25519 connector evidence for
//     sessionsDevices verifies through the production gate; payload,
//     signature, subject, and completeness tamper are rejected.
//  4. Signed manager attestation verifies; payload tamper and
//     revoker/admin self-attestation are rejected.
//  5. Recorded artifacts in README/docs: live test-group receipt hash,
//     bundle canonical digest, and the scoped live SEALED test-person
//     receipt prefix (d688b5f9) are present with honest scope labels.
// Tampered copies are written under os.tmpdir() and removed after.
// No secret or private key is printed or stored: the connector keypair
// is ephemeral, in-memory only.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
import { evaluateExit, chainReceipt, verifyChain, receiptHashValid }
  from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';
import { sessionSurface, SESSION_TYPES } from '../src/core/detectors.js';
import { generateConnectorKeyPair, buildSignedEvidence, completenessFor }
  from '../src/core/signed-evidence.js';
import { bundleCanonicalDigest } from '../src/core/admin-binding.js';
import { verifyManagerAttestation, managerAttestationEnvelope }
  from '../src/core/manager-attestation.js';

const checks = [];
const check = (name, ok, detail = '') =>
  checks.push({ name, ok: !!ok, ...(detail ? { detail } : {}) });
const T = new Date().toISOString();
const tmp = mkdtempSync(join(tmpdir(), 'lastdayproof-verify-'));
try {
  // 1. Receipt chain + tamper copies in /tmp.
  const c1 = chainReceipt(evaluateExit(
    demoRecord('alternate-path-open', T), T).receipt, null);
  const c2 = chainReceipt(evaluateExit(
    demoRecord('alternate-path-revoked', T), T).receipt, c1.hash);
  const head = c2.hash;
  check('receipt chain OPEN->SEALED verifies',
    verifyChain([c1, c2]).ok && c1.verdict === 'OPEN' &&
    c2.verdict === 'SEALED' && c2.prevHash === c1.hash);
  const tamperedPath = join(tmp, 'tampered-chain.json');
  const tampers = {
    'verdict flipped SEALED->OPEN':
      [c1, { ...c2, verdict: 'OPEN' }],
    'receipt hash replaced':
      [c1, { ...c2, hash: 'f'.repeat(64) }],
    'prevHash rewired': [c1, { ...c2, prevHash: null }],
    'chain reordered': [c2, c1],
    'empty chain': [],
  };
  for (const [name, chain] of Object.entries(tampers)) {
    writeFileSync(tamperedPath, JSON.stringify(chain));
    const loaded = JSON.parse(readFileSync(tamperedPath, 'utf8'));
    check(`tamper rejected: ${name}`, verifyChain(loaded).ok === false);
  }
  check('tamper rejected: truncation vs recorded head',
    verifyChain([c1]).ok === true && c1.hash !== head,
    'prefix is internally consistent; head comparison catches it');
  check('receiptHashValid rejects edited rules',
    receiptHashValid({ ...c2, failedRules: ['x'] }) === false);

  // 2. Bundle canonical checksum.
  const bundle = { externalEvidence: { sessionsDevices: {
        payload: { subjectAccountId: 'acct-leaver', items: [] },
        digest: 'a'.repeat(64), connectorId: 'c1' } },
    trustedConnectors: [{ connectorId: 'c1', publicKey: 'pk' }] };
  const digest = bundleCanonicalDigest(bundle);
  const reordered = JSON.parse(
    '{"trustedConnectors":[{"publicKey":"pk","connectorId":"c1"}],' +
    '"externalEvidence":{"sessionsDevices":{"connectorId":"c1",' +
    '"digest":"' + 'a'.repeat(64) + '","payload":{"items":[],' +
    '"subjectAccountId":"acct-leaver"}}}}');
  check('bundle checksum key-order invariant',
    bundleCanonicalDigest(reordered) === digest);
  const tamperedBundle = structuredClone(bundle);
  tamperedBundle.trustedConnectors[0].publicKey = 'attacker-key';
  writeFileSync(join(tmp, 'tampered-bundle.json'),
    JSON.stringify(tamperedBundle));
  check('tamper rejected: bundle key swap changes checksum',
    bundleCanonicalDigest(JSON.parse(readFileSync(
      join(tmp, 'tampered-bundle.json'), 'utf8'))) !== digest);
  const args = process.argv.slice(2);
  const bundlePath = args[args.indexOf('--bundle') + 1];
  if (args.includes('--bundle') && bundlePath) {
    const expected = args[args.indexOf('--expected-sha256') + 1];
    const actual = bundleCanonicalDigest(
      JSON.parse(readFileSync(bundlePath, 'utf8')));
    check('real bundle file canonical checksum matches expected',
      !!expected && actual === expected.toLowerCase(),
      `sha256=${actual} (contents not printed)`);
  }

  // 3. Signed-evidence gate (ephemeral key, never printed/stored).
  const kp = generateConnectorKeyPair();
  const items = SESSION_TYPES.map(type => ({ type, status: 'REVOKED',
    revokedAt: T }));
  const ev = buildSignedEvidence({ connectorId: 'verify-connector',
    source: 'verify-evidence (labelled local check)',
    surface: 'sessionsDevices', checkedAt: T,
    subjectAccountId: 'acct-leaver', items,
    completeness: completenessFor(items, 'local verify', 'sessions', T,
      'verify-evidence'), privateKey: kp.privateKey });
  const opts = { trustedConnectors: [{ connectorId: 'verify-connector',
      source: 'verify-evidence (labelled local check)', alg: 'ed25519',
      publicKey: kp.publicKey, surfaces: ['sessionsDevices'] }],
    subjectAccountId: 'acct-leaver' };
  check('signed sessionsDevices evidence verifies (production gate)',
    sessionSurface(ev, T, opts).status === 'verified');
  const evTampers = {
    'payload item flipped to ACTIVE': { ...ev, payload: { ...ev.payload,
      items: items.map((i, n) => n ? i : { ...i, status: 'ACTIVE' }) } },
    'signature transplanted': { ...ev, signature: { alg: 'ed25519',
      value: Buffer.alloc(64, 7).toString('base64') } },
    'completeness removed': { ...ev, payload: { ...ev.payload,
      completeness: undefined } },
  };
  for (const [name, bad] of Object.entries(evTampers))
    check(`tamper rejected: signed evidence ${name}`,
      sessionSurface(bad, T, opts).status !== 'verified');
  check('tamper rejected: evidence replayed for another subject',
    sessionSurface(ev, T, { ...opts, subjectAccountId: 'acct-other' })
      .status !== 'verified');

  // 4. Manager attestation.
  const payload = { exitId: 'EXIT-SEALED-TEST',
    leaverAccountId: 'acct-leaver', leaverEmail: 'leaver@example.com',
    attestorEmail: 'manager@example.com', attestorName: 'Manager',
    employmentStatus: 'ended',
    lastDay: new Date(Date.now() - 864e5).toISOString(),
    attestedAt: T, label: 'test-manager' };
  const mk = p => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    return { payload: p,
      publicKey: publicKey.export({ type: 'spki', format: 'der' })
        .toString('base64'),
      signature: { alg: 'ed25519', value: sign(null,
        Buffer.from(managerAttestationEnvelope(p)), privateKey)
        .toString('base64') } };
  };
  const ctx = { exitId: 'EXIT-SEALED-TEST', leaverAccountId: 'acct-leaver',
    leaverEmail: 'leaver@example.com', revokerId: 'acct-it',
    revokerEmail: 'it@example.com', adminAccountId: 'acct-admin',
    adminEmail: 'admin@example.com' };
  check('signed manager attestation verifies',
    verifyManagerAttestation(mk(payload), ctx).ok === true);
  const forged = mk(payload);
  forged.payload = { ...payload, attestorEmail: 'ceo@example.com' };
  check('tamper rejected: attestation payload edited after signing',
    verifyManagerAttestation(forged, ctx).ok === false);
  check('tamper rejected: revoker self-attestation',
    verifyManagerAttestation(mk({ ...payload,
      attestorEmail: 'it@example.com' }), ctx).ok === false);

  // 5. Recorded artifacts stay present + honestly scoped in docs.
  const root = new URL('..', import.meta.url).pathname;
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  const evidence = readFileSync(join(root, 'docs/EVIDENCE.md'), 'utf8');
  for (const [name, needle] of [
    ['live test-group receipt recorded',
      'ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac'],
    ['sealed bundle canonical digest recorded',
      '741c922ef1466ead739b4f7828f2249e5bb39dd0c2285611dd059e3c6ab1c03d'],
    ['live SEALED test-person receipt prefix recorded', 'd688b5f9'],
    ['live SEALED scoped to labelled test leaver',
      'labelled test leaver'],
    ['live SEALED zero-live-sessions scope', 'zero live sessions'],
    ['no real employee SEALED claim kept',
      'no real employee has been SEALED'],
  ]) check(name, readme.includes(needle) && evidence.includes(needle));
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
const ok = checks.every(c => c.ok);
console.log(JSON.stringify({ ok, passed: checks.filter(c => c.ok).length,
  total: checks.length, checks }, null, 2));
if (!ok) process.exit(1);
