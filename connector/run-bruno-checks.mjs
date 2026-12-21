#!/usr/bin/env node
// Executes the same checks as the Bruno collection in bruno/ without
// requiring the Bruno CLI: starts the local evidence server on an
// ephemeral port, fetches every endpoint the collection calls, and
// asserts the expected verdicts. Also validates the collection files
// themselves (one .bru per endpoint, no secret-like values).
// With Bruno CLI installed, judges can instead run:
//   npm run bruno:serve   (terminal 1)
//   bru run bruno --env local   (terminal 2)
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { startEvidenceServer } from './bruno-evidence-server.mjs';

const root = new URL('..', import.meta.url).pathname;
const bruDir = join(root, 'bruno');
const bruFiles = readdirSync(bruDir).filter(f => f.endsWith('.bru'));
const checks = [];
const check = (name, ok, detail = '') =>
  checks.push({ name, ok: !!ok, ...(detail ? { detail } : {}) });

// Collection hygiene: no credentials may ever be committed in .bru
// files; only {{baseUrl}} placeholders and assertions.
const secretLike = /(bearer\s+[a-z0-9._-]{12,}|api[_-]?key\s*[:=]\s*\S+|password\s*[:=]\s*\S+|-----BEGIN)/i;
for (const f of bruFiles) {
  const text = readFileSync(join(bruDir, f), 'utf8');
  check(`bruno/${f} has no secret-like value`, !secretLike.test(text));
  check(`bruno/${f} targets {{baseUrl}}`, text.includes('{{baseUrl}}'));
}
check('bruno/environments/local.bru defines baseUrl',
  readFileSync(join(bruDir, 'environments/local.bru'), 'utf8')
    .includes('baseUrl: http://127.0.0.1:8791'));

const server = await startEvidenceServer(0);
const base = `http://127.0.0.1:${server.address().port}`;
try {
  const get = async path => {
    const res = await fetch(base + path);
    return { status: res.status, body: await res.json() };
  };
  const health = await get('/health');
  check('GET /health ok', health.status === 200 && health.body.ok);
  const chain = await get('/evidence/chain');
  check('GET /evidence/chain verifies + tamper rejected',
    chain.body.ok && chain.body.tamperRejected &&
    chain.body.emptyChainRejected &&
    chain.body.verdicts.join('->') === 'OPEN->SEALED');
  const surfaces = await get('/evidence/surfaces');
  check('GET /evidence/surfaces SEALED 21/21, each surface verified',
    surfaces.body.ok && surfaces.body.passed === 21 &&
    Object.values(surfaces.body.surfaces)
      .every(s => s === 'verified') &&
    surfaces.body.alternatePathOpenVerdict === 'OPEN');
  const shadow = await get('/evidence/shadow');
  check('GET /evidence/shadow app excluded, human/shadow block',
    shadow.body.ok &&
    shadow.body.appAccount.appAccountsExcluded
      .includes('LastDayProof') &&
    shadow.body.shadowDuplicate.confidence === 'high');
  const resurrection = await get('/evidence/resurrection');
  check('GET /evidence/resurrection RESURRECTED + control STILL_SEALED',
    resurrection.body.ok &&
    resurrection.body.verdict === 'RESURRECTED' &&
    resurrection.body.stillSealedControl === 'STILL_SEALED');
  const incomplete = await get('/evidence/incomplete');
  check('GET /evidence/incomplete UNVERIFIED, never SEALED',
    incomplete.body.ok &&
    incomplete.body.missingSessionsVerdict === 'UNVERIFIED' &&
    incomplete.body.proofExpiredVerdict === 'UNVERIFIED');
  // Every endpoint above must have a Bruno request file.
  const collectionText = bruFiles
    .map(f => readFileSync(join(bruDir, f), 'utf8')).join('\n');
  for (const path of ['/health', '/evidence/chain', '/evidence/surfaces',
      '/evidence/shadow', '/evidence/resurrection',
      '/evidence/incomplete'])
    check(`bruno collection covers ${path}`,
      collectionText.includes(`{{baseUrl}}${path}`));
} finally {
  server.close();
}
const ok = checks.every(c => c.ok);
console.log(JSON.stringify({ ok,
  passed: checks.filter(c => c.ok).length, total: checks.length,
  note: 'Node runner executing the Bruno collection checks; ' +
    'Bruno CLI itself is optional (bru run bruno --env local)',
  checks }, null, 2));
if (!ok) process.exit(1);
