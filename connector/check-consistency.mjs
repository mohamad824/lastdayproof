#!/usr/bin/env node
// Stale-claim guard: README/AUDIT current-state claims must match package.json
// and screenshots must be distinct state cards.
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
export function checkConsistency(root = process.cwd()) {
  const read = p => readFileSync(join(root, p), 'utf8');
  const pkg = JSON.parse(read('package.json'));
  const readme = read('README.md'); const audit = read('docs/AUDIT-REPORT.md');
  const problems = [];
  if (!readme.includes(`production v${pkg.version}`)) problems.push(`README production version != package ${pkg.version}`);
  if (!audit.includes(`Production v${pkg.version}`)) problems.push(`AUDIT-REPORT production version != package ${pkg.version}`);
  const claims = [...readme.matchAll(/(\d+)\/(\d+) tests/g)].map(m => m[1]);
  if (!claims.length || new Set(claims).size !== 1) problems.push(`README test claims inconsistent: ${claims.join(',')}`);
  if (!readme.includes('check:docs')) problems.push('README missing check:docs guard mention');
  const shots = readdirSync(join(root, 'docs/screenshots')).filter(f => f.endsWith('.png')).sort();
  const hashes = shots.map(f => createHash('sha256').update(readFileSync(join(root, 'docs/screenshots', f))).digest('hex'));
  if (shots.length < 3 || new Set(hashes).size !== shots.length) problems.push('screenshots missing or duplicate');
  return { ok: problems.length === 0, problems, version: pkg.version, testClaim: claims[0] || null, screenshots: shots.length };
}
if (process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname)) {
  const r = checkConsistency(process.argv[2] || process.cwd());
  console.log(JSON.stringify(r, null, 2));
  if (!r.ok) process.exit(1);
}
