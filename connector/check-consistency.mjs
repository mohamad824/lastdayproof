#!/usr/bin/env node
// Stale-claim guard: README/AUDIT current-state claims must match package.json
// and screenshots must be distinct state cards.
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

// Exact-host / exact-URL claim checks (21 Dec 2026, CodeQL
// js/incomplete-url-substring-sanitization). A site or video claim in
// the docs counts only when a parsed URL's hostname matches exactly
// (allowlist) or a bare hostname token matches exactly with host-token
// boundaries. Lookalikes never count: evil-<host>, <host>.evil.example,
// <host>@evil.example (userinfo), evil.example/<host> (path), or a
// video URL on a lookalike host / with a different path.
const URL_IN_TEXT = /https?:\/\/[^\s)\]>"'`]+/gi;
export function hasExactHost(text, host) {
  const wanted = host.toLowerCase();
  const urls = String(text).match(URL_IN_TEXT) || [];
  for (const raw of urls) {
    try {
      const u = new URL(raw.replace(/[.,;:]+$/, ''));
      if (!u.username && !u.password && u.hostname.toLowerCase() === wanted)
        return true;
    } catch { /* unparseable URL candidate: not a claim */ }
  }
  // Bare hostname mentions: strip URLs first so a host appearing only
  // in a URL path/query/userinfo cannot count, then require exact
  // token equality with boundaries that reject lookalike prefixes,
  // suffix domains, userinfo (@), and path embedding (/).
  const bare = String(text).replace(URL_IN_TEXT, ' ');
  // Escape every regex metacharacter in the host (dots included) so
  // the pattern can only match the exact hostname, never a lookalike.
  const escapedHost = wanted.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const token = new RegExp(
    `(?<![A-Za-z0-9.@/-])${escapedHost}(?![A-Za-z0-9@-])(?!\\.[A-Za-z0-9])`, 'i');
  return token.test(bare);
}
export function hasExactUrl(text, expected) {
  const want = new URL(expected);
  for (const raw of String(text).match(URL_IN_TEXT) || []) {
    try {
      const u = new URL(raw.replace(/[.,;:]+$/, ''));
      if (u.protocol === want.protocol && !u.username && !u.password &&
          u.hostname.toLowerCase() === want.hostname.toLowerCase() &&
          u.pathname === want.pathname)
        return true;
    } catch { /* unparseable URL candidate: not a claim */ }
  }
  return false;
}

export function checkConsistency(root = process.cwd()) {
  const read = p => readFileSync(join(root, p), 'utf8');
  const pkg = JSON.parse(read('package.json'));
  const readme = read('README.md'); const audit = read('docs/AUDIT-REPORT.md');
  const evidence = read('docs/EVIDENCE.md');
  const problems = [];
  // Repo version and deployed production version are separate claims: the
  // deployed version is declared once in EVIDENCE.md and README/AUDIT must
  // match it; the current security fixes must be stated as deployed in
  // that production version (21 Dec 2026), never left as deploy pending.
  const deployed = evidence.match(/Deployed production version: ([0-9.]+)/)?.[1];
  if (!deployed) problems.push('EVIDENCE.md missing "Deployed production version: X.Y.Z"');
  if (deployed && !readme.includes(`production v${deployed} deployed`))
    problems.push(`README production version != deployed ${deployed}`);
  if (deployed && !audit.includes(`Production v${deployed}`))
    problems.push(`AUDIT-REPORT production version != deployed ${deployed}`);
  if (!readme.includes(`repo v${pkg.version}`))
    problems.push(`README repo version != package ${pkg.version}`);
  if (deployed &&
      !(readme.includes(`deployed in production v${deployed}`) &&
        evidence.includes(`deployed in production v${deployed}`)))
    problems.push(`security fixes not stated as deployed in production v${deployed} in README+EVIDENCE`);
  if (readme.includes('deploy pending') || evidence.includes('deploy pending'))
    problems.push('stale deploy-pending claim in README/EVIDENCE current state');
  // Current test claim is the explicit "Current suite: N/N tests"
  // marker; dated historical sections keep at-the-time counts.
  const claims = [...readme.matchAll(/Current suite: (\d+)\/(\d+) tests/g)]
    .map(m => m[1]);
  if (!claims.length || new Set(claims).size !== 1)
    problems.push(`README current-suite claims inconsistent: ${claims.join(',')}`);
  if (!readme.includes('check:docs')) problems.push('README missing check:docs guard mention');
  // Authenticated external MCP tools/list PROVEN 21 Dec 2026 on
  // mzul7734.atlassian.net (exactly 4 tools); README+EVIDENCE must keep
  // stating the proven claim with its site, never silently drop it.
  if (!/authenticated[^.]*tools\/list[^.]*PROVEN/i.test(readme) || !hasExactHost(readme, 'mzul7734.atlassian.net'))
    problems.push('README must state authenticated MCP tools/list PROVEN on mzul7734');
  if (!/authenticated[^.]*tools\/list[^.]*PROVEN/i.test(evidence) || !hasExactHost(evidence, 'mzul7734.atlassian.net'))
    problems.push('EVIDENCE.md must state authenticated MCP tools/list PROVEN on mzul7734');
  // Current-state claims must not regress to pre-receipt / pre-video wording,
  // and the recorded live receipt + demo video must stay in sync everywhere.
  const connectors = read('docs/CONNECTORS.md');
  const receipt = 'ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac';
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence], ['AUDIT-REPORT', audit], ['CONNECTORS', connectors]])
    if (!text.includes(receipt) || !text.includes('VERIFIED-REVOKED'))
      problems.push(`${name} missing live VERIFIED-REVOKED receipt ${receipt}`);
  // The recorded run must stay fully specified everywhere: exact throwaway
  // group, OPEN-before/verified-after sequence, and the surfaces that
  // remain UNVERIFIED (the receipt proves groups only).
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence], ['AUDIT-REPORT', audit], ['CONNECTORS', connectors]]) {
    if (!text.includes('lastdayproof-test-20261219124615'))
      problems.push(`${name} missing live test group name`);
    for (const surface of ['sessionsDevices', 'apiTokens', 'automation', 'credentialExposure', 'delegatedAccess'])
      if (!text.includes(surface)) problems.push(`${name} missing UNVERIFIED surface ${surface}`);
  }
  if (!/before[^.]*OPEN/i.test(evidence) || !/after[^.]*verified/i.test(evidence))
    problems.push('EVIDENCE missing before=OPEN / after=verified sequence');
  // Alternate-path demo sequence must stay documented with its honest
  // UNVERIFIED ceiling; a revocation request is never proof of revocation.
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence]])
    for (const key of ['alternate-path-open', 'alternate-path-resurrected',
        'alternate-path-revoked', 'alternate-path-revoked-unverified'])
      if (!text.includes(key)) problems.push(`${name} missing alternate-path scenario ${key}`);
  if (!/request is not proof/i.test(readme))
    problems.push('README missing revocation-request-is-not-proof statement');
  // Per-surface honesty: each of the five external surfaces must be stated
  // UNVERIFIED live (not just collectively) in README/EVIDENCE/CONNECTORS/UI,
  // and alternate-path Step 2 SEALED must stay labelled demo-scenario only.
  const frontend = read('src/frontend/index.jsx');
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence],
      ['CONNECTORS', connectors], ['frontend', frontend]])
    for (const surface of ['sessionsDevices', 'apiTokens', 'automation',
        'credentialExposure', 'delegatedAccess'])
      if (!new RegExp(`${surface}[^\\n]*UNVERIFIED live|${surface} — live UNVERIFIED`).test(text))
        problems.push(`${name} missing per-surface live UNVERIFIED for ${surface}`);
  // Live SEALED 21/21 proven 21 Dec 2026 for a labelled test leaver
  // only (zero live sessions, test-manager, receipt d688b5f9…): every
  // current-state surface must carry that scope and the
  // no-real-employee qualifier; Step 2 stays demo-scenario only.
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence], ['frontend', frontend]])
    if (!/Step 2 SEALED[^.]*demo-scenario only|SEALED \(21\/21, demo only\)|demo-scenario only\)/.test(text) ||
        !/labelled test leaver only/i.test(text) ||
        !/zero live sessions/i.test(text) ||
        !/no real employee has been SEALED/i.test(text) ||
        !text.includes('d688b5f9'))
      problems.push(`${name} missing Step-2-demo-only / scoped live-SEALED test-person statement`);
  if (!evidence.includes('test/frontend-click.test.js') ||
      !/not.*click-verified in the\s+live tenant/i.test(evidence))
    problems.push('EVIDENCE missing headless-click-test scope / live-click-not-verified statement');
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence], ['AUDIT-REPORT', audit]])
    if (!hasExactUrl(text, 'https://youtu.be/2-czriFG4Gk')) problems.push(`${name} missing demo video link`);
  // Real IdP/Admin run must stay explicitly unproven until credentials exist.
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence], ['AUDIT-REPORT', audit]])
    if (!/real IdP[^\n]*(not proven|unproven|no real-IdP|not claimed|no real IdP)/i.test(text) &&
        !/no real IdP connector run/i.test(text) &&
        !/no real-IdP run/i.test(text))
      problems.push(`${name} missing explicit real-IdP-unproven statement`);
  // Local test IdP proof must stay labelled as such everywhere it is
  // claimed: a local run never upgrades a live surface or reads as a
  // production Okta/Entra/Google run.
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence],
      ['AUDIT-REPORT', audit], ['CONNECTORS', connectors]])
    if (!text.includes('local-test-idp') ||
        !/not production Okta/i.test(text))
      problems.push(`${name} missing local-test-idp / not-production-Okta label`);
  if (!evidence.includes('connector/idp/run-local-proof.mjs') ||
      !evidence.includes('EXIT-IDP-REVOCATION-PROOF'))
    problems.push('EVIDENCE missing local IdP proof command / receipt chain');
  // Access Resurrection Detector must stay documented as temporal and
  // fail-closed, with never-revoked distinguished from resurrection and
  // the local-test-idp label attached to its end-to-end run.
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence],
      ['CONNECTORS', connectors]])
    if (!text.includes('Access Resurrection Detector') ||
        !/never-revoked/i.test(text) ||
        !text.includes('proof:resurrection-local'))
      problems.push(`${name} missing Access Resurrection Detector / never-revoked / proof:resurrection-local documentation`);
  // Checklist honesty (20 Dec 2026): clean-site install claim must stay
  // identical everywhere it is made (brand-new mzul7734 site, major 5,
  // not an empty tenant), the checklist proof runner must stay documented,
  // and unqualified "all/every access revoked" phrasing must never return
  // to README/docs/skill — SEALED is scoped and demo-only live today.
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence]])
    if (!hasExactHost(text, 'mzul7734.atlassian.net') ||
        !/brand-new/.test(text) || !/clean-site/i.test(text))
      problems.push(`${name} missing consistent clean-site (brand-new mzul7734.atlassian.net) claim`);
  if (!hasExactHost(evidence, 'mzul7734.atlassian.net') ||
      !/not an empty tenant/.test(evidence))
    problems.push('EVIDENCE clean-site claim must keep not-an-empty-tenant qualifier');
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence]])
    if (!text.includes('proof:checklist'))
      problems.push(`${name} missing checklist proof runner (proof:checklist)`);
  const skill = read('skills/last-day-proof/SKILL.md');
  const banned = ['SEALED** (every surface revoked)',
    'LastDayProof proves it', 'proves every access died',
    'all access is revoked', 'every access is revoked',
    'all access has been revoked', 'fully revoked live'];
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence],
      ['AUDIT-REPORT', audit], ['CONNECTORS', connectors], ['SKILL', skill]])
    for (const b of banned)
      if (text.toLowerCase().includes(b.toLowerCase()))
        problems.push(`${name} unqualified overclaim phrase: ${b}`);
  if (!/UNVERIFIED/.test(skill) ||
      !/never claim all access revoked unless the verdict is SEALED/.test(skill))
    problems.push('SKILL.md missing UNVERIFIED / never-claim-all-revoked qualifier');
  // Tagline scope (22 Dec 2026): the unqualified "every access" tagline
  // must never return to any user-facing surface (manifest agent/rovo
  // descriptions + prompt, frontend, skill, package description, source
  // headers, e2e expectation). Every surface carries the bounded
  // fail-closed wording instead: SEALED only when every critical-baseline
  // surface in scope is verified revoked; unproven is UNVERIFIED, alive
  // is OPEN. README keeps the short title only with its fail-closed
  // qualifier blockquote immediately under it. Whitespace is normalized
  // so a line-wrapped recurrence cannot slip past.
  const norm = s => String(s).replace(/\s+/g, ' ');
  const taglineSurfaces = [
    ['manifest.yml', read('manifest.yml')],
    ['frontend', frontend],
    ['SKILL', skill],
    ['package.json description', pkg.description || ''],
    ['src/index.js', read('src/index.js')],
    ['src/core/engine.js', read('src/core/engine.js')],
    ['e2e spec', read('e2e/lastdayproof.spec.mjs')],
  ];
  for (const [name, text] of taglineSurfaces) {
    const flat = norm(text);
    if (/prove every access died/i.test(flat) ||
        /every access is proven dead/i.test(flat) ||
        /departed-employee access died/i.test(flat))
      problems.push(`${name} unqualified every-access tagline`);
    if (!/critical-baseline/.test(flat) || !/in scope/.test(flat) ||
        !/UNVERIFIED/.test(flat) || !/\bOPEN\b/.test(flat))
      problems.push(`${name} missing bounded fail-closed tagline qualifier (critical-baseline / in scope / UNVERIFIED / OPEN)`);
  }
  for (const [name, text] of [['manifest.yml', taglineSurfaces[0][1]],
      ['frontend', frontend], ['SKILL', skill]])
    if (!/SEALED only when (every critical-baseline surface|each surface) in scope is verified revoked/.test(norm(text)) &&
        !/SEALED only when in-scope critical surfaces are verified revoked/.test(norm(text)))
      problems.push(`${name} missing SEALED-only-when-verified-revoked tagline qualifier`);
  if (/Prove every access died on the last day/.test(readme) &&
      !/Tagline, fail-closed: "every access" is proven only when every >? ?critical-baseline surface in scope is verified revoked/.test(norm(readme)))
    problems.push('README short tagline title without its fail-closed qualifier blockquote');
  // Auth0 honesty (21 Dec 2026): kit + Enterprise boundary documented in
  // README+CONNECTORS+EVIDENCE; the live VERIFIED-REVOKED run must keep
  // its zero-live-sessions scope so it never reads as a live session died.
  for (const [name, text] of [['README', readme], ['CONNECTORS', connectors],
      ['EVIDENCE', evidence]])
    if (!text.includes('auth0-free-tenant-kit') ||
        !/Enterprise-plan|Enterprise entitlements|Enterprise-plan only/.test(text))
      problems.push(`${name} missing Auth0 kit / Enterprise boundary label`);
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence]])
    if (!text.includes('VERIFIED-REVOKED') ||
        !/zero live sessions/.test(text) ||
        !/no real employee has been SEALED/.test(text))
      problems.push(`${name} missing Auth0 live-run scope (VERIFIED-REVOKED / zero live sessions / no real employee SEALED)`);
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence],
      ['CONNECTORS', connectors]])
    if (!text.includes('auth0-four-surfaces') ||
        !/READY 5\/5/.test(text) ||
        !/no real employee has been SEALED/.test(text))
      problems.push(`${name} missing Auth0 four-surface READY 5/5 scope`);
  const stale = ['tenant receipt pending', 'receipt is still NOT claimed', 'not claimed before that click', 'record verbatim after the UI click',
    'as supporting evidence', 'verified live UI states', 'draft for distribution', '40 attack scenarios'];
  const privacy = read('docs/PRIVACY.md');
  const adversarial = read('test/adversarial.test.js');
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence], ['AUDIT-REPORT', audit], ['CONNECTORS', connectors], ['PRIVACY', privacy], ['adversarial.test.js', adversarial]])
    for (const s of stale) if (text.includes(s)) problems.push(`${name} stale claim: ${s}`);
  // Every "Current suite:" marker in any doc (incl. TESTING/SECURITY-SCAN)
  // must agree; dated historical counts use "Suite at the time" wording,
  // never the current marker (a 313/313 historical marker once slipped
  // past this guard via a line break + TESTING not being scanned).
  const testingDoc = read('docs/TESTING.md');
  const securityScan = read('docs/SECURITY-SCAN.md');
  const allClaims = [readme, audit, evidence, testingDoc, securityScan]
    .flatMap(t => [...t.matchAll(/Current suite: (\d+)\/(\d+) tests/g)]
      .map(m => m[1]));
  if (allClaims.length < 3 || new Set(allClaims).size !== 1)
    problems.push(`current-suite claims inconsistent across docs: ${allClaims.join(',')}`);
  // Any "current production vX.Y.Z" claim anywhere must equal the deployed
  // version declared in EVIDENCE.md; historical deploys keep dated wording.
  if (deployed)
    for (const [name, text] of [['README', readme], ['EVIDENCE', evidence],
        ['AUDIT-REPORT', audit], ['TESTING', testingDoc],
        ['SECURITY-SCAN', securityScan]])
      for (const m of text.matchAll(/current production v([0-9]+\.[0-9]+\.[0-9]+)/gi))
        if (m[1] !== deployed)
          problems.push(`${name} stale current production v${m[1]} != deployed ${deployed}`);
  // Testing entry points + CI jobs must stay documented/wired.
  const testing = read('docs/TESTING.md');
  for (const needle of ['test:e2e', 'verify:evidence', 'not live Atlassian',
      'security-regressions', 'test:adversarial', 'test:bruno', 'Bruno'])
    if (!testing.includes(needle))
      problems.push(`docs/TESTING.md missing ${needle}`);
  const workflow = read('.github/workflows/audit.yml');
  for (const needle of ['playwright', 'test:e2e', 'verify:evidence',
      'test:adversarial', 'test:bruno'])
    if (!workflow.toLowerCase().includes(needle))
      problems.push(`audit.yml missing CI step: ${needle}`);
  // Judge-simulation fixes (22 Dec 2026): the 5-minute quickstart with
  // expected counts stays at the top of README; the 22 Dec live SEALED
  // re-click receipt stays recorded in README+EVIDENCE and no
  // re-proof-pending wording returns; Playwright never reuses an
  // existing harness server; proof:checklist reports authenticated
  // MCP tools/list as PROVEN (21 Dec 2026, 4 tools), never NOT proven.
  const readmeTop = readme.slice(0, 2500);
  for (const needle of ['npm ci', 'npm test', '321/321',
      'test:adversarial', '6/6', 'test:bruno', '25/25', 'test:e2e',
      'Playwright 3/3', 'verify:evidence', '24/24'])
    if (!readmeTop.includes(needle))
      problems.push(`README top quickstart missing ${needle}`);
  const reclickReceipt =
    '792fc213718501a90d0f839080708682649968c3930fdf9421bc5e1ed3986daf';
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence]]) {
    if (!text.includes(reclickReceipt) ||
        !text.includes('2026-12-21T23:09:56.929Z') ||
        !/SEALED 21\/21/.test(text))
      problems.push(`${name} missing 22 Dec 2026 live SEALED re-click receipt/checkedAt`);
    for (const stalePhrase of ['re-click is still needed',
        'still needs a live browser re-click',
        'never claimed for a live person yet'])
      if (text.includes(stalePhrase))
        problems.push(`${name} stale re-proof-pending claim: ${stalePhrase}`);
  }
  const playwrightConfig = read('playwright.config.mjs');
  if (!playwrightConfig.includes('reuseExistingServer: false') ||
      playwrightConfig.includes('reuseExistingServer: !process.env.CI'))
    problems.push('playwright.config.mjs must set reuseExistingServer: false');
  const checklistProof = read('connector/run-checklist-proof.mjs');
  if (checklistProof.includes('NOT proven (browser consent pending)') ||
      !checklistProof.includes('PROVEN 21 Dec 2026'))
    problems.push('proof:checklist must report authenticated MCP tools/list PROVEN 21 Dec 2026');
  // Final-state lock (22 Dec 2026): the re-click receipt, tagline
  // qualifier DEPLOYED in production v5.20.0 disclosure, and headline
  // counts must stay consistent in README+EVIDENCE+AUDIT; stale
  // numbers (320/320, production v5.18.0, production v5.19.0) may
  // appear only as labelled history, never as the current claim, and
  // the old not-deployed/token-revoked wording must not return.
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence],
      ['AUDIT-REPORT', audit]]) {
    if (!text.includes(reclickReceipt) ||
        !text.includes('2026-12-21T23:09:56.929Z') ||
        !/06:09 WIB/.test(text))
      problems.push(`${name} missing 22 Dec re-click receipt/checkedAt/time`);
    if (!text.includes('278c6a0') ||
        !/deployed in production v5\.20\.0/i.test(norm(text)) ||
        !/production v5\.20\.0 deployed 22 Dec 2026/i.test(norm(text)) ||
        !/installations Up-to-date/i.test(norm(text)))
      problems.push(`${name} missing tagline deployed disclosure (278c6a0 / deployed in production v5.20.0 / 22 Dec 2026 / Up-to-date)`);
    for (const staleTagline of ['still carries the older wording',
        'token was revoked', 'repo-only, not deployed',
        'qualifier is repo-only', 'wording change is **not deployed**'])
      if (norm(text).toLowerCase().includes(staleTagline.toLowerCase()))
        problems.push(`${name} stale tagline not-deployed claim: ${staleTagline}`);
    for (const needle of ['321/321', 'Playwright 3/3', '24/24',
        'CodeQL 0', 'OSV 0', 'exactly 4 tools', 'development v5.4.0'])
      if (!text.includes(needle) &&
          !(needle === 'development v5.4.0' && /development \*\*v5\.4\.0\*\*/.test(text)))
        problems.push(`${name} missing final-state claim: ${needle}`);
    for (const stalePhrase of ['still pending browser',
        're-click still pending', 're-proof-pending note stands',
        'SEALED live tetap BELUM', '320/320 tests. Current'])
      if (text.includes(stalePhrase))
        problems.push(`${name} stale final-state claim: ${stalePhrase}`);
  }
  // Historical-label rule: every 320/320, v5.18.0, or v5.19.0 mention
  // in README/docs must sit within 3 lines of a history marker
  // (historical / carried / superseded / at the time / ladder arrow
  // into v5.20.0), so an old number can never read as current.
  const historyMarker =
    /historical|carried|superseded|at the time|at-the-time|->|→/i;
  for (const [name, text] of [['README', readme], ['EVIDENCE', evidence],
      ['AUDIT-REPORT', audit], ['TESTING', testingDoc],
      ['SECURITY-SCAN', securityScan], ['CONNECTORS', connectors]]) {
    const lines = text.split('\n');
    lines.forEach((line, i) => {
      if (/320\/320|v5\.18\.0|v5\.19\.0/.test(line)) {
        const window = lines.slice(Math.max(0, i - 3), i + 4).join('\n');
        if (!historyMarker.test(window))
          problems.push(`${name}:${i + 1} unlabelled historical number: ${line.trim().slice(0, 100)}`);
      }
    });
  }
  const shots = readdirSync(join(root, 'docs/screenshots')).filter(f => f.endsWith('.png')).sort();
  const hashes = shots.map(f => createHash('sha256').update(readFileSync(join(root, 'docs/screenshots', f))).digest('hex'));
  if (shots.length < 3 || new Set(hashes).size !== shots.length) problems.push('screenshots missing or duplicate');
  return { ok: problems.length === 0, problems, version: pkg.version, deployedVersion: deployed || null, testClaim: claims[0] || null, screenshots: shots.length };
}
if (process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname)) {
  const r = checkConsistency(process.argv[2] || process.cwd());
  console.log(JSON.stringify(r, null, 2));
  if (!r.ok) process.exit(1);
}
