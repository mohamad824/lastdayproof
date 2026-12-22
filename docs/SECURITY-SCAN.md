# Security scan

## Current state (22 Dec 2026, production v5.20.0 / development v5.4.0)

Current deployed state: production **v5.20.0** deployed 22 Dec 2026
(development **v5.4.0**, installations Up-to-date, major 5) carries
the security-scan fix pass below and the deployed fail-closed
tagline qualifier (commit `278c6a0`; manifest descriptions shortened
so forge lint passes). Latest recorded scan state: **CodeQL 0 open alerts**
(14 fixed, 8 dismissed as false positive with written triage),
**OSV 0 vulnerabilities** (`No issues found`, 910 packages scanned),
Gitleaks `no leaks found`, Semgrep 0 findings.
Current suite: 321/321 tests. GitHub Actions re-runs Gitleaks, OSV-Scanner,
Semgrep, and CodeQL on every push/PR; the dated sections below are
the historical ladder (19 Dec local state -> 21 Dec pre-fix CI state
-> fix pass -> deploy v5.18.0 -> shadow-regression deploy v5.19.0
-> tagline-qualifier deploy v5.20.0),
kept with their at-the-time counts and verdicts.

## Historical pre-fix state (21 Dec 2026, CI run 50760179642, commit d511388, production v5.17.0)

GitHub Actions `Independent Audit Pipeline`, job `audit`, completed
with conclusion success — but the scan was **not clean at the time**
(superseded by the fix pass below):

- Gitleaks 8.24.3: `no leaks found`. Caveat: the CI action ran with
  `--log-opts=-1`, so CI scans only the latest commit per push; the
  full-history local scan below is dated 19 Dec history.
- Semgrep 1.36.0 (`p/javascript p/security-audit`):
  `Found 0 findings (0 blocking) from 292 rules` (29 files skipped
  by ignore patterns).
- CodeQL: analyze step success; the analysis for commit `d511388`
  reports **13 open alerts**, all high security severity:
  5× `js/insufficient-password-hash` (SHA-256/HMAC for
  receipt/evidence integrity, not password storage),
  5× `js/incomplete-url-substring-sanitization` (`includes()`
  site-name checks in `connector/check-consistency.mjs`, not a URL
  trust decision), 3× `js/clear-text-logging` (operator-CLI stdout:
  attestation public key + signature with private key discarded,
  OAuth authorize URL without verifier/secret/token, signed
  token-metadata evidence without token values). Triage recorded in
  `docs/AUDIT-REPORT.md`; the alerts remained open at that time and
  were closed by the fix pass below (final state: 0 open).
- OSV-Scanner 2.2.4 (continue-on-error in CI, so a success
  conclusion does not mean clean): 28 known vulnerabilities in 12
  packages (2 Critical, 17 High, 8 Medium, 1 Low), almost all
  dev-only transitive via `@forge/cli`; `prosemirror-view`
  1.41.5/1.41.9 via `@forge/react`/`@atlaskit`. No vulnerable
  package was imported by app source directly; at the time fixing
  was expected to require upstream Forge/Atlaskit updates (nested
  exact-pin overrides were tried and reverted, 19 Dec) — the fix
  pass below instead pinned fixed releases via tested npm overrides
  (OSV 28 -> 0).
- Local `semgrep`/`gitleaks`/`codeql`/`osv-scanner` were not
  installed in the audit environment on 21 Dec and no global
  install was done; local scan results are not claimed for 21 Dec.
  CI is the evidence.

## Fix pass (21 Dec 2026, deployed in production v5.18.0, carried through v5.19.0, historical, into current production v5.20.0)

Owner-approved remediation of the 13 CodeQL alerts + 28 OSV
vulnerabilities above, by code/dependency fixes first (full table in
docs/AUDIT-REPORT.md, "Security-scan fixes"):

- Password storage: local test IdP passwords moved from salted
  SHA-256 to scrypt (N=16384, r=8, p=1, per-user salt, timing-safe
  compare). Receipt/evidence SHA-256 renamed `integrityDigest` —
  integrity over secret-stripped metadata, not password storage.
- URL checks: `includes()` site/video claim checks replaced with
  `new URL()` exact-hostname allowlist + exact bare-host token
  matching; lookalike hosts/paths rejected by adversarial tests.
- Clear-text logging: operator prints pass through
  `connector/redact.mjs` (secret/state/code/challenge/token fields
  redacted); the OAuth authorize URL (state+challenge) is written
  to a 0600 file instead of stdout, which shows a redacted URL.
- Dependencies: @babel patch updates within semver plus npm
  overrides pinning every OSV-listed package to a fixed release
  (cross-spawn 7.1.2, css-what 8.1.0, diff 8.0.4, minimatch
  11.0.18 deduped, prosemirror-view 1.42.3, semver 6.3.2/7.8.6,
  terser 5.51.4, uuid 11.1.1, websocket-driver 0.8.3).
- Tests: suite after the fix pass 321/321 tests (7 new security-scan
  regression tests; still the current count). Local `npm audit`
  blocked by egress proxy
  (403 policy_denied); after-state verified by CI re-scan.
- **After-state (CI run 50767344414, commit `58aec05`, success):**
  OSV-Scanner `No issues found` (910 packages scanned) — **28 -> 0
  vulnerabilities**. Gitleaks `no leaks found`; Semgrep step
  success. CodeQL: 12 of the original 13 alerts are `fixed`
  (5 URL-substring, 3 clear-text-logging, 4 password-hash incl. the
  real scrypt fix); the remaining original alert (#3, HMAC-SHA256
  signature verification in `src/core/detectors.js`) plus two
  re-located integrity-digest alerts (#15 engine `integrityDigest`,
  #16 detectors `payloadDigest`) are proven false positives — no
  password or credential value is hashed; `apiTokens` is
  surface metadata, token values never enter the record, and a
  fast deterministic digest/HMAC is the correct primitive for
  publicly recomputable receipt integrity / message
  authentication. Those three are dismissed on GitHub as
  `false positive` with that written reason. The fix pass also
  initially introduced `js/incomplete-sanitization` +
  `js/incomplete-hostname-regexp` alerts on the new exact-host
  regex; the host is now fully regex-escaped and re-scanned
  (CI run 50768332545, commit `4722ebb`, success; OSV again
  `No issues found`, Gitleaks no leaks). The incomplete-sanitization
  alert is `fixed`; the five hostname-regexp alerts (#18-#22)
  persisted despite full escaping and are dismissed on GitHub as
  proven false positives with the written reason above (exact-host
  allowlist + escaped bare-host matching + adversarial tests).
  **Final CodeQL state: 0 open alerts (14 fixed, 8 dismissed as
  false positive with written triage).**

## Deploy (21 Dec 2026 — historical v5.18.0, superseded by v5.19.0 and current v5.20.0)

The fix pass above was deployed 21 Dec 2026 from commit `2fb1e9a`:
production v5.17.0 -> **v5.18.0**, development v5.2.0 -> **v5.3.0**,
same source, minor version, scope unchanged, forge lint no issues;
the dependency overrides bundled cleanly in the Forge deploy. All 3
installations Up-to-date (major 5): production
mzul7734.atlassian.net + one-atlas-h3p9x.atlassian.net, development
freshmandate.atlassian.net. Manifest, scopes, installation link, and
video unchanged. The post-deploy CI re-scan is the item-4 retest
reported with the deploy. Superseded the same day by the
shadow-regression fix deploy: production v5.18.0 -> **v5.19.0**
(historical), development v5.3.0 -> **v5.4.0** (commit `331c920`,
same source, scope/manifest/installation link/video unchanged,
installations Up-to-date), carrying these scan fixes; superseded
22 Dec 2026 by production **v5.20.0** (tagline qualifier deployed,
manifest descriptions shortened for forge lint, installations
Up-to-date, major 5) — that is the current state at the top of
this file.

## Historical (19 Dec 2026)

- Gitleaks 8.24.3: 47 commits scanned at scan time (historical count;
  later commits are covered by the CI Gitleaks step on every push), no
  leaks found. FreshMandate: 12 commits at scan time, no leaks.
- Semgrep (p/javascript + p/security-audit, 83 rules, 29 files both apps): 0 findings.
- OSV-Scanner 2.2.4: 19 known vulnerabilities in 10 transitive packages (1 critical, 9 high), almost all dev-only via @forge/cli; prosemirror-view via @forge/react/@atlaskit. Overrides were tried and reverted: nested exact pins in @atlaskit packages conflict, so fixing requires upstream Forge/Atlaskit updates. No vulnerable package is imported by app source directly.
- OWASP ZAP 2.16.1 quick scan of own privacy pages (lastdayproof-privacy, freshmandate-privacy): 0 alerts. Forge app UI itself runs inside Atlassian and was not ZAP-scanned.
- CodeQL 2.23.2: JavaScript database created successfully; query pack download blocked by egress proxy (UnknownHostException), so local CodeQL analysis results were NOT claimed on 19 Dec. Superseded by the CI CodeQL analyses and fix pass above.
