# Security scan

## Current state (21 Dec 2026, CI run 50760179642, commit d511388)

GitHub Actions `Independent Audit Pipeline`, job `audit`, completed
with conclusion success — but the scan is **not clean**:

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
  `docs/AUDIT-REPORT.md`; alerts remain open until dismissed/fixed
  on GitHub.
- OSV-Scanner 2.2.4 (continue-on-error in CI, so a success
  conclusion does not mean clean): 28 known vulnerabilities in 12
  packages (2 Critical, 17 High, 8 Medium, 1 Low), almost all
  dev-only transitive via `@forge/cli`; `prosemirror-view`
  1.41.5/1.41.9 via `@forge/react`/`@atlaskit`. No vulnerable
  package is imported by app source directly; fixing requires
  upstream Forge/Atlaskit updates (nested exact-pin overrides were
  tried and reverted, 19 Dec).
- Local `semgrep`/`gitleaks`/`codeql`/`osv-scanner` were not
  installed in the audit environment on 21 Dec and no global
  install was done; local scan results are not claimed for 21 Dec.
  CI is the evidence.

## Historical (19 Dec 2026)

- Gitleaks 8.24.3: 47 commits scanned at scan time (historical count;
  later commits are covered by the CI Gitleaks step on every push), no
  leaks found. FreshMandate: 12 commits at scan time, no leaks.
- Semgrep (p/javascript + p/security-audit, 83 rules, 29 files both apps): 0 findings.
- OSV-Scanner 2.2.4: 19 known vulnerabilities in 10 transitive packages (1 critical, 9 high), almost all dev-only via @forge/cli; prosemirror-view via @forge/react/@atlaskit. Overrides were tried and reverted: nested exact pins in @atlaskit packages conflict, so fixing requires upstream Forge/Atlaskit updates. No vulnerable package is imported by app source directly.
- OWASP ZAP 2.16.1 quick scan of own privacy pages (lastdayproof-privacy, freshmandate-privacy): 0 alerts. Forge app UI itself runs inside Atlassian and was not ZAP-scanned.
- CodeQL 2.23.2: JavaScript database created successfully; query pack download blocked by egress proxy (UnknownHostException), so local CodeQL analysis results were NOT claimed on 19 Dec. Superseded by the CI CodeQL analysis above.
