# Security scan (19 Dec 2026)

- Gitleaks 8.24.3: 47 commits scanned at scan time (historical count;
  later commits are covered by the CI Gitleaks step on every push), no
  leaks found. FreshMandate: 12 commits at scan time, no leaks.
- Semgrep (p/javascript + p/security-audit, 83 rules, 29 files both apps): 0 findings.
- OSV-Scanner 2.2.4: 19 known vulnerabilities in 10 transitive packages (1 critical, 9 high), almost all dev-only via @forge/cli; prosemirror-view via @forge/react/@atlaskit. Overrides were tried and reverted: nested exact pins in @atlaskit packages conflict, so fixing requires upstream Forge/Atlaskit updates. No vulnerable package is imported by app source directly.
- OWASP ZAP 2.16.1 quick scan of own privacy pages (lastdayproof-privacy, freshmandate-privacy): 0 alerts. Forge app UI itself runs inside Atlassian and was not ZAP-scanned.
- CodeQL 2.23.2: JavaScript database created successfully; query pack download blocked by egress proxy (UnknownHostException), so CodeQL analysis results are NOT claimed.
