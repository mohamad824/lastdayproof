# Independent Audit Report — LastDayProof (19 Dec 2026)

Base commit audited: 705285d. Pipeline: .github/workflows/audit.yml
(push/PR: npm ci, npm test, Gitleaks, OSV-Scanner, Semgrep, CodeQL).

## Static Security Audit
- Gitleaks 8.24.3 (local, full history): no leaks found.
- Semgrep: 0 findings (83 rules, prior run 19 Dec; CI re-runs p/javascript + p/security-audit).
- OSV-Scanner 2.2.4: 19 known vulns in 10 transitive packages (1 critical, 9 high),
  almost all dev-only via @forge/cli; none imported directly by app source.
  Fix requires upstream Forge/Atlaskit updates. CI re-runs OSV (continue-on-error).
- CodeQL: database creation proven locally; query-pack download blocked by egress
  proxy locally, so local CodeQL results are NOT claimed. CI runs CodeQL analyze.

## Authorization Audit
Cross-user matrix in test/adversarial.test.js + test/auth.test.js: stranger,
anonymous, empty and near-miss principals cannot inspect, overwrite or register
over another record; unauthorized/unregistered checks write NO receipt and do
not mutate the chain (append spy = 0).

## Cryptographic Audit
Hash-chain tamper (verdict/exitId/checkedAt mutation, forged receiptHash),
replay mismatch, signed-evidence forgery matrix (payload tamper, digest swap,
unknown connector, stale replay, wrong subject, wrong surface) all rejected.
Hash-chain proves receipt integrity/order, NOT source truth (demo scenario
receipt-valid-source-wrong).

## Adversarial Audit
44 automated scenarios (test/adversarial.test.js): every surface reopening,
every critical-surface exclusion, missing/invalid/future/stale evidence,
unbound identity, SoD breach, forged status, unsigned external claim, empty
inventory without completeness, bogus/empty scope, tamper, replay, forgery,
secret stripping, resurrection. Audit found and fixed one real bug: a surface
claiming status=verified while access=active could seal; engine now fails it.
Full suite: 150/150 tests pass.

## Reproducibility Audit
Fresh clone of the public repo: code tests pass. package-lock.json committed
19 Dec 2026; CI runs npm ci for exact-version reproducibility.
Forge build/deploy is not in CI (needs Atlassian credentials); app deployed
v4.10.0 dev+prod, installations up-to-date (docs/EVIDENCE.md).

## Honest limits
MCP authenticated tools/list unproven; no real IdP connector run (no
credentials); session/credential/delegated proof needs signed connector
evidence; revocation is a Jira comment request, not automatic revocation.

## Sync 19 Dec 2026

Production v4.10.0 deployed; repo v4.11.0 deploy pending; 150/150 tests. Three distinct screenshot state cards
in docs/screenshots/ (hash-distinct, DEMO-SCENARIO labelled); docs
consistency guard `npm run check:docs` runs blocking in CI.

## Sync 19 Dec 2026 (evening, v4.10.0)
Admin API connector fixed to documented data[]/links.next/user{}/ALLOWED
shape (old mapper dropped real tokens: false-empty risk), --check mode,
org discovery, malformed-page refusal; live test-group revocation proof
added (site-admin, principal-only, cleanup always); session/device API
boundary stated in UI/README/CONNECTORS. No org API key or IdP credentials
in this environment: no real Admin/IdP run claimed.

## Sync 19 Dec 2026 (later, repo v4.11.0, deploy pending)
Live test-group proof strengthened: dual independent read-backs
(principal groups + group members, before/after), in-flow group delete,
final absent read, and a hash-chained receipt per run on the dedicated
EXIT-TEST-GROUP-PROOF chain (VERIFIED-REVOKED/UNVERIFIED, never SEALED,
principal hashed, tamper breaks the chain — unit-tested). Admin API
preflight re-run 19 Dec 2026 19:25 WIB: connector --check exit 2, all
org-admin env absent; unauthenticated GET /admin/v1/orgs returned HTTP
401 Unauthorized (no data, no credential used or claimed). No Forge
login credential is present in this build session (forge whoami:
NOT_LOGGED_IN), so v4.11.0 is repo-only until deployed with the owner's
Forge credential; production remains v4.10.0 with the proof button live.
Tenant receipt documentation template + click runbook: docs/EVIDENCE.md.
