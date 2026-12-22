# Independent Audit Report — LastDayProof (19 Dec 2026)

Current state (22 Dec 2026): Production v5.20.0 deployed 22 Dec 2026
(development v5.4.0, installations Up-to-date, major 5);
Current suite: 321/321 tests; Playwright 3/3 (local harness, not live
Atlassian proof); evidence verifier 24/24; CodeQL 0 open alerts, OSV 0
vulnerabilities (docs/SECURITY-SCAN.md); authenticated MCP tools/list
PROVEN 21 Dec 2026 on mzul7734.atlassian.net, exactly 4 tools. Live
SEALED 21/21 was re-proven on the deployed v5.19.0 build (historical;
current production v5.20.0) by re-click
22 Dec 2026 06:09 WIB, receipt
`792fc213718501a90d0f839080708682649968c3930fdf9421bc5e1ed3986daf`,
checkedAt `2026-12-21T23:09:56.929Z` — labelled test leaver only
(suspended test account, Auth0 test artifacts with zero live
sessions, test-manager attestation, non-production tenant); no real
employee has been SEALED. The fail-closed tagline qualifier in repo
commit `278c6a0` is now deployed in production v5.20.0 (22 Dec 2026;
manifest agent/Rovo descriptions shortened so forge lint passes,
bounded qualifier kept). The sections below are a
dated historical ladder with at-the-time versions, counts, and
verdicts (19 Dec base audit -> 21 Dec v5.17.0 sync + 7-item checklist
-> security-scan fix pass deployed v5.18.0, historical, carried
through v5.19.0, historical, into current production v5.20.0); the
final section is the current state. Demo video (public, 3:15,
final, published 22 Dec 2026): https://youtu.be/2-czriFG4Gk (supersedes the earlier
video link in the dated sync sections below).
Base commit audited: 705285d. Pipeline: .github/workflows/audit.yml
(push/PR: npm ci, npm test, Gitleaks, OSV-Scanner, Semgrep, CodeQL).

## Static Security Audit (historical, 19 Dec 2026 — superseded, see current state above)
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
51 automated scenarios (test/adversarial.test.js): every surface reopening,
every critical-surface exclusion, missing/invalid/future/stale evidence,
unbound identity, SoD breach, forged status, unsigned external claim, empty
inventory without completeness, bogus/empty scope, tamper, replay, forgery,
secret stripping, resurrection, and the alternate-path sequence (main account revoked but shadow+delegated path alive -> OPEN/RESURRECTED; re-check SEALED only with every critical surface proven, otherwise UNVERIFIED; request/attestation/completeness-free claims and critical scope-out cannot seal). Audit found and fixed one real bug: a surface
claiming status=verified while access=active could seal; engine now fails it.
Full suite: 262/262 tests pass.

## Reproducibility Audit
Fresh clone of the public repo: code tests pass. package-lock.json committed
19 Dec 2026; CI runs npm ci for exact-version reproducibility.
Forge build/deploy is not in CI (needs Atlassian credentials); app deployed
v4.12.1 production 19 Dec 2026 21:40 WIB (Forge app version 5.2.0,
major 5), installations up-to-date (docs/EVIDENCE.md).

## Honest limits
MCP authenticated tools/list unproven; no real IdP connector run (no
credentials); session/credential/delegated proof needs signed connector
evidence; revocation is a Jira comment request, not automatic revocation.

## Sync 19 Dec 2026

Production v4.12.1 deployed 19 Dec 2026 21:40 WIB (Forge app version
5.2.0, major 5; see final sync below; earlier syncs in this file are
historical); repo v4.12.1; 262/262 tests. Three distinct screenshot state cards
in docs/screenshots/ (hash-distinct, DEMO-SCENARIO labelled); docs
consistency guard `npm run check:docs` runs blocking in CI.

## Sync 19 Dec 2026 (evening, v4.10.0)
Admin API connector fixed to documented data[]/links.next/user{}/ALLOWED
shape (old mapper dropped real tokens: false-empty risk), --check mode,
org discovery, malformed-page refusal; live test-group revocation proof
added (site-admin, principal-only, cleanup always); session/device API
boundary stated in UI/README/CONNECTORS. No org API key or IdP credentials
in this environment: no real Admin/IdP run claimed.

## Sync 19 Dec 2026 (later, repo v4.11.0, deploy pending — historical, superseded by the 19:41 WIB deploy sync below)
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

## Sync 19 Dec 2026 (19:41 WIB, v4.11.0 deployed)
Production v4.11.0 deployed (Forge app version 5.1.0, major 5):
development 2026-12-19T12:39:58Z Success, production
2026-12-19T12:41:18Z Success (`forge deploy list`). Install upgrade
checks on one-atlas-h3p9x.atlassian.net (production) and
freshmandate.atlassian.net (development) both reported already at the
latest version; `forge install list` shows Jira+Confluence version 5
Up-to-date on both. Pre-deploy: 262/262 tests, check:docs ok, forge
lint clean. The earlier "no Forge login credential" note was a
config-home issue: the owner's CLI credential lives under
codegeist-2026/.forge-home and `forge whoami` succeeds with that HOME.
Tenant test-group receipt was pending at that deploy sync; superseded
by the live-run sync below.

## Sync 19 Dec 2026 (live test-group receipt recorded)
Live test-group revocation proof run on the tenant (group
`lastdayproof-test-20261219124615`): membership OPEN before removal
(both group APIs), verified absent after removal + group deleted;
verdict VERIFIED-REVOKED (groups surface, test group only, never a
person SEALED), receipt hash `ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac` on the
`EXIT-TEST-GROUP-PROOF` chain (docs/EVIDENCE.md). Explicitly still
UNVERIFIED (fail-closed, no claim): sessionsDevices, apiTokens,
automation, credentialExposure, delegatedAccess — group removal does
not terminate existing sessions/refresh tokens/trusted devices, and
session/device proof requires signed IdP evidence. Production v4.11.0
(Forge app version 5.1.0) deployed, Jira+Confluence installations
up-to-date; 262/262 tests; `npm run check:docs` ok. Demo video:
https://youtu.be/rO4c173HZu4. Still unproven: real IdP/Admin API run
(no org/IdP credentials in this environment) and authenticated
external MCP tools/list.

## Sync 19 Dec 2026 (20:46 WIB, integration re-verification, no browser)
Fresh: `npm test` 262/262 tests pass; `npm run check:docs` ok;
`forge lint` no issues; `forge install list` production
one-atlas-h3p9x.atlassian.net and development
freshmandate.atlassian.net, Jira+Confluence version 5 Up-to-date.
Unauthenticated `tools/list` POST to the per-app Forge MCP endpoint
`https://mcp.atlassian.com/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da`
returned HTTP 401 `invalid_token` (OAuth-protected, correct).
`connector/atlassian-admin.mjs --check` exit 2, ready=false, all
org-admin env absent. Live evidence consolidated in
docs/EVIDENCE.md: Jira/Confluence live connector OPEN 8/21,
Teamwork Graph as decision source, test-group
`lastdayproof-test-20261219124615` before OPEN / after verified,
VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`,
Rovo agent+skill+MCP 4 tools on the same engine, native UI
globalPage+issuePanel. Still unproven and not claimed: authenticated
external MCP tools/list; real IdP/Admin API run (no credentials);
sessionsDevices, apiTokens, automation, credentialExposure,
delegatedAccess remain UNVERIFIED without signed external evidence.
Production v4.11.0 unchanged; docs-only sync, no redeploy needed.

## Sync 19 Dec 2026 (alternate-path demo sequence, repo v4.12.0, deploy pending)
Production v4.11.0 unchanged (Forge app version 5.1.0, installations
up-to-date); repo v4.12.0 adds labelled Judge Demo scenarios
`alternate-path-open` (OPEN 19/21: primary account verified revoked,
shadow identity still in finance-approvers + delegated grants live;
revocation request recorded but not proof), `alternate-path-resurrected`
(RESURRECTED 19/21), `alternate-path-revoked` (SEALED 21/21 demo,
re-check evidence with per-grant revocation proof, receipt chain
OPEN -> SEALED verified), and `alternate-path-revoked-unverified`
(UNVERIFIED 20/21: sessionsDevices unproven without signed IdP evidence).
262/262 tests (51 adversarial). Live test-group proof unchanged: group
`lastdayproof-test-20261219124615` before OPEN / after verified,
VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`
(groups only); sessionsDevices, apiTokens, automation,
credentialExposure, delegatedAccess UNVERIFIED live without signed
external evidence. Real IdP/Admin API run not proven (no credentials);
authenticated external MCP tools/list not proven. Demo video:
https://youtu.be/rO4c173HZu4. (Superseded by the 21:40 WIB production
deploy sync below.)

## Sync 19 Dec 2026 (21:40 WIB, production v4.12.1 deployed)
Production v4.12.1 deployed (forge deploy list 2026-12-19T14:40:38Z,
production, major 5, Success; Forge app version 5.2.0). Release content:
alternate-path demo sequence (v4.12.0) plus UI grouping polish only —
buttons grouped at the top of Judge Demo Mode as Step 1 OPEN → Step 2
SEALED with branches 1b RESURRECTED and 2b UNVERIFIED, each labelled
with its expected verdict; manifest, scopes, and installation link
unchanged. Pre-deploy: 262/262 tests, forge lint clean. Post-deploy
headless: installations up-to-date (Jira+Confluence, both sites,
version 5), unauthenticated MCP tools/list HTTP 401 invalid_token.
Not proven: live-tenant click-through of the new button layout
(headless only), authenticated external MCP tools/list, real IdP/Admin
API run (no credentials); sessionsDevices, apiTokens, automation,
credentialExposure, delegatedAccess remain UNVERIFIED live without
signed external evidence. Live test-group proof unchanged: group
`lastdayproof-test-20261219124615`, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.
Demo video: https://youtu.be/rO4c173HZu4.

## Sync 19 Dec 2026 (evening, Production v4.12.2 deployed 21:54 WIB, Forge app version 5.3.0, installations up-to-date)
Per-surface honesty pass: sessionsDevices, apiTokens, automation,
credentialExposure, delegatedAccess each stated UNVERIFIED live with why,
official-API existence, and exact operator runbook in UI, README,
docs/EVIDENCE.md, docs/CONNECTORS.md (guarded by check:docs); Step 2
SEALED labelled demo-scenario only everywhere, no live person SEALED.
`connector/atlassian-admin.mjs --check` exit 2, all admin/IdP env absent;
real IdP/Admin API run not proven. Headless UI interaction test added
(test/frontend-click.test.js): real index.jsx rendered with mock bridge,
Step 1/2/1b/2b onClick pressed, invoke payload + rendered verdict
asserted; live-tenant click-through still not proven (needs live
browser). 262/262 tests. Live test-group proof unchanged: group
`lastdayproof-test-20261219124615`, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.
Demo video: https://youtu.be/rO4c173HZu4.

## Sync 20 Dec 2026 (external IdP revocation proof, local test IdP)
Connector-only change, production v4.12.2 unchanged, no deploy:
`connector/idp/` (local test IdP + IdP connector + one-command proof)
demonstrates inventory-alive OPEN -> revoke at the IdP -> independent
userinfo/introspection/refresh/re-login read-backs all dead -> signed
evidence through the sessionsDevices gate -> hash-chained
OPEN -> VERIFIED-REVOKED receipts, fail-closed UNVERIFIED when the IdP
is unreachable. Labelled local-test-idp, not production Okta/Entra/Google;
real IdP/Admin API run not proven; sessionsDevices, apiTokens,
automation, credentialExposure, delegatedAccess remain UNVERIFIED live;
no live person SEALED. 262/262 tests. Live test-group proof unchanged:
group `lastdayproof-test-20261219124615`, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.
Demo video: https://youtu.be/rO4c173HZu4.

## Sync 20 Dec 2026 (Access Resurrection Detector, Production v4.13.1 deployed 11:29 WIB, Forge app version 5.4.0, installations up-to-date)
Temporal detector added (`src/core/resurrection.js`): signed complete
t0 baseline snapshot at verified revocation vs signed re-check
snapshots, item by item. Reactivated/newly-appeared live items
(session/token/group/delegated/shadow identity) => RESURRECTED with
per-surface findings + first-seen; live-at-t0 => OPEN (never-revoked,
not resurrection); unsigned/unregistered/tampered/wrong-subject/
secret-bearing/incomplete/out-of-order snapshots => UNVERIFIED
fail-closed; clean re-check => VERIFIED-REVOKED; hash-chained receipts
including VERIFIED-REVOKED -> RESURRECTED, tamper breaks the chain.
App integration without scope/manifest change (stored baseline,
authorized resolver, Rovo explanation append, labelled UI demo).
End-to-end vs local-test-idp (not production Okta/Entra/Google):
VERIFIED-REVOKED baseline -> control VERIFIED-REVOKED -> silent new
PAT+session -> RESURRECTED, chain ok (docs/EVIDENCE.md). Real
IdP/Admin API run not proven; sessionsDevices, apiTokens, automation,
credentialExposure, delegatedAccess remain UNVERIFIED live; no live
person SEALED. 262/262 tests. Live test-group proof unchanged:
group `lastdayproof-test-20261219124615`, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.
Demo video: https://youtu.be/rO4c173HZu4.

## Sync 20 Dec 2026 (MCP OAuth hardening, no browser, production v4.13.1 unchanged)
Connector/test/docs only, no deploy: unauthenticated boundary re-probed
(PRM HTTP 200, initialize + tools/list HTTP 401 invalid_token);
`connector/mcp-oauth-flow.mjs` parity-hardened (pure builders
byte-identical for pre-existing variants, pending bb-scopes flow
untouched, `--tools-list-only`, exchange diagnostics, validate-before-
consume, minimal/no-offline/secret-basic/audience variants ready);
8 guard tests added incl. synthetic-state CLI checks; check:docs now
guards the authenticated-MCP not-proven wording. Authenticated external
MCP tools/list not proven, awaiting browser consent + immediate
read-only exchange. Real IdP/Admin API run not proven;
sessionsDevices, apiTokens, automation, credentialExposure,
delegatedAccess remain UNVERIFIED live; no live person SEALED.
262/262 tests. Live test-group proof unchanged: group
`lastdayproof-test-20261219124615`, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.
Demo video: https://youtu.be/rO4c173HZu4.

## Sync 20 Dec 2026 (checklist proof + overclaim audit, production v4.13.1 unchanged)
Connector/test/docs/skill only, no deploy, no manifest/scope/
installation-link change: `npm run proof:checklist` re-proves shadow
identity (high/medium OPEN, low UNVERIFIED, inactive/none verified),
group revocation logic (OPEN both APIs -> verified absent both ->
deleted, VERIFIED-REVOKED, disagreement UNVERIFIED), explicit
session/token UNVERIFIED (no-evidence/digest-only/empty-unsigned all
unavailable), and the UNVERIFIED verdict ceiling; MCP boundary
re-probed without credential (PRM HTTP 200, unauthenticated tools/list
HTTP 401 invalid_token), authenticated external MCP tools/list not
proven, bb-scopes consent still pending. Overclaim audit fixed
unqualified README intro + Rovo skill wording to scoped fail-closed;
check:docs bans unqualified all-access-revoked phrasing and guards
clean-site consistency (brand-new mzul7734.atlassian.net, major 5,
not an empty tenant). Real IdP/Admin API run not proven;
sessionsDevices, apiTokens, automation, credentialExposure,
delegatedAccess remain UNVERIFIED live; no live person SEALED.
262/262 tests. Live test-group proof unchanged: group
`lastdayproof-test-20261219124615`, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.
Demo video: https://youtu.be/rO4c173HZu4.

## Sync 21 Dec 2026 (authenticated MCP PROVEN, production v4.13.1 unchanged)
Authenticated external MCP `tools/list` **PROVEN 21 Dec 2026** on site
mzul7734.atlassian.net: exactly 4 tools (check_last_day_proof,
explain_open_access, get_exit_lineage, request_revocation), read-only,
no tool invoked, no code/token recorded. Supersedes the dated
19–20 Dec not-proven entries above. check:docs guard flipped to require
the proven claim + site in README/EVIDENCE. Docs only; no deploy,
manifest/scope/installation-link change. Real IdP/Admin API run not
proven; five external surfaces remain UNVERIFIED live; no live person
SEALED. 262/262 tests.

## Sync 21 Dec 2026 (Auth0 adapter + free/trial kit, production v4.13.1 unchanged)
Connector/test/docs only, no deploy, no manifest/scope/
installation-link change: Auth0 added to
connector/idp/vendor-adapters.mjs (sessions/refresh tokens/grants/
authentication methods -> SESSION_TYPES, fail-closed, signed
evidence through the sessionSurface gate) plus
connector/idp/auth0-free-tenant-kit.mjs (npm run idp:auth0-free-check
/ idp:auth0-free-run) for a Free-plan + 22-day-trial tenant after
human browser signup and M2M Management API authorization. Honest
boundary: Auth0 session/refresh-token endpoints are Enterprise-plan
entitlements, trial entitlement unproven, 403 feature_not_enabled
fails closed UNVERIFIED; no Auth0 tenant created yet, no vendor run
claimed, mock tests only (18 new). Real IdP/Admin API run not
proven; sessionsDevices, apiTokens, automation, credentialExposure,
delegatedAccess remain UNVERIFIED live; no live person SEALED.
262/262 tests.


## Sync 21 Dec 2026 (live SEALED test person + testing hardening)

Production v5.16.0 deployed 21 Dec 2026, installations Up-to-date
including mzul7734.atlassian.net. Live re-check returned SEALED
21/21 for the labelled test leaver only (Auth0 test artifacts,
zero live sessions, test-manager attestation, receipt
`d688b5f9…`, bundle canonical SHA-256
`741c922ef1466ead739b4f7828f2249e5bb39dd0c2285611dd059e3c6ab1c03d`);
no real employee has been SEALED. Supersedes the dated
no-live-SEALED entries above. For a real exit sessionsDevices,
apiTokens, automation, credentialExposure, delegatedAccess remain
UNVERIFIED live without signed evidence. Live test-group proof
unchanged: group `lastdayproof-test-20261219124615`,
VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.
Demo video: https://youtu.be/rO4c173HZu4. Real IdP production run
not proven (Auth0 non-production test tenant; local-test-idp is
not production Okta). auth0-free-tenant-kit Enterprise-plan
boundary and auth0-four-surfaces READY 5/5 as recorded in
docs/EVIDENCE.md. Suite recorded after the later hardening pass:
321/321 tests. Added after
v5.16.0 and deployed in production v5.17.0 on 21 Dec 2026:
security regressions + fixes (shadow
exclusion, attestation separation of duties, empty chain),
Playwright e2e local harness (`npm run test:e2e`, not live proof),
evidence verifier (`npm run verify:evidence`, tamper rejection),
CI e2e + verifier jobs. Docs: docs/TESTING.md.

## Sync 21 Dec 2026 (security fixes deployed, production v5.17.0 — historical)

Production v5.17.0 deployed 21 Dec 2026 from repo main (minor
version, scopes unchanged), superseding v5.16.0; development v5.2.0
deployed from the same source. `forge install list` after deploy:
production mzul7734.atlassian.net + one-atlas-h3p9x.atlassian.net
and development freshmandate.atlassian.net (Jira+Confluence each),
version 5, Up-to-date; manifest/scopes/installation link unchanged.
Now in production: shadow-exclusion lookalike fixes,
manager-attestation self-attestation rejection, empty-chain
rejection, bundle-checksum tamper pinning. Suite at the time
(historical): 313/313 tests; Playwright e2e 3/3 (local harness,
not live proof); evidence
verifier 24/24 (`npm run verify:evidence`); check:docs ok; GitHub
Actions audit pipeline green. Live SEALED 21/21 scope unchanged:
labelled test leaver only (`EXIT-SEALED-TEST`, receipt `d688b5f9…`),
Auth0 test artifacts with zero live sessions, test-manager
attestation, operator-registered trust root; no real employee has
been SEALED, not a production tenant. For a real exit
sessionsDevices, apiTokens, automation, credentialExposure,
delegatedAccess remain UNVERIFIED live without signed evidence.

## Adversarial offboarding audit (21 Dec 2026 — historical)

Suite at the time: 321/321 tests. Adversarial offboarding suite
(`npm run test:adversarial`) 6/6: revoked-access return, shadow
identity, app-account exclusion, per-surface token/session/
delegated/group checks, resurrection, and incomplete-evidence
fail-closed — no bypass found, no application code changed,
production v5.17.0 unchanged. Playwright e2e 3/3 (local harness,
not live proof). Bruno collection (`bruno/`, no secret/token)
25/25 via Node runner `npm run test:bruno`; Bruno CLI itself not
run (npx download timed out at 90 s, lockfile unchanged). Forge
CLI read-only: lint no issues, installations version 5 Up-to-date
(production one-atlas-h3p9x + mzul7734, development freshmandate).
Scope unchanged: labelled test leaver only, Auth0 zero live
sessions, no real employee has been SEALED.

## 7-item audit checklist (21 Dec 2026 — historical)

Audited at commit `d511388`, production v5.17.0 at the time, repo
v4.13.1. Suite at audit time (historical): 313/313 tests (current
suite is 321/321 tests, see banner/final section). No deploy,
no manifest/scope/
installation-link/video change, no application code changed in this
audit; documentation only. CI evidence below is GitHub Actions run
[50760179642](https://github.com/mohamad824/lastdayproof/actions/runs/50760179642)
(head `d5113887cfda2dfb32c373f954aa0cf970c1aa98`, completed,
conclusion success; jobs `audit` and
`Playwright e2e (local harness, real frontend + core)`, both success).

| # | Item | Verdict | Exact evidence |
|---|------|---------|----------------|
| 1 | Unit/regression (`npm ci && npm test`) | PASS (tests + CI `npm ci`); local `npm ci` BLOCKED | `npm test` in repo: 313 tests, 313 pass, 0 fail/cancelled/skipped. Local `npm ci` in an isolated copy of HEAD did **not** complete: tar-entry ENOENT warnings, then `EPERM` opening the root-owned npm cache (`~/.npm/_cacache/tmp/...`), killed at the 110 s timeout (exit 124); `package-lock.json` SHA-256 unchanged (`72e12588…526a0` before and after). A second local attempt (`npm ci --no-audit --no-fund` with an isolated cache, same isolated copy) was interrupted by a runtime restart before completion and its scratch copy was removed; it is also not claimed. Local `npm ci` success is **not** claimed. The same commit's CI run 50760179642 ran `npm ci --no-audit --no-fund` successfully in both jobs, then `npm test` successfully. |
| 2 | Docs/consistency (`npm run check:docs`) | PASS | `{"ok": true, "problems": [], "version": "4.13.1", "deployedVersion": "5.17.0", "testClaim": "313", "screenshots": 3}`. One inconsistency found and fixed in this change: `docs/SECURITY-SCAN.md` still presented the 19 Dec state (local CodeQL results not claimed, OSV 19) as the whole record; it now carries the 21 Dec CI scan state from item 4, with 19 Dec kept as dated history. |
| 3 | Forge lint | PASS | `HOME=codegeist-2026/.forge-home forge lint` (repo-local `@forge/cli`): `No issues found.`, exit 0. Forge prints no separate error/warning counts when clean, so none are invented here. |
| 4 | Security scan (CodeQL + Semgrep + Gitleaks) | **FAIL — scans ran, not clean** | CI run 50760179642, job `audit`: Gitleaks, OSV-Scanner, Semgrep, CodeQL and CodeQL analyze steps all conclusion success. Exact log lines: Gitleaks 8.24.3 `no leaks found` — but the action ran with `--log-opts=-1`, i.e. only the latest commit in CI (the 19 Dec local full-history scan is dated history). Semgrep 1.36.0, `p/javascript p/security-audit`: `Found 0 findings (0 blocking) from 292 rules` (29 files skipped by ignore patterns). CodeQL analyze succeeded and the analysis for this commit reports **13 open alerts** (all `security_severity_level: high`): 5× `js/insufficient-password-hash`, 5× `js/incomplete-url-substring-sanitization` (all in `connector/check-consistency.mjs`), 3× `js/clear-text-logging` (`connector/manager-attestation.mjs:29`, `connector/mcp-oauth-flow.mjs:216`, `connector/atlassian-admin.mjs:78`). OSV-Scanner (continue-on-error, so its success conclusion does not mean clean): `Total 12 packages affected by 28 known vulnerabilities (2 Critical, 17 High, 8 Medium, 1 Low)`; almost all `(dev)` transitive via `@forge/cli`, except `prosemirror-view` 1.41.5/1.41.9 via `@forge/react`/`@atlaskit`. Local `semgrep`/`gitleaks`/`codeql`/`osv-scanner` are not installed in this environment; no global install was done, so local scan results are not claimed — CI is the evidence. Triage, not dismissal: the 5 password-hash alerts are SHA-256/HMAC used for receipt/evidence integrity, not password storage; the 5 URL-substring alerts are `includes()` site-name checks in the docs-consistency guard, not a URL trust/sanitization decision; the 3 clear-text-logging alerts are operator-CLI stdout that is the intended output (attestation public key + signature, private key discarded; OAuth authorize URL with client_id/state/code_challenge, no verifier/secret/token; signed token-metadata evidence, no token values). They remain open alerts until dismissed/fixed on GitHub, and the OSV set remains until upstream Forge/Atlaskit updates land, so this item is recorded FAIL, not clean. |
| 5 | Live integration | PASS with boundary | Read-only today: `forge install list` — production `one-atlas-h3p9x.atlassian.net` and `mzul7734.atlassian.net`, development `freshmandate.atlassian.net`, Jira+Confluence each, version 5, **Up-to-date**; `forge environments list` — production last deployed 2026-12-21T07:59:27Z, development 2026-12-21T08:00:35Z. Recorded live proof (21 Dec, docs/EVIDENCE.md): live SEALED 21/21 for the labelled test leaver only (receipt `d688b5f9…`, Auth0 test artifacts with zero live sessions, test-manager attestation; no real employee has been SEALED), Auth0 five surfaces READY 5/5, authenticated MCP `tools/list` PROVEN on mzul7734.atlassian.net returning exactly 4 tools. `forge tunnel` was **not** run: it serves the development environment and exercising it needs a live Atlassian UI click-through session, which this audit did not have; it would not prove production. No new tunnel/UI click is claimed and no test account was activated. Substitute evidence is the fresh read-only install/environment list above plus the recorded live proof. |
| 6 | Playwright e2e (`npm run test:e2e`) | PASS | 3 passed (13.1 s), 1 worker: alternate-path OPEN → SEALED (demo) → chain VERIFIED with branch 2b UNVERIFIED; unreadable source fails closed UNVERIFIED, token-open OPEN; shadow/session/delegated OPEN, resurrection RESURRECTED, expired UNVERIFIED. Local harness, labelled as such (real frontend + real core engine, mocked Forge bridge/react) — not live Atlassian proof. CI e2e job on run 50760179642 also success. |
| 7 | Evidence tampering (`npm run verify:evidence`) | PASS | `{"ok": true, "passed": 24, "total": 24}`. Genuine receipt chain OPEN→SEALED verifies; tamper rejected: verdict flip, hash replacement, prevHash rewiring, reorder, empty chain, truncation vs recorded head, edited rules; bundle key-swap changes checksum (key-order invariant otherwise); signed sessionsDevices evidence verifies through the production gate and payload/signature/completeness/subject-replay tamper is rejected; signed manager attestation verifies and payload-edit/revoker-self-attestation is rejected; recorded live artifacts stay present with honest scope. CI evidence-verifier step also success. |

Honest limits of this audit (historical): local `npm ci` and local
scanner runs are not claimed (environment blockers above); item 4
was FAIL at audit time and was remediated by the fix pass below
(CodeQL 0 open, OSV 0, deployed v5.18.0, carried into current
production v5.19.0, historical, carried into current production
v5.20.0); no new live UI/tunnel proof was produced;
live SEALED remains scoped to the labelled test leaver, and for a
real exit sessionsDevices, apiTokens, automation,
credentialExposure, delegatedAccess remain UNVERIFIED live without
signed evidence.

## Security-scan fixes (21 Dec 2026, deployed in production v5.18.0 — historical, carried through v5.19.0, historical, into current production v5.20.0)

Owner-approved fix pass for the item-4 FAIL above (13 CodeQL high
alerts + OSV 28 vulnerabilities / 12 packages at commit `d511388`).
Fixes first, dismissal only for proven false positives with written
triage; nothing hidden. Deployed 21 Dec 2026 as production v5.18.0 (historical) /
development v5.3.0 (deploy record below); manifest, scopes,
installation link, and video unchanged.
Suite after the fix pass: 321/321 tests (7 new in
`test/security-scan-fixes.test.js`; still the current count).

| Category | Before | Fix in this change |
|---|---|---|
| `js/insufficient-password-hash` ×5 | local test IdP stored passwords as salted SHA-256; receipt/evidence SHA-256 + HMAC flagged via `apiTokens`/`sign`/`passwordGrant` taint | Real credential storage fixed properly: local test IdP passwords now scrypt (N=16384, r=8, p=1, 64-byte, per-user 16-byte salt, timing-safe compare); artifact credentials (high-entropy random) keep SHA-256 lookup digests under the name `credentialDigest`. Receipt/evidence hashing renamed `integrityDigest` with comments stating it is not password storage (deterministic, publicly recomputable integrity over secret-stripped metadata; authenticity from Ed25519/HMAC signatures). Any alert that still fires on those integrity digests after CI re-scan is a proven false positive (no password/credential value is hashed; `apiTokens` is a surface-metadata object, token values never enter the record) and is dismissed on GitHub with that written reason, recorded in docs/SECURITY-SCAN.md. |
| `js/incomplete-url-substring-sanitization` ×5 | `includes('mzul7734.atlassian.net')` / `includes(video URL)` doc-claim checks in `connector/check-consistency.mjs` | Replaced with `hasExactHost` / `hasExactUrl`: URLs parsed with `new URL()`, hostname compared exactly against the allowlist (userinfo rejected), bare hostname tokens matched exactly with lookalike-rejecting boundaries. Adversarial tests: `evil-<host>`, `<host>.evil.example`, `<host>@evil.example`, `evil.example/<host>`, lookalike video host/path all rejected; exact claims still pass (`check:docs` ok). |
| `js/clear-text-logging` ×3 | operator CLIs printed attestation JSON, signed token-metadata evidence, and the OAuth authorize URL (state+code_challenge) / state-file path on stdout | New `connector/redact.mjs`: every structured operator print passes `redactForOperator` (secret/state/code/challenge/token/password/private-key fields print as `[redacted]`; public key, signature, and surface metadata preserved). OAuth authorize URL is no longer printed: it is written to `authorize-url.txt` (0600) beside the state file, stdout shows only a redacted URL, and the state-file path is no longer printed. Regression tests assert state/challenge never reach stdout and the 0600 file carries the URL. Any alert that still fires on the redacted operator delivery channel after CI re-scan is a proven false positive (intended output to the operator who supplied the inputs, secret fields redacted, private key/token values never present) and is dismissed with that written reason, recorded in docs/SECURITY-SCAN.md. |
| OSV 28 vulns / 12 packages | cross-spawn 7.0.6, css-what 6.2.2, diff 7.0.0, minimatch 10.2.6, prosemirror-view 1.41.5/1.41.9 (runtime), semver 6.3.1/7.8.5, terser 5.51.2, uuid 8.3.2, websocket-driver 0.7.5/0.8.0 (almost all dev-transitive via `@forge/cli`) | `npm update` within semver (@babel/core 7.29.21, plugin-transform-react-jsx 7.29.17) plus tested npm `overrides` pinning each listed package to a fixed release: cross-spawn ^7.1.1 (7.1.2), css-what ^8.1.0, diff ^8.0.3 (8.0.4), minimatch@10 -> ^11.0.8 (deduped 11.0.18), prosemirror-view 1.42.3 exact (first fixed; deps compatible with installed prosemirror-model 1.25.9), semver@^6 -> ^6.3.2 / semver@^7 -> ^7.8.6, terser ^5.51.3 (5.51.4), uuid ^11.1.1, websocket-driver ^0.8.3. No major Forge upgrade. API smoke checks pass for every overridden major (pretty-error/css-select, diff createPatch, cross-spawn sync, websocket-driver/sockjs load, minimatch 11, terser minify, prosemirror-view EditorView). Local `npm audit` is blocked by the egress proxy (403 policy_denied on the audit endpoint), so OSV after-state is verified by the CI OSV-Scanner step, recorded in docs/SECURITY-SCAN.md. |

Gitleaks (no leaks) and Semgrep (0 findings) were already clean and
are re-run by CI on this change. **After-state (CI run 50767344414,
commit `58aec05`, both jobs success): OSV 28 -> 0 (`No issues
found`, 910 packages); CodeQL 12/13 original alerts `fixed`, the
remaining HMAC alert (#3) plus two re-located integrity-digest
alerts (#15, #16) dismissed on GitHub as proven false positives
with written reasons (no password/credential value hashed;
`apiTokens` is surface metadata; fast deterministic digest/HMAC is
correct for receipt integrity/message authentication); Gitleaks
no leaks.** The new exact-host regex initially drew
incomplete-sanitization/hostname-regexp alerts; the host is now
fully regex-escaped and re-scanned by CI (run 50768332545,
`4722ebb`, success; OSV `No issues found` again): sanitization
alert fixed, five hostname-regexp alerts (#18-#22) dismissed as
proven false positives with written reasons. Final CodeQL state:
0 open (14 fixed, 8 dismissed false-positive).

### Deploy record — 21 Dec 2026

Deployed from commit `2fb1e9a` (tree clean, HEAD = origin/main,
forge lint no issues): `forge deploy -e production` v5.17.0 ->
**Production v5.18.0**, then `forge deploy -e development` v5.2.0 ->
**v5.3.0**, same source, minor version, scope unchanged (no admin
re-approval); the dependency overrides bundled cleanly in both
Forge deploys. `forge install list`: all 3 installations
**Up-to-date** (major 5) — production mzul7734.atlassian.net +
one-atlas-h3p9x.atlassian.net, development
freshmandate.atlassian.net (Jira+Confluence each). Manifest, scopes,
installation link, and video unchanged. Item-4 retest on the
post-deploy CI run is reported with the deploy.

### Shadow regression fix — 21 Dec 2026 (historical, superseded by the 22 Dec 2026 re-click below)

Installation-link re-check regressed `EXIT-SEALED-TEST` to
UNVERIFIED 20/21 (`shadow_identities_cleared`, candidate
"Attester LastDayProof") after attestor account activation changed
the displayName from email local-part to the recorded real name.
Fixed by exact recorded-name known-role exclusion (candidate email
hidden only; lookalikes still block), regression-pinned.
Current suite: 321/321 tests. Deployed from commit `331c920`:
**Production v5.19.0**, development **v5.4.0**, same source, minor,
scope/manifest/installation link/video unchanged, installations
Up-to-date. At the time, the live SEALED re-click on v5.19.0 still
awaited browser verification and the earlier SEALED receipt
`d688b5f9…` stood; that re-click has since happened (next section).

### Final state — 22 Dec 2026 (current state)

Current suite: 321/321 tests; Playwright 3/3; evidence verifier
24/24; CodeQL 0 open, OSV 0; production v5.20.0 deployed 22 Dec 2026
/ development v5.4.0, installations Up-to-date (major 5). Live
SEALED re-click 22 Dec 2026 06:09 WIB on the deployed v5.19.0 build
(historical; current production v5.20.0) returned SEALED 21/21,
receipt `792fc213718501a90d0f839080708682649968c3930fdf9421bc5e1ed3986daf`,
checkedAt `2026-12-21T23:09:56.929Z`, for the labelled test leaver
only (suspended test account, Auth0 test artifacts with zero live
sessions, test-manager attestation, non-production tenant); no real
employee has been SEALED. Authenticated MCP tools/list PROVEN
21 Dec 2026 on mzul7734.atlassian.net, exactly 4 tools. Tagline
qualifier commit `278c6a0` is now deployed in production v5.20.0
(22 Dec 2026); the manifest agent/Rovo descriptions were shortened
so forge lint passes, with the bounded qualifier kept. Older
counts/versions in the dated sections above (e.g. production
v5.19.0 and v5.18.0) are historical, at-the-time records only.

### Final demo video — 22 Dec 2026 (current state)

Demo video (public, 3:15): https://youtu.be/2-czriFG4Gk — the final video,
published 22 Dec 2026, superseding the earlier video link kept in the
dated sync sections above as labelled history. No deploy, manifest,
scope, or installation-link change accompanied this video sync;
production remains v5.20.0, suite 321/321.
