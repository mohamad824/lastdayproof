# LastDayProof — Prove every access died on the last day

> Tagline, fail-closed: "every access" is proven only when every
> critical-baseline surface in scope is verified revoked — that, and
> only that, is **SEALED**. Anything unreadable or unproven is
> **UNVERIFIED**, never SEALED; access still alive is **OPEN**, named
> surface by surface. No surface is claimed dead on a checklist tick.

## Judge quickstart — verify in ~5 minutes

```bash
npm ci
npm test                    # 321/321
npm run test:adversarial    # 6/6 adversarial offboarding scenarios
npm run test:bruno          # 25/25 Bruno evidence checks (Node runner)
npm run test:e2e            # Playwright 3/3, local harness (first run: npx playwright install chromium)
npm run verify:evidence     # 24/24, incl. tamper rejection
```

Codegeist 2026, Apps for Business Teams. Bonus: Rovo, Atlassian MCP, Teamwork Graph.

HR offboarding checklists say "done". LastDayProof checks it fail-closed: a deterministic
21-rule check that a departed employee's access is revoked across Jira,
Confluence, groups, API tokens, assigned issues, watchers, shared pages,
Teamwork Graph teams, goal ownership, automation rules, shadow identities,
sessions/devices, credential exposure, and delegated access — plus identity
binding, manager attestation, evidence freshness, and supplied check time.

Verdicts: **SEALED** (every critical-baseline surface in scope proven revoked;
only then — live-proven so far only for a labelled test leaver, never a
real employee, see Honest limits), **OPEN** (access still alive,
exact surfaces named), **UNVERIFIED** (fail-closed: an unreadable source can
never justify SEALED), **RESURRECTED** (access returned after SEALED; old
receipt void). Every check issues a hash-chained receipt with a
replay bundle anyone can re-verify. Judge Demo Mode scenarios are labelled
demo-scenario in UI and receipt. Rovo agent + skill + MCP expose
check_last_day_proof, explain_open_access, get_exit_lineage, request_revocation.
Teamwork Graph team/goal linkage is a decision source, not decoration:
readable-empty is verified, missing fields are unavailable, and the two
are distinguished.

Status: production v5.20.0 deployed 22 Dec 2026 (Forge major 5, installations Up-to-date: production mzul7734.atlassian.net — the brand-new clean site — and one-atlas-h3p9x.atlassian.net, Jira+Confluence each; development v5.4.0 on freshmandate.atlassian.net, Up-to-date; scopes/installation link unchanged, manifest agent/Rovo descriptions shortened so forge lint passes); repo v4.13.1 — the fail-closed tagline qualifier (commit `278c6a0`) is now deployed in production v5.20.0, carrying the shadow-regression fix deployed in production v5.19.0 (historical, 21 Dec 2026, commit `331c920`) and the security-scan fixes deployed in production v5.20.0 (carried from `2fb1e9a`; CodeQL 0 open, OSV 0 — docs/SECURITY-SCAN.md). **Live SEALED 21/21 proven 21 Dec 2026** for a labelled test leaver only (suspended test account, groups emptied, signed five-surface Auth0 bundle bound to its accountId, Auth0 test artifacts with zero live sessions, test-manager attestation; receipt `d688b5f9…`; re-proven on the
deployed v5.19.0 build (historical; current production v5.20.0) by live re-click 22 Dec 2026 06:09 WIB,
SEALED 21/21, receipt `792fc213718501a90d0f839080708682649968c3930fdf9421bc5e1ed3986daf`,
checkedAt `2026-12-21T23:09:56.929Z`); no real employee has been SEALED, and for a real exit without signed external evidence sessionsDevices, apiTokens, automation, credentialExposure, delegatedAccess remain UNVERIFIED live. Current suite: 321/321 tests (`npm test`, incl. 51 adversarial scenarios + security regressions + 6 adversarial offboarding scenarios), 3 Playwright e2e tests over a local harness (real frontend + real core engine, mocked Forge bridge/react — not live Atlassian proof; docs/TESTING.md), evidence verifier with tamper rejection (`npm run verify:evidence`), `npm run check:docs` ok; GitHub Actions runs tests, check:docs, Playwright e2e, evidence verifier, Gitleaks, OSV, Semgrep, CodeQL on every push. No personal identity is hardcoded: live/demo checks resolve the signed-in account server-side from the trusted Forge principal + Jira /myself. Shadow-identity candidate search paginates exhaustively (tested >1,000 candidates); incomplete pagination is unavailable, never verified. Refused checks (unauthorized/unregistered) never write receipts or touch another record's chain. Evidence: docs/EVIDENCE.md. Testing: docs/TESTING.md.

## Latest evidence (22 Dec 2026)

- **Shadow regression found and fixed, production v5.19.0 (historical, carried into current production v5.20.0)**: an
  installation-link re-check of `EXIT-SEALED-TEST` returned
  UNVERIFIED 20/21 (`shadow_identities_cleared`, low-confidence
  candidate "Attester LastDayProof") after the attestor activated
  their account — Atlassian replaced the invited displayName (email
  local-part, which the known-role exclusion matched) with the real
  recorded name, email still hidden. Fix: exact recorded-name match
  (`attestation.name` / revoker / admin name on the exit record)
  excludes a known role identity only when the candidate email is
  hidden; name-borrowing lookalikes with an exposed foreign email,
  near-names, and leaver-exact-email duplicates still block.
  Regression-pinned in `test/security-regressions.test.js`;
  321/321 tests, adversarial 6/6, Playwright 3/3, deployed
  production v5.19.0 (historical) / development v5.4.0 at the time,
  installations Up-to-date; carried into current production v5.20.0.
- **Live SEALED re-click on the deployed v5.19.0 build (historical build; 22 Dec 2026
  06:09 WIB)**: Check exit seal for `EXIT-SEALED-TEST` in
  mzul7734.atlassian.net returned **SEALED 21/21** again after the
  shadow-regression fix, receipt
  `792fc213718501a90d0f839080708682649968c3930fdf9421bc5e1ed3986daf`,
  checkedAt `2026-12-21T23:09:56.929Z`. Same honest scope as before: labelled test
  leaver only, Auth0 test artifacts with zero live sessions,
  test-manager attestation; no real employee has been SEALED. This
  closes the earlier re-proof-pending note (historical v5.19.0
  build; current production v5.20.0); full record:
  docs/EVIDENCE.md.
- **Live SEALED 21/21 (21 Dec 2026)**: the labelled test leaver record
  `EXIT-SEALED-TEST` in mzul7734.atlassian.net was resubmitted with the
  signed, accountId-bound bundle and the live re-check returned
  **SEALED 21/21**, receipt `d688b5f9…` (full record:
  docs/EVIDENCE.md).
- **Tagline qualifier deployed in production v5.20.0 (22 Dec 2026)**:
  the fail-closed "every access" qualifier (SEALED only when every
  critical-baseline surface in scope is verified revoked; unproven
  UNVERIFIED, still alive OPEN), qualified on every repo surface in
  commit `278c6a0`, is now **deployed** — production v5.20.0
  deployed 22 Dec 2026, installations Up-to-date (major 5:
  production mzul7734.atlassian.net + one-atlas-h3p9x.atlassian.net;
  development v5.4.0 on freshmandate.atlassian.net). The manifest
  agent/Rovo descriptions were shortened so forge lint passes, with
  the bounded qualifier kept. Verdict behaviour is unchanged and
  already fail-closed; the deployed wording now matches the repo.
  Production v5.19.0 is historical (superseded by v5.20.0).
- **Five external surfaces READY 5/5** before submit: sessionsDevices,
  apiTokens, automation, credentialExposure, delegatedAccess — signed
  Auth0 evidence through the production gate
  (`npm run idp:auth0-four-surfaces`).
- **Authenticated MCP**: `tools/list` PROVEN on
  mzul7734.atlassian.net returning exactly 4 tools
  (check_last_day_proof, explain_open_access, get_exit_lineage,
  request_revocation), read-only, no tool invoked.
- **Security fixes deployed in production v5.17.0** (21 Dec 2026,
  carried through v5.18.0 and v5.19.0 (historical) into current
  production v5.20.0):
  shadow-identity exclusion lookalikes (display-name/email
  punctuation), manager-attestation self-attestation by revoker/admin
  email, empty receipt chain never verifies, bundle checksum tamper —
  pinned by `test/security-regressions.test.js`. Installations
  Up-to-date (major 5): production mzul7734.atlassian.net +
  one-atlas-h3p9x.atlassian.net; development v5.4.0 on
  freshmandate.atlassian.net. Manifest, scopes, and installation link
  unchanged.
- **Security-scan fixes deployed in production v5.18.0** (21 Dec 2026;
  development v5.3.0 at the time, same source at commit `2fb1e9a`,
  carried through v5.19.0 (historical) into current production
  v5.20.0 / development v5.4.0;
  minor version,
  scope unchanged, forge lint no issues, all 3 installations
  Up-to-date; the dependency overrides bundled cleanly in the Forge
  deploy):
  CodeQL's 13 high alerts and OSV's 28 vulnerabilities addressed by
  code/dependency fixes, not dismissal — scrypt password KDF in the
  local test IdP, exact-host/exact-URL doc claim checks (lookalike
  hosts rejected), operator-output redaction with the OAuth
  authorize URL (state+challenge) written to a 0600 file instead of
  stdout, integrity-digest renaming for receipt/evidence SHA-256
  (not password storage), and npm overrides pinning every OSV-listed
  transitive package to a fixed release (incl. runtime
  prosemirror-view 1.42.3). Exact before/after scan state:
  docs/SECURITY-SCAN.md + docs/AUDIT-REPORT.md.
- **Tests**: Current suite: 321/321 tests (`npm test`); adversarial
  offboarding suite 6/6 (`npm run test:adversarial` — revoked user
  cannot regain access, shadow identity detected, app account not
  mistaken for a human, apiTokens/sessionsDevices/delegatedAccess/
  groups each checked, resurrection detected, incomplete evidence
  never SEALED); Playwright e2e 3/3 (`npm run test:e2e`, local
  harness, not live Atlassian proof); Bruno evidence collection
  25/25 checks via the Node runner (`npm run test:bruno`; collection
  in `bruno/`, Bruno CLI optional); evidence verifier 24/24 with
  tamper rejection (`npm run verify:evidence`); `npm run check:docs`
  ok; GitHub Actions audit pipeline green (tests, check:docs,
  Playwright, evidence verifier, Gitleaks, OSV, Semgrep, CodeQL).
- **Honest scope**: SEALED covers a suspended, labelled test leaver
  only — Auth0 test artifacts with zero live sessions before the run,
  test-manager attestation, and a trust root registered by the
  operator at submit (connector keys inside the bundle; the
  submitting admin is bound to the exact bundle digest). It is NOT a
  real employee and NOT a production tenant; no real employee has
  been SEALED. For a real exit without signed evidence bound to that
  person: sessionsDevices — **UNVERIFIED live**; apiTokens —
  **UNVERIFIED live**; automation — **UNVERIFIED live**;
  credentialExposure — **UNVERIFIED live**; delegatedAccess —
  **UNVERIFIED live**. Step 2 SEALED in Judge Demo Mode remains
  demo-scenario only.

Demo video (public, 3:15): https://youtu.be/2-czriFG4Gk · Live test-group proof (19 Dec 2026, group `lastdayproof-test-20261219124615`): membership OPEN before removal (read back via both group APIs) → verified absent after removal + group deleted, verdict VERIFIED-REVOKED, receipt `ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac` (groups surface only, not a person SEALED; sessionsDevices, apiTokens, automation, credentialExposure, delegatedAccess remain UNVERIFIED without signed external evidence; docs/EVIDENCE.md).

Honest limits: authenticated external MCP tools/list **PROVEN
21 Dec 2026** on site mzul7734.atlassian.net — exactly 4 tools
(check_last_day_proof, explain_open_access, get_exit_lineage,
request_revocation) returned by authenticated `tools/list`
(read-only, no tool invoked; docs/EVIDENCE.md); real
IdP/Admin API run not proven without org/IdP credentials (Okta free
tenant blocked on a business email; Atlassian Admin API check exit 2,
all admin env absent, 20 Dec 2026); clean-site installation IS proven
20 Dec 2026: production installed into brand-new mzul7734.atlassian.net
Jira+Confluence, Up-to-date major 5 (Atlassian seeds sample content at
provisioning, so the site is brand-new, not empty); no regulatory
compliance claim; demo data is seeded.

Differentiation: the Marketplace is crowded with offboarding/IGA
provisioning automation. LastDayProof does not provision — it proves:
SEALED/OPEN/UNVERIFIED fail-closed verdicts, hash-chained receipts with
replay, and Rovo/MCP tools that answer "is this exit actually sealed?"

## Official specification (project owner, 18 Dec 2026)
LastDayProof is **Verifiable Offboarding Infrastructure**. Verdicts:
SEALED / OPEN / UNVERIFIED / RESURRECTED. Eleven features: access inventory,
revocation REQUESTS via Jira comment (see below), independent verification, receipt
hash-chain, Access Resurrection Watch, proof expiry (7 days, re-proof
required), orphan automation transfer/revocation, attestation vs evidence
(manager signature alone never seals; verdict only from system evidence),
risk-weighted open access, separation of duties (revoker ≠ attester ≠ leaver),
continuous revalidation. Rovo/MCP call the same core engine and never issue
their own verdict. Evidence model: evidence digest, evidence freshness,
previous-hash chain — the chain proves integrity, not source truth. SEALED
covers only the verified inventory scope named in the receipt. Judge Demo
Mode: six labelled DEMO-SCENARIO conditions (token open, all revoked (demo),
team member, unreadable source, resurrected, proof expired) plus orphan
automation. (Submitted on Devpost 19 Dec 2026 after owner approval:
https://devpost.com/software/lastdayproof.)

## Real access connector (v3.3.0)

Live checks inspect the exit record named by `exitId` (or the EXIT- id carried
by `issueKey`) against official Atlassian APIs: Jira user active state and
application roles, group memberships, assigned/watcher issue search with
pagination, Confluence user and created pages, and Teamwork Graph team/goal
linkage as a decision source (readable-empty is verified; missing fields are
unavailable, distinguished). Every source reports verified/open/unavailable
with evidence and checkedAt in the receipt and UI. API tokens and automation
ownership have no official Forge API for another user, so they report
unavailable and fail closed rather than claiming revoked. Hash chain proves
integrity, not source truth; the connector is the independent verification.
Revocation requests confirm success or explicit failure of POSTING per
surface. **request_revocation only posts a Jira comment requesting
revocation (status: requested). It does NOT revoke any access
automatically and is NOT proof access was revoked.** IT/HR perform the
actual revocation; only a later LastDayProof re-check returning SEALED
proves revocation.

## Scoped SEALED + critical baseline (v4.6.0)
SEALED requires the **mandatory critical baseline** in scope and verified:
jira, confluence, groups, apiTokens, automation, shadowIdentities,
sessionsDevices, credentialExposure, delegatedAccess. Excluding any critical
surface caps the verdict at **UNVERIFIED** (or OPEN/RESURRECTED if in-scope
access is alive) — an administrator cannot obtain SEALED by scoping out
critical access. Only non-critical surfaces (assignedIssues, watchers,
sharedPages, teams, goals) may be excluded, transparently with reason in
receipt and UI, not checked, no claim made, and still seal. A record with no
scope defaults to all surfaces in scope (fail-closed). Pagination that hits the 20-page cap with
data remaining reports the source **unavailable (incomplete)**, never verified.
An unregistered exit record yields UNVERIFIED identically in response,
receipt, and hash. The global page's "Live connector check" registers
EXIT-LIVE-CHECK for the real site account with the full critical baseline in scope and
inspects it through official Atlassian APIs, reporting per-source status.
## Live tenant proof (18 Dec 2026)

Run live connector check on a real Atlassian tenant returned **OPEN** for a still-active account: in-scope surfaces read from official APIs (Jira active, Confluence resolvable, groups, assigned issues, watchers, shared pages, team, goal). OPEN is correct here: access is still alive, so LastDayProof never claims SEALED. Later tenant re-check likewise OPEN 8/21 rules passing, with sessionsDevices, apiTokens, automation, credentialExposure, and delegatedAccess unavailable/UNVERIFIED without signed external evidence (docs/EVIDENCE.md).

## Hardening (19 Dec 2026)
- **Revocation honesty:** request_revocation only posts a Jira comment
  requesting revocation (status requested); it never revokes automatically
  and is not proof of revocation. Only a re-check SEALED verdict proves it.
  Stated in UI, manifest, skill, and every action response.
- **Hash-chain concurrency:** receipt appends serialize per exit record
  (promise queue + cross-instance KVS lock + head re-read/verify/rebuild),
  so concurrent checks cannot fork the chain. Tested with 12 concurrent appends and 16 concurrent cross-instance
  appends (two independent appenders, one chain). Honest limit: KVS has
  no compare-and-set, so the lock narrows
  the race window; head-verify/rebuild is the last defence.
- **Live Resurrection Watch:** monitors every registered real exit record
  the caller owns, rechecking through official APIs; access alive again
  after SEALED alarms RESURRECTED with a fresh receipt. Demo chain remains
  labelled demo only.
- **Identity authorization:** acting principal is the trusted Forge
  context.accountId, never payload. Only a record's owner or authorized
  accountIds may register-overwrite, inspect, monitor, or verify it;
  strangers and anonymous callers are forbidden. Demo records have no owner.

## Four high-differentiation detectors (19 Dec 2026)
- **Shadow Identity Detector — REAL via official API:** Jira user search by
  email, name, and username variants; active duplicate/alias accounts (same
  name/email or name-token email) report OPEN with exact identities.
- **Session & Device Revocation Proof — API limit:** no official Forge API
  proves another user's sessions/refresh tokens/trusted devices revoked.
  Unavailable honestly without signed IdP evidence (see A/B/C below).
- **Credential Exposure Detector — authorized connector only:** no secret
  values ever stored or inspected; without an authorized secret-manager/IdP
  connector it is unavailable. Signed evidence intake as below.
- **Delegated Access Detector — API limit:** no official Forge API lists
  delegation/impersonation/shared-mailbox/proxy access for another user;
  unavailable honestly without signed admin evidence (see below).
Judge Demo Mode scenarios for all four are labelled demo-scenario.

## Detector strengthening (19 Dec 2026)
- **Identity Correlation Engine:** shadow candidates carry identity,
  relationship evidence, high/medium/low confidence, source, and
  verification status. Similarity alone never concludes two accounts are the
  same person: high/medium active candidates are OPEN pending human identity
  review, low-confidence similarity is UNVERIFIED (needs review).
- **Session & Device Proof:** per-item REVOKED / ACTIVE / UNVERIFIED for
  active sessions, refresh tokens, trusted devices, persistent logins, and
  personal access tokens, from authoritative IdP evidence only. A disabled
  account alone never proves sessions revoked; uninventoried types are
  UNVERIFIED.
- **Credential Exposure:** metadata only — owner, status, permission,
  storage location, rotation/revocation proof. Secret values are stripped
  recursively and never stored. Authorized connectors only; uncertain
  attribution is UNVERIFIED, only reliably attributed credentials decide.
- **Delegated Access:** grantor, grantee, asset, permission, expiry, and
  revocation proof per grant, with direct vs indirect access paths counted
  and listed separately.

## A/B/C evidence & scope hardening (19 Dec 2026)
- **A. External evidence validation:** sessions/devices, credential exposure,
  delegated access, API tokens, and automation are verified only from a
  **signed original payload** by an authenticated, registered connector:
  Ed25519 (public key registered on the exit record) or HMAC-SHA256 (secret
  supplied only via the `LASTDAYPROOF_HMAC_CONNECTORS` Forge env var, never
  stored in KVS, records, or receipts). The digest must match the original
  payload, the signature binds connector + surface + source + checkedAt +
  digest + payload, the payload subject must match the leaver, the connector
  must be authorized for that surface, and evidence must be fresh. A digest
  alone, tampered payload, forged signature, untrusted connector, replayed
  evidence for another person/surface, or secret values inside the payload
  are all **UNVERIFIED**. Every accepted surface carries an origin/integrity
  audit (connectorId, alg, keyId, digestVerified, signatureVerified) into
  the receipt. The engine also downgrades any unsigned external verified/open
  claim in a snapshot record to unavailable.
- **B. Empty-inventory risk:** verified status for credential, delegated,
  session, token, and automation surfaces requires a **signed completeness
  attestation** inside the payload (complete, method, inventoryScope,
  itemCount matching the items, fresh attestedAt). An empty or partial
  inventory without it is UNVERIFIED and blocks SEALED, even when every
  listed item is revoked.
- **C. Critical scope baseline:** see "Scoped SEALED + critical baseline"
  above; rule `critical_scope_baseline` (21 rules total) fails whenever a
  critical surface is excluded, and the receipt lists `criticalExcluded`.

## Session / credential / delegated connectors (v4.7.0)
Official-API findings (19 Dec 2026): the Atlassian Admin API Access REST API
lists org user API tokens, but Atlassian states Forge/OAuth2 apps cannot
access it, so `connector/atlassian-admin.mjs` runs as an org admin outside
Forge and signs metadata-only evidence. No official Forge/Admin API lists
another user's sessions, refresh tokens, trusted devices, secret-manager
items, or delegation/shared-mailbox grants; those proofs come from the
customer's IdP/secret-manager/admin export signed by a registered connector
(`connector/keygen.mjs`, `connector/sign-evidence.mjs`, docs/CONNECTORS.md).
The global page's labelled signed-connector demo generates an ephemeral
Ed25519 keypair server-side, registers the public key, signs demo
session/credential/delegated/token/automation inventories, and verifies them
through the production signature + completeness gate on the live check —
source labelled `demo-reference-connector (labelled demo, not a real IdP)`.
It proves the signed-evidence path end-to-end; it is not IdP evidence.

## Hash-chain: integrity, not source truth
A VERIFIED receipt chain proves receipts were not altered or reordered after
issuance. It does **not** prove the source data inside a receipt was true.
Judge Demo Mode scenario `receipt-valid-source-wrong` demonstrates this: the
labelled demo source lies (reports 0 API tokens while demo ground truth has
one still active), the verdict seals wrongly on that source, and the receipt
chain still verifies. Tampering with the receipt afterwards breaks the
chain; a wrong source does not. Source truth is established only by
independent re-checks against official Atlassian APIs and signed connector
evidence — which is why live checks re-inspect sources instead of trusting
stored snapshots or receipts.

Privacy policy (public): https://mohamad824.github.io/lastdayproof-privacy/

## Main account revoked, alternate path still alive (Judge Demo, labelled; production v4.12.1 deployed)

The screenshot sequence for "revoked but still able to access": the primary
account is proven revoked, yet access survives through an alternate path.
All four states are labelled demo-scenario in UI and receipt and run on the
same 21-rule engine, shadow-identity and delegated-access detectors,
resurrection watch, and receipt chain — no separate demo verdict logic.

| Step | Scenario | Evidence | Verdict |
|---|---|---|---|
| 1 | `alternate-path-open` | Primary Jira, Confluence, groups (0 groups) and API tokens verified revoked; a shadow-identity candidate is still active and still in group `finance-approvers`, and shared-mailbox send-as [indirect] + delegated-admin [direct] grants are still live. A revocation request (Jira comment, status requested) is recorded on the record. | **OPEN**, 19/21 — failing exactly `shadow_identities_cleared` + `delegated_access_removed`. The request and the manager attestation seal nothing: a request is not proof of revocation. |
| 1b | `alternate-path-resurrected` | Same alternate path, back after a previous SEALED. | **RESURRECTED**, 19/21 — old receipt void; resurrection watch alarms with both alternate surfaces risk-ranked. |
| 2 | `alternate-path-revoked` | Alternate path actually revoked and re-read verified: shadow candidate disabled and removed from `finance-approvers` (0 active candidates), both delegated grants revoked with per-grant revocation proof and completeness attestation; every critical-baseline surface proven. | **SEALED**, 21/21 (demo). Receipt chain OPEN -> SEALED verifies (`prevHash` linked). |
| 2b | `alternate-path-revoked-unverified` | Alternate path revoked as in step 2, but `sessionsDevices` has no signed IdP evidence, so existing sessions/refresh tokens/trusted devices cannot be proven revoked. | **UNVERIFIED**, 20/21 — the honest improvement stops here. SEALED only when every critical surface is proven; without IdP credentials this is also the live ceiling. |

Adversarial coverage (51 scenarios total): closing only one alternate path
stays OPEN; an alternate-revoked claim without inventory-completeness proof
is UNVERIFIED; scoping `shadowIdentities`+`delegatedAccess` out of the check
can never seal (critical baseline). Live boundary unchanged: the real
tenant proof is the test-group groups-surface receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`
(group `lastdayproof-test-20261219124615`, before OPEN / after verified,
VERIFIED-REVOKED, never a person SEALED); sessionsDevices, apiTokens,
automation, credentialExposure and delegatedAccess remain UNVERIFIED live
without signed external evidence, real IdP/Admin API run not proven without
org/IdP credentials. Authenticated external MCP tools/list is proven
21 Dec 2026 on mzul7734.atlassian.net (exactly 4 tools, above).
The alternate-path buttons are deployed in production v4.12.1 (21:40 WIB,
Forge app version 5.2.0), grouped at the top of Judge Demo Mode as
"Alternate-path sequence — start here": Step 1 OPEN → Step 2 SEALED is
the main story, branches 1b RESURRECTED and 2b UNVERIFIED beside it, each
labelled with its expected verdict. Headless verification: forge deploy
list Success, installations up-to-date, unauthenticated MCP tools/list
HTTP 401 invalid_token. The new button layout had not been click-verified
in the live tenant UI at that time (headless only); verdicts are unit-tested.

## Five external surfaces — live status per surface (19 Dec 2026)

Alternate-path Step 2 SEALED is **demo-scenario only**. Separately, live SEALED 21/21 was proven 21 Dec 2026 for a labelled test leaver only (Auth0 test artifacts, zero live sessions, test-manager attestation, receipt `d688b5f9…`); no real employee has been SEALED. For a real exit without signed evidence all five external surfaces below are UNVERIFIED live, so branch 2b (UNVERIFIED) is the honest live ceiling there. (Table below is the 19 Dec 2026 per-surface record; the five were verified live only for the labelled test leaver above, via the signed bundle.)

| Surface | Live status | Why | Official API | Operator runbook to prove it |
|---|---|---|---|---|
| `sessionsDevices` | **UNVERIFIED live** | No signed IdP session/device inventory has ever been submitted; no IdP credential exists in this environment | None: no Forge/Admin API lists another user's sessions, refresh tokens, or trusted devices or proves revocation; Atlassian Administration device logout is UI-only, immediate not permanent, no API read-back | IdP admin (Okta/Entra/Google) revokes sessions/tokens/devices, exports one item per type (`active_session`, `refresh_token`, `trusted_device`, `persistent_login`, `personal_access_token`; `status: REVOKED`, `revokedAt`), signs via `connector/sign-evidence.mjs`, registers connector public key in `trustedConnectors` (surface `sessionsDevices`), submits as `externalEvidence` on `registerExit`, re-runs live check; missing type = UNVERIFIED |
| `apiTokens` | **UNVERIFIED live** | No organization API key run has been performed (`connector/atlassian-admin.mjs --check` exit 2, all admin env absent, 19 Dec 2026) | Yes, outside Forge only: Admin API Access `GET /admin/api-access/v1/orgs/{orgId}/api-tokens`, scope `read:tokens:admin`, organization API key; Atlassian states Forge/OAuth2 apps cannot access it | Org admin creates org API key (Atlassian Administration > Organization settings > API keys), runs `connector/keygen.mjs`, registers public key (surface `apiTokens`), runs `connector/atlassian-admin.mjs` with `ATLASSIAN_ADMIN_API_KEY` + `SUBJECT_ACCOUNT_ID` + `CONNECTOR_PRIVATE_KEY_PEM` (optional `ATLASSIAN_ORG_ID`/`SUBJECT_EMAIL`), submits signed output as `externalEvidence`, re-runs live check |
| `automation` | **UNVERIFIED live** | No signed automation/filter/dashboard ownership inventory has been submitted | None: no Forge API lists automation/filter/dashboard ownership for another user | Site admin transfers/disables owned automation rules, filters, dashboards, exports items (`status: revoked/disabled/removed`, each with `revocationProof`), signs via `connector/sign-evidence.mjs`, registers public key (surface `automation`), submits `externalEvidence`, re-runs live check; revoked claim without proof = UNVERIFIED |
| `credentialExposure` | **UNVERIFIED live** | No signed secret-manager/credential inventory has been submitted; the Admin token connector can also sign token-derived credential items but has not been run live | None: no Forge API lists another user's secret-manager items | Secret-manager admin rotates/revokes attributable credentials, exports metadata only (owner, status, permission, location, `attribution: reliable`, rotation/revocation proof; never secret values), signs via `connector/sign-evidence.mjs` (or `connector/atlassian-admin.mjs` for Atlassian tokens), registers public key (surface `credentialExposure`), submits, re-runs live check |
| `delegatedAccess` | **UNVERIFIED live** | No signed delegation/shared-mailbox inventory has been submitted | None: no Forge API lists delegation, impersonation, shared-mailbox, or proxy grants for another user | Mailbox/IdP admin removes grants, exports items (grantor, grantee, asset, permission, expiry, `accessPath: direct/indirect`, `revocationProof`), signs via `connector/sign-evidence.mjs`, registers public key (surface `delegatedAccess`), submits, re-runs live check |

Common gate for every row: evidence is accepted only as a signed original payload from a registered connector (Ed25519 public key in `trustedConnectors`, private key never sent to LastDayProof) with digest matching the payload, subject bound to the leaver, surface authorized, fresh `checkedAt`, and a signed inventory-completeness attestation; anything less stays UNVERIFIED and blocks SEALED. Full steps: docs/CONNECTORS.md. Until an operator runs a row for a given person, that surface is UNVERIFIED live for that person and their exit cannot be SEALED — Step 2 SEALED in Judge Demo Mode is demo-scenario only.

## Screenshots (labelled DEMO-SCENARIO UI states, 19 Dec 2026)

Three distinct DEMO-SCENARIO state cards: `docs/screenshots/screenshot-1.png` (OPEN), `docs/screenshots/screenshot-2.png` (SEALED), `docs/screenshots/screenshot-3.png` (UNVERIFIED). Distinctness and
README/audit version + test-claim consistency are enforced in CI by
`npm run check:docs` (blocking).

## External connector + revoked-access proof (v4.11.0 deployed, 19 Dec 2026)
- **Admin API connector corrected to the documented shape:** the API Access
  list returns `data[]` + `links.next`, owner under `user{id,email}`, live
  status `ALLOWED`. The previous mapper read top-level fields and would have
  dropped every real token before signing completeness — fixed, with
  regression tests; malformed/repeating pages now refuse to attest.
  `node connector/atlassian-admin.mjs --check` reports env presence (never
  values). Run 19 Dec 2026 in this environment: **not ready** — no
  organization API key / org id / connector private key is present, and no
  Okta/Entra/Google credentials exist here, so no real-IdP/Admin run is
  claimed. What is real here: the Forge CLI is logged in to the owner's
  Atlassian account and both installations report up-to-date; the live
  tenant check already returned OPEN for a still-active account.
- **Live revoked-access proof (button, not demo):** "Run live test-group
  revocation proof" creates a throwaway `lastdayproof-test-*` group on the
  site, adds only the signed-in principal, reads membership back (groups
  OPEN), removes the principal, reads back verified, deletes the group.
  Needs site administration + `manage:jira-configuration` (added for this
  only; payload input ignored, no account deleted). Surface-level proof;
  it does not seal a person's exit. Run live on the tenant 19 Dec 2026
  (group `lastdayproof-test-20261219124615`): before removal membership
  read back **OPEN** via both APIs; after removal read back **verified**
  absent via both APIs, group deleted, final absent read; verdict
  **VERIFIED-REVOKED**, receipt hash
  `ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac` on the
  `EXIT-TEST-GROUP-PROOF` chain (docs/EVIDENCE.md). This proves the
  groups surface only: sessionsDevices, apiTokens, automation,
  credentialExposure, and delegatedAccess remain explicitly
  **UNVERIFIED** (unavailable, fail-closed) without signed external
  evidence — the receipt makes no claim about them.
- **Test-group proof receipt chain (v4.11.0, deployed dev+prod 19 Dec 2026):** the
  proof now reads membership back two independent ways (principal's group
  list AND the group's member list, before and after), deletes the group
  in-flow, reads the principal's groups once more (name absent), and
  issues every run — verified or not — as a hash-chained receipt on the
  dedicated `EXIT-TEST-GROUP-PROOF` chain (verdict VERIFIED-REVOKED /
  UNVERIFIED, never SEALED; principal recorded only as a SHA-256 hash;
  steps carry action + HTTP status + timestamp). The UI shows the receipt
  hash + prev hash to document; `verifyChain` on that chain re-verifies
  it. Any read-back disagreement or delete failure is UNVERIFIED
  (fail-closed, unit-tested). 262/262 tests.
- **Session/device boundary:** no official Forge/Admin API lists another
  user's sessions, refresh tokens, or trusted devices or proves them
  revoked. Removing group membership (as in the live proof above) does
  not terminate existing browser/mobile sessions, refresh tokens, trusted
  devices, persistent logins, or personal access tokens. Atlassian
  Administration's device logout (managed accounts) is UI-only, immediate
  rather than permanent (sign-in again possible, mobile can lag), leaves
  API tokens working until separately revoked, and has no API read-back;
  a disabled account alone never proves sessions ended. Proof exists only
  as per-item REVOKED/ACTIVE/UNVERIFIED from authoritative signed
  IdP/admin connector evidence with a signed completeness attestation;
  uninventoried item types are UNVERIFIED and block SEALED. Stated in UI,
  docs/CONNECTORS.md, docs/EVIDENCE.md.

## External IdP revocation proof — local test IdP (20 Dec 2026)

The signed-evidence gate is no longer proven only by a labelled demo
connector signing hand-shaped JSON. `connector/idp/idp-connector.mjs`
talks HTTP to an identity provider that issued the subject's
active_session, refresh_token, trusted_device, persistent_login, and
personal_access_token, inventories them alive (OPEN through the real
`sessionsDevices` gate), revokes everything at the IdP, and re-verifies
death through independent read-backs (admin inventory all REVOKED;
userinfo with access/refreshed/session-cookie/PAT credentials all 401;
RFC 7662 introspection all active=false; refresh and re-login
invalid_grant) before signing evidence and issuing hash-chained
OPEN -> VERIFIED-REVOKED receipts (never SEALED; IdP unreachable at any
verification step = UNVERIFIED, anything still alive = OPEN). Run it:
`npm run proof:idp-local` (recorded 20 Dec 2026 run, 24 steps, receipts
in docs/EVIDENCE.md). 262/262 tests.

Honest label: the IdP is `connector/idp/local-idp.mjs`, a local-test-idp
on 127.0.0.1 with throwaway users — not production Okta/Entra/Google,
and real IdP/Admin API run not proven without org/IdP credentials.
sessionsDevices — **UNVERIFIED live** still (likewise apiTokens,
automation, credentialExposure, delegatedAccess — each **UNVERIFIED
live**); no real employee has been SEALED and Step 2 SEALED remains
demo-scenario only. The production run (vendor adapter + org admin
credential, operator steps) is in docs/CONNECTORS.md.

## Access Resurrection Detector — temporal (20 Dec 2026, production v4.13.1 deployed)

Revocation proof decays: a session, token, group membership, delegated
grant, or shadow identity can quietly come back after it was verified
dead. The old resurrection watch only compared verdicts (SEALED then
OPEN) — it could not say what came back, when, or whether access was
ever actually revoked. `src/core/resurrection.js` is the temporal
machine behind the alarm:

- **Baseline t0:** when revocation is verified, a signed, complete
  access snapshot is taken (registered-connector Ed25519/HMAC signature,
  digest over the payload, subject binding, signed completeness
  attestation with surface/item counts, required item types). A baseline
  exists only with zero live items; live items at t0 make an OPEN
  baseline, anything unproven is UNVERIFIED.
- **Re-check:** periodic or on-demand signed snapshots are compared
  item by item against t0. A live item that was dead at t0 is
  **reactivated**; absent from the complete t0 inventory is
  **newly-appeared** (new session/token, re-added group, new delegated
  grant, new shadow identity). Either is **RESURRECTED**, with findings
  naming surface, item, kind, baseline status, and first-seen
  snapshot/time (intermediate re-checks pin first-seen).
- **Never-revoked is not resurrection:** access already live at t0 stays
  **OPEN** at re-check, however new some items look — calling it
  RESURRECTED would fabricate a revocation that never happened.
- **Fail-closed:** unsigned, unregistered-connector, tampered,
  wrong-subject, secret-bearing, incomplete (partial inventory, missing
  baseline surface or required type, unavailable surface,
  unknown-status item), or out-of-order snapshots are **UNVERIFIED**;
  live items inside an incomplete snapshot are reported unconfirmed,
  never classified. A clean re-check stays **VERIFIED-REVOKED**.
- **Receipts:** every classification issues a hash-chained receipt,
  including the VERIFIED-REVOKED -> RESURRECTED transition; tampering
  with verdict or findings breaks the chain. The chain proves
  integrity/order, not source truth. Surface-scoped snapshots prove
  that surface only — never a person SEALED.

Integration, no new scope/manifest change: `registerExit` stores a
signed `resurrectionBaseline`; the `runResurrectionDetector` resolver
compares it with a supplied signed re-check snapshot for authorized
callers and appends the receipt to the record chain; Rovo
check/explain output appends the detector verdict when a re-check
snapshot is supplied (it never overrides the 21-rule verdict); the UI
has a labelled demo-scenario run (clean control VERIFIED-REVOKED, then
new PAT + re-added group + new shadow identity caught RESURRECTED).

End-to-end against the local test IdP (`npm run proof:resurrection-local`,
recorded run in docs/EVIDENCE.md): revoke-all verified
(VERIFIED-REVOKED + t0 baseline snapshot) -> control re-check
VERIFIED-REVOKED -> admin silently reactivates the leaver and mints a
new personal access token and a new session (detector not told) ->
re-check **RESURRECTED**, both artifacts named as newly-appeared,
receipts OPEN -> VERIFIED-REVOKED -> VERIFIED-REVOKED -> RESURRECTED
hash-chained. Honest label: local-test-idp, not production
Okta/Entra/Google; real IdP/Admin API run not proven without org/IdP
credentials. sessionsDevices — **UNVERIFIED live** still; apiTokens —
**UNVERIFIED live**; automation — **UNVERIFIED live**;
credentialExposure — **UNVERIFIED live**; delegatedAccess —
**UNVERIFIED live**. No live person has been SEALED; Step 2 SEALED
remains demo-scenario only. 262/262 tests (13 new
`test/resurrection.test.js` cases).


## Vendor IdP adapters + five-surface preflight (20 Dec 2026)

`connector/idp/vendor-adapters.mjs` implements the production Okta /
Microsoft Entra ID / Google Workspace / Auth0 admin-API adapters (inventory ->
revoke -> read-back -> signed evidence through the same sessionSurface
gate), fail-closed: REVOKED only from positive per-type proof, a
disabled/suspended account alone proves nothing, incomplete pagination
refuses completeness, and trusted_device stays UNVERIFIED without
operator device-inventory proof. Exercised only against synthetic
vendor-shaped fixtures + mock fetch (19 tests); never run against a
production tenant — real IdP run not proven without org admin
credentials. `connector/preflight-five-surfaces.mjs` checks an
externalEvidence bundle against the production gates and reports, per
surface, exactly what is missing before submission (exit 0 only at
5/5 READY). Headless UI click coverage now presses every rendered
button (runCheck, runLiveCheck, signed-connector demo, test-group
proof, verifyChain, resurrection) against real engine/resolver logic;
live-tenant clicking was not click-verified at that time (20 Dec 2026; superseded by the live SEALED re-click 22 Dec 2026, top of this README).
`connector/idp/okta-free-tenant-kit.mjs` (`npm run idp:okta-free-check`
/ `idp:okta-free-run`) is the free-tenant path: after a human registers
an Okta Integrator Free Plan org in a browser (business email +
agreement + activation + MFA; no API can create a tenant or SSWS
token), the kit creates a labelled test leaver, inventories grants +
enrolled devices, revokes, deactivates, reads back, and emits signed
evidence through the gate — mock-tested only, no free tenant created
yet, no vendor run claimed (docs/CONNECTORS.md).
`connector/idp/auth0-free-tenant-kit.mjs` (`npm run
idp:auth0-free-check` / `idp:auth0-free-run`, 21 Dec 2026) is the
Auth0 path: Free plan tenant (no card, 25,000 MAU, 1 tenant) plus a
22-day paid-features trial, after a human browser signup at
auth0.com/signup and M2M Management API authorization. Honest
boundary: Auth0 session/refresh-token Management API endpoints are
Enterprise-plan entitlements; whether the trial entitles them is not
proven until a run answers, and a 403 feature_not_enabled fails
closed UNVERIFIED with no evidence and no revoke call. The kit
requires explicit non-production tenant confirmation (plan is not
visible from the domain), touches only a labelled test leaver, and
was mock-tested (18 tests), then run live 21 Dec 2026 (below). apiTokens — **UNVERIFIED live**;
automation — **UNVERIFIED live**; credentialExposure —
**UNVERIFIED live**; delegatedAccess — **UNVERIFIED live**. No live
person has been SEALED; Step 2 SEALED remains demo-scenario only.
262/262 tests.

## Checklist proof (20 Dec 2026, `npm run proof:checklist`)

One local runner re-proves the judge checklist end to end
(`connector/run-checklist-proof.mjs`, 7 tests in
`test/checklist-proof.test.js`): (1) Shadow Identity Detector —
high/medium-confidence active candidates OPEN, low-confidence
UNVERIFIED (human review), inactive/none/self verified, similarity
never proves same person, alternate-path engine verdict OPEN;
(2) group revocation — stateful mock of the real Jira group APIs:
membership OPEN read back via both APIs, removed, verified absent via
both, group deleted, final absent read, VERIFIED-REVOKED (groups
surface only, never SEALED; read-back disagreement is UNVERIFIED) —
the live run remains group `lastdayproof-test-20261219124615`, receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`;
(3) sessions/tokens explicitly UNVERIFIED — no evidence, digest-only,
and empty-unsigned inventories all fail closed unavailable, matching
the per-surface live status above (sessionsDevices — **UNVERIFIED
live**, apiTokens — **UNVERIFIED live**, automation — **UNVERIFIED
live**, credentialExposure — **UNVERIFIED live**, delegatedAccess —
**UNVERIFIED live**); (4) no overclaim — an unproven critical surface
caps the verdict at UNVERIFIED, Step 2 SEALED remains demo-scenario
only, no real employee has been SEALED, and `check:docs` now bans
unqualified all-access-revoked phrasing in README/docs/skill;
(5) MCP OAuth boundary probed without browser or credential
20 Dec 2026: protected-resource metadata HTTP 200 with matching
resource, unauthenticated tools/list HTTP 401 `invalid_token`;
authenticated external MCP tools/list then not proven (dated
history); **superseded 21 Dec 2026: authenticated external MCP
tools/list PROVEN on mzul7734.atlassian.net, exactly 4 tools**
(check_last_day_proof, explain_open_access, get_exit_lineage,
request_revocation), read-only, no tool invoked. Clean-site installation claim rechecked consistent across
README/EVIDENCE: brand-new mzul7734.atlassian.net, production
Up-to-date major 5, not an empty tenant. Real IdP/Admin API run not
proven (Okta free tenant waits on a business email). 262/262 tests.

## Auth0 vendor run — VERIFIED-REVOKED (21 Dec 2026)

Real Auth0 Management API run on non-production tenant
`dev-dtmnb0pir7p41xfg.us.auth0.com`, labelled test leaver
labelled `lastdayproof-test` leaver, checked
2026-12-21T03:28:26Z: verdict **VERIFIED-REVOKED** for the
`sessionsDevices` surface. Grants, refresh tokens, sessions and
remembered browsers were deleted/invalidated, the user was blocked,
and complete read-backs were empty / `blocked=true`; signed evidence
digest `0e188d1fd5dfab88ef9352d094f86fceda4785d5a85fdf2f93e3a91e064188b5`
(connector `auth0-free-tenant-connector`, Ed25519). Honest scope: the
freshly created test user had zero live sessions/tokens/grants before
the run (before inventory was coverage-type UNVERIFIED), so this
proves the vendor revoke + read-back + signed-evidence path
end-to-end on a real external IdP — not that a live session died, not
a real employee, and not a customer production tenant. Already-issued
access tokens may live until expiry. The other four surfaces
(apiTokens, automation, credentialExposure, delegatedAccess) remain
UNVERIFIED live, no real employee has been SEALED, and Step 2 SEALED
remains demo-scenario only.

## Auth0 four surfaces — signed evidence READY 5/5 (21 Dec 2026)

Cause of the remaining gap: apiTokens, automation, credentialExposure
and delegatedAccess had never had signed evidence submitted from a real
external system. `connector/idp/auth0-four-surfaces.mjs`
(`npm run idp:auth0-four-surfaces`, Management API token on stdin only,
private_key_jwt auth, no client secret) now creates labelled test
artifacts in the same non-production Auth0 tenant
`dev-dtmnb0pir7p41xfg.us.auth0.com`, inventories, revokes, reads back
and signs each surface through the production gate: apiTokens =
client-grant deleted + read-back absent (consent-grant creation via
Management API is 404, verified live); automation = Auth0 Action
created (never bound), deleted + read-back absent; credentialExposure
= client credential deleted + GET 404 (secret discarded, metadata
only); delegatedAccess = role assigned to the labelled test leaver,
unassigned/deleted + roles/organizations read-back. Recorded run
2026-12-21T03:54:39Z: before counts 1/1/1/1, all four gates
`verified`, combined with the sessionsDevices Auth0 evidence the
five-surface preflight is **READY 5/5** (sessionsDevices, apiTokens,
automation, credentialExposure, delegatedAccess). Digests: apiTokens
`637391d38a5f1503d13f84f9dd9e97e552f8807a31a89f1ea7c382e8f9d948b7`,
automation `c83295ff919c27e30b4d4b1a6e38f0de81c0be22e0c313068a7ed2effcf6f084`,
credentialExposure `e4198a636c1170305fbf818f1d70469172a7dca80623db743757049bd67e52c9`,
delegatedAccess `530e76693d493c5a2bf0963989b6a4d0220bfb5536f0420f879f5c5d8e6d5d0e`.
Honest scope: Auth0 artifacts for a labelled test leaver — not
Atlassian API tokens/automation ownership, not a secret-manager or
mailbox inventory, not a real employee. For a live Atlassian person
apiTokens — **UNVERIFIED live**; automation — **UNVERIFIED live**;
credentialExposure — **UNVERIFIED live**; delegatedAccess —
**UNVERIFIED live**; sessionsDevices — **UNVERIFIED live** until
evidence bound to that person's accountId is submitted and re-checked
in the tenant. SEALED still additionally needs an inactive Atlassian
account (jira/confluence/groups/shadowIdentities verified for the same
person); no real employee has been SEALED and Step 2 SEALED remains
demo-scenario only. Tests: 262/262.

## Live SEALED attempt — UNVERIFIED 20/21, hardening deployed (21 Dec 2026)

The accountId-bound, manager-attested bundle for the suspended
labelled test leaver (groups emptied) was submitted live in
mzul7734.atlassian.net as `EXIT-SEALED-TEST`. Progression:
UNVERIFIED 19/21 checked 2026-12-21T05:32:50.987Z, receipt
`94269497a06ceb6a67b057eff5e794a15fc1919b199ac4048e9fa7674b6b1fea`
(shadow + sessionsDevices failing); after the v5.14.0 known-identity
shadow exclusion, pre-submit five-surface gate, and a fresh Auth0
bundle (checkedAt 2026-12-21T05:34:36.354Z, READY 5/5): UNVERIFIED
20/21 checked 2026-12-21T05:36:48.572Z, receipt
`4aa1a4e1f3d7c5b6e472798c988d2f87275ad1d5d3fb8d6385b0869517557142` —
every rule passing except `shadow_identities_cleared`, whose sole
candidate was this Forge app's own non-human "LastDayProof" account
(`accountType: app`, token-matched to the leaver local-part). Fixes
deployed since: v5.15.0 excludes non-human app accounts from shadow
candidates (listed in evidence; exact-email/alias app accounts and
human namesakes still block), and v5.16.0 adds all-users-directory
shadow search including inactive accounts (incomplete directory
fails closed, inactive candidates disclosed), admin binding to the
exact bundle trust digest (connector keys + evidence), and an
optional canonical bundle SHA-256 checksum refused on paste mismatch
(fresh bundle digest
`741c922ef1466ead739b4f7828f2249e5bb39dd0c2285611dd059e3c6ab1c03d`).
Tests 301/301, check:docs ok, forge lint clean, production v5.16.0,
installations Up-to-date including mzul7734.atlassian.net. Honest
scope unchanged: labelled test leaver, Auth0 test artifacts with
zero prior live sessions, test-manager attestation; not a real
employee, not a production tenant. **SEALED live is still unproven**
until the fresh bundle is resubmitted in the tenant (exitId
EXIT-SEALED-TEST, attestor/revoker blank, checksum above) and the
re-check returns SEALED 21/21. Full record: docs/EVIDENCE.md.


## Live SEALED 21/21 — labelled test leaver (21 Dec 2026, supersedes 20/21 above)

The fresh attested bundle (canonical SHA-256
`741c922ef1466ead739b4f7828f2249e5bb39dd0c2285611dd059e3c6ab1c03d`)
was resubmitted in mzul7734.atlassian.net as `EXIT-SEALED-TEST`
(attestor/revoker blank, checksum supplied) and the live re-check
returned **SEALED 21/21**, receipt `d688b5f9…`. This supersedes the
UNVERIFIED 20/21 record and every earlier "SEALED live still
unproven" statement in the dated sections above. Honest scope,
unchanged: labelled test leaver (suspended test account, groups
emptied), Auth0 test artifacts with zero live sessions,
test-manager attestation; not a real employee, not a production
tenant. no real employee has been SEALED. For a real exit,
sessionsDevices — **UNVERIFIED live**; apiTokens — **UNVERIFIED
live**; automation — **UNVERIFIED live**; credentialExposure —
**UNVERIFIED live**; delegatedAccess — **UNVERIFIED live** until
signed evidence bound to that person's accountId is submitted and
re-checked. Step 2 SEALED in Judge Demo Mode remains
demo-scenario only. Verify the bundle checksum and tamper
rejection yourself: `npm run verify:evidence` (docs/TESTING.md).

## Testing (21 Dec 2026)

Current suite: 321/321 tests. Playwright e2e (`npm run test:e2e`,
3 tests) drives the real frontend in Chromium over a local harness
— real core engine verdicts, mocked `@forge/react`/`@forge/bridge`,
labelled not live Atlassian proof. Security regressions pin the
shadow-exclusion, manager-attestation separation-of-duties,
empty-chain, and bundle-checksum bypasses fixed after production
v5.16.0, deployed in production v5.17.0 on 21 Dec 2026, carried
through v5.18.0 and v5.19.0 (historical) into current production
v5.20.0 (development v5.4.0; installations Up-to-date). Evidence verifier
(`npm run verify:evidence`) rejects tampered receipt chains,
bundles, signed evidence, and attestations. Adversarial offboarding
suite (`npm run test:adversarial`, 6/6) and Bruno evidence collection
(`npm run test:bruno`, 25/25 via Node runner; `bruno/` collection for
Bruno CLI) cover the six offboarding attack scenarios. GitHub
Actions runs all of the above plus Gitleaks/OSV/Semgrep/CodeQL on
every push. Full guide: docs/TESTING.md.
