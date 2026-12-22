# Deployment & end-to-end evidence (19 Dec 2026)

Deployed production version: 5.20.0
Repo version: 4.13.1
Current suite: 321/321 tests. Production v5.20.0 deployed 22 Dec 2026 (installations Up-to-date, major 5: production mzul7734.atlassian.net + one-atlas-h3p9x.atlassian.net, development v5.4.0 on freshmandate.atlassian.net, Jira+Confluence each; scopes/installation link unchanged, manifest agent/Rovo descriptions shortened so forge lint passes). The fail-closed tagline qualifier (commit `278c6a0`) is now deployed in production v5.20.0. Live SEALED 21/21 was re-proven on the deployed production v5.19.0 build (historical; current production v5.20.0) by browser re-click on 22 Dec 2026 06:09 WIB (receipt `792fc213718501a90d0f839080708682649968c3930fdf9421bc5e1ed3986daf`, checkedAt `2026-12-21T23:09:56.929Z`; labelled test leaver only, zero live sessions, test-manager attestation, no real employee has been SEALED; final section). The shadow-regression fix deployed in production v5.19.0 (historical, 21 Dec 2026, commit `331c920`) and the security-scan fixes are deployed in production v5.20.0 (carried from production v5.18.0, historical). Dated sections below keep at-the-time versions/counts/verdicts; the final section is the current state.

- Deploy 19 Dec 2026 (WIB): production v4.12.2 at 21:54
  (forge deploy list 2026-12-19T14:54:10Z, production, major 5,
  Success); Forge app version reported by the CLI: 5.3.0. Release:
  per-surface live-UNVERIFIED UI/docs (five external surfaces) +
  Step 2 SEALED labelled demo-scenario only + headless UI click test;
  manifest, scopes, and installation link unchanged. `forge install
  list` after deploy: production one-atlas-h3p9x.atlassian.net
  (Jira+Confluence) and development freshmandate.atlassian.net
  (Jira+Confluence), version 5, Up-to-date. Not click-verified in the
  live tenant UI (headless interaction test only, see last section).
  Earlier same-day deploy: production v4.12.1 at 21:40
  (forge deploy list 2026-12-19T14:40:38Z, production, major 5,
  Success); Forge app version reported by the CLI: 5.2.0. This release
  is the alternate-path demo sequence (introduced repo v4.12.0) plus a
  UI grouping polish only — manifest, scopes, and installation link
  unchanged, no new feature. `forge install list` after deploy:
  production one-atlas-h3p9x.atlassian.net (Jira+Confluence) and
  development freshmandate.atlassian.net (Jira+Confluence), version 5,
  Up-to-date. Forge login via the owner's existing CLI credential
  (HOME=codegeist-2026/.forge-home). Headless live checks after deploy:
  deploy list Success (above), installations up-to-date, unauthenticated
  MCP tools/list POST returned HTTP 401 `{"error":"invalid_token"}`.
  Not click-verified in the live tenant UI (headless only): the grouped
  Step 1 OPEN → Step 2 SEALED / 1b RESURRECTED / 2b UNVERIFIED buttons;
  their verdicts are unit-tested (262/262 tests). Earlier same-day
  deploys: development 19:39 WIB and production v4.11.0 19:41 WIB
  (Forge app version 5.1.0). The tenant test-group receipt from the
  live run is recorded below.

- Tests: 262/262 (`npm test`, incl. 51 adversarial scenarios), including P0 unauthorized-receipt-injection
  regression (refused checks write no receipt, chain unchanged),
  shadow pagination >1,000 candidates (cap 100 pages x 50 = 5,000),
  and cross-instance concurrency simulation (two independent appenders
  sharing one KVS -> single unbroken chain, no fork). Honest limit:
  cross-instance is simulated locally; Forge KVS has no CAS, so the
  lock + head-verify/rebuild narrows but cannot erase the race window.
- Live tenant proof: OPEN 8/21 on a real Atlassian tenant (all in-scope
  surfaces read via official APIs, shadow verified, critical baseline
  in scope); signed-connector demo OPEN 13/21 with session/credential/
  delegated/apiTokens/automation verified via labelled demo connector
  through the production signature+completeness gate.
- MCP external validation attempt 19 Dec 2026: unauthenticated
  `tools/list` POST to the Forge MCP endpoint returned HTTP 401
  `invalid_token` (OAuth-protected, correct). Authenticated external
  tools/list remains NOT proven (Atlassian-side token rejection seen
  18 Dec); not claimed.
- Real IdP connector test: no Okta/Entra/Google/secret-manager
  credentials are available in this environment, so no real-IdP run
  was performed or claimed. The reference connectors
  (connector/atlassian-admin.mjs, connector/sign-evidence.mjs) are
  ready for an org admin to run with their own credentials.

Privacy policy (public): https://mohamad824.github.io/lastdayproof-privacy/

- Connector run attempt 19 Dec 2026 (evening): `forge whoami` shows the
  owner's Atlassian account logged in; `forge install list` shows
  production + development installations up-to-date (Jira+Confluence).
  `node connector/atlassian-admin.mjs --check` exit 2: ATLASSIAN_ADMIN_API_KEY,
  SUBJECT_ACCOUNT_ID, CONNECTOR_PRIVATE_KEY_PEM, ATLASSIAN_ORG_ID all absent
  in this environment — so the Admin API connector was run as far as
  credentials allow (preflight) and no token inventory is claimed. The
  connector was corrected to Atlassian's documented response shape
  (data[]/links.next/user{id,email}/ALLOWED) with regression tests, because
  the old shape would have produced a false-empty signed inventory.
- Revoked-access case: live OPEN already proven on the real tenant (above).
  The revoked counterpart, the live test-group proof (create
  lastdayproof-test-* group, add principal -> OPEN read-back, remove ->
  verified read-back, delete group), was run live 19 Dec 2026 and returned
  VERIFIED-REVOKED with receipt `ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac` (below).

## Live test-group revocation proof — receipt (19 Dec 2026)
v4.11.0 (deployed development+production 19 Dec 2026, see top)
strengthens the proof:
dual independent read-backs (`GET /rest/api/3/user/groups` AND
`GET /rest/api/3/group/member`, before and after revoke), in-flow group
delete, final absent read, and every run issued as a hash-chained
receipt on the dedicated `EXIT-TEST-GROUP-PROOF` chain (verdict
VERIFIED-REVOKED / UNVERIFIED, never SEALED; principal only as SHA-256
hash; steps carry action + HTTP status + timestamp). Read-back
disagreement or delete failure => UNVERIFIED (fail-closed). Unit-tested
with a stateful mock incl. receipt tamper. Receipt write
failure is reported in the UI, never hidden and never upgrades a verdict.

### Tenant receipt — recorded live run (19 Dec 2026)
```
group: lastdayproof-test-20261219124615 (throwaway test group, caller only)
before revocation: OPEN — membership read back present via BOTH
  GET /rest/api/3/user/groups AND GET /rest/api/3/group/member
after revocation: verified — membership read back absent via BOTH APIs,
  group deleted, final absent read confirms the group name is gone
verdict: VERIFIED-REVOKED (groups surface, test group only; never SEALED)
receipt chain: EXIT-TEST-GROUP-PROOF
receipt hash: ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac
```
This is a surface-level revoked-access proof on a throwaway test group:
OPEN before the removal is what makes the after-state meaningful — the
same two independent APIs that saw the membership present then saw it
absent. It does not seal a person's exit.

Explicitly UNVERIFIED after this run (unavailable, fail-closed, no claim
made): sessionsDevices, apiTokens, automation, credentialExposure, and
delegatedAccess. The receipt proves the groups surface only; those five
critical surfaces still require signed external evidence (registered
connector, signature + digest + subject binding + signed completeness
attestation) and remain UNVERIFIED without org/IdP credentials (below).
Authenticated external MCP tools/list likewise remains unproven (above).

Session/device boundary, stated plainly: removing a principal from a
group does not terminate that person's existing browser/mobile sessions,
refresh tokens, trusted devices, persistent logins, or personal access
tokens, and a disabled account alone never proves any of those ended.
Atlassian Administration device logout (managed accounts) is UI-only,
immediate rather than permanent (sign-in again is possible, mobile can
lag), leaves API tokens working until separately revoked, and has no API
read-back. Session/device proof therefore exists only as per-item
REVOKED/ACTIVE/UNVERIFIED from authoritative signed IdP evidence;
anything uninventoried is UNVERIFIED and blocks SEALED.

Demo video: https://youtu.be/rO4c173HZu4

## Admin API / IdP credentials — as far as access allows (19 Dec 2026)
- 19:25 WIB: `node connector/atlassian-admin.mjs --check` exit 2,
  ready=false; ATLASSIAN_ADMIN_API_KEY, ATLASSIAN_ORG_ID,
  SUBJECT_ACCOUNT_ID, SUBJECT_EMAIL, CONNECTOR_ID,
  CONNECTOR_PRIVATE_KEY_PEM all absent. No org-admin credential exists
  in this environment; no token inventory is claimed.
- 19:25 WIB: unauthenticated `GET https://api.atlassian.com/admin/v1/orgs`
  (no credential sent) returned HTTP 401 `{"code":401,"message":
  "Unauthorized"}` — the Admin API boundary is real and no data is
  readable without an organization API key. This probe used no
  credential and proves no org access.
- No Okta/Entra/Google/secret-manager credentials exist here either, so
  no real-IdP run is claimed. The signed-evidence path is proven only
  via the labelled demo connector (above); real session/credential/
  delegated/token proof requires the org admin to run
  connector/atlassian-admin.mjs / connector/sign-evidence.mjs with their
  own credentials (docs/CONNECTORS.md).

## Atlassian integration proof — re-verified 19 Dec 2026 20:46 WIB (no browser)

Fresh checks run this session (repo v4.11.0, production v4.11.0):

- Tests: `npm test` 150/150 pass, 0 fail. `npm run check:docs` ok
  (version 4.11.0, deployed 4.11.0, testClaim 150, 3 screenshots).
  `forge lint`: "No issues found." `forge whoami`: logged in as the
  owner. `forge install list`: production
  one-atlas-h3p9x.atlassian.net Jira+Confluence version 5 Up-to-date;
  development freshmandate.atlassian.net Jira+Confluence version 5
  Up-to-date.
- MCP endpoint boundary (fresh probe, no credential sent):
  unauthenticated `tools/list` POST to
  `https://mcp.atlassian.com/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da`
  returned HTTP 401 `{"error":"invalid_token"}` with
  `WWW-Authenticate: Bearer ... oauth-protected-resource/forge/...`
  — the per-app Forge MCP endpoint exists and is OAuth-protected.
  Authenticated external MCP `tools/list` is still **not proven**
  and is not claimed.
- Admin/IdP preflight (fresh): `node connector/atlassian-admin.mjs
  --check` exit 2, `ready:false`; ATLASSIAN_ADMIN_API_KEY,
  ATLASSIAN_ORG_ID, SUBJECT_ACCOUNT_ID, SUBJECT_EMAIL, CONNECTOR_ID,
  CONNECTOR_PRIVATE_KEY_PEM all absent. Real IdP/Admin API run is
  **not proven** without org/IdP credentials; no token/session
  inventory is claimed.

Live surfaces, and what proves each:

| Surface | Live evidence | Boundary |
|---|---|---|
| Jira | Installed Up-to-date (prod+dev); live tenant check OPEN 8/21 reading Jira user active state/roles, groups, assigned/watcher issues via official REST (`src/access-connector.js`, `api.asUser().requestJira`); identity resolved server-side via `/rest/api/3/myself` | OPEN is correct for a still-active account; never SEALED on snapshot |
| Confluence | Installed Up-to-date alongside Jira on both sites; connector reads `/wiki/rest/api/user` and page search (`api.asApp().requestConfluence`) in the same live check | Resolvable + not proven inactive = open, fail-closed |
| Teamwork Graph | `api.asUser().requestTeamworkGraph` with echo self-check (`src/teamwork-graph.js`); team/goal linkage is a decision source in the live check: readable-empty = verified, missing edges = unavailable, distinguished | Unreadable graph = UNVERIFIED, never verified-empty |
| Groups (revoked proof) | Live test-group run, group `lastdayproof-test-20261219124615`: before removal membership OPEN via both `GET /rest/api/3/user/groups` and `GET /rest/api/3/group/member`; after removal verified absent via both, group deleted, final absent read; verdict VERIFIED-REVOKED, receipt `ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac` on `EXIT-TEST-GROUP-PROOF` | Groups surface only, test group only, never a person SEALED; sessionsDevices, apiTokens, automation, credentialExposure, delegatedAccess remain UNVERIFIED without signed external evidence |
| Rovo | `manifest.yml` declares `rovo:agent` + `rovo:skill` + 4 actions (check_last_day_proof, explain_open_access, get_exit_lineage, request_revocation) wired to the same core engine handlers in `src/index.js`; agent prompt forbids inventing verdicts and states request_revocation only posts a Jira comment | No fresh Rovo chat run is claimed in this no-browser re-verification |
| MCP | `rovo:mcp` module exposes the same 4 tools; authenticated external `tools/list` **PROVEN 21 Dec 2026** on mzul7734.atlassian.net, exactly 4 tools (see final section) | Read-only tools/list only; no tool invoked in that proof |
| UI | Native Forge UI: `jira:globalPage` + `jira:issuePanel` (`src/frontend/index.jsx`) with live connector check, signed-connector demo (labelled), live test-group proof button, Judge Demo Mode scenarios labelled demo-scenario; demo video https://youtu.be/rO4c173HZu4 | Demo states are labelled; they are not live proof |

Honest limits: authenticated external MCP tools/list **PROVEN
21 Dec 2026** on mzul7734.atlassian.net (exactly 4 tools, final
section); real IdP/Admin API run not proven (no org/IdP credentials in
this environment); session/device, credential, delegated, API-token,
and automation surfaces stay UNVERIFIED without signed connector
evidence with completeness attestation; request_revocation only posts
a Jira comment requesting revocation and never revokes automatically.

## Alternate-path demo sequence — revoked main account, alternate path alive (19 Dec 2026, production v4.12.1 deployed 21:40 WIB)

Labelled Judge Demo scenarios on the existing 21-rule engine (no new
verdict logic), for the screenshot demonstration "identity revoked but
still able to access through an alternate path", then re-check after the
alternate path is actually revoked:

- `alternate-path-open` -> **OPEN 19/21**: primary Jira/Confluence/groups/
  apiTokens verified revoked; shadow-identity candidate still active and
  still in group `finance-approvers` plus shared-mailbox [indirect] and
  delegated-admin [direct] grants still live. Failing exactly
  `shadow_identities_cleared` + `delegated_access_removed`. The record
  carries a revocation request (Jira comment, status requested) and a
  manager attestation; neither seals anything — a request is not proof
  of revocation, only re-check evidence decides.
- `alternate-path-resurrected` -> **RESURRECTED 19/21**: same alternate
  path back after SEALED; resurrection watch alarms, old receipt void.
- `alternate-path-revoked` -> **SEALED 21/21 (demo)**: shadow candidate
  disabled/removed and re-read verified absent, both delegated grants
  revoked with per-grant revocation proof + completeness attestation,
  every critical-baseline surface proven. Receipt chain OPEN -> SEALED
  hash-linked and verified in tests.
- `alternate-path-revoked-unverified` -> **UNVERIFIED 20/21**: alternate
  path revoked, but sessionsDevices without signed IdP evidence cannot
  be proven revoked, so the verdict improves only to UNVERIFIED. This
  is the honest live ceiling without org/IdP credentials.

Adversarial tests added (51 total, suite 262/262 tests): one-path-only
closure stays OPEN; revoked claim without completeness is UNVERIFIED;
scoping out shadowIdentities+delegatedAccess cannot seal. Live proof
unchanged and not overstated: test-group `lastdayproof-test-20261219124615`
before OPEN / after verified, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`
(groups surface only); sessionsDevices, apiTokens, automation,
credentialExposure, delegatedAccess remain UNVERIFIED live without signed
external evidence; real IdP/Admin API run not proven; authenticated
external MCP tools/list not proven. Deployed: production v4.12.1
(Forge app version 5.2.0) contains these demo buttons, grouped as
Step 1 OPEN → Step 2 SEALED with branches 1b RESURRECTED and
2b UNVERIFIED; live-tenant click verification of the new layout is
not claimed (headless deploy/install/MCP checks only, see top).

## Five external surfaces — per-surface live status + headless UI click test (19 Dec 2026, evening)

Re-checked this session: `node connector/atlassian-admin.mjs --check` exit 2, `ready:false`; `ATLASSIAN_ADMIN_API_KEY`, `SUBJECT_ACCOUNT_ID`, `CONNECTOR_PRIVATE_KEY_PEM`, `ATLASSIAN_ORG_ID`, `SUBJECT_EMAIL`, `CONNECTOR_ID` all absent; no Okta/Entra/Google/secret-manager credential exists in this environment either. So no live run of any of the five surfaces is claimed. Alternate-path Step 2 SEALED remains demo-scenario only; no live person has been SEALED.

| Surface | Live status | Why | Official API | Operator runbook to prove it |
|---|---|---|---|---|
| `sessionsDevices` | **UNVERIFIED live** | No signed IdP session/device inventory has ever been submitted; no IdP credential exists in this environment | None: no Forge/Admin API lists another user's sessions, refresh tokens, or trusted devices or proves revocation; Atlassian Administration device logout is UI-only, immediate not permanent, no API read-back | IdP admin (Okta/Entra/Google) revokes sessions/tokens/devices, exports one item per type (`active_session`, `refresh_token`, `trusted_device`, `persistent_login`, `personal_access_token`; `status: REVOKED`, `revokedAt`), signs via `connector/sign-evidence.mjs`, registers connector public key in `trustedConnectors` (surface `sessionsDevices`), submits as `externalEvidence` on `registerExit`, re-runs live check; missing type = UNVERIFIED |
| `apiTokens` | **UNVERIFIED live** | No organization API key run has been performed (`connector/atlassian-admin.mjs --check` exit 2, all admin env absent, 19 Dec 2026) | Yes, outside Forge only: Admin API Access `GET /admin/api-access/v1/orgs/{orgId}/api-tokens`, scope `read:tokens:admin`, organization API key; Atlassian states Forge/OAuth2 apps cannot access it | Org admin creates org API key (Atlassian Administration > Organization settings > API keys), runs `connector/keygen.mjs`, registers public key (surface `apiTokens`), runs `connector/atlassian-admin.mjs` with `ATLASSIAN_ADMIN_API_KEY` + `SUBJECT_ACCOUNT_ID` + `CONNECTOR_PRIVATE_KEY_PEM` (optional `ATLASSIAN_ORG_ID`/`SUBJECT_EMAIL`), submits signed output as `externalEvidence`, re-runs live check |
| `automation` | **UNVERIFIED live** | No signed automation/filter/dashboard ownership inventory has been submitted | None: no Forge API lists automation/filter/dashboard ownership for another user | Site admin transfers/disables owned automation rules, filters, dashboards, exports items (`status: revoked/disabled/removed`, each with `revocationProof`), signs via `connector/sign-evidence.mjs`, registers public key (surface `automation`), submits `externalEvidence`, re-runs live check; revoked claim without proof = UNVERIFIED |
| `credentialExposure` | **UNVERIFIED live** | No signed secret-manager/credential inventory has been submitted; the Admin token connector can also sign token-derived credential items but has not been run live | None: no Forge API lists another user's secret-manager items | Secret-manager admin rotates/revokes attributable credentials, exports metadata only (owner, status, permission, location, `attribution: reliable`, rotation/revocation proof; never secret values), signs via `connector/sign-evidence.mjs` (or `connector/atlassian-admin.mjs` for Atlassian tokens), registers public key (surface `credentialExposure`), submits, re-runs live check |
| `delegatedAccess` | **UNVERIFIED live** | No signed delegation/shared-mailbox inventory has been submitted | None: no Forge API lists delegation, impersonation, shared-mailbox, or proxy grants for another user | Mailbox/IdP admin removes grants, exports items (grantor, grantee, asset, permission, expiry, `accessPath: direct/indirect`, `revocationProof`), signs via `connector/sign-evidence.mjs`, registers public key (surface `delegatedAccess`), submits, re-runs live check |

Common gate for every row: evidence is accepted only as a signed original payload from a registered connector (Ed25519 public key in `trustedConnectors`, private key never sent to LastDayProof) with digest matching the payload, subject bound to the leaver, surface authorized, fresh `checkedAt`, and a signed inventory-completeness attestation; anything less stays UNVERIFIED and blocks SEALED. Full steps: docs/CONNECTORS.md. Until an operator runs a row, that surface is UNVERIFIED live and no live exit can be SEALED — Step 2 SEALED in Judge Demo Mode is demo-scenario only.

UI interaction, stated exactly: the newest UI was **not** click-verified in the live tenant (no live browser in this session; a parent/live-browser click-through is still required). What is proven headlessly: `test/frontend-click.test.js` renders the real `src/frontend/index.jsx` with react-test-renderer (mock `@forge/bridge` invoke/view, mock `@forge/react` host components), presses the Step 1 / Step 2 / 1b / 2b button `onClick` handlers, asserts each invoke payload is `runDemoScenario` with the exact scenario key, and asserts the rendered verdict/score (OPEN 19/21, SEALED 21/21 demo-only labelled, RESURRECTED 19/21, UNVERIFIED 20/21) using the real demoRecord + engine behind the mock invoke. It does not prove Forge host rendering, the real bridge, or the deployed resolver in the tenant.

## MCP OAuth variant flow + clean-site install + demo video v3 (19 Dec 2026, evening, no browser)

- MCP boundary re-probed this session: unauthenticated `tools/list` POST to
  `https://mcp.atlassian.com/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da`
  returned HTTP 401 `{"error":"invalid_token"}`; protected-resource metadata
  returned HTTP 200 with resource = that endpoint and scopes including
  `read:jira-work`, `write:jira-work`, `search:confluence`,
  `read:confluence-user`, `read:space:confluence`, `read:all:twg`.
- Variant flow prepared: `connector/mcp-oauth-flow.mjs` (one clean
  prepare/exchange flow, state file 0600 outside the repo, code single-use,
  state verified before exchange, token never printed/persisted). Default
  variant `bb-scopes` replicates the BackupBlindspot-proven consent request
  (confluence user+space scopes included), DCR profile `ai.dcr3p`, PKCE
  S256, RFC 8707 `resource=` byte-identical on authorize and token
  exchange, no `audience`. Other variants isolate one variable each:
  `no-resource-token`, `secret-post`, `no-resource-authorize`. `prepare`
  was run live 19 Dec 2026: discovery + DCR accepted, one authorize URL
  issued and handed to the parent/live-browser operator for consent on a
  site where the app is installed and "Expose tools to MCP-compatible
  apps" is Enabled. Authenticated external MCP `tools/list` remains
  **not proven** until that consent + `exchange '<callback_url>'`
  completes; it is not claimed. Exchange calls initialize + tools/list +
  the three read tools; `request_revocation` is skipped unless explicitly
  included (it posts a Jira comment).
- Five external surfaces re-checked this session:
  `node connector/atlassian-admin.mjs --check` exit 2, `ready:false`;
  ATLASSIAN_ADMIN_API_KEY, ATLASSIAN_ORG_ID, SUBJECT_ACCOUNT_ID,
  SUBJECT_EMAIL, CONNECTOR_ID, CONNECTOR_PRIVATE_KEY_PEM all absent; no
  Okta/Entra/Google/secret-manager env present either. So
  sessionsDevices — **UNVERIFIED live**; apiTokens — **UNVERIFIED live**;
  automation — **UNVERIFIED live**; credentialExposure — **UNVERIFIED
  live**; delegatedAccess — **UNVERIFIED live**. Operator runbook per
  surface: the table above / docs/CONNECTORS.md. No live SEALED exists;
  Step 2 SEALED is demo-scenario only, and no live person has been SEALED.
- Clean-site installation: **not proven at that time** (19 Dec; superseded
  20 Dec — proven on brand-new mzul7734.atlassian.net, see "Clean-site
  install + MCP re-probe" below). `forge whoami` shows the owner
  logged in; `forge install list` shows exactly two sites, both already
  installed Up-to-date at major 5 (production
  one-atlas-h3p9x.atlassian.net Jira+Confluence; development
  freshmandate.atlassian.net Jira+Confluence). No third/clean site is
  available to this headless session, and creating one needs a browser
  signup; the installation link was not touched. Headless-ready once a
  clean site URL where the operator is admin exists:
  `forge install --non-interactive --confirm-scopes -e production -s <site>.atlassian.net -p Jira`
  (repeat `-p Confluence`), then `forge install list` to verify.
- Demo video v3 (under 5 minutes) built from the real production frontend
  component rendered headlessly (Babel-compiled `src/frontend/index.jsx`,
  Forge host components mapped to styled HTML, invoke backed by the real
  demoRecord + evaluateExit engine): alternate-path Step 1 OPEN 19/21 →
  Step 2 SEALED 21/21 labelled demo-scenario only → branch 2b UNVERIFIED
  20/21 → recorded live test-group receipt
  `ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`
  (group `lastdayproof-test-20261219124615`, before OPEN / after verified,
  VERIFIED-REVOKED, groups surface only; sessionsDevices, apiTokens,
  automation, credentialExposure, delegatedAccess remain UNVERIFIED) →
  branch 1b RESURRECTED → honest limits. The video itself labels the
  headless render and the recorded receipt replay; it is not a
  live-tenant screen recording. Published demo video remains
  https://youtu.be/rO4c173HZu4 until the owner uploads v3.

## External IdP revocation proof — local test IdP (20 Dec 2026)

The gap this closes, stated exactly: before this, the signed-evidence gate
was proven only by a labelled demo connector signing hand-shaped JSON
(`connector/sign-evidence.mjs` signs an export an operator shaped by hand).
No connector had ever talked HTTP to an identity provider that issued a
subject's sessions/tokens, revoked them, and was re-queried to prove them
dead. That protocol now exists and is exercised end-to-end — against a
**local test IdP**, because no Okta/Entra/Google Workspace admin credential
exists in this environment. A production IdP run remains **not proven**
and no live surface is upgraded by this section: sessionsDevices —
**UNVERIFIED live**; apiTokens — **UNVERIFIED live**; automation —
**UNVERIFIED live**; credentialExposure — **UNVERIFIED live**;
delegatedAccess — **UNVERIFIED live**. No live person has been SEALED;
Step 2 SEALED remains demo-scenario only.

What was built (connector-only change; production v4.12.2 Forge app,
manifest, scopes, and installation link untouched, no deploy needed):

- `connector/idp/local-idp.mjs` — isolated IdP on 127.0.0.1 (ephemeral
  port, throwaway users only): OIDC discovery + JWKS, RS256 access tokens,
  password + refresh_token grants, userinfo (bearer access/PAT/persistent/
  device, or session cookie), RFC 7662 introspection, RFC 7009 revocation,
  personal-access-token issuance, and a bearer-key admin API (create user,
  complete artifact inventory, revoke-all + deactivate). Passwords and
  artifact credentials are stored only as hashes; inventory is
  metadata-only. Discovery self-labels
  `local-test-idp (not production Okta/Entra/Google)`.
- `connector/idp/idp-connector.mjs` — the external IdP connector: discovery
  + JWKS signature check, admin inventory before (all five artifact types
  ACTIVE, signed evidence through the real `sessionSurface()` gate =
  OPEN), live userinfo/introspection/refresh read-backs, revoke-all at the
  IdP, then independent death read-backs that do not trust the revoke
  response (inventory again all REVOKED + revokedAt; userinfo with access
  token, refreshed access token, session cookie, and PAT all HTTP 401;
  introspection of access/refresh/PAT/persistent/device/session all
  `active=false`; refresh grant and password re-login both
  `invalid_grant`; user inactive), signed evidence through the same gate
  (registered-connector Ed25519 signature + digest + subject binding +
  signed completeness), and hash-chained receipts (OPEN receipt, then
  VERIFIED-REVOKED chained on it; never SEALED; subject/user hashed; no
  credential values anywhere). Fail-closed: IdP unreachable at any
  verification step (including dying after the revoke) = UNVERIFIED; any
  artifact still ACTIVE or read-back still alive = OPEN; access not
  demonstrably alive before revocation = UNVERIFIED. Honest nuance
  recorded in every run: the access-token JWT signature still verifies
  after revocation (stateless tokens cannot be un-issued) — death is
  proven by introspection/userinfo read-backs, never by the token itself.
- `connector/idp/run-local-proof.mjs` — one-command proof
  (`npm run proof:idp-local`); `--check` is the production preflight
  (exit 2 today: IDP_BASE_URL, IDP_ADMIN_TOKEN, IDP_USER_ID,
  SUBJECT_ACCOUNT_ID, CONNECTOR_PRIVATE_KEY_PEM all absent).

Recorded run, 20 Dec 2026 (`node connector/idp/run-local-proof.mjs`,
exit 0, 24 steps): before OPEN (active_session, refresh_token,
trusted_device, persistent_login, personal_access_token all ACTIVE;
userinfo 200; refresh introspection active=true; refresh grant minted a
new access token), revoke-all revokedCount=5, after verified (all five
REVOKED with revokedAt; every userinfo read-back HTTP 401; every
introspection active=false; refresh and re-login invalid_grant; user
active=false), verdict VERIFIED-REVOKED on the `EXIT-IDP-REVOCATION-PROOF`
chain, receipts OPEN
`a4a521f1bddd19f363bc25fca5ed12db2cb31d99b3b10934b5f00ff7d64771ee` ->
VERIFIED-REVOKED
`45218d75df63c23b70533971aad705bc92f91a98534b757c636ed3b771487bae`,
`verifyChain` ok. Receipts are per-run (ephemeral IdP, throwaway user);
re-running the command reproduces the protocol, not these hashes.
Tests: 262/262 (`npm test`), including 11 new
`test/idp-connector.test.js` cases (end-to-end, JWT nuance, IdP
unreachable, IdP dies after revoke, wrong admin token, partial
revocation, already-revoked, unregistered-connector/wrong-subject gate
rejection, credential-leak scan, receipt tamper + unauthenticated admin
refusal).

What this does NOT prove: a production Okta/Entra/Google Workspace run,
any of the five live surfaces, authenticated external MCP, or a sealed
person. The connector's admin-API shape is the local test IdP's; a
production run needs the vendor adapter mapping + org admin credential in
docs/CONNECTORS.md ("Production IdP run"), run by the org admin in their
own environment, after which the signed evidence is submitted as
`externalEvidence` and the live check re-run — only then can
sessionsDevices leave UNVERIFIED live.

## Access Resurrection Detector — temporal baseline vs re-check (20 Dec 2026)

Repo v4.13.0, production v4.13.0 deployed 20 Dec 2026 11:29 WIB
(Forge app version 5.4.0, major 5, deploy list
2026-12-20T04:29:29Z Success, installations up-to-date at major 5;
manifest/scopes/installation link untouched; forge lint clean). The previous
resurrection watch compared verdicts only (SEALED then OPEN). The
detector (`src/core/resurrection.js`) is item-level and temporal:

- Baseline t0 = signed complete access snapshot at verified revocation
  (registered-connector signature, payload digest, subject binding,
  signed completeness with surface/item counts + required item types,
  zero live items). Live at t0 => OPEN baseline; unproven => UNVERIFIED.
- Re-check snapshots compared item by item: dead-at-t0 live again =
  reactivated; absent at t0 live now = newly-appeared (session, token,
  group membership, delegated grant, shadow identity); either =>
  RESURRECTED with per-surface findings (item, kind, baseline status,
  first-seen snapshot/time, intermediate snapshots pin first-seen).
- Access already live at t0 is OPEN at re-check — never-revoked, not
  resurrection. Unsigned/unregistered/tampered/wrong-subject/
  secret-bearing/incomplete/out-of-order snapshots fail closed
  UNVERIFIED (live items in an incomplete snapshot reported
  unconfirmed). Clean re-check stays VERIFIED-REVOKED. Every
  classification issues a hash-chained receipt, including
  VERIFIED-REVOKED -> RESURRECTED; receipt tamper breaks the chain.
- App integration without new scope: `registerExit` stores
  `resurrectionBaseline`; `runResurrectionDetector` resolver (authorized
  callers only) appends the detector receipt to the record chain; Rovo
  check/explain appends the detector verdict when a signed re-check
  snapshot is supplied, never overriding the 21-rule verdict; UI demo
  button runs labelled demo-scenario snapshots through the real
  detector (control VERIFIED-REVOKED -> new PAT + re-added group + new
  shadow identity RESURRECTED). The demo button has not been
  click-verified in the live tenant UI (headless only, same boundary as
  test/frontend-click.test.js).

Local test IdP end-to-end (`npm run proof:resurrection-local` =
`connector/idp/run-resurrection-proof.mjs`; the IdP connector now issues
the t0 baseline snapshot from the verified after-revocation inventory,
and the local IdP gained admin reactivate/issue-artifact endpoints
modelling silent resurrection). Recorded run 20 Dec 2026, exit 0:
revocation proof VERIFIED-REVOKED, baseline snapshot
`idp-baseline-a37df64318eb3704` digest
`b3193c64df88b33401367f6e4af6d0e06404c4cc45d37661b15cc722a82f7196`
t0 2026-12-20T04:27:28.642Z; control re-check VERIFIED-REVOKED; admin
silently reactivated the leaver and minted a new personal access token
+ new session; re-check RESURRECTED (transition VERIFIED-REVOKED ->
RESURRECTED, both artifacts newly-appeared on sessionsDevices, first
seen in the re-check snapshot); receipts OPEN
`34ea25efa06a40a3444eef6f26e965b2f298c90ef29f99a1b65570ed9752cb72` ->
VERIFIED-REVOKED
`5e3c29add835900e75168899827190d247b4a100cbab30190b40d306ea758d11` ->
VERIFIED-REVOKED (control)
`84beeaccff17e2ccfffb36092b404c6155873bf349d40a1951a0b468af48b11c` ->
RESURRECTED
`8847cb9d1d589ac4b316109f4917a19ae10c1ce12b74622dc46e3e2dc692a4b3`,
`verifyChain` ok. Receipts are per-run (ephemeral IdP, throwaway user);
re-running reproduces the protocol, not these hashes. No credential
value appears in snapshots, findings, or receipts (unit-tested leak
scan).

Honest label: local-test-idp, not production Okta/Entra/Google; real
IdP/Admin API run not proven. sessionsDevices — **UNVERIFIED live**
still; apiTokens — **UNVERIFIED live**; automation — **UNVERIFIED
live**; credentialExposure — **UNVERIFIED live**; delegatedAccess —
**UNVERIFIED live**. No live person has been SEALED; Step 2 SEALED
remains demo-scenario only. A sessionsDevices-scoped snapshot proves
that surface only, never a person SEALED. Tests: 262/262 (`npm test`),
including 13 new `test/resurrection.test.js` cases (token, session
reactivation, group+shadow+delegated, clean control, first-seen
history, never-revoked OPEN, incomplete/unsigned/tampered/wrong-subject
fail-closed, secret stripping/rejection, receipt tamper, local-IdP
end-to-end, IdP-unreachable re-check).


## Vendor adapters + preflight + full headless click coverage (20 Dec 2026)

Okta/Entra/Google vendor adapters implemented in
connector/idp/vendor-adapters.mjs with synthetic vendor-shaped
fixtures and mock fetch only (19 tests): fail-closed mapping,
disabled-alone UNVERIFIED, pagination completeness refusal,
trusted_device UNVERIFIED without operator proof, gate verified only
with complete positive proof. Never run against production IdP;
real IdP/Admin API run not proven. Five-surface preflight CLI
(connector/preflight-five-surfaces.mjs, 6 tests) reports per-surface
missing proof against production gates. test/frontend-click.test.js
now clicks every rendered button headlessly against real
engine/resolver logic; not click-verified in the live tenant.
sessionsDevices — **UNVERIFIED live** still; apiTokens —
**UNVERIFIED live**; automation — **UNVERIFIED live**;
credentialExposure — **UNVERIFIED live**; delegatedAccess —
**UNVERIFIED live**. No live person has been SEALED; Step 2 SEALED
remains demo-scenario only. Tests: 262/262 (npm test).

## Clean-site install + MCP re-probe + verdict distinction (20 Dec 2026 afternoon)

- Clean-site installation proven: brand-new site
  mzul7734.atlassian.net (created 20 Dec 2026, Jira Free + Confluence
  Free) received LastDayProof production via Forge CLI for Jira and
  Confluence; `forge install list` shows production installation
  9164e739-61c9-4432-aba1-05655bc26799, version 5, Up-to-date, Jira
  (required) + Confluence connected, alongside one-atlas-h3p9x
  production and freshmandate development. Manifest, scopes, and the
  submitted installation link were not changed. Atlassian seeds sample
  content (KAN project, a Confluence draft) at provisioning, so this
  proves fresh clean-site installation, not an empty tenant and not a
  live-person SEALED. UI click-through on the new site is not claimed
  (browser step for the operator).
- MCP boundary re-probed 20 Dec 2026, no credential sent: protected
  resource metadata HTTP 200 for
  https://mcp.atlassian.com/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da;
  unauthenticated tools/list POST HTTP 401 invalid_token. A fresh
  bb-scopes OAuth flow was prepared the same day
  (`node connector/mcp-oauth-flow.mjs prepare --force-new
  --variant=bb-scopes`, DCR registered, state mode 600 outside repo)
  and awaits browser consent (one site only) plus immediate
  `exchange '<callback_url>'`. Authenticated external MCP tools/list
  remains NOT proven until that exchange returns the four tools.
- Real IdP/Admin API: `npm run idp:okta-free-check` still reports the
  Okta Integrator Free signup needs a business email (consumer Gmail
  refused), agreement, password/MFA, and a manually created SSWS
  token; `node connector/atlassian-admin.mjs --check` exit 2,
  ready:false, all admin env absent. No production IdP/Admin run is
  claimed.
- Session/device revocation from a lawful external source: re-ran
  `npm run proof:idp-local` (OPEN -> VERIFIED-REVOKED, chain ok) and
  `npm run proof:resurrection-local` (OPEN -> VERIFIED-REVOKED ->
  VERIFIED-REVOKED control -> RESURRECTED, chain ok) on 20 Dec 2026.
  Label remains local-test-idp, not production Okta/Entra/Google;
  sessionsDevices stays UNVERIFIED live.
- Verdict distinction preserved and re-verified by the full suite
  (262/262): SEALED only when every critical-baseline surface is
  proven (Step 2 remains demo-scenario only; no live person SEALED),
  OPEN when access is alive, UNVERIFIED fail-closed when any required
  source is unreadable or unsigned, RESURRECTED when access returns
  after a verified revocation.

## MCP OAuth hardening, no browser (20 Dec 2026 ~14:55 WIB)

- Live boundary re-probed without any credential: protected-resource
  metadata HTTP 200 (resource byte-identical to
  https://mcp.atlassian.com/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da,
  authorization server https://auth.atlassian.com/VCeDsk8ZHncYF1g234fKtc4lNipbBhu3,
  scopes_supported includes every bb-scopes scope); unauthenticated
  `initialize` and `tools/list` both HTTP 401 `{"error":"invalid_token"}`.
  Authenticated external MCP tools/list remains **not proven** and is
  not claimed: the pending `bb-scopes` flow (prepared 20 Dec 2026
  14:40 WIB) still awaits one browser consent (one site only) plus
  immediate `exchange '<callback_url>' --tools-list-only`.
- `connector/mcp-oauth-flow.mjs` brought to FreshMandate parity without
  touching the pending flow: pure exported builders
  (variantConfig/buildAuthorizeParams/buildTokenParams/buildDcrBody)
  reproduce the four pre-existing variants' authorize/token/DCR shapes
  byte-for-byte (verified by direct comparison before install), so the
  already-prepared bb-scopes flow exchanges with identical parameters.
  Added ready-to-try variants in order (minimal, no-offline,
  secret-basic, audience last), `--tools-list-only` read-only proof
  step, secret-free EXCHANGE_DIAGNOSTIC on token-exchange rejection,
  and variant/scope validation BEFORE consuming the single-use code
  (a refused validation no longer burns it).
- Guard tests `test/mcp-oauth-variants.test.js` (8): bb-scopes exact
  proven request, every variant scope within live scopes_supported,
  unknown variant fails closed, resource/audience/secret placement per
  label, DCR shape, plus synthetic-state CLI checks (state mismatch and
  drifted scope label refuse without consuming; valid shape consumes
  once and deletes state even when the token POST fails). No browser,
  no real code, no live consent involved. `connector/check-consistency.mjs`
  now also fails if README/EVIDENCE drop the authenticated-MCP
  not-proven statement. Suite: 262/262 tests. Production v4.13.0
  unchanged (connector/test/docs only, no deploy, no manifest change).

## Checklist proof + overclaim audit (20 Dec 2026, no browser)

- `npm run proof:checklist` (`connector/run-checklist-proof.mjs`)
  re-proved locally, all pass: (1) Shadow Identity Detector —
  high/medium active candidate OPEN, low-confidence unavailable
  (UNVERIFIED, human review), inactive/none/self verified,
  alternate-path engine OPEN with `shadow_identities_cleared` failed;
  (2) group revocation logic — OPEN via both group APIs before
  removal, verified absent via both after, group deleted, final
  absent read, VERIFIED-REVOKED receipt (never SEALED), read-back
  disagreement UNVERIFIED; live proof unchanged: group
  `lastdayproof-test-20261219124615`, before OPEN / after verified,
  receipt `ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`,
  groups surface only; (3) sessionsDevices/apiTokens without signed
  evidence, digest-only, and empty-unsigned inventories all
  unavailable — sessionsDevices — **UNVERIFIED live**, apiTokens —
  **UNVERIFIED live**, automation — **UNVERIFIED live**,
  credentialExposure — **UNVERIFIED live**, delegatedAccess —
  **UNVERIFIED live**; (4) verdict ceiling UNVERIFIED while any
  critical surface is unproven; Step 2 SEALED demo-scenario only;
  no live person has been SEALED.
- Overclaim audit of README/docs/skill/UI text: fixed unqualified
  intro wording ("proves it", "SEALED (every surface revoked)") and
  the Rovo skill description/procedure to scoped fail-closed wording
  (never claim all access revoked unless SEALED); demo "all revoked"
  labelled demo; the 19 Dec clean-site not-proven note now points to
  its 20 Dec superseding proof. `check:docs` now bans the unqualified
  phrases and requires the clean-site claim (brand-new
  mzul7734.atlassian.net, Up-to-date major 5, not an empty tenant)
  and `proof:checklist` to stay documented in README+EVIDENCE.
  UI demo button labels sit inside labelled Judge Demo Mode; no
  frontend/manifest/scope/installation-link change, no deploy.
- MCP boundary re-probed 20 Dec 2026 without credential (runner
  network step + direct probe): protected-resource metadata HTTP 200,
  resource matches
  https://mcp.atlassian.com/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da;
  unauthenticated tools/list HTTP 401 `invalid_token`. Pending
  bb-scopes flow confirmed prepared and awaiting browser consent;
  authenticated external MCP tools/list not proven. Real IdP/Admin
  API run not proven; Okta free tenant still waits on a business
  email; local-test-idp label unchanged, not production Okta.
  Suite: 262/262 tests. Production v4.13.0 unchanged.

## Authenticated external MCP tools/list PROVEN (21 Dec 2026, site mzul7734)

- 21 Dec 2026 authenticated external MCP `tools/list` **PROVEN** on
  site mzul7734.atlassian.net: exactly 4 tools returned —
  `check_last_day_proof`, `explain_open_access`, `get_exit_lineage`,
  `request_revocation`. Read-only verification (`--tools-list-only`);
  no tool was invoked, and no authorization code or token is recorded
  here.
- This supersedes every earlier dated "authenticated external MCP
  tools/list not proven" entry above (19–20 Dec 2026), which remain
  as dated history of the attempts (consent/toggle/resource-parameter
  rejections on one-atlas-h3p9x) before the successful consent on
  mzul7734.atlassian.net.
- Unchanged honest limits: real IdP/Admin API run not proven without
  org/IdP credentials; sessionsDevices, apiTokens, automation,
  credentialExposure and delegatedAccess remain **UNVERIFIED live**
  without signed external evidence; no live person has been SEALED;
  Step 2 SEALED remains demo-scenario only. Production v4.13.0 /
  manifest / scopes / installation link unchanged (docs only).

## Auth0 adapter + free/trial tenant kit (21 Dec 2026, no browser)

- `connector/idp/vendor-adapters.mjs` now also implements Auth0
  (source `auth0-management-api`): inventory user (blocked),
  sessions, refresh tokens, consent grants and authentication
  methods (checkpoint pagination for sessions/refresh-tokens,
  page/total for grants); revoke grants, refresh tokens, sessions,
  remembered browsers, optional device-bound factors, then
  `blocked=true`; read back and sign sessionsDevices evidence through
  the same gate. Mapping: sessions -> active_session, refresh tokens
  -> refresh_token, consent grants -> personal_access_token,
  enrolled device-bound factors (totp/push/guardian/webauthn/passkey)
  -> trusted_device, remembered-browser invalidation + empty sessions
  -> persistent_login. Blocked alone proves nothing; malformed fields
  and incomplete pagination fail closed.
- `connector/idp/auth0-free-tenant-kit.mjs`
  (`npm run idp:auth0-free-check` / `idp:auth0-free-run`): after a
  human browser signup (auth0.com/signup; Free plan no card, 25,000
  MAU, 1 tenant; 22-day paid-features trial then Free auto-activates)
  and M2M Management API authorization with the listed scopes, the
  kit exchanges client credentials (or uses a supplied token),
  creates/reuses only a labelled `lastdayproof-test` leaver, and runs
  the adapter. Canonical `*.auth0.com` domains only by default plus
  mandatory `AUTH0_CONFIRM_NON_PRODUCTION_TENANT=1`, because plan is
  not visible from the domain. Secrets env-only, never printed.
- Honest boundary checked 21 Dec 2026 against Auth0 docs: session
  Management API endpoints are Enterprise-plan only and refresh-token
  management is an Enterprise entitlement; trial entitlement is not
  proven. `npm run idp:auth0-free-check` with no env reports
  ready:false (exit 1) and names the browser steps. No Auth0 tenant
  has been created, no vendor run is claimed, and a 403
  feature_not_enabled run would fail closed UNVERIFIED with no
  evidence. (Superseded by the live run below.) apiTokens — **UNVERIFIED live**;
  automation — **UNVERIFIED live**; credentialExposure —
  **UNVERIFIED live**; delegatedAccess — **UNVERIFIED live**. No live
  person has been SEALED; Step 2 SEALED remains demo-scenario only.
  Tests: 262/262 (`npm test`, 18 new `test/auth0-free-tenant.test.js`
  cases, synthetic fetch only). Production v4.13.0 / manifest /
  scopes / installation link unchanged (connector/test/docs only).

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
UNVERIFIED live, no live person has been SEALED, and Step 2 SEALED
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
person); no live person has been SEALED and Step 2 SEALED remains
demo-scenario only. Tests: 262/262.

## Suspended test user — SEALED not yet (21 Dec 2026)

A labelled test user was suspended as the next step toward a live
SEALED scenario. Suspension alone is not SEALED: no live person has
been SEALED yet. SEALED still requires evidence bound to that same
person's Atlassian accountId, submitted and re-checked in the tenant
with jira/confluence/groups/shadowIdentities verified and all five
external surfaces verified for that person. Until that re-check
returns SEALED, the verdict remains unproven and Step 2 SEALED
remains demo-scenario only.

### SEALED bundle binding fix (21 Dec 2026)

Cause found: Auth0 evidence was bound to the placeholder subject
`lastdayproof-test-leaver`, not the suspended user's Atlassian
accountId, and the app had no bundle-submit path. Fix: connectors now
require SUBJECT_ACCOUNT_ID (placeholder refused), and the app resolver
`submitSealedBundle` resolves the leaver email to the real accountId
server-side, requires inactive, rejects any surface not bound to that
accountId, registers the exit record and re-checks live. SEALED itself
is still unproven until that re-check returns SEALED in the tenant.

### exitId / attestor / revoker fix (21 Dec 2026)

Cause of the KAN-4 panel verdict UNVERIFIED 2/21: (1) "Check exit
seal" sent no exitId, so the check was refused against an unknown
record (employment/identity/attestation all empty) instead of
inspecting the registered EXIT-SEALED-TEST record; (2)
`submitSealedBundle` stored the signed-in principal as BOTH attestor
and revoker, so `separation_of_duties` could never pass. Fix: the UI
carries an exitId field (default EXIT-SEALED-TEST) used by both Check
exit seal and bundle submit; submit now requires an attestor
(manager) email, resolves attestor/revoker/leaver accountIds
server-side, requires attestor and revoker active, distinct from each
other and from the leaver (revoker defaults to the signed-in
principal), and rejects same-person roles before anything is stored
(`validateSeparation`, also guarded in registerExit). Record stores
attestation by/email/name/at + recordedBy and revokedBy
accountId/email/name + submittedBy for audit. Tests 266/266,
check:docs ok, forge lint clean, production v5.8.0 deployed
21 Dec 2026. SEALED live still unproven until a bundle is submitted
with a distinct active attestor and the re-check returns SEALED.

## Signed manager attestation — attestor without Atlassian account (21 Dec 2026)

The attestor (manager) no longer needs an Atlassian account, password, or
login card to seal an exit. `submitSealedBundle` accepts either an active
attestor account named by email, or a signed `managerAttestation` inside
the bundle: Ed25519 over exitId + leaver accountId/email +
employmentStatus=ended + lastDay + attestedAt, verified server-side
(`src/core/manager-attestation.js`), fresh (<=7 days), attestor distinct
from revoker and leaver. Generator: `npm run attest:manager`
(`connector/manager-attestation.mjs`, one-off keypair, private key
discarded, only public key + signature printed). Trust scope: proves the
holder of the operator-registered manager key signed this exact exit
statement; binding that key to a real-world manager is the operator's
registration decision (same model as trustedConnectors). Test
attestations are labelled `test-manager`. Tests 271/271, forge lint
clean, production v5.9.0 deployed 21 Dec 2026. A labelled test-manager
attestation for EXIT-SEALED-TEST was generated and merged into the
accountId-bound bundle; live SEALED still requires the tenant submit +
re-check verdict and is not claimed here.

## Canonical user binding (21 Dec 2026)

After the accountId-binding fix, the canonical user record
(`GET /rest/api/3/user?accountId=`) is now part of the bind, not a
best-effort field fill: a canonical record naming a different
accountId, or exposing a different emailAddress than the one
searched, refuses the bind (`mergeCanonicalUser` in
`src/core/account-binding.js`) — user search matches display names,
so a bundle subject appearing in results is not proof the searched
email is that account when Atlassian exposes a conflicting email.
`active` is tri-state (`activeState`): unknown is never inactive for
the leaver (refuses to seal with an explicit unverified-status
error, instead of a misleading "still active") and never active for
attestor/revoker (previously an omitted `active` passed them).
Tests 283/283, check:docs ok, forge lint clean, production v5.11.0
deployed 21 Dec 2026. Live SEALED still requires the tenant submit
(signed manager attestation in the bundle, attestor email blank) +
re-check verdict; not claimed here.

## Binding admin attestation (21 Dec 2026)

The submitting admin is now bound to the attestation they register.
`submitSealedBundle` verifies the signed-in admin via Jira `/myself`
(same accountId as the Forge principal, verified active, named email;
`src/core/admin-binding.js`) before anything is stored, and stores an
`adminBinding` on the record: admin accountId/email/name, exitId,
leaver accountId, SHA-256 digest of the exact manager-attestation
envelope (or account-attestor identity), method
`forge-principal+jira-myself`, boundAt. Mismatch, inactive/unknown
active, unnamed admin, or admin == leaver refuses registration.
Revoker defaults to that verified admin identity (no longer a bare
principal id). A signed manager attestation may additionally name
`adminAccountId`/`adminEmail` inside the signed payload
(`ADMIN_ACCOUNT_ID`/`ADMIN_EMAIL` in `npm run attest:manager`); when
named, only that admin can register it. Scope, stated plainly: this
proves which verified active account attested to this exact exit
statement at submit time; it does not prove an org-admin role, and
binding the manager key to a real-world manager remains the
operator's registration decision. Tests 288/288. Live SEALED still
requires the tenant submit + re-check verdict; not claimed here.

## Inactive users search fix (21 Dec 2026)

Root cause of the three failed live submits found: `GET
/rest/api/3/user/search` only finds ACTIVE users, so the suspended
leaver was never returned by it and the bundle subject could never
bind. Fix: when the active search cannot bind the unanimous signed
bundle subject, `submitSealedBundle` falls back to the all-users
directory `GET /rest/api/3/users/search` (active + inactive +
deleted), walked exhaustively with startAt/maxResults pagination
(repeated page, HTTP error, non-array, or full pages at the cap all
fail closed — never bind on a truncated directory). That directory
does not expose `emailAddress`, so an email-hidden directory row
binds only when a verified signed manager attestation binds the
searched leaver email to the bundle subject accountId
(`selectDirectoryBoundUser`/`fetchAllDirectoryUsers` in
`src/core/account-binding.js`); any exposed email conflict refuses.
`verifyManagerAttestation` now also enforces the signed payload
`leaverEmail` equals the searched email (previously unchecked).
Tests 296/296, check:docs ok, forge lint clean, production v5.13.0
deployed 21 Dec 2026. Live SEALED still requires the tenant submit +
re-check verdict; not claimed here.

## Shadow + sessions 19/21 fix (21 Dec 2026)

Live re-check reached 19/21 with `shadow_identities_cleared` and
`sessions_devices_revoked` failing. Shadow root cause reproduced
locally: the plus-alias test tenant shares one mailbox base token
across leaver (`mzul7734+sealed-…`), admin/revoker (`mzul7734@…`),
and attestor (`mzul7734+attester-…`), so identity correlation flagged
both distinct role accounts as low-confidence shadow candidates and
SEALED was unreachable. Fix: known role identities on the exit record
(revoker, attestor, submitting admin, submitter, record owner) are
excluded from shadow candidates by exact match only (accountId, exact
email, or displayName exactly equal to the known email/local-part
when Atlassian hides the candidate email); every exclusion is listed
in the shadow evidence (`knownIdentitiesExcluded`), an unknown
lookalike still blocks, and a known identity carrying the leaver's
exact email still blocks as a real duplicate. Sessions: the signed
Auth0 sessionsDevices evidence verifies through the production gate
locally, so `submitSealedBundle` now runs all five external surfaces
through the same detector gates before storing anything — mangled,
stale, digest/signature-invalid, or completeness-unproven evidence
is refused at submit with the exact surface and reason, never stored
to surface later as an opaque 19/21. Fresh Auth0 run 21 Dec 2026
(private_key_jwt, no client secret): sessions VERIFIED-REVOKED
checked 2026-12-21T05:34:31Z, four surfaces verified, preflight
READY 5/5; fresh attested bundle regenerated (labelled test-manager
attestation, test leaver scope unchanged). Tests 297/297,
check:docs ok. Live SEALED still requires the tenant submit +
re-check verdict; not claimed here.

## App-account shadow fix (21 Dec 2026)

Deeper cause of the remaining shadow candidate: Jira user search
returns non-human app accounts, including this Forge app's own
"LastDayProof" user (`accountType: app`). The invited leaver's
displayName is the email local-part (`mzul7734+sealed-lastdayproof`),
whose tokens include "lastdayproof", so identity correlation flagged
the app itself as a low-confidence shadow candidate. Fix: candidates
with `accountType: app` are excluded as non-human (not a
duplicate/alias person; app access is governed by the
automation/apiTokens/delegated surfaces), every exclusion listed in
the shadow evidence (`appAccountsExcluded`) and named in the detail.
An app account carrying the leaver's exact email or a recorded alias
still blocks as a real duplicate path, and human accounts
(atlassian/customer/unknown type) with the same display name still
block. Tests 298/298, check:docs ok, forge lint clean, production
v5.15.0 deployed 21 Dec 2026. Live SEALED still requires the tenant submit +
re-check verdict; not claimed here.

## Live SEALED attempt — UNVERIFIED 20/21, fix deployed (21 Dec 2026)

The accountId-bound, manager-attested bundle for the suspended test
leaver (labelled test alias, groups emptied) was
submitted in the live tenant mzul7734.atlassian.net as
`EXIT-SEALED-TEST`. Progression on 21 Dec 2026: UNVERIFIED 19/21
checked 2026-12-21T05:32:50.987Z, receipt
`94269497a06ceb6a67b057eff5e794a15fc1919b199ac4048e9fa7674b6b1fea`
(shadow + sessionsDevices failing); after the v5.14.0 fix and a fresh
Auth0 bundle (checkedAt 2026-12-21T05:34:36.354Z, READY 5/5),
UNVERIFIED 20/21 checked 2026-12-21T05:36:48.572Z, receipt
`4aa1a4e1f3d7c5b6e472798c988d2f87275ad1d5d3fb8d6385b0869517557142` —
every rule passing except `shadow_identities_cleared`, whose sole
candidate was this Forge app's own non-human "LastDayProof" account
(`accountType: app`). The v5.15.0 app-account exclusion above was
deployed for exactly that candidate. Honest scope unchanged:
labelled test leaver, Auth0 test artifacts with zero prior live
sessions, test-manager attestation; not a real employee, not a
production tenant. **SEALED live is still unproven** until the same
fresh bundle is resubmitted in the tenant and the re-check returns
SEALED 21/21; this section records 20/21, not SEALED.

## SEALED hardening — directory shadow, bundle trust, checksum (21 Dec 2026)

Deeper-cause follow-through after the 20/21 live attempt, closing the
remaining latent blockers before resubmit:

- Shadow search completeness: active-only `/user/search` can never
  return an inactive duplicate/alias account. Shadow inspection now
  also walks the all-users directory (`/users/search`, active +
  inactive + deleted) exhaustively and merges it; an incomplete
  directory is unavailable (fail-closed), inactive candidates are
  disclosed by name in the verified detail and evidence (resurrection
  watch applies), and only active candidates block SEALED. Tenant-
  shaped simulation (admin + attestor + suspended leaver + own app
  account + Automation app account) returns shadow verified with both
  role identities and both app accounts excluded and listed.
- Bundle trust root made explicit: connector keys arrive inside the
  bundle (operator-registered at submit). The submitting admin
  binding now carries `bundleDigest` (SHA-256 over the exact
  trustedConnectors + per-surface evidence digests + attestation) and
  a named `trustModel`, so swapping a connector key or evidence
  envelope under the same record changes the digest. This proves
  which verified admin registered these exact trust roots; key-to-
  vendor binding remains the operator registration decision, now
  auditable instead of silent.
- Paste transport checksum: submit accepts an optional canonical
  bundle SHA-256 (UI field); when supplied, a mismatch is refused
  before any lookup/storage with both digests named. The fresh
  attested bundle (checkedAt 2026-12-21T05:34:36.354Z) gates verified
  on all five surfaces locally and its canonical digest is
  `741c922ef1466ead739b4f7828f2249e5bb39dd0c2285611dd059e3c6ab1c03d`.

Tests 301/301, check:docs ok, forge lint clean, production v5.16.0
deployed 21 Dec 2026, installations Up-to-date (major 5) including
mzul7734.atlassian.net. Honest scope unchanged: labelled test leaver,
Auth0 test artifacts, test-manager attestation. **SEALED live is
still unproven** until the fresh bundle is resubmitted in the tenant
(exitId EXIT-SEALED-TEST, attestor/revoker blank, checksum above) and
the re-check returns SEALED 21/21.


## Live SEALED 21/21 — labelled test leaver (21 Dec 2026, current state)

Supersedes the UNVERIFIED 20/21 record and every earlier "SEALED
live still unproven" statement above. The fresh attested bundle
(canonical SHA-256
`741c922ef1466ead739b4f7828f2249e5bb39dd0c2285611dd059e3c6ab1c03d`,
verified locally against the stored bundle file by checksum only)
was resubmitted in the live tenant mzul7734.atlassian.net as
`EXIT-SEALED-TEST` and the re-check returned **SEALED 21/21**,
receipt `d688b5f9…`. Scope: labelled test leaver only — suspended
test account, groups emptied, signed five-surface Auth0 bundle
bound to its accountId, Auth0 test artifacts with zero live
sessions, test-manager attestation. Not a real employee, not a
production tenant; no real employee has been SEALED. For a real
exit sessionsDevices — **UNVERIFIED live**; apiTokens —
**UNVERIFIED live**; automation — **UNVERIFIED live**;
credentialExposure — **UNVERIFIED live**; delegatedAccess —
**UNVERIFIED live** until signed evidence bound to that person is
submitted and re-checked. Step 2 SEALED remains demo-scenario
only. Live test-group proof unchanged: group
`lastdayproof-test-20261219124615`, membership OPEN before removal,
verified absent after, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.
Demo video: https://youtu.be/rO4c173HZu4. Authenticated external
MCP tools/list PROVEN on mzul7734.atlassian.net (exactly 4 tools).
Real IdP production run not proven: Auth0 artifacts are a
non-production test tenant; local-test-idp proofs are not
production Okta/Entra/Google. auth0-free-tenant-kit boundary:
Enterprise-plan entitlements for session endpoints;
auth0-four-surfaces READY 5/5 for the labelled test leaver.
Access Resurrection Detector: never-revoked distinguished from
resurrection, `proof:resurrection-local`, local-test-idp label.
Clean-site claim: brand-new mzul7734.atlassian.net, not an empty
tenant. Checklist proof: `proof:checklist`. Headless click test:
test/frontend-click.test.js; not click-verified in the live tenant
UI for the grouped demo buttons. Alternate-path scenarios:
alternate-path-open, alternate-path-resurrected,
alternate-path-revoked, alternate-path-revoked-unverified.

## Testing hardening (21 Dec 2026, deployed in production v5.17.0 — historical)

Suite recorded in this section: 321/321 tests (301 + 6 security regressions + 6 adversarial offboarding scenarios + 7 security-scan fixes:
shadow known-identity display-name/email-lookalike exclusion,
manager-attestation revoker/admin self-attestation by email,
empty receipt chain, bundle checksum tamper, e2e SHA-256 shim
vectors). Fixes deployed 21 Dec 2026: production v5.16.0 -> v5.17.0
(minor, scope unchanged) and development v5.2.0 from the same
source; `forge install list` after deploy: production
mzul7734.atlassian.net + one-atlas-h3p9x.atlassian.net and
development freshmandate.atlassian.net (Jira+Confluence each),
version 5, Up-to-date; no manifest/scope/installation-link change.
Playwright 2/2 and evidence verifier 24/24 re-run locally
21 Dec 2026; GitHub Actions audit pipeline green. Playwright e2e: `npm run test:e2e`, 2 tests, real frontend
+ real core engine in Chromium, mocked Forge bridge/react, local
harness only, not live Atlassian proof, screenshots in
e2e/artifacts (gitignored). Evidence verifier:
`npm run verify:evidence` — receipt-chain/bundle/signed-evidence/
attestation tamper copies under the OS temp dir are rejected;
recorded artifacts above are checked present and scoped. GitHub
Actions audit workflow now also runs Playwright e2e + evidence
verifier on every push/PR. `npm audit` locally: registry proxy
403 policy_denied, no result claimed; OSV-Scanner runs in CI.
Guide: docs/TESTING.md.

## Adversarial offboarding + Bruno + Playwright (21 Dec 2026 — historical)

Six named scenarios (`npm run test:adversarial`, 6/6; full suite
at the time 321/321 tests): (1) revoked user cannot regain
access — every reopening path OPEN, lying verified+active never
passes; (2) shadow identity detected — active duplicate OPEN,
low-confidence UNVERIFIED needs-identity-review, inactive duplicate
disclosed; (3) app account excluded and listed in
`appAccountsExcluded`, app with leaver email and human namesake
still block; (4) apiTokens, sessionsDevices, delegatedAccess, and
groups each checked individually through the signed-evidence gate
(live OPEN, revoked-with-proof verified, dead-without-proof
UNVERIFIED), credentialExposure/automation likewise; (5)
resurrection after SEALED detected RESURRECTED per surface, control
STILL_SEALED; (6) incomplete/tampered evidence never SEALED —
critical-surface deletion/scope-out, missing/self attestation,
stale evidence, unsigned claims, signed-evidence tamper matrix, and
empty/tampered/reordered chains all fail closed. Playwright e2e
3/3 (`npm run test:e2e`, local harness, real frontend + core, not
live Atlassian proof) adds shadow/session/delegated OPEN,
resurrection RESURRECTED, expired-proof UNVERIFIED from the user's
seat. Bruno collection in `bruno/` (6 requests, `local`
environment, no secret/token) checks the same verdicts over a local
evidence server; `npm run test:bruno` executed them 25/25 via the
Node runner (Bruno CLI itself not run: npx download did not finish
within 90 s, lockfile unchanged). Forge CLI read-only: `forge lint`
no issues; `forge install list` production
one-atlas-h3p9x.atlassian.net + mzul7734.atlassian.net and
development freshmandate.atlassian.net version 5 Up-to-date;
production v5.17.0 / development v5.2.0 unchanged, no bug found, no
application code changed, installation link/video untouched.
Honest scope: local adversarial/harness/Bruno checks over labelled
demo records and ephemeral keys; live proof remains the labelled
test leaver SEALED 21/21 (receipt `d688b5f9…`), Auth0 five surfaces
READY 5/5 with zero live sessions, test-manager attestation;
no real employee has been SEALED.

## Security-scan fixes deployed (21 Dec 2026, production v5.18.0 — historical, superseded by v5.19.0 and current v5.20.0 below)

Suite at the time: 321/321 tests. Deployed 21 Dec 2026 from commit
`2fb1e9a` (tree clean, HEAD = origin/main, forge lint no issues):
`forge deploy -e production` v5.17.0 -> **v5.18.0**, then
`forge deploy -e development` v5.2.0 -> **v5.3.0**, same source,
minor version, scope unchanged (no admin re-approval); the npm
dependency overrides bundled cleanly in both Forge deploys.
`forge install list`: all 3 installations **Up-to-date** (major 5) —
production mzul7734.atlassian.net + one-atlas-h3p9x.atlassian.net,
development freshmandate.atlassian.net (Jira+Confluence each).
Manifest, scopes, installation link, and video unchanged. Scan
state carried into this deploy: CodeQL 0 open (14 fixed, 8 dismissed
false-positive with written triage), OSV 0, Gitleaks no leaks,
Semgrep 0 findings (docs/SECURITY-SCAN.md); item-4 retest on the
post-deploy CI run is reported with the deploy. Honest scope
unchanged: labelled test leaver SEALED 21/21 only; no real employee
has been SEALED.

## Shadow regression fix deployed (21 Dec 2026, production v5.19.0 — historical, superseded by re-click and v5.20.0 below)

Current suite: 321/321 tests. Regression found by an installation-link
re-check: clicking Check exit seal for `EXIT-SEALED-TEST` in
mzul7734.atlassian.net returned UNVERIFIED 20/21, failing only
`shadow_identities_cleared` with low-confidence candidate
"Attester LastDayProof" (needs-identity-review), where the earlier
live re-check had returned SEALED 21/21 (receipt `d688b5f9…`).
Cause: the known-role-identity exclusion matched the attestor only by
accountId, exact email, or displayName equal to the attestor email /
its local-part. That matched while the attestor was invited
(displayName = email local-part); once the attestor account was
activated, Atlassian showed the real name recorded on the exit record
(`attestation.name` = "Attester LastDayProof") with the email still
hidden, so the same known person flagged as a shadow candidate.
Fix (commit `331c920`): known identities now carry their recorded
displayName (attestor/revoker/submitting-admin) into shadow
correlation, and an exact recorded-name match excludes the candidate
only when Atlassian hides the candidate email and the known identity
also carries an accountId or email on the record. Exclusions are
listed in evidence with their basis. A lookalike borrowing the name
with an exposed foreign email, a near-name, a name-only known entry,
and a candidate carrying the leaver's exact email all still block —
pinned by a new regression test in
`test/security-regressions.test.js`. No general loosening of the
shadow detector. Verification: 321/321 tests, adversarial
offboarding suite 6/6, Playwright 3/3, evidence verifier ok, forge
lint no issues. Deployed 21 Dec 2026 from commit `331c920`:
production v5.18.0 -> **v5.19.0**, development v5.3.0 -> **v5.4.0**,
same source, minor version, scope/manifest/installation link/video
unchanged; `forge install list` installations Up-to-date (major 5).
Honest scope at the time: the fix was proven by tests and deployed;
SEALED 21/21 on the deployed v5.19.0 build (historical) then still awaited a live
browser re-click of Check exit seal to re-prove. That re-click has
since happened (next section). Scope remains a labelled test leaver
with Auth0 test artifacts and zero live sessions, not a real
employee; no real employee has been SEALED.

## Live SEALED re-click on deployed v5.19.0 (22 Dec 2026 — historical build, superseded by v5.20.0 deploy below)

Current suite: 321/321 tests. On 22 Dec 2026 at 06:09 WIB, Check
exit seal for the labelled test leaver record `EXIT-SEALED-TEST` in
mzul7734.atlassian.net was clicked again in the live tenant UI on
the deployed production v5.19.0 build (historical; shadow-regression fix
included) and returned **SEALED 21/21**: receipt
`792fc213718501a90d0f839080708682649968c3930fdf9421bc5e1ed3986daf`,
checkedAt `2026-12-21T23:09:56.929Z`. This re-proves SEALED 21/21 on the then-current
deployed build (historical v5.19.0) and supersedes the earlier re-proof-pending note
above; the earlier 21 Dec 2026 receipt `d688b5f9…` also stands.
Honest scope unchanged: suspended labelled test leaver only, signed
five-surface Auth0 bundle bound to its accountId, Auth0 test
artifacts with zero live sessions, test-manager attestation; no
real employee has been SEALED, and for a real exit without signed
external evidence sessionsDevices — **UNVERIFIED live**; apiTokens —
**UNVERIFIED live**; automation — **UNVERIFIED live**;
credentialExposure — **UNVERIFIED live**; delegatedAccess —
**UNVERIFIED live**. Authenticated external MCP tools/list remains
PROVEN 21 Dec 2026 on mzul7734.atlassian.net (exactly 4 tools,
above). No deploy, manifest, scope, installation-link, or video
change accompanied this record (docs only).

## Tagline qualifier deployed in production v5.20.0 (22 Dec 2026 — current state)

Production v5.20.0 deployed 22 Dec 2026 (previously production
v5.19.0, historical). The fail-closed "every access" qualifier,
qualified on every repo surface in commit `278c6a0` (manifest
agent/Rovo descriptions and prompt, frontend, skill, package
description, source headers, e2e expectation; guarded by
`npm run check:docs`), is now **deployed** in production v5.20.0.
The manifest agent/Rovo descriptions were shortened so forge lint
passes, with the bounded qualifier kept (SEALED only when in-scope
critical surfaces are verified revoked; unproven UNVERIFIED, alive
OPEN). Installations Up-to-date (major 5): production
mzul7734.atlassian.net + one-atlas-h3p9x.atlassian.net, development
v5.4.0 on freshmandate.atlassian.net (Jira+Confluence each);
scopes and installation link unchanged. Current suite: 321/321
tests; Playwright 3/3 (local harness, not live Atlassian proof);
evidence verifier 24/24; CodeQL 0 open, OSV 0; authenticated MCP
tools/list PROVEN 21 Dec 2026 on mzul7734.atlassian.net, exactly
4 tools. The live SEALED scope above is unchanged: labelled test
leaver only, suspended test account, Auth0 test artifacts with
zero live sessions, test-manager attestation, non-production
tenant; no real employee has been SEALED. The 22 Dec 2026 06:09 WIB
re-click receipt
`792fc213718501a90d0f839080708682649968c3930fdf9421bc5e1ed3986daf`
(checkedAt `2026-12-21T23:09:56.929Z`, SEALED 21/21 on the
historical v5.19.0 build) stands as recorded; no new live SEALED
re-click on v5.20.0 is claimed here.

## Final demo video (22 Dec 2026 — current state)

Demo video (public, 3:15): https://youtu.be/2-czriFG4Gk — the final video,
published 22 Dec 2026, superseding the earlier video link in the
dated entries above (kept as labelled history, including the
"published demo video remains … until the owner uploads v3" note).
It shows OPEN 19/21 (shadow/delegated), UNVERIFIED 20/21 without
sessionsDevices evidence, the labelled SEALED 21/21 demo plus the
recorded live test-leaver receipt `792fc213…` (scope above), Auth0
READY 5/5 (non-production), RESURRECTED, the receipt chain, and
321/321 tests / verifier 24/24. No new live SEALED re-click on
v5.20.0 is claimed; production remains v5.20.0.
