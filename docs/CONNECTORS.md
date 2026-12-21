# Session / credential / delegated connectors

## What official APIs exist (checked 19 Dec 2026)
- **Atlassian Admin API Access REST API** (`GET /admin/api-access/v1/orgs/{orgId}/api-tokens`,
  scope `read:tokens:admin`) lists user API tokens org-wide; bulk revoke exists.
  Atlassian states Forge and OAuth2 apps cannot access this resource, so it
  cannot run inside the Forge app. `connector/atlassian-admin.mjs` runs it as
  an org admin outside Forge and signs metadata-only evidence.
- **Sessions / trusted devices:** Atlassian Administration can force device
  logout for managed accounts (UI), but no official Forge/Admin API was found
  that lists another user's sessions, refresh tokens, or trusted devices.
  Proof therefore comes from the customer's IdP (Okta/Entra/Google) export,
  signed by a registered connector. A disabled account alone never proves
  sessions revoked.
- **Credential metadata / delegation:** no official Forge API lists another
  user's secret-manager items, shared-mailbox delegation, impersonation, or
  proxy grants. Authorized exports signed by a registered connector are the
  proof path; secret values are never accepted or stored.

## Run a connector (admin)
1. `node connector/keygen.mjs` — register only `publicKey` in the exit
   record `trustedConnectors` (connectorId, source, surfaces, alg ed25519).
   Keep the private key in your secret manager.
2. Atlassian tokens: set env and run `node connector/atlassian-admin.mjs`.
3. IdP/secret/delegation export: shape `{connectorId, source, surface,
   subjectAccountId, items, completeness:{method, inventoryScope}}`, then
   `CONNECTOR_PRIVATE_KEY_PEM=... node connector/sign-evidence.mjs inv.json`.
4. Submit the signed evidence as `externalEvidence` on `registerExit`.
   LastDayProof verifies signature, digest vs original payload, subject,
   surface authorization, freshness, and signed completeness attestation.
   Anything less is UNVERIFIED and blocks SEALED.

## Labelled demo connector
The global page button "Run signed-connector demo (labelled)" generates an
ephemeral Ed25519 keypair server-side, registers its public key on
EXIT-SIGNED-DEMO, signs demo inventories for sessions/credential/delegated/
apiTokens/automation, and runs the live check. Source is labelled
`demo-reference-connector (labelled demo, not a real IdP)` in UI and receipt.
It proves the signed-evidence path end-to-end; it is NOT IdP evidence.

## Session/device boundary in detail (official APIs, checked 19 Dec 2026)
| Surface | Official API? | What LastDayProof does |
|---|---|---|
| Org user API tokens | Yes: Admin API Access `GET /admin/api-access/v1/orgs/{orgId}/api-tokens`, scope `read:tokens:admin`, organization API key. Atlassian: "Forge and OAuth2 apps cannot access this REST resource." Response `data[]` + `links.next`, owner `user{id,email}`, live status `ALLOWED`. | `connector/atlassian-admin.mjs` outside Forge; `--check` preflight; org auto-discovered via `GET /admin/v1/orgs` when the key sees one org; malformed/repeating pages refuse completeness. |
| Another user's sessions / refresh tokens / trusted devices | No official Forge/Admin API found that lists or proves revocation. Atlassian Administration UI can log out devices for managed accounts; it is immediate, not permanent (sign-in again possible; mobile can lag), API tokens keep working until revoked, and there is no API read-back. | UNVERIFIED without signed IdP evidence (Okta/Entra/Google export via `connector/sign-evidence.mjs`). Disabled account alone never proves sessions revoked. |
| Secret-manager items, delegation/shared mailbox | No official Forge API for another user. | Signed authorized export only; metadata only, secret values rejected. |
| Groups (live revoked proof) | Jira `POST/DELETE /rest/api/3/group`, `POST/DELETE /rest/api/3/group/user`, `GET /rest/api/3/user/groups`, `GET /rest/api/3/group/member`; site administration + `manage:jira-configuration`. | UI button creates `lastdayproof-test-*`, adds only the caller, OPEN read-back via both APIs, removes, verified read-back via both, deletes group, final absent read; every run issues a hash-chained receipt on `EXIT-TEST-GROUP-PROOF` (v4.11.0 deployed dev+prod 19 Dec 2026; live run 19 Dec 2026 on group `lastdayproof-test-20261219124615`: before=open, after=verified, verdict VERIFIED-REVOKED, receipt `ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`, docs/EVIDENCE.md). Surface-level (groups only), not a person SEALED, no Admin/IdP credential; sessionsDevices, apiTokens, automation, credentialExposure, delegatedAccess remain UNVERIFIED without signed external evidence, and group removal does not terminate existing sessions/refresh tokens/trusted devices. |

A personal Jira API token cannot replace the organization API key for the
Admin APIs. Create the key in Atlassian Administration > Organization
settings > API keys (org admin), keep it in your secret manager, and run
the connector in your own environment; LastDayProof only receives the
signed, metadata-only evidence.

## Per-surface live status + operator runbook (19 Dec 2026)

All five surfaces are UNVERIFIED live today: no org-admin/IdP credential has been run (`node connector/atlassian-admin.mjs --check` exit 2, all admin env absent). Step 2 SEALED in Judge Demo Mode is demo-scenario only.

| Surface | Live status | Why | Official API | Operator runbook to prove it |
|---|---|---|---|---|
| `sessionsDevices` | **UNVERIFIED live** | No signed IdP session/device inventory has ever been submitted; no IdP credential exists in this environment | None: no Forge/Admin API lists another user's sessions, refresh tokens, or trusted devices or proves revocation; Atlassian Administration device logout is UI-only, immediate not permanent, no API read-back | IdP admin (Okta/Entra/Google) revokes sessions/tokens/devices, exports one item per type (`active_session`, `refresh_token`, `trusted_device`, `persistent_login`, `personal_access_token`; `status: REVOKED`, `revokedAt`), signs via `connector/sign-evidence.mjs`, registers connector public key in `trustedConnectors` (surface `sessionsDevices`), submits as `externalEvidence` on `registerExit`, re-runs live check; missing type = UNVERIFIED |
| `apiTokens` | **UNVERIFIED live** | No organization API key run has been performed (`connector/atlassian-admin.mjs --check` exit 2, all admin env absent, 19 Dec 2026) | Yes, outside Forge only: Admin API Access `GET /admin/api-access/v1/orgs/{orgId}/api-tokens`, scope `read:tokens:admin`, organization API key; Atlassian states Forge/OAuth2 apps cannot access it | Org admin creates org API key (Atlassian Administration > Organization settings > API keys), runs `connector/keygen.mjs`, registers public key (surface `apiTokens`), runs `connector/atlassian-admin.mjs` with `ATLASSIAN_ADMIN_API_KEY` + `SUBJECT_ACCOUNT_ID` + `CONNECTOR_PRIVATE_KEY_PEM` (optional `ATLASSIAN_ORG_ID`/`SUBJECT_EMAIL`), submits signed output as `externalEvidence`, re-runs live check |
| `automation` | **UNVERIFIED live** | No signed automation/filter/dashboard ownership inventory has been submitted | None: no Forge API lists automation/filter/dashboard ownership for another user | Site admin transfers/disables owned automation rules, filters, dashboards, exports items (`status: revoked/disabled/removed`, each with `revocationProof`), signs via `connector/sign-evidence.mjs`, registers public key (surface `automation`), submits `externalEvidence`, re-runs live check; revoked claim without proof = UNVERIFIED |
| `credentialExposure` | **UNVERIFIED live** | No signed secret-manager/credential inventory has been submitted; the Admin token connector can also sign token-derived credential items but has not been run live | None: no Forge API lists another user's secret-manager items | Secret-manager admin rotates/revokes attributable credentials, exports metadata only (owner, status, permission, location, `attribution: reliable`, rotation/revocation proof; never secret values), signs via `connector/sign-evidence.mjs` (or `connector/atlassian-admin.mjs` for Atlassian tokens), registers public key (surface `credentialExposure`), submits, re-runs live check |
| `delegatedAccess` | **UNVERIFIED live** | No signed delegation/shared-mailbox inventory has been submitted | None: no Forge API lists delegation, impersonation, shared-mailbox, or proxy grants for another user | Mailbox/IdP admin removes grants, exports items (grantor, grantee, asset, permission, expiry, `accessPath: direct/indirect`, `revocationProof`), signs via `connector/sign-evidence.mjs`, registers public key (surface `delegatedAccess`), submits, re-runs live check |

Common gate for every row: evidence is accepted only as a signed original payload from a registered connector (Ed25519 public key in `trustedConnectors`, private key never sent to LastDayProof) with digest matching the payload, subject bound to the leaver, surface authorized, fresh `checkedAt`, and a signed inventory-completeness attestation; anything less stays UNVERIFIED and blocks SEALED. Full steps: docs/CONNECTORS.md. Until an operator runs a row, that surface is UNVERIFIED live and no live exit can be SEALED — Step 2 SEALED in Judge Demo Mode is demo-scenario only.

## External IdP connector + local test IdP proof (20 Dec 2026)

`connector/idp/idp-connector.mjs` is the first connector that revokes at
an IdP and re-verifies, instead of signing a hand-shaped export:
inventory alive (OPEN) -> revoke-all via IdP admin API -> independent
userinfo / RFC 7662 introspection / refresh / re-login read-backs ->
signed evidence through the `sessionSurface()` gate -> hash-chained
OPEN -> VERIFIED-REVOKED receipts (never SEALED; fail-closed UNVERIFIED
if the IdP is unreachable at any verification step, OPEN if anything is
still alive). It is exercised against `connector/idp/local-idp.mjs`, a
local test IdP (127.0.0.1, throwaway users, OIDC discovery/JWKS/RS256,
password+refresh grants, PAT issuance, admin inventory/revoke-all):
`npm run proof:idp-local`, recorded run + receipts in docs/EVIDENCE.md.

Label, without softening: local-test-idp, not production Okta/Entra/Google.
sessionsDevices — **UNVERIFIED live** still; apiTokens — **UNVERIFIED
live**; automation — **UNVERIFIED live**; credentialExposure —
**UNVERIFIED live**; delegatedAccess — **UNVERIFIED live**. The local run
proves the connector protocol and the gate; it is not IdP evidence about
any real person.

### Production IdP run (operator, needs org admin credential)

The per-vendor adapter is now implemented as real code:
`connector/idp/vendor-adapters.mjs` (Okta / Microsoft Entra ID / Google
Workspace / Auth0). Per vendor it inventories the leaver through the admin API,
revokes (sessions, OAuth grants/tokens, account disable), reads the
inventory back, transforms the read-back into `SESSION_TYPES` items
(`active_session`, `refresh_token`, `trusted_device`,
`persistent_login`, `personal_access_token`; status
REVOKED/ACTIVE/UNVERIFIED with `revokedAt` where proven), and builds
evidence in exactly the shape the `sessionSurface()` gate accepts —
signed when the operator supplies the registered connector private
key, otherwise the unsigned inventory shape `connector/sign-evidence.mjs`
signs. Sources are labelled by vendor API (`okta-admin-api`,
`microsoft-entra-graph`, `google-workspace-admin-sdk`,
`auth0-management-api`).

Honest boundary, unchanged: the adapter has **not yet been run against
production** Okta/Entra/Google/Auth0 with real org admin credentials. It is
unit-tested only against synthetic vendor-shaped fixtures with an
injected mock fetch (`test/vendor-adapters.test.js`); no production
tenant or credential was touched. sessionsDevices — **UNVERIFIED live**
still; apiTokens — **UNVERIFIED live**; automation — **UNVERIFIED
live**; credentialExposure — **UNVERIFIED live**; delegatedAccess —
**UNVERIFIED live**. Only an operator run below, with a verified gate
result, moves sessionsDevices off UNVERIFIED live.

Fail-closed contract (enforced in code, covered by tests):
- REVOKED requires positive proof per type: an enumerated item the
  vendor reports revoked/expired, or a successful vendor revoke call
  covering the type + a complete read-back with no live item of that
  type + the account read back disabled/deprovisioned/suspended. A
  disabled/suspended account alone, an empty list alone, and missing/
  malformed/unknown-status fields all stay UNVERIFIED — never REVOKED
  from absence of data.
- Pagination is followed to exhaustion (Okta Link header, Entra
  `@odata.nextLink`, Google `nextPageToken`, Auth0 checkpoint `next`
  cursor for sessions/refresh-tokens and page/total for grants); a repeated cursor, page
  cap, or foreign-origin next link refuses completeness and no
  sign-ready evidence is produced. An incomplete before-inventory
  aborts before any revoke call.
- HTTP errors/timeouts/unreachable vendor fail closed: verdict
  UNVERIFIED, no evidence.
- `trusted_device`: the Entra/Google endpoint sets below cannot prove
  trusted-device / remember-device / PRT death, so the adapter leaves
  it UNVERIFIED for them unless the operator supplies an explicit proof
  (`additionalProofs.trusted_device: {status:'REVOKED', revokedAt,
  proof}`) from their device inventory. Okta enrolled devices and
  Auth0 enrolled device-bound authentication methods
  (totp/push/guardian/webauthn/passkey) can be inventoried: an empty
  complete read-back after the vendor revoke calls proves no enrolled
  device factor remains (not a hardware wipe). Without one of those
  legs the gate correctly rejects the evidence as UNVERIFIED.
- Vendor limitations recorded in the evidence proof strings: Entra
  `revokeSignInSessions` invalidates refresh tokens and session
  cookies, but already-issued access tokens can remain valid until
  expiry; Google `signOut` ends web sessions only and does not revoke
  OAuth tokens (the adapter therefore deletes every inventoried
  token); Okta session death rests on `DELETE
  /users/{id}/sessions?oauthTokens=true` + DEPROVISIONED read-back
  (no list-user-sessions endpoint is used); Auth0 session/refresh-token
  deletion is asynchronous and eventually consistent (a read-back still
  listing items stays OPEN) and already-issued access tokens can
  remain valid until expiry; Auth0 session endpoints are
  Enterprise-plan entitlements (see the Auth0 free-tenant section).

Vendor endpoints the adapter calls (from vendor documentation; NOT
exercised against production here — re-verify against current vendor
docs before use):

| Vendor | Inventory | Revoke | Read-back |
|---|---|---|---|
| Okta | `GET /api/v1/users/{userId}` (status), app/token grants via `GET /api/v1/users/{userId}/grants` | `DELETE /api/v1/users/{userId}/grants/{grantId}`, `DELETE /api/v1/users/{userId}/sessions?oauthTokens=true` (clear sessions + revoke OAuth tokens), `POST /api/v1/users/{userId}/lifecycle/deactivate` | user status DEPROVISIONED + complete grants list with no live grant |
| Microsoft Entra ID | Microsoft Graph `GET /users/{id}` (accountEnabled), `GET /users/{id}/oauth2PermissionGrants` | `DELETE /oauth2PermissionGrants/{id}`, Graph `POST /users/{id}/revokeSignInSessions`, `PATCH /users/{id}` accountEnabled=false | accountEnabled=false + complete grants list empty |
| Google Workspace | Admin SDK `GET /admin/directory/v1/users/{userKey}`, `GET /admin/directory/v1/users/{userKey}/tokens` | `DELETE .../tokens/{clientId}` for every token, `POST /admin/directory/v1/users/{userKey}/signOut`, `PATCH .../users/{userKey}` suspended=true | suspended=true + complete tokens list empty |
| Auth0 | Management API `GET /api/v2/users/{id}` (blocked), `GET .../sessions`, `GET .../refresh-tokens`, `GET /api/v2/grants?user_id=` (consent grants), `GET .../authentication-methods` (device-bound factors) | `DELETE /api/v2/grants/{id}` each, `DELETE .../refresh-tokens`, `DELETE .../sessions`, `POST .../multifactor/actions/invalidate-remember-browser`, optional per-method `DELETE .../authentication-methods/{id}` (device-bound only), `PATCH /api/v2/users/{id}` blocked=true | blocked=true + complete sessions/refresh-tokens/grants read-backs empty + no enrolled device-bound factor |

Auth headers: Okta `Authorization: SSWS <apiToken>`; Entra, Google and
Auth0 `Authorization: Bearer <accessToken>` (Graph / Admin SDK /
Management API). Enumerated
OAuth grants/tokens are inventoried as `personal_access_token`
(delegated third-party access; presence in the complete list = ACTIVE).

Exact operator steps:
1. Org admin creates a least-privilege admin API credential in the IdP
   console (Okta API token / Entra app registration with
   `User.RevokeSessions.All` + `User.ReadWrite.All` admin consent /
   Google service account with Directory API delegation). This step needs
   the admin's browser session; the credential stays in the admin's
   secret manager, never in LastDayProof.
2. `node connector/keygen.mjs`; register only the public key in the exit
   record `trustedConnectors` (surface `sessionsDevices`, source = the
   vendor label above, e.g. `okta-admin-api`). Keep the private key with
   the operator.
3. Run the adapter in the operator's own environment, e.g. Okta:

   ```js
   import { runOktaRevocation } from './connector/idp/vendor-adapters.mjs';
   const run = await runOktaRevocation({
     baseUrl: process.env.OKTA_BASE_URL,        // https://<org>.okta.com
     apiToken: process.env.OKTA_API_TOKEN,      // operator secret manager
     userId: process.env.IDP_USER_ID,           // leaver's Okta user id
     subjectAccountId: process.env.SUBJECT_ACCOUNT_ID, // Atlassian accountId
     connectorId: 'okta-idp-connector',
     privateKey: process.env.CONNECTOR_PRIVATE_KEY_PEM,
     publicKey: process.env.CONNECTOR_PUBLIC_KEY, // enables in-run gate check
     additionalProofs: { trusted_device: { status: 'REVOKED',
       revokedAt: '<device-wipe timestamp>',
       proof: '<device inventory export reference>' } },
   });
   // run.verdict: VERIFIED-REVOKED | OPEN | UNVERIFIED (fail-closed);
   // run.evidence: signed sessionsDevices evidence when privateKey given.
   ```

   Entra: `runEntraRevocation({ accessToken, userId, ... })` (Graph
   base URL defaults to `https://graph.microsoft.com/v1.0`). Google:
   `runGoogleRevocation({ accessToken, userId: '<userKey/email>', ... })`
   (Admin SDK base URL defaults to `https://admin.googleapis.com`).
   Auth0: `runAuth0Revocation({ domain: '<tenant>.us.auth0.com',
   accessToken, userId: 'auth0|<id>', ... })` (Management API token
   from an M2M app authorized with the scopes in the Auth0 section
   below; `deleteAuthenticationMethods: true` additionally deletes
   enrolled device-bound factors, destructively).
4. Submit `run.evidence` as `externalEvidence.sessionsDevices` on
   `registerExit` and re-run the live check. Only a verified gate
   result moves sessionsDevices off UNVERIFIED live; the other four
   surfaces still need their own rows above. OPEN means something is
   still alive at the vendor; UNVERIFIED means the adapter could not
   prove death (incomplete pagination, vendor error, missing
   trusted-device proof, ...) — neither may be reported as revoked.

### Free tenant path: Okta Integrator Free Plan (20 Dec 2026)

A free, real vendor tenant exists without a customer org: the **Okta
Integrator Free Plan** (non-production, up to 10 active users, org URL
`https://integrator-<id>.okta.com`; a 30-day trial org
`https://trial-<id>.okta.com` also works). Checked 20 Dec 2026 against
Okta's developer/pricing pages. Entra's E5 developer sandbox is gated to
qualifying Visual Studio / partner / support customers, and Google
Workspace needs a domain + billing trial, so Okta is the free route.

What no agent/API can do: register the tenant. Signup at
https://developer.okta.com/signup/ needs a human in a browser with a
unique business/corporate email (consumer Gmail is refused), acceptance
of the Integrator Free Plan agreement, email activation, password
creation, and Okta Verify MFA enrolment. The SSWS API token likewise can
only be created in the Admin Console (Security > API > Tokens > Create
token; shown once; inherits the creating admin's permissions).

After that one browser signup, `connector/idp/okta-free-tenant-kit.mjs`
does the rest by API (`npm run idp:okta-free-check`, then
`npm run idp:okta-free-run` with env `OKTA_BASE_URL`, `OKTA_API_TOKEN`,
`OKTA_TEST_USER_LOGIN` containing `lastdayproof-test`,
`OKTA_TEST_USER_PASSWORD` for first creation, `SUBJECT_ACCOUNT_ID`,
`CONNECTOR_PRIVATE_KEY_PEM`, `CONNECTOR_PUBLIC_KEY`): it refuses
non-free Okta hosts by default, creates/reuses only a labelled
LastDayProof TestLeaver user, inventories grants + enrolled devices
(`GET /api/v1/users/{id}/devices`, paginated), revokes
sessions/OAuth tokens, deactivates the test user, reads back, and emits
signed sessionsDevices evidence through the production gate. An empty
complete device read-back after clear-sessions + DEPROVISIONED proves
trusted_device for that test user; an enrolled ACTIVE device keeps the
verdict from VERIFIED-REVOKED unless the operator explicitly sets
`OKTA_DEACTIVATE_TEST_DEVICES=1` (destructive to device
factors/certificates). Secrets are env-only and never printed.

Honest label until that run actually happens: kit + mock tests only
(`test/okta-free-tenant.test.js`, synthetic fetch); **no free tenant has
been created yet and no vendor run is claimed**. A completed run would
prove the Okta vendor path end-to-end on a non-production tenant with a
test leaver — stronger than local-test-idp, still not evidence about a
real employee or a customer production tenant. sessionsDevices —
**UNVERIFIED live** still; apiTokens — **UNVERIFIED live**; automation —
**UNVERIFIED live**; credentialExposure — **UNVERIFIED live**;
delegatedAccess — **UNVERIFIED live**.

### Free tenant path: Auth0 Free plan + 22-day trial (21 Dec 2026)

A second free, real vendor tenant exists without a customer org:
**Auth0** (Free plan, no credit card to sign up, up to 25,000 MAU,
1 tenant; a new tenant also gets a 22-day trial of paid features,
after which the Free plan activates automatically — checked 21 Dec
2026 against Auth0 pricing/docs).

Honest plan boundary, stated before any run: the Management API
session endpoints (`GET`/`DELETE /api/v2/users/{id}/sessions`) are
documented by Auth0 as **Enterprise-plan only**, and refresh-token
management is likewise an Enterprise entitlement. Whether the 22-day
new-tenant trial entitles those endpoints is **not proven** — Auth0's
Session Management API announcement suggests creating a new tenant to
test the API during a trial, but this repo claims nothing until a run
answers. On a tenant without the entitlement the inventory call is
expected to fail `403 feature_not_enabled` ("Subscription missing
entitlement"); the kit then fails closed UNVERIFIED, produces no
evidence, and makes no revoke call. Run promptly after signup, inside
the trial window; do not assume a post-trial Free tenant can prove
sessionsDevices through this path.

What no agent/API can do: register the tenant or authorize the
Management API. Signup at https://auth0.com/signup needs a human in a
browser (email or social sign-in, tenant creation); then a Machine to
Machine application must be created and authorized for the Auth0
Management API with scopes `read:users create:users update:users
read:sessions delete:sessions read:refresh_tokens
delete:refresh_tokens read:grants delete:grants
read:authentication_methods delete:authentication_methods`.

After that browser work, `connector/idp/auth0-free-tenant-kit.mjs`
does the rest by API (`npm run idp:auth0-free-check`, then
`npm run idp:auth0-free-run` with env `AUTH0_DOMAIN`,
`AUTH0_CONFIRM_NON_PRODUCTION_TENANT=1`, `AUTH0_M2M_CLIENT_ID` +
`AUTH0_M2M_CLIENT_SECRET` — or a short-lived
`AUTH0_MANAGEMENT_API_TOKEN` — `AUTH0_TEST_USER_EMAIL` containing
`lastdayproof-test`, `AUTH0_TEST_USER_PASSWORD` for first creation,
`SUBJECT_ACCOUNT_ID`, `CONNECTOR_PRIVATE_KEY_PEM`,
`CONNECTOR_PUBLIC_KEY`): it accepts only canonical `*.auth0.com`
tenant domains by default and, because an Auth0 domain does not
reveal its plan, refuses any write without the explicit
non-production confirmation; creates/reuses only a labelled
LastDayProof TestLeaver user; inventories sessions, refresh tokens,
consent grants and authentication methods; deletes grants, refresh
tokens and sessions, invalidates remembered browsers, blocks the
user, reads back, and emits signed sessionsDevices evidence through
the production gate. Deleting enrolled device-bound factors stays off
unless `AUTH0_DELETE_TEST_AUTH_METHODS=1` (destructive; password/email
methods are never deleted). Secrets are env-only and never printed. A
test user with zero sessions/tokens proves the revoke+read-back path,
not that a live session died — the before inventory in the output
shows which.

Live run completed 21 Dec 2026: VERIFIED-REVOKED on non-production
tenant `dev-dtmnb0pir7p41xfg.us.auth0.com` (digest
`0e188d1fd5dfab88ef9352d094f86fceda4785d5a85fdf2f93e3a91e064188b5`,
docs/EVIDENCE.md). Honest scope: freshly created test leaver with
zero live sessions/tokens, so the vendor revoke + read-back path is
proven end-to-end, not that a live session died; still not evidence
about a real employee or a customer production tenant. apiTokens — **UNVERIFIED live**; automation — **UNVERIFIED
live**; credentialExposure — **UNVERIFIED live**; delegatedAccess —
**UNVERIFIED live**.

## Access Resurrection Detector snapshots (20 Dec 2026)

Connectors that can inventory access can also feed the temporal
detector (`src/core/resurrection.js`): sign a complete access snapshot
at verified revocation (t0 baseline, zero live items) and again at each
re-check, with the same registered-connector Ed25519/HMAC key used for
signed evidence. Snapshot payload: subject, takenAt, source,
per-surface metadata items (id, type, status, timestamps — never secret
values), required item types, and a signed completeness attestation
(surface/item counts must match the inventory). Submit the baseline as
`resurrectionBaseline` on `registerExit`; submit each re-check as
`currentSnapshot` to the `runResurrectionDetector` resolver (or to the
Rovo check action, which appends the detector verdict to its
explanation). RESURRECTED = reactivated/newly-appeared live item after
t0; live-at-t0 = OPEN (never-revoked, not resurrection);
unsigned/incomplete snapshots = UNVERIFIED fail-closed. The IdP
connector does this for sessionsDevices: the revocation proof issues
the t0 baseline, `runIdpResurrectionCheck` takes a fresh signed
snapshot and classifies it (`npm run proof:resurrection-local`,
recorded run in docs/EVIDENCE.md). Label: local-test-idp, not
production Okta/Entra/Google. sessionsDevices — **UNVERIFIED live**
still; apiTokens — **UNVERIFIED live**; automation — **UNVERIFIED
live**; credentialExposure — **UNVERIFIED live**; delegatedAccess —
**UNVERIFIED live**. Step 2 SEALED in Judge Demo Mode is demo-scenario
only; no live person has been SEALED. Live test-group proof unchanged:
group `lastdayproof-test-20261219124615`, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.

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


## Live SEALED outcome (21 Dec 2026)

The five-surface signed bundle above was submitted in
mzul7734.atlassian.net and the live re-check returned SEALED 21/21
for the labelled test leaver only (zero live sessions,
test-manager attestation, receipt `d688b5f9…`);
no real employee has been SEALED. Supersedes the "no live person has been SEALED"
statements in the dated sections above. For a real exit
sessionsDevices — **UNVERIFIED live**; apiTokens — **UNVERIFIED
live**; automation — **UNVERIFIED live**; credentialExposure —
**UNVERIFIED live**; delegatedAccess — **UNVERIFIED live** until
that person's signed evidence is submitted and re-checked. Live
test-group proof unchanged: group
`lastdayproof-test-20261219124615`, VERIFIED-REVOKED receipt
`ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac`.
auth0-free-tenant-kit: Enterprise-plan boundary for session
endpoints. auth0-four-surfaces READY 5/5 (labelled test leaver).
local-test-idp proofs are not production Okta. Access
Resurrection Detector: never-revoked vs resurrection,
`proof:resurrection-local`.
