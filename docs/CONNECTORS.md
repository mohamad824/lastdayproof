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
