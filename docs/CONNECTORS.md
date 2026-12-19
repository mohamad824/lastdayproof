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
