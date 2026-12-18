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
