#!/usr/bin/env node
// Generic reference connector: sign a metadata-only inventory exported from
// your IdP / secret manager / admin console (Okta, Entra, Google Workspace,
// 1Password, Vault, mailbox delegation report, ...).
// Usage: CONNECTOR_PRIVATE_KEY_PEM=... node connector/sign-evidence.mjs inventory.json > evidence.json
// inventory.json: {connectorId, source, surface, subjectAccountId, items:[...],
//   completeness:{method, inventoryScope}}  (secret values are stripped/rejected downstream)
import { readFileSync } from 'node:fs';
import { buildSignedEvidence, completenessFor } from '../src/core/signed-evidence.js';
const inv = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const now = new Date().toISOString();
const key = process.env.CONNECTOR_PRIVATE_KEY_PEM;
const secret = process.env.CONNECTOR_HMAC_SECRET;
if (!key && !secret) { console.error('Set CONNECTOR_PRIVATE_KEY_PEM or CONNECTOR_HMAC_SECRET'); process.exit(2); }
console.log(JSON.stringify({ [inv.surface]: buildSignedEvidence({
  connectorId: inv.connectorId, source: inv.source, surface: inv.surface, checkedAt: now,
  subjectAccountId: inv.subjectAccountId, items: inv.items || [],
  completeness: completenessFor(inv.items || [], inv.completeness?.method || 'full export',
    inv.completeness?.inventoryScope || inv.source, now, inv.connectorId),
  privateKey: key, hmacSecret: secret, keyId: inv.keyId }) }, null, 2));
