import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os'; import { join } from 'node:path';
import { generateConnectorKeyPair, buildSignedEvidence, completenessFor } from '../src/core/signed-evidence.js';
import { sessionSurface, credentialSurface, delegatedSurface, SESSION_TYPES } from '../src/core/detectors.js';
import { mapAtlassianApiTokens, paginateCursor } from '../connector/lib.mjs';
const now = new Date().toISOString();
test('signed builder round-trips all three detector surfaces verified', () => {
  const k = generateConnectorKeyPair();
  const trusted = [{ connectorId: 'c1', source: 'idp', alg: 'ed25519', publicKey: k.publicKey,
    surfaces: ['sessionsDevices','credentialExposure','delegatedAccess'] }];
  const opts = { subjectAccountId: 'u1', trustedConnectors: trusted };
  const sign = (surface, items) => buildSignedEvidence({ connectorId: 'c1', source: 'idp', surface,
    checkedAt: now, subjectAccountId: 'u1', items, privateKey: k.privateKey,
    completeness: completenessFor(items, 'full export', surface, now, 'c1') });
  assert.equal(sessionSurface(sign('sessionsDevices',
    SESSION_TYPES.map(type => ({ type, status: 'REVOKED', revokedAt: now }))), now, opts).status, 'verified');
  assert.equal(credentialSurface(sign('credentialExposure', []), now, opts).status, 'verified');
  assert.equal(delegatedSurface(sign('delegatedAccess', []), now, opts).status, 'verified');
  // tampered signed evidence fails
  const ev = sign('credentialExposure', []); ev.payload.items.push({ id: 'x', status: 'active', attribution: 'reliable' });
  assert.equal(credentialSurface(ev, now, opts).status, 'unavailable');
});
test('sign-evidence CLI produces verifiable evidence', () => {
  const k = generateConnectorKeyPair();
  const dir = mkdtempSync(join(tmpdir(), 'ldp-'));
  const inv = join(dir, 'inv.json');
  writeFileSync(inv, JSON.stringify({ connectorId: 'cli', source: 'okta-export',
    surface: 'sessionsDevices', subjectAccountId: 'u1',
    items: SESSION_TYPES.map(type => ({ type, status: 'REVOKED', revokedAt: now })),
    completeness: { method: 'okta full export', inventoryScope: 'all sessions' } }));
  const out = JSON.parse(execFileSync('node', ['connector/sign-evidence.mjs', inv],
    { env: { ...process.env, CONNECTOR_PRIVATE_KEY_PEM: k.privateKey }, encoding: 'utf8' }));
  const r = sessionSurface(out.sessionsDevices, new Date(Date.now()+60000).toISOString(), { subjectAccountId: 'u1',
    trustedConnectors: [{ connectorId: 'cli', source: 'okta-export', alg: 'ed25519', publicKey: k.publicKey }] });
  assert.equal(r.status, 'verified');
});
test('atlassian admin token mapping filters subject, metadata only', () => {
  const items = mapAtlassianApiTokens([
    { id: '1', name: 'ci', accountId: 'u1', status: 'active' },
    { id: '2', name: 'other', accountId: 'u2', status: 'active' }],
    { accountId: 'u1' });
  assert.equal(items.length, 1); assert.equal(items[0].name, 'ci');
});
test('pagination completeness flag', async () => {
  const pages = [{ items: [1], nextCursor: 'a' }, { items: [2] }];
  let i = 0; const r = await paginateCursor(async () => pages[i++]);
  assert.deepEqual(r, { items: [1, 2], complete: true });
  const capped = await paginateCursor(async () => ({ items: [1], nextCursor: 'x' }), 2);
  assert.equal(capped.complete, false);
});
