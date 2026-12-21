import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bundleSubjectAccountId, selectBoundUser }
  from '../src/core/account-binding.js';

const ID = '712020:leaver-1';
const bundle = subject => ({ externalEvidence: Object.fromEntries(
  ['sessionsDevices','apiTokens','automation','credentialExposure',
   'delegatedAccess'].map(s => [s, { payload: { subjectAccountId: subject } }])) });

test('bundleSubjectAccountId: unanimous surfaces only', () => {
  assert.equal(bundleSubjectAccountId(bundle(ID)), ID);
  const mixed = bundle(ID);
  mixed.externalEvidence.apiTokens.payload.subjectAccountId = '712020:other';
  assert.equal(bundleSubjectAccountId(mixed), null);
  assert.equal(bundleSubjectAccountId({}), null);
  assert.equal(bundleSubjectAccountId(null), null);
});

test('binds by exact emailAddress when Atlassian exposes it', () => {
  const r = selectBoundUser(
    [{ accountId: ID, emailAddress: 'Leaver@Example.com', active: false }],
    'leaver@example.com', ID);
  assert.equal(r.user.accountId, ID);
  assert.equal(r.boundBy, 'emailAddress');
});

test('binds suspended leaver when emailAddress is hidden but search returns the bundle subject', () => {
  const r = selectBoundUser(
    [{ accountId: '712020:someone-else', displayName: 'Other', active: true },
     { accountId: ID, displayName: 'Leaver', active: false }],
    'leaver@example.com', ID);
  assert.equal(r.user.accountId, ID);
  assert.equal(r.boundBy, 'bundle+search');
});

test('refuses when bundle subject is absent from search results', () => {
  const r = selectBoundUser(
    [{ accountId: '712020:someone-else', active: true }],
    'leaver@example.com', ID);
  assert.match(r.error, /cannot be bound/);
  assert.equal(r.user, undefined);
});

test('refuses when email resolves to a different accountId than the bundle', () => {
  const r = selectBoundUser(
    [{ accountId: '712020:different', emailAddress: 'leaver@example.com' }],
    'leaver@example.com', ID);
  assert.match(r.error, /refusing to bind/);
});

test('without a bundle subject, hidden emailAddress still fails closed', () => {
  const r = selectBoundUser(
    [{ accountId: ID, displayName: 'Leaver', active: false }],
    'leaver@example.com');
  assert.match(r.error, /cannot be bound/);
});
