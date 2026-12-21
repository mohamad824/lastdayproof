import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bundleSubjectAccountId, selectBoundUser, mergeCanonicalUser,
  activeState } from '../src/core/account-binding.js';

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

test('canonical record confirms same accountId and fills active', () => {
  const r = mergeCanonicalUser(
    { accountId: ID, displayName: 'Leaver' },
    { accountId: ID, displayName: 'Leaver', active: false },
    'leaver@example.com');
  assert.equal(r.canonical, true);
  assert.equal(r.user.active, false);
  assert.equal(activeState(r.user), 'inactive');
});

test('canonical record for a different accountId refuses the bind', () => {
  const r = mergeCanonicalUser(
    { accountId: ID, active: false },
    { accountId: '712020:other', active: false },
    'leaver@example.com');
  assert.match(r.error, /refusing to bind/);
  assert.equal(r.user, undefined);
});

test('canonical email conflicting with searched email refuses the bind', () => {
  const r = mergeCanonicalUser(
    { accountId: ID, active: false },
    { accountId: ID, emailAddress: 'Someone@Example.com', active: false },
    'leaver@example.com');
  assert.match(r.error, /does not match searched email/);
});

test('canonical email matching case-insensitively binds', () => {
  const r = mergeCanonicalUser(
    { accountId: ID },
    { accountId: ID, emailAddress: 'Leaver@Example.com', active: false },
    'leaver@example.com');
  assert.equal(r.canonical, true);
  assert.equal(activeState(r.user), 'inactive');
});

test('missing/error canonical body leaves search row, active unproven', () => {
  for (const body of [null, {}, { errorMessages: ['nope'] }]) {
    const r = mergeCanonicalUser({ accountId: ID }, body,
      'leaver@example.com');
    assert.equal(r.canonical, false);
    assert.equal(r.user.accountId, ID);
    assert.equal(activeState(r.user), 'unknown');
  }
});

test('activeState is tri-state and never guesses', () => {
  assert.equal(activeState({ active: true }), 'active');
  assert.equal(activeState({ active: false }), 'inactive');
  assert.equal(activeState({}), 'unknown');
  assert.equal(activeState({ active: 'false' }), 'unknown');
  assert.equal(activeState(null), 'unknown');
});
