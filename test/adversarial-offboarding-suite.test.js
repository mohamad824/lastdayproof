// Adversarial offboarding suite (21 Dec 2026) — the six scenarios
// ordered for LastDayProof, each as one named, reproducible test:
//   npm run test:adversarial
// Every scenario starts from a SEALED-capable labelled demo record or
// from signed evidence built with an ephemeral in-memory connector key
// (never printed/stored) and applies the attack. Honest scope: this is
// local adversarial testing over the real core engine/detectors, not
// live Atlassian proof. Live proof (labelled test leaver SEALED 21/21,
// Auth0 five surfaces READY 5/5, groups emptied) is recorded in
// docs/EVIDENCE.md; no real employee has been SEALED.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateExit, chainReceipt, verifyChain, resurrectionWatch,
  CRITICAL_SURFACES } from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';
import { correlateShadowIdentities, sessionSurface, credentialSurface,
  delegatedSurface, inventorySurface, verifyExternalEvidence,
  SESSION_TYPES } from '../src/core/detectors.js';
import { generateConnectorKeyPair, buildSignedEvidence, completenessFor }
  from '../src/core/signed-evidence.js';
import { authorizeRecord } from '../src/core/auth.js';

const T = '2026-12-21T08:22:00.000Z';
const sealedRecord = () => demoRecord('alternate-path-revoked', T);
const verdictOf = (r, un = []) => evaluateExit(r, T, un).verdict;

// Ephemeral connector for signed-evidence scenarios (in-memory only).
const kp = generateConnectorKeyPair();
const SOURCE = 'adversarial-suite (labelled local check)';
const TRUSTED = [{ connectorId: 'adv-connector', source: SOURCE,
  alg: 'ed25519', publicKey: kp.publicKey,
  surfaces: ['sessionsDevices', 'apiTokens', 'automation',
    'credentialExposure', 'delegatedAccess'] }];
const SUBJECT = 'user:rina-p';
const opts = { trustedConnectors: TRUSTED, subjectAccountId: SUBJECT };
const signed = (surface, items, extra = {}) => buildSignedEvidence({
  connectorId: 'adv-connector', source: SOURCE, surface, checkedAt: T,
  subjectAccountId: SUBJECT, items,
  completeness: completenessFor(items, 'full inventory export',
    'all accounts', T, 'adv-connector'),
  privateKey: kp.privateKey, ...extra });

// 1. A revoked user cannot regain access: every return path is caught.
test('adv-offboarding 1: revoked user cannot regain access (fail-closed)', () => {
  const base = evaluateExit(sealedRecord(), T);
  assert.equal(base.verdict, 'SEALED');
  assert.equal(base.rules.filter(r => r.pass).length, 21);
  // Group re-added, product access restored, token/session/delegated
  // re-opened one at a time: never SEALED again.
  for (const field of ['groups', 'jira', 'confluence', 'apiTokens',
      'sessionsDevices', 'delegatedAccess', 'shadowIdentities']) {
    const r = sealedRecord();
    r.surfaces[field] = { ...r.surfaces[field], status: 'open',
      access: 'active' };
    assert.equal(verdictOf(r), 'OPEN', field);
  }
  // Inconsistent claim (verified + active) never passes.
  const lying = sealedRecord();
  lying.surfaces.groups = { status: 'verified', access: 'active',
    source: 'demo-scenario', detail: '0 groups (claimed)' };
  assert.equal(verdictOf(lying), 'OPEN');
  // A stranger cannot inspect/act on the exit record either.
  const rec = { id: 'EXIT-1', ownerAccountId: 'u:owner',
    authorizedAccountIds: ['u:hr'] };
  for (const p of ['u:leaver', 'u:stranger', null, undefined, ''])
    assert.equal(authorizeRecord(rec, p).ok, false, String(p));
});

// 2. Shadow identity is detected: active lookalike blocks, low
//    confidence needs review, inactive duplicate is disclosed.
test('adv-offboarding 2: shadow identity detected (active blocks, low reviews, inactive disclosed)', () => {
  const emp = { name: 'Rina Prameswari',
    email: 'rina.prameswari@example.com', accountId: SUBJECT };
  const corr = cands => correlateShadowIdentities(emp, cands,
    { source: 'adversarial-suite', checkedAt: T, searched: ['rina'] });
  // Active exact-email duplicate on another accountId -> open/high.
  const dup = corr([{ accountId: 'user:other', displayName: 'R P',
    emailAddress: 'rina.prameswari@example.com', active: true }]);
  assert.equal(dup.status, 'open');
  assert.equal(dup.evidence.identities[0].confidence, 'high');
  assert.equal(dup.evidence.identities[0].verificationStatus,
    'active-candidate');
  // Active namesake (medium) -> open; partial token (low) ->
  // unavailable needs-identity-review, never verified.
  const namesake = corr([{ accountId: 'user:other2',
    displayName: 'Rina Prameswari',
    emailAddress: 'other@elsewhere.test', active: true }]);
  assert.equal(namesake.status, 'open');
  const low = corr([{ accountId: 'user:other3', displayName: 'Rina Other',
    emailAddress: 'rina@elsewhere.test', active: true }]);
  assert.equal(low.status, 'unavailable');
  assert.equal(low.evidence.identities[0].verificationStatus,
    'needs-identity-review');
  // Inactive duplicate: disclosed in evidence, not hidden, and the
  // surface can verify (resurrection watch applies if it returns).
  const inactive = corr([{ accountId: 'user:dormant',
    displayName: 'Rina Prameswari',
    emailAddress: 'rina.p2@example.com', active: false }]);
  assert.equal(inactive.status, 'verified');
  assert.equal(inactive.evidence.identities[0].verificationStatus,
    'inactive-candidate');
  assert.match(inactive.detail, /inactive candidate\(s\) disclosed/);
  // Engine level: shadow surface open -> OPEN, unavailable -> UNVERIFIED.
  const openRec = sealedRecord();
  openRec.surfaces.shadowIdentities = dup;
  assert.equal(verdictOf(openRec), 'OPEN');
  const reviewRec = sealedRecord();
  reviewRec.surfaces.shadowIdentities = low;
  assert.equal(verdictOf(reviewRec), 'UNVERIFIED');
});

// 3. App accounts are not mistaken for humans — but the exclusion
//    cannot be borrowed by a real duplicate or a human namesake.
test('adv-offboarding 3: app account excluded+listed; app with leaver email and human namesake still block', () => {
  const leaver = { name: 'sealed-lastdayproof',
    email: 'sealed-lastdayproof@example.com',
    accountId: 'user:leaver' };
  const app = { accountId: 'app:lastdayproof', displayName: 'LastDayProof',
    accountType: 'app', active: true };
  const corr = cands => correlateShadowIdentities(leaver, cands,
    { source: 'adversarial-suite', checkedAt: T,
      searched: ['lastdayproof'] });
  const s = corr([app]);
  assert.equal(s.status, 'verified');
  assert.equal(s.evidence.appAccountsExcluded.length, 1);
  assert.equal(s.evidence.appAccountsExcluded[0].displayName,
    'LastDayProof');
  assert.match(s.evidence.appAccountsExcluded[0].basis,
    /non-human app account/);
  // App carrying the leaver's exact email: real duplicate, blocks.
  const dup = corr([{ ...app,
    emailAddress: 'sealed-lastdayproof@example.com' }]);
  assert.equal(dup.status, 'open');
  assert.equal(dup.evidence.appAccountsExcluded.length, 0);
  // Human namesake with the same display name: never excluded.
  for (const accountType of ['atlassian', 'customer', undefined]) {
    const human = corr([{ accountId: 'user:human',
      displayName: 'LastDayProof', accountType, active: true }]);
    assert.equal(human.status, 'unavailable', String(accountType));
    assert.equal(human.evidence.appAccountsExcluded.length, 0);
  }
});

// 4. API token, session, delegated access and group membership are
//    each checked individually through the signed-evidence gate.
test('adv-offboarding 4: apiTokens, sessionsDevices, delegatedAccess, groups each checked', () => {
  // API tokens: live token open; revoked-with-proof verified;
  // revoked-without-proof unavailable.
  const liveToken = inventorySurface(signed('apiTokens',
    [{ id: 'tok-1', name: 'ci-token', type: 'api_token',
       status: 'active' }]), T, 'apiTokens', 'API tokens', opts);
  assert.equal(liveToken.status, 'open');
  const deadToken = inventorySurface(signed('apiTokens',
    [{ id: 'tok-1', name: 'ci-token', type: 'api_token',
       status: 'revoked', revocationProof: 'read-back absent' }]),
    T, 'apiTokens', 'API tokens', opts);
  assert.equal(deadToken.status, 'verified');
  const unprovenToken = inventorySurface(signed('apiTokens',
    [{ id: 'tok-1', name: 'ci-token', type: 'api_token',
       status: 'revoked' }]), T, 'apiTokens', 'API tokens', opts);
  assert.equal(unprovenToken.status, 'unavailable');
  // Sessions: every type must be inventoried REVOKED; one ACTIVE or
  // one missing type fails closed.
  const allRevoked = SESSION_TYPES.map(type =>
    ({ type, status: 'REVOKED', revokedAt: T }));
  assert.equal(sessionSurface(signed('sessionsDevices', allRevoked),
    T, opts).status, 'verified');
  assert.equal(sessionSurface(signed('sessionsDevices',
    [...allRevoked.slice(1),
     { type: 'active_session', status: 'ACTIVE' }]), T, opts).status,
    'open');
  assert.equal(sessionSurface(signed('sessionsDevices',
    allRevoked.slice(1)), T, opts).status, 'unavailable');
  assert.equal(sessionSurface(null, T, opts).status, 'unavailable');
  // Delegated access: live grant open; revoked-with-proof verified;
  // dead-without-proof unavailable.
  const grant = { type: 'shared_mailbox', grantor: 'finance@example.com',
    grantee: 'rina.prameswari@example.com', asset: 'mailbox:finance',
    permission: 'send-as', accessPath: 'indirect', status: 'active' };
  assert.equal(delegatedSurface(signed('delegatedAccess', [grant]),
    T, opts).status, 'open');
  assert.equal(delegatedSurface(signed('delegatedAccess',
    [{ ...grant, status: 'revoked',
       revocationProof: 'read-back absent' }]), T, opts).status,
    'verified');
  assert.equal(delegatedSurface(signed('delegatedAccess',
    [{ ...grant, status: 'revoked' }]), T, opts).status, 'unavailable');
  // Credential exposure + automation complete the five external
  // surfaces; each is gated the same way.
  assert.equal(credentialSurface(signed('credentialExposure',
    [{ id: 'k1', name: 'deploy-key', type: 'ssh_key', owner: 'rina',
       status: 'active', permission: 'read', location: 'vault/prod',
       attribution: 'reliable' }]), T, opts).status, 'open');
  assert.equal(inventorySurface(signed('automation',
    [{ id: 'rule-1', name: 'auto-assign', type: 'automation_rule',
       status: 'active' }]), T, 'automation', 'Automation', opts)
    .status, 'open');
  // Group membership: engine rule fails when groups reopen, and the
  // sealed record proves 0 groups as its own checked surface.
  const grouped = sealedRecord();
  grouped.surfaces.groups = { status: 'open', access: 'active',
    source: 'demo-scenario',
    detail: 'still in group finance-approvers' };
  const out = evaluateExit(grouped, T);
  assert.equal(out.verdict, 'OPEN');
  assert.ok(out.failedRules.includes('groups_removed'));
  const sealedOut = evaluateExit(sealedRecord(), T);
  const groupsSource = sealedOut.receipt.sources
    .find(s => s.surface === 'groups');
  assert.equal(groupsSource.status, 'verified');
  for (const surface of ['apiTokens', 'sessionsDevices',
      'delegatedAccess', 'credentialExposure', 'automation'])
    assert.equal(sealedOut.receipt.sources
      .find(s => s.surface === surface).status, 'verified', surface);
});

// 5. Identity/access returning after revocation is detected as
//    RESURRECTED, never quietly SEALED again.
test('adv-offboarding 5: resurrection after revocation detected (RESURRECTED)', () => {
  const sealedReceipt = chainReceipt(
    evaluateExit(sealedRecord(), T).receipt, null);
  assert.equal(sealedReceipt.verdict, 'SEALED');
  for (const field of ['apiTokens', 'sessionsDevices', 'groups',
      'shadowIdentities', 'delegatedAccess']) {
    const back = sealedRecord();
    back.previouslySealed = true;
    back.surfaces[field] = { ...back.surfaces[field], status: 'open',
      access: 'active' };
    assert.equal(verdictOf(back), 'RESURRECTED', field);
    const watch = resurrectionWatch(sealedReceipt, back, T);
    assert.equal(watch.verdict, 'RESURRECTED', field);
    assert.ok(watch.riskRanked.some(x => x.surface === field), field);
  }
  // Alternate-path return (shadow + delegated) after SEALED.
  const alt = demoRecord('alternate-path-resurrected', T);
  assert.equal(verdictOf(alt), 'RESURRECTED');
  // Still-sealed control: unchanged record stays SEALED.
  assert.equal(resurrectionWatch(sealedReceipt, sealedRecord(), T)
    .status, 'STILL_SEALED');
});

// 6. Incomplete evidence can never produce SEALED: removing, staling,
//    or tampering any proof fails closed.
test('adv-offboarding 6: incomplete/tampered evidence never SEALED (fail-closed)', () => {
  // Delete each critical surface -> UNVERIFIED, never SEALED.
  for (const field of CRITICAL_SURFACES) {
    const r = sealedRecord();
    delete r.surfaces[field];
    assert.equal(verdictOf(r), 'UNVERIFIED', field);
  }
  // Scope out a critical surface -> capped, never SEALED.
  const scoped = sealedRecord();
  scoped.scope = { included: Object.keys(scoped.surfaces)
    .filter(f => f !== 'sessionsDevices') };
  assert.notEqual(verdictOf(scoped), 'SEALED');
  // Missing attestation / self-attestation / stale evidence.
  const noAtt = sealedRecord(); noAtt.attestation = null;
  assert.equal(verdictOf(noAtt), 'OPEN');
  const selfAtt = sealedRecord();
  selfAtt.attestation.by = selfAtt.revokedBy;
  assert.equal(verdictOf(selfAtt), 'OPEN');
  const stale = sealedRecord();
  stale.evidenceAt = '2026-12-01T08:22:00.000Z';
  assert.equal(verdictOf(stale), 'UNVERIFIED');
  // Unsigned external claim (no signature audit) is rejected.
  const unsigned = sealedRecord();
  unsigned.surfaces.apiTokens = { status: 'verified',
    access: 'revoked', source: 'idp-export',
    detail: '0 tokens (claimed)',
    evidence: { items: [], completeness: completenessFor([],
      'export', 'all', T, 'x') } };
  assert.equal(verdictOf(unsigned), 'UNVERIFIED');
  // Signed-evidence tamper matrix through the production gate:
  // payload edit, digest swap, stale replay, wrong subject, wrong
  // surface, unknown connector, missing completeness.
  const items = SESSION_TYPES.map(type =>
    ({ type, status: 'REVOKED', revokedAt: T }));
  const ev = signed('sessionsDevices', items);
  assert.equal(verifyExternalEvidence(ev, T, 'sessionsDevices', opts).ok,
    true);
  const attacks = [
    { ...ev, payload: { ...ev.payload,
        items: [{ type: 'active_session', status: 'ACTIVE' }] } },
    { ...ev, digest: 'a'.repeat(64) },
    { ...ev, checkedAt: '2026-12-01T08:22:00.000Z' },
    { ...ev, connectorId: 'evil-connector' },
    { ...ev, signature: { alg: 'ed25519',
        value: Buffer.alloc(64, 7).toString('base64') } },
  ];
  for (const a of attacks)
    assert.equal(verifyExternalEvidence(a, T, 'sessionsDevices', opts).ok,
      false);
  assert.equal(verifyExternalEvidence(ev, T, 'sessionsDevices',
    { ...opts, subjectAccountId: 'user:other' }).ok, false);
  assert.equal(verifyExternalEvidence(ev, T, 'apiTokens', opts).ok,
    false);
  const noCompleteness = buildSignedEvidence({
    connectorId: 'adv-connector', source: SOURCE,
    surface: 'sessionsDevices', checkedAt: T, subjectAccountId: SUBJECT,
    items, privateKey: kp.privateKey });
  assert.equal(sessionSurface(noCompleteness, T, opts).status,
    'unavailable');
  // Receipt chain: empty, tampered, reordered never verify.
  const c1 = chainReceipt(evaluateExit(
    demoRecord('alternate-path-open', T), T).receipt, null);
  const c2 = chainReceipt(evaluateExit(sealedRecord(), T).receipt,
    c1.hash);
  assert.equal(verifyChain([c1, c2]).ok, true);
  assert.equal(verifyChain([]).ok, false);
  assert.equal(verifyChain([c1, { ...c2, verdict: 'OPEN' }]).ok, false);
  assert.equal(verifyChain([c2, c1]).ok, false);
  assert.equal(verifyChain([c1, { ...c2, prevHash: null }]).ok, false);
});
