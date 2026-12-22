# Testing LastDayProof

Current suite: 321/321 tests (`npm test`), plus 3 Playwright e2e tests
(`npm run test:e2e`), the adversarial offboarding suite
(`npm run test:adversarial`, 6/6, also inside `npm test`), the Bruno
evidence collection checks (`npm run test:bruno`, 25/25), and the
evidence verifier (`npm run verify:evidence`). GitHub Actions
(`.github/workflows/audit.yml`) runs all of them on every push/PR,
alongside Gitleaks, OSV-Scanner, Semgrep, and CodeQL.

## Unit / adversarial / security tests — `npm test`

Node's built-in test runner over `test/*.test.js`: engine rules,
detectors, auth/authorization, receipt store, connector scripts,
IdP adapters, sealed-bundle binding, manager attestation, admin
binding, and `test/adversarial.test.js` (51 attack scenarios: surface
reopen, critical-scope exclusion, receipt tamper, forged replay,
cross-user authorization, signed-evidence forgery matrix).

`test/security-regressions.test.js` (21 Dec 2026) pins bypasses found
by adversarial review and fixed in the same change:

- Shadow known-identity exclusion: a candidate whose display name
  borrows the admin/revoker email local-part while Atlassian exposes a
  different email is no longer excluded from correlation; a
  punctuation-lookalike of a known email (`ad.min@…` vs `admin@…`) no
  longer claims the known role identity (exact email match only).
- Signed manager attestation: the revoker or submitting admin signing
  a manager attestation under their own email is rejected by email
  comparison (the `manager:<email>` attestor id never equals an
  Atlassian accountId, so id comparison alone let one person fill
  both roles).
- Receipt chain: an empty chain never verifies; truncation is caught
  by comparing against the recorded head (see verifier below).
- Sealed-bundle canonical checksum changes on any content tamper,
  including a connector key swap.
- The e2e `node:crypto` SHA-256 shim matches `node:crypto` vectors.

These fixes followed production v5.16.0, were deployed in
production v5.17.0 on 21 Dec 2026, carried through v5.18.0, and are
through v5.19.0 (historical) into current production v5.20.0
(development v5.4.0; production deployed 22 Dec 2026, installations
Up-to-date; scopes and installation link unchanged, manifest
descriptions shortened so forge lint passes).

`npm audit` note (21 Dec 2026): the local registry proxy rejects the
audit endpoint (`403 policy_denied` on
`POST /-/npm/v1/security/audits/quick`), so no local audit result is
claimed. Dependency vulnerability scanning runs in CI via
OSV-Scanner instead.

## Playwright e2e — `npm run test:e2e`

User-seat browser tests over a **local harness** (`e2e/`):

- esbuild bundles the real frontend `src/frontend/index.jsx`
  unchanged; `@forge/react` is aliased to a semantic-DOM mock
  (headings, buttons, inputs) and `@forge/bridge` to a mock whose
  `invoke()` runs the real core logic — `src/core/engine.js`
  `evaluateExit` over `src/core/seed.js` labelled demo-scenario
  records, hash-chained receipts via `chainReceipt`/`verifyChain`.
  Verdicts are computed at click time, never canned.
  `view.getContext()` returns the global-page moduleKey.
  `node:crypto` (used by the engine for SHA-256) is aliased to a
  pure-JS shim verified against `node:crypto` test vectors, so
  receipt hashes match production hashing.
- Spec (`e2e/lastdayproof.spec.mjs`): open harness, assert the
  LastDayProof heading, click Step 1 `alternate-path-open` → OPEN
  19/21, Step 2 `alternate-path-revoked` → SEALED 21/21
  demo-scenario, verify the receipt chain (2 receipts), branch 2b →
  UNVERIFIED 20/21; second test: unreadable source fails closed
  UNVERIFIED, active token is OPEN; third test (21 Dec 2026):
  shadow identity, session alive, and delegated access each OPEN
  with the named failing rule, resurrection RESURRECTED, expired
  proof UNVERIFIED, fully-revoked labelled demo SEALED 21/21
  control. Screenshots land in
  `e2e/artifacts/` (gitignored).
- Honest scope: this is a local harness, **not live Atlassian
  proof**. No tenant, Forge KVS, or Atlassian API is contacted;
  live-only invoke keys throw a labelled harness error instead of
  being faked. It proves the frontend + core behave correctly from a
  user's seat; live proof is recorded separately in
  `docs/EVIDENCE.md`.
- First run downloads Chromium: `npx playwright install chromium`
  (CI installs with `--with-deps`).
- The harness server is never reused (`reuseExistingServer: false`
  in `playwright.config.mjs`) and each run binds its own
  ephemeral-range port (override with `E2E_PORT`), so a stale server
  left on a fixed port can never silently serve old code and
  parallel runs cannot collide.

## Evidence verifier — `npm run verify:evidence`

`connector/verify-evidence.mjs` proves recorded results cannot be
silently manipulated; any failure exits non-zero. It checks:

1. Receipt chain OPEN → SEALED (real engine) verifies; tampered
   copies written under the OS temp dir — verdict flip, hash
   replacement, prevHash rewiring, reorder, empty chain — are
   rejected, and truncation is caught against the recorded head.
2. Sealed-bundle canonical SHA-256 checksum: key-order invariant,
   changes on content/key-swap tamper. To verify a real bundle file
   without printing its contents:
   `node connector/verify-evidence.mjs --bundle <path> --expected-sha256 <hex>`
   (only the checksum and match result are printed).
3. Signed-evidence gate: ephemeral Ed25519 connector evidence for
   `sessionsDevices` verifies through the production gate; payload,
   signature, completeness, and subject-replay tamper are rejected.
   The private key is in-memory only, never printed or stored.
4. Signed manager attestation verifies; payload edit after signing
   and revoker self-attestation are rejected.
5. Recorded artifacts in README/`docs/EVIDENCE.md` stay present and
   honestly scoped: live test-group receipt, sealed-bundle canonical
   digest, and the live SEALED test-person receipt prefix `d688b5f9`
   with its labelled-test-leaver / zero-live-sessions /
   no-real-employee scope.

## Adversarial offboarding suite — `npm run test:adversarial`

`test/adversarial-offboarding-suite.test.js` (21 Dec 2026) names the
six offboarding attack scenarios, each starting from a SEALED-capable
labelled demo record or signed evidence from an ephemeral in-memory
connector key (never printed/stored):

1. Revoked user cannot regain access — groups/Jira/Confluence/token/
   session/delegated/shadow reopening each yield OPEN; a lying
   verified+active surface never passes; strangers cannot inspect
   the exit record.
2. Shadow identity detected — active exact-email duplicate OPEN
   (high confidence), namesake OPEN, partial-token low confidence
   UNVERIFIED needs-identity-review, inactive duplicate disclosed in
   evidence (not hidden).
3. App account not mistaken for a human — `accountType: app`
   excluded and listed in `appAccountsExcluded`; an app carrying the
   leaver's exact email still blocks OPEN; a human namesake still
   blocks UNVERIFIED.
4. apiTokens, sessionsDevices, delegatedAccess, and groups each
   checked individually through the signed-evidence gate (live item
   OPEN, revoked-with-proof verified, dead-without-proof
   UNVERIFIED), plus credentialExposure/automation; the sealed
   receipt lists each surface verified.
5. Resurrection — token/session/group/shadow/delegated access back
   after SEALED yields RESURRECTED with the surface named in the
   risk ranking; unchanged control stays STILL_SEALED.
6. Incomplete evidence never SEALED — deleting/scoping-out any
   critical surface, missing/self attestation, stale evidence,
   unsigned external claims, and signed-evidence payload/digest/
   signature/stale/subject/surface/connector/completeness tamper all
   fail closed UNVERIFIED/OPEN; empty/tampered/reordered receipt
   chains never verify.

Result 21 Dec 2026 (historical): 6/6 pass, no bug found, no
application code changed, production v5.17.0 unchanged at the time
(current production v5.20.0). Honest scope: local
adversarial testing over the real core engine/detectors with
labelled demo records and ephemeral keys — not live Atlassian proof.
Live proof remains the labelled test leaver SEALED 21/21 with Auth0
five surfaces READY 5/5 and groups emptied (docs/EVIDENCE.md); Auth0
artifacts had zero live sessions; no real employee has been SEALED.

## Bruno evidence collection — `npm run test:bruno`

`bruno/` is a Bruno API-client collection (6 requests + `local`
environment) against a local read-only evidence server
(`connector/bruno-evidence-server.mjs`, `npm run bruno:serve`,
http://127.0.0.1:8791) computed by the real core engine/detectors
over labelled demo records: health, receipt-chain tamper rejection,
per-surface verified status, shadow-vs-app-account, resurrection,
and incomplete-evidence UNVERIFIED. No Atlassian/Auth0 tenant,
secret, or token is contacted or required; `.bru` files contain
only `{{baseUrl}}` placeholders and assertions.

With Bruno CLI installed: `bru run bruno --env local`. Without it,
`npm run test:bruno` (`connector/run-bruno-checks.mjs`) starts the
same server on an ephemeral port, executes every collection request,
asserts the same verdicts, and validates the `.bru` files carry no
secret-like values — 25/25 checks, and the CI path. Honest note
21 Dec 2026: Bruno CLI itself was not run here (`npx @usebruno/cli`
did not finish downloading within 90 s and was stopped; lockfile
unchanged); the Node runner executed the identical checks.

## Forge CLI verification (read-only, 21 Dec 2026 — historical)

`forge lint`: no issues. `forge install list`: production
one-atlas-h3p9x.atlassian.net + mzul7734.atlassian.net and
development freshmandate.atlassian.net (Jira+Confluence each),
version 5, Up-to-date. `forge environments list`: production last
deployed 2026-12-21T07:59:27Z, development 2026-12-21T08:00:35Z
(production v5.17.0 / development v5.2.0 at the time; superseded by
current production v5.20.0 / development v5.4.0, see
docs/EVIDENCE.md final section). No deploy was needed then: the
adversarial suite found no bug and no application code changed.

## Docs consistency — `npm run check:docs`

`connector/check-consistency.mjs` guards current-state claims
(production/repo version, current test count, scoped SEALED wording,
per-surface UNVERIFIED-live-for-a-real-employee wording, recorded
receipts, testing entry points, CI jobs) so README/docs cannot
silently regress to stale or overclaimed states. Dated historical
sections keep their at-the-time counts and verdicts; the
`Current suite:` marker is the single current claim.

## 7-item audit checklist (21 Dec 2026 — historical)

Full table with exact evidence: `docs/AUDIT-REPORT.md`
("7-item audit checklist (21 Dec 2026)"), audited at commit
`d511388`, production v5.17.0 at the time. Suite at the time
(historical): 313/313 tests; the current suite is 321/321 tests
(top of this file) on current production v5.20.0. The item-4
security-scan FAIL below was remediated by the later fix pass
(CodeQL 0 open, OSV 0 — docs/SECURITY-SCAN.md).
Summary: (1) unit/regression PASS — `npm test` 313/313, CI
`npm ci` success on run 50760179642, local `npm ci` BLOCKED by the
root-owned npm cache/EPERM + timeout in an isolated copy (lockfile
hash unchanged, local success not claimed); (2) `npm run check:docs`
PASS (`ok: true`, repo 4.13.1, deployed 5.17.0, testClaim 313), with
`docs/SECURITY-SCAN.md` updated from the stale 19 Dec-only state;
(3) `forge lint` PASS, `No issues found.`; (4) security scan
**FAIL — ran, not clean**: CI Gitleaks `no leaks found` (latest
commit only, `--log-opts=-1`), Semgrep 0 findings from 292 rules,
CodeQL analyze success with 13 open high-severity alerts, OSV 28
known vulnerabilities in 12 packages (continue-on-error); local
scanners not installed, not claimed; (5) live integration PASS with
boundary — installations version 5 Up-to-date read-only today plus
recorded live SEALED 21/21 labelled-test-leaver / Auth0 READY 5/5 /
authenticated MCP 4-tools proof, `forge tunnel` not run (needs a
live UI session, development only), no new UI click claimed;
(6) Playwright PASS 3/3, local harness labelled, not live proof;
(7) evidence verifier PASS 24/24, genuine verifies, tamper rejected.
