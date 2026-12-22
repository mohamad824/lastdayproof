// User-seat e2e over the local harness: the REAL frontend
// (src/frontend/index.jsx) bundled by esbuild, @forge/react rendered
// as semantic DOM, @forge/bridge invoke() running the REAL core
// engine over labelled demo-scenario records. Verdicts below are
// computed by src/core/engine.js at click time, not canned.
// Honest scope: local harness only — no Atlassian tenant, Forge KVS,
// or live API is touched; this is not live proof (docs/TESTING.md).
import { test, expect } from '@playwright/test';

test('alternate-path story: OPEN -> SEALED (demo) -> chain VERIFIED, branch 2b UNVERIFIED', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#harness-banner'))
    .toContainText('NOT live Atlassian proof');
  await expect(page.getByRole('heading', { name: 'LastDayProof', exact: true }))
    .toBeVisible();
  await expect(page.getByText(
    'Prove every critical-baseline access surface in scope died on the last day.'))
    .toBeVisible();
  await expect(page.getByText(/Fail-closed: SEALED only when each surface in scope is verified revoked; anything unreadable or unproven is UNVERIFIED, anything still alive is OPEN\./))
    .toBeVisible();

  // Step 1: main account revoked, alternate path alive -> OPEN 19/21.
  await page.getByRole('button', { name: /Step 1 — Main account revoked/ })
    .click();
  await expect(page.getByRole('heading', { name: 'Verdict: OPEN' }))
    .toBeVisible();
  await expect(page.getByText(/19\/21 rules passed/)).toBeVisible();
  await expect(page.getByText(/DEMO-SCENARIO ONLY — not live proof: alternate-path-open/))
    .toBeVisible();
  await expect(page.getByText(/failing: .*shadow_identities_cleared/)).toBeVisible();
  await page.screenshot({ path: 'e2e/artifacts/alternate-path-open.png',
    fullPage: true });

  // Step 2: alternate path revoked + re-checked -> SEALED 21/21 demo.
  await page.getByRole('button', { name: /Step 2 — Alternate path revoked/ })
    .click();
  await expect(page.getByRole('heading', { name: 'Verdict: SEALED' }))
    .toBeVisible();
  await expect(page.getByText(/21\/21 rules passed/)).toBeVisible();
  await expect(page.getByText(/This SEALED is a labelled demo-scenario/))
    .toBeVisible();
  await expect(page.getByText(/Receipt [0-9a-f]{64}/)).toBeVisible();
  await page.screenshot({ path: 'e2e/artifacts/alternate-path-sealed.png',
    fullPage: true });

  // Receipt chain over both clicks verifies (integrity, not truth).
  await page.getByRole('button', { name: 'Verify receipt chain' }).click();
  await expect(page.getByText(
    /Receipt chain VERIFIED \(integrity only — not source truth\): 2 receipt\(s\)/))
    .toBeVisible();

  // Branch 2b: sessions unproven -> honest UNVERIFIED 20/21.
  await page.getByRole('button',
    { name: /Branch 2b — Alternate path revoked, sessions unproven/ }).click();
  await expect(page.getByRole('heading', { name: 'Verdict: UNVERIFIED' }))
    .toBeVisible();
  await expect(page.getByText(/20\/21 rules passed/)).toBeVisible();
  await page.screenshot({ path: 'e2e/artifacts/alternate-path-unverified.png',
    fullPage: true });
});

test('unreadable source fails closed UNVERIFIED; token-open is OPEN', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('button',
    { name: 'Unreadable source → UNVERIFIED' }).click();
  await expect(page.getByRole('heading', { name: 'Verdict: UNVERIFIED' }))
    .toBeVisible();

  await page.getByRole('button', { name: 'API token still active → OPEN' })
    .click();
  await expect(page.getByRole('heading', { name: 'Verdict: OPEN' }))
    .toBeVisible();
  await expect(page.getByText(/failing: api_tokens_revoked/)).toBeVisible();
});

// Six-scenario offboarding story from the user's seat (21 Dec 2026):
// shadow identity, session alive, delegated access, resurrection, and
// expired proof each fail closed with the named rule; only the fully
// revoked labelled demo seals. Local harness, not live proof.
test('offboarding attacks fail closed: shadow/session/delegated OPEN, resurrection RESURRECTED, expired UNVERIFIED', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#harness-banner'))
    .toContainText('NOT live Atlassian proof');

  const cases = [
    ['Shadow identity → OPEN', 'Verdict: OPEN',
      /failing: .*shadow_identities_cleared/],
    ['Session/device alive → OPEN', 'Verdict: OPEN',
      /failing: .*sessions_devices_revoked/],
    ['Delegated access → OPEN', 'Verdict: OPEN',
      /failing: .*delegated_access_removed/],
    ['Access resurrects → RESURRECTED', 'Verdict: RESURRECTED',
      /failing: .*api_tokens_revoked/],
    ['Proof expired → UNVERIFIED', 'Verdict: UNVERIFIED',
      /failing: .*evidence_fresh/],
  ];
  for (const [button, verdict, failing] of cases) {
    await page.getByRole('button', { name: button }).click();
    await expect(page.getByRole('heading', { name: verdict }))
      .toBeVisible();
    await expect(page.getByText(failing)).toBeVisible();
  }
  await page.screenshot({ path: 'e2e/artifacts/offboarding-attacks.png',
    fullPage: true });

  // Control: fully revoked labelled demo seals 21/21.
  await page.getByRole('button', { name: 'All revoked → SEALED' }).click();
  await expect(page.getByRole('heading', { name: 'Verdict: SEALED' }))
    .toBeVisible();
  await expect(page.getByText(/21\/21 rules passed/)).toBeVisible();
});
