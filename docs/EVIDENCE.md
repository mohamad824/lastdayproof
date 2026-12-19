# Deployment & end-to-end evidence (19 Dec 2026)

- Tests: 146/146 (`npm test`), including P0 unauthorized-receipt-injection
  regression (refused checks write no receipt, chain unchanged),
  shadow pagination >1,000 candidates (cap 100 pages x 50 = 5,000),
  and cross-instance concurrency simulation (two independent appenders
  sharing one KVS -> single unbroken chain, no fork). Honest limit:
  cross-instance is simulated locally; Forge KVS has no CAS, so the
  lock + head-verify/rebuild narrows but cannot erase the race window.
- Live tenant proof: OPEN 8/21 on a real Atlassian tenant (all in-scope
  surfaces read via official APIs, shadow verified, critical baseline
  in scope); signed-connector demo OPEN 13/21 with session/credential/
  delegated/apiTokens/automation verified via labelled demo connector
  through the production signature+completeness gate.
- MCP external validation attempt 19 Dec 2026: unauthenticated
  `tools/list` POST to the Forge MCP endpoint returned HTTP 401
  `invalid_token` (OAuth-protected, correct). Authenticated external
  tools/list remains NOT proven (Atlassian-side token rejection seen
  18 Dec); not claimed.
- Real IdP connector test: no Okta/Entra/Google/secret-manager
  credentials are available in this environment, so no real-IdP run
  was performed or claimed. The reference connectors
  (connector/atlassian-admin.mjs, connector/sign-evidence.mjs) are
  ready for an org admin to run with their own credentials.

Privacy policy (public): https://mohamad824.github.io/lastdayproof-privacy/

- Connector run attempt 19 Dec 2026 (evening): `forge whoami` shows the
  owner's Atlassian account logged in; `forge install list` shows
  production + development installations up-to-date (Jira+Confluence).
  `node connector/atlassian-admin.mjs --check` exit 2: ATLASSIAN_ADMIN_API_KEY,
  SUBJECT_ACCOUNT_ID, CONNECTOR_PRIVATE_KEY_PEM, ATLASSIAN_ORG_ID all absent
  in this environment — so the Admin API connector was run as far as
  credentials allow (preflight) and no token inventory is claimed. The
  connector was corrected to Atlassian's documented response shape
  (data[]/links.next/user{id,email}/ALLOWED) with regression tests, because
  the old shape would have produced a false-empty signed inventory.
- Revoked-access case: live OPEN already proven on the real tenant (above).
  The revoked counterpart is the new live test-group proof button
  (create lastdayproof-test-* group, add principal -> OPEN read-back,
  remove -> verified read-back, delete group); its sequence is unit-tested
  with a stateful mock (146/146) and it must be clicked once in the
  signed-in UI to produce the tenant receipt — not claimed until then.
