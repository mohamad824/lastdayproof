# Deployment & end-to-end evidence (19 Dec 2026)

- Tests: 140/140 (`npm test`), including P0 unauthorized-receipt-injection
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
