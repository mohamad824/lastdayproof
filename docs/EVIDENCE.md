# Deployment & end-to-end evidence (19 Dec 2026)

Deployed production version: 4.11.0
Repo version: 4.11.0

- Deploy 19 Dec 2026 (WIB): development 19:39 (forge deploy list
  2026-12-19T12:39:58Z, environment default, major 5, Success),
  production 19:41 (2026-12-19T12:41:18Z, major 5, Success); Forge
  app version reported by the CLI: 5.1.0. `forge install --upgrade`
  on both sites reported "already at the latest version";
  `forge install list`: production one-atlas-h3p9x.atlassian.net
  (Jira+Confluence) and development freshmandate.atlassian.net
  (Jira+Confluence), version 5, Up-to-date. Forge login was via the
  owner's existing CLI credential (HOME=codegeist-2026/.forge-home);
  an earlier session's NOT_LOGGED_IN was a config-home issue, not a
  missing credential. The tenant test-group receipt from the live run
  is recorded below.

- Tests: 150/150 (`npm test`), including P0 unauthorized-receipt-injection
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
  The revoked counterpart, the live test-group proof (create
  lastdayproof-test-* group, add principal -> OPEN read-back, remove ->
  verified read-back, delete group), was run live 19 Dec 2026 and returned
  VERIFIED-REVOKED with receipt `ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac` (below).

## Live test-group revocation proof — receipt (19 Dec 2026)
v4.11.0 (deployed development+production 19 Dec 2026, see top)
strengthens the proof:
dual independent read-backs (`GET /rest/api/3/user/groups` AND
`GET /rest/api/3/group/member`, before and after revoke), in-flow group
delete, final absent read, and every run issued as a hash-chained
receipt on the dedicated `EXIT-TEST-GROUP-PROOF` chain (verdict
VERIFIED-REVOKED / UNVERIFIED, never SEALED; principal only as SHA-256
hash; steps carry action + HTTP status + timestamp). Read-back
disagreement or delete failure => UNVERIFIED (fail-closed). Unit-tested
with a stateful mock incl. receipt tamper (150/150). Receipt write
failure is reported in the UI, never hidden and never upgrades a verdict.

### Tenant receipt — recorded live run (19 Dec 2026)
```
group: lastdayproof-test-20261219124615 (throwaway test group, caller only)
before revocation: OPEN — membership read back present via BOTH
  GET /rest/api/3/user/groups AND GET /rest/api/3/group/member
after revocation: verified — membership read back absent via BOTH APIs,
  group deleted, final absent read confirms the group name is gone
verdict: VERIFIED-REVOKED (groups surface, test group only; never SEALED)
receipt chain: EXIT-TEST-GROUP-PROOF
receipt hash: ea1ad642af6b29e179fe2113775589fc6ecc861d86e59c57259a00cc73b01cac
```
This is a surface-level revoked-access proof on a throwaway test group:
OPEN before the removal is what makes the after-state meaningful — the
same two independent APIs that saw the membership present then saw it
absent. It does not seal a person's exit.

Explicitly UNVERIFIED after this run (unavailable, fail-closed, no claim
made): sessionsDevices, apiTokens, automation, credentialExposure, and
delegatedAccess. The receipt proves the groups surface only; those five
critical surfaces still require signed external evidence (registered
connector, signature + digest + subject binding + signed completeness
attestation) and remain UNVERIFIED without org/IdP credentials (below).
Authenticated external MCP tools/list likewise remains unproven (above).

Session/device boundary, stated plainly: removing a principal from a
group does not terminate that person's existing browser/mobile sessions,
refresh tokens, trusted devices, persistent logins, or personal access
tokens, and a disabled account alone never proves any of those ended.
Atlassian Administration device logout (managed accounts) is UI-only,
immediate rather than permanent (sign-in again is possible, mobile can
lag), leaves API tokens working until separately revoked, and has no API
read-back. Session/device proof therefore exists only as per-item
REVOKED/ACTIVE/UNVERIFIED from authoritative signed IdP evidence;
anything uninventoried is UNVERIFIED and blocks SEALED.

Demo video: https://youtu.be/rO4c173HZu4

## Admin API / IdP credentials — as far as access allows (19 Dec 2026)
- 19:25 WIB: `node connector/atlassian-admin.mjs --check` exit 2,
  ready=false; ATLASSIAN_ADMIN_API_KEY, ATLASSIAN_ORG_ID,
  SUBJECT_ACCOUNT_ID, SUBJECT_EMAIL, CONNECTOR_ID,
  CONNECTOR_PRIVATE_KEY_PEM all absent. No org-admin credential exists
  in this environment; no token inventory is claimed.
- 19:25 WIB: unauthenticated `GET https://api.atlassian.com/admin/v1/orgs`
  (no credential sent) returned HTTP 401 `{"code":401,"message":
  "Unauthorized"}` — the Admin API boundary is real and no data is
  readable without an organization API key. This probe used no
  credential and proves no org access.
- No Okta/Entra/Google/secret-manager credentials exist here either, so
  no real-IdP run is claimed. The signed-evidence path is proven only
  via the labelled demo connector (above); real session/credential/
  delegated/token proof requires the org admin to run
  connector/atlassian-admin.mjs / connector/sign-evidence.mjs with their
  own credentials (docs/CONNECTORS.md).
