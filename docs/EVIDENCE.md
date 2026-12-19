# Deployment & end-to-end evidence (19 Dec 2026)

Deployed production version: 4.10.0
Repo version: 4.11.0 (deploy pending, see below)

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
  The revoked counterpart is the live test-group proof button, live in
  production v4.10.0 (create lastdayproof-test-* group, add principal ->
  OPEN read-back, remove -> verified read-back, delete group). It must be
  clicked once in the signed-in UI to produce the tenant receipt — not
  claimed until that click is recorded below.

## Live test-group revocation proof — receipt (19 Dec 2026)
Repo v4.11.0 strengthens the proof (deploy pending: no Forge login
credential is present in this build session — `forge whoami` returned
NOT_LOGGED_IN with a scratch config and EPERM on the shared config dir —
so v4.11.0 is not claimed deployed; production v4.10.0 button is live):
dual independent read-backs (`GET /rest/api/3/user/groups` AND
`GET /rest/api/3/group/member`, before and after revoke), in-flow group
delete, final absent read, and every run issued as a hash-chained
receipt on the dedicated `EXIT-TEST-GROUP-PROOF` chain (verdict
VERIFIED-REVOKED / UNVERIFIED, never SEALED; principal only as SHA-256
hash; steps carry action + HTTP status + timestamp). Read-back
disagreement or delete failure => UNVERIFIED (fail-closed). Unit-tested
with a stateful mock incl. receipt tamper (150/150). Receipt write
failure is reported in the UI, never hidden and never upgrades a verdict.

### Tenant receipt — record verbatim after the UI click (do not pre-fill)
```
Clicked at (WIB/UTC):
Site / app surface: Jira global page "LastDayProof" (production v4.10.0,
  or v4.11.0 if deployed first)
Test group: lastdayproof-test-<stamp>  groupId:
before=  after=
verdict: VERIFIED-REVOKED (groups surface, test group only) | UNVERIFIED
steps (timestamp, action, HTTP status/detail, verbatim from UI):
  ...
reads (v4.11.0 UI): userGroupsBefore= groupMembersBefore=
  userGroupsAfter= groupMembersAfter= afterDelete= deleted=
receipt chain: EXIT-TEST-GROUP-PROOF   (v4.11.0 UI only)
receipt hash:                          (v4.11.0 UI only)
receipt prev hash:                     (v4.11.0 UI only)
screenshot file:
```
On production v4.10.0 the UI shows group name, before/after, verdict and
timestamped steps but no receipt hash (receipt chain is v4.11.0); record
the steps verbatim and do not invent a hash. After deploying v4.11.0,
re-click and record the receipt hash + prev hash, then verifyChain on
EXIT-TEST-GROUP-PROOF.

### Click runbook (signed-in browser, site admin account)
1. Open the Jira site where LastDayProof is installed, Apps menu ->
   LastDayProof (global page, not the issue panel: the proof section is
   global-page only).
2. Scroll to "Live revoked-access proof (real tenant, not demo)".
3. Click "Run live test-group revocation proof" once. It creates a
   throwaway lastdayproof-test-* group, adds only the signed-in account,
   reads back, removes it, deletes the group. No other account is
   touched; no account is deleted.
4. Screenshot the full result block and copy its text verbatim into the
   receipt template above. Expected: before=open (member),
   after=verified (membership revoked), verdict VERIFIED-REVOKED.
   A 403 means the signed-in account lacks site administration — record
   it as UNVERIFIED, do not retry with another person's account.
5. Optional cleanup check: Jira settings -> User management -> Groups:
   no lastdayproof-test-* group remains.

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
