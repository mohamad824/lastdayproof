# LastDayProof — Prove every access died on the last day

Codegeist 2026, Apps for Business Teams. Bonus: Rovo, Atlassian MCP, Teamwork Graph.

HR offboarding checklists say "done". LastDayProof proves it: a deterministic
20-rule check that a departed employee's access is revoked across Jira,
Confluence, groups, API tokens, assigned issues, watchers, shared pages,
Teamwork Graph teams, goal ownership, automation rules, shadow identities,
sessions/devices, credential exposure, and delegated access — plus identity
binding, manager attestation, evidence freshness, and supplied check time.

Verdicts: **SEALED** (every surface revoked), **OPEN** (access still alive,
exact surfaces named), **UNVERIFIED** (fail-closed: an unreadable source can
never justify SEALED). Every check issues a hash-chained receipt with a
replay bundle anyone can re-verify. Judge Demo Mode scenarios are labelled
demo-scenario in UI and receipt. Rovo agent + skill + MCP expose
check_last_day_proof, explain_open_access, get_exit_lineage, request_revocation.
Teamwork Graph returns remaining team/goal context as supporting evidence.

Status: development and production v4.4.0 deployed, installed in Jira+Confluence on both sites (installations up-to-date v4, verified via forge install list); 67/67 tests passing; forge lint clean.

Honest limits: external MCP tools/list not yet proven (registered + enabled);
no regulatory compliance claim; demo data is seeded.

Differentiation: the Marketplace is crowded with offboarding/IGA
provisioning automation. LastDayProof does not provision — it proves:
SEALED/OPEN/UNVERIFIED fail-closed verdicts, hash-chained receipts with
replay, and Rovo/MCP tools that answer "is this exit actually sealed?"

## Official specification (Zul, 18 Dec 2026)
LastDayProof is **Verifiable Offboarding Infrastructure**. Verdicts:
SEALED / OPEN / UNVERIFIED / RESURRECTED. Eleven features: access inventory,
revocation REQUESTS via Jira comment (see below), independent verification, receipt
hash-chain, Access Resurrection Watch, proof expiry (7 days, re-proof
required), orphan automation transfer/revocation, attestation vs evidence
(manager signature alone never seals; verdict only from system evidence),
risk-weighted open access, separation of duties (revoker ≠ attester ≠ leaver),
continuous revalidation. Rovo/MCP call the same core engine and never issue
their own verdict. Evidence model: evidence digest, evidence freshness,
previous-hash chain — the chain proves integrity, not source truth. SEALED
covers only the verified inventory scope named in the receipt. Judge Demo
Mode: six labelled DEMO-SCENARIO conditions (token open, all revoked,
team member, unreadable source, resurrected, proof expired) plus orphan
automation. No publish/submit before Zul approves.

## Real access connector (v3.3.0)

Live checks inspect the exit record named by `exitId` (or the EXIT- id carried
by `issueKey`) against official Atlassian APIs: Jira user active state and
application roles, group memberships, assigned/watcher issue search with
pagination, Confluence user and created pages, and Teamwork Graph team/goal
linkage as a decision source (readable-empty is verified; missing fields are
unavailable, distinguished). Every source reports verified/open/unavailable
with evidence and checkedAt in the receipt and UI. API tokens and automation
ownership have no official Forge API for another user, so they report
unavailable and fail closed rather than claiming revoked. Hash chain proves
integrity, not source truth; the connector is the independent verification.
Revocation requests confirm success or explicit failure of POSTING per
surface. **request_revocation only posts a Jira comment requesting
revocation (status: requested). It does NOT revoke any access
automatically and is NOT proof access was revoked.** IT/HR perform the
actual revocation; only a later LastDayProof re-check returning SEALED
proves revocation.

## Scoped SEALED (v3.3.0)
SEALED covers ONLY surfaces explicitly in the exit record's `scope.included`,
verified in the receipt. Surfaces outside scope (for example apiTokens and
automation, which have no official Forge API for another user) are listed in
the receipt and UI as **excluded with reason, not checked, no claim made**.
If the record scope includes apiTokens/automation, their unavailable status
forces **UNVERIFIED** — never SEALED. A record with no scope defaults to all
surfaces in scope (fail-closed). Pagination that hits the 20-page cap with
data remaining reports the source **unavailable (incomplete)**, never verified.
An unregistered exit record yields UNVERIFIED identically in response,
receipt, and hash. The global page's "Live connector check" registers
EXIT-LIVE-CHECK for the real site account with the scoped definition above and
inspects it through official Atlassian APIs, reporting per-source status.
## Live tenant proof (18 Dec 2026)

Run live connector check on a real Atlassian tenant returned **OPEN 6/14** for a still-active account: all eight in-scope surfaces read from official APIs (Jira active, Confluence resolvable, 9 groups, 3 assigned issues KAN-3/KAN-2/KAN-1, 14 watchers, 11 pages, team Finance Operations, goal Safe autonomous payments Q1). apiTokens and automation excluded with explicit reason. OPEN is correct here: access is still alive, so LastDayProof never claims SEALED. Receipt b0eb2091f6af4755b229e29706484f095b22761f0304ace216f46546160ad0ef.

## Hardening (19 Dec 2026)
- **Revocation honesty:** request_revocation only posts a Jira comment
  requesting revocation (status requested); it never revokes automatically
  and is not proof of revocation. Only a re-check SEALED verdict proves it.
  Stated in UI, manifest, skill, and every action response.
- **Hash-chain concurrency:** receipt appends serialize per exit record
  (promise queue + cross-instance KVS lock + head re-read/verify/rebuild),
  so concurrent checks cannot fork the chain. Tested with 12 concurrent
  appends. Honest limit: KVS has no compare-and-set, so the lock narrows
  the race window; head-verify/rebuild is the last defence.
- **Live Resurrection Watch:** monitors every registered real exit record
  the caller owns, rechecking through official APIs; access alive again
  after SEALED alarms RESURRECTED with a fresh receipt. Demo chain remains
  labelled demo only.
- **Identity authorization:** acting principal is the trusted Forge
  context.accountId, never payload. Only a record's owner or authorized
  accountIds may register-overwrite, inspect, monitor, or verify it;
  strangers and anonymous callers are forbidden. Demo records have no owner.

## Four high-differentiation detectors (19 Dec 2026)
- **Shadow Identity Detector — REAL via official API:** Jira user search by
  email, name, and username variants; active duplicate/alias accounts (same
  name/email or name-token email) report OPEN with exact identities.
- **Session & Device Revocation Proof — API limit:** no official Forge API
  proves another user's sessions/refresh tokens/trusted devices revoked.
  Unavailable/excluded honestly; authorized IdP evidence accepted digest-only
  (sha256 + named source + fresh timestamp), forged/stale rejected.
- **Credential Exposure Detector — authorized connector only:** no secret
  values ever stored or inspected; without an authorized secret-manager/IdP
  connector it is unavailable/excluded. Digest-only evidence intake as above.
- **Delegated Access Detector — API limit:** no official Forge API lists
  delegation/impersonation/shared-mailbox/proxy access for another user;
  unavailable/excluded honestly, digest-only admin evidence accepted.
Judge Demo Mode scenarios for all four are labelled demo-scenario.

## Detector strengthening (19 Dec 2026)
- **Identity Correlation Engine:** shadow candidates carry identity,
  relationship evidence, high/medium/low confidence, source, and
  verification status. Similarity alone never concludes two accounts are the
  same person: high/medium active candidates are OPEN pending human identity
  review, low-confidence similarity is UNVERIFIED (needs review).
- **Session & Device Proof:** per-item REVOKED / ACTIVE / UNVERIFIED for
  active sessions, refresh tokens, trusted devices, persistent logins, and
  personal access tokens, from authoritative IdP evidence only. A disabled
  account alone never proves sessions revoked; uninventoried types are
  UNVERIFIED.
- **Credential Exposure:** metadata only — owner, status, permission,
  storage location, rotation/revocation proof. Secret values are stripped
  recursively and never stored. Authorized connectors only; uncertain
  attribution is UNVERIFIED, only reliably attributed credentials decide.
- **Delegated Access:** grantor, grantee, asset, permission, expiry, and
  revocation proof per grant, with direct vs indirect access paths counted
  and listed separately.
