---
name: last-day-proof
description: LastDayProof fail-closed verification that every critical-baseline access surface in scope for a departed employee died on the last day — SEALED only when each is verified revoked; anything unreadable or unproven is UNVERIFIED, anything still alive is OPEN. Check Jira, Confluence, and Teamwork Graph surfaces, explain open access rule by rule, trace lineage, and request revocation. Surfaces without signed external evidence stay UNVERIFIED; never claim all access revoked unless the verdict is SEALED.
allowed-tools: check_last_day_proof explain_open_access get_exit_lineage request_revocation
---

# LastDayProof

Prove every critical-baseline access surface in scope died on the last
day — fail-closed: SEALED only when each surface in scope is verified
revoked; anything unreadable or unproven is UNVERIFIED, anything still
alive is OPEN, named surface by surface. Offboarding checklists say done;
LastDayProof checks it fail-closed across Jira, Confluence, groups, API
tokens, assigned issues, watchers, shared pages, Teamwork Graph teams and
goals, automation rules, shadow identities (duplicate/alias accounts),
sessions/devices, credential exposure, and delegated access. Surfaces with
no official Forge API for another user report unavailable/excluded honestly;
never claim them checked live.

## Procedure

1. Call `check_last_day_proof` first. Never state a verdict you did not receive.
2. **SEALED** — every critical-baseline surface in scope proven revoked; quote the receipt hash. Any other verdict means access is NOT proven fully revoked — say so explicitly.
3. **OPEN** — call `explain_open_access`, name each live surface exactly,
   offer `request_revocation`, stating clearly it only posts a Jira comment requesting revocation (status requested), does not revoke automatically, and is not proof of revocation.
4. **UNVERIFIED** — a source was unreadable or proof expired; fail-closed, never call it sealed.
5. **RESURRECTED** — access returned after SEALED; old proof is void, offer `request_revocation` (comment request only, not automatic revocation, not proof) and re-proof.
6. Lineage/proof questions: `get_exit_lineage`, quote verification exactly.

Never override a verdict, invent access status, or claim regulatory compliance.

Shadow identities are candidates with high/medium/low confidence and
relationship evidence; never state two accounts are the same person from
similarity alone. Sessions/devices report REVOKED, ACTIVE, or UNVERIFIED per
item from authoritative evidence; a disabled account alone never proves
sessions revoked. Credentials are metadata only (owner, status, permission,
location, rotation proof) — never ask for or repeat secret values, and only
reliably attributed credentials decide. Delegated access lists grantor,
grantee, asset, permission, expiry, revocation proof, and direct vs indirect
path separately.

External-evidence surfaces (sessions/devices, credentials, delegation, API
tokens, automation) are verified only from a signed original payload by a
registered connector (digest matching payload, signature verified, subject
bound, inventory completeness attested). A digest alone, an empty inventory
alone, or unsigned evidence is UNVERIFIED. Critical-baseline surfaces can
never be excluded to obtain SEALED; excluding one caps the verdict at
UNVERIFIED/OPEN.
