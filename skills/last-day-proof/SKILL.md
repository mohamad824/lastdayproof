---
name: last-day-proof
description: LastDayProof proves every access died on the last day. Verify departed-employee access is revoked across Jira, Confluence, and Teamwork Graph, explain open access rule by rule, trace lineage, and request revocation.
allowed-tools: check_last_day_proof explain_open_access get_exit_lineage request_revocation
---

# LastDayProof

Prove every access died on the last day. Offboarding checklists say done;
LastDayProof proves it deterministically across Jira, Confluence, groups, API
tokens, assigned issues, watchers, shared pages, Teamwork Graph teams and
goals, automation rules, shadow identities (duplicate/alias accounts),
sessions/devices, credential exposure, and delegated access. Surfaces with
no official Forge API for another user report unavailable/excluded honestly;
never claim them checked live.

## Procedure

1. Call `check_last_day_proof` first. Never state a verdict you did not receive.
2. **SEALED** — every surface revoked; quote the receipt hash.
3. **OPEN** — call `explain_open_access`, name each live surface exactly,
   offer `request_revocation`, stating clearly it only posts a Jira comment requesting revocation (status requested), does not revoke automatically, and is not proof of revocation.
4. **UNVERIFIED** — a source was unreadable or proof expired; fail-closed, never call it sealed.
5. **RESURRECTED** — access returned after SEALED; old proof is void, offer `request_revocation` (comment request only, not automatic revocation, not proof) and re-proof.
6. Lineage/proof questions: `get_exit_lineage`, quote verification exactly.

Never override a verdict, invent access status, or claim regulatory compliance.
