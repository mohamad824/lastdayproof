# Bruno collection — LastDayProof evidence checks

Read-only API checks over a **local** evidence server computed by the
real core engine/detectors over labelled demo-scenario records. No
Atlassian tenant, Forge KVS, Auth0 tenant, secret, or token is
contacted or required. This is judge reproduction, **not live proof**
(live proof: `docs/EVIDENCE.md`).

## Run with Bruno CLI

```bash
npm run bruno:serve          # terminal 1: http://127.0.0.1:8791
bru run bruno --env local    # terminal 2, Bruno CLI installed
```

Or open this `bruno/` folder as a collection in the Bruno app and run
it with the `local` environment.

## Run without Bruno CLI

```bash
npm run test:bruno
```

The Node runner (`connector/run-bruno-checks.mjs`) starts the same
server on an ephemeral port, executes every request in this
collection, asserts the same verdicts, and validates that the `.bru`
files contain no secret-like values. It is the CI path; Bruno CLI
itself is optional.

## Requests

| File | Endpoint | Asserts |
|---|---|---|
| `01-health.bru` | `GET /health` | local labelled service up |
| `02-evidence-chain.bru` | `GET /evidence/chain` | OPEN→SEALED chain verifies; tamper + empty chain rejected |
| `03-evidence-surfaces.bru` | `GET /evidence/surfaces` | SEALED 21/21; apiTokens/sessionsDevices/delegatedAccess/groups/shadowIdentities/credentialExposure/automation each verified; alternate path OPEN |
| `04-evidence-shadow.bru` | `GET /evidence/shadow` | app account excluded+listed; human namesake and shadow duplicate block |
| `05-evidence-resurrection.bru` | `GET /evidence/resurrection` | access back after SEALED → RESURRECTED; control STILL_SEALED |
| `06-evidence-incomplete.bru` | `GET /evidence/incomplete` | missing sessions / expired proof → UNVERIFIED, never SEALED |
