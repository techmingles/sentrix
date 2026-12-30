# Phase 00 - Requirements and threat model

Status: Complete

## Goal
Turn the product decisions into testable requirements before implementation.

## Tasks
1. Create product requirements and supported OS matrix.
2. Define the MVP boundary and explicitly defer advanced EDR capabilities.
3. Create threat model and trust boundaries.
4. Define privacy and privilege policy.
5. Define severity and alert policy.
6. Define data retention defaults.
7. Define acceptance criteria for every later phase.

## Deliverables
- `docs/REQUIREMENTS.md`
- `docs/THREAT_MODEL.md`
- `docs/DETECTION_RULES.md`
- `docs/PRIVACY.md`
- Updated root README.

## Acceptance criteria
- Every requirement has an ID and testable acceptance criterion.
- Unsupported or permission-dependent telemetry is documented.
- No remote dashboard access is included.
- Telegram report attachment is the only remote report interface.
- No automatic remediation is in MVP.

## Agent prompt
Read `AGENTS.md`, `README.md`, and this phase file. Create the documents listed above, reconcile any ambiguity with the locked decisions, and do not write implementation code yet. Summarize the requirements and stop.

## Completion notes
- Deliverables are under `docs/`: `REQUIREMENTS.md` (FR-001..FR-020, NFR-001..NFR-010, supported OS matrix, MVP boundary, alert/retention policy), `THREAT_MODEL.md`, `DETECTION_RULES.md`, `PRIVACY.md`.
- Root `README.md` documents locked product decisions, current phase status, and build/test commands.
- Locked decisions reconciled: dashboard bind address and port are fixed at `127.0.0.1:8787` with no configuration option; Telegram secrets come only from environment variables; HTML attachments are always sent; dashboard URL options are removed from the config schema.
- Acceptance criteria met: every requirement has an ID and testable criterion; unsupported/permission-dependent telemetry is documented as explicit statuses; no remote dashboard access; Telegram HTML attachment is the only remote report interface; no automatic remediation.
