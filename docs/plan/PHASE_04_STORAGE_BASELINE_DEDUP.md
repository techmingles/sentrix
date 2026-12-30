# Phase 04 — SQLite, baselines, finding lifecycle, deduplication

## Goal
Persist scan history and findings reliably, and avoid repeated alerts for unchanged events.

## Tasks
1. Add schema migrations and SQLite initialization.
2. Enable foreign keys, busy timeout, transactions, and appropriate journal mode.
3. Implement scan_runs, collector_runs, findings, finding_events, observations, baselines, notification_outbox.
4. Implement deterministic finding fingerprints.
5. Implement lifecycle transitions: new, open, changed, resolved, reopened, suppressed.
6. Implement baseline create/approve/suppress CLI commands.
7. Add retention cleanup with dry-run mode.

## Important rules
- A failed collector must not resolve findings.
- A finding resolves only after a successful relevant observation proves the condition is gone, or after explicit user action.
- First-run inventory is baseline, not automatically an attack.
- Insert finding event and outbox item atomically.
- Suppression requires reason and optional expiry.

## Acceptance criteria
- Migration tests from empty and previous schema.
- Concurrent writes do not corrupt state.
- Re-running the same observation does not create duplicate findings.
- Severity increase creates one new lifecycle event.
- Collector failure preserves prior finding state.
