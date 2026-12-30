# Phase 05 — Continuous monitoring and hourly full scan

## Goal
Run lightweight monitoring loops and a full scan every 60 minutes.

## Runtime behaviour
- Startup: validate config, initialize DB, perform startup inventory, start local services.
- Continuous loops: network/port inventory at configured interval; other collectors at supported intervals.
- Hourly: execute full scan across enabled collectors.
- Manual: allow `sentinel scan` without starting daemon.
- Shutdown: stop tasks gracefully and finish/mark scan state.

## Tasks
1. Implement Tokio task supervisor.
2. Add per-collector timeouts and cancellation.
3. Prevent overlapping full scans.
4. Add jitter to avoid synchronized external feed checks.
5. Ensure hourly scan still runs after transient collector failures.
6. Persist every scan's status and coverage.
7. Add health/heartbeat record.

## Acceptance criteria
- Full scan interval defaults to 60 minutes.
- No overlapping hourly scans.
- A failing collector does not stop other collectors.
- Shutdown does not leave scan marked successful if incomplete.
- Scheduler tests use paused/mock time where possible.
