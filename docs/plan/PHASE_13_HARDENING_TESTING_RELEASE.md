# Phase 13 — Hardening, QA, documentation, and release

## Goal
Prepare a trustworthy first release with reproducible tests and clear limitations.

## Test matrix
- Ubuntu supported LTS version(s).
- Windows 10/11 supported versions.
- x86_64 initially; add ARM64 only after testing.
- Normal user and elevated/administrator scenarios.
- Online/offline, Telegram configured/unconfigured, partial permissions.
- Empty DB, migrated DB, large DB, interrupted scan, interrupted report, Telegram outage.

## Security tests
- Dashboard cannot bind to non-loopback.
- HTML escaping tests for hostile strings.
- Secret redaction tests.
- SQL injection-resistant parameterized queries.
- HTTP timeout and payload size tests.
- No external listener opened by Sentinel.
- No report contains Telegram token/chat ID.
- No automatic remediation path in MVP.

## Reliability tests
- Hourly scheduler does not overlap.
- Failed collector yields partial scan.
- SQLite transaction recovery.
- Outbox retries and respects Telegram retry_after.
- Duplicate finding suppression.
- Graceful shutdown and restart.

## Release deliverables
- Signed/reproducible binaries where feasible.
- Ubuntu package and Windows installer.
- Checksums and release notes.
- User guide, admin/permissions guide, privacy statement, troubleshooting guide.
- Known limitations and supported telemetry matrix.
- Sample redacted HTML report.
- Upgrade and uninstall instructions.

## Release gate
Do not call Sentinel production-ready until both operating systems pass the full test matrix and the dashboard/Telegram/privacy constraints are verified.
