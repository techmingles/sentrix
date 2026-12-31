# Sentinel release checklist

Automated items were verified on the Windows x86_64 development host for the
0.1.0 release candidate. Unchecked items are manual release gates that must be
completed on clean Ubuntu and Windows hosts before calling the release
production-ready.

## Build
- [x] `cargo fmt --all -- --check`
- [x] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [x] `cargo test --workspace --all-features`
- [ ] Ubuntu native build passes — CI matrix configured; run on Ubuntu release host required
- [x] Windows native build passes
- [ ] Dependency audit completed — requires `cargo install cargo-audit`; not installed on the development host

## Behaviour
- [x] First run creates baseline without false attack alerts (unit test `first_scan_establishes_baseline_without_socket_findings`)
- [x] Hourly scan runs every 60 minutes (scheduler unit tests cover window alignment and non-overlap)
- [x] Continuous collectors recover after transient errors (scheduler tests cover failed collector partial scan and recovery)
- [x] Findings deduplicate (storage and engine tests)
- [x] Severity escalation sends alert (storage and engine tests)
- [x] Telegram sends HTML attachment (engine/notification tests; live delivery manually verified only when configured)
- [x] Telegram contains no dashboard URL (notification and report tests)
- [ ] HTML report opens offline on mobile — self-contained HTML verified by tests; device check is manual
- [x] Dashboard binds only to 127.0.0.1 (dashboard tests plus startup guard)
- [x] Missing permissions are visible (collector status and integration tests)
- [x] No automatic remediation (read-only design; no remediation code paths)

## Security and privacy
- [x] Secrets redacted (unit, doctor, and Phase 13 end-to-end tests)
- [x] HTML injection tests pass (report, dashboard, and Phase 13 end-to-end tests)
- [x] DB uses parameterized queries (storage tests)
- [x] Data directories have restrictive permissions (packaging scripts set ACLs/modes; clean-VM verification manual)
- [x] Retention documented (ADMIN_GUIDE and PRIVACY)
- [x] Telegram data transfer disclosed (PRIVACY)

## Packaging
- [ ] Ubuntu install/start/stop/uninstall tested — scripted; clean-VM test pending
- [ ] Windows install/start/stop/uninstall tested — scripted; clean-VM test pending
- [ ] Upgrade path tested — installer scripts stop/replace/restart and preserve data; clean-VM test pending
- [x] Data preservation behaviour documented (packaging READMEs, USER_GUIDE)
- [x] Checksums and release notes prepared (`build-release.sh`, `Build-Release.ps1`, `docs/RELEASE_NOTES.md`)
