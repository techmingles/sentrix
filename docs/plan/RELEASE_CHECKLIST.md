# Sentinel release checklist

## Build
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] `cargo test --workspace --all-features`
- [ ] Ubuntu native build passes
- [ ] Windows native build passes
- [ ] Dependency audit completed

## Behaviour
- [ ] First run creates baseline without false attack alerts
- [ ] Hourly scan runs every 60 minutes
- [ ] Continuous collectors recover after transient errors
- [ ] Findings deduplicate
- [ ] Severity escalation sends alert
- [ ] Telegram sends HTML attachment
- [ ] Telegram contains no dashboard URL
- [ ] HTML report opens offline on mobile
- [ ] Dashboard binds only to 127.0.0.1
- [ ] Missing permissions are visible
- [ ] No automatic remediation

## Security and privacy
- [ ] Secrets redacted
- [ ] HTML injection tests pass
- [ ] DB uses parameterized queries
- [ ] Data directories have restrictive permissions
- [ ] Retention documented
- [ ] Telegram data transfer disclosed

## Packaging
- [ ] Ubuntu install/start/stop/uninstall tested
- [ ] Windows install/start/stop/uninstall tested
- [ ] Upgrade path tested
- [ ] Data preservation behaviour documented
- [ ] Checksums and release notes prepared
