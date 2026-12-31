# Implementation backlog

Use this as the coding agent's task tracker. Mark an item complete only after code, tests, and documentation are present.

## Foundation
- [x] Cargo project and CI
- [x] CLI commands
- [x] Typed config and validation
- [x] Secret-safe logging
- [x] Graceful shutdown

## Platform inventory
- [x] OS/device information
- [x] Network interfaces
- [x] Process inventory
- [x] Installed software inventory
- [x] Collector coverage reporting

## Network
- [x] Listening TCP sockets Ubuntu
- [x] Listening TCP sockets Windows
- [x] UDP endpoint inventory where supported
- [x] Process/socket association
- [x] Baseline and new-port detection
- [x] Exposure classification

## Persistence and scheduler
- [x] SQLite migrations
- [x] Finding lifecycle
- [x] Stable fingerprints
- [x] Notification outbox
- [x] Continuous polling
- [x] Hourly full scan
- [x] Retention policy

## Reporting and Telegram
- [x] Standalone HTML template
- [x] HTML escaping tests
- [x] Incident report
- [x] Hourly summary
- [x] Telegram sendMessage
- [x] Telegram sendDocument
- [x] Retry and rate-limit handling
- [x] Verify no URL in Telegram payload

## Dashboard
- [x] Loopback-only server
- [x] Overview
- [x] Findings list/detail
- [x] Network inventory
- [x] Scan history
- [x] Notification status

## Security telemetry
- [ ] OSV/NVD integration — deferred; operator-provided local JSON or HTTPS advisory feeds are supported instead
- [x] Ubuntu auth events
- [x] Windows auth events
- [x] Ubuntu firewall read-only collector
- [x] Windows firewall read-only collector
- [x] Service status

## Release
- [x] Ubuntu systemd package (installer script, hardened unit, release archive with checksums)
- [x] Windows service installer — implemented as a visible per-user Task Scheduler entry because no SCM service entry point exists in this release
- [ ] Install/upgrade/uninstall tests — packaging scripts exist and upgrade/uninstall paths are documented; clean-VM runs remain a manual release gate
- [x] Privacy and security documentation
- [x] Release checklist
