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
- [ ] Listening TCP sockets Ubuntu
- [ ] Listening TCP sockets Windows
- [ ] UDP endpoint inventory where supported
- [ ] Process/socket association
- [ ] Baseline and new-port detection
- [ ] Exposure classification

## Persistence and scheduler
- [ ] SQLite migrations
- [ ] Finding lifecycle
- [ ] Stable fingerprints
- [ ] Notification outbox
- [ ] Continuous polling
- [ ] Hourly full scan
- [ ] Retention policy

## Reporting and Telegram
- [ ] Standalone HTML template
- [ ] HTML escaping tests
- [ ] Incident report
- [ ] Hourly summary
- [ ] Telegram sendMessage
- [ ] Telegram sendDocument
- [ ] Retry and rate-limit handling
- [ ] Verify no URL in Telegram payload

## Dashboard
- [ ] Loopback-only server
- [ ] Overview
- [ ] Findings list/detail
- [ ] Network inventory
- [ ] Scan history
- [ ] Notification status

## Security telemetry
- [ ] OSV/NVD integration
- [ ] Ubuntu auth events
- [ ] Windows auth events
- [ ] Ubuntu firewall read-only collector
- [ ] Windows firewall read-only collector
- [ ] Service status

## Release
- [ ] Ubuntu systemd package
- [ ] Windows service installer
- [ ] Install/upgrade/uninstall tests
- [ ] Privacy and security documentation
- [ ] Release checklist
