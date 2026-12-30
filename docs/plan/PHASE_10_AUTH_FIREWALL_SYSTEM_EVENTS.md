# Phase 10 — Authentication, firewall, and system event monitoring

## Goal
Add platform-specific security telemetry with explicit permission and coverage reporting.

## Ubuntu sources
- systemd journal/authentication logs where present and readable.
- SSH authentication failures when OpenSSH logs are available.
- UFW/nftables/iptables status and rules, without changing them.
- Relevant service state from systemd where supported.

## Windows sources
- Windows Security Event Log using supported APIs and appropriate audit policy.
- Windows Defender status where accessible.
- Windows Defender Firewall profile/rule metadata using supported APIs.
- Relevant service state.

## Tasks
1. Define normalized auth event model.
2. Implement Ubuntu journal/log collector.
3. Implement Windows Event Log collector.
4. Implement read-only firewall collectors.
5. Implement service-state collector.
6. Add AUTH-001, AUTH-002, FW-001, FW-002, SYS-001 rules.
7. Add fixtures and permission tests.
8. Document audit-policy dependencies and event IDs used.

## Acceptance criteria
- No attempt to enable audit policies or modify firewall configuration.
- Missing logs/permissions show partial coverage.
- Repeated failures are aggregated by source/time window.
- Sensitive usernames/IPs are minimized in reports.
- False positives can be tuned through thresholds and allowlists.
