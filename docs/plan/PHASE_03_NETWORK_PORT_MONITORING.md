# Phase 03 — Network and listening-port monitoring

## Goal
Observe the local machine's listening sockets and connection metadata, then detect changes and unusual exposure.

## Scope
- Listening TCP/UDP sockets.
- Local bind address and port.
- Process association when OS provides it.
- Connection state and remote endpoint metadata where permitted.
- Baseline comparison and change detection.

## Design requirements
- Prefer native OS APIs or well-tested parsers.
- Do not run broad network scans against external hosts.
- Do not infer that an open port is exploitable or malicious.
- Distinguish loopback, private, link-local, and public bind addresses.
- Include firewall context where available before assigning severity.
- Poll at a configurable interval; use event-driven telemetry only when stable and supported.

## Tasks
1. Define normalized socket model.
2. Implement Ubuntu collector.
3. Implement Windows collector.
4. Add baseline comparison.
5. Add rules NET-001, NET-002, PROC-001.
6. Add synthetic fixtures for common socket states.
7. Record collector coverage and errors.

## Acceptance criteria
- Correctly parses IPv4/IPv6 and TCP/UDP.
- Handles missing process ownership gracefully.
- New listening port creates a finding only after baseline exists.
- A loopback-only development server is not treated as externally exposed.
- No external host scanning is performed.
