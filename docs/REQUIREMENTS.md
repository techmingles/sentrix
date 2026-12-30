# Sentinel requirements

## Functional requirements

| ID | Requirement | Acceptance criterion |
|---|---|---|
| FR-001 | Support Ubuntu and Windows | Native CI build and tests on both |
| FR-002 | Run locally as background agent | Service installation is explicit and documented |
| FR-003 | Continuous monitoring | Configured collectors run at their documented cadence |
| FR-004 | Hourly full scan | Default interval is 60 minutes; no overlap |
| FR-005 | Detect listening-port changes | New/changed sockets create evidence-backed findings |
| FR-006 | Inventory installed software | Package source and version are recorded |
| FR-007 | Match known vulnerabilities | Ecosystem-aware affected-range matching |
| FR-008 | Monitor selected auth/firewall events | OS-specific collectors and coverage statuses |
| FR-009 | Persist scan and finding history | SQLite migrations and lifecycle events |
| FR-010 | Deduplicate alerts | Unchanged finding does not alert every scan |
| FR-011 | Telegram alerts for Medium+ | Only configured severity threshold (Medium/High/Critical) and above sent |
| FR-012 | Attach standalone HTML report | Report opens offline on mobile |
| FR-013 | Hourly consolidated report | Sent only when meaningful findings exist by default |
| FR-014 | Local dashboard | Read-only dashboard on `127.0.0.1:8787` |
| FR-015 | No dashboard URL in Telegram | Automated test checks outgoing payload |
| FR-016 | No remote dashboard | No LAN/public bind or tunnel support |
| FR-017 | No automatic remediation | Agent only observes and reports in MVP |
| FR-018 | Show scan coverage | Missing permissions and collector errors are visible |
| FR-019 | Protect secrets | Tokens absent from logs, DB, reports, and source |
| FR-020 | Graceful degradation | One failed collector does not stop others |

## Non-functional requirements

| ID | Requirement | Acceptance criterion |
|---|---|---|
| NFR-001 | Typed, validated configuration | Unknown keys and out-of-range values rejected with actionable errors |
| NFR-002 | Typed domain model | Severity, platform, collector status, finding status, and scan status use enums |
| NFR-003 | Safe storage | Parameterized SQL, foreign keys enabled, busy timeout, atomic lifecycle/outbox writes |
| NFR-004 | Untrusted input handling | All collected strings and feed data escaped in HTML/Telegram output |
| NFR-005 | Bounded resources | Timeouts, pagination limits, response-size limits, bounded collection and reports |
| NFR-006 | UTC storage | Storage uses UTC timestamps; local time rendered only in UI/reports with timezone stated |
| NFR-007 | Deterministic tests | Tests use fixtures and mocks; no live Telegram or feed calls in ordinary tests |
| NFR-008 | Secret-safe diagnostics | Secret values redacted in Debug, Display, logs, errors, doctor output, and panics |
| NFR-009 | Least privilege | Unprivileged operation for supported baseline monitoring; elevation optional per collector |
| NFR-010 | Cross-platform CI | Format, clippy (`-D warnings`), and tests run on Ubuntu and Windows runners |

## Supported OS matrix

| Platform | Supported versions | Architecture | Status |
|---|---|---|---|
| Ubuntu | 22.04 LTS, 24.04 LTS | x86_64 | Target; CI + native validation in later phases |
| Windows | 10 (21H2+), 11 | x86_64 | Target; CI + native validation in later phases |
| Other Linux/Windows architectures | — | — | Not supported in MVP (ARM64 only after dedicated testing) |

Cross-compilation alone does not prove platform behaviour; each platform-specific feature needs native tests or a documented limitation.

## MVP boundary

In scope:
- read-only host, network, software, auth/firewall, and service telemetry from local OS sources
- baseline comparison, deterministic findings, SQLite persistence, hourly and continuous scans
- standalone offline HTML reports
- outbound Telegram text + HTML document delivery with retries
- loopback-only read-only dashboard at `127.0.0.1:8787`
- install/upgrade/uninstall packaging and service operation

Explicitly deferred / out of scope:
- remote dashboard access, tunnels, reverse proxies, LAN/public listeners, cloud backend
- automatic remediation (killing processes, blocking IPs, modifying firewall rules, upgrading packages)
- exploit execution, credential collection, stealth, lateral movement, offensive scanning
- kernel drivers/EDR agents, machine-learning risk scoring, silent self-elevation
- guaranteed detection or proof of compromise

## Alert and retention policy

- Telegram alerts only for Medium, High, Critical; default threshold is Medium.
- Hourly consolidated report only when meaningful findings exist by default.
- Default retention: 90 days for observations and old generated reports. Unresolved findings and their lifecycle events are preserved unless explicitly deleted by the user.
- No telemetry is uploaded anywhere except the user-enabled Telegram delivery.
