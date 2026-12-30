# Sentinel architecture

## 1. Components

```text
                 ┌──────────────────────────────────┐
                 │          Sentinel Agent          │
                 │                                  │
 OS collectors ─▶│ Collectors ─▶ Normalizers        │
                 │                  │               │
                 │                  ▼               │
                 │             Detectors            │
                 │                  │               │
                 │                  ▼               │
                 │        Findings + Correlator      │
                 │             │       │            │
                 │             ▼       ▼            │
                 │          SQLite   Report builder  │
                 │             │       │            │
                 │             ▼       ▼            │
                 │          Dashboard Telegram      │
                 └──────────────────────────────────┘
```

## 2. Suggested crate/module layout

Start as a single Cargo package with clear modules. Split into a workspace only when compilation or ownership boundaries justify it.

```text
sentinel/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── config/
│   └── config.example.toml
├── migrations/
├── assets/
│   └── report.css
├── src/
│   ├── main.rs
│   ├── lib.rs
│   ├── cli.rs
│   ├── app.rs
│   ├── error.rs
│   ├── logging.rs
│   ├── config/
│   ├── model/
│   ├── platform/
│   │   ├── mod.rs
│   │   ├── linux/
│   │   └── windows/
│   ├── collectors/
│   ├── detectors/
│   ├── baseline/
│   ├── scheduler/
│   ├── storage/
│   ├── reports/
│   ├── notifications/
│   ├── dashboard/
│   └── security/
├── tests/
│   ├── fixtures/
│   └── integration/
├── packaging/
│   ├── ubuntu/
│   └── windows/
└── docs/
    ├── REQUIREMENTS.md
    ├── THREAT_MODEL.md
    ├── DETECTION_RULES.md
    ├── PRIVACY.md
    ├── ARCHITECTURE.md
    ├── CONFIGURATION.md
    ├── DATA_MODEL_AND_STORAGE.md
    └── plan/
```

## 3. Core domain types

Define stable serializable types:
- `Severity`: `Info`, `Low`, `Medium`, `High`, `Critical`
- `FindingStatus`: `New`, `Open`, `Resolved`, `Suppressed`
- `CollectorStatus`: `Success`, `Partial`, `PermissionRequired`, `Unsupported`, `Failed`
- `Platform`: `Ubuntu`, `Windows`, `Unknown`
- `Finding`: stable rule ID, title, severity, description, evidence, first_seen, last_seen, status, fingerprint, remediation guidance, source collector.
- `ScanRun`: ID, start/end timestamps, scan kind, collector statuses, counts, errors, duration.
- `Evidence`: structured key/value data with explicit sensitivity classification.

Finding identity should be stable across scans. Use a deterministic fingerprint based on rule ID plus normalized entity identity, not the changing timestamp or display text.

## 4. Collection pipeline

1. Collect platform facts.
2. Normalize into common records.
3. Run deterministic detection rules.
4. Compare with stored baseline and previous observations.
5. Upsert findings and scan coverage.
6. Determine alert transitions.
7. Build report snapshot.
8. Deliver Telegram notification if policy permits.
9. Serve local dashboard from persisted state.

Collectors should return both data and coverage/errors. A collector failure must not silently produce an empty successful result.

Phase 02 implements the host inventory stage behind `HostInventoryProvider` (`src/collectors/mod.rs`). Each platform provider composes the OS, network-interface, process, and software traits and returns `CollectorOutput<T>` values containing `status`, `data`, and bounded `errors`.

## 5. Runtime modes

- `run`: foreground agent for development and troubleshooting.
- `scan`: one full scan, then exit.
- `report`: generate report from stored data.
- `inventory`: collect and print a read-only host inventory snapshot (`--json` for structured output).
- `doctor`: validate configuration, paths, permissions, and Telegram readiness (connectivity check once implemented) without exposing secrets.
- `version`: print version/build metadata.

Service mode should use the same application runtime and graceful shutdown.

## 6. Local dashboard

- Bind to `127.0.0.1:8787` only.
- The bind address and port are compile-time constants with no configuration setting; non-loopback addresses are rejected by a startup assertion and tests.
- No CORS wildcard.
- No remote access, reverse proxy, tunnel, or LAN listener in this product scope.
- Add a random local session/CSRF protection if state-changing actions are introduced. MVP dashboard should be read-only.
- Dashboard must not expose secrets, raw authentication logs, or unnecessary personal data.
- Use pagination and bounded query limits.

## 7. Telegram/report flow

Telegram is outbound-only:
- Bot sends text plus HTML document.
- Never include a dashboard URL.
- HTML is self-contained: inline CSS, no external JS, fonts, images, or network dependencies.
- Report must include generated time, host label, OS, scan coverage, findings, severity, evidence summary, and remediation suggestions.
- Report must clearly state incomplete collectors and permissions limitations.
- Do not include secrets, tokens, full command lines, or sensitive user data by default.
- HTML attachment must remain readable when the laptop is offline.

## 8. Trust boundaries

Treat all collected strings as untrusted: process names, service descriptions, package metadata, hostnames, usernames, log messages, and network names.
Treat Telegram API responses and vulnerability feed data as untrusted external input.
Never execute content received from feeds or logs.
