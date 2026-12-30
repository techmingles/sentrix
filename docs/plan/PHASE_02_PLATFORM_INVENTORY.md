# Phase 02 — Platform abstraction and inventory

**Status:** Complete (2026-12-30)

## Goal
Collect safe, read-only host inventory through platform-specific adapters.

## Inventory
- OS name/version/build and architecture.
- Hostname/device label.
- Network interfaces and addresses.
- Running process metadata (PID, executable/name where permitted).
- Installed software inventory using native package sources.

## Ubuntu approach
- Read `/etc/os-release`.
- Use `/proc` and `/sys` where appropriate, with robust parsing.
- Use `ip`/`ss` only as optional command adapters with timeouts, or native netlink where justified.
- Package inventory from dpkg/APT metadata.
- Never shell-concatenate user-provided input.

## Windows approach
- Use supported Windows APIs/WMI/registry sources for OS, interfaces, processes, and installed software.
- Avoid brittle localized command-output parsing where native APIs exist.
- Document access and architecture constraints.

## Tasks
1. Define cross-platform trait interfaces.
2. Implement OS detection and host inventory.
3. Implement process inventory with bounded fields.
4. Implement software inventory adapters.
5. Add fixtures for parsers.
6. Report per-collector status and permission limitations.

## Acceptance criteria
- Both OS builds compile.
- Inventory tests use fixtures and do not depend on a specific developer laptop.
- Unsupported sources are explicit.
- No command line arguments or sensitive process data are collected by default.

## Implementation checklist
- [x] Cross-platform traits (`src/collectors/mod.rs`): `OsInfoCollector`, `NetworkInterfaceCollector`, `ProcessCollector`, `SoftwareCollector`, composed by `HostInventoryProvider`.
- [x] Serializable inventory models and `CollectorOutput<T>` (`src/model/inventory.rs`).
- [x] Ubuntu/Linux adapters (`src/platform/linux/`).
- [x] Windows adapters (`src/platform/windows/`).
- [x] Explicit `Unsupported` provider for other targets (`src/platform/mod.rs`).
- [x] Parser fixtures under `tests/fixtures/linux/`.
- [x] `sentinel inventory [--json]` command and CLI integration tests.
- [x] README, backlog, and plan status updated.

## Interfaces and coverage reporting
Every collector returns `CollectorOutput<T> { status, data, errors }`. `status` is one of
`success`, `partial`, `permission_required`, `unsupported`, or `failed`. Any non-success status
carries at least one bounded, secret-free error entry; missing telemetry is never returned as a
successful empty result. A failure in one collector never prevents the other three from running.
Targets other than Linux and Windows use `UnsupportedInventory`, which reports `unsupported` for
every collector.

## Collectors, sources, and required privileges

All Phase 02 collectors are read-only and run as an unprivileged user on a standard Ubuntu
24.04 or Windows 10/11 host. No collector starts a subprocess or shell.

| Collector | Ubuntu/Linux source | Windows source | Required privileges |
|---|---|---|---|
| OS info | `/etc/os-release` (fallback `/usr/lib/os-release`), `/proc/sys/kernel/osrelease`, `/proc/sys/kernel/hostname` | Registry `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, `GetComputerNameExW` | None |
| Network interfaces | `getifaddrs` from libc for names/flags/addresses/netmasks; `/sys/class/net/<iface>/address` and `mtu` | `GetAdaptersAddresses` (anycast/multicast/DNS skipped), physical address, MTU, operational status, on-link prefix lengths | None |
| Processes | Numeric `/proc/<pid>/stat` entries; optional `/proc/<pid>/exe` readlink | Toolhelp32 snapshot (`Process32FirstW`/`Process32NextW`) plus `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` / `QueryFullProcessImageNameW` | None; executable paths are only present when the current user may query the process |
| Installed software | `/var/lib/dpkg/status` parsed directly; only `Status: install ok installed` | Uninstall registry keys in HKLM 64-bit, HKLM 32-bit, and HKCU views; entries without `DisplayName` or with `SystemComponent = 1` are skipped | None |

Design notes:
- `getifaddrs` was chosen over shelling out to `ip`/`ss`: it is a native libc API, needs no timeout or
  subprocess handling, and avoids localized text parsing. `/sys` supplies MAC/MTU; if sysfs cannot be
  read, interfaces are still reported with status `partial` and error `sysfs_unavailable`.
- `/proc/<pid>/cmdline` and `/proc/<pid>/environ` are never read on Linux, and Windows never reads
  PEB command-line data. Only PID, parent PID, name, optional executable path, and thread count are stored.
- Process names are extracted between the first `(` and last `)` of `/proc/<pid>/stat` so names with
  spaces or parentheses remain intact. Processes that exit mid-scan are skipped (`NotFound`).
- Linux processes: malformed stat entries, unreadable entries, and `/proc` permission limits are
  reported as `partial` errors; an unreadable `/proc` root is `failed` (`proc_unavailable`) or
  `permission_required`.
- Linux software: a missing dpkg status database is explicitly `unsupported`; an empty file is
  `failed` (`dpkg_status_empty`); malformed records and truncation are reported as `partial`.
- Windows OS name is the raw registry `ProductName` plus `DisplayVersion`/`ReleaseId` and
  `CurrentBuildNumber.UBR`; Windows 11 can still report a `Windows 10` product name there, so it is
  reported as stored rather than guessed.

## Bounds and sanitization
- Text fields have control characters replaced with spaces, are trimmed, and are truncated
  (256 chars for general metadata, 1024 for paths, 128–256 for version/build strings).
- Bounds: 256 interfaces, 64 addresses per interface, 256 adapters on Windows, 4096 processes,
  5000 software entries, 64 MiB maximum dpkg status file read, and 4 retries for the
  `GetAdaptersAddresses` buffer query.
- Truncation is never silent: it produces `partial` status with a `*_truncated` error entry.

## Validation
- `cargo fmt --all -- --check` — pass
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` — pass (Windows host)
- `cargo test --workspace --all-features` — pass on Windows: 58 unit tests, 14 integration tests,
  0 doc-tests
- `cargo check --workspace --all-targets --all-features --target x86_64-unknown-linux-gnu` — pass
- `cargo clippy --workspace --all-targets --all-features --target x86_64-unknown-linux-gnu -- -D warnings` — pass
- Manual smoke on Windows: `sentinel inventory` and `sentinel inventory --json` produced valid
  structured output with all four collectors `success` (OS: Windows 10 IoT Enterprise LTSC 2024,
  24H2, build 26100.10251; 5 interfaces; 194–195 processes; 26 software entries).

## Known limitations
- Ubuntu/Linux collectors are cross-compiled and linted for `x86_64-unknown-linux-gnu`, and their
  parsers are covered by fixture unit tests, but those tests have not been executed natively on an
  Ubuntu host in this local environment (no WSL/Ubuntu host). The `ubuntu-latest` CI job will run
  them once the repository is pushed.
- The Linux network degradation test calls the real `getifaddrs` and therefore expects the standard
  loopback interface to exist; all parsing logic is fixture-driven.
- Linux software inventory covers dpkg packages only (no snap, flatpak, or pip); Windows software
  inventory reads uninstall registry keys only (no MSIX/Store packages or WMI-only installers).
- `sentinel inventory` exits 0 once the snapshot is produced even if collectors report `partial`,
  `permission_required`, `unsupported`, or `failed`; coverage and errors are always printed and
  included in JSON.
- `run` does not yet execute collectors on a schedule; storage, `scan`, `report`, dashboard, and
  Telegram remain unimplemented and out of scope for Phase 02.

## Next phase
Phase 03 — network and listening-port monitoring. Stop at this phase boundary until instructed.
