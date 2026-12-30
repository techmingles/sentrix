# Deployment and privileges

Sentinel runs as an unprivileged foreground process (`sentinel run`) or as the
explicit startup entry created by the packaging scripts. It never modifies
firewall, service, or policy state, and the dashboard binds only to
`127.0.0.1:8787`.

## Privileges matrix

| Telemetry | Windows | Ubuntu | Notes |
|---|---|---|---|
| OS info | standard user | standard user | registry / `/etc/os-release` |
| Network interfaces | standard user | standard user | IP Helper / `getifaddrs` |
| Processes | standard user | standard user | bounded metadata only; no command lines |
| Installed software | standard user | standard user | uninstall registry / dpkg status |
| Listening sockets | standard user | **not implemented (planned)** | IP Helper tables; Ubuntu `/proc/net` collector pending |
| Firewall profiles + rules | standard user | **not implemented (planned)** | registry profiles plus read-only `netsh` rule dump; ufw/nftables collector pending |
| Critical services | standard user | **not implemented (planned)** | SCM query; systemd-backed state pending |
| Auth events | admin or Event Log Readers | **not implemented (planned)** | Security channel events 4624/4625/4740; auth.log/journal source pending |
| Defender status | standard user | n/a (Windows-only) | policy fallback registry paths; absence reports `unsupported` |

Elevation is never required for the dashboard, scheduler, storage, reports, or
Telegram delivery. Missing privileged sources surface as `permission_required`
coverage entries rather than empty successes.

## Windows install path

See `packaging/windows/README.md`. The installer registers the visible
`SentinelMonitor` task (no hidden persistence), stores data under
`%ProgramData%\Sentinel` with restricted inheritance, and never writes Telegram
secrets to disk.

## Ubuntu install path

Not yet provided; the foreground `sentinel run` mode plus a documented systemd
unit are planned for the Ubuntu phase of Phase 12 after the Linux socket and
security collectors land.

## Operational checks

- `sentinel doctor` validates config, loopback dashboard policy, paths, and
  secret presence without printing secret values.
- Scan output prints per-collector coverage and errors; a `partial` scan is
  normal when privileged sources are unreadable.
- Reports embed coverage warnings; absence of findings is never proof of a clean
  host.
