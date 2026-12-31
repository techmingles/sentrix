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
| Listening sockets | standard user | standard user | IP Helper tables / `/proc/net` tables with inode attribution |
| Firewall profiles + rules | standard user | standard user | registry profiles plus read-only `netsh` rule dump / `/etc/ufw` files |
| Critical services | standard user | standard user | SCM query / daemon presence from `/proc`; unseen units report `unknown`, never `stopped` |
| Auth events | admin or Event Log Readers | standard user; `adm` group when auth.log is restricted | Security channel events 4624/4625/4740 / sshd lines from `/var/log/auth.log`; journal ingestion pending |
| Defender status | standard user | reports `unsupported` | policy fallback registry paths; absence reports `unsupported` |

Elevation is never required for the dashboard, scheduler, storage, reports, or
Telegram delivery. Missing privileged sources surface as `permission_required`
coverage entries rather than empty successes.

## Windows install path

See `packaging/windows/README.md`. The installer registers the visible
`SentinelMonitor` task (no hidden persistence), stores data under
`%ProgramData%\Sentinel` with restricted inheritance, and never writes Telegram
secrets to disk.

## Ubuntu install path

See `packaging/ubuntu/README.md`. The installer creates a dedicated
`sentinel` system user, installs a hardened systemd unit (no capabilities,
`ProtectSystem=strict`, writes only under `/var/lib/sentinel`), and preserves
retained state on uninstall unless `--remove-data` is passed. Telegram secrets
belong in a root-owned systemd drop-in, never in the repository or TOML.

## Operational checks

- `sentinel doctor` validates config, loopback dashboard policy, paths, and
  secret presence without printing secret values.
- Scan output prints per-collector coverage and errors; a `partial` scan is
  normal when privileged sources are unreadable.
- Reports embed coverage warnings; absence of findings is never proof of a clean
  host.
