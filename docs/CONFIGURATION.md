# Configuration specification

Sentinel uses TOML (`serde` + `deny_unknown_fields`). `config/config.example.toml` mirrors the built-in defaults and contains no secrets.

Example shape:

```toml
[general]
device_name = "local-device"
timezone = "local"
database_path = "data/sentinel.sqlite3"
data_retention_days = 90

[monitoring]
continuous = true
full_scan_interval_minutes = 60
startup_scan = true
port_inventory_interval_seconds = 60
process_inventory_interval_seconds = 300

[alerts]
minimum_severity = "medium"
deduplicate = true
reminder_interval_hours = 24
send_hourly_summary = true
send_empty_hourly_summary = false

[dashboard]
enabled = true
# Bind address and port are intentionally not configurable: always 127.0.0.1:8787.

[telegram]
enabled = false
# Bot token is read from SENTINEL_TELEGRAM_BOT_TOKEN.
# Chat ID is read from SENTINEL_TELEGRAM_CHAT_ID.
# HTML report attachments are always sent.

[collectors]
network = true
listening_ports = true
processes = true
firewall = true
authentication_events = true
software_inventory = true
vulnerability_matching = true
```

## Loading order

1. `--config <PATH>` command-line option (must exist).
2. `SENTINEL_CONFIG` environment variable (must exist).
3. `config/sentinel.toml` relative to the working directory, if present.
4. Built-in defaults.

Relative `database_path` values are resolved against the current working directory.

## Validation rules

- Unknown fields are rejected at every level, including `dashboard.port`, `dashboard.bind_address`, and `telegram.include_dashboard_url`.
- `general.device_name`: non-empty, at most 128 characters, no control characters.
- `general.timezone`: `local` or `utc` (case-insensitive).
- `general.database_path`: non-empty.
- `general.data_retention_days`: 1–3650.
- `monitoring.full_scan_interval_minutes`: at least 1.
- `monitoring.port_inventory_interval_seconds`: at least 5.
- `monitoring.process_inventory_interval_seconds`: at least 30.
- `alerts.minimum_severity`: one of `medium`, `high`, `critical`. `low` and `info` are rejected because Telegram alerts are limited to Medium and above.
- `alerts.reminder_interval_hours`: at least 1.
- `alerts.send_empty_hourly_summary = true` requires `send_hourly_summary = true`.
- Dashboard binding is fixed at `127.0.0.1:8787`. There is no configuration option for the bind address or port.
- `telegram.enabled = true` requires both `SENTINEL_TELEGRAM_BOT_TOKEN` and `SENTINEL_TELEGRAM_CHAT_ID`; this is checked at runtime and by `sentinel doctor`.
- Telegram secrets are never accepted in TOML and never serialized, logged, or printed. Configuration parse errors report line/column and message without echoing file content.

## `sentinel doctor`

`doctor` prints:

- configuration source and validation result
- detected target platform
- database directory writability (probed without creating target directories)
- fixed dashboard bind address and loopback assertion
- Telegram configuration, secret presence as `present [REDACTED]` / `missing`, and delivery readiness
- explicit notice that monitoring collectors and dashboard are not implemented yet

Exit code is non-zero when a blocking issue is found (invalid config, unwritable database path, Telegram enabled with missing secrets). Diagnostics never include secret values.
