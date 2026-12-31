# Ubuntu packaging

Installs Sentinel as a dedicated, unprivileged systemd service.

## Install

1. Build the release binary on a supported Ubuntu LTS host:
   `cargo build --release`.
2. Install as root:

   ```sh
   sudo ./install.sh ../../target/release/sentinel
   ```

## What the installer does

- Creates the system user `sentinel` (no login shell, no home directory).
- Installs the binary to `/usr/local/bin/sentinel`.
- Creates `/var/lib/sentinel` (database, `reports/`, advisory cache) owned by
  the service user with mode 0750.
- Writes `/etc/sentinel/sentinel.toml` (root:sentinel, mode 0640) when absent.
- Installs `sentinel.service` with a hardened unit: no capabilities, no new
  privileges, `ProtectSystem=strict`, writes limited to `/var/lib/sentinel`,
  restart on failure with a five-second delay.

## What it deliberately does not do

- It grants no capabilities, does not run as root, and does not modify ufw,
  iptables, audit policy, or any other host security configuration.
- It never stores Telegram secrets; set them via a root-owned drop-in:

  ```sh
  sudo systemctl edit sentinel
  # [Service]
  # Environment="SENTINEL_TELEGRAM_BOT_TOKEN=..."
  # Environment="SENTINEL_TELEGRAM_CHAT_ID=..."
  ```

## Uninstall

```sh
sudo ./uninstall.sh                 # keeps /var/lib/sentinel history
sudo ./uninstall.sh --remove-data   # also deletes retained state
```

## Privileges and telemetry on Ubuntu

- Everything the agent needs runs unprivileged: `/proc`, `/proc/net`,
  dpkg status, `/etc/ufw/ufw.conf`, and `/etc/ufw/user.rules` are readable by
  a standard user on a stock install.
- SSH authentication coverage reads `/var/log/auth.log`; on hosts where that
  file is restricted to the `adm` group, the collector reports
  `permission_required` instead of an empty success. Grant group membership
  only if that coverage is wanted. systemd journal ingestion is a documented
  future source.
- Windows Defender telemetry is Windows-only and reports `unsupported`.
