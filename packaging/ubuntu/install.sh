#!/bin/sh
# Install Sentinel on Ubuntu as an unprivileged systemd service.
#
# Usage (run with root privileges, for example via sudo):
#   ./install.sh /path/to/sentinel
#
# The service runs as the dedicated `sentinel` system user with no
# capabilities, writes only to /var/lib/sentinel, and reads configuration
# from /etc/sentinel/sentinel.toml. Uninstalling preserves data unless
# uninstall.sh is called with --remove-data.

set -eu

BINARY="${1:-}"
if [ -z "$BINARY" ] || [ ! -x "$BINARY" ]; then
    echo "usage: $0 /path/to/sentinel (release binary)" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "this installer must run as root (sudo)" >&2
    exit 1
fi

INSTALL_DIR=/usr/local/bin
STATE_DIR=/var/lib/sentinel
CONFIG_DIR=/etc/sentinel
UNIT_PATH=/etc/systemd/system/sentinel.service

if ! id sentinel >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin sentinel
fi

install -m 0755 "$BINARY" "$INSTALL_DIR/sentinel"
mkdir -p "$STATE_DIR/reports" "$CONFIG_DIR"
chown -R sentinel:sentinel "$STATE_DIR"
chmod 0750 "$STATE_DIR"
chmod 0750 "$STATE_DIR/reports"

if [ ! -f "$CONFIG_DIR/sentinel.toml" ]; then
    cat > "$CONFIG_DIR/sentinel.toml" <<EOF
[general]
device_name = "$(hostname)"
database_path = "$STATE_DIR/sentinel.sqlite3"

[dashboard]
enabled = true

[telegram]
enabled = false
EOF
    chown root:sentinel "$CONFIG_DIR/sentinel.toml"
    chmod 0640 "$CONFIG_DIR/sentinel.toml"
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
install -m 0644 "$SCRIPT_DIR/sentinel.service" "$UNIT_PATH"
systemctl daemon-reload
systemctl enable sentinel.service
systemctl restart sentinel.service

echo "Installed Sentinel:"
echo "  binary : $INSTALL_DIR/sentinel"
echo "  state  : $STATE_DIR (retained on uninstall unless --remove-data)"
echo "  config : $CONFIG_DIR/sentinel.toml"
echo "  service: systemctl status sentinel"
echo "Telegram secrets belong in /etc/systemd/system/sentinel.service.d/telegram.conf as Environment= lines with mode 0640 root:sentinel; never commit them."
