#!/bin/sh
# Remove the Sentinel service, binary, and configuration from Ubuntu.
#
# Usage:
#   ./uninstall.sh                # keeps /var/lib/sentinel history
#   ./uninstall.sh --remove-data  # also deletes retained state
#
# Data retention is explicit: the default preserves the SQLite database and
# generated reports so uninstall never destroys scan history.

set -eu

REMOVE_DATA="${1:-}"

if [ "$(id -u)" -ne 0 ]; then
    echo "this uninstaller must run as root (sudo)" >&2
    exit 1
fi

systemctl disable --now sentinel.service 2>/dev/null || true
rm -f /etc/systemd/system/sentinel.service
rm -f /etc/systemd/system/sentinel.service.d/telegram.conf
rmdir /etc/systemd/system/sentinel.service.d 2>/dev/null || true
systemctl daemon-reload
systemctl reset-failed 2>/dev/null || true

rm -f /usr/local/bin/sentinel
rm -rf /etc/sentinel

if [ "$REMOVE_DATA" = "--remove-data" ]; then
    rm -rf /var/lib/sentinel
    echo "Removed retained data under /var/lib/sentinel."
else
    echo "Retained data under /var/lib/sentinel (rerun with --remove-data to delete it)."
fi

echo "Removed Sentinel service and program files."
