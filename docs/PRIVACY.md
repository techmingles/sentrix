# Sentinel privacy and data handling

Sentinel is designed to keep monitoring data on the laptop.

## Local data
The SQLite database and generated reports may contain device metadata, process names, listening ports, package inventory, timestamps, and limited network/authentication evidence. Store them in a user-appropriate data directory with restrictive permissions and configurable retention.

## Telegram data
When Telegram is enabled, Sentinel sends alert text and an HTML report attachment to the configured chat. The report should include only evidence necessary to understand the finding. Do not include bot tokens, chat IDs, full command lines, raw log contents, or unrelated personal data.

Telegram delivery is an external data transfer chosen by the user. Document this clearly and allow Telegram to be disabled independently of local monitoring.

## Dashboard
The dashboard is local-only and binds to `127.0.0.1`. It is not intended to be shared with other devices.

## Retention and deletion
Provide a documented retention period and a command to purge old observations/reports. Preserve unresolved findings unless the user explicitly requests deletion.

## Limitations
Sentinel is not a guarantee against compromise and is not a replacement for OS security updates, antivirus/endpoint protection, backups, or professional incident response.
