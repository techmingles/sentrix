# Sentinel threat model

## Assets
- Integrity and availability of the monitored laptop.
- Telegram bot token and chat ID.
- Local SQLite database and reports.
- Configuration and baseline.
- User privacy: usernames, process names, package inventory, IP addresses, login metadata.

## Threats and controls

| Threat | Example | Required control |
|---|---|---|
| Secret disclosure | Bot token appears in logs or report | Secret redaction; environment/credential store |
| Dashboard exposure | Server accidentally binds to LAN | Hard-code loopback; startup assertion and test |
| HTML injection | Process name contains markup | Context-aware HTML escaping |
| False positives | Legitimate development server opens a port | Baseline, evidence, severity confidence |
| Missing telemetry | Collector lacks admin permission | Explicit partial coverage status |
| Alert flooding | Same finding every hour | Stable fingerprint and transition-based alerts |
| Malicious feed data | CVE feed contains hostile strings | Parse as data; escape output; size limits |
| DB corruption | Laptop loses power during write | Transactions, WAL, backups/repair guidance |
| Telegram outage | API unavailable | Bounded retry queue; retain pending event locally |
| Local tampering | Attacker edits DB/baseline | File permissions; integrity checks where practical |
| Resource exhaustion | Huge process/log/feed result | Bounded collection, pagination, timeouts |

## Security posture
Sentinel is a monitoring and reporting tool, not an EDR replacement. It does not guarantee prevention or detection of every attack. A local administrator-level attacker may disable or tamper with a local agent. Document this limitation.

## Privilege policy
- Run unprivileged by default.
- Request elevation only for a specific collector that needs it.
- Never require permanent root/Administrator solely to show the dashboard.
- Clearly label data unavailable due to permission restrictions.
- Do not silently elevate the process.

## Privacy defaults
- Store minimum evidence necessary.
- Avoid full command lines and message bodies by default.
- Make retention configurable.
- Do not upload telemetry to third parties except the user-selected Telegram report.
- Let users disable particular collectors and report fields.
