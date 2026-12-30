# Phase 07 — Telegram bot and notification outbox

## Goal
Send concise Telegram alerts and standalone HTML report attachments, with reliable retries and no dashboard URL.

## Locked product behaviour
- Send alerts for Medium, High, and Critical findings.
- Do not send Low/Info by default.
- Every alert includes text plus an HTML document attachment.
- Do not include a dashboard URL, localhost URL, IP URL, or remote dashboard link in Telegram.
- Hourly consolidated HTML summary is sent only when meaningful findings exist by default.
- Empty hourly reports are not sent unless explicitly enabled.

## Implementation
1. Read bot token and chat ID from environment variables or OS credential store.
2. Validate configuration without printing secrets.
3. Use HTTPS Telegram Bot API with strict timeouts and response-size limits.
4. Use `sendMessage` for alert text and `sendDocument` for HTML report.
5. Escape Telegram Markdown/HTML mode correctly, or use plain text.
6. Persist notification jobs in SQLite outbox before network delivery.
7. Implement bounded retries with exponential backoff and jitter.
8. Handle rate limits (`retry_after`) and transient errors.
9. Mark delivered only after successful Telegram response.
10. Keep failed jobs for retry; expose status in local dashboard/doctor.
11. Add a test transport/mock; tests must not call real Telegram.

## Alert content
- Device label and OS.
- Severity and rule ID.
- Short event title and summary.
- First seen / last seen.
- Report filename.
- No dashboard URL.

## Acceptance criteria
- Telegram receives a readable message and HTML attachment.
- HTML attachment opens offline on a phone.
- Telegram text and report contain no dashboard URL.
- Duplicate unchanged findings do not repeatedly send.
- Network outage queues and retries notifications without losing events.
- Secrets never appear in logs or reports.
