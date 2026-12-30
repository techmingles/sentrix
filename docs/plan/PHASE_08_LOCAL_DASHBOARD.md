# Phase 08 — Local-only dashboard

## Goal
Provide a read-only dashboard on the laptop for deeper inspection. Telegram remains attachment-only.

## Locked network policy
- Bind exactly to `127.0.0.1:8787`.
- Do not support `0.0.0.0`, LAN IPs, public IPs, Tailscale, reverse proxies, or tunnels.
- Do not put dashboard links in Telegram messages or HTML reports.
- Do not add remote login or cloud hosting.

## Pages
- Overview: device, last scan, health, coverage, open findings by severity.
- Findings: filter by severity/status/rule/date.
- Finding detail: evidence, history, remediation guidance.
- Network: listening ports and connection observations.
- Software: installed software and vulnerability matches.
- Scans: scan history and collector status.
- Notifications: outbox delivery status.
- Settings: read-only config summary and diagnostics; secrets never shown.

## API
Use read-only GET endpoints with pagination and bounded limits. Avoid state-changing actions in MVP. If approval/suppression controls are added later, require CSRF protection and explicit confirmation.

## Acceptance criteria
- Integration test verifies listener is loopback-only.
- Access via laptop browser works.
- Access from another device on LAN fails.
- No CORS wildcard.
- API pagination and query limits enforced.
- Dashboard displays partial coverage and stale-data warnings.
