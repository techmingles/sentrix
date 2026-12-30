# Phase 06 — Standalone HTML reports

## Goal
Generate readable, self-contained HTML reports that can be sent to Telegram and opened offline on a phone.

## Report types
- Incident report: one finding and related evidence.
- Hourly summary: findings created/changed/resolved during the interval plus current open high/critical findings.
- Full scan report: all relevant findings and collector coverage.
- Manual report: generated from current database snapshot.

## Required sections
1. Sentinel branding and report type.
2. Device label, OS, report generated timestamp and timezone.
3. Overall status and scan coverage.
4. Counts by severity.
5. New/changed/resolved findings.
6. Finding detail: rule ID, severity, first/last seen, evidence summary, confidence, source.
7. Suggested investigation/remediation steps.
8. Collector errors and permissions limitations.
9. Footer explaining that Sentinel is a monitoring aid, not proof of compromise.

## Security requirements
- Inline CSS only; no external resources.
- No JavaScript required.
- Escape all untrusted values.
- No tokens, chat IDs, full command lines, or unnecessary personal data.
- Add a strict Content Security Policy if the report is ever served locally.
- Limit report size and number of observations.
- Stable filename with timestamp and report ID.
- Use accessible contrast, responsive layout, and print styles.

## Acceptance criteria
- Report opens with network disabled.
- HTML injection fixture renders as text, not markup.
- Report includes partial scan warnings.
- Phone-width layout is readable.
- Report generated from persisted snapshot is deterministic apart from timestamps/IDs.
