# Data model and SQLite storage

## Required tables

### `scan_runs`
- `id` primary key
- `started_at`, `finished_at`
- `scan_kind` (`startup`, `hourly`, `manual`, `continuous`)
- `status` (`success`, `partial`, `failed`)
- `summary_json` (bounded structured summary)

### `collector_runs`
- `id`, `scan_run_id`, `collector_name`
- `status`, `started_at`, `finished_at`
- `items_collected`, `error_code`, `error_summary`

### `findings`
- `id`, `fingerprint` unique
- `rule_id`, `title`, `severity`, `status`
- `first_seen`, `last_seen`, `resolved_at`
- `entity_type`, `entity_key`
- `description`, `evidence_json`, `remediation`
- `source_collector`, `confidence`

### `finding_events`
Append-only lifecycle events: created, changed, severity_increased, resolved, reopened, suppressed, reminder_sent.

### `observations`
Normalized inventory observations with timestamp and source. Keep retention bounded.

### `notification_outbox`
- `id`, `finding_event_id`, `channel`, `payload_path`
- `status`, `attempt_count`, `next_attempt_at`, `last_error`, `sent_at`

### `baselines`
- entity key, normalized attributes, first/last observed, approval state, approved_at.

## Storage rules
- Use migrations, not ad-hoc schema creation scattered through code.
- Use transactions for finding lifecycle updates and outbox insertion.
- Insert event and outbox record atomically.
- Use parameterized SQL only.
- Index fingerprints, severity/status, timestamps, and outbox state.
- Set a retention policy for observations and old reports.
- Never delete unresolved findings merely because a collector failed.
- Keep scan coverage separate from finding counts.
