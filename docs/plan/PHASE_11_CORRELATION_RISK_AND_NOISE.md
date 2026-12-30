# Phase 11 — Correlation, risk scoring, and alert quality

## Goal
Correlate related findings and provide explainable risk summaries without claiming certainty.

## Tasks
1. Implement time-window correlation for related network, process, auth, and firewall findings.
2. Create incident grouping with stable incident IDs.
3. Add transparent risk score with documented inputs and no opaque ML requirement.
4. Add rule thresholds and per-device allowlists.
5. Add suppression with reason and expiry.
6. Add alert reminders for unresolved high/critical findings at configurable intervals.
7. Add report summary of changes since previous scan.

## Risk score requirements
- Explain each contributing factor.
- Avoid presenting score as probability of compromise.
- Missing telemetry must lower confidence or show coverage warning, not increase confidence.
- Avoid double-counting correlated evidence.
- Keep severity and numeric score distinct.

## Acceptance criteria
- Fixture scenarios validate expected grouping.
- Repeated events do not create a flood of incidents.
- Suppression expires correctly.
- User can inspect why a finding has a given severity/score.
