# Detection rules and severity policy

## General principle
A detection is evidence requiring interpretation, not proof of compromise. An open port, new process, or failed login alone is not automatically malicious.

## Initial rules

| Rule ID | Detection | Default severity | Notes |
|---|---|---:|---|
| NET-001 | New listening socket not in baseline | Medium | Include process and bind address if available |
| NET-002 | Listening service bound to non-loopback interface and not approved | High | Do not assume exposure if firewall blocks it |
| NET-003 | Repeated inbound connection attempts from one source | Medium | Threshold configurable; rate-limit by source |
| AUTH-001 | Burst of failed local/SSH logins | High | Platform-specific event source |
| AUTH-002 | Successful login following suspicious failure burst | High | Correlate carefully; do not infer identity |
| FW-001 | Firewall disabled | High | Report collector coverage |
| FW-002 | New permissive inbound rule | High | Explain rule and scope |
| PROC-001 | New process listening on a port | Medium | New process alone is not high severity |
| VULN-001 | Installed package matches known actively exploited critical CVE | Critical | Require version/range match and trustworthy source |
| VULN-002 | Installed package matches known high CVE | High | Include source and feed timestamp |
| SYS-001 | Critical security service stopped | High | OS-specific allowlist and exceptions |

## Severity calibration
- Critical: strong evidence of urgent, severe exposure or a verified critical vulnerability in an affected installed component.
- High: meaningful risk requiring prompt review.
- Medium: unusual or newly observed behaviour requiring investigation.
- Low/Info: retain locally; do not Telegram by default.

## Baseline handling
- First run establishes an initial baseline and labels observations as `baseline_created`, not attacks.
- New observations after baseline can create findings.
- Baseline changes must be visible in local history.
- Provide an explicit approval mechanism in the local CLI/dashboard, with audit event.
- Do not automatically approve every new port or service.

## Deduplication
Use stable fingerprints. Notify:
1. On first finding.
2. When severity increases.
3. When evidence changes materially.
4. When finding reopens after resolution.
5. Optional reminder interval for still-open high/critical findings.

Do not notify every hourly scan for unchanged findings.

## False-positive handling
- Allow per-rule and per-entity suppression with expiry and reason.
- Suppression must not delete the finding.
- Keep a record of suppressed state and expiry.
- Include confidence and evidence source.
