//! Deterministic detection rules.
//!
//! Rules are evidence-driven and baseline-aware. Missing telemetry never
//! produces a "clean" resolution: a rule can resolve existing findings only
//! when its relevant collector completed with full `Success` coverage.

pub mod risk;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::Value;

use crate::model::{
    AuthEvent, AuthEventKind, CollectorOutput, CollectorStatus, Confidence, EvidenceItem,
    FindingDraft, FirewallProfileKind, FirewallRule, FirewallRuleAction, FirewallRuleDirection,
    FirewallSnapshot, ServiceRunState, ServiceState, Severity, SocketEntry, mask_account, mask_ip,
};
use crate::vulnerability::VulnerabilityMatch;

/// Threshold of failed logins per source within the window for AUTH-001.
pub const AUTH_FAILED_BURST_THRESHOLD: usize = 5;
/// Sliding window for authentication burst aggregation, in minutes.
pub const AUTH_WINDOW_MINUTES: i64 = 15;

/// Collection status of the detector engine (implemented).
pub fn status() -> CollectorStatus {
    CollectorStatus::Success
}

/// Inputs for one deterministic detection pass.
pub struct DetectionInput<'a> {
    /// Collection timestamp in UTC.
    pub now: DateTime<Utc>,
    /// Socket collector output when listening-port collection was enabled.
    pub sockets: Option<&'a CollectorOutput<Vec<SocketEntry>>>,
    /// Approved socket baseline entries keyed by entity key.
    pub baseline_sockets: &'a HashMap<String, Value>,
    /// Whether any socket baseline existed before this scan.
    pub sockets_baseline_exists: bool,
    /// Whether this scan created the initial socket baseline (suppresses new-socket rules).
    pub sockets_baseline_created: bool,
    /// Firewall collector output when firewall collection was enabled.
    pub firewall: Option<&'a CollectorOutput<FirewallSnapshot>>,
    /// Approved firewall-rule baseline keys.
    pub baseline_firewall_rules: &'a HashSet<String>,
    /// Whether any firewall rule baseline existed before this scan.
    pub firewall_baseline_exists: bool,
    /// Whether this scan created the initial firewall rule baseline.
    pub firewall_baseline_created: bool,
    /// Critical service collector output when enabled.
    pub services: Option<&'a CollectorOutput<Vec<ServiceState>>>,
    /// Authentication event collector output when enabled.
    pub auth_events: Option<&'a CollectorOutput<Vec<AuthEvent>>>,
    /// Vulnerability matches when matching was enabled and a feed was loaded.
    pub vulnerability_matches: Option<&'a [VulnerabilityMatch]>,
    /// Whether the advisory feed was fresh and may resolve existing findings.
    pub vuln_feed_trustworthy: bool,
    /// Feed status label (`fresh`, `stale_cache`, `offline_cache`, `unavailable`).
    pub vuln_feed_status: &'a str,
}

/// Result of one detection pass.
#[derive(Debug, Clone, Default)]
pub struct DetectionOutcome {
    /// Finding candidates to persist.
    pub drafts: Vec<FindingDraft>,
    /// Rule IDs eligible to resolve absent findings this scan.
    pub resolvable_rules: BTreeSet<String>,
}

/// Run all deterministic detection rules for a scan.
pub fn detect_all(input: &DetectionInput<'_>) -> DetectionOutcome {
    let mut outcome = DetectionOutcome::default();

    if let Some(sockets) = input.sockets {
        detect_sockets(input, sockets, &mut outcome);
    }
    if let Some(firewall) = input.firewall {
        detect_firewall(input, firewall, &mut outcome);
    }
    if let Some(services) = input.services {
        detect_services(services, &mut outcome);
    }
    if let Some(auth) = input.auth_events {
        detect_auth(auth, &mut outcome);
    }
    if let Some(matches) = input.vulnerability_matches {
        detect_vulnerabilities(input, matches, &mut outcome);
    }

    outcome.drafts.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.entity_key.cmp(&b.entity_key))
    });
    outcome
}

fn detect_sockets(
    input: &DetectionInput<'_>,
    output: &CollectorOutput<Vec<SocketEntry>>,
    outcome: &mut DetectionOutcome,
) {
    if output.status == CollectorStatus::Success
        && input.sockets_baseline_exists
        && !input.sockets_baseline_created
    {
        outcome.resolvable_rules.insert("NET-001".to_owned());
        outcome.resolvable_rules.insert("NET-002".to_owned());
        outcome.resolvable_rules.insert("PROC-001".to_owned());
    }

    // First run is baseline creation, never an attack.
    if !input.sockets_baseline_exists || input.sockets_baseline_created {
        return;
    }

    let firewall_context = input
        .firewall
        .map(|firewall| describe_firewall_context(&firewall.data))
        .unwrap_or_else(|| "firewall telemetry unavailable".to_owned());

    let mut seen_entities: BTreeSet<String> = BTreeSet::new();
    for socket in output.data.iter().filter(|socket| socket.is_listening) {
        let entity_key = socket.entity_key();
        if input.baseline_sockets.contains_key(&entity_key)
            || !seen_entities.insert(entity_key.clone())
        {
            continue;
        }
        let scope = socket.bind_scope();
        let process_label = socket
            .process_name
            .clone()
            .unwrap_or_else(|| "unknown process".to_owned());
        let pid_label = socket
            .pid
            .map(|pid| pid.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let correlation_key = format!("socket:{entity_key}");
        let confidence = if socket.process_name.is_some() && socket.pid.is_some() {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let mut evidence = vec![
            EvidenceItem::new("protocol", socket.protocol.as_str()),
            EvidenceItem::new("bind_address", socket.local_address.to_string()),
            EvidenceItem::new("port", socket.local_port.to_string()),
            EvidenceItem::new("bind_scope", scope.as_str()),
            EvidenceItem::new("process_name", &process_label),
            EvidenceItem::new("pid", &pid_label),
            EvidenceItem::new("baseline_status", "not in approved baseline"),
        ];
        if socket.process_name.is_none() || socket.pid.is_none() {
            evidence.push(EvidenceItem::new(
                "ownership",
                "process ownership was not reported by the OS; treat attribution as incomplete",
            ));
        }

        outcome.drafts.push(FindingDraft {
            rule_id: "NET-001".to_owned(),
            title: format!("New listening socket {} ({})", socket.endpoint(), process_label),
            summary: format!(
                "A {} listening endpoint on {} was observed that is not in the approved baseline (process: {}, pid: {}).",
                socket.protocol, socket.endpoint(), process_label, pid_label
            ),
            severity: Severity::Medium,
            confidence,
            source: "listening_ports".to_owned(),
            entity_key: entity_key.clone(),
            correlation_key: correlation_key.clone(),
            evidence: evidence.clone(),
            remediation: vec![
                "Confirm the owning process and whether this listener is expected on this host.".to_owned(),
                "If the listener is expected, approve it with `sentinel baseline approve` after review.".to_owned(),
            ],
        });

        if scope.is_non_loopback() {
            let mut net_evidence = evidence.clone();
            net_evidence.push(EvidenceItem::new("firewall_context", &firewall_context));
            outcome.drafts.push(FindingDraft {
                rule_id: "NET-002".to_owned(),
                title: format!(
                    "Listening service bound beyond loopback on {} ({})",
                    socket.endpoint(),
                    scope.as_str()
                ),
                summary: format!(
                    "A {} listener is bound to {} ({}), which is not a loopback-only address. Firewall context: {}.",
                    socket.protocol, socket.endpoint(), scope.as_str(), firewall_context
                ),
                severity: Severity::High,
                confidence,
                source: "listening_ports".to_owned(),
                entity_key: entity_key.clone(),
                correlation_key: correlation_key.clone(),
                evidence: net_evidence,
                remediation: vec![
                    "Verify whether the service needs to be reachable beyond loopback; bind to 127.0.0.1 or ::1 when remote access is not required.".to_owned(),
                    "Review firewall profile state and inbound rules for the port; exposure depends on network policy.".to_owned(),
                ],
            });
        }

        if socket.process_name.is_some() && socket.pid.is_some() {
            let proc_entity = format!(
                "proc|{}|{}|{}",
                socket.process_name.as_deref().unwrap_or("unknown"),
                socket.protocol,
                socket.endpoint()
            );
            outcome.drafts.push(FindingDraft {
                rule_id: "PROC-001".to_owned(),
                title: format!(
                    "New process listening on {}: {}",
                    socket.endpoint(),
                    process_label
                ),
                summary: format!(
                    "Process {} (pid {}, pid is informational) is listening on {} and was not present in the approved socket baseline.",
                    process_label, pid_label, socket.endpoint()
                ),
                severity: Severity::Medium,
                confidence,
                source: "listening_ports".to_owned(),
                entity_key: proc_entity,
                correlation_key,
                evidence,
                remediation: vec![
                    "Inspect the executable path and parent process for the owning PID using standard read-only tools.".to_owned(),
                    "A new process listening on a port is not automatically malicious; validate it against expected software.".to_owned(),
                ],
            });
        }
    }
}

fn describe_firewall_context(data: &FirewallSnapshot) -> String {
    if data.profiles.is_empty() {
        return "firewall profile state unavailable".to_owned();
    }
    let parts: Vec<String> = data
        .profiles
        .iter()
        .map(|profile| match profile.enabled {
            Some(true) => format!("{} enabled", profile.profile.as_str()),
            Some(false) => format!("{} disabled", profile.profile.as_str()),
            None => format!("{} unknown", profile.profile.as_str()),
        })
        .collect();
    format!(
        "{}; rule enumeration {}",
        parts.join(", "),
        if data.rules_complete {
            "available"
        } else {
            "unavailable"
        }
    )
}

fn detect_firewall(
    input: &DetectionInput<'_>,
    output: &CollectorOutput<FirewallSnapshot>,
    outcome: &mut DetectionOutcome,
) {
    if output.status == CollectorStatus::Success {
        outcome.resolvable_rules.insert("FW-001".to_owned());
        if output.data.rules_complete
            && input.firewall_baseline_exists
            && !input.firewall_baseline_created
        {
            outcome.resolvable_rules.insert("FW-002".to_owned());
        }
    }

    for profile in &output.data.profiles {
        if profile.enabled == Some(false) {
            let kind = profile.profile;
            let label = match kind {
                FirewallProfileKind::Domain => "Domain",
                FirewallProfileKind::Private => "Private",
                FirewallProfileKind::Public => "Public",
                FirewallProfileKind::Ufw => "UFW (ufw)",
            };
            outcome.drafts.push(FindingDraft {
                rule_id: "FW-001".to_owned(),
                title: format!("Firewall {label} profile is disabled"),
                summary: format!(
                    "The firewall profile `{}` reports a disabled state from local host firewall configuration; rule coverage is reported separately.",
                    kind.as_str()
                ),
                severity: Severity::High,
                confidence: Confidence::High,
                source: "firewall".to_owned(),
                entity_key: format!("firewall_profile|{}", kind.as_str()),
                correlation_key: "firewall".to_owned(),
                evidence: vec![
                    EvidenceItem::new("profile", kind.as_str()),
                    EvidenceItem::new("enabled", "false"),
                    EvidenceItem::new("source", "local firewall configuration"),
                    EvidenceItem::new(
                        "rules_complete",
                        if output.data.rules_complete { "true" } else { "false" },
                    ),
                ],
                remediation: vec![
                    "Confirm whether the disabled firewall profile is intentional.".to_owned(),
                    "Review firewall state using the host's firewall tools; Sentinel never changes firewall settings.".to_owned(),
                ],
            });
        }
    }

    if !output.data.rules_complete
        || !input.firewall_baseline_exists
        || input.firewall_baseline_created
        || output.status != CollectorStatus::Success
    {
        return;
    }

    for rule in &output.data.rules {
        if !is_permissive_inbound(rule) {
            continue;
        }
        let entity_key = format!("firewall_rule|{}", rule.name);
        if input.baseline_firewall_rules.contains(&entity_key) {
            continue;
        }
        let profiles = if rule.profiles.is_empty() {
            "unspecified".to_owned()
        } else {
            rule.profiles
                .iter()
                .map(|profile| profile.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        outcome.drafts.push(FindingDraft {
            rule_id: "FW-002".to_owned(),
            title: format!("New permissive inbound firewall rule: {}", rule.name),
            summary: format!(
                "Enabled inbound Allow rule `{}` is not in the approved firewall-rule baseline (profiles: {}, local ports: {}, protocol: {}).",
                rule.name,
                profiles,
                rule.local_ports.as_deref().unwrap_or("any"),
                rule.protocol.as_deref().unwrap_or("any")
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            source: "firewall".to_owned(),
            entity_key,
            correlation_key: "firewall".to_owned(),
            evidence: vec![
                EvidenceItem::new("rule_name", &rule.name),
                EvidenceItem::new(
                    "display_name",
                    rule.display_name.as_deref().unwrap_or("unavailable"),
                ),
                EvidenceItem::new("direction", rule.direction.as_str()),
                EvidenceItem::new("action", rule.action.as_str()),
                EvidenceItem::new("profiles", &profiles),
                EvidenceItem::new("local_ports", rule.local_ports.as_deref().unwrap_or("any")),
                EvidenceItem::new("protocol", rule.protocol.as_deref().unwrap_or("any")),
                EvidenceItem::new("program", rule.program.as_deref().unwrap_or("any")),
            ],
            remediation: vec![
                "Review whether this inbound allow rule is expected and scoped to the minimum necessary profiles and ports.".to_owned(),
                "If expected, approve it with `sentinel baseline approve`; Sentinel never edits firewall rules.".to_owned(),
            ],
        });
    }
}

fn is_permissive_inbound(rule: &FirewallRule) -> bool {
    rule.enabled
        && rule.direction == FirewallRuleDirection::Inbound
        && rule.action == FirewallRuleAction::Allow
}

fn detect_services(output: &CollectorOutput<Vec<ServiceState>>, outcome: &mut DetectionOutcome) {
    if output.status == CollectorStatus::Success {
        outcome.resolvable_rules.insert("SYS-001".to_owned());
    }
    for service in output.data.iter().filter(|service| service.is_critical) {
        if service.state != ServiceRunState::Stopped {
            continue;
        }
        outcome.drafts.push(FindingDraft {
            rule_id: "SYS-001".to_owned(),
            title: format!("Critical security service stopped: {}", service.name),
            summary: format!(
                "Critical security service `{}` is reported stopped by the host's service-state telemetry.",
                service.name
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            source: "services".to_owned(),
            entity_key: format!("service|{}", service.name),
            correlation_key: "system_services".to_owned(),
            evidence: vec![
                EvidenceItem::new("service_name", &service.name),
                EvidenceItem::new(
                    "display_name",
                    service.display_name.as_deref().unwrap_or("unavailable"),
                ),
                EvidenceItem::new("state", service.state.as_str()),
                EvidenceItem::new("source", "platform service-state telemetry"),
            ],
            remediation: vec![
                format!(
                    "Check the service status and recent service events for `{}` using the host's service management tools.",
                    service.name
                ),
                "Sentinel only reads service state and never starts, stops, or reconfigures services.".to_owned(),
            ],
        });
    }
}

fn auth_source_key(event: &AuthEvent) -> String {
    match event.source_ip.as_deref() {
        Some(ip) => format!("ip:{}", mask_ip(ip)),
        None => format!(
            "account:{}",
            mask_account(event.account.as_deref().unwrap_or(""))
        ),
    }
}

fn detect_auth(output: &CollectorOutput<Vec<AuthEvent>>, outcome: &mut DetectionOutcome) {
    if output.status == CollectorStatus::Success {
        outcome.resolvable_rules.insert("AUTH-001".to_owned());
        outcome.resolvable_rules.insert("AUTH-002".to_owned());
    }
    let window_secs = AUTH_WINDOW_MINUTES * 60;
    let bucket_of = |timestamp: DateTime<Utc>| -> i64 {
        timestamp.timestamp().div_euclid(window_secs) * window_secs
    };

    let mut failed_groups: BTreeMap<(String, i64), Vec<&AuthEvent>> = BTreeMap::new();
    let mut success_events: Vec<&AuthEvent> = Vec::new();
    for event in &output.data {
        let key = auth_source_key(event);
        match event.kind {
            AuthEventKind::FailedLogin => {
                failed_groups
                    .entry((key, bucket_of(event.timestamp)))
                    .or_default()
                    .push(event);
            }
            AuthEventKind::SuccessfulLogin => success_events.push(event),
            _ => {}
        }
    }

    // AUTH-001: burst of failed logins per source per time bucket.
    for ((source_key, bucket), events) in &failed_groups {
        if events.len() < AUTH_FAILED_BURST_THRESHOLD {
            continue;
        }
        let window_start = DateTime::from_timestamp(*bucket, 0).unwrap_or_else(Utc::now);
        let window_end = window_start + ChronoDuration::seconds(window_secs);
        let mask = source_key
            .split_once(':')
            .map(|(_, value)| value.to_owned())
            .unwrap_or_else(|| "unknown".to_owned());
        let mut accounts: Vec<String> = events
            .iter()
            .filter_map(|event| event.account.as_deref())
            .map(mask_account)
            .collect();
        accounts.sort();
        accounts.dedup();
        accounts.truncate(5);
        let logon_types: Vec<String> = {
            let mut types: Vec<u32> = events.iter().filter_map(|event| event.logon_type).collect();
            types.sort_unstable();
            types.dedup();
            types.into_iter().map(|value| value.to_string()).collect()
        };
        outcome.drafts.push(FindingDraft {
            rule_id: "AUTH-001".to_owned(),
            title: format!(
                "Burst of {} failed logins from {}",
                events.len(),
                mask
            ),
            summary: format!(
                "{} failed logon events were recorded from the same source within a {}-minute window. Repeated failures may be user error or password guessing; they do not prove compromise.",
                events.len(),
                AUTH_WINDOW_MINUTES
            ),
            severity: Severity::High,
            confidence: Confidence::High,
            source: "authentication_events".to_owned(),
            entity_key: format!("{source_key}|{bucket}"),
            correlation_key: format!("auth:{source_key}"),
            evidence: vec![
                EvidenceItem::new("source", &mask),
                EvidenceItem::new("failed_attempts", events.len().to_string()),
                EvidenceItem::new("threshold", AUTH_FAILED_BURST_THRESHOLD.to_string()),
                EvidenceItem::new("window_minutes", AUTH_WINDOW_MINUTES.to_string()),
                EvidenceItem::new("window_start_utc", window_start.to_rfc3339()),
                EvidenceItem::new("window_end_utc", window_end.to_rfc3339()),
                EvidenceItem::new(
                    "accounts_masked",
                    if accounts.is_empty() {
                        "unknown".to_owned()
                    } else {
                        accounts.join(", ")
                    },
                ),
                EvidenceItem::new(
                    "logon_types",
                    if logon_types.is_empty() {
                        "unknown".to_owned()
                    } else {
                        logon_types.join(", ")
                    },
                ),
            ],
            remediation: vec![
                "Confirm whether the source is an expected workstation or automation endpoint.".to_owned(),
                "Review account lockout policy and sign-in logs; Sentinel never blocks sources or modifies accounts.".to_owned(),
            ],
        });
    }

    // AUTH-002: successful logon following a failure burst from the same source.
    for success in &success_events {
        let source_key = auth_source_key(success);
        let window_start_ts = success.timestamp.timestamp() - window_secs;
        let failed_count: usize = failed_groups
            .iter()
            .filter(|((key, bucket), _)| {
                key == &source_key
                    && *bucket >= window_start_ts.div_euclid(window_secs) * window_secs
                    && *bucket <= success.timestamp.timestamp()
            })
            .map(|(_, events)| events.len())
            .sum();
        if failed_count < AUTH_FAILED_BURST_THRESHOLD {
            continue;
        }
        let bucket = bucket_of(success.timestamp);
        let mask = source_key
            .split_once(':')
            .map(|(_, value)| value.to_owned())
            .unwrap_or_else(|| "unknown".to_owned());
        outcome.drafts.push(FindingDraft {
            rule_id: "AUTH-002".to_owned(),
            title: format!("Successful logon after failed-login burst from {mask}"),
            summary: format!(
                "A successful logon was recorded from the same source shortly after {failed_count} failed attempts. The account identity is masked; this correlation does not establish who was responsible."
            ),
            severity: Severity::High,
            confidence: Confidence::Medium,
            source: "authentication_events".to_owned(),
            entity_key: format!("{source_key}|success|{bucket}"),
            correlation_key: format!("auth:{source_key}"),
            evidence: vec![
                EvidenceItem::new("source", &mask),
                EvidenceItem::new("failed_attempts_in_window", failed_count.to_string()),
                EvidenceItem::new("window_minutes", AUTH_WINDOW_MINUTES.to_string()),
                EvidenceItem::new(
                    "account_masked",
                    mask_account(success.account.as_deref().unwrap_or("")),
                ),
                EvidenceItem::new(
                    "logon_type",
                    success
                        .logon_type
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "unknown".to_owned()),
                ),
                EvidenceItem::new("success_time_utc", success.timestamp.to_rfc3339()),
            ],
            remediation: vec![
                "Verify with the account owner whether the successful logon was expected.".to_owned(),
                "Correlate the source and logon type with other endpoint telemetry before drawing conclusions.".to_owned(),
            ],
        });
    }
}

fn detect_vulnerabilities(
    input: &DetectionInput<'_>,
    matches: &[VulnerabilityMatch],
    outcome: &mut DetectionOutcome,
) {
    if input.vuln_feed_trustworthy {
        outcome.resolvable_rules.insert("VULN-001".to_owned());
        outcome.resolvable_rules.insert("VULN-002".to_owned());
    }

    for matched in matches {
        let advisory = &matched.advisory;
        let (rule_id, severity, title_prefix) =
            if advisory.severity == Severity::Critical && advisory.actively_exploited {
                (
                    "VULN-001",
                    Severity::Critical,
                    "Installed software matches an actively exploited critical advisory",
                )
            } else if advisory.severity >= Severity::High {
                (
                    "VULN-002",
                    Severity::High,
                    "Installed software matches a high-severity advisory",
                )
            } else {
                continue;
            };
        let package = matched.software.name.trim();
        let entity_key = format!(
            "{}|{}|{}|{}",
            crate::vulnerability::ecosystem_for_source(matched.software.source),
            package.to_ascii_lowercase(),
            matched.installed_version,
            advisory.id
        );
        let confidence = if input.vuln_feed_trustworthy {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let mut evidence = vec![
            EvidenceItem::new("advisory_id", &advisory.id),
            EvidenceItem::new("package", package),
            EvidenceItem::new("installed_version", &matched.installed_version),
            EvidenceItem::new("affected_range", &advisory.affected),
            EvidenceItem::new(
                "fixed_version",
                advisory.fixed_version.as_deref().unwrap_or("unknown"),
            ),
            EvidenceItem::new("ecosystem", &advisory.ecosystem),
            EvidenceItem::new(
                "actively_exploited",
                if advisory.actively_exploited {
                    "true"
                } else {
                    "false"
                },
            ),
            EvidenceItem::new("feed_status", input.vuln_feed_status),
            EvidenceItem::new(
                "advisory_source",
                advisory.source.as_deref().unwrap_or("feed"),
            ),
            EvidenceItem::new("advisory_summary", &advisory.summary),
        ];
        if let Some(fixed) = &advisory.fixed_version {
            evidence.push(EvidenceItem::new("fixed_hint", fixed));
        }
        if !advisory.aliases.is_empty() {
            evidence.push(EvidenceItem::new("aliases", advisory.aliases.join(", ")));
        }
        outcome.drafts.push(FindingDraft {
            rule_id: rule_id.to_owned(),
            title: format!("{title_prefix}: {package} {}", matched.installed_version),
            summary: format!(
                "Installed package `{package}` version `{}` matches advisory {} ({}). Affected range: `{}`. Fixed version: {}. Feed status: {} ({}).",
                matched.installed_version,
                advisory.id,
                if advisory.actively_exploited {
                    "marked actively exploited"
                } else {
                    "not marked actively exploited"
                },
                advisory.affected,
                advisory.fixed_version.as_deref().unwrap_or("unknown"),
                input.vuln_feed_status,
                if input.vuln_feed_trustworthy {
                    "fresh feed"
                } else {
                    "stale or offline data: confidence reduced"
                }
            ),
            severity,
            confidence,
            source: "vulnerability_matching".to_owned(),
            entity_key,
            correlation_key: format!(
                "vuln|{}|{}",
                package.to_ascii_lowercase(),
                advisory.id
            ),
            evidence,
            remediation: vec![
                advisory
                    .fixed_version
                    .as_ref()
                    .map(|fixed| format!(
                        "Plan an update of {package} to version {fixed} or a later vendor-supported release after validating compatibility."
                    ))
                    .unwrap_or_else(|| {
                        format!(
                            "Check the vendor advisory for {package} and apply a supported update or mitigation."
                        )
                    }),
                "Verify the advisory against a trustworthy vendor source; Sentinel never downloads or installs updates.".to_owned(),
            ],
        });
    }
}

/// Whether any rule's relevant collector is fully successful for the scan.
pub fn coverage_complete_for(rule_id: &str, resolvable: &BTreeSet<String>) -> bool {
    resolvable.contains(rule_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AuthEvent, CollectorError, CollectorOutput, FirewallProfile, FirewallProfileKind,
        FirewallRule, FirewallRuleAction, FirewallRuleDirection, FirewallSnapshot, ServiceState,
        SocketProtocol, SocketState,
    };
    use crate::vulnerability::Advisory;
    use chrono::TimeZone;

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 12, 0, 0)
            .single()
            .expect("valid time")
    }

    fn socket(address: &str, port: u16, process: Option<&str>) -> SocketEntry {
        SocketEntry {
            protocol: SocketProtocol::Tcp,
            local_address: address.parse().expect("addr"),
            local_port: port,
            remote_address: None,
            remote_port: None,
            state: SocketState::Listen,
            pid: process.map(|_| 4242),
            process_name: process.map(str::to_owned),
            is_listening: true,
        }
    }

    fn base_input<'a>(
        sockets: &'a CollectorOutput<Vec<SocketEntry>>,
        baseline: &'a HashMap<String, Value>,
    ) -> DetectionInput<'a> {
        DetectionInput {
            now: fixed_now(),
            sockets: Some(sockets),
            baseline_sockets: baseline,
            sockets_baseline_exists: true,
            sockets_baseline_created: false,
            firewall: None,
            baseline_firewall_rules: empty_set(),
            firewall_baseline_exists: false,
            firewall_baseline_created: false,
            services: None,
            auth_events: None,
            vulnerability_matches: None,
            vuln_feed_trustworthy: false,
            vuln_feed_status: "unavailable",
        }
    }

    fn empty_set() -> &'static HashSet<String> {
        use std::sync::OnceLock;
        static SET: OnceLock<HashSet<String>> = OnceLock::new();
        SET.get_or_init(HashSet::new)
    }

    #[test]
    fn first_run_baseline_creates_no_socket_findings() {
        let sockets = CollectorOutput::success(vec![socket("0.0.0.0", 445, Some("System"))]);
        let baseline = HashMap::new();
        let mut input = base_input(&sockets, &baseline);
        input.sockets_baseline_exists = false;
        input.sockets_baseline_created = true;
        let outcome = detect_all(&input);
        assert!(outcome.drafts.is_empty());
        assert!(outcome.resolvable_rules.is_empty());
    }

    #[test]
    fn new_loopback_listener_is_net001_not_net002() {
        let sockets = CollectorOutput::success(vec![socket("127.0.0.1", 5173, Some("node.exe"))]);
        let baseline = HashMap::from([(
            "tcp|127.0.0.1:80".to_owned(),
            serde_json::json!({"process_name": "old"}),
        )]);
        let outcome = detect_all(&base_input(&sockets, &baseline));
        let rules: Vec<&str> = outcome.drafts.iter().map(|d| d.rule_id.as_str()).collect();
        assert!(rules.contains(&"NET-001"));
        assert!(rules.contains(&"PROC-001"));
        assert!(!rules.contains(&"NET-002"));
        let net001 = outcome
            .drafts
            .iter()
            .find(|d| d.rule_id == "NET-001")
            .unwrap();
        assert_eq!(net001.severity, Severity::Medium);
        assert_eq!(net001.correlation_key, "socket:tcp|127.0.0.1:5173");
        assert!(
            net001
                .evidence
                .iter()
                .any(|e| e.label == "bind_scope" && e.value == "loopback")
        );
    }

    #[test]
    fn non_loopback_listener_is_net002_with_firewall_context_and_missing_ownership_graceful() {
        let sockets = CollectorOutput::success(vec![socket("0.0.0.0", 8080, None)]);
        let baseline = HashMap::from([("tcp|127.0.0.1:80".to_owned(), serde_json::json!({}))]);
        let firewall = CollectorOutput::success(FirewallSnapshot {
            profiles: vec![FirewallProfile {
                profile: FirewallProfileKind::Public,
                enabled: Some(true),
            }],
            rules: Vec::new(),
            rules_complete: false,
        });
        let mut input = base_input(&sockets, &baseline);
        input.firewall = Some(&firewall);
        let outcome = detect_all(&input);
        let net002 = outcome
            .drafts
            .iter()
            .find(|d| d.rule_id == "NET-002")
            .expect("NET-002");
        assert_eq!(net002.severity, Severity::High);
        assert_eq!(net002.confidence, Confidence::Medium);
        assert!(
            net002
                .evidence
                .iter()
                .any(|e| e.label == "firewall_context" && e.value.contains("public enabled"))
        );
        assert!(!outcome.drafts.iter().any(|d| d.rule_id == "PROC-001"));
    }

    #[test]
    fn approved_socket_does_not_trigger() {
        let sockets = CollectorOutput::success(vec![socket("0.0.0.0", 445, Some("System"))]);
        let baseline = HashMap::from([("tcp|0.0.0.0:445".to_owned(), serde_json::json!({}))]);
        let outcome = detect_all(&base_input(&sockets, &baseline));
        assert!(outcome.drafts.is_empty());
        assert!(outcome.resolvable_rules.contains("NET-001"));
        assert!(outcome.resolvable_rules.contains("NET-002"));
    }

    #[test]
    fn partial_or_failed_socket_collection_never_resolves() {
        let sockets = CollectorOutput::partial(
            Vec::new(),
            vec![CollectorError::new("permission_required", "denied")],
        );
        let baseline = HashMap::from([("tcp|0.0.0.0:445".to_owned(), serde_json::json!({}))]);
        let outcome = detect_all(&base_input(&sockets, &baseline));
        assert!(outcome.drafts.is_empty());
        assert!(!outcome.resolvable_rules.contains("NET-001"));
        assert!(!outcome.resolvable_rules.contains("NET-002"));
    }

    #[test]
    fn auth_bursts_aggregate_by_source_and_window_and_correlate_success() {
        let start = fixed_now();
        let mut events = Vec::new();
        for index in 0..5 {
            events.push(AuthEvent {
                timestamp: start + ChronoDuration::seconds(index * 10),
                event_id: 4625,
                kind: AuthEventKind::FailedLogin,
                source: "Security".to_owned(),
                account: Some("CORP\\alice".to_owned()),
                source_ip: Some("203.0.113.9".to_owned()),
                logon_type: Some(3),
                summary: "failed".to_owned(),
            });
        }
        events.push(AuthEvent {
            timestamp: start + ChronoDuration::seconds(50),
            event_id: 4624,
            kind: AuthEventKind::SuccessfulLogin,
            source: "Security".to_owned(),
            account: Some("CORP\\alice".to_owned()),
            source_ip: Some("203.0.113.9".to_owned()),
            logon_type: Some(3),
            summary: "success".to_owned(),
        });
        let output = CollectorOutput::success(events);
        let input = DetectionInput {
            now: start,
            sockets: None,
            baseline_sockets: &HashMap::new(),
            sockets_baseline_exists: false,
            sockets_baseline_created: false,
            firewall: None,
            baseline_firewall_rules: empty_set(),
            firewall_baseline_exists: false,
            firewall_baseline_created: false,
            services: None,
            auth_events: Some(&output),
            vulnerability_matches: None,
            vuln_feed_trustworthy: false,
            vuln_feed_status: "unavailable",
        };
        let outcome = detect_all(&input);
        let auth1: Vec<_> = outcome
            .drafts
            .iter()
            .filter(|d| d.rule_id == "AUTH-001")
            .collect();
        assert_eq!(auth1.len(), 1);
        assert!(auth1[0].summary.contains("5 failed"));
        assert!(
            auth1[0]
                .evidence
                .iter()
                .any(|e| e.label == "source" && e.value == "203.0.x.x")
        );
        assert!(
            auth1[0]
                .evidence
                .iter()
                .any(|e| e.label == "accounts_masked" && e.value == "CORP\\***")
        );
        let auth2 = outcome
            .drafts
            .iter()
            .find(|d| d.rule_id == "AUTH-002")
            .expect("AUTH-002");
        assert_eq!(auth2.confidence, Confidence::Medium);
        assert!(auth2.title.contains("203.0.x.x"));
        assert!(outcome.resolvable_rules.contains("AUTH-001"));
    }

    #[test]
    fn below_threshold_failures_do_not_alert() {
        let start = fixed_now();
        let events = (0..4)
            .map(|index| AuthEvent {
                timestamp: start + ChronoDuration::seconds(index),
                event_id: 4625,
                kind: AuthEventKind::FailedLogin,
                source: "Security".to_owned(),
                account: None,
                source_ip: Some("192.168.1.5".to_owned()),
                logon_type: Some(3),
                summary: "failed".to_owned(),
            })
            .collect();
        let output = CollectorOutput::success(events);
        let input = DetectionInput {
            now: start,
            sockets: None,
            baseline_sockets: &HashMap::new(),
            sockets_baseline_exists: false,
            sockets_baseline_created: false,
            firewall: None,
            baseline_firewall_rules: empty_set(),
            firewall_baseline_exists: false,
            firewall_baseline_created: false,
            services: None,
            auth_events: Some(&output),
            vulnerability_matches: None,
            vuln_feed_trustworthy: false,
            vuln_feed_status: "unavailable",
        };
        assert!(detect_all(&input).drafts.is_empty());
    }

    #[test]
    fn firewall_disabled_and_new_permissive_rule_rules() {
        let rules = vec![
            FirewallRule {
                name: "Allow-Test".to_owned(),
                display_name: Some("Allow Test".to_owned()),
                direction: FirewallRuleDirection::Inbound,
                action: FirewallRuleAction::Allow,
                enabled: true,
                profiles: vec![FirewallProfileKind::Public],
                local_ports: Some("3389".to_owned()),
                protocol: Some("TCP".to_owned()),
                program: None,
            },
            FirewallRule {
                name: "Block-Test".to_owned(),
                display_name: None,
                direction: FirewallRuleDirection::Inbound,
                action: FirewallRuleAction::Block,
                enabled: true,
                profiles: vec![FirewallProfileKind::Public],
                local_ports: None,
                protocol: None,
                program: None,
            },
        ];
        let firewall = CollectorOutput::success(FirewallSnapshot {
            profiles: vec![
                FirewallProfile {
                    profile: FirewallProfileKind::Public,
                    enabled: Some(false),
                },
                FirewallProfile {
                    profile: FirewallProfileKind::Domain,
                    enabled: Some(true),
                },
            ],
            rules,
            rules_complete: true,
        });
        let baseline_rules = HashSet::from(["firewall_rule|Existing".to_owned()]);
        let input = DetectionInput {
            now: fixed_now(),
            sockets: None,
            baseline_sockets: &HashMap::new(),
            sockets_baseline_exists: false,
            sockets_baseline_created: false,
            firewall: Some(&firewall),
            baseline_firewall_rules: &baseline_rules,
            firewall_baseline_exists: true,
            firewall_baseline_created: false,
            services: None,
            auth_events: None,
            vulnerability_matches: None,
            vuln_feed_trustworthy: false,
            vuln_feed_status: "unavailable",
        };
        let outcome = detect_all(&input);
        assert!(
            outcome
                .drafts
                .iter()
                .any(|d| d.rule_id == "FW-001" && d.entity_key.ends_with("public"))
        );
        assert!(
            outcome
                .drafts
                .iter()
                .any(|d| d.rule_id == "FW-002" && d.entity_key.ends_with("Allow-Test"))
        );
        assert!(
            !outcome
                .drafts
                .iter()
                .any(|d| d.entity_key.ends_with("Block-Test"))
        );
        assert!(outcome.resolvable_rules.contains("FW-002"));
    }

    #[test]
    fn unavailable_rule_enumeration_disables_fw002_findings_and_resolution() {
        let firewall = CollectorOutput::partial(
            FirewallSnapshot {
                profiles: Vec::new(),
                rules: Vec::new(),
                rules_complete: false,
            },
            vec![CollectorError::new(
                "firewall_rule_enumeration_unavailable",
                "rules unavailable",
            )],
        );
        let input = DetectionInput {
            now: fixed_now(),
            sockets: None,
            baseline_sockets: &HashMap::new(),
            sockets_baseline_exists: false,
            sockets_baseline_created: false,
            firewall: Some(&firewall),
            baseline_firewall_rules: empty_set(),
            firewall_baseline_exists: true,
            firewall_baseline_created: false,
            services: None,
            auth_events: None,
            vulnerability_matches: None,
            vuln_feed_trustworthy: false,
            vuln_feed_status: "unavailable",
        };
        let outcome = detect_all(&input);
        assert!(!outcome.resolvable_rules.contains("FW-002"));
        assert!(!outcome.resolvable_rules.contains("FW-001"));
    }

    #[test]
    fn stopped_critical_service_triggers_sys001_only() {
        let services = CollectorOutput::success(vec![
            ServiceState {
                name: "MpsSvc".to_owned(),
                display_name: None,
                state: ServiceRunState::Stopped,
                is_critical: true,
            },
            ServiceState {
                name: "BFE".to_owned(),
                display_name: None,
                state: ServiceRunState::Running,
                is_critical: true,
            },
        ]);
        let input = DetectionInput {
            now: fixed_now(),
            sockets: None,
            baseline_sockets: &HashMap::new(),
            sockets_baseline_exists: false,
            sockets_baseline_created: false,
            firewall: None,
            baseline_firewall_rules: empty_set(),
            firewall_baseline_exists: false,
            firewall_baseline_created: false,
            services: Some(&services),
            auth_events: None,
            vulnerability_matches: None,
            vuln_feed_trustworthy: false,
            vuln_feed_status: "unavailable",
        };
        let outcome = detect_all(&input);
        assert_eq!(outcome.drafts.len(), 1);
        assert_eq!(outcome.drafts[0].rule_id, "SYS-001");
        assert_eq!(outcome.drafts[0].severity, Severity::High);
    }

    fn vuln_match(severity: Severity, exploited: bool, id: &str) -> VulnerabilityMatch {
        VulnerabilityMatch {
            advisory: Advisory {
                id: id.to_owned(),
                aliases: vec!["GHSA-x".to_owned()],
                ecosystem: "windows".to_owned(),
                package: "Example App".to_owned(),
                affected: "< 2.0.0".to_owned(),
                fixed_version: Some("2.0.0".to_owned()),
                severity,
                actively_exploited: exploited,
                summary: "summary".to_owned(),
                published: None,
                modified: None,
                source: Some("fixture".to_owned()),
            },
            software: crate::model::InstalledSoftware {
                name: "Example App".to_owned(),
                version: Some("1.5.0".to_owned()),
                publisher: None,
                architecture: Some("x64".to_owned()),
                source: crate::model::SoftwareSource::WindowsRegistry64,
            },
            installed_version: "1.5.0".to_owned(),
        }
    }

    #[test]
    fn vulnerability_rules_map_critical_exploited_and_high_and_require_trust_for_resolution() {
        let matches = vec![
            vuln_match(Severity::Critical, true, "CVE-2026-1"),
            vuln_match(Severity::High, false, "CVE-2026-2"),
        ];
        let stale_input = DetectionInput {
            now: fixed_now(),
            sockets: None,
            baseline_sockets: &HashMap::new(),
            sockets_baseline_exists: false,
            sockets_baseline_created: false,
            firewall: None,
            baseline_firewall_rules: empty_set(),
            firewall_baseline_exists: false,
            firewall_baseline_created: false,
            services: None,
            auth_events: None,
            vulnerability_matches: Some(&matches),
            vuln_feed_trustworthy: false,
            vuln_feed_status: "stale_cache",
        };
        let stale = detect_all(&stale_input);
        assert!(
            stale
                .drafts
                .iter()
                .any(|d| d.rule_id == "VULN-001" && d.severity == Severity::Critical)
        );
        assert!(
            stale
                .drafts
                .iter()
                .any(|d| d.rule_id == "VULN-002" && d.severity == Severity::High)
        );
        assert!(
            stale
                .drafts
                .iter()
                .all(|d| d.confidence == Confidence::Medium)
        );
        assert!(!stale.resolvable_rules.contains("VULN-001"));

        let mut fresh_input = stale_input;
        fresh_input.vuln_feed_trustworthy = true;
        fresh_input.vuln_feed_status = "fresh";
        let fresh = detect_all(&fresh_input);
        assert!(fresh.resolvable_rules.contains("VULN-001"));
        assert!(fresh.resolvable_rules.contains("VULN-002"));
        assert!(
            fresh
                .drafts
                .iter()
                .all(|d| d.confidence == Confidence::High)
        );
        assert!(fresh.drafts.iter().any(|d| {
            d.evidence
                .iter()
                .any(|e| e.label == "fixed_version" && e.value == "2.0.0")
        }));
    }
}
