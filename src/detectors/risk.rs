//! Transparent, explainable risk scoring for findings and incidents.
//!
//! The score is an ordinal prioritization aid on a 0–100 scale, not a
//! probability of compromise. Severity and risk score remain distinct fields.

use crate::model::{Confidence, FindingRecord, RiskAssessment, RiskFactor, Severity};

/// Compute the base score for a severity.
pub const fn severity_base_score(severity: Severity) -> i32 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 10,
        Severity::Medium => 35,
        Severity::High => 60,
        Severity::Critical => 85,
    }
}

/// Assess an incident from its active (non-resolved, non-suppressed) findings.
pub fn assess_incident(
    findings: &[FindingRecord],
    coverage_complete: bool,
    coverage_warning: impl Into<String>,
) -> RiskAssessment {
    let active: Vec<&FindingRecord> = findings
        .iter()
        .filter(|finding| {
            !matches!(
                finding.status,
                crate::model::FindingStatus::Resolved | crate::model::FindingStatus::Suppressed
            )
        })
        .collect();

    if active.is_empty() {
        return RiskAssessment {
            score: 0,
            confidence: Confidence::Low,
            factors: vec![RiskFactor {
                description: "No active findings in this incident".to_owned(),
                points: 0,
            }],
            coverage_warning: (!coverage_complete).then(|| coverage_warning.into()),
        };
    }

    let highest = active
        .iter()
        .map(|finding| finding.severity)
        .max()
        .unwrap_or(Severity::Info);
    let base = severity_base_score(highest);
    let mut factors = vec![RiskFactor {
        description: format!("Base score from highest active severity ({highest})"),
        points: base,
    }];
    let mut score = base;

    let mut distinct_rules: Vec<&str> = active.iter().map(|f| f.rule_id.as_str()).collect();
    distinct_rules.sort_unstable();
    distinct_rules.dedup();
    let extra_rules = distinct_rules.len().saturating_sub(1);
    if extra_rules > 0 {
        // Cap the correlated-rule bonus so correlated evidence is never double-counted.
        let bonus = (extra_rules as i32 * 5).min(10);
        score += bonus;
        factors.push(RiskFactor {
            description: format!(
                "Correlated evidence across {} distinct rules (capped at +10)",
                distinct_rules.len()
            ),
            points: bonus,
        });
    }

    if distinct_rules.contains(&"NET-002") {
        score += 10;
        factors.push(RiskFactor {
            description:
                "Listening socket bound beyond loopback (firewall state may reduce exposure)"
                    .to_owned(),
            points: 10,
        });
    }
    if distinct_rules.contains(&"VULN-001") {
        score += 10;
        factors.push(RiskFactor {
            description:
                "Advisory reports active exploitation against a critical vulnerable version"
                    .to_owned(),
            points: 10,
        });
    }
    if distinct_rules.contains(&"FW-001") && distinct_rules.contains(&"NET-002") {
        score += 5;
        factors.push(RiskFactor {
            description: "Non-loopback listener combined with a disabled firewall profile"
                .to_owned(),
            points: 5,
        });
    }

    let score = score.clamp(0, 100) as u8;

    let mut confidence = active
        .iter()
        .map(|finding| finding.confidence)
        .max()
        .unwrap_or(Confidence::Low);
    let mut coverage_warning_out = None;
    if !coverage_complete {
        confidence = confidence.lowered();
        let warning = coverage_warning.into();
        factors.push(RiskFactor {
            description: format!(
                "Incomplete collector coverage: score was not increased; confidence reduced ({warning})"
            ),
            points: 0,
        });
        coverage_warning_out = Some(warning);
    }

    RiskAssessment {
        score,
        confidence,
        factors,
        coverage_warning: coverage_warning_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FindingStatus, Severity};
    use chrono::Utc;

    fn finding(rule_id: &str, severity: Severity, confidence: Confidence) -> FindingRecord {
        FindingRecord {
            id: 1,
            fingerprint: "f".repeat(64),
            rule_id: rule_id.to_owned(),
            title: "t".to_owned(),
            summary: "s".to_owned(),
            severity,
            confidence,
            source: "test".to_owned(),
            entity_key: "e".to_owned(),
            status: FindingStatus::Open,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            resolved_at: None,
            evidence: Vec::new(),
            remediation: Vec::new(),
            risk_score: 0,
            risk_factors: Vec::new(),
            risk_confidence: confidence,
            incident_id: "INC-test".to_owned(),
            correlation_key: "c".to_owned(),
            last_notified_at: None,
            suppression_reason: None,
            suppressed_until: None,
        }
    }

    #[test]
    fn single_medium_finding_scores_base() {
        let result = assess_incident(
            &[finding("NET-001", Severity::Medium, Confidence::High)],
            true,
            "",
        );
        assert_eq!(result.score, 35);
        assert_eq!(result.confidence, Confidence::High);
        assert_eq!(result.factors[0].points, 35);
    }

    #[test]
    fn correlated_socket_findings_are_capped_not_double_counted() {
        let findings = vec![
            finding("NET-001", Severity::Medium, Confidence::High),
            finding("NET-002", Severity::High, Confidence::High),
            finding("PROC-001", Severity::Medium, Confidence::High),
        ];
        let result = assess_incident(&findings, true, "");
        // 60 base + 10 correlated bonus (3 rules -> 2 extra -> 10 capped) + 10 NET-002 = 80.
        assert_eq!(result.score, 80);
        assert!(
            result
                .factors
                .iter()
                .any(|f| f.description.contains("capped"))
        );
    }

    #[test]
    fn incomplete_coverage_lowers_confidence_not_score() {
        let complete = assess_incident(
            &[finding("NET-002", Severity::High, Confidence::High)],
            true,
            "",
        );
        let incomplete = assess_incident(
            &[finding("NET-002", Severity::High, Confidence::High)],
            false,
            "socket collector failed",
        );
        assert_eq!(complete.score, incomplete.score);
        assert_eq!(incomplete.confidence, Confidence::Medium);
        assert!(incomplete.coverage_warning.is_some());
        assert!(incomplete.factors.iter().any(|f| f.points == 0));
    }

    #[test]
    fn suppressed_findings_do_not_contribute() {
        let mut suppressed = finding("NET-002", Severity::High, Confidence::High);
        suppressed.status = FindingStatus::Suppressed;
        let result = assess_incident(
            &[
                suppressed,
                finding("NET-001", Severity::Medium, Confidence::Medium),
            ],
            true,
            "",
        );
        assert_eq!(result.score, 35);
    }
}
