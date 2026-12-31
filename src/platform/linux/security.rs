//! Ubuntu security telemetry collectors.
//!
//! Parsing lives in [`crate::platform::linuxfmt`]; this module performs the
//! read-only filesystem access and maps failures to explicit coverage
//! statuses:
//!
//! - Auth events read `/var/log/auth.log` sshd lines. Missing files report
//!   `unsupported` (journal ingestion is a documented future source, never a
//!   silent fallback); restricted files report `permission_required`.
//! - Firewall state reads `/etc/ufw/ufw.conf` (`ENABLE=`) and user rule
//!   tuples from `/etc/ufw/user.rules`. Sentinel never invokes ufw/iptables or
//!   changes firewall state.
//! - Service state derives critical daemon presence from the `/proc`
//!   inventory; unseen units report `unknown`, never a confident `stopped`.
//! - Windows Defender telemetry is Windows-only and reports `unsupported`.

use std::fs;
use std::io;
use std::path::Path;

use chrono::Utc;

use crate::model::{
    AuthEvent, CollectorError, CollectorOutput, CollectorStatus, DefenderStatus, FirewallProfile,
    FirewallProfileKind, FirewallSnapshot, ServiceState,
};
use crate::platform::linuxfmt::{
    MAX_AUTH_EVENTS, MAX_FILE_BYTES, parse_auth_log, parse_ufw_conf, parse_ufw_rules,
    service_states_from_names,
};

pub(super) fn collect_auth_events(path: &Path) -> CollectorOutput<Vec<AuthEvent>> {
    match read_bounded(path) {
        Ok(content) => {
            let parsed = parse_auth_log(&content, Utc::now());
            let mut errors = Vec::new();
            if parsed.malformed > 0 {
                errors.push(CollectorError::new(
                    "auth_log_parse_partial",
                    format!(
                        "{} sshd log line(s) could not be interpreted and were skipped",
                        parsed.malformed
                    ),
                ));
            }
            if parsed.events.len() >= MAX_AUTH_EVENTS {
                errors.push(CollectorError::new(
                    "auth_event_window_truncated",
                    format!("auth log parse capped at the most recent {MAX_AUTH_EVENTS} events"),
                ));
            }
            if errors.is_empty() {
                CollectorOutput::success(parsed.events)
            } else {
                CollectorOutput::partial(parsed.events, errors)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => CollectorOutput::unsupported(
            "authentication log source unavailable (expected /var/log/auth.log); systemd journal ingestion is a documented future source, so SSH auth coverage is incomplete rather than clean",
        ),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            CollectorOutput::permission_required(
                "permission_required",
                format!(
                    "cannot read {}: access denied (adm group membership is typically required)",
                    path.display()
                ),
            )
        }
        Err(err) => CollectorOutput::failed(
            "auth_log_unreadable",
            format!("cannot read {}: {err}", path.display()),
        ),
    }
}

pub(super) fn collect_firewall(
    conf_path: &Path,
    rules_path: &Path,
) -> CollectorOutput<FirewallSnapshot> {
    let mut errors = Vec::new();
    let mut data = FirewallSnapshot::default();
    let mut permission_denied = false;

    match read_bounded(conf_path) {
        Ok(content) => {
            if let Some(enabled) = parse_ufw_conf(&content) {
                data.profiles.push(FirewallProfile {
                    profile: FirewallProfileKind::Ufw,
                    enabled: Some(enabled),
                });
            } else {
                errors.push(CollectorError::new(
                    "ufw_status_unavailable",
                    "/etc/ufw/ufw.conf was readable but contained no ENABLE setting; firewall profile state is unknown",
                ));
            }
        }
        Err(err) => {
            if err.kind() == io::ErrorKind::PermissionDenied {
                permission_denied = true;
            }
            errors.push(CollectorError::new(
                if err.kind() == io::ErrorKind::PermissionDenied {
                    "permission_required"
                } else {
                    "ufw_status_unavailable"
                },
                format!("cannot read {}: {err}", conf_path.display()),
            ));
        }
    }

    match read_bounded(rules_path) {
        Ok(content) => {
            let parsed = parse_ufw_rules(&content);
            data.rules = parsed.rules;
            data.rules_complete = parsed.malformed == 0;
            if parsed.malformed > 0 {
                errors.push(CollectorError::new(
                    "ufw_rule_parse_partial",
                    format!(
                        "{} ufw tuple rule(s) could not be parsed and were skipped; FW-002 coverage is incomplete",
                        parsed.malformed
                    ),
                ));
            }
        }
        Err(err) => {
            if err.kind() == io::ErrorKind::PermissionDenied {
                permission_denied = true;
            }
            errors.push(CollectorError::new(
                if err.kind() == io::ErrorKind::PermissionDenied {
                    "permission_required"
                } else {
                    "ufw_rule_enumeration_unavailable"
                },
                format!(
                    "cannot read {}: {err}; FW-002 is not evaluated",
                    rules_path.display()
                ),
            ));
        }
    }

    let profile_read = !data.profiles.is_empty();
    let status = if profile_read && data.rules_complete && errors.is_empty() {
        CollectorStatus::Success
    } else if profile_read || data.rules_complete {
        CollectorStatus::Partial
    } else if permission_denied {
        CollectorStatus::PermissionRequired
    } else {
        CollectorStatus::Failed
    };

    CollectorOutput {
        status,
        data,
        errors,
    }
}

pub(super) fn collect_services(proc_root: &Path) -> CollectorOutput<Vec<ServiceState>> {
    let processes = super::processes::collect_processes(proc_root);
    let states = service_states_from_names(
        &processes
            .data
            .iter()
            .map(|process| process.name.clone())
            .collect::<Vec<_>>(),
    );
    match processes.status {
        CollectorStatus::Success => CollectorOutput::success(states),
        CollectorStatus::PermissionRequired => CollectorOutput::partial(
            states,
            vec![CollectorError::new(
                "permission_required",
                "process inventory was permission-limited; service presence is incomplete",
            )],
        ),
        CollectorStatus::Failed => CollectorOutput::failed(
            "service_state_unavailable",
            "service presence cannot be derived because the process inventory failed",
        ),
        _ => CollectorOutput::partial(
            states,
            vec![CollectorError::new(
                "service_state_degraded",
                "process inventory was incomplete; service presence may be missing entries",
            )],
        ),
    }
}

pub(super) fn collect_defender() -> CollectorOutput<DefenderStatus> {
    CollectorOutput::unsupported(
        "Windows Defender status telemetry is Windows-only; Defender coverage is unavailable on Ubuntu rather than clean",
    )
}

fn read_bounded(path: &Path) -> io::Result<String> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_FILE_BYTES as u64 {
        return Err(io::Error::other("file exceeds the size limit"));
    }
    fs::read_to_string(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CollectorStatus;

    fn fixtures_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/linux")
    }

    #[test]
    fn missing_auth_log_is_unsupported_not_clean() {
        let dir = tempfile::tempdir().expect("temp dir");
        let output = collect_auth_events(&dir.path().join("missing-auth.log"));
        assert_eq!(output.status, CollectorStatus::Unsupported);
        assert_eq!(output.errors[0].code, "unsupported");
    }

    #[test]
    fn missing_ufw_sources_report_incomplete_rules_and_profile() {
        let dir = tempfile::tempdir().expect("temp dir");
        let output = collect_firewall(
            &dir.path().join("missing-ufw.conf"),
            &dir.path().join("missing-user.rules"),
        );
        assert_eq!(output.status, CollectorStatus::Failed);
        assert!(output.data.profiles.is_empty());
        assert!(!output.data.rules_complete);
        assert_eq!(output.errors.len(), 2);
    }

    #[test]
    fn fixture_backed_collectors_succeed() {
        let fixtures = fixtures_root();
        let firewall = collect_firewall(
            &fixtures.join("ufw").join("ufw.conf"),
            &fixtures.join("ufw").join("user.rules"),
        );
        assert_eq!(
            firewall.status,
            CollectorStatus::Success,
            "{:?}",
            firewall.errors
        );
        assert_eq!(firewall.data.profiles.len(), 1);
        assert_eq!(firewall.data.profiles[0].profile, FirewallProfileKind::Ufw);
        assert_eq!(firewall.data.profiles[0].enabled, Some(true));
        assert!(firewall.data.rules_complete);
        assert_eq!(firewall.data.rules.len(), 4);

        let auth = collect_auth_events(&fixtures.join("auth.log"));
        assert_eq!(auth.status, CollectorStatus::Success, "{:?}", auth.errors);
        assert_eq!(auth.data.len(), 3);
    }
}
