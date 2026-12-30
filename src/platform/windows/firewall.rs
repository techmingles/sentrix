//! Windows firewall rule enumeration (read-only).
//!
//! Rule metadata is obtained by running
//! `netsh advfirewall firewall show rule name=all verbose` and parsing its
//! bounded text output. The invocation never modifies firewall state. The
//! parser understands the English output labels; other locales or an empty
//! dump degrade to explicit `rules_complete = false` coverage instead of an
//! empty successful result.
//!
//! Output size is capped, and the dump runs inside the scan engine's
//! per-collector timeout, so a hanging `netsh` cannot stall a scan.

use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};

use crate::model::{
    FirewallProfileKind, FirewallRule, FirewallRuleAction, FirewallRuleDirection, clean_text,
};

/// Maximum bytes accepted from the `netsh` rule dump.
pub const MAX_RULE_DUMP_BYTES: usize = 4 * 1024 * 1024;
/// Maximum rules kept from one dump.
pub const MAX_RULES: usize = 8192;

/// Result of parsing a `netsh` rule dump.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedRules {
    /// Fully parsed rules.
    pub rules: Vec<FirewallRule>,
    /// Number of `Rule Name:` blocks found in the dump.
    pub blocks: usize,
    /// Blocks skipped because required fields were missing or unrecognized.
    pub malformed: usize,
}

/// Outcome of a bounded rule enumeration attempt.
#[derive(Debug, Clone, Default)]
pub struct RulesOutcome {
    /// Enumerated rules.
    pub rules: Vec<FirewallRule>,
    /// Whether enumeration is considered complete for detection purposes.
    pub complete: bool,
    /// Sanitized collector errors as `(code, summary)` pairs.
    pub errors: Vec<(String, String)>,
}

/// Parse a `netsh advfirewall firewall show rule name=all verbose` dump.
pub(crate) fn parse_netsh_rules(input: &str) -> ParsedRules {
    let mut parsed = ParsedRules::default();
    let mut seen_names: HashMap<String, usize> = HashMap::new();
    let mut current: Option<RuleDraft> = None;

    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches(['\r']);
        if line.trim().chars().all(|ch| ch == '-') && line.trim().len() >= 3 {
            // Separator between rule blocks.
            continue;
        }
        let Some((key, value)) = split_field(line) else {
            continue;
        };
        match key {
            "Rule Name" => {
                finalize(current.take(), &mut parsed);
                let name = clean_text(value, 256);
                if name.is_empty() {
                    parsed.malformed += 1;
                    current = None;
                } else {
                    let count = seen_names.entry(name.clone()).or_insert(0);
                    *count += 1;
                    let stable_name = if *count == 1 {
                        name
                    } else {
                        format!("{name}#{count}")
                    };
                    current = Some(RuleDraft {
                        name: stable_name,
                        ..RuleDraft::default()
                    });
                }
            }
            "Enabled" => {
                if let Some(draft) = current.as_mut() {
                    draft.enabled = match value.trim().to_ascii_lowercase().as_str() {
                        "yes" | "true" | "1" => Some(true),
                        "no" | "false" | "0" => Some(false),
                        _ => None,
                    };
                }
            }
            "Direction" => {
                if let Some(draft) = current.as_mut() {
                    draft.direction = match value.trim().to_ascii_lowercase().as_str() {
                        "in" | "inbound" => Some(FirewallRuleDirection::Inbound),
                        "out" | "outbound" => Some(FirewallRuleDirection::Outbound),
                        _ => None,
                    };
                }
            }
            "Action" => {
                if let Some(draft) = current.as_mut() {
                    draft.action = match value.trim().to_ascii_lowercase().as_str() {
                        "allow" => Some(FirewallRuleAction::Allow),
                        "block" => Some(FirewallRuleAction::Block),
                        _ => None,
                    };
                }
            }
            "Profiles" => {
                if let Some(draft) = current.as_mut() {
                    draft.profiles = parse_profiles(value.trim());
                }
            }
            "Protocol" => {
                if let Some(draft) = current.as_mut() {
                    draft.protocol = optional_any(value.trim(), 16);
                }
            }
            "LocalPort" => {
                if let Some(draft) = current.as_mut() {
                    draft.local_ports = optional_any(value.trim(), 128);
                }
            }
            "Program" => {
                if let Some(draft) = current.as_mut() {
                    draft.program = optional_any(value.trim(), 512);
                }
            }
            _ => {}
        }
    }
    finalize(current.take(), &mut parsed);
    parsed.rules.truncate(MAX_RULES);
    parsed
}

#[derive(Default)]
struct RuleDraft {
    name: String,
    enabled: Option<bool>,
    direction: Option<FirewallRuleDirection>,
    action: Option<FirewallRuleAction>,
    profiles: Vec<FirewallProfileKind>,
    protocol: Option<String>,
    local_ports: Option<String>,
    program: Option<String>,
}

fn finalize(draft: Option<RuleDraft>, parsed: &mut ParsedRules) {
    let Some(draft) = draft else {
        return;
    };
    parsed.blocks += 1;
    let Some(enabled) = draft.enabled else {
        parsed.malformed += 1;
        return;
    };
    let (Some(direction), Some(action)) = (draft.direction, draft.action) else {
        parsed.malformed += 1;
        return;
    };
    if draft.name.is_empty() {
        parsed.malformed += 1;
        return;
    }
    parsed.rules.push(FirewallRule {
        name: draft.name.clone(),
        display_name: Some(draft.name),
        direction,
        action,
        enabled,
        profiles: draft.profiles,
        local_ports: draft.local_ports,
        protocol: draft.protocol,
        program: draft.program,
    });
}

fn split_field(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once(':')?;
    Some((key.trim(), value))
}

fn optional_any(value: &str, max_chars: usize) -> Option<String> {
    let lowered = value.trim().to_ascii_lowercase();
    if lowered.is_empty() || lowered == "any" || lowered == "n/a" {
        return None;
    }
    let cleaned = clean_text(value, max_chars);
    (!cleaned.is_empty()).then_some(cleaned)
}

fn parse_profiles(value: &str) -> Vec<FirewallProfileKind> {
    let lowered = value.trim().to_ascii_lowercase();
    if lowered.is_empty() || lowered == "any" || lowered == "all" || lowered == "n/a" {
        return vec![
            FirewallProfileKind::Domain,
            FirewallProfileKind::Private,
            FirewallProfileKind::Public,
        ];
    }
    let mut profiles = Vec::new();
    for token in lowered.split([',', ';']) {
        match token.trim() {
            "domain" => profiles.push(FirewallProfileKind::Domain),
            "private" | "standard" => profiles.push(FirewallProfileKind::Private),
            "public" => profiles.push(FirewallProfileKind::Public),
            _ => {}
        }
    }
    profiles.sort_by_key(|kind| kind.as_str());
    profiles.dedup();
    profiles
}

/// Read at most `limit` bytes from a reader, detecting overflow.
fn read_bounded(mut reader: impl Read, limit: usize) -> Result<String, String> {
    let mut buffer = vec![0u8; 8192];
    let mut out: Vec<u8> = Vec::new();
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buffer[..n]);
                if out.len() > limit {
                    return Err("rule dump exceeded the size limit".to_owned());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("rule dump could not be read: {}", err.kind())),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Enumerate firewall rules with a bounded `netsh` invocation.
///
/// Returns rules plus a completeness flag, or error metadata as
/// `(error code, sanitized summary)` pairs for reporting as collector errors.
pub(super) fn collect_firewall_rules() -> RulesOutcome {
    let spawn = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "show",
            "rule",
            "name=all",
            "verbose",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match spawn {
        Ok(child) => child,
        Err(_) => {
            let outcome = RulesOutcome {
                rules: Vec::new(),
                complete: false,
                errors: Vec::new(),
            };
            return outcome.with_error(
                "firewall_rule_enumeration_unavailable",
                "netsh could not be started to read firewall rule metadata; FW-002 is not evaluated",
            );
        }
    };
    let pipe = child.stdout.take();
    let text = match pipe {
        Some(stdout) => read_bounded(stdout, MAX_RULE_DUMP_BYTES),
        None => Err("rule dump pipe unavailable".to_owned()),
    };
    // Always reap the child; a size-limit abort kills it explicitly.
    if text.is_err() {
        let _ = child.kill();
    }
    let _ = child.wait();
    let text = match text {
        Ok(text) => text,
        Err(reason) => {
            return RulesOutcome::incomplete(
                "firewall_rule_dump_unavailable",
                format!("firewall rule dump could not be read ({reason}); FW-002 is not evaluated"),
            );
        }
    };

    let parsed = parse_netsh_rules(&text);
    if parsed.blocks == 0 {
        return RulesOutcome::incomplete(
            "firewall_rule_enumeration_unavailable",
            "netsh rule output could not be parsed (empty dump or unsupported locale); FW-002 is not evaluated".to_owned(),
        );
    }
    if parsed.malformed > 0 {
        let mut outcome = RulesOutcome {
            rules: parsed.rules,
            complete: false,
            errors: Vec::new(),
        };
        outcome.errors.push((
            "firewall_rule_parse_partial".to_owned(),
            format!(
                "{} firewall rule block(s) could not be parsed and were skipped; rule coverage is incomplete",
                parsed.malformed
            ),
        ));
        return outcome;
    }
    RulesOutcome {
        rules: parsed.rules,
        complete: true,
        errors: Vec::new(),
    }
}

impl RulesOutcome {
    fn incomplete(code: &str, summary: String) -> Self {
        Self {
            rules: Vec::new(),
            complete: false,
            errors: vec![(code.to_owned(), summary)],
        }
    }

    fn with_error(mut self, code: &str, summary: &str) -> Self {
        self.errors.push((code.to_owned(), summary.to_owned()));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUMP: &str = include_str!("../../../tests/fixtures/windows/netsh_firewall_rules.txt");

    #[test]
    fn fixture_parses_rules_fields_and_profiles() {
        let parsed = parse_netsh_rules(DUMP);
        assert_eq!(parsed.blocks, 4);
        assert_eq!(parsed.malformed, 0);
        assert_eq!(parsed.rules.len(), 4);

        let web = &parsed.rules[0];
        assert_eq!(web.name, "Allow-Web-Dev");
        assert!(web.enabled);
        assert_eq!(web.direction, FirewallRuleDirection::Inbound);
        assert_eq!(web.action, FirewallRuleAction::Allow);
        assert_eq!(web.profiles.len(), 1);
        assert_eq!(web.profiles[0], FirewallProfileKind::Public);
        assert_eq!(web.local_ports.as_deref(), Some("8080"));
        assert_eq!(web.protocol.as_deref(), Some("TCP"));
        assert_eq!(
            web.program.as_deref(),
            Some("C:\\apps\\webserver\\bin\\serve.exe")
        );

        // The duplicate rule name keeps a stable, distinct identity.
        let outbound = &parsed.rules[1];
        assert_eq!(outbound.name, "Allow-Web-Dev#2");
        assert_eq!(outbound.direction, FirewallRuleDirection::Outbound);
        assert_eq!(outbound.action, FirewallRuleAction::Block);
        assert_eq!(
            outbound.profiles,
            vec![FirewallProfileKind::Domain, FirewallProfileKind::Private]
        );
        assert_eq!(outbound.local_ports, None);
        assert_eq!(outbound.program, None);

        // Disabled inbound allow rules are still recorded; detection decides.
        let disabled = &parsed.rules[2];
        assert!(!disabled.enabled);
        assert_eq!(disabled.profiles.len(), 3);
        assert_eq!(disabled.protocol.as_deref(), Some("UDP"));
        assert_eq!(disabled.local_ports.as_deref(), Some("3389"));

        // Inbound block rules are retained and never treated as permissive.
        let block = &parsed.rules[3];
        assert_eq!(block.name, "Block-Suspicious-In");
        assert_eq!(block.direction, FirewallRuleDirection::Inbound);
        assert_eq!(block.action, FirewallRuleAction::Block);
        assert_eq!(block.profiles, vec![FirewallProfileKind::Domain]);
        assert_eq!(block.local_ports.as_deref(), Some("4444"));
        assert_eq!(block.program, None);
    }

    #[test]
    fn missing_required_fields_count_as_malformed_blocks() {
        let dump = "Rule Name:  Broken\nEnabled:  Yes\nDirection:  In\n\nRule Name:  Good\nEnabled:  Yes\nDirection:  In\nAction:  Allow\nProfiles:  Public\n";
        let parsed = parse_netsh_rules(dump);
        assert_eq!(parsed.blocks, 2);
        assert_eq!(parsed.malformed, 1);
        assert_eq!(parsed.rules.len(), 1);
        assert_eq!(parsed.rules[0].name, "Good");
    }

    #[test]
    fn unrecognized_locale_or_empty_dump_has_no_blocks() {
        assert_eq!(parse_netsh_rules("").blocks, 0);
        let localized = "Regelname:  Web\nAktiviert:  Ja\n";
        let parsed = parse_netsh_rules(localized);
        assert_eq!(parsed.blocks, 0);
        assert!(parsed.rules.is_empty());
    }

    #[test]
    fn profile_tokens_map_any_private_and_unknowns() {
        let mut profiles = parse_profiles("Any");
        assert_eq!(profiles.len(), 3);
        profiles = parse_profiles("Domain,Public");
        assert_eq!(
            profiles,
            vec![FirewallProfileKind::Domain, FirewallProfileKind::Public]
        );
        assert!(parse_profiles("CustomGroup").is_empty());
        assert_eq!(parse_profiles("N/A").len(), 3);
    }

    #[test]
    fn bounded_reader_rejects_oversized_input() {
        let oversize = "x".repeat(MAX_RULE_DUMP_BYTES + 16);
        let err = read_bounded(oversize.as_bytes(), MAX_RULE_DUMP_BYTES);
        assert!(err.is_err());
        let ok = read_bounded(b"Rule Name: fine".as_slice(), MAX_RULE_DUMP_BYTES);
        assert!(ok.is_ok());
    }
}
