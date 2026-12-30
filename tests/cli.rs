//! End-to-end CLI tests against the compiled `sentinel` binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sentinel() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sentinel"));
    command
        .env_remove("SENTINEL_CONFIG")
        .env_remove("SENTINEL_LOG")
        .env_remove("SENTINEL_TELEGRAM_BOT_TOKEN")
        .env_remove("SENTINEL_TELEGRAM_CHAT_ID");
    command
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_config(dir: &Path, extra: &str) -> PathBuf {
    let db = dir.join("sentinel.sqlite3");
    let db = db.to_string_lossy().replace('\\', "/");
    let content =
        format!("[general]\ndevice_name = \"cli-test\"\ndatabase_path = \"{db}\"\n{extra}");
    let path = dir.join("sentinel.toml");
    fs::write(&path, content).expect("write test config");
    path
}

fn run_with_config(config: &Path, extra_args: &[&str]) -> Output {
    sentinel()
        .arg("--config")
        .arg(config)
        .args(extra_args)
        .output()
        .expect("run sentinel")
}

#[test]
fn help_lists_all_commands_and_config_option() {
    let output = sentinel().arg("--help").output().expect("run sentinel");
    assert!(output.status.success());
    let text = stdout(&output);
    for expected in [
        "run",
        "scan",
        "report",
        "inventory",
        "doctor",
        "version",
        "--config",
    ] {
        assert!(text.contains(expected), "help missing {expected}:\n{text}");
    }
}

#[test]
fn cli_definition_is_consistent() {
    use clap::CommandFactory;
    sentinel::cli::Cli::command().debug_assert();
}

#[test]
fn version_flag_and_subcommand_print_metadata() {
    let expected_version = format!("sentinel {}", env!("CARGO_PKG_VERSION"));

    let flag = sentinel().arg("--version").output().expect("run sentinel");
    assert!(flag.status.success());
    assert!(stdout(&flag).contains(&expected_version));

    let subcommand = sentinel().arg("version").output().expect("run sentinel");
    assert!(subcommand.status.success());
    let text = stdout(&subcommand);
    assert!(text.contains(&expected_version), "got: {text}");
    assert!(text.contains("target:"), "got: {text}");
    assert!(text.contains("profile:"), "got: {text}");
}

#[test]
fn doctor_succeeds_with_valid_config() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "");

    let output = run_with_config(&config, &["doctor"]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(text.contains("Result: OK"), "got: {text}");
    assert!(text.contains("127.0.0.1:8787"), "got: {text}");
    assert!(text.contains("valid (source:"), "got: {text}");
}

#[test]
fn env_config_is_used_when_no_flag_is_given() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "");

    let output = sentinel()
        .env("SENTINEL_CONFIG", &config)
        .arg("doctor")
        .output()
        .expect("run sentinel");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(text.contains("Result: OK"), "got: {text}");
    assert!(text.contains("sentinel.toml"), "got: {text}");
}

#[test]
fn doctor_fails_when_telegram_is_enabled_without_secrets() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "[telegram]\nenabled = true\n");

    let output = run_with_config(&config, &["doctor"]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(text.contains("[FAIL] telegram"), "got: {text}");
    assert!(text.contains("Result: ISSUES FOUND"), "got: {text}");
    assert!(text.contains("SENTINEL_TELEGRAM_BOT_TOKEN"), "got: {text}");
    assert!(text.contains("SENTINEL_TELEGRAM_CHAT_ID"), "got: {text}");
}

#[test]
fn doctor_redacts_telegram_secrets() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "[telegram]\nenabled = true\n");

    let output = sentinel()
        .env("SENTINEL_TELEGRAM_BOT_TOKEN", "999:CLI-SECRET-TOKEN")
        .env("SENTINEL_TELEGRAM_CHAT_ID", "cli-secret-chat-id")
        .arg("--config")
        .arg(&config)
        .arg("doctor")
        .output()
        .expect("run sentinel");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );

    let combined = format!("{}{}", stdout(&output), stderr(&output));
    assert!(combined.contains("[REDACTED]"), "got: {combined}");
    assert!(
        !combined.contains("CLI-SECRET-TOKEN"),
        "leaked token: {combined}"
    );
    assert!(
        !combined.contains("cli-secret-chat-id"),
        "leaked chat id: {combined}"
    );
}

#[test]
fn doctor_rejects_invalid_configuration_values() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = dir.path().join("invalid.toml");
    fs::write(&config, "[alerts]\nminimum_severity = \"low\"\n").expect("write config");

    let output = run_with_config(&config, &["doctor"]);
    assert!(!output.status.success());
    assert!(stdout(&output).is_empty());
    let err = stderr(&output);
    assert!(err.contains("invalid configuration"), "got: {err}");
    assert!(err.contains("alerts.minimum_severity"), "got: {err}");
}

#[test]
fn doctor_rejects_forbidden_dashboard_and_telegram_fields() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = dir.path().join("forbidden.toml");

    fs::write(&config, "[dashboard]\nport = 9999\n").expect("write config");
    let output = run_with_config(&config, &["doctor"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("port"), "got: {}", stderr(&output));

    fs::write(&config, "[telegram]\ninclude_dashboard_url = true\n").expect("write config");
    let output = run_with_config(&config, &["doctor"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("include_dashboard_url"),
        "got: {}",
        stderr(&output)
    );
}

#[test]
fn missing_explicit_config_file_fails() {
    let output = sentinel()
        .args([
            "--config",
            "definitely-missing-sentinel-config.toml",
            "doctor",
        ])
        .output()
        .expect("run sentinel");
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("failed to read config file"), "got: {err}");
}

#[test]
fn inventory_json_reports_structured_host_inventory() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "");

    let output = run_with_config(&config, &["inventory", "--json"]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout(&output)).expect("inventory --json must be valid JSON");

    let expected_platform = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "linux") {
        "ubuntu"
    } else {
        "unknown"
    };
    assert_eq!(parsed["platform"], expected_platform);
    assert!(
        parsed["collected_at"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z') || value.contains('+')),
        "collected_at must be RFC 3339 with timezone: {}",
        parsed["collected_at"]
    );

    for section in ["os", "network_interfaces", "processes", "software"] {
        let value = &parsed[section];
        assert!(value.is_object(), "{section} must be an object: {value}");
        let status = value["status"].as_str().expect("status string");
        assert!(
            [
                "success",
                "partial",
                "permission_required",
                "unsupported",
                "failed",
            ]
            .contains(&status),
            "unexpected status {status}"
        );
        assert!(
            value["errors"].is_array(),
            "{section} errors must be an array"
        );
        let errors = value["errors"].as_array().expect("errors array");
        if status == "success" {
            assert!(
                errors.is_empty(),
                "{section} success must not carry errors: {errors:?}"
            );
        } else {
            assert!(
                !errors.is_empty(),
                "{section} non-success must explain coverage"
            );
        }
        for error in errors {
            assert!(error["code"].as_str().is_some_and(|code| !code.is_empty()));
            assert!(
                error["summary"]
                    .as_str()
                    .is_some_and(|summary| !summary.is_empty())
            );
        }
    }

    let os = parsed["os"]["data"].as_object().expect("os data object");
    for field in ["name", "version", "architecture", "hostname"] {
        let text = os.get(field).and_then(serde_json::Value::as_str);
        assert!(
            text.is_some_and(|value| !value.is_empty()),
            "os.{field} must not be empty"
        );
    }

    for section in ["network_interfaces", "processes", "software"] {
        assert!(
            parsed[section]["data"].is_array(),
            "{section}.data must be an array"
        );
    }

    let processes = parsed["processes"]["data"]
        .as_array()
        .expect("process array");
    let process_status = parsed["processes"]["status"].as_str().unwrap_or("");
    if cfg!(any(target_os = "windows", target_os = "linux")) && process_status == "success" {
        assert!(
            !processes.is_empty(),
            "a running host must report at least one process"
        );
    }
    for process in processes {
        assert!(process["pid"].as_u64().is_some(), "pid missing: {process}");
        assert!(
            process["name"].as_str().is_some(),
            "name missing: {process}"
        );
        assert!(
            process.get("command_line").is_none() && process.get("cmdline").is_none(),
            "command lines must never be collected: {process}"
        );
    }

    let serialized = stdout(&output);
    assert!(!serialized.contains("command_line"), "unexpected field");
    assert!(!serialized.contains("environ"), "unexpected field");
}

#[test]
fn inventory_text_reports_coverage_and_sections() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "");

    let output = run_with_config(&config, &["inventory"]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(text.contains("Sentinel host inventory"), "got: {text}");
    assert!(text.contains("Coverage:"), "got: {text}");
    assert!(text.contains("Collected at:"), "got: {text}");
    for section in [
        "[OS]",
        "[Network interfaces]",
        "[Processes]",
        "[Installed software]",
    ] {
        assert!(text.contains(section), "missing {section}: {text}");
    }
}

#[test]
fn inventory_rejects_missing_config() {
    let output = sentinel()
        .args(["--config", "missing-inventory-config.toml", "inventory"])
        .output()
        .expect("run sentinel");
    assert!(!output.status.success());
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains("failed to read config file"),
        "got: {}",
        stderr(&output)
    );
}

#[test]
fn scan_executes_a_full_scan_and_records_results() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "");

    let output = run_with_config(&config, &["scan"]);
    assert!(output.status.success(), "scan must succeed");
    let text = stdout(&output);
    assert!(text.contains("Sentinel scan #"), "got: {text}");
    assert!(text.contains("Coverage:"), "got: {text}");
}

#[test]
fn report_generates_an_html_attachment() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "");

    let scan_output = run_with_config(&config, &["scan"]);
    assert!(scan_output.status.success(), "scan must precede report");

    let report_output = run_with_config(&config, &["report", "--kind", "full"]);
    assert!(report_output.status.success(), "report must succeed");
    let text = stdout(&report_output);
    assert!(
        text.contains("Sentinel full report generated"),
        "got: {text}"
    );
    assert!(text.contains("Report ID:"), "got: {text}");
    assert!(text.contains("Bytes:"), "got: {text}");
    assert!(text.contains("Warnings:"), "got: {text}");
}
