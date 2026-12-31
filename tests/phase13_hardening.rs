//! Phase 13 hardening integration tests against the compiled binary.
//!
//! These tests exercise security and privacy constraints end to end: secrets
//! never appear in scan/report output, databases, or reports; reports are
//! self-contained and offline; hostile configuration strings are escaped; and
//! report publication is atomic and never overwrites an existing file.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sentinel() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sentinel"));
    command
        .env_remove("SENTINEL_CONFIG")
        .env_remove("SENTINEL_LOG")
        .env_remove("SENTINEL_TELEGRAM_BOT_TOKEN")
        .env_remove("SENTINEL_TELEGRAM_CHAT_ID")
        .env_remove("SENTINEL_ADVISORY_FEED_PATH")
        .env_remove("SENTINEL_ADVISORY_FEED_URL");
    command
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_config(dir: &Path, device_name: &str, extra: &str) -> PathBuf {
    let db = dir.join("sentinel.sqlite3");
    let db = db.to_string_lossy().replace('\\', "/");
    let content =
        format!("[general]\ndevice_name = \"{device_name}\"\ndatabase_path = \"{db}\"\n{extra}");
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

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[test]
fn scan_and_report_never_leak_telegram_secrets_or_dashboard_links() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(
        dir.path(),
        "hardening-laptop",
        "[telegram]\nenabled = true\n",
    );
    let token = "123456:HARDENING-SECRET-TOKEN";
    let chat_id = "-1009876543210";

    let scan = sentinel()
        .env("SENTINEL_TELEGRAM_BOT_TOKEN", token)
        .env("SENTINEL_TELEGRAM_CHAT_ID", chat_id)
        .arg("--config")
        .arg(&config)
        .arg("scan")
        .output()
        .expect("run scan");
    assert!(
        scan.status.success(),
        "scan failed: stdout={}\nstderr={}",
        stdout(&scan),
        stderr(&scan)
    );
    let scan_text = format!("{}{}", stdout(&scan), stderr(&scan));
    assert!(!scan_text.contains(token), "token leaked in scan output");
    assert!(
        !scan_text.contains(chat_id),
        "chat id leaked in scan output"
    );

    let report_path = dir.path().join("report.html");
    let report = sentinel()
        .env("SENTINEL_TELEGRAM_BOT_TOKEN", token)
        .env("SENTINEL_TELEGRAM_CHAT_ID", chat_id)
        .arg("--config")
        .arg(&config)
        .args(["report", "--kind", "full", "--output"])
        .arg(&report_path)
        .output()
        .expect("run report");
    assert!(
        report.status.success(),
        "report failed: stdout={}\nstderr={}",
        stdout(&report),
        stderr(&report)
    );

    let html = fs::read_to_string(&report_path).expect("read report");
    assert!(html.starts_with("<!DOCTYPE html>"), "report must be HTML");
    assert!(html.trim_end().ends_with("</html>"));
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("not proof of a clean host"));
    assert!(!html.contains(token), "token leaked into report");
    assert!(!html.contains(chat_id), "chat id leaked into report");
    assert!(!html.contains("127.0.0.1:8787"), "dashboard link in report");
    assert!(!html.contains("http://"), "external URL in report");
    assert!(!html.contains("https://"), "external URL in report");
    assert!(!html.contains("<script"), "active script in report");

    let report_text = format!("{}{}", stdout(&report), stderr(&report));
    assert!(!report_text.contains(token), "token leaked in CLI output");
    assert!(
        !report_text.contains(chat_id),
        "chat id leaked in CLI output"
    );

    let db = fs::read(dir.path().join("sentinel.sqlite3")).expect("read database");
    assert!(
        !contains_bytes(&db, token.as_bytes()),
        "token leaked into SQLite database"
    );
    assert!(
        !contains_bytes(&db, chat_id.as_bytes()),
        "chat id leaked into SQLite database"
    );
}

#[test]
fn report_does_not_overwrite_existing_file_and_leaves_no_temp_files() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "hardening-laptop", "");
    let report_path = dir.path().join("existing.html");
    fs::write(&report_path, "KEEP-EXISTING-CONTENT").expect("seed existing report");

    let output = run_with_config(
        &config,
        &[
            "report",
            "--kind",
            "manual",
            "--output",
            report_path.to_str().expect("utf-8 path"),
        ],
    );
    assert!(!output.status.success(), "overwrite must be refused");
    assert!(
        stderr(&output).contains("refusing to overwrite existing report"),
        "got: {}",
        stderr(&output)
    );
    assert_eq!(
        fs::read_to_string(&report_path).expect("read existing report"),
        "KEEP-EXISTING-CONTENT"
    );

    for entry in fs::read_dir(dir.path()).expect("read temp dir") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        assert!(
            !name.ends_with(".tmp"),
            "temporary report file left behind: {name}"
        );
    }
}

#[test]
fn empty_database_report_is_unknown_not_clean() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(dir.path(), "empty-database", "");
    let report_path = dir.path().join("empty.html");

    let output = run_with_config(
        &config,
        &[
            "report",
            "--kind",
            "manual",
            "--output",
            report_path.to_str().expect("utf-8 path"),
        ],
    );
    assert!(
        output.status.success(),
        "report failed: stdout={}\nstderr={}",
        stdout(&output),
        stderr(&output)
    );
    let html = fs::read_to_string(&report_path).expect("read report");
    assert!(html.contains("UNKNOWN"));
    assert!(html.contains("No completed scan is recorded"));
    assert!(html.contains("absence of findings is not proof of a clean host"));
}

#[test]
fn report_escapes_hostile_device_name_end_to_end() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = write_config(
        dir.path(),
        "<script>alert('pwn')</script> & \\\"quoted\\\"",
        "",
    );
    let report_path = dir.path().join("hostile.html");

    let output = run_with_config(
        &config,
        &[
            "report",
            "--kind",
            "manual",
            "--output",
            report_path.to_str().expect("utf-8 path"),
        ],
    );
    assert!(
        output.status.success(),
        "report failed: stdout={}\nstderr={}",
        stdout(&output),
        stderr(&output)
    );
    let html = fs::read_to_string(&report_path).expect("read report");
    assert!(
        !html.contains("<script>alert"),
        "script tag was not escaped"
    );
    assert!(html.contains("&lt;script&gt;alert(&#39;pwn&#39;)&lt;/script&gt;"));
    assert!(html.contains("&amp;"));
}
