# Instructions for the coding agent

## Role
Act as a senior Rust systems engineer and defensive endpoint-security developer. Build Sentinel as a maintainable, cross-platform, local-first security monitoring tool.

## Non-negotiable constraints
- Defensive monitoring only. Scan the local host and observe its own network/security telemetry.
- Do not add exploit execution, credential collection, stealth, persistence evasion, lateral movement, or offensive scanning features.
- Do not automatically block, kill, quarantine, or alter system settings in the MVP.
- Dashboard must bind to `127.0.0.1` only. Verify this in tests and startup logs.
- Do not send dashboard URLs in Telegram.
- Telegram report must be a standalone HTML attachment.
- Do not hardcode bot tokens, chat IDs, API keys, or host-specific paths.
- Do not assume that a port is malicious merely because it is open.
- Do not label a remote IP malicious without reliable evidence. Use terms such as `unusual`, `new`, or `needs review`.
- Never interpret missing telemetry as a clean bill of health.

## Engineering standards
- Prefer stable Rust and well-maintained crates; pin compatible versions through Cargo.lock.
- Use `serde` for configuration and data models, `tokio` for async tasks, `tracing` for structured logs, `thiserror` for library errors, `anyhow` only at application boundaries, `rusqlite` or `sqlx` for SQLite, and `axum` for the local dashboard API.
- Use typed enums for severity, platform, source, finding status, and scan status.
- Use UTC timestamps in storage (RFC 3339 or integer epoch milliseconds); render local time only in the UI/report with timezone clearly stated.
- Use parameterized SQL. Enable SQLite foreign keys and sensible busy timeout; evaluate WAL mode.
- Escape all HTML text and attributes. Never interpolate untrusted strings directly into HTML.
- Set HTTP request timeouts, response-size limits, and retry budgets.
- Add unit tests for parsers and detection rules using fixtures. Never require live external services for ordinary tests.
- Keep OS-specific code behind platform modules and compile-time cfg gates.
- Document required privileges for every collector.
- Make scan output include coverage and errors, not just findings.

## Workflow for every phase
1. Inspect current repository and phase acceptance criteria.
2. Write a short implementation checklist in the PR/commit notes.
3. Implement the smallest coherent slice.
4. Add tests and fixtures.
5. Run formatting, clippy, tests, and cross-target checks where available.
6. Update README and phase status.
7. Summarize files changed, commands run, test outcomes, known limitations, and next phase.
8. Stop at phase boundary; do not implement future phases without instruction.

## Commands
At minimum run:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```
For cross-platform validation, use native Windows and Ubuntu CI runners. Cross-compilation alone does not prove platform behaviour.

## Secret handling
- Provide `config.example.toml` with placeholders only.
- Prefer environment variables or OS credential storage for Telegram secrets.
- If a plain local config option is supported, restrict file permissions where possible and warn users.
- Redact secret values in debug output, panic messages, errors, and diagnostics.
