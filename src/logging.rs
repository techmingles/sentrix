//! Structured logging initialization with secret-safe formatting.
//!
//! Logging uses `tracing` and writes to stderr. The filter is read from the
//! `SENTINEL_LOG` environment variable (default `info`). Secrets wrapped in
//! [`crate::security::SecretString`] always render as `[REDACTED]` when logged
//! with `%` or `?`.

use thiserror::Error;
use tracing_subscriber::EnvFilter;

/// Environment variable controlling the log filter.
pub const ENV_LOG_FILTER: &str = "SENTINEL_LOG";

/// Error returned when the log filter is invalid.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid {ENV_LOG_FILTER} filter `{filter}`: {message}")]
pub struct LoggingError {
    filter: String,
    message: String,
}

/// Initialize logging from the `SENTINEL_LOG` environment variable.
pub fn init_from_env() -> Result<(), LoggingError> {
    let filter = std::env::var(ENV_LOG_FILTER).unwrap_or_else(|_| "info".to_owned());
    init_with_filter(&filter)
}

/// Initialize logging with an explicit filter directive.
///
/// If a global subscriber is already installed (for example by an embedding
/// test harness), initialization succeeds without replacing it.
pub fn init_with_filter(filter: &str) -> Result<(), LoggingError> {
    let env_filter = EnvFilter::try_new(filter).map_err(|err| LoggingError {
        filter: filter.to_owned(),
        message: err.to_string(),
    })?;

    let result = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();

    // A global subscriber can only be installed once.
    let _ = result;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::security::{SecretString, TelegramSecrets};

    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("buffer lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn secrets_are_redacted_in_log_output() {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer_buffer = Arc::clone(&buffer);
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || BufferWriter(Arc::clone(&writer_buffer)))
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let token = SecretString::new("123456:LOG-SECRET-TOKEN");
        let chat = SecretString::new("log-secret-chat-id");
        let secrets = TelegramSecrets {
            bot_token: Some(token.clone()),
            chat_id: Some(chat.clone()),
        };

        tracing::info!(
            secrets = ?secrets,
            token = %token,
            chat = %chat,
            "diagnostic event"
        );

        let output = String::from_utf8(buffer.lock().expect("buffer lock").clone())
            .expect("log output must be UTF-8");
        assert!(output.contains("diagnostic event"), "log was: {output}");
        assert!(output.contains("[REDACTED]"), "log was: {output}");
        assert!(!output.contains("LOG-SECRET-TOKEN"), "log was: {output}");
        assert!(!output.contains("log-secret-chat-id"), "log was: {output}");
    }

    #[test]
    fn invalid_log_filter_is_rejected() {
        let err = init_with_filter("[not-a-valid-filter").expect_err("invalid filter must fail");
        let rendered = err.to_string();
        assert!(rendered.contains("SENTINEL_LOG"));
        assert!(rendered.contains("[not-a-valid-filter"));
    }
}
