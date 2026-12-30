//! Typed application error model.

use thiserror::Error;

use crate::config::ConfigError;
use crate::logging::LoggingError;
use crate::storage::StorageError;

/// Top-level error type returned by library and CLI entry points.
#[derive(Debug, Error)]
pub enum SentinelError {
    /// Configuration loading, parsing, or validation failed.
    #[error(transparent)]
    Config(#[from] ConfigError),

    /// Logging initialization failed (for example an invalid `SENTINEL_LOG` filter).
    #[error(transparent)]
    Logging(#[from] LoggingError),

    /// SQLite storage, baselines, or scan persistence failed.
    #[error(transparent)]
    Storage(#[from] StorageError),

    /// The local dashboard could not be bound or served.
    #[error("dashboard error: {0}")]
    Dashboard(String),

    /// A report could not be written to disk.
    #[error("report error: {0}")]
    Report(String),

    /// Filesystem or runtime I/O failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Serializing structured output failed.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// The requested feature belongs to a later phase and is not implemented yet.
    #[error("{feature} is not implemented yet (planned for {phase})")]
    NotImplemented {
        /// Feature or command name.
        feature: &'static str,
        /// Phase in which the feature is planned.
        phase: &'static str,
    },
}
