//! Sentinel: a local-first, read-only endpoint security monitor.
//!
//! Phase 01 provides the application skeleton: CLI, typed configuration,
//! structured logging with secret redaction, typed errors, and graceful
//! shutdown. Collectors, storage, reports, notifications, and the dashboard
//! are explicit `Unsupported` stubs until their respective phases.

pub mod app;
pub mod baseline;
pub mod cli;
pub mod collectors;
pub mod config;
pub mod dashboard;
pub mod detectors;
pub mod doctor;
pub mod engine;
pub mod error;
pub mod logging;
pub mod model;
pub mod notifications;
pub mod platform;
pub mod reports;
pub mod scheduler;
pub mod security;
pub mod storage;
pub mod vulnerability;
