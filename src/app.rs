//! Application runtime entry points.
//!
//! The foreground runtime opens SQLite, marks interrupted scans, initializes
//! agent health, optionally runs a startup scan, starts the loopback-only
//! read-only dashboard, and supervises background monitoring tasks (heartbeat,
//! port/process inventories, hourly full scans, outbox delivery, reminders,
//! hourly summaries, and retention cleanup). Shutdown is graceful and bounded.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::config::Config;
use crate::dashboard::{BIND_ADDR, DashboardState, bind_default};
use crate::engine::{ScanOutcome, ScanProfile, SystemTelemetry, TelemetrySource};
use crate::error::SentinelError;
use crate::model::ScanKind;
use crate::scheduler::{
    CLEANUP_INTERVAL_HOURS, HEARTBEAT_INTERVAL_SECONDS, OUTBOX_INTERVAL_SECONDS,
    REMINDER_INTERVAL_SECONDS, SUMMARY_CHECK_INTERVAL_SECONDS, Scheduler, full_scan_delay,
    hour_floor,
};
use crate::security::TelegramSecrets;
use crate::storage::Store;
use crate::vulnerability::FeedManager;

/// Maximum time to wait for background tasks to finish during shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Run the foreground agent runtime until a shutdown signal arrives.
pub async fn run(config: Config) -> Result<(), SentinelError> {
    run_until(&config, shutdown_signal()).await
}

/// Run the agent runtime with an injectable shutdown future.
pub async fn run_until<F>(config: &Config, shutdown: F) -> Result<(), SentinelError>
where
    F: Future<Output = ()>,
{
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        device = %config.general.device_name,
        database = %config.general.database_path.display(),
        "starting Sentinel agent runtime"
    );
    tracing::info!(
        bind = %BIND_ADDR,
        dashboard_enabled = config.dashboard.enabled,
        "dashboard policy: loopback-only bind address is locked to 127.0.0.1:8787"
    );

    let mut store = Store::open(&config.general.database_path)?;
    let started_at = Utc::now();
    let interrupted = store.mark_interrupted_scans(started_at)?;
    if interrupted > 0 {
        tracing::warn!(
            interrupted,
            "marked unfinished scan run(s) from a previous run as failed/interrupted"
        );
    }
    store.start_health(started_at, "starting", Some("agent runtime starting"))?;
    let feed_cache = store.data_dir().join("advisory-feed-cache.json");
    let shared_store = Arc::new(Mutex::new(store));

    let config = Arc::new(config.clone());
    let source: Arc<dyn TelemetrySource> = Arc::new(SystemTelemetry::new());
    let feed = Arc::new(FeedManager::new(feed_cache));
    let secrets = TelegramSecrets::from_env();
    if config.telegram.enabled && !secrets.is_complete() {
        tracing::warn!(
            "Telegram notifications are enabled but SENTINEL_TELEGRAM_BOT_TOKEN / SENTINEL_TELEGRAM_CHAT_ID are incomplete; outbox delivery stays pending"
        );
    }
    let scheduler = Scheduler::new(
        Arc::clone(&shared_store),
        Arc::clone(&config),
        Arc::clone(&source),
        feed,
        secrets.clone(),
    );

    // Optional startup full scan (synchronous scan runs off the async workers).
    if config.monitoring.startup_scan {
        let startup_scheduler = scheduler.clone();
        match tokio::task::spawn_blocking(move || {
            startup_scheduler.run_full_scan(ScanKind::Startup, Utc::now())
        })
        .await
        {
            Ok(Ok(Some(outcome))) => log_scan_outcome("startup", &outcome),
            Ok(Ok(None)) => tracing::info!("startup scan skipped: another scan is running"),
            Ok(Err(err)) => tracing::error!(error = %err, "startup scan failed"),
            Err(err) => tracing::error!(error = %err, "startup scan task failed"),
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks: JoinSet<()> = JoinSet::new();

    // Local dashboard: loopback-only, read-only, fails fast if the locked
    // address cannot be bound.
    if config.dashboard.enabled {
        let listener = bind_default().await.map_err(|err| {
            SentinelError::Dashboard(format!("failed to bind {BIND_ADDR}: {err}"))
        })?;
        let local = listener
            .local_addr()
            .map_err(|err| SentinelError::Dashboard(format!("local_addr failed: {err}")))?;
        tracing::info!(bind = %local, "local read-only dashboard listening on loopback only");
        let state = DashboardState::new(Arc::clone(&shared_store), (*config).clone(), secrets);
        let mut dashboard_shutdown = shutdown_rx.clone();
        tasks.spawn(async move {
            let shutdown = async move {
                let _ = dashboard_shutdown.changed().await;
            };
            if let Err(err) = crate::dashboard::serve_with_shutdown(listener, state, shutdown).await
            {
                tracing::error!(error = %err, "dashboard server stopped with an error");
            }
        });
    } else {
        tracing::info!("local dashboard is disabled by configuration");
    }

    // Heartbeat task: always runs so health stays current.
    {
        let task_scheduler = scheduler.clone();
        let mut task_shutdown = shutdown_rx.clone();
        tasks.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECONDS));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    changed = task_shutdown.changed() => {
                        if changed.is_err() || *task_shutdown.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        run_blocking(&task_scheduler, |scheduler| scheduler.heartbeat(Utc::now())).await;
                    }
                }
            }
        });
    }

    // Outbox delivery worker: always runs; skips when Telegram is disabled or
    // credentials are missing.
    if config.telegram.enabled {
        let task_scheduler = scheduler.clone();
        let mut task_shutdown = shutdown_rx.clone();
        tasks.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(OUTBOX_INTERVAL_SECONDS));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    changed = task_shutdown.changed() => {
                        if changed.is_err() || *task_shutdown.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        let scheduler = task_scheduler.clone();
                        match tokio::task::spawn_blocking(move || {
                            scheduler.process_outbox_once(Utc::now())
                        }).await {
                            Ok(Ok(summary)) => {
                                if summary.due > 0 {
                                    tracing::info!(
                                        due = summary.due,
                                        delivered = summary.delivered,
                                        retried = summary.retried,
                                        failed = summary.failed,
                                        "outbox delivery pass finished"
                                    );
                                }
                            }
                            Ok(Err(err)) => tracing::error!(error = %err, "outbox delivery pass failed"),
                            Err(err) => tracing::error!(error = %err, "outbox delivery task failed"),
                        }
                    }
                }
            }
        });

        // Reminder task.
        let task_scheduler = scheduler.clone();
        let mut task_shutdown = shutdown_rx.clone();
        tasks.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(REMINDER_INTERVAL_SECONDS));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    changed = task_shutdown.changed() => {
                        if changed.is_err() || *task_shutdown.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        run_blocking(&task_scheduler, |scheduler| scheduler.run_reminders(Utc::now())).await;
                    }
                }
            }
        });

        // Hourly summary task: checks at a bounded cadence and emits exactly one
        // summary per completed UTC hour boundary.
        if config.alerts.send_hourly_summary {
            let task_scheduler = scheduler.clone();
            let mut task_shutdown = shutdown_rx.clone();
            tasks.spawn(async move {
                let mut last_hour = hour_floor(Utc::now());
                let mut ticker = tokio::time::interval(Duration::from_secs(SUMMARY_CHECK_INTERVAL_SECONDS));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        changed = task_shutdown.changed() => {
                            if changed.is_err() || *task_shutdown.borrow() { break; }
                        }
                        _ = ticker.tick() => {
                            let now = Utc::now();
                            let current_hour = hour_floor(now);
                            if current_hour > last_hour {
                                let interval_start = last_hour;
                                last_hour = current_hour;
                                let scheduler = task_scheduler.clone();
                                match tokio::task::spawn_blocking(move || {
                                    scheduler.run_hourly_summary(now, interval_start)
                                }).await {
                                    Ok(Ok(queued)) => {
                                        if queued {
                                            tracing::info!("hourly summary notification queued");
                                        }
                                    }
                                    Ok(Err(err)) => tracing::error!(error = %err, "hourly summary failed"),
                                    Err(err) => tracing::error!(error = %err, "hourly summary task failed"),
                                }
                            }
                        }
                    }
                }
            });
        }
    }

    // Daily retention cleanup task.
    {
        let task_scheduler = scheduler.clone();
        let mut task_shutdown = shutdown_rx.clone();
        tasks.spawn(async move {
            let mut ticker =
                tokio::time::interval(Duration::from_secs(CLEANUP_INTERVAL_HOURS * 3600));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    changed = task_shutdown.changed() => {
                        if changed.is_err() || *task_shutdown.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        let scheduler = task_scheduler.clone();
                        match tokio::task::spawn_blocking(move || {
                            scheduler.cleanup(Utc::now(), false)
                        }).await {
                            Ok(Ok(report)) => tracing::info!(
                                scans = report.scans_deleted,
                                observations = report.observations_deleted,
                                "retention cleanup completed"
                            ),
                            Ok(Err(err)) => tracing::error!(error = %err, "retention cleanup failed"),
                            Err(err) => tracing::error!(error = %err, "retention cleanup task failed"),
                        }
                    }
                }
            }
        });
    }

    // Continuous lightweight and hourly full scans.
    if config.monitoring.continuous {
        if config.collectors.listening_ports {
            spawn_light_loop(
                &mut tasks,
                scheduler.clone(),
                shutdown_rx.clone(),
                Duration::from_secs(u64::from(
                    config.monitoring.port_inventory_interval_seconds.max(1),
                )),
                ScanProfile::Ports,
            );
        }
        if config.collectors.processes {
            spawn_light_loop(
                &mut tasks,
                scheduler.clone(),
                shutdown_rx.clone(),
                Duration::from_secs(u64::from(
                    config.monitoring.process_inventory_interval_seconds.max(1),
                )),
                ScanProfile::Processes,
            );
        }
        let task_scheduler = scheduler.clone();
        let mut task_shutdown = shutdown_rx.clone();
        let interval_minutes = config.monitoring.full_scan_interval_minutes;
        let seed = config.general.device_name.clone();
        tasks.spawn(async move {
            let mut cycle: u64 = 0;
            loop {
                let delay = full_scan_delay(interval_minutes, &seed, cycle);
                cycle = cycle.saturating_add(1);
                tokio::select! {
                    changed = task_shutdown.changed() => {
                        if changed.is_err() || *task_shutdown.borrow() { break; }
                    }
                    _ = tokio::time::sleep(delay) => {
                        let scheduler = task_scheduler.clone();
                        match tokio::task::spawn_blocking(move || {
                            scheduler.run_full_scan(ScanKind::Hourly, Utc::now())
                        }).await {
                            Ok(Ok(Some(outcome))) => log_scan_outcome("hourly", &outcome),
                            Ok(Ok(None)) => tracing::debug!("hourly scan skipped: another scan is running"),
                            Ok(Err(err)) => tracing::error!(error = %err, "hourly scan failed"),
                            Err(err) => tracing::error!(error = %err, "hourly scan task failed"),
                        }
                    }
                }
            }
        });
    } else {
        tracing::info!(
            "continuous monitoring loops are disabled; startup scan and outbox worker remain active"
        );
    }

    tracing::info!("Sentinel runtime initialized; waiting for shutdown signal");
    shutdown.await;
    tracing::info!("shutdown signal received; stopping monitoring tasks");
    let _ = shutdown_tx.send(true);

    let drained = tokio::time::timeout(SHUTDOWN_GRACE, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        tracing::warn!("background tasks exceeded shutdown grace period; aborting remaining tasks");
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    // Best-effort final health update. If a detached blocking scan still owns
    // the store lock, next startup marks unfinished scans interrupted instead.
    if let Ok(mut store) = shared_store.try_lock() {
        let now = Utc::now();
        let _ = store.mark_interrupted_scans(now);
        let _ = store.heartbeat(now, "stopped", Some("agent stopped cleanly"));
    } else {
        tracing::warn!(
            "store is busy during shutdown; unfinished scans will be marked interrupted at next startup"
        );
    }
    tracing::info!("Sentinel runtime stopped cleanly");
    Ok(())
}

fn spawn_light_loop(
    tasks: &mut JoinSet<()>,
    scheduler: Scheduler,
    mut shutdown_rx: watch::Receiver<bool>,
    interval: Duration,
    profile: ScanProfile,
) {
    tasks.spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate tick at startup; the startup scan covers that.
        ticker.tick().await;
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() { break; }
                }
                _ = ticker.tick() => {
                    let scheduler = scheduler.clone();
                    let label = profile.as_str();
                    match tokio::task::spawn_blocking(move || {
                        scheduler.run_light_scan(ScanKind::Continuous, profile, Utc::now())
                    }).await {
                        Ok(Ok(Some(outcome))) => log_scan_outcome(label, &outcome),
                        Ok(Ok(None)) => tracing::debug!(profile = label, "light scan skipped: another scan is running"),
                        Ok(Err(err)) => tracing::error!(profile = label, error = %err, "light scan failed"),
                        Err(err) => tracing::error!(profile = label, error = %err, "light scan task failed"),
                    }
                }
            }
        }
    });
}

async fn run_blocking<T, F>(
    scheduler: &Scheduler,
    f: F,
) -> Option<Result<T, crate::storage::StorageError>>
where
    T: Send + 'static,
    F: FnOnce(&Scheduler) -> Result<T, crate::storage::StorageError> + Send + 'static,
{
    let scheduler = scheduler.clone();
    match tokio::task::spawn_blocking(move || f(&scheduler)).await {
        Ok(result) => {
            if let Err(err) = &result {
                tracing::warn!(error = %err, "background scheduler operation failed");
            }
            Some(result)
        }
        Err(err) => {
            tracing::error!(error = %err, "background scheduler task failed");
            None
        }
    }
}

fn log_scan_outcome(label: &str, outcome: &ScanOutcome) {
    tracing::info!(
        label,
        scan_id = outcome.scan_id,
        kind = outcome.kind.as_str(),
        profile = outcome.profile,
        status = outcome.status.as_str(),
        coverage = format!("{}/{}", outcome.coverage_success, outcome.coverage_total),
        findings_new = outcome.apply.new,
        findings_changed = outcome.apply.changed,
        findings_resolved = outcome.apply.resolved,
        alerts_queued = outcome.apply.alerts_queued,
        "scheduled scan finished"
    );
}

#[cfg(unix)]
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(%err, "failed to listen for Ctrl+C");
            std::future::pending::<()>().await;
        }
    };

    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(%err, "failed to listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::error!(%err, "failed to listen for Ctrl+C; waiting for process termination");
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::*;

    fn temp_config(name: &str) -> (PathBuf, Config) {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sentinel-app-test-{name}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let mut config = Config::default();
        config.general.device_name = "app-test".to_owned();
        config.general.database_path = dir.join("sentinel.sqlite3");
        config.dashboard.enabled = false;
        config.monitoring.startup_scan = false;
        config.monitoring.continuous = false;
        config.telegram.enabled = false;
        (dir, config)
    }

    #[tokio::test]
    async fn runtime_waits_for_shutdown_and_then_returns() {
        let (dir, config) = temp_config("wait");
        let (sender, receiver) = tokio::sync::oneshot::channel::<()>();

        let mut handle = tokio::spawn(async move {
            run_until(&config, async move {
                let _ = receiver.await;
            })
            .await
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !handle.is_finished(),
            "runtime must stay alive until a shutdown signal arrives"
        );

        sender.send(()).expect("send shutdown signal");

        let joined = tokio::time::timeout(Duration::from_secs(15), &mut handle)
            .await
            .expect("runtime should stop promptly after shutdown")
            .expect("runtime task must not panic");
        assert!(joined.is_ok());

        // Store records a stopped health state and the database file exists.
        let store = Store::open(&dir.join("sentinel.sqlite3")).expect("reopen store");
        let health = store.health().expect("health").expect("health row");
        assert_eq!(health.status, "stopped");
        assert!(health.last_heartbeat_at.is_some());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn runtime_returns_immediately_when_shutdown_is_already_resolved() {
        let (dir, config) = temp_config("immediate");
        let result = tokio::time::timeout(Duration::from_secs(15), run_until(&config, async {}))
            .await
            .expect("resolved shutdown future should complete");
        assert!(result.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn startup_marks_prior_unfinished_scan_as_interrupted() {
        let (dir, config) = temp_config("interrupted");
        // Simulate a previous crash leaving an unfinished scan row.
        {
            let mut store = Store::open(&config.general.database_path).expect("store");
            let _scan_id = store
                .start_scan(
                    ScanKind::Startup,
                    Utc::now(),
                    "full",
                    "app-test",
                    crate::model::Platform::Windows,
                )
                .expect("start unfinished scan");
        }
        let result = tokio::time::timeout(Duration::from_secs(15), run_until(&config, async {}))
            .await
            .expect("runtime should finish");
        assert!(result.is_ok());
        let store = Store::open(&config.general.database_path).expect("reopen");
        let scans = store.scans(10).expect("scans");
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0].status, crate::model::ScanRunStatus::Failed);
        assert!(scans[0].finished_at.is_some());
        assert_eq!(
            scans[0].summary.as_deref(),
            Some("scan was interrupted before completion")
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
