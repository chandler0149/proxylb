//! Backend pool management with health state tracking.
//!
//! Maintains an ordered list of SOCKS5h backends, their health status,
//! a ring-buffer of recent health check results, and cumulative traffic
//! counters updated atomically by the relay tasks.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use chrono::Utc;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use crate::config::{BackendConfig, GroupConfig};
use crate::outbound::BackendStream;
use crate::scheduler::*;
use std::collections::HashMap;

use super::refill::refill_pool_task;
use crate::backend::{health_status::*, info::*, stats::*};

pub(super) struct BackendPoolInner {
    pub(super) entries: Vec<BackendEntry>,
    pub(super) groups: Vec<Group>,
    pub(super) failover_order: Vec<Target>,
}

/// A single backend entry: info + status + traffic counters.
#[derive(Debug)]
pub struct BackendEntry {
    pub info: Arc<BackendInfo>,
    pub status: Arc<parking_lot::Mutex<BackendStatus>>,
    pub traffic: Arc<TrafficCounters>,
    /// Pre-authenticated connection pool.
    /// `flume::Receiver` is Clone + Send + Sync, so no Mutex is needed.
    pub pool_rx: flume::Receiver<BackendStream>,
    /// Cancels this entry's `refill_pool_task` when the backend is removed.
    pub cancel: CancellationToken,
    pub rt_chg_signal: tokio::sync::watch::Receiver<u64>,
}

/// Result of a single pool acquisition attempt.
///
/// Returned by `BackendPool::get_pooled_connection` in a single RwLock read,
/// so callers never need a separate `get_traffic_counters` call.
pub struct PooledConn {
    /// A pre-authenticated stream, or `None` if the pool was empty.
    pub stream: Option<BackendStream>,
    /// Traffic counters for this backend — cheap to clone (Arc).
    pub traffic: Arc<TrafficCounters>,
}

#[derive(Debug)]
pub struct BackendHotPath {
    pub pool_rx: flume::Receiver<BackendStream>,
    pub traffic: Arc<TrafficCounters>,
    pub status: Arc<parking_lot::Mutex<BackendStatus>>,
    pub info_name: Arc<str>,
    pub force_healthy: bool,
    pub unhealthy_threshold: u32,
    pub recover_threshold: u32,
    pub hook_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::hook::HookEvent>>,
    pub hooks: Arc<Vec<String>>,
}

/// Thread-safe backend pool.

#[derive(Clone)]
pub struct BackendPool {
    pub(super) inner: Arc<RwLock<BackendPoolInner>>,
    cached: Arc<ArcSwap<CachedCandidates>>,
    route_map: Arc<HashMap<String, usize>>,
    route_caches: Arc<ArcSwap<Vec<Arc<CachedCandidates>>>>,
    pub hot_paths: Arc<ArcSwap<Vec<BackendHotPath>>>,
    pub inbound_stats: Arc<parking_lot::Mutex<Vec<Arc<InboundStats>>>>,
    pub frpc_status: Arc<parking_lot::Mutex<Vec<FrpcServerStatusView>>>,
    pub rt_chg_signal: tokio::sync::watch::Receiver<u64>,
    pub filter_manager: Arc<crate::filter::FilterManager>,
    pub ancillary_handle: tokio::runtime::Handle,
    pub client_manager: crate::stats::ClientStatsManager,
    pub domain_manager: crate::stats::DomainStatsManager,
    pub db_path: Option<String>,
}

impl BackendPool {
    /// Create a new backend pool from config.
    pub fn new(
        configs: &[BackendConfig],
        group_configs: &[GroupConfig],
        failover_order_cfg: Option<&Vec<String>>,
        global_bind_interface: Option<&str>,
        rt_chg_signal: tokio::sync::watch::Receiver<u64>,
        filter_config: &crate::config::FilterConfig,
        ancillary_handle: tokio::runtime::Handle,
        active_routes: std::collections::HashSet<String>,
        db_path: Option<String>,
        hook_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::hook::HookEvent>>,
    ) -> anyhow::Result<Self> {
        let mut persisted_states = std::collections::HashMap::new();
        let mut group_states = std::collections::HashMap::new();

        let mut db_conn = None;
        if let Some(ref path) = db_path {
            if let Some(parent) = std::path::Path::new(path).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            db_conn = rusqlite::Connection::open(path).ok();
        }

        if let Some(conn) = db_conn {
            let _ = conn.execute(
                "CREATE TABLE IF NOT EXISTS backend_state (name TEXT PRIMARY KEY, enabled INTEGER)",
                [],
            );
            if let Ok(mut stmt) = conn.prepare("SELECT name, enabled FROM backend_state") {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i32>(1)? != 0))
                }) {
                    for row in rows.flatten() {
                        persisted_states.insert(row.0, row.1);
                    }
                }
            }
            let _ = conn.execute(
                "CREATE TABLE IF NOT EXISTS group_state (name TEXT PRIMARY KEY, enabled INTEGER)",
                [],
            );
            if let Ok(mut stmt) = conn.prepare("SELECT name, enabled FROM group_state") {
                if let Ok(rows) = stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i32>(1)? != 0))
                }) {
                    for row in rows.flatten() {
                        group_states.insert(row.0, row.1);
                    }
                }
            }
        } else if db_path.is_some() {
            tracing::warn!(
                "Failed to open {} for reading backend states",
                db_path.as_ref().unwrap()
            );
        }

        let mut entries = Vec::with_capacity(configs.len());
        for (i, cfg) in configs.iter().enumerate() {
            let info = BackendInfo::from_config(cfg, i, global_bind_interface)?;
            let cancel = CancellationToken::new();
            let (tx, rx) = flume::bounded(info.pool_size.max(1));
            let initial_enabled = persisted_states
                .get(&info.name)
                .copied()
                .unwrap_or_else(|| info.enabled.unwrap_or(true));

            let mut status = BackendStatus::default();
            status.enabled = initial_enabled;

            let traffic = Arc::new(TrafficCounters::default());
            let entry = BackendEntry {
                info: Arc::new(info.clone()),
                status: Arc::new(parking_lot::Mutex::new(status)),
                traffic: traffic.clone(),
                pool_rx: rx.clone(),
                cancel: cancel.clone(),
                rt_chg_signal: rt_chg_signal.clone(),
            };
            entries.push(entry);

            // Spawn refill task for this backend.
            ancillary_handle.spawn(refill_pool_task(
                info,
                tx,
                rx,
                cancel,
                rt_chg_signal.clone(),
            ));
        }

        let mut dynamic_group_configs = group_configs.to_vec();
        for gc in &mut dynamic_group_configs {
            if let Some(&enabled) = group_states.get(&gc.name) {
                gc.enabled = enabled;
            }
        }

        let (groups, failover_order) =
            build_groups_and_failover_order(&entries, &dynamic_group_configs, failover_order_cfg);

        let (cached_subgroups, cached_unhealthy) =
            calculate_candidates(&entries, &groups, &failover_order);

        let cached = Arc::new(ArcSwap::from_pointee(CachedCandidates {
            subgroups: cached_subgroups,
            unhealthy: cached_unhealthy,
        }));

        let hot_paths = entries
            .iter()
            .map(|e| BackendHotPath {
                pool_rx: e.pool_rx.clone(),
                traffic: Arc::clone(&e.traffic),
                status: Arc::clone(&e.status),
                info_name: Arc::from(e.info.name.as_str()),
                force_healthy: e.info.force_healthy,
                unhealthy_threshold: e.info.unhealthy_threshold,
                recover_threshold: e.info.recover_threshold,
                hook_tx: hook_tx.clone(),
                hooks: Arc::new(e.info.hooks.clone()),
            })
            .collect::<Vec<_>>();
        let hot_paths = Arc::new(ArcSwap::from_pointee(hot_paths));

        let filter_config = filter_config.clone();

        let mut route_map = HashMap::new();
        for (i, route) in active_routes.into_iter().enumerate() {
            route_map.insert(route, i);
        }
        let route_map = Arc::new(route_map);
        let route_caches = Arc::new(ArcSwap::from_pointee(vec![
            Arc::new(CachedCandidates {
                subgroups: Vec::new(),
                unhealthy: vec![]
            });
            route_map.len()
        ]));

        Ok(Self {
            inner: Arc::new(RwLock::new(BackendPoolInner {
                entries,
                groups,
                failover_order,
            })),
            cached,
            route_map,
            route_caches,
            hot_paths,
            inbound_stats: Arc::new(parking_lot::Mutex::new(Vec::new())),
            frpc_status: Arc::new(parking_lot::Mutex::new(Vec::new())),
            rt_chg_signal,
            filter_manager: Arc::new(crate::filter::FilterManager::new(
                &filter_config,
                db_path.as_deref(),
            )),
            ancillary_handle,
            client_manager: crate::stats::ClientStatsManager::new(),
            domain_manager: crate::stats::DomainStatsManager::new(),
            db_path,
        })
    }

    /// Register a new inbound listener dynamically or return existing stats if already registered.
    pub fn register_inbound(
        &self,
        name: String,
        listen: String,
        inbound_type: String,
    ) -> Arc<InboundStats> {
        let mut stats_list = self.inbound_stats.lock();
        if let Some(existing) = stats_list.iter().find(|s| s.listen == listen) {
            return Arc::clone(existing);
        }
        let stats = Arc::new(InboundStats {
            name,
            listen,
            inbound_type,
            forwards: arc_swap::ArcSwap::from_pointee(Vec::new()),
            total_connections: AtomicU64::new(0),
            active_connections: AtomicI64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
        });
        stats_list.push(Arc::clone(&stats));
        stats
    }

    /// Set the configured remote frpc forwards on an inbound listener.
    pub fn set_inbound_forwards(&self, listen: &str, forwards: Vec<InboundForwardView>) {
        let stats_list = self.inbound_stats.lock();
        if let Some(existing) = stats_list.iter().find(|s| s.listen == listen) {
            existing.forwards.store(Arc::new(forwards));
        }
    }

    /// Hot-reload the backend list from new configs.
    ///
    /// - Backends whose endpoint + name match an existing entry keep their
    ///   `Arc<TrafficCounters>` and pool channel (warm pool, preserved history).
    /// - New backends are cold-started with fresh counters and a new pool.
    /// - Removed backends have their `CancellationToken` cancelled, which causes
    ///   `refill_pool_task` to exit cleanly after its current iteration.
    ///
    /// Returns `(added, removed, kept)` counts for logging.
    pub async fn reload(
        &self,
        new_configs: &[BackendConfig],
        group_configs: &[GroupConfig],
        failover_order_cfg: Option<&Vec<String>>,
        global_bind_interface: Option<&str>,
        hook_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::hook::HookEvent>>,
    ) -> anyhow::Result<(usize, usize, usize)> {
        let mut persisted_states = std::collections::HashMap::new();
        let mut group_states = std::collections::HashMap::new();
        if let Some(ref path) = self.db_path {
            if let Ok(conn) = rusqlite::Connection::open(path) {
                if let Ok(mut stmt) = conn.prepare("SELECT name, enabled FROM backend_state") {
                    if let Ok(rows) = stmt.query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i32>(1)? != 0))
                    }) {
                        for row in rows.flatten() {
                            persisted_states.insert(row.0, row.1);
                        }
                    }
                }
                if let Ok(mut stmt) = conn.prepare("SELECT name, enabled FROM group_state") {
                    if let Ok(rows) = stmt.query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i32>(1)? != 0))
                    }) {
                        for row in rows.flatten() {
                            group_states.insert(row.0, row.1);
                        }
                    }
                }
            }
        }

        let mut guard = self.inner.write().await;

        let mut new_entries: Vec<BackendEntry> = Vec::with_capacity(new_configs.len());
        let mut added = 0usize;
        let mut kept = 0usize;

        for (i, cfg) in new_configs.iter().enumerate() {
            let new_info = BackendInfo::from_config(cfg, i, global_bind_interface)?;

            // Look for a matching existing entry (same endpoint + name).
            let existing_pos = guard.entries.iter().position(|e| {
                e.info.name == new_info.name
                    && e.info.endpoint.display() == new_info.endpoint.display()
            });

            if let Some(pos) = existing_pos {
                // Reuse the existing entry — just update pool_size on the info.
                // We swap it out of the vec to move it into new_entries.
                let mut entry = guard.entries.swap_remove(pos);

                let creds_or_pool_changed = entry.info.username != new_info.username
                    || entry.info.password != new_info.password
                    || entry.info.pool_size != new_info.pool_size;

                if let Some(new_enabled) = new_info.enabled {
                    entry.status.lock().enabled = new_enabled;
                }

                entry.info = Arc::new(new_info.clone());

                if creds_or_pool_changed {
                    // Cancel old refill task
                    entry.cancel.cancel();

                    // Create fresh cancel token and channel
                    let new_cancel = CancellationToken::new();
                    let (tx, rx) = flume::bounded(new_info.pool_size.max(1));

                    entry.pool_rx = rx.clone();
                    entry.cancel = new_cancel.clone();

                    // Spawn the new refill task with new configuration and channel
                    self.ancillary_handle.spawn(refill_pool_task(
                        new_info,
                        tx,
                        rx,
                        new_cancel,
                        entry.rt_chg_signal.clone(),
                    ));
                }

                new_entries.push(entry);
                kept += 1;
            } else {
                // Brand-new backend.
                let cancel = CancellationToken::new();
                let (tx, rx) = flume::bounded(new_info.pool_size.max(1));

                let initial_enabled = persisted_states
                    .get(&new_info.name)
                    .copied()
                    .unwrap_or_else(|| new_info.enabled.unwrap_or(true));

                let mut status = BackendStatus::default();
                status.enabled = initial_enabled;

                let traffic = Arc::new(TrafficCounters::default());
                let entry = BackendEntry {
                    info: Arc::new(new_info.clone()),
                    status: Arc::new(parking_lot::Mutex::new(status)),
                    traffic: traffic.clone(),
                    pool_rx: rx.clone(),
                    cancel: cancel.clone(),
                    rt_chg_signal: self.rt_chg_signal.clone(),
                };
                new_entries.push(entry);
                self.ancillary_handle.spawn(refill_pool_task(
                    new_info,
                    tx,
                    rx,
                    cancel,
                    self.rt_chg_signal.clone(),
                ));
                added += 1;
            }
        }

        // Whatever remains in `guard.entries` was not matched — cancel their refill tasks.
        let removed = guard.entries.len();
        for old_entry in guard.entries.drain(..) {
            old_entry.cancel.cancel();
        }

        let mut dynamic_group_configs = group_configs.to_vec();
        for gc in &mut dynamic_group_configs {
            if let Some(&enabled) = group_states.get(&gc.name) {
                gc.enabled = enabled;
            }
        }

        let (groups, failover_order) =
            build_groups_and_failover_order(&new_entries, &dynamic_group_configs, failover_order_cfg);

        let (cached_subgroups, cached_unhealthy) =
            calculate_candidates(&new_entries, &groups, &failover_order);

        self.cached.store(Arc::new(CachedCandidates {
            subgroups: cached_subgroups,
            unhealthy: cached_unhealthy,
        }));

        let hot_paths_vec = new_entries
            .iter()
            .map(|e| BackendHotPath {
                pool_rx: e.pool_rx.clone(),
                traffic: Arc::clone(&e.traffic),
                status: Arc::clone(&e.status),
                info_name: Arc::from(e.info.name.as_str()),
                force_healthy: e.info.force_healthy,
                unhealthy_threshold: e.info.unhealthy_threshold,
                recover_threshold: e.info.recover_threshold,
                hook_tx: hook_tx.clone(),
                hooks: Arc::new(e.info.hooks.clone()),
            })
            .collect::<Vec<_>>();
        self.hot_paths.store(Arc::new(hot_paths_vec));

        guard.entries = new_entries;
        guard.groups = groups;
        guard.failover_order = failover_order;

        Ok((added, removed, kept))
    }

    /// Try to acquire a connection from the pre-authenticated pool.
    ///
    /// Returns a [`PooledConn`] containing:
    /// - `stream`: the pooled `BackendStream` if one was available, or `None` if the pool was empty.
    /// - `traffic`: an `Arc` to the backend's counters, obtained in the **same** lock acquisition.
    ///
    /// Callers must not call `get_traffic_counters` separately; use the returned `Arc` directly.
    /// Returns `None` only if `index` is out of bounds (never happens in practice).
    pub fn get_pooled_connection(&self, index: usize) -> Option<PooledConn> {
        let hot_paths = self.hot_paths.load();
        hot_paths.get(index).map(|hp| PooledConn {
            stream: hp.pool_rx.try_recv().ok(),
            traffic: Arc::clone(&hp.traffic),
        })
    }

    /// Return a clone of the `Arc<TrafficCounters>` for the given backend index.
    ///
    /// Callers hold this `Arc` across the relay lifetime and update it directly
    /// without taking the pool lock again.
    pub fn get_traffic_counters(&self, index: usize) -> Option<Arc<TrafficCounters>> {
        let hot_paths = self.hot_paths.load();
        hot_paths.get(index).map(|hp| Arc::clone(&hp.traffic))
    }

    /// Get the info of all backends with their index, current health, and enabled state.
    /// Returns (index, BackendInfo, is_healthy, is_enabled) for each backend in priority order.
    pub async fn get_backends_in_order(&self) -> Vec<(usize, Arc<BackendInfo>, bool, bool)> {
        let guard = self.inner.read().await;
        guard
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let status = e.status.lock();
                (i, e.info.clone(), status.healthy, status.enabled)
            })
            .collect()
    }

    #[allow(dead_code)]
    pub async fn get_candidates(
        &self,
    ) -> (
        Vec<(usize, u32, Arc<BackendInfo>)>,
        Vec<(usize, u32, Arc<BackendInfo>)>,
    ) {
        let guard = self.cached.load();
        let h: Vec<_> = guard
            .subgroups
            .iter()
            .flat_map(|sg| sg.healthy.clone())
            .collect();
        (h, guard.unhealthy.clone())
    }

    /// Get the array index for a given route name to use in O(1) lookups.
    pub fn get_route_index(&self, route: &str) -> Option<usize> {
        self.route_map.get(route).copied()
    }

    /// Get a lock-free guard to cached candidates for a specific route index.
    /// Falls back to global candidates if no route index is provided.
    pub fn get_route_candidates(&self, route_idx: Option<usize>) -> Arc<CachedCandidates> {
        if let Some(idx) = route_idx {
            let caches = self.route_caches.load();
            if let Some(cached) = caches.get(idx) {
                return cached.clone();
            }
        }
        self.cached.load_full()
    }

    /// Mark a backend as healthy with measured latency.
    ///
    /// Lock-free: accesses status via the `hot_paths` ArcSwap, avoiding the async RwLock.
    pub fn mark_healthy(
        &self,
        index: usize,
        latency: Duration,
        handshake_latency: Option<Duration>,
    ) {
        let hot_paths = self.hot_paths.load();
        if let Some(hp) = hot_paths.get(index) {
            let mut status = hp.status.lock();
            let was_unhealthy = !status.healthy;
            status.last_check = Some(Instant::now());
            status.last_latency = Some(latency);
            if handshake_latency.is_some() {
                status.last_handshake_latency = handshake_latency;
            }
            status.consecutive_successes += 1;
            if status.consecutive_successes >= hp.recover_threshold {
                if was_unhealthy {
                    if let Some(tx) = &hp.hook_tx {
                        let ts = chrono::Utc::now().timestamp();
                        let _ = tx.send(crate::hook::HookEvent::BackendRecovered(hp.info_name.to_string(), hp.hooks.as_ref().clone(), ts));
                    }
                }
                status.healthy = true;
            }
            status.consecutive_failures = 0;

            let result = HealthCheckResult {
                timestamp: Utc::now(),
                success: true,
                latency_ms: Some(latency.as_millis() as u64),
                handshake_latency_ms: handshake_latency.map(|d| d.as_millis() as u64),
                error: None,
            };
            push_history(&mut status.history, result);

            if was_unhealthy {
                tracing::info!(
                    backend = %hp.info_name,
                    latency_ms = latency.as_millis() as u64,
                    "backend recovered"
                );
            }
        }
    }

    /// Mark a backend as unhealthy with an error message.
    ///
    /// Lock-free: accesses status via the `hot_paths` ArcSwap, avoiding the async RwLock.
    pub fn mark_unhealthy(&self, index: usize, error: &str) {
        let hot_paths = self.hot_paths.load();
        if let Some(hp) = hot_paths.get(index) {
            if hp.force_healthy {
                return;
            }
            let mut status = hp.status.lock();
            let was_healthy = status.healthy;
            // status.healthy will be set to false only if unhealthy_threshold is reached
            status.last_check = Some(Instant::now());
            status.consecutive_failures += 1;
            if status.consecutive_failures >= hp.unhealthy_threshold {
                if was_healthy {
                    if let Some(tx) = &hp.hook_tx {
                        let ts = chrono::Utc::now().timestamp();
                        let _ = tx.send(crate::hook::HookEvent::BackendFailed(hp.info_name.to_string(), hp.hooks.as_ref().clone(), ts));
                    }
                }
                status.healthy = false;
            }
            status.consecutive_successes = 0;

            let result = HealthCheckResult {
                timestamp: Utc::now(),
                success: false,
                latency_ms: None,
                handshake_latency_ms: None,
                error: Some(error.to_string()),
            };
            push_history(&mut status.history, result);

            if was_healthy && !status.healthy {
                tracing::warn!(
                    backend = %hp.info_name,
                    error = %error,
                    "backend became unhealthy"
                );
            }
        }
    }

    /// Dynamically enable or disable a backend by name.
    /// Returns `Ok(true)` if found, `Ok(false)` if not found.
    pub async fn set_backend_enabled(&self, name: &str, enabled: bool) -> anyhow::Result<bool> {
        let guard = self.inner.read().await;
        let mut found = false;
        let mut changed = false;
        for entry in &guard.entries {
            if entry.info.name == name {
                found = true;

                // Idempotent: skip if already in the desired state.
                let current = entry.status.lock().enabled;
                if current == enabled {
                    break;
                }

                // Update the status for the health/candidate selection
                let mut status = entry.status.lock();
                status.enabled = enabled;

                changed = true;

                let name_clone = name.to_string();
                let db_path_clone = self.db_path.clone();
                tokio::task::spawn_blocking(move || {
                    if let Some(path) = db_path_clone {
                        if let Ok(conn) = rusqlite::Connection::open(&path) {
                            let _ = conn.execute(
                                "CREATE TABLE IF NOT EXISTS backend_state (name TEXT PRIMARY KEY, enabled INTEGER)",
                                [],
                            );
                            if let Err(e) = conn.execute(
                                "INSERT OR REPLACE INTO backend_state (name, enabled) VALUES (?1, ?2)",
                                rusqlite::params![name_clone, if enabled { 1 } else { 0 }],
                            ) {
                                tracing::error!("Failed to save backend state for {}: {}", name_clone, e);
                            }
                        }
                    }
                });

                break;
            }
        }

        if changed {
            drop(guard);
            self.recalculate_candidates().await;
        }

        Ok(found)
    }

    pub async fn set_group_enabled(&self, name: &str, enabled: bool) -> anyhow::Result<bool> {
        let mut guard = self.inner.write().await;
        let mut found = false;
        let mut changed = false;
        
        for group in &mut guard.groups {
            if group.name == name {
                found = true;
                if group.enabled == enabled {
                    break;
                }
                
                group.enabled = enabled;
                changed = true;
                
                let name_clone = name.to_string();
                let db_path_clone = self.db_path.clone();
                tokio::task::spawn_blocking(move || {
                    if let Some(path) = db_path_clone {
                        if let Ok(conn) = rusqlite::Connection::open(&path) {
                            let _ = conn.execute(
                                "CREATE TABLE IF NOT EXISTS group_state (name TEXT PRIMARY KEY, enabled INTEGER)",
                                [],
                            );
                            if let Err(e) = conn.execute(
                                "INSERT OR REPLACE INTO group_state (name, enabled) VALUES (?1, ?2)",
                                rusqlite::params![name_clone, if enabled { 1 } else { 0 }],
                            ) {
                                tracing::error!("Failed to save group state for {}: {}", name_clone, e);
                            }
                        }
                    }
                });
                break;
            }
        }

        if changed {
            drop(guard);
            self.recalculate_candidates().await;
        }

        Ok(found)
    }

    pub async fn recalculate_candidates(&self) {
        let guard = self.inner.read().await;
        let (subgroups, cu) =
            calculate_candidates(&guard.entries, &guard.groups, &guard.failover_order);
        self.cached.store(Arc::new(CachedCandidates {
            subgroups,
            unhealthy: cu,
        }));

        let mut new_route_caches = vec![
            Arc::new(CachedCandidates {
                subgroups: Vec::new(),
                unhealthy: vec![]
            });
            self.route_map.len()
        ];
        for (name, &idx) in self.route_map.iter() {
            let (subgroups, gu) = calculate_route_candidates(name, &guard.entries, &guard.groups);

            new_route_caches[idx] = Arc::new(CachedCandidates {
                subgroups,
                unhealthy: gu,
            });
        }
        self.route_caches.store(Arc::new(new_route_caches));
    }
}

fn push_history(history: &mut VecDeque<HealthCheckResult>, result: HealthCheckResult) {
    if history.len() >= MAX_HISTORY {
        history.pop_front();
    }
    history.push_back(result);
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use crate::backend::pool::*;
    use crate::config::GroupStrategy;

    fn make_cfg(addr: &str, name: &str) -> BackendConfig {
        BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "socks5".to_string(),
            address: Some(addr.to_string()),
            username: None,
            password: None,
            name: Some(name.to_string()),
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
        }
    }

    fn new_test_pool(
        configs: &[BackendConfig],
        group_configs: &[GroupConfig],
        failover_order_cfg: Option<&Vec<String>>,
        global_bind_interface: Option<&str>,
    ) -> anyhow::Result<BackendPool> {
        let (_tx, rx) = tokio::sync::watch::channel(0u64);
        BackendPool::new(
            configs,
            group_configs,
            failover_order_cfg,
            global_bind_interface,
            rx,
            &crate::config::FilterConfig::default(),
            tokio::runtime::Handle::current(),
            std::collections::HashSet::new(),
            None,
            None,
        )
    }

    #[tokio::test]
    async fn test_urltest_and_failover_strategy() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");
        let b3 = make_cfg("127.0.0.1:8083", "b3");

        // Group 1 uses urltest
        let g1 = GroupConfig {
            name: "group-urltest".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::UrlTest,
            members: vec![
                crate::config::GroupMemberConfig::String("b1".to_string()),
                crate::config::GroupMemberConfig::String("b2".to_string()),
            ],
        };

        // Group 2 uses failover
        let g2 = GroupConfig {
            name: "group-failover".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::Failover,
            members: vec![
                crate::config::GroupMemberConfig::String("b2".to_string()),
                crate::config::GroupMemberConfig::String("b3".to_string()),
            ],
        };

        let pool = new_test_pool(
            &[b1, b2, b3],
            &[g1, g2],
            Some(&vec![
                "group-urltest".to_string(),
                "group-failover".to_string(),
            ]),
            None,
        )
        .unwrap();

        // 1. Initially all backends are healthy by default on startup.
        let (healthy, unhealthy) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 3);
        assert!(unhealthy.is_empty());
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");
        assert_eq!(healthy[2].2.name, "b3");

        // Explicitly mark b3 unhealthy to test both passes.
        pool.mark_unhealthy(2, "connection error");
        pool.recalculate_candidates().await;

        let (healthy, unhealthy) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(unhealthy.len(), 1);
        assert_eq!(unhealthy[0].2.name, "b3");

        // 2. Mark b1 healthy with 50ms latency, and b2 healthy with 20ms latency.
        // Since group-urltest contains [b1, b2], and is urltest strategy,
        // it should select b2 first (20ms) then b1 (50ms).
        pool.mark_healthy(0, Duration::from_millis(50), None);
        pool.mark_healthy(1, Duration::from_millis(20), None);
        pool.recalculate_candidates().await;

        let (healthy, unhealthy) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b2"); // b2 first because lower latency!
        assert_eq!(healthy[1].2.name, "b1");

        // b3 is still unhealthy.
        assert_eq!(unhealthy.len(), 1);
        assert_eq!(unhealthy[0].2.name, "b3");

        // 3. Mark b3 healthy too. Group 2 uses failover strategy.
        // Let's test failover order with a different pool where group-failover is first.
        let pool_fo = new_test_pool(
            &[
                make_cfg("127.0.0.1:8081", "b1"),
                make_cfg("127.0.0.1:8082", "b2"),
            ],
            &[GroupConfig {
                name: "group-fo".to_string(),
                enabled: true,
                unhealthy_ratio: 1.0,
                hooks: vec![],
                strategy: GroupStrategy::Failover,
                members: vec![
                    crate::config::GroupMemberConfig::String("b2".to_string()),
                    crate::config::GroupMemberConfig::String("b1".to_string()),
                ],
            }],
            Some(&vec!["group-fo".to_string()]),
            None,
        )
        .unwrap();

        pool_fo.mark_healthy(0, Duration::from_millis(10), None); // b1: 10ms
        pool_fo.mark_healthy(1, Duration::from_millis(100), None); // b2: 100ms
        pool_fo.recalculate_candidates().await;

        // Since strategy is failover, it should keep configured order [b2, b1] regardless of latency!
        let (healthy, _) = pool_fo.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b2");
        assert_eq!(healthy[1].2.name, "b1");
    }

    #[tokio::test]
    async fn test_loadbalance_strategy() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");

        let g = GroupConfig {
            name: "group-lb".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::LoadBalance,
            members: vec![
                crate::config::GroupMemberConfig::String("b1".to_string()),
                crate::config::GroupMemberConfig::String("b2".to_string()),
            ],
        };

        let pool =
            new_test_pool(&[b1, b2], &[g], Some(&vec!["group-lb".to_string()]), None).unwrap();

        // Simulate b1 has more historical connections (total_connections = 10) than b2 (total_connections = 5)
        {
            let guard = pool.inner.read().await;
            guard.entries[0]
                .traffic
                .total_connections
                .store(10, Ordering::Relaxed);
            guard.entries[1]
                .traffic
                .total_connections
                .store(5, Ordering::Relaxed);
        }

        // Recalculate candidates (which runs `calculate_candidates` and caches results)
        pool.recalculate_candidates().await;

        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        // b2 should be first because it has fewer historical connections (5 < 10)
        assert_eq!(healthy[0].2.name, "b2");
        assert_eq!(healthy[1].2.name, "b1");

        // Now simulate b2 also getting up to 10 connections, but b1 having fewer active connections
        {
            let guard = pool.inner.read().await;
            guard.entries[1]
                .traffic
                .total_connections
                .store(10, Ordering::Relaxed);
            // b1 active connections = 1, b2 active connections = 2
            guard.entries[0]
                .traffic
                .active_connections
                .store(1, Ordering::Relaxed);
            guard.entries[1]
                .traffic
                .active_connections
                .store(2, Ordering::Relaxed);
        }

        pool.recalculate_candidates().await;
        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        // b1 should be first because active connections 1 < 2 (since total_connections are equal)
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");
    }

    #[tokio::test]
    async fn test_default_global_failover_order() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");
        let b3 = make_cfg("127.0.0.1:8083", "b3");

        // g1 is loadbalance (dynamic)
        let g1 = GroupConfig {
            name: "g-lb".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::LoadBalance,
            members: vec![crate::config::GroupMemberConfig::String("b1".to_string())],
        };

        // g2 is failover (static)
        let g2 = GroupConfig {
            name: "g-fo".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::Failover,
            members: vec![crate::config::GroupMemberConfig::String("b2".to_string())],
        };

        // b3 is standalone (not in any group)

        // When we build the pool WITHOUT failover_order, the default failover order must be:
        // g-fo (Failover group) first, then g-lb (LoadBalance group) and b3 (standalone)
        let pool = new_test_pool(
            &[b1, b2, b3],
            &[g1, g2],
            None, // No explicit failover order
            None,
        )
        .unwrap();

        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 3);
        // Order of healthy backends should be: b2 (from g-fo), b1 (from g-lb), b3 (standalone)
        assert_eq!(healthy[0].2.name, "b2");
        assert_eq!(healthy[1].2.name, "b1");
        assert_eq!(healthy[2].2.name, "b3");
    }

    #[tokio::test]
    async fn test_reload_adds_backend_to_group() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");

        let g1 = GroupConfig {
            name: "group-1".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::Failover,
            members: vec![crate::config::GroupMemberConfig::String("b1".to_string())],
        };

        let pool = new_test_pool(
            &[b1.clone()],
            &[g1.clone()],
            Some(&vec!["group-1".to_string()]),
            None,
        )
        .unwrap();

        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 1);
        assert_eq!(healthy[0].2.name, "b1");

        // Reload with b2 added and b2 added to group-1
        let g1_new = GroupConfig {
            name: "group-1".to_string(),
            enabled: true,
            unhealthy_ratio: 1.0,
            hooks: vec![],
            strategy: GroupStrategy::Failover,
            members: vec![
                crate::config::GroupMemberConfig::String("b1".to_string()),
                crate::config::GroupMemberConfig::String("b2".to_string()),
            ],
        };

        let (added, removed, kept) = pool
            .reload(
                &[b1, b2],
                &[g1_new],
                Some(&vec!["group-1".to_string()]),
                None,
                None,
            )
            .await
            .unwrap();

        assert_eq!(added, 1);
        assert_eq!(removed, 0);
        assert_eq!(kept, 1);

        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");
    }

    #[tokio::test]
    async fn test_reload_restarts_refill_task_on_config_change() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");

        let pool = new_test_pool(&[b1.clone()], &[], None, None).unwrap();

        let original_cancel = {
            let guard = pool.inner.read().await;
            assert_eq!(guard.entries[0].info.pool_size, 1);
            assert_eq!(guard.entries[0].info.username, None);
            guard.entries[0].cancel.clone()
        };

        // Reload with b1 having updated pool_size and credentials
        let b1_updated = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "socks5".to_string(),
            address: Some("127.0.0.1:8081".to_string()),
            username: Some("new-user".to_string()),
            password: Some("new-pass".to_string()),
            name: Some("b1".to_string()),
            pool_size: 3,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
        };

        let (added, removed, kept) = pool
            .reload(&[b1_updated], &[], None, None, None)
            .await
            .unwrap();

        assert_eq!(added, 0);
        assert_eq!(removed, 0);
        assert_eq!(kept, 1);

        let guard = pool.inner.read().await;
        assert_eq!(guard.entries[0].info.pool_size, 3);
        assert_eq!(guard.entries[0].info.username.as_deref(), Some("new-user"));
        assert_eq!(guard.entries[0].info.password.as_deref(), Some("new-pass"));

        let new_cancel = guard.entries[0].cancel.clone();

        // Assert the old refill task cancellation token is cancelled
        assert!(original_cancel.is_cancelled());
        // Assert the new refill task cancellation token is NOT cancelled
        assert!(!new_cancel.is_cancelled());
    }

    #[tokio::test]
    async fn test_bind_interface_fallback() {
        let mut b1 = make_cfg("127.0.0.1:8081", "b1");
        b1.bind_interface = None;

        let mut b2 = make_cfg("127.0.0.1:8082", "b2");
        b2.bind_interface = Some("eno1".to_string());

        // Pool constructed with a global bind interface "eno0"
        let pool = new_test_pool(&[b1, b2], &[], None, Some("eno0")).unwrap();

        let guard = pool.inner.read().await;
        // b1 should resolve to the global bind interface "eno0"
        assert_eq!(
            guard.entries[0].info.bind_interface.as_deref(),
            Some("eno0")
        );
        // b2 should resolve to the backend-specific bind interface "eno1" (override)
        assert_eq!(
            guard.entries[1].info.bind_interface.as_deref(),
            Some("eno1")
        );
    }

    #[tokio::test]
    async fn test_dynamic_enable_disable() {
        let b1 = make_cfg("127.0.0.1:8081", "b1");
        let b2 = make_cfg("127.0.0.1:8082", "b2");

        let pool = new_test_pool(&[b1, b2], &[], None, None).unwrap();

        // 1. Initially, both should be enabled and in candidates list.
        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");

        // 2. Disable b1
        let found = pool.set_backend_enabled("b1", false).await.unwrap();
        assert!(found);

        // b1 should be removed from candidates immediately.
        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 1);
        assert_eq!(healthy[0].2.name, "b2");

        // 3. Enable b1 again
        let found = pool.set_backend_enabled("b1", true).await.unwrap();
        assert!(found);

        // b1 should return immediately.
        let (healthy, _) = pool.get_candidates().await;
        assert_eq!(healthy.len(), 2);
        assert_eq!(healthy[0].2.name, "b1");
        assert_eq!(healthy[1].2.name, "b2");

        // 4. Try enabling/disabling a non-existent backend
        let found = pool
            .set_backend_enabled("nonexistent", false)
            .await
            .unwrap();
        assert!(!found);
    }

    #[test]
    fn test_uds_backend_endpoint_resolution() {
        // Test UDS resolution for socks5
        let cfg_s5 = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "socks5".to_string(),
            address: Some("unix:///tmp/s5.sock".to_string()),
            username: None,
            password: None,
            name: None,
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
        };
        let info = BackendInfo::from_config(&cfg_s5, 0, None).unwrap();
        match &info.endpoint {
            BackendEndpoint::Unix { path } => assert_eq!(path, "/tmp/s5.sock"),
            _ => panic!("Expected UDS endpoint"),
        }

        // Test UDS resolution for shadowsocks (ss)
        let cfg_ss = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "ss".to_string(),
            address: Some("unix:///tmp/ss.sock".to_string()),
            username: Some("chacha20-ietf-poly1305".to_string()),
            password: Some("pass".to_string()),
            name: None,
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
        };
        let info = BackendInfo::from_config(&cfg_ss, 0, None).unwrap();
        match &info.endpoint {
            BackendEndpoint::Unix { path } => assert_eq!(path, "/tmp/ss.sock"),
            _ => panic!("Expected UDS endpoint"),
        }

        // Test legacy uds type
        let cfg_legacy = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "uds".to_string(),
            address: Some("/tmp/legacy.sock".to_string()),
            username: None,
            password: None,
            name: None,
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
        };
        let info = BackendInfo::from_config(&cfg_legacy, 0, None).unwrap();
        match &info.endpoint {
            BackendEndpoint::Unix { path } => assert_eq!(path, "/tmp/legacy.sock"),
            _ => panic!("Expected UDS endpoint"),
        }

        // Test TCP resolution
        let cfg_tcp = BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "socks5".to_string(),
            address: Some("127.0.0.1:1080".to_string()),
            username: None,
            password: None,
            name: None,
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: None,
            force_healthy: false,
        };
        let info = BackendInfo::from_config(&cfg_tcp, 0, None).unwrap();
        match &info.endpoint {
            BackendEndpoint::Tcp {
                host,
                port,
                resolved_addr,
            } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(*port, 1080);
                assert_eq!(
                    *resolved_addr,
                    Some("127.0.0.1:1080".parse::<std::net::SocketAddr>().unwrap())
                );
            }
            _ => panic!("Expected TCP endpoint"),
        }
    }
}
