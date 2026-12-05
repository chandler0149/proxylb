//! Backend pool management with health state tracking.
//!
//! Maintains an ordered list of SOCKS5h backends, their health status,
//! a ring-buffer of recent health check results, and cumulative traffic
//! counters updated atomically by the relay tasks.

use std::sync::atomic::{AtomicI64, AtomicU64};

use serde::Serialize;

/// Lock-free per-backend traffic counters.
///
/// Stored behind an `Arc` so inbound relay tasks can hold a clone without
/// acquiring the pool's `RwLock` on every byte count update.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct TrafficCounters {
    /// Bytes relayed from client → backend (cumulative).
    pub bytes_up: AtomicU64,
    /// Bytes relayed from backend → client (cumulative).
    pub bytes_down: AtomicU64,
    /// Currently active relay sessions (signed so a race never wraps).
    pub active_connections: AtomicI64,
    /// Total connections ever accepted through this backend.
    pub total_connections: AtomicU64,
    // --- Connection pool stats ---
    /// Worker grabbed a pooled connection and it succeeded.
    pub pool_hits: AtomicU64,
    /// Pool was empty; worker fell back to a fresh on-demand connection.
    pub pool_misses: AtomicU64,
    /// Pooled connection was stale; worker transparently retried with a fresh one.
    pub pool_stale: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct InboundForwardView {
    pub server: String,
    pub remote_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[repr(align(64))]
pub struct InboundStats {
    pub name: String,
    pub listen: String,
    pub inbound_type: String,
    pub forwards: arc_swap::ArcSwap<Vec<InboundForwardView>>,
    pub total_connections: AtomicU64,
    pub active_connections: AtomicI64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct InboundStatsView {
    pub name: String,
    pub listen: String,
    pub inbound_type: String,
    #[serde(default)]
    pub forwards: Vec<InboundForwardView>,
    pub total_connections: u64,
    pub active_connections: i64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FrpcProxyStatusView {
    pub proxy_name: String,
    pub remote_port: u16,
    pub inbound_listen: String,
    pub inbound_type: String,
    pub registered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Default)]
pub struct FrpcRuntimeCounters {
    pub pool_hits: AtomicU64,
    pub pool_misses: AtomicU64,
    pub active_work_conns: AtomicI64,
    pub total_work_conns: AtomicU64,
    pub disconnect_count: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FrpcServerStatusView {
    pub name: String,
    pub endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub connected: bool,
    pub tcp_mux: bool,
    pub tls: bool,
    pub pool_count: usize,
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub active_work_conns: i64,
    pub total_work_conns: u64,
    pub disconnect_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_login_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub proxies: Vec<FrpcProxyStatusView>,
    #[serde(skip)]
    pub runtime_counters: std::sync::Arc<FrpcRuntimeCounters>,
}
