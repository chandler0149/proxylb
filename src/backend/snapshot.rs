//! Dashboard & API status snapshotting methods for `BackendPool`.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use serde::Serialize;

use crate::backend::health_status::HealthCheckResult;
use crate::backend::pool::{BackendEntry, BackendPool};
use crate::backend::stats::{FrpcServerStatusView, InboundStatsView};
use crate::scheduler::{Group, GroupMember, Target};

/// Serializable backend status for the web API.
#[derive(Debug, Clone, Serialize)]
pub struct BackendStatusView {
    pub name: String,
    pub address: String,
    pub healthy: bool,
    pub enabled: bool,
    pub last_latency_ms: Option<u64>,
    pub handshake_latency_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub history: Vec<HealthCheckResult>,
    // Traffic stats
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub active_connections: i64,
    pub total_connections: u64,
    // Connection pool stats
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub pool_stale: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// Serializable tree node representing routing topology.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum TreeItem {
    #[serde(rename = "backend")]
    Backend { status: BackendStatusView },
    #[serde(rename = "group")]
    Group {
        name: String,
        enabled: bool,
        strategy: String,
        members: Vec<TreeItem>,
    },
}

fn collect_backend_views(entries: &[BackendEntry], groups: &[Group]) -> Vec<BackendStatusView> {
    let mut views = Vec::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        let group_name = groups
            .iter()
            .find(|g| {
                g.members
                    .iter()
                    .any(|m| matches!(m, GroupMember::Backend(idx, _) if *idx == i))
            })
            .map(|g| g.name.clone());

        let status = e.status.lock();
        let handshake_latency_ms = status.last_handshake_latency.map(|d| d.as_millis() as u64);

        views.push(BackendStatusView {
            name: e.info.name.clone(),
            address: e.info.endpoint.display(),
            healthy: status.healthy,
            enabled: status.enabled,
            last_latency_ms: status.last_latency.map(|d| d.as_millis() as u64),
            consecutive_failures: status.consecutive_failures,
            consecutive_successes: status.consecutive_successes,
            history: status.history.iter().cloned().collect(),
            bytes_up: e.traffic.bytes_up.load(Ordering::Relaxed),
            bytes_down: e.traffic.bytes_down.load(Ordering::Relaxed),
            active_connections: e.traffic.active_connections.load(Ordering::Relaxed),
            total_connections: e.traffic.total_connections.load(Ordering::Relaxed),
            pool_hits: e.traffic.pool_hits.load(Ordering::Relaxed),
            pool_misses: e.traffic.pool_misses.load(Ordering::Relaxed),
            pool_stale: e.traffic.pool_stale.load(Ordering::Relaxed),
            handshake_latency_ms,
            group: group_name,
        });
    }
    views
}

impl BackendPool {
    /// Retrieve a snapshot of the frpc server and proxy statuses.
    pub fn get_frpc_status(&self) -> Vec<FrpcServerStatusView> {
        let guard = self.frpc_status.lock();
        guard
            .iter()
            .map(|s| {
                let mut v = s.clone();
                v.pool_hits = s.runtime_counters.pool_hits.load(Ordering::Relaxed);
                v.pool_misses = s.runtime_counters.pool_misses.load(Ordering::Relaxed);
                v.active_work_conns = s.runtime_counters.active_work_conns.load(Ordering::Relaxed);
                v.total_work_conns = s.runtime_counters.total_work_conns.load(Ordering::Relaxed);
                v.disconnect_count = s.runtime_counters.disconnect_count.load(Ordering::Relaxed);
                v
            })
            .collect()
    }

    pub async fn get_groups_snapshot(&self) -> HashMap<String, (bool, Vec<String>)> {
        let guard = self.inner.read().await;
        let mut snapshot = HashMap::with_capacity(guard.groups.len());
        for group in &guard.groups {
            let mut total_members = 0;
            let mut unhealthy_members = 0;
            let backend_indices = group.flatten_backend_indices(&guard.groups);

            for idx in backend_indices {
                if let Some(entry) = guard.entries.get(idx) {
                    total_members += 1;
                    if !entry.status.lock().healthy {
                        unhealthy_members += 1;
                    }
                }
            }

            let is_healthy = if total_members == 0 {
                true
            } else {
                let unhealthy_ratio = unhealthy_members as f32 / total_members as f32;
                unhealthy_ratio < group.unhealthy_ratio
            };
            snapshot.insert(group.name.clone(), (is_healthy, group.hooks.clone()));
        }
        snapshot
    }

    /// Retrieve a snapshot of the stats for all registered inbounds.
    pub fn get_inbound_stats(&self) -> Vec<InboundStatsView> {
        let stats_list = self.inbound_stats.lock();
        stats_list
            .iter()
            .map(|s| InboundStatsView {
                name: s.name.clone(),
                listen: s.listen.clone(),
                inbound_type: s.inbound_type.clone(),
                forwards: s.forwards.load().as_ref().clone(),
                total_connections: s.total_connections.load(Ordering::Relaxed),
                active_connections: s.active_connections.load(Ordering::Relaxed),
                tx_bytes: s.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: s.rx_bytes.load(Ordering::Relaxed),
            })
            .collect()
    }

    /// Get status views for the web dashboard.
    pub async fn status_views(&self) -> Vec<BackendStatusView> {
        let guard = self.inner.read().await;
        collect_backend_views(&guard.entries, &guard.groups)
    }

    /// Get hierarchical status tree of backends for the web dashboard.
    pub async fn status_tree(&self) -> Vec<TreeItem> {
        let guard = self.inner.read().await;
        let views = collect_backend_views(&guard.entries, &guard.groups);
        let mut tree = Vec::with_capacity(guard.failover_order.len());

        fn build_tree_node(
            target: &Target,
            groups: &[Group],
            views: &[BackendStatusView],
        ) -> Option<TreeItem> {
            match target {
                Target::Backend(idx) => views.get(*idx).map(|status| TreeItem::Backend {
                    status: status.clone(),
                }),
                Target::Group(g_idx) => {
                    let group = groups.get(*g_idx)?;
                    let mut members = Vec::new();
                    for member in &group.members {
                        let member_target = match member {
                            GroupMember::Backend(idx, _) => Target::Backend(*idx),
                            GroupMember::Group(idx, _) => Target::Group(*idx),
                        };
                        if let Some(node) = build_tree_node(&member_target, groups, views) {
                            members.push(node);
                        }
                    }
                    let strategy_str = match group.strategy {
                        crate::config::GroupStrategy::Failover => "failover",
                        crate::config::GroupStrategy::UrlTest => "urltest",
                        crate::config::GroupStrategy::LoadBalance => "loadbalance",
                        crate::config::GroupStrategy::ConsistentHashing => "consistent_hashing",
                        crate::config::GroupStrategy::WeightedRoundRobin => "weighted_round_robin",
                    }
                    .to_string();

                    Some(TreeItem::Group {
                        name: group.name.clone(),
                        enabled: group.enabled,
                        strategy: strategy_str,
                        members,
                    })
                }
            }
        }

        for target in &guard.failover_order {
            if let Some(node) = build_tree_node(target, &guard.groups, &views) {
                tree.push(node);
            }
        }

        tree
    }
}
