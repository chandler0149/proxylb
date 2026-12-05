pub mod script;

use crate::backend::pool::BackendPool;
use crate::config::HookConfig;
use crate::config::HookPluginConfig;
use std::collections::HashMap;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub enum HookEvent {
    BackendFailed(String, Vec<String>, i64),
    BackendRecovered(String, Vec<String>, i64),
    GroupFailed(String, Vec<String>, i64),
    GroupRecovered(String, Vec<String>, i64),
    FrpcLoggedIn {
        server: String,
        endpoint: String,
        run_id: String,
        hooks: Vec<String>,
        timestamp: i64,
    },
    FrpcDisconnected {
        server: String,
        endpoint: String,
        error: String,
        hooks: Vec<String>,
        timestamp: i64,
    },
}

impl HookEvent {
    pub fn description(&self) -> String {
        match self {
            HookEvent::BackendFailed(name, _, _) => format!("Backend {} fails", name),
            HookEvent::BackendRecovered(name, _, _) => format!("Backend {} recovers", name),
            HookEvent::GroupFailed(name, _, _) => format!("Group {} fails", name),
            HookEvent::GroupRecovered(name, _, _) => format!("Group {} recovers", name),
            HookEvent::FrpcLoggedIn {
                server,
                endpoint,
                run_id,
                ..
            } => format!(
                "FRPC {} ({}) logged in (run_id: {})",
                server, endpoint, run_id
            ),
            HookEvent::FrpcDisconnected {
                server,
                endpoint,
                error,
                ..
            } => format!("FRPC {} ({}) disconnected: {}", server, endpoint, error),
        }
    }

    pub fn event_type(&self) -> &'static str {
        match self {
            HookEvent::BackendFailed(..) => "backend_failed",
            HookEvent::BackendRecovered(..) => "backend_recovered",
            HookEvent::GroupFailed(..) => "group_failed",
            HookEvent::GroupRecovered(..) => "group_recovered",
            HookEvent::FrpcLoggedIn { .. } => "frpc_logged_in",
            HookEvent::FrpcDisconnected { .. } => "frpc_disconnected",
        }
    }

    pub fn target_name(&self) -> &str {
        match self {
            HookEvent::BackendFailed(name, _, _)
            | HookEvent::BackendRecovered(name, _, _)
            | HookEvent::GroupFailed(name, _, _)
            | HookEvent::GroupRecovered(name, _, _) => name,
            HookEvent::FrpcLoggedIn { server, .. }
            | HookEvent::FrpcDisconnected { server, .. } => server,
        }
    }

    pub fn timestamp(&self) -> i64 {
        match self {
            HookEvent::BackendFailed(_, _, ts)
            | HookEvent::BackendRecovered(_, _, ts)
            | HookEvent::GroupFailed(_, _, ts)
            | HookEvent::GroupRecovered(_, _, ts) => *ts,
            HookEvent::FrpcLoggedIn { timestamp, .. }
            | HookEvent::FrpcDisconnected { timestamp, .. } => *timestamp,
        }
    }
}

pub trait HookPlugin: Send + Sync {
    fn on_event<'a>(
        &'a self,
        event: &'a HookEvent,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;
}

pub struct HookManager {
    plugins: HashMap<String, Box<dyn HookPlugin>>,
    rx: mpsc::UnboundedReceiver<HookEvent>,
    pool: BackendPool,
    group_healthy_state: HashMap<String, bool>,
}

impl HookManager {
    pub fn new(
        configs: &[HookConfig],
        rx: mpsc::UnboundedReceiver<HookEvent>,
        pool: BackendPool,
    ) -> Self {
        let mut plugins: HashMap<String, Box<dyn HookPlugin>> = HashMap::new();
        for config in configs {
            match &config.plugin {
                HookPluginConfig::Script { script_path } => {
                    plugins.insert(
                        config.name.clone(),
                        Box::new(script::ScriptPlugin::new(script_path.clone())),
                    );
                }
            }
        }
        Self {
            plugins,
            rx,
            pool,
            group_healthy_state: HashMap::new(),
        }
    }

    pub async fn run(mut self) {
        // Initialize group states based on current health
        let initial_groups = self.pool.get_groups_snapshot().await;
        for (group_name, (is_healthy, _)) in initial_groups {
            self.group_healthy_state.insert(group_name, is_healthy);
        }

        while let Some(event) = self.rx.recv().await {
            tracing::debug!("Received hook event: {:?}", event);
            self.dispatch(&event).await;

            // Re-evaluate group health only after a backend health transition
            if matches!(
                event,
                HookEvent::BackendFailed(..) | HookEvent::BackendRecovered(..)
            ) {
                self.check_groups().await;
            }
        }
    }

    async fn dispatch(&self, event: &HookEvent) {
        let hooks_to_run = match event {
            HookEvent::BackendFailed(_, hooks, _)
            | HookEvent::BackendRecovered(_, hooks, _)
            | HookEvent::GroupFailed(_, hooks, _)
            | HookEvent::GroupRecovered(_, hooks, _)
            | HookEvent::FrpcLoggedIn { hooks, .. }
            | HookEvent::FrpcDisconnected { hooks, .. } => hooks,
        };
        let mut unique_hooks = hooks_to_run.clone();
        unique_hooks.sort();
        unique_hooks.dedup();
        for hook_name in unique_hooks {
            if let Some(plugin) = self.plugins.get(&hook_name) {
                plugin.on_event(event).await;
            }
        }
    }

    async fn check_groups(&mut self) {
        let current_groups = self.pool.get_groups_snapshot().await;
        for (group_name, (is_healthy, hooks)) in current_groups {
            let prev_healthy = self.group_healthy_state.get(&group_name).copied().unwrap_or(true);
            if prev_healthy != is_healthy {
                self.group_healthy_state.insert(group_name.clone(), is_healthy);
                let ts = chrono::Utc::now().timestamp();
                let event = if is_healthy {
                    HookEvent::GroupRecovered(group_name.clone(), hooks, ts)
                } else {
                    HookEvent::GroupFailed(group_name.clone(), hooks, ts)
                };
                self.dispatch(&event).await;
            }
        }
    }
}
