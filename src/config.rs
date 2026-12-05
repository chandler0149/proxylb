//! Configuration types for raptorlb.
//!
//! Parsed from a YAML config file. Supports SOCKS5 and Shadowsocks inbound
//! listeners, an ordered list of SOCKS5h backends (TCP or Unix domain socket),
//! health check parameters, and an optional web status dashboard.

use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum TlsServerConfig {
    Auto(String),
    Manual { cert: String, key: String },
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct TlsClientConfig {
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure: bool,
}

/// Root configuration.
#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    #[serde(default)]
    pub inbound: InboundConfig,
    #[serde(default)]
    pub inbounds: Vec<InboundItemConfig>,
    pub backends: Vec<BackendConfig>,
    #[serde(default)]
    pub groups: Vec<GroupConfig>,
    #[serde(default)]
    pub failover_order: Option<Vec<String>>,
    #[serde(default)]
    pub health_check: HealthCheckConfig,
    #[serde(default)]
    pub web: WebConfig,
    /// Optional global network interface to bind when connecting outbound.
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub cpu_affinity: Option<CpuAffinityConfig>,
    #[serde(default)]
    pub filter: FilterConfig,
    #[serde(default)]
    #[allow(dead_code)]
    pub advanced: AdvancedConfig,
    #[serde(default)]
    pub hooks: Vec<HookConfig>,
    /// Directory for runtime data like the SQLite database.
    pub run_dir: Option<String>,
    /// Global frpc server configurations for exposing local inbounds remotely.
    #[serde(default)]
    pub frpc: FrpcGlobalConfig,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct FrpcServerConfig {
    pub name: String,
    #[serde(alias = "address", alias = "server_addr", alias = "addr")]
    pub endpoint: String,
    #[serde(default, alias = "token", alias = "auth_token")]
    pub key: Option<String>,
    #[serde(default = "default_frpc_tcp_mux")]
    pub tcp_mux: bool,
    #[serde(default)]
    pub tls: bool,
    /// When TLS is enabled, whether to prepend the custom 0x17 FRP_TLS_HEAD_BYTE (default: false, i.e. disableCustomTLSFirstByte = true).
    #[serde(default)]
    pub tls_custom_first_byte: bool,
    #[serde(default)]
    pub user: Option<String>,
    /// Number of pre-established work connections to maintain in the pool (default: 5).
    #[serde(default, alias = "pool_size")]
    pub pool_count: Option<usize>,
    /// Optional hook plugin names triggered on FRPC login and disconnect.
    #[serde(default)]
    pub hooks: Vec<String>,
}

fn default_frpc_tcp_mux() -> bool {
    true
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum FrpcGlobalConfig {
    List(Vec<FrpcServerConfig>),
    Struct {
        #[serde(default)]
        servers: Vec<FrpcServerConfig>,
    },
    Map(std::collections::HashMap<String, FrpcMapItemConfig>),
}

impl Default for FrpcGlobalConfig {
    fn default() -> Self {
        FrpcGlobalConfig::List(Vec::new())
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct FrpcMapItemConfig {
    #[serde(alias = "address", alias = "server_addr", alias = "addr")]
    pub endpoint: String,
    #[serde(default, alias = "token", alias = "auth_token")]
    pub key: Option<String>,
    #[serde(default = "default_frpc_tcp_mux")]
    pub tcp_mux: bool,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub tls_custom_first_byte: bool,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default, alias = "pool_size")]
    pub pool_count: Option<usize>,
    #[serde(default)]
    pub hooks: Vec<String>,
}

impl FrpcGlobalConfig {
    pub fn servers(&self) -> Vec<FrpcServerConfig> {
        match self {
            FrpcGlobalConfig::List(list) => list.clone(),
            FrpcGlobalConfig::Struct { servers } => servers.clone(),
            FrpcGlobalConfig::Map(map) => {
                let mut list: Vec<_> = map
                    .iter()
                    .map(|(name, item)| FrpcServerConfig {
                        name: name.clone(),
                        endpoint: item.endpoint.clone(),
                        key: item.key.clone(),
                        tcp_mux: item.tcp_mux,
                        tls: item.tls,
                        tls_custom_first_byte: item.tls_custom_first_byte,
                        user: item.user.clone(),
                        pool_count: item.pool_count,
                        hooks: item.hooks.clone(),
                    })
                    .collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                list
            }
        }
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct InboundForwardItemConfig {
    pub server: String,
    #[serde(alias = "port")]
    pub remote_port: u16,
    #[serde(default, alias = "proxy_name")]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum InboundForwardConfig {
    Single(InboundForwardItemConfig),
    Multiple(Vec<InboundForwardItemConfig>),
}

impl InboundForwardConfig {
    pub fn items(&self) -> Vec<InboundForwardItemConfig> {
        match self {
            InboundForwardConfig::Single(item) => vec![item.clone()],
            InboundForwardConfig::Multiple(items) => items.clone(),
        }
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct FilterConfig {
    #[serde(default = "default_filter_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub block_private_addresses: bool,
    pub backend: Option<String>,
    #[serde(default)]
    pub urls: Vec<ConfigUrl>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default = "default_update_interval_hours")]
    pub update_interval_hours: u64,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum ConfigUrl {
    String(String),
    Struct { url: String, tag: String },
}

#[allow(dead_code)]
impl ConfigUrl {
    pub fn into_filter_url(self) -> crate::filter::FilterUrl {
        match self {
            ConfigUrl::String(url) => crate::filter::FilterUrl {
                url,
                tag: "Config".to_string(),
                rule_count: 0,
            },
            ConfigUrl::Struct { url, tag } => crate::filter::FilterUrl {
                url,
                tag,
                rule_count: 0,
            },
        }
    }
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            enabled: default_filter_enabled(),
            block_private_addresses: false,
            backend: None,
            urls: Vec::new(),
            files: Vec::new(),
            update_interval_hours: default_update_interval_hours(),
        }
    }
}

fn default_update_interval_hours() -> u64 {
    24
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct AdvancedConfig {
    #[serde(default = "default_zero_copy")]
    #[allow(dead_code)]
    pub zero_copy: bool,
}

fn default_zero_copy() -> bool {
    false
}

#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct CpuAffinityConfig {
    pub worker_cores: Option<Vec<usize>>,
    pub ancillary_cores: Option<Vec<usize>>,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GroupStrategy {
    UrlTest,
    Failover,
    LoadBalance,
    #[serde(rename = "consistent_hashing")]
    ConsistentHashing,
    #[serde(rename = "weighted_round_robin")]
    WeightedRoundRobin,
}

impl Default for GroupStrategy {
    fn default() -> Self {
        Self::Failover
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum GroupMemberConfig {
    String(String),
    Struct {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        regex: Option<String>,
        #[serde(default = "default_weight")]
        weight: u32,
    },
}

impl GroupMemberConfig {
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            Self::Struct { name, .. } => name.as_deref(),
        }
    }
    pub fn regex(&self) -> Option<&str> {
        match self {
            Self::String(_) => None,
            Self::Struct { regex, .. } => regex.as_deref(),
        }
    }
    pub fn weight(&self) -> u32 {
        match self {
            Self::String(_) => 1,
            Self::Struct { weight, .. } => *weight,
        }
    }
}

fn default_weight() -> u32 {
    1
}

#[derive(Debug, Deserialize, Clone)]
pub struct GroupConfig {
    pub name: String,
    #[serde(default = "default_group_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub strategy: GroupStrategy,
    /// Members can be backend names or other group names (nested groups).
    /// Accepts both `members` and legacy `backends` key in YAML.
    #[serde(alias = "backends")]
    pub members: Vec<GroupMemberConfig>,
    #[serde(default = "default_unhealthy_ratio")]
    pub unhealthy_ratio: f32,
    #[serde(default)]
    pub hooks: Vec<String>,
}

fn default_unhealthy_ratio() -> f32 {
    1.0
}

fn default_group_enabled() -> bool {
    true
}

/// Inbound listener configuration.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct InboundConfig {
    pub socks5: Option<Socks5InboundConfig>,
    pub shadowsocks: Option<ShadowsocksInboundConfig>,
    pub http: Option<HttpInboundConfig>,
    pub mtproto: Option<MtprotoInboundConfig>,
}

/// A specific inbound configuration item when running multiple inbounds.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum InboundItemConfig {
    Socks5 {
        listen: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        filter: Option<FilterConfig>,
        #[serde(default)]
        route: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        forward: Option<InboundForwardConfig>,
    },
    Shadowsocks {
        listen: String,
        password: String,
        method: String,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        filter: Option<FilterConfig>,
        #[serde(default)]
        route: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        forward: Option<InboundForwardConfig>,
    },
    Http {
        listen: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        filter: Option<FilterConfig>,
        #[serde(default)]
        route: Option<String>,
        #[serde(default)]
        forward: Option<InboundForwardConfig>,
    },
    Mtproto {
        listen: String,
        password: String,
        #[serde(default)]
        tls: Option<TlsServerConfig>,
        #[serde(default)]
        filter: Option<FilterConfig>,
        #[serde(default)]
        route: Option<String>,
        #[serde(default)]
        forward: Option<InboundForwardConfig>,
    },
}

impl InboundItemConfig {
    pub fn listen(&self) -> &str {
        match self {
            InboundItemConfig::Socks5 { listen, .. }
            | InboundItemConfig::Shadowsocks { listen, .. }
            | InboundItemConfig::Http { listen, .. }
            | InboundItemConfig::Mtproto { listen, .. } => listen,
        }
    }

    pub fn forward(&self) -> Option<&InboundForwardConfig> {
        match self {
            InboundItemConfig::Socks5 { forward, .. }
            | InboundItemConfig::Shadowsocks { forward, .. }
            | InboundItemConfig::Http { forward, .. }
            | InboundItemConfig::Mtproto { forward, .. } => forward.as_ref(),
        }
    }
}

/// SOCKS5 inbound listener.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct Socks5InboundConfig {
    pub listen: String,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub filter: Option<FilterConfig>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub forward: Option<InboundForwardConfig>,
}

/// Shadowsocks inbound listener.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct ShadowsocksInboundConfig {
    pub listen: String,
    pub password: String,
    /// Cipher method, e.g. "aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305"
    pub method: String,
    #[serde(default)]
    pub filter: Option<FilterConfig>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub forward: Option<InboundForwardConfig>,
}

/// HTTP inbound listener.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct HttpInboundConfig {
    pub listen: String,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub filter: Option<FilterConfig>,
    #[serde(default)]
    pub forward: Option<InboundForwardConfig>,
}

/// MTProto inbound listener.
#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
pub struct MtprotoInboundConfig {
    pub listen: String,
    pub secret: String,
    #[serde(default)]
    pub filter: Option<FilterConfig>,
    #[serde(default)]
    pub forward: Option<InboundForwardConfig>,
}

fn default_filter_enabled() -> bool {
    true
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct TcpConfig {
    pub congestion: Option<String>,
}

/// A backend entry.
///
/// If the backend `type` is "ss" or "shadowsocks", the backend is treated as
/// a **Shadowsocks** server; otherwise it is a SOCKS5h/UDS backend.
#[derive(Debug, Deserialize, Clone)]
pub struct BackendConfig {
    /// Type of the backend: "socks5", "ss" (or "shadowsocks"), "uds", "direct"
    #[serde(rename = "type")]
    pub backend_type: String,
    /// TCP address "host:port" or UDS socket path
    pub address: Option<String>,
    /// Optional SOCKS5 username or Shadowsocks cipher method
    pub username: Option<String>,
    /// Optional SOCKS5 password or Shadowsocks password
    pub password: Option<String>,
    /// Human-readable name for the backend (auto-generated if not set).
    pub name: Option<String>,
    /// Number of pre-connected connections to maintain in the pool (default: 10).
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Optional network interface to bind when connecting outbound.
    pub bind_interface: Option<String>,
    /// TLS configuration for the backend.
    #[serde(default)]
    pub tls: Option<TlsClientConfig>,
    /// Whether the backend is enabled initially (default: true).
    pub enabled: Option<bool>,
    /// If true, do not perform health check and consider healthy forever (default: false).
    #[serde(default)]
    pub force_healthy: bool,
    /// List of hook names to trigger on state change.
    #[serde(default)]
    pub hooks: Vec<String>,
    #[serde(default)]
    pub network: Option<String>,
    /// Number of consecutive failures before marking the backend as unhealthy (default: 1).
    #[serde(default = "default_unhealthy_threshold", alias = "max_fails")]
    pub unhealthy_threshold: u32,
    /// Number of consecutive successful checks before marking the backend as healthy again (default: 5).
    #[serde(default = "default_recover_threshold")]
    pub recover_threshold: u32,
    /// TCP specific configuration.
    #[serde(default)]
    pub tcp: Option<TcpConfig>,
}

fn default_unhealthy_threshold() -> u32 {
    1
}

fn default_recover_threshold() -> u32 {
    5
}

fn default_pool_size() -> usize {
    5
}

/// Health check configuration.
#[derive(Debug, Deserialize, Clone)]
pub struct HealthCheckConfig {
    /// Interval between health checks in seconds.
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    /// Timeout for a single health check in seconds.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Target host:port to probe through each backend.
    #[serde(default = "default_check_target")]
    pub check_target: String,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            interval_secs: default_interval(),
            timeout_secs: default_timeout(),
            check_target: default_check_target(),
        }
    }
}

fn default_interval() -> u64 {
    10
}
fn default_timeout() -> u64 {
    5
}
fn default_check_target() -> String {
    "http://www.gstatic.com/generate_204".to_string()
}

/// Web status dashboard configuration.
#[derive(Debug, Deserialize, Clone)]
pub struct WebConfig {
    /// Listen address for the status web server.
    #[serde(default = "default_web_listen")]
    pub listen: String,
    /// Enable or disable the web dashboard.
    #[serde(default = "default_web_enabled")]
    pub enabled: bool,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            listen: default_web_listen(),
            enabled: default_web_enabled(),
        }
    }
}

fn default_web_listen() -> String {
    "0.0.0.0:9090".to_string()
}
fn default_web_enabled() -> bool {
    true
}

impl Config {
    /// Load config from a YAML file.
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("reading config: {}", path.display()))?;
        let config: Config =
            serde_yaml::from_str(&content).with_context(|| "parsing YAML config")?;
        config.validate()?;
        Ok(config)
    }

    /// Return all active inbounds, combining the legacy single `inbound` section and the new `inbounds` list.
    pub fn all_inbounds(&self) -> Vec<InboundItemConfig> {
        let mut res = Vec::new();
        if let Some(ref s5) = self.inbound.socks5 {
            res.push(InboundItemConfig::Socks5 {
                listen: s5.listen.clone(),
                username: s5.username.clone(),
                password: s5.password.clone(),
                tls: None,
                filter: None,
                route: None,
                network: s5.network.clone(),
                forward: s5.forward.clone(),
            });
        }
        if let Some(ref ss) = self.inbound.shadowsocks {
            res.push(InboundItemConfig::Shadowsocks {
                listen: ss.listen.clone(),
                password: ss.password.clone(),
                method: ss.method.clone(),
                tls: None,
                filter: None,
                route: None,
                network: ss.network.clone(),
                forward: ss.forward.clone(),
            });
        }
        if let Some(ref http) = self.inbound.http {
            res.push(InboundItemConfig::Http {
                listen: http.listen.clone(),
                username: http.username.clone(),
                password: http.password.clone(),
                tls: None,
                filter: None,
                route: None,
                forward: http.forward.clone(),
            });
        }
        if let Some(ref mtproto) = self.inbound.mtproto {
            res.push(InboundItemConfig::Mtproto {
                listen: mtproto.listen.clone(),
                password: mtproto.secret.clone(),
                tls: None,
                filter: None,
                route: None,
                forward: mtproto.forward.clone(),
            });
        }
        for item in &self.inbounds {
            res.push(item.clone());
        }
        res
    }

    fn validate(&self) -> Result<()> {
        if self.backends.is_empty() {
            anyhow::bail!("at least one backend must be configured");
        }

        // Collect all backend names to check existence.
        let mut backend_names = std::collections::HashSet::new();
        for (i, backend) in self.backends.iter().enumerate() {
            let name = backend
                .name
                .clone()
                .unwrap_or_else(|| format!("backend-{}", i));
            backend_names.insert(name);

            let label = backend
                .name
                .as_deref()
                .map(|n| format!("backend '{}'", n))
                .unwrap_or_else(|| format!("backend[{}]", i));

            match backend.backend_type.as_str() {
                "socks5" | "uds" => {
                    if backend.address.is_none() {
                        anyhow::bail!("{}: SOCKS5 backend must specify 'address'", label);
                    }
                }
                "ss" | "shadowsocks" => {
                    if backend.address.is_none() {
                        anyhow::bail!("{}: Shadowsocks backend must specify 'address'", label);
                    }
                    if backend.username.is_none() || backend.password.is_none() {
                        anyhow::bail!(
                            "{}: Shadowsocks backend must specify cipher method in 'username' and password in 'password'",
                            label
                        );
                    }
                }
                "anytls" => {
                    if backend.address.is_none() {
                        anyhow::bail!("{}: AnyTLS backend must specify 'address'", label);
                    }
                    if backend.password.is_none() {
                        anyhow::bail!("{}: AnyTLS backend must specify 'password'", label);
                    }
                }
                "direct" => {
                    if backend.address.is_some()
                        || backend.username.is_some()
                        || backend.password.is_some()
                    {
                        anyhow::bail!(
                            "{}: direct backend must not specify 'address', 'username', or 'password'",
                            label
                        );
                    }
                }
                other => {
                    anyhow::bail!("{}: unknown backend type '{}'", label, other);
                }
            }
        }

        // Validate groups — members can be backends OR other groups (nested).
        let mut group_names = std::collections::HashSet::new();
        for group in &self.groups {
            if group_names.contains(&group.name) {
                anyhow::bail!("duplicate group name: {}", group.name);
            }
            if backend_names.contains(&group.name) {
                anyhow::bail!("group name '{}' conflicts with backend name", group.name);
            }
            group_names.insert(group.name.clone());

            if group.members.is_empty() {
                anyhow::bail!("group '{}' has no members", group.name);
            }
        }

        for group in &self.groups {
            for member in &group.members {
                if let Some(member_name) = member.name() {
                    if !backend_names.contains(member_name) && !group_names.contains(member_name) {
                        anyhow::bail!(
                            "group '{}' refers to non-existent member '{}' (must be a backend or group name)",
                            group.name,
                            member_name
                        );
                    }
                }
            }
        }

        // Detect cycles in nested group references using DFS (3-color algorithm).
        {
            let group_map: std::collections::HashMap<&str, &[GroupMemberConfig]> = self
                .groups
                .iter()
                .map(|g| (g.name.as_str(), g.members.as_slice()))
                .collect();

            // 0: unvisited, 1: visiting, 2: visited
            let mut state: std::collections::HashMap<&str, u8> = std::collections::HashMap::new();

            fn dfs<'a>(
                current: &'a str,
                group_map: &std::collections::HashMap<&str, &'a [GroupMemberConfig]>,
                group_names: &std::collections::HashSet<String>,
                state: &mut std::collections::HashMap<&'a str, u8>,
            ) -> Result<()> {
                state.insert(current, 1);
                if let Some(members) = group_map.get(current) {
                    for m in *members {
                        if let Some(m_name) = m.name() {
                            if group_names.contains(m_name) {
                                let s = *state.get(m_name).unwrap_or(&0);
                                if s == 1 {
                                    anyhow::bail!(
                                        "cycle detected in group hierarchy involving '{}'",
                                        m_name
                                    );
                                } else if s == 0 {
                                    dfs(m_name, group_map, group_names, state)?;
                                }
                            }
                        }
                    }
                }
                state.insert(current, 2);
                Ok(())
            }

            for group in &self.groups {
                if *state.get(group.name.as_str()).unwrap_or(&0) == 0 {
                    dfs(group.name.as_str(), &group_map, &group_names, &mut state)?;
                }
            }
        }

        // Validate failover_order if present
        if let Some(ref order) = self.failover_order {
            for target in order {
                if !group_names.contains(target) && !backend_names.contains(target) {
                    anyhow::bail!(
                        "failover_order refers to unknown target '{}' (must be a group or backend name)",
                        target
                    );
                }
            }
        }

        // Validate inbound route bindings reference existing groups or backends.
        for item in &self.all_inbounds() {
            let route = match item {
                InboundItemConfig::Socks5 { route, .. }
                | InboundItemConfig::Shadowsocks { route, .. }
                | InboundItemConfig::Http { route, .. }
                | InboundItemConfig::Mtproto { route, .. } => route,
            };
            if let Some(r) = route {
                if !group_names.contains(r.as_str()) && !backend_names.contains(r.as_str()) {
                    anyhow::bail!("inbound route '{}' refers to unknown group or backend", r);
                }
            }
        }

        // Validate all shadowsocks cipher methods are parseable
        for item in &self.all_inbounds() {
            if let InboundItemConfig::Shadowsocks { method, .. } = item {
                method
                    .parse::<shadowsocks::crypto::CipherKind>()
                    .map_err(|_| anyhow::anyhow!("unsupported shadowsocks cipher: {}", method))?;
            }
        }

        // Validate Shadowsocks backend cipher methods.
        for (i, backend) in self.backends.iter().enumerate() {
            let label = backend
                .name
                .as_deref()
                .map(|n| format!("backend '{}'", n))
                .unwrap_or_else(|| format!("backend[{}]", i));
            if backend.backend_type == "ss" || backend.backend_type == "shadowsocks" {
                if let Some(m) = &backend.username {
                    m.parse::<shadowsocks::crypto::CipherKind>()
                        .map_err(|_| anyhow::anyhow!("{}: unsupported ss_method '{}'", label, m))?;
                }
            }
        }

        // Validate frpc servers and inbound forward configurations.
        let mut frpc_server_names = std::collections::HashSet::new();
        for srv in self.frpc.servers() {
            if srv.name.trim().is_empty() {
                anyhow::bail!("frpc server name cannot be empty");
            }
            if srv.endpoint.trim().is_empty() {
                anyhow::bail!("frpc server '{}' endpoint cannot be empty", srv.name);
            }
            if !frpc_server_names.insert(srv.name.clone()) {
                anyhow::bail!("duplicate frpc server name: '{}'", srv.name);
            }
        }

        let mut used_server_ports = std::collections::HashSet::new();
        for item in &self.all_inbounds() {
            if let Some(fwd_cfg) = item.forward() {
                for fwd in fwd_cfg.items() {
                    if !frpc_server_names.contains(&fwd.server) {
                        anyhow::bail!(
                            "inbound '{}' forward refers to unknown frpc server '{}'",
                            item.listen(),
                            fwd.server
                        );
                    }
                    if fwd.remote_port == 0 {
                        anyhow::bail!(
                            "inbound '{}' forward to server '{}' specifies invalid remote_port 0",
                            item.listen(),
                            fwd.server
                        );
                    }
                    if !used_server_ports.insert((fwd.server.clone(), fwd.remote_port)) {
                        anyhow::bail!(
                            "duplicate forward remote_port {} on frpc server '{}'",
                            fwd.remote_port,
                            fwd.server
                        );
                    }
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct HookConfig {
    pub name: String,
    #[serde(flatten)]
    pub plugin: HookPluginConfig,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum HookPluginConfig {
    Script { script_path: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_config_with_groups() {
        let cfg = Config {
            inbound: InboundConfig::default(),
            inbounds: vec![],
            backends: vec![
                BackendConfig {
                    unhealthy_threshold: 1,
                    recover_threshold: 5,
                    hooks: vec![],
                    tcp: None,
                    network: None,
                    backend_type: "socks5".to_string(),
                    address: Some("127.0.0.1:8081".to_string()),
                    name: Some("b1".to_string()),
                    username: None,
                    password: None,
                    pool_size: 1,
                    bind_interface: None,
                    tls: None,
                    enabled: None,
                    force_healthy: false,
                },
                BackendConfig {
                    unhealthy_threshold: 1,
                    recover_threshold: 5,
                    hooks: vec![],
                    tcp: None,
                    network: None,
                    backend_type: "socks5".to_string(),
                    address: Some("127.0.0.1:8082".to_string()),
                    name: Some("b2".to_string()),
                    username: None,
                    password: None,
                    pool_size: 1,
                    bind_interface: None,
                    tls: None,
                    enabled: None,
                    force_healthy: false,
                },
            ],
            groups: vec![GroupConfig {
                name: "g1".to_string(),
                enabled: true,
                unhealthy_ratio: 1.0,
                hooks: vec![],
                strategy: GroupStrategy::UrlTest,
                members: vec![GroupMemberConfig::String("b1".to_string())],
            }],
            failover_order: Some(vec!["g1".to_string(), "b2".to_string()]),
            health_check: HealthCheckConfig::default(),
            web: WebConfig::default(),
            bind_interface: None,
            cpu_affinity: None,
            filter: FilterConfig::default(),
            advanced: AdvancedConfig::default(),
            hooks: vec![],
            run_dir: None,
            frpc: FrpcGlobalConfig::default(),
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_invalid_cycle_in_groups() {
        let cfg = Config {
            inbound: InboundConfig::default(),
            inbounds: vec![],
            backends: vec![BackendConfig {
                unhealthy_threshold: 1,
                recover_threshold: 5,
                hooks: vec![],
                tcp: None,
                network: None,
                backend_type: "socks5".to_string(),
                address: Some("127.0.0.1:8081".to_string()),
                name: Some("b1".to_string()),
                username: None,
                password: None,
                pool_size: 1,
                bind_interface: None,
                tls: None,
                enabled: None,
                force_healthy: false,
            }],
            groups: vec![
                GroupConfig {
                    name: "g1".to_string(),
                    enabled: true,
                    unhealthy_ratio: 1.0,
                    hooks: vec![],
                    strategy: GroupStrategy::UrlTest,
                    members: vec![GroupMemberConfig::String("g2".to_string())],
                },
                GroupConfig {
                    name: "g2".to_string(),
                    enabled: true,
                    unhealthy_ratio: 1.0,
                    hooks: vec![],
                    strategy: GroupStrategy::Failover,
                    members: vec![GroupMemberConfig::String("g1".to_string())],
                },
            ],
            failover_order: None,
            health_check: HealthCheckConfig::default(),
            web: WebConfig::default(),
            bind_interface: None,
            cpu_affinity: None,
            filter: FilterConfig::default(),
            advanced: AdvancedConfig::default(),
            hooks: vec![],
            run_dir: None,
            frpc: FrpcGlobalConfig::default(),
        };
        let err = cfg.validate().unwrap_err();
        assert!(
            err.to_string().contains("cycle detected"),
            "expected cycle error, got: {}",
            err
        );
    }

    #[test]
    fn test_valid_nested_groups() {
        let cfg = Config {
            inbound: InboundConfig::default(),
            inbounds: vec![],
            backends: vec![
                BackendConfig {
                    unhealthy_threshold: 1,
                    recover_threshold: 5,
                    hooks: vec![],
                    tcp: None,
                    network: None,
                    backend_type: "socks5".to_string(),
                    address: Some("127.0.0.1:8081".to_string()),
                    name: Some("b1".to_string()),
                    username: None,
                    password: None,
                    pool_size: 1,
                    bind_interface: None,
                    tls: None,
                    enabled: None,
                    force_healthy: false,
                },
                BackendConfig {
                    unhealthy_threshold: 1,
                    recover_threshold: 5,
                    hooks: vec![],
                    tcp: None,
                    network: None,
                    backend_type: "socks5".to_string(),
                    address: Some("127.0.0.1:8082".to_string()),
                    name: Some("b2".to_string()),
                    username: None,
                    password: None,
                    pool_size: 1,
                    bind_interface: None,
                    tls: None,
                    enabled: None,
                    force_healthy: false,
                },
            ],
            groups: vec![
                GroupConfig {
                    name: "leaf".to_string(),
                    enabled: true,
                    unhealthy_ratio: 1.0,
                    hooks: vec![],
                    strategy: GroupStrategy::UrlTest,
                    members: vec![
                        GroupMemberConfig::String("b1".to_string()),
                        GroupMemberConfig::String("b2".to_string()),
                    ],
                },
                GroupConfig {
                    name: "parent".to_string(),
                    enabled: true,
                    unhealthy_ratio: 1.0,
                    hooks: vec![],
                    strategy: GroupStrategy::Failover,
                    members: vec![GroupMemberConfig::String("leaf".to_string())],
                },
            ],
            failover_order: Some(vec!["parent".to_string()]),
            health_check: HealthCheckConfig::default(),
            web: WebConfig::default(),
            bind_interface: None,
            cpu_affinity: None,
            filter: FilterConfig::default(),
            advanced: AdvancedConfig::default(),
            hooks: vec![],
            run_dir: None,
            frpc: FrpcGlobalConfig::default(),
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_multiple_inbounds_parsing_and_resolution() {
        let yaml = r#"
inbounds:
  - type: socks5
    listen: "127.0.0.1:1080"
  - type: shadowsocks
    listen: "127.0.0.1:8388"
    password: "password123"
    method: "aes-256-gcm"
  - type: http
    listen: "127.0.0.1:8080"
backends:
  - type: socks5
    address: "127.0.0.1:8081"
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_ok());
        let resolved = cfg.all_inbounds();
        assert_eq!(resolved.len(), 3);

        match &resolved[0] {
            InboundItemConfig::Socks5 { listen, filter, .. } => {
                assert_eq!(listen, "127.0.0.1:1080");
                assert!(filter.is_none());
            }
            _ => panic!("Expected Socks5 inbound"),
        }

        match &resolved[1] {
            InboundItemConfig::Shadowsocks {
                listen,
                password,
                method,
                filter,
                ..
            } => {
                assert_eq!(listen, "127.0.0.1:8388");
                assert_eq!(password, "password123");
                assert_eq!(method, "aes-256-gcm");
                assert!(filter.is_none());
            }
            _ => panic!("Expected Shadowsocks inbound"),
        }

        match &resolved[2] {
            InboundItemConfig::Http { listen, filter, .. } => {
                assert_eq!(listen, "127.0.0.1:8080");
                assert!(filter.is_none());
            }
            _ => panic!("Expected HTTP inbound"),
        }
    }

    #[test]
    fn test_valid_config_with_direct_backend() {
        let yaml = r#"
backends:
  - name: "direct-out"
    type: direct
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.backends[0].backend_type, "direct");
    }

    #[test]
    fn test_invalid_direct_backend_with_address() {
        let yaml = r#"
backends:
  - name: "direct-out"
    type: direct
    address: "127.0.0.1:1080"
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_invalid_direct_backend_with_shadowsocks() {
        let yaml = r#"
backends:
  - name: "direct-out"
    type: direct
    username: "aes-256-gcm"
    password: "password"
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_socks5_uds_inbound_parsing() {
        let yaml = r#"
inbounds:
  - type: socks5
    listen: "unix:///tmp/raptorlb-socks.sock"
backends:
  - type: direct
    name: "direct-out"
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_ok());
        let inbounds = cfg.all_inbounds();
        assert_eq!(inbounds.len(), 1);
        match &inbounds[0] {
            InboundItemConfig::Socks5 { listen, .. } => {
                assert_eq!(listen, "unix:///tmp/raptorlb-socks.sock");
            }
            _ => panic!("Expected Socks5 inbound"),
        }
    }

    #[test]
    fn test_shadowsocks_uds_inbound_parsing() {
        let yaml = r#"
inbounds:
  - type: shadowsocks
    listen: "unix:///tmp/raptorlb-ss.sock"
    password: "pass"
    method: "chacha20-ietf-poly1305"
backends:
  - type: direct
    name: "direct-out"
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_ok());
        let inbounds = cfg.all_inbounds();
        assert_eq!(inbounds.len(), 1);
        match &inbounds[0] {
            InboundItemConfig::Shadowsocks {
                listen,
                password,
                method,
                ..
            } => {
                assert_eq!(listen, "unix:///tmp/raptorlb-ss.sock");
                assert_eq!(password, "pass");
                assert_eq!(method, "chacha20-ietf-poly1305");
            }
            _ => panic!("Expected Shadowsocks inbound"),
        }
    }

    #[test]
    fn test_http_uds_inbound_parsing() {
        let yaml = r#"
inbounds:
  - type: http
    listen: "unix:///tmp/raptorlb-http.sock"
backends:
  - type: direct
    name: "direct-out"
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_ok());
        let inbounds = cfg.all_inbounds();
        assert_eq!(inbounds.len(), 1);
        match &inbounds[0] {
            InboundItemConfig::Http { listen, .. } => {
                assert_eq!(listen, "unix:///tmp/raptorlb-http.sock");
            }
            _ => panic!("Expected HTTP inbound"),
        }
    }

    #[test]
    fn test_uds_backends_parsing() {
        let yaml = r#"
backends:
  - name: "ss-uds"
    type: ss
    address: "unix:///tmp/ss.sock"
    username: "chacha20-ietf-poly1305"
    password: "pass"
  - name: "socks5-uds"
    type: socks5
    address: "unix:///tmp/socks5.sock"
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.backends.len(), 2);
        assert_eq!(cfg.backends[0].backend_type, "ss");
        assert_eq!(
            cfg.backends[0].address.as_deref().unwrap(),
            "unix:///tmp/ss.sock"
        );
        assert_eq!(cfg.backends[1].backend_type, "socks5");
        assert_eq!(
            cfg.backends[1].address.as_deref().unwrap(),
            "unix:///tmp/socks5.sock"
        );
    }

    #[test]
    fn test_cpu_affinity_parsing() {
        let yaml = r#"
backends:
  - type: direct
cpu_affinity:
  worker_cores: [0, 1, 2]
  ancillary_cores: [3, 4]
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_ok());
        let affinity = cfg.cpu_affinity.unwrap();
        assert_eq!(affinity.worker_cores.unwrap(), vec![0, 1, 2]);
        assert_eq!(affinity.ancillary_cores.unwrap(), vec![3, 4]);
    }

    #[test]
    fn test_frpc_and_inbound_forward_parsing() {
        let yaml = r#"
frpc:
  - name: "hk-frps"
    endpoint: "203.0.113.10:7000"
    key: "secret-key-1"
  - name: "us-frps"
    endpoint: "198.51.100.20:7000"
    key: "secret-key-2"
    tcp_mux: false

inbounds:
  - type: socks5
    listen: "127.0.0.1:1081"
    forward:
      server: "hk-frps"
      remote_port: 11081
  - type: shadowsocks
    listen: "127.0.0.1:8389"
    password: "pass"
    method: "chacha20-ietf-poly1305"
    forward:
      - server: "hk-frps"
        remote_port: 18389
      - server: "us-frps"
        remote_port: 18389

backends:
  - type: direct
    name: "direct-out"
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.validate().is_ok());
        let servers = cfg.frpc.servers();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "hk-frps");
        assert_eq!(servers[0].endpoint, "203.0.113.10:7000");
        assert_eq!(servers[0].key.as_deref(), Some("secret-key-1"));
        assert!(servers[0].tcp_mux);
        assert!(!servers[1].tcp_mux);

        let inbounds = cfg.all_inbounds();
        assert_eq!(inbounds[0].forward().unwrap().items().len(), 1);
        assert_eq!(inbounds[1].forward().unwrap().items().len(), 2);
    }

    #[test]
    fn test_frpc_invalid_server_ref() {
        let yaml = r#"
frpc:
  - name: "hk-frps"
    endpoint: "203.0.113.10:7000"
    key: "secret-key-1"

inbounds:
  - type: socks5
    listen: "127.0.0.1:1081"
    forward:
      server: "nonexistent-frps"
      remote_port: 11081

backends:
  - type: direct
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("unknown frpc server"));
    }
}
