//! Fast Reverse Proxy Client (frpc) implementation compatible with fatedier/frp (frps).
//!
//! Submodules:
//! - [`protocol`]: frp JSON message framing, auth key derivation, and wire structs
//! - [`crypto`]: AES-128-CFB control stream encryption (`fatedier/golib/crypto`)
//! - [`yamux`]: HashiCorp Yamux multiplexer and `FrpWorkStream` transport enum
//! - [`pool`]: pre-established work connection pool and `frps` transport connector

pub mod crypto;
pub mod pool;
pub mod protocol;
pub mod yamux;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result};
use rustc_hash::FxHashMap;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::backend::{
    BackendPool, FrpcProxyStatusView, FrpcRuntimeCounters, FrpcServerStatusView,
    InboundForwardView,
};
use crate::config::{Config, FrpcServerConfig, InboundItemConfig};
use crate::hook::HookEvent;
use crate::inbound::PrebuiltInboundHandler;

use crypto::{FrpCryptoReader, FrpCryptoWriter, derive_frp_crypto_key};
use pool::{FrpcConnectionPool, FrpcConnector};
use protocol::{
    DEFAULT_FRPC_POOL_COUNT, LoginMsg, LoginRespMsg, MSG_TYPE_LOGIN, MSG_TYPE_LOGIN_RESP,
    MSG_TYPE_NEW_PROXY, MSG_TYPE_NEW_PROXY_RESP, MSG_TYPE_NEW_WORK_CONN, MSG_TYPE_PING,
    MSG_TYPE_PONG, MSG_TYPE_REQ_WORK_CONN, MSG_TYPE_START_WORK_CONN, NewProxyMsg,
    NewProxyRespMsg, NewWorkConnMsg, PingMsg, PongMsg, StartWorkConnMsg, compute_auth_key,
    current_unix_timestamp, read_frp_raw_msg, write_frp_msg,
};

#[derive(Clone)]
pub struct ForwardedProxyEntry {
    pub proxy_name: String,
    pub remote_port: u16,
    pub inbound: InboundItemConfig,
    pub handler: Arc<PrebuiltInboundHandler>,
}

/// Start all configured frpc client sessions for inbounds that have a `forward` block.
///
/// Control sessions run on `ctrl_handle`, while each forwarded work connection
/// (`handle_work_connection` + inbound protocol dispatch & relay) is scheduled
/// round-robin onto `worker_handles` (`raptorlb-worker-*` threads).
pub fn start_frpc_clients(
    config: &Config,
    pool: BackendPool,
    prebuilt_inbounds: &[(InboundItemConfig, Arc<PrebuiltInboundHandler>)],
    cancel: CancellationToken,
    ctrl_handle: &tokio::runtime::Handle,
    worker_handles: Arc<Vec<tokio::runtime::Handle>>,
    hook_tx: Option<mpsc::UnboundedSender<HookEvent>>,
) {
    let servers = config.frpc.servers();
    if servers.is_empty() {
        pool.frpc_status.lock().clear();
        return;
    }

    let mut server_proxies: HashMap<String, Vec<ForwardedProxyEntry>> = HashMap::new();
    for (idx, (inbound, prebuilt_handler)) in prebuilt_inbounds.iter().enumerate() {
        let proto_short = match inbound {
            InboundItemConfig::Socks5 { .. } => "socks5",
            InboundItemConfig::Shadowsocks { .. } => "ss",
            InboundItemConfig::Http { .. } => "http",
            InboundItemConfig::Mtproto { .. } => "mtproto",
        };
        let listen = inbound.listen().to_string();

        if let Some(fwd_cfg) = inbound.forward() {
            let mut inbound_fwds = Vec::new();
            for fwd in fwd_cfg.items() {
                let base_name = fwd
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("raptorlb-{}-{}-{}", proto_short, idx, fwd.remote_port));
                let proxy_name = if let Some(user) = servers
                    .iter()
                    .find(|s| s.name == fwd.server)
                    .and_then(|s| s.user.as_deref())
                    .filter(|u| !u.is_empty())
                {
                    let prefix = format!("{}.", user);
                    if base_name.starts_with(&prefix) {
                        base_name
                    } else {
                        format!("{}{}", prefix, base_name)
                    }
                } else {
                    base_name
                };
                inbound_fwds.push(InboundForwardView {
                    server: fwd.server.clone(),
                    remote_port: fwd.remote_port,
                    name: Some(proxy_name.clone()),
                });
                server_proxies
                    .entry(fwd.server.clone())
                    .or_default()
                    .push(ForwardedProxyEntry {
                        proxy_name,
                        remote_port: fwd.remote_port,
                        inbound: inbound.clone(),
                        handler: prebuilt_handler.clone(),
                    });
            }
            pool.set_inbound_forwards(&listen, inbound_fwds);
        } else {
            pool.set_inbound_forwards(&listen, Vec::new());
        }
    }

    // Initialize frpc status entries for all configured servers
    let mut server_counters: HashMap<String, Arc<FrpcRuntimeCounters>> = HashMap::new();
    {
        let mut status_guard = pool.frpc_status.lock();
        status_guard.clear();
        for srv in &servers {
            let counters = Arc::new(FrpcRuntimeCounters::default());
            server_counters.insert(srv.name.clone(), counters.clone());
            let proxies_for_srv = server_proxies.get(&srv.name).cloned().unwrap_or_default();
            let proxy_views = proxies_for_srv
                .iter()
                .map(|p| {
                    let inbound_type = match &p.inbound {
                        InboundItemConfig::Socks5 { .. } => "socks5",
                        InboundItemConfig::Shadowsocks { .. } => "shadowsocks",
                        InboundItemConfig::Http { .. } => "http",
                        InboundItemConfig::Mtproto { .. } => "mtproto",
                    }
                    .to_string();
                    FrpcProxyStatusView {
                        proxy_name: p.proxy_name.clone(),
                        remote_port: p.remote_port,
                        inbound_listen: p.inbound.listen().to_string(),
                        inbound_type,
                        registered: false,
                        remote_addr: None,
                        error: None,
                    }
                })
                .collect();

            status_guard.push(FrpcServerStatusView {
                name: srv.name.clone(),
                endpoint: srv.endpoint.clone(),
                user: srv.user.clone().filter(|u| !u.is_empty()),
                connected: false,
                tcp_mux: srv.tcp_mux,
                tls: srv.tls,
                pool_count: srv.pool_count.unwrap_or(DEFAULT_FRPC_POOL_COUNT),
                pool_hits: 0,
                pool_misses: 0,
                active_work_conns: 0,
                total_work_conns: 0,
                disconnect_count: 0,
                last_login_at: None,
                run_id: None,
                server_version: None,
                last_error: None,
                proxies: proxy_views,
                runtime_counters: counters,
            });
        }
    }

    for srv in servers {
        let proxies = match server_proxies.remove(&srv.name) {
            Some(p) if !p.is_empty() => p,
            _ => continue,
        };
        let counters = server_counters
            .remove(&srv.name)
            .unwrap_or_else(|| Arc::new(FrpcRuntimeCounters::default()));
        let pool_clone = pool.clone();
        let cancel_clone = cancel.clone();
        let bind_iface = config.bind_interface.clone();
        let workers_clone = worker_handles.clone();
        let hook_tx_clone = hook_tx.clone();
        ctrl_handle.spawn(async move {
            run_frpc_server_loop(
                srv,
                proxies,
                pool_clone,
                bind_iface,
                counters,
                workers_clone,
                hook_tx_clone,
                cancel_clone,
            )
            .await;
        });
    }
}

fn update_frpc_server_status<F>(pool: &BackendPool, server_name: &str, f: F)
where
    F: FnOnce(&mut FrpcServerStatusView),
{
    let mut guard = pool.frpc_status.lock();
    if let Some(srv) = guard.iter_mut().find(|s| s.name == server_name) {
        f(srv);
    }
}

async fn run_frpc_server_loop(
    server_cfg: FrpcServerConfig,
    proxies: Vec<ForwardedProxyEntry>,
    pool: BackendPool,
    bind_interface: Option<String>,
    counters: Arc<FrpcRuntimeCounters>,
    worker_handles: Arc<Vec<tokio::runtime::Handle>>,
    hook_tx: Option<mpsc::UnboundedSender<HookEvent>>,
    cancel: CancellationToken,
) {
    let mut backoff = Duration::from_secs(1);
    let next_worker = Arc::new(AtomicUsize::new(0));
    // Suppress duplicate disconnect notifications across consecutive failed reconnect attempts
    // until a fresh login succeeds.
    let mut disconnect_notified = false;

    loop {
        if cancel.is_cancelled() {
            break;
        }

        tracing::info!(
            server = %server_cfg.name,
            endpoint = %server_cfg.endpoint,
            proxies = proxies.len(),
            "connecting to frps server"
        );

        let session_logged_in = AtomicBool::new(false);

        match run_frpc_session(
            &server_cfg,
            &proxies,
            &pool,
            bind_interface.as_deref(),
            &counters,
            &worker_handles,
            &next_worker,
            hook_tx.as_ref(),
            &session_logged_in,
            &cancel,
        )
        .await
        {
            Ok(()) => {
                break;
            }
            Err(e) => {
                if cancel.is_cancelled() {
                    break;
                }
                let logged_in = session_logged_in.load(Ordering::Acquire);
                if logged_in {
                    backoff = Duration::from_secs(1);
                }
                let err_str = e.to_string();
                counters.disconnect_count.fetch_add(1, Ordering::Relaxed);
                update_frpc_server_status(&pool, &server_cfg.name, |s| {
                    s.connected = false;
                    s.last_error = Some(err_str.clone());
                    for p in &mut s.proxies {
                        p.registered = false;
                    }
                });

                if (logged_in || !disconnect_notified) && !server_cfg.hooks.is_empty() {
                    if let Some(ref tx) = hook_tx {
                        let _ = tx.send(HookEvent::FrpcDisconnected {
                            server: server_cfg.name.clone(),
                            endpoint: server_cfg.endpoint.clone(),
                            error: err_str,
                            hooks: server_cfg.hooks.clone(),
                            timestamp: chrono::Utc::now().timestamp(),
                        });
                    }
                    disconnect_notified = true;
                }

                tracing::warn!(
                    server = %server_cfg.name,
                    endpoint = %server_cfg.endpoint,
                    error = %e,
                    retry_in_secs = backoff.as_secs(),
                    "frpc session disconnected, will reconnect"
                );
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_frpc_session(
    server_cfg: &FrpcServerConfig,
    proxies: &[ForwardedProxyEntry],
    pool: &BackendPool,
    bind_interface: Option<&str>,
    counters: &Arc<FrpcRuntimeCounters>,
    worker_handles: &Arc<Vec<tokio::runtime::Handle>>,
    next_worker: &AtomicUsize,
    hook_tx: Option<&mpsc::UnboundedSender<HookEvent>>,
    session_logged_in: &AtomicBool,
    cancel: &CancellationToken,
) -> Result<()> {
    let connector = Arc::new(FrpcConnector::open(server_cfg, bind_interface).await?);
    let mut ctrl_stream = connector.connect().await?;

    let pool_count = server_cfg.pool_count.unwrap_or(DEFAULT_FRPC_POOL_COUNT);

    // 1. Send Login message
    let timestamp = current_unix_timestamp();
    let privilege_key = compute_auth_key(server_cfg.key.as_deref(), timestamp);
    let login_msg = LoginMsg {
        version: "0.61.0".to_string(),
        hostname: String::new(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        user: server_cfg.user.clone().unwrap_or_default(),
        privilege_key,
        timestamp,
        run_id: String::new(),
        metas: HashMap::new(),
        pool_count,
    };

    write_frp_msg(&mut ctrl_stream, MSG_TYPE_LOGIN, &login_msg).await?;

    // 2. Read LoginResp message
    let (resp_type, resp_payload) =
        tokio::time::timeout(Duration::from_secs(10), read_frp_raw_msg(&mut ctrl_stream))
            .await
            .context("timeout waiting for frps LoginResp")??;

    if resp_type != MSG_TYPE_LOGIN_RESP {
        anyhow::bail!(
            "unexpected message type from frps after Login: '{}' (0x{:02x})",
            resp_type as char,
            resp_type
        );
    }

    let login_resp: LoginRespMsg =
        serde_json::from_slice(&resp_payload).context("parsing frps LoginResp")?;
    if !login_resp.error.is_empty() {
        anyhow::bail!("frps Login rejected: {}", login_resp.error);
    }
    if login_resp.run_id.is_empty() {
        anyhow::bail!("frps LoginResp returned empty run_id");
    }

    let run_id = login_resp.run_id.clone();
    session_logged_in.store(true, Ordering::Release);
    update_frpc_server_status(pool, &server_cfg.name, |s| {
        s.connected = true;
        s.last_login_at = Some(chrono::Utc::now());
        s.run_id = Some(login_resp.run_id.clone());
        s.server_version = if login_resp.version.is_empty() {
            None
        } else {
            Some(login_resp.version.clone())
        };
        s.last_error = None;
    });

    if !server_cfg.hooks.is_empty() {
        if let Some(tx) = hook_tx {
            let _ = tx.send(HookEvent::FrpcLoggedIn {
                server: server_cfg.name.clone(),
                endpoint: server_cfg.endpoint.clone(),
                run_id: run_id.clone(),
                hooks: server_cfg.hooks.clone(),
                timestamp: chrono::Utc::now().timestamp(),
            });
        }
    }

    tracing::info!(
        server = %server_cfg.name,
        endpoint = %server_cfg.endpoint,
        run_id = %run_id,
        server_version = %login_resp.version,
        pool_count = pool_count,
        "frpc logged in to frps successfully"
    );

    // Initialize the client-side work connection pool so work streams are pre-connected
    let conn_pool = FrpcConnectionPool::new(connector.clone(), pool_count, counters.clone());

    // Build proxy routing map by proxy_name using FxHashMap for fast lookup
    let mut proxy_map = FxHashMap::default();
    for p in proxies {
        proxy_map.insert(p.proxy_name.clone(), p.clone());
    }
    let proxy_map = Arc::new(proxy_map);

    // Split control stream and wrap with frp AES-128-CFB control stream encryption.
    // In official fatedier/frp (server/service.go:610 & client/service.go:350), Login & LoginResp
    // are sent unencrypted on the transport, and immediately after LoginResp both frpc and frps
    // ALWAYS wrap the control connection in `netpkg.NewCryptoReadWriter` (regardless of TLS).
    let (raw_rd, raw_wr) = tokio::io::split(ctrl_stream);
    let crypto_key = derive_frp_crypto_key(server_cfg.key.as_deref());
    let mut ctrl_rd = FrpCryptoReader::new(raw_rd, crypto_key);
    let mut ctrl_wr_inner = FrpCryptoWriter::new(raw_wr, crypto_key)?;

    // 3. Register each forwarded inbound via NewProxy
    for p in proxies {
        let new_proxy = NewProxyMsg {
            proxy_name: p.proxy_name.clone(),
            proxy_type: "tcp".to_string(),
            use_encryption: false,
            use_compression: false,
            group: String::new(),
            group_key: String::new(),
            metas: HashMap::new(),
            remote_port: p.remote_port as i32,
        };
        write_frp_msg(&mut ctrl_wr_inner, MSG_TYPE_NEW_PROXY, &new_proxy).await?;
    }

    let ctrl_wr = Arc::new(Mutex::new(ctrl_wr_inner));

    let mut heartbeat_interval = tokio::time::interval(Duration::from_secs(30));
    heartbeat_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat_interval.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                conn_pool.shutdown();
                return Ok(());
            }
            _ = heartbeat_interval.tick() => {
                if let FrpcConnector::Yamux(ref sess) = *connector {
                    if !sess.is_alive() {
                        conn_pool.shutdown();
                        anyhow::bail!("yamux session closed");
                    }
                    sess.send_ping();
                }
                let ts = current_unix_timestamp();
                let pk = compute_auth_key(server_cfg.key.as_deref(), ts);
                let ping = PingMsg {
                    privilege_key: pk,
                    timestamp: ts,
                };
                let mut wr = ctrl_wr.lock().await;
                write_frp_msg(&mut *wr, MSG_TYPE_PING, &ping).await?;
            }
            msg_res = read_frp_raw_msg(&mut ctrl_rd) => {
                let (msg_type, payload) = match msg_res {
                    Ok(v) => v,
                    Err(e) => {
                        conn_pool.shutdown();
                        return Err(e);
                    }
                };
                match msg_type {
                    MSG_TYPE_NEW_PROXY_RESP => {
                        let resp: NewProxyRespMsg = serde_json::from_slice(&payload)?;
                        if !resp.error.is_empty() {
                            update_frpc_server_status(pool, &server_cfg.name, |s| {
                                if let Some(p) = s.proxies.iter_mut().find(|p| p.proxy_name == resp.proxy_name) {
                                    p.registered = false;
                                    p.error = Some(resp.error.clone());
                                }
                            });
                            tracing::error!(
                                server = %server_cfg.name,
                                proxy_name = %resp.proxy_name,
                                error = %resp.error,
                                "frps rejected NewProxy registration"
                            );
                        } else {
                            update_frpc_server_status(pool, &server_cfg.name, |s| {
                                if let Some(p) = s.proxies.iter_mut().find(|p| p.proxy_name == resp.proxy_name) {
                                    p.registered = true;
                                    p.remote_addr = if resp.remote_addr.is_empty() {
                                        None
                                    } else {
                                        Some(resp.remote_addr.clone())
                                    };
                                    p.error = None;
                                }
                            });
                            tracing::info!(
                                server = %server_cfg.name,
                                proxy_name = %resp.proxy_name,
                                remote_addr = %resp.remote_addr,
                                "frpc registered proxy on frps"
                            );
                        }
                    }
                    MSG_TYPE_REQ_WORK_CONN => {
                        let conn_pool_clone = conn_pool.clone();
                        let run_id_clone = run_id.clone();
                        let key_clone = server_cfg.key.clone();
                        let server_name = server_cfg.name.clone();
                        let proxy_map_clone = proxy_map.clone();
                        let pool_clone = pool.clone();
                        let counters_clone = counters.clone();

                        let work_fut = async move {
                            if let Err(e) = handle_work_connection(
                                conn_pool_clone,
                                run_id_clone,
                                key_clone,
                                server_name,
                                proxy_map_clone,
                                pool_clone,
                                counters_clone,
                            )
                            .await
                            {
                                tracing::debug!(error = %e, "frpc work connection finished with error");
                            }
                        };

                        if !worker_handles.is_empty() {
                            let idx = next_worker.fetch_add(1, Ordering::Relaxed)
                                % worker_handles.len();
                            worker_handles[idx].spawn(work_fut);
                        } else {
                            tokio::spawn(work_fut);
                        }
                    }
                    MSG_TYPE_PONG => {
                        let pong: PongMsg = serde_json::from_slice(&payload).unwrap_or_default();
                        if !pong.error.is_empty() {
                            conn_pool.shutdown();
                            anyhow::bail!("frps Pong error: {}", pong.error);
                        }
                    }
                    other => {
                        tracing::debug!(
                            server = %server_cfg.name,
                            msg_type = other,
                            "ignoring unknown frps control message"
                        );
                    }
                }
            }
        }
    }
}

async fn handle_work_connection(
    conn_pool: Arc<FrpcConnectionPool>,
    run_id: String,
    key: Option<String>,
    server_name: String,
    proxy_map: Arc<FxHashMap<String, ForwardedProxyEntry>>,
    pool: BackendPool,
    counters: Arc<FrpcRuntimeCounters>,
) -> Result<()> {
    let mut work_stream = conn_pool.acquire().await?;

    let ts = current_unix_timestamp();
    let privilege_key = compute_auth_key(key.as_deref(), ts);
    let new_work_msg = NewWorkConnMsg {
        run_id,
        privilege_key,
        timestamp: ts,
    };
    write_frp_msg(&mut work_stream, MSG_TYPE_NEW_WORK_CONN, &new_work_msg).await?;

    // Wait for StartWorkConn from frps
    let (msg_type, payload) = read_frp_raw_msg(&mut work_stream).await?;
    if msg_type != MSG_TYPE_START_WORK_CONN {
        anyhow::bail!(
            "expected StartWorkConn ('s') on work connection, got 0x{:02x}",
            msg_type
        );
    }

    let start_msg: StartWorkConnMsg = serde_json::from_slice(&payload)?;
    if !start_msg.error.is_empty() {
        anyhow::bail!("StartWorkConn error from frps: {}", start_msg.error);
    }

    let entry = match proxy_map.get(&start_msg.proxy_name) {
        Some(e) => e,
        None => {
            anyhow::bail!(
                "frps requested unknown proxy_name '{}' on server '{}'",
                start_msg.proxy_name,
                server_name
            );
        }
    };

    let client_id = start_msg
        .src_addr
        .parse::<std::net::IpAddr>()
        .map(crate::stats::ClientId::Ip)
        .or_else(|_| {
            start_msg
                .src_addr
                .parse::<std::net::SocketAddr>()
                .map(|sa| crate::stats::ClientId::Ip(sa.ip()))
        })
        .unwrap_or(crate::stats::ClientId::Unix);

    tracing::debug!(
        server = %server_name,
        proxy_name = %start_msg.proxy_name,
        remote_port = entry.remote_port,
        client = %client_id,
        "dispatching frpc work connection to local inbound handler"
    );

    counters.total_work_conns.fetch_add(1, Ordering::Relaxed);
    counters.active_work_conns.fetch_add(1, Ordering::Relaxed);

    let res = entry.handler.dispatch(work_stream, client_id, pool).await;

    counters.active_work_conns.fetch_sub(1, Ordering::Relaxed);

    res
}

#[cfg(test)]
mod tests {
    use super::protocol::ReqWorkConnMsg;
    use super::yamux::YamuxSession;
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_compute_auth_key() {
        // Known MD5("12345678" + "1500000000") = 0dc07970c2b59a466ed9b2398ef63ea7
        let key = compute_auth_key(Some("12345678"), 1500000000);
        assert_eq!(key.len(), 32);
        assert_eq!(key, "0dc07970c2b59a466ed9b2398ef63ea7");

        // Empty token
        let empty_key = compute_auth_key(None, 1500000000);
        assert_eq!(empty_key.len(), 32);
        assert_ne!(key, empty_key);
    }

    #[tokio::test]
    async fn test_frp_msg_framing_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(4096);

        let login = LoginMsg {
            version: "0.61.0".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            privilege_key: "abcdef".to_string(),
            timestamp: 123456789,
            pool_count: 1,
            ..Default::default()
        };

        write_frp_msg(&mut client, MSG_TYPE_LOGIN, &login)
            .await
            .unwrap();

        let (msg_type, payload) = read_frp_raw_msg(&mut server).await.unwrap();
        assert_eq!(msg_type, MSG_TYPE_LOGIN);
        let decoded: LoginMsg = serde_json::from_slice(&payload).unwrap();
        assert_eq!(decoded.version, "0.61.0");
        assert_eq!(decoded.privilege_key, "abcdef");
        assert_eq!(decoded.timestamp, 123456789);
    }

    #[tokio::test]
    async fn test_yamux_multiplexing_roundtrip() {
        let (c_conn, s_conn) = tokio::io::duplex(65536);
        let client_sess = YamuxSession::client(c_conn);
        let (_server_sess, mut accept_rx) = YamuxSession::server(s_conn);

        let mut s1 = client_sess.open_stream().unwrap();
        let mut s2 = client_sess.open_stream().unwrap();

        s1.write_all(b"hello stream 1").await.unwrap();
        s2.write_all(b"hello stream 2").await.unwrap();

        let mut srv_s1 = accept_rx.recv().await.unwrap();
        let mut srv_s2 = accept_rx.recv().await.unwrap();

        let mut buf1 = [0u8; 14];
        srv_s1.read_exact(&mut buf1).await.unwrap();
        assert_eq!(&buf1, b"hello stream 1");

        let mut buf2 = [0u8; 14];
        srv_s2.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"hello stream 2");

        srv_s1.write_all(b"reply 1").await.unwrap();
        let mut rbuf1 = [0u8; 7];
        s1.read_exact(&mut rbuf1).await.unwrap();
        assert_eq!(&rbuf1, b"reply 1");
    }

    #[tokio::test]
    async fn test_frpc_end_to_end_with_mock_frps() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            }
        });

        let frps_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frps_addr = frps_listener.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

        tokio::spawn(async move {
            let (tcp_conn, _) = frps_listener.accept().await.unwrap();
            let (_srv_sess, mut accept_rx) = YamuxSession::server(tcp_conn);

            let mut ctrl_stream = accept_rx.recv().await.unwrap();
            let (mtype, payload) = read_frp_raw_msg(&mut ctrl_stream).await.unwrap();
            assert_eq!(mtype, MSG_TYPE_LOGIN);
            let login: LoginMsg = serde_json::from_slice(&payload).unwrap();
            assert_eq!(
                login.privilege_key,
                compute_auth_key(Some("my-secret-token"), login.timestamp)
            );

            let login_resp = LoginRespMsg {
                version: "0.67.0".to_string(),
                run_id: "run-12345".to_string(),
                server_udp_port: 0,
                error: String::new(),
            };
            write_frp_msg(&mut ctrl_stream, MSG_TYPE_LOGIN_RESP, &login_resp)
                .await
                .unwrap();

            let crypto_key = derive_frp_crypto_key(Some("my-secret-token"));
            let (raw_rd, raw_wr) = tokio::io::split(ctrl_stream);
            let mut ctrl_rd = FrpCryptoReader::new(raw_rd, crypto_key);
            let mut ctrl_wr = FrpCryptoWriter::new(raw_wr, crypto_key).unwrap();

            let (mtype, payload) = read_frp_raw_msg(&mut ctrl_rd).await.unwrap();
            assert_eq!(mtype, MSG_TYPE_NEW_PROXY);
            let new_proxy: NewProxyMsg = serde_json::from_slice(&payload).unwrap();
            assert_eq!(new_proxy.remote_port, 11081);
            assert_eq!(new_proxy.proxy_type, "tcp");

            let proxy_resp = NewProxyRespMsg {
                proxy_name: new_proxy.proxy_name.clone(),
                remote_addr: "0.0.0.0:11081".to_string(),
                error: String::new(),
            };
            write_frp_msg(&mut ctrl_wr, MSG_TYPE_NEW_PROXY_RESP, &proxy_resp)
                .await
                .unwrap();

            write_frp_msg(&mut ctrl_wr, MSG_TYPE_REQ_WORK_CONN, &ReqWorkConnMsg {})
                .await
                .unwrap();

            let mut work_stream = accept_rx.recv().await.unwrap();
            let (mtype, payload) = read_frp_raw_msg(&mut work_stream).await.unwrap();
            assert_eq!(mtype, MSG_TYPE_NEW_WORK_CONN);
            let new_work: NewWorkConnMsg = serde_json::from_slice(&payload).unwrap();
            assert_eq!(new_work.run_id, "run-12345");

            let start_work = StartWorkConnMsg {
                proxy_name: new_proxy.proxy_name,
                src_addr: "127.0.0.1".to_string(),
                dst_addr: "127.0.0.1".to_string(),
                src_port: 54321,
                dst_port: 11081,
                error: String::new(),
            };
            write_frp_msg(&mut work_stream, MSG_TYPE_START_WORK_CONN, &start_work)
                .await
                .unwrap();

            work_stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut auth_resp = [0u8; 2];
            work_stream.read_exact(&mut auth_resp).await.unwrap();
            assert_eq!(auth_resp, [0x05, 0x00]);

            let mut connect_req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            connect_req.extend_from_slice(&echo_addr.port().to_be_bytes());
            work_stream.write_all(&connect_req).await.unwrap();

            let mut conn_resp = [0u8; 10];
            work_stream.read_exact(&mut conn_resp).await.unwrap();
            assert_eq!(conn_resp[1], 0x00);

            work_stream.write_all(b"ping through frp").await.unwrap();
            let mut echo_buf = vec![0u8; 16];
            work_stream.read_exact(&mut echo_buf).await.unwrap();
            let _ = done_tx.send(echo_buf);
        });

        let (_tx, rx) = tokio::sync::watch::channel(0u64);
        let backend_cfg = crate::config::BackendConfig {
            backend_type: "direct".to_string(),
            address: None,
            username: None,
            password: None,
            name: Some("direct-out".to_string()),
            pool_size: 1,
            bind_interface: None,
            tls: None,
            enabled: Some(true),
            force_healthy: true,
            hooks: vec![],
            network: None,
            unhealthy_threshold: 1,
            recover_threshold: 1,
            tcp: None,
        };
        let pool = BackendPool::new(
            &[backend_cfg],
            &[],
            None,
            None,
            rx,
            &crate::config::FilterConfig {
                enabled: false,
                ..Default::default()
            },
            tokio::runtime::Handle::current(),
            std::collections::HashSet::new(),
            None,
            None,
        )
        .unwrap();

        let server_cfg = FrpcServerConfig {
            name: "test-frps".to_string(),
            endpoint: frps_addr.to_string(),
            key: Some("my-secret-token".to_string()),
            tcp_mux: true,
            tls: false,
            tls_custom_first_byte: false,
            user: None,
            pool_count: Some(1),
            hooks: vec!["test_hook".to_string()],
        };
        let inbound_cfg = InboundItemConfig::Socks5 {
            listen: "127.0.0.1:1081".to_string(),
            username: None,
            password: None,
            tls: None,
            filter: None,
            route: None,
            network: None,
            forward: None,
        };
        let handler = Arc::new(PrebuiltInboundHandler::from_config(&inbound_cfg, &pool).unwrap());
        let proxies = vec![ForwardedProxyEntry {
            proxy_name: "raptorlb-socks5-0-11081".to_string(),
            remote_port: 11081,
            inbound: inbound_cfg,
            handler,
        }];

        let (hook_tx, mut hook_rx) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let pool_clone = pool.clone();
        let counters = Arc::new(FrpcRuntimeCounters::default());
        let worker_handles = Arc::new(Vec::new());
        let next_worker = Arc::new(AtomicUsize::new(0));
        let session_task = tokio::spawn(async move {
            let logged_in = AtomicBool::new(false);
            let _ = run_frpc_session(
                &server_cfg,
                &proxies,
                &pool_clone,
                None,
                &counters,
                &worker_handles,
                &next_worker,
                Some(&hook_tx),
                &logged_in,
                &cancel_clone,
            )
            .await;
        });

        let echoed = tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"ping through frp");

        // Verify FrpcLoggedIn hook event was emitted
        let hook_ev = tokio::time::timeout(Duration::from_secs(2), hook_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match hook_ev {
            HookEvent::FrpcLoggedIn {
                server,
                run_id,
                hooks,
                ..
            } => {
                assert_eq!(server, "test-frps");
                assert_eq!(run_id, "run-12345");
                assert_eq!(hooks, vec!["test_hook".to_string()]);
            }
            other => panic!("expected FrpcLoggedIn, got {:?}", other),
        }

        cancel.cancel();
        let _ = session_task.await;
    }

    #[tokio::test]
    async fn test_frpc_disconnect_hook_emitted_once_across_retries() {
        let (_tx, rx) = tokio::sync::watch::channel(0u64);
        let pool = BackendPool::new(
            &[],
            &[],
            None,
            None,
            rx,
            &crate::config::FilterConfig {
                enabled: false,
                ..Default::default()
            },
            tokio::runtime::Handle::current(),
            std::collections::HashSet::new(),
            None,
            None,
        )
        .unwrap();

        // Bind and immediately drop listener so port refuses connections
        let closed_addr = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };

        let server_cfg = FrpcServerConfig {
            name: "offline-frps".to_string(),
            endpoint: closed_addr.to_string(),
            key: None,
            tcp_mux: true,
            tls: false,
            tls_custom_first_byte: false,
            user: None,
            pool_count: Some(1),
            hooks: vec!["alert_hook".to_string()],
        };

        let (hook_tx, mut hook_rx) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let counters = Arc::new(FrpcRuntimeCounters::default());
        let workers = Arc::new(Vec::new());

        let loop_task = tokio::spawn(async move {
            run_frpc_server_loop(
                server_cfg,
                Vec::new(),
                pool,
                None,
                counters,
                workers,
                Some(hook_tx),
                cancel_clone,
            )
            .await;
        });

        let ev = tokio::time::timeout(Duration::from_secs(2), hook_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ev {
            HookEvent::FrpcDisconnected {
                server,
                hooks,
                error,
                ..
            } => {
                assert_eq!(server, "offline-frps");
                assert_eq!(hooks, vec!["alert_hook".to_string()]);
                assert!(!error.is_empty());
            }
            other => panic!("expected FrpcDisconnected, got {:?}", other),
        }

        // Wait past the 1s first retry backoff and confirm no duplicate disconnect spam is sent
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(hook_rx.try_recv().is_err());

        cancel.cancel();
        let _ = loop_task.await;
    }

    #[tokio::test]
    async fn test_frp_aes_cfb_crypto_roundtrip() {
        let key = derive_frp_crypto_key(Some("test-token-123"));
        let (c_conn, s_conn) = tokio::io::duplex(4096);
        let (c_rd, c_wr) = tokio::io::split(c_conn);
        let (s_rd, s_wr) = tokio::io::split(s_conn);

        let mut writer = FrpCryptoWriter::new(c_wr, key).unwrap();
        let mut reader = FrpCryptoReader::new(s_rd, key);

        let msg1 = ReqWorkConnMsg {};
        let msg2 = NewProxyMsg {
            proxy_name: "raptorlb-socks5-0-11081".to_string(),
            proxy_type: "tcp".to_string(),
            remote_port: 11081,
            ..Default::default()
        };
        write_frp_msg(&mut writer, MSG_TYPE_REQ_WORK_CONN, &msg1)
            .await
            .unwrap();
        write_frp_msg(&mut writer, MSG_TYPE_NEW_PROXY, &msg2)
            .await
            .unwrap();

        let (t1, p1) = read_frp_raw_msg(&mut reader).await.unwrap();
        assert_eq!(t1, MSG_TYPE_REQ_WORK_CONN);
        assert_eq!(p1, b"{}");

        let (t2, p2) = read_frp_raw_msg(&mut reader).await.unwrap();
        assert_eq!(t2, MSG_TYPE_NEW_PROXY);
        let decoded: NewProxyMsg = serde_json::from_slice(&p2).unwrap();
        assert_eq!(decoded.proxy_name, "raptorlb-socks5-0-11081");
        assert_eq!(decoded.remote_port, 11081);

        let mut s_writer = FrpCryptoWriter::new(s_wr, key).unwrap();
        let mut c_reader = FrpCryptoReader::new(c_rd, key);
        let sample = b"0123456789abcdef-cross-block-payload-!@#";
        s_writer.write_all(sample).await.unwrap();
        s_writer.flush().await.unwrap();

        let mut out = Vec::with_capacity(sample.len());
        let mut one = [0u8; 1];
        for _ in 0..sample.len() {
            c_reader.read_exact(&mut one).await.unwrap();
            out.push(one[0]);
        }
        assert_eq!(out.as_slice(), sample);
    }

    #[tokio::test]
    async fn test_yamux_flow_control_large_transfer() {
        let (c_conn, s_conn) = tokio::io::duplex(65536);
        let client_sess = YamuxSession::client(c_conn);
        let (_server_sess, mut accept_rx) = YamuxSession::server(s_conn);

        let mut c_stream = client_sess.open_stream().unwrap();
        let mut s_stream = accept_rx.recv().await.unwrap();

        let total = 1024 * 1024usize;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let writer = tokio::spawn(async move {
            c_stream.write_all(&payload).await.unwrap();
            c_stream.shutdown().await.unwrap();
        });

        let mut received = Vec::with_capacity(total);
        s_stream.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();

        assert_eq!(received.len(), total);
        assert_eq!(received, expected);
    }
}
