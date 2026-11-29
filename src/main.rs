//! RaptorLB — A high-performance SOCKS5 proxy load balancer.
//!
//! Accepts SOCKS5 and Shadowsocks inbound connections, forwards them through
//! an ordered list of SOCKS5h backends with health checking and failover.

mod backend;
pub mod config;
pub mod filter;
pub mod frpc;
pub mod health;
pub mod hook;
pub mod inbound;
mod outbound;
mod relay;
mod route_watcher;
pub mod router;
mod scheduler;
pub mod stats;
pub mod tls;
pub mod udp;
mod web;

#[cfg(not(target_env = "msvc"))]
use tikv_jemallocator::Jemalloc;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

use std::path::PathBuf;

use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

/// RaptorLB — SOCKS5 Proxy Load Balancer with Shadowsocks support.
#[derive(Parser, Debug)]
#[command(name = "raptorlb", version = concat!(env!("CARGO_PKG_VERSION"), "-", env!("GIT_HASH")), about)]
struct Args {
    /// Path to the YAML configuration file.
    #[arg(short, long, default_value = "config.yaml")]
    config: PathBuf,

    /// Log level (e.g. "info", "debug", "trace", "raptorlb=debug").
    #[arg(short, long, default_value = "info")]
    log_level: String,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand, Debug, PartialEq)]
enum Command {
    /// Run the proxy (default)
    Run,
    /// Check the configuration format and routing groups for errors
    Check,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Load config first to read CPU affinity settings and validate.
    let config = config::Config::load(&args.config)?;

    if args.command == Some(Command::Check) {
        println!("Configuration is valid.");
        return Ok(());
    }

    // Store zero-copy flag.
    #[cfg(target_os = "linux")]
    crate::relay::ZERO_COPY_ENABLED.store(
        config.advanced.zero_copy,
        std::sync::atomic::Ordering::Relaxed,
    );

    // Extract CPU affinity configuration.
    let mut worker_cores = None;
    let mut ancillary_cores = None;
    if let Some(ref affinity) = config.cpu_affinity {
        worker_cores = affinity.worker_cores.clone();
        ancillary_cores = affinity.ancillary_cores.clone();
    }

    // Initialize async (non-blocking) tracing with background thread pinned to ancillary core.
    let _log_guard = if args.log_level.eq_ignore_ascii_case("off") {
        None
    } else {
        Some(init_tracing(&args.log_level, &ancillary_cores))
    };

    tracing::info!("RaptorLB starting...");
    tracing::info!(backends = config.backends.len(), "configuration loaded");

    #[cfg(unix)]
    maximize_fd_limit();

    // Launch the fd-closer thread before the worker runtime so it is ready
    // as soon as the first connection closes.  Pin it to the first ancillary
    // core when one is configured so it stays off the forwarding cores.
    let closer_core = ancillary_cores.as_ref().and_then(|v| v.first().copied());
    crate::relay::init_deferred_dropper(closer_core);

    // Builder for ancillary runtime.
    let mut ancillary_builder = tokio::runtime::Builder::new_multi_thread();
    ancillary_builder.enable_all();
    ancillary_builder.thread_name("raptorlb-ancillary");
    if let Some(ref cores) = ancillary_cores {
        if !cores.is_empty() {
            let next_core_idx = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let cores = cores.clone();
            ancillary_builder.on_thread_start(move || {
                let thread = std::thread::current();
                let name = thread.name().unwrap_or("");
                if name.starts_with("raptorlb-ancillary") {
                    let idx = next_core_idx.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if let Some(&core_num) = cores.get(idx % cores.len()) {
                        if let Some(core_ids) = core_affinity::get_core_ids() {
                            if let Some(core_id) = core_ids.into_iter().find(|c| c.id == core_num) {
                                if core_affinity::set_for_current(core_id) {
                                    tracing::info!(
                                        "Bound tokio ancillary thread ({}) to CPU core {}",
                                        name,
                                        core_num
                                    );
                                } else {
                                    tracing::warn!(
                                        "Failed to bind tokio ancillary thread ({}) to CPU core {}",
                                        name,
                                        core_num
                                    );
                                }
                            }
                        }
                    }
                }
            });
        }
    }
    let ancillary_runtime = ancillary_builder.build()?;
    let ancillary_handle = ancillary_runtime.handle().clone();

    if let Err(e) =
        ancillary_runtime.block_on(main_async(config, args, worker_cores, ancillary_handle))
    {
        tracing::error!("main_async failed: {:?}", e);
        return Err(e);
    }

    tracing::info!("waiting for ancillary tasks to finish...");
    ancillary_runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    Ok(())
}

#[cfg(unix)]
fn maximize_fd_limit() {
    unsafe {
        let mut lim = std::mem::zeroed::<libc::rlimit>();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 {
            let old_limit = lim.rlim_cur;
            let mut target = lim.rlim_max;

            // On macOS, rlim_max can sometimes be RLIM_INFINITY or artificially restricted by launchd.
            // Attempt to set to rlim_max, and if that fails, fall back to 10240, then 4096.
            if target == libc::RLIM_INFINITY {
                target = 65536;
            }

            lim.rlim_cur = target;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) == 0 {
                tracing::info!("Raised open file limit from {} to {}", old_limit, target);
            } else {
                lim.rlim_cur = 10240.min(target);
                if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) == 0 {
                    tracing::info!("Raised open file limit from {} to {}", old_limit, 10240);
                } else {
                    lim.rlim_cur = 4096.min(target);
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) == 0 {
                        tracing::info!("Raised open file limit from {} to {}", old_limit, 4096);
                    } else {
                        tracing::warn!("Failed to raise open file limit (current: {})", old_limit);
                    }
                }
            }
        }
    }
}

async fn main_async(
    config: config::Config,
    args: Args,
    worker_cores: Option<Vec<usize>>,
    ancillary_handle: tokio::runtime::Handle,
) -> anyhow::Result<()> {
    // Initialize route change monitoring.
    let (route_tx, route_rx) = tokio::sync::watch::channel(0u64);
    route_watcher::start_route_watcher(&ancillary_handle, route_tx);

    // Compute all active routes used by inbounds
    let mut active_routes = std::collections::HashSet::new();
    for item in config.all_inbounds() {
        let route = match item {
            config::InboundItemConfig::Socks5 { route, .. } => route,
            config::InboundItemConfig::Shadowsocks { route, .. } => route,
            config::InboundItemConfig::Http { route, .. } => route,
            config::InboundItemConfig::Mtproto { route, .. } => route,
        };
        if let Some(r) = route {
            active_routes.insert(r.clone());
        }
    }

    let db_path = config
        .run_dir
        .as_deref()
        .unwrap_or("/var/lib")
        .trim_end_matches('/')
        .to_string()
        + "/raptorlb.db";

    let (hook_tx, hook_rx) = tokio::sync::mpsc::unbounded_channel();

    // Initialize backend pool.
    let pool = backend::BackendPool::new(
        &config.backends,
        &config.groups,
        config.failover_order.as_ref(),
        config.bind_interface.as_deref(),
        route_rx.clone(),
        &config.filter,
        ancillary_handle.clone(),
        active_routes,
        Some(db_path),
        Some(hook_tx.clone()),
    )?;

    let hook_manager = crate::hook::HookManager::new(&config.hooks, hook_rx, pool.clone());
    ancillary_handle.spawn(hook_manager.run());

    let mut ancillary_handles = Vec::new();
    // Spawn filter background manager task if enabled
    let mut adblock_cancel = CancellationToken::new();
    if config.filter.enabled {
        let adblock_pool = pool.clone();
        let adblock_config = config.filter.clone();
        let token = adblock_cancel.clone();
        let adblock_manager = pool.filter_manager.clone();
        ancillary_handles.push(ancillary_handle.spawn(async move {
            crate::filter::start_filter_manager(
                adblock_manager,
                adblock_pool,
                adblock_config,
                token,
            )
            .await;
        }));
    }

    // Spawn health checker and candidate selector background tasks with a shared cancellation token.
    let mut health_cancel = CancellationToken::new();
    {
        let health_pool = pool.clone();
        let health_config = config.health_check.clone();
        let token = health_cancel.clone();
        let route_rx_clone = route_rx.clone();
        ancillary_handles.push(ancillary_handle.spawn(async move {
            health::run_health_checker(health_pool, health_config, token, route_rx_clone).await;
        }));

        let selector_pool = pool.clone();
        let token = health_cancel.clone();
        ancillary_handles.push(ancillary_handle.spawn(async move {
            backend::run_candidate_selector(selector_pool, token).await;
        }));
    }

    // Spawn web dashboard.
    if config.web.enabled {
        let web_pool = pool.clone();
        let web_listen = config.web.listen.clone();
        ancillary_handles.push(ancillary_handle.spawn(async move {
            if let Err(e) = web::run_web_server(web_listen, web_pool).await {
                tracing::error!(error = %e, "web server failed");
            }
        }));
    }

    // Spawn independent OS threads for each worker core
    let worker_cores = worker_cores.unwrap_or_else(|| {
        if let Some(core_ids) = core_affinity::get_core_ids() {
            core_ids.into_iter().map(|c| c.id).collect()
        } else {
            vec![0]
        }
    });

    // Pre-bind all UDS listeners so they can be cloned across multiple threads.
    // This allows the Linux kernel to natively load-balance incoming UDS
    // connections across all worker thread epoll instances (thundering herd).
    let mut uds_listeners: std::collections::HashMap<String, std::os::unix::net::UnixListener> =
        std::collections::HashMap::new();
    for inbound_item in config.all_inbounds() {
        let listen = match &inbound_item {
            crate::config::InboundItemConfig::Socks5 { listen, .. } => listen,
            crate::config::InboundItemConfig::Shadowsocks { listen, .. } => listen,
            crate::config::InboundItemConfig::Http { listen, .. } => listen,
            crate::config::InboundItemConfig::Mtproto { listen, .. } => listen,
        };
        if let Some(path) = listen.strip_prefix("unix://") {
            if !uds_listeners.contains_key(listen) {
                if let Some(parent) = std::path::Path::new(path).parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if std::fs::metadata(path).is_ok() {
                    let _ = std::fs::remove_file(path);
                }
                match std::os::unix::net::UnixListener::bind(path) {
                    Ok(l) => {
                        uds_listeners.insert(listen.clone(), l);
                    }
                    Err(e) => {
                        tracing::error!("Failed to pre-bind UDS socket {}: {}", path, e);
                    }
                }
            }
        }
    }

    let inbound_cancel = CancellationToken::new();
    let mut worker_threads = Vec::new();
    let mut worker_handle_rxs = Vec::with_capacity(worker_cores.len());

    for (i, &core_num) in worker_cores.iter().enumerate() {
        let pool = pool.clone();
        let config = config.clone();
        let cancel = inbound_cancel.clone();
        let (rt_tx, rt_rx) = tokio::sync::oneshot::channel::<tokio::runtime::Handle>();
        worker_handle_rxs.push(rt_rx);

        let mut local_uds_listeners = std::collections::HashMap::new();
        for (k, v) in &uds_listeners {
            if let Ok(cloned) = v.try_clone() {
                local_uds_listeners.insert(k.clone(), cloned);
            }
        }

        let thread = std::thread::Builder::new()
            .name(format!("raptorlb-worker-{}", i))
            .spawn(move || {
                if let Some(core_ids) = core_affinity::get_core_ids() {
                    if let Some(core_id) = core_ids.into_iter().find(|c| c.id == core_num) {
                        core_affinity::set_for_current(core_id);
                    }
                }

                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _ = rt_tx.send(rt.handle().clone());

                rt.block_on(async move {
                    let mut handles = Vec::new();

                    for inbound_item in config.all_inbounds() {
                        let listen_addr = match &inbound_item {
                            crate::config::InboundItemConfig::Socks5 { listen, .. } => listen,
                            crate::config::InboundItemConfig::Shadowsocks { listen, .. } => listen,
                            crate::config::InboundItemConfig::Http { listen, .. } => listen,
                            crate::config::InboundItemConfig::Mtproto { listen, .. } => listen,
                        };
                        let prebound_uds = local_uds_listeners.remove(listen_addr);

                        let inbound_pool = pool.clone();
                        let cancel_clone = cancel.clone();
                        match inbound_item {
                            crate::config::InboundItemConfig::Socks5 {
                                listen,
                                filter,
                                tls: tls_cfg,
                                username,
                                password,
                                route,
                                network,
                                ..
                            } => {
                                let local_filter_manager = filter.as_ref().map(|f| {
                                    let mgr =
                                        std::sync::Arc::new(crate::filter::FilterManager::new(
                                            f,
                                            Some("/var/lib/raptorlb.db"),
                                        ));
                                    let cancel_for_filter = cancel_clone.clone();
                                    let pool_for_filter = inbound_pool.clone();
                                    let f_clone = f.clone();
                                    let mgr_clone = mgr.clone();
                                    tokio::spawn(async move {
                                        crate::filter::start_filter_manager(
                                            mgr_clone,
                                            pool_for_filter,
                                            f_clone,
                                            cancel_for_filter,
                                        )
                                        .await;
                                    });
                                    mgr
                                });
                                let stats = pool.register_inbound(
                                    format!("SOCKS5 ({})", listen),
                                    listen.clone(),
                                    "socks5".to_string(),
                                );
                                let route_idx =
                                    route.as_ref().and_then(|r| pool.get_route_index(r));
                                handles.push(tokio::spawn(async move {
                                    if let Err(e) = crate::inbound::socks5::run_socks5_inbound(
                                        listen,
                                        inbound_pool,
                                        stats,
                                        local_filter_manager,
                                        tls_cfg,
                                        username,
                                        password,
                                        route_idx,
                                        cancel_clone,
                                        prebound_uds,
                                        network.as_deref() == Some("tcp_udp"),
                                    )
                                    .await
                                    {
                                        tracing::error!(error = %e, "SOCKS5 inbound failed");
                                    }
                                }));
                            }
                            crate::config::InboundItemConfig::Shadowsocks {
                                listen,
                                password,
                                method,
                                filter,
                                tls: tls_cfg,
                                route,
                                network,
                                ..
                            } => {
                                let local_filter_manager = filter.as_ref().map(|f| {
                                    let mgr =
                                        std::sync::Arc::new(crate::filter::FilterManager::new(
                                            f,
                                            Some("/var/lib/raptorlb.db"),
                                        ));
                                    let cancel_for_filter = cancel_clone.clone();
                                    let pool_for_filter = inbound_pool.clone();
                                    let f_clone = f.clone();
                                    let mgr_clone = mgr.clone();
                                    tokio::spawn(async move {
                                        crate::filter::start_filter_manager(
                                            mgr_clone,
                                            pool_for_filter,
                                            f_clone,
                                            cancel_for_filter,
                                        )
                                        .await;
                                    });
                                    mgr
                                });
                                let stats = pool.register_inbound(
                                    format!("Shadowsocks ({})", listen),
                                    listen.clone(),
                                    "shadowsocks".to_string(),
                                );
                                let route_idx =
                                    route.as_ref().and_then(|r| pool.get_route_index(r));
                                handles.push(tokio::spawn(async move {
                                    if let Err(e) =
                                        crate::inbound::shadowsocks::run_shadowsocks_inbound(
                                            listen,
                                            password,
                                            method,
                                            inbound_pool,
                                            stats,
                                            local_filter_manager,
                                            tls_cfg,
                                            route_idx,
                                            cancel_clone,
                                            prebound_uds,
                                            network.as_deref() == Some("tcp_udp"),
                                        )
                                        .await
                                    {
                                        tracing::error!(error = %e, "Shadowsocks inbound failed");
                                    }
                                }));
                            }
                            crate::config::InboundItemConfig::Http {
                                listen,
                                filter,
                                tls: tls_cfg,
                                username,
                                password,
                                route,
                                ..
                            } => {
                                let local_filter_manager = filter.as_ref().map(|f| {
                                    let mgr =
                                        std::sync::Arc::new(crate::filter::FilterManager::new(
                                            f,
                                            Some("/var/lib/raptorlb.db"),
                                        ));
                                    let cancel_for_filter = cancel_clone.clone();
                                    let pool_for_filter = inbound_pool.clone();
                                    let f_clone = f.clone();
                                    let mgr_clone = mgr.clone();
                                    tokio::spawn(async move {
                                        crate::filter::start_filter_manager(
                                            mgr_clone,
                                            pool_for_filter,
                                            f_clone,
                                            cancel_for_filter,
                                        )
                                        .await;
                                    });
                                    mgr
                                });
                                let stats = pool.register_inbound(
                                    format!("HTTP ({})", listen),
                                    listen.clone(),
                                    "http".to_string(),
                                );
                                let route_idx =
                                    route.as_ref().and_then(|r| pool.get_route_index(r));
                                handles.push(tokio::spawn(async move {
                                    if let Err(e) = crate::inbound::http::run_http_inbound(
                                        listen,
                                        inbound_pool,
                                        stats,
                                        local_filter_manager,
                                        tls_cfg,
                                        username,
                                        password,
                                        route_idx,
                                        cancel_clone,
                                        prebound_uds,
                                    )
                                    .await
                                    {
                                        tracing::error!(error = %e, "HTTP inbound failed");
                                    }
                                }));
                            }
                            crate::config::InboundItemConfig::Mtproto {
                                listen,
                                password: secret,
                                tls: tls_cfg,
                                filter,
                                route,
                                ..
                            } => {
                                let local_filter_manager = filter.as_ref().map(|f| {
                                    let mgr =
                                        std::sync::Arc::new(crate::filter::FilterManager::new(
                                            f,
                                            Some("/var/lib/raptorlb.db"),
                                        ));
                                    let cancel_for_filter = cancel_clone.clone();
                                    let pool_for_filter = inbound_pool.clone();
                                    let f_clone = f.clone();
                                    let mgr_clone = mgr.clone();
                                    tokio::spawn(async move {
                                        crate::filter::start_filter_manager(
                                            mgr_clone,
                                            pool_for_filter,
                                            f_clone,
                                            cancel_for_filter,
                                        )
                                        .await;
                                    });
                                    mgr
                                });
                                let stats = pool.register_inbound(
                                    format!("MTProto ({})", listen),
                                    listen.clone(),
                                    "mtproto".to_string(),
                                );
                                let route_idx =
                                    route.as_ref().and_then(|r| pool.get_route_index(r));
                                handles.push(tokio::spawn(async move {
                                    if let Err(e) = crate::inbound::mtproto::run_mtproto_inbound(
                                        listen,
                                        inbound_pool,
                                        stats,
                                        local_filter_manager,
                                        secret,
                                        tls_cfg,
                                        route_idx,
                                        cancel_clone,
                                        prebound_uds,
                                    )
                                    .await
                                    {
                                        tracing::error!(error = %e, "MTProto inbound failed");
                                    }
                                }));
                            }
                        }
                    }

                    // Wait forever unless cancelled
                    let mut sigterm =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                            .unwrap();
                    let mut sigint =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                            .unwrap();
                    tokio::select! {
                        _ = sigterm.recv() => {}
                        _ = sigint.recv() => {}
                        _ = cancel.cancelled() => {}
                    }

                    for h in handles {
                        let _ = h.await;
                    }
                });
            })
            .unwrap();
        worker_threads.push(thread);
    }

    // Collect runtime handles from all worker threads so frpc work connections
    // are dispatched round-robin onto the dedicated worker cores.
    let mut collected_worker_handles = Vec::with_capacity(worker_handle_rxs.len());
    for rx in worker_handle_rxs {
        if let Ok(h) = rx.await {
            collected_worker_handles.push(h);
        }
    }
    let worker_handles = std::sync::Arc::new(collected_worker_handles);

    // Spawn frpc remote forwarding clients if configured.
    let mut frpc_cancel = CancellationToken::new();
    frpc::start_frpc_clients(
        &config,
        pool.clone(),
        frpc_cancel.clone(),
        &ancillary_handle,
        worker_handles.clone(),
    );

    // Keep a snapshot of the initial inbound config to detect unsupported
    // listener-address changes on reload (those require a restart).
    let initial_inbounds = config.all_inbounds();

    tracing::info!("RaptorLB is running. Send SIGHUP to reload config, Ctrl+C to stop.");

    // Set up SIGHUP listener (Unix-only).
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

    // Main event loop: wait for SIGHUP (reload) or SIGINT/Ctrl+C (shutdown).
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("shutting down...");
                break;
            }
            _ = sighup.recv() => {
                tracing::info!("SIGHUP received — hot reload triggered");
                perform_hot_reload(
                    &args.config,
                    &pool,
                    &mut health_cancel,
                    &mut adblock_cancel,
                    &mut frpc_cancel,
                    &initial_inbounds,
                    &ancillary_handle,
                    &worker_handles,
                    Some(hook_tx.clone()),
                )
                .await;
            }
        }
    }

    // Stop frpc sessions before shutting down worker threads so no new work
    // connections are dispatched onto exiting runtimes.
    frpc_cancel.cancel();

    // Cancel all inbound accept loops and wait for them to exit.
    inbound_cancel.cancel();
    // Wait for all worker OS threads to finish
    tokio::task::spawn_blocking(move || {
        for handle in worker_threads {
            let _ = handle.join();
        }
    })
    .await?;

    adblock_cancel.cancel();
    health_cancel.cancel();

    for handle in ancillary_handles {
        handle.abort();
    }

    tracing::info!("RaptorLB stopped.");
    Ok(())
}

/// Reload the config file and apply live changes to the running pool.
async fn perform_hot_reload(
    config_path: &PathBuf,
    pool: &backend::BackendPool,
    health_cancel: &mut CancellationToken,
    adblock_cancel: &mut CancellationToken,
    frpc_cancel: &mut CancellationToken,
    initial_inbounds: &[config::InboundItemConfig],
    ancillary_handle: &tokio::runtime::Handle,
    worker_handles: &std::sync::Arc<Vec<tokio::runtime::Handle>>,
    hook_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::hook::HookEvent>>,
) {
    let new_config = match config::Config::load(config_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "hot reload failed: could not parse config file");
            return;
        }
    };

    // Warn about inbound listener changes that require a restart.
    warn_if_inbounds_changed(initial_inbounds, &new_config.all_inbounds());

    // Restart frpc clients with updated configuration.
    frpc_cancel.cancel();
    *frpc_cancel = CancellationToken::new();
    frpc::start_frpc_clients(
        &new_config,
        pool.clone(),
        frpc_cancel.clone(),
        ancillary_handle,
        worker_handles.clone(),
    );

    // Update filter enabled state.
    pool.filter_manager.set_enabled(new_config.filter.enabled);

    // Cancel old filter task and spawn a new one if enabled.
    adblock_cancel.cancel();
    *adblock_cancel = CancellationToken::new();
    if new_config.filter.enabled {
        let filter_pool = pool.clone();
        let filter_config = new_config.filter.clone();
        let token = adblock_cancel.clone();
        let filter_manager = pool.filter_manager.clone();
        ancillary_handle.spawn(async move {
            crate::filter::start_filter_manager(filter_manager, filter_pool, filter_config, token)
                .await;
        });
    }

    // Stop the health checker BEFORE swapping the pool so it cannot race
    // mark_healthy / mark_unhealthy against indices that are mid-rewrite.
    health_cancel.cancel();

    // Swap the backend pool.
    match pool
        .reload(
            &new_config.backends,
            &new_config.groups,
            new_config.failover_order.as_ref(),
            new_config.bind_interface.as_deref(),
            hook_tx,
        )
        .await
    {
        Ok((added, removed, kept)) => {
            tracing::info!(
                added,
                removed,
                kept,
                total = added + kept,
                "hot reload complete"
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "hot reload failed: could not apply new backend config");
            // Even on failure the old checker is already gone — restart both tasks
            // the old pool state so health checking and candidate selection continue.
            *health_cancel = CancellationToken::new();
            let health_pool = pool.clone();
            let health_config = new_config.health_check.clone();
            let token = health_cancel.clone();
            let route_rx = pool.rt_chg_signal.clone();
            ancillary_handle.spawn(async move {
                health::run_health_checker(health_pool, health_config, token, route_rx).await;
            });
            let selector_pool = pool.clone();
            let token = health_cancel.clone();
            ancillary_handle.spawn(async move {
                backend::run_candidate_selector(selector_pool, token).await;
            });
            return;
        }
    }

    // Start a fresh health checker and candidate selector against the now-consistent pool.
    *health_cancel = CancellationToken::new();
    {
        let health_pool = pool.clone();
        let health_config = new_config.health_check.clone();
        let token = health_cancel.clone();
        let route_rx = pool.rt_chg_signal.clone();
        ancillary_handle.spawn(async move {
            health::run_health_checker(health_pool, health_config, token, route_rx).await;
        });

        let selector_pool = pool.clone();
        let token = health_cancel.clone();
        ancillary_handle.spawn(async move {
            backend::run_candidate_selector(selector_pool, token).await;
        });
    }
}

/// Emit warnings for inbound config changes that can't be applied without a restart.
fn warn_if_inbounds_changed(old: &[config::InboundItemConfig], new: &[config::InboundItemConfig]) {
    if old != new {
        tracing::warn!(
            "hot reload: inbound listener configuration changed \
             — restart required for this change to take effect"
        );
    }
}

struct AffinityWriter<W: std::io::Write> {
    inner: W,
    cores: Option<Vec<usize>>,
    pinned: std::sync::atomic::AtomicBool,
}

impl<W: std::io::Write> std::io::Write for AffinityWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !self.pinned.load(std::sync::atomic::Ordering::Relaxed) {
            if let Some(ref cores) = self.cores {
                if !cores.is_empty() {
                    if let Some(core_num) = cores.first() {
                        if let Some(core_ids) = core_affinity::get_core_ids() {
                            if let Some(core_id) = core_ids.into_iter().find(|c| c.id == *core_num)
                            {
                                let _ = core_affinity::set_for_current(core_id);
                            }
                        }
                    }
                }
            }
            self.pinned
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Initialise a non-blocking tracing subscriber that writes to stderr.
///
/// A dedicated background thread performs all I/O so that log calls on the
/// hot proxy path are reduced to a single lock-free channel send.
///
/// The returned [`WorkerGuard`] **must** be stored in a binding that lives for
/// the entire duration of `main`; dropping it earlier shuts down the I/O
/// thread and may lose buffered log lines.
fn init_tracing(
    log_level: &str,
    ancillary_cores: &Option<Vec<usize>>,
) -> tracing_appender::non_blocking::WorkerGuard {
    let writer = AffinityWriter {
        inner: std::io::stderr(),
        cores: ancillary_cores.clone(),
        pinned: std::sync::atomic::AtomicBool::new(false),
    };
    let (non_blocking, guard) = tracing_appender::non_blocking(writer);

    tracing_subscriber::fmt()
        .with_writer(non_blocking)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level)),
        )
        .with_target(false)
        .with_timer(tracing_subscriber::fmt::time::time())
        .init();

    guard
}
