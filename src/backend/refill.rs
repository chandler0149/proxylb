//! Background connection pool refill and candidate selector tasks.

use std::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::backend::{BackendInfo, BackendPool};
use crate::outbound::BackendStream;

/// Run the background candidate selector task.
///
/// Recalculates and updates the cached candidate list periodically
/// so that dynamic load balancing states are kept up-to-date with minimal latency
/// and completely lock-free for the connection handling worker threads.
pub async fn run_candidate_selector(pool: BackendPool, cancel: CancellationToken) {
    let interval = Duration::from_secs(1);
    let mut ticker = tokio::time::interval(interval);

    // Skip the immediate tick so we tick 1s later
    ticker.tick().await;

    tracing::info!("candidate selector worker started");

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                tracing::debug!("candidate selector cancelled");
                return;
            }
            _ = ticker.tick() => {
                pool.recalculate_candidates().await;
            }
        }
    }
}

/// Drain all pre-connected connections from the pool channel.
pub(super) fn drain_pool(rx: &flume::Receiver<BackendStream>) {
    while rx.try_recv().is_ok() {}
}

/// Allocate and pre-authenticate a single pooled backend connection.
#[inline]
async fn allocate_backend_resource(info: &BackendInfo) -> std::io::Result<BackendStream> {
    let start = std::time::Instant::now();

    let connect = if info.is_anytls() {
        crate::outbound::anytls::anytls_connect_fresh(info).await
    } else {
        crate::outbound::connect_endpoint(info, Duration::from_secs(10)).await
    };

    let mut stream = match connect {
        Err(e) => return Err(e),
        Ok(stream) if info.is_anytls() || info.is_shadowsocks() => stream,
        Ok(stream) => crate::outbound::socks5h_authenticate(stream, info).await?,
    };
    stream.base_latency = start.elapsed();

    #[cfg(target_os = "linux")]
    {
        if crate::relay::ZERO_COPY_ENABLED.load(std::sync::atomic::Ordering::Relaxed) {
            use crate::relay::AsRawStreamRef;
            if stream.as_raw_stream_ref().is_some() {
                if let Some(pipes) = crate::relay::create_preallocated_pipes() {
                    stream.pipes = Some(pipes);
                }
            }
        }
    }

    Ok(stream)
}

pub(super) async fn refill_pool_task(
    info: BackendInfo,
    tx: flume::Sender<BackendStream>,
    rx: flume::Receiver<BackendStream>,
    cancel: CancellationToken,
    mut rt_chg_signal: tokio::sync::watch::Receiver<u64>,
) {
    if info.is_direct() {
        return;
    }

    let mut join_set = tokio::task::JoinSet::new();
    let target = info.pool_size.max(1);
    let mut pending_stream: Option<BackendStream> = None;

    loop {
        if let Some(stream) = pending_stream.take() {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                res = rt_chg_signal.changed() => {
                    if res.is_err() { return; }
                    drain_pool(&rx);
                    join_set.abort_all();
                    tracing::info!(backend = %info.name, "connection pool drained due to route change");
                }
                res = tx.send_async(stream) => {
                    if res.is_err() { return; }
                    tracing::trace!(backend = %info.name, "pool refilled");
                }
            }
            continue;
        }

        while join_set.len() < target {
            let info = info.clone();
            join_set.spawn(async move {
                let res = allocate_backend_resource(&info).await;
                if res.is_err() {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                res
            });
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            res = rt_chg_signal.changed() => {
                if res.is_err() { return; }
                drain_pool(&rx);
                join_set.abort_all();
                tracing::info!(backend = %info.name, "connection pool drained due to route change");
            }
            Some(res) = join_set.join_next() => {
                match res {
                    Ok(Ok(stream)) => {
                        match tx.try_send(stream) {
                            Ok(()) => {
                                tracing::trace!(backend = %info.name, "pool refilled");
                            }
                            Err(flume::TrySendError::Full(stream)) => {
                                pending_stream = Some(stream);
                            }
                            Err(flume::TrySendError::Disconnected(_)) => return,
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(
                            backend = %info.name, error = %e,
                            "connect failed; retrying in 5s"
                        );
                    }
                    Err(_) => {}
                }
            }
        }
    }
}
