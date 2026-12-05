//! FRPC transport connector and pre-established work connection pool.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use crate::backend::FrpcRuntimeCounters;
use crate::config::FrpcServerConfig;
use crate::outbound::tcp_connect_raw;

use super::protocol::FRP_TLS_HEAD_BYTE;
use super::yamux::{FrpWorkStream, YamuxSession};

/// Pre-established connection pool for `frpc` work connections.
///
/// Mirrors `BackendPool`'s lock-free `flume` channel architecture:
/// - A background refill task keeps up to `pool_size` connections/streams pre-opened
///   toward the remote `frps` endpoint.
/// - When `frps` sends `ReqWorkConn` (`'r'`) to serve a forwarded connection,
///   `acquire()` pops a ready connection from `pool_rx` immediately
///   (falling back to a fresh connection on a pool miss).
pub(super) struct FrpcConnectionPool {
    connector: Arc<FrpcConnector>,
    pool_rx: flume::Receiver<FrpWorkStream>,
    cancel: CancellationToken,
    counters: Arc<FrpcRuntimeCounters>,
}

impl FrpcConnectionPool {
    pub(super) fn new(
        connector: Arc<FrpcConnector>,
        pool_size: usize,
        counters: Arc<FrpcRuntimeCounters>,
    ) -> Arc<Self> {
        let cap = pool_size.max(1);
        let (tx, rx) = flume::bounded(cap);
        let cancel = CancellationToken::new();

        let connector_bg = connector.clone();
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            refill_frpc_pool_task(connector_bg, tx, cap, cancel_bg).await;
        });

        Arc::new(Self {
            connector,
            pool_rx: rx,
            cancel,
            counters,
        })
    }

    /// Acquire a work connection from the pre-connected pool, or establish a fresh one if empty.
    pub(super) async fn acquire(&self) -> Result<FrpWorkStream> {
        while let Ok(stream) = self.pool_rx.try_recv() {
            if stream.is_alive() {
                self.counters.pool_hits.fetch_add(1, Ordering::Relaxed);
                tracing::trace!("frpc work connection acquired from connection pool (hit)");
                return Ok(stream);
            }
        }
        self.counters.pool_misses.fetch_add(1, Ordering::Relaxed);
        tracing::trace!("frpc connection pool empty (miss), connecting on-demand");
        self.connector.connect().await
    }

    pub(super) fn shutdown(&self) {
        self.cancel.cancel();
    }
}

impl Drop for FrpcConnectionPool {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn refill_frpc_pool_task(
    connector: Arc<FrpcConnector>,
    tx: flume::Sender<FrpWorkStream>,
    target: usize,
    cancel: CancellationToken,
) {
    let mut join_set = tokio::task::JoinSet::new();
    let mut pending_stream: Option<FrpWorkStream> = None;

    loop {
        if let Some(stream) = pending_stream.take() {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                res = tx.send_async(stream) => {
                    if res.is_err() {
                        return; // Pool receiver dropped
                    }
                }
            }
            continue;
        }

        while join_set.len() < target {
            let conn = connector.clone();
            join_set.spawn(async move {
                let res = conn.connect_pooled().await;
                if res.is_err() {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                res
            });
        }

        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            Some(res) = join_set.join_next() => {
                match res {
                    Ok(Ok(stream)) => {
                        match tx.try_send(stream) {
                            Ok(()) => {}
                            Err(flume::TrySendError::Full(stream)) => {
                                pending_stream = Some(stream);
                            }
                            Err(flume::TrySendError::Disconnected(_)) => return,
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, "frpc pool refill connect failed");
                    }
                    Err(_) => {}
                }
            }
        }
    }
}

pub(super) enum FrpcConnector {
    Yamux(Arc<YamuxSession>),
    Direct {
        server_cfg: FrpcServerConfig,
        bind_interface: Option<String>,
        tls_state: Option<(
            tokio_rustls::TlsConnector,
            tokio_rustls::rustls::pki_types::ServerName<'static>,
        )>,
    },
}

impl FrpcConnector {
    pub(super) async fn open(
        server_cfg: &FrpcServerConfig,
        bind_interface: Option<&str>,
    ) -> Result<Self> {
        let tls_state = if server_cfg.tls {
            let tls_connector = crate::tls::create_tls_connector(true)?;
            let host = server_cfg
                .endpoint
                .rsplit_once(':')
                .map(|(h, _)| h.trim_start_matches('[').trim_end_matches(']'))
                .unwrap_or("localhost")
                .to_string();
            let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host)
                .unwrap_or_else(|_| {
                    tokio_rustls::rustls::pki_types::ServerName::try_from("localhost".to_string())
                        .unwrap()
                });
            Some((tls_connector, server_name))
        } else {
            None
        };

        if server_cfg.tcp_mux {
            let raw_conn =
                connect_frps_transport(server_cfg, bind_interface, tls_state.as_ref()).await?;
            let session = YamuxSession::client_transport(raw_conn);
            Ok(FrpcConnector::Yamux(session))
        } else {
            Ok(FrpcConnector::Direct {
                server_cfg: server_cfg.clone(),
                bind_interface: bind_interface.map(|s| s.to_string()),
                tls_state,
            })
        }
    }

    pub(super) async fn connect(&self) -> Result<FrpWorkStream> {
        match self {
            FrpcConnector::Yamux(session) => {
                let stream = session.open_stream()?;
                Ok(FrpWorkStream::Yamux(stream))
            }
            FrpcConnector::Direct {
                server_cfg,
                bind_interface,
                tls_state,
            } => {
                let stream = connect_frps_transport(
                    server_cfg,
                    bind_interface.as_deref(),
                    tls_state.as_ref(),
                )
                .await?;
                Ok(stream)
            }
        }
    }

    async fn connect_pooled(&self) -> Result<FrpWorkStream> {
        match self {
            FrpcConnector::Yamux(session) => {
                let stream = session.open_stream_lazy()?;
                Ok(FrpWorkStream::Yamux(stream))
            }
            FrpcConnector::Direct { .. } => self.connect().await,
        }
    }
}

async fn connect_frps_transport(
    server_cfg: &FrpcServerConfig,
    bind_interface: Option<&str>,
    tls_state: Option<&(
        tokio_rustls::TlsConnector,
        tokio_rustls::rustls::pki_types::ServerName<'static>,
    )>,
) -> Result<FrpWorkStream> {
    let mut tcp = tcp_connect_raw(
        &server_cfg.endpoint,
        bind_interface,
        Duration::from_secs(10),
        None,
    )
    .await
    .with_context(|| format!("connecting to frps server '{}'", server_cfg.endpoint))?;
    let _ = tcp.set_nodelay(true);

    if let Some((tls_connector, server_name)) = tls_state {
        if server_cfg.tls_custom_first_byte {
            tcp.write_all(&[FRP_TLS_HEAD_BYTE]).await?;
        }
        let tls_stream = tls_connector.connect(server_name.clone(), tcp).await?;
        Ok(FrpWorkStream::Tls(Box::new(tls_stream)))
    } else {
        Ok(FrpWorkStream::Tcp(tcp))
    }
}
