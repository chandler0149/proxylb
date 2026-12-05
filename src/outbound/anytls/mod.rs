pub mod pool;
pub mod protocol;
pub mod session;
pub mod stream;

pub use pool::AnytlsManager;

use crate::backend::BackendInfo;
use crate::outbound::BackendStream;
use crate::outbound::TargetAddr;
use std::sync::Arc;

/// Establishes a fresh underlying TCP+TLS session, adds it to the manager, and opens a stream.
pub async fn anytls_connect_fresh(info: &BackendInfo) -> std::io::Result<BackendStream> {
    let manager = info.anytls_manager.as_ref().unwrap();

    // Fast path: reuse existing session
    if let Some(session) = manager.get_session().await {
        let stream = session.open_stream().await;
        return Ok(BackendStream::anytls(stream));
    }

    // Slow path: establish new TCP+TLS connection
    let tcp = match &info.endpoint {
        crate::backend::BackendEndpoint::Tcp {
            host,
            port,
            resolved_addr,
        } => {
            if let Some(sa) = resolved_addr {
                crate::outbound::tcp_connect_socket_addr(
                    *sa,
                    info.bind_interface.as_deref(),
                    std::time::Duration::from_secs(10),
                    info.tcp_congestion.as_deref(),
                )
                .await?
            } else {
                crate::outbound::tcp_connect_raw(
                    (host.as_str(), *port),
                    info.bind_interface.as_deref(),
                    std::time::Duration::from_secs(10),
                    info.tcp_congestion.as_deref(),
                )
                .await?
            }
        }
        crate::backend::BackendEndpoint::Unix { .. } => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "AnyTLS requires TCP",
            ));
        }
        crate::backend::BackendEndpoint::Direct => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "AnyTLS requires an endpoint",
            ));
        }
    };
    let _ = tcp.set_nodelay(true);
    let stream = BackendStream::tcp(tcp);
    let tls_connector = info.tls_connector.as_ref().unwrap();
    let domain_pki = match &info.tls_server_name {
        Some(sni) => sni.clone(),
        None => {
            let domain = info.server_name.clone().unwrap_or_default();
            tokio_rustls::rustls::pki_types::ServerName::try_from(domain)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid SNI"))?
                .to_owned()
        }
    };

    tracing::debug!("anytls_connect_fresh: starting tls connect");
    let tls = tls_connector
        .connect(domain_pki, stream)
        .await
        .map_err(|e| {
            tracing::error!("anytls_connect_fresh tls error: {:?}", e);
            e
        })?;
    tracing::debug!("anytls_connect_fresh: tls connect ok, starting session connect");
    let session = session::Session::connect(manager.password(), tls)
        .await
        .map_err(|e| {
            tracing::error!("anytls_connect_fresh session connect error: {:?}", e);
            e
        })?;
    tracing::debug!("anytls_connect_fresh: session connect ok");
    let session_arc = Arc::new(session);
    manager.add_session(session_arc.clone()).await;

    let stream = session_arc.open_stream().await;
    Ok(BackendStream::anytls(stream))
}

/// Writes the target address to the AnyTLS stream using a stack-allocated buffer (zero heap allocations).
pub async fn anytls_connect_target(
    mut stream: BackendStream,
    target: &TargetAddr,
) -> std::io::Result<BackendStream> {
    use tokio::io::AsyncWriteExt;
    let mut addr_buf = [0u8; 260];
    let len = crate::outbound::socks5::write_target_addr_to_buf(target, &mut addr_buf)?;
    stream.write_all(&addr_buf[..len]).await?;
    stream.flush().await?;
    Ok(stream)
}
