//! High-performance stack-buffered SOCKS5 inbound handler (RFC 1928 & RFC 1929).
//!
//! Parses method negotiation, optional username/password authentication, and
//! CONNECT / UDP ASSOCIATE requests directly into stack buffers without per-connection
//! `Vec` or `Config` heap allocations.

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::backend::BackendPool;
use crate::outbound::TargetAddr;
use crate::relay::AsRawStreamRef;
use crate::tls::MaybeTlsStream;

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USER_PASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REPLY_SUCCEEDED: u8 = 0x00;
const REPLY_CONNECTION_NOT_ALLOWED: u8 = 0x02;
const REPLY_HOST_UNREACHABLE: u8 = 0x04;
const REPLY_COMMAND_NOT_SUPPORTED: u8 = 0x07;

/// Pre-compiled SOCKS5 authentication credentials shared across all worker threads.
#[derive(Clone)]
pub enum PrebuiltSocks5Auth {
    NoAuth,
    UserPass {
        username: Arc<[u8]>,
        password: Arc<[u8]>,
    },
}

impl PrebuiltSocks5Auth {
    pub fn new(username: Option<String>, password: Option<String>) -> Self {
        if let (Some(u), Some(p)) = (username, password) {
            Self::UserPass {
                username: Arc::from(u.into_bytes()),
                password: Arc::from(p.into_bytes()),
            }
        } else {
            Self::NoAuth
        }
    }
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Handle a single SOCKS5 connection with pre-built auth and TLS acceptor.
pub async fn serve_socks5_stream_prebuilt<S>(
    stream: S,
    pool: BackendPool,
    stats: Arc<crate::backend::InboundStats>,
    local_filter_manager: Option<Arc<crate::filter::FilterManager>>,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    auth: PrebuiltSocks5Auth,
    route_idx: Option<usize>,
    client_id: crate::stats::ClientId,
    udp_enabled: bool,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + AsRawStreamRef + 'static,
{
    let mut client_stream = if let Some(ref acceptor) = tls_acceptor {
        let tls_stream = acceptor.accept(stream).await?;
        MaybeTlsStream::Tls(tls_stream)
    } else {
        MaybeTlsStream::Plain(stream)
    };

    // 1. Greeting: [VER, NMETHODS, METHODS...]
    let mut greet_hdr = [0u8; 2];
    client_stream.read_exact(&mut greet_hdr).await?;
    if greet_hdr[0] != SOCKS5_VERSION {
        anyhow::bail!("unsupported SOCKS version: {:#x}", greet_hdr[0]);
    }
    let nmethods = greet_hdr[1] as usize;
    let mut methods = [0u8; 255];
    if nmethods > 0 {
        client_stream.read_exact(&mut methods[..nmethods]).await?;
    }

    match &auth {
        PrebuiltSocks5Auth::NoAuth => {
            if !methods[..nmethods].contains(&AUTH_NONE) {
                let _ = client_stream
                    .write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE])
                    .await;
                anyhow::bail!("client did not offer SOCKS5 no-auth method");
            }
            client_stream
                .write_all(&[SOCKS5_VERSION, AUTH_NONE])
                .await?;
        }
        PrebuiltSocks5Auth::UserPass { username, password } => {
            if !methods[..nmethods].contains(&AUTH_USER_PASS) {
                let _ = client_stream
                    .write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE])
                    .await;
                anyhow::bail!("client did not offer SOCKS5 username/password auth");
            }
            client_stream
                .write_all(&[SOCKS5_VERSION, AUTH_USER_PASS])
                .await?;

            // RFC 1929 sub-negotiation: [VER=0x01, ULEN, UNAME..., PLEN, PASSWD...]
            let mut sub_hdr = [0u8; 2];
            client_stream.read_exact(&mut sub_hdr).await?;
            if sub_hdr[0] != 0x01 {
                anyhow::bail!("invalid SOCKS5 auth version: {:#x}", sub_hdr[0]);
            }
            let ulen = sub_hdr[1] as usize;
            let mut ubuf = [0u8; 255];
            if ulen > 0 {
                client_stream.read_exact(&mut ubuf[..ulen]).await?;
            }
            let mut plen_buf = [0u8; 1];
            client_stream.read_exact(&mut plen_buf).await?;
            let plen = plen_buf[0] as usize;
            let mut pbuf = [0u8; 255];
            if plen > 0 {
                client_stream.read_exact(&mut pbuf[..plen]).await?;
            }

            if !ct_eq(&ubuf[..ulen], username) || !ct_eq(&pbuf[..plen], password) {
                let _ = client_stream.write_all(&[0x01, 0x01]).await;
                anyhow::bail!("SOCKS5 username/password authentication failed");
            }
            client_stream.write_all(&[0x01, 0x00]).await?;
        }
    }

    // 2. Request header: [VER=0x05, CMD, RSV, ATYP, DST.ADDR..., DST.PORT]
    let mut req_hdr = [0u8; 4];
    client_stream.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != SOCKS5_VERSION {
        anyhow::bail!("invalid SOCKS5 request version: {:#x}", req_hdr[0]);
    }
    let cmd = req_hdr[1];
    let atyp = req_hdr[3];

    let target = match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            client_stream.read_exact(&mut buf).await?;
            let ip = std::net::Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            TargetAddr::Ip(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                ip, port,
            )))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            client_stream.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            TargetAddr::Ip(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                ip, port, 0, 0,
            )))
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            client_stream.read_exact(&mut len_buf).await?;
            let dlen = len_buf[0] as usize;
            let mut dbuf = [0u8; 257];
            client_stream.read_exact(&mut dbuf[..dlen + 2]).await?;
            let host = match std::str::from_utf8(&dbuf[..dlen]) {
                Ok(s) => s.to_owned(),
                Err(_) => String::from_utf8_lossy(&dbuf[..dlen]).into_owned(),
            };
            let port = u16::from_be_bytes([dbuf[dlen], dbuf[dlen + 1]]);
            TargetAddr::Domain(host, port)
        }
        other => {
            let reply = build_socks5_reply(0x08); // Address type not supported
            let _ = client_stream.write_all(&reply).await;
            anyhow::bail!("unsupported SOCKS5 ATYP: {:#x}", other);
        }
    };

    match cmd {
        CMD_UDP_ASSOCIATE => {
            if !udp_enabled {
                let reply = build_socks5_reply(REPLY_COMMAND_NOT_SUPPORTED);
                let _ = client_stream.write_all(&reply).await;
                return Ok(());
            }
            return handle_udp_associate(client_stream, pool, route_idx).await;
        }
        CMD_CONNECT => {}
        other => {
            tracing::debug!(cmd = other, "unsupported SOCKS5 command");
            let reply = build_socks5_reply(REPLY_COMMAND_NOT_SUPPORTED);
            let _ = client_stream.write_all(&reply).await;
            return Ok(());
        }
    }

    tracing::debug!(target = %target, "SOCKS5 CONNECT request");

    let is_blocked = if let Some(ref m) = local_filter_manager {
        m.is_blocked(&target)
    } else {
        pool.filter_manager.is_blocked(&target)
    };

    if is_blocked {
        tracing::debug!(target = %target, "SOCKS5 connection blocked by filter");
        let reply = build_socks5_reply(REPLY_CONNECTION_NOT_ALLOWED);
        let _ = client_stream.write_all(&reply).await;
        return Ok(());
    }

    let (backend_stream, chosen_traffic) =
        match crate::router::route_and_connect(&pool, &target, route_idx).await {
            Ok((s, t)) => (s, t),
            Err(e) => {
                tracing::warn!(target = %target, error = %e, "all backends failed");
                let reply = build_socks5_reply(REPLY_HOST_UNREACHABLE);
                let _ = client_stream.write_all(&reply).await;
                return Ok(());
            }
        };

    let reply = build_socks5_reply(REPLY_SUCCEEDED);
    client_stream.write_all(&reply).await?;

    crate::inbound::relay_and_track(
        client_stream,
        backend_stream,
        chosen_traffic,
        Some(stats),
        client_id,
        &target,
        "SOCKS5",
        &pool,
    )
    .await
}

/// Build a minimal SOCKS5 reply: VER=5, REP, RSV=0, ATYP=IPv4, BND.ADDR=0.0.0.0, BND.PORT=0
#[inline]
fn build_socks5_reply(reply_code: u8) -> [u8; 10] {
    [
        SOCKS5_VERSION,
        reply_code,
        0x00,
        ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}

pub fn parse_target_addr_from_buf(buf: &[u8]) -> std::io::Result<(TargetAddr, usize)> {
    if buf.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "empty buffer",
        ));
    }
    match buf[0] {
        ATYP_IPV4 => {
            if buf.len() < 7 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "incomplete IPv4 address",
                ));
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((
                TargetAddr::Ip(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                    ip, port,
                ))),
                7,
            ))
        }
        ATYP_IPV6 => {
            if buf.len() < 19 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "incomplete IPv6 address",
                ));
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((
                TargetAddr::Ip(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::from(ip),
                    port,
                    0,
                    0,
                ))),
                19,
            ))
        }
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "incomplete domain length",
                ));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "incomplete domain or port",
                ));
            }
            let host = match std::str::from_utf8(&buf[2..2 + len]) {
                Ok(s) => s.to_owned(),
                Err(_) => String::from_utf8_lossy(&buf[2..2 + len]).into_owned(),
            };
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((TargetAddr::Domain(host, port), 2 + len + 2))
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unknown ATYP",
        )),
    }
}

async fn handle_udp_associate<S>(
    mut client_stream: S,
    pool: BackendPool,
    route_idx: Option<usize>,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use dashmap::DashMap;

    let inbound_udp = Arc::new(crate::udp::create_tuned_udp_socket()?);
    let local_addr = inbound_udp.local_addr()?;

    let mut reply_buf = [0u8; 32];
    reply_buf[0] = SOCKS5_VERSION;
    reply_buf[1] = REPLY_SUCCEEDED;
    reply_buf[2] = 0x00;
    let target = TargetAddr::Ip(local_addr);
    let addr_len = crate::outbound::socks5::write_target_addr_to_buf(&target, &mut reply_buf[3..])?;
    client_stream.write_all(&reply_buf[..3 + addr_len]).await?;

    let backend_map: Arc<DashMap<TargetAddr, Arc<crate::udp::UdpBackendSession>>> =
        Arc::new(DashMap::new());
    let tcp_abort = Arc::new(tokio::sync::Notify::new());
    let tcp_abort_clone = tcp_abort.clone();

    tokio::spawn(async move {
        let mut buf = [0u8; 1];
        let _ = client_stream.read(&mut buf).await;
        tcp_abort_clone.notify_waiters();
    });

    let mut buf = vec![0u8; 65536];
    loop {
        tokio::select! {
            _ = tcp_abort.notified() => {
                break;
            }
            res = inbound_udp.recv_from(&mut buf) => {
                let (len, client_addr) = match res {
                    Ok(x) => x,
                    Err(_) => break,
                };

                if len < 4 || buf[2] != 0 { continue; }
                let (target, header_len) = match parse_target_addr_from_buf(&buf[3..len]) {
                    Ok(x) => x,
                    Err(_) => continue,
                };

                let payload = &buf[3 + header_len..len];

                let session = if let Some(session) = backend_map.get(&target) {
                    session.clone()
                } else {
                    match crate::router::route_and_connect_udp(&pool, &target, route_idx).await {
                        Ok((session, _traffic)) => {
                            let session = Arc::new(session);
                            backend_map.insert(target.clone(), session.clone());

                            let session_clone = session.clone();
                            let inbound_clone = inbound_udp.clone();
                            let target_clone = target.clone();
                            tokio::spawn(async move {
                                // Pre-write the SOCKS5 UDP reply header once at the front of `back_buf`
                                // so each received datagram is forwarded with zero per-packet allocations/copies!
                                let mut back_buf = vec![0u8; 65536 + 262];
                                let hdr_len = match crate::outbound::socks5::write_target_addr_to_buf(
                                    &target_clone,
                                    &mut back_buf[3..262],
                                ) {
                                    Ok(n) => 3 + n,
                                    Err(_) => return,
                                };
                                loop {
                                    match session_clone.recv_from(&mut back_buf[hdr_len..hdr_len + 65536]).await {
                                        Ok((n, _)) => {
                                            let _ = inbound_clone
                                                .send_to(&back_buf[..hdr_len + n], client_addr)
                                                .await;
                                        }
                                        Err(_) => break,
                                    }
                                }
                            });

                            session
                        }
                        Err(e) => {
                            tracing::error!("UDP route failed for {}: {}", target, e);
                            continue;
                        }
                    }
                };

                let _ = session.send_to(payload, &target).await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_target_addr_from_buf_variants() {
        // IPv4 1.2.3.4:8080
        let v4 = [0x01, 1, 2, 3, 4, 0x1F, 0x90, 0xAA];
        let (addr, consumed) = parse_target_addr_from_buf(&v4).unwrap();
        assert_eq!(consumed, 7);
        assert_eq!(addr, TargetAddr::Ip("1.2.3.4:8080".parse().unwrap()));

        // Domain example.com:443
        let mut dom = vec![0x03, 11];
        dom.extend_from_slice(b"example.com");
        dom.extend_from_slice(&443u16.to_be_bytes());
        let (addr, consumed) = parse_target_addr_from_buf(&dom).unwrap();
        assert_eq!(consumed, 15);
        assert_eq!(addr, TargetAddr::Domain("example.com".to_string(), 443));
    }

    #[tokio::test]
    async fn test_socks5_rfc1929_auth_and_connect_end_to_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        // 1. Upstream echo target
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // 2. BackendPool with a direct healthy backend
        let direct_cfg = crate::config::BackendConfig {
            unhealthy_threshold: 1,
            recover_threshold: 1,
            hooks: vec![],
            tcp: None,
            network: None,
            backend_type: "direct".to_string(),
            address: None,
            username: None,
            password: None,
            name: Some("direct-test".to_string()),
            pool_size: 0,
            bind_interface: None,
            tls: None,
            enabled: Some(true),
            force_healthy: true,
        };
        let (_tx, rx) = tokio::sync::watch::channel(0u64);
        let pool = BackendPool::new(
            &[direct_cfg],
            &[],
            None,
            None,
            rx,
            &crate::config::FilterConfig::default(),
            tokio::runtime::Handle::current(),
            std::collections::HashSet::new(),
            None,
            None,
        )
        .unwrap();
        pool.recalculate_candidates().await;

        let stats = pool.register_inbound(
            "socks5-test".to_string(),
            "127.0.0.1:0".to_string(),
            "socks5".to_string(),
        );
        let auth = PrebuiltSocks5Auth::UserPass {
            username: Arc::from(&b"alice"[..]),
            password: Arc::from(&b"s3cr3t"[..]),
        };

        // 3. Test invalid password rejection first
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let pool_c = pool.clone();
        let stats_c = stats.clone();
        let auth_c = auth.clone();
        tokio::spawn(async move {
            let (srv, peer) = proxy_listener.accept().await.unwrap();
            let _ = serve_socks5_stream_prebuilt(
                srv,
                pool_c,
                stats_c,
                None,
                None,
                auth_c,
                None,
                crate::stats::ClientId::Ip(peer.ip()),
                false,
            )
            .await;
        });

        let mut bad_client = TcpStream::connect(proxy_addr).await.unwrap();
        bad_client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut sel = [0u8; 2];
        bad_client.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [0x05, 0x02]);
        // Wrong password
        bad_client
            .write_all(&[0x01, 5, b'a', b'l', b'i', b'c', b'e', 3, b'b', b'a', b'd'])
            .await
            .unwrap();
        let mut auth_resp = [0u8; 2];
        bad_client.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x01, 0x01]);

        // 4. Test valid UserPass + CONNECT + payload relay
        let proxy_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr2 = proxy_listener2.local_addr().unwrap();
        tokio::spawn(async move {
            let (srv, peer) = proxy_listener2.accept().await.unwrap();
            serve_socks5_stream_prebuilt(
                srv,
                pool,
                stats,
                None,
                None,
                auth,
                None,
                crate::stats::ClientId::Ip(peer.ip()),
                false,
            )
            .await
            .unwrap();
        });

        let mut client = TcpStream::connect(proxy_addr2).await.unwrap();
        client.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
        client.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [0x05, 0x02]);
        client
            .write_all(b"\x01\x05alice\x06s3cr3t")
            .await
            .unwrap();
        client.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x01, 0x00]);

        // Send CONNECT to echo_addr (IPv4)
        let ip_octets = match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => v4.octets(),
            _ => unreachable!(),
        };
        let port_be = echo_addr.port().to_be_bytes();
        let req = [
            0x05,
            0x01,
            0x00,
            0x01,
            ip_octets[0],
            ip_octets[1],
            ip_octets[2],
            ip_octets[3],
            port_be[0],
            port_be[1],
        ];
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x00);

        client.write_all(b"ping-raptorlb").await.unwrap();
        let mut echoed = [0u8; 13];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping-raptorlb");
    }
}
