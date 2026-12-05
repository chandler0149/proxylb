//! Combined outbound proxy and direct client interfaces.
//!
//! Submodules implement SOCKS5 client, Shadowsocks client, and Direct TCP outbounds.

pub mod anytls;
pub mod direct;
pub mod shadowsocks;
pub mod socks5;

// Re-export key outbound client functions for clean top-level usage

pub use direct::direct_connect;
pub use shadowsocks::{ss_connect_fresh, ss_connect_pooled};
pub use socks5::{socks5h_authenticate, socks5h_connect, socks5h_connect_target};

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UnixStream};

/// Target address to connect to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    /// Domain name + port (DNS resolved by backend or directly resolved).
    Domain(String, u16),
    /// IPv4/IPv6 socket address.
    Ip(SocketAddr),
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetAddr::Domain(host, port) => write!(f, "{}:{}", host, port),
            TargetAddr::Ip(addr) => write!(f, "{}", addr),
        }
    }
}

// ─── Combined async I/O trait ────────────────────────────────────────────────

/// Combines `AsyncRead` and `AsyncWrite` into a single trait object-safe trait.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> AsyncReadWrite for T {}

// ─── Transport abstraction ────────────────────────────────────────────────────

/// A connected stream to a SOCKS5 backend, Shadowsocks client, AnyTLS stream, or direct TCP connection.
///
/// Uses concrete enum variants for common encrypted/multiplexed transports so `poll_read`
/// and `poll_write` stay monomorphized without dynamic `dyn AsyncReadWrite` vtable overhead.
pub enum RawBackendStream {
    Tcp(TcpStream),
    Unix(UnixStream),
    Tls(Box<tokio_rustls::client::TlsStream<BackendStream>>),
    Shadowsocks(
        Box<::shadowsocks::relay::tcprelay::proxy_stream::client::ProxyClientStream<BackendStream>>,
    ),
    AnyTls(anytls::stream::AnytlsStream),
    /// Fallback type-erased stream (e.g. MTProto `CombinedStream`).
    Boxed(Pin<Box<dyn AsyncReadWrite>>),
}

// SAFETY: All concrete variants and Box<...> are Unpin; Boxed is accessed only via Pin::as_mut().
impl Unpin for RawBackendStream {}

#[cfg(target_os = "linux")]
impl crate::relay::AsRawStreamRef for RawBackendStream {
    #[inline]
    fn as_raw_stream_ref(&self) -> Option<crate::relay::RawStreamRef<'_>> {
        match self {
            RawBackendStream::Tcp(s) => Some(crate::relay::RawStreamRef::Tcp(s)),
            RawBackendStream::Unix(s) => Some(crate::relay::RawStreamRef::Unix(s)),
            RawBackendStream::Tls(_)
            | RawBackendStream::Shadowsocks(_)
            | RawBackendStream::AnyTls(_)
            | RawBackendStream::Boxed(_) => None,
        }
    }
}

impl AsyncRead for RawBackendStream {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RawBackendStream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            RawBackendStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
            RawBackendStream::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
            RawBackendStream::Shadowsocks(s) => Pin::new(&mut **s).poll_read(cx, buf),
            RawBackendStream::AnyTls(s) => Pin::new(s).poll_read(cx, buf),
            RawBackendStream::Boxed(s) => s.as_mut().poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RawBackendStream {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            RawBackendStream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            RawBackendStream::Unix(s) => Pin::new(s).poll_write(cx, buf),
            RawBackendStream::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
            RawBackendStream::Shadowsocks(s) => Pin::new(&mut **s).poll_write(cx, buf),
            RawBackendStream::AnyTls(s) => Pin::new(s).poll_write(cx, buf),
            RawBackendStream::Boxed(s) => s.as_mut().poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RawBackendStream::Tcp(s) => Pin::new(s).poll_flush(cx),
            RawBackendStream::Unix(s) => Pin::new(s).poll_flush(cx),
            RawBackendStream::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
            RawBackendStream::Shadowsocks(s) => Pin::new(&mut **s).poll_flush(cx),
            RawBackendStream::AnyTls(s) => Pin::new(s).poll_flush(cx),
            RawBackendStream::Boxed(s) => s.as_mut().poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RawBackendStream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            RawBackendStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
            RawBackendStream::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
            RawBackendStream::Shadowsocks(s) => Pin::new(&mut **s).poll_shutdown(cx),
            RawBackendStream::AnyTls(s) => Pin::new(s).poll_shutdown(cx),
            RawBackendStream::Boxed(s) => s.as_mut().poll_shutdown(cx),
        }
    }
}

pub struct BackendStream {
    pub inner: RawBackendStream,
    pub base_latency: std::time::Duration,
    #[cfg(target_os = "linux")]
    pub pipes: Option<crate::relay::PreallocatedPipes>,
}

impl BackendStream {
    pub fn new(inner: RawBackendStream) -> Self {
        Self {
            inner,
            base_latency: std::time::Duration::ZERO,
            #[cfg(target_os = "linux")]
            pipes: None,
        }
    }

    pub fn tcp(s: TcpStream) -> Self {
        Self::new(RawBackendStream::Tcp(s))
    }

    pub fn unix(s: UnixStream) -> Self {
        Self::new(RawBackendStream::Unix(s))
    }

    pub fn tls(s: tokio_rustls::client::TlsStream<BackendStream>) -> Self {
        Self::new(RawBackendStream::Tls(Box::new(s)))
    }

    pub fn shadowsocks(
        s: ::shadowsocks::relay::tcprelay::proxy_stream::client::ProxyClientStream<BackendStream>,
    ) -> Self {
        Self::new(RawBackendStream::Shadowsocks(Box::new(s)))
    }

    pub fn anytls(s: anytls::stream::AnytlsStream) -> Self {
        Self::new(RawBackendStream::AnyTls(s))
    }

    pub fn boxed(s: Pin<Box<dyn AsyncReadWrite>>) -> Self {
        Self::new(RawBackendStream::Boxed(s))
    }
}

impl Drop for BackendStream {
    fn drop(&mut self) {
        // #[cfg(target_os = "linux")]
        // {
        //     if self.pipes.is_some() {
        //         crate::relay::ACTIVE_PREALLOCATED_PIPES
        //             .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        //     }
        // }
    }
}

impl Unpin for BackendStream {}

#[cfg(target_os = "linux")]
impl crate::relay::AsRawStreamRef for BackendStream {
    fn as_raw_stream_ref(&self) -> Option<crate::relay::RawStreamRef<'_>> {
        self.inner.as_raw_stream_ref()
    }

    #[cfg(target_os = "linux")]
    fn take_preallocated_pipes(&mut self) -> Option<crate::relay::PreallocatedPipes> {
        self.pipes.take()
    }
}

impl AsyncRead for BackendStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BackendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Helper function to platform-conditionally bind a socket descriptor to a network interface.
#[cfg(target_os = "linux")]
fn bind_socket_to_device(
    fd: std::os::unix::io::RawFd,
    interface: &str,
    _is_ipv6: bool,
) -> std::io::Result<()> {
    use std::ffi::CString;
    let iface_c = CString::new(interface)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let res = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            iface_c.as_ptr() as *const libc::c_void,
            iface_c.to_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if res == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn bind_socket_to_device(
    fd: std::os::unix::io::RawFd,
    interface: &str,
    is_ipv6: bool,
) -> std::io::Result<()> {
    use std::ffi::CString;
    let iface_c = CString::new(interface)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let index = unsafe { libc::if_nametoindex(iface_c.as_ptr()) };
    if index == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("network interface '{}' not found", interface),
        ));
    }

    const IP_BOUND_IF: libc::c_int = 25;
    const IPV6_BOUND_IF: libc::c_int = 125;

    let res = unsafe {
        if is_ipv6 {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                IPV6_BOUND_IF,
                &index as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        } else {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                IP_BOUND_IF,
                &index as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        }
    };

    if res == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn bind_socket_to_device(
    _fd: std::os::unix::io::RawFd,
    _interface: &str,
    _is_ipv6: bool,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "outbound interface binding is only supported on Linux and macOS",
    ))
}

/// Fast-path TCP connect directly to a pre-resolved `SocketAddr` (skips DNS `lookup_host` and `format!`).
pub async fn tcp_connect_socket_addr(
    socket_addr: SocketAddr,
    bind_interface: Option<&str>,
    timeout: std::time::Duration,
    congestion: Option<&str>,
) -> io::Result<TcpStream> {
    use std::os::unix::io::AsRawFd;

    if bind_interface.is_none() && congestion.is_none() {
        return match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(socket_addr))
            .await
        {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection timed out",
            )),
        };
    }

    let is_ipv6 = socket_addr.is_ipv6();
    let socket = match socket_addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    let fd = socket.as_raw_fd();

    if let Some(iface) = bind_interface {
        bind_socket_to_device(fd, iface, is_ipv6)?;
    }

    if let Some(algo) = congestion {
        set_tcp_congestion(fd, algo);
    }

    match tokio::time::timeout(timeout, socket.connect(socket_addr)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "connection timed out",
        )),
    }
}

/// Establish an outbound TCP connection bound to an optional network interface.
pub async fn tcp_connect_raw<A: tokio::net::ToSocketAddrs>(
    addr: A,
    bind_interface: Option<&str>,
    timeout: std::time::Duration,
    congestion: Option<&str>,
) -> io::Result<TcpStream> {
    let addrs = tokio::net::lookup_host(addr).await?;
    let mut last_err = None;

    for socket_addr in addrs {
        match tcp_connect_socket_addr(socket_addr, bind_interface, timeout, congestion).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "could not resolve address or no addresses found",
        )
    }))
}

/// Establish an outbound connection (TCP or Unix Domain Socket) to a backend endpoint.
pub async fn connect_endpoint(
    info: &crate::backend::BackendInfo,
    timeout: std::time::Duration,
) -> io::Result<BackendStream> {
    let bind_interface = info.bind_interface.as_deref();
    let stream = match &info.endpoint {
        crate::backend::BackendEndpoint::Tcp {
            host,
            port,
            resolved_addr,
        } => {
            let tcp = if let Some(sa) = resolved_addr {
                tcp_connect_socket_addr(
                    *sa,
                    bind_interface,
                    timeout,
                    info.tcp_congestion.as_deref(),
                )
                .await?
            } else {
                tcp_connect_raw(
                    (host.as_str(), *port),
                    bind_interface,
                    timeout,
                    info.tcp_congestion.as_deref(),
                )
                .await?
            };
            tcp.set_nodelay(true)?;
            BackendStream::tcp(tcp)
        }
        crate::backend::BackendEndpoint::Unix { path } => {
            let unix = tokio::time::timeout(timeout, UnixStream::connect(path))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("UDS connect timeout to {}", path),
                    )
                })??;
            BackendStream::unix(unix)
        }
        crate::backend::BackendEndpoint::Direct => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Direct backend has no endpoint address",
            ));
        }
    };

    if let Some(tls) = &info.tls_connector {
        let server_name = match &info.tls_server_name {
            Some(sni) => sni.clone(),
            None => tokio_rustls::rustls::pki_types::ServerName::try_from("localhost".to_string())
                .unwrap(),
        };
        let tls_stream = tls.connect(server_name, stream).await?;
        Ok(BackendStream::tls(tls_stream))
    } else {
        Ok(stream)
    }
}

#[cfg(target_os = "linux")]
fn set_tcp_congestion(fd: std::os::unix::io::RawFd, algo: &str) {
    let algo_c = match std::ffi::CString::new(algo) {
        Ok(c) => c,
        Err(_) => {
            tracing::warn!("invalid tcp congestion algorithm name: {}", algo);
            return;
        }
    };
    let res = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            algo_c.as_ptr() as *const libc::c_void,
            algo_c.as_bytes().len() as libc::socklen_t,
        )
    };
    if res != 0 {
        let err = std::io::Error::last_os_error();
        tracing::warn!("failed to set tcp congestion to {}: {}", algo, err);
    } else {
        tracing::debug!("successfully set tcp congestion to {}", algo);
    }
}

#[cfg(not(target_os = "linux"))]
fn set_tcp_congestion(_fd: std::os::unix::io::RawFd, algo: &str) {
    tracing::warn!(
        "TCP congestion control ({}) is only supported on Linux",
        algo
    );
}
