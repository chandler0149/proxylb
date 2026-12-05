//! Fast Reverse Proxy Client (frpc) implementation compatible with fatedier/frp (frps).
//!
//! Supports:
//! - Standard frp JSON message framing (1-byte type + 8-byte BE length + JSON payload)
//! - MD5 privilege_key authentication (`MD5(token + timestamp)`)
//! - Optional TLS transport (standard TLS or with 0x17 FRP_TLS_HEAD_BYTE)
//! - Optional HashiCorp Yamux TCP stream multiplexing (`tcp_mux: true`, default in frp)
//! - Pre-established connection pool (`flume` bounded channel + background refill task)
//!   for low-latency work connections (no P2P/xtcp mode; strictly server-forwarded work connections)
//! - Automatic reconnection, heartbeat Ping/Pong, and dynamic work connection dispatch
//!   directly into local RaptorLB inbound protocol handlers.

use std::collections::HashMap;
use std::io;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use anyhow::{Context as _, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use md5::{Digest, Md5};
use ring::rand::{SecureRandom, SystemRandom};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc};
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::backend::{
    BackendPool, FrpcProxyStatusView, FrpcRuntimeCounters, FrpcServerStatusView,
    InboundForwardView,
};
use crate::config::{Config, FrpcServerConfig, InboundItemConfig};
use crate::inbound::PrebuiltInboundHandler;
use crate::outbound::tcp_connect_raw;

// ─── FRP Protocol Constants & Messages ───────────────────────────────────────

pub const MSG_TYPE_LOGIN: u8 = b'o';
pub const MSG_TYPE_LOGIN_RESP: u8 = b'1';
pub const MSG_TYPE_NEW_PROXY: u8 = b'p';
pub const MSG_TYPE_NEW_PROXY_RESP: u8 = b'2';
pub const MSG_TYPE_CLOSE_PROXY: u8 = b'c';
pub const MSG_TYPE_NEW_WORK_CONN: u8 = b'w';
pub const MSG_TYPE_REQ_WORK_CONN: u8 = b'r';
pub const MSG_TYPE_START_WORK_CONN: u8 = b's';
pub const MSG_TYPE_PING: u8 = b'h';
pub const MSG_TYPE_PONG: u8 = b'4';

pub const FRP_TLS_HEAD_BYTE: u8 = 0x17;
const MAX_MSG_LENGTH: usize = 1024 * 1024; // 1 MB max control message payload
pub const DEFAULT_FRPC_POOL_COUNT: usize = 5;

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct LoginMsg {
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub version: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub hostname: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub os: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub arch: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub user: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub privilege_key: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub run_id: String,
    #[serde(skip_serializing_if = "HashMap::is_empty", default)]
    pub metas: HashMap<String, String>,
    #[serde(default)]
    pub pool_count: usize,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct LoginRespMsg {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub server_udp_port: i32,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct NewProxyMsg {
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub proxy_name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub proxy_type: String,
    #[serde(default)]
    pub use_encryption: bool,
    #[serde(default)]
    pub use_compression: bool,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub group: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub group_key: String,
    #[serde(skip_serializing_if = "HashMap::is_empty", default)]
    pub metas: HashMap<String, String>,
    #[serde(default)]
    pub remote_port: i32,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct NewProxyRespMsg {
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub remote_addr: String,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct NewWorkConnMsg {
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub run_id: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub privilege_key: String,
    #[serde(default)]
    pub timestamp: i64,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ReqWorkConnMsg {}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct StartWorkConnMsg {
    #[serde(default)]
    pub proxy_name: String,
    #[serde(default)]
    pub src_addr: String,
    #[serde(default)]
    pub dst_addr: String,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct PingMsg {
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub privilege_key: String,
    #[serde(default)]
    pub timestamp: i64,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct PongMsg {
    #[serde(default)]
    pub error: String,
}

const HEX_LUT: &[u8; 16] = b"0123456789abcdef";

/// Compute `GetAuthKey(token, timestamp) = hex(md5(token + timestamp_str))`
#[inline]
pub fn compute_auth_key(token: Option<&str>, timestamp: i64) -> String {
    let token_str = token.unwrap_or("");
    let mut hasher = Md5::new();
    hasher.update(token_str.as_bytes());
    let ts_str = timestamp.to_string();
    hasher.update(ts_str.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX_LUT[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_LUT[(b & 0x0f) as usize];
    }
    // SAFETY: `out` only contains ASCII hex characters.
    unsafe { String::from_utf8_unchecked(out.to_vec()) }
}

pub fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Write a framed frp control message: `[type_byte: 1B][len: 8B big-endian][json_payload]`
pub async fn write_frp_msg<W, M>(writer: &mut W, msg_type: u8, msg: &M) -> Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
    M: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    let mut buf = Vec::with_capacity(9 + payload.len());
    buf.push(msg_type);
    buf.extend_from_slice(&(payload.len() as i64).to_be_bytes());
    buf.extend_from_slice(&payload);
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a framed frp control message: returns `(msg_type, raw_json_bytes)`
pub async fn read_frp_raw_msg<R>(reader: &mut R) -> Result<(u8, Vec<u8>)>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut header = [0u8; 9];
    reader.read_exact(&mut header).await?;
    let msg_type = header[0];
    let len = i64::from_be_bytes(header[1..9].try_into().unwrap());
    if len < 0 || (len as usize) > MAX_MSG_LENGTH {
        anyhow::bail!("invalid frp message length: {}", len);
    }
    let mut payload = vec![0u8; len as usize];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((msg_type, payload))
}

// ─── FRP Control Stream AES-128-CFB Encryption (fatedier/golib/crypto) ───────

const FRP_CRYPTO_DEFAULT_SALT: &[u8] = b"frp";
const FRP_CRYPTO_PBKDF2_ITERATIONS: u32 = 64;

/// Derive the 16-byte AES-128 key used by `fatedier/golib/crypto`:
/// `pbkdf2.Key([]byte(token), []byte("frp"), 64, 16, sha1.New)`
pub fn derive_frp_crypto_key(token: Option<&str>) -> [u8; 16] {
    let mut key = [0u8; 16];
    let password = token.unwrap_or("").as_bytes();
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA1,
        NonZeroU32::new(FRP_CRYPTO_PBKDF2_ITERATIONS).unwrap(),
        FRP_CRYPTO_DEFAULT_SALT,
        password,
        &mut key,
    );
    key
}

/// Full-block AES-128-CFB stream cipher matching Go's `crypto/cipher.NewCFBEncrypter`
/// and `crypto/cipher.NewCFBDecrypter` byte-for-byte across arbitrary chunk sizes.
struct Aes128Cfb {
    cipher: Aes128,
    next: [u8; 16],
    out: [u8; 16],
    out_used: usize,
    decrypt: bool,
}

impl Aes128Cfb {
    fn new(key: &[u8; 16], iv: &[u8; 16], decrypt: bool) -> Self {
        Self {
            cipher: Aes128::new(GenericArray::from_slice(key)),
            next: *iv,
            out: [0u8; 16],
            out_used: 16,
            decrypt,
        }
    }

    fn apply_in_place(&mut self, mut buf: &mut [u8]) {
        while !buf.is_empty() {
            if self.out_used == 16 {
                let mut block = GenericArray::clone_from_slice(&self.next);
                self.cipher.encrypt_block(&mut block);
                self.out.copy_from_slice(&block);
                self.out_used = 0;
            }
            let n = std::cmp::min(buf.len(), 16 - self.out_used);
            let (chunk, rest) = buf.split_at_mut(n);
            if self.decrypt {
                self.next[self.out_used..self.out_used + n].copy_from_slice(chunk);
                for i in 0..n {
                    chunk[i] ^= self.out[self.out_used + i];
                }
            } else {
                for i in 0..n {
                    chunk[i] ^= self.out[self.out_used + i];
                }
                self.next[self.out_used..self.out_used + n].copy_from_slice(chunk);
            }
            self.out_used += n;
            buf = rest;
        }
    }
}

enum FrpCryptoReadState {
    ReadingIv {
        key: [u8; 16],
        iv: [u8; 16],
        pos: usize,
    },
    Ready(Aes128Cfb),
}

struct FrpCryptoReader<R> {
    inner: R,
    state: FrpCryptoReadState,
}

impl<R> FrpCryptoReader<R> {
    fn new(inner: R, key: [u8; 16]) -> Self {
        Self {
            inner,
            state: FrpCryptoReadState::ReadingIv {
                key,
                iv: [0u8; 16],
                pos: 0,
            },
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for FrpCryptoReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                FrpCryptoReadState::ReadingIv { key, iv, pos } => {
                    while *pos < 16 {
                        let mut iv_buf = ReadBuf::new(&mut iv[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut iv_buf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = iv_buf.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        return Poll::Ready(Ok(()));
                                    } else {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "EOF while reading frp crypto IV",
                                        )));
                                    }
                                }
                                *pos += n;
                            }
                        }
                    }
                    let cfb = Aes128Cfb::new(key, iv, true);
                    this.state = FrpCryptoReadState::Ready(cfb);
                }
                FrpCryptoReadState::Ready(cfb) => {
                    let before = buf.filled().len();
                    match Pin::new(&mut this.inner).poll_read(cx, buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let filled = buf.filled_mut();
                            if filled.len() > before {
                                cfb.apply_in_place(&mut filled[before..]);
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

struct FrpCryptoWriter<W> {
    inner: W,
    cfb: Aes128Cfb,
    pending: BytesMut,
}

impl<W> FrpCryptoWriter<W> {
    fn new(inner: W, key: [u8; 16]) -> Result<Self> {
        let mut iv = [0u8; 16];
        SystemRandom::new()
            .fill(&mut iv)
            .map_err(|_| anyhow::anyhow!("failed to generate random IV for frp crypto writer"))?;
        let mut pending = BytesMut::with_capacity(256);
        // Prepend the 16-byte IV so it is sent ahead of the first encrypted byte,
        // matching fatedier/golib/crypto.NewWriter.
        pending.extend_from_slice(&iv);
        Ok(Self {
            inner,
            cfb: Aes128Cfb::new(&key, &iv, false),
            pending,
        })
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        while !self.pending.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on frp crypto writer",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending.advance(n);
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for FrpCryptoWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Drain any pending encrypted bytes (including the initial 16-byte IV) first
        // so we never advance the CFB state twice on Poll::Pending.
        if !this.pending.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }

        let chunk_len = std::cmp::min(buf.len(), 16384);
        let start = this.pending.len();
        this.pending.extend_from_slice(&buf[..chunk_len]);
        this.cfb.apply_in_place(&mut this.pending[start..]);

        // Opportunistically flush without blocking the accepted bytes
        match this.poll_flush_pending(cx) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending | Poll::Ready(Ok(())) => {}
        }

        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ─── HashiCorp Yamux Multiplexer Implementation ──────────────────────────────

const YAMUX_VERSION: u8 = 0;
const YAMUX_TYPE_DATA: u8 = 0x0;
const YAMUX_TYPE_WINDOW_UPDATE: u8 = 0x1;
const YAMUX_TYPE_PING: u8 = 0x2;
const YAMUX_TYPE_GO_AWAY: u8 = 0x3;

const YAMUX_FLAG_SYN: u16 = 0x0001;
const YAMUX_FLAG_ACK: u16 = 0x0002;
const YAMUX_FLAG_FIN: u16 = 0x0004;
const YAMUX_FLAG_RST: u16 = 0x0008;

const YAMUX_INITIAL_WINDOW: u32 = 256 * 1024; // 256 KB

#[derive(Debug)]
struct YamuxFrame {
    msg_type: u8,
    flags: u16,
    stream_id: u32,
    length: u32,
    data: Bytes,
}

impl YamuxFrame {
    fn encode_header(&self, buf: &mut BytesMut) {
        buf.reserve(12 + self.data.len());
        buf.put_u8(YAMUX_VERSION);
        buf.put_u8(self.msg_type);
        buf.put_u16(self.flags);
        buf.put_u32(self.stream_id);
        if self.msg_type == YAMUX_TYPE_DATA {
            buf.put_u32(self.data.len() as u32);
        } else {
            buf.put_u32(self.length);
        }
    }
}

struct YamuxStreamShared {
    send_window: AtomicU32,
    pending_window_ack: AtomicU32,
    send_waker: parking_lot::Mutex<Option<std::task::Waker>>,
    peer_closed: AtomicBool,
    reset: AtomicBool,
    reset_reason: parking_lot::Mutex<Option<String>>,
}

impl YamuxStreamShared {
    fn new() -> Self {
        Self {
            send_window: AtomicU32::new(YAMUX_INITIAL_WINDOW),
            pending_window_ack: AtomicU32::new(0),
            send_waker: parking_lot::Mutex::new(None),
            peer_closed: AtomicBool::new(false),
            reset: AtomicBool::new(false),
            reset_reason: parking_lot::Mutex::new(None),
        }
    }

    #[inline]
    fn wake_sender(&self) {
        if let Some(waker) = self.send_waker.lock().take() {
            waker.wake();
        }
    }

    fn set_reset(&self, reason: String) {
        let mut r = self.reset_reason.lock();
        if r.is_none() {
            *r = Some(reason);
        }
        drop(r);
        self.reset.store(true, Ordering::Release);
        self.peer_closed.store(true, Ordering::Release);
        self.wake_sender();
    }
}

enum YamuxControl {
    AddStream(u32, mpsc::UnboundedSender<Bytes>, Arc<YamuxStreamShared>),
    RemoveStream(u32),
}

pub struct YamuxSession {
    ctrl_tx: mpsc::UnboundedSender<YamuxControl>,
    frame_tx: mpsc::UnboundedSender<YamuxFrame>,
    next_stream_id: AtomicU32,
    alive: Arc<AtomicBool>,
    ping_id: AtomicU32,
}

impl YamuxSession {
    /// Start a client-side Yamux session over `conn`.
    pub fn client<S>(conn: S) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new_session(conn, true)
    }

    /// Start a server-side Yamux session over `conn` (for testing).
    #[cfg(test)]
    pub fn server<S>(
        conn: S,
    ) -> (
        Arc<Self>,
        mpsc::UnboundedReceiver<YamuxStream>,
    )
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let sess = Self::new_session_inner(conn, false, Some(accept_tx));
        (sess, accept_rx)
    }

    fn new_session<S>(conn: S, is_client: bool) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new_session_inner(conn, is_client, None)
    }

    fn new_session_inner<S>(
        conn: S,
        is_client: bool,
        accept_tx: Option<mpsc::UnboundedSender<YamuxStream>>,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(conn);
        let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<YamuxFrame>();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<YamuxControl>();
        let alive = Arc::new(AtomicBool::new(true));

        let session = Arc::new(Self {
            ctrl_tx: ctrl_tx.clone(),
            frame_tx: frame_tx.clone(),
            next_stream_id: AtomicU32::new(if is_client { 1 } else { 2 }),
            alive: alive.clone(),
            ping_id: AtomicU32::new(1),
        });

        let alive_writer = alive.clone();
        tokio::spawn(async move {
            let mut write_buf = BytesMut::with_capacity(65536);
            while let Some(frame) = frame_rx.recv().await {
                frame.encode_header(&mut write_buf);
                if !frame.data.is_empty() {
                    write_buf.extend_from_slice(&frame.data);
                }
                while let Ok(next_frame) = frame_rx.try_recv() {
                    next_frame.encode_header(&mut write_buf);
                    if !next_frame.data.is_empty() {
                        write_buf.extend_from_slice(&next_frame.data);
                    }
                    if write_buf.len() >= 65536 {
                        break;
                    }
                }
                if wr.write_all(&write_buf).await.is_err() {
                    break;
                }
                write_buf.clear();
                if frame_rx.is_empty() {
                    if wr.flush().await.is_err() {
                        break;
                    }
                }
            }
            alive_writer.store(false, Ordering::Relaxed);
        });

        let alive_reader = alive.clone();
        let frame_tx_reader = frame_tx.clone();
        let ctrl_tx_reader = ctrl_tx.clone();
        tokio::spawn(async move {
            let mut read_buf = BytesMut::with_capacity(65536);
            let mut streams: FxHashMap<
                u32,
                (Option<mpsc::UnboundedSender<Bytes>>, Arc<YamuxStreamShared>),
            > = FxHashMap::default();
            let mut close_reason = "yamux session closed".to_string();

            loop {
                while let Ok(ctrl) = ctrl_rx.try_recv() {
                    match ctrl {
                        YamuxControl::AddStream(id, tx, shared) => {
                            streams.insert(id, (Some(tx), shared));
                        }
                        YamuxControl::RemoveStream(id) => {
                            streams.remove(&id);
                        }
                    }
                }

                tokio::select! {
                    biased;
                    ctrl = ctrl_rx.recv() => {
                        match ctrl {
                            Some(YamuxControl::AddStream(id, tx, shared)) => {
                                streams.insert(id, (Some(tx), shared));
                            }
                            Some(YamuxControl::RemoveStream(id)) => {
                                streams.remove(&id);
                            }
                            None => {
                                close_reason = "yamux session dropped".to_string();
                                break;
                            }
                        }
                    }
                    res = rd.read_buf(&mut read_buf) => {
                        match res {
                            Ok(0) => {
                                close_reason = "yamux peer closed TCP connection (EOF)".to_string();
                                break;
                            }
                            Err(e) => {
                                close_reason = format!("yamux transport read error: {}", e);
                                break;
                            }
                            Ok(_) => {
                                let mut go_away = false;
                                while read_buf.len() >= 12 {
                                    let _version = read_buf[0];
                                    let msg_type = read_buf[1];
                                    let flags = u16::from_be_bytes([read_buf[2], read_buf[3]]);
                                    let stream_id = u32::from_be_bytes([
                                        read_buf[4],
                                        read_buf[5],
                                        read_buf[6],
                                        read_buf[7],
                                    ]);
                                    let length = u32::from_be_bytes([
                                        read_buf[8],
                                        read_buf[9],
                                        read_buf[10],
                                        read_buf[11],
                                    ]);

                                    let payload_len = if msg_type == YAMUX_TYPE_DATA {
                                        length as usize
                                    } else {
                                        0
                                    };

                                    if read_buf.len() < 12 + payload_len {
                                        break;
                                    }

                                    read_buf.advance(12);
                                    let payload = if payload_len > 0 {
                                        read_buf.split_to(payload_len).freeze()
                                    } else {
                                        Bytes::new()
                                    };

                                    // Handle SYN for incoming stream if accept_tx is configured
                                    if (flags & YAMUX_FLAG_SYN) != 0 && stream_id != 0 && !streams.contains_key(&stream_id) {
                                        if let Some(ref acc_tx) = accept_tx {
                                            let (data_tx, data_rx) = mpsc::unbounded_channel();
                                            let shared = Arc::new(YamuxStreamShared::new());
                                            streams.insert(stream_id, (Some(data_tx), shared.clone()));
                                            // Send ACK
                                            let _ = frame_tx_reader.send(YamuxFrame {
                                                msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                                                flags: YAMUX_FLAG_ACK,
                                                stream_id,
                                                length: 0,
                                                data: Bytes::new(),
                                            });
                                            let stream = YamuxStream {
                                                stream_id,
                                                frame_tx: frame_tx_reader.clone(),
                                                ctrl_tx: ctrl_tx_reader.clone(),
                                                data_rx,
                                                shared,
                                                pending_read: None,
                                                write_Closed: false,
                                                syn_sent: true,
                                            };
                                            let _ = acc_tx.send(stream);
                                        } else {
                                            // Reject unexpected incoming stream with RST
                                            let _ = frame_tx_reader.send(YamuxFrame {
                                                msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                                                flags: YAMUX_FLAG_RST,
                                                stream_id,
                                                length: 0,
                                                data: Bytes::new(),
                                            });
                                            continue;
                                        }
                                    }

                                    match msg_type {
                                        YAMUX_TYPE_DATA | YAMUX_TYPE_WINDOW_UPDATE => {
                                            let mut remove_stream = false;
                                            if let Some((data_tx_opt, shared)) = streams.get_mut(&stream_id) {
                                                if msg_type == YAMUX_TYPE_WINDOW_UPDATE && length > 0 {
                                                    shared.send_window.fetch_add(length, Ordering::Release);
                                                    shared.wake_sender();
                                                }
                                                if !payload.is_empty() {
                                                    let len = payload.len() as u32;
                                                    if let Some(data_tx) = data_tx_opt.as_ref() {
                                                        let _ = data_tx.send(payload);
                                                    }
                                                    // Batch window updates until consumed bytes reach half the initial window (128 KB)
                                                    let prev_ack = shared
                                                        .pending_window_ack
                                                        .fetch_add(len, Ordering::Relaxed);
                                                    let total_ack = prev_ack + len;
                                                    if total_ack >= (YAMUX_INITIAL_WINDOW / 2) {
                                                        shared
                                                            .pending_window_ack
                                                            .store(0, Ordering::Relaxed);
                                                        let _ = frame_tx_reader.send(YamuxFrame {
                                                            msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                                                            flags: 0,
                                                            stream_id,
                                                            length: total_ack,
                                                            data: Bytes::new(),
                                                        });
                                                    }
                                                }
                                                if (flags & YAMUX_FLAG_FIN) != 0 {
                                                    shared.peer_closed.store(true, Ordering::Release);
                                                    // Close read side (EOF) while keeping entry for outbound WINDOW_UPDATEs
                                                    *data_tx_opt = None;
                                                }
                                                if (flags & YAMUX_FLAG_RST) != 0 {
                                                    shared.set_reset(format!("yamux peer sent RST on stream {}", stream_id));
                                                    remove_stream = true;
                                                }
                                            }
                                            if remove_stream {
                                                streams.remove(&stream_id);
                                            }
                                        }
                                        YAMUX_TYPE_PING => {
                                            if (flags & YAMUX_FLAG_SYN) != 0 {
                                                let _ = frame_tx_reader.send(YamuxFrame {
                                                    msg_type: YAMUX_TYPE_PING,
                                                    flags: YAMUX_FLAG_ACK,
                                                    stream_id: 0,
                                                    length,
                                                    data: Bytes::new(),
                                                });
                                            }
                                        }
                                        YAMUX_TYPE_GO_AWAY => {
                                            let code_desc = match length {
                                                0 => "normal",
                                                1 => "protocol error",
                                                2 => "internal error",
                                                _ => "unknown",
                                            };
                                            close_reason = format!("yamux peer sent GO_AWAY (code={}: {})", length, code_desc);
                                            go_away = true;
                                            break;
                                        }
                                        _ => {}
                                    }
                                }
                                if go_away {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            tracing::debug!(reason = %close_reason, "yamux session reader exited");
            alive_reader.store(false, Ordering::Relaxed);
            for (_, (_, shared)) in streams.drain() {
                shared.set_reset(close_reason.clone());
            }
        });

        session
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub fn send_ping(&self) {
        let id = self.ping_id.fetch_add(1, Ordering::Relaxed);
        let _ = self.frame_tx.send(YamuxFrame {
            msg_type: YAMUX_TYPE_PING,
            flags: YAMUX_FLAG_SYN,
            stream_id: 0,
            length: id,
            data: Bytes::new(),
        });
    }

    pub fn open_stream(&self) -> io::Result<YamuxStream> {
        self.open_stream_inner(true)
    }

    /// Pre-allocate a Yamux stream without immediately emitting a SYN frame.
    /// The SYN flag will be piggybacked on the first DATA frame written, preventing
    /// `frps` from timing out idle pre-pooled streams before `ReqWorkConn` arrives.
    pub fn open_stream_lazy(&self) -> io::Result<YamuxStream> {
        self.open_stream_inner(false)
    }

    fn open_stream_inner(&self, send_syn_now: bool) -> io::Result<YamuxStream> {
        if !self.is_alive() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "yamux session closed",
            ));
        }
        let stream_id = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(YamuxStreamShared::new());

        self.ctrl_tx
            .send(YamuxControl::AddStream(stream_id, data_tx, shared.clone()))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "yamux session closed"))?;

        if send_syn_now {
            // Send SYN frame to open the stream immediately
            self.frame_tx
                .send(YamuxFrame {
                    msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                    flags: YAMUX_FLAG_SYN,
                    stream_id,
                    length: 0,
                    data: Bytes::new(),
                })
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "yamux session closed"))?;
        }

        Ok(YamuxStream {
            stream_id,
            frame_tx: self.frame_tx.clone(),
            ctrl_tx: self.ctrl_tx.clone(),
            data_rx,
            shared,
            pending_read: None,
            write_Closed: false,
            syn_sent: send_syn_now,
        })
    }
}

#[allow(non_snake_case)]
pub struct YamuxStream {
    stream_id: u32,
    frame_tx: mpsc::UnboundedSender<YamuxFrame>,
    ctrl_tx: mpsc::UnboundedSender<YamuxControl>,
    data_rx: mpsc::UnboundedReceiver<Bytes>,
    shared: Arc<YamuxStreamShared>,
    pending_read: Option<Bytes>,
    write_Closed: bool,
    syn_sent: bool,
}

impl Drop for YamuxStream {
    fn drop(&mut self) {
        if !self.write_Closed && self.syn_sent {
            let _ = self.frame_tx.send(YamuxFrame {
                msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                flags: YAMUX_FLAG_FIN,
                stream_id: self.stream_id,
                length: 0,
                data: Bytes::new(),
            });
        }
        let _ = self
            .ctrl_tx
            .send(YamuxControl::RemoveStream(self.stream_id));
    }
}

impl AsyncRead for YamuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(ref mut data) = self.pending_read {
                if !data.is_empty() {
                    let to_copy = std::cmp::min(buf.remaining(), data.len());
                    buf.put_slice(&data[..to_copy]);
                    data.advance(to_copy);
                    return Poll::Ready(Ok(()));
                }
            }
            self.pending_read = None;

            match self.data_rx.poll_recv(cx) {
                Poll::Ready(Some(data)) => {
                    self.pending_read = Some(data);
                }
                Poll::Ready(None) => {
                    if self.shared.reset.load(Ordering::Acquire) {
                        let reason = self
                            .shared
                            .reset_reason
                            .lock()
                            .clone()
                            .unwrap_or_else(|| "yamux stream reset".to_string());
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            reason,
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for YamuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_Closed || self.shared.reset.load(Ordering::Acquire) {
            let reason = self
                .shared
                .reset_reason
                .lock()
                .clone()
                .unwrap_or_else(|| "yamux stream closed".to_string());
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                reason,
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Enforce Yamux per-stream send window so we never exceed the peer's
        // receive window (which causes hashicorp/yamux to send GO_AWAY ProtocolError).
        let chunk_len = loop {
            if self.shared.reset.load(Ordering::Acquire) {
                let reason = self
                    .shared
                    .reset_reason
                    .lock()
                    .clone()
                    .unwrap_or_else(|| "yamux stream reset".to_string());
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    reason,
                )));
            }
            let avail = self.shared.send_window.load(Ordering::Acquire);
            if avail > 0 {
                let to_send = std::cmp::min(buf.len(), std::cmp::min(32768, avail as usize));
                if self
                    .shared
                    .send_window
                    .compare_exchange_weak(
                        avail,
                        avail - to_send as u32,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    break to_send;
                }
                continue;
            }

            // Send window is exhausted: register waker and re-check to avoid lost wakeup.
            {
                let mut waker_slot = self.shared.send_waker.lock();
                *waker_slot = Some(cx.waker().clone());
            }
            if self.shared.send_window.load(Ordering::Acquire) == 0
                && !self.shared.reset.load(Ordering::Acquire)
            {
                return Poll::Pending;
            }
        };

        let data = Bytes::copy_from_slice(&buf[..chunk_len]);

        let flags = if !self.syn_sent {
            self.syn_sent = true;
            YAMUX_FLAG_SYN
        } else {
            0
        };

        self.frame_tx
            .send(YamuxFrame {
                msg_type: YAMUX_TYPE_DATA,
                flags,
                stream_id: self.stream_id,
                length: chunk_len as u32,
                data,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "yamux session closed"))?;

        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_Closed {
            self.write_Closed = true;
            let _ = self.frame_tx.send(YamuxFrame {
                msg_type: YAMUX_TYPE_WINDOW_UPDATE,
                flags: YAMUX_FLAG_FIN,
                stream_id: self.stream_id,
                length: 0,
                data: Bytes::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(target_os = "linux")]
impl crate::relay::AsRawStreamRef for YamuxStream {
    fn as_raw_stream_ref(&self) -> Option<crate::relay::RawStreamRef<'_>> {
        None
    }
}

/// Zero-allocation concrete stream enum for FRPC work connections.
///
/// - Avoids `Box<dyn AsyncReadWrite>` heap allocation and vtable dispatch on every poll.
/// - Exposes raw `TcpStream` file descriptors via `AsRawStreamRef` when running in
///   direct (`tcp_mux: false`, `tls: false`) mode so Linux zero-copy `splice(2)`
///   can be used during relay.
pub enum FrpWorkStream {
    Yamux(YamuxStream),
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Unpin for FrpWorkStream {}

impl FrpWorkStream {
    #[inline]
    pub fn is_alive(&self) -> bool {
        match self {
            FrpWorkStream::Yamux(s) => {
                !s.write_Closed
                    && !s.shared.reset.load(Ordering::Acquire)
                    && !s.shared.peer_closed.load(Ordering::Acquire)
            }
            FrpWorkStream::Tcp(_) | FrpWorkStream::Tls(_) => true,
        }
    }
}

impl AsyncRead for FrpWorkStream {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            FrpWorkStream::Yamux(s) => Pin::new(s).poll_read(cx, buf),
            FrpWorkStream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            FrpWorkStream::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FrpWorkStream {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            FrpWorkStream::Yamux(s) => Pin::new(s).poll_write(cx, buf),
            FrpWorkStream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            FrpWorkStream::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            FrpWorkStream::Yamux(s) => Pin::new(s).poll_flush(cx),
            FrpWorkStream::Tcp(s) => Pin::new(s).poll_flush(cx),
            FrpWorkStream::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            FrpWorkStream::Yamux(s) => Pin::new(s).poll_shutdown(cx),
            FrpWorkStream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            FrpWorkStream::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

#[cfg(target_os = "linux")]
impl crate::relay::AsRawStreamRef for FrpWorkStream {
    #[inline]
    fn as_raw_stream_ref(&self) -> Option<crate::relay::RawStreamRef<'_>> {
        match self {
            FrpWorkStream::Tcp(s) => Some(crate::relay::RawStreamRef::Tcp(s)),
            FrpWorkStream::Yamux(_) | FrpWorkStream::Tls(_) => None,
        }
    }
}

// ─── FRPC Connector & Client Runtime ─────────────────────────────────────────

#[derive(Clone)]
pub struct ForwardedProxyEntry {
    pub proxy_name: String,
    pub remote_port: u16,
    pub inbound: InboundItemConfig,
    pub handler: Arc<PrebuiltInboundHandler>,
}

/// Pre-established connection pool for `frpc` work connections.
///
/// Mirrors `BackendPool`'s lock-free `flume` channel architecture:
/// - A background refill task keeps up to `pool_size` connections/streams pre-opened
///   toward the remote `frps` endpoint.
/// - When `frps` sends `ReqWorkConn` (`'r'`) to serve a forwarded connection,
///   `acquire_work_conn()` pops a ready connection from `pool_rx` immediately
///   (falling back to a fresh connection on a pool miss).
struct FrpcConnectionPool {
    connector: Arc<FrpcConnector>,
    pool_rx: flume::Receiver<FrpWorkStream>,
    cancel: CancellationToken,
    counters: Arc<FrpcRuntimeCounters>,
}

impl FrpcConnectionPool {
    fn new(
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
    pub async fn acquire(&self) -> Result<FrpWorkStream> {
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

    pub fn shutdown(&self) {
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
        while join_set.len() < target && pending_stream.is_none() {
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
            res = async {
                if let Some(stream) = pending_stream.take() {
                    tx.send_async(stream).await.map_err(|e| e.into_inner())
                } else {
                    std::future::pending().await
                }
            } => {
                if res.is_err() {
                    return; // Pool receiver dropped
                }
            }
            Some(res) = join_set.join_next(), if pending_stream.is_none() => {
                match res {
                    Ok(Ok(stream)) => {
                        pending_stream = Some(stream);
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

enum FrpcConnector {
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
    async fn open(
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
            let session = YamuxSession::client(raw_conn);
            Ok(FrpcConnector::Yamux(session))
        } else {
            Ok(FrpcConnector::Direct {
                server_cfg: server_cfg.clone(),
                bind_interface: bind_interface.map(|s| s.to_string()),
                tls_state,
            })
        }
    }

    async fn connect(&self) -> Result<FrpWorkStream> {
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

/// Start all configured frpc client sessions for inbounds that have a `forward` block.
///
/// Control sessions run on `ctrl_handle`, while each forwarded work connection
/// (`handle_work_connection` + inbound protocol dispatch & relay) is scheduled
/// round-robin onto `worker_handles` (`raptorlb-worker-*` threads).
pub fn start_frpc_clients(
    config: &Config,
    pool: BackendPool,
    cancel: CancellationToken,
    ctrl_handle: &tokio::runtime::Handle,
    worker_handles: Arc<Vec<tokio::runtime::Handle>>,
) {
    let servers = config.frpc.servers();
    if servers.is_empty() {
        pool.frpc_status.lock().clear();
        return;
    }

    let mut server_proxies: HashMap<String, Vec<ForwardedProxyEntry>> = HashMap::new();
    for (idx, inbound) in config.all_inbounds().into_iter().enumerate() {
        let (proto_short, proto_label) = match &inbound {
            InboundItemConfig::Socks5 { .. } => ("socks5", "SOCKS5"),
            InboundItemConfig::Shadowsocks { .. } => ("ss", "Shadowsocks"),
            InboundItemConfig::Http { .. } => ("http", "HTTP"),
            InboundItemConfig::Mtproto { .. } => ("mtproto", "MTProto"),
        };
        let listen = inbound.listen().to_string();
        let _ = pool.register_inbound(
            format!("{} ({})", proto_label, listen),
            listen.clone(),
            if proto_short == "ss" {
                "shadowsocks".to_string()
            } else {
                proto_short.to_string()
            },
        );

        if let Some(fwd_cfg) = inbound.forward() {
            let prebuilt_handler = match PrebuiltInboundHandler::from_config(&inbound, &pool) {
                Ok(h) => Arc::new(h),
                Err(e) => {
                    tracing::error!(listen = %listen, error = %e, "failed to prebuild inbound handler for frpc");
                    continue;
                }
            };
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
        ctrl_handle.spawn(async move {
            run_frpc_server_loop(
                srv,
                proxies,
                pool_clone,
                bind_iface,
                counters,
                workers_clone,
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
    cancel: CancellationToken,
) {
    let mut backoff = Duration::from_secs(1);
    let next_worker = Arc::new(AtomicUsize::new(0));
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

        match run_frpc_session(
            &server_cfg,
            &proxies,
            &pool,
            bind_interface.as_deref(),
            &counters,
            &worker_handles,
            &next_worker,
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
                let err_str = e.to_string();
                counters.disconnect_count.fetch_add(1, Ordering::Relaxed);
                update_frpc_server_status(&pool, &server_cfg.name, |s| {
                    s.connected = false;
                    s.last_error = Some(err_str);
                    for p in &mut s.proxies {
                        p.registered = false;
                    }
                });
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

async fn run_frpc_session(
    server_cfg: &FrpcServerConfig,
    proxies: &[ForwardedProxyEntry],
    pool: &BackendPool,
    bind_interface: Option<&str>,
    counters: &Arc<FrpcRuntimeCounters>,
    worker_handles: &Arc<Vec<tokio::runtime::Handle>>,
    next_worker: &AtomicUsize,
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
    // Consume immediate first tick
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
        // 1. Start a local target TCP echo server that our SOCKS5 inbound will connect to via direct backend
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

        // 2. Start a mock frps server supporting yamux (tcp_mux: true)
        let frps_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frps_addr = frps_listener.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

        tokio::spawn(async move {
            let (tcp_conn, _) = frps_listener.accept().await.unwrap();
            let (_srv_sess, mut accept_rx) = YamuxSession::server(tcp_conn);

            // Stream 1: Control stream
            let mut ctrl_stream = accept_rx.recv().await.unwrap();
            let (mtype, payload) = read_frp_raw_msg(&mut ctrl_stream).await.unwrap();
            assert_eq!(mtype, MSG_TYPE_LOGIN);
            let login: LoginMsg = serde_json::from_slice(&payload).unwrap();
            assert_eq!(
                login.privilege_key,
                compute_auth_key(Some("my-secret-token"), login.timestamp)
            );

            // Send LoginResp (plaintext)
            let login_resp = LoginRespMsg {
                version: "0.67.0".to_string(),
                run_id: "run-12345".to_string(),
                server_udp_port: 0,
                error: String::new(),
            };
            write_frp_msg(&mut ctrl_stream, MSG_TYPE_LOGIN_RESP, &login_resp)
                .await
                .unwrap();

            // After LoginResp on non-TLS connections, frps wraps the control stream
            // in AES-128-CFB (fatedier/golib/crypto).
            let crypto_key = derive_frp_crypto_key(Some("my-secret-token"));
            let (raw_rd, raw_wr) = tokio::io::split(ctrl_stream);
            let mut ctrl_rd = FrpCryptoReader::new(raw_rd, crypto_key);
            let mut ctrl_wr = FrpCryptoWriter::new(raw_wr, crypto_key).unwrap();

            // Read NewProxy (encrypted)
            let (mtype, payload) = read_frp_raw_msg(&mut ctrl_rd).await.unwrap();
            assert_eq!(mtype, MSG_TYPE_NEW_PROXY);
            let new_proxy: NewProxyMsg = serde_json::from_slice(&payload).unwrap();
            assert_eq!(new_proxy.remote_port, 11081);
            assert_eq!(new_proxy.proxy_type, "tcp");

            // Send NewProxyResp (encrypted)
            let proxy_resp = NewProxyRespMsg {
                proxy_name: new_proxy.proxy_name.clone(),
                remote_addr: "0.0.0.0:11081".to_string(),
                error: String::new(),
            };
            write_frp_msg(&mut ctrl_wr, MSG_TYPE_NEW_PROXY_RESP, &proxy_resp)
                .await
                .unwrap();

            // Request a work connection via ReqWorkConn (encrypted)
            write_frp_msg(&mut ctrl_wr, MSG_TYPE_REQ_WORK_CONN, &ReqWorkConnMsg {})
                .await
                .unwrap();

            // Stream 2: Work stream opened by frpc
            let mut work_stream = accept_rx.recv().await.unwrap();
            let (mtype, payload) = read_frp_raw_msg(&mut work_stream).await.unwrap();
            assert_eq!(mtype, MSG_TYPE_NEW_WORK_CONN);
            let new_work: NewWorkConnMsg = serde_json::from_slice(&payload).unwrap();
            assert_eq!(new_work.run_id, "run-12345");

            // Send StartWorkConn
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

            // Now work_stream is connected directly to the SOCKS5 inbound handler!
            // Perform SOCKS5 no-auth handshake + CONNECT to echo_addr
            work_stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut auth_resp = [0u8; 2];
            work_stream.read_exact(&mut auth_resp).await.unwrap();
            assert_eq!(auth_resp, [0x05, 0x00]);

            // SOCKS5 CONNECT to echo_addr (IPv4)
            let mut connect_req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            connect_req.extend_from_slice(&echo_addr.port().to_be_bytes());
            work_stream.write_all(&connect_req).await.unwrap();

            let mut conn_resp = [0u8; 10];
            work_stream.read_exact(&mut conn_resp).await.unwrap();
            assert_eq!(conn_resp[1], 0x00); // Succeeded

            work_stream.write_all(b"ping through frp").await.unwrap();
            let mut echo_buf = vec![0u8; 16];
            work_stream.read_exact(&mut echo_buf).await.unwrap();
            let _ = done_tx.send(echo_buf);
        });

        // 3. Configure BackendPool with a direct backend and launch frpc session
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

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let pool_clone = pool.clone();
        let counters = Arc::new(FrpcRuntimeCounters::default());
        let worker_handles = Arc::new(Vec::new());
        let next_worker = Arc::new(AtomicUsize::new(0));
        let session_task = tokio::spawn(async move {
            let _ = run_frpc_session(
                &server_cfg,
                &proxies,
                &pool_clone,
                None,
                &counters,
                &worker_handles,
                &next_worker,
                &cancel_clone,
            )
            .await;
        });

        let echoed = tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"ping through frp");

        cancel.cancel();
        let _ = session_task.await;
    }

    #[tokio::test]
    async fn test_frp_aes_cfb_crypto_roundtrip() {
        let key = derive_frp_crypto_key(Some("test-token-123"));
        let (c_conn, s_conn) = tokio::io::duplex(4096);
        let (c_rd, c_wr) = tokio::io::split(c_conn);
        let (s_rd, s_wr) = tokio::io::split(s_conn);

        let mut writer = FrpCryptoWriter::new(c_wr, key).unwrap();
        let mut reader = FrpCryptoReader::new(s_rd, key);

        // Send multiple messages of varying lengths crossing 16-byte AES block boundaries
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

        // Also verify reverse direction with tiny 1-byte reads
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

        // Transfer 1 MB (4x the 256 KB initial window) to exercise send_window
        // backpressure and WINDOW_UPDATE replenishment.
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
