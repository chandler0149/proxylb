//! HashiCorp Yamux multiplexer and `FrpWorkStream` transport abstraction.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use rustc_hash::FxHashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::client::TlsStream;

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

pub(super) struct YamuxStreamShared {
    send_window: AtomicU32,
    pending_window_ack: AtomicU32,
    send_waker: parking_lot::Mutex<Option<std::task::Waker>>,
    pub(super) peer_closed: AtomicBool,
    pub(super) reset: AtomicBool,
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
    /// Start a client-side Yamux session over a `FrpWorkStream`, using lock-free
    /// `TcpStream::into_split()` when running over plain TCP.
    pub fn client_transport(conn: FrpWorkStream) -> Arc<Self> {
        match conn {
            FrpWorkStream::Tcp(tcp) => {
                let (rd, wr) = tcp.into_split();
                Self::from_halves(rd, wr, true, None)
            }
            FrpWorkStream::Tls(tls) => {
                let (rd, wr) = tokio::io::split(*tls);
                Self::from_halves(rd, wr, true, None)
            }
            FrpWorkStream::Yamux(y) => {
                let (rd, wr) = tokio::io::split(y);
                Self::from_halves(rd, wr, true, None)
            }
        }
    }

    /// Start a client-side Yamux session over an arbitrary `AsyncRead + AsyncWrite` stream.
    #[cfg(test)]
    pub fn client<S>(conn: S) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (rd, wr) = tokio::io::split(conn);
        Self::from_halves(rd, wr, true, None)
    }

    /// Start a server-side Yamux session over `conn` (for testing).
    #[cfg(test)]
    pub fn server<S>(conn: S) -> (Arc<Self>, mpsc::UnboundedReceiver<YamuxStream>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let (rd, wr) = tokio::io::split(conn);
        let sess = Self::from_halves(rd, wr, false, Some(accept_tx));
        (sess, accept_rx)
    }

    fn from_halves<R, W>(
        mut rd: R,
        mut wr: W,
        is_client: bool,
        accept_tx: Option<mpsc::UnboundedSender<YamuxStream>>,
    ) -> Arc<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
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
                if frame_rx.is_empty() && wr.flush().await.is_err() {
                    break;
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
    pub(super) shared: Arc<YamuxStreamShared>,
    pending_read: Option<Bytes>,
    pub(super) write_Closed: bool,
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
