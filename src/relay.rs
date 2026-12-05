//! Bidirectional relay between two async streams.
//!
//! Wraps `tokio::io::copy_bidirectional` with byte-count tracking and logging.
//! If both streams are raw files/sockets on Linux, it utilizes zero-copy `splice`.

use crossbeam_queue::ArrayQueue;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncRead, AsyncWrite};

/// Fixed-capacity stack-allocated vector for counter references.
/// Avoids 2 heap allocations per connection in the relay hot path.
/// Capacity 4 covers: traffic + domain + client + (optional) inbound.
pub struct StackVec<'a, const N: usize> {
    items: [Option<&'a AtomicU64>; N],
    len: usize,
}

impl<'a, const N: usize> StackVec<'a, N> {
    #[inline]
    pub fn new() -> Self {
        Self {
            items: [const { None }; N],
            len: 0,
        }
    }

    #[inline]
    pub fn push(&mut self, val: &'a AtomicU64) {
        debug_assert!(self.len < N, "StackVec overflow");
        self.items[self.len] = Some(val);
        self.len += 1;
    }
}

impl<'a, const N: usize> StackVec<'a, N> {
    #[inline]
    pub fn increment_all(&self, n: u64) {
        for item in &self.items[..self.len] {
            if let Some(c) = item {
                c.fetch_add(n, Ordering::Relaxed);
            }
        }
    }
}

static BUFFER_POOL: OnceLock<ArrayQueue<Box<[u8]>>> = OnceLock::new();
const BUFFER_SIZE: usize = 65536;
/// Flush accumulated byte counts to shared atomics every 256 KB (and unconditionally on Drop)
/// to eliminate cross-core MESI cache-line bouncing on every read/write/splice call.
const COUNTER_BATCH_BYTES: u64 = 256 * 1024;

fn get_buffer_pool() -> &'static ArrayQueue<Box<[u8]>> {
    BUFFER_POOL.get_or_init(|| ArrayQueue::new(1024))
}

#[cfg(target_os = "linux")]
static PIPE_POOL: OnceLock<ArrayQueue<(OwnedFd, OwnedFd)>> = OnceLock::new();

#[cfg(target_os = "linux")]
fn get_pipe_pool() -> &'static ArrayQueue<(OwnedFd, OwnedFd)> {
    PIPE_POOL.get_or_init(|| ArrayQueue::new(4096))
}

struct CounterBatchGuard<'a, 'b> {
    counters: &'a StackVec<'b, 4>,
    pending: u64,
}

impl<'a, 'b> CounterBatchGuard<'a, 'b> {
    #[inline]
    fn new(counters: &'a StackVec<'b, 4>) -> Self {
        Self {
            counters,
            pending: 0,
        }
    }

    #[inline]
    fn add(&mut self, n: u64) {
        self.pending += n;
        if self.pending >= COUNTER_BATCH_BYTES {
            self.counters.increment_all(self.pending);
            self.pending = 0;
        }
    }
}

impl Drop for CounterBatchGuard<'_, '_> {
    #[inline]
    fn drop(&mut self) {
        if self.pending > 0 {
            self.counters.increment_all(self.pending);
            self.pending = 0;
        }
    }
}

#[cfg(target_os = "linux")]
use std::os::unix::io::RawFd;

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub enum RawStreamRef<'a> {
    Tcp(&'a tokio::net::TcpStream),
    Unix(&'a tokio::net::UnixStream),
}

#[cfg(target_os = "linux")]
impl<'a> RawStreamRef<'a> {
    pub fn as_raw_fd(&self) -> RawFd {
        use std::os::unix::io::AsRawFd;
        match self {
            RawStreamRef::Tcp(s) => s.as_raw_fd(),
            RawStreamRef::Unix(s) => s.as_raw_fd(),
        }
    }

    pub async fn async_io<R>(
        &self,
        interest: tokio::io::Interest,
        f: impl FnMut() -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        match self {
            RawStreamRef::Tcp(s) => s.async_io(interest, f).await,
            RawStreamRef::Unix(s) => s.async_io(interest, f).await,
        }
    }
}

#[cfg(target_os = "linux")]
pub trait AsRawStreamRef {
    fn as_raw_stream_ref(&self) -> Option<RawStreamRef<'_>>;

    #[cfg(target_os = "linux")]
    fn take_preallocated_pipes(&mut self) -> Option<PreallocatedPipes> {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub trait AsRawStreamRef {
    #[allow(dead_code)]
    fn as_raw_stream_ref(&self) -> Option<()> {
        None
    }
}

#[cfg(not(target_os = "linux"))]
impl<T> AsRawStreamRef for T {}

// Implement AsRawStreamRef for TcpStream
#[cfg(target_os = "linux")]
impl AsRawStreamRef for tokio::net::TcpStream {
    fn as_raw_stream_ref(&self) -> Option<RawStreamRef<'_>> {
        Some(RawStreamRef::Tcp(self))
    }
}

// Implement AsRawStreamRef for UnixStream
#[cfg(target_os = "linux")]
impl AsRawStreamRef for tokio::net::UnixStream {
    fn as_raw_stream_ref(&self) -> Option<RawStreamRef<'_>> {
        Some(RawStreamRef::Unix(self))
    }
}

#[cfg(target_os = "linux")]
pub static ZERO_COPY_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

/// Global sender used to defer stream drops off the tokio worker threads.
/// The item type is type-erased so any stream (`BackendStream`, inbound `TcpStream`, etc.)
/// can be sent to the same closer thread.
/// Populated by [`init_deferred_dropper`] before the worker runtime starts.
static STREAM_DROP_TX: OnceLock<flume::Sender<Box<dyn Send + 'static>>> = OnceLock::new();

/// Spawn a dedicated std thread that receives and drops stream values,
/// keeping `close(2)` / TCP teardown completely off the worker runtime.
///
/// `closer_core` — if `Some`, the thread is pinned to that logical CPU core.
pub fn init_deferred_dropper(closer_core: Option<usize>) {
    let (tx, rx) = flume::unbounded::<Box<dyn Send + 'static>>();
    // Ignore the error if already initialised (idempotent on hot-reload).
    let _ = STREAM_DROP_TX.set(tx);

    std::thread::Builder::new()
        .name("raptorlb-fd-closer".into())
        .spawn(move || {
            if let Some(core_num) = closer_core {
                if let Some(core_ids) = core_affinity::get_core_ids() {
                    if let Some(core_id) = core_ids.into_iter().find(|c| c.id == core_num) {
                        if core_affinity::set_for_current(core_id) {
                            tracing::info!("raptorlb-fd-closer pinned to CPU core {}", core_num);
                        }
                    }
                }
            }
            // Drain until all senders are gone (process exit or channel drop).
            while rx.recv().is_ok() { /* actual close(2) happens here */ }
        })
        .expect("failed to spawn fd-closer thread");
}

/// Send `stream` to the fd-closer thread so that `close(2)` / TCP teardown
/// happens off the tokio worker runtime. Falls back to an immediate drop if
/// the closer has not been initialised or the send fails.
#[inline]
pub fn defer_drop(stream: impl Send + 'static) {
    if let Some(tx) = STREAM_DROP_TX.get() {
        let _ = tx.try_send(Box::new(stream));
        // On failure the Box is dropped here — correct, just not deferred.
    }
    // If not initialised: drop immediately (correct, just not deferred).
}

/// Relay data bidirectionally between two streams until one side closes.
///
/// Returns (bytes_client_to_backend, bytes_backend_to_client).
pub async fn relay<'a, A, B>(
    client: &mut A,
    backend: &mut B,
    up_counters: StackVec<'a, 4>,
    down_counters: StackVec<'a, 4>,
) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + AsRawStreamRef,
    B: AsyncRead + AsyncWrite + Unpin + AsRawStreamRef,
{
    #[cfg(target_os = "linux")]
    if ZERO_COPY_ENABLED.load(std::sync::atomic::Ordering::Relaxed) {
        let pipes = client
            .take_preallocated_pipes()
            .or_else(|| backend.take_preallocated_pipes());
        if let (Some(stream_a), Some(stream_b)) =
            (client.as_raw_stream_ref(), backend.as_raw_stream_ref())
        {
            if let Ok(res) = splice_bidirectional_with_pipes(
                stream_a,
                stream_b,
                pipes,
                &up_counters,
                &down_counters,
            )
            .await
            {
                return Ok(res);
            }
        }
    }

    large_copy_bidirectional_fallback(client, backend, &up_counters, &down_counters).await
}

struct TransferState<'a> {
    read_done: bool,
    pos: usize,
    cap: usize,
    amt: u64,
    pending_counter_bytes: u64,
    buf: Option<Box<[u8]>>,
    counters: &'a StackVec<'a, 4>,
}

impl<'a> Drop for TransferState<'a> {
    fn drop(&mut self) {
        if self.pending_counter_bytes > 0 {
            self.counters.increment_all(self.pending_counter_bytes);
            self.pending_counter_bytes = 0;
        }
        if let Some(buf) = self.buf.take() {
            let _ = get_buffer_pool().push(buf);
        }
    }
}

impl<'a> TransferState<'a> {
    fn new(counters: &'a StackVec<'a, 4>) -> Self {
        let buf = get_buffer_pool()
            .pop()
            .unwrap_or_else(|| vec![0; BUFFER_SIZE].into_boxed_slice());

        Self {
            read_done: false,
            pos: 0,
            cap: 0,
            amt: 0,
            pending_counter_bytes: 0,
            buf: Some(buf),
            counters,
        }
    }
}

fn transfer_one_direction<'a, R, W>(
    cx: &mut std::task::Context<'_>,
    state: &mut TransferState<'a>,
    r: &mut R,
    w: &mut W,
) -> std::task::Poll<std::io::Result<()>>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    loop {
        // Read into buffer if empty
        if state.pos == state.cap && !state.read_done {
            let mut buf = tokio::io::ReadBuf::new(state.buf.as_deref_mut().unwrap());
            match std::pin::Pin::new(&mut *r).poll_read(cx, &mut buf) {
                std::task::Poll::Ready(Ok(())) => {
                    if buf.filled().is_empty() {
                        state.read_done = true;
                    } else {
                        state.pos = 0;
                        state.cap = buf.filled().len();
                    }
                }
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => {
                    let _ = std::pin::Pin::new(&mut *w).poll_flush(cx);
                    return std::task::Poll::Pending;
                }
            }
        }

        // Write from buffer if it has data
        if state.pos < state.cap {
            let buf_slice = state.buf.as_deref().unwrap();
            match std::pin::Pin::new(&mut *w).poll_write(cx, &buf_slice[state.pos..state.cap]) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                std::task::Poll::Ready(Ok(n)) => {
                    state.pos += n;
                    state.amt += n as u64;
                    state.pending_counter_bytes += n as u64;
                    if state.pending_counter_bytes >= COUNTER_BATCH_BYTES {
                        state.counters.increment_all(state.pending_counter_bytes);
                        state.pending_counter_bytes = 0;
                    }
                }
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }

        // Flush and finish if read is done and buffer is empty
        if state.pos == state.cap && state.read_done {
            match std::pin::Pin::new(&mut *w).poll_flush(cx) {
                std::task::Poll::Ready(Ok(())) => return std::task::Poll::Ready(Ok(())),
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

struct LargeBidirectionalCopy<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: TransferState<'a>,
    b_to_a: TransferState<'a>,
}

impl<'a, A, B> std::future::Future for LargeBidirectionalCopy<'a, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    type Output = std::io::Result<(u64, u64)>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        let mut a_to_b_poll =
            transfer_one_direction(cx, &mut this.a_to_b, &mut *this.a, &mut *this.b);
        let mut b_to_a_poll =
            transfer_one_direction(cx, &mut this.b_to_a, &mut *this.b, &mut *this.a);

        // Half-close handling: if one direction is fully done, shutdown the write half on the receiving end.
        if let std::task::Poll::Ready(Ok(())) = a_to_b_poll {
            match std::pin::Pin::new(&mut *this.b).poll_shutdown(cx) {
                std::task::Poll::Ready(Ok(())) => {}
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => {
                    a_to_b_poll = std::task::Poll::Pending;
                }
            }
        }

        if let std::task::Poll::Ready(Ok(())) = b_to_a_poll {
            match std::pin::Pin::new(&mut *this.a).poll_shutdown(cx) {
                std::task::Poll::Ready(Ok(())) => {}
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => {
                    b_to_a_poll = std::task::Poll::Pending;
                }
            }
        }

        match (a_to_b_poll, b_to_a_poll) {
            (std::task::Poll::Ready(Ok(())), std::task::Poll::Ready(Ok(()))) => {
                std::task::Poll::Ready(Ok((this.a_to_b.amt, this.b_to_a.amt)))
            }
            (std::task::Poll::Ready(Err(e)), _) | (_, std::task::Poll::Ready(Err(e))) => {
                std::task::Poll::Ready(Err(e))
            }
            _ => std::task::Poll::Pending,
        }
    }
}

pub async fn large_copy_bidirectional_fallback<'a, A, B>(
    client: &mut A,
    backend: &mut B,
    up_counters: &'a StackVec<'a, 4>,
    down_counters: &'a StackVec<'a, 4>,
) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    LargeBidirectionalCopy {
        a: client,
        b: backend,
        a_to_b: TransferState::new(up_counters),
        b_to_a: TransferState::new(down_counters),
    }
    .await
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct OwnedFd(pub RawFd);

#[cfg(target_os = "linux")]
impl Drop for OwnedFd {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

#[cfg(target_os = "linux")]
impl std::os::unix::io::AsRawFd for OwnedFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct PreallocatedPipes {
    pub pipe1_rd: OwnedFd,
    pub pipe1_wr: OwnedFd,
    pub pipe2_rd: OwnedFd,
    pub pipe2_wr: OwnedFd,
}

#[cfg(target_os = "linux")]
#[inline]
fn acquire_pipe_pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    if let Some(pair) = get_pipe_pool().pop() {
        return Ok(pair);
    }
    let (rd, wr) = create_pipe()?;
    Ok((OwnedFd(rd), OwnedFd(wr)))
}

#[cfg(target_os = "linux")]
pub fn create_preallocated_pipes() -> Option<PreallocatedPipes> {
    let (pipe1_rd, pipe1_wr) = acquire_pipe_pair().ok()?;
    let (pipe2_rd, pipe2_wr) = acquire_pipe_pair().ok()?;
    Some(PreallocatedPipes {
        pipe1_rd,
        pipe1_wr,
        pipe2_rd,
        pipe2_wr,
    })
}

#[cfg(target_os = "linux")]
struct ShutdownGuard(RawFd);

#[cfg(target_os = "linux")]
impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::shutdown(self.0, libc::SHUT_WR);
        }
    }
}

#[cfg(target_os = "linux")]
fn create_pipe() -> std::io::Result<(RawFd, RawFd)> {
    let mut fds = [0; 2];
    let res = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if res == -1 {
        return Err(std::io::Error::last_os_error());
    }

    // Attempt to increase the pipe capacity to 1MB (1048576 bytes) for higher throughput.
    // F_SETPIPE_SZ is 1031 in Linux. Ignore errors if we hit hard limits.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::fcntl(fds[1], libc::F_SETPIPE_SZ, 1048576);
    }

    Ok((fds[0], fds[1]))
}

#[cfg(target_os = "linux")]
struct RecyclablePipe {
    pair: Option<(OwnedFd, OwnedFd)>,
    clean_empty: bool,
}

#[cfg(target_os = "linux")]
impl Drop for RecyclablePipe {
    fn drop(&mut self) {
        if let Some(pair) = self.pair.take() {
            if self.clean_empty {
                // Pipe is guaranteed empty — return to global lock-free pool.
                if let Err(unpushed) = get_pipe_pool().push(pair) {
                    defer_drop(unpushed);
                }
            } else {
                // Mid-stream error/cancellation may have left unread bytes in the pipe; close it.
                defer_drop(pair);
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn splice_one_way<'a>(
    r_stream: RawStreamRef<'_>,
    w_stream: RawStreamRef<'_>,
    pipe_rd: OwnedFd,
    pipe_wr: OwnedFd,
    counters: &'a StackVec<'a, 4>,
) -> std::io::Result<u64> {
    use std::os::unix::io::AsRawFd;

    let pipe_rd_fd = pipe_rd.as_raw_fd();
    let pipe_wr_fd = pipe_wr.as_raw_fd();
    let mut pipe_guard = RecyclablePipe {
        pair: Some((pipe_rd, pipe_wr)),
        clean_empty: true,
    };
    let mut batch_counters = CounterBatchGuard::new(counters);

    let mut total_bytes = 0;
    let r_fd = r_stream.as_raw_fd();
    let w_fd = w_stream.as_raw_fd();

    let _shutdown_guard = ShutdownGuard(w_fd);

    loop {
        // Pipe is completely empty at the top of each loop iteration.
        pipe_guard.clean_empty = true;

        // Wait for readability on read stream, then splice from read stream into the pipe
        let res = r_stream
            .async_io(tokio::io::Interest::READABLE, || {
                let res = unsafe {
                    libc::splice(
                        r_fd,
                        std::ptr::null_mut(),
                        pipe_wr_fd,
                        std::ptr::null_mut(),
                        1048576, // 1M chunk size
                        libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE,
                    )
                };
                if res < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(res)
            })
            .await?;

        let spliced = res as usize;
        if spliced == 0 {
            break; // Clean EOF — pipe is empty and safe to recycle!
        }

        // Bytes are now inside the kernel pipe until fully drained below.
        pipe_guard.clean_empty = false;

        // Splice out of the pipe into the write stream
        let mut written = 0;
        while written < spliced {
            let res = w_stream
                .async_io(tokio::io::Interest::WRITABLE, || {
                    let res = unsafe {
                        libc::splice(
                            pipe_rd_fd,
                            std::ptr::null_mut(),
                            w_fd,
                            std::ptr::null_mut(),
                            spliced - written,
                            libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE,
                        )
                    };
                    if res < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(res)
                })
                .await?;
            let n = res as usize;
            written += n;
            total_bytes += n as u64;
            batch_counters.add(n as u64);
        }
    }
    Ok(total_bytes)
}

#[cfg(target_os = "linux")]
pub async fn splice_bidirectional_with_pipes<'a>(
    stream_a: RawStreamRef<'_>,
    stream_b: RawStreamRef<'_>,
    pipes: Option<PreallocatedPipes>,
    up_counters: &'a StackVec<'a, 4>,
    down_counters: &'a StackVec<'a, 4>,
) -> std::io::Result<(u64, u64)> {
    let (pipe1_rd, pipe1_wr, pipe2_rd, pipe2_wr) = match pipes {
        Some(p) => (p.pipe1_rd, p.pipe1_wr, p.pipe2_rd, p.pipe2_wr),
        None => {
            let (pipe1_rd, pipe1_wr) = acquire_pipe_pair()?;
            let (pipe2_rd, pipe2_wr) = acquire_pipe_pair()?;
            (pipe1_rd, pipe1_wr, pipe2_rd, pipe2_wr)
        }
    };

    let task_a_to_b = splice_one_way(stream_a, stream_b, pipe1_rd, pipe1_wr, up_counters);
    let task_b_to_a = splice_one_way(stream_b, stream_a, pipe2_rd, pipe2_wr, down_counters);

    let (res_ab, res_ba) = tokio::join!(task_a_to_b, task_b_to_a);
    Ok((res_ab?, res_ba?))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn test_pipe_pool_recycling_and_batched_counter_flush() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Transfer > 512 KB to exercise both mid-transfer 256 KB batch flushes and final Drop flush.
        let payload = vec![0x5Au8; 600 * 1024];
        let payload_clone = payload.clone();

        let server_task = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.unwrap();
            let mut received = vec![0u8; payload_clone.len()];
            srv.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload_clone);
            srv.write_all(&received[..12345]).await.unwrap();
            srv.shutdown().await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let up_counter = std::sync::Arc::new(AtomicU64::new(0));
        let down_counter = std::sync::Arc::new(AtomicU64::new(0));
        let up_c = up_counter.clone();
        let down_c = down_counter.clone();

        let relay_task = tokio::spawn(async move {
            let (inbound, _) = proxy_listener.accept().await.unwrap();
            let outbound = TcpStream::connect(addr).await.unwrap();
            let mut up_vec = StackVec::<4>::new();
            up_vec.push(&*up_c);
            let mut down_vec = StackVec::<4>::new();
            down_vec.push(&*down_c);

            splice_bidirectional_with_pipes(
                RawStreamRef::Tcp(&inbound),
                RawStreamRef::Tcp(&outbound),
                None,
                &up_vec,
                &down_vec,
            )
            .await
            .unwrap()
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp.len(), 12345);

        server_task.await.unwrap();
        let (up_bytes, down_bytes) = relay_task.await.unwrap();
        assert_eq!(up_bytes, payload.len() as u64);
        assert_eq!(down_bytes, 12345);
        assert_eq!(up_counter.load(Ordering::Relaxed), payload.len() as u64);
        assert_eq!(down_counter.load(Ordering::Relaxed), 12345);
        // Clean EOF should have returned pipes into PIPE_POOL.
        assert!(!get_pipe_pool().is_empty());
    }
}
