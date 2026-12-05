//! FRP control stream AES-128-CFB encryption compatible with `fatedier/golib/crypto`.

use std::io;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use anyhow::Result;
use bytes::{Buf, BytesMut};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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

pub struct FrpCryptoReader<R> {
    inner: R,
    state: FrpCryptoReadState,
}

impl<R> FrpCryptoReader<R> {
    pub fn new(inner: R, key: [u8; 16]) -> Self {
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

pub struct FrpCryptoWriter<W> {
    inner: W,
    cfb: Aes128Cfb,
    pending: BytesMut,
}

impl<W> FrpCryptoWriter<W> {
    pub fn new(inner: W, key: [u8; 16]) -> Result<Self> {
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
