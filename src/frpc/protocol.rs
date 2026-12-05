//! FRP wire protocol constants, message structs, auth key derivation, and JSON framing.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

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
