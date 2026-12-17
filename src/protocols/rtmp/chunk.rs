//! RTMP handshake and chunk stream framing (v3 simple handshake, chunk reader
//! and chunk writer).
//!
//! The reader is cancel-safe: bytes are only consumed from the internal buffer
//! once a complete chunk is buffered, so [`RtmpChunkReader::read_message`] may
//! be used directly inside `tokio::select!`.

use std::collections::HashMap;
use std::io::{self, IoSlice};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

// ---------------------------------------------------------------------------
// RTMP message type IDs
// ---------------------------------------------------------------------------

pub const MSG_SET_CHUNK_SIZE: u8 = 1;
pub const MSG_ABORT: u8 = 2;
pub const MSG_ACK: u8 = 3;
pub const MSG_USER_CONTROL: u8 = 4;
pub const MSG_WINDOW_ACK_SIZE: u8 = 5;
pub const MSG_SET_PEER_BANDWIDTH: u8 = 6;
pub const MSG_AUDIO: u8 = 8;
pub const MSG_VIDEO: u8 = 9;
pub const MSG_DATA_AMF3: u8 = 15;
pub const MSG_CMD_AMF3: u8 = 17;
pub const MSG_DATA_AMF0: u8 = 18;
pub const MSG_CMD_AMF0: u8 = 20;

// ---------------------------------------------------------------------------
// User control event types
// ---------------------------------------------------------------------------

pub const EVT_STREAM_BEGIN: u16 = 0;
pub const EVT_STREAM_EOF: u16 = 1;
pub const EVT_PING_REQUEST: u16 = 6;
pub const EVT_PING_RESPONSE: u16 = 7;

/// Default RTMP chunk size before any `Set Chunk Size` message.
pub const DEFAULT_CHUNK_SIZE: usize = 128;
/// Maximum accepted message length (16 MiB) to prevent OOM DoS.
pub const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
/// Marker stored in the 3-byte timestamp field when an extended timestamp follows.
const EXTENDED_TS_MARKER: u32 = 0x00FF_FFFF;
/// RTMP v3 handshake version byte.
const HANDSHAKE_VERSION: u8 = 0x03;
/// Handshake payload size (C1 / C2 / S1 / S2).
const HANDSHAKE_SIZE: usize = 1536;

/// Errors produced by RTMP handshake and chunk framing.
#[derive(Debug, thiserror::Error)]
pub enum RtmpChunkError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("message length {0} exceeds maximum of {1} bytes")]
    MessageTooLarge(usize, usize),
    #[error("unexpected end of stream")]
    UnexpectedEof,
}

/// A complete RTMP message reassembled from one or more chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtmpMessage {
    pub csid: u32,
    pub timestamp: u32,
    pub msg_type_id: u8,
    pub msg_stream_id: u32,
    pub payload: Bytes,
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

/// Perform the server side of the simple RTMP v3 handshake.
///
/// Reads C0 + C1, writes S0 + S1 (time=0, zero=0, 1528 zero bytes) + S2 (echo
/// of C1), flushes, then reads C2.
pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), RtmpChunkError> {
    let mut c0 = [0u8; 1];
    stream.read_exact(&mut c0).await?;
    if c0[0] != HANDSHAKE_VERSION {
        return Err(RtmpChunkError::Protocol(format!(
            "unsupported RTMP handshake version 0x{:02X}",
            c0[0]
        )));
    }

    let mut c1 = [0u8; HANDSHAKE_SIZE];
    stream.read_exact(&mut c1).await?;

    let mut response = [0u8; 1 + HANDSHAKE_SIZE * 2];
    response[0] = HANDSHAKE_VERSION;
    // S1: bytes 1..=4 time=0, 5..=8 zero=0, remaining 1528 bytes zero.
    // S2: echo of C1.
    response[1 + HANDSHAKE_SIZE..].copy_from_slice(&c1);
    stream.write_all(&response).await?;
    stream.flush().await?;

    let mut c2 = [0u8; HANDSHAKE_SIZE];
    stream.read_exact(&mut c2).await?;
    Ok(())
}

/// Perform the client side of the simple RTMP v3 handshake.
///
/// Writes C0 + C1, flushes, reads S0 + S1 + S2, writes C2 (echo of S1), flushes.
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), RtmpChunkError> {
    let mut request = [0u8; 1 + HANDSHAKE_SIZE];
    request[0] = HANDSHAKE_VERSION;
    // C1: time=0, zero=0, remaining zero bytes.
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut s0 = [0u8; 1];
    stream.read_exact(&mut s0).await?;
    if s0[0] != HANDSHAKE_VERSION {
        return Err(RtmpChunkError::Protocol(format!(
            "unsupported RTMP handshake version 0x{:02X}",
            s0[0]
        )));
    }
    let mut s1 = [0u8; HANDSHAKE_SIZE];
    stream.read_exact(&mut s1).await?;
    let mut s2 = [0u8; HANDSHAKE_SIZE];
    stream.read_exact(&mut s2).await?;

    // C2 is an echo of S1.
    stream.write_all(&s1).await?;
    stream.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Chunk reader
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ChunkStreamState {
    timestamp: u32,
    timestamp_delta: u32,
    msg_length: u32,
    msg_type_id: u8,
    msg_stream_id: u32,
    extended_timestamp: bool,
    /// True when the most recent new-message header carried an absolute
    /// timestamp (`fmt == 0`). Used to interpret extended timestamps on
    /// subsequent `fmt == 3` new messages exactly.
    last_was_absolute: bool,
    payload: BytesMut,
}

#[derive(Debug, Clone, Copy)]
struct ChunkPlan {
    csid: u32,
    header_len: usize,
    total_len: usize,
    timestamp: u32,
    timestamp_delta: u32,
    msg_length: u32,
    msg_type_id: u8,
    msg_stream_id: u32,
    extended_timestamp: bool,
    last_was_absolute: bool,
    is_new_message: bool,
}

fn read_u24_be(buf: &[u8], pos: usize) -> u32 {
    ((buf[pos] as u32) << 16) | ((buf[pos + 1] as u32) << 8) | (buf[pos + 2] as u32)
}

/// Reads RTMP chunks and reassembles complete messages.
///
/// `read_message()` only consumes bytes from the internal buffer after a full
/// chunk is available, making it safe to cancel inside `tokio::select!`.
pub struct RtmpChunkReader<R: AsyncRead + Unpin> {
    reader: R,
    in_chunk_size: usize,
    streams: HashMap<u32, ChunkStreamState>,
    bytes_received: u64,
    buf: BytesMut,
    max_message_size: usize,
}

impl<R: AsyncRead + Unpin> RtmpChunkReader<R> {
    /// Wrap an async reader with the default RTMP chunk size (128 bytes).
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            in_chunk_size: DEFAULT_CHUNK_SIZE,
            streams: HashMap::new(),
            bytes_received: 0,
            buf: BytesMut::with_capacity(16 * 1024),
            max_message_size: MAX_MESSAGE_SIZE,
        }
    }

    /// Override the maximum accepted message length.
    pub fn with_max_message_size(mut self, max_message_size: usize) -> Self {
        self.max_message_size = max_message_size;
        self
    }

    /// Current inbound chunk size in bytes.
    pub fn in_chunk_size(&self) -> usize {
        self.in_chunk_size
    }

    /// Update the inbound chunk size (after a `Set Chunk Size` message),
    /// clamped to `1..=0x7fff_ffff`.
    pub fn set_chunk_size(&mut self, size: u32) {
        self.in_chunk_size = size.clamp(1, 0x7fff_ffff) as usize;
    }

    /// Total number of bytes read from the underlying transport so far.
    /// Use this value to emit RTMP Acknowledgement messages.
    pub fn bytes_received(&self) -> u64 {
        self.bytes_received
    }

    /// Consume the reader and return the wrapped stream.
    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Read the next complete RTMP message.
    ///
    /// Returns `Ok(None)` on a clean EOF at a chunk boundary, and
    /// [`RtmpChunkError::UnexpectedEof`] if the stream ends mid-chunk or while
    /// a multi-chunk message is incomplete.
    ///
    /// This method is cancel-safe.
    pub async fn read_message(&mut self) -> Result<Option<RtmpMessage>, RtmpChunkError> {
        loop {
            if let Some(plan) = self.plan_chunk()? {
                if let Some(message) = self.apply_chunk(plan)? {
                    return Ok(Some(message));
                }
                continue;
            }

            // Keep enough spare capacity for the next read so high-bitrate
            // video does not degrade into many tiny kernel reads.
            if self.buf.capacity() - self.buf.len() < 4096 {
                self.buf.reserve(16 * 1024);
            }
            let read = self.reader.read_buf(&mut self.buf).await?;
            if read == 0 {
                if !self.buf.is_empty() {
                    return Err(RtmpChunkError::UnexpectedEof);
                }
                if self.streams.values().any(|s| !s.payload.is_empty()) {
                    return Err(RtmpChunkError::UnexpectedEof);
                }
                return Ok(None);
            }
            self.bytes_received = self.bytes_received.saturating_add(read as u64);
        }
    }

    /// Inspect the buffered bytes without consuming anything. Returns `None`
    /// when more data is required.
    fn plan_chunk(&self) -> Result<Option<ChunkPlan>, RtmpChunkError> {
        let buf = &self.buf[..];
        if buf.is_empty() {
            return Ok(None);
        }

        let b0 = buf[0];
        let fmt = b0 >> 6;
        let small_csid = (b0 & 0x3F) as u32;
        let (csid, mut pos) = match small_csid {
            0 => {
                if buf.len() < 2 {
                    return Ok(None);
                }
                (64 + buf[1] as u32, 2)
            }
            1 => {
                if buf.len() < 3 {
                    return Ok(None);
                }
                (64 + buf[1] as u32 + ((buf[2] as u32) << 8), 3)
            }
            other => (other, 1),
        };

        let state = self.streams.get(&csid);
        let (timestamp_field, length, type_id, stream_id, inherited_extended): (
            u32,
            u32,
            u8,
            u32,
            bool,
        ) = match fmt {
            0 => {
                if buf.len() < pos + 11 {
                    return Ok(None);
                }
                let ts_field = read_u24_be(buf, pos);
                let length = read_u24_be(buf, pos + 3);
                let type_id = buf[pos + 6];
                let stream_id = u32::from_le_bytes([
                    buf[pos + 7],
                    buf[pos + 8],
                    buf[pos + 9],
                    buf[pos + 10],
                ]);
                pos += 11;
                (ts_field, length, type_id, stream_id, false)
            }
            1 => {
                let Some(st) = state else {
                    return Err(RtmpChunkError::Protocol(format!(
                        "chunk fmt=1 on csid {csid} without prior header"
                    )));
                };
                if buf.len() < pos + 7 {
                    return Ok(None);
                }
                let ts_field = read_u24_be(buf, pos);
                let length = read_u24_be(buf, pos + 3);
                let type_id = buf[pos + 6];
                pos += 7;
                (ts_field, length, type_id, st.msg_stream_id, false)
            }
            2 => {
                let Some(st) = state else {
                    return Err(RtmpChunkError::Protocol(format!(
                        "chunk fmt=2 on csid {csid} without prior header"
                    )));
                };
                if buf.len() < pos + 3 {
                    return Ok(None);
                }
                let ts_field = read_u24_be(buf, pos);
                pos += 3;
                (
                    ts_field,
                    st.msg_length,
                    st.msg_type_id,
                    st.msg_stream_id,
                    false,
                )
            }
            _ => {
                let Some(st) = state else {
                    return Err(RtmpChunkError::Protocol(format!(
                        "chunk fmt=3 on csid {csid} without prior header"
                    )));
                };
                (
                    0,
                    st.msg_length,
                    st.msg_type_id,
                    st.msg_stream_id,
                    st.extended_timestamp,
                )
            }
        };

        let extended = if fmt == 3 {
            inherited_extended
        } else {
            timestamp_field == EXTENDED_TS_MARKER
        };
        let mut extended_value: Option<u32> = None;
        if extended {
            if buf.len() < pos + 4 {
                return Ok(None);
            }
            extended_value = Some(u32::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ]));
            pos += 4;
        }
        let header_len = pos;

        let is_new_message = if fmt == 3 {
            state.map(|st| st.payload.is_empty()).unwrap_or(false)
        } else {
            true
        };

        if fmt != 3 {
            if let Some(st) = state {
                if !st.payload.is_empty() {
                    return Err(RtmpChunkError::Protocol(format!(
                        "new chunk header on csid {csid} while message is incomplete"
                    )));
                }
            }
        }

        let (timestamp, timestamp_delta, msg_length, msg_type_id, msg_stream_id) = match fmt {
            0 => {
                let ts = if extended {
                    extended_value.unwrap_or(0)
                } else {
                    timestamp_field
                };
                (ts, 0, length, type_id, stream_id)
            }
            1 => {
                let st = state.expect("state checked above");
                let delta = if extended {
                    extended_value.unwrap_or(0)
                } else {
                    timestamp_field
                };
                (
                    st.timestamp.wrapping_add(delta),
                    delta,
                    length,
                    type_id,
                    stream_id,
                )
            }
            2 => {
                let st = state.expect("state checked above");
                let delta = if extended {
                    extended_value.unwrap_or(0)
                } else {
                    timestamp_field
                };
                (
                    st.timestamp.wrapping_add(delta),
                    delta,
                    length,
                    type_id,
                    stream_id,
                )
            }
            _ => {
                let st = state.expect("state checked above");
                let ts = if is_new_message {
                    match extended_value {
                        Some(ext) => {
                            if st.last_was_absolute {
                                ext
                            } else if st.timestamp_delta != 0 {
                                st.timestamp.wrapping_add(ext)
                            } else {
                                st.timestamp
                            }
                        }
                        None => st.timestamp.wrapping_add(st.timestamp_delta),
                    }
                } else {
                    st.timestamp
                };
                (
                    ts,
                    st.timestamp_delta,
                    length,
                    type_id,
                    stream_id,
                )
            }
        };

        let last_was_absolute = match fmt {
            0 => true,
            1 | 2 => false,
            _ => state.map(|st| st.last_was_absolute).unwrap_or(false),
        };

        let msg_len_usize = msg_length as usize;
        if msg_len_usize > self.max_message_size {
            return Err(RtmpChunkError::MessageTooLarge(
                msg_len_usize,
                self.max_message_size,
            ));
        }

        let already = if is_new_message {
            0
        } else {
            state.map(|st| st.payload.len()).unwrap_or(0)
        };
        if already > msg_len_usize {
            return Err(RtmpChunkError::Protocol(format!(
                "csid {csid} buffered payload {already} exceeds message length {msg_len_usize}"
            )));
        }
        let remaining = msg_len_usize - already;
        let chunk_payload_len = remaining.min(self.in_chunk_size);
        let total_len = header_len + chunk_payload_len;
        if buf.len() < total_len {
            return Ok(None);
        }

        Ok(Some(ChunkPlan {
            csid,
            header_len,
            total_len,
            timestamp,
            timestamp_delta,
            msg_length,
            msg_type_id,
            msg_stream_id,
            extended_timestamp: extended,
            last_was_absolute,
            is_new_message,
        }))
    }

    /// Consume a buffered complete chunk and update per-csid state.
    fn apply_chunk(&mut self, plan: ChunkPlan) -> Result<Option<RtmpMessage>, RtmpChunkError> {
        let mut chunk = self.buf.split_to(plan.total_len);
        chunk.advance(plan.header_len);
        let payload_chunk = chunk.freeze();

        let state = self.streams.entry(plan.csid).or_default();
        if plan.is_new_message {
            state.payload.clear();
            state.timestamp = plan.timestamp;
            state.timestamp_delta = plan.timestamp_delta;
            state.msg_length = plan.msg_length;
            state.msg_type_id = plan.msg_type_id;
            state.msg_stream_id = plan.msg_stream_id;
            state.extended_timestamp = plan.extended_timestamp;
            state.last_was_absolute = plan.last_was_absolute;
        }

        if plan.msg_length == 0 {
            return Ok(Some(RtmpMessage {
                csid: plan.csid,
                timestamp: plan.timestamp,
                msg_type_id: plan.msg_type_id,
                msg_stream_id: plan.msg_stream_id,
                payload: Bytes::new(),
            }));
        }

        if plan.is_new_message && payload_chunk.len() == plan.msg_length as usize {
            // Message fit into a single chunk: expose the Bytes sliced from
            // the receive buffer without copying.
            return Ok(Some(RtmpMessage {
                csid: plan.csid,
                timestamp: plan.timestamp,
                msg_type_id: plan.msg_type_id,
                msg_stream_id: plan.msg_stream_id,
                payload: payload_chunk,
            }));
        }

        state.payload.extend_from_slice(&payload_chunk);
        if state.payload.len() == plan.msg_length as usize {
            let payload = std::mem::take(&mut state.payload).freeze();
            return Ok(Some(RtmpMessage {
                csid: plan.csid,
                timestamp: plan.timestamp,
                msg_type_id: plan.msg_type_id,
                msg_stream_id: plan.msg_stream_id,
                payload,
            }));
        }

        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Chunk writer
// ---------------------------------------------------------------------------

/// Writes RTMP messages as chunks with the configured outbound chunk size.
pub struct RtmpChunkWriter {
    out_chunk_size: usize,
}

impl Default for RtmpChunkWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl RtmpChunkWriter {
    /// Create a writer using the default 128-byte chunk size.
    pub fn new() -> Self {
        Self {
            out_chunk_size: DEFAULT_CHUNK_SIZE,
        }
    }

    /// Current outbound chunk size in bytes.
    pub fn chunk_size(&self) -> usize {
        self.out_chunk_size
    }

    /// Update the outbound chunk size, clamped to `1..=0x7fff_ffff`.
    pub fn set_chunk_size(&mut self, size: u32) {
        self.out_chunk_size = size.clamp(1, 0x7fff_ffff) as usize;
    }

    /// Write a complete RTMP message (one `fmt=0` chunk followed by `fmt=3`
    /// continuation chunks) and flush the writer.
    pub async fn write_message<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        msg: &RtmpMessage,
    ) -> io::Result<()> {
        let total_len = msg.payload.len();
        if total_len > 0xFF_FFFF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("RTMP message length {total_len} exceeds 24-bit maximum"),
            ));
        }

        let mut offset = 0usize;
        let mut first = true;
        loop {
            let chunk_len = if total_len == 0 {
                0
            } else {
                (total_len - offset).min(self.out_chunk_size)
            };
            let mut header = [0u8; 18];
            let fmt = if first { 0 } else { 3 };
            let header_len = encode_chunk_header(
                fmt,
                msg.csid,
                msg.timestamp,
                total_len as u32,
                msg.msg_type_id,
                msg.msg_stream_id,
                &mut header,
            )?;
            let payload_slice = &msg.payload[offset..offset + chunk_len];
            write_vectored_all(writer, &header[..header_len], payload_slice).await?;

            if total_len == 0 {
                break;
            }
            offset += chunk_len;
            first = false;
            if offset >= total_len {
                break;
            }
        }
        writer.flush().await?;
        Ok(())
    }
}

fn encode_chunk_header(
    fmt: u8,
    csid: u32,
    timestamp: u32,
    msg_length: u32,
    msg_type_id: u8,
    msg_stream_id: u32,
    out: &mut [u8; 18],
) -> io::Result<usize> {
    if !(2..=65599).contains(&csid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid RTMP chunk stream id {csid}"),
        ));
    }
    let mut pos = 0usize;
    if csid <= 63 {
        out[pos] = (fmt << 6) | (csid as u8 & 0x3F);
        pos += 1;
    } else if csid <= 319 {
        out[pos] = fmt << 6;
        out[pos + 1] = (csid - 64) as u8;
        pos += 2;
    } else {
        let v = csid - 64;
        out[pos] = (fmt << 6) | 0x01;
        out[pos + 1] = (v & 0xFF) as u8;
        out[pos + 2] = ((v >> 8) & 0xFF) as u8;
        pos += 3;
    }

    let extended = timestamp >= EXTENDED_TS_MARKER;
    let ts_field = if extended {
        EXTENDED_TS_MARKER
    } else {
        timestamp
    };

    match fmt {
        0 => {
            if msg_length > 0xFF_FFFF {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "RTMP message length exceeds 24-bit maximum",
                ));
            }
            out[pos] = (ts_field >> 16) as u8;
            out[pos + 1] = (ts_field >> 8) as u8;
            out[pos + 2] = ts_field as u8;
            out[pos + 3] = (msg_length >> 16) as u8;
            out[pos + 4] = (msg_length >> 8) as u8;
            out[pos + 5] = msg_length as u8;
            out[pos + 6] = msg_type_id;
            out[pos + 7..pos + 11].copy_from_slice(&msg_stream_id.to_le_bytes());
            pos += 11;
            if extended {
                out[pos..pos + 4].copy_from_slice(&timestamp.to_be_bytes());
                pos += 4;
            }
        }
        3 => {
            if extended {
                out[pos..pos + 4].copy_from_slice(&timestamp.to_be_bytes());
                pos += 4;
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported chunk fmt {fmt} for writer"),
            ));
        }
    }
    Ok(pos)
}

async fn write_vectored_all<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &[u8],
    payload: &[u8],
) -> io::Result<()> {
    let mut h_pos = 0usize;
    let mut p_pos = 0usize;
    loop {
        if h_pos >= header.len() && p_pos >= payload.len() {
            return Ok(());
        }
        let slices = [
            IoSlice::new(&header[h_pos..]),
            IoSlice::new(&payload[p_pos..]),
        ];
        let written = writer.write_vectored(&slices).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write RTMP chunk",
            ));
        }
        let mut remaining = written;
        let take_header = remaining.min(header.len() - h_pos);
        h_pos += take_header;
        remaining -= take_header;
        if remaining > 0 {
            let take_payload = remaining.min(payload.len() - p_pos);
            p_pos += take_payload;
            remaining -= take_payload;
        }
        if remaining > 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "write_vectored reported excess bytes",
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Protocol-control message builders
// ---------------------------------------------------------------------------

fn control_message(msg_type_id: u8, payload: Bytes) -> RtmpMessage {
    RtmpMessage {
        csid: 2,
        timestamp: 0,
        msg_type_id,
        msg_stream_id: 0,
        payload,
    }
}

/// Build a `Set Chunk Size` (type 1) message.
pub fn msg_set_chunk_size(size: u32) -> RtmpMessage {
    control_message(
        MSG_SET_CHUNK_SIZE,
        Bytes::copy_from_slice(&size.to_be_bytes()),
    )
}

/// Build a `Window Acknowledgement Size` (type 5) message.
pub fn msg_window_ack_size(size: u32) -> RtmpMessage {
    control_message(
        MSG_WINDOW_ACK_SIZE,
        Bytes::copy_from_slice(&size.to_be_bytes()),
    )
}

/// Build an `Acknowledgement` (type 3) message.
pub fn msg_ack(seq: u32) -> RtmpMessage {
    control_message(MSG_ACK, Bytes::copy_from_slice(&seq.to_be_bytes()))
}

/// Build a `Set Peer Bandwidth` (type 6) message.
pub fn msg_set_peer_bandwidth(size: u32, limit_type: u8) -> RtmpMessage {
    let mut buf = BytesMut::with_capacity(5);
    buf.extend_from_slice(&size.to_be_bytes());
    buf.extend_from_slice(&[limit_type]);
    control_message(MSG_SET_PEER_BANDWIDTH, buf.freeze())
}

/// Build a `User Control` (type 4) message.
pub fn msg_user_control(event_type: u16, data: u32) -> RtmpMessage {
    let mut buf = BytesMut::with_capacity(6);
    buf.extend_from_slice(&event_type.to_be_bytes());
    buf.extend_from_slice(&data.to_be_bytes());
    control_message(MSG_USER_CONTROL, buf.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn encode_message(writer: &RtmpChunkWriter, msg: &RtmpMessage) -> Vec<u8> {
        let mut out = Vec::new();
        writer.write_message(&mut out, msg).await.unwrap();
        out
    }

    fn push_basic_header(out: &mut Vec<u8>, fmt: u8, csid: u32) {
        if csid <= 63 {
            out.push((fmt << 6) | csid as u8);
        } else if csid <= 319 {
            out.push(fmt << 6);
            out.push((csid - 64) as u8);
        } else {
            let v = csid - 64;
            out.push((fmt << 6) | 1);
            out.push((v & 0xFF) as u8);
            out.push(((v >> 8) & 0xFF) as u8);
        }
    }

    fn push_u24(out: &mut Vec<u8>, v: u32) {
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    }

    #[tokio::test]
    async fn server_client_handshake_round_trip() {
        let (mut server, mut client) = tokio::io::duplex(8192);
        let (server_res, client_res) = tokio::join!(
            server_handshake(&mut server),
            client_handshake(&mut client)
        );
        server_res.unwrap();
        client_res.unwrap();
    }

    #[tokio::test]
    async fn server_handshake_rejects_bad_version() {
        let (mut server, mut client) = tokio::io::duplex(4096);
        let bad = vec![0x02u8; 1 + HANDSHAKE_SIZE];
        let writer = tokio::spawn(async move {
            client.write_all(&bad).await.unwrap();
            let _ = client.flush().await;
        });
        let res = server_handshake(&mut server).await;
        assert!(matches!(res, Err(RtmpChunkError::Protocol(_))));
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn multi_chunk_reassembly_across_set_chunk_size() {
        let mut writer = RtmpChunkWriter::new();
        let mut out = Vec::new();

        let payload1: Bytes = (0..1000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>().into();
        let msg1 = RtmpMessage {
            csid: 4,
            timestamp: 12345,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: 1,
            payload: payload1.clone(),
        };
        writer.write_message(&mut out, &msg1).await.unwrap();

        writer.set_chunk_size(512);
        assert_eq!(writer.chunk_size(), 512);
        let msg_cs = msg_set_chunk_size(512);
        writer.write_message(&mut out, &msg_cs).await.unwrap();

        let payload2 = Bytes::from(vec![7u8; 1300]);
        let msg2 = RtmpMessage {
            csid: 5,
            timestamp: 999_999,
            msg_type_id: MSG_AUDIO,
            msg_stream_id: 1,
            payload: payload2.clone(),
        };
        writer.write_message(&mut out, &msg2).await.unwrap();

        let mut reader = RtmpChunkReader::new(out.as_slice());
        let got1 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(got1, msg1);

        let got_cs = reader.read_message().await.unwrap().unwrap();
        assert_eq!(got_cs.msg_type_id, MSG_SET_CHUNK_SIZE);
        assert_eq!(&got_cs.payload[..], &512u32.to_be_bytes());
        reader.set_chunk_size(512);

        let got2 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(got2, msg2);
        assert_eq!(got2.payload.len(), 1300);

        assert!(reader.read_message().await.unwrap().is_none());
        assert_eq!(reader.bytes_received(), out.len() as u64);
    }

    #[tokio::test]
    async fn fmt_0_1_2_and_fmt3_new_message() {
        let mut bytes = Vec::new();
        // fmt=0: ts=1000, len=4, type=9, stream id=1, payload [1,2,3,4]
        push_basic_header(&mut bytes, 0, 3);
        push_u24(&mut bytes, 1000);
        push_u24(&mut bytes, 4);
        bytes.push(MSG_VIDEO);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        // fmt=1: delta=40, len=3, type=8, payload [5,6,7]
        push_basic_header(&mut bytes, 1, 3);
        push_u24(&mut bytes, 40);
        push_u24(&mut bytes, 3);
        bytes.push(MSG_AUDIO);
        bytes.extend_from_slice(&[5, 6, 7]);
        // fmt=2: delta=10, payload [8,9,10]
        push_basic_header(&mut bytes, 2, 3);
        push_u24(&mut bytes, 10);
        bytes.extend_from_slice(&[8, 9, 10]);
        // fmt=3: new message reusing header; ts = 1050 + 10 = 1060
        push_basic_header(&mut bytes, 3, 3);
        bytes.extend_from_slice(&[11, 12, 13]);

        let mut reader = RtmpChunkReader::new(bytes.as_slice());
        let m0 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(m0.csid, 3);
        assert_eq!(m0.timestamp, 1000);
        assert_eq!(m0.msg_type_id, MSG_VIDEO);
        assert_eq!(m0.msg_stream_id, 1);
        assert_eq!(&m0.payload[..], &[1, 2, 3, 4]);

        let m1 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(m1.timestamp, 1040);
        assert_eq!(m1.msg_type_id, MSG_AUDIO);
        assert_eq!(m1.msg_stream_id, 1);
        assert_eq!(&m1.payload[..], &[5, 6, 7]);

        let m2 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(m2.timestamp, 1050);
        assert_eq!(m2.msg_type_id, MSG_AUDIO);
        assert_eq!(&m2.payload[..], &[8, 9, 10]);

        let m3 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(m3.timestamp, 1060);
        assert_eq!(m3.msg_type_id, MSG_AUDIO);
        assert_eq!(m3.msg_stream_id, 1);
        assert_eq!(&m3.payload[..], &[11, 12, 13]);

        assert!(reader.read_message().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn two_byte_and_three_byte_csid_round_trip() {
        let writer = RtmpChunkWriter::new();
        let msg2 = RtmpMessage {
            csid: 100,
            timestamp: 7,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: 1,
            payload: Bytes::from_static(b"two-byte-csid"),
        };
        let msg3 = RtmpMessage {
            csid: 500,
            timestamp: 8,
            msg_type_id: MSG_AUDIO,
            msg_stream_id: 1,
            payload: Bytes::from_static(b"three-byte-csid"),
        };
        let mut out = encode_message(&writer, &msg2).await;
        out.extend_from_slice(&encode_message(&writer, &msg3).await);

        // Sanity check basic header sizes.
        assert_eq!(out[0] & 0x3F, 0);
        let mut reader = RtmpChunkReader::new(out.as_slice());
        let got2 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(got2, msg2);
        let got3 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(got3, msg3);
        assert!(reader.read_message().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn extended_timestamp_initial_and_fmt3_continuation() {
        let mut writer = RtmpChunkWriter::new();
        writer.set_chunk_size(4);
        let payload = Bytes::from_static(b"0123456789");
        let msg = RtmpMessage {
            csid: 6,
            timestamp: 0x0123_4567,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: 1,
            payload: payload.clone(),
        };
        let raw = encode_message(&writer, &msg).await;
        // fmt0 header: basic(1) + fields(11) + ext(4) = 16, then 4 payload bytes.
        // Continuation chunks: basic(1) + ext(4) + up to 4 payload bytes.
        assert_eq!(raw.len(), 16 + 4 + (5 + 4) + (5 + 2));
        assert_eq!(&raw[12..16], &0x0123_4567u32.to_be_bytes());
        // First continuation chunk carries the extended timestamp too.
        let cont_start = 16 + 4;
        assert_eq!(raw[cont_start], 0xC6); // fmt=3, csid=6
        assert_eq!(&raw[cont_start + 1..cont_start + 5], &0x0123_4567u32.to_be_bytes());

        let mut reader = RtmpChunkReader::new(raw.as_slice());
        reader.set_chunk_size(4);
        let got = reader.read_message().await.unwrap().unwrap();
        assert_eq!(got.timestamp, 0x0123_4567);
        assert_eq!(got.payload, payload);
        assert_eq!(got.csid, 6);

        // Boundary: exactly 0xFFFFFF also uses the extended timestamp path.
        let msg_boundary = RtmpMessage {
            csid: 6,
            timestamp: 0x00FF_FFFF,
            msg_type_id: MSG_AUDIO,
            msg_stream_id: 1,
            payload: Bytes::from_static(b"abcdefgh"),
        };
        let mut writer2 = RtmpChunkWriter::new();
        writer2.set_chunk_size(3);
        let raw2 = encode_message(&writer2, &msg_boundary).await;
        let mut reader2 = RtmpChunkReader::new(raw2.as_slice());
        reader2.set_chunk_size(3);
        let got2 = reader2.read_message().await.unwrap().unwrap();
        assert_eq!(got2.timestamp, 0x00FF_FFFF);
        assert_eq!(got2.payload, msg_boundary.payload);
    }

    #[tokio::test]
    async fn message_too_large_is_rejected() {
        let mut bytes = Vec::new();
        push_basic_header(&mut bytes, 0, 3);
        push_u24(&mut bytes, 0);
        push_u24(&mut bytes, 2048);
        bytes.push(MSG_VIDEO);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 16]);

        let mut reader = RtmpChunkReader::new(bytes.as_slice()).with_max_message_size(1024);
        let err = reader.read_message().await.unwrap_err();
        assert!(matches!(err, RtmpChunkError::MessageTooLarge(2048, 1024)));
    }

    #[tokio::test]
    async fn chunk_size_is_clamped() {
        let mut reader = RtmpChunkReader::new(&[][..]);
        reader.set_chunk_size(0);
        assert_eq!(reader.in_chunk_size(), 1);
        reader.set_chunk_size(0xFFFF_FFFF);
        assert_eq!(reader.in_chunk_size(), 0x7fff_ffff);

        let mut writer = RtmpChunkWriter::new();
        writer.set_chunk_size(0);
        assert_eq!(writer.chunk_size(), 1);
        writer.set_chunk_size(u32::MAX);
        assert_eq!(writer.chunk_size(), 0x7fff_ffff);
    }

    #[tokio::test]
    async fn truncated_message_reports_unexpected_eof() {
        // fmt0 header declares 10 bytes but only 4 bytes are present.
        let mut bytes = Vec::new();
        push_basic_header(&mut bytes, 0, 3);
        push_u24(&mut bytes, 0);
        push_u24(&mut bytes, 10);
        bytes.push(MSG_VIDEO);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&[1, 2, 3, 4]);

        let mut reader = RtmpChunkReader::new(bytes.as_slice());
        let err = reader.read_message().await.unwrap_err();
        assert!(matches!(err, RtmpChunkError::UnexpectedEof));
    }

    #[tokio::test]
    async fn read_message_is_cancel_safe() {
        let writer = RtmpChunkWriter::new();
        let payload = Bytes::from(vec![0x5Au8; 64]);
        let msg = RtmpMessage {
            csid: 3,
            timestamp: 42,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: 1,
            payload: payload.clone(),
        };
        let raw = encode_message(&writer, &msg).await;
        let split = 30;

        let (server_end, mut client_end) = tokio::io::duplex(4096);
        client_end.write_all(&raw[..split]).await.unwrap();
        client_end.flush().await.unwrap();

        let rest = raw[split..].to_vec();
        let producer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            client_end.write_all(&rest).await.unwrap();
            client_end.flush().await.unwrap();
        });

        let mut reader = RtmpChunkReader::new(server_end);
        // The first read waits for the rest of the chunk and is cancelled.
        let first = tokio::time::timeout(Duration::from_millis(15), reader.read_message()).await;
        assert!(first.is_err(), "expected timeout while chunk is incomplete");

        // Retrying must not lose the partially buffered bytes.
        let got = tokio::time::timeout(Duration::from_secs(1), reader.read_message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(got, msg);
        producer.await.unwrap();
        assert!(reader.read_message().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn fmt3_new_message_with_extended_timestamp_absolute_and_delta() {
        // fmt=0 absolute extended timestamp, then fmt=3 new message carrying a
        // new absolute extended timestamp.
        let mut bytes = Vec::new();
        push_basic_header(&mut bytes, 0, 6);
        push_u24(&mut bytes, 0x00FF_FFFF);
        push_u24(&mut bytes, 2);
        bytes.push(MSG_VIDEO);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&0x0123_4567u32.to_be_bytes());
        bytes.extend_from_slice(&[1, 2]);
        // fmt=3 new message on the same csid; the inherited extended timestamp
        // is an absolute timestamp because the previous header was fmt=0.
        push_basic_header(&mut bytes, 3, 6);
        bytes.extend_from_slice(&0x0234_5678u32.to_be_bytes());
        bytes.extend_from_slice(&[3, 4]);

        let mut reader = RtmpChunkReader::new(bytes.as_slice());
        let first = reader.read_message().await.unwrap().unwrap();
        assert_eq!(first.timestamp, 0x0123_4567);
        let second = reader.read_message().await.unwrap().unwrap();
        assert_eq!(second.timestamp, 0x0234_5678);
        assert_eq!(&second.payload[..], &[3, 4]);

        // fmt=1 extended delta, then fmt=3 new message adding the delta again.
        let mut bytes = Vec::new();
        push_basic_header(&mut bytes, 0, 6);
        push_u24(&mut bytes, 100);
        push_u24(&mut bytes, 1);
        bytes.push(MSG_AUDIO);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.push(0);
        push_basic_header(&mut bytes, 1, 6);
        push_u24(&mut bytes, 0x00FF_FFFF);
        push_u24(&mut bytes, 1);
        bytes.push(MSG_AUDIO);
        bytes.extend_from_slice(&0x0100_0000u32.to_be_bytes());
        bytes.push(1);
        push_basic_header(&mut bytes, 3, 6);
        bytes.extend_from_slice(&0x0100_0000u32.to_be_bytes());
        bytes.push(2);

        let mut reader = RtmpChunkReader::new(bytes.as_slice());
        let m0 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(m0.timestamp, 100);
        let m1 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(m1.timestamp, 100 + 0x0100_0000);
        let m2 = reader.read_message().await.unwrap().unwrap();
        assert_eq!(m2.timestamp, 100 + 2 * 0x0100_0000);
        assert_eq!(&m2.payload[..], &[2]);
    }

    #[test]
    fn protocol_control_message_builders() {
        let m = msg_set_chunk_size(4096);
        assert_eq!(m.msg_type_id, MSG_SET_CHUNK_SIZE);
        assert_eq!(m.csid, 2);
        assert_eq!(&m.payload[..], &4096u32.to_be_bytes());

        let m = msg_window_ack_size(2_500_000);
        assert_eq!(m.msg_type_id, MSG_WINDOW_ACK_SIZE);
        assert_eq!(&m.payload[..], &2_500_000u32.to_be_bytes());

        let m = msg_ack(123_456);
        assert_eq!(m.msg_type_id, MSG_ACK);
        assert_eq!(&m.payload[..], &123_456u32.to_be_bytes());

        let m = msg_set_peer_bandwidth(2_500_000, 2);
        assert_eq!(m.msg_type_id, MSG_SET_PEER_BANDWIDTH);
        assert_eq!(m.payload.len(), 5);
        assert_eq!(&m.payload[..4], &2_500_000u32.to_be_bytes());
        assert_eq!(m.payload[4], 2);

        let m = msg_user_control(EVT_PING_REQUEST, 9876);
        assert_eq!(m.msg_type_id, MSG_USER_CONTROL);
        assert_eq!(m.payload.len(), 6);
        assert_eq!(&m.payload[..2], &EVT_PING_REQUEST.to_be_bytes());
        assert_eq!(&m.payload[2..], &9876u32.to_be_bytes());
        assert_eq!(EVT_STREAM_BEGIN, 0);
        assert_eq!(EVT_STREAM_EOF, 1);
        assert_eq!(EVT_PING_RESPONSE, 7);
    }
}
