//! SRT v1.4/v1.5 (HSv5) wire packet definitions and codecs.
//!
//! Byte-for-byte compatible with Haivision `libsrt`, OBS Studio and FFmpeg:
//! data packets, control packets (handshake, keepalive, ACK, NAK, shutdown,
//! ACKACK, DROPREQ), HSv5 handshake extensions (`HSREQ`/`HSRSP`, `KMREQ`,
//! `SID`, `CONGESTION`) and the OBS / SRT Access Control `#!::` StreamID
//! format.

use bytes::{BufMut, Bytes, BytesMut};
use thiserror::Error;

use crate::config::normalize_stream_path;

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

/// Magic value stored in the handshake `extension_field` of the Induction
/// response.
pub const SRT_MAGIC: u16 = 0x4A17;

/// SRT version 1.4.1 (`0x00010401`).
pub const SRT_VERSION_1_4_1: u32 = 0x0001_0401;

// Handshake message types.
pub const HS_TYPE_DONE: u32 = 0x0000_0000;
pub const HS_TYPE_INDUCTION: u32 = 0x0000_0001;
pub const HS_TYPE_WAVEAHAND: u32 = 0xFFFF_FFFE;
pub const HS_TYPE_CONCLUSION: u32 = 0xFFFF_FFFF;

// Handshake rejection codes (`>= 0x0000_1000`).
pub const HS_REJ_UNKNOWN: u32 = 0x0000_1000;
pub const HS_REJ_PEER: u32 = 0x0000_1002;
pub const HS_REJ_NOTFOUND: u32 = 0x0000_1005;
pub const HS_REJ_BADSECRET: u32 = 0x0000_1009;
pub const HS_REJ_UNSECURE: u32 = 0x0000_100A;

// Control packet types.
pub const CTRL_HANDSHAKE: u16 = 0x0000;
pub const CTRL_KEEPALIVE: u16 = 0x0001;
pub const CTRL_ACK: u16 = 0x0002;
pub const CTRL_NAK: u16 = 0x0003;
pub const CTRL_SHUTDOWN: u16 = 0x0005;
pub const CTRL_ACKACK: u16 = 0x0006;
pub const CTRL_DROPREQ: u16 = 0x0007;

// HSv5 handshake extension types.
pub const EXT_HSREQ: u16 = 1;
pub const EXT_HSRSP: u16 = 2;
pub const EXT_KMREQ: u16 = 3;
pub const EXT_KMRSP: u16 = 4;
pub const EXT_SID: u16 = 5;
pub const EXT_CONGESTION: u16 = 6;

// HSv5 handshake `extension_field` bitmask flags (per Haivision `libsrt`).
/// `HSREQ`/`HSRSP` extension present.
pub const HS_EXT_HSREQ: u16 = 0x0001;
/// Key material request present.
pub const HS_EXT_KMREQ: u16 = 0x0002;
/// Stream ID (`EXT_SID`) extension present.
pub const HS_EXT_CONFIG: u16 = 0x0004;

// SRT live-mode flags.
pub const FLAG_TSBPDSND: u32 = 0x01;
pub const FLAG_TSBPDRCV: u32 = 0x02;
pub const FLAG_CRYPT: u32 = 0x04;
pub const FLAG_TLPKTDROP: u32 = 0x08;
pub const FLAG_PERIODICNAK: u32 = 0x10;
pub const FLAG_REXMITFLG: u32 = 0x20;
pub const FLAG_STREAM: u32 = 0x40;

/// Default flags for SRT live (TSBPD) mode: `TSBPDSND | TSBPDRCV | TLPKTDROP |
/// PERIODICNAK | REXMITFLG`. `FLAG_STREAM` stays cleared for live TS mode.
pub const SRT_LIVE_FLAGS: u32 =
    FLAG_TSBPDSND | FLAG_TSBPDRCV | FLAG_TLPKTDROP | FLAG_PERIODICNAK | FLAG_REXMITFLG;

/// 31-bit sequence-number mask.
pub const SEQ_MASK: u32 = 0x7FFF_FFFF;

// ---------------------------------------------------------------------------
// 31-bit wrapping sequence number helpers
// ---------------------------------------------------------------------------

/// Increment a 31-bit sequence number by one (wrapping).
pub fn seq_next(s: u32) -> u32 {
    seq_add(s, 1)
}

/// Add `n` to a 31-bit sequence number (wrapping).
pub fn seq_add(s: u32, n: u32) -> u32 {
    s.wrapping_add(n) & SEQ_MASK
}

/// Signed modular distance `a - b` in `[-2^30, 2^30 - 1]`.
pub fn seq_diff(a: u32, b: u32) -> i32 {
    let diff = (a & SEQ_MASK).wrapping_sub(b & SEQ_MASK) & SEQ_MASK;
    if diff >= 0x4000_0000 {
        (diff as i64 - (1i64 << 31)) as i32
    } else {
        diff as i32
    }
}

/// True if `a` is strictly before `b` in 31-bit sequence space.
pub fn seq_lt(a: u32, b: u32) -> bool {
    seq_diff(a, b) < 0
}

/// True if `a` is before or equal to `b` in 31-bit sequence space.
pub fn seq_le(a: u32, b: u32) -> bool {
    seq_diff(a, b) <= 0
}

// ---------------------------------------------------------------------------
// Packet structures
// ---------------------------------------------------------------------------

/// Error produced while decoding an SRT packet.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SrtPacketError {
    #[error("SRT packet too short: {0} bytes")]
    TooShort(usize),
    #[error("unsupported SRT control packet type: {0}")]
    UnsupportedControl(u16),
    #[error("malformed SRT handshake")]
    MalformedHandshake,
    #[error("malformed SRT handshake extension")]
    MalformedExtension,
    #[error("malformed SRT control packet")]
    MalformedControl,
}

/// SRT data packet (16-byte header + payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrtDataPacket {
    pub seq_num: u32,
    /// Packet position: `0b11` single, `0b10` first, `0b00` middle,
    /// `0b01` last.
    pub position: u8,
    pub in_order: bool,
    pub encryption: u8,
    pub retransmitted: bool,
    pub msg_num: u32,
    pub timestamp: u32,
    pub dest_socket_id: u32,
    pub payload: Bytes,
}

impl SrtDataPacket {
    /// True if this packet is a standalone single-packet message.
    pub fn is_single(&self) -> bool {
        self.position == 0b11
    }
}

/// HSv5 handshake extension (`HSREQ` request or `HSRSP` response).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrtHsExtension {
    /// True for an `HSRSP` (handshake response), false for `HSREQ`.
    pub is_response: bool,
    pub srt_version: u32,
    pub srt_flags: u32,
    pub recv_tsbpd_delay: u16,
    pub send_tsbpd_delay: u16,
}

/// SRT handshake packet body (48 bytes plus optional extensions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrtHandshake {
    pub version: u32,
    pub encryption_field: u16,
    pub extension_field: u16,
    pub initial_seq_num: u32,
    pub max_packet_size: u32,
    pub max_flow_window_size: u32,
    pub handshake_type: u32,
    pub srt_socket_id: u32,
    pub syn_cookie: u32,
    pub peer_ip: [u32; 4],
    /// Destination socket ID carried in the control packet header.
    pub dest_socket_id: u32,
    pub srt_extension: Option<SrtHsExtension>,
    pub stream_id: Option<String>,
}

impl SrtHandshake {
    /// Construct a default HSv5 live-mode handshake with `SRT_VERSION_1_4_1`.
    pub fn live(handshake_type: u32) -> Self {
        Self {
            version: 5,
            encryption_field: 0,
            extension_field: 0,
            initial_seq_num: 0,
            max_packet_size: 1316,
            max_flow_window_size: 8192,
            handshake_type,
            srt_socket_id: 0,
            syn_cookie: 0,
            peer_ip: [0; 4],
            dest_socket_id: 0,
            srt_extension: None,
            stream_id: None,
        }
    }
}

/// SRT ACK control packet information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SrtAck {
    pub ack_seq_num: u32,
    pub last_ack_pkt_seq: u32,
    pub rtt_us: u32,
    pub rtt_var_us: u32,
    pub avail_buf_size: u32,
    pub pkt_recv_rate: u32,
    pub link_capacity: u32,
    pub recv_rate_bps: u32,
}

/// SRT NAK control packet loss list (`(start, end)` inclusive ranges).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SrtNak {
    pub loss_ranges: Vec<(u32, u32)>,
}

/// SRT DROPREQ (message drop request) control packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SrtDropReq {
    pub msg_num: u32,
    pub first_seq: u32,
    pub last_seq: u32,
}

/// A decoded SRT packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SrtPacket {
    Data(SrtDataPacket),
    Handshake(SrtHandshake),
    KeepAlive {
        timestamp: u32,
        dest_socket_id: u32,
    },
    Ack {
        timestamp: u32,
        dest_socket_id: u32,
        ack: SrtAck,
    },
    AckAck {
        timestamp: u32,
        dest_socket_id: u32,
        ack_seq_num: u32,
    },
    Nak {
        timestamp: u32,
        dest_socket_id: u32,
        nak: SrtNak,
    },
    Shutdown {
        timestamp: u32,
        dest_socket_id: u32,
    },
    DropReq {
        timestamp: u32,
        dest_socket_id: u32,
        drop_req: SrtDropReq,
    },
}

// ---------------------------------------------------------------------------
// Low-level read helpers
// ---------------------------------------------------------------------------

fn be16(buf: &[u8], pos: usize) -> u16 {
    u16::from_be_bytes([buf[pos], buf[pos + 1]])
}

fn be32(buf: &[u8], pos: usize) -> u32 {
    u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]])
}

fn write_control_header(
    out: &mut BytesMut,
    ctrl_type: u16,
    subtype: u16,
    info: u32,
    timestamp: u32,
    dest_socket_id: u32,
) {
    let word0 = 0x8000_0000 | (((ctrl_type as u32) & 0x7FFF) << 16) | (subtype as u32 & 0xFFFF);
    out.put_u32(word0);
    out.put_u32(info);
    out.put_u32(timestamp);
    out.put_u32(dest_socket_id);
}

// ---------------------------------------------------------------------------
// EXT_SID (Stream ID extension) 32-bit little-endian word encoding
// ---------------------------------------------------------------------------

/// Encode a StreamID into the wire layout used by `EXT_SID`: pad the UTF-8
/// bytes with `\0` to a 4-byte multiple and reverse every 4-byte chunk.
///
/// e.g. `b"#!::"` is encoded on the wire as `b"::!#"`.
pub fn encode_ext_sid(stream_id: &str) -> Vec<u8> {
    let bytes = stream_id.as_bytes();
    let padded_len = (bytes.len() + 3) & !3;
    let mut padded = Vec::with_capacity(padded_len);
    padded.extend_from_slice(bytes);
    padded.resize(padded_len, 0);
    for chunk in padded.chunks_exact_mut(4) {
        chunk.reverse();
    }
    padded
}

/// Decode an `EXT_SID` wire payload: reverse every 4-byte chunk back and strip
/// trailing `\0` bytes.
pub fn decode_ext_sid(wire: &[u8]) -> String {
    let mut out = Vec::with_capacity(wire.len());
    for chunk in wire.chunks(4) {
        let mut word = chunk.to_vec();
        word.resize(4, 0);
        word.reverse();
        out.extend_from_slice(&word);
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Handshake encode / decode
// ---------------------------------------------------------------------------

fn encode_handshake(hs: &SrtHandshake) -> Bytes {
    let mut ext = BytesMut::new();

    if let Some(ext_info) = &hs.srt_extension {
        let ext_type = if ext_info.is_response {
            EXT_HSRSP
        } else {
            EXT_HSREQ
        };
        ext.put_u16(ext_type);
        // `ext_len` counts CONTENT 32-bit words only, excluding the 4-byte
        // extension header: HSREQ/HSRSP content is 12 bytes = 3 words.
        ext.put_u16(3);
        ext.put_u32(ext_info.srt_version);
        ext.put_u32(ext_info.srt_flags);
        ext.put_u16(ext_info.recv_tsbpd_delay);
        ext.put_u16(ext_info.send_tsbpd_delay);
    }

    if let Some(sid) = &hs.stream_id {
        if !sid.is_empty() {
            let encoded = encode_ext_sid(sid);
            ext.put_u16(EXT_SID);
            ext.put_u16((encoded.len() / 4) as u16);
            ext.extend_from_slice(&encoded);
        }
    }

    let has_sid = hs
        .stream_id
        .as_deref()
        .is_some_and(|sid| !sid.is_empty());
    let extension_field = if hs.srt_extension.is_some() || has_sid {
        (if hs.srt_extension.is_some() {
            HS_EXT_HSREQ
        } else {
            0
        }) | (if has_sid { HS_EXT_CONFIG } else { 0 })
    } else {
        hs.extension_field
    };

    let mut out = BytesMut::with_capacity(64 + ext.len());
    write_control_header(
        &mut out,
        CTRL_HANDSHAKE,
        0,
        0,
        0,
        hs.dest_socket_id,
    );
    out.put_u32(hs.version);
    out.put_u16(hs.encryption_field);
    out.put_u16(extension_field);
    out.put_u32(hs.initial_seq_num);
    out.put_u32(hs.max_packet_size);
    out.put_u32(hs.max_flow_window_size);
    out.put_u32(hs.handshake_type);
    out.put_u32(hs.srt_socket_id);
    out.put_u32(hs.syn_cookie);
    for ip in hs.peer_ip {
        out.put_u32(ip);
    }
    out.extend_from_slice(&ext);
    out.freeze()
}

fn decode_handshake(buf: &Bytes) -> Result<SrtHandshake, SrtPacketError> {
    if buf.len() < 64 {
        return Err(SrtPacketError::MalformedHandshake);
    }
    let dest_socket_id = be32(buf, 12);
    let version = be32(buf, 16);
    let encryption_field = be16(buf, 20);
    let extension_field = be16(buf, 22);
    let initial_seq_num = be32(buf, 24);
    let max_packet_size = be32(buf, 28);
    let max_flow_window_size = be32(buf, 32);
    let handshake_type = be32(buf, 36);
    let srt_socket_id = be32(buf, 40);
    let syn_cookie = be32(buf, 44);
    let peer_ip = [
        be32(buf, 48),
        be32(buf, 52),
        be32(buf, 56),
        be32(buf, 60),
    ];

    let mut srt_extension = None;
    let mut stream_id = None;
    let mut pos = 64usize;
    while pos + 4 <= buf.len() {
        let ext_type = be16(buf, pos);
        let ext_len_words = be16(buf, pos + 2) as usize;
        pos += 4;
        // `ext_len` counts CONTENT 32-bit words only (the 4-byte extension
        // header above is not included).
        let content_len = ext_len_words * 4;
        match ext_type {
            EXT_HSREQ | EXT_HSRSP => {
                if content_len < 12 || pos + 12 > buf.len() {
                    return Err(SrtPacketError::MalformedExtension);
                }
                if pos.saturating_add(content_len) > buf.len() {
                    return Err(SrtPacketError::MalformedExtension);
                }
                srt_extension = Some(SrtHsExtension {
                    is_response: ext_type == EXT_HSRSP,
                    srt_version: be32(buf, pos),
                    srt_flags: be32(buf, pos + 4),
                    recv_tsbpd_delay: be16(buf, pos + 8),
                    send_tsbpd_delay: be16(buf, pos + 10),
                });
                pos += content_len;
            }
            EXT_SID => {
                if pos.saturating_add(content_len) > buf.len() {
                    break;
                }
                stream_id = Some(decode_ext_sid(&buf[pos..pos + content_len]));
                pos += content_len;
            }
            _ => {
                if pos.saturating_add(content_len) > buf.len() {
                    break;
                }
                pos += content_len;
            }
        }
        if content_len == 0 {
            break;
        }
    }

    Ok(SrtHandshake {
        version,
        encryption_field,
        extension_field,
        initial_seq_num,
        max_packet_size,
        max_flow_window_size,
        handshake_type,
        srt_socket_id,
        syn_cookie,
        peer_ip,
        dest_socket_id,
        srt_extension,
        stream_id,
    })
}

// ---------------------------------------------------------------------------
// SrtPacket encode / decode
// ---------------------------------------------------------------------------

impl SrtPacket {
    /// Decode an SRT packet from `buf`. Data payloads are zero-copy slices of
    /// the input buffer.
    pub fn decode(buf: Bytes) -> Result<SrtPacket, SrtPacketError> {
        if buf.len() < 16 {
            return Err(SrtPacketError::TooShort(buf.len()));
        }
        let word0 = be32(&buf, 0);
        if word0 & 0x8000_0000 == 0 {
            // Data packet.
            let word1 = be32(&buf, 4);
            let packet = SrtDataPacket {
                seq_num: word0 & SEQ_MASK,
                position: ((word1 >> 30) & 0x03) as u8,
                in_order: (word1 & (1 << 29)) != 0,
                encryption: ((word1 >> 27) & 0x03) as u8,
                retransmitted: (word1 & (1 << 26)) != 0,
                msg_num: word1 & 0x03FF_FFFF,
                timestamp: be32(&buf, 8),
                dest_socket_id: be32(&buf, 12),
                payload: buf.slice(16..),
            };
            return Ok(SrtPacket::Data(packet));
        }

        let ctrl_type = ((word0 >> 16) & 0x7FFF) as u16;
        let info = be32(&buf, 4);
        let timestamp = be32(&buf, 8);
        let dest_socket_id = be32(&buf, 12);

        match ctrl_type {
            CTRL_HANDSHAKE => {
                let hs = decode_handshake(&buf)?;
                Ok(SrtPacket::Handshake(hs))
            }
            CTRL_KEEPALIVE => Ok(SrtPacket::KeepAlive {
                timestamp,
                dest_socket_id,
            }),
            CTRL_ACK => {
                let mut ack = SrtAck {
                    ack_seq_num: info,
                    ..SrtAck::default()
                };
                // Read up to 7 content words; tolerate short (Lite) ACKs.
                let word = |idx: usize| -> u32 {
                    let off = 16 + idx * 4;
                    if off + 4 <= buf.len() {
                        be32(&buf, off)
                    } else {
                        0
                    }
                };
                ack.last_ack_pkt_seq = word(0);
                ack.rtt_us = word(1);
                ack.rtt_var_us = word(2);
                ack.avail_buf_size = word(3);
                ack.pkt_recv_rate = word(4);
                ack.link_capacity = word(5);
                ack.recv_rate_bps = word(6);
                Ok(SrtPacket::Ack {
                    timestamp,
                    dest_socket_id,
                    ack,
                })
            }
            CTRL_NAK => {
                let mut loss_ranges = Vec::new();
                let mut pos = 16usize;
                while pos + 4 <= buf.len() {
                    let w = be32(&buf, pos);
                    pos += 4;
                    if w & 0x8000_0000 != 0 {
                        if pos + 4 > buf.len() {
                            break;
                        }
                        let start = w & SEQ_MASK;
                        let end = be32(&buf, pos) & SEQ_MASK;
                        pos += 4;
                        loss_ranges.push((start, end));
                    } else {
                        let seq = w & SEQ_MASK;
                        loss_ranges.push((seq, seq));
                    }
                }
                Ok(SrtPacket::Nak {
                    timestamp,
                    dest_socket_id,
                    nak: SrtNak { loss_ranges },
                })
            }
            CTRL_SHUTDOWN => Ok(SrtPacket::Shutdown {
                timestamp,
                dest_socket_id,
            }),
            CTRL_ACKACK => Ok(SrtPacket::AckAck {
                timestamp,
                dest_socket_id,
                ack_seq_num: info,
            }),
            CTRL_DROPREQ => {
                if buf.len() < 16 + 12 {
                    return Err(SrtPacketError::MalformedControl);
                }
                Ok(SrtPacket::DropReq {
                    timestamp,
                    dest_socket_id,
                    drop_req: SrtDropReq {
                        msg_num: be32(&buf, 16),
                        first_seq: be32(&buf, 20) & SEQ_MASK,
                        last_seq: be32(&buf, 24) & SEQ_MASK,
                    },
                })
            }
            other => Err(SrtPacketError::UnsupportedControl(other)),
        }
    }

    /// Encode this packet to its SRT wire representation.
    pub fn encode(&self) -> Bytes {
        match self {
            SrtPacket::Data(data) => {
                let mut out = BytesMut::with_capacity(16 + data.payload.len());
                out.put_u32(data.seq_num & SEQ_MASK);
                let mut word1 = ((data.position as u32) & 0x03) << 30;
                if data.in_order {
                    word1 |= 1 << 29;
                }
                word1 |= ((data.encryption as u32) & 0x03) << 27;
                if data.retransmitted {
                    word1 |= 1 << 26;
                }
                word1 |= data.msg_num & 0x03FF_FFFF;
                out.put_u32(word1);
                out.put_u32(data.timestamp);
                out.put_u32(data.dest_socket_id);
                out.extend_from_slice(&data.payload);
                out.freeze()
            }
            SrtPacket::Handshake(hs) => encode_handshake(hs),
            SrtPacket::KeepAlive {
                timestamp,
                dest_socket_id,
            } => {
                let mut out = BytesMut::with_capacity(16);
                write_control_header(
                    &mut out,
                    CTRL_KEEPALIVE,
                    0,
                    0,
                    *timestamp,
                    *dest_socket_id,
                );
                out.freeze()
            }
            SrtPacket::Ack {
                timestamp,
                dest_socket_id,
                ack,
            } => {
                let mut out = BytesMut::with_capacity(16 + 28);
                write_control_header(
                    &mut out,
                    CTRL_ACK,
                    0,
                    ack.ack_seq_num,
                    *timestamp,
                    *dest_socket_id,
                );
                out.put_u32(ack.last_ack_pkt_seq & SEQ_MASK);
                out.put_u32(ack.rtt_us);
                out.put_u32(ack.rtt_var_us);
                out.put_u32(ack.avail_buf_size);
                out.put_u32(ack.pkt_recv_rate);
                out.put_u32(ack.link_capacity);
                out.put_u32(ack.recv_rate_bps);
                out.freeze()
            }
            SrtPacket::AckAck {
                timestamp,
                dest_socket_id,
                ack_seq_num,
            } => {
                let mut out = BytesMut::with_capacity(16);
                write_control_header(
                    &mut out,
                    CTRL_ACKACK,
                    0,
                    *ack_seq_num,
                    *timestamp,
                    *dest_socket_id,
                );
                out.freeze()
            }
            SrtPacket::Nak {
                timestamp,
                dest_socket_id,
                nak,
            } => {
                let mut out = BytesMut::with_capacity(16 + nak.loss_ranges.len() * 8);
                write_control_header(
                    &mut out,
                    CTRL_NAK,
                    0,
                    0,
                    *timestamp,
                    *dest_socket_id,
                );
                for &(start, end) in &nak.loss_ranges {
                    let start = start & SEQ_MASK;
                    let end = end & SEQ_MASK;
                    if start == end {
                        out.put_u32(start);
                    } else {
                        out.put_u32(0x8000_0000 | start);
                        out.put_u32(end);
                    }
                }
                out.freeze()
            }
            SrtPacket::Shutdown {
                timestamp,
                dest_socket_id,
            } => {
                let mut out = BytesMut::with_capacity(16);
                write_control_header(
                    &mut out,
                    CTRL_SHUTDOWN,
                    0,
                    0,
                    *timestamp,
                    *dest_socket_id,
                );
                out.freeze()
            }
            SrtPacket::DropReq {
                timestamp,
                dest_socket_id,
                drop_req,
            } => {
                let mut out = BytesMut::with_capacity(16 + 12);
                write_control_header(
                    &mut out,
                    CTRL_DROPREQ,
                    0,
                    0,
                    *timestamp,
                    *dest_socket_id,
                );
                out.put_u32(drop_req.msg_num);
                out.put_u32(drop_req.first_seq & SEQ_MASK);
                out.put_u32(drop_req.last_seq & SEQ_MASK);
                out.freeze()
            }
        }
    }
}

// ---------------------------------------------------------------------------
// OBS / SRT Access Control StreamID parsing & building
// ---------------------------------------------------------------------------

/// Requested direction of an SRT connection inferred from its StreamID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrtStreamMode {
    Publish,
    Request,
    Auto,
}

/// Parsed SRT StreamID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStreamId {
    /// Normalized stream path (e.g. `"/live/cam1"`).
    pub stream_path: String,
    pub mode: SrtStreamMode,
    pub token: Option<String>,
    pub username: Option<String>,
}

/// Split a path value into the path itself and an optional `token=`/`key=`
/// query parameter.
fn split_query_token(value: &str) -> (&str, Option<String>) {
    let Some((path, query)) = value.split_once('?') else {
        return (value, None);
    };
    let query = query.split('#').next().unwrap_or(query);
    let mut token = None;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if (k.eq_ignore_ascii_case("token") || k.eq_ignore_ascii_case("key"))
            && !v.is_empty()
            && token.is_none()
        {
            token = Some(v.to_string());
        }
    }
    (path, token)
}

/// Parse an SRT StreamID.
///
/// Supported forms:
/// - OBS Studio / SRT Access Control: `#!::r=<resource>,m=publish|request,...`
///   with `p=`/`t=`/`token=`/`key=` for tokens and `u=` for usernames.
/// - Shorthand: `publish:<path>`, `play:<path>`, `request:<path>`.
/// - Plain `<path>` (`Auto` mode).
///
/// A `?token=...`/`?key=...` query embedded in the resource is also extracted
/// as the token.
pub fn parse_stream_id(raw: &str) -> Option<ParsedStreamId> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(rest) = trimmed.strip_prefix("#!::") {
        let mut stream_path: Option<String> = None;
        let mut mode = SrtStreamMode::Auto;
        let mut token: Option<String> = None;
        let mut query_token: Option<String> = None;
        let mut username: Option<String> = None;

        for part in rest.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "r" => {
                    let (path, qtok) = split_query_token(value);
                    if !path.trim().is_empty() {
                        stream_path = Some(path.trim().to_string());
                    }
                    if qtok.is_some() {
                        query_token = qtok;
                    }
                }
                "m" => {
                    mode = match value.to_ascii_lowercase().as_str() {
                        "publish" => SrtStreamMode::Publish,
                        "request" | "play" | "read" => SrtStreamMode::Request,
                        _ => SrtStreamMode::Auto,
                    };
                }
                "p" | "t" | "token" | "key" => {
                    if !value.is_empty() {
                        token = Some(value.to_string());
                    }
                }
                "u" => {
                    if !value.is_empty() {
                        username = Some(value.to_string());
                    }
                }
                _ => {}
            }
        }

        let raw_path = stream_path?;
        let stream_path = normalize_stream_path(&raw_path);
        return Some(ParsedStreamId {
            stream_path,
            mode,
            token: token.or(query_token),
            username,
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    let (mode, rest) = if lower.starts_with("publish:") {
        (SrtStreamMode::Publish, &trimmed["publish:".len()..])
    } else if lower.starts_with("play:") {
        (SrtStreamMode::Request, &trimmed["play:".len()..])
    } else if lower.starts_with("request:") {
        (SrtStreamMode::Request, &trimmed["request:".len()..])
    } else {
        (SrtStreamMode::Auto, trimmed)
    };

    let (path, token) = split_query_token(rest.trim());
    let path = path.trim();
    if path.is_empty() {
        return None;
    }
    Some(ParsedStreamId {
        stream_path: normalize_stream_path(path),
        mode,
        token,
        username: None,
    })
}

/// Build an OBS / SRT Access Control StreamID of the form
/// `#!::r=<path>,m=publish|request[,p=<token>]`.
pub fn format_stream_id(stream_path: &str, mode: SrtStreamMode, token: Option<&str>) -> String {
    let normalized = normalize_stream_path(stream_path);
    let path = normalized.trim_start_matches('/');
    let mode_str = match mode {
        SrtStreamMode::Request => "request",
        SrtStreamMode::Publish | SrtStreamMode::Auto => "publish",
    };
    let mut out = format!("#!::r={path},m={mode_str}");
    if let Some(tok) = token {
        if !tok.is_empty() {
            out.push_str(",p=");
            out.push_str(tok);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_packet(seq: u32, payload: &'static [u8]) -> SrtPacket {
        SrtPacket::Data(SrtDataPacket {
            seq_num: seq,
            position: 0b11,
            in_order: true,
            encryption: 0,
            retransmitted: false,
            msg_num: 7,
            timestamp: 12_345,
            dest_socket_id: 0x0102_0304,
            payload: Bytes::from_static(payload),
        })
    }

    #[test]
    fn seq_number_wraparound_helpers() {
        assert_eq!(seq_next(0), 1);
        assert_eq!(seq_next(SEQ_MASK), 0);
        assert_eq!(seq_add(SEQ_MASK - 2, 5), 2);
        assert_eq!(seq_add(SEQ_MASK, 1), 0);

        assert_eq!(seq_diff(10, 5), 5);
        assert_eq!(seq_diff(5, 10), -5);
        assert_eq!(seq_diff(0, SEQ_MASK), 1);
        assert_eq!(seq_diff(SEQ_MASK, 0), -1);
        assert_eq!(seq_diff(0x3FFF_FFFF, 0), 0x3FFF_FFFF);
        assert_eq!(seq_diff(0x4000_0000, 0), -0x4000_0000);
        assert_eq!(seq_diff(0x4000_0001, 0), -0x3FFF_FFFF);
        assert_eq!(seq_diff(5, 5), 0);

        assert!(seq_lt(1, 2));
        assert!(seq_lt(SEQ_MASK, 0));
        assert!(!seq_lt(0, 0));
        assert!(!seq_lt(0, SEQ_MASK));
        assert!(seq_le(0, 0));
        assert!(seq_le(SEQ_MASK, 0));
        assert!(!seq_le(0, SEQ_MASK));
    }

    #[test]
    fn data_packet_round_trip_is_zero_copy() {
        let pkt = SrtPacket::Data(SrtDataPacket {
            seq_num: 0x7ABC_DEF1,
            position: 0b10,
            in_order: true,
            encryption: 0b10,
            retransmitted: true,
            msg_num: 0x0123_4567,
            timestamp: 0xDEAD_BEEF,
            dest_socket_id: 0x1122_3344,
            payload: Bytes::from_static(b"hello srt payload"),
        });
        let wire = pkt.encode();
        assert_eq!(wire.len(), 16 + 17);
        // High bit of the first word is 0 for data packets.
        assert_eq!(wire[0] & 0x80, 0);

        let decoded = SrtPacket::decode(wire.clone()).unwrap();
        assert_eq!(decoded, pkt);
        if let SrtPacket::Data(data) = decoded {
            // Payload is a zero-copy slice of the input buffer.
            let base = wire.as_ptr() as usize;
            let payload_ptr = data.payload.as_ptr() as usize;
            assert_eq!(payload_ptr, base + 16);
        } else {
            panic!("expected data packet");
        }

        // Single-packet helper.
        if let SrtPacket::Data(d) = &pkt {
            assert!(!d.is_single());
        }
        let single = data_packet(1, b"x");
        if let SrtPacket::Data(d) = single {
            assert!(d.is_single());
        }
    }

    #[test]
    fn data_packet_flags_encoding() {
        let mut wire = BytesMut::new();
        wire.put_u32(0x7FFF_FFFF); // seq = SEQ_MASK, data bit 0
        wire.put_u32((0b01u32 << 30) | (1 << 29) | (0b11u32 << 27) | (1 << 26) | 0x25);
        wire.put_u32(999);
        wire.put_u32(42);
        let pkt = SrtPacket::decode(wire.freeze()).unwrap();
        match pkt {
            SrtPacket::Data(d) => {
                assert_eq!(d.seq_num, SEQ_MASK);
                assert_eq!(d.position, 0b01);
                assert!(d.in_order);
                assert_eq!(d.encryption, 0b11);
                assert!(d.retransmitted);
                assert_eq!(d.msg_num, 0x25);
                assert_eq!(d.timestamp, 999);
                assert_eq!(d.dest_socket_id, 42);
                assert!(d.payload.is_empty());
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn keepalive_shutdown_ackack_dropreq_round_trip() {
        let keepalive = SrtPacket::KeepAlive {
            timestamp: 1234,
            dest_socket_id: 77,
        };
        assert_eq!(SrtPacket::decode(keepalive.encode()).unwrap(), keepalive);
        assert_eq!(keepalive.encode().len(), 16);

        let shutdown = SrtPacket::Shutdown {
            timestamp: 9876,
            dest_socket_id: 55,
        };
        assert_eq!(SrtPacket::decode(shutdown.encode()).unwrap(), shutdown);

        let ackack = SrtPacket::AckAck {
            timestamp: 111,
            dest_socket_id: 222,
            ack_seq_num: 333,
        };
        assert_eq!(SrtPacket::decode(ackack.encode()).unwrap(), ackack);

        let drop = SrtPacket::DropReq {
            timestamp: 1,
            dest_socket_id: 2,
            drop_req: SrtDropReq {
                msg_num: 0xABCD,
                first_seq: 100,
                last_seq: 110,
            },
        };
        assert_eq!(SrtPacket::decode(drop.encode()).unwrap(), drop);

        // Truncated DROPREQ is rejected.
        let wire = drop.encode();
        assert!(matches!(
            SrtPacket::decode(wire.slice(..20)),
            Err(SrtPacketError::MalformedControl)
        ));
        // Too short overall.
        assert!(matches!(
            SrtPacket::decode(Bytes::from_static(b"short")),
            Err(SrtPacketError::TooShort(5))
        ));
    }

    #[test]
    fn ack_full_and_lite_round_trip() {
        let full = SrtPacket::Ack {
            timestamp: 5000,
            dest_socket_id: 9,
            ack: SrtAck {
                ack_seq_num: 42,
                last_ack_pkt_seq: 1000,
                rtt_us: 12_000,
                rtt_var_us: 3_000,
                avail_buf_size: 8192,
                pkt_recv_rate: 900,
                link_capacity: 1500,
                recv_rate_bps: 5_000_000,
            },
        };
        let wire = full.encode();
        assert_eq!(wire.len(), 16 + 28);
        assert_eq!(SrtPacket::decode(wire).unwrap(), full);

        // Lite ACK: header + single 4-byte body word (last acked seq).
        let mut lite = BytesMut::new();
        write_control_header(&mut lite, CTRL_ACK, 0, 7, 5000, 9);
        lite.put_u32(999);
        let decoded = SrtPacket::decode(lite.freeze()).unwrap();
        match decoded {
            SrtPacket::Ack { ack, .. } => {
                assert_eq!(ack.ack_seq_num, 7);
                assert_eq!(ack.last_ack_pkt_seq, 999);
                assert_eq!(ack.rtt_us, 0);
                assert_eq!(ack.recv_rate_bps, 0);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn nak_single_and_range_round_trip() {
        let nak = SrtPacket::Nak {
            timestamp: 444,
            dest_socket_id: 3,
            nak: SrtNak {
                loss_ranges: vec![(10, 10), (20, 25), (SEQ_MASK - 1, 1)],
            },
        };
        let wire = nak.encode();
        // 16-byte header + 4 (single) + 8 (range) + 8 (wrapping range) = 36.
        assert_eq!(wire.len(), 36);
        // First loss entry is a single loss with high bit clear.
        assert_eq!(&wire[16..20], &10u32.to_be_bytes());
        // Second entry is a range with the high bit set on the start word.
        assert_eq!(&wire[20..24], &(0x8000_0000u32 | 20).to_be_bytes());
        assert_eq!(&wire[24..28], &25u32.to_be_bytes());
        assert_eq!(SrtPacket::decode(wire).unwrap(), nak);

        // Empty NAK round trip.
        let empty = SrtPacket::Nak {
            timestamp: 1,
            dest_socket_id: 2,
            nak: SrtNak::default(),
        };
        assert_eq!(SrtPacket::decode(empty.encode()).unwrap(), empty);
    }

    #[test]
    fn ext_sid_wire_byte_swap_vectors() {
        // b"#!::" -> b"::!#" (each 4-byte word reversed).
        assert_eq!(encode_ext_sid("#!::"), b"::!#".to_vec());
        assert_eq!(decode_ext_sid(b"::!#"), "#!::");

        let sid = "#!::r=live/cam1,m=publish";
        assert_eq!(sid.len(), 25);
        let encoded = encode_ext_sid(sid);
        assert_eq!(encoded.len(), 28);
        // "#!::" | "r=li" | "ve/c" | "am1," | "m=pu" | "blis" | "h\0\0\0"
        // reversed per word:
        // "::!#" | "il=r" | "c/ev" | ",1ma" | "up=m" | "silb" | "\0\0\0h"
        let expected = [
            0x3a, 0x3a, 0x21, 0x23, // "::!#"
            0x69, 0x6c, 0x3d, 0x72, // "il=r"
            0x63, 0x2f, 0x65, 0x76, // "c/ev"
            0x2c, 0x31, 0x6d, 0x61, // ",1ma"
            0x75, 0x70, 0x3d, 0x6d, // "up=m"
            0x73, 0x69, 0x6c, 0x62, // "silb"
            0x00, 0x00, 0x00, 0x68, // "\0\0\0h"
        ];
        assert_eq!(encoded, expected);
        assert_eq!(decode_ext_sid(&encoded), sid);

        // Exact multiple of 4 needs no padding: "#!::r=live/cam1,mp=xy" is 24? Use 4 chars.
        let short = "#!::";
        assert_eq!(decode_ext_sid(&encode_ext_sid(short)), short);
        // Non-multiple padding is stripped.
        let padded = "abc";
        let enc = encode_ext_sid(padded);
        assert_eq!(enc, vec![0x00, b'c', b'b', b'a']);
        assert_eq!(decode_ext_sid(&enc), padded);
    }

    #[test]
    fn handshake_conclusion_round_trip_with_sid() {
        let hs = SrtHandshake {
            version: 5,
            encryption_field: 0,
            extension_field: HS_EXT_HSREQ | HS_EXT_CONFIG,
            initial_seq_num: 12345,
            max_packet_size: 1316,
            max_flow_window_size: 8192,
            handshake_type: HS_TYPE_CONCLUSION,
            srt_socket_id: 0xAABB_CCDD,
            syn_cookie: 0x1234_5678,
            peer_ip: [0x0A00_0001, 0, 0, 0],
            dest_socket_id: 0x0102_0304,
            srt_extension: Some(SrtHsExtension {
                is_response: true,
                srt_version: SRT_VERSION_1_4_1,
                srt_flags: SRT_LIVE_FLAGS,
                recv_tsbpd_delay: 120,
                send_tsbpd_delay: 120,
            }),
            stream_id: Some("#!::r=live/cam1,m=publish".to_string()),
        };
        let pkt = SrtPacket::Handshake(hs.clone());
        let wire = pkt.encode();
        // 16 header + 48 body + 16 HSREQ (4-byte header + 12 content bytes) +
        // 4-byte SID header + 28 content bytes.
        assert_eq!(wire.len(), 64 + 16 + 4 + 28);
        // Control packet: high bit set, type 0, subtype 0, dest socket ID.
        assert_eq!(wire[0], 0x80);
        assert_eq!(wire[1], 0x00);
        assert_eq!(wire[2], 0x00);
        assert_eq!(wire[3], 0x00);
        assert_eq!(&wire[12..16], &0x0102_0304u32.to_be_bytes());
        // Version 5, encryption 0, extension field is the HS_EXT bitmask.
        assert_eq!(&wire[16..20], &5u32.to_be_bytes());
        assert_eq!(&wire[20..22], &0u16.to_be_bytes());
        assert_eq!(
            &wire[22..24],
            &(HS_EXT_HSREQ | HS_EXT_CONFIG).to_be_bytes()
        );
        assert_eq!(&wire[22..24], &0x0005u16.to_be_bytes());
        // Handshake type at body offset 20 (= wire offset 36).
        assert_eq!(&wire[36..40], &HS_TYPE_CONCLUSION.to_be_bytes());
        // libsrt/OBS wire bytes: HSRSP header with ext_len = 3 content words.
        assert_eq!(&wire[64..66], &EXT_HSRSP.to_be_bytes());
        assert_eq!(&wire[66..68], &3u16.to_be_bytes());
        // SID extension header follows the 12-byte HSRSP content.
        assert_eq!(&wire[80..82], &EXT_SID.to_be_bytes());
        let sid_words = (encode_ext_sid("#!::r=live/cam1,m=publish").len() / 4) as u16;
        assert_eq!(&wire[82..84], &sid_words.to_be_bytes());

        let decoded = SrtPacket::decode(wire).unwrap();
        assert_eq!(decoded, pkt);
        if let SrtPacket::Handshake(hs_out) = decoded {
            assert_eq!(hs_out.extension_field, 0x0005);
            assert_eq!(hs_out.dest_socket_id, 0x0102_0304);
            let ext = hs_out.srt_extension.unwrap();
            assert!(ext.is_response);
            assert_eq!(ext.srt_version, SRT_VERSION_1_4_1);
            assert_eq!(ext.srt_flags, SRT_LIVE_FLAGS);
            assert_eq!(ext.recv_tsbpd_delay, 120);
            assert_eq!(ext.send_tsbpd_delay, 120);
            assert_eq!(hs_out.stream_id.as_deref(), Some("#!::r=live/cam1,m=publish"));
        }
    }

    #[test]
    fn handshake_induction_response_preserves_srt_magic() {
        let hs = SrtHandshake {
            version: 5,
            encryption_field: 0,
            extension_field: SRT_MAGIC,
            initial_seq_num: 0,
            max_packet_size: 1500,
            max_flow_window_size: 8192,
            handshake_type: HS_TYPE_INDUCTION,
            srt_socket_id: 11,
            syn_cookie: 22,
            peer_ip: [0, 0, 0, 0],
            dest_socket_id: 0x0000_00AA,
            srt_extension: None,
            stream_id: None,
        };
        let pkt = SrtPacket::Handshake(hs);
        let wire = pkt.encode();
        assert_eq!(wire.len(), 64);
        assert_eq!(&wire[12..16], &0x0000_00AAu32.to_be_bytes());
        assert_eq!(&wire[22..24], &SRT_MAGIC.to_be_bytes());
        assert_eq!(SrtPacket::decode(wire).unwrap(), pkt);
    }

    #[test]
    fn handshake_request_extension_and_unknown_extension_skipping() {
        // Build a handshake with HSREQ + an unknown extension + SID, ensuring
        // the unknown extension is skipped cleanly.
        let hs_req = SrtHsExtension {
            is_response: false,
            srt_version: SRT_VERSION_1_4_1,
            srt_flags: SRT_LIVE_FLAGS,
            recv_tsbpd_delay: 80,
            send_tsbpd_delay: 90,
        };
        let mut body = BytesMut::new();
        body.put_u16(EXT_HSREQ);
        body.put_u16(3); // 12 content bytes = 3 words
        body.put_u32(hs_req.srt_version);
        body.put_u32(hs_req.srt_flags);
        body.put_u16(hs_req.recv_tsbpd_delay);
        body.put_u16(hs_req.send_tsbpd_delay);
        // Unknown extension type 99 with 2 words of content (8 bytes).
        body.put_u16(99);
        body.put_u16(2);
        body.put_u32(0x1111_2222);
        body.put_u32(0x3333_4444);
        // SID extension.
        let sid = "live/cam1";
        let enc = encode_ext_sid(sid);
        body.put_u16(EXT_SID);
        body.put_u16((enc.len() / 4) as u16);
        body.extend_from_slice(&enc);

        let mut wire = BytesMut::new();
        write_control_header(&mut wire, CTRL_HANDSHAKE, 0, 0, 0, 0);
        wire.put_u32(5); // version
        wire.put_u16(0); // encryption
        wire.put_u16(HS_EXT_HSREQ | HS_EXT_CONFIG); // extension field bitmask
        wire.put_u32(100);
        wire.put_u32(1316);
        wire.put_u32(8192);
        wire.put_u32(HS_TYPE_CONCLUSION);
        wire.put_u32(0x55);
        wire.put_u32(0x66);
        for _ in 0..4 {
            wire.put_u32(0);
        }
        wire.extend_from_slice(&body);

        let decoded = SrtPacket::decode(wire.freeze()).unwrap();
        match decoded {
            SrtPacket::Handshake(hs) => {
                assert_eq!(hs.stream_id.as_deref(), Some("live/cam1"));
                assert_eq!(hs.extension_field, HS_EXT_HSREQ | HS_EXT_CONFIG);
                let ext = hs.srt_extension.unwrap();
                assert!(!ext.is_response);
                assert_eq!(ext.recv_tsbpd_delay, 80);
                assert_eq!(ext.send_tsbpd_delay, 90);
                assert_eq!(hs.syn_cookie, 0x66);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn handshake_decodes_libsrt_content_word_lengths() {
        // libsrt / OBS convention: extension `ext_len` counts content words
        // only, excluding the 4-byte extension header.
        let mut wire = BytesMut::new();
        write_control_header(&mut wire, CTRL_HANDSHAKE, 0, 0, 0, 0);
        wire.put_u32(5);
        wire.put_u16(0);
        wire.put_u16(HS_EXT_HSREQ | HS_EXT_CONFIG);
        for v in [0u32, 1316, 8192, HS_TYPE_CONCLUSION, 1, 2, 0, 0, 0, 0] {
            wire.put_u32(v);
        }
        // HSREQ with ext_len=3 content words.
        wire.put_u16(EXT_HSREQ);
        wire.put_u16(3);
        wire.put_u32(SRT_VERSION_1_4_1);
        wire.put_u32(SRT_LIVE_FLAGS);
        wire.put_u16(120);
        wire.put_u16(120);
        let enc = encode_ext_sid("cam1");
        wire.put_u16(EXT_SID);
        wire.put_u16((enc.len() / 4) as u16);
        wire.extend_from_slice(&enc);

        match SrtPacket::decode(wire.freeze()).unwrap() {
            SrtPacket::Handshake(hs) => {
                assert_eq!(hs.stream_id.as_deref(), Some("cam1"));
                assert_eq!(hs.extension_field, HS_EXT_HSREQ | HS_EXT_CONFIG);
                assert_eq!(
                    hs.srt_extension.unwrap().srt_flags,
                    SRT_LIVE_FLAGS
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn unsupported_control_and_truncated_handshake_errors() {
        let mut wire = BytesMut::new();
        write_control_header(&mut wire, 0x0009, 0, 0, 0, 0);
        assert_eq!(
            SrtPacket::decode(wire.freeze()),
            Err(SrtPacketError::UnsupportedControl(0x0009))
        );

        let mut short_hs = BytesMut::new();
        write_control_header(&mut short_hs, CTRL_HANDSHAKE, 0, 0, 0, 0);
        short_hs.put_u32(5);
        assert_eq!(
            SrtPacket::decode(short_hs.freeze()),
            Err(SrtPacketError::MalformedHandshake)
        );
    }

    #[test]
    fn parse_stream_id_obs_access_control() {
        let p = parse_stream_id("#!::r=live/cam1,m=publish").unwrap();
        assert_eq!(p.stream_path, "/live/cam1");
        assert_eq!(p.mode, SrtStreamMode::Publish);
        assert_eq!(p.token, None);
        assert_eq!(p.username, None);

        // Leading slash in resource is normalized away.
        let p = parse_stream_id("#!::r=/live/cam1,m=request,p=s3cret,u=alice").unwrap();
        assert_eq!(p, ParsedStreamId {
            stream_path: "/live/cam1".into(),
            mode: SrtStreamMode::Request,
            token: Some("s3cret".into()),
            username: Some("alice".into()),
        });

        // `m=play` maps to Request.
        let p = parse_stream_id("#!::r=live/playback,m=play").unwrap();
        assert_eq!(p.mode, SrtStreamMode::Request);

        // Token aliases: t=, token=, key=.
        for field in ["t=abc", "token=abc", "key=abc", "p=abc"] {
            let raw = format!("#!::r=live/cam1,m=publish,{field}");
            let p = parse_stream_id(&raw).unwrap();
            assert_eq!(p.token.as_deref(), Some("abc"), "field {field}");
        }

        // Query token embedded inside r=.
        let p = parse_stream_id("#!::r=live/cam1?token=qtok,m=publish").unwrap();
        assert_eq!(p.stream_path, "/live/cam1");
        assert_eq!(p.token.as_deref(), Some("qtok"));

        let p = parse_stream_id("#!::r=live/cam1?foo=1&key=qtok2,m=publish").unwrap();
        assert_eq!(p.stream_path, "/live/cam1");
        assert_eq!(p.token.as_deref(), Some("qtok2"));

        // Explicit token field wins over the resource query token.
        let p = parse_stream_id("#!::r=live/cam1?token=q,m=publish,p=explicit").unwrap();
        assert_eq!(p.token.as_deref(), Some("explicit"));

        // Unknown keys are ignored.
        let p = parse_stream_id("#!::r=live/cam1,m=publish,zzz=1").unwrap();
        assert_eq!(p.stream_path, "/live/cam1");
        assert_eq!(p.mode, SrtStreamMode::Publish);

        // Missing resource yields None.
        assert!(parse_stream_id("#!::m=publish").is_none());
        assert!(parse_stream_id("").is_none());
        assert!(parse_stream_id("   ").is_none());
    }

    #[test]
    fn parse_stream_id_shorthand_and_plain_paths() {
        let p = parse_stream_id("publish:live/cam1").unwrap();
        assert_eq!(p.stream_path, "/live/cam1");
        assert_eq!(p.mode, SrtStreamMode::Publish);

        let p = parse_stream_id("play:live/cam1").unwrap();
        assert_eq!(p.stream_path, "/live/cam1");
        assert_eq!(p.mode, SrtStreamMode::Request);

        let p = parse_stream_id("request:/live/cam1/").unwrap();
        assert_eq!(p.stream_path, "/live/cam1");
        assert_eq!(p.mode, SrtStreamMode::Request);

        let p = parse_stream_id("live/cam1").unwrap();
        assert_eq!(p.stream_path, "/live/cam1");
        assert_eq!(p.mode, SrtStreamMode::Auto);
        assert_eq!(p.token, None);

        let p = parse_stream_id("/live/cam1?token=abc").unwrap();
        assert_eq!(p.stream_path, "/live/cam1");
        assert_eq!(p.token.as_deref(), Some("abc"));
        assert_eq!(p.mode, SrtStreamMode::Auto);

        assert!(parse_stream_id("publish:").is_none());
        assert!(parse_stream_id("/").is_some());
    }

    #[test]
    fn format_stream_id_and_round_trip() {
        assert_eq!(
            format_stream_id("live/cam1", SrtStreamMode::Publish, None),
            "#!::r=live/cam1,m=publish"
        );
        assert_eq!(
            format_stream_id("/live/cam1/", SrtStreamMode::Request, None),
            "#!::r=live/cam1,m=request"
        );
        assert_eq!(
            format_stream_id("/live/cam1", SrtStreamMode::Publish, Some("tok")),
            "#!::r=live/cam1,m=publish,p=tok"
        );

        for (path, mode, token) in [
            ("/live/cam1", SrtStreamMode::Publish, None),
            ("live/cam2", SrtStreamMode::Request, Some("secret")),
            ("/a/b/c", SrtStreamMode::Publish, Some("t")),
        ] {
            let sid = format_stream_id(path, mode, token);
            let parsed = parse_stream_id(&sid).unwrap();
            assert_eq!(parsed.stream_path, normalize_stream_path(path));
            assert_eq!(
                parsed.mode,
                match mode {
                    SrtStreamMode::Auto => SrtStreamMode::Publish,
                    other => other,
                }
            );
            assert_eq!(parsed.token.as_deref(), token);
        }
    }
}
