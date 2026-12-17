//! Real-time ISO/IEC 13818-1 MPEG-TS demuxer and muxer for SRT.
//!
//! Supports H.264 (AVC), H.265 (HEVC / Enhanced RTMP `hvc1`), AAC (ADTS) and
//! Opus (Opus-in-MPEG-TS `0x7FE` access units). The muxer produces 188-byte TS
//! packets carrying FLV/Enhanced-RTMP-style frames so SRT streams interoperate
//! cleanly with the RTMP/RTSP bridges through [`crate::core::hub::StreamHub`].

use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;

use crate::core::media::{CodecKind, MediaKind, StreamDescriptor, TrackInfo};
use crate::protocols::rtmp::bridge::FlvFrame;
use crate::protocols::rtmp::flv::{
    build_avcc_from_sps_pps, build_hvcc_from_vps_sps_pps, build_opus_head, parse_aac_asc, parse_audio_tag,
    parse_avcc_sps_pps, parse_hvcc_vps_sps_pps, parse_opus_head, parse_video_tag,
};

// ---------------------------------------------------------------------------
// MPEG-TS constants
// ---------------------------------------------------------------------------

/// MPEG-TS packet size in bytes.
pub const TS_PACKET_SIZE: usize = 188;
/// MPEG-TS sync byte.
pub const TS_SYNC_BYTE: u8 = 0x47;
/// Program Association Table PID.
pub const PAT_PID: u16 = 0x0000;
/// Default Program Map Table PID.
pub const DEFAULT_PMT_PID: u16 = 0x1000;
/// Default video elementary stream PID.
pub const DEFAULT_VIDEO_PID: u16 = 0x0100;
/// Default audio elementary stream PID.
pub const DEFAULT_AUDIO_PID: u16 = 0x0101;
/// H.264 / AVC stream type.
pub const STREAM_TYPE_H264: u8 = 0x1B;
/// H.265 / HEVC stream type.
pub const STREAM_TYPE_H265: u8 = 0x24;
/// AAC (ADTS) stream type.
pub const STREAM_TYPE_AAC: u8 = 0x0F;
/// Private data stream type (used for Opus).
pub const STREAM_TYPE_PRIVATE: u8 = 0x06;

const AAC_SAMPLE_RATES: [u32; 13] = [
    96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000,
    7_350,
];

// ---------------------------------------------------------------------------
// CRC-32/MPEG-2
// ---------------------------------------------------------------------------

/// CRC-32/MPEG-2 (poly `0x04C11DB7`, init `0xFFFFFFFF`, no reflection,
/// xorout `0`). Used for PAT/PMT sections. Test vector: `b"123456789"` ->
/// `0x0376E6E7`.
pub fn crc32_mpeg2(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= (byte as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    }
    crc
}

// ---------------------------------------------------------------------------
// Shared codec helpers
// ---------------------------------------------------------------------------

/// Encode a signed CTS offset as a 3-byte big-endian two's complement value.
fn encode_cts24(cts: i32) -> [u8; 3] {
    let v = (cts as u32) & 0x00FF_FFFF;
    [(v >> 16) as u8, (v >> 8) as u8, v as u8]
}

/// Split an Annex-B byte stream (`00 00 01` / `00 00 00 01` start codes) into
/// NAL units without the start codes.
fn split_annexb(data: &[u8]) -> Vec<&[u8]> {
    let mut nalus = Vec::new();
    let mut i = 0usize;
    let mut start: Option<usize> = None;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                if let Some(s) = start {
                    if i > s {
                        nalus.push(&data[s..i]);
                    }
                }
                i += 3;
                start = Some(i);
                continue;
            }
            if i + 4 <= data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                if let Some(s) = start {
                    if i > s {
                        nalus.push(&data[s..i]);
                    }
                }
                i += 4;
                start = Some(i);
                continue;
            }
        }
        i += 1;
    }
    if let Some(s) = start {
        if data.len() > s {
            nalus.push(&data[s..]);
        }
    }
    nalus
}

/// Split 4-byte big-endian length-prefixed NAL units (FLV / Enhanced RTMP).
fn split_length_prefixed_nalus(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let len = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if len == 0 || pos + len > data.len() {
            break;
        }
        out.push(&data[pos..pos + len]);
        pos += len;
    }
    out
}

// ===========================================================================
// TsDemuxer
// ===========================================================================

/// A media event produced by [`TsDemuxer`]. `flv_payload` is a FLV / Enhanced
/// RTMP tag payload ready for the RTMP bridge or hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsEvent {
    Media {
        media_kind: MediaKind,
        codec: CodecKind,
        is_keyframe: bool,
        is_config: bool,
        dts_ms: u32,
        cts_offset: i32,
        flv_payload: Bytes,
        codec_config: Option<Vec<u8>>,
    },
}

#[derive(Debug, Clone)]
struct StreamInfo {
    codec: CodecKind,
    #[allow(dead_code)]
    media_kind: MediaKind,
    channels: u8,
}

#[derive(Default)]
struct PesAssembler {
    data: Vec<u8>,
    started: bool,
    parsed: bool,
    header_len: usize,
    stream_id: u8,
    pes_len: u16,
    pts: Option<u64>,
    dts: Option<u64>,
}

#[derive(Default)]
struct H264DemuxState {
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    last_avcc: Option<Vec<u8>>,
}

#[derive(Default)]
struct H265DemuxState {
    vps: Option<Vec<u8>>,
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    last_hvcc: Option<Vec<u8>>,
}

#[derive(Default)]
struct AacDemuxState {
    asc: Option<Vec<u8>>,
}

#[derive(Default)]
struct OpusDemuxState {
    head_emitted: bool,
}

enum EsDecoder {
    H264(H264DemuxState),
    H265(H265DemuxState),
    Aac(AacDemuxState),
    Opus(OpusDemuxState),
}

impl EsDecoder {
    fn from_codec(codec: &CodecKind) -> Self {
        match codec {
            CodecKind::H264 => EsDecoder::H264(H264DemuxState::default()),
            CodecKind::H265 => EsDecoder::H265(H265DemuxState::default()),
            CodecKind::Aac => EsDecoder::Aac(AacDemuxState::default()),
            _ => EsDecoder::Opus(OpusDemuxState::default()),
        }
    }

    fn matches(&self, codec: &CodecKind) -> bool {
        matches!(
            (self, codec),
            (EsDecoder::H264(_), CodecKind::H264)
                | (EsDecoder::H265(_), CodecKind::H265)
                | (EsDecoder::Aac(_), CodecKind::Aac)
                | (EsDecoder::Opus(_), CodecKind::Opus)
        )
    }
}

/// Real-time MPEG-TS demuxer producing FLV/Enhanced-RTMP media events.
#[derive(Default)]
pub struct TsDemuxer {
    pending: Vec<u8>,
    pmt_pid: Option<u16>,
    streams: HashMap<u16, StreamInfo>,
    assemblers: HashMap<u16, PesAssembler>,
    decoders: HashMap<u16, EsDecoder>,
    ts_base: Option<u64>,
}

impl TsDemuxer {
    /// Create a new demuxer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed arbitrary chunk-aligned TS bytes and collect all completed media
    /// events.
    pub fn push(&mut self, data: &[u8]) -> Vec<TsEvent> {
        let mut events = Vec::new();
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(data);

        let mut offset = 0usize;
        while buf.len() - offset >= TS_PACKET_SIZE {
            if buf[offset] != TS_SYNC_BYTE {
                match buf[offset + 1..].iter().position(|&b| b == TS_SYNC_BYTE) {
                    Some(rel) => {
                        offset += 1 + rel;
                        continue;
                    }
                    None => {
                        offset = buf.len();
                        break;
                    }
                }
            }
            // Verify the next packet boundary when two packets are available.
            if buf.len() - offset >= 2 * TS_PACKET_SIZE
                && buf[offset + TS_PACKET_SIZE] != TS_SYNC_BYTE
            {
                offset += 1;
                continue;
            }
            self.process_ts_packet(&buf[offset..offset + TS_PACKET_SIZE], &mut events);
            offset += TS_PACKET_SIZE;
        }

        if offset < buf.len() {
            self.pending = buf[offset..].to_vec();
        }
        events
    }

    fn process_ts_packet(&mut self, pkt: &[u8], events: &mut Vec<TsEvent>) {
        if pkt[0] != TS_SYNC_BYTE {
            return;
        }
        let pusi = (pkt[1] & 0x40) != 0;
        let pid = (((pkt[1] & 0x1F) as u16) << 8) | pkt[2] as u16;
        let afc = (pkt[3] >> 4) & 0x03;
        if afc == 0 || afc == 2 {
            return; // no payload
        }
        let mut pos = 4usize;
        if afc == 3 {
            let afl = pkt[4] as usize;
            pos = 5 + afl;
            if pos >= TS_PACKET_SIZE {
                return;
            }
        }
        let payload = &pkt[pos..];

        if pid == PAT_PID {
            self.parse_pat(payload, pusi);
        } else if Some(pid) == self.pmt_pid {
            self.parse_pmt(payload, pusi);
        } else {
            self.handle_es_payload(pid, payload, pusi, events);
        }
    }

    fn parse_pat(&mut self, payload: &[u8], pusi: bool) {
        let Some(section) = psi_section(payload, pusi) else {
            return;
        };
        if section.len() < 12 || section[0] != 0x00 {
            return;
        }
        let section_length = (((section[1] & 0x0F) as usize) << 8) | section[2] as usize;
        let total = 3 + section_length;
        if total > section.len() || section_length < 9 {
            return;
        }
        let entries_end = total - 4; // strip CRC
        let mut pos = 8usize;
        while pos + 4 <= entries_end {
            let program_number = u16::from_be_bytes([section[pos], section[pos + 1]]);
            let pid = (((section[pos + 2] & 0x1F) as u16) << 8) | section[pos + 3] as u16;
            if program_number != 0 {
                self.pmt_pid = Some(pid);
                break;
            }
            pos += 4;
        }
    }

    fn parse_pmt(&mut self, payload: &[u8], pusi: bool) {
        let Some(section) = psi_section(payload, pusi) else {
            return;
        };
        if section.len() < 16 || section[0] != 0x02 {
            return;
        }
        let section_length = (((section[1] & 0x0F) as usize) << 8) | section[2] as usize;
        let total = 3 + section_length;
        if total > section.len() || section_length < 13 {
            return;
        }
        let entries_end = total - 4;
        let program_info_len = (((section[10] & 0x0F) as usize) << 8) | section[11] as usize;
        let mut pos = 12 + program_info_len;
        while pos + 5 <= entries_end {
            let stream_type = section[pos];
            let pid = (((section[pos + 1] & 0x1F) as u16) << 8) | section[pos + 2] as u16;
            let es_info_len = (((section[pos + 3] & 0x0F) as usize) << 8) | section[pos + 4] as usize;
            let desc_start = pos + 5;
            let desc_end = desc_start + es_info_len;
            if desc_end > entries_end {
                break;
            }
            let descriptors = &section[desc_start..desc_end];
            if let Some((codec, media_kind, channels)) = classify_stream(stream_type, descriptors) {
                let info = StreamInfo {
                    codec: codec.clone(),
                    media_kind,
                    channels,
                };
                let replace_decoder = self
                    .decoders
                    .get(&pid)
                    .map(|d| !d.matches(&codec))
                    .unwrap_or(false);
                if replace_decoder {
                    self.decoders.remove(&pid);
                }
                self.streams.insert(pid, info);
            }
            pos = desc_end;
        }
    }

    fn handle_es_payload(&mut self, pid: u16, payload: &[u8], pusi: bool, events: &mut Vec<TsEvent>) {
        if !self.streams.contains_key(&pid) {
            return;
        }
        if pusi {
            self.flush_pes(pid, events);
            let mut asm = PesAssembler::default();
            asm.started = true;
            asm.data.extend_from_slice(payload);
            self.assemblers.insert(pid, asm);
        } else {
            let Some(asm) = self.assemblers.get_mut(&pid) else {
                return;
            };
            if !asm.started {
                return;
            }
            asm.data.extend_from_slice(payload);
        }

        let mut flush_now = false;
        let mut first_ts: Option<u64> = None;
        if let Some(asm) = self.assemblers.get_mut(&pid) {
            if !asm.parsed {
                if asm.data.len() >= 4 && &asm.data[0..3] != [0, 0, 1] {
                    asm.data.clear();
                    asm.started = false;
                    return;
                }
                if asm.data.len() >= 9 && parse_pes_header(asm) {
                    first_ts = asm.dts.or(asm.pts);
                }
            }
            if asm.parsed && asm.pes_len != 0 {
                let total = 6 + asm.pes_len as usize;
                if asm.data.len() >= total {
                    asm.data.truncate(total);
                    flush_now = true;
                }
            }
        }
        // Anchor the 90 kHz timestamp base to the first PES header *received*
        // so buffered video PES packets do not skew relative timestamps.
        if self.ts_base.is_none() {
            if let Some(ts) = first_ts {
                self.ts_base = Some(ts);
            }
        }
        if flush_now {
            self.flush_pes(pid, events);
        }
    }

    fn flush_pes(&mut self, pid: u16, events: &mut Vec<TsEvent>) {
        let Some(mut asm) = self.assemblers.remove(&pid) else {
            return;
        };
        if !asm.started || asm.data.is_empty() {
            return;
        }
        if !asm.parsed {
            if asm.data.len() >= 4 && &asm.data[0..3] == [0, 0, 1] {
                if !parse_pes_header(&mut asm) {
                    return;
                }
            } else {
                return;
            }
        }
        let Some(stream) = self.streams.get(&pid).cloned() else {
            return;
        };
        if asm.data.len() <= asm.header_len {
            return;
        }
        let payload = asm.data[asm.header_len..].to_vec();
        self.process_es(pid, &stream, &payload, asm.dts, asm.pts, events);
    }

    /// Flush any pending (unbounded-length) PES packets, e.g. at end of stream.
    pub fn flush(&mut self) -> Vec<TsEvent> {
        let mut events = Vec::new();
        let mut pids: Vec<u16> = self.assemblers.keys().copied().collect();
        pids.sort_unstable();
        for pid in pids {
            self.flush_pes(pid, &mut events);
        }
        events
    }

    fn process_es(
        &mut self,
        pid: u16,
        stream: &StreamInfo,
        payload: &[u8],
        dts: Option<u64>,
        pts: Option<u64>,
        events: &mut Vec<TsEvent>,
    ) {
        if payload.is_empty() {
            return;
        }
        let raw_dts = dts.or(pts);
        let base = match self.ts_base {
            Some(b) => b,
            None => {
                let b = raw_dts.unwrap_or(0);
                self.ts_base = Some(b);
                b
            }
        };
        let dts_ticks = raw_dts.map(|t| rel_diff90(t, base)).unwrap_or(0);
        let pts_ticks = pts.or(dts).map(|t| rel_diff90(t, base)).unwrap_or(dts_ticks);
        let dts_ms_i = dts_ticks / 90;
        let pts_ms_i = pts_ticks / 90;
        let dts_ms = dts_ms_i.max(0) as u32;
        let cts_offset = (pts_ms_i - dts_ms_i) as i32;

        let codec = stream.codec.clone();
        let needs_new = self
            .decoders
            .get(&pid)
            .map(|d| !d.matches(&codec))
            .unwrap_or(true);
        if needs_new {
            self.decoders.insert(pid, EsDecoder::from_codec(&codec));
        }
        let Some(decoder) = self.decoders.get_mut(&pid) else {
            return;
        };
        match decoder {
            EsDecoder::H264(state) => process_h264(state, payload, dts_ms, cts_offset, events),
            EsDecoder::H265(state) => process_h265(state, payload, dts_ms, cts_offset, events),
            EsDecoder::Aac(state) => process_aac(state, payload, dts_ms, events),
            EsDecoder::Opus(state) => process_opus(state, stream.channels, payload, dts_ms, events),
        }
    }
}

fn psi_section(payload: &[u8], pusi: bool) -> Option<&[u8]> {
    if pusi {
        let pointer = *payload.first()? as usize;
        payload.get(1 + pointer..)
    } else {
        Some(payload)
    }
}

fn classify_stream(stream_type: u8, descriptors: &[u8]) -> Option<(CodecKind, MediaKind, u8)> {
    match stream_type {
        STREAM_TYPE_H264 => Some((CodecKind::H264, MediaKind::Video, 0)),
        STREAM_TYPE_H265 => Some((CodecKind::H265, MediaKind::Video, 0)),
        STREAM_TYPE_AAC => Some((CodecKind::Aac, MediaKind::Audio, 2)),
        STREAM_TYPE_PRIVATE => {
            let mut is_opus = false;
            let mut channels = 2u8;
            let mut i = 0usize;
            while i + 2 <= descriptors.len() {
                let tag = descriptors[i];
                let len = descriptors[i + 1] as usize;
                let body_start = i + 2;
                let body_end = body_start + len;
                if body_end > descriptors.len() {
                    break;
                }
                let body = &descriptors[body_start..body_end];
                if tag == 0x05 && body.len() >= 4 && &body[0..4] == b"Opus" {
                    is_opus = true;
                } else if tag == 0x7F && body.len() >= 2 && body[0] == 0x80 {
                    channels = body[1].max(1);
                }
                i = body_end;
            }
            if is_opus {
                Some((CodecKind::Opus, MediaKind::Audio, channels))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_pes_header(asm: &mut PesAssembler) -> bool {
    let d = &asm.data;
    if d.len() < 9 {
        return false;
    }
    if d[0] != 0 || d[1] != 0 || d[2] != 1 {
        return false;
    }
    let flags = (d[7] >> 6) & 0x03;
    let hdr_len = d[8] as usize;
    let header_end = 9 + hdr_len;
    if d.len() < header_end {
        return false;
    }
    asm.stream_id = d[3];
    asm.pes_len = u16::from_be_bytes([d[4], d[5]]);
    if flags == 0x02 || flags == 0x03 {
        if hdr_len >= 5 {
            asm.pts = Some(decode_pes_ts(&d[9..14]));
        }
        if flags == 0x03 && hdr_len >= 10 {
            asm.dts = Some(decode_pes_ts(&d[14..19]));
        }
    }
    asm.header_len = header_end;
    asm.parsed = true;
    true
}

fn decode_pes_ts(b: &[u8]) -> u64 {
    ((((b[0] >> 1) & 0x07) as u64) << 30)
        | ((b[1] as u64) << 22)
        | ((((b[2] >> 1) & 0x7F) as u64) << 15)
        | ((b[3] as u64) << 7)
        | (((b[4] >> 1) & 0x7F) as u64)
}

/// Signed relative difference of two 33-bit 90 kHz timestamps.
fn rel_diff90(ts: u64, base: u64) -> i64 {
    let mask = 0x1_FFFF_FFFFu64;
    let ts = ts & mask;
    let base = base & mask;
    let diff = ts.wrapping_sub(base) & mask;
    if diff >= (1u64 << 32) {
        diff as i64 - (1i64 << 33)
    } else {
        diff as i64
    }
}

fn process_h264(
    state: &mut H264DemuxState,
    payload: &[u8],
    dts_ms: u32,
    cts_offset: i32,
    events: &mut Vec<TsEvent>,
) {
    let nalus = split_annexb(payload);
    let mut coded: Vec<&[u8]> = Vec::new();
    let mut keyframe = false;
    for nal in nalus {
        let Some(&first) = nal.first() else {
            continue;
        };
        match first & 0x1F {
            7 => state.sps = Some(nal.to_vec()),
            8 => state.pps = Some(nal.to_vec()),
            9 => {}
            t => {
                if t == 5 {
                    keyframe = true;
                }
                coded.push(nal);
            }
        }
    }

    if let (Some(sps), Some(pps)) = (&state.sps, &state.pps) {
        if let Some(avcc) = build_avcc_from_sps_pps(&[sps.as_slice()], &[pps.as_slice()]) {
            if state.last_avcc.as_deref() != Some(avcc.as_slice()) {
                let mut flv = Vec::with_capacity(5 + avcc.len());
                flv.extend_from_slice(&[0x17, 0x00, 0x00, 0x00, 0x00]);
                flv.extend_from_slice(&avcc);
                events.push(TsEvent::Media {
                    media_kind: MediaKind::Video,
                    codec: CodecKind::H264,
                    is_keyframe: true,
                    is_config: true,
                    dts_ms,
                    cts_offset: 0,
                    flv_payload: Bytes::from(flv),
                    codec_config: Some(avcc.clone()),
                });
                state.last_avcc = Some(avcc);
            }
        }
    }

    if coded.is_empty() {
        return;
    }
    let mut flv = Vec::new();
    flv.push(if keyframe { 0x17 } else { 0x27 });
    flv.push(0x01);
    flv.extend_from_slice(&encode_cts24(cts_offset));
    for nal in &coded {
        flv.extend_from_slice(&(nal.len() as u32).to_be_bytes());
        flv.extend_from_slice(nal);
    }
    events.push(TsEvent::Media {
        media_kind: MediaKind::Video,
        codec: CodecKind::H264,
        is_keyframe: keyframe,
        is_config: false,
        dts_ms,
        cts_offset,
        flv_payload: Bytes::from(flv),
        codec_config: None,
    });
}

fn process_h265(
    state: &mut H265DemuxState,
    payload: &[u8],
    dts_ms: u32,
    cts_offset: i32,
    events: &mut Vec<TsEvent>,
) {
    let nalus = split_annexb(payload);
    let mut coded: Vec<&[u8]> = Vec::new();
    let mut keyframe = false;
    for nal in nalus {
        let Some(&b0) = nal.first() else {
            continue;
        };
        let nal_type = (b0 >> 1) & 0x3F;
        match nal_type {
            32 => state.vps = Some(nal.to_vec()),
            33 => state.sps = Some(nal.to_vec()),
            34 => state.pps = Some(nal.to_vec()),
            35 => {}
            t => {
                if (16..=21).contains(&t) {
                    keyframe = true;
                }
                coded.push(nal);
            }
        }
    }

    let mut vps_list: Vec<&[u8]> = Vec::new();
    let mut sps_list: Vec<&[u8]> = Vec::new();
    let mut pps_list: Vec<&[u8]> = Vec::new();
    if let Some(v) = &state.vps {
        vps_list.push(v.as_slice());
    }
    if let Some(s) = &state.sps {
        sps_list.push(s.as_slice());
    }
    if let Some(p) = &state.pps {
        pps_list.push(p.as_slice());
    }
    if !vps_list.is_empty() || !sps_list.is_empty() || !pps_list.is_empty() {
        if let Some(hvcc) = build_hvcc_from_vps_sps_pps(&vps_list, &sps_list, &pps_list) {
            if state.last_hvcc.as_deref() != Some(hvcc.as_slice()) {
                let mut flv = Vec::with_capacity(5 + hvcc.len());
                flv.extend_from_slice(&[0x90, b'h', b'v', b'c', b'1']);
                flv.extend_from_slice(&hvcc);
                events.push(TsEvent::Media {
                    media_kind: MediaKind::Video,
                    codec: CodecKind::H265,
                    is_keyframe: true,
                    is_config: true,
                    dts_ms,
                    cts_offset: 0,
                    flv_payload: Bytes::from(flv),
                    codec_config: Some(hvcc.clone()),
                });
                state.last_hvcc = Some(hvcc);
            }
        }
    }

    if coded.is_empty() {
        return;
    }
    let frame_type = if keyframe { 1u8 } else { 2u8 };
    let mut flv = Vec::new();
    if cts_offset == 0 {
        flv.push(0x80 | (frame_type << 4) | 3); // CodedFramesX
        flv.extend_from_slice(b"hvc1");
    } else {
        flv.push(0x80 | (frame_type << 4) | 1); // CodedFrames
        flv.extend_from_slice(b"hvc1");
        flv.extend_from_slice(&encode_cts24(cts_offset));
    }
    for nal in &coded {
        flv.extend_from_slice(&(nal.len() as u32).to_be_bytes());
        flv.extend_from_slice(nal);
    }
    events.push(TsEvent::Media {
        media_kind: MediaKind::Video,
        codec: CodecKind::H265,
        is_keyframe: keyframe,
        is_config: false,
        dts_ms,
        cts_offset,
        flv_payload: Bytes::from(flv),
        codec_config: None,
    });
}

fn process_aac(state: &mut AacDemuxState, payload: &[u8], dts_ms: u32, events: &mut Vec<TsEvent>) {
    let mut pos = 0usize;
    let mut frame_ts = dts_ms;
    while pos + 7 <= payload.len() {
        if payload[pos] != 0xFF || (payload[pos + 1] & 0xF0) != 0xF0 {
            pos += 1;
            continue;
        }
        let b1 = payload[pos + 1];
        let b2 = payload[pos + 2];
        let b3 = payload[pos + 3];
        let b4 = payload[pos + 4];
        let b5 = payload[pos + 5];
        let profile = (b2 >> 6) & 0x03;
        let freq_index = (b2 >> 2) & 0x0F;
        let channel_cfg = ((b2 & 0x01) << 2) | ((b3 >> 6) & 0x03);
        let frame_len = (((b3 & 0x03) as usize) << 11)
            | ((b4 as usize) << 3)
            | (((b5 >> 5) & 0x07) as usize);
        let header_len = if b1 & 0x01 != 0 { 7 } else { 9 };
        if frame_len < header_len || pos + frame_len > payload.len() {
            break;
        }
        let raw = &payload[pos + header_len..pos + frame_len];

        let object_type = profile + 1;
        let asc = [
            (object_type << 3) | (freq_index >> 1),
            ((freq_index & 1) << 7) | ((channel_cfg & 0x0F) << 3),
        ];
        if state.asc.as_deref() != Some(&asc[..]) {
            let flv = vec![0xAF, 0x00, asc[0], asc[1]];
            events.push(TsEvent::Media {
                media_kind: MediaKind::Audio,
                codec: CodecKind::Aac,
                is_keyframe: false,
                is_config: true,
                dts_ms: frame_ts,
                cts_offset: 0,
                flv_payload: Bytes::from(flv),
                codec_config: Some(asc.to_vec()),
            });
            state.asc = Some(asc.to_vec());
        }

        let mut flv = Vec::with_capacity(2 + raw.len());
        flv.extend_from_slice(&[0xAF, 0x01]);
        flv.extend_from_slice(raw);
        events.push(TsEvent::Media {
            media_kind: MediaKind::Audio,
            codec: CodecKind::Aac,
            is_keyframe: false,
            is_config: false,
            dts_ms: frame_ts,
            cts_offset: 0,
            flv_payload: Bytes::from(flv),
            codec_config: None,
        });

        let sample_rate = AAC_SAMPLE_RATES
            .get(freq_index as usize)
            .copied()
            .unwrap_or(44_100);
        let step = if sample_rate > 0 {
            (1024u64 * 1000 / sample_rate as u64) as u32
        } else {
            23
        };
        frame_ts = frame_ts.wrapping_add(step);
        pos += frame_len;
    }
}

fn read_var_size(data: &[u8], pos: &mut usize) -> Option<usize> {
    let mut size = 0usize;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        size = size.checked_add(b as usize)?;
        if b != 0xFF {
            break;
        }
    }
    Some(size)
}

fn process_opus(
    state: &mut OpusDemuxState,
    channels: u8,
    payload: &[u8],
    dts_ms: u32,
    events: &mut Vec<TsEvent>,
) {
    let mut pos = 0usize;
    while pos + 2 <= payload.len() {
        if payload[pos] != 0x7F || (payload[pos + 1] & 0xE0) != 0xE0 {
            break;
        }
        let flags = payload[pos + 1];
        pos += 2;
        if flags & 0x10 != 0 {
            if pos + 2 > payload.len() {
                break;
            }
            pos += 2;
        }
        if flags & 0x08 != 0 {
            if pos + 2 > payload.len() {
                break;
            }
            pos += 2;
        }
        if flags & 0x04 != 0 {
            let Some(&len) = payload.get(pos) else {
                break;
            };
            pos += 1;
            let len = len as usize;
            if pos + len > payload.len() {
                break;
            }
            pos += len;
        }
        let Some(size) = read_var_size(payload, &mut pos) else {
            break;
        };
        if pos + size > payload.len() {
            break;
        }
        let raw = &payload[pos..pos + size];
        pos += size;

        if !state.head_emitted {
            let head = build_opus_head(channels.max(1), 48_000);
            let mut flv = Vec::with_capacity(5 + head.len());
            flv.extend_from_slice(&[0x90, b'O', b'p', b'u', b's']);
            flv.extend_from_slice(&head);
            events.push(TsEvent::Media {
                media_kind: MediaKind::Audio,
                codec: CodecKind::Opus,
                is_keyframe: false,
                is_config: true,
                dts_ms,
                cts_offset: 0,
                flv_payload: Bytes::from(flv),
                codec_config: Some(head),
            });
            state.head_emitted = true;
        }

        let mut flv = Vec::with_capacity(5 + raw.len());
        flv.extend_from_slice(&[0x91, b'O', b'p', b'u', b's']);
        flv.extend_from_slice(raw);
        events.push(TsEvent::Media {
            media_kind: MediaKind::Audio,
            codec: CodecKind::Opus,
            is_keyframe: false,
            is_config: false,
            dts_ms,
            cts_offset: 0,
            flv_payload: Bytes::from(flv),
            codec_config: None,
        });
    }
}

// ===========================================================================
// TsMuxer
// ===========================================================================

#[derive(Debug, Clone, Copy)]
struct AacMuxConfig {
    object_type: u8,
    sample_rate: u32,
    channels: u8,
}

impl Default for AacMuxConfig {
    fn default() -> Self {
        Self {
            object_type: 2,
            sample_rate: 44_100,
            channels: 2,
        }
    }
}

/// MPEG-TS muxer converting FLV / Enhanced RTMP frames into 188-byte TS
/// packets for SRT transmission.
pub struct TsMuxer {
    has_video: bool,
    video_codec: Option<CodecKind>,
    video_pid: u16,
    vps: Vec<Vec<u8>>,
    sps: Vec<Vec<u8>>,
    pps: Vec<Vec<u8>>,
    has_audio: bool,
    audio_codec: Option<CodecKind>,
    audio_pid: u16,
    pmt_pid: u16,
    aac: Option<AacMuxConfig>,
    opus_channels: u8,
    pat_cc: u8,
    pmt_cc: u8,
    video_cc: u8,
    audio_cc: u8,
    psi_sent: bool,
}

impl TsMuxer {
    /// Initialize the muxer from a stream descriptor, discovering H.264/H.265
    /// video and AAC/Opus audio codecs plus their parameter sets.
    pub fn new(descriptor: &StreamDescriptor) -> Self {
        let mut muxer = Self {
            has_video: false,
            video_codec: None,
            video_pid: DEFAULT_VIDEO_PID,
            vps: Vec::new(),
            sps: Vec::new(),
            pps: Vec::new(),
            has_audio: false,
            audio_codec: None,
            audio_pid: DEFAULT_AUDIO_PID,
            pmt_pid: DEFAULT_PMT_PID,
            aac: None,
            opus_channels: 2,
            pat_cc: 0,
            pmt_cc: 0,
            video_cc: 0,
            audio_cc: 0,
            psi_sent: false,
        };

        for track in &descriptor.tracks {
            if track.media_kind == MediaKind::Video && !muxer.has_video {
                match track.codec {
                    CodecKind::H264 => {
                        let (sps, pps) = h264_params_from_track(track);
                        muxer.sps = sps;
                        muxer.pps = pps;
                        muxer.video_codec = Some(CodecKind::H264);
                        muxer.has_video = true;
                    }
                    CodecKind::H265 => {
                        let (vps, sps, pps) = h265_params_from_track(track);
                        muxer.vps = vps;
                        muxer.sps = sps;
                        muxer.pps = pps;
                        muxer.video_codec = Some(CodecKind::H265);
                        muxer.has_video = true;
                    }
                    _ => {}
                }
            } else if track.media_kind == MediaKind::Audio && !muxer.has_audio {
                match track.codec {
                    CodecKind::Aac => {
                        muxer.aac = Some(aac_config_from_track(track));
                        muxer.audio_codec = Some(CodecKind::Aac);
                        muxer.has_audio = true;
                    }
                    CodecKind::Opus => {
                        muxer.opus_channels = opus_channels_from_track(track);
                        muxer.audio_codec = Some(CodecKind::Opus);
                        muxer.has_audio = true;
                    }
                    _ => {}
                }
            }
        }

        muxer
    }

    /// Mux one FLV/Enhanced-RTMP frame into TS packets (always a multiple of
    /// 188 bytes). PAT + PMT precede the first frame and every video keyframe.
    pub fn mux_frame(&mut self, frame: &FlvFrame) -> Vec<u8> {
        let mut out = Vec::new();
        let need_psi =
            !self.psi_sent || (frame.is_video && frame.is_keyframe && !frame.is_config);
        if need_psi {
            self.emit_psi(&mut out);
            self.psi_sent = true;
        }
        if frame.is_video {
            self.mux_video_frame(frame, &mut out);
        } else {
            self.mux_audio_frame(frame, &mut out);
        }
        out
    }

    fn emit_psi(&mut self, out: &mut Vec<u8>) {
        let pat = self.build_pat_section();
        out.extend_from_slice(&packetize_psi(PAT_PID, self.pat_cc, &pat));
        self.pat_cc = (self.pat_cc + 1) & 0x0F;

        let pmt = self.build_pmt_section();
        out.extend_from_slice(&packetize_psi(self.pmt_pid, self.pmt_cc, &pmt));
        self.pmt_cc = (self.pmt_cc + 1) & 0x0F;
    }

    fn build_pat_section(&self) -> Vec<u8> {
        let mut section = Vec::with_capacity(16);
        section.push(0x00); // table_id
        section.extend_from_slice(&[0xB0, 0x0D]); // section_syntax_indicator + length 13
        section.extend_from_slice(&0x0001u16.to_be_bytes()); // transport_stream_id
        section.push(0xC1); // version 0, current_next 1
        section.push(0x00);
        section.push(0x00);
        section.extend_from_slice(&0x0001u16.to_be_bytes()); // program_number
        section.push(0xE0 | (((self.pmt_pid >> 8) as u8) & 0x1F));
        section.push(self.pmt_pid as u8);
        let crc = crc32_mpeg2(&section);
        section.extend_from_slice(&crc.to_be_bytes());
        section
    }

    fn build_pmt_section(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0001u16.to_be_bytes()); // program_number
        body.push(0xC1);
        body.push(0x00);
        body.push(0x00);
        let pcr_pid = if self.has_video {
            self.video_pid
        } else if self.has_audio {
            self.audio_pid
        } else {
            0x1FFF
        };
        body.push(0xE0 | (((pcr_pid >> 8) as u8) & 0x1F));
        body.push(pcr_pid as u8);
        body.extend_from_slice(&[0xF0, 0x00]); // program_info_length = 0

        if self.has_video {
            let stream_type = match self.video_codec {
                Some(CodecKind::H265) => STREAM_TYPE_H265,
                _ => STREAM_TYPE_H264,
            };
            body.push(stream_type);
            body.push(0xE0 | (((self.video_pid >> 8) as u8) & 0x1F));
            body.push(self.video_pid as u8);
            body.extend_from_slice(&[0xF0, 0x00]);
        }

        if self.has_audio {
            let (stream_type, descs): (u8, Vec<u8>) = match self.audio_codec {
                Some(CodecKind::Opus) => (
                    STREAM_TYPE_PRIVATE,
                    vec![
                        0x05,
                        0x04,
                        b'O',
                        b'p',
                        b'u',
                        b's',
                        0x7F,
                        0x02,
                        0x80,
                        self.opus_channels.max(1),
                    ],
                ),
                _ => (STREAM_TYPE_AAC, Vec::new()),
            };
            body.push(stream_type);
            body.push(0xE0 | (((self.audio_pid >> 8) as u8) & 0x1F));
            body.push(self.audio_pid as u8);
            let es_len = descs.len();
            body.push(0xF0 | (((es_len >> 8) as u8) & 0x0F));
            body.push(es_len as u8);
            body.extend_from_slice(&descs);
        }

        let section_length = body.len() + 4; // + CRC
        let mut section = Vec::with_capacity(3 + section_length);
        section.push(0x02);
        section.push(0xB0 | (((section_length >> 8) as u8) & 0x0F));
        section.push(section_length as u8);
        section.extend_from_slice(&body);
        let crc = crc32_mpeg2(&section);
        section.extend_from_slice(&crc.to_be_bytes());
        section
    }

    fn mux_video_frame(&mut self, frame: &FlvFrame, out: &mut Vec<u8>) {
        let Some(info) = parse_video_tag(&frame.payload) else {
            return;
        };
        let data = info.data(&frame.payload);
        let keyframe = frame.is_keyframe || info.is_keyframe;
        match info.codec {
            CodecKind::H264 => {
                if info.is_config {
                    if let Some((sps, pps, _)) = parse_avcc_sps_pps(data) {
                        self.sps = sps;
                        self.pps = pps;
                    }
                    return;
                }
                let nalus = split_length_prefixed_nalus(data);
                if nalus.is_empty() {
                    return;
                }
                let mut es = Vec::new();
                es.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]); // AUD
                if keyframe {
                    for nal in &self.sps {
                        append_annexb(&mut es, nal);
                    }
                    for nal in &self.pps {
                        append_annexb(&mut es, nal);
                    }
                }
                for nal in &nalus {
                    append_annexb(&mut es, nal);
                }
                self.emit_video_pes(&es, frame.timestamp_ms, info.cts_offset, keyframe, out);
            }
            CodecKind::H265 => {
                if info.is_config {
                    if let Some((vps, sps, pps, _)) = parse_hvcc_vps_sps_pps(data) {
                        self.vps = vps;
                        self.sps = sps;
                        self.pps = pps;
                    }
                    return;
                }
                let nalus = split_length_prefixed_nalus(data);
                if nalus.is_empty() {
                    return;
                }
                let mut es = Vec::new();
                es.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x46, 0x01, 0x50]); // AUD
                if keyframe {
                    for nal in &self.vps {
                        append_annexb(&mut es, nal);
                    }
                    for nal in &self.sps {
                        append_annexb(&mut es, nal);
                    }
                    for nal in &self.pps {
                        append_annexb(&mut es, nal);
                    }
                }
                for nal in &nalus {
                    append_annexb(&mut es, nal);
                }
                self.emit_video_pes(&es, frame.timestamp_ms, info.cts_offset, keyframe, out);
            }
            _ => {}
        }
    }

    fn emit_video_pes(
        &mut self,
        es: &[u8],
        timestamp_ms: u32,
        cts_offset: i32,
        keyframe: bool,
        out: &mut Vec<u8>,
    ) {
        let mask = 0x1_FFFF_FFFFu64;
        let dts_ticks = ((timestamp_ms as u64).wrapping_mul(90)) & mask;
        let pts_ms = (timestamp_ms as i64 + cts_offset as i64).max(0) as u64;
        let pts_ticks = (pts_ms.wrapping_mul(90)) & mask;
        let pes = if cts_offset != 0 {
            build_pes(0xE0, es, Some(pts_ticks), Some(dts_ticks), false)
        } else {
            build_pes(0xE0, es, Some(dts_ticks), None, false)
        };
        let pcr = if keyframe { Some(dts_ticks) } else { None };
        out.extend_from_slice(&packetize_pes(self.video_pid, &mut self.video_cc, &pes, pcr));
    }

    fn mux_audio_frame(&mut self, frame: &FlvFrame, out: &mut Vec<u8>) {
        let Some(info) = parse_audio_tag(&frame.payload) else {
            return;
        };
        let data = info.data(&frame.payload);
        match info.codec {
            CodecKind::Aac => {
                if info.is_config {
                    if let Some(parsed) = parse_aac_asc(data) {
                        let mut cfg = self.aac.unwrap_or_default();
                        if parsed.object_type >= 1 {
                            cfg.object_type = parsed.object_type.clamp(1, 4);
                        }
                        if parsed.sample_rate > 0 {
                            cfg.sample_rate = parsed.sample_rate;
                        }
                        if (1..=6).contains(&parsed.channels) {
                            cfg.channels = parsed.channels;
                        }
                        self.aac = Some(cfg);
                    }
                    return;
                }
                if data.is_empty() {
                    return;
                }
                let cfg = self.aac.unwrap_or_default();
                let freq_index = aac_freq_index(cfg.sample_rate);
                let adts =
                    build_adts_header(cfg.object_type, freq_index, cfg.channels, 7 + data.len());
                let mut es = Vec::with_capacity(7 + data.len());
                es.extend_from_slice(&adts);
                es.extend_from_slice(data);
                let pts_ticks = ((frame.timestamp_ms as u64).wrapping_mul(90)) & 0x1_FFFF_FFFF;
                let pes = build_pes(0xC0, &es, Some(pts_ticks), None, true);
                out.extend_from_slice(&packetize_pes(
                    self.audio_pid,
                    &mut self.audio_cc,
                    &pes,
                    None,
                ));
            }
            CodecKind::Opus => {
                if info.is_enhanced {
                    match info.packet_type {
                        // SequenceStart: remember the channel count.
                        0 => {
                            if let Some(head) = parse_opus_head(data) {
                                self.opus_channels = head.channels.max(1);
                            }
                            return;
                        }
                        // CodedFrames: raw payload below.
                        1 => {}
                        // SequenceEnd (2) / MultichannelConfig (4): skip.
                        _ => return,
                    }
                }
                if data.is_empty() {
                    return;
                }
                let au = build_opus_au(data);
                let pts_ticks = ((frame.timestamp_ms as u64).wrapping_mul(90)) & 0x1_FFFF_FFFF;
                let pes = build_pes(0xBD, &au, Some(pts_ticks), None, true);
                out.extend_from_slice(&packetize_pes(
                    self.audio_pid,
                    &mut self.audio_cc,
                    &pes,
                    None,
                ));
            }
            _ => {}
        }
    }
}

fn fmtp_lookup<'a>(fmtp: &'a str, key: &str) -> Option<&'a str> {
    for part in fmtp.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn decode_base64_list(value: &str) -> Vec<Vec<u8>> {
    value
        .split(',')
        .filter_map(|part| STANDARD.decode(part.trim()).ok())
        .filter(|bytes| !bytes.is_empty())
        .collect()
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    let value = value.trim();
    if value.is_empty() || value.len() % 2 != 0 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(value.len() / 2);
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

fn h264_params_from_track(track: &TrackInfo) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    if let Some(config) = &track.codec_config {
        if let Some((sps, pps, _)) = parse_avcc_sps_pps(config) {
            if !sps.is_empty() && !pps.is_empty() {
                return (sps, pps);
            }
        }
    }
    if let Some(fmtp) = &track.fmtp {
        if let Some(value) = fmtp_lookup(fmtp, "sprop-parameter-sets") {
            let mut sps = Vec::new();
            let mut pps = Vec::new();
            for nal in decode_base64_list(value) {
                if let Some(&b) = nal.first() {
                    match b & 0x1F {
                        7 => sps.push(nal),
                        8 => pps.push(nal),
                        _ => {}
                    }
                }
            }
            if !sps.is_empty() && !pps.is_empty() {
                return (sps, pps);
            }
        }
    }
    (Vec::new(), Vec::new())
}

fn h265_params_from_track(track: &TrackInfo) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    if let Some(config) = &track.codec_config {
        if let Some((vps, sps, pps, _)) = parse_hvcc_vps_sps_pps(config) {
            if !vps.is_empty() || !sps.is_empty() || !pps.is_empty() {
                return (vps, sps, pps);
            }
        }
    }
    let mut vps = Vec::new();
    let mut sps = Vec::new();
    let mut pps = Vec::new();
    if let Some(fmtp) = &track.fmtp {
        if let Some(value) = fmtp_lookup(fmtp, "sprop-vps") {
            vps = decode_base64_list(value);
        }
        if let Some(value) = fmtp_lookup(fmtp, "sprop-sps") {
            sps = decode_base64_list(value);
        }
        if let Some(value) = fmtp_lookup(fmtp, "sprop-pps") {
            pps = decode_base64_list(value);
        }
    }
    (vps, sps, pps)
}

fn aac_config_from_track(track: &TrackInfo) -> AacMuxConfig {
    let mut cfg = AacMuxConfig::default();
    if AAC_SAMPLE_RATES.contains(&track.clock_rate) {
        cfg.sample_rate = track.clock_rate;
    }
    if let Some(ch) = track.channels {
        if (1..=6).contains(&ch) {
            cfg.channels = ch;
        }
    }

    let mut asc: Option<Vec<u8>> = None;
    if let Some(config) = &track.codec_config {
        if parse_aac_asc(config).is_some() {
            asc = Some(config.clone());
        }
    }
    if asc.is_none() {
        if let Some(fmtp) = &track.fmtp {
            if let Some(hex) = fmtp_lookup(fmtp, "config") {
                if let Some(bytes) = decode_hex(hex) {
                    if parse_aac_asc(&bytes).is_some() {
                        asc = Some(bytes);
                    }
                }
            }
        }
    }
    if let Some(bytes) = asc {
        if let Some(parsed) = parse_aac_asc(&bytes) {
            if parsed.object_type >= 1 {
                cfg.object_type = parsed.object_type.clamp(1, 4);
            }
            if parsed.sample_rate > 0 && AAC_SAMPLE_RATES.contains(&parsed.sample_rate) {
                cfg.sample_rate = parsed.sample_rate;
            }
            if (1..=6).contains(&parsed.channels) {
                cfg.channels = parsed.channels;
            }
        }
    }
    cfg
}

fn opus_channels_from_track(track: &TrackInfo) -> u8 {
    if let Some(config) = &track.codec_config {
        if let Some(parsed) = parse_opus_head(config) {
            return parsed.channels.max(1);
        }
    }
    if let Some(ch) = track.channels {
        if ch > 0 {
            return ch;
        }
    }
    2
}

fn aac_freq_index(rate: u32) -> u8 {
    AAC_SAMPLE_RATES
        .iter()
        .position(|&r| r == rate)
        .map(|i| i as u8)
        .unwrap_or(4) // 44100 Hz
}

fn build_adts_header(
    object_type: u8,
    freq_index: u8,
    channels: u8,
    frame_len: usize,
) -> [u8; 7] {
    let frame_len = frame_len.min(0x1FFF);
    let profile = object_type.saturating_sub(1) & 0x03;
    let chan = channels & 0x07;
    [
        0xFF,
        0xF1, // MPEG-4, layer 0, no CRC
        (profile << 6) | ((freq_index & 0x0F) << 2) | ((chan >> 2) & 0x01),
        ((chan & 0x03) << 6) | (((frame_len >> 11) & 0x03) as u8),
        ((frame_len >> 3) & 0xFF) as u8,
        (((frame_len & 0x07) as u8) << 5) | 0x1F,
        0xFC,
    ]
}

fn build_opus_au(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + raw.len());
    out.push(0x7F);
    out.push(0xE0);
    let mut size = raw.len();
    while size >= 0xFF {
        out.push(0xFF);
        size -= 0xFF;
    }
    out.push(size as u8);
    out.extend_from_slice(raw);
    out
}

fn append_annexb(out: &mut Vec<u8>, nal: &[u8]) {
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    out.extend_from_slice(nal);
}

fn encode_pes_ts(ts: u64, prefix: u8) -> [u8; 5] {
    let b0 = ((prefix & 0x0F) << 4) | ((((ts >> 30) & 0x07) as u8) << 1) | 0x01;
    let b1 = ((ts >> 22) & 0xFF) as u8;
    let b2 = ((((ts >> 15) & 0x7F) as u8) << 1) | 0x01;
    let b3 = ((ts >> 7) & 0xFF) as u8;
    let b4 = (((ts & 0x7F) as u8) << 1) | 0x01;
    [b0, b1, b2, b3, b4]
}

fn build_pes(
    stream_id: u8,
    payload: &[u8],
    pts_90k: Option<u64>,
    dts_90k: Option<u64>,
    exact_length: bool,
) -> Vec<u8> {
    let mask = 0x1_FFFF_FFFFu64;
    let pts = pts_90k.map(|v| v & mask);
    let dts = dts_90k.map(|v| v & mask);
    let write_dts = pts.is_some() && dts.is_some();
    let header_data_len = if write_dts {
        10
    } else if pts.is_some() {
        5
    } else {
        0
    };

    let mut out = Vec::with_capacity(14 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x01, stream_id]);
    let pes_len = if exact_length && 3 + header_data_len + payload.len() <= u16::MAX as usize {
        (3 + header_data_len + payload.len()) as u16
    } else {
        0
    };
    out.extend_from_slice(&pes_len.to_be_bytes());
    out.push(0x80); // '10' marker + no scrambling/flags
    let flags = match (pts.is_some(), write_dts) {
        (true, true) => 0xC0,
        (true, false) => 0x80,
        _ => 0x00,
    };
    out.push(flags);
    out.push(header_data_len as u8);
    if let Some(p) = pts {
        let prefix = if write_dts { 0x30 } else { 0x20 };
        out.extend_from_slice(&encode_pes_ts(p, prefix));
    }
    if write_dts {
        if let Some(d) = dts {
            out.extend_from_slice(&encode_pes_ts(d, 0x10));
        }
    }
    out.extend_from_slice(payload);
    out
}

fn packetize_psi(pid: u16, cc: u8, section: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0xFFu8; TS_PACKET_SIZE];
    pkt[0] = TS_SYNC_BYTE;
    pkt[1] = 0x40 | (((pid >> 8) as u8) & 0x1F);
    pkt[2] = pid as u8;
    pkt[3] = 0x10 | (cc & 0x0F);
    pkt[4] = 0x00; // pointer_field
    let take = section.len().min(TS_PACKET_SIZE - 5);
    pkt[5..5 + take].copy_from_slice(&section[..take]);
    pkt
}

fn packetize_pes(pid: u16, cc: &mut u8, pes: &[u8], pcr_90k: Option<u64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(pes.len() + TS_PACKET_SIZE * 2);
    let mut offset = 0usize;
    let mut first = true;
    while offset < pes.len() {
        let mut pkt = vec![0xFFu8; TS_PACKET_SIZE];
        pkt[0] = TS_SYNC_BYTE;
        pkt[1] = (if first { 0x40 } else { 0 }) | (((pid >> 8) as u8) & 0x1F);
        pkt[2] = pid as u8;

        let remaining = pes.len() - offset;
        let pcr = if first { pcr_90k } else { None };
        let (payload_start, take) = if let Some(pcr_val) = pcr {
            let max_payload = 183 - 7;
            let take = remaining.min(max_payload);
            let af_len = 183 - take;
            pkt[3] = 0x30 | (*cc & 0x0F);
            pkt[4] = af_len as u8;
            pkt[5] = 0x10; // PCR_flag
            let base = pcr_val & 0x1_FFFF_FFFF;
            pkt[6] = (base >> 25) as u8;
            pkt[7] = (base >> 17) as u8;
            pkt[8] = (base >> 9) as u8;
            pkt[9] = (base >> 1) as u8;
            pkt[10] = (((base & 1) as u8) << 7) | 0x7E;
            pkt[11] = 0x00; // PCR extension
            (5 + af_len, take)
        } else if remaining >= 184 {
            pkt[3] = 0x10 | (*cc & 0x0F);
            (4, 184)
        } else {
            let af_len = 183 - remaining;
            pkt[3] = 0x30 | (*cc & 0x0F);
            pkt[4] = af_len as u8;
            if af_len >= 1 {
                pkt[5] = 0x00; // adaptation flags: no PCR/OPCR
            }
            (5 + af_len, remaining)
        };

        pkt[payload_start..payload_start + take]
            .copy_from_slice(&pes[offset..offset + take]);
        *cc = (*cc + 1) & 0x0F;
        out.extend_from_slice(&pkt);
        offset += take;
        first = false;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::media::{ProtocolKind, TrackInfo};
    use crate::protocols::rtmp::flv::{build_aac_track, build_h264_track, build_h265_track};

    fn descriptor(tracks: Vec<TrackInfo>) -> StreamDescriptor {
        StreamDescriptor {
            stream_path: "/live/srtcam".to_string(),
            ingest_protocol: ProtocolKind::Srt,
            raw_sdp: None,
            tracks,
            rtmp_metadata: None,
            created_at_unix_ms: 0,
        }
    }

    fn frame(
        is_video: bool,
        is_config: bool,
        is_keyframe: bool,
        ts: u32,
        payload: Vec<u8>,
    ) -> FlvFrame {
        FlvFrame {
            is_video,
            is_config,
            is_keyframe,
            timestamp_ms: ts,
            payload: Bytes::from(payload),
        }
    }

    struct M<'a> {
        media_kind: MediaKind,
        codec: CodecKind,
        is_keyframe: bool,
        is_config: bool,
        dts_ms: u32,
        cts_offset: i32,
        flv_payload: &'a Bytes,
        codec_config: Option<&'a [u8]>,
    }

    fn view(e: &TsEvent) -> M<'_> {
        let TsEvent::Media {
            media_kind,
            codec,
            is_keyframe,
            is_config,
            dts_ms,
            cts_offset,
            flv_payload,
            codec_config,
        } = e;
        M {
            media_kind: *media_kind,
            codec: codec.clone(),
            is_keyframe: *is_keyframe,
            is_config: *is_config,
            dts_ms: *dts_ms,
            cts_offset: *cts_offset,
            flv_payload,
            codec_config: codec_config.as_deref(),
        }
    }

    fn video_events(events: &[TsEvent]) -> Vec<M<'_>> {
        events
            .iter()
            .map(view)
            .filter(|m| m.media_kind == MediaKind::Video)
            .collect()
    }

    fn audio_events(events: &[TsEvent]) -> Vec<M<'_>> {
        events
            .iter()
            .map(view)
            .filter(|m| m.media_kind == MediaKind::Audio)
            .collect()
    }

    fn make_avc_frame(keyframe: bool, cts: i32, nalus: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(if keyframe { 0x17 } else { 0x27 });
        out.push(0x01);
        out.extend_from_slice(&encode_cts24(cts));
        for nal in nalus {
            out.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            out.extend_from_slice(nal);
        }
        out
    }

    fn make_hevc_frame(keyframe: bool, cts: i32, nalus: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        let ft = if keyframe { 1u8 } else { 2u8 };
        if cts == 0 {
            out.push(0x80 | (ft << 4) | 3);
            out.extend_from_slice(b"hvc1");
        } else {
            out.push(0x80 | (ft << 4) | 1);
            out.extend_from_slice(b"hvc1");
            out.extend_from_slice(&encode_cts24(cts));
        }
        for nal in nalus {
            out.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            out.extend_from_slice(nal);
        }
        out
    }

    fn h264_descriptor() -> (StreamDescriptor, Vec<u8>) {
        let sps: &[u8] = &[0x67, 0x42, 0xC0, 0x1E, 0xAA, 0xBB];
        let pps: &[u8] = &[0x68, 0xCE, 0x3C, 0x80];
        let avcc = build_avcc_from_sps_pps(&[sps], &[pps]).unwrap();
        let track = build_h264_track(0, &avcc).unwrap();
        (descriptor(vec![track]), avcc)
    }

    fn h265_descriptor() -> (StreamDescriptor, Vec<u8>) {
        let vps: &[u8] = &[0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF];
        let sps: &[u8] = &[
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x5A, 0xAA, 0xBB,
        ];
        let pps: &[u8] = &[0x44, 0x01, 0xC0, 0xF2, 0x00];
        let hvcc = build_hvcc_from_vps_sps_pps(&[vps], &[sps], &[pps]).unwrap();
        let track = build_h265_track(0, &hvcc).unwrap();
        (descriptor(vec![track]), hvcc)
    }

    fn aac_track() -> TrackInfo {
        build_aac_track(1, &[0x12, 0x10]).unwrap()
    }

    fn opus_track() -> TrackInfo {
        let head = build_opus_head(2, 48_000);
        crate::protocols::rtmp::flv::build_opus_track(1, &head).unwrap()
    }

    fn ts_pid(pkt: &[u8]) -> u16 {
        (((pkt[1] & 0x1F) as u16) << 8) | pkt[2] as u16
    }

    #[test]
    fn crc32_mpeg2_known_vector() {
        assert_eq!(crc32_mpeg2(b"123456789"), 0x0376_E6E7);
        assert_eq!(crc32_mpeg2(&[]), 0xFFFF_FFFF);
    }

    #[test]
    fn ts_helpers_adts_and_opus_and_annexb() {
        assert_eq!(TS_PACKET_SIZE, 188);
        assert_eq!(TS_SYNC_BYTE, 0x47);
        assert_eq!(TS_SYNC_BYTE, b'G');
        assert_eq!(STREAM_TYPE_H264, 0x1B);
        assert_eq!(STREAM_TYPE_H265, 0x24);
        assert_eq!(STREAM_TYPE_AAC, 0x0F);
        assert_eq!(STREAM_TYPE_PRIVATE, 0x06);

        // AAC-LC 44100 Hz stereo ADTS header.
        let hdr = build_adts_header(2, 4, 2, 100);
        assert_eq!(hdr[0], 0xFF);
        assert_eq!(hdr[1], 0xF1);
        assert_eq!(hdr[2], (1 << 6) | (4 << 2));
        assert_eq!(hdr[3] >> 6, 2);
        let decoded_len = (((hdr[3] & 0x03) as usize) << 11)
            | ((hdr[4] as usize) << 3)
            | (((hdr[5] >> 5) & 0x07) as usize);
        assert_eq!(decoded_len, 100);

        // Opus AU var-length size encoding: 3, 255 and 300 bytes.
        assert_eq!(build_opus_au(&[1, 2, 3])[..3], [0x7F, 0xE0, 3]);
        let au255 = build_opus_au(&vec![0u8; 255]);
        assert_eq!(&au255[..4], &[0x7F, 0xE0, 0xFF, 0x00]);
        let au300 = build_opus_au(&vec![0u8; 300]);
        assert_eq!(&au300[..4], &[0x7F, 0xE0, 0xFF, 0x2D]);

        let mut pos = 2;
        assert_eq!(read_var_size(&au300, &mut pos), Some(300));
        assert_eq!(pos, 4);
        let mut pos = 2;
        assert_eq!(read_var_size(&au255, &mut pos), Some(255));
        assert_eq!(pos, 4);

        // Annex-B splitter handles 3- and 4-byte start codes.
        let stream = [
            0x00, 0x00, 0x00, 0x01, 0x09, 0xF0, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x00, 0x00,
            0x01, 0x68, 0xCE,
        ];
        let nalus = split_annexb(&stream);
        assert_eq!(nalus.len(), 3);
        assert_eq!(nalus[0], &[0x09, 0xF0]);
        assert_eq!(nalus[1], &[0x67, 0x42]);
        assert_eq!(nalus[2], &[0x68, 0xCE]);

        // 4-byte length-prefixed splitter.
        let mut lp = Vec::new();
        lp.extend_from_slice(&2u32.to_be_bytes());
        lp.extend_from_slice(&[0xAA, 0xBB]);
        lp.extend_from_slice(&1u32.to_be_bytes());
        lp.extend_from_slice(&[0xCC]);
        let out = split_length_prefixed_nalus(&lp);
        assert_eq!(out, vec![&[0xAAu8, 0xBB][..], &[0xCCu8][..]]);
    }

    #[test]
    fn h264_aac_mux_demux_round_trip() {
        let (mut desc, avcc) = h264_descriptor();
        desc.tracks.push(aac_track());
        let mut muxer = TsMuxer::new(&desc);

        let idr: &[u8] = &[0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB];
        let pframe: &[u8] = &[0x41, 0x9A, 0x11, 0x22];
        let aac_raw: &[u8] = &[0x21, 0x22, 0x23, 0x24, 0x25];

        let mut config = vec![0x17, 0x00, 0x00, 0x00, 0x00];
        config.extend_from_slice(&avcc);

        let frames = vec![
            frame(true, true, true, 0, config),
            frame(false, true, false, 0, vec![0xAF, 0x00, 0x12, 0x10]),
            frame(true, false, true, 0, make_avc_frame(true, 0, &[idr])),
            frame(false, false, false, 40, {
                let mut v = vec![0xAF, 0x01];
                v.extend_from_slice(aac_raw);
                v
            }),
            frame(true, false, false, 80, make_avc_frame(false, 40, &[pframe])),
        ];

        let mut stream = Vec::new();
        for f in &frames {
            let bytes = muxer.mux_frame(f);
            assert_eq!(bytes.len() % TS_PACKET_SIZE, 0);
            stream.extend_from_slice(&bytes);
        }

        // Feed with odd chunk sizes plus leading garbage to exercise sync.
        let mut demuxer = TsDemuxer::new();
        let mut events = Vec::new();
        let mut input = vec![0xDE, 0xAD, 0xBE, 0xEF];
        input.extend_from_slice(&stream);
        for chunk in input.chunks(97) {
            events.extend(demuxer.push(chunk));
        }
        events.extend(demuxer.flush());

        let video = video_events(&events);
        let audio = audio_events(&events);

        // Video: config, IDR, P-frame (with CTS).
        assert_eq!(video.len(), 3, "video events: {events:?}");
        // Config
        assert_eq!(video[0].codec, CodecKind::H264);
        assert!(video[0].is_config);
        assert_eq!(video[0].codec_config, Some(avcc.as_slice()));
        assert_eq!(&video[0].flv_payload[..5], &[0x17, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(&video[0].flv_payload[5..], avcc.as_slice());
        assert_eq!(video[0].dts_ms, 0);

        // IDR
        assert_eq!(video[1].codec, CodecKind::H264);
        assert!(video[1].is_keyframe);
        assert!(!video[1].is_config);
        assert_eq!(video[1].dts_ms, 0);
        assert_eq!(video[1].cts_offset, 0);
        let info = parse_video_tag(video[1].flv_payload).unwrap();
        assert!(info.is_keyframe && !info.is_config);
        let nalus = split_length_prefixed_nalus(info.data(video[1].flv_payload));
        assert_eq!(nalus, vec![idr]);

        // P-frame with CTS 40.
        assert!(!video[2].is_keyframe);
        assert_eq!(video[2].dts_ms, 80);
        assert_eq!(video[2].cts_offset, 40);
        let info = parse_video_tag(video[2].flv_payload).unwrap();
        assert_eq!(info.cts_offset, 40);
        assert!(!info.is_keyframe);
        let nalus = split_length_prefixed_nalus(info.data(video[2].flv_payload));
        assert_eq!(nalus, vec![pframe]);

        // Audio: AAC config (reconstructed ASC) + raw frame.
        assert_eq!(audio.len(), 2, "audio events: {events:?}");
        assert_eq!(audio[0].codec, CodecKind::Aac);
        assert!(audio[0].is_config);
        assert_eq!(audio[0].codec_config, Some(&[0x12u8, 0x10][..]));
        assert_eq!(audio[0].flv_payload.as_ref(), &[0xAF, 0x00, 0x12, 0x10]);
        assert_eq!(audio[0].dts_ms, 40);
        assert!(!audio[1].is_config);
        assert_eq!(audio[1].dts_ms, 40);
        assert_eq!(&audio[1].flv_payload[..2], &[0xAF, 0x01]);
        assert_eq!(&audio[1].flv_payload[2..], aac_raw);

        // PAT + PMT precede the first frame and the IDR keyframe.
        let packets: Vec<&[u8]> = stream.chunks_exact(TS_PACKET_SIZE).collect();
        let pat_count = packets.iter().filter(|p| ts_pid(p) == PAT_PID).count();
        let pmt_count = packets
            .iter()
            .filter(|p| ts_pid(p) == DEFAULT_PMT_PID)
            .count();
        assert!(pat_count >= 2, "expected PAT before first frame + keyframe");
        assert_eq!(pat_count, pmt_count);
        // PCR adaptation field on the video keyframe packet(s).
        assert!(packets.iter().any(|p| {
            ts_pid(p) == DEFAULT_VIDEO_PID && ((p[3] >> 4) & 0x03) == 3
        }));
    }

    #[test]
    fn h265_aac_mux_demux_round_trip() {
        let (mut desc, hvcc) = h265_descriptor();
        desc.tracks.push(aac_track());
        let mut muxer = TsMuxer::new(&desc);

        let idr: &[u8] = &[0x26, 0x01, 0xAF, 0x00, 0x11];
        let pframe: &[u8] = &[0x02, 0x01, 0x9A, 0x33];
        let aac_raw: &[u8] = &[0x11, 0x22, 0x33];

        let mut config = vec![0x90, b'h', b'v', b'c', b'1'];
        config.extend_from_slice(&hvcc);

        let mut stream = Vec::new();
        for f in [
            frame(true, true, true, 0, config),
            frame(true, false, true, 0, make_hevc_frame(true, 0, &[idr])),
            frame(false, false, false, 20, {
                let mut v = vec![0xAF, 0x01];
                v.extend_from_slice(aac_raw);
                v
            }),
            frame(true, false, false, 40, make_hevc_frame(false, 20, &[pframe])),
        ] {
            let bytes = muxer.mux_frame(&f);
            assert_eq!(bytes.len() % TS_PACKET_SIZE, 0);
            stream.extend_from_slice(&bytes);
        }

        let mut demuxer = TsDemuxer::new();
        let mut events = Vec::new();
        for chunk in stream.chunks(188 * 2 + 17) {
            events.extend(demuxer.push(chunk));
        }
        events.extend(demuxer.flush());

        let video = video_events(&events);
        assert_eq!(video.len(), 3, "video events: {events:?}");

        // H.265 sequence header (Enhanced RTMP hvc1 + HVCC).
        assert_eq!(video[0].codec, CodecKind::H265);
        assert!(video[0].is_config);
        assert_eq!(video[0].codec_config, Some(hvcc.as_slice()));
        assert_eq!(&video[0].flv_payload[..5], &[0x90, b'h', b'v', b'c', b'1']);
        assert_eq!(&video[0].flv_payload[5..], hvcc.as_slice());

        // IDR -> CodedFramesX (packet type 3, no CTS bytes).
        assert!(video[1].is_keyframe);
        assert_eq!(video[1].dts_ms, 0);
        assert_eq!(video[1].cts_offset, 0);
        let info = parse_video_tag(video[1].flv_payload).unwrap();
        assert_eq!(info.codec, CodecKind::H265);
        assert!(info.is_enhanced);
        assert_eq!(info.packet_type, 3);
        assert_eq!(split_length_prefixed_nalus(info.data(video[1].flv_payload)), vec![idr]);

        // P-frame with CTS 20 -> CodedFrames (packet type 1).
        assert!(!video[2].is_keyframe);
        assert_eq!(video[2].dts_ms, 40);
        assert_eq!(video[2].cts_offset, 20);
        let info = parse_video_tag(video[2].flv_payload).unwrap();
        assert_eq!(info.packet_type, 1);
        assert_eq!(info.cts_offset, 20);
        assert_eq!(split_length_prefixed_nalus(info.data(video[2].flv_payload)), vec![pframe]);

        // Audio still round-trips through the same stream.
        let audio = audio_events(&events);
        assert_eq!(audio.len(), 2);
        assert_eq!(audio[1].dts_ms, 20);
        assert_eq!(&audio[1].flv_payload[2..], aac_raw);
    }

    #[test]
    fn h264_opus_mux_demux_round_trip_with_pmt_descriptors() {
        let (mut desc, _avcc) = h264_descriptor();
        desc.tracks.push(opus_track());
        let mut muxer = TsMuxer::new(&desc);

        let idr: &[u8] = &[0x65, 0x88, 0x84];
        let opus_raw: &[u8] = &[0xF8, 0xFF, 0xFE];

        let mut stream = Vec::new();
        for f in [
            frame(true, false, true, 0, make_avc_frame(true, 0, &[idr])),
            frame(false, false, false, 20, {
                let mut v = vec![0x91, b'O', b'p', b'u', b's'];
                v.extend_from_slice(opus_raw);
                v
            }),
        ] {
            let bytes = muxer.mux_frame(&f);
            assert_eq!(bytes.len() % TS_PACKET_SIZE, 0);
            stream.extend_from_slice(&bytes);
        }

        // PMT carries the Opus registration descriptor (0x05 "Opus") and DVB
        // extension descriptor (0x7F 0x80 <channels>).
        let opus_desc = [0x05u8, 0x04, b'O', b'p', b'u', b's', 0x7F, 0x02, 0x80, 0x02];
        assert!(stream.windows(opus_desc.len()).any(|w| w == opus_desc));
        // Opus AU header (0x7FE) + var-length size + raw bytes appear in TS.
        let au_wire = [0x7Fu8, 0xE0, 0x03, 0xF8, 0xFF, 0xFE];
        assert!(stream.windows(au_wire.len()).any(|w| w == au_wire));

        // Cached H.264 SPS/PPS from the descriptor are injected in-band on the
        // keyframe even though no config frame was muxed.
        let sps: &[u8] = &[0x67, 0x42, 0xC0, 0x1E, 0xAA, 0xBB];
        let pps: &[u8] = &[0x68, 0xCE, 0x3C, 0x80];
        let mut sps_annexb = vec![0x00, 0x00, 0x00, 0x01];
        sps_annexb.extend_from_slice(sps);
        let mut pps_annexb = vec![0x00, 0x00, 0x00, 0x01];
        pps_annexb.extend_from_slice(pps);
        assert!(stream.windows(sps_annexb.len()).any(|w| w == sps_annexb));
        assert!(stream.windows(pps_annexb.len()).any(|w| w == pps_annexb));

        let mut demuxer = TsDemuxer::new();
        let mut events = Vec::new();
        for chunk in stream.chunks(61) {
            events.extend(demuxer.push(chunk));
        }
        events.extend(demuxer.flush());

        let audio = audio_events(&events);
        assert_eq!(audio.len(), 2, "audio events: {events:?}");

        // Enhanced RTMP Opus SequenceStart with 19-byte OpusHead.
        assert_eq!(audio[0].codec, CodecKind::Opus);
        assert!(audio[0].is_config);
        assert_eq!(&audio[0].flv_payload[..5], &[0x90, b'O', b'p', b'u', b's']);
        let head = &audio[0].flv_payload[5..];
        assert_eq!(head.len(), 19);
        let parsed = parse_opus_head(head).unwrap();
        assert_eq!(parsed.channels, 2);
        assert_eq!(audio[0].codec_config, Some(head));

        // Enhanced RTMP Opus CodedFrames with exact raw Opus bytes.
        assert_eq!(audio[1].codec, CodecKind::Opus);
        assert!(!audio[1].is_config);
        assert_eq!(audio[1].dts_ms, 20);
        assert_eq!(&audio[1].flv_payload[..5], &[0x91, b'O', b'p', b'u', b's']);
        assert_eq!(&audio[1].flv_payload[5..], opus_raw);
    }

    #[test]
    fn opus_large_frame_var_length_and_trim_ctrl_extensions() {
        // Opus-only muxer with a 300-byte frame (exercises 0xFF continuation).
        let desc = descriptor(vec![opus_track()]);
        let mut muxer = TsMuxer::new(&desc);
        let raw = vec![0xABu8; 300];
        let mut flv = vec![0x91, b'O', b'p', b'u', b's'];
        flv.extend_from_slice(&raw);
        let bytes = muxer.mux_frame(&frame(false, false, false, 0, flv));
        assert_eq!(bytes.len() % TS_PACKET_SIZE, 0);
        assert!(bytes.windows(4).any(|w| w == [0x7F, 0xE0, 0xFF, 0x2D]));

        let mut demuxer = TsDemuxer::new();
        let mut events = demuxer.push(&bytes);
        events.extend(demuxer.flush());
        let raw_events: Vec<M<'_>> = events
            .iter()
            .map(view)
            .filter(|m| !m.is_config)
            .collect();
        assert_eq!(raw_events.len(), 1);
        assert_eq!(&raw_events[0].flv_payload[5..], raw.as_slice());

        // AU header with start_trim (0x10), end_trim (0x08), ctrl_ext (0x04).
        let payload = [
            0x7F, 0xE0 | 0x10 | 0x08 | 0x04, 0x00, 0x10, 0x00, 0x20, 0x02, 0xAA, 0xBB, 0x03, 0xF8,
            0xFF, 0xFE,
        ];
        let mut state = OpusDemuxState::default();
        let mut out = Vec::new();
        process_opus(&mut state, 2, &payload, 0, &mut out);
        assert_eq!(out.len(), 2);
        let cfg = view(&out[0]);
        assert!(cfg.is_config);
        assert_eq!(&cfg.flv_payload[..5], &[0x90, b'O', b'p', b'u', b's']);
        let frame0 = view(&out[1]);
        assert!(!frame0.is_config);
        assert_eq!(&frame0.flv_payload[..5], &[0x91, b'O', b'p', b'u', b's']);
        assert_eq!(&frame0.flv_payload[5..], &[0xF8, 0xFF, 0xFE]);
    }

    #[test]
    fn multiple_adts_frames_in_one_pes_advance_timestamps() {
        let raw1 = [0x11, 0x22, 0x33, 0x44];
        let raw2 = [0x55, 0x66, 0x77];
        let adts1 = build_adts_header(2, 4, 2, 7 + raw1.len());
        let adts2 = build_adts_header(2, 4, 2, 7 + raw2.len());
        let mut payload = Vec::new();
        payload.extend_from_slice(&adts1);
        payload.extend_from_slice(&raw1);
        payload.extend_from_slice(&adts2);
        payload.extend_from_slice(&raw2);

        let mut state = AacDemuxState::default();
        let mut events = Vec::new();
        process_aac(&mut state, &payload, 100, &mut events);
        assert_eq!(events.len(), 3);
        let f1 = view(&events[1]);
        assert!(!f1.is_config);
        assert_eq!(f1.dts_ms, 100);
        assert_eq!(&f1.flv_payload[..2], &[0xAF, 0x01]);
        assert_eq!(&f1.flv_payload[2..], &raw1);
        let f2 = view(&events[2]);
        assert!(!f2.is_config);
        // 1024 samples @ 44100 Hz -> 23 ms step.
        assert_eq!(f2.dts_ms, 123);
        assert_eq!(&f2.flv_payload[2..], &raw2);
    }

    #[test]
    fn muxer_uses_fmtp_parameter_sets_when_no_codec_config() {
        let sps: &[u8] = &[0x67, 0x42, 0xC0, 0x1E, 0xAA];
        let pps: &[u8] = &[0x68, 0xCE, 0x3C, 0x80];
        let h264_track = TrackInfo {
            track_id: 0,
            media_kind: MediaKind::Video,
            codec: CodecKind::H264,
            payload_type: 96,
            clock_rate: 90_000,
            channels: None,
            control: "trackID=0".into(),
            fmtp: Some(format!(
                "packetization-mode=1; sprop-parameter-sets={},{}",
                STANDARD.encode(sps),
                STANDARD.encode(pps)
            )),
            codec_config: None,
        };
        let aac_track = TrackInfo {
            track_id: 1,
            media_kind: MediaKind::Audio,
            codec: CodecKind::Aac,
            payload_type: 97,
            clock_rate: 48_000,
            channels: Some(2),
            control: "trackID=1".into(),
            fmtp: Some("profile-level-id=1;mode=AAC-hbr;config=1190".into()),
            codec_config: None,
        };
        let desc = descriptor(vec![h264_track, aac_track]);
        let mut muxer = TsMuxer::new(&desc);

        let idr: &[u8] = &[0x65, 0x88];
        let mut out =
            muxer.mux_frame(&frame(true, false, true, 0, make_avc_frame(true, 0, &[idr])));
        let mut aac = vec![0xAF, 0x01];
        aac.extend_from_slice(&[0x01, 0x02, 0x03]);
        out.extend_from_slice(&muxer.mux_frame(&frame(false, false, false, 10, aac)));
        assert_eq!(out.len() % TS_PACKET_SIZE, 0);

        let mut sps_annexb = vec![0, 0, 0, 1];
        sps_annexb.extend_from_slice(sps);
        assert!(out.windows(sps_annexb.len()).any(|w| w == sps_annexb));

        let mut demuxer = TsDemuxer::new();
        let mut events = demuxer.push(&out);
        events.extend(demuxer.flush());
        let aac_config = events
            .iter()
            .map(view)
            .find(|m| m.codec == CodecKind::Aac && m.is_config)
            .and_then(|m| m.codec_config.map(|c| c.to_vec()));
        assert_eq!(aac_config.as_deref(), Some(&[0x11u8, 0x90][..]));
    }

    #[test]
    fn demuxer_tolerates_chunk_alignment_and_resyncs() {
        let (mut desc, _) = h264_descriptor();
        desc.tracks.push(aac_track());
        let mut muxer = TsMuxer::new(&desc);
        let idr: &[u8] = &[0x65, 0x88, 0x84];
        let mut stream = Vec::new();
        stream.extend_from_slice(&muxer.mux_frame(&frame(
            true,
            false,
            true,
            0,
            make_avc_frame(true, 0, &[idr]),
        )));
        stream.extend_from_slice(&muxer.mux_frame(&frame(
            true,
            false,
            false,
            40,
            make_avc_frame(false, 0, &[&[0x41, 0x9A]]),
        )));

        // Insert truncated garbage at a packet boundary; the demuxer must
        // resync on the next 0x47 boundary.
        let mut corrupted = Vec::new();
        corrupted.extend_from_slice(&stream[..TS_PACKET_SIZE * 2]);
        corrupted.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        corrupted.extend_from_slice(&stream[TS_PACKET_SIZE * 2..]);

        let mut demuxer = TsDemuxer::new();
        let mut events = Vec::new();
        for chunk in corrupted.chunks(53) {
            events.extend(demuxer.push(chunk));
        }
        events.extend(demuxer.flush());
        let coded = video_events(&events)
            .iter()
            .filter(|m| !m.is_config)
            .count();
        assert_eq!(coded, 2, "events: {events:?}");
    }

    #[test]
    fn muxer_handles_audio_config_frames_and_sequence_end() {
        // AAC + Opus config frames produce no media but PSI is emitted with
        // the first frame; Opus SequenceEnd/MultichannelConfig are skipped.
        let (mut desc, _) = h265_descriptor();
        desc.tracks.push(opus_track());
        let mut muxer = TsMuxer::new(&desc);

        let head = build_opus_head(2, 48_000);
        let mut seq_start = vec![0x90, b'O', b'p', b'u', b's'];
        seq_start.extend_from_slice(&head);
        let seq_end = vec![0x92, b'O', b'p', b'u', b's'];
        let multi = vec![0x94, b'O', b'p', b'u', b's', 0x00, 0x02];
        let raw_frame = vec![0x91, b'O', b'p', b'u', b's', 0xF8, 0xFF, 0xFE];

        // Config frames alone: first one emits PAT+PMT only.
        let psi_only = muxer.mux_frame(&frame(false, true, false, 0, seq_start));
        assert_eq!(psi_only.len(), 2 * TS_PACKET_SIZE);
        assert_eq!(ts_pid(&psi_only[..TS_PACKET_SIZE]), PAT_PID);
        assert_eq!(ts_pid(&psi_only[TS_PACKET_SIZE..]), DEFAULT_PMT_PID);

        // SequenceEnd and MultichannelConfig produce nothing.
        assert!(muxer.mux_frame(&frame(false, false, false, 0, seq_end)).is_empty());
        assert!(muxer.mux_frame(&frame(false, true, false, 0, multi)).is_empty());

        // Raw CodedFrames produces a TS PES.
        let bytes = muxer.mux_frame(&frame(false, false, false, 20, raw_frame));
        assert_eq!(bytes.len() % TS_PACKET_SIZE, 0);
        assert!(!bytes.is_empty());
        let mut demuxer = TsDemuxer::new();
        let mut events = demuxer.push(&psi_only);
        events.extend(demuxer.push(&bytes));
        events.extend(demuxer.flush());
        assert_eq!(audio_events(&events).len(), 2);
    }
}
