//! Cross-protocol media bridge between RTMP/FLV access units and RTSP/RTP.
//!
//! - [`FlvToRtpConverter`] turns RTMP `RawAccessUnit` packets (FLV video/audio
//!   tag payloads) into RFC 3550 RTP packets (RFC 6184 H.264, RFC 7798 H.265
//!   and RFC 3640 AAC).
//! - [`RtpToFlvConverter`] turns RTP packets into FLV frames, reassembling
//!   fragmented NALUs. `RawAccessUnit` packets are passed through zero-copy
//!   (only the `Bytes` refcount is cloned), keeping the RTMP -> RTMP hot path
//!   allocation- and copy-free.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::{BufMut, Bytes, BytesMut};

use crate::core::media::{
    CodecKind, MediaKind, MediaPacket, PacketKind, StreamDescriptor, TrackInfo,
};
use crate::protocols::rtmp::flv::{
    build_avcc_from_sps_pps, build_hvcc_from_vps_sps_pps, build_opus_head, parse_audio_tag,
    parse_avcc_sps_pps, parse_hvcc_vps_sps_pps, parse_opus_head, parse_video_tag,
};

/// Maximum RTP payload size before fragmenting a NAL unit.
const RTP_MTU: usize = 1200;

// ---------------------------------------------------------------------------
// Shared codec-config helpers
// ---------------------------------------------------------------------------

fn fmtp_lookup<'a>(fmtp: &'a str, key: &str) -> Option<&'a str> {
    for part in fmtp.split(';') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(key) {
            return Some(v.trim());
        }
    }
    None
}

fn decode_base64_list(value: &str) -> Vec<Vec<u8>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| STANDARD.decode(s).ok())
        .collect()
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let s = input.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn h264_param_sets_from_track(track: &TrackInfo) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, usize) {
    let mut sps: Vec<Vec<u8>> = Vec::new();
    let mut pps: Vec<Vec<u8>> = Vec::new();
    let mut nal_length_size = 4usize;

    if let Some(config) = &track.codec_config {
        if let Some((s, p, n)) = parse_avcc_sps_pps(config) {
            sps = s;
            pps = p;
            nal_length_size = n as usize;
        }
    }

    if sps.is_empty() && pps.is_empty() {
        if let Some(fmtp) = &track.fmtp {
            if let Some(value) = fmtp_lookup(fmtp, "sprop-parameter-sets") {
                for nal in decode_base64_list(value) {
                    match nal.first().map(|b| b & 0x1f) {
                        Some(7) => sps.push(nal),
                        Some(8) => pps.push(nal),
                        _ => {
                            if sps.is_empty() {
                                sps.push(nal);
                            } else {
                                pps.push(nal);
                            }
                        }
                    }
                }
            }
        }
    }

    (sps, pps, nal_length_size.clamp(1, 4))
}

fn h265_param_sets_from_track(
    track: &TrackInfo,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>, usize) {
    let mut vps: Vec<Vec<u8>> = Vec::new();
    let mut sps: Vec<Vec<u8>> = Vec::new();
    let mut pps: Vec<Vec<u8>> = Vec::new();
    let mut nal_length_size = 4usize;

    if let Some(config) = &track.codec_config {
        if let Some((v, s, p, n)) = parse_hvcc_vps_sps_pps(config) {
            vps = v;
            sps = s;
            pps = p;
            nal_length_size = n as usize;
        }
    }

    if vps.is_empty() && sps.is_empty() && pps.is_empty() {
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
    }

    (vps, sps, pps, nal_length_size.clamp(1, 4))
}

fn aac_asc_from_track(track: &TrackInfo) -> Option<Vec<u8>> {
    if let Some(config) = &track.codec_config {
        if !config.is_empty() {
            return Some(config.clone());
        }
    }
    let fmtp = track.fmtp.as_deref()?;
    let hex = fmtp_lookup(fmtp, "config")?;
    hex_decode(hex)
}

fn split_length_prefixed_nalus(data: &[u8], nal_length_size: usize) -> Vec<&[u8]> {
    let nls = nal_length_size.clamp(1, 4);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + nls <= data.len() {
        let mut len = 0usize;
        for i in 0..nls {
            len = (len << 8) | data[pos + i] as usize;
        }
        pos += nls;
        if len == 0 {
            continue;
        }
        if pos + len > data.len() {
            break;
        }
        out.push(&data[pos..pos + len]);
        pos += len;
    }
    out
}

/// RFC 6184 single NAL or FU-A fragmentation (without the RTP header).
fn fragment_h264_nal(nal: &[u8]) -> Vec<Vec<u8>> {
    if nal.is_empty() {
        return Vec::new();
    }
    if nal.len() <= RTP_MTU {
        return vec![nal.to_vec()];
    }
    let fu_indicator = (nal[0] & 0xE0) | 28;
    let nal_type = nal[0] & 0x1F;
    let body = &nal[1..];
    let max_frag = RTP_MTU - 2;
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < body.len() {
        let end = (offset + max_frag).min(body.len());
        let first = offset == 0;
        let last = end == body.len();
        let mut fu_header = nal_type;
        if first {
            fu_header |= 0x80;
        }
        if last {
            fu_header |= 0x40;
        }
        let mut pkt = Vec::with_capacity(2 + (end - offset));
        pkt.push(fu_indicator);
        pkt.push(fu_header);
        pkt.extend_from_slice(&body[offset..end]);
        out.push(pkt);
        offset = end;
    }
    out
}

/// RFC 7798 single NAL or FU fragmentation (without the RTP header).
fn fragment_h265_nal(nal: &[u8]) -> Vec<Vec<u8>> {
    if nal.is_empty() {
        return Vec::new();
    }
    if nal.len() <= RTP_MTU {
        return vec![nal.to_vec()];
    }
    let payload_hdr = [(nal[0] & 0x81) | (49 << 1), nal[1]];
    let nal_type = (nal[0] >> 1) & 0x3F;
    let body = &nal[2..];
    let max_frag = RTP_MTU - 3;
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < body.len() {
        let end = (offset + max_frag).min(body.len());
        let first = offset == 0;
        let last = end == body.len();
        let mut fu_header = nal_type;
        if first {
            fu_header |= 0x80;
        }
        if last {
            fu_header |= 0x40;
        }
        let mut pkt = Vec::with_capacity(3 + (end - offset));
        pkt.push(payload_hdr[0]);
        pkt.push(payload_hdr[1]);
        pkt.push(fu_header);
        pkt.extend_from_slice(&body[offset..end]);
        out.push(pkt);
        offset = end;
    }
    out
}

fn build_rtp_payload(
    payload_type: u8,
    seq: u16,
    timestamp: u32,
    ssrc: u32,
    marker: bool,
    body: &[u8],
) -> Bytes {
    let mut out = BytesMut::with_capacity(12 + body.len());
    out.put_u8(0x80);
    out.put_u8((if marker { 0x80 } else { 0 }) | (payload_type & 0x7F));
    out.put_u16(seq);
    out.put_u32(timestamp);
    out.put_u32(ssrc);
    out.put_slice(body);
    out.freeze()
}

fn video_rtp_timestamp(packet: &MediaPacket) -> u32 {
    let ms = (packet.timestamp as i64 + packet.cts_offset as i64).max(0) as u64;
    ms.wrapping_mul(90) as u32
}

fn audio_rtp_timestamp(ms: u32, clock_rate: u32) -> u32 {
    ((ms as u64).wrapping_mul(clock_rate as u64) / 1000) as u32
}

/// Extract the RTP payload slice (skipping header, CSRCs, extension, padding).
fn rtp_payload_slice(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 12 {
        return None;
    }
    if data[0] >> 6 != 2 {
        return None;
    }
    let padding = data[0] & 0x20 != 0;
    let extension = data[0] & 0x10 != 0;
    let csrc_count = (data[0] & 0x0F) as usize;
    let mut offset = 12 + csrc_count * 4;
    if offset > data.len() {
        return None;
    }
    if extension {
        if offset + 4 > data.len() {
            return None;
        }
        let words = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        offset += 4 + words * 4;
        if offset > data.len() {
            return None;
        }
    }
    let mut end = data.len();
    if padding {
        if end <= offset {
            return None;
        }
        let pad = data[end - 1] as usize;
        if pad == 0 || pad > end - offset {
            return None;
        }
        end -= pad;
    }
    Some(&data[offset..end])
}

// ---------------------------------------------------------------------------
// FlvToRtpConverter
// ---------------------------------------------------------------------------

struct FlvToRtpTrack {
    track_id: u8,
    codec: CodecKind,
    payload_type: u8,
    clock_rate: u32,
    nal_length_size: usize,
    seq: u16,
    ssrc: u32,
    param_sets: Vec<Bytes>,
}

/// Converts RTMP `RawAccessUnit` packets into RTSP/RTP packets.
pub struct FlvToRtpConverter {
    tracks: Vec<FlvToRtpTrack>,
}

impl FlvToRtpConverter {
    /// Build a converter from a stream descriptor's track list.
    pub fn new(descriptor: &StreamDescriptor) -> Self {
        let mut tracks: Vec<FlvToRtpTrack> = descriptor
            .tracks
            .iter()
            .map(|track| {
                let (param_sets, nal_length_size) = match track.codec {
                    CodecKind::H264 => {
                        let (sps, pps, nls) = h264_param_sets_from_track(track);
                        let mut sets = Vec::with_capacity(sps.len() + pps.len());
                        for nal in sps {
                            sets.push(Bytes::from(nal));
                        }
                        for nal in pps {
                            sets.push(Bytes::from(nal));
                        }
                        (sets, nls)
                    }
                    CodecKind::H265 => {
                        let (vps, sps, pps, nls) = h265_param_sets_from_track(track);
                        let mut sets = Vec::with_capacity(vps.len() + sps.len() + pps.len());
                        for nal in vps.into_iter().chain(sps).chain(pps) {
                            sets.push(Bytes::from(nal));
                        }
                        (sets, nls)
                    }
                    _ => (Vec::new(), 4),
                };
                FlvToRtpTrack {
                    track_id: track.track_id,
                    codec: track.codec.clone(),
                    payload_type: track.payload_type,
                    clock_rate: track.clock_rate,
                    nal_length_size,
                    seq: 0,
                    ssrc: 0x5352_0000u32 | (track.track_id as u32),
                    param_sets,
                }
            })
            .collect();
        tracks.sort_by_key(|t| t.track_id);
        Self { tracks }
    }

    /// Convert an RTMP raw access unit into RTP packets.
    ///
    /// Non-`RawAccessUnit` packets are passed through unchanged (cheap `Bytes`
    /// refcount clone). Codec configuration packets refresh the cached
    /// parameter sets and produce no output.
    pub fn convert(&mut self, packet: &MediaPacket) -> Vec<MediaPacket> {
        if packet.kind != PacketKind::RawAccessUnit {
            return vec![packet.clone()];
        }
        let Some(idx) = self.tracks.iter().position(|t| t.track_id == packet.track_id) else {
            return Vec::new();
        };
        if packet.is_config {
            update_flv_to_rtp_param_sets(&mut self.tracks[idx], &packet.payload);
            return Vec::new();
        }
        match self.tracks[idx].codec.clone() {
            CodecKind::H264 => convert_video_to_rtp(packet, &mut self.tracks[idx], false),
            CodecKind::H265 => convert_video_to_rtp(packet, &mut self.tracks[idx], true),
            CodecKind::Aac => convert_aac_to_rtp(packet, &mut self.tracks[idx]),
            CodecKind::Opus => convert_opus_to_rtp(packet, &mut self.tracks[idx]),
            _ => Vec::new(),
        }
    }
}

fn update_flv_to_rtp_param_sets(track: &mut FlvToRtpTrack, payload: &[u8]) {
    let Some(info) = parse_video_tag(payload) else {
        return;
    };
    let data = info.data(payload);
    let mut sets = Vec::new();
    match track.codec {
        CodecKind::H264 => {
            if let Some((sps, pps, _)) = parse_avcc_sps_pps(data) {
                for nal in sps.into_iter().chain(pps) {
                    sets.push(Bytes::from(nal));
                }
            }
        }
        CodecKind::H265 => {
            if let Some((vps, sps, pps, _)) = parse_hvcc_vps_sps_pps(data) {
                for nal in vps.into_iter().chain(sps).chain(pps) {
                    sets.push(Bytes::from(nal));
                }
            }
        }
        _ => {}
    }
    if !sets.is_empty() {
        track.param_sets = sets;
    }
}

fn convert_video_to_rtp(
    packet: &MediaPacket,
    track: &mut FlvToRtpTrack,
    h265: bool,
) -> Vec<MediaPacket> {
    let Some(info) = parse_video_tag(&packet.payload) else {
        return Vec::new();
    };
    let data = info.data(&packet.payload);
    let nalus = split_length_prefixed_nalus(data, track.nal_length_size);
    if nalus.is_empty() {
        return Vec::new();
    }

    let mut has_config_nal = false;
    let mut has_keyframe_nal = false;
    for nal in &nalus {
        if let Some(&first) = nal.first() {
            if h265 {
                let t = (first >> 1) & 0x3F;
                if matches!(t, 32..=34) {
                    has_config_nal = true;
                }
                if (16..=21).contains(&t) {
                    has_keyframe_nal = true;
                }
            } else {
                let t = first & 0x1F;
                if matches!(t, 7 | 8) {
                    has_config_nal = true;
                }
                if t == 5 {
                    has_keyframe_nal = true;
                }
            }
        }
    }
    let is_keyframe = packet.is_keyframe || has_keyframe_nal;

    let mut datagrams: Vec<Vec<u8>> = Vec::new();
    if is_keyframe && !has_config_nal && !track.param_sets.is_empty() {
        for ps in &track.param_sets {
            if h265 {
                datagrams.extend(fragment_h265_nal(ps));
            } else {
                datagrams.extend(fragment_h264_nal(ps));
            }
        }
    }
    for nal in &nalus {
        if h265 {
            datagrams.extend(fragment_h265_nal(nal));
        } else {
            datagrams.extend(fragment_h264_nal(nal));
        }
    }
    if datagrams.is_empty() {
        return Vec::new();
    }

    let timestamp = video_rtp_timestamp(packet);
    let total = datagrams.len();
    let mut out = Vec::with_capacity(total);
    for (i, body) in datagrams.iter().enumerate() {
        let seq = track.seq;
        track.seq = track.seq.wrapping_add(1);
        let marker = i + 1 == total;
        let payload = build_rtp_payload(
            track.payload_type,
            seq,
            timestamp,
            track.ssrc,
            marker,
            body,
        );
        let mut mp = MediaPacket::new(
            packet.track_id,
            PacketKind::Rtp,
            track.payload_type,
            seq,
            timestamp,
            marker,
            is_keyframe,
            false,
            payload,
        );
        mp.received_at = packet.received_at;
        out.push(mp);
    }
    out
}

fn convert_aac_to_rtp(packet: &MediaPacket, track: &mut FlvToRtpTrack) -> Vec<MediaPacket> {
    let Some(info) = parse_audio_tag(&packet.payload) else {
        return Vec::new();
    };
    let data = info.data(&packet.payload);
    if data.is_empty() {
        return Vec::new();
    }
    let au_len = data.len().min(0x1FFF);
    let mut body = Vec::with_capacity(4 + au_len);
    // AU-headers-length = 16 bits, AU-header = 13-bit size + 3-bit index.
    body.push(0x00);
    body.push(0x10);
    body.push(((au_len >> 5) & 0xFF) as u8);
    body.push(((au_len & 0x1F) << 3) as u8);
    body.extend_from_slice(&data[..au_len]);

    let timestamp = audio_rtp_timestamp(packet.timestamp, track.clock_rate);
    let seq = track.seq;
    track.seq = track.seq.wrapping_add(1);
    let payload = build_rtp_payload(
        track.payload_type,
        seq,
        timestamp,
        track.ssrc,
        true,
        &body,
    );
    let mut mp = MediaPacket::new(
        packet.track_id,
        PacketKind::Rtp,
        track.payload_type,
        seq,
        timestamp,
        true,
        false,
        false,
        payload,
    );
    mp.received_at = packet.received_at;
    vec![mp]
}

/// RFC 7587 Opus over RTP: raw Opus packet bytes directly after the RTP
/// header (no AU header), 48 kHz timestamp, marker bit unset.
fn convert_opus_to_rtp(packet: &MediaPacket, track: &mut FlvToRtpTrack) -> Vec<MediaPacket> {
    let Some(info) = parse_audio_tag(&packet.payload) else {
        return Vec::new();
    };
    // Enhanced RTMP config / auxiliary control packets (SequenceStart,
    // SequenceEnd, MultichannelConfig) are never emitted as RTP audio.
    if info.is_config || (info.is_enhanced && info.packet_type != 1) {
        return Vec::new();
    }
    let data = info.data(&packet.payload);
    if data.is_empty() {
        return Vec::new();
    }

    let timestamp = audio_rtp_timestamp(packet.timestamp, 48_000);
    let seq = track.seq;
    track.seq = track.seq.wrapping_add(1);
    let payload = build_rtp_payload(
        track.payload_type,
        seq,
        timestamp,
        track.ssrc,
        false,
        data,
    );
    let mut mp = MediaPacket::new(
        packet.track_id,
        PacketKind::Rtp,
        track.payload_type,
        seq,
        timestamp,
        false,
        false,
        false,
        payload,
    );
    mp.received_at = packet.received_at;
    vec![mp]
}

// ---------------------------------------------------------------------------
// RtpToFlvConverter
// ---------------------------------------------------------------------------

/// One FLV audio or video message produced by [`RtpToFlvConverter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlvFrame {
    pub is_video: bool,
    pub is_config: bool,
    pub is_keyframe: bool,
    pub timestamp_ms: u32,
    pub payload: Bytes,
}

struct H264State {
    sps: Vec<Vec<u8>>,
    pps: Vec<Vec<u8>>,
    avcc: Option<Vec<u8>>,
    pending_nalus: Vec<Vec<u8>>,
    pending_ts: Option<u32>,
    pending_ms: Option<u32>,
    fu_buf: Option<Vec<u8>>,
}

impl H264State {
    fn config_payload(&self) -> Option<Vec<u8>> {
        let avcc = self.avcc.as_ref()?;
        let mut payload = Vec::with_capacity(5 + avcc.len());
        payload.extend_from_slice(&[0x17, 0x00, 0x00, 0x00, 0x00]);
        payload.extend_from_slice(avcc);
        Some(payload)
    }

    fn build_avcc(&self) -> Option<Vec<u8>> {
        let sps: Vec<&[u8]> = self.sps.iter().map(Vec::as_slice).collect();
        let pps: Vec<&[u8]> = self.pps.iter().map(Vec::as_slice).collect();
        build_avcc_from_sps_pps(&sps, &pps)
    }

    fn handle(
        &mut self,
        payload: &[u8],
        rtp_ts: u32,
        ts_ms: u32,
        marker: bool,
        seq_emitted: &AtomicBool,
    ) -> Vec<FlvFrame> {
        let mut out = Vec::new();
        if let Some(cur) = self.pending_ts {
            if cur != rtp_ts {
                out.extend(self.flush(seq_emitted));
            }
        }
        let Some(&first) = payload.first() else {
            return out;
        };
        let nal_type = first & 0x1F;
        let mut pushed = false;
        match nal_type {
            1..=23 => {
                self.pending_nalus.push(payload.to_vec());
                pushed = true;
            }
            24 => {
                // STAP-A: sequence of [u16 size][NAL unit].
                let mut idx = 1usize;
                while idx + 2 <= payload.len() {
                    let size = u16::from_be_bytes([payload[idx], payload[idx + 1]]) as usize;
                    idx += 2;
                    if size == 0 || idx + size > payload.len() {
                        break;
                    }
                    self.pending_nalus.push(payload[idx..idx + size].to_vec());
                    idx += size;
                    pushed = true;
                }
            }
            28 => {
                // FU-A: 1-byte FU indicator, 1-byte FU header.
                if payload.len() >= 2 {
                    let fu_header = payload[1];
                    let start = fu_header & 0x80 != 0;
                    let end = fu_header & 0x40 != 0;
                    let orig_type = fu_header & 0x1F;
                    if start {
                        let mut buf = Vec::with_capacity(2 + payload.len().saturating_sub(2));
                        buf.push((payload[0] & 0xE0) | orig_type);
                        buf.extend_from_slice(&payload[2..]);
                        self.fu_buf = Some(buf);
                        pushed = true;
                    } else if let Some(buf) = self.fu_buf.as_mut() {
                        buf.extend_from_slice(&payload[2..]);
                        pushed = true;
                    }
                    if end {
                        if let Some(buf) = self.fu_buf.take() {
                            if !buf.is_empty() {
                                self.pending_nalus.push(buf);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        if pushed && self.pending_ts.is_none() {
            self.pending_ts = Some(rtp_ts);
            self.pending_ms = Some(ts_ms);
        }
        if marker && self.pending_ts.is_some() {
            out.extend(self.flush(seq_emitted));
        }
        out
    }

    fn flush(&mut self, seq_emitted: &AtomicBool) -> Vec<FlvFrame> {
        let mut out = Vec::new();
        let ts_ms = self.pending_ms.take().unwrap_or(0);
        self.pending_ts = None;
        self.fu_buf = None;
        let nalus = std::mem::take(&mut self.pending_nalus);
        if nalus.is_empty() {
            return out;
        }

        let mut coded: Vec<Vec<u8>> = Vec::new();
        let mut saw_config = false;
        for nal in nalus {
            let Some(&first) = nal.first() else {
                continue;
            };
            match first & 0x1F {
                7 => {
                    self.sps.clear();
                    self.sps.push(nal);
                    saw_config = true;
                }
                8 => {
                    if !self.pps.iter().any(|p| p == &nal) {
                        self.pps.push(nal);
                    }
                    saw_config = true;
                }
                _ => coded.push(nal),
            }
        }

        if saw_config
            && !seq_emitted.load(Ordering::Relaxed)
            && !self.sps.is_empty()
            && !self.pps.is_empty()
        {
            if let Some(avcc) = self.build_avcc() {
                self.avcc = Some(avcc);
                if let Some(payload) = self.config_payload() {
                    out.push(FlvFrame {
                        is_video: true,
                        is_config: true,
                        is_keyframe: true,
                        timestamp_ms: ts_ms,
                        payload: Bytes::from(payload),
                    });
                    seq_emitted.store(true, Ordering::Relaxed);
                }
            }
        }

        if !coded.is_empty() {
            let keyframe = coded
                .iter()
                .any(|n| n.first().map(|b| b & 0x1F) == Some(5));
            let header = if keyframe { 0x17 } else { 0x27 };
            let mut payload = Vec::new();
            payload.extend_from_slice(&[header, 0x01, 0x00, 0x00, 0x00]);
            for nal in &coded {
                payload.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                payload.extend_from_slice(nal);
            }
            out.push(FlvFrame {
                is_video: true,
                is_config: false,
                is_keyframe: keyframe,
                timestamp_ms: ts_ms,
                payload: Bytes::from(payload),
            });
        }
        out
    }
}

struct H265State {
    vps: Vec<Vec<u8>>,
    sps: Vec<Vec<u8>>,
    pps: Vec<Vec<u8>>,
    hvcc: Option<Vec<u8>>,
    pending_nalus: Vec<Vec<u8>>,
    pending_ts: Option<u32>,
    pending_ms: Option<u32>,
    fu_buf: Option<Vec<u8>>,
}

impl H265State {
    fn config_payload(&self) -> Option<Vec<u8>> {
        let hvcc = self.hvcc.as_ref()?;
        let mut payload = Vec::with_capacity(5 + hvcc.len());
        payload.extend_from_slice(&[0x90, b'h', b'v', b'c', b'1']);
        payload.extend_from_slice(hvcc);
        Some(payload)
    }

    fn build_hvcc(&self) -> Option<Vec<u8>> {
        let vps: Vec<&[u8]> = self.vps.iter().map(Vec::as_slice).collect();
        let sps: Vec<&[u8]> = self.sps.iter().map(Vec::as_slice).collect();
        let pps: Vec<&[u8]> = self.pps.iter().map(Vec::as_slice).collect();
        build_hvcc_from_vps_sps_pps(&vps, &sps, &pps)
    }

    fn handle(
        &mut self,
        payload: &[u8],
        rtp_ts: u32,
        ts_ms: u32,
        marker: bool,
        seq_emitted: &AtomicBool,
    ) -> Vec<FlvFrame> {
        let mut out = Vec::new();
        if let Some(cur) = self.pending_ts {
            if cur != rtp_ts {
                out.extend(self.flush(seq_emitted));
            }
        }
        let Some(&first) = payload.first() else {
            return out;
        };
        let nal_type = (first >> 1) & 0x3F;
        let mut pushed = false;
        match nal_type {
            0..=47 => {
                self.pending_nalus.push(payload.to_vec());
                pushed = true;
            }
            48 => {
                // AP: 2-byte payload header, then [u16 size][NAL unit].
                let mut idx = 2usize;
                while idx + 2 <= payload.len() {
                    let size = u16::from_be_bytes([payload[idx], payload[idx + 1]]) as usize;
                    idx += 2;
                    if size == 0 || idx + size > payload.len() {
                        break;
                    }
                    self.pending_nalus.push(payload[idx..idx + size].to_vec());
                    idx += size;
                    pushed = true;
                }
            }
            49 => {
                // FU: 2-byte payload header + 1-byte FU header.
                if payload.len() >= 3 {
                    let fu_header = payload[2];
                    let start = fu_header & 0x80 != 0;
                    let end = fu_header & 0x40 != 0;
                    let orig_type = fu_header & 0x3F;
                    if start {
                        let mut buf = Vec::with_capacity(2 + payload.len().saturating_sub(3));
                        buf.push((payload[0] & 0x81) | ((orig_type & 0x3F) << 1));
                        buf.push(payload[1]);
                        buf.extend_from_slice(&payload[3..]);
                        self.fu_buf = Some(buf);
                        pushed = true;
                    } else if let Some(buf) = self.fu_buf.as_mut() {
                        buf.extend_from_slice(&payload[3..]);
                        pushed = true;
                    }
                    if end {
                        if let Some(buf) = self.fu_buf.take() {
                            if !buf.is_empty() {
                                self.pending_nalus.push(buf);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        if pushed && self.pending_ts.is_none() {
            self.pending_ts = Some(rtp_ts);
            self.pending_ms = Some(ts_ms);
        }
        if marker && self.pending_ts.is_some() {
            out.extend(self.flush(seq_emitted));
        }
        out
    }

    fn flush(&mut self, seq_emitted: &AtomicBool) -> Vec<FlvFrame> {
        let mut out = Vec::new();
        let ts_ms = self.pending_ms.take().unwrap_or(0);
        self.pending_ts = None;
        self.fu_buf = None;
        let nalus = std::mem::take(&mut self.pending_nalus);
        if nalus.is_empty() {
            return out;
        }

        let mut coded: Vec<Vec<u8>> = Vec::new();
        let mut saw_config = false;
        for nal in nalus {
            let Some(&first) = nal.first() else {
                continue;
            };
            match (first >> 1) & 0x3F {
                32 => {
                    self.vps.clear();
                    self.vps.push(nal);
                    saw_config = true;
                }
                33 => {
                    self.sps.clear();
                    self.sps.push(nal);
                    saw_config = true;
                }
                34 => {
                    self.pps.clear();
                    self.pps.push(nal);
                    saw_config = true;
                }
                _ => coded.push(nal),
            }
        }

        if saw_config
            && !seq_emitted.load(Ordering::Relaxed)
            && !self.vps.is_empty()
            && !self.sps.is_empty()
            && !self.pps.is_empty()
        {
            if let Some(hvcc) = self.build_hvcc() {
                self.hvcc = Some(hvcc);
                if let Some(payload) = self.config_payload() {
                    out.push(FlvFrame {
                        is_video: true,
                        is_config: true,
                        is_keyframe: true,
                        timestamp_ms: ts_ms,
                        payload: Bytes::from(payload),
                    });
                    seq_emitted.store(true, Ordering::Relaxed);
                }
            }
        }

        if !coded.is_empty() {
            let keyframe = coded.iter().any(|n| {
                n.first()
                    .map(|b| (16..=21).contains(&((b >> 1) & 0x3F)))
                    .unwrap_or(false)
            });
            let frame_type: u8 = if keyframe { 1 } else { 2 };
            let mut payload = Vec::with_capacity(5 + coded.len() * 4);
            payload.push(0x80 | (frame_type << 4) | 3);
            payload.extend_from_slice(b"hvc1");
            for nal in &coded {
                payload.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                payload.extend_from_slice(nal);
            }
            out.push(FlvFrame {
                is_video: true,
                is_config: false,
                is_keyframe: keyframe,
                timestamp_ms: ts_ms,
                payload: Bytes::from(payload),
            });
        }
        out
    }
}

struct AacState {
    asc: Option<Vec<u8>>,
}

impl AacState {
    fn config_payload(&self) -> Option<Vec<u8>> {
        let asc = self.asc.as_ref()?;
        let mut payload = Vec::with_capacity(2 + asc.len());
        payload.extend_from_slice(&[0xAF, 0x00]);
        payload.extend_from_slice(asc);
        Some(payload)
    }

    fn handle(&self, payload: &[u8], ts_ms: u32) -> Vec<FlvFrame> {
        let mut out = Vec::new();
        if payload.len() < 2 {
            return out;
        }
        let bits = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        let header_bytes = bits.div_ceil(8);
        if 2 + header_bytes > payload.len() {
            return out;
        }
        let headers = &payload[2..2 + header_bytes];
        let count = bits / 16;
        let mut pos = 2 + header_bytes;
        for i in 0..count {
            if i * 2 + 2 > headers.len() {
                break;
            }
            let header = u16::from_be_bytes([headers[i * 2], headers[i * 2 + 1]]);
            let au_size = ((header >> 3) & 0x1FFF) as usize;
            if au_size == 0 {
                continue;
            }
            if pos + au_size > payload.len() {
                break;
            }
            let raw = &payload[pos..pos + au_size];
            pos += au_size;
            let mut flv = Vec::with_capacity(2 + au_size);
            flv.extend_from_slice(&[0xAF, 0x01]);
            flv.extend_from_slice(raw);
            out.push(FlvFrame {
                is_video: false,
                is_config: false,
                is_keyframe: false,
                timestamp_ms: ts_ms,
                payload: Bytes::from(flv),
            });
        }
        out
    }
}

struct OpusState {
    opus_head: Vec<u8>,
}

impl OpusState {
    fn config_payload(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(5 + self.opus_head.len());
        payload.extend_from_slice(&[0x90, b'O', b'p', b'u', b's']);
        payload.extend_from_slice(&self.opus_head);
        payload
    }

    fn handle(&self, payload: &[u8], ts_ms: u32) -> Vec<FlvFrame> {
        if payload.is_empty() {
            return Vec::new();
        }
        let mut flv = Vec::with_capacity(5 + payload.len());
        flv.extend_from_slice(&[0x91, b'O', b'p', b'u', b's']);
        flv.extend_from_slice(payload);
        vec![FlvFrame {
            is_video: false,
            is_config: false,
            is_keyframe: false,
            timestamp_ms: ts_ms,
            payload: Bytes::from(flv),
        }]
    }
}

enum CodecState {
    H264(H264State),
    H265(H265State),
    Aac(AacState),
    Opus(OpusState),
    Other,
}

struct RtpToFlvTrack {
    media_kind: MediaKind,
    clock_rate: u32,
    ts_base: Option<u32>,
    seq_emitted: AtomicBool,
    state: CodecState,
}

impl RtpToFlvTrack {
    fn initial_config_frame(&self) -> Option<FlvFrame> {
        let payload = match &self.state {
            CodecState::H264(h) => h.config_payload(),
            CodecState::H265(h) => h.config_payload(),
            CodecState::Aac(a) => a.config_payload(),
            CodecState::Opus(o) => Some(o.config_payload()),
            CodecState::Other => None,
        }?;
        self.seq_emitted.store(true, Ordering::Relaxed);
        let is_video = self.media_kind == MediaKind::Video;
        Some(FlvFrame {
            is_video,
            is_config: true,
            is_keyframe: is_video,
            timestamp_ms: 0,
            payload: Bytes::from(payload),
        })
    }

    fn handle_rtp(
        &mut self,
        payload: &[u8],
        rtp_ts: u32,
        ts_ms: u32,
        marker: bool,
    ) -> Vec<FlvFrame> {
        match &mut self.state {
            CodecState::H264(h) => h.handle(payload, rtp_ts, ts_ms, marker, &self.seq_emitted),
            CodecState::H265(h) => h.handle(payload, rtp_ts, ts_ms, marker, &self.seq_emitted),
            CodecState::Aac(a) => a.handle(payload, ts_ms),
            CodecState::Opus(o) => o.handle(payload, ts_ms),
            CodecState::Other => Vec::new(),
        }
    }
}

/// Converts RTSP/RTP packets into FLV frames for RTMP egress.
pub struct RtpToFlvConverter {
    tracks: HashMap<u8, RtpToFlvTrack>,
    track_order: Vec<u8>,
}

impl RtpToFlvConverter {
    /// Build a converter from a stream descriptor (including SDP `fmtp`
    /// parameter sets / AAC config for immediate sequence-header emission).
    pub fn new(descriptor: &StreamDescriptor) -> Self {
        let mut tracks: HashMap<u8, RtpToFlvTrack> = HashMap::new();
        let mut track_order = Vec::with_capacity(descriptor.tracks.len());
        for track in &descriptor.tracks {
            let (state, nal_length_size) = match track.codec {
                CodecKind::H264 => {
                    let (sps, pps, nls) = h264_param_sets_from_track(track);
                    let avcc = if !sps.is_empty() && !pps.is_empty() {
                        let sps_refs: Vec<&[u8]> = sps.iter().map(Vec::as_slice).collect();
                        let pps_refs: Vec<&[u8]> = pps.iter().map(Vec::as_slice).collect();
                        build_avcc_from_sps_pps(&sps_refs, &pps_refs)
                            .or_else(|| track.codec_config.clone())
                    } else {
                        track.codec_config.clone()
                    };
                    (
                        CodecState::H264(H264State {
                            sps,
                            pps,
                            avcc,
                            pending_nalus: Vec::new(),
                            pending_ts: None,
                            pending_ms: None,
                            fu_buf: None,
                        }),
                        nls,
                    )
                }
                CodecKind::H265 => {
                    let (vps, sps, pps, nls) = h265_param_sets_from_track(track);
                    let hvcc = if !vps.is_empty() && !sps.is_empty() && !pps.is_empty() {
                        let vps_refs: Vec<&[u8]> = vps.iter().map(Vec::as_slice).collect();
                        let sps_refs: Vec<&[u8]> = sps.iter().map(Vec::as_slice).collect();
                        let pps_refs: Vec<&[u8]> = pps.iter().map(Vec::as_slice).collect();
                        build_hvcc_from_vps_sps_pps(&vps_refs, &sps_refs, &pps_refs)
                            .or_else(|| track.codec_config.clone())
                    } else {
                        track.codec_config.clone()
                    };
                    (
                        CodecState::H265(H265State {
                            vps,
                            sps,
                            pps,
                            hvcc,
                            pending_nalus: Vec::new(),
                            pending_ts: None,
                            pending_ms: None,
                            fu_buf: None,
                        }),
                        nls,
                    )
                }
                CodecKind::Aac => {
                    let asc = aac_asc_from_track(track);
                    (CodecState::Aac(AacState { asc }), 4)
                }
                CodecKind::Opus => {
                    let opus_head = track
                        .codec_config
                        .as_deref()
                        .filter(|cfg| parse_opus_head(cfg).is_some())
                        .map(|cfg| cfg.to_vec())
                        .unwrap_or_else(|| {
                            build_opus_head(track.channels.unwrap_or(2), 48_000)
                        });
                    (CodecState::Opus(OpusState { opus_head }), 4)
                }
                _ => (CodecState::Other, 4),
            };
            tracks.insert(
                track.track_id,
                RtpToFlvTrack {
                    media_kind: track.media_kind,
                    clock_rate: track.clock_rate,
                    ts_base: None,
                    seq_emitted: AtomicBool::new(false),
                    state,
                },
            );
            let _ = nal_length_size;
            track_order.push(track.track_id);
        }
        track_order.sort_unstable();
        Self {
            tracks,
            track_order,
        }
    }

    /// Sequence-header frames already known from SDP / descriptor `fmtp`.
    pub fn initial_config_frames(&self) -> Vec<FlvFrame> {
        let mut out = Vec::new();
        for id in &self.track_order {
            if let Some(track) = self.tracks.get(id) {
                if let Some(frame) = track.initial_config_frame() {
                    out.push(frame);
                }
            }
        }
        out
    }

    /// Convert one hub packet into FLV frames.
    ///
    /// `RawAccessUnit` packets pass through zero-copy: the `Bytes` payload is
    /// only refcount-cloned.
    pub fn convert(&mut self, packet: &MediaPacket) -> Vec<FlvFrame> {
        match packet.kind {
            PacketKind::Rtcp => Vec::new(),
            PacketKind::RawAccessUnit => {
                let is_video = self
                    .tracks
                    .get(&packet.track_id)
                    .map(|t| t.media_kind == MediaKind::Video)
                    .unwrap_or(packet.track_id == 0);
                vec![FlvFrame {
                    is_video,
                    is_config: packet.is_config,
                    is_keyframe: packet.is_keyframe,
                    timestamp_ms: packet.timestamp,
                    payload: packet.payload.clone(),
                }]
            }
            PacketKind::Rtp => {
                let Some(track) = self.tracks.get_mut(&packet.track_id) else {
                    return Vec::new();
                };
                let rtp_ts = packet.timestamp;
                let base = *track.ts_base.get_or_insert(rtp_ts);
                let diff = rtp_ts.wrapping_sub(base) as u64;
                let clock = if track.clock_rate == 0 {
                    90_000
                } else {
                    track.clock_rate
                } as u64;
                let ts_ms = (diff.saturating_mul(1000) / clock) as u32;
                let Some(payload) = rtp_payload_slice(&packet.payload) else {
                    return Vec::new();
                };
                track.handle_rtp(payload, rtp_ts, ts_ms, packet.marker)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::core::media::ProtocolKind;
    use crate::protocols::rtmp::flv::{
        build_aac_track, build_h264_track, build_h265_track, build_opus_track,
    };

    fn descriptor(tracks: Vec<TrackInfo>) -> StreamDescriptor {
        StreamDescriptor {
            stream_path: "/live/cam1".to_string(),
            ingest_protocol: ProtocolKind::Rtmp,
            raw_sdp: None,
            tracks,
            rtmp_metadata: None,
            created_at_unix_ms: 0,
        }
    }

    fn avc_flv_frame(keyframe: bool, cts: i32, nalus: &[&[u8]]) -> Bytes {
        let mut payload = Vec::new();
        payload.push(if keyframe { 0x17 } else { 0x27 });
        payload.push(0x01);
        payload.push(((cts >> 16) & 0xFF) as u8);
        payload.push(((cts >> 8) & 0xFF) as u8);
        payload.push((cts & 0xFF) as u8);
        for nal in nalus {
            payload.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            payload.extend_from_slice(nal);
        }
        Bytes::from(payload)
    }

    fn hevc_flv_frame(keyframe: bool, nalus: &[&[u8]]) -> Bytes {
        let mut payload = Vec::new();
        let frame_type: u8 = if keyframe { 1 } else { 2 };
        payload.push(0x80 | (frame_type << 4) | 3);
        payload.extend_from_slice(b"hvc1");
        for nal in nalus {
            payload.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            payload.extend_from_slice(nal);
        }
        Bytes::from(payload)
    }

    fn raw_access_unit(
        track_id: u8,
        timestamp: u32,
        is_keyframe: bool,
        is_config: bool,
        payload: Bytes,
    ) -> MediaPacket {
        MediaPacket::new(
            track_id,
            PacketKind::RawAccessUnit,
            96,
            timestamp as u16,
            timestamp,
            false,
            is_keyframe,
            is_config,
            payload,
        )
    }

    fn extract_avc_nalus(frame: &FlvFrame) -> Vec<Vec<u8>> {
        let info = parse_video_tag(&frame.payload).unwrap();
        assert_eq!(info.codec, CodecKind::H264);
        let data = info.data(&frame.payload);
        split_length_prefixed_nalus(data, 4)
            .into_iter()
            .map(|n| n.to_vec())
            .collect()
    }

    fn extract_hvcc_nalus(frame: &FlvFrame) -> Vec<Vec<u8>> {
        let info = parse_video_tag(&frame.payload).unwrap();
        assert_eq!(info.codec, CodecKind::H265);
        assert!(info.is_enhanced);
        assert_eq!(info.packet_type, 3);
        let data = info.data(&frame.payload);
        split_length_prefixed_nalus(data, 4)
            .into_iter()
            .map(|n| n.to_vec())
            .collect()
    }

    fn h264_descriptor() -> StreamDescriptor {
        let sps: &[u8] = &[0x67, 0x42, 0xC0, 0x1E, 0xAA, 0xBB];
        let pps: &[u8] = &[0x68, 0xCE, 0x3C, 0x80];
        let avcc = build_avcc_from_sps_pps(&[sps], &[pps]).unwrap();
        descriptor(vec![build_h264_track(0, &avcc).unwrap()])
    }

    fn h265_descriptor() -> StreamDescriptor {
        let vps: &[u8] = &[0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF];
        let sps: &[u8] = &[
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x5A, 0xAA, 0xBB,
        ];
        let pps: &[u8] = &[0x44, 0x01, 0xC0, 0xF2, 0x00];
        let hvcc = build_hvcc_from_vps_sps_pps(&[vps], &[sps], &[pps]).unwrap();
        descriptor(vec![build_h265_track(0, &hvcc).unwrap()])
    }

    #[test]
    fn h264_small_and_fragmented_round_trip() {
        let desc = h264_descriptor();
        let mut to_rtp = FlvToRtpConverter::new(&desc);
        let mut to_flv = RtpToFlvConverter::new(&desc);

        // Small single-NAL IDR at timestamp 0.
        let idr: &[u8] = &[0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB];
        let packet = raw_access_unit(0, 0, true, false, avc_flv_frame(true, 0, &[idr]));
        let rtp_packets = to_rtp.convert(&packet);
        assert!(rtp_packets.len() >= 2, "expected cached SPS/PPS + IDR packets");
        // Only the final RTP packet of the access unit carries the marker.
        for (i, p) in rtp_packets.iter().enumerate() {
            assert_eq!(p.kind, PacketKind::Rtp);
            assert_eq!(p.payload_type, 96);
            assert_eq!(p.timestamp, 0);
            assert_eq!(p.marker, i + 1 == rtp_packets.len());
        }
        // Sequence numbers increment.
        for pair in rtp_packets.windows(2) {
            assert_eq!(pair[1].sequence, pair[0].sequence.wrapping_add(1));
        }

        let mut frames = Vec::new();
        for p in &rtp_packets {
            frames.extend(to_flv.convert(p));
        }
        assert_eq!(frames.len(), 2, "expected AVC sequence header + IDR frame");
        assert!(frames[0].is_video && frames[0].is_config);
        assert_eq!(&frames[0].payload[..5], &[0x17, 0x00, 0x00, 0x00, 0x00]);
        assert!(frames[1].is_video && !frames[1].is_config);
        assert!(frames[1].is_keyframe);
        assert_eq!(frames[1].timestamp_ms, 0);
        assert_eq!(extract_avc_nalus(&frames[1]), vec![idr.to_vec()]);

        // Large IDR requiring FU-A fragmentation, at timestamp 40ms.
        let mut large = vec![0x65u8];
        large.extend(std::iter::repeat(0x5A).take(2600));
        assert!(large.len() > 2500);
        let packet = raw_access_unit(0, 40, true, false, avc_flv_frame(true, 0, &[&large]));
        let rtp_packets = to_rtp.convert(&packet);
        // 2 cached parameter sets + ceil(2600 / 1198) = 3 FU-A fragments.
        assert_eq!(rtp_packets.len(), 5);
        for (i, p) in rtp_packets.iter().enumerate() {
            assert_eq!(p.timestamp, 3600);
            assert_eq!(p.marker, i + 1 == rtp_packets.len());
        }
        // First FU-A fragment carries indicator 0x7C and start bit.
        let first_fu = rtp_payload_slice(&rtp_packets[2].payload).unwrap();
        assert_eq!(first_fu[0], 0x7C);
        assert_eq!(first_fu[1] & 0x80, 0x80);
        assert_eq!(first_fu[1] & 0x1F, 5);
        let last_fu = rtp_payload_slice(&rtp_packets[4].payload).unwrap();
        assert_eq!(last_fu[1] & 0x40, 0x40);

        let mut frames = Vec::new();
        for p in &rtp_packets {
            frames.extend(to_flv.convert(p));
        }
        assert_eq!(frames.len(), 1, "sequence header already emitted");
        assert!(frames[0].is_keyframe);
        assert_eq!(frames[0].timestamp_ms, 40);
        assert_eq!(extract_avc_nalus(&frames[0]), vec![large]);
    }

    #[test]
    fn h265_enhanced_rtmp_round_trip_with_fu_fragmentation() {
        let desc = h265_descriptor();
        let mut to_rtp = FlvToRtpConverter::new(&desc);
        let mut to_flv = RtpToFlvConverter::new(&desc);

        // Large IDR_W_RADL (type 19) requiring RFC 7798 FU fragmentation.
        let mut large = vec![0x26u8, 0x01];
        large.extend(std::iter::repeat(0x77).take(2700));
        let packet = raw_access_unit(0, 0, true, false, hevc_flv_frame(true, &[&large]));
        let rtp_packets = to_rtp.convert(&packet);
        // 3 parameter sets + ceil(2700 / 1197) = 3 FU packets.
        assert_eq!(rtp_packets.len(), 6);
        for (i, p) in rtp_packets.iter().enumerate() {
            assert_eq!(p.kind, PacketKind::Rtp);
            assert_eq!(p.timestamp, 0);
            assert_eq!(p.marker, i + 1 == rtp_packets.len());
        }
        let first_fu = rtp_payload_slice(&rtp_packets[3].payload).unwrap();
        assert_eq!((first_fu[0] >> 1) & 0x3F, 49);
        assert_eq!(first_fu[2] & 0x80, 0x80);
        assert_eq!(first_fu[2] & 0x3F, 19);

        let mut frames = Vec::new();
        for p in &rtp_packets {
            frames.extend(to_flv.convert(p));
        }
        assert_eq!(frames.len(), 2, "expected hvc1 SequenceStart + coded frame");
        assert!(frames[0].is_video && frames[0].is_config);
        assert_eq!(&frames[0].payload[..5], &[0x90, b'h', b'v', b'c', b'1']);
        assert!(!frames[1].is_config);
        assert!(frames[1].is_keyframe);
        assert_eq!(frames[1].timestamp_ms, 0);
        assert_eq!(&frames[1].payload[..5], &[0x93, b'h', b'v', b'c', b'1']);
        assert_eq!(extract_hvcc_nalus(&frames[1]), vec![large]);

        // Small inter frame at timestamp 40ms.
        let small: &[u8] = &[0x02, 0x01, 0xAA, 0xBB];
        let packet = raw_access_unit(0, 40, false, false, hevc_flv_frame(false, &[small]));
        let rtp_packets = to_rtp.convert(&packet);
        assert_eq!(rtp_packets.len(), 1);
        let frames = to_flv.convert(&rtp_packets[0]);
        assert_eq!(frames.len(), 1);
        assert!(!frames[0].is_keyframe);
        assert_eq!(frames[0].timestamp_ms, 40);
        assert_eq!(&frames[0].payload[..5], &[0xA3, b'h', b'v', b'c', b'1']);
        assert_eq!(extract_hvcc_nalus(&frames[0]), vec![small.to_vec()]);
    }

    #[test]
    fn aac_rfc3640_round_trip() {
        let asc: &[u8] = &[0x12, 0x10];
        let desc = descriptor(vec![build_aac_track(1, asc).unwrap()]);
        let mut to_rtp = FlvToRtpConverter::new(&desc);
        let mut to_flv = RtpToFlvConverter::new(&desc);

        let raw: &[u8] = &[0x21, 0x22, 0x23, 0x24];
        let mut tag = Vec::new();
        tag.extend_from_slice(&[0xAF, 0x01]);
        tag.extend_from_slice(raw);
        let tag = Bytes::from(tag);
        let packet = raw_access_unit(1, 0, false, false, tag.clone());

        let rtp_packets = to_rtp.convert(&packet);
        assert_eq!(rtp_packets.len(), 1);
        let rtp = &rtp_packets[0];
        assert_eq!(rtp.kind, PacketKind::Rtp);
        assert_eq!(rtp.track_id, 1);
        assert_eq!(rtp.payload_type, 97);
        assert!(rtp.marker);
        assert_eq!(rtp.timestamp, 0);
        let body = rtp_payload_slice(&rtp.payload).unwrap();
        assert_eq!(&body[..4], &[0x00, 0x10, 0x00, 0x20]);
        assert_eq!(&body[4..], raw);

        let initial = to_flv.initial_config_frames();
        assert_eq!(initial.len(), 1);
        assert!(!initial[0].is_video && initial[0].is_config);
        assert_eq!(&initial[0].payload[..], &[0xAF, 0x00, 0x12, 0x10]);

        let frames = to_flv.convert(rtp);
        assert_eq!(frames.len(), 1, "expected one AAC raw frame per AU");
        assert!(!frames[0].is_video && !frames[0].is_config);
        assert_eq!(frames[0].timestamp_ms, 0);
        assert_eq!(&frames[0].payload[..], &[0xAF, 0x01, 0x21, 0x22, 0x23, 0x24]);

        // Second frame 1000ms later maps through 44.1 kHz RTP cleanly.
        let packet = raw_access_unit(1, 1000, false, false, tag);
        let rtp_packets = to_rtp.convert(&packet);
        assert_eq!(rtp_packets[0].timestamp, 44_100);
        let frames = to_flv.convert(&rtp_packets[0]);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].timestamp_ms, 1000);
    }

    #[test]
    fn opus_enhanced_rtmp_round_trip() {
        let opus_head = build_opus_head(2, 48_000);
        let desc = descriptor(vec![build_opus_track(1, &opus_head).unwrap()]);
        let mut to_rtp = FlvToRtpConverter::new(&desc);
        let mut to_flv = RtpToFlvConverter::new(&desc);

        // SequenceStart (0x90) is config: never emitted as RTP.
        let mut seq_start = vec![0x90, b'O', b'p', b'u', b's'];
        seq_start.extend_from_slice(&opus_head);
        let packet = raw_access_unit(1, 0, false, true, Bytes::from(seq_start));
        assert!(to_rtp.convert(&packet).is_empty());

        // MultichannelConfig (0x94) and SequenceEnd (0x92) also produce no RTP.
        let packet = raw_access_unit(
            1,
            0,
            false,
            true,
            Bytes::from_static(&[0x94, b'O', b'p', b'u', b's', 0x00, 0x02]),
        );
        assert!(to_rtp.convert(&packet).is_empty());
        let packet = raw_access_unit(
            1,
            0,
            false,
            false,
            Bytes::from_static(&[0x92, b'O', b'p', b'u', b's']),
        );
        assert!(to_rtp.convert(&packet).is_empty());

        // CodedFrames (0x91) at 40 ms -> RFC 7587 RTP with raw Opus payload.
        let raw_opus: &[u8] = &[0xF8, 0xFF, 0xFE];
        let mut coded = vec![0x91, b'O', b'p', b'u', b's'];
        coded.extend_from_slice(raw_opus);
        let packet = raw_access_unit(1, 40, false, false, Bytes::from(coded));
        let rtp_packets = to_rtp.convert(&packet);
        assert_eq!(rtp_packets.len(), 1);
        let rtp = &rtp_packets[0];
        assert_eq!(rtp.kind, PacketKind::Rtp);
        assert_eq!(rtp.track_id, 1);
        assert_eq!(rtp.payload_type, 97);
        assert_eq!(rtp.timestamp, 1920, "40 ms at 48 kHz");
        assert!(!rtp.marker, "RFC 7587 marker must be unset");
        assert_eq!(rtp.payload[1] & 0x80, 0, "RTP header marker bit unset");
        assert_eq!(rtp.payload[1] & 0x7F, 97);
        let body = rtp_payload_slice(&rtp.payload).unwrap();
        assert_eq!(body, raw_opus);

        // Initial config frame: Enhanced RTMP SequenceStart with OpusHead.
        let initial = to_flv.initial_config_frames();
        assert_eq!(initial.len(), 1);
        assert!(!initial[0].is_video);
        assert!(initial[0].is_config);
        assert_eq!(initial[0].timestamp_ms, 0);
        assert_eq!(&initial[0].payload[..5], &[0x90, b'O', b'p', b'u', b's']);
        assert_eq!(&initial[0].payload[5..], opus_head.as_slice());

        // RTP -> Enhanced RTMP CodedFrames with identical raw Opus bytes.
        // The first packet anchors the relative timestamp (0 ms).
        let frames = to_flv.convert(rtp);
        assert_eq!(frames.len(), 1);
        assert!(!frames[0].is_video);
        assert!(!frames[0].is_config);
        assert_eq!(frames[0].timestamp_ms, 0);
        assert_eq!(&frames[0].payload[..5], &[0x91, b'O', b'p', b'u', b's']);
        assert_eq!(&frames[0].payload[5..], raw_opus);

        // Second packet 40 ms later maps through the 48 kHz RTP clock.
        let raw_opus2: &[u8] = &[0x78, 0x01, 0x02];
        let mut coded2 = vec![0x91, b'O', b'p', b'u', b's'];
        coded2.extend_from_slice(raw_opus2);
        let packet = raw_access_unit(1, 80, false, false, Bytes::from(coded2));
        let rtp_packets = to_rtp.convert(&packet);
        assert_eq!(rtp_packets[0].timestamp, 3840, "80 ms at 48 kHz");
        let frames = to_flv.convert(&rtp_packets[0]);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].timestamp_ms, 40);
        assert_eq!(&frames[0].payload[5..], raw_opus2);
    }

    #[test]
    fn legacy_flv_opus_to_rtp() {
        let opus_head = build_opus_head(2, 48_000);
        let desc = descriptor(vec![build_opus_track(1, &opus_head).unwrap()]);
        let mut to_rtp = FlvToRtpConverter::new(&desc);

        let raw_opus: &[u8] = &[0x78, 0x01, 0x02];
        let mut tag = vec![0xD0]; // sound_format 13 (legacy FLV Opus)
        tag.extend_from_slice(raw_opus);
        let packet = raw_access_unit(1, 20, false, false, Bytes::from(tag));
        let rtp_packets = to_rtp.convert(&packet);
        assert_eq!(rtp_packets.len(), 1);
        let rtp = &rtp_packets[0];
        assert_eq!(rtp.payload_type, 97);
        assert_eq!(rtp.timestamp, 960, "20 ms at 48 kHz");
        assert!(!rtp.marker);
        assert_eq!(rtp_payload_slice(&rtp.payload).unwrap(), raw_opus);
    }

    #[test]
    fn opus_rtp_to_flv_falls_back_to_default_opus_head() {
        // Descriptor without codec_config (e.g. parsed RTSP SDP): synthesize a
        // stereo OpusHead for the SequenceStart frame.
        let mut track = build_opus_track(1, &build_opus_head(2, 48_000)).unwrap();
        track.codec_config = None;
        let desc = descriptor(vec![track]);
        let to_flv = RtpToFlvConverter::new(&desc);
        let initial = to_flv.initial_config_frames();
        assert_eq!(initial.len(), 1);
        assert_eq!(&initial[0].payload[..5], &[0x90, b'O', b'p', b'u', b's']);
        let config = parse_opus_head(&initial[0].payload[5..]).unwrap();
        assert_eq!(config.channels, 2);
        assert_eq!(config.input_sample_rate, 48_000);
    }

    #[test]
    fn raw_access_unit_passthrough_is_zero_copy() {
        let desc = h264_descriptor();
        let mut to_flv = RtpToFlvConverter::new(&desc);

        let payload = Bytes::from(vec![0x17u8; 512]);
        let ptr = payload.as_ptr();
        let packet = raw_access_unit(0, 123, true, false, payload.clone());
        let frames = to_flv.convert(&packet);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload.as_ptr(), ptr);
        assert_eq!(frames[0].timestamp_ms, 123);
        assert!(frames[0].is_video);
        assert!(frames[0].is_keyframe);
        assert!(!frames[0].is_config);

        // Non-raw packets are passed through unchanged by FlvToRtpConverter.
        let mut to_rtp = FlvToRtpConverter::new(&desc);
        let rtp = MediaPacket::new(
            0,
            PacketKind::Rtp,
            96,
            7,
            9000,
            true,
            true,
            false,
            Bytes::from_static(b"already-rtp"),
        );
        let out = to_rtp.convert(&rtp);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload.as_ptr(), rtp.payload.as_ptr());
    }
}
