//! FLV audio/video tag parsing (as carried inside RTMP message types 8 and 9),
//! including Enhanced RTMP (E-RTMP) FourCC tags, plus codec configuration
//! record (AVCC / HVCC / AudioSpecificConfig) parsing and building helpers.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use crate::core::media::{CodecKind, MediaKind, TrackInfo};

/// Parsed metadata for an FLV video tag payload (RTMP message type 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlvVideoInfo {
    /// True for keyframes (`frame_type == 1`).
    pub is_keyframe: bool,
    /// True for decoder configuration packets (AVC/HEVC sequence headers).
    pub is_config: bool,
    /// Normalized codec identifier.
    pub codec: CodecKind,
    /// Composition time offset in milliseconds (signed 24-bit).
    pub cts_offset: i32,
    /// Codec-specific packet type (`avc_packet_type` or E-RTMP packet type).
    pub packet_type: u8,
    /// FLV frame type nibble/bits.
    pub frame_type: u8,
    /// True when the payload uses the Enhanced RTMP FourCC layout.
    pub is_enhanced: bool,
    /// Byte offset where codec data begins inside the original payload.
    pub data_offset: usize,
}

impl FlvVideoInfo {
    /// Slice the codec payload (configuration record or NAL data) from the
    /// original FLV tag payload.
    pub fn data<'a>(&self, payload: &'a [u8]) -> &'a [u8] {
        payload.get(self.data_offset..).unwrap_or(&[])
    }
}

/// Parsed metadata for an FLV audio tag payload (RTMP message type 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlvAudioInfo {
    /// Raw FLV sound format nibble.
    pub sound_format: u8,
    /// Normalized codec identifier.
    pub codec: CodecKind,
    /// True for codec configuration packets (`AAC` `AudioSpecificConfig`,
    /// Enhanced RTMP `SequenceStart` / `MultichannelConfig`).
    pub is_config: bool,
    /// True when the payload uses the Enhanced RTMP FourCC audio layout.
    pub is_enhanced: bool,
    /// Codec-specific packet type (`0` = SequenceStart / AAC sequence header,
    /// `1` = CodedFrames / raw, `2` = SequenceEnd, `4` = MultichannelConfig).
    pub packet_type: u8,
    /// Byte offset where codec data begins inside the original payload.
    pub data_offset: usize,
    /// Sample rate advertised by the FLV audio header.
    pub sample_rate: u32,
    /// Channel count advertised by the FLV audio header.
    pub channels: u8,
}

impl FlvAudioInfo {
    /// Slice the codec payload from the original FLV tag payload.
    pub fn data<'a>(&self, payload: &'a [u8]) -> &'a [u8] {
        payload.get(self.data_offset..).unwrap_or(&[])
    }
}

/// Parsed AAC `AudioSpecificConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AacConfig {
    /// Audio object type (e.g. `2` = AAC-LC).
    pub object_type: u8,
    /// Sampling frequency in Hz.
    pub sample_rate: u32,
    /// Channel count derived from channel configuration.
    pub channels: u8,
    /// Raw configuration bytes encoded as lowercase hexadecimal.
    pub config_hex: String,
}

fn read_i24_be(bytes: &[u8]) -> i32 {
    let raw = ((bytes[0] as i32) << 16) | ((bytes[1] as i32) << 8) | (bytes[2] as i32);
    if raw & 0x80_0000 != 0 {
        raw | !0x00FF_FFFF
    } else {
        raw
    }
}

fn read_u16_be_at(buf: &[u8], pos: usize) -> Option<u16> {
    let bytes = buf.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Parse an FLV video tag payload (RTMP message type 9).
///
/// Supports legacy FLV AVC (`codec_id == 7`), legacy HEVC (`codec_id == 12`),
/// and Enhanced RTMP FourCC tags (`hvc1`, `avc1`, `av01`, `vp09`).
pub fn parse_video_tag(payload: &[u8]) -> Option<FlvVideoInfo> {
    let first = *payload.first()?;

    if first & 0x80 != 0 {
        return parse_enhanced_video(payload);
    }

    let frame_type = (first >> 4) & 0x0F;
    let codec_id = first & 0x0F;
    let codec = match codec_id {
        7 => CodecKind::H264,
        12 => CodecKind::H265,
        2 => CodecKind::Unknown("h263".to_string()),
        4 | 5 => CodecKind::Unknown("vp6".to_string()),
        6 => CodecKind::Unknown("screen".to_string()),
        other => CodecKind::Unknown(format!("flv_video_{other}")),
    };

    let mut info = FlvVideoInfo {
        is_keyframe: frame_type == 1,
        is_config: false,
        codec,
        cts_offset: 0,
        packet_type: 0,
        frame_type,
        is_enhanced: false,
        data_offset: 1,
    };

    if codec_id == 7 || codec_id == 12 {
        if payload.len() < 5 {
            return None;
        }
        let packet_type = payload[1];
        let cts = read_i24_be(&payload[2..5]);
        info.packet_type = packet_type;
        info.is_config = packet_type == 0;
        info.cts_offset = if packet_type == 1 { cts } else { 0 };
        info.data_offset = 5;
    }

    Some(info)
}

fn parse_enhanced_video(payload: &[u8]) -> Option<FlvVideoInfo> {
    if payload.len() < 5 {
        return None;
    }
    let first = payload[0];
    let frame_type = (first >> 4) & 0x07;
    let packet_type = first & 0x0F;
    let fourcc = &payload[1..5];
    let codec = match fourcc {
        b"hvc1" => CodecKind::H265,
        b"avc1" => CodecKind::H264,
        b"av01" => CodecKind::Av1,
        b"vp09" => CodecKind::Vp9,
        other => CodecKind::Unknown(String::from_utf8_lossy(other).to_string()),
    };

    let mut data_offset = 5usize;
    let mut cts_offset = 0i32;
    let mut is_config = false;
    match packet_type {
        // SequenceStart
        0 => {
            is_config = true;
        }
        // CodedFrames: 3-byte signed composition time offset follows FourCC.
        1 => {
            if payload.len() < 8 {
                return None;
            }
            cts_offset = read_i24_be(&payload[5..8]);
            data_offset = 8;
        }
        // SequenceEnd
        2 => {}
        // CodedFramesX: CTS is implicitly zero.
        3 => {}
        // Metadata / MPEG2TSSequenceStart / unknown: payload begins after FourCC.
        _ => {}
    }

    Some(FlvVideoInfo {
        is_keyframe: frame_type == 1,
        is_config,
        codec,
        cts_offset,
        packet_type,
        frame_type,
        is_enhanced: true,
        data_offset,
    })
}

/// Parse an FLV audio tag payload (RTMP message type 8).
///
/// Supports legacy FLV audio (`sound_format == 10` AAC, `sound_format == 13`
/// Opus, ...) and Enhanced RTMP FourCC audio (`sound_format == 9`, e.g.
/// `[0x90, b'O', b'p', b'u', b's', OpusHead...]`).
pub fn parse_audio_tag(payload: &[u8]) -> Option<FlvAudioInfo> {
    let first = *payload.first()?;
    let sound_format = (first >> 4) & 0x0F;

    if sound_format == 9 {
        return parse_enhanced_audio(payload);
    }

    let sound_rate_idx = (first >> 2) & 0x03;
    let channels = if first & 0x01 != 0 { 2 } else { 1 };
    let sample_rate = match sound_rate_idx {
        0 => 5_500,
        1 => 11_000,
        2 => 22_000,
        _ => 44_100,
    };

    let (codec, is_config, packet_type, data_offset, sample_rate) = match sound_format {
        2 | 14 => (
            CodecKind::Unknown("mp3".to_string()),
            false,
            1,
            1,
            sample_rate,
        ),
        7 => (CodecKind::Pcma, false, 1, 1, sample_rate),
        8 => (CodecKind::Pcmu, false, 1, 1, sample_rate),
        10 => {
            if payload.len() < 2 {
                return None;
            }
            let aac_packet_type = payload[1];
            (
                CodecKind::Aac,
                aac_packet_type == 0,
                aac_packet_type,
                2,
                sample_rate,
            )
        }
        11 => (
            CodecKind::Unknown("speex".to_string()),
            false,
            1,
            1,
            sample_rate,
        ),
        // Legacy FLV Opus (`sound_format == 13`): the audio header carries no
        // packet-type byte; every tag is a raw Opus packet at 48 kHz.
        13 => (CodecKind::Opus, false, 1, 1, 48_000),
        0 | 3 => (
            CodecKind::Unknown("pcm".to_string()),
            false,
            1,
            1,
            sample_rate,
        ),
        other => (
            CodecKind::Unknown(format!("flv_audio_{other}")),
            false,
            1,
            1,
            sample_rate,
        ),
    };

    Some(FlvAudioInfo {
        sound_format,
        codec,
        is_config,
        is_enhanced: false,
        packet_type,
        data_offset,
        sample_rate,
        channels,
    })
}

fn parse_enhanced_audio(payload: &[u8]) -> Option<FlvAudioInfo> {
    if payload.len() < 5 {
        return None;
    }
    let first = payload[0];
    let packet_type = first & 0x0F;
    let fourcc = &payload[1..5];
    let codec = match fourcc {
        b"Opus" => CodecKind::Opus,
        b"mp4a" => CodecKind::Aac,
        other => CodecKind::Unknown(String::from_utf8_lossy(other).to_string()),
    };

    Some(FlvAudioInfo {
        sound_format: 9,
        codec,
        is_config: matches!(packet_type, 0 | 4),
        is_enhanced: true,
        packet_type,
        data_offset: 5,
        sample_rate: 48_000,
        channels: 2,
    })
}

/// Parsed RFC 7845 `OpusHead` configuration record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpusConfig {
    /// Channel count (`1..=255`).
    pub channels: u8,
    /// Number of samples to discard at the start of the stream.
    pub pre_skip: u16,
    /// Original input sample rate in Hz (informational).
    pub input_sample_rate: u32,
}

/// Parse an RFC 7845 `OpusHead` identification header.
///
/// Requires at least 19 bytes (`channel_mapping_family == 0` layout), the
/// `OpusHead` magic, version `1`, and a non-zero channel count.
pub fn parse_opus_head(data: &[u8]) -> Option<OpusConfig> {
    if data.len() < 19 {
        return None;
    }
    if &data[0..8] != b"OpusHead" {
        return None;
    }
    let version = data[8];
    if version != 1 {
        return None;
    }
    let channels = data[9];
    if channels == 0 {
        return None;
    }
    let pre_skip = u16::from_le_bytes([data[10], data[11]]);
    let input_sample_rate = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    Some(OpusConfig {
        channels,
        pre_skip,
        input_sample_rate,
    })
}

/// Build a standard 19-byte RFC 7845 `OpusHead` identification header
/// (`pre_skip = 312`, `output_gain = 0`, `channel_mapping_family = 0`).
pub fn build_opus_head(channels: u8, input_sample_rate: u32) -> Vec<u8> {
    let channels = channels.max(1);
    let mut out = Vec::with_capacity(19);
    out.extend_from_slice(b"OpusHead");
    out.push(1); // version
    out.push(channels);
    out.extend_from_slice(&312u16.to_le_bytes()); // pre_skip
    out.extend_from_slice(&input_sample_rate.to_le_bytes());
    out.extend_from_slice(&0i16.to_le_bytes()); // output_gain
    out.push(0); // channel_mapping_family
    out
}

/// Parse an `AVCDecoderConfigurationRecord`.
///
/// Returns `(sps_list, pps_list, nal_length_size)`.
pub fn parse_avcc_sps_pps(avcc: &[u8]) -> Option<(Vec<Vec<u8>>, Vec<Vec<u8>>, u8)> {
    if avcc.len() < 7 {
        return None;
    }
    let nal_length_size = (avcc[4] & 0x03) + 1;
    let num_sps = (avcc[5] & 0x1F) as usize;
    let mut pos = 6usize;

    let mut sps = Vec::with_capacity(num_sps.min(16));
    for _ in 0..num_sps {
        let len = read_u16_be_at(avcc, pos)? as usize;
        pos += 2;
        let end = pos.checked_add(len)?;
        let data = avcc.get(pos..end)?;
        sps.push(data.to_vec());
        pos = end;
    }

    let num_pps = *avcc.get(pos)? as usize;
    pos += 1;
    let mut pps = Vec::with_capacity(num_pps.min(16));
    for _ in 0..num_pps {
        let len = read_u16_be_at(avcc, pos)? as usize;
        pos += 2;
        let end = pos.checked_add(len)?;
        let data = avcc.get(pos..end)?;
        pps.push(data.to_vec());
        pos = end;
    }

    Some((sps, pps, nal_length_size))
}

/// Parse an `HEVCDecoderConfigurationRecord`.
///
/// Returns `(vps_list, sps_list, pps_list, nal_length_size)`.
pub fn parse_hvcc_vps_sps_pps(
    hvcc: &[u8],
) -> Option<(Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>, u8)> {
    if hvcc.len() < 23 {
        return None;
    }
    let nal_length_size = (hvcc[21] & 0x03) + 1;
    let num_arrays = hvcc[22] as usize;
    let mut pos = 23usize;

    let mut vps = Vec::new();
    let mut sps = Vec::new();
    let mut pps = Vec::new();

    for _ in 0..num_arrays {
        if hvcc.len() < pos + 3 {
            return None;
        }
        let nal_unit_type = hvcc[pos] & 0x3F;
        let num_nalus = read_u16_be_at(hvcc, pos + 1)? as usize;
        pos += 3;
        for _ in 0..num_nalus {
            let len = read_u16_be_at(hvcc, pos)? as usize;
            pos += 2;
            let end = pos.checked_add(len)?;
            let data = hvcc.get(pos..end)?.to_vec();
            pos = end;
            match nal_unit_type {
                32 => vps.push(data),
                33 => sps.push(data),
                34 => pps.push(data),
                _ => {}
            }
        }
    }

    Some((vps, sps, pps, nal_length_size))
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: u32) -> Option<u32> {
        if count > 32 {
            return None;
        }
        let mut value = 0u32;
        for _ in 0..count {
            let byte_idx = self.bit_pos / 8;
            let byte = *self.data.get(byte_idx)?;
            let shift = 7 - (self.bit_pos % 8);
            let bit = (byte >> shift) & 1;
            value = (value << 1) | bit as u32;
            self.bit_pos += 1;
        }
        Some(value)
    }
}

const AAC_SAMPLE_RATES: [u32; 13] = [
    96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000,
    7_350,
];

/// Parse an AAC `AudioSpecificConfig`.
pub fn parse_aac_asc(asc: &[u8]) -> Option<AacConfig> {
    if asc.is_empty() {
        return None;
    }
    let mut reader = BitReader::new(asc);
    let mut object_type = reader.read_bits(5)?;
    if object_type == 31 {
        object_type = 32 + reader.read_bits(6)?;
    }
    let freq_index = reader.read_bits(4)?;
    let sample_rate = if freq_index == 15 {
        reader.read_bits(24)?
    } else {
        *AAC_SAMPLE_RATES.get(freq_index as usize)?
    };
    let channel_config = reader.read_bits(4)?;
    let channels = match channel_config {
        1..=6 => channel_config as u8,
        7 => 8,
        _ => 0,
    };

    Some(AacConfig {
        object_type: object_type as u8,
        sample_rate,
        channels,
        config_hex: hex_encode(asc),
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Build an `AVCDecoderConfigurationRecord` from SPS/PPS NAL units.
/// Uses 4-byte NAL length prefixes (`lengthSizeMinusOne == 3`).
pub fn build_avcc_from_sps_pps(sps: &[&[u8]], pps: &[&[u8]]) -> Option<Vec<u8>> {
    if sps.is_empty() || pps.is_empty() || sps.len() > 31 || pps.len() > 255 {
        return None;
    }
    let first_sps = sps[0];
    if first_sps.is_empty() || sps.iter().any(|s| s.len() > u16::MAX as usize) {
        return None;
    }
    if pps.iter().any(|p| p.len() > u16::MAX as usize) {
        return None;
    }

    let profile_idc = first_sps.get(1).copied().unwrap_or(0);
    let profile_compat = first_sps.get(2).copied().unwrap_or(0);
    let level_idc = first_sps.get(3).copied().unwrap_or(0);

    let mut out = Vec::new();
    out.push(1); // configurationVersion
    out.push(profile_idc);
    out.push(profile_compat);
    out.push(level_idc);
    out.push(0xFF); // reserved (6 bits) + lengthSizeMinusOne = 3
    out.push(0xE0 | (sps.len() as u8 & 0x1F)); // reserved (3 bits) + numOfSPS
    for s in sps {
        out.extend_from_slice(&(s.len() as u16).to_be_bytes());
        out.extend_from_slice(s);
    }
    out.push(pps.len() as u8);
    for p in pps {
        out.extend_from_slice(&(p.len() as u16).to_be_bytes());
        out.extend_from_slice(p);
    }
    Some(out)
}

/// Build an `HEVCDecoderConfigurationRecord` from VPS/SPS/PPS NAL units.
/// Uses 4-byte NAL length prefixes (`lengthSizeMinusOne == 3`).
pub fn build_hvcc_from_vps_sps_pps(
    vps: &[&[u8]],
    sps: &[&[u8]],
    pps: &[&[u8]],
) -> Option<Vec<u8>> {
    if vps.is_empty() && sps.is_empty() && pps.is_empty() {
        return None;
    }
    for list in [vps, sps, pps] {
        if list.len() > u16::MAX as usize {
            return None;
        }
        for nal in list {
            if nal.is_empty() || nal.len() > u16::MAX as usize {
                return None;
            }
        }
    }

    // profile_tier_level fields are located at SPS byte offset 3..15:
    // 1 byte profile_space/tier/profile_idc, 4 bytes compat flags,
    // 6 bytes constraint flags, 1 byte level_idc.
    let mut ptl = [0u8; 12];
    if let Some(sps0) = sps.first() {
        for (i, slot) in ptl.iter_mut().enumerate() {
            if let Some(byte) = sps0.get(3 + i) {
                *slot = *byte;
            }
        }
    }

    let mut out = Vec::new();
    out.push(1); // configurationVersion
    out.push(ptl[0]);
    out.extend_from_slice(&ptl[1..5]);
    out.extend_from_slice(&ptl[5..11]);
    out.push(ptl[11]);
    out.extend_from_slice(&[0xF0, 0x00]); // min_spatial_segmentation_idc = 0
    out.push(0xFC); // parallelismType = 0
    out.push(0xFD); // chromaFormat = 1 (4:2:0)
    out.push(0xF8); // bitDepthLumaMinus8 = 0
    out.push(0xF8); // bitDepthChromaMinus8 = 0
    out.extend_from_slice(&[0x00, 0x00]); // avgFrameRate = 0
    out.push(0x0F); // constantFrameRate=0, numTemporalLayers=1, nested=1, lenSize=4

    let arrays: Vec<(u8, &[&[u8]])> = vec![(32, vps), (33, sps), (34, pps)]
        .into_iter()
        .filter(|(_, list)| !list.is_empty())
        .collect();
    out.push(arrays.len() as u8);
    for (nal_unit_type, list) in arrays {
        out.push(0x80 | nal_unit_type); // array_completeness = 1
        out.extend_from_slice(&(list.len() as u16).to_be_bytes());
        for nal in list {
            out.extend_from_slice(&(nal.len() as u16).to_be_bytes());
            out.extend_from_slice(nal);
        }
    }
    Some(out)
}

fn base64_join(list: &[Vec<u8>]) -> String {
    list.iter()
        .map(|bytes| STANDARD.encode(bytes))
        .collect::<Vec<_>>()
        .join(",")
}

/// Build a [`TrackInfo`] for H.264 from an `AVCDecoderConfigurationRecord`,
/// with `fmtp` populated for `synthesize_sdp` (RFC 6184).
pub fn track_info_from_avcc(track_id: u8, avcc: &[u8]) -> Option<TrackInfo> {
    let (sps, pps, _nal_length_size) = parse_avcc_sps_pps(avcc)?;
    let sps0 = sps.first()?;
    let profile = sps0.get(1).copied().unwrap_or(0);
    let compat = sps0.get(2).copied().unwrap_or(0);
    let level = sps0.get(3).copied().unwrap_or(0);

    let mut parameter_sets: Vec<Vec<u8>> = sps;
    parameter_sets.extend(pps);
    let fmtp = format!(
        "packetization-mode=1; sprop-parameter-sets={}; profile-level-id={:02X}{:02X}{:02X}",
        base64_join(&parameter_sets),
        profile,
        compat,
        level
    );

    Some(TrackInfo {
        track_id,
        media_kind: MediaKind::Video,
        codec: CodecKind::H264,
        payload_type: 96,
        clock_rate: 90_000,
        channels: None,
        control: format!("trackID={track_id}"),
        fmtp: Some(fmtp),
        codec_config: Some(avcc.to_vec()),
    })
}

/// Build a [`TrackInfo`] for H.265 from an `HEVCDecoderConfigurationRecord`,
/// with `fmtp` populated for `synthesize_sdp` (RFC 7798).
pub fn track_info_from_hvcc(track_id: u8, hvcc: &[u8]) -> Option<TrackInfo> {
    let (vps, sps, pps, _nal_length_size) = parse_hvcc_vps_sps_pps(hvcc)?;
    let mut parts: Vec<String> = Vec::new();
    if !vps.is_empty() {
        parts.push(format!("sprop-vps={}", base64_join(&vps)));
    }
    if !sps.is_empty() {
        parts.push(format!("sprop-sps={}", base64_join(&sps)));
    }
    if !pps.is_empty() {
        parts.push(format!("sprop-pps={}", base64_join(&pps)));
    }
    if parts.is_empty() {
        return None;
    }

    Some(TrackInfo {
        track_id,
        media_kind: MediaKind::Video,
        codec: CodecKind::H265,
        payload_type: 96,
        clock_rate: 90_000,
        channels: None,
        control: format!("trackID={track_id}"),
        fmtp: Some(parts.join("; ")),
        codec_config: Some(hvcc.to_vec()),
    })
}

/// Build a [`TrackInfo`] for AAC from an `AudioSpecificConfig`, with `fmtp`
/// populated for `synthesize_sdp` (RFC 3640 `MPEG4-GENERIC`).
pub fn track_info_from_aac_asc(track_id: u8, asc: &[u8]) -> Option<TrackInfo> {
    let config = parse_aac_asc(asc)?;
    let sample_rate = if config.sample_rate == 0 {
        44_100
    } else {
        config.sample_rate
    };
    let channels = if config.channels == 0 {
        2
    } else {
        config.channels
    };
    let fmtp = format!(
        "profile-level-id=1;mode=AAC-hbr;sizelength=13;indexlength=3;indexdeltalength=3;config={}",
        config.config_hex
    );

    Some(TrackInfo {
        track_id,
        media_kind: MediaKind::Audio,
        codec: CodecKind::Aac,
        payload_type: 97,
        clock_rate: sample_rate,
        channels: Some(channels),
        control: format!("trackID={track_id}"),
        fmtp: Some(fmtp),
        codec_config: Some(asc.to_vec()),
    })
}

/// Build a [`TrackInfo`] for Opus from an RFC 7845 `OpusHead`, with `fmtp`
/// populated for `synthesize_sdp` (RFC 7587).
///
/// RFC 7587 always uses a 48000 Hz clock and `opus/48000/2` in `rtpmap`;
/// `sprop-stereo` reflects the actual channel layout (`1` for stereo and
/// above, `0` for mono).
pub fn track_info_from_opus_head(track_id: u8, opus_head: &[u8]) -> Option<TrackInfo> {
    let config = parse_opus_head(opus_head)?;
    let stereo = if config.channels >= 2 { 1 } else { 0 };
    let fmtp = format!("minptime=10;useinbandfec=1;sprop-stereo={stereo}");

    Some(TrackInfo {
        track_id,
        media_kind: MediaKind::Audio,
        codec: CodecKind::Opus,
        payload_type: 97,
        clock_rate: 48_000,
        channels: Some(2),
        control: format!("trackID={track_id}"),
        fmtp: Some(fmtp),
        codec_config: Some(opus_head.to_vec()),
    })
}

/// Alias for [`track_info_from_opus_head`].
pub fn build_opus_track(track_id: u8, opus_head: &[u8]) -> Option<TrackInfo> {
    track_info_from_opus_head(track_id, opus_head)
}

/// Alias for [`track_info_from_avcc`].
pub fn build_h264_track(track_id: u8, avcc: &[u8]) -> Option<TrackInfo> {
    track_info_from_avcc(track_id, avcc)
}

/// Alias for [`track_info_from_hvcc`].
pub fn build_h265_track(track_id: u8, hvcc: &[u8]) -> Option<TrackInfo> {
    track_info_from_hvcc(track_id, hvcc)
}

/// Alias for [`track_info_from_aac_asc`].
pub fn build_aac_track(track_id: u8, asc: &[u8]) -> Option<TrackInfo> {
    track_info_from_aac_asc(track_id, asc)
}

/// Alias for [`track_info_from_avcc`].
pub fn build_track_info_from_avcc(track_id: u8, avcc: &[u8]) -> Option<TrackInfo> {
    track_info_from_avcc(track_id, avcc)
}

/// Alias for [`track_info_from_hvcc`].
pub fn build_track_info_from_hvcc(track_id: u8, hvcc: &[u8]) -> Option<TrackInfo> {
    track_info_from_hvcc(track_id, hvcc)
}

/// Alias for [`track_info_from_aac_asc`].
pub fn build_track_info_from_aac_asc(track_id: u8, asc: &[u8]) -> Option<TrackInfo> {
    track_info_from_aac_asc(track_id, asc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::media::{CodecKind, ProtocolKind, StreamDescriptor};
    use crate::protocols::rtsp::sdp::synthesize_sdp;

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

    #[test]
    fn legacy_avc_video_tags() {
        // Keyframe + AVC sequence header.
        let mut payload = vec![0x17, 0x00, 0x00, 0x00, 0x00];
        payload.extend_from_slice(&[1, 0x42, 0xC0, 0x1E]);
        let info = parse_video_tag(&payload).unwrap();
        assert!(info.is_keyframe);
        assert!(info.is_config);
        assert_eq!(info.codec, CodecKind::H264);
        assert_eq!(info.packet_type, 0);
        assert_eq!(info.cts_offset, 0);
        assert_eq!(info.data_offset, 5);
        assert_eq!(info.data(&payload), &[1, 0x42, 0xC0, 0x1E]);
        assert!(!info.is_enhanced);

        // Inter frame + AVC NALU with positive CTS 3000.
        let payload = [0x27, 0x01, 0x00, 0x0B, 0xB8, 0xAA, 0xBB];
        let info = parse_video_tag(&payload).unwrap();
        assert!(!info.is_keyframe);
        assert!(!info.is_config);
        assert_eq!(info.codec, CodecKind::H264);
        assert_eq!(info.packet_type, 1);
        assert_eq!(info.cts_offset, 3000);
        assert_eq!(info.data(&payload), &[0xAA, 0xBB]);

        // Negative signed CTS (-40).
        let payload = [0x17, 0x01, 0xFF, 0xFF, 0xD8, 0x00];
        let info = parse_video_tag(&payload).unwrap();
        assert!(info.is_keyframe);
        assert_eq!(info.cts_offset, -40);

        // Truncated AVC tag.
        assert!(parse_video_tag(&[0x17, 0x01, 0x00]).is_none());
        assert!(parse_video_tag(&[]).is_none());
    }

    #[test]
    fn enhanced_rtmp_video_tags() {
        // hvc1 SequenceStart keyframe.
        let mut payload = vec![0x90, b'h', b'v', b'c', b'1'];
        payload.extend_from_slice(&[0x01, 0x02, 0x03]);
        let info = parse_video_tag(&payload).unwrap();
        assert!(info.is_keyframe);
        assert!(info.is_config);
        assert!(info.is_enhanced);
        assert_eq!(info.codec, CodecKind::H265);
        assert_eq!(info.packet_type, 0);
        assert_eq!(info.cts_offset, 0);
        assert_eq!(info.data(&payload), &[0x01, 0x02, 0x03]);

        // CodedFrames (packet type 1) with 3-byte CTS = 100.
        let payload = [0x91, b'h', b'v', b'c', b'1', 0x00, 0x00, 0x64, 0x99];
        let info = parse_video_tag(&payload).unwrap();
        assert!(info.is_keyframe);
        assert!(!info.is_config);
        assert_eq!(info.codec, CodecKind::H265);
        assert_eq!(info.packet_type, 1);
        assert_eq!(info.cts_offset, 100);
        assert_eq!(info.data_offset, 8);
        assert_eq!(info.data(&payload), &[0x99]);

        // CodedFramesX (packet type 3) forces CTS = 0 and has no CTS bytes.
        let payload = [0x93, b'a', b'v', b'0', b'1', 0xDE, 0xAD];
        let info = parse_video_tag(&payload).unwrap();
        assert_eq!(info.codec, CodecKind::Av1);
        assert_eq!(info.packet_type, 3);
        assert_eq!(info.cts_offset, 0);
        assert_eq!(info.data_offset, 5);
        assert_eq!(info.data(&payload), &[0xDE, 0xAD]);

        // Inter frame + avc1 FourCC.
        let payload = [0xA1, b'a', b'v', b'c', b'1', 0xFF, 0xFF, 0xF6];
        let info = parse_video_tag(&payload).unwrap();
        assert!(!info.is_keyframe);
        assert_eq!(info.codec, CodecKind::H264);
        assert_eq!(info.packet_type, 1);
        assert_eq!(info.cts_offset, -10);

        // vp09 FourCC.
        let payload = [0x93, b'v', b'p', b'0', b'9', 0x00];
        let info = parse_video_tag(&payload).unwrap();
        assert_eq!(info.codec, CodecKind::Vp9);

        // Short enhanced payload is rejected.
        assert!(parse_video_tag(&[0x90, b'h', b'v']).is_none());
        assert!(parse_video_tag(&[0x91, b'h', b'v', b'c', b'1', 0x00]).is_none());
    }

    #[test]
    fn audio_tags_for_aac_and_other_codecs() {
        // AAC sequence header (44100 Hz stereo header bits).
        let payload = [0xAF, 0x00, 0x12, 0x10];
        let info = parse_audio_tag(&payload).unwrap();
        assert_eq!(info.codec, CodecKind::Aac);
        assert!(info.is_config);
        assert_eq!(info.sound_format, 10);
        assert_eq!(info.data_offset, 2);
        assert_eq!(info.sample_rate, 44_100);
        assert_eq!(info.channels, 2);
        assert_eq!(info.data(&payload), &[0x12, 0x10]);

        // AAC raw frame.
        let payload = [0xAF, 0x01, 0x21, 0x22];
        let info = parse_audio_tag(&payload).unwrap();
        assert!(!info.is_config);
        assert_eq!(info.data(&payload), &[0x21, 0x22]);

        // Missing AAC packet type byte.
        assert!(parse_audio_tag(&[0xAF]).is_none());

        // MP3, Opus, PCMA, PCMU.
        let info = parse_audio_tag(&[0x2F, 0xFF, 0xFB]).unwrap();
        assert_eq!(info.codec, CodecKind::Unknown("mp3".to_string()));
        assert!(!info.is_config);
        assert_eq!(info.data_offset, 1);

        let info = parse_audio_tag(&[0xD0, 0x01, 0x02]).unwrap();
        assert_eq!(info.codec, CodecKind::Opus);
        assert_eq!(info.data_offset, 1);

        let info = parse_audio_tag(&[0x70, 0x55]).unwrap();
        assert_eq!(info.codec, CodecKind::Pcma);
        assert_eq!(info.channels, 1);

        let info = parse_audio_tag(&[0x81, 0x55]).unwrap();
        assert_eq!(info.codec, CodecKind::Pcmu);
        assert_eq!(info.channels, 2);

        assert!(parse_audio_tag(&[]).is_none());
    }

    #[test]
    fn enhanced_rtmp_audio_and_legacy_opus_tags() {
        let head = build_opus_head(2, 48_000);

        // Enhanced RTMP SequenceStart: [0x90, "Opus", OpusHead...].
        let mut payload = vec![0x90, b'O', b'p', b'u', b's'];
        payload.extend_from_slice(&head);
        let info = parse_audio_tag(&payload).unwrap();
        assert_eq!(info.sound_format, 9);
        assert_eq!(info.codec, CodecKind::Opus);
        assert!(info.is_enhanced);
        assert_eq!(info.packet_type, 0);
        assert!(info.is_config);
        assert_eq!(info.data_offset, 5);
        assert_eq!(info.sample_rate, 48_000);
        assert_eq!(info.channels, 2);
        assert_eq!(info.data(&payload), head.as_slice());
        assert!(parse_opus_head(info.data(&payload)).is_some());

        // Enhanced RTMP MultichannelConfig (auxiliary config metadata).
        let payload = [0x94, b'O', b'p', b'u', b's', 0x00, 0x02];
        let info = parse_audio_tag(&payload).unwrap();
        assert_eq!(info.codec, CodecKind::Opus);
        assert!(info.is_enhanced);
        assert_eq!(info.packet_type, 4);
        assert!(info.is_config);
        assert_eq!(info.data(&payload), &[0x00, 0x02]);

        // Enhanced RTMP CodedFrames.
        let payload = [0x91, b'O', b'p', b'u', b's', 0xF8, 0xFF, 0xFE];
        let info = parse_audio_tag(&payload).unwrap();
        assert_eq!(info.codec, CodecKind::Opus);
        assert!(info.is_enhanced);
        assert_eq!(info.packet_type, 1);
        assert!(!info.is_config);
        assert_eq!(info.data(&payload), &[0xF8, 0xFF, 0xFE]);

        // Enhanced RTMP SequenceEnd.
        let payload = [0x92, b'O', b'p', b'u', b's'];
        let info = parse_audio_tag(&payload).unwrap();
        assert_eq!(info.codec, CodecKind::Opus);
        assert_eq!(info.packet_type, 2);
        assert!(!info.is_config);
        assert!(info.data(&payload).is_empty());

        // Bonus mp4a FourCC maps to AAC.
        let payload = [0x90, b'm', b'p', b'4', b'a', 0x12, 0x10];
        let info = parse_audio_tag(&payload).unwrap();
        assert_eq!(info.codec, CodecKind::Aac);
        assert!(info.is_config);
        assert_eq!(info.packet_type, 0);

        // Unsupported FourCCs fall back to Unknown.
        let payload = [0x91, b'f', b'L', b'a', b'C', 0x00];
        let info = parse_audio_tag(&payload).unwrap();
        assert_eq!(info.codec, CodecKind::Unknown("fLaC".to_string()));
        let payload = [0x91, b'.', b'm', b'p', b'3', 0x00];
        assert_eq!(
            parse_audio_tag(&payload).unwrap().codec,
            CodecKind::Unknown(".mp3".to_string())
        );
        let payload = [0x91, b'a', b'c', b'-', b'3', 0x00];
        assert_eq!(
            parse_audio_tag(&payload).unwrap().codec,
            CodecKind::Unknown("ac-3".to_string())
        );

        // Truncated enhanced tag is rejected.
        assert!(parse_audio_tag(&[0x90, b'O', b'p', b'u']).is_none());

        // Legacy FLV Opus (sound_format == 13).
        let payload = [0xD0, 0xF8, 0xFF, 0xFE];
        let info = parse_audio_tag(&payload).unwrap();
        assert_eq!(info.sound_format, 13);
        assert_eq!(info.codec, CodecKind::Opus);
        assert!(!info.is_enhanced);
        assert_eq!(info.packet_type, 1);
        assert!(!info.is_config);
        assert_eq!(info.data_offset, 1);
        assert_eq!(info.sample_rate, 48_000);
        assert_eq!(info.data(&payload), &[0xF8, 0xFF, 0xFE]);
    }

    #[test]
    fn opus_head_and_track_info_sdp_round_trip() {
        let head = build_opus_head(2, 48_000);
        assert_eq!(head.len(), 19);
        assert_eq!(&head[0..8], b"OpusHead");
        assert_eq!(head[8], 1);
        assert_eq!(head[9], 2);
        assert_eq!(u16::from_le_bytes([head[10], head[11]]), 312);
        assert_eq!(
            u32::from_le_bytes([head[12], head[13], head[14], head[15]]),
            48_000
        );
        assert_eq!(i16::from_le_bytes([head[16], head[17]]), 0);
        assert_eq!(head[18], 0);

        let cfg = parse_opus_head(&head).unwrap();
        assert_eq!(cfg.channels, 2);
        assert_eq!(cfg.pre_skip, 312);
        assert_eq!(cfg.input_sample_rate, 48_000);

        // Mono header keeps 48 kHz clock and sets sprop-stereo=0.
        let mono = build_opus_head(1, 48_000);
        let mono_track = track_info_from_opus_head(1, &mono).unwrap();
        assert_eq!(mono_track.codec, CodecKind::Opus);
        assert_eq!(mono_track.clock_rate, 48_000);
        assert_eq!(mono_track.channels, Some(2));
        assert_eq!(
            mono_track.fmtp.as_deref(),
            Some("minptime=10;useinbandfec=1;sprop-stereo=0")
        );

        // Invalid inputs.
        assert!(parse_opus_head(&head[..18]).is_none());
        let mut bad = head.clone();
        bad[0] = b'X';
        assert!(parse_opus_head(&bad).is_none());
        let mut bad = head.clone();
        bad[8] = 2;
        assert!(parse_opus_head(&bad).is_none());
        let mut bad = head.clone();
        bad[9] = 0;
        assert!(parse_opus_head(&bad).is_none());
        assert!(track_info_from_opus_head(1, &bad).is_none());

        // TrackInfo + SDP synthesis round-trip through the SDP parser.
        let track = track_info_from_opus_head(1, &head).unwrap();
        assert_eq!(track.media_kind, MediaKind::Audio);
        assert_eq!(track.payload_type, 97);
        assert_eq!(track.clock_rate, 48_000);
        assert_eq!(track.channels, Some(2));
        assert_eq!(
            track.fmtp.as_deref(),
            Some("minptime=10;useinbandfec=1;sprop-stereo=1")
        );
        assert_eq!(track.codec_config.as_deref(), Some(head.as_slice()));

        let sdp = synthesize_sdp(&descriptor(vec![track]));
        assert!(sdp.contains("m=audio 0 RTP/AVP 97\r\n"));
        assert!(sdp.contains("a=rtpmap:97 opus/48000/2\r\n"));
        assert!(sdp.contains("a=fmtp:97 minptime=10;useinbandfec=1;sprop-stereo=1\r\n"));
        let parsed = crate::protocols::rtsp::sdp::parse_sdp(&sdp);
        assert_eq!(parsed.tracks.len(), 1);
        assert_eq!(parsed.tracks[0].codec, CodecKind::Opus);
        assert_eq!(parsed.tracks[0].payload_type, 97);
        assert_eq!(parsed.tracks[0].clock_rate, 48_000);
        assert_eq!(parsed.tracks[0].channels, Some(2));
        assert_eq!(
            parsed.tracks[0].fmtp.as_deref(),
            Some("minptime=10;useinbandfec=1;sprop-stereo=1")
        );

        // Alias.
        assert!(build_opus_track(1, &head).is_some());
    }

    #[test]
    fn avcc_parse_and_build_round_trip() {
        let sps: &[u8] = &[0x67, 0x42, 0xC0, 0x1E, 0xAA, 0xBB];
        let pps: &[u8] = &[0x68, 0xCE, 0x3C, 0x80];
        let avcc = build_avcc_from_sps_pps(&[sps], &[pps]).unwrap();
        assert_eq!(avcc[0], 1);
        assert_eq!(&avcc[1..4], &[0x42, 0xC0, 0x1E]);
        assert_eq!(avcc[4] & 0x03, 3); // 4-byte NAL lengths
        assert_eq!(avcc[5] & 0x1F, 1);

        let (sps_out, pps_out, nal_len) = parse_avcc_sps_pps(&avcc).unwrap();
        assert_eq!(sps_out, vec![sps.to_vec()]);
        assert_eq!(pps_out, vec![pps.to_vec()]);
        assert_eq!(nal_len, 4);

        // Multiple parameter sets.
        let sps2: &[u8] = &[0x67, 0x4D, 0x40, 0x1F];
        let pps2: &[u8] = &[0x68, 0xEE, 0x3C, 0x80];
        let avcc2 = build_avcc_from_sps_pps(&[sps, sps2], &[pps, pps2]).unwrap();
        let (sps_out, pps_out, nal_len) = parse_avcc_sps_pps(&avcc2).unwrap();
        assert_eq!(sps_out.len(), 2);
        assert_eq!(pps_out.len(), 2);
        assert_eq!(nal_len, 4);

        // Truncated / invalid inputs.
        assert!(parse_avcc_sps_pps(&avcc[..avcc.len() - 1]).is_none());
        assert!(parse_avcc_sps_pps(&[1, 2, 3]).is_none());
        assert!(build_avcc_from_sps_pps(&[], &[pps]).is_none());
        assert!(build_avcc_from_sps_pps(&[sps], &[]).is_none());
    }

    #[test]
    fn hvcc_parse_and_build_round_trip() {
        let vps: &[u8] = &[0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF];
        // 2-byte NAL header + 1 byte vps_id/flags + 12-byte PTL + extra payload.
        let sps: &[u8] = &[
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x5A, 0xAA, 0xBB,
        ];
        let pps: &[u8] = &[0x44, 0x01, 0xC0, 0xF2, 0x00];

        let hvcc = build_hvcc_from_vps_sps_pps(&[vps], &[sps], &[pps]).unwrap();
        assert_eq!(hvcc.len(), 23 + (3 + 2 + vps.len()) + (3 + 2 + sps.len()) + (3 + 2 + pps.len()));
        assert_eq!(hvcc[0], 1);
        assert_eq!(hvcc[1], 0x01); // general_profile_idc = 1
        assert_eq!(hvcc[12], 0x5A); // general_level_idc
        assert_eq!(hvcc[21] & 0x03, 3);
        assert_eq!(hvcc[22], 3); // VPS + SPS + PPS arrays

        let (vps_out, sps_out, pps_out, nal_len) = parse_hvcc_vps_sps_pps(&hvcc).unwrap();
        assert_eq!(vps_out, vec![vps.to_vec()]);
        assert_eq!(sps_out, vec![sps.to_vec()]);
        assert_eq!(pps_out, vec![pps.to_vec()]);
        assert_eq!(nal_len, 4);

        // Partial arrays are allowed.
        let hvcc2 = build_hvcc_from_vps_sps_pps(&[], &[sps], &[pps]).unwrap();
        assert_eq!(hvcc2[22], 2);
        let (vps_out, sps_out, pps_out, _) = parse_hvcc_vps_sps_pps(&hvcc2).unwrap();
        assert!(vps_out.is_empty());
        assert_eq!(sps_out.len(), 1);
        assert_eq!(pps_out.len(), 1);

        assert!(build_hvcc_from_vps_sps_pps(&[], &[], &[]).is_none());
        assert!(parse_hvcc_vps_sps_pps(&hvcc[..10]).is_none());
        assert!(parse_hvcc_vps_sps_pps(&hvcc[..hvcc.len() - 1]).is_none());
    }

    #[test]
    fn aac_asc_parsing() {
        let cfg = parse_aac_asc(&[0x12, 0x10]).unwrap();
        assert_eq!(cfg.object_type, 2);
        assert_eq!(cfg.sample_rate, 44_100);
        assert_eq!(cfg.channels, 2);
        assert_eq!(cfg.config_hex, "1210");

        let cfg = parse_aac_asc(&[0x11, 0x90]).unwrap();
        assert_eq!(cfg.object_type, 2);
        assert_eq!(cfg.sample_rate, 48_000);
        assert_eq!(cfg.channels, 2);
        assert_eq!(cfg.config_hex, "1190");

        let cfg = parse_aac_asc(&[0x12, 0x08]).unwrap();
        assert_eq!(cfg.sample_rate, 44_100);
        assert_eq!(cfg.channels, 1);

        // HE-AAC object type 5 (SBR).
        let cfg = parse_aac_asc(&[0x2B, 0x92, 0x08, 0x00]).unwrap();
        assert_eq!(cfg.object_type, 5);

        assert!(parse_aac_asc(&[]).is_none());
        assert!(parse_aac_asc(&[0x12]).is_none());
    }

    #[test]
    fn track_info_fmtp_generates_compliant_sdp() {
        let sps: &[u8] = &[0x67, 0x42, 0xC0, 0x1E, 0xAA];
        let pps: &[u8] = &[0x68, 0xCE, 0x3C, 0x80];
        let avcc = build_avcc_from_sps_pps(&[sps], &[pps]).unwrap();
        let h264 = track_info_from_avcc(0, &avcc).unwrap();
        assert_eq!(h264.codec, CodecKind::H264);
        assert_eq!(h264.codec_config.as_deref(), Some(avcc.as_slice()));
        let fmtp = h264.fmtp.clone().unwrap();
        assert!(fmtp.contains("packetization-mode=1"));
        assert!(fmtp.contains("profile-level-id=42C01E"));
        assert!(fmtp.contains(&format!("sprop-parameter-sets={},{}", STANDARD.encode(sps), STANDARD.encode(pps))));

        let sdp = synthesize_sdp(&descriptor(vec![h264]));
        assert!(sdp.contains("m=video 0 RTP/AVP 96\r\n"));
        assert!(sdp.contains("a=rtpmap:96 H264/90000\r\n"));
        assert!(sdp.contains("a=fmtp:96 packetization-mode=1; sprop-parameter-sets="));
        assert!(sdp.contains("profile-level-id=42C01E\r\n"));

        let vps: &[u8] = &[0x40, 0x01, 0x0C, 0x01];
        let hevc_sps: &[u8] = &[
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x5A,
        ];
        let hevc_pps: &[u8] = &[0x44, 0x01, 0xC0, 0xF2];
        let hvcc = build_hvcc_from_vps_sps_pps(&[vps], &[hevc_sps], &[hevc_pps]).unwrap();
        let h265 = track_info_from_hvcc(1, &hvcc).unwrap();
        assert_eq!(h265.codec, CodecKind::H265);
        let fmtp = h265.fmtp.clone().unwrap();
        assert_eq!(
            fmtp,
            format!(
                "sprop-vps={}; sprop-sps={}; sprop-pps={}",
                STANDARD.encode(vps),
                STANDARD.encode(hevc_sps),
                STANDARD.encode(hevc_pps)
            )
        );
        let sdp = synthesize_sdp(&descriptor(vec![h265]));
        assert!(sdp.contains("a=rtpmap:96 H265/90000\r\n"));
        assert!(sdp.contains("a=fmtp:96 sprop-vps="));

        let asc = [0x12, 0x10];
        let aac = track_info_from_aac_asc(2, &asc).unwrap();
        assert_eq!(aac.codec, CodecKind::Aac);
        assert_eq!(aac.clock_rate, 44_100);
        assert_eq!(aac.channels, Some(2));
        let sdp = synthesize_sdp(&descriptor(vec![aac]));
        assert!(sdp.contains("a=rtpmap:97 MPEG4-GENERIC/44100/2\r\n"));
        assert!(sdp.contains("a=fmtp:97 profile-level-id=1;mode=AAC-hbr;sizelength=13;indexlength=3;indexdeltalength=3;config=1210\r\n"));

        // Aliases.
        assert!(build_h264_track(0, &avcc).is_some());
        assert!(build_h265_track(1, &hvcc).is_some());
        assert!(build_aac_track(2, &asc).is_some());
    }
}
