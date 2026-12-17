//! Protocol-agnostic media descriptors and zero-copy packet representation.

use std::fmt;
use std::time::Instant;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

/// Origin/transport protocol of a stream.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    Rtsp,
    Rtmp,
    Srt,
    WebRtc,
    Hls,
    Custom(String),
}

impl ProtocolKind {
    /// Parse a URL scheme (e.g. `"rtsp"`, `"rtsps"`) into a protocol kind.
    pub fn from_url_scheme(scheme: &str) -> Option<Self> {
        match scheme.trim().to_ascii_lowercase().as_str() {
            "rtsp" | "rtsps" => Some(ProtocolKind::Rtsp),
            "rtmp" | "rtmps" => Some(ProtocolKind::Rtmp),
            "srt" => Some(ProtocolKind::Srt),
            "webrtc" | "rtc" | "wt" | "wss" | "ws" => Some(ProtocolKind::WebRtc),
            "hls" | "m3u8" | "http" | "https" => Some(ProtocolKind::Hls),
            other if !other.is_empty() => Some(ProtocolKind::Custom(other.to_string())),
            _ => None,
        }
    }
}

impl fmt::Display for ProtocolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolKind::Rtsp => f.write_str("rtsp"),
            ProtocolKind::Rtmp => f.write_str("rtmp"),
            ProtocolKind::Srt => f.write_str("srt"),
            ProtocolKind::WebRtc => f.write_str("webrtc"),
            ProtocolKind::Hls => f.write_str("hls"),
            ProtocolKind::Custom(s) => f.write_str(s),
        }
    }
}

/// Broad media track classification (RFC 4566 / SDP media types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Video,
    Audio,
    Application,
    Data,
    Unknown,
}

impl fmt::Display for MediaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MediaKind::Video => f.write_str("video"),
            MediaKind::Audio => f.write_str("audio"),
            MediaKind::Application => f.write_str("application"),
            MediaKind::Data => f.write_str("data"),
            MediaKind::Unknown => f.write_str("unknown"),
        }
    }
}

/// Normalized codec identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CodecKind {
    H264,
    H265,
    Vp8,
    Vp9,
    Av1,
    Aac,
    Opus,
    Pcmu,
    Pcma,
    Unknown(String),
}

impl fmt::Display for CodecKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecKind::H264 => f.write_str("h264"),
            CodecKind::H265 => f.write_str("h265"),
            CodecKind::Vp8 => f.write_str("vp8"),
            CodecKind::Vp9 => f.write_str("vp9"),
            CodecKind::Av1 => f.write_str("av1"),
            CodecKind::Aac => f.write_str("aac"),
            CodecKind::Opus => f.write_str("opus"),
            CodecKind::Pcmu => f.write_str("pcmu"),
            CodecKind::Pcma => f.write_str("pcma"),
            CodecKind::Unknown(s) => f.write_str(s),
        }
    }
}

/// Description of a single track within a stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackInfo {
    pub track_id: u8,
    pub media_kind: MediaKind,
    pub codec: CodecKind,
    pub payload_type: u8,
    pub clock_rate: u32,
    pub channels: Option<u8>,
    pub control: String,
    pub fmtp: Option<String>,
    /// Raw codec configuration record (`AVCDecoderConfigurationRecord`,
    /// `HEVCDecoderConfigurationRecord`, or `AudioSpecificConfig`).
    #[serde(default)]
    pub codec_config: Option<Vec<u8>>,
}

/// Description of a published stream, preserved across protocols.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamDescriptor {
    pub stream_path: String,
    pub ingest_protocol: ProtocolKind,
    /// Raw SDP preserved for zero-loss RTSP -> RTSP relay.
    pub raw_sdp: Option<String>,
    pub tracks: Vec<TrackInfo>,
    /// Raw AMF0 `onMetaData` message payload for passthrough to RTMP peers.
    #[serde(default)]
    pub rtmp_metadata: Option<Vec<u8>>,
    pub created_at_unix_ms: u64,
}

impl StreamDescriptor {
    /// Current wall-clock time in milliseconds since the Unix epoch.
    pub fn now_unix_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Kind of media packet carried through the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketKind {
    Rtp,
    Rtcp,
    RawAccessUnit,
}

/// A media packet. Cloning is cheap: `Bytes` is refcounted and shared zero-copy
/// between the publisher and every subscriber.
#[derive(Debug, Clone)]
pub struct MediaPacket {
    pub track_id: u8,
    pub kind: PacketKind,
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub marker: bool,
    pub is_keyframe: bool,
    /// Codec configuration packet (SPS/PPS/VPS/AudioSpecificConfig).
    pub is_config: bool,
    /// Composition time offset in milliseconds (for B-frames; usually 0).
    pub cts_offset: i32,
    pub received_at: Instant,
    pub payload: Bytes,
}

impl MediaPacket {
    /// Convenience constructor stamping `received_at` with `Instant::now()`.
    pub fn new(
        track_id: u8,
        kind: PacketKind,
        payload_type: u8,
        sequence: u16,
        timestamp: u32,
        marker: bool,
        is_keyframe: bool,
        is_config: bool,
        payload: Bytes,
    ) -> Self {
        Self {
            track_id,
            kind,
            payload_type,
            sequence,
            timestamp,
            marker,
            is_keyframe,
            is_config,
            cts_offset: 0,
            received_at: Instant::now(),
            payload,
        }
    }

    /// Set the composition time offset (milliseconds) for this packet.
    pub fn with_cts_offset(mut self, cts_offset: i32) -> Self {
        self.cts_offset = cts_offset;
        self
    }

    /// Payload length in bytes.
    pub fn len(&self) -> usize {
        self.payload.len()
    }

    /// True if the payload is empty.
    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_kind_scheme_parsing_and_display() {
        assert_eq!(ProtocolKind::from_url_scheme("RTSP"), Some(ProtocolKind::Rtsp));
        assert_eq!(ProtocolKind::from_url_scheme("rtsps"), Some(ProtocolKind::Rtsp));
        assert_eq!(ProtocolKind::from_url_scheme("rtmp"), Some(ProtocolKind::Rtmp));
        assert_eq!(ProtocolKind::from_url_scheme("srt"), Some(ProtocolKind::Srt));
        assert_eq!(ProtocolKind::from_url_scheme("webrtc"), Some(ProtocolKind::WebRtc));
        assert_eq!(ProtocolKind::from_url_scheme("hls"), Some(ProtocolKind::Hls));
        assert_eq!(
            ProtocolKind::from_url_scheme("custom-proto"),
            Some(ProtocolKind::Custom("custom-proto".into()))
        );
        assert_eq!(ProtocolKind::from_url_scheme(""), None);

        assert_eq!(ProtocolKind::Rtsp.to_string(), "rtsp");
        assert_eq!(ProtocolKind::Custom("quic".into()).to_string(), "quic");
        assert_eq!(CodecKind::H264.to_string(), "h264");
        assert_eq!(MediaKind::Video.to_string(), "video");
    }

    #[test]
    fn protocol_kind_serde_round_trip() {
        for kind in [
            ProtocolKind::Rtsp,
            ProtocolKind::Rtmp,
            ProtocolKind::Srt,
            ProtocolKind::WebRtc,
            ProtocolKind::Hls,
            ProtocolKind::Custom("x".into()),
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            let back: ProtocolKind = serde_json::from_str(&json).unwrap();
            assert_eq!(kind, back);
        }
    }

    #[test]
    fn media_packet_clone_shares_payload_zero_copy() {
        let pkt = MediaPacket::new(
            0,
            PacketKind::Rtp,
            96,
            42,
            1234,
            true,
            true,
            false,
            Bytes::from_static(b"media-payload"),
        );
        let clone = pkt.clone();
        assert_eq!(pkt.payload.as_ptr(), clone.payload.as_ptr());
        assert_eq!(clone.len(), 13);
        assert!(!clone.is_empty());
    }
}
