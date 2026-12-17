//! Minimal SDP parsing/synthesis for RTSP `DESCRIBE` / `ANNOUNCE`.

use crate::core::media::{CodecKind, MediaKind, StreamDescriptor, TrackInfo};

/// Result of parsing an SDP document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSdp {
    pub tracks: Vec<TrackInfo>,
    pub raw: String,
}

/// Map an SDP `rtpmap` encoding name to a normalized [`CodecKind`].
pub fn map_codec_name(encoding: &str) -> CodecKind {
    match encoding.trim().to_ascii_uppercase().as_str() {
        "H264" => CodecKind::H264,
        "H265" | "HEVC" => CodecKind::H265,
        "VP8" => CodecKind::Vp8,
        "VP9" => CodecKind::Vp9,
        "AV1" => CodecKind::Av1,
        "MPEG4-GENERIC" | "MP4A-LATM" | "AAC" => CodecKind::Aac,
        "OPUS" => CodecKind::Opus,
        "PCMU" => CodecKind::Pcmu,
        "PCMA" => CodecKind::Pcma,
        _ => CodecKind::Unknown(encoding.trim().to_string()),
    }
}

fn codec_encoding_name(codec: &CodecKind) -> &str {
    match codec {
        CodecKind::H264 => "H264",
        CodecKind::H265 => "H265",
        CodecKind::Vp8 => "VP8",
        CodecKind::Vp9 => "VP9",
        CodecKind::Av1 => "AV1",
        CodecKind::Aac => "MPEG4-GENERIC",
        CodecKind::Opus => "opus",
        CodecKind::Pcmu => "PCMU",
        CodecKind::Pcma => "PCMA",
        CodecKind::Unknown(s) if !s.is_empty() => s.as_str(),
        CodecKind::Unknown(_) => "UNKNOWN",
    }
}

fn media_kind_from_sdp(media: &str) -> MediaKind {
    match media.trim().to_ascii_lowercase().as_str() {
        "video" => MediaKind::Video,
        "audio" => MediaKind::Audio,
        "application" => MediaKind::Application,
        "data" => MediaKind::Data,
        _ => MediaKind::Unknown,
    }
}

fn sdp_media_name(kind: MediaKind) -> &'static str {
    match kind {
        MediaKind::Video => "video",
        MediaKind::Audio => "audio",
        MediaKind::Application | MediaKind::Data | MediaKind::Unknown => "application",
    }
}

struct TrackBuilder {
    track: TrackInfo,
    saw_rtpmap: bool,
}

impl TrackBuilder {
    fn new(media: &str, fmt: &str) -> Self {
        let payload_type = fmt.trim().parse::<u8>().unwrap_or(96);
        let media_kind = media_kind_from_sdp(media);
        let default_clock = match media_kind {
            MediaKind::Video => 90_000,
            MediaKind::Audio => 8_000,
            _ => 90_000,
        };
        let (codec, clock_rate, channels) = match payload_type {
            0 => (CodecKind::Pcmu, 8_000, Some(1)),
            8 => (CodecKind::Pcma, 8_000, Some(1)),
            pt => (CodecKind::Unknown(format!("PT{pt}")), default_clock, None),
        };
        Self {
            track: TrackInfo {
                track_id: 0,
                media_kind,
                codec,
                payload_type,
                clock_rate,
                channels,
                control: String::new(),
                fmtp: None,
                codec_config: None,
            },
            saw_rtpmap: false,
        }
    }

    fn rtpmap_matches(&self, pt: u8) -> bool {
        pt == self.track.payload_type || !self.saw_rtpmap
    }

    fn apply_rtpmap(&mut self, pt: u8, encoding: &str, clock: Option<u32>, channels: Option<u8>) {
        if !self.rtpmap_matches(pt) {
            return;
        }
        if pt != self.track.payload_type {
            self.track.payload_type = pt;
        }
        self.track.codec = map_codec_name(encoding);
        if let Some(clock) = clock {
            self.track.clock_rate = clock;
        }
        if let Some(ch) = channels {
            self.track.channels = Some(ch);
        } else if matches!(self.track.codec, CodecKind::Pcmu | CodecKind::Pcma) {
            self.track.channels = Some(1);
        }
        self.saw_rtpmap = true;
    }
}

/// Parse an SDP document into per-media [`TrackInfo`] entries.
///
/// Track ids are assigned sequentially (`0, 1, ...`) per `m=` block.
pub fn parse_sdp(sdp: &str) -> ParsedSdp {
    let mut tracks: Vec<TrackInfo> = Vec::new();
    let mut current: Option<TrackBuilder> = None;

    for raw_line in sdp.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("m=") {
            if let Some(builder) = current.take() {
                tracks.push(finish_track(builder, tracks.len()));
            }
            let mut tokens = rest.split_whitespace();
            let media = tokens.next().unwrap_or("");
            let _port = tokens.next().unwrap_or("0");
            let _proto = tokens.next().unwrap_or("RTP/AVP");
            let fmt = tokens.next().unwrap_or("96");
            current = Some(TrackBuilder::new(media, fmt));
            continue;
        }
        let Some(builder) = current.as_mut() else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("a=rtpmap:") {
            let mut parts = rest.split_whitespace();
            let Some(pt_tok) = parts.next() else {
                continue;
            };
            let Some(enc_spec) = parts.next() else {
                continue;
            };
            let Ok(pt) = pt_tok.trim().parse::<u8>() else {
                continue;
            };
            let mut enc_parts = enc_spec.split('/');
            let encoding = enc_parts.next().unwrap_or("");
            let clock = enc_parts.next().and_then(|c| c.trim().parse::<u32>().ok());
            let channels = enc_parts.next().and_then(|c| c.trim().parse::<u8>().ok());
            builder.apply_rtpmap(pt, encoding, clock, channels);
        } else if let Some(rest) = line.strip_prefix("a=fmtp:") {
            let rest = rest.trim();
            let (pt_tok, params) = match rest.split_once(char::is_whitespace) {
                Some((a, b)) => (a, b.trim()),
                None => (rest, ""),
            };
            let Ok(pt) = pt_tok.parse::<u8>() else {
                continue;
            };
            if builder.rtpmap_matches(pt) {
                builder.track.fmtp = Some(params.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("a=control:") {
            builder.track.control = rest.trim().to_string();
        }
    }
    if let Some(builder) = current.take() {
        tracks.push(finish_track(builder, tracks.len()));
    }

    ParsedSdp {
        tracks,
        raw: sdp.to_string(),
    }
}

fn finish_track(mut builder: TrackBuilder, index: usize) -> TrackInfo {
    builder.track.track_id = index as u8;
    // Static payload type fallbacks when no rtpmap was present.
    if let CodecKind::Unknown(_) = &builder.track.codec {
        match builder.track.payload_type {
            0 => {
                builder.track.codec = CodecKind::Pcmu;
                builder.track.clock_rate = 8_000;
                builder.track.channels = Some(1);
            }
            8 => {
                builder.track.codec = CodecKind::Pcma;
                builder.track.clock_rate = 8_000;
                builder.track.channels = Some(1);
            }
            _ => {}
        }
    }
    builder.track
}

/// Rewrite an SDP document so session-level `a=control:*` and per-media
/// `a=control:trackID=<idx>` are present (all other lines preserved verbatim).
pub fn rewrite_sdp_with_track_controls(raw_sdp: &str) -> String {
    let lines: Vec<&str> = raw_sdp
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .collect();
    let first_media = lines.iter().position(|l| l.starts_with("m="));
    let session_end = first_media.unwrap_or(lines.len());

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 4);
    let mut session_control_added = false;
    for &line in &lines[..session_end] {
        if line.starts_with("a=control:") || line == "a=control" {
            if !session_control_added {
                out.push("a=control:*".to_string());
                session_control_added = true;
            }
        } else {
            out.push(line.to_string());
        }
    }
    if !session_control_added {
        out.push("a=control:*".to_string());
    }

    if let Some(first_media) = first_media {
        let mut media_count = 0usize;
        let mut current_has_control = false;
        for &line in &lines[first_media..] {
            if line.starts_with("m=") {
                if media_count > 0 && !current_has_control {
                    out.push(format!("a=control:trackID={}", media_count - 1));
                }
                media_count += 1;
                current_has_control = false;
                out.push(line.to_string());
            } else if line.starts_with("a=control:") || line == "a=control" {
                if !current_has_control {
                    out.push(format!("a=control:trackID={}", media_count - 1));
                    current_has_control = true;
                }
            } else {
                out.push(line.to_string());
            }
        }
        if media_count > 0 && !current_has_control {
            out.push(format!("a=control:trackID={}", media_count - 1));
        }
    }

    let mut result = out.join("\r\n");
    result.push_str("\r\n");
    result
}

/// Synthesize an SDP document from a [`StreamDescriptor`] (fallback when no
/// raw SDP is available, e.g. for cross-protocol relay).
pub fn synthesize_sdp(descriptor: &StreamDescriptor) -> String {
    let mut lines: Vec<String> = vec![
        "v=0".to_string(),
        "o=- 0 0 IN IP4 0.0.0.0".to_string(),
        "s=SereinRelay".to_string(),
        "c=IN IP4 0.0.0.0".to_string(),
        "t=0 0".to_string(),
        "a=control:*".to_string(),
    ];
    let mut tracks: Vec<&TrackInfo> = descriptor.tracks.iter().collect();
    tracks.sort_by_key(|t| t.track_id);
    for track in tracks {
        let media = sdp_media_name(track.media_kind);
        lines.push(format!("m={} 0 RTP/AVP {}", media, track.payload_type));
        let enc = codec_encoding_name(&track.codec);
        match track.channels {
            Some(ch) => lines.push(format!(
                "a=rtpmap:{} {}/{}/{}",
                track.payload_type, enc, track.clock_rate, ch
            )),
            None => lines.push(format!(
                "a=rtpmap:{} {}/{}",
                track.payload_type, enc, track.clock_rate
            )),
        }
        if let Some(fmtp) = &track.fmtp {
            if !fmtp.is_empty() {
                lines.push(format!("a=fmtp:{} {}", track.payload_type, fmtp));
            }
        }
        lines.push(format!("a=control:trackID={}", track.track_id));
    }
    let mut result = lines.join("\r\n");
    result.push_str("\r\n");
    result
}

/// Extract the numeric value following a `key=` token (case-insensitive).
fn extract_key_number(uri: &str, key: &str) -> Option<u32> {
    let lower_uri = uri.to_ascii_lowercase();
    let lower_key = key.to_ascii_lowercase();
    let idx = lower_uri.find(&lower_key)?;
    let rest = &uri[idx + key.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// Resolve an RTSP `SETUP` request URI to a track id.
///
/// Matches `trackID=<n>`, `streamid=<n>`, exact/suffix match against
/// `track.control`, and falls back to track 0 when only one track exists.
pub fn resolve_track_id(setup_uri: &str, _stream_path: &str, tracks: &[TrackInfo]) -> Option<u8> {
    for key in ["trackID=", "streamid="] {
        if let Some(n) = extract_key_number(setup_uri, key) {
            if let Some(track) = tracks.iter().find(|t| t.track_id as u32 == n) {
                return Some(track.track_id);
            }
            return tracks.get(n as usize).map(|t| t.track_id);
        }
    }

    let uri_no_slash = setup_uri.trim().trim_end_matches('/');
    for track in tracks {
        let control = track.control.trim().trim_end_matches('/');
        if control.is_empty() || control == "*" {
            continue;
        }
        if uri_no_slash == control || uri_no_slash.ends_with(control) {
            return Some(track.track_id);
        }
        if control.starts_with("rtsp://") {
            if let (Ok(ctrl_url), Ok(setup_url)) = (url::Url::parse(control), url::Url::parse(setup_uri))
            {
                if ctrl_url.path() == setup_url.path() {
                    return Some(track.track_id);
                }
            }
        }
    }

    if tracks.len() == 1 {
        return Some(tracks[0].track_id);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::media::ProtocolKind;

    const FFMPEG_H264_AAC_SDP: &str = "v=0\r\n\
o=- 0 0 IN IP4 127.0.0.1\r\n\
s=No Name\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
a=tool:libavformat 60.16.100\r\n\
m=video 0 RTP/AVP 96\r\n\
b=AS:2000\r\n\
a=rtpmap:96 H264/90000\r\n\
a=fmtp:96 packetization-mode=1; sprop-parameter-sets=Z0IAKeKQFAe2AtwEBAaQeJEV,aM48gA==; profile-level-id=42C01E\r\n\
a=control:streamid=0\r\n\
m=audio 0 RTP/AVP 97\r\n\
b=AS:128\r\n\
a=rtpmap:97 MPEG4-GENERIC/44100/2\r\n\
a=fmtp:97 profile-level-id=1;mode=AAC-hbr;sizelength=13;indexlength=3;indexdeltalength=3; config=1210\r\n\
a=control:streamid=1\r\n";

    #[test]
    fn parses_ffmpeg_h264_aac_sdp() {
        let parsed = parse_sdp(FFMPEG_H264_AAC_SDP);
        assert_eq!(parsed.tracks.len(), 2);
        assert_eq!(parsed.raw, FFMPEG_H264_AAC_SDP);

        let v = &parsed.tracks[0];
        assert_eq!(v.track_id, 0);
        assert_eq!(v.media_kind, MediaKind::Video);
        assert_eq!(v.codec, CodecKind::H264);
        assert_eq!(v.payload_type, 96);
        assert_eq!(v.clock_rate, 90_000);
        assert_eq!(v.channels, None);
        assert_eq!(v.control, "streamid=0");
        assert!(v.fmtp.as_deref().unwrap().contains("packetization-mode=1"));

        let a = &parsed.tracks[1];
        assert_eq!(a.track_id, 1);
        assert_eq!(a.media_kind, MediaKind::Audio);
        assert_eq!(a.codec, CodecKind::Aac);
        assert_eq!(a.payload_type, 97);
        assert_eq!(a.clock_rate, 44_100);
        assert_eq!(a.channels, Some(2));
        assert_eq!(a.control, "streamid=1");
        assert!(a.fmtp.as_deref().unwrap().contains("config=1210"));
    }

    #[test]
    fn parses_h265_and_static_audio_codecs() {
        let sdp = "v=0\r\n\
m=video 0 RTP/AVP 98\r\n\
a=rtpmap:98 HEVC/90000\r\n\
a=control:trackID=0\r\n\
m=audio 0 RTP/AVP 0\r\n\
a=control:trackID=1\r\n\
m=audio 0 RTP/AVP 8\r\n\
a=control:trackID=2\r\n\
m=audio 0 RTP/AVP 111\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=control:trackID=3\r\n\
m=video 0 RTP/AVP 99\r\n\
a=rtpmap:99 H265/90000\r\n\
m=video 0 RTP/AVP 100\r\n\
a=rtpmap:100 VP8/90000\r\n\
m=video 0 RTP/AVP 101\r\n\
a=rtpmap:101 VP9/90000\r\n\
m=video 0 RTP/AVP 102\r\n\
a=rtpmap:102 AV1/90000\r\n\
m=audio 0 RTP/AVP 103\r\n\
a=rtpmap:103 MP4A-LATM/48000/2\r\n\
m=application 0 RTP/AVP 104\r\n\
a=rtpmap:104 SOME-CUSTOM/90000\r\n";
        let parsed = parse_sdp(sdp);
        assert_eq!(parsed.tracks.len(), 10);
        let t = &parsed.tracks;
        assert_eq!(t[0].codec, CodecKind::H265);
        assert_eq!(t[1].codec, CodecKind::Pcmu);
        assert_eq!(t[1].clock_rate, 8_000);
        assert_eq!(t[1].channels, Some(1));
        assert_eq!(t[2].codec, CodecKind::Pcma);
        assert_eq!(t[3].codec, CodecKind::Opus);
        assert_eq!(t[3].channels, Some(2));
        assert_eq!(t[4].codec, CodecKind::H265);
        assert_eq!(t[5].codec, CodecKind::Vp8);
        assert_eq!(t[6].codec, CodecKind::Vp9);
        assert_eq!(t[7].codec, CodecKind::Av1);
        assert_eq!(t[8].codec, CodecKind::Aac);
        assert_eq!(t[9].codec, CodecKind::Unknown("SOME-CUSTOM".into()));
        assert_eq!(t[9].media_kind, MediaKind::Application);
        assert_eq!(t[9].track_id, 9);
    }

    #[test]
    fn rewrite_sdp_inserts_controls_and_preserves_lines() {
        let raw = "v=0\r\n\
o=- 0 0 IN IP4 0.0.0.0\r\n\
s=Test\r\n\
t=0 0\r\n\
m=video 0 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n\
a=fmtp:96 packetization-mode=1\r\n\
a=control:streamid=7\r\n\
m=audio 0 RTP/AVP 97\r\n\
a=rtpmap:97 MPEG4-GENERIC/44100/2\r\n";
        let rewritten = rewrite_sdp_with_track_controls(raw);
        assert!(rewritten.ends_with("\r\n"));
        assert!(!rewritten.contains("\n\n"));
        let lines: Vec<&str> = rewritten.split("\r\n").collect();
        assert!(lines.contains(&"a=control:*"));
        assert!(lines.contains(&"a=control:trackID=0"));
        assert!(lines.contains(&"a=control:trackID=1"));
        assert!(!lines.iter().any(|l| l.contains("streamid=7")));
        assert!(lines.contains(&"a=rtpmap:96 H264/90000"));
        assert!(lines.contains(&"a=fmtp:96 packetization-mode=1"));
        assert!(lines.contains(&"a=rtpmap:97 MPEG4-GENERIC/44100/2"));
        // Session control must come before the first m= line.
        let ctrl_session_pos = lines.iter().position(|l| *l == "a=control:*").unwrap();
        let first_m = lines.iter().position(|l| l.starts_with("m=")).unwrap();
        assert!(ctrl_session_pos < first_m);
        // Per-media controls follow their media block.
        let m0 = lines.iter().position(|l| l.starts_with("m=video")).unwrap();
        let c0 = lines.iter().position(|l| *l == "a=control:trackID=0").unwrap();
        let m1 = lines.iter().position(|l| l.starts_with("m=audio")).unwrap();
        let c1 = lines.iter().position(|l| *l == "a=control:trackID=1").unwrap();
        assert!(m0 < c0 && c0 < m1 && m1 < c1);
    }

    #[test]
    fn rewrite_sdp_idempotent() {
        let once = rewrite_sdp_with_track_controls(FFMPEG_H264_AAC_SDP);
        let twice = rewrite_sdp_with_track_controls(&once);
        assert_eq!(once, twice);
        let parsed = parse_sdp(&once);
        assert_eq!(parsed.tracks[0].control, "trackID=0");
        assert_eq!(parsed.tracks[1].control, "trackID=1");
    }

    #[test]
    fn synthesize_sdp_round_trips_through_parse() {
        let descriptor = StreamDescriptor {
            stream_path: "/live/cam1".to_string(),
            ingest_protocol: ProtocolKind::Rtsp,
            raw_sdp: None,
            tracks: vec![
                TrackInfo {
                    track_id: 0,
                    media_kind: MediaKind::Video,
                    codec: CodecKind::H264,
                    payload_type: 96,
                    clock_rate: 90_000,
                    channels: None,
                    control: "trackID=0".to_string(),
                    fmtp: Some("packetization-mode=1".to_string()),
                    codec_config: None,
                },
                TrackInfo {
                    track_id: 1,
                    media_kind: MediaKind::Audio,
                    codec: CodecKind::Aac,
                    payload_type: 97,
                    clock_rate: 44_100,
                    channels: Some(2),
                    control: "trackID=1".to_string(),
                    fmtp: None,
                    codec_config: None,
                },
            ],
            rtmp_metadata: None,
            created_at_unix_ms: 0,
        };
        let sdp = synthesize_sdp(&descriptor);
        assert!(sdp.contains("m=video 0 RTP/AVP 96\r\n"));
        assert!(sdp.contains("a=rtpmap:96 H264/90000\r\n"));
        assert!(sdp.contains("a=fmtp:96 packetization-mode=1\r\n"));
        assert!(sdp.contains("m=audio 0 RTP/AVP 97\r\n"));
        assert!(sdp.contains("a=rtpmap:97 MPEG4-GENERIC/44100/2\r\n"));
        assert!(sdp.ends_with("\r\n"));

        let parsed = parse_sdp(&sdp);
        assert_eq!(parsed.tracks.len(), 2);
        assert_eq!(parsed.tracks[0].codec, CodecKind::H264);
        assert_eq!(parsed.tracks[0].fmtp.as_deref(), Some("packetization-mode=1"));
        assert_eq!(parsed.tracks[1].codec, CodecKind::Aac);
        assert_eq!(parsed.tracks[1].channels, Some(2));
    }

    #[test]
    fn resolve_track_id_variants() {
        let tracks = vec![
            TrackInfo {
                track_id: 0,
                media_kind: MediaKind::Video,
                codec: CodecKind::H264,
                payload_type: 96,
                clock_rate: 90_000,
                channels: None,
                control: "trackID=0".to_string(),
                fmtp: None,
                codec_config: None,
            },
            TrackInfo {
                track_id: 1,
                media_kind: MediaKind::Audio,
                codec: CodecKind::Aac,
                payload_type: 97,
                clock_rate: 44_100,
                channels: Some(2),
                control: "trackID=1".to_string(),
                fmtp: None,
                codec_config: None,
            },
        ];
        assert_eq!(
            resolve_track_id("rtsp://h/live/cam1/trackID=0", "/live/cam1", &tracks),
            Some(0)
        );
        assert_eq!(
            resolve_track_id("rtsp://h/live/cam1/trackID=1", "/live/cam1", &tracks),
            Some(1)
        );
        assert_eq!(
            resolve_track_id("rtsp://h/live/cam1/trackID=9", "/live/cam1", &tracks),
            None
        );

        let streamid_tracks = vec![
            TrackInfo {
                control: "streamid=0".to_string(),
                ..tracks[0].clone()
            },
            TrackInfo {
                control: "streamid=1".to_string(),
                ..tracks[1].clone()
            },
        ];
        assert_eq!(
            resolve_track_id("rtsp://h/live/cam1/streamid=1", "/live/cam1", &streamid_tracks),
            Some(1)
        );

        let url_tracks = vec![
            TrackInfo {
                control: "rtsp://h/live/cam1/track1".to_string(),
                ..tracks[0].clone()
            },
            TrackInfo {
                control: "rtsp://h/live/cam1/track2".to_string(),
                ..tracks[1].clone()
            },
        ];
        assert_eq!(
            resolve_track_id("rtsp://h/live/cam1/track2", "/live/cam1", &url_tracks),
            Some(1)
        );

        let single = vec![tracks[0].clone()];
        let no_control = vec![TrackInfo {
            control: String::new(),
            ..tracks[0].clone()
        }];
        assert_eq!(
            resolve_track_id("rtsp://h/live/cam1/whatever", "/live/cam1", &single),
            Some(0)
        );
        assert_eq!(
            resolve_track_id("rtsp://h/live/cam1/whatever", "/live/cam1", &no_control),
            Some(0)
        );
        assert_eq!(
            resolve_track_id("rtsp://h/live/cam1", "/live/cam1", &tracks),
            None
        );
    }
}
