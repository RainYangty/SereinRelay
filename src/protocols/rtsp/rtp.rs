//! Zero-copy RTP/RTCP header inspection and H.264/H.265 payload classification.

use crate::core::media::CodecKind;

/// Metadata extracted from an RTP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpPacketInfo {
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub marker: bool,
    pub is_keyframe: bool,
    pub is_config: bool,
}

/// Inspect an RTP packet (RFC 3550 header + optional codec payload inspection).
///
/// Returns `None` when the buffer is not a structurally valid RTP packet.
/// The payload is never copied; NAL headers are inspected in place.
pub fn inspect_rtp(data: &[u8], codec: Option<&CodecKind>) -> Option<RtpPacketInfo> {
    if data.len() < 12 {
        return None;
    }
    let version = data[0] >> 6;
    if version != 2 {
        return None;
    }
    let padding = data[0] & 0x20 != 0;
    let extension = data[0] & 0x10 != 0;
    let csrc_count = (data[0] & 0x0f) as usize;

    let marker = data[1] & 0x80 != 0;
    let payload_type = data[1] & 0x7f;
    let sequence = u16::from_be_bytes([data[2], data[3]]);
    let timestamp = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let ssrc = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);

    let mut offset = 12 + csrc_count * 4;
    if offset > data.len() {
        return None;
    }
    if extension {
        if offset + 4 > data.len() {
            return None;
        }
        let ext_words = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        offset += 4 + ext_words * 4;
        if offset > data.len() {
            return None;
        }
    }
    let mut payload = &data[offset..];
    if padding {
        if payload.is_empty() {
            return None;
        }
        let pad = *payload.last().unwrap() as usize;
        if pad == 0 || pad > payload.len() {
            return None;
        }
        payload = &payload[..payload.len() - pad];
    }

    let (is_keyframe, is_config) = inspect_payload(payload, codec);

    Some(RtpPacketInfo {
        payload_type,
        sequence,
        timestamp,
        ssrc,
        marker,
        is_keyframe,
        is_config,
    })
}

fn inspect_payload(payload: &[u8], codec: Option<&CodecKind>) -> (bool, bool) {
    match codec {
        Some(CodecKind::H264) => inspect_h264(payload),
        Some(CodecKind::H265) => inspect_h265(payload),
        _ => (false, false),
    }
}

fn h264_nal_type(nal: &[u8]) -> Option<u8> {
    nal.first().map(|b| b & 0x1f)
}

fn h264_flags(nal_type: u8) -> (bool, bool) {
    let is_keyframe = nal_type == 5;
    let is_config = matches!(nal_type, 7 | 8);
    (is_keyframe, is_config)
}

fn inspect_h264(payload: &[u8]) -> (bool, bool) {
    let Some(first) = payload.first() else {
        return (false, false);
    };
    let nal_type = first & 0x1f;
    match nal_type {
        1..=23 => h264_flags(nal_type),
        24 => {
            // STAP-A: sequence of [u16 size][NAL unit].
            let mut key = false;
            let mut cfg = false;
            let mut idx = 1usize;
            while idx + 2 <= payload.len() {
                let size = u16::from_be_bytes([payload[idx], payload[idx + 1]]) as usize;
                idx += 2;
                if size == 0 || idx + size > payload.len() {
                    break;
                }
                if let Some(t) = h264_nal_type(&payload[idx..idx + size]) {
                    let (k, c) = h264_flags(t);
                    key |= k;
                    cfg |= c;
                }
                idx += size;
            }
            (key, cfg)
        }
        28 if payload.len() >= 2 => {
            // FU-A: start bit in the FU header.
            let fu_header = payload[1];
            if fu_header & 0x80 != 0 {
                h264_flags(fu_header & 0x1f)
            } else {
                (false, false)
            }
        }
        _ => (false, false),
    }
}

fn h265_nal_type(nal: &[u8]) -> Option<u8> {
    nal.first().map(|b| (b >> 1) & 0x3f)
}

fn h265_flags(nal_type: u8) -> (bool, bool) {
    // BLA_W_LP..CRA (16..=21) are random-access / keyframe pictures.
    let is_keyframe = (16..=21).contains(&nal_type);
    // VPS (32), SPS (33), PPS (34).
    let is_config = matches!(nal_type, 32..=34);
    (is_keyframe, is_config)
}

fn inspect_h265(payload: &[u8]) -> (bool, bool) {
    let Some(first) = payload.first() else {
        return (false, false);
    };
    let nal_type = (first >> 1) & 0x3f;
    match nal_type {
        0..=47 => h265_flags(nal_type),
        48 => {
            // AP: 2-byte payload header then [u16 size][2-byte NAL header] units.
            let mut key = false;
            let mut cfg = false;
            let mut idx = 2usize;
            while idx + 2 <= payload.len() {
                let size = u16::from_be_bytes([payload[idx], payload[idx + 1]]) as usize;
                idx += 2;
                if size == 0 || idx + size > payload.len() {
                    break;
                }
                if let Some(t) = h265_nal_type(&payload[idx..idx + size]) {
                    let (k, c) = h265_flags(t);
                    key |= k;
                    cfg |= c;
                }
                idx += size;
            }
            (key, cfg)
        }
        49 if payload.len() >= 3 => {
            // FU: 2-byte payload header + 1-byte FU header (S bit = 0x80).
            let fu_header = payload[2];
            if fu_header & 0x80 != 0 {
                h265_flags(fu_header & 0x3f)
            } else {
                (false, false)
            }
        }
        _ => (false, false),
    }
}

/// True if `data` looks like an RTCP packet (SR/RR/SDES/BYE/APP).
pub fn is_rtcp(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let version = data[0] >> 6;
    if version != 2 {
        return false;
    }
    (200..=204).contains(&data[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtp_header(pt: u8, seq: u16, ts: u32, ssrc: u32, marker: bool) -> Vec<u8> {
        let mut h = vec![0x80u8, (if marker { 0x80 } else { 0 }) | (pt & 0x7f)];
        h.extend_from_slice(&seq.to_be_bytes());
        h.extend_from_slice(&ts.to_be_bytes());
        h.extend_from_slice(&ssrc.to_be_bytes());
        h
    }

    fn packet(pt: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = rtp_header(pt, 100, 9000, 0x1122_3344, false);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn rtp_header_fields_and_validation() {
        let pkt = packet(96, &[0x65, 1, 2, 3]);
        let info = inspect_rtp(&pkt, Some(&CodecKind::H264)).unwrap();
        assert_eq!(info.payload_type, 96);
        assert_eq!(info.sequence, 100);
        assert_eq!(info.timestamp, 9000);
        assert_eq!(info.ssrc, 0x1122_3344);
        assert!(!info.marker);
        assert!(info.is_keyframe);
        assert!(!info.is_config);

        assert!(inspect_rtp(&pkt[..11], Some(&CodecKind::H264)).is_none());
        let mut bad_version = pkt.clone();
        bad_version[0] = 0x40;
        assert!(inspect_rtp(&bad_version, Some(&CodecKind::H264)).is_none());
    }

    #[test]
    fn rtp_csrc_extension_and_padding() {
        // Version 2, extension bit, CC=1.
        let mut pkt = vec![0x91u8, 96];
        pkt.extend_from_slice(&7u16.to_be_bytes());
        pkt.extend_from_slice(&1234u32.to_be_bytes());
        pkt.extend_from_slice(&0xABCDu32.to_be_bytes());
        pkt.extend_from_slice(&0xDEADu32.to_be_bytes()); // CSRC
        // Extension: profile 0xBEDE, length 1 word.
        pkt.extend_from_slice(&0xBEDEu16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 4]);
        // Payload: single H.264 IDR NAL.
        pkt.extend_from_slice(&[0x65, 0xAA]);
        // Padding: 2 bytes of padding, last byte = 2.
        pkt.extend_from_slice(&[0x00, 0x02]);
        pkt[0] |= 0x20; // padding bit
        let info = inspect_rtp(&pkt, Some(&CodecKind::H264)).unwrap();
        assert!(info.is_keyframe);
        assert_eq!(info.sequence, 7);
        assert_eq!(info.timestamp, 1234);
        assert_eq!(info.ssrc, 0xABCD);

        // Bad padding length is rejected.
        let mut bad = pkt.clone();
        *bad.last_mut().unwrap() = 200;
        assert!(inspect_rtp(&bad, Some(&CodecKind::H264)).is_none());
    }

    #[test]
    fn h264_nal_classification() {
        // Single NAL: SPS(7), PPS(8), IDR(5), non-IDR(1).
        let sps = packet(96, &[0x67, 0x42, 0x00]);
        let info = inspect_rtp(&sps, Some(&CodecKind::H264)).unwrap();
        assert!(info.is_config && !info.is_keyframe);

        let pps = packet(96, &[0x68, 0xCE]);
        let info = inspect_rtp(&pps, Some(&CodecKind::H264)).unwrap();
        assert!(info.is_config && !info.is_keyframe);

        let idr = packet(96, &[0x65, 0x88]);
        let info = inspect_rtp(&idr, Some(&CodecKind::H264)).unwrap();
        assert!(info.is_keyframe && !info.is_config);

        let slice = packet(96, &[0x41, 0x9A]);
        let info = inspect_rtp(&slice, Some(&CodecKind::H264)).unwrap();
        assert!(!info.is_keyframe && !info.is_config);

        // STAP-A containing SPS + PPS.
        let mut stap = vec![0x78];
        stap.extend_from_slice(&3u16.to_be_bytes());
        stap.extend_from_slice(&[0x67, 0x42, 0x00]);
        stap.extend_from_slice(&2u16.to_be_bytes());
        stap.extend_from_slice(&[0x68, 0xCE]);
        let info = inspect_rtp(&packet(96, &stap), Some(&CodecKind::H264)).unwrap();
        assert!(info.is_config && !info.is_keyframe);

        // STAP-A containing IDR.
        let mut stap_idr = vec![0x78];
        stap_idr.extend_from_slice(&2u16.to_be_bytes());
        stap_idr.extend_from_slice(&[0x65, 0x88]);
        let info = inspect_rtp(&packet(96, &stap_idr), Some(&CodecKind::H264)).unwrap();
        assert!(info.is_keyframe && !info.is_config);

        // FU-A start for IDR and for SPS; non-start fragments are not flagged.
        let fu_start_idr = packet(96, &[0x7C, 0x85, 0xAA]);
        let info = inspect_rtp(&fu_start_idr, Some(&CodecKind::H264)).unwrap();
        assert!(info.is_keyframe && !info.is_config);

        let fu_mid_idr = packet(96, &[0x7C, 0x05, 0xAA]);
        let info = inspect_rtp(&fu_mid_idr, Some(&CodecKind::H264)).unwrap();
        assert!(!info.is_keyframe && !info.is_config);

        let fu_start_sps = packet(96, &[0x7C, 0x87, 0xAA]);
        let info = inspect_rtp(&fu_start_sps, Some(&CodecKind::H264)).unwrap();
        assert!(info.is_config && !info.is_keyframe);
    }

    #[test]
    fn h265_nal_classification() {
        // Header byte: (type << 1). VPS=32 -> 0x40, SPS=33 -> 0x42, PPS=34 -> 0x44.
        // IDR_W_RADL=19 -> 0x26; CRA=21 -> 0x2A; TRAIL_R=1 -> 0x02.
        let vps = packet(98, &[0x40, 0x01, 0x0C]);
        let info = inspect_rtp(&vps, Some(&CodecKind::H265)).unwrap();
        assert!(info.is_config && !info.is_keyframe);

        let sps = packet(98, &[0x42, 0x01, 0x01]);
        assert!(inspect_rtp(&sps, Some(&CodecKind::H265)).unwrap().is_config);
        let pps = packet(98, &[0x44, 0x01, 0xC0]);
        assert!(inspect_rtp(&pps, Some(&CodecKind::H265)).unwrap().is_config);

        for t in 16..=21u8 {
            let pkt = packet(98, &[(t << 1), 0x01, 0xAA]);
            let info = inspect_rtp(&pkt, Some(&CodecKind::H265)).unwrap();
            assert!(info.is_keyframe, "type {t} should be keyframe");
            assert!(!info.is_config);
        }

        let trail = packet(98, &[0x02, 0x01, 0xAA]);
        let info = inspect_rtp(&trail, Some(&CodecKind::H265)).unwrap();
        assert!(!info.is_keyframe && !info.is_config);

        // AP (48) with VPS + SPS.
        let mut ap = vec![0x60, 0x01];
        ap.extend_from_slice(&3u16.to_be_bytes());
        ap.extend_from_slice(&[0x40, 0x01, 0x0C]);
        ap.extend_from_slice(&3u16.to_be_bytes());
        ap.extend_from_slice(&[0x42, 0x01, 0x01]);
        let info = inspect_rtp(&packet(98, &ap), Some(&CodecKind::H265)).unwrap();
        assert!(info.is_config && !info.is_keyframe);

        // FU (49): type 19, S bit set -> keyframe; S unset -> not.
        let fu_start = packet(98, &[0x62, 0x01, 0x93, 0xAA]);
        let info = inspect_rtp(&fu_start, Some(&CodecKind::H265)).unwrap();
        assert!(info.is_keyframe && !info.is_config);

        let fu_mid = packet(98, &[0x62, 0x01, 0x13, 0xAA]);
        let info = inspect_rtp(&fu_mid, Some(&CodecKind::H265)).unwrap();
        assert!(!info.is_keyframe && !info.is_config);

        // FU start for VPS (type 32 -> 0x20 | 0x80 = 0xA0).
        let fu_start_vps = packet(98, &[0x62, 0x01, 0xA0, 0xAA]);
        let info = inspect_rtp(&fu_start_vps, Some(&CodecKind::H265)).unwrap();
        assert!(info.is_config && !info.is_keyframe);
    }

    #[test]
    fn unknown_codec_and_missing_codec_have_no_flags() {
        let pkt = packet(96, &[0x67, 0x42]);
        let info = inspect_rtp(&pkt, None).unwrap();
        assert!(!info.is_keyframe && !info.is_config);
        let info = inspect_rtp(&pkt, Some(&CodecKind::Aac)).unwrap();
        assert!(!info.is_keyframe && !info.is_config);
    }

    #[test]
    fn rtcp_detection() {
        // SR (200), RR(201), SDES(202), BYE(203), APP(204).
        for pt in 200..=204u8 {
            let pkt = [0x80u8, pt, 0x00, 0x06];
            assert!(is_rtcp(&pkt), "pt {pt} should be RTCP");
        }
        // RTP packet / too short / bad version.
        let rtp = [0x80u8, 96, 0x00, 0x01];
        assert!(!is_rtcp(&rtp));
        assert!(!is_rtcp(&[0x80, 200, 0x00]));
        assert!(!is_rtcp(&[0x40, 200, 0x00, 0x06]));
        assert!(!is_rtcp(&[]));
    }
}
