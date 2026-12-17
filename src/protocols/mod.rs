//! Protocol adapters.
//!
//! Each submodule implements a wire protocol on top of the protocol-agnostic
//! core traits ([`crate::core::protocol::IngestServer`],
//! [`crate::core::protocol::RelayTarget`],
//! [`crate::core::protocol::IngestSource`], and
//! [`crate::core::protocol::ProtocolFactory`]) and registers its factory with
//! the [`crate::core::protocol::ProtocolRegistry`].
//!
//! - [`rtsp`]: RTSP ingest/egress (Task 2).
//! - [`rtmp`]: RTMP v3 + Enhanced RTMP/HEVC adapter.
//! - [`srt`]: SRT (HSv5) server/client adapter, packet codec and MPEG-TS demuxer/muxer.
//! - [`webrtc`]: WebRTC adapter placeholder.

/// RTSP wire protocol adapter (Task 2).
pub mod rtsp;
/// RTMP v3 + Enhanced RTMP/HEVC adapter.
pub mod rtmp;
/// SRT (HSv5) server/client adapter, packet codec and MPEG-TS demuxer/muxer.
pub mod srt;
/// WebRTC adapter placeholder (future).
pub mod webrtc;
