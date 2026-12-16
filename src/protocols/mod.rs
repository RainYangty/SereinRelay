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
//! - [`rtmp`]: RTMP adapter placeholder.
//! - [`srt`]: SRT adapter placeholder.
//! - [`webrtc`]: WebRTC adapter placeholder.

/// RTSP wire protocol adapter (Task 2).
pub mod rtsp;
/// RTMP adapter placeholder (future).
pub mod rtmp;
/// SRT adapter placeholder (future).
pub mod srt;
/// WebRTC adapter placeholder (future).
pub mod webrtc;
