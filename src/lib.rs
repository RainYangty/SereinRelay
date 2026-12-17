//! SereinRelay: ultra-low-latency multi-protocol media stream relay server.
//!
//! Architecture layers:
//! - [`core`]: protocol-agnostic media model, zero-copy [`StreamHub`] fan-out,
//!   metrics, and trait boundaries ([`IngestServer`], [`IngestSource`],
//!   [`RelayTarget`], [`ProtocolFactory`], [`ProtocolRegistry`]).
//! - [`protocols`]: wire protocol adapters (RTSP, RTMP/Enhanced RTMP, SRT
//!   HSv5, plus a WebRTC extension point).
//! - [`relay`]: [`RelayManager`] evaluating push rules and pull sources.
//! - [`stats`]: lightweight JSON HTTP endpoint ([`StatsServer`]).
//! - [`config`] / [`logging`]: CLI + JSON configuration and minimal structured
//!   logging.

pub mod config;
pub mod core;
pub mod logging;

/// Protocol adapters (RTSP, RTMP, SRT, WebRTC extension point).
pub mod protocols;
/// Relay manager wiring push rules and pull sources to protocol factories.
pub mod relay;
/// Lightweight HTTP stats/metrics server.
pub mod stats;

pub use protocols::rtmp;
pub use protocols::rtsp;
pub use protocols::srt;

pub use config::{
    normalize_stream_path, Config, ConfigError, HubConfig, RtmpConfig, RtspConfig, SrtConfig,
    StatsConfig,
};
pub use core::hub::{
    HubError, PublishHandle, StreamEvent, StreamHub, StreamSummary, SubscribeError,
    SubscribeHandle,
};
pub use core::media::{
    CodecKind, MediaKind, MediaPacket, PacketKind, ProtocolKind, StreamDescriptor, TrackInfo,
};
pub use core::metrics::{GlobalMetrics, LatencyTracker, MetricsSnapshot, StreamMetrics};
pub use core::protocol::{
    BoxFuture, IngestServer, IngestSource, ProtocolFactory, ProtocolRegistry, RelayError,
    RelayTarget,
};
pub use relay::RelayManager;
pub use stats::StatsServer;
