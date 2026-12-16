//! RTSP wire protocol adapter (Task 2).
//!
//! Implements:
//! - [`message`]: RTSP/1.0 framing, `Transport` parsing, Basic auth helpers.
//! - [`sdp`]: SDP parsing, track-control rewriting, SDP synthesis.
//! - [`rtp`]: zero-copy RTP/RTCP inspection with H.264/H.265 NAL classification.
//! - [`server`]: [`RtspServer`] implementing [`crate::core::protocol::IngestServer`].
//! - [`client`]: [`RtspPushTarget`] / [`RtspPullSource`] relay endpoints.
//! - [`RtspProtocolFactory`]: [`ProtocolFactory`] registration entry point.

pub mod client;
pub mod message;
pub mod rtp;
pub mod sdp;
pub mod server;

pub use client::{RtspPullSource, RtspPushTarget};
pub use message::{
    encode_basic_auth, parse_session_id, verify_basic_auth, write_interleaved, RtspFrame,
    RtspMethod, RtspParseError, RtspReader, RtspRequest, RtspResponse, TransportProtocol,
    TransportSpec,
};
pub use rtp::{inspect_rtp, is_rtcp, RtpPacketInfo};
pub use sdp::{
    parse_sdp, resolve_track_id, rewrite_sdp_with_track_controls, synthesize_sdp, ParsedSdp,
};
pub use server::{configure_tcp_socket, RtspServer};

use std::sync::Arc;

use crate::config::{PullSourceConfig, PushTargetConfig, RtspConfig, TransportPreference};
use crate::core::media::ProtocolKind;
use crate::core::protocol::{
    extract_scheme, IngestSource, ProtocolFactory, RelayError, RelayTarget,
};

/// [`ProtocolFactory`] for the `rtsp` scheme, holding the shared RTSP config.
#[derive(Debug, Clone)]
pub struct RtspProtocolFactory {
    config: RtspConfig,
}

impl RtspProtocolFactory {
    /// Create a factory using `config` for all created targets/sources.
    pub fn new(config: RtspConfig) -> Self {
        Self { config }
    }

    /// The shared RTSP configuration.
    pub fn config(&self) -> &RtspConfig {
        &self.config
    }

    fn check_scheme(url: &str) -> Result<(), RelayError> {
        match extract_scheme(url) {
            Some(scheme) if scheme.eq_ignore_ascii_case("rtsp") => Ok(()),
            Some(scheme) => Err(RelayError::UnsupportedProtocol(scheme)),
            None => Err(RelayError::InvalidUrl {
                url: url.to_string(),
                reason: "missing or invalid URL scheme".to_string(),
            }),
        }
    }
}

impl Default for RtspProtocolFactory {
    fn default() -> Self {
        Self::new(RtspConfig::default())
    }
}

impl ProtocolFactory for RtspProtocolFactory {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Rtsp
    }

    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme.trim().eq_ignore_ascii_case("rtsp")
    }

    fn create_target(&self, url: &str) -> Result<Arc<dyn RelayTarget>, RelayError> {
        Self::check_scheme(url)?;
        Ok(Arc::new(RtspPushTarget::new(
            url,
            TransportPreference::Tcp,
            self.config.clone(),
        )))
    }

    fn create_source(&self, url: &str) -> Result<Arc<dyn IngestSource>, RelayError> {
        Self::check_scheme(url)?;
        Ok(Arc::new(RtspPullSource::new(
            url,
            TransportPreference::Tcp,
            self.config.clone(),
        )))
    }

    fn create_target_with_config(
        &self,
        config: &PushTargetConfig,
    ) -> Result<Arc<dyn RelayTarget>, RelayError> {
        Self::check_scheme(&config.url)?;
        Ok(Arc::new(RtspPushTarget::with_config(
            config,
            self.config.clone(),
        )))
    }

    fn create_source_with_config(
        &self,
        config: &PullSourceConfig,
    ) -> Result<Arc<dyn IngestSource>, RelayError> {
        Self::check_scheme(&config.url)?;
        Ok(Arc::new(RtspPullSource::with_config(
            config,
            self.config.clone(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factory_metadata_and_creation() {
        let factory = RtspProtocolFactory::new(RtspConfig::default());
        assert_eq!(factory.protocol(), ProtocolKind::Rtsp);
        assert!(factory.supports_scheme("rtsp"));
        assert!(factory.supports_scheme("RTSP"));
        assert!(!factory.supports_scheme("rtsps"));
        assert!(!factory.supports_scheme("rtmp"));
        assert_eq!(factory.config().listen_addr, "0.0.0.0:8554");

        let target = factory.create_target("rtsp://cdn:8554/live/cam1").unwrap();
        assert_eq!(target.protocol(), ProtocolKind::Rtsp);
        assert_eq!(target.target_url(), "rtsp://cdn:8554/live/cam1");

        let source = factory.create_source("rtsp://cam:554/stream1").unwrap();
        assert_eq!(source.protocol(), ProtocolKind::Rtsp);
        assert_eq!(source.source_url(), "rtsp://cam:554/stream1");

        let push_cfg = PushTargetConfig {
            url: "rtsp://cdn:8554/live/cam2".to_string(),
            transport: TransportPreference::Udp,
            reconnect_initial_ms: 75,
            reconnect_max_ms: 900,
        };
        let target = factory.create_target_with_config(&push_cfg).unwrap();
        assert_eq!(
            target.protocol(),
            ProtocolKind::Rtsp
        );
        assert_eq!(target.target_url(), "rtsp://cdn:8554/live/cam2");

        let pull_cfg = PullSourceConfig {
            stream_path: "/live/cam1".to_string(),
            url: "rtsp://cam:554/stream2".to_string(),
            transport: TransportPreference::Udp,
            reconnect_initial_ms: 100,
            reconnect_max_ms: 2000,
        };
        let source = factory.create_source_with_config(&pull_cfg).unwrap();
        assert_eq!(source.source_url(), "rtsp://cam:554/stream2");

        assert!(matches!(
            factory.create_target("rtmp://cdn/live"),
            Err(RelayError::UnsupportedProtocol(s)) if s == "rtmp"
        ));
        assert!(matches!(
            factory.create_source("://bad"),
            Err(RelayError::InvalidUrl { .. })
        ));
        let bad_push = PushTargetConfig {
            url: "srt://host:9000".to_string(),
            ..Default::default()
        };
        assert!(matches!(
            factory.create_target_with_config(&bad_push),
            Err(RelayError::UnsupportedProtocol(_))
        ));
    }
}
