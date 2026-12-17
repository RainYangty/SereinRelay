//! RTMP (RTMP v3 + Enhanced RTMP / HEVC) protocol adapter.
//!
//! - [`amf0`]: zero-dependency AMF0 value model and codec.
//! - [`chunk`]: RTMP handshake, chunk reader (cancel-safe) and chunk writer.
//! - [`flv`]: FLV video/audio tag inspection plus AVCC/HVCC/ASC helpers.
//! - [`bridge`]: cross-protocol RTMP/FLV <-> RTSP/RTP conversion.
//! - [`server`]: OBS-compatible RTMP ingest/playback server.
//! - [`client`]: RTMP push target, pull source and URL parser.

use std::sync::Arc;

use crate::config::{PullSourceConfig, PushTargetConfig, RtmpConfig};
use crate::core::media::ProtocolKind;
use crate::core::protocol::{
    extract_scheme, IngestSource, ProtocolFactory, RelayError, RelayTarget,
};

/// AMF0 value model and wire codec.
pub mod amf0;
/// Cross-protocol RTMP/FLV <-> RTSP/RTP media bridge.
pub mod bridge;
/// RTMP handshake and chunk stream framing.
pub mod chunk;
/// RTMP client relay components (push target, pull source, URL parser).
pub mod client;
/// FLV tag parsing and codec configuration helpers.
pub mod flv;
/// OBS-compatible RTMP ingest/playback server.
pub mod server;

pub use bridge::{FlvFrame, FlvToRtpConverter, RtpToFlvConverter};
pub use client::{parse_rtmp_url, ParsedRtmpUrl, RtmpPullSource, RtmpPushTarget};
pub use server::{configure_rtmp_socket, RtmpServer};

/// [`ProtocolFactory`] for the `rtmp` scheme, holding the shared RTMP config.
#[derive(Debug, Clone)]
pub struct RtmpProtocolFactory {
    config: RtmpConfig,
}

impl RtmpProtocolFactory {
    /// Create a factory using `config` for all created targets/sources.
    pub fn new(config: RtmpConfig) -> Self {
        Self { config }
    }

    /// The shared RTMP configuration.
    pub fn config(&self) -> &RtmpConfig {
        &self.config
    }

    fn check_scheme(url: &str) -> Result<(), RelayError> {
        match extract_scheme(url) {
            Some(scheme) if scheme.eq_ignore_ascii_case("rtmp") => Ok(()),
            Some(scheme) => Err(RelayError::UnsupportedProtocol(scheme)),
            None => Err(RelayError::InvalidUrl {
                url: url.to_string(),
                reason: "missing or invalid URL scheme".to_string(),
            }),
        }
    }
}

impl Default for RtmpProtocolFactory {
    fn default() -> Self {
        Self::new(RtmpConfig::default())
    }
}

impl ProtocolFactory for RtmpProtocolFactory {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Rtmp
    }

    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme.trim().eq_ignore_ascii_case("rtmp")
    }

    fn create_target(&self, url: &str) -> Result<Arc<dyn RelayTarget>, RelayError> {
        Self::check_scheme(url)?;
        Ok(Arc::new(RtmpPushTarget::new(url, self.config.clone())))
    }

    fn create_source(&self, url: &str) -> Result<Arc<dyn IngestSource>, RelayError> {
        Self::check_scheme(url)?;
        Ok(Arc::new(RtmpPullSource::new(url, self.config.clone())))
    }

    fn create_target_with_config(
        &self,
        config: &PushTargetConfig,
    ) -> Result<Arc<dyn RelayTarget>, RelayError> {
        Self::check_scheme(&config.url)?;
        Ok(Arc::new(RtmpPushTarget::with_config(
            config,
            self.config.clone(),
        )))
    }

    fn create_source_with_config(
        &self,
        config: &PullSourceConfig,
    ) -> Result<Arc<dyn IngestSource>, RelayError> {
        Self::check_scheme(&config.url)?;
        Ok(Arc::new(RtmpPullSource::with_config(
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
        let factory = RtmpProtocolFactory::new(RtmpConfig::default());
        assert_eq!(factory.protocol(), ProtocolKind::Rtmp);
        assert!(factory.supports_scheme("rtmp"));
        assert!(factory.supports_scheme("RTMP"));
        assert!(!factory.supports_scheme("rtsp"));
        assert!(!factory.supports_scheme("rtmps"));
        assert_eq!(factory.config().listen_addr, "0.0.0.0:1935");
        assert_eq!(factory.config().chunk_size, 4096);

        let target = factory
            .create_target("rtmp://cdn:1935/live/cam1")
            .unwrap();
        assert_eq!(target.protocol(), ProtocolKind::Rtmp);
        assert_eq!(target.target_url(), "rtmp://cdn:1935/live/cam1");

        let source = factory
            .create_source("rtmp://cam:1935/live/cam1")
            .unwrap();
        assert_eq!(source.protocol(), ProtocolKind::Rtmp);
        assert_eq!(source.source_url(), "rtmp://cam:1935/live/cam1");

        let push_cfg = PushTargetConfig {
            url: "rtmp://cdn:1935/live/cam2".to_string(),
            reconnect_initial_ms: 75,
            reconnect_max_ms: 900,
            ..Default::default()
        };
        let target = factory.create_target_with_config(&push_cfg).unwrap();
        assert_eq!(target.protocol(), ProtocolKind::Rtmp);
        assert_eq!(target.target_url(), "rtmp://cdn:1935/live/cam2");

        let pull_cfg = PullSourceConfig {
            stream_path: "/live/cam1".to_string(),
            url: "rtmp://cam:1935/live/cam1".to_string(),
            reconnect_initial_ms: 100,
            reconnect_max_ms: 2000,
            ..Default::default()
        };
        let source = factory.create_source_with_config(&pull_cfg).unwrap();
        assert_eq!(source.protocol(), ProtocolKind::Rtmp);
        assert_eq!(source.source_url(), "rtmp://cam:1935/live/cam1");

        assert!(matches!(
            factory.create_target("rtsp://cdn/live"),
            Err(RelayError::UnsupportedProtocol(s)) if s == "rtsp"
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
