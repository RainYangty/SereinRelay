//! SRT (Secure Reliable Transport, HSv5) protocol adapter.
//!
//! - [`packet`]: SRT v1.4/v1.5 wire packets, HSv5 handshake extensions and
//!   OBS / SRT Access Control StreamID codec.
//! - [`mpegts`]: real-time ISO/IEC 13818-1 MPEG-TS demuxer / muxer for
//!   H.264, H.265, AAC and Opus.
//! - [`server`]: pure-Rust [`SrtServer`] implementing
//!   [`crate::core::protocol::IngestServer`] with a single UDP socket
//!   multiplexing HSv5 sessions by socket ID.
//! - [`client`]: [`SrtPushTarget`] / [`SrtPullSource`] relay endpoints and the
//!   SRT URL parser.
//! - [`SrtProtocolFactory`]: [`ProtocolFactory`] registration entry point.

pub mod client;
pub mod mpegts;
pub mod packet;
pub mod server;

pub use client::{parse_srt_url, ParsedSrtUrl, SrtPullSource, SrtPushTarget};
pub use mpegts::{TsDemuxer, TsEvent, TsMuxer};
pub use server::SrtServer;

use std::sync::Arc;

use crate::config::{PullSourceConfig, PushTargetConfig, SrtConfig};
use crate::core::media::ProtocolKind;
use crate::core::protocol::{
    extract_scheme, IngestSource, ProtocolFactory, RelayError, RelayTarget,
};

/// [`ProtocolFactory`] for the `srt` scheme, holding the shared SRT config.
#[derive(Debug, Clone)]
pub struct SrtProtocolFactory {
    config: SrtConfig,
}

impl SrtProtocolFactory {
    /// Create a factory using `config` for all created targets/sources.
    pub fn new(config: SrtConfig) -> Self {
        Self { config }
    }

    /// The shared SRT configuration.
    pub fn config(&self) -> &SrtConfig {
        &self.config
    }

    fn check_scheme(url: &str) -> Result<(), RelayError> {
        match extract_scheme(url) {
            Some(scheme) if scheme.eq_ignore_ascii_case("srt") => Ok(()),
            Some(scheme) => Err(RelayError::UnsupportedProtocol(scheme)),
            None => Err(RelayError::InvalidUrl {
                url: url.to_string(),
                reason: "missing or invalid URL scheme".to_string(),
            }),
        }
    }
}

impl Default for SrtProtocolFactory {
    fn default() -> Self {
        Self::new(SrtConfig::default())
    }
}

impl ProtocolFactory for SrtProtocolFactory {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Srt
    }

    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme.trim().eq_ignore_ascii_case("srt")
    }

    fn create_target(&self, url: &str) -> Result<Arc<dyn RelayTarget>, RelayError> {
        Self::check_scheme(url)?;
        Ok(Arc::new(SrtPushTarget::new(url, self.config.clone())))
    }

    fn create_source(&self, url: &str) -> Result<Arc<dyn IngestSource>, RelayError> {
        Self::check_scheme(url)?;
        Ok(Arc::new(SrtPullSource::new(url, self.config.clone())))
    }

    fn create_target_with_config(
        &self,
        config: &PushTargetConfig,
    ) -> Result<Arc<dyn RelayTarget>, RelayError> {
        Self::check_scheme(&config.url)?;
        Ok(Arc::new(SrtPushTarget::with_config(
            config,
            self.config.clone(),
        )))
    }

    fn create_source_with_config(
        &self,
        config: &PullSourceConfig,
    ) -> Result<Arc<dyn IngestSource>, RelayError> {
        Self::check_scheme(&config.url)?;
        Ok(Arc::new(SrtPullSource::with_config(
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
        let factory = SrtProtocolFactory::new(SrtConfig::default());
        assert_eq!(factory.protocol(), ProtocolKind::Srt);
        assert!(factory.supports_scheme("srt"));
        assert!(factory.supports_scheme("SRT"));
        assert!(!factory.supports_scheme("rtsp"));
        assert!(!factory.supports_scheme("srtmp"));
        assert_eq!(factory.config().listen_addr, "0.0.0.0:9000");
        assert_eq!(factory.config().latency_ms, 120);

        let target = factory
            .create_target("srt://127.0.0.1:9000/live/cam1")
            .unwrap();
        assert_eq!(target.protocol(), ProtocolKind::Srt);
        assert_eq!(target.target_url(), "srt://127.0.0.1:9000/live/cam1");

        let source = factory
            .create_source("srt://127.0.0.1:9000/live/cam1")
            .unwrap();
        assert_eq!(source.protocol(), ProtocolKind::Srt);
        assert_eq!(source.source_url(), "srt://127.0.0.1:9000/live/cam1");

        let push_cfg = PushTargetConfig {
            url: "srt://127.0.0.1:9000/live/cam2".to_string(),
            reconnect_initial_ms: 75,
            reconnect_max_ms: 900,
            ..Default::default()
        };
        let target = factory.create_target_with_config(&push_cfg).unwrap();
        assert_eq!(target.protocol(), ProtocolKind::Srt);
        assert_eq!(target.target_url(), "srt://127.0.0.1:9000/live/cam2");

        let pull_cfg = PullSourceConfig {
            stream_path: "/live/cam1".to_string(),
            url: "srt://127.0.0.1:9000/live/cam1?latency=60".to_string(),
            reconnect_initial_ms: 100,
            reconnect_max_ms: 2000,
            ..Default::default()
        };
        let source = factory.create_source_with_config(&pull_cfg).unwrap();
        assert_eq!(source.protocol(), ProtocolKind::Srt);
        assert_eq!(
            source.source_url(),
            "srt://127.0.0.1:9000/live/cam1?latency=60"
        );

        assert!(matches!(
            factory.create_target("rtmp://cdn/live/cam1"),
            Err(RelayError::UnsupportedProtocol(scheme)) if scheme == "rtmp"
        ));
        assert!(matches!(
            factory.create_source("://bad"),
            Err(RelayError::InvalidUrl { .. })
        ));
        let bad_push = PushTargetConfig {
            url: "rtsp://host/live".to_string(),
            ..Default::default()
        };
        assert!(matches!(
            factory.create_target_with_config(&bad_push),
            Err(RelayError::UnsupportedProtocol(_))
        ));
    }
}
