//! Protocol-agnostic traits and registry.
//!
//! Async trait methods return boxed futures (`Pin<Box<dyn Future + Send + '_>>`)
//! instead of using the `async-trait` crate, keeping the dependency set minimal.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use parking_lot::RwLock;

use crate::config::{PullSourceConfig, PushTargetConfig};
use crate::core::hub::StreamHub;
use crate::core::media::ProtocolKind;

/// Boxed future alias for async trait methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors common to all protocol implementations.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("unsupported protocol/scheme: {0}")]
    UnsupportedProtocol(String),
    #[error("invalid url '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("stream not found: {0}")]
    StreamNotFound(String),
    #[error("stream already exists: {0}")]
    StreamAlreadyExists(String),
    #[error("relay shut down")]
    Shutdown,
    #[error("{0}")]
    Other(String),
}

/// An ingest server accepting publishers (e.g. an RTSP listener).
pub trait IngestServer: Send + Sync {
    /// Protocol served by this listener.
    fn protocol(&self) -> ProtocolKind;

    /// Run the listener until `shutdown` flips to `true` (or errors out).
    fn run(
        &self,
        hub: Arc<StreamHub>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'_, Result<(), RelayError>>;
}

/// An egress target receiving relayed packets from a local stream (push).
pub trait RelayTarget: Send + Sync {
    /// Protocol spoken to the target.
    fn protocol(&self) -> ProtocolKind;

    /// Destination URL (templated or resolved).
    fn target_url(&self) -> &str;

    /// Run the target until the stream ends or `shutdown` flips to `true`.
    fn run(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'_, Result<(), RelayError>>;
}

/// An upstream source pulled into the local hub (pull).
pub trait IngestSource: Send + Sync {
    /// Protocol spoken to the upstream.
    fn protocol(&self) -> ProtocolKind;

    /// Upstream source URL.
    fn source_url(&self) -> &str;

    /// Run the source until the upstream ends or `shutdown` flips to `true`.
    fn run(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'_, Result<(), RelayError>>;
}

/// Factory creating protocol-specific relay targets and ingest sources.
///
/// Registering a new factory with [`ProtocolRegistry`] is all that is needed
/// to add support for a new protocol (RTMP, SRT, WebRTC, ...).
pub trait ProtocolFactory: Send + Sync {
    /// Protocol this factory implements.
    fn protocol(&self) -> ProtocolKind;

    /// Whether this factory handles the given URL scheme (lowercase, e.g. `"rtsp"`).
    fn supports_scheme(&self, scheme: &str) -> bool;

    /// Create an egress target for `url`.
    fn create_target(&self, url: &str) -> Result<Arc<dyn RelayTarget>, RelayError>;

    /// Create an ingest source for `url`.
    fn create_source(&self, url: &str) -> Result<Arc<dyn IngestSource>, RelayError>;

    /// Create an egress target honoring transport and reconnect options.
    ///
    /// The default implementation ignores the extra options and delegates to
    /// [`Self::create_target`]; factories that care about `transport` /
    /// reconnect policy should override this.
    fn create_target_with_config(
        &self,
        config: &PushTargetConfig,
    ) -> Result<Arc<dyn RelayTarget>, RelayError> {
        self.create_target(&config.url)
    }

    /// Create an ingest source honoring transport and reconnect options.
    ///
    /// The default implementation ignores the extra options and delegates to
    /// [`Self::create_source`]; factories that care about `transport` /
    /// reconnect policy should override this.
    fn create_source_with_config(
        &self,
        config: &PullSourceConfig,
    ) -> Result<Arc<dyn IngestSource>, RelayError> {
        self.create_source(&config.url)
    }
}

/// Extracts the lowercase URL scheme from a string.
pub fn extract_scheme(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = url::Url::parse(trimmed) {
        let scheme = parsed.scheme().to_ascii_lowercase();
        if !scheme.is_empty() {
            return Some(scheme);
        }
    }
    let is_scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
    // Bare scheme input such as "srt".
    if trimmed.chars().all(is_scheme) {
        return Some(trimmed.to_ascii_lowercase());
    }
    // Fall back to a manual `scheme:` prefix split (e.g. "rtsp:cam/1").
    let (scheme, _rest) = trimmed.split_once(':')?;
    let scheme = scheme.trim().to_ascii_lowercase();
    if scheme.is_empty() || !scheme.chars().all(is_scheme) {
        return None;
    }
    Some(scheme)
}

/// Registry of protocol factories, dispatched by URL scheme.
#[derive(Default)]
pub struct ProtocolRegistry {
    factories: RwLock<Vec<Arc<dyn ProtocolFactory>>>,
}

impl ProtocolRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a factory. If a factory for the same protocol is already
    /// registered, the new one is appended (and takes precedence on lookup).
    pub fn register(&self, factory: Arc<dyn ProtocolFactory>) {
        self.factories.write().push(factory);
    }

    /// Find a factory supporting `scheme` (case-insensitive).
    pub fn factory_for_scheme(&self, scheme: &str) -> Option<Arc<dyn ProtocolFactory>> {
        let scheme = scheme.trim().trim_end_matches("://").to_ascii_lowercase();
        if scheme.is_empty() {
            return None;
        }
        let factories = self.factories.read();
        // Search newest-first so later registrations take precedence.
        factories
            .iter()
            .rev()
            .find(|f| f.supports_scheme(&scheme))
            .cloned()
    }

    /// Find a factory supporting the URL's scheme.
    pub fn factory_for_url(&self, url: &str) -> Option<Arc<dyn ProtocolFactory>> {
        let scheme = extract_scheme(url)?;
        self.factory_for_scheme(&scheme)
    }

    /// Whether any registered factory supports the URL's scheme.
    pub fn is_supported(&self, url: &str) -> bool {
        self.factory_for_url(url).is_some()
    }

    /// Resolve the factory responsible for `url`'s scheme.
    fn factory_for_url_result(&self, url: &str) -> Result<Arc<dyn ProtocolFactory>, RelayError> {
        let scheme = extract_scheme(url).ok_or_else(|| RelayError::InvalidUrl {
            url: url.to_string(),
            reason: "missing or invalid URL scheme".to_string(),
        })?;
        self.factory_for_scheme(&scheme)
            .ok_or(RelayError::UnsupportedProtocol(scheme))
    }

    /// Create an egress target for `url`.
    pub fn create_target(&self, url: &str) -> Result<Arc<dyn RelayTarget>, RelayError> {
        let factory = self.factory_for_url_result(url)?;
        factory.create_target(url)
    }

    /// Create an egress target honoring the full push target configuration
    /// (transport, reconnect bounds), dispatched by `config.url`'s scheme.
    pub fn create_target_with_config(
        &self,
        config: &PushTargetConfig,
    ) -> Result<Arc<dyn RelayTarget>, RelayError> {
        let factory = self.factory_for_url_result(&config.url)?;
        factory.create_target_with_config(config)
    }

    /// Create an ingest source for `url`.
    pub fn create_source(&self, url: &str) -> Result<Arc<dyn IngestSource>, RelayError> {
        let factory = self.factory_for_url_result(url)?;
        factory.create_source(url)
    }

    /// Create an ingest source honoring the full pull source configuration
    /// (transport, reconnect bounds), dispatched by `config.url`'s scheme.
    pub fn create_source_with_config(
        &self,
        config: &PullSourceConfig,
    ) -> Result<Arc<dyn IngestSource>, RelayError> {
        let factory = self.factory_for_url_result(&config.url)?;
        factory.create_source_with_config(config)
    }

    /// Protocols with at least one registered factory.
    pub fn protocols(&self) -> Vec<ProtocolKind> {
        self.factories
            .read()
            .iter()
            .map(|f| f.protocol())
            .collect()
    }

    /// Number of registered factories.
    pub fn len(&self) -> usize {
        self.factories.read().len()
    }

    /// True if no factories are registered.
    pub fn is_empty(&self) -> bool {
        self.factories.read().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    use crate::config::TransportPreference;

    struct MockTarget {
        url: String,
        protocol: ProtocolKind,
    }

    impl RelayTarget for MockTarget {
        fn protocol(&self) -> ProtocolKind {
            self.protocol.clone()
        }
        fn target_url(&self) -> &str {
            &self.url
        }
        fn run(
            &self,
            _hub: Arc<StreamHub>,
            _stream_path: String,
            _shutdown: tokio::sync::watch::Receiver<bool>,
        ) -> BoxFuture<'_, Result<(), RelayError>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct MockSource {
        url: String,
        protocol: ProtocolKind,
    }

    impl IngestSource for MockSource {
        fn protocol(&self) -> ProtocolKind {
            self.protocol.clone()
        }
        fn source_url(&self) -> &str {
            &self.url
        }
        fn run(
            &self,
            _hub: Arc<StreamHub>,
            _stream_path: String,
            _shutdown: tokio::sync::watch::Receiver<bool>,
        ) -> BoxFuture<'_, Result<(), RelayError>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct MockFactory {
        protocol: ProtocolKind,
        schemes: Vec<&'static str>,
        created: AtomicUsize,
    }

    impl ProtocolFactory for MockFactory {
        fn protocol(&self) -> ProtocolKind {
            self.protocol.clone()
        }
        fn supports_scheme(&self, scheme: &str) -> bool {
            self.schemes.iter().any(|s| s.eq_ignore_ascii_case(scheme))
        }
        fn create_target(&self, url: &str) -> Result<Arc<dyn RelayTarget>, RelayError> {
            self.created.fetch_add(1, Ordering::Relaxed);
            Ok(Arc::new(MockTarget {
                url: url.to_string(),
                protocol: self.protocol.clone(),
            }))
        }
        fn create_source(&self, url: &str) -> Result<Arc<dyn IngestSource>, RelayError> {
            self.created.fetch_add(1, Ordering::Relaxed);
            Ok(Arc::new(MockSource {
                url: url.to_string(),
                protocol: self.protocol.clone(),
            }))
        }
    }

    #[test]
    fn extract_scheme_handles_urls_and_schemes() {
        assert_eq!(extract_scheme("rtsp://cam:554/live").as_deref(), Some("rtsp"));
        assert_eq!(extract_scheme("RTSP://cam").as_deref(), Some("rtsp"));
        assert_eq!(extract_scheme("srt").as_deref(), Some("srt"));
        assert_eq!(extract_scheme(""), None);
        assert_eq!(extract_scheme("://bad"), None);
    }

    #[test]
    fn registry_dispatches_by_scheme() {
        let registry = ProtocolRegistry::new();
        assert!(registry.is_empty());
        assert!(!registry.is_supported("rtsp://cam/1"));

        let rtsp: Arc<dyn ProtocolFactory> = Arc::new(MockFactory {
            protocol: ProtocolKind::Rtsp,
            schemes: vec!["rtsp", "rtsps"],
            created: AtomicUsize::new(0),
        });
        registry.register(rtsp);
        assert_eq!(registry.len(), 1);
        assert!(registry.is_supported("rtsp://cam/1"));
        assert!(!registry.is_supported("rtmp://cam/1"));

        let target = registry.create_target("rtsp://cdn:8554/live/cam1").unwrap();
        assert_eq!(target.protocol(), ProtocolKind::Rtsp);
        assert_eq!(target.target_url(), "rtsp://cdn:8554/live/cam1");

        let source = registry.create_source("rtsps://cam:554/stream").unwrap();
        assert_eq!(source.protocol(), ProtocolKind::Rtsp);
        assert_eq!(source.source_url(), "rtsps://cam:554/stream");

        let err = registry.create_target("rtmp://cdn/live").err().unwrap();
        assert!(matches!(err, RelayError::UnsupportedProtocol(s) if s == "rtmp"));

        let err = registry.create_source("://bad").err().unwrap();
        assert!(matches!(err, RelayError::InvalidUrl { .. }));

        assert_eq!(registry.protocols(), vec![ProtocolKind::Rtsp]);
    }

    #[test]
    fn registry_supports_multiple_factories_and_newest_wins() {
        let registry = ProtocolRegistry::new();
        registry.register(Arc::new(MockFactory {
            protocol: ProtocolKind::Rtsp,
            schemes: vec!["rtsp"],
            created: AtomicUsize::new(0),
        }));
        registry.register(Arc::new(MockFactory {
            protocol: ProtocolKind::Custom("rtsp2".into()),
            schemes: vec!["rtsp"],
            created: AtomicUsize::new(0),
        }));
        let factory = registry.factory_for_scheme("rtsp").unwrap();
        assert_eq!(factory.protocol(), ProtocolKind::Custom("rtsp2".into()));
        assert_eq!(registry.len(), 2);
    }

    #[test]
    fn relay_error_is_displayable() {
        let e = RelayError::Protocol("bad sdp".into());
        assert_eq!(e.to_string(), "protocol error: bad sdp");
        let e = RelayError::UnsupportedProtocol("srt".into());
        assert!(e.to_string().contains("srt"));
    }

    struct ConfigAwareFactory {
        target_transport_udp: AtomicBool,
        target_reconnect_initial_ms: AtomicU64,
        source_transport_udp: AtomicBool,
        source_reconnect_max_ms: AtomicU64,
    }

    impl Default for ConfigAwareFactory {
        fn default() -> Self {
            Self {
                target_transport_udp: AtomicBool::new(false),
                target_reconnect_initial_ms: AtomicU64::new(0),
                source_transport_udp: AtomicBool::new(false),
                source_reconnect_max_ms: AtomicU64::new(0),
            }
        }
    }

    impl ProtocolFactory for ConfigAwareFactory {
        fn protocol(&self) -> ProtocolKind {
            ProtocolKind::Rtsp
        }
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme.eq_ignore_ascii_case("rtsp")
        }
        fn create_target(&self, url: &str) -> Result<Arc<dyn RelayTarget>, RelayError> {
            Ok(Arc::new(MockTarget {
                url: url.to_string(),
                protocol: ProtocolKind::Rtsp,
            }))
        }
        fn create_source(&self, url: &str) -> Result<Arc<dyn IngestSource>, RelayError> {
            Ok(Arc::new(MockSource {
                url: url.to_string(),
                protocol: ProtocolKind::Rtsp,
            }))
        }
        fn create_target_with_config(
            &self,
            config: &PushTargetConfig,
        ) -> Result<Arc<dyn RelayTarget>, RelayError> {
            self.target_transport_udp.store(
                config.transport == TransportPreference::Udp,
                Ordering::Relaxed,
            );
            self.target_reconnect_initial_ms
                .store(config.reconnect_initial_ms, Ordering::Relaxed);
            self.create_target(&config.url)
        }
        fn create_source_with_config(
            &self,
            config: &PullSourceConfig,
        ) -> Result<Arc<dyn IngestSource>, RelayError> {
            self.source_transport_udp.store(
                config.transport == TransportPreference::Udp,
                Ordering::Relaxed,
            );
            self.source_reconnect_max_ms
                .store(config.reconnect_max_ms, Ordering::Relaxed);
            self.create_source(&config.url)
        }
    }

    #[test]
    fn registry_passes_target_and_source_configs_to_factories() {
        let registry = ProtocolRegistry::new();
        let factory = Arc::new(ConfigAwareFactory::default());
        registry.register(factory.clone() as Arc<dyn ProtocolFactory>);

        let push = PushTargetConfig {
            url: "rtsp://cdn:8554/live/cam1".to_string(),
            transport: TransportPreference::Udp,
            reconnect_initial_ms: 123,
            reconnect_max_ms: 4000,
        };
        let target = registry.create_target_with_config(&push).unwrap();
        assert_eq!(target.protocol(), ProtocolKind::Rtsp);
        assert_eq!(target.target_url(), "rtsp://cdn:8554/live/cam1");
        assert!(factory.target_transport_udp.load(Ordering::Relaxed));
        assert_eq!(
            factory.target_reconnect_initial_ms.load(Ordering::Relaxed),
            123
        );

        let pull = PullSourceConfig {
            stream_path: "/live/cam1".to_string(),
            url: "rtsp://cam:554/stream1".to_string(),
            transport: TransportPreference::Udp,
            reconnect_initial_ms: 456,
            reconnect_max_ms: 7777,
        };
        let source = registry.create_source_with_config(&pull).unwrap();
        assert_eq!(source.protocol(), ProtocolKind::Rtsp);
        assert_eq!(source.source_url(), "rtsp://cam:554/stream1");
        assert!(factory.source_transport_udp.load(Ordering::Relaxed));
        assert_eq!(factory.source_reconnect_max_ms.load(Ordering::Relaxed), 7777);

        // Scheme dispatch errors are preserved for config-based creation.
        let bad_push = PushTargetConfig {
            url: "rtmp://cdn/live/cam1".to_string(),
            ..Default::default()
        };
        assert!(matches!(
            registry.create_target_with_config(&bad_push),
            Err(RelayError::UnsupportedProtocol(s)) if s == "rtmp"
        ));
        let bad_pull = PullSourceConfig {
            url: "://bad".to_string(),
            ..Default::default()
        };
        assert!(matches!(
            registry.create_source_with_config(&bad_pull),
            Err(RelayError::InvalidUrl { .. })
        ));
    }

    #[test]
    fn default_config_methods_delegate_to_plain_create() {
        let registry = ProtocolRegistry::new();
        let mock = Arc::new(MockFactory {
            protocol: ProtocolKind::Rtsp,
            schemes: vec!["rtsp"],
            created: AtomicUsize::new(0),
        });
        registry.register(mock.clone() as Arc<dyn ProtocolFactory>);

        let push = PushTargetConfig {
            url: "rtsp://cdn:8554{path}".to_string(),
            transport: TransportPreference::Udp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 500,
        };
        let target = registry.create_target_with_config(&push).unwrap();
        assert_eq!(target.target_url(), "rtsp://cdn:8554{path}");

        let pull = PullSourceConfig {
            stream_path: "/live/cam1".to_string(),
            url: "rtsp://cam:554/s1".to_string(),
            transport: TransportPreference::Udp,
            reconnect_initial_ms: 60,
            reconnect_max_ms: 600,
        };
        let source = registry.create_source_with_config(&pull).unwrap();
        assert_eq!(source.source_url(), "rtsp://cam:554/s1");

        // Both calls went through the default impl -> create_target/create_source.
        assert_eq!(mock.created.load(Ordering::Relaxed), 2);
    }
}
