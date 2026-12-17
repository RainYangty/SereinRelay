//! Configuration model, JSON file loading, and CLI argument parsing.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Errors produced while loading or parsing configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse JSON config: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("invalid argument: {0}")]
    InvalidArg(String),
    #[error("missing value for argument '{0}'")]
    MissingValue(String),
}

/// Top-level configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub log_level: String,
    pub rtsp: RtspConfig,
    #[serde(default)]
    pub rtmp: RtmpConfig,
    #[serde(default)]
    pub srt: SrtConfig,
    pub hub: HubConfig,
    pub stats: StatsConfig,
    pub relay: RelayConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: "info".to_string(),
            rtsp: RtspConfig::default(),
            rtmp: RtmpConfig::default(),
            srt: SrtConfig::default(),
            hub: HubConfig::default(),
            stats: StatsConfig::default(),
            relay: RelayConfig::default(),
        }
    }
}

impl Config {
    /// Load configuration from a JSON file.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let cfg: Config = serde_json::from_str(&raw)?;
        Ok(cfg)
    }

    /// Serialize this configuration as pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Action requested by the command line.
#[derive(Debug, Clone, PartialEq)]
pub enum CliAction {
    /// Start the server with the resolved configuration.
    Run(Config),
    /// Print help text and exit successfully.
    PrintHelp(String),
    /// Print version text and exit successfully.
    PrintVersion(String),
}

/// RTSP ingest/egress configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RtspConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub udp_port_range: (u16, u16),
    pub tcp_nodelay: bool,
    pub read_timeout_secs: u64,
    pub write_timeout_secs: u64,
    pub socket_recv_buf_bytes: Option<usize>,
    pub socket_send_buf_bytes: Option<usize>,
    pub publish_auth: Option<BasicAuthConfig>,
}

impl Default for RtspConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "0.0.0.0:8554".to_string(),
            udp_port_range: (20000, 29999),
            tcp_nodelay: true,
            read_timeout_secs: 30,
            write_timeout_secs: 10,
            socket_recv_buf_bytes: Some(2 * 1024 * 1024),
            socket_send_buf_bytes: Some(2 * 1024 * 1024),
            publish_auth: None,
        }
    }
}

/// RTMP (RTMP + Enhanced RTMP / HEVC) ingest/egress configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RtmpConfig {
    /// Enable the RTMP listener / adapter.
    pub enabled: bool,
    /// TCP listen address for RTMP publishers (e.g. `"0.0.0.0:1935"`).
    pub listen_addr: String,
    /// Outgoing/incoming default RTMP chunk size.
    pub chunk_size: u32,
    /// Set `TCP_NODELAY` on accepted and dialed sockets.
    pub tcp_nodelay: bool,
    /// Socket read timeout in seconds.
    pub read_timeout_secs: u64,
    /// Socket write timeout in seconds.
    pub write_timeout_secs: u64,
    /// Optional socket receive buffer size in bytes.
    pub socket_recv_buf_bytes: Option<usize>,
    /// Optional socket send buffer size in bytes.
    pub socket_send_buf_bytes: Option<usize>,
    /// Optional publish token. When set, publishers must pass `?token=<val>`
    /// (or `?key=<val>`) in the stream key / tcUrl.
    pub publish_token: Option<String>,
}

impl Default for RtmpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "0.0.0.0:1935".to_string(),
            chunk_size: 4096,
            tcp_nodelay: true,
            read_timeout_secs: 30,
            write_timeout_secs: 10,
            socket_recv_buf_bytes: Some(2 * 1024 * 1024),
            socket_send_buf_bytes: Some(2 * 1024 * 1024),
            publish_token: None,
        }
    }
}

/// SRT (Secure Reliable Transport, HSv5) ingest/egress configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SrtConfig {
    /// Enable the SRT listener / adapter.
    pub enabled: bool,
    /// UDP listen address for SRT publishers (e.g. `"0.0.0.0:9000"`).
    pub listen_addr: String,
    /// TSBPD / ARQ recovery latency budget in milliseconds.
    pub latency_ms: u16,
    /// Maximum SRT payload size in bytes (7 * 188-byte MPEG-TS packets).
    pub max_payload_size: usize,
    /// Dead-peer timeout in seconds.
    pub read_timeout_secs: u64,
    /// Optional UDP socket receive buffer size in bytes.
    pub socket_recv_buf_bytes: Option<usize>,
    /// Optional UDP socket send buffer size in bytes.
    pub socket_send_buf_bytes: Option<usize>,
    /// Optional publish token. Matched against the SRT StreamID `p=` / `t=` /
    /// `token=` / `key=` fields or a `token=` query parameter.
    pub publish_token: Option<String>,
}

impl Default for SrtConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "0.0.0.0:9000".to_string(),
            latency_ms: 120,
            max_payload_size: 1316,
            read_timeout_secs: 15,
            socket_recv_buf_bytes: Some(4 * 1024 * 1024),
            socket_send_buf_bytes: Some(4 * 1024 * 1024),
            publish_token: None,
        }
    }
}

/// Basic authentication credentials for publishing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicAuthConfig {
    pub username: String,
    pub password: String,
}

/// StreamHub fan-out / buffering configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HubConfig {
    /// Per-stream broadcast ring buffer size (packets).
    pub ring_capacity: usize,
    /// Cache latest config packets + current keyframe burst for fast viewer startup.
    pub gop_cache: bool,
    /// Upper bound on cached GOP packets.
    pub max_gop_cache_packets: usize,
    /// Drop packets older than this on slow subscribers; `0` disables expiry.
    pub max_packet_age_ms: u64,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            ring_capacity: 256,
            gop_cache: true,
            max_gop_cache_packets: 128,
            max_packet_age_ms: 500,
        }
    }
}

/// Stats/metrics listener configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatsConfig {
    pub enabled: bool,
    pub listen_addr: String,
}

impl Default for StatsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "127.0.0.1:9090".to_string(),
        }
    }
}

/// Transport preference for relay connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportPreference {
    #[default]
    Tcp,
    Udp,
}

impl std::fmt::Display for TransportPreference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportPreference::Tcp => f.write_str("tcp"),
            TransportPreference::Udp => f.write_str("udp"),
        }
    }
}

/// Relay rules (push / pull).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RelayConfig {
    pub push_rules: Vec<PushRule>,
    pub pull_sources: Vec<PullSourceConfig>,
}

/// A push rule matching a source stream path and fanning out to targets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PushRule {
    /// Exact path (`"/live/cam1"`), prefix wildcard (`"/live/*"`), or `"*"`.
    pub source_pattern: String,
    pub targets: Vec<PushTargetConfig>,
}

/// A single push destination.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PushTargetConfig {
    /// Target URL; supports `{path}` and `{stream_name}` template substitution.
    pub url: String,
    pub transport: TransportPreference,
    pub reconnect_initial_ms: u64,
    pub reconnect_max_ms: u64,
}

impl Default for PushTargetConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 500,
            reconnect_max_ms: 10_000,
        }
    }
}

/// A pull source publishing an upstream stream into a local path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PullSourceConfig {
    pub stream_path: String,
    pub url: String,
    pub transport: TransportPreference,
    pub reconnect_initial_ms: u64,
    pub reconnect_max_ms: u64,
}

impl Default for PullSourceConfig {
    fn default() -> Self {
        Self {
            stream_path: String::new(),
            url: String::new(),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 1000,
            reconnect_max_ms: 15_000,
        }
    }
}

/// Normalize a stream path: strip `?query` and `#fragment`, collapse repeated
/// slashes, ensure a single leading `/`, and trim trailing `/` unless root.
pub fn normalize_stream_path(raw: &str) -> String {
    let without_query = raw.split(['?', '#']).next().unwrap_or("");
    let mut out = String::with_capacity(without_query.len() + 1);
    out.push('/');
    let mut prev_slash = true; // avoids pushing a duplicate leading slash
    for ch in without_query.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

/// Extract the final non-empty segment of a normalized stream path.
fn stream_name_of(normalized_path: &str) -> &str {
    normalized_path
        .rsplit('/')
        .find(|seg| !seg.is_empty())
        .unwrap_or("")
}

impl PushRule {
    /// Normalize a source pattern for matching. `"*"` remains `"*"`; paths are
    /// normalized like stream paths, with a trailing `/*` wildcard preserved.
    fn normalized_pattern(&self) -> String {
        let raw = self.source_pattern.trim();
        if raw == "*" {
            return "*".to_string();
        }
        if let Some(prefix) = raw.strip_suffix('*') {
            let prefix = normalize_stream_path(prefix);
            if prefix == "/" {
                return "*".to_string();
            }
            return format!("{}/", prefix.trim_end_matches('/'));
        }
        normalize_stream_path(raw)
    }

    /// Returns true if this rule matches `stream_path`.
    ///
    /// Supported forms:
    /// - `"*"`: matches every stream.
    /// - `"/live/*"`: matches any stream under `/live/` (not `/live` itself).
    /// - `"/live/cam1"`: exact match.
    pub fn matches(&self, stream_path: &str) -> bool {
        let path = normalize_stream_path(stream_path);
        let pattern = self.normalized_pattern();
        if pattern == "*" {
            return true;
        }
        if pattern.ends_with('/') {
            return path.starts_with(&pattern) && path.len() > pattern.len();
        }
        path == pattern
    }
}

impl PushTargetConfig {
    /// Expand `{path}` and `{stream_name}` placeholders in the target URL.
    pub fn resolve_url(&self, stream_path: &str) -> String {
        let normalized = normalize_stream_path(stream_path);
        let name = stream_name_of(&normalized);
        if !self.url.contains('{') {
            return self.url.clone();
        }
        self.url
            .replace("{path}", &normalized)
            .replace("{stream_name}", name)
    }
}

const HELP_TEXT: &str = "\
serein-relay - ultra-low-latency multi-protocol media stream relay

USAGE:
    serein-relay [OPTIONS]

OPTIONS:
    -c, --config <PATH>            Load JSON configuration from PATH
        --rtsp-listen <ADDR>       Override rtsp.listen_addr (e.g. 0.0.0.0:8554)
        --rtmp-listen <ADDR>       Override rtmp.listen_addr; 'off' disables RTMP
        --rtmp-token <TOKEN>       Require RTMP publishers to pass ?token=<TOKEN>
        --srt-listen <ADDR>        Override srt.listen_addr; 'off' disables SRT
        --srt-token <TOKEN>        Require SRT publishers to pass token=<TOKEN>
        --srt-latency-ms <MS>      Override srt.latency_ms (TSBPD/ARQ budget)
        --stats-listen <ADDR>      Override stats.listen_addr; 'off' disables stats
        --log-level <LEVEL>        trace | debug | info | warn | error
        --gop-cache <BOOL>         true | false  (enable GOP fast-start cache)
        --max-age-ms <MS>          Drop stale packets older than MS (0 = off)
        --push <PATTERN>=<URL>     Append push rule (repeatable)
        --pull <PATH>=<URL>        Append pull source (repeatable)
    -h, --help                     Print this help text
    -V, --version                  Print version information
";

impl Config {
    /// Parse command-line arguments.
    ///
    /// The iterator may include the program name as its first element; a leading
    /// argument that does not start with `-` is ignored as the program name.
    pub fn from_args<I, S>(args: I) -> Result<CliAction, ConfigError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut argv: Vec<String> = args.into_iter().map(Into::into).collect();
        if let Some(first) = argv.first() {
            if !first.starts_with('-') {
                argv.remove(0);
            }
        }

        // Expand `--flag=value` into two tokens for uniform handling.
        let mut tokens: Vec<String> = Vec::with_capacity(argv.len());
        for arg in argv {
            if arg.starts_with("--") {
                if let Some((flag, value)) = arg.split_once('=') {
                    tokens.push(flag.to_string());
                    tokens.push(value.to_string());
                    continue;
                }
            }
            tokens.push(arg);
        }

        // Handle help/version anywhere before doing any I/O.
        if tokens.iter().any(|t| t == "--help" || t == "-h") {
            return Ok(CliAction::PrintHelp(HELP_TEXT.to_string()));
        }
        if tokens.iter().any(|t| t == "--version" || t == "-V") {
            return Ok(CliAction::PrintVersion(format!(
                "serein-relay {}",
                env!("CARGO_PKG_VERSION")
            )));
        }

        // First pass: locate an optional --config path.
        let mut config = Config::default();
        let mut i = 0;
        while i < tokens.len() {
            let tok = &tokens[i];
            match tok.as_str() {
                "--config" | "-c" => {
                    let path = tokens
                        .get(i + 1)
                        .ok_or_else(|| ConfigError::MissingValue(tok.clone()))?;
                    config = Config::from_file(Path::new(path))?;
                    i += 2;
                }
                _ => i += 1,
            }
        }

        // Second pass: apply overrides in order.
        let mut i = 0;
        while i < tokens.len() {
            let tok = tokens[i].clone();
            let take_value = |i: &mut usize, tok: &str| -> Result<String, ConfigError> {
                let v = tokens
                    .get(*i + 1)
                    .ok_or_else(|| ConfigError::MissingValue(tok.to_string()))?
                    .clone();
                *i += 2;
                Ok(v)
            };
            match tok.as_str() {
                "--config" | "-c" => {
                    let _ = take_value(&mut i, &tok)?;
                }
                "--rtsp-listen" => {
                    config.rtsp.listen_addr = take_value(&mut i, &tok)?;
                }
                "--rtmp-listen" => {
                    let v = take_value(&mut i, &tok)?;
                    if v.eq_ignore_ascii_case("off") {
                        config.rtmp.enabled = false;
                    } else {
                        config.rtmp.enabled = true;
                        config.rtmp.listen_addr = v;
                    }
                }
                "--rtmp-token" => {
                    config.rtmp.publish_token = Some(take_value(&mut i, &tok)?);
                }
                "--srt-listen" => {
                    let v = take_value(&mut i, &tok)?;
                    if v.eq_ignore_ascii_case("off") {
                        config.srt.enabled = false;
                    } else {
                        config.srt.enabled = true;
                        config.srt.listen_addr = v;
                    }
                }
                "--srt-token" => {
                    config.srt.publish_token = Some(take_value(&mut i, &tok)?);
                }
                "--srt-latency-ms" => {
                    let v = take_value(&mut i, &tok)?;
                    config.srt.latency_ms = v
                        .parse::<u16>()
                        .map_err(|_| ConfigError::InvalidArg(format!("--srt-latency-ms {v}")))?;
                }
                "--stats-listen" => {
                    let v = take_value(&mut i, &tok)?;
                    if v.eq_ignore_ascii_case("off") {
                        config.stats.enabled = false;
                    } else {
                        config.stats.enabled = true;
                        config.stats.listen_addr = v;
                    }
                }
                "--log-level" => {
                    config.log_level = take_value(&mut i, &tok)?;
                }
                "--gop-cache" => {
                    let v = take_value(&mut i, &tok)?;
                    config.hub.gop_cache = parse_bool(&v)
                        .ok_or_else(|| ConfigError::InvalidArg(format!("--gop-cache {v}")))?;
                }
                "--max-age-ms" => {
                    let v = take_value(&mut i, &tok)?;
                    config.hub.max_packet_age_ms = v
                        .parse::<u64>()
                        .map_err(|_| ConfigError::InvalidArg(format!("--max-age-ms {v}")))?;
                }
                "--push" => {
                    let v = take_value(&mut i, &tok)?;
                    let (pattern, url) = v.split_once('=').ok_or_else(|| {
                        ConfigError::InvalidArg(format!("--push expects <pattern>=<url>, got '{v}'"))
                    })?;
                    if pattern.trim().is_empty() || url.trim().is_empty() {
                        return Err(ConfigError::InvalidArg(format!(
                            "--push requires non-empty pattern and url, got '{v}'"
                        )));
                    }
                    config.relay.push_rules.push(PushRule {
                        source_pattern: pattern.trim().to_string(),
                        targets: vec![PushTargetConfig {
                            url: url.trim().to_string(),
                            ..PushTargetConfig::default()
                        }],
                    });
                }
                "--pull" => {
                    let v = take_value(&mut i, &tok)?;
                    let (path, url) = v.split_once('=').ok_or_else(|| {
                        ConfigError::InvalidArg(format!("--pull expects <path>=<url>, got '{v}'"))
                    })?;
                    if path.trim().is_empty() || url.trim().is_empty() {
                        return Err(ConfigError::InvalidArg(format!(
                            "--pull requires non-empty path and url, got '{v}'"
                        )));
                    }
                    config.relay.pull_sources.push(PullSourceConfig {
                        stream_path: normalize_stream_path(path.trim()),
                        url: url.trim().to_string(),
                        ..PullSourceConfig::default()
                    });
                }
                other => {
                    return Err(ConfigError::InvalidArg(format!("unknown argument '{other}'")));
                }
            }
        }

        Ok(CliAction::Run(config))
    }
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_stream_path_cases() {
        assert_eq!(normalize_stream_path("live/cam1"), "/live/cam1");
        assert_eq!(normalize_stream_path("/live/cam1/"), "/live/cam1");
        assert_eq!(normalize_stream_path("//live///cam1//"), "/live/cam1");
        assert_eq!(normalize_stream_path("/live/cam1?token=abc#frag"), "/live/cam1");
        assert_eq!(normalize_stream_path(""), "/");
        assert_eq!(normalize_stream_path("/"), "/");
        assert_eq!(normalize_stream_path("///"), "/");
        assert_eq!(normalize_stream_path("?x=1"), "/");
    }

    #[test]
    fn push_rule_matching() {
        let exact = PushRule {
            source_pattern: "/live/cam1".into(),
            targets: vec![],
        };
        assert!(exact.matches("/live/cam1"));
        assert!(exact.matches("live/cam1/?x=1"));
        assert!(!exact.matches("/live/cam2"));

        let prefix = PushRule {
            source_pattern: "/live/*".into(),
            targets: vec![],
        };
        assert!(prefix.matches("/live/cam1"));
        assert!(prefix.matches("/live/sub/cam2"));
        assert!(!prefix.matches("/live"));
        assert!(!prefix.matches("/live2/cam1"));
        assert!(!prefix.matches("/other/cam1"));

        let all = PushRule {
            source_pattern: "*".into(),
            targets: vec![],
        };
        assert!(all.matches("/live/cam1"));
        assert!(all.matches("/"));
        assert!(all.matches("anything"));
    }

    #[test]
    fn url_template_resolution() {
        let target = PushTargetConfig {
            url: "rtsp://cdn:8554{path}".into(),
            ..Default::default()
        };
        assert_eq!(
            target.resolve_url("live/cam1/"),
            "rtsp://cdn:8554/live/cam1"
        );

        let named = PushTargetConfig {
            url: "rtsp://cdn:8554/live/{stream_name}".into(),
            ..Default::default()
        };
        assert_eq!(named.resolve_url("/live/cam1"), "rtsp://cdn:8554/live/cam1");

        let literal = PushTargetConfig {
            url: "rtsp://cdn:8554/live/cam1".into(),
            ..Default::default()
        };
        assert_eq!(literal.resolve_url("/anything"), "rtsp://cdn:8554/live/cam1");
    }

    #[test]
    fn config_json_round_trip() {
        let mut cfg = Config::default();
        cfg.log_level = "debug".into();
        cfg.rtsp.publish_auth = Some(BasicAuthConfig {
            username: "u".into(),
            password: "p".into(),
        });
        cfg.hub.ring_capacity = 512;
        cfg.relay.push_rules.push(PushRule {
            source_pattern: "/live/*".into(),
            targets: vec![PushTargetConfig {
                url: "rtsp://cdn:8554{path}".into(),
                transport: TransportPreference::Udp,
                reconnect_initial_ms: 100,
                reconnect_max_ms: 2000,
            }],
        });
        cfg.relay.pull_sources.push(PullSourceConfig {
            stream_path: "/live/cam1".into(),
            url: "rtsp://cam:554/stream1".into(),
            ..Default::default()
        });

        let json = serde_json::to_string(&cfg).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, back);

        // Partial JSON falls back to defaults.
        let partial: Config = serde_json::from_str(r#"{"log_level":"warn"}"#).unwrap();
        assert_eq!(partial.log_level, "warn");
        assert_eq!(partial.rtsp.listen_addr, "0.0.0.0:8554");
        assert_eq!(partial.hub.ring_capacity, 256);
        assert_eq!(partial.stats.listen_addr, "127.0.0.1:9090");
    }

    #[test]
    fn from_file_reads_json() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("serein_relay_cfg_{}.json", std::process::id()));
        std::fs::write(&path, r#"{"log_level":"trace","rtsp":{"listen_addr":"127.0.0.1:9000"}}"#)
            .unwrap();
        let cfg = Config::from_file(&path).unwrap();
        assert_eq!(cfg.log_level, "trace");
        assert_eq!(cfg.rtsp.listen_addr, "127.0.0.1:9000");
        assert_eq!(cfg.hub.ring_capacity, 256);
        let _ = std::fs::remove_file(&path);

        let missing = Config::from_file(Path::new("/nonexistent/serein.json"));
        assert!(matches!(missing, Err(ConfigError::Io { .. })));
    }

    #[test]
    fn cli_help_and_version() {
        match Config::from_args(["serein-relay", "--help"]).unwrap() {
            CliAction::PrintHelp(text) => assert!(text.contains("--rtsp-listen")),
            other => panic!("unexpected: {other:?}"),
        }
        match Config::from_args(["-h"]).unwrap() {
            CliAction::PrintHelp(_) => {}
            other => panic!("unexpected: {other:?}"),
        }
        match Config::from_args(["serein-relay", "--version"]).unwrap() {
            CliAction::PrintVersion(v) => assert!(v.contains("0.1.0")),
            other => panic!("unexpected: {other:?}"),
        }
        match Config::from_args(["-V"]).unwrap() {
            CliAction::PrintVersion(_) => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn cli_overrides_and_repeatable_push_pull() {
        let action = Config::from_args([
            "serein-relay",
            "--rtsp-listen",
            "127.0.0.1:9554",
            "--stats-listen",
            "off",
            "--log-level",
            "debug",
            "--gop-cache",
            "false",
            "--max-age-ms",
            "750",
            "--push",
            "/live/*=rtsp://cdn:8554{path}",
            "--push",
            "*=rtsp://backup:8554{path}",
            "--pull",
            "live/cam1=rtsp://cam:554/stream1",
        ])
        .unwrap();
        let cfg = match action {
            CliAction::Run(c) => c,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(cfg.rtsp.listen_addr, "127.0.0.1:9554");
        assert!(!cfg.stats.enabled);
        assert_eq!(cfg.log_level, "debug");
        assert!(!cfg.hub.gop_cache);
        assert_eq!(cfg.hub.max_packet_age_ms, 750);
        assert_eq!(cfg.relay.push_rules.len(), 2);
        assert_eq!(cfg.relay.push_rules[0].source_pattern, "/live/*");
        assert_eq!(cfg.relay.push_rules[0].targets[0].url, "rtsp://cdn:8554{path}");
        assert_eq!(cfg.relay.push_rules[1].source_pattern, "*");
        assert_eq!(cfg.relay.pull_sources.len(), 1);
        assert_eq!(cfg.relay.pull_sources[0].stream_path, "/live/cam1");
        assert_eq!(cfg.relay.pull_sources[0].url, "rtsp://cam:554/stream1");
    }

    #[test]
    fn cli_config_file_with_overrides_and_equals_form() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("serein_relay_cli_{}.json", std::process::id()));
        std::fs::write(&path, r#"{"log_level":"warn","hub":{"ring_capacity":64}}"#).unwrap();
        let action = Config::from_args([
            "serein-relay".to_string(),
            format!("--config={}", path.display()),
            "--log-level=error".to_string(),
            "--stats-listen=127.0.0.1:9999".to_string(),
        ])
        .unwrap();
        let _ = std::fs::remove_file(&path);
        let cfg = match action {
            CliAction::Run(c) => c,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(cfg.log_level, "error");
        assert_eq!(cfg.hub.ring_capacity, 64);
        assert!(cfg.stats.enabled);
        assert_eq!(cfg.stats.listen_addr, "127.0.0.1:9999");
    }

    #[test]
    fn rtmp_config_defaults_and_partial_json() {
        let cfg = Config::default();
        assert!(cfg.rtmp.enabled);
        assert_eq!(cfg.rtmp.listen_addr, "0.0.0.0:1935");
        assert_eq!(cfg.rtmp.chunk_size, 4096);
        assert!(cfg.rtmp.tcp_nodelay);
        assert_eq!(cfg.rtmp.read_timeout_secs, 30);
        assert_eq!(cfg.rtmp.write_timeout_secs, 10);
        assert_eq!(cfg.rtmp.socket_recv_buf_bytes, Some(2 * 1024 * 1024));
        assert_eq!(cfg.rtmp.socket_send_buf_bytes, Some(2 * 1024 * 1024));
        assert_eq!(cfg.rtmp.publish_token, None);

        // Existing/partial JSON without an `rtmp` object still parses.
        let partial: Config = serde_json::from_str(r#"{"log_level":"info"}"#).unwrap();
        assert_eq!(partial.rtmp, RtmpConfig::default());

        let json = serde_json::to_string(&cfg).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, back);
    }

    #[test]
    fn cli_rtmp_flags() {
        match Config::from_args([
            "serein-relay",
            "--rtmp-listen",
            "127.0.0.1:1936",
            "--rtmp-token",
            "s3cret",
        ])
        .unwrap()
        {
            CliAction::Run(cfg) => {
                assert!(cfg.rtmp.enabled);
                assert_eq!(cfg.rtmp.listen_addr, "127.0.0.1:1936");
                assert_eq!(cfg.rtmp.publish_token.as_deref(), Some("s3cret"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        match Config::from_args(["serein-relay", "--rtmp-listen=off"]).unwrap() {
            CliAction::Run(cfg) => {
                assert!(!cfg.rtmp.enabled);
                assert_eq!(cfg.rtmp.listen_addr, "0.0.0.0:1935");
            }
            other => panic!("unexpected: {other:?}"),
        }

        assert!(matches!(
            Config::from_args(["serein-relay", "--rtmp-listen"]),
            Err(ConfigError::MissingValue(_))
        ));
        assert!(matches!(
            Config::from_args(["serein-relay", "--rtmp-token"]),
            Err(ConfigError::MissingValue(_))
        ));

        match Config::from_args(["serein-relay", "--help"]).unwrap() {
            CliAction::PrintHelp(text) => {
                assert!(text.contains("--rtmp-listen"));
                assert!(text.contains("--rtmp-token"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn srt_config_defaults_and_partial_json() {
        let cfg = Config::default();
        assert!(cfg.srt.enabled);
        assert_eq!(cfg.srt.listen_addr, "0.0.0.0:9000");
        assert_eq!(cfg.srt.latency_ms, 120);
        assert_eq!(cfg.srt.max_payload_size, 1316);
        assert_eq!(cfg.srt.read_timeout_secs, 15);
        assert_eq!(cfg.srt.socket_recv_buf_bytes, Some(4 * 1024 * 1024));
        assert_eq!(cfg.srt.socket_send_buf_bytes, Some(4 * 1024 * 1024));
        assert_eq!(cfg.srt.publish_token, None);

        // Existing JSON configs without an `srt` object still parse.
        let partial: Config = serde_json::from_str(r#"{"log_level":"info"}"#).unwrap();
        assert_eq!(partial.srt, SrtConfig::default());

        let custom: Config = serde_json::from_str(
            r#"{"srt":{"enabled":false,"latency_ms":60,"publish_token":"tok"}}"#,
        )
        .unwrap();
        assert!(!custom.srt.enabled);
        assert_eq!(custom.srt.latency_ms, 60);
        assert_eq!(custom.srt.publish_token.as_deref(), Some("tok"));
        assert_eq!(custom.srt.max_payload_size, 1316);

        let json = serde_json::to_string(&cfg).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, back);
    }

    #[test]
    fn cli_srt_flags() {
        match Config::from_args([
            "serein-relay",
            "--srt-listen",
            "127.0.0.1:9001",
            "--srt-token",
            "s3cret",
            "--srt-latency-ms",
            "200",
        ])
        .unwrap()
        {
            CliAction::Run(cfg) => {
                assert!(cfg.srt.enabled);
                assert_eq!(cfg.srt.listen_addr, "127.0.0.1:9001");
                assert_eq!(cfg.srt.publish_token.as_deref(), Some("s3cret"));
                assert_eq!(cfg.srt.latency_ms, 200);
            }
            other => panic!("unexpected: {other:?}"),
        }

        match Config::from_args(["serein-relay", "--srt-listen=off"]).unwrap() {
            CliAction::Run(cfg) => {
                assert!(!cfg.srt.enabled);
                assert_eq!(cfg.srt.listen_addr, "0.0.0.0:9000");
            }
            other => panic!("unexpected: {other:?}"),
        }

        assert!(matches!(
            Config::from_args(["serein-relay", "--srt-latency-ms", "abc"]),
            Err(ConfigError::InvalidArg(_))
        ));
        assert!(matches!(
            Config::from_args(["serein-relay", "--srt-listen"]),
            Err(ConfigError::MissingValue(_))
        ));
        assert!(matches!(
            Config::from_args(["serein-relay", "--srt-token"]),
            Err(ConfigError::MissingValue(_))
        ));
        assert!(matches!(
            Config::from_args(["serein-relay", "--srt-latency-ms"]),
            Err(ConfigError::MissingValue(_))
        ));

        match Config::from_args(["serein-relay", "--help"]).unwrap() {
            CliAction::PrintHelp(text) => {
                assert!(text.contains("--srt-listen"));
                assert!(text.contains("--srt-token"));
                assert!(text.contains("--srt-latency-ms"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn cli_rejects_bad_args() {
        assert!(matches!(
            Config::from_args(["serein-relay", "--nope"]),
            Err(ConfigError::InvalidArg(_))
        ));
        assert!(matches!(
            Config::from_args(["serein-relay", "--log-level"]),
            Err(ConfigError::MissingValue(_))
        ));
        assert!(matches!(
            Config::from_args(["serein-relay", "--gop-cache", "maybe"]),
            Err(ConfigError::InvalidArg(_))
        ));
        assert!(matches!(
            Config::from_args(["serein-relay", "--push", "no-equals"]),
            Err(ConfigError::InvalidArg(_))
        ));
        assert!(matches!(
            Config::from_args(["serein-relay", "--max-age-ms", "abc"]),
            Err(ConfigError::InvalidArg(_))
        ));
    }
}
