//! SRT client relay components: [`SrtPushTarget`] (egress/publish) and
//! [`SrtPullSource`] (ingest/request), plus the SRT URL parser.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::warn;

use super::mpegts::{TsDemuxer, TsMuxer};
use super::packet::{
    format_stream_id, parse_stream_id, SrtHandshake, SrtHsExtension, SrtPacket, SrtStreamMode,
    HS_TYPE_CONCLUSION, HS_TYPE_INDUCTION, SRT_LIVE_FLAGS, SRT_VERSION_1_4_1,
};
use super::server::{
    process_demux_payloads, tune_udp_socket, SrtArqReceiver, SrtArqSender, SrtPublishCollector,
};
use crate::config::{PullSourceConfig, PushTargetConfig, SrtConfig};
use crate::core::hub::{HubError, StreamHub, SubscribeError, SubscribeHandle};
use crate::core::media::{MediaPacket, ProtocolKind};
use crate::core::protocol::{BoxFuture, IngestSource, RelayError, RelayTarget};
use crate::protocols::rtmp::bridge::RtpToFlvConverter;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const INDUCTION_TIMEOUT: Duration = Duration::from_millis(500);
const CONCLUSION_TIMEOUT: Duration = Duration::from_millis(1000);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);
const ARQ_TICK: Duration = Duration::from_millis(10);
const DEFAULT_SRT_PORT: u16 = 9000;
const HANDSHAKE_REJECTION_BASE: u32 = 0x0000_1000;

// ---------------------------------------------------------------------------
// SRT URL parser
// ---------------------------------------------------------------------------

/// Parsed SRT URL (`srt://host[:port][/path][?streamid=...&latency=...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSrtUrl {
    /// Host without IPv6 brackets.
    pub host: String,
    /// UDP port (defaults to `9000`).
    pub port: u16,
    /// Explicit `streamid=` query value, when present.
    pub stream_id: Option<String>,
    /// Normalized stream path (e.g. `"/live/cam1"`).
    pub stream_path: String,
    /// Requested mode parsed from `streamid`/path (`Auto` when unspecified).
    pub mode: SrtStreamMode,
    /// Access-control token from `streamid` (`p=`/`t=`/`token=`/`key=`) or
    /// the `token=` query parameter.
    pub token: Option<String>,
    /// Optional latency budget in milliseconds from `latency=...`.
    pub latency_ms: Option<u16>,
    /// Optional encryption passphrase from `passphrase=...`.
    pub passphrase: Option<String>,
}

impl ParsedSrtUrl {
    /// Resolve the OBS / SRT Access Control StreamID for a connection in
    /// `default_mode` (used when the URL did not specify a mode explicitly).
    pub fn stream_id_for(&self, default_mode: SrtStreamMode) -> String {
        let mode = match self.mode {
            SrtStreamMode::Auto => default_mode,
            other => other,
        };
        format_stream_id(&self.stream_path, mode, self.token.as_deref())
    }
}

fn invalid_url(url: &str, reason: &str) -> RelayError {
    RelayError::InvalidUrl {
        url: url.to_string(),
        reason: reason.to_string(),
    }
}

fn parse_port(value: &str, original: &str) -> Result<u16, RelayError> {
    value
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| invalid_url(original, "invalid port"))
}

fn parse_srt_authority(authority: &str, original: &str) -> Result<(String, u16), RelayError> {
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.is_empty() {
        return Err(invalid_url(original, "missing host"));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| invalid_url(original, "unterminated IPv6 host"))?;
        if host.is_empty() {
            return Err(invalid_url(original, "missing host"));
        }
        let port = if after.is_empty() {
            DEFAULT_SRT_PORT
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str, original)?
        } else {
            return Err(invalid_url(original, "invalid IPv6 authority"));
        };
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            if host.is_empty() {
                return Err(invalid_url(original, "missing host"));
            }
            Ok((host.to_string(), parse_port(port_str, original)?))
        }
        _ => Ok((authority.to_string(), DEFAULT_SRT_PORT)),
    }
}

/// Parse an SRT URL.
///
/// Supports `srt://host[:port]?streamid=...&latency=...&passphrase=...&token=...`
/// as well as a plain path fallback (`srt://host:port/live/cam1`) that is
/// converted to an OBS-style StreamID (`#!::r=live/cam1,m=publish|request`).
pub fn parse_srt_url(url: &str) -> Result<ParsedSrtUrl, RelayError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(invalid_url(url, "empty URL"));
    }
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => {
            let scheme = trimmed
                .split_once(':')
                .map(|(scheme, _)| scheme.to_ascii_lowercase())
                .unwrap_or_default();
            if !scheme.is_empty() && scheme != "srt" {
                return Err(RelayError::UnsupportedProtocol(scheme));
            }
            return Err(invalid_url(url, "missing scheme separator"));
        }
    };
    if scheme != "srt" {
        return Err(RelayError::UnsupportedProtocol(scheme));
    }

    let split_idx = rest
        .find(|ch| ch == '/' || ch == '?')
        .unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let tail = &rest[split_idx..];
    let (path, query) = match tail.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (tail, None),
    };
    let (host, port) = parse_srt_authority(authority, url)?;

    let mut stream_id_param: Option<String> = None;
    let mut latency_ms: Option<u16> = None;
    let mut passphrase: Option<String> = None;
    let mut query_token: Option<String> = None;
    if let Some(query) = query {
        for pair in query.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "streamid" => {
                    if !value.is_empty() {
                        stream_id_param = Some(value.to_string());
                    }
                }
                "latency" => {
                    let raw = value
                        .parse::<u64>()
                        .map_err(|_| invalid_url(url, "invalid latency"))?;
                    // OBS/FFmpeg may pass microseconds (e.g. 120000) while
                    // libsrt URLs commonly use milliseconds (e.g. 120).
                    let ms = if raw > 5000 { raw / 1000 } else { raw };
                    latency_ms = Some(ms.clamp(1, u64::from(u16::MAX)) as u16);
                }
                "passphrase" => {
                    if !value.is_empty() {
                        passphrase = Some(value.to_string());
                    }
                }
                "token" => {
                    if !value.is_empty() {
                        query_token = Some(value.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(raw_sid) = stream_id_param {
        let parsed =
            parse_stream_id(&raw_sid).ok_or_else(|| invalid_url(url, "invalid streamid"))?;
        return Ok(ParsedSrtUrl {
            host,
            port,
            stream_id: Some(raw_sid),
            stream_path: parsed.stream_path,
            mode: parsed.mode,
            token: parsed.token.or(query_token),
            latency_ms,
            passphrase,
        });
    }

    if path.is_empty() || path == "/" {
        return Err(invalid_url(url, "missing stream id or path"));
    }
    let parsed = parse_stream_id(path).ok_or_else(|| invalid_url(url, "invalid stream path"))?;
    Ok(ParsedSrtUrl {
        host,
        port,
        stream_id: None,
        stream_path: parsed.stream_path,
        mode: parsed.mode,
        token: parsed.token.or(query_token),
        latency_ms,
        passphrase,
    })
}

// ---------------------------------------------------------------------------
// Low-level client session / handshake
// ---------------------------------------------------------------------------

async fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr, RelayError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let lookup = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| RelayError::Protocol("srt dns lookup timeout".to_string()))?
        .map_err(RelayError::Io)?;
    lookup
        .into_iter()
        .next()
        .ok_or_else(|| RelayError::Protocol(format!("srt host did not resolve: {host}")))
}

async fn send_connected(socket: &UdpSocket, packet: &SrtPacket) -> Result<(), RelayError> {
    socket
        .send(&packet.encode())
        .await
        .map(|_| ())
        .map_err(RelayError::Io)
}

async fn recv_connected(socket: &UdpSocket) -> Result<SrtPacket, RelayError> {
    let mut buf = [0u8; 65536];
    let n = socket.recv(&mut buf).await.map_err(RelayError::Io)?;
    SrtPacket::decode(Bytes::copy_from_slice(&buf[..n]))
        .map_err(|err| RelayError::Protocol(format!("srt decode error: {err}")))
}

async fn recv_connected_timeout(
    socket: &UdpSocket,
    timeout: Duration,
) -> Result<Option<SrtPacket>, RelayError> {
    let mut buf = [0u8; 65536];
    match tokio::time::timeout(timeout, socket.recv(&mut buf)).await {
        Ok(Ok(n)) => SrtPacket::decode(Bytes::copy_from_slice(&buf[..n]))
            .map(Some)
            .map_err(|err| RelayError::Protocol(format!("srt decode error: {err}"))),
        Ok(Err(err)) => Err(RelayError::Io(err)),
        Err(_) => Ok(None),
    }
}

struct SrtClientSession {
    socket: UdpSocket,
    server_socket_id: u32,
    latency_ms: u16,
    session_start: Instant,
}

impl SrtClientSession {
    async fn connect(
        parsed: &ParsedSrtUrl,
        stream_id: &str,
        config: &SrtConfig,
    ) -> Result<Self, RelayError> {
        let server_addr = resolve_socket_addr(&parsed.host, parsed.port).await?;
        let bind_addr = if server_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind_addr).await.map_err(RelayError::Io)?;
        tune_udp_socket(&socket, config);
        socket.connect(server_addr).await.map_err(RelayError::Io)?;
        let local_port = socket.local_addr().map_err(RelayError::Io)?.port();
        let client_socket_id = 0x0100_0000 | u32::from(local_port);
        let caller_latency = parsed
            .latency_ms
            .unwrap_or(config.latency_ms)
            .clamp(20, 2000);

        // HSv5 Induction: version 4 request, retried up to three times.
        let induction = SrtHandshake {
            version: 4,
            encryption_field: 0,
            extension_field: 2,
            initial_seq_num: 0,
            max_packet_size: 1500,
            max_flow_window_size: 8192,
            handshake_type: HS_TYPE_INDUCTION,
            srt_socket_id: client_socket_id,
            syn_cookie: 0,
            peer_ip: [0; 4],
            dest_socket_id: 0,
            srt_extension: None,
            stream_id: None,
        };
        let mut syn_cookie = None;
        for _ in 0..3 {
            if send_connected(&socket, &SrtPacket::Handshake(induction.clone()))
                .await
                .is_err()
            {
                continue;
            }
            match recv_connected_timeout(&socket, INDUCTION_TIMEOUT).await {
                Ok(Some(SrtPacket::Handshake(hs))) if hs.handshake_type == HS_TYPE_INDUCTION => {
                    syn_cookie = Some(hs.syn_cookie);
                    break;
                }
                Ok(Some(_)) | Ok(None) | Err(_) => continue,
            }
        }
        let syn_cookie = syn_cookie
            .ok_or_else(|| RelayError::Protocol("srt induction handshake failed".to_string()))?;

        // HSv5 Conclusion with EXT_HSREQ + EXT_SID.
        let conclusion = SrtHandshake {
            version: 5,
            encryption_field: 0,
            extension_field: 0,
            initial_seq_num: 0,
            max_packet_size: 1316,
            max_flow_window_size: 8192,
            handshake_type: HS_TYPE_CONCLUSION,
            srt_socket_id: client_socket_id,
            syn_cookie,
            peer_ip: [0; 4],
            dest_socket_id: 0,
            srt_extension: Some(SrtHsExtension {
                is_response: false,
                srt_version: SRT_VERSION_1_4_1,
                srt_flags: SRT_LIVE_FLAGS,
                recv_tsbpd_delay: caller_latency,
                send_tsbpd_delay: caller_latency,
            }),
            stream_id: Some(stream_id.to_string()),
        };
        for _ in 0..3 {
            if send_connected(&socket, &SrtPacket::Handshake(conclusion.clone()))
                .await
                .is_err()
            {
                continue;
            }
            match recv_connected_timeout(&socket, CONCLUSION_TIMEOUT).await {
                Ok(Some(SrtPacket::Handshake(hs)))
                    if hs.handshake_type == HS_TYPE_CONCLUSION =>
                {
                    let negotiated = hs
                        .srt_extension
                        .map(|ext| ext.recv_tsbpd_delay.max(ext.send_tsbpd_delay))
                        .filter(|delay| *delay >= 20)
                        .unwrap_or(caller_latency)
                        .clamp(20, 2000);
                    return Ok(Self {
                        socket,
                        server_socket_id: hs.srt_socket_id,
                        latency_ms: negotiated,
                        session_start: Instant::now(),
                    });
                }
                Ok(Some(SrtPacket::Handshake(hs)))
                    if hs.handshake_type >= HANDSHAKE_REJECTION_BASE =>
                {
                    return Err(RelayError::Protocol(format!(
                        "SRT handshake rejected (code 0x{:x})",
                        hs.handshake_type
                    )));
                }
                Ok(Some(_)) | Ok(None) | Err(_) => continue,
            }
        }
        Err(RelayError::Protocol(
            "srt conclusion handshake failed".to_string(),
        ))
    }

    async fn send(&self, packet: &SrtPacket) -> Result<(), RelayError> {
        send_connected(&self.socket, packet).await
    }

    fn shutdown_packet(&self) -> SrtPacket {
        SrtPacket::Shutdown {
            timestamp: elapsed_ms(self.session_start),
            dest_socket_id: self.server_socket_id,
        }
    }

    fn keepalive_packet(&self) -> SrtPacket {
        SrtPacket::KeepAlive {
            timestamp: elapsed_ms(self.session_start),
            dest_socket_id: self.server_socket_id,
        }
    }
}

fn elapsed_ms(start: Instant) -> u32 {
    start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            return;
        }
        if *rx.borrow() {
            return;
        }
    }
}

async fn wait_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

fn hub_error_to_relay(err: HubError) -> RelayError {
    match err {
        HubError::StreamAlreadyExists(path) => RelayError::StreamAlreadyExists(path),
        HubError::StreamNotFound(path) => RelayError::StreamNotFound(path),
        HubError::StreamClosed(path) => RelayError::Other(format!("stream closed: {path}")),
    }
}

// ---------------------------------------------------------------------------
// Push target (local hub -> remote SRT listener)
// ---------------------------------------------------------------------------

enum PushSessionOutcome {
    Shutdown,
    StreamClosed,
    Failed { streamed: bool, error: Option<String> },
}

/// SRT egress target publishing a local hub stream to a remote SRT listener.
pub struct SrtPushTarget {
    pub target_url: String,
    pub reconnect_initial_ms: u64,
    pub reconnect_max_ms: u64,
    pub srt_config: SrtConfig,
}

impl SrtPushTarget {
    /// Construct a push target with default reconnect bounds (500ms..10s).
    pub fn new(target_url: impl Into<String>, srt_config: SrtConfig) -> Self {
        Self {
            target_url: target_url.into(),
            reconnect_initial_ms: 500,
            reconnect_max_ms: 10_000,
            srt_config,
        }
    }

    /// Construct a push target from a [`PushTargetConfig`].
    pub fn with_config(config: &PushTargetConfig, srt_config: SrtConfig) -> Self {
        Self {
            target_url: config.url.clone(),
            reconnect_initial_ms: config.reconnect_initial_ms.max(1),
            reconnect_max_ms: config.reconnect_max_ms.max(1),
            srt_config,
        }
    }

    async fn run_inner(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), RelayError> {
        let parsed = parse_srt_url(&self.target_url)?;
        let mut sub = hub
            .subscribe_relay(&stream_path)
            .map_err(hub_error_to_relay)?;
        let initial = self.reconnect_initial_ms.max(1);
        let max = self.reconnect_max_ms.max(initial);
        let mut backoff = initial;

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            let outcome = self.run_session(&parsed, &mut sub, &shutdown).await;
            match outcome {
                PushSessionOutcome::Shutdown | PushSessionOutcome::StreamClosed => return Ok(()),
                PushSessionOutcome::Failed { streamed, error } => {
                    if let Some(msg) = &error {
                        warn!(
                            target = %self.target_url,
                            error = %msg,
                            "srt push session ended; reconnecting"
                        );
                    }
                    if streamed {
                        backoff = initial;
                    }
                    if !sleep_or_stream_closed(&mut sub, &shutdown, backoff).await {
                        return Ok(());
                    }
                    backoff = backoff.saturating_mul(2).min(max);
                }
            }
        }
    }

    async fn run_session(
        &self,
        parsed: &ParsedSrtUrl,
        sub: &mut SubscribeHandle,
        shutdown: &watch::Receiver<bool>,
    ) -> PushSessionOutcome {
        let stream_id = parsed.stream_id_for(SrtStreamMode::Publish);
        let session = match SrtClientSession::connect(parsed, &stream_id, &self.srt_config).await {
            Ok(session) => session,
            Err(err) => {
                return PushSessionOutcome::Failed {
                    streamed: false,
                    error: Some(err.to_string()),
                };
            }
        };

        let descriptor = sub.descriptor().clone();
        let mut converter = RtpToFlvConverter::new(&descriptor);
        let mut muxer = TsMuxer::new(&descriptor);
        let mut sender =
            SrtArqSender::new(session.server_socket_id, self.srt_config.max_payload_size);
        let mut last_send = Instant::now();
        let mut streamed = false;
        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        enum Event {
            Shutdown,
            Tick,
            Packet(Result<MediaPacket, SubscribeError>),
            Net(Result<SrtPacket, RelayError>),
        }

        loop {
            let mut shutdown_wait = shutdown.clone();
            let event = tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_wait) => Event::Shutdown,
                res = recv_connected(&session.socket) => Event::Net(res),
                _ = keepalive.tick() => Event::Tick,
                res = sub.recv() => Event::Packet(res),
            };

            match event {
                Event::Shutdown => {
                    let _ = session.send(&session.shutdown_packet()).await;
                    return PushSessionOutcome::Shutdown;
                }
                Event::Tick => {
                    if last_send.elapsed() >= KEEPALIVE_INTERVAL {
                        if let Err(err) = session.send(&session.keepalive_packet()).await {
                            return PushSessionOutcome::Failed {
                                streamed,
                                error: Some(format!("srt keepalive send failed: {err}")),
                            };
                        }
                        last_send = Instant::now();
                    }
                }
                Event::Packet(Ok(packet)) => {
                    let frames = converter.convert(&packet);
                    for frame in frames {
                        let ts = muxer.mux_frame(&frame);
                        if ts.is_empty() {
                            continue;
                        }
                        for data in sender.encode_ts(&ts, frame.timestamp_ms) {
                            if let Err(err) = session.send(&SrtPacket::Data(data)).await {
                                return PushSessionOutcome::Failed {
                                    streamed: true,
                                    error: Some(format!("srt data send failed: {err}")),
                                };
                            }
                            streamed = true;
                        }
                        last_send = Instant::now();
                    }
                    sub.record_delivered(&packet);
                }
                Event::Packet(Err(SubscribeError::StreamClosed)) => {
                    let _ = session.send(&session.shutdown_packet()).await;
                    return PushSessionOutcome::StreamClosed;
                }
                Event::Net(Ok(packet)) => match packet {
                    SrtPacket::Nak { nak, .. } => {
                        for data in sender.retransmit_for_nak(&nak) {
                            if let Err(err) = session.send(&SrtPacket::Data(data)).await {
                                return PushSessionOutcome::Failed {
                                    streamed: true,
                                    error: Some(format!("srt retransmit failed: {err}")),
                                };
                            }
                            last_send = Instant::now();
                        }
                    }
                    SrtPacket::Ack { ack, .. } => {
                        let ackack = SrtPacket::AckAck {
                            timestamp: elapsed_ms(session.session_start),
                            dest_socket_id: session.server_socket_id,
                            ack_seq_num: ack.ack_seq_num,
                        };
                        if let Err(err) = session.send(&ackack).await {
                            return PushSessionOutcome::Failed {
                                streamed,
                                error: Some(format!("srt ackack send failed: {err}")),
                            };
                        }
                        last_send = Instant::now();
                    }
                    SrtPacket::DropReq { drop_req, .. } => {
                        sender.drop_range(drop_req.first_seq, drop_req.last_seq);
                    }
                    SrtPacket::Shutdown { .. } => {
                        return PushSessionOutcome::Failed {
                            streamed,
                            error: Some("remote srt shutdown".to_string()),
                        };
                    }
                    SrtPacket::KeepAlive { .. }
                    | SrtPacket::AckAck { .. }
                    | SrtPacket::Data(_)
                    | SrtPacket::Handshake(_) => {}
                },
                Event::Net(Err(err)) => {
                    return PushSessionOutcome::Failed {
                        streamed,
                        error: Some(format!("srt recv failed: {err}")),
                    };
                }
            }
        }
    }
}

impl RelayTarget for SrtPushTarget {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Srt
    }

    fn target_url(&self) -> &str {
        &self.target_url
    }

    fn run(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: watch::Receiver<bool>,
    ) -> BoxFuture<'_, Result<(), RelayError>> {
        Box::pin(async move { self.run_inner(hub, stream_path, shutdown).await })
    }
}

async fn sleep_or_stream_closed(
    sub: &mut SubscribeHandle,
    shutdown: &watch::Receiver<bool>,
    ms: u64,
) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms.max(1));
    loop {
        let mut shutdown_wait = shutdown.clone();
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_wait) => return false,
            _ = tokio::time::sleep_until(deadline) => return true,
            res = sub.recv() => match res {
                Ok(_) => continue,
                Err(SubscribeError::StreamClosed) => return false,
            }
        }
    }
}

async fn wait_shutdown_or_sleep(shutdown: &watch::Receiver<bool>, ms: u64) -> bool {
    let mut shutdown_wait = shutdown.clone();
    tokio::select! {
        biased;
        _ = wait_shutdown(&mut shutdown_wait) => true,
        _ = tokio::time::sleep(Duration::from_millis(ms.max(1))) => false,
    }
}

// ---------------------------------------------------------------------------
// Pull source (remote SRT listener -> local hub)
// ---------------------------------------------------------------------------

enum PullSessionOutcome {
    Shutdown,
    Failed { streamed: bool, error: Option<String> },
}

/// SRT ingest source pulling a remote stream into the local hub.
pub struct SrtPullSource {
    pub source_url: String,
    pub reconnect_initial_ms: u64,
    pub reconnect_max_ms: u64,
    pub srt_config: SrtConfig,
}

impl SrtPullSource {
    /// Construct a pull source with default reconnect bounds (1s..15s).
    pub fn new(source_url: impl Into<String>, srt_config: SrtConfig) -> Self {
        Self {
            source_url: source_url.into(),
            reconnect_initial_ms: 1_000,
            reconnect_max_ms: 15_000,
            srt_config,
        }
    }

    /// Construct a pull source from a [`PullSourceConfig`].
    pub fn with_config(config: &PullSourceConfig, srt_config: SrtConfig) -> Self {
        Self {
            source_url: config.url.clone(),
            reconnect_initial_ms: config.reconnect_initial_ms.max(1),
            reconnect_max_ms: config.reconnect_max_ms.max(1),
            srt_config,
        }
    }

    async fn run_inner(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), RelayError> {
        let parsed = parse_srt_url(&self.source_url)?;
        let normalized_path = crate::config::normalize_stream_path(&stream_path);
        let initial = self.reconnect_initial_ms.max(1);
        let max = self.reconnect_max_ms.max(initial);
        let mut backoff = initial;

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            let outcome = self
                .run_session(&parsed, &hub, &normalized_path, &shutdown)
                .await;
            match outcome {
                PullSessionOutcome::Shutdown => return Ok(()),
                PullSessionOutcome::Failed { streamed, error } => {
                    if let Some(msg) = &error {
                        warn!(
                            source = %self.source_url,
                            error = %msg,
                            "srt pull session ended; reconnecting"
                        );
                    }
                    if streamed {
                        backoff = initial;
                    }
                    if wait_shutdown_or_sleep(&shutdown, backoff).await {
                        return Ok(());
                    }
                    backoff = backoff.saturating_mul(2).min(max);
                }
            }
        }
    }

    async fn run_session(
        &self,
        parsed: &ParsedSrtUrl,
        hub: &Arc<StreamHub>,
        stream_path: &str,
        shutdown: &watch::Receiver<bool>,
    ) -> PullSessionOutcome {
        let stream_id = parsed.stream_id_for(SrtStreamMode::Request);
        let session = match SrtClientSession::connect(parsed, &stream_id, &self.srt_config).await {
            Ok(session) => session,
            Err(err) => {
                return PullSessionOutcome::Failed {
                    streamed: false,
                    error: Some(err.to_string()),
                };
            }
        };

        let read_timeout = self.srt_config.read_timeout_secs;
        let mut demuxer = TsDemuxer::new();
        let mut collector = SrtPublishCollector::new(stream_path.to_string());
        let mut arq = SrtArqReceiver::new(session.latency_ms);
        let mut last_activity = Instant::now();
        let mut last_send = Instant::now();
        let mut streamed = false;
        let mut ticker = tokio::time::interval(ARQ_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        enum Event {
            Shutdown,
            StartupTimeout,
            Tick,
            Net(Result<SrtPacket, RelayError>),
        }

        loop {
            let startup_deadline = collector.active_startup_deadline();
            let mut shutdown_wait = shutdown.clone();
            let event = tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_wait) => Event::Shutdown,
                _ = wait_deadline(startup_deadline), if startup_deadline.is_some() => Event::StartupTimeout,
                res = recv_connected(&session.socket) => Event::Net(res),
                _ = ticker.tick() => Event::Tick,
            };

            match event {
                Event::Shutdown => {
                    collector.close();
                    let _ = session.send(&session.shutdown_packet()).await;
                    return PullSessionOutcome::Shutdown;
                }
                Event::StartupTimeout => {
                    if let Err(err) = collector.on_startup_timeout(hub) {
                        collector.close();
                        return PullSessionOutcome::Failed {
                            streamed,
                            error: Some(format!("srt hub publish failed: {err}")),
                        };
                    }
                }
                Event::Tick => {
                    let now = Instant::now();
                    let tick = arq.on_tick(now);
                    if !tick.payloads.is_empty() {
                        streamed = true;
                        if let Err(err) =
                            process_demux_payloads(tick.payloads, &mut demuxer, &mut collector, hub)
                        {
                            collector.close();
                            return PullSessionOutcome::Failed {
                                streamed,
                                error: Some(format!("srt hub publish failed: {err}")),
                            };
                        }
                    }
                    if let Some(nak) = tick.nak {
                        let packet = SrtPacket::Nak {
                            timestamp: elapsed_ms(session.session_start),
                            dest_socket_id: session.server_socket_id,
                            nak,
                        };
                        if let Err(err) = session.send(&packet).await {
                            collector.close();
                            return PullSessionOutcome::Failed {
                                streamed,
                                error: Some(format!("srt nak send failed: {err}")),
                            };
                        }
                        last_send = now;
                    }
                    if let Some(ack) = arq.maybe_ack(now) {
                        let packet = SrtPacket::Ack {
                            timestamp: elapsed_ms(session.session_start),
                            dest_socket_id: session.server_socket_id,
                            ack,
                        };
                        if let Err(err) = session.send(&packet).await {
                            collector.close();
                            return PullSessionOutcome::Failed {
                                streamed,
                                error: Some(format!("srt ack send failed: {err}")),
                            };
                        }
                        last_send = now;
                    }
                    if last_send.elapsed() >= KEEPALIVE_INTERVAL {
                        if let Err(err) = session.send(&session.keepalive_packet()).await {
                            collector.close();
                            return PullSessionOutcome::Failed {
                                streamed,
                                error: Some(format!("srt keepalive send failed: {err}")),
                            };
                        }
                        last_send = now;
                    }
                    if read_timeout > 0
                        && last_activity.elapsed() >= Duration::from_secs(read_timeout)
                    {
                        collector.close();
                        let _ = session.send(&session.shutdown_packet()).await;
                        return PullSessionOutcome::Failed {
                            streamed,
                            error: Some("srt read timeout".to_string()),
                        };
                    }
                }
                Event::Net(Ok(packet)) => {
                    let now = Instant::now();
                    last_activity = now;
                    match packet {
                        SrtPacket::Data(data) => {
                            let result = arq.on_data(&data, now);
                            if !result.payloads.is_empty() {
                                streamed = true;
                                if let Err(err) = process_demux_payloads(
                                    result.payloads,
                                    &mut demuxer,
                                    &mut collector,
                                    hub,
                                ) {
                                    collector.close();
                                    return PullSessionOutcome::Failed {
                                        streamed,
                                        error: Some(format!("srt hub publish failed: {err}")),
                                    };
                                }
                            }
                            if let Some(nak) = result.nak {
                                let packet = SrtPacket::Nak {
                                    timestamp: elapsed_ms(session.session_start),
                                    dest_socket_id: session.server_socket_id,
                                    nak,
                                };
                                if let Err(err) = session.send(&packet).await {
                                    collector.close();
                                    return PullSessionOutcome::Failed {
                                        streamed,
                                        error: Some(format!("srt nak send failed: {err}")),
                                    };
                                }
                                last_send = now;
                            }
                            if let Some(ack) = arq.maybe_ack(now) {
                                let packet = SrtPacket::Ack {
                                    timestamp: elapsed_ms(session.session_start),
                                    dest_socket_id: session.server_socket_id,
                                    ack,
                                };
                                if let Err(err) = session.send(&packet).await {
                                    collector.close();
                                    return PullSessionOutcome::Failed {
                                        streamed,
                                        error: Some(format!("srt ack send failed: {err}")),
                                    };
                                }
                                last_send = now;
                            }
                        }
                        SrtPacket::DropReq { drop_req, .. } => {
                            arq.drop_range(drop_req.first_seq, drop_req.last_seq);
                            let payloads = arq.drain_ready();
                            if !payloads.is_empty() {
                                streamed = true;
                                if let Err(err) = process_demux_payloads(
                                    payloads,
                                    &mut demuxer,
                                    &mut collector,
                                    hub,
                                ) {
                                    collector.close();
                                    return PullSessionOutcome::Failed {
                                        streamed,
                                        error: Some(format!("srt hub publish failed: {err}")),
                                    };
                                }
                            }
                        }
                        SrtPacket::Shutdown { .. } => {
                            collector.close();
                            return PullSessionOutcome::Failed {
                                streamed,
                                error: Some("remote srt shutdown".to_string()),
                            };
                        }
                        SrtPacket::KeepAlive { .. }
                        | SrtPacket::Ack { .. }
                        | SrtPacket::AckAck { .. }
                        | SrtPacket::Nak { .. }
                        | SrtPacket::Handshake(_) => {}
                    }
                }
                Event::Net(Err(err)) => {
                    collector.close();
                    return PullSessionOutcome::Failed {
                        streamed,
                        error: Some(format!("srt recv failed: {err}")),
                    };
                }
            }
        }
    }
}

impl IngestSource for SrtPullSource {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Srt
    }

    fn source_url(&self) -> &str {
        &self.source_url
    }

    fn run(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: watch::Receiver<bool>,
    ) -> BoxFuture<'_, Result<(), RelayError>> {
        Box::pin(async move { self.run_inner(hub, stream_path, shutdown).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_srt_url_streamid_and_latency() {
        let parsed = parse_srt_url(
            "srt://127.0.0.1:9000?streamid=#!::r=live/cam1,m=publish&latency=120000",
        )
        .unwrap();
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 9000);
        assert_eq!(parsed.stream_path, "/live/cam1");
        assert_eq!(parsed.mode, SrtStreamMode::Publish);
        assert_eq!(parsed.latency_ms, Some(120));
        assert_eq!(parsed.token, None);
        assert_eq!(
            parsed.stream_id_for(SrtStreamMode::Request),
            "#!::r=live/cam1,m=publish"
        );
    }

    #[test]
    fn parse_srt_url_path_fallback_and_query_options() {
        let parsed = parse_srt_url("srt://cam.example:9001/live/cam1?latency=60&token=abc").unwrap();
        assert_eq!(parsed.host, "cam.example");
        assert_eq!(parsed.port, 9001);
        assert_eq!(parsed.stream_path, "/live/cam1");
        assert_eq!(parsed.mode, SrtStreamMode::Auto);
        assert_eq!(parsed.latency_ms, Some(60));
        assert_eq!(parsed.token.as_deref(), Some("abc"));
        assert_eq!(
            parsed.stream_id_for(SrtStreamMode::Publish),
            "#!::r=live/cam1,m=publish,p=abc"
        );
        assert_eq!(
            parsed.stream_id_for(SrtStreamMode::Request),
            "#!::r=live/cam1,m=request,p=abc"
        );

        let parsed = parse_srt_url(
            "srt://127.0.0.1:9000?streamid=#!::r=live/cam2,m=request,p=s3cret&passphrase=pw",
        )
        .unwrap();
        assert_eq!(parsed.stream_path, "/live/cam2");
        assert_eq!(parsed.mode, SrtStreamMode::Request);
        assert_eq!(parsed.token.as_deref(), Some("s3cret"));
        assert_eq!(parsed.passphrase.as_deref(), Some("pw"));
        assert_eq!(
            parsed.stream_id_for(SrtStreamMode::Publish),
            "#!::r=live/cam2,m=request,p=s3cret"
        );
    }

    #[test]
    fn parse_srt_url_default_port_and_errors() {
        let parsed = parse_srt_url("srt://host/live/cam1").unwrap();
        assert_eq!(parsed.port, 9000);

        assert!(matches!(
            parse_srt_url("rtmp://host/live/cam1"),
            Err(RelayError::UnsupportedProtocol(scheme)) if scheme == "rtmp"
        ));
        assert!(matches!(
            parse_srt_url("srt://"),
            Err(RelayError::InvalidUrl { .. })
        ));
        assert!(matches!(
            parse_srt_url("srt://host:notaport/live/cam1"),
            Err(RelayError::InvalidUrl { .. })
        ));
        assert!(matches!(
            parse_srt_url("srt://host:9000"),
            Err(RelayError::InvalidUrl { .. })
        ));
        assert!(matches!(
            parse_srt_url("srt://host:9000/live/cam1?latency=abc"),
            Err(RelayError::InvalidUrl { .. })
        ));
        assert!(matches!(
            parse_srt_url("not a url"),
            Err(RelayError::InvalidUrl { .. })
        ));
    }

    #[test]
    fn constructors_keep_reconnect_bounds() {
        let push = SrtPushTarget::new("srt://127.0.0.1:9000/live/cam1", SrtConfig::default());
        assert_eq!(push.reconnect_initial_ms, 500);
        assert_eq!(push.reconnect_max_ms, 10_000);
        let push = SrtPushTarget::with_config(
            &PushTargetConfig {
                url: "srt://127.0.0.1:9000/live/cam1".to_string(),
                reconnect_initial_ms: 25,
                reconnect_max_ms: 500,
                ..Default::default()
            },
            SrtConfig::default(),
        );
        assert_eq!(push.reconnect_initial_ms, 25);
        assert_eq!(push.reconnect_max_ms, 500);

        let pull = SrtPullSource::new("srt://127.0.0.1:9000/live/cam1", SrtConfig::default());
        assert_eq!(pull.reconnect_initial_ms, 1_000);
        assert_eq!(pull.reconnect_max_ms, 15_000);
        let pull = SrtPullSource::with_config(
            &PullSourceConfig {
                stream_path: "/live/cam1".to_string(),
                url: "srt://127.0.0.1:9000/live/cam1".to_string(),
                reconnect_initial_ms: 30,
                reconnect_max_ms: 700,
                ..Default::default()
            },
            SrtConfig::default(),
        );
        assert_eq!(pull.reconnect_initial_ms, 30);
        assert_eq!(pull.reconnect_max_ms, 700);
    }
}
