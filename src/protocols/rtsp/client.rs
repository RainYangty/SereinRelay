//! RTSP client relay components: [`RtspPushTarget`] (egress/ANNOUNCE+RECORD)
//! and [`RtspPullSource`] (ingest/DESCRIBE+PLAY), over TCP interleaved or UDP.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tracing::warn;

use super::message::{
    encode_basic_auth, write_interleaved, RtspFrame, RtspMethod, RtspReader, RtspRequest, RtspResponse,
    TransportProtocol, TransportSpec,
};
use super::sdp::{parse_sdp, rewrite_sdp_with_track_controls, synthesize_sdp};
use super::server::{
    configure_tcp_socket, feed_packet, spawn_udp_ingest, tune_udp_socket, wait_for_shutdown,
    AbortOnDrop,
};
use crate::config::{
    normalize_stream_path, PullSourceConfig, PushTargetConfig, RtspConfig, TransportPreference,
};
use crate::core::hub::{
    HubError, PublishHandle, StreamHub, SubscribeError, SubscribeHandle,
};
use crate::core::media::{
    CodecKind, MediaPacket, PacketKind, ProtocolKind, StreamDescriptor, TrackInfo,
};
use crate::core::protocol::{BoxFuture, IngestSource, RelayError, RelayTarget};
use crate::protocols::rtmp::bridge::FlvToRtpConverter;

/// Interval between RTSP keepalive `GET_PARAMETER` requests on pull sessions.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Parsed RTSP URL with credentials separated from the request URI.
#[derive(Debug, Clone)]
struct ParsedRtspUrl {
    /// Clean request URI (no embedded userinfo, explicit host:port).
    raw: String,
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

fn parse_rtsp_url(url: &str) -> Result<ParsedRtspUrl, RelayError> {
    let trimmed = url.trim();
    let parsed = url::Url::parse(trimmed).map_err(|e| RelayError::InvalidUrl {
        url: url.to_string(),
        reason: e.to_string(),
    })?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "rtsp" {
        return Err(RelayError::UnsupportedProtocol(scheme));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| RelayError::InvalidUrl {
            url: url.to_string(),
            reason: "missing host".to_string(),
        })?
        .to_string();
    let port = parsed.port().unwrap_or(554);
    let username = if parsed.username().is_empty() {
        None
    } else {
        Some(parsed.username().to_string())
    };
    let password = parsed.password().map(|p| p.to_string());
    let host_port = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    let query = parsed
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let raw = format!("rtsp://{host_port}{path}{query}");
    Ok(ParsedRtspUrl {
        raw,
        host,
        port,
        username,
        password,
    })
}

fn auth_headers(parsed: &ParsedRtspUrl) -> Vec<(String, String)> {
    match &parsed.username {
        Some(user) => {
            let pass = parsed.password.as_deref().unwrap_or("");
            vec![(
                "Authorization".to_string(),
                encode_basic_auth(user, pass),
            )]
        }
        None => Vec::new(),
    }
}

async fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((clean, port))).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "rtsp tcp connect timeout",
        )),
    }
}

fn resolve_control_url(base: &str, control: &str) -> String {
    let control = control.trim();
    let control_bytes = control.as_bytes();
    if control_bytes.len() >= 7 && control_bytes[..7].eq_ignore_ascii_case(b"rtsp://") {
        return control.to_string();
    }
    let base = base.trim();
    if control.is_empty() || control == "*" {
        return base.trim_end_matches('/').to_string();
    }
    let (base_path, query) = match base.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (base, None),
    };
    let joined = format!(
        "{}/{}",
        base_path.trim_end_matches('/'),
        control.trim_start_matches('/')
    );
    match query {
        Some(q) => format!("{joined}?{q}"),
        None => joined,
    }
}

fn build_announce_sdp(descriptor: &StreamDescriptor) -> String {
    match &descriptor.raw_sdp {
        Some(raw) if !raw.trim().is_empty() => rewrite_sdp_with_track_controls(raw),
        _ => synthesize_sdp(descriptor),
    }
}

/// Bind a local UDP socket pair for client-side RTP/RTCP.
async fn bind_local_udp_pair(
    config: &RtspConfig,
) -> io::Result<(UdpSocket, UdpSocket, (u16, u16))> {
    for _ in 0..8 {
        let rtp = UdpSocket::bind(("0.0.0.0", 0)).await?;
        let port = rtp.local_addr()?.port();
        if port % 2 == 0 && port < u16::MAX {
            if let Ok(rtcp) = UdpSocket::bind(("0.0.0.0", port + 1)).await {
                tune_udp_socket(&rtp, config);
                tune_udp_socket(&rtcp, config);
                return Ok((rtp, rtcp, (port, port + 1)));
            }
        }
    }
    // Fallback: any two ephemeral ports.
    let rtp = UdpSocket::bind(("0.0.0.0", 0)).await?;
    let rtcp = UdpSocket::bind(("0.0.0.0", 0)).await?;
    let p1 = rtp.local_addr()?.port();
    let p2 = rtcp.local_addr()?.port();
    tune_udp_socket(&rtp, config);
    tune_udp_socket(&rtcp, config);
    Ok((rtp, rtcp, (p1, p2)))
}

/// A small RTSP TCP control connection used during handshakes.
struct RtspConnection {
    writer: OwnedWriteHalf,
    reader: RtspReader<OwnedReadHalf>,
    cseq: u32,
}

impl RtspConnection {
    fn new(stream: TcpStream) -> Self {
        let (read_half, write_half) = stream.into_split();
        Self {
            writer: write_half,
            reader: RtspReader::new(read_half),
            cseq: 0,
        }
    }

    async fn read_response(&mut self) -> Result<RtspResponse, RelayError> {
        loop {
            match self.reader.read_frame().await {
                Ok(Some(RtspFrame::Response(resp))) => return Ok(resp),
                Ok(Some(_)) => continue,
                Ok(None) => {
                    return Err(RelayError::Protocol(
                        "rtsp connection closed before response".to_string(),
                    ))
                }
                Err(e) => return Err(RelayError::Protocol(format!("rtsp read error: {e}"))),
            }
        }
    }

    async fn request(
        &mut self,
        method: RtspMethod,
        uri: &str,
        headers: &[(String, String)],
        body: Bytes,
    ) -> Result<RtspResponse, RelayError> {
        self.cseq = self.cseq.wrapping_add(1);
        let mut req = RtspRequest::new(method, uri, self.cseq);
        for (name, value) in headers {
            req.headers.push((name.clone(), value.clone()));
        }
        req.body = body;
        let bytes = req.to_bytes();
        self.writer.write_all(&bytes).await?;
        self.writer.flush().await?;
        self.read_response().await
    }

    async fn expect_ok(
        &mut self,
        method: RtspMethod,
        uri: &str,
        headers: &[(String, String)],
        body: Bytes,
    ) -> Result<RtspResponse, RelayError> {
        let name = method.to_string();
        let resp = self.request(method, uri, headers, body).await?;
        if !resp.is_success() {
            return Err(RelayError::Protocol(format!(
                "{name} failed with {} {}",
                resp.status_code, resp.reason
            )));
        }
        Ok(resp)
    }
}

async fn send_teardown(
    writer: &mut OwnedWriteHalf,
    cseq: &mut u32,
    uri: &str,
    headers: &[(String, String)],
) {
    *cseq = cseq.wrapping_add(1);
    let mut req = RtspRequest::new(RtspMethod::Teardown, uri, *cseq);
    for (name, value) in headers {
        req.headers.push((name.clone(), value.clone()));
    }
    let bytes = req.to_bytes();
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        writer.write_all(&bytes).await?;
        writer.flush().await
    })
    .await;
}

fn hub_error_to_relay(err: HubError) -> RelayError {
    match err {
        HubError::StreamAlreadyExists(path) => RelayError::StreamAlreadyExists(path),
        HubError::StreamNotFound(path) => RelayError::StreamNotFound(path),
        HubError::StreamClosed(path) => RelayError::Other(format!("stream closed: {path}")),
    }
}

// ---------------------------------------------------------------------------
// Push target (local hub -> remote RTSP server)
// ---------------------------------------------------------------------------

enum PushTransport {
    Tcp {
        rtp_channel: u8,
        rtcp_channel: u8,
    },
    Udp {
        rtp_socket: UdpSocket,
        rtcp_socket: UdpSocket,
        dest_rtp: SocketAddr,
        dest_rtcp: SocketAddr,
    },
}

enum PushSessionOutcome {
    Shutdown,
    StreamClosed,
    Failed { streamed: bool, error: Option<String> },
}

/// RTSP egress target pushing a local hub stream to a remote RTSP server.
pub struct RtspPushTarget {
    pub target_url: String,
    pub transport: TransportPreference,
    pub reconnect_initial_ms: u64,
    pub reconnect_max_ms: u64,
    pub rtsp_config: RtspConfig,
}

impl RtspPushTarget {
    /// Construct a push target with default reconnect bounds (500ms..10s).
    pub fn new(
        target_url: impl Into<String>,
        transport: TransportPreference,
        rtsp_config: RtspConfig,
    ) -> Self {
        Self {
            target_url: target_url.into(),
            transport,
            reconnect_initial_ms: 500,
            reconnect_max_ms: 10_000,
            rtsp_config,
        }
    }

    /// Construct a push target from a [`PushTargetConfig`].
    pub fn with_config(config: &PushTargetConfig, rtsp_config: RtspConfig) -> Self {
        Self {
            target_url: config.url.clone(),
            transport: config.transport,
            reconnect_initial_ms: config.reconnect_initial_ms.max(1),
            reconnect_max_ms: config.reconnect_max_ms.max(1),
            rtsp_config,
        }
    }

    /// Configured transport preference.
    pub fn transport(&self) -> TransportPreference {
        self.transport
    }

    async fn run_inner(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), RelayError> {
        let parsed = parse_rtsp_url(&self.target_url)?;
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
                        warn!(target = %self.target_url, error = %msg, "rtsp push session ended; reconnecting");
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
        parsed: &ParsedRtspUrl,
        sub: &mut SubscribeHandle,
        shutdown: &watch::Receiver<bool>,
    ) -> PushSessionOutcome {
        let fail = |msg: String| PushSessionOutcome::Failed {
            streamed: false,
            error: Some(msg),
        };

        let stream = match connect_tcp(&parsed.host, parsed.port).await {
            Ok(s) => s,
            Err(e) => return fail(format!("connect failed: {e}")),
        };
        configure_tcp_socket(&stream, &self.rtsp_config);
        let target_ip = stream
            .peer_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let mut conn = RtspConnection::new(stream);
        let base_headers = auth_headers(parsed);

        if let Err(e) = conn
            .expect_ok(
                RtspMethod::Options,
                &parsed.raw,
                &base_headers,
                Bytes::new(),
            )
            .await
        {
            return fail(e.to_string());
        }

        let sdp_text = build_announce_sdp(sub.descriptor());
        let mut announce_headers = base_headers.clone();
        announce_headers.push(("Content-Type".to_string(), "application/sdp".to_string()));
        if let Err(e) = conn
            .expect_ok(
                RtspMethod::Announce,
                &parsed.raw,
                &announce_headers,
                Bytes::from(sdp_text),
            )
            .await
        {
            return fail(e.to_string());
        }

        let mut tracks: Vec<TrackInfo> = sub.descriptor().tracks.clone();
        tracks.sort_by_key(|t| t.track_id);
        if tracks.is_empty() {
            return fail("cannot publish stream without tracks".to_string());
        }

        let mut session: Option<String> = None;
        let mut transports: HashMap<u8, PushTransport> = HashMap::new();

        for track in &tracks {
            let track_id = track.track_id;
            let setup_uri = resolve_control_url(&parsed.raw, &format!("trackID={track_id}"));
            let base_channel = track_id.saturating_mul(2);
            let default_channels = (base_channel, base_channel.saturating_add(1));

            let mut headers = base_headers.clone();
            if let Some(id) = &session {
                headers.push(("Session".to_string(), id.clone()));
            }

            let mut pending_udp: Option<UdpSocket> = None;
            let mut pending_udp_rtcp: Option<UdpSocket> = None;
            let request_transport = match self.transport {
                TransportPreference::Tcp => TransportSpec {
                    protocol: TransportProtocol::Tcp,
                    unicast: true,
                    interleaved: Some(default_channels),
                    client_port: None,
                    server_port: None,
                    mode: Some("record".to_string()),
                    ssrc: None,
                },
                TransportPreference::Udp => {
                    let (rtp_socket, rtcp_socket, pair) =
                        match bind_local_udp_pair(&self.rtsp_config).await {
                            Ok(v) => v,
                            Err(e) => return fail(format!("local udp bind failed: {e}")),
                        };
                    pending_udp = Some(rtp_socket);
                    pending_udp_rtcp = Some(rtcp_socket);
                    TransportSpec {
                        protocol: TransportProtocol::Udp,
                        unicast: true,
                        interleaved: None,
                        client_port: Some(pair),
                        server_port: None,
                        mode: Some("record".to_string()),
                        ssrc: None,
                    }
                }
            };
            headers.push((
                "Transport".to_string(),
                request_transport.to_header_value(),
            ));
            let resp = match conn
                .expect_ok(RtspMethod::Setup, &setup_uri, &headers, Bytes::new())
                .await
            {
                Ok(r) => r,
                Err(e) => return fail(e.to_string()),
            };
            if session.is_none() {
                if let Some(id) = resp.session_id() {
                    session = Some(id.to_string());
                }
            }
            let resp_transport = resp.header("Transport").and_then(TransportSpec::parse);
            match (pending_udp, pending_udp_rtcp) {
                (Some(rtp_socket), Some(rtcp_socket)) => {
                    let Some(server_port) = resp_transport.and_then(|t| t.server_port) else {
                        return fail("SETUP response missing server_port".to_string());
                    };
                    transports.insert(
                        track_id,
                        PushTransport::Udp {
                            rtp_socket,
                            rtcp_socket,
                            dest_rtp: SocketAddr::new(target_ip, server_port.0),
                            dest_rtcp: SocketAddr::new(target_ip, server_port.1),
                        },
                    );
                }
                _ => {
                    let (rtp_channel, rtcp_channel) = resp_transport
                        .and_then(|t| t.interleaved)
                        .unwrap_or(default_channels);
                    transports.insert(
                        track_id,
                        PushTransport::Tcp {
                            rtp_channel,
                            rtcp_channel,
                        },
                    );
                }
            }
        }

        let mut record_headers = base_headers.clone();
        if let Some(id) = &session {
            record_headers.push(("Session".to_string(), id.clone()));
        }
        if let Err(e) = conn
            .expect_ok(
                RtspMethod::Record,
                &parsed.raw,
                &record_headers,
                Bytes::new(),
            )
            .await
        {
            return fail(e.to_string());
        }

        let RtspConnection {
            mut writer,
            mut reader,
            mut cseq,
        } = conn;
        let streamed = true;
        // RTMP/FLV raw access units are converted to RTP for the pushed RTSP
        // session; native RTP packets keep the zero-copy fast path below.
        let mut flv_to_rtp = FlvToRtpConverter::new(sub.descriptor());

        let outcome = loop {
            let mut shutdown_wait = shutdown.clone();
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_wait) => {
                    break PushSessionOutcome::Shutdown;
                }
                frame = reader.read_frame() => {
                    match frame {
                        Ok(Some(RtspFrame::Request(req))) => {
                            // Answer server-originated keepalive/control requests.
                            let resp = RtspResponse::ok(req.cseq().unwrap_or(0));
                            let _ = writer.write_all(&resp.to_bytes()).await;
                            let _ = writer.flush().await;
                            continue;
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) => {
                            break PushSessionOutcome::Failed {
                                streamed,
                                error: Some("target closed connection".to_string()),
                            };
                        }
                        Err(e) => {
                            break PushSessionOutcome::Failed {
                                streamed,
                                error: Some(format!("rtsp read error: {e}")),
                            };
                        }
                    }
                }
                res = sub.recv() => {
                    match res {
                        Ok(pkt) => {
                            if pkt.kind == PacketKind::RawAccessUnit {
                                let rtp_packets = flv_to_rtp.convert(&pkt);
                                let mut send_error = None;
                                for rtp_pkt in &rtp_packets {
                                    if let Err(e) =
                                        push_forward(&transports, &mut writer, rtp_pkt).await
                                    {
                                        send_error = Some(e);
                                        break;
                                    }
                                }
                                if let Some(e) = send_error {
                                    break PushSessionOutcome::Failed {
                                        streamed,
                                        error: Some(format!("media write failed: {e}")),
                                    };
                                }
                                sub.record_delivered(&pkt);
                            } else {
                                if let Err(e) =
                                    push_forward(&transports, &mut writer, &pkt).await
                                {
                                    break PushSessionOutcome::Failed {
                                        streamed,
                                        error: Some(format!("media write failed: {e}")),
                                    };
                                }
                                sub.record_delivered(&pkt);
                            }
                        }
                        Err(SubscribeError::StreamClosed) => {
                            break PushSessionOutcome::StreamClosed;
                        }
                    }
                }
            }
        };

        send_teardown(&mut writer, &mut cseq, &parsed.raw, &record_headers).await;
        outcome
    }
}

impl RelayTarget for RtspPushTarget {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Rtsp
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

async fn push_forward(
    transports: &HashMap<u8, PushTransport>,
    writer: &mut OwnedWriteHalf,
    pkt: &MediaPacket,
) -> io::Result<()> {
    let Some(transport) = transports.get(&pkt.track_id) else {
        return Ok(());
    };
    let is_rtcp = pkt.kind == PacketKind::Rtcp;
    match transport {
        PushTransport::Tcp {
            rtp_channel,
            rtcp_channel,
        } => {
            let channel = if is_rtcp { *rtcp_channel } else { *rtp_channel };
            write_interleaved(writer, channel, &pkt.payload).await
        }
        PushTransport::Udp {
            rtp_socket,
            rtcp_socket,
            dest_rtp,
            dest_rtcp,
        } => {
            if is_rtcp {
                rtcp_socket.send_to(&pkt.payload, *dest_rtcp).await.map(|_| ())
            } else {
                rtp_socket.send_to(&pkt.payload, *dest_rtp).await.map(|_| ())
            }
        }
    }
}

/// Sleep for `ms`, waking early if `shutdown` flips to `true` or the local
/// stream closes. Returns `false` if the caller should exit cleanly.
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
            _ = wait_for_shutdown(&mut shutdown_wait) => return false,
            _ = tokio::time::sleep_until(deadline) => return true,
            res = sub.recv() => {
                match res {
                    Ok(_) => continue,
                    Err(SubscribeError::StreamClosed) => return false,
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pull source (remote RTSP server -> local hub)
// ---------------------------------------------------------------------------

enum PullSessionOutcome {
    Shutdown,
    Failed { streamed: bool, error: Option<String> },
}

/// RTSP ingest source pulling a remote stream into the local hub.
pub struct RtspPullSource {
    pub source_url: String,
    pub transport: TransportPreference,
    pub reconnect_initial_ms: u64,
    pub reconnect_max_ms: u64,
    pub rtsp_config: RtspConfig,
}

impl RtspPullSource {
    /// Construct a pull source with default reconnect bounds (1s..15s).
    pub fn new(
        source_url: impl Into<String>,
        transport: TransportPreference,
        rtsp_config: RtspConfig,
    ) -> Self {
        Self {
            source_url: source_url.into(),
            transport,
            reconnect_initial_ms: 1000,
            reconnect_max_ms: 15_000,
            rtsp_config,
        }
    }

    /// Construct a pull source from a [`PullSourceConfig`].
    pub fn with_config(config: &PullSourceConfig, rtsp_config: RtspConfig) -> Self {
        Self {
            source_url: config.url.clone(),
            transport: config.transport,
            reconnect_initial_ms: config.reconnect_initial_ms.max(1),
            reconnect_max_ms: config.reconnect_max_ms.max(1),
            rtsp_config,
        }
    }

    /// Configured transport preference.
    pub fn transport(&self) -> TransportPreference {
        self.transport
    }

    async fn run_inner(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), RelayError> {
        let parsed = parse_rtsp_url(&self.source_url)?;
        let normalized_path = normalize_stream_path(&stream_path);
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
                        warn!(source = %self.source_url, error = %msg, "rtsp pull session ended; reconnecting");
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
        parsed: &ParsedRtspUrl,
        hub: &Arc<StreamHub>,
        stream_path: &str,
        shutdown: &watch::Receiver<bool>,
    ) -> PullSessionOutcome {
        let fail = |msg: String| PullSessionOutcome::Failed {
            streamed: false,
            error: Some(msg),
        };

        let stream = match connect_tcp(&parsed.host, parsed.port).await {
            Ok(s) => s,
            Err(e) => return fail(format!("connect failed: {e}")),
        };
        configure_tcp_socket(&stream, &self.rtsp_config);
        let mut conn = RtspConnection::new(stream);
        let base_headers = auth_headers(parsed);

        if let Err(e) = conn
            .expect_ok(
                RtspMethod::Options,
                &parsed.raw,
                &base_headers,
                Bytes::new(),
            )
            .await
        {
            return fail(e.to_string());
        }

        let mut describe_headers = base_headers.clone();
        describe_headers.push(("Accept".to_string(), "application/sdp".to_string()));
        let describe_resp = match conn
            .expect_ok(
                RtspMethod::Describe,
                &parsed.raw,
                &describe_headers,
                Bytes::new(),
            )
            .await
        {
            Ok(r) => r,
            Err(e) => return fail(e.to_string()),
        };
        let sdp_text = match std::str::from_utf8(&describe_resp.body) {
            Ok(text) => text.to_string(),
            Err(_) => return fail("DESCRIBE body is not valid UTF-8 SDP".to_string()),
        };
        let parsed_sdp = parse_sdp(&sdp_text);
        if parsed_sdp.tracks.is_empty() {
            return fail("DESCRIBE SDP contains no media tracks".to_string());
        }
        let control_base = describe_resp
            .header("Content-Base")
            .or_else(|| describe_resp.header("Content-Location"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| parsed.raw.clone());

        let descriptor = StreamDescriptor {
            stream_path: stream_path.to_string(),
            ingest_protocol: ProtocolKind::Rtsp,
            raw_sdp: Some(sdp_text),
            tracks: parsed_sdp.tracks.clone(),
            rtmp_metadata: None,
            created_at_unix_ms: StreamDescriptor::now_unix_ms(),
        };
        let codecs: HashMap<u8, CodecKind> = descriptor
            .tracks
            .iter()
            .map(|t| (t.track_id, t.codec.clone()))
            .collect();
        let mut tracks = descriptor.tracks.clone();
        tracks.sort_by_key(|t| t.track_id);

        let mut session: Option<String> = None;
        let mut channel_map: HashMap<u8, (u8, bool)> = HashMap::new();
        let mut udp_tracks: Vec<(UdpSocket, UdpSocket, u8, Option<CodecKind>)> = Vec::new();

        for track in &tracks {
            let track_id = track.track_id;
            let control = {
                let trimmed = track.control.trim();
                if trimmed.is_empty() || trimmed == "*" {
                    format!("trackID={track_id}")
                } else {
                    trimmed.to_string()
                }
            };
            let setup_uri = resolve_control_url(&control_base, &control);
            let base_channel = track_id.saturating_mul(2);
            let default_channels = (base_channel, base_channel.saturating_add(1));

            let mut headers = base_headers.clone();
            if let Some(id) = &session {
                headers.push(("Session".to_string(), id.clone()));
            }
            let mut pending_udp: Option<(UdpSocket, UdpSocket)> = None;
            let request_transport = match self.transport {
                TransportPreference::Tcp => TransportSpec {
                    protocol: TransportProtocol::Tcp,
                    unicast: true,
                    interleaved: Some(default_channels),
                    client_port: None,
                    server_port: None,
                    mode: None,
                    ssrc: None,
                },
                TransportPreference::Udp => {
                    let (rtp_socket, rtcp_socket, pair) =
                        match bind_local_udp_pair(&self.rtsp_config).await {
                            Ok(v) => v,
                            Err(e) => return fail(format!("local udp bind failed: {e}")),
                        };
                    pending_udp = Some((rtp_socket, rtcp_socket));
                    TransportSpec {
                        protocol: TransportProtocol::Udp,
                        unicast: true,
                        interleaved: None,
                        client_port: Some(pair),
                        server_port: None,
                        mode: None,
                        ssrc: None,
                    }
                }
            };
            headers.push((
                "Transport".to_string(),
                request_transport.to_header_value(),
            ));
            let resp = match conn
                .expect_ok(RtspMethod::Setup, &setup_uri, &headers, Bytes::new())
                .await
            {
                Ok(r) => r,
                Err(e) => return fail(e.to_string()),
            };
            if session.is_none() {
                if let Some(id) = resp.session_id() {
                    session = Some(id.to_string());
                }
            }
            let resp_transport = resp.header("Transport").and_then(TransportSpec::parse);
            match pending_udp {
                Some((rtp_socket, rtcp_socket)) => {
                    udp_tracks.push((
                        rtp_socket,
                        rtcp_socket,
                        track_id,
                        Some(track.codec.clone()),
                    ));
                }
                None => {
                    let (rtp_channel, rtcp_channel) = resp_transport
                        .and_then(|t| t.interleaved)
                        .unwrap_or(default_channels);
                    channel_map.insert(rtp_channel, (track_id, false));
                    channel_map.insert(rtcp_channel, (track_id, true));
                }
            }
        }

        let mut session_headers = base_headers.clone();
        if let Some(id) = &session {
            session_headers.push(("Session".to_string(), id.clone()));
        }
        let mut play_headers = session_headers.clone();
        play_headers.push(("Range".to_string(), "npt=0.000-".to_string()));
        if let Err(e) = conn
            .expect_ok(
                RtspMethod::Play,
                &parsed.raw,
                &play_headers,
                Bytes::new(),
            )
            .await
        {
            return fail(e.to_string());
        }

        let RtspConnection {
            mut writer,
            mut reader,
            mut cseq,
        } = conn;

        // Register the stream locally. If another publisher already owns the
        // path, retry briefly (it may be our own previous session closing).
        let publish: Arc<PublishHandle> = loop {
            let mut shutdown_wait = shutdown.clone();
            match hub.publish(descriptor.clone()) {
                Ok(handle) => break Arc::new(handle),
                Err(HubError::StreamAlreadyExists(_)) => {
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut shutdown_wait) => {
                            send_teardown(&mut writer, &mut cseq, &parsed.raw, &session_headers).await;
                            return PullSessionOutcome::Shutdown;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
                    }
                }
                Err(e) => {
                    send_teardown(&mut writer, &mut cseq, &parsed.raw, &session_headers).await;
                    return fail(format!("hub publish failed: {e}"));
                }
            }
        };

        let mut udp_guards: Vec<AbortOnDrop> = Vec::with_capacity(udp_tracks.len() * 2);
        for (rtp_socket, rtcp_socket, track_id, codec) in udp_tracks {
            udp_guards.push(spawn_udp_ingest(
                rtp_socket,
                track_id,
                codec.clone(),
                false,
                publish.clone(),
            ));
            udp_guards.push(spawn_udp_ingest(
                rtcp_socket,
                track_id,
                codec,
                true,
                publish.clone(),
            ));
        }

        let mut keepalive = tokio::time::interval_at(
            tokio::time::Instant::now() + KEEPALIVE_INTERVAL,
            KEEPALIVE_INTERVAL,
        );
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let outcome = loop {
            let mut shutdown_wait = shutdown.clone();
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_wait) => {
                    break PullSessionOutcome::Shutdown;
                }
                _ = keepalive.tick() => {
                    cseq = cseq.wrapping_add(1);
                    let mut req = RtspRequest::new(
                        RtspMethod::GetParameter,
                        parsed.raw.clone(),
                        cseq,
                    );
                    for (name, value) in &session_headers {
                        req.headers.push((name.clone(), value.clone()));
                    }
                    let bytes = req.to_bytes();
                    let write_result = async {
                        writer.write_all(&bytes).await?;
                        writer.flush().await
                    }
                    .await;
                    if let Err(e) = write_result {
                        break PullSessionOutcome::Failed {
                            streamed: true,
                            error: Some(format!("keepalive write failed: {e}")),
                        };
                    }
                }
                frame = reader.read_frame() => {
                    match frame {
                        Ok(Some(RtspFrame::Interleaved { channel, payload })) => {
                            if let Some(&(track_id, is_rtcp)) = channel_map.get(&channel) {
                                let codec = codecs.get(&track_id);
                                feed_packet(&publish, track_id, codec, payload, is_rtcp);
                            }
                        }
                        Ok(Some(RtspFrame::Request(req))) => {
                            let resp = RtspResponse::ok(req.cseq().unwrap_or(0));
                            let _ = writer.write_all(&resp.to_bytes()).await;
                            let _ = writer.flush().await;
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) => {
                            break PullSessionOutcome::Failed {
                                streamed: true,
                                error: Some("upstream closed connection".to_string()),
                            };
                        }
                        Err(e) => {
                            break PullSessionOutcome::Failed {
                                streamed: true,
                                error: Some(format!("rtsp read error: {e}")),
                            };
                        }
                    }
                }
            }
        };

        drop(udp_guards);
        send_teardown(&mut writer, &mut cseq, &parsed.raw, &session_headers).await;
        publish.close();
        outcome
    }
}

impl IngestSource for RtspPullSource {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Rtsp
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

/// Returns `true` if shutdown was requested before the sleep elapsed.
async fn wait_shutdown_or_sleep(shutdown: &watch::Receiver<bool>, ms: u64) -> bool {
    let mut shutdown_wait = shutdown.clone();
    tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_wait) => true,
        _ = tokio::time::sleep(Duration::from_millis(ms.max(1))) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use crate::config::{HubConfig, PullSourceConfig, PushTargetConfig};
    use crate::core::media::{MediaKind, TrackInfo};
    use crate::protocols::rtsp::server::RtspServer;

    fn test_rtsp_config(range: (u16, u16)) -> RtspConfig {
        RtspConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            udp_port_range: range,
            ..RtspConfig::default()
        }
    }

    fn source_descriptor(path: &str) -> StreamDescriptor {
        let sdp = format!(
            "v=0\r\n\
o=- 0 0 IN IP4 127.0.0.1\r\n\
s=Serein Test\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
m=video 0 RTP/AVP 96\r\n\
b=AS:2000\r\n\
a=rtpmap:96 H264/90000\r\n\
a=fmtp:96 packetization-mode=1\r\n\
a=control:streamid=0\r\n"
        );
        StreamDescriptor {
            stream_path: path.to_string(),
            ingest_protocol: ProtocolKind::Rtsp,
            raw_sdp: Some(sdp),
            tracks: vec![TrackInfo {
                track_id: 0,
                media_kind: MediaKind::Video,
                codec: CodecKind::H264,
                payload_type: 96,
                clock_rate: 90_000,
                channels: None,
                control: "streamid=0".to_string(),
                fmtp: Some("packetization-mode=1".to_string()),
                codec_config: None,
            }],
            rtmp_metadata: None,
            created_at_unix_ms: 0,
        }
    }

    /// Build a valid H.264 IDR RTP packet (as carried inside `MediaPacket.payload`).
    fn h264_idr_rtp(sequence: u16, timestamp: u32) -> Bytes {
        let mut rtp = vec![0x80u8, 0x80 | 96];
        rtp.extend_from_slice(&sequence.to_be_bytes());
        rtp.extend_from_slice(&timestamp.to_be_bytes());
        rtp.extend_from_slice(&0x1122_3344u32.to_be_bytes());
        rtp.extend_from_slice(&[0x65, 0x88, 0x84, 0x21]);
        Bytes::from(rtp)
    }

    async fn wait_for_descriptor(hub: &Arc<StreamHub>, path: &str, duration: Duration) {
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            if hub.get_descriptor(path).is_some() {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("timed out waiting for stream descriptor {path}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn run_pipeline(push_transport: TransportPreference, pull_transport: TransportPreference) {
        let hub_a = Arc::new(StreamHub::new(HubConfig::default()));
        let hub_b = Arc::new(StreamHub::new(HubConfig::default()));
        let hub_c = Arc::new(StreamHub::new(HubConfig::default()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let rtsp_config = test_rtsp_config((42000, 49999));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = RtspServer::new(rtsp_config.clone());
        let hub_b_for_server = hub_b.clone();
        let server_task = tokio::spawn(async move {
            server
                .run_with_listener(listener, hub_b_for_server, shutdown_rx)
                .await
        });

        let publisher_a = hub_a.publish(source_descriptor("/live/cam1")).unwrap();

        let target_url = format!("rtsp://127.0.0.1:{}/live/cam1", server_addr.port());
        let push_target = Arc::new(RtspPushTarget::with_config(
            &PushTargetConfig {
                url: target_url.clone(),
                transport: push_transport,
                reconnect_initial_ms: 50,
                reconnect_max_ms: 200,
            },
            rtsp_config.clone(),
        ));
        let push_task = {
            let hub = hub_a.clone();
            let rx = shutdown_tx.subscribe();
            let target = push_target.clone();
            tokio::spawn(async move { target.run(hub, "/live/cam1".to_string(), rx).await })
        };

        // Wait until the push target has published into Hub B before starting
        // the pull source so the pull handshake succeeds on the first attempt.
        wait_for_descriptor(&hub_b, "/live/cam1", Duration::from_secs(5)).await;

        let pull_source = Arc::new(RtspPullSource::with_config(
            &PullSourceConfig {
                stream_path: "/relay/cam1".to_string(),
                url: target_url,
                transport: pull_transport,
                reconnect_initial_ms: 50,
                reconnect_max_ms: 200,
            },
            rtsp_config,
        ));
        let pull_task = {
            let hub = hub_c.clone();
            let rx = shutdown_tx.subscribe();
            let source = pull_source.clone();
            tokio::spawn(async move { source.run(hub, "/relay/cam1".to_string(), rx).await })
        };

        wait_for_descriptor(&hub_c, "/relay/cam1", Duration::from_secs(5)).await;

        let desc_c = hub_c.get_descriptor("/relay/cam1").unwrap();
        assert_eq!(desc_c.tracks.len(), 1);
        assert_eq!(desc_c.tracks[0].codec, CodecKind::H264);
        assert_eq!(desc_c.ingest_protocol, ProtocolKind::Rtsp);

        let mut sub_c = hub_c.subscribe("/relay/cam1").unwrap();
        let mut received: Option<(MediaPacket, Bytes)> = None;
        for attempt in 0..80u16 {
            let seq = 1000 + attempt;
            let ts = 9000 + (attempt as u32) * 3000;
            let rtp = h264_idr_rtp(seq, ts);
            let pkt = MediaPacket::new(
                0,
                PacketKind::Rtp,
                96,
                seq,
                ts,
                true,
                true,
                false,
                rtp.clone(),
            );
            publisher_a.publish_packet(pkt);
            if let Ok(Ok(got)) = timeout(Duration::from_millis(50), sub_c.recv()).await {
                received = Some((got, rtp));
                break;
            }
        }
        let (got, expected_rtp) =
            received.expect("media packet should traverse push -> server -> pull");
        assert_eq!(got.track_id, 0);
        assert_eq!(got.kind, PacketKind::Rtp);
        assert_eq!(got.payload, expected_rtp);
        assert!(got.is_keyframe, "IDR flag should survive the relay");
        assert!(got.marker);
        assert_eq!(got.payload_type, 96);

        let _ = shutdown_tx.send(true);
        let push_result = timeout(Duration::from_secs(3), push_task)
            .await
            .expect("push task exit")
            .unwrap();
        assert!(push_result.is_ok(), "push task: {push_result:?}");
        let pull_result = timeout(Duration::from_secs(3), pull_task)
            .await
            .expect("pull task exit")
            .unwrap();
        assert!(pull_result.is_ok(), "pull task: {pull_result:?}");
        let server_result = timeout(Duration::from_secs(3), server_task)
            .await
            .expect("server task exit")
            .unwrap();
        assert!(server_result.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_push_server_pull_over_tcp() {
        run_pipeline(TransportPreference::Tcp, TransportPreference::Tcp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_push_server_pull_over_udp() {
        run_pipeline(TransportPreference::Udp, TransportPreference::Udp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_push_udp_to_pull_tcp() {
        run_pipeline(TransportPreference::Udp, TransportPreference::Tcp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_push_tcp_to_pull_udp() {
        run_pipeline(TransportPreference::Tcp, TransportPreference::Udp).await;
    }

    #[test]
    fn parse_url_strips_credentials_and_defaults_port() {
        let parsed = parse_rtsp_url("rtsp://user:pass@cam.local/live/cam1?x=1").unwrap();
        assert_eq!(parsed.host, "cam.local");
        assert_eq!(parsed.port, 554);
        assert_eq!(parsed.username.as_deref(), Some("user"));
        assert_eq!(parsed.password.as_deref(), Some("pass"));
        assert_eq!(parsed.raw, "rtsp://cam.local/live/cam1?x=1");
        assert_eq!(
            auth_headers(&parsed),
            vec![(
                "Authorization".to_string(),
                encode_basic_auth("user", "pass")
            )]
        );

        let parsed = parse_rtsp_url("rtsp://127.0.0.1:8554/live/cam1").unwrap();
        assert_eq!(parsed.port, 8554);
        assert_eq!(parsed.raw, "rtsp://127.0.0.1:8554/live/cam1");
        assert!(auth_headers(&parsed).is_empty());
    }

    #[test]
    fn parse_url_rejects_bad_scheme_and_input() {
        assert!(matches!(
            parse_rtsp_url("rtmp://host/live"),
            Err(RelayError::UnsupportedProtocol(_))
        ));
        assert!(matches!(
            parse_rtsp_url("not a url"),
            Err(RelayError::InvalidUrl { .. })
        ));
    }

    #[test]
    fn control_url_resolution() {
        assert_eq!(
            resolve_control_url("rtsp://h:554/live/cam1", "trackID=0"),
            "rtsp://h:554/live/cam1/trackID=0"
        );
        assert_eq!(
            resolve_control_url("rtsp://h:554/live/cam1/", "trackID=0"),
            "rtsp://h:554/live/cam1/trackID=0"
        );
        assert_eq!(
            resolve_control_url("rtsp://h/live/", "rtsp://other/track1"),
            "rtsp://other/track1"
        );
        assert_eq!(resolve_control_url("rtsp://h/live", "*"), "rtsp://h/live");
        assert_eq!(
            resolve_control_url("rtsp://h:554/live/cam1?token=abc", "trackID=1"),
            "rtsp://h:554/live/cam1/trackID=1?token=abc"
        );
    }
}
