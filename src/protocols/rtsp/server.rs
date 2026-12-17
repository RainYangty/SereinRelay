//! RTSP ingest/egress server (RFC 2326) supporting both TCP interleaved and
//! UDP transports, including cross-transport bridging.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{oneshot, watch, Mutex as TokioMutex};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

use super::message::{
    verify_basic_auth, write_interleaved, RtspFrame, RtspMethod, RtspReader, RtspRequest, RtspResponse,
    TransportProtocol, TransportSpec,
};
use super::rtp::{inspect_rtp, is_rtcp};
use super::sdp::{
    parse_sdp, resolve_track_id, rewrite_sdp_with_track_controls, synthesize_sdp,
};
use crate::config::{normalize_stream_path, RtspConfig};
use crate::core::hub::{HubError, PublishHandle, StreamHub, SubscribeHandle};
use crate::core::media::{CodecKind, MediaPacket, PacketKind, ProtocolKind, StreamDescriptor};
use crate::core::protocol::{BoxFuture, IngestServer, RelayError};
use crate::protocols::rtmp::bridge::FlvToRtpConverter;

/// `Public` header advertised in response to `OPTIONS`.
pub const PUBLIC_METHODS: &str =
    "OPTIONS, DESCRIBE, ANNOUNCE, SETUP, PLAY, PAUSE, RECORD, TEARDOWN, GET_PARAMETER";

/// Minimum headroom kept in a reusable UDP `BytesMut` receive buffer before a
/// fresh allocation is made.
const UDP_RECV_MIN_CAPACITY: usize = 4096;
/// Allocation size for UDP receive buffers (zero-copy `split_to` slices).
const UDP_RECV_ALLOC: usize = 64 * 1024;

/// Shared writer type for the RTSP TCP connection.
///
/// All RTSP text responses and interleaved `$` binary frames are written while
/// holding this mutex, keeping them strictly non-interleaved on the wire.
pub type SharedWriter = Arc<TokioMutex<OwnedWriteHalf>>;

/// Best-effort TCP socket tuning: `TCP_NODELAY` plus socket buffer sizes.
pub fn configure_tcp_socket(stream: &TcpStream, config: &RtspConfig) {
    let _ = stream.set_nodelay(config.tcp_nodelay);
    let sock = socket2::SockRef::from(stream);
    if let Some(bytes) = config.socket_recv_buf_bytes {
        let _ = sock.set_recv_buffer_size(bytes);
    }
    if let Some(bytes) = config.socket_send_buf_bytes {
        let _ = sock.set_send_buffer_size(bytes);
    }
}

pub(crate) fn tune_udp_socket(socket: &UdpSocket, config: &RtspConfig) {
    let sock = socket2::SockRef::from(socket);
    if let Some(bytes) = config.socket_recv_buf_bytes {
        let _ = sock.set_recv_buffer_size(bytes);
    }
    if let Some(bytes) = config.socket_send_buf_bytes {
        let _ = sock.set_send_buffer_size(bytes);
    }
}

/// Thread-safe allocator handing out even/odd local UDP port pairs.
struct UdpPortAllocator {
    low: u16,
    high: u16,
    next_slot: AtomicU32,
}

impl UdpPortAllocator {
    fn new(range: (u16, u16)) -> Self {
        let (a, b) = if range.0 <= range.1 {
            (range.0, range.1)
        } else {
            (range.1, range.0)
        };
        let low = if a % 2 == 0 {
            a.max(2)
        } else {
            a.saturating_add(1).max(2)
        };
        Self {
            low,
            high: b,
            next_slot: AtomicU32::new(0),
        }
    }

    async fn bind_pair(&self) -> io::Result<(UdpSocket, UdpSocket, (u16, u16))> {
        if self.high <= self.low || self.low as u32 + 1 > self.high as u32 {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "udp port range too small",
            ));
        }
        let slots = ((self.high as u32 - self.low as u32) / 2 + 1).max(1);
        let start = self.next_slot.fetch_add(1, Ordering::Relaxed) % slots;
        for i in 0..slots {
            let slot = (start + i) % slots;
            let port = self.low as u32 + slot * 2;
            if port + 1 > self.high as u32 {
                continue;
            }
            let p = port as u16;
            let rtp = match UdpSocket::bind(("0.0.0.0", p)).await {
                Ok(s) => s,
                Err(_) => continue,
            };
            match UdpSocket::bind(("0.0.0.0", p + 1)).await {
                Ok(rtcp) => return Ok((rtp, rtcp, (p, p + 1))),
                Err(_) => continue,
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no free udp port pair in configured range",
        ))
    }
}

/// RTSP server implementing [`IngestServer`].
pub struct RtspServer {
    config: RtspConfig,
    allocator: Arc<UdpPortAllocator>,
}

impl RtspServer {
    /// Create a server with the given RTSP configuration.
    pub fn new(config: RtspConfig) -> Self {
        let allocator = Arc::new(UdpPortAllocator::new(config.udp_port_range));
        Self { config, allocator }
    }

    /// Effective server configuration.
    pub fn config(&self) -> &RtspConfig {
        &self.config
    }

    /// Serve on an already-bound listener until `shutdown` flips to `true`.
    ///
    /// Exposed so tests can bind `127.0.0.1:0` and inspect `local_addr()`.
    pub async fn run_with_listener(
        &self,
        listener: TcpListener,
        hub: Arc<StreamHub>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), RelayError> {
        if *shutdown.borrow() {
            return Ok(());
        }
        let mut tasks: JoinSet<()> = JoinSet::new();
        loop {
            let mut shutdown_wait = shutdown.clone();
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_wait) => break,
                Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            configure_tcp_socket(&stream, &self.config);
                            let local_addr = stream
                                .local_addr()
                                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                            let hub = hub.clone();
                            let config = self.config.clone();
                            let allocator = self.allocator.clone();
                            let shutdown = shutdown.clone();
                            tasks.spawn(async move {
                                handle_connection(
                                    stream,
                                    peer,
                                    local_addr,
                                    hub,
                                    config,
                                    allocator,
                                    shutdown,
                                )
                                .await;
                            });
                        }
                        Err(e) => {
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                            ) {
                                continue;
                            }
                            warn!(error = %e, "rtsp accept failed");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

impl IngestServer for RtspServer {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Rtsp
    }

    fn run(
        &self,
        hub: Arc<StreamHub>,
        shutdown: watch::Receiver<bool>,
    ) -> BoxFuture<'_, Result<(), RelayError>> {
        Box::pin(async move {
            let listener = TcpListener::bind(&self.config.listen_addr)
                .await
                .map_err(RelayError::Io)?;
            self.run_with_listener(listener, hub, shutdown).await
        })
    }
}

/// Wait until `rx` holds `true` (or its sender is dropped).
pub(crate) async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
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

/// A spawned task that is aborted when the guard is dropped.
pub(crate) struct AbortOnDrop {
    handle: JoinHandle<()>,
}

impl AbortOnDrop {
    pub(crate) fn new(handle: JoinHandle<()>) -> Self {
        Self { handle }
    }

    fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// Abort the task and wait until its future (and owned handles) are dropped.
    async fn cancel_now(mut self) {
        self.handle.abort();
        let _ = (&mut self.handle).await;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

enum PublishTransport {
    Tcp {
        #[allow(dead_code)]
        rtp_channel: u8,
        #[allow(dead_code)]
        rtcp_channel: u8,
    },
    Udp {
        rtp_socket: UdpSocket,
        rtcp_socket: UdpSocket,
    },
}

#[derive(Clone)]
enum PlayTransport {
    Tcp {
        rtp_channel: u8,
        rtcp_channel: u8,
    },
    Udp {
        rtp_socket: Arc<UdpSocket>,
        rtcp_socket: Arc<UdpSocket>,
        peer_rtp: SocketAddr,
        peer_rtcp: SocketAddr,
    },
}

struct SessionState {
    session_id: Option<String>,
    announced: Option<StreamDescriptor>,
    stream_path: Option<String>,
    track_codecs: HashMap<u8, CodecKind>,
    publish_transports: HashMap<u8, PublishTransport>,
    /// interleaved channel -> (track_id, is_rtcp)
    publish_channels: HashMap<u8, (u8, bool)>,
    play_transports: HashMap<u8, PlayTransport>,
    publish_handle: Option<Arc<PublishHandle>>,
    udp_tasks: Vec<AbortOnDrop>,
    egress_task: Option<AbortOnDrop>,
    /// Start gate for a freshly spawned egress task. Fired only after the
    /// `PLAY 200 OK` response has been flushed to the socket.
    egress_start_tx: Option<oneshot::Sender<()>>,
    /// Set when `PLAY` resumes a paused egress task; the pause is lifted only
    /// after the `PLAY 200 OK` response has been flushed.
    resume_egress: bool,
    pause_tx: Option<watch::Sender<bool>>,
    publish_authenticated: bool,
}

impl SessionState {
    fn new() -> Self {
        Self {
            session_id: None,
            announced: None,
            stream_path: None,
            track_codecs: HashMap::new(),
            publish_transports: HashMap::new(),
            publish_channels: HashMap::new(),
            play_transports: HashMap::new(),
            publish_handle: None,
            udp_tasks: Vec::new(),
            egress_task: None,
            egress_start_tx: None,
            resume_egress: false,
            pause_tx: None,
            publish_authenticated: false,
        }
    }

    fn cleanup(&mut self) {
        self.egress_task = None;
        self.egress_start_tx = None;
        self.resume_egress = false;
        self.pause_tx = None;
        self.udp_tasks.clear();
        if let Some(handle) = self.publish_handle.take() {
            handle.close();
        }
    }

    fn has_active_udp_publish(&self) -> bool {
        self.udp_tasks.iter().any(|task| !task.is_finished())
    }
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.cleanup();
    }
}

struct ConnCtx {
    hub: Arc<StreamHub>,
    config: RtspConfig,
    allocator: Arc<UdpPortAllocator>,
    writer: SharedWriter,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    write_timeout: Duration,
}

/// Normalize the path portion of an RTSP request URI.
fn uri_path(uri: &str) -> String {
    match url::Url::parse(uri.trim()) {
        Ok(parsed) => normalize_stream_path(parsed.path()),
        Err(_) => normalize_stream_path(uri),
    }
}

/// Normalize an RTSP request URI to a stream path, stripping a trailing
/// `trackID=<n>` / `streamid=<n>` segment when present.
fn stream_path_from_uri(uri: &str) -> String {
    let path = uri_path(uri);
    if let Some((prefix, last)) = path.rsplit_once('/') {
        let lower = last.to_ascii_lowercase();
        if lower.starts_with("trackid=") || lower.starts_with("streamid=") {
            return normalize_stream_path(if prefix.is_empty() { "/" } else { prefix });
        }
    }
    path
}

fn content_base_for(
    req_uri: &str,
    host_header: Option<&str>,
    local_addr: SocketAddr,
    stream_path: &str,
) -> String {
    let host = host_header
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string);
    let authority = host
        .or_else(|| match url::Url::parse(req_uri.trim()) {
            Ok(parsed) => parsed.host_str().map(|h| match parsed.port() {
                Some(port) => format!("{h}:{port}"),
                None => h.to_string(),
            }),
            Err(_) => None,
        })
        .unwrap_or_else(|| local_addr.to_string());
    let path = stream_path.trim_start_matches('/');
    if path.is_empty() {
        format!("rtsp://{authority}/")
    } else {
        format!("rtsp://{authority}/{path}/")
    }
}

fn generate_session_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut x = now ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    format!("{x:016X}")
}

fn ensure_session_id(state: &mut SessionState) -> String {
    if let Some(id) = &state.session_id {
        return id.clone();
    }
    let id = generate_session_id();
    state.session_id = Some(id.clone());
    id
}

fn add_session_header(resp: &mut RtspResponse, state: &SessionState) {
    if let Some(id) = &state.session_id {
        resp.headers
            .push(("Session".to_string(), id.clone()));
    }
}

/// `Session` header value for `SETUP` responses, advertising a keepalive
/// timeout when read timeouts are enabled.
fn session_header_value(config: &RtspConfig, session_id: &str) -> String {
    if config.read_timeout_secs == 0 {
        session_id.to_string()
    } else {
        format!(
            "{session_id};timeout={}",
            config.read_timeout_secs.max(30)
        )
    }
}

fn publish_auth_ok(config: &RtspConfig, req: &RtspRequest, state: &mut SessionState) -> bool {
    let Some(expected) = &config.publish_auth else {
        return true;
    };
    if state.publish_authenticated {
        return true;
    }
    let ok = req
        .header("Authorization")
        .map(|v| verify_basic_auth(v, &expected.username, &expected.password))
        .unwrap_or(false);
    if ok {
        state.publish_authenticated = true;
    }
    ok
}

fn unauthorized(cseq: u32) -> RtspResponse {
    RtspResponse::error(401, "Unauthorized", cseq)
        .with_header("WWW-Authenticate", "Basic realm=\"SereinRelay\"")
}

async fn send_response(
    writer: &SharedWriter,
    resp: RtspResponse,
    timeout: Duration,
) -> io::Result<()> {
    let bytes = resp.to_bytes();
    let mut guard = writer.lock().await;
    let fut = async {
        guard.write_all(&bytes).await?;
        guard.flush().await
    };
    if timeout.is_zero() {
        fut.await
    } else {
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "rtsp response write timeout",
            )),
        }
    }
}

async fn write_media_frame(
    writer: &SharedWriter,
    channel: u8,
    payload: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    let mut guard = writer.lock().await;
    let fut = write_interleaved(&mut *guard, channel, payload);
    if timeout.is_zero() {
        fut.await
    } else {
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "rtsp interleaved write timeout",
            )),
        }
    }
}

async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    hub: Arc<StreamHub>,
    config: RtspConfig,
    allocator: Arc<UdpPortAllocator>,
    shutdown: watch::Receiver<bool>,
) {
    let (read_half, write_half) = stream.into_split();
    let writer: SharedWriter = Arc::new(TokioMutex::new(write_half));
    let mut reader = RtspReader::new(read_half);
    let write_timeout = if config.write_timeout_secs == 0 {
        Duration::ZERO
    } else {
        Duration::from_secs(config.write_timeout_secs)
    };
    let ctx = ConnCtx {
        hub,
        config,
        allocator,
        writer,
        peer_addr,
        local_addr,
        write_timeout,
    };
    let mut state = SessionState::new();
    let mut last_packets_in: u64 = 0;

    loop {
        let mut shutdown_wait = shutdown.clone();
        let read_timeout = if ctx.config.read_timeout_secs == 0 {
            None
        } else {
            let egress_active = state
                .egress_task
                .as_ref()
                .map(|h| !h.is_finished())
                .unwrap_or(false);
            let secs = if egress_active {
                ctx.config.read_timeout_secs.max(30).saturating_mul(2)
            } else {
                ctx.config.read_timeout_secs
            };
            Some(Duration::from_secs(secs))
        };
        let frame = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_wait) => break,
            frame = async {
                match read_timeout {
                    Some(dur) => tokio::time::timeout(dur, reader.read_frame())
                        .await
                        .map_err(|_| ()),
                    None => Ok(reader.read_frame().await),
                }
            } => {
                match frame {
                    Ok(frame) => frame,
                    Err(()) => {
                        // A UDP publisher may send no RTSP control frames while
                        // still streaming media; keep the connection alive if
                        // its publish handle is still receiving packets.
                        if let Some(publish) = &state.publish_handle {
                            if state.has_active_udp_publish() {
                                let packets_in =
                                    publish.metrics().packets_in.load(Ordering::Relaxed);
                                if packets_in > last_packets_in {
                                    last_packets_in = packets_in;
                                    continue;
                                }
                            }
                        }
                        debug!(peer = %peer_addr, "rtsp read timeout");
                        break;
                    }
                }
            }
        };
        match frame {
            Ok(Some(RtspFrame::Request(req))) => {
                handle_request(&ctx, &mut state, req).await;
            }
            Ok(Some(RtspFrame::Interleaved { channel, payload })) => {
                feed_interleaved(&state, channel, payload);
            }
            Ok(Some(RtspFrame::Response(_))) => {}
            Ok(None) => break,
            Err(e) => {
                debug!(peer = %peer_addr, error = %e, "rtsp read error");
                break;
            }
        }
    }
    state.cleanup();
}

async fn handle_request(ctx: &ConnCtx, state: &mut SessionState, req: RtspRequest) {
    let cseq = req.cseq().unwrap_or(0);
    let method = req.method.clone();
    let resp = match method {
        RtspMethod::Options => {
            let mut resp = RtspResponse::ok(cseq).with_header("Public", PUBLIC_METHODS);
            add_session_header(&mut resp, state);
            resp
        }
        RtspMethod::Describe => handle_describe(ctx, state, req).await,
        RtspMethod::Announce => handle_announce(ctx, state, req).await,
        RtspMethod::Setup => handle_setup(ctx, state, req).await,
        RtspMethod::Record => handle_record(ctx, state, req).await,
        RtspMethod::Play => handle_play(ctx, state, req).await,
        RtspMethod::Pause => handle_pause(state, req),
        RtspMethod::Teardown => handle_teardown(state, req).await,
        RtspMethod::GetParameter | RtspMethod::SetParameter => {
            let mut resp = RtspResponse::ok(cseq);
            add_session_header(&mut resp, state);
            resp
        }
        RtspMethod::Other(_) => RtspResponse::error(501, "Not Implemented", cseq),
    };
    if let Err(e) = send_response(&ctx.writer, resp, ctx.write_timeout).await {
        debug!(peer = %ctx.peer_addr, error = %e, "rtsp response write failed");
        return;
    }
    // Only release the egress task (or resume a paused one) after the
    // `PLAY 200 OK` response has been flushed on the wire.
    if let Some(tx) = state.egress_start_tx.take() {
        let _ = tx.send(());
    }
    if state.resume_egress {
        state.resume_egress = false;
        if let Some(tx) = &state.pause_tx {
            let _ = tx.send(false);
        }
    }
}

async fn handle_describe(ctx: &ConnCtx, state: &mut SessionState, req: RtspRequest) -> RtspResponse {
    let cseq = req.cseq().unwrap_or(0);
    let path = stream_path_from_uri(&req.uri);
    let Some(descriptor) = ctx.hub.get_descriptor(&path) else {
        return RtspResponse::error(404, "Not Found", cseq);
    };
    let body = match &descriptor.raw_sdp {
        Some(raw) if !raw.trim().is_empty() => rewrite_sdp_with_track_controls(raw),
        _ => synthesize_sdp(&descriptor),
    };
    let content_base = content_base_for(&req.uri, req.header("Host"), ctx.local_addr, &path);
    state.stream_path = Some(path);
    let mut resp = RtspResponse::ok(cseq)
        .with_header("Content-Type", "application/sdp")
        .with_header("Content-Base", content_base)
        .with_body(Bytes::from(body));
    add_session_header(&mut resp, state);
    resp
}

async fn handle_announce(ctx: &ConnCtx, state: &mut SessionState, req: RtspRequest) -> RtspResponse {
    let cseq = req.cseq().unwrap_or(0);
    if !publish_auth_ok(&ctx.config, &req, state) {
        return unauthorized(cseq);
    }
    let Ok(sdp_text) = std::str::from_utf8(&req.body) else {
        return RtspResponse::error(400, "Bad Request", cseq);
    };
    if sdp_text.trim().is_empty() {
        return RtspResponse::error(400, "Bad Request", cseq);
    }
    let parsed = parse_sdp(sdp_text);
    let path = stream_path_from_uri(&req.uri);
    state.track_codecs = parsed
        .tracks
        .iter()
        .map(|t| (t.track_id, t.codec.clone()))
        .collect();
    state.announced = Some(StreamDescriptor {
        stream_path: path.clone(),
        ingest_protocol: ProtocolKind::Rtsp,
        raw_sdp: Some(sdp_text.to_string()),
        tracks: parsed.tracks,
        rtmp_metadata: None,
        created_at_unix_ms: StreamDescriptor::now_unix_ms(),
    });
    state.stream_path = Some(path);
    state.publish_transports.clear();
    state.publish_channels.clear();
    state.session_id = None;
    RtspResponse::ok(cseq)
}

fn transport_channels(transport: &TransportSpec, track_id: u8) -> (u8, u8) {
    transport.interleaved.unwrap_or_else(|| {
        let base = track_id.saturating_mul(2);
        (base, base.saturating_add(1))
    })
}

async fn handle_setup(ctx: &ConnCtx, state: &mut SessionState, req: RtspRequest) -> RtspResponse {
    let cseq = req.cseq().unwrap_or(0);
    let Some(transport_header) = req.header("Transport") else {
        return RtspResponse::error(400, "Bad Request", cseq);
    };
    let Some(transport) = TransportSpec::parse(transport_header) else {
        return RtspResponse::error(461, "Unsupported Transport", cseq);
    };
    let wants_record = matches!(transport.mode.as_deref(), Some("record") | Some("receive"));
    let is_publish = state.announced.is_some() && !matches!(transport.mode.as_deref(), Some("play"))
        || wants_record;

    if is_publish {
        if !publish_auth_ok(&ctx.config, &req, state) {
            return unauthorized(cseq);
        }
        let Some(descriptor) = state.announced.clone() else {
            return RtspResponse::error(455, "Method Not Valid in This State", cseq);
        };
        let path = descriptor.stream_path.clone();
        let Some(track_id) = resolve_track_id(&req.uri, &path, &descriptor.tracks) else {
            return RtspResponse::error(404, "Not Found", cseq);
        };
        if !descriptor.tracks.iter().any(|t| t.track_id == track_id) {
            return RtspResponse::error(404, "Not Found", cseq);
        }
        let session_id = ensure_session_id(state);
        let reply_spec = match transport.protocol {
            TransportProtocol::Tcp => {
                let channels = transport_channels(&transport, track_id);
                state.publish_channels.insert(channels.0, (track_id, false));
                state.publish_channels.insert(channels.1, (track_id, true));
                state.publish_transports.insert(
                    track_id,
                    PublishTransport::Tcp {
                        rtp_channel: channels.0,
                        rtcp_channel: channels.1,
                    },
                );
                TransportSpec {
                    protocol: TransportProtocol::Tcp,
                    unicast: true,
                    interleaved: Some(channels),
                    client_port: transport.client_port,
                    server_port: None,
                    mode: Some("record".to_string()),
                    ssrc: transport.ssrc,
                }
            }
            TransportProtocol::Udp => {
                let (rtp_socket, rtcp_socket, ports) = match ctx.allocator.bind_pair().await {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "rtsp udp port allocation failed");
                        return RtspResponse::error(500, "Internal Server Error", cseq);
                    }
                };
                tune_udp_socket(&rtp_socket, &ctx.config);
                tune_udp_socket(&rtcp_socket, &ctx.config);
                state.publish_transports.insert(
                    track_id,
                    PublishTransport::Udp {
                        rtp_socket,
                        rtcp_socket,
                    },
                );
                TransportSpec {
                    protocol: TransportProtocol::Udp,
                    unicast: true,
                    interleaved: None,
                    client_port: transport.client_port,
                    server_port: Some(ports),
                    mode: Some("record".to_string()),
                    ssrc: transport.ssrc,
                }
            }
        };
        return RtspResponse::ok(cseq)
            .with_header("Transport", reply_spec.to_header_value())
            .with_header("Session", session_header_value(&ctx.config, &session_id));
    }

    // Playback SETUP.
    let mut path = stream_path_from_uri(&req.uri);
    if ctx.hub.get_descriptor(&path).is_none() {
        if let Some(fallback) = state.stream_path.clone() {
            path = fallback;
        }
    }
    let Some(descriptor) = ctx.hub.get_descriptor(&path) else {
        return RtspResponse::error(404, "Not Found", cseq);
    };
    let Some(track_id) = resolve_track_id(&req.uri, &path, &descriptor.tracks) else {
        return RtspResponse::error(404, "Not Found", cseq);
    };
    state.stream_path = Some(path);
    let session_id = ensure_session_id(state);
    let reply_spec = match transport.protocol {
        TransportProtocol::Tcp => {
            let channels = transport_channels(&transport, track_id);
            state.play_transports.insert(
                track_id,
                PlayTransport::Tcp {
                    rtp_channel: channels.0,
                    rtcp_channel: channels.1,
                },
            );
            TransportSpec {
                protocol: TransportProtocol::Tcp,
                unicast: true,
                interleaved: Some(channels),
                client_port: transport.client_port,
                server_port: None,
                mode: None,
                ssrc: transport.ssrc,
            }
        }
        TransportProtocol::Udp => {
            let Some((cp0, cp1)) = transport.client_port else {
                return RtspResponse::error(461, "Unsupported Transport", cseq);
            };
            let (rtp_socket, rtcp_socket, ports) = match ctx.allocator.bind_pair().await {
                Ok(v) => v,
                Err(e) => {
                    warn!(error = %e, "rtsp udp port allocation failed");
                    return RtspResponse::error(500, "Internal Server Error", cseq);
                }
            };
            tune_udp_socket(&rtp_socket, &ctx.config);
            tune_udp_socket(&rtcp_socket, &ctx.config);
            let ip = ctx.peer_addr.ip();
            let peer_rtp = SocketAddr::new(ip, cp0);
            let peer_rtcp = SocketAddr::new(ip, cp1);
            state.play_transports.insert(
                track_id,
                PlayTransport::Udp {
                    rtp_socket: Arc::new(rtp_socket),
                    rtcp_socket: Arc::new(rtcp_socket),
                    peer_rtp,
                    peer_rtcp,
                },
            );
            TransportSpec {
                protocol: TransportProtocol::Udp,
                unicast: true,
                interleaved: None,
                client_port: Some((cp0, cp1)),
                server_port: Some(ports),
                mode: None,
                ssrc: transport.ssrc,
            }
        }
    };
    RtspResponse::ok(cseq)
        .with_header("Transport", reply_spec.to_header_value())
        .with_header("Session", session_header_value(&ctx.config, &session_id))
}

async fn handle_record(ctx: &ConnCtx, state: &mut SessionState, req: RtspRequest) -> RtspResponse {
    let cseq = req.cseq().unwrap_or(0);
    if !publish_auth_ok(&ctx.config, &req, state) {
        return unauthorized(cseq);
    }
    let Some(descriptor) = state.announced.clone() else {
        return RtspResponse::error(455, "Method Not Valid in This State", cseq);
    };
    if state.publish_transports.is_empty() && state.publish_channels.is_empty() {
        return RtspResponse::error(455, "Method Not Valid in This State", cseq);
    }
    let session_id = ensure_session_id(state);
    let publish = match ctx.hub.publish(descriptor) {
        Ok(handle) => Arc::new(handle),
        Err(HubError::StreamAlreadyExists(_)) => {
            return RtspResponse::error(409, "Conflict", cseq);
        }
        Err(e) => {
            warn!(error = %e, "rtsp publish failed");
            return RtspResponse::error(500, "Internal Server Error", cseq);
        }
    };
    state.publish_handle = Some(publish.clone());
    let codecs = state.track_codecs.clone();
    let transports = std::mem::take(&mut state.publish_transports);
    for (track_id, transport) in transports {
        if let PublishTransport::Udp {
            rtp_socket,
            rtcp_socket,
        } = transport
        {
            let codec = codecs.get(&track_id).cloned();
            state.udp_tasks.push(spawn_udp_ingest(
                rtp_socket,
                track_id,
                codec.clone(),
                false,
                publish.clone(),
            ));
            state.udp_tasks.push(spawn_udp_ingest(
                rtcp_socket,
                track_id,
                codec,
                true,
                publish.clone(),
            ));
        }
    }
    RtspResponse::ok(cseq).with_header("Session", session_id)
}

async fn handle_play(ctx: &ConnCtx, state: &mut SessionState, req: RtspRequest) -> RtspResponse {
    let cseq = req.cseq().unwrap_or(0);
    let mut path = stream_path_from_uri(&req.uri);
    if state.play_transports.is_empty() {
        return RtspResponse::error(455, "Method Not Valid in This State", cseq);
    }
    if ctx.hub.get_descriptor(&path).is_none() {
        if let Some(fallback) = state.stream_path.clone() {
            path = fallback;
        }
    }
    if ctx.hub.get_descriptor(&path).is_none() {
        return RtspResponse::error(404, "Not Found", cseq);
    }
    state.stream_path = Some(path.clone());
    let alive = state
        .egress_task
        .as_ref()
        .map(|h| !h.is_finished())
        .unwrap_or(false);
    if alive {
        // Defer the unpause until after the PLAY response is flushed.
        state.resume_egress = true;
    } else {
        let sub = match ctx.hub.subscribe(&path) {
            Ok(sub) => sub,
            Err(_) => return RtspResponse::error(404, "Not Found", cseq),
        };
        let (tx, rx) = watch::channel(false);
        let (start_tx, start_rx) = oneshot::channel();
        let transports = Arc::new(state.play_transports.clone());
        let writer = ctx.writer.clone();
        let timeout = ctx.write_timeout;
        let handle = tokio::spawn(run_egress(
            sub, writer, transports, rx, start_rx, timeout,
        ));
        state.egress_task = Some(AbortOnDrop::new(handle));
        state.egress_start_tx = Some(start_tx);
        state.pause_tx = Some(tx);
    }
    let mut resp = RtspResponse::ok(cseq).with_header("Range", "npt=0.000-");
    add_session_header(&mut resp, state);
    resp
}

fn handle_pause(state: &mut SessionState, req: RtspRequest) -> RtspResponse {
    let cseq = req.cseq().unwrap_or(0);
    if let Some(tx) = &state.pause_tx {
        let _ = tx.send(true);
    }
    let mut resp = RtspResponse::ok(cseq);
    add_session_header(&mut resp, state);
    resp
}

async fn handle_teardown(state: &mut SessionState, req: RtspRequest) -> RtspResponse {
    let cseq = req.cseq().unwrap_or(0);
    let egress_task = state.egress_task.take();
    state.cleanup();
    state.announced = None;
    state.stream_path = None;
    state.track_codecs.clear();
    state.publish_transports.clear();
    state.publish_channels.clear();
    state.play_transports.clear();
    // Wait for the egress task to drop its SubscribeHandle so downstream
    // subscriber state is released before the TEARDOWN response is sent.
    if let Some(task) = egress_task {
        task.cancel_now().await;
    }
    let session = state.session_id.take();
    let mut resp = RtspResponse::ok(cseq);
    if let Some(id) = session {
        resp.headers.push(("Session".to_string(), id));
    }
    resp
}

fn feed_interleaved(state: &SessionState, channel: u8, payload: Bytes) {
    let Some(publish) = &state.publish_handle else {
        return;
    };
    let Some(&(track_id, is_rtcp)) = state.publish_channels.get(&channel) else {
        return;
    };
    let codec = state.track_codecs.get(&track_id);
    feed_packet(publish, track_id, codec, payload, is_rtcp);
}

pub(crate) fn feed_packet(
    publish: &PublishHandle,
    track_id: u8,
    codec: Option<&CodecKind>,
    payload: Bytes,
    force_rtcp: bool,
) {
    if force_rtcp {
        publish.publish_packet(MediaPacket::new(
            track_id,
            PacketKind::Rtcp,
            0,
            0,
            0,
            false,
            false,
            false,
            payload,
        ));
        return;
    }
    if let Some(info) = inspect_rtp(&payload, codec) {
        publish.publish_packet(MediaPacket::new(
            track_id,
            PacketKind::Rtp,
            info.payload_type,
            info.sequence,
            info.timestamp,
            info.marker,
            info.is_keyframe,
            info.is_config,
            payload,
        ));
    } else if is_rtcp(&payload) {
        publish.publish_packet(MediaPacket::new(
            track_id,
            PacketKind::Rtcp,
            0,
            0,
            0,
            false,
            false,
            false,
            payload,
        ));
    }
}

pub(crate) fn spawn_udp_ingest(
    socket: UdpSocket,
    track_id: u8,
    codec: Option<CodecKind>,
    force_rtcp: bool,
    publish: Arc<PublishHandle>,
) -> AbortOnDrop {
    let handle = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(UDP_RECV_ALLOC);
        loop {
            if buf.capacity() < UDP_RECV_MIN_CAPACITY {
                buf.reserve(UDP_RECV_ALLOC);
            }
            match socket.recv_buf(&mut buf).await {
                Ok(0) => continue,
                Ok(n) => {
                    let payload = buf.split_to(n).freeze();
                    feed_packet(&publish, track_id, codec.as_ref(), payload, force_rtcp);
                }
                Err(e) => {
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) {
                        continue;
                    }
                    debug!(track_id, error = %e, "rtsp udp ingest recv error");
                    break;
                }
            }
        }
    });
    AbortOnDrop::new(handle)
}

async fn run_egress(
    mut sub: SubscribeHandle,
    writer: SharedWriter,
    transports: Arc<HashMap<u8, PlayTransport>>,
    mut pause_rx: watch::Receiver<bool>,
    start_rx: oneshot::Receiver<()>,
    write_timeout: Duration,
) {
    // Wait until `PLAY 200 OK` has been written and flushed before sending any
    // interleaved RTP or UDP datagram.
    if start_rx.await.is_err() {
        return;
    }
    // RTMP/FLV raw access units are converted to RTP for RTSP viewers; native
    // RTP packets keep the zero-copy fast path below.
    let mut flv_to_rtp = FlvToRtpConverter::new(sub.descriptor());
    loop {
        let pkt = tokio::select! {
            biased;
            changed = pause_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                continue;
            }
            res = sub.recv() => match res {
                Ok(pkt) => pkt,
                Err(_) => break,
            },
        };
        if *pause_rx.borrow() {
            continue;
        }
        let Some(transport) = transports.get(&pkt.track_id) else {
            continue;
        };
        if pkt.kind == PacketKind::RawAccessUnit {
            let rtp_packets = flv_to_rtp.convert(&pkt);
            if rtp_packets.is_empty() {
                continue;
            }
            let mut sent = 0usize;
            let mut failed = false;
            for rtp_pkt in &rtp_packets {
                let result: io::Result<()> = match transport {
                    PlayTransport::Tcp { rtp_channel, .. } => {
                        write_media_frame(
                            &writer,
                            *rtp_channel,
                            &rtp_pkt.payload,
                            write_timeout,
                        )
                        .await
                    }
                    PlayTransport::Udp {
                        rtp_socket,
                        peer_rtp,
                        ..
                    } => rtp_socket
                        .send_to(&rtp_pkt.payload, *peer_rtp)
                        .await
                        .map(|_| ()),
                };
                match result {
                    Ok(()) => sent += 1,
                    Err(e) => {
                        debug!(error = %e, "rtsp egress write failed");
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                break;
            }
            if sent > 0 {
                sub.record_delivered(&pkt);
            }
            continue;
        }
        let is_rtcp = pkt.kind == PacketKind::Rtcp;
        let result: io::Result<()> = match transport {
            PlayTransport::Tcp {
                rtp_channel,
                rtcp_channel,
            } => {
                let channel = if is_rtcp { *rtcp_channel } else { *rtp_channel };
                write_media_frame(&writer, channel, &pkt.payload, write_timeout).await
            }
            PlayTransport::Udp {
                rtp_socket,
                rtcp_socket,
                peer_rtp,
                peer_rtcp,
            } => {
                let (socket, addr) = if is_rtcp {
                    (rtcp_socket, *peer_rtcp)
                } else {
                    (rtp_socket, *peer_rtp)
                };
                socket.send_to(&pkt.payload, addr).await.map(|_| ())
            }
        };
        match result {
            Ok(()) => sub.record_delivered(&pkt),
            Err(e) => {
                debug!(error = %e, "rtsp egress write failed");
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use tokio::io::AsyncWriteExt;

    use crate::config::HubConfig;
    use crate::core::media::{MediaKind, TrackInfo};

    fn test_config() -> RtspConfig {
        RtspConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            udp_port_range: (41000, 49999),
            ..RtspConfig::default()
        }
    }

    fn hub() -> Arc<StreamHub> {
        Arc::new(StreamHub::new(HubConfig::default()))
    }

    async fn start_server(
        config: RtspConfig,
        hub: Arc<StreamHub>,
    ) -> (
        SocketAddr,
        watch::Sender<bool>,
        tokio::task::JoinHandle<Result<(), RelayError>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let server = RtspServer::new(config);
        let handle = tokio::spawn(async move { server.run_with_listener(listener, hub, rx).await });
        (addr, tx, handle)
    }

    #[tokio::test]
    async fn server_handshake_and_tcp_publish_flow() {
        let hub = hub();
        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub.clone()).await;

        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = RtspReader::new(read_half);

        // OPTIONS
        let opts = RtspRequest::new(RtspMethod::Options, "rtsp://127.0.0.1/live/cam1", 1);
        write_half.write_all(&opts.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let resp = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => r,
            _ => panic!("expected response"),
        };
        assert_eq!(resp.status_code, 200);
        assert!(resp.header("Public").unwrap().contains("ANNOUNCE"));
        assert!(resp.header("Public").unwrap().contains("GET_PARAMETER"));

        // DESCRIBE unknown -> 404
        let describe = RtspRequest::new(
            RtspMethod::Describe,
            format!("rtsp://127.0.0.1:{}/live/missing", addr.port()),
            2,
        )
        .with_header("Accept", "application/sdp");
        write_half.write_all(&describe.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let resp = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => r,
            _ => panic!("expected response"),
        };
        assert_eq!(resp.status_code, 404);

        // ANNOUNCE
        let sdp = "v=0\r\n\
o=- 0 0 IN IP4 127.0.0.1\r\n\
s=Test\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
m=video 0 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n\
a=control:trackID=0\r\n";
        let uri = format!("rtsp://127.0.0.1:{}/live/cam1", addr.port());
        let announce = RtspRequest::new(RtspMethod::Announce, uri.clone(), 3)
            .with_header("Content-Type", "application/sdp")
            .with_body(Bytes::from(sdp));
        write_half.write_all(&announce.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let resp = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => r,
            _ => panic!("expected response"),
        };
        assert_eq!(resp.status_code, 200);

        // SETUP TCP interleaved
        let setup = RtspRequest::new(
            RtspMethod::Setup,
            format!("{}/trackID=0", uri),
            4,
        )
        .with_header("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1;mode=record");
        write_half.write_all(&setup.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let resp = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => r,
            _ => panic!("expected response"),
        };
        assert_eq!(resp.status_code, 200);
        assert!(resp.header("Transport").unwrap().contains("interleaved=0-1"));
        let session = resp.session_id().unwrap().to_string();

        // RECORD
        let record = RtspRequest::new(RtspMethod::Record, uri.clone(), 5)
            .with_header("Session", session.clone());
        write_half.write_all(&record.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let resp = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => r,
            _ => panic!("expected response"),
        };
        assert_eq!(resp.status_code, 200);

        let mut sub = hub.subscribe("/live/cam1").unwrap();

        // Send interleaved RTP (H.264 IDR single NAL) on channel 0.
        let mut rtp = vec![0x80, 96, 0, 7, 0, 0, 0x23, 0x28, 0, 0, 0, 1];
        rtp.extend_from_slice(&[0x65, 0xAA, 0xBB]);
        write_interleaved(&mut write_half, 0, &rtp).await.unwrap();

        let pkt = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt.track_id, 0);
        assert_eq!(pkt.kind, PacketKind::Rtp);
        assert_eq!(pkt.sequence, 7);
        assert_eq!(pkt.timestamp, 9000);
        assert!(pkt.is_keyframe);

        // Duplicate publisher on another connection -> 409.
        let stream2 = TcpStream::connect(addr).await.unwrap();
        let (r2, mut w2) = stream2.into_split();
        let mut reader2 = RtspReader::new(r2);
        let announce2 = RtspRequest::new(RtspMethod::Announce, uri.clone(), 1)
            .with_header("Content-Type", "application/sdp")
            .with_body(Bytes::from(sdp));
        w2.write_all(&announce2.to_bytes()).await.unwrap();
        w2.flush().await.unwrap();
        match reader2.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            _ => panic!("expected response"),
        }
        let setup2 =
            RtspRequest::new(RtspMethod::Setup, format!("{}/trackID=0", uri), 2).with_header(
                "Transport",
                "RTP/AVP/TCP;unicast;interleaved=0-1;mode=record",
            );
        w2.write_all(&setup2.to_bytes()).await.unwrap();
        w2.flush().await.unwrap();
        match reader2.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            _ => panic!("expected response"),
        }
        let record2 = RtspRequest::new(RtspMethod::Record, uri.clone(), 3);
        w2.write_all(&record2.to_bytes()).await.unwrap();
        w2.flush().await.unwrap();
        match reader2.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 409),
            _ => panic!("expected response"),
        }

        // GET_PARAMETER keepalive -> 200.
        let keepalive = RtspRequest::new(RtspMethod::GetParameter, uri.clone(), 6)
            .with_header("Session", session.clone());
        write_half.write_all(&keepalive.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            _ => panic!("expected response"),
        }

        // TEARDOWN closes the stream.
        let teardown = RtspRequest::new(RtspMethod::Teardown, uri, 7).with_header("Session", session);
        write_half.write_all(&teardown.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            _ => panic!("expected response"),
        }
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match sub.recv().await {
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "stream should close on TEARDOWN");
        assert!(hub.get_descriptor("/live/cam1").is_none());

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server shutdown")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn publish_auth_challenge_and_success() {
        use crate::config::BasicAuthConfig;
        let mut config = test_config();
        config.publish_auth = Some(BasicAuthConfig {
            username: "pub".into(),
            password: "secret".into(),
        });
        let hub = hub();
        let (addr, shutdown_tx, server_task) = start_server(config, hub).await;

        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = RtspReader::new(read_half);
        let sdp = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:trackID=0\r\n";
        let uri = format!("rtsp://127.0.0.1:{}/live/auth", addr.port());
        let announce = RtspRequest::new(RtspMethod::Announce, uri.clone(), 1)
            .with_header("Content-Type", "application/sdp")
            .with_body(Bytes::from(sdp));
        write_half.write_all(&announce.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let resp = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => r,
            _ => panic!("expected response"),
        };
        assert_eq!(resp.status_code, 401);
        assert!(resp
            .header("WWW-Authenticate")
            .unwrap()
            .contains("Basic realm=\"SereinRelay\""));

        let auth = super::super::message::encode_basic_auth("pub", "secret");
        let announce = RtspRequest::new(RtspMethod::Announce, uri.clone(), 2)
            .with_header("Authorization", auth)
            .with_header("Content-Type", "application/sdp")
            .with_body(Bytes::from(sdp));
        write_half.write_all(&announce.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let resp = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => r,
            _ => panic!("expected response"),
        };
        assert_eq!(resp.status_code, 200);

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn describe_of_published_stream_has_rewritten_sdp_and_content_base() {
        let hub = hub();
        // Pre-publish a stream directly on the hub.
        let descriptor = StreamDescriptor {
            stream_path: "/live/cam2".to_string(),
            ingest_protocol: ProtocolKind::Rtsp,
            raw_sdp: Some(
                "v=0\r\ns=Cam\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
                    .to_string(),
            ),
            tracks: vec![TrackInfo {
                track_id: 0,
                media_kind: MediaKind::Video,
                codec: CodecKind::H264,
                payload_type: 96,
                clock_rate: 90_000,
                channels: None,
                control: "streamid=0".to_string(),
                fmtp: None,
                codec_config: None,
            }],
            rtmp_metadata: None,
            created_at_unix_ms: 0,
        };
        let _publisher = hub.publish(descriptor).unwrap();

        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub).await;
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = RtspReader::new(read_half);
        let describe = RtspRequest::new(
            RtspMethod::Describe,
            format!("rtsp://127.0.0.1:{}/live/cam2", addr.port()),
            1,
        )
        .with_header("Accept", "application/sdp");
        write_half.write_all(&describe.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let resp = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => r,
            _ => panic!("expected response"),
        };
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.header("Content-Type"), Some("application/sdp"));
        assert_eq!(
            resp.header("Content-Base"),
            Some(format!("rtsp://127.0.0.1:{}/live/cam2/", addr.port()).as_str())
        );
        let body = std::str::from_utf8(&resp.body).unwrap();
        assert!(body.contains("a=control:*"));
        assert!(body.contains("a=control:trackID=0"));

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn play_response_precedes_cached_gop_interleaved_frames() {
        let hub = hub();
        let descriptor = StreamDescriptor {
            stream_path: "/live/gop".to_string(),
            ingest_protocol: ProtocolKind::Rtsp,
            raw_sdp: Some(
                "v=0\r\ns=Cam\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\na=control:trackID=0\r\n"
                    .to_string(),
            ),
            tracks: vec![TrackInfo {
                track_id: 0,
                media_kind: MediaKind::Video,
                codec: CodecKind::H264,
                payload_type: 96,
                clock_rate: 90_000,
                channels: None,
                control: "trackID=0".to_string(),
                fmtp: None,
                codec_config: None,
            }],
            rtmp_metadata: None,
            created_at_unix_ms: 0,
        };
        let publisher = hub.publish(descriptor).unwrap();
        let mut rtp = vec![0x80u8, 96, 0, 9, 0, 0, 0x23, 0x28, 0x11, 0x22, 0x33, 0x44];
        rtp.extend_from_slice(&[0x65, 0xAA, 0xBB, 0xCC]);
        let cached_rtp = Bytes::from(rtp);
        publisher.publish_packet(MediaPacket::new(
            0,
            PacketKind::Rtp,
            96,
            9,
            9000,
            true,
            true,
            false,
            cached_rtp.clone(),
        ));

        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub.clone()).await;
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = RtspReader::new(read_half);
        let uri = format!("rtsp://127.0.0.1:{}/live/gop", addr.port());

        let describe = RtspRequest::new(RtspMethod::Describe, uri.clone(), 1)
            .with_header("Accept", "application/sdp");
        write_half.write_all(&describe.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            other => panic!("expected DESCRIBE response, got {other:?}"),
        }

        let setup = RtspRequest::new(RtspMethod::Setup, format!("{uri}/trackID=0"), 2)
            .with_header("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1");
        write_half.write_all(&setup.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let session = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => {
                assert_eq!(r.status_code, 200);
                r.session_id().unwrap().to_string()
            }
            other => panic!("expected SETUP response, got {other:?}"),
        };

        let play = RtspRequest::new(RtspMethod::Play, uri, 3)
            .with_header("Session", session);
        write_half.write_all(&play.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();

        let first = tokio::time::timeout(Duration::from_secs(2), reader.read_frame())
            .await
            .expect("timed out waiting for PLAY response")
            .unwrap()
            .unwrap();
        match first {
            RtspFrame::Response(r) => {
                assert_eq!(r.status_code, 200);
                assert_eq!(r.cseq(), Some(3));
            }
            other => panic!("PLAY 200 OK must precede interleaved media, got {other:?}"),
        }

        let second = tokio::time::timeout(Duration::from_secs(2), reader.read_frame())
            .await
            .expect("timed out waiting for cached GOP interleaved frame")
            .unwrap()
            .unwrap();
        match second {
            RtspFrame::Interleaved { channel, payload } => {
                assert_eq!(channel, 0);
                assert_eq!(payload, cached_rtp);
            }
            other => panic!("expected cached GOP frame after PLAY response, got {other:?}"),
        }

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn silent_publisher_times_out_and_stream_path_can_be_reclaimed() {
        let mut config = test_config();
        config.read_timeout_secs = 1;
        let hub = hub();
        let (addr, shutdown_tx, server_task) = start_server(config, hub.clone()).await;
        let sdp = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:trackID=0\r\n";
        let uri = format!("rtsp://127.0.0.1:{}/live/timeout", addr.port());

        let stream1 = TcpStream::connect(addr).await.unwrap();
        let (read1, mut write1) = stream1.into_split();
        let mut reader1 = RtspReader::new(read1);
        let announce = RtspRequest::new(RtspMethod::Announce, uri.clone(), 1)
            .with_header("Content-Type", "application/sdp")
            .with_body(Bytes::from(sdp));
        write1.write_all(&announce.to_bytes()).await.unwrap();
        write1.flush().await.unwrap();
        match reader1.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            other => panic!("expected ANNOUNCE response, got {other:?}"),
        }

        let setup = RtspRequest::new(RtspMethod::Setup, format!("{uri}/trackID=0"), 2)
            .with_header(
                "Transport",
                "RTP/AVP/TCP;unicast;interleaved=0-1;mode=record",
            );
        write1.write_all(&setup.to_bytes()).await.unwrap();
        write1.flush().await.unwrap();
        let session_header = match reader1.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => {
                assert_eq!(r.status_code, 200);
                r.header("Session").unwrap().to_string()
            }
            other => panic!("expected SETUP response, got {other:?}"),
        };
        assert!(
            session_header.contains(";timeout=30"),
            "SETUP must advertise a keepalive timeout, got '{session_header}'"
        );

        let record = RtspRequest::new(RtspMethod::Record, uri.clone(), 3);
        write1.write_all(&record.to_bytes()).await.unwrap();
        write1.flush().await.unwrap();
        match reader1.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            other => panic!("expected RECORD response, got {other:?}"),
        }
        assert!(hub.get_descriptor("/live/timeout").is_some());

        // The silent publisher must be cleaned up once the read timeout fires.
        tokio::time::timeout(Duration::from_secs(4), async {
            while hub.get_descriptor("/live/timeout").is_some() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("silent publisher should be timed out and cleaned up");

        // A new publisher can now re-claim the same path.
        let stream2 = TcpStream::connect(addr).await.unwrap();
        let (read2, mut write2) = stream2.into_split();
        let mut reader2 = RtspReader::new(read2);
        let announce2 = RtspRequest::new(RtspMethod::Announce, uri.clone(), 1)
            .with_header("Content-Type", "application/sdp")
            .with_body(Bytes::from(sdp));
        write2.write_all(&announce2.to_bytes()).await.unwrap();
        write2.flush().await.unwrap();
        match reader2.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            other => panic!("expected ANNOUNCE response, got {other:?}"),
        }
        let setup2 = RtspRequest::new(RtspMethod::Setup, format!("{uri}/trackID=0"), 2)
            .with_header(
                "Transport",
                "RTP/AVP/TCP;unicast;interleaved=0-1;mode=record",
            );
        write2.write_all(&setup2.to_bytes()).await.unwrap();
        write2.flush().await.unwrap();
        match reader2.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            other => panic!("expected SETUP response, got {other:?}"),
        }
        let record2 = RtspRequest::new(RtspMethod::Record, uri, 3);
        write2.write_all(&record2.to_bytes()).await.unwrap();
        write2.flush().await.unwrap();
        match reader2.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            other => panic!("expected RECORD response, got {other:?}"),
        }
        assert!(hub.get_descriptor("/live/timeout").is_some());

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn playback_setup_and_play_fall_back_to_described_stream_path() {
        let hub = hub();
        let descriptor = StreamDescriptor {
            stream_path: "/live/custom".to_string(),
            ingest_protocol: ProtocolKind::Rtsp,
            raw_sdp: Some(
                "v=0\r\ns=Cam\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\na=control:video\r\n"
                    .to_string(),
            ),
            tracks: vec![TrackInfo {
                track_id: 0,
                media_kind: MediaKind::Video,
                codec: CodecKind::H264,
                payload_type: 96,
                clock_rate: 90_000,
                channels: None,
                control: "video".to_string(),
                fmtp: None,
                codec_config: None,
            }],
            rtmp_metadata: None,
            created_at_unix_ms: 0,
        };
        let _publisher = hub.publish(descriptor).unwrap();

        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub).await;
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = RtspReader::new(read_half);
        let uri = format!("rtsp://127.0.0.1:{}/live/custom", addr.port());

        let describe = RtspRequest::new(RtspMethod::Describe, uri.clone(), 1)
            .with_header("Accept", "application/sdp");
        write_half.write_all(&describe.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => assert_eq!(r.status_code, 200),
            other => panic!("expected DESCRIBE response, got {other:?}"),
        }

        // Custom SDP control suffix: the stream path does not exist as a hub
        // key, so SETUP/PLAY must fall back to the DESCRIBE stream path.
        let suffix_uri = format!("{uri}/video");
        let setup = RtspRequest::new(RtspMethod::Setup, suffix_uri.clone(), 2)
            .with_header("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1");
        write_half.write_all(&setup.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let session = match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => {
                assert_eq!(r.status_code, 200);
                r.session_id().unwrap().to_string()
            }
            other => panic!("expected SETUP response, got {other:?}"),
        };

        let play = RtspRequest::new(RtspMethod::Play, suffix_uri, 3)
            .with_header("Session", session);
        write_half.write_all(&play.to_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        match reader.read_frame().await.unwrap().unwrap() {
            RtspFrame::Response(r) => {
                assert_eq!(r.status_code, 200);
                assert_eq!(r.cseq(), Some(3));
            }
            other => panic!("expected PLAY response, got {other:?}"),
        }

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
