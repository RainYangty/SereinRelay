//! RTMP client relay components: [`RtmpPushTarget`] (egress/publish) and
//! [`RtmpPullSource`] (ingest/play), plus the RTMP URL parser.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tracing::warn;

use super::amf0::{decode_amf0, encode_amf0, Amf0Value};
use super::bridge::{FlvFrame, RtpToFlvConverter};
use super::chunk::{
    client_handshake, msg_ack, msg_set_chunk_size, msg_user_control, RtmpChunkError,
    RtmpChunkReader, RtmpChunkWriter, RtmpMessage, EVT_PING_REQUEST, EVT_PING_RESPONSE, MSG_ACK,
    MSG_AUDIO, MSG_CMD_AMF0, MSG_CMD_AMF3, MSG_DATA_AMF0, MSG_DATA_AMF3, MSG_SET_CHUNK_SIZE,
    MSG_SET_PEER_BANDWIDTH, MSG_USER_CONTROL, MSG_VIDEO, MSG_WINDOW_ACK_SIZE,
};
use super::server::{configure_rtmp_socket, PublishSession};
use crate::config::{
    normalize_stream_path, PullSourceConfig, PushTargetConfig, RtmpConfig,
};
use crate::core::hub::{
    HubError, StreamHub, SubscribeError, SubscribeHandle,
};
use crate::core::media::{MediaPacket, ProtocolKind};
use crate::core::protocol::{BoxFuture, IngestSource, RelayError, RelayTarget};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ACK_INTERVAL: Duration = Duration::from_secs(1);
const CLEANUP_TIMEOUT: Duration = Duration::from_millis(500);

// ---------------------------------------------------------------------------
// RTMP URL parser
// ---------------------------------------------------------------------------

/// Parsed RTMP URL (`rtmp://host[:port]/<app>/<stream_key>[?query]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRtmpUrl {
    /// Connect host (without brackets for IPv6 literals).
    pub host: String,
    /// Connect port (defaults to `1935`).
    pub port: u16,
    /// RTMP application name (first path segment).
    pub app: String,
    /// Stream key (remaining path plus any `?query`, e.g. `cam1?token=x`
    /// or `?streamname=live_123&key=456`).
    pub stream_key: String,
    /// `tcUrl` sent in the `connect` command (`rtmp://host[:port]/app`).
    pub tc_url: String,
}

fn invalid_url(url: &str, reason: &str) -> RelayError {
    RelayError::InvalidUrl {
        url: url.to_string(),
        reason: reason.to_string(),
    }
}

fn parse_port(value: &str, original: &str) -> Result<u16, RelayError> {
    let port = value
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| invalid_url(original, "invalid port"))?;
    Ok(port)
}

/// Parse an RTMP URL into `(connect_host, port, tc_url_authority)`.
fn parse_authority(authority: &str, original: &str) -> Result<(String, u16, String), RelayError> {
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
        let (port, explicit) = if after.is_empty() {
            (1935u16, false)
        } else if let Some(port_str) = after.strip_prefix(':') {
            (parse_port(port_str, original)?, true)
        } else {
            return Err(invalid_url(original, "invalid IPv6 authority"));
        };
        let display = if explicit {
            format!("[{host}]:{port}")
        } else {
            format!("[{host}]")
        };
        return Ok((host.to_string(), port, display));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            let port = parse_port(port_str, original)?;
            Ok((host.to_string(), port, format!("{host}:{port}")))
        }
        _ => Ok((authority.to_string(), 1935, authority.to_string())),
    }
}

/// Parse an RTMP URL.
///
/// Supports all common CDN / OBS URL shapes:
/// - `rtmp://host[:port]/<app>/<stream_key>[?query]`
/// - `rtmp://host/app/sub/key` (`stream_key = "sub/key"`)
/// - `rtmp://host/app/?streamname=...&key=...` (`stream_key = "?streamname=..."`)
pub fn parse_rtmp_url(url: &str) -> Result<ParsedRtmpUrl, RelayError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(invalid_url(url, "empty URL"));
    }
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => {
            let scheme = trimmed
                .split_once(':')
                .map(|(s, _)| s.to_ascii_lowercase())
                .unwrap_or_default();
            if !scheme.is_empty() && scheme != "rtmp" {
                return Err(RelayError::UnsupportedProtocol(scheme));
            }
            return Err(invalid_url(url, "missing scheme separator"));
        }
    };
    if scheme != "rtmp" {
        return Err(RelayError::UnsupportedProtocol(scheme));
    }

    let (authority, path_and_query) = match rest.split_once('/') {
        Some((authority, path)) => (authority, path),
        None => (rest, ""),
    };
    let (host, port, authority_display) = parse_authority(authority, url)?;
    if path_and_query.is_empty() {
        return Err(invalid_url(url, "missing app"));
    }

    let (app, stream_key) = match path_and_query.split_once('/') {
        Some((app, stream_key)) => (app, stream_key),
        None => return Err(invalid_url(url, "missing stream key")),
    };
    if app.is_empty() {
        return Err(invalid_url(url, "missing app"));
    }
    if stream_key.is_empty() {
        return Err(invalid_url(url, "missing stream key"));
    }

    let tc_url = format!("rtmp://{authority_display}/{app}");
    Ok(ParsedRtmpUrl {
        host,
        port,
        app: app.to_string(),
        stream_key: stream_key.to_string(),
        tc_url,
    })
}

// ---------------------------------------------------------------------------
// Shared AMF0 / message helpers
// ---------------------------------------------------------------------------

fn amf_string(s: &str) -> Amf0Value {
    Amf0Value::String(s.to_string())
}

fn amf_object(props: Vec<(&str, Amf0Value)>) -> Amf0Value {
    Amf0Value::Object(
        props
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn command_msg(csid: u32, stream_id: u32, values: &[Amf0Value]) -> RtmpMessage {
    RtmpMessage {
        csid,
        timestamp: 0,
        msg_type_id: MSG_CMD_AMF0,
        msg_stream_id: stream_id,
        payload: encode_amf0(values),
    }
}

fn amf0_payload(payload: &Bytes, is_amf3: bool) -> &[u8] {
    let slice = &payload[..];
    if is_amf3 && slice.first() == Some(&0x00) {
        &slice[1..]
    } else {
        slice
    }
}

fn write_timeout_for(config: &RtmpConfig) -> Duration {
    if config.write_timeout_secs == 0 {
        Duration::ZERO
    } else {
        Duration::from_secs(config.write_timeout_secs)
    }
}

async fn timeout_io<F>(timeout: Duration, fut: F) -> io::Result<()>
where
    F: std::future::Future<Output = io::Result<()>>,
{
    if timeout.is_zero() {
        fut.await
    } else {
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "rtmp io timeout")),
        }
    }
}

async fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port))).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "rtmp tcp connect timeout",
        )),
    }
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

fn parse_status(vals: &[Amf0Value]) -> Option<(String, String, String)> {
    if vals.first().and_then(Amf0Value::as_str) != Some("onStatus") {
        return None;
    }
    let info = vals.get(3)?;
    let level = info
        .get_prop("level")
        .and_then(Amf0Value::as_str)
        .unwrap_or("")
        .to_string();
    let code = info
        .get_prop("code")
        .and_then(Amf0Value::as_str)
        .unwrap_or("")
        .to_string();
    let description = info
        .get_prop("description")
        .and_then(Amf0Value::as_str)
        .unwrap_or("")
        .to_string();
    Some((level, code, description))
}

fn build_set_data_frame(metadata: &[u8]) -> Bytes {
    if let Ok(vals) = decode_amf0(metadata) {
        match vals.first().and_then(Amf0Value::as_str) {
            Some("@setDataFrame") => return Bytes::copy_from_slice(metadata),
            Some("onMetaData") => {
                let mut out = Vec::with_capacity(vals.len() + 1);
                out.push(Amf0Value::String("@setDataFrame".to_string()));
                out.extend(vals);
                return encode_amf0(&out);
            }
            _ => {}
        }
    }
    Bytes::copy_from_slice(metadata)
}

// ---------------------------------------------------------------------------
// Low-level RTMP client session (handshake + command helpers)
// ---------------------------------------------------------------------------

struct ClientControl {
    peer_window_ack_size: u32,
}

impl ClientControl {
    fn new() -> Self {
        Self {
            peer_window_ack_size: 0,
        }
    }
}

struct RtmpClientSession {
    reader: RtmpChunkReader<OwnedReadHalf>,
    writer: RtmpChunkWriter,
    half: OwnedWriteHalf,
    stream_id: u32,
    ctrl: ClientControl,
    last_ack_bytes: u64,
}

impl RtmpClientSession {
    async fn connect(parsed: &ParsedRtmpUrl, config: &RtmpConfig) -> Result<Self, String> {
        let mut stream = connect_tcp(&parsed.host, parsed.port)
            .await
            .map_err(|e| format!("connect failed: {e}"))?;
        configure_rtmp_socket(&stream, config);
        client_handshake(&mut stream)
            .await
            .map_err(|e| format!("handshake failed: {e}"))?;
        let (read_half, write_half) = stream.into_split();
        let reader = RtmpChunkReader::new(read_half);
        let mut writer = RtmpChunkWriter::new();
        let mut half = write_half;
        let write_timeout = write_timeout_for(config);

        // Advertise our outbound chunk size before any command traffic.
        let chunk_size = config.chunk_size.max(1);
        let set_chunk = msg_set_chunk_size(chunk_size);
        send_message(&writer, &mut half, &set_chunk, write_timeout)
            .await
            .map_err(|e| format!("set chunk size failed: {e}"))?;
        writer.set_chunk_size(chunk_size);

        let mut session = Self {
            reader,
            writer,
            half,
            stream_id: 1,
            ctrl: ClientControl::new(),
            last_ack_bytes: 0,
        };

        let connect = command_msg(
            3,
            0,
            &[
                amf_string("connect"),
                Amf0Value::Number(1.0),
                amf_object(vec![
                    ("app", amf_string(&parsed.app)),
                    ("tcUrl", amf_string(&parsed.tc_url)),
                    ("type", amf_string("nonprivate")),
                    ("flashVer", amf_string("FMLE/3.0 (compatible; SereinRelay)")),
                    ("objectEncoding", Amf0Value::Number(0.0)),
                ]),
            ],
        );
        session
            .send(&connect, write_timeout)
            .await
            .map_err(|e| format!("connect send failed: {e}"))?;
        session
            .wait_result(1.0, "connect", HANDSHAKE_TIMEOUT)
            .await?;

        for (name, txid) in [("releaseStream", 2.0), ("FCPublish", 3.0)] {
            let msg = command_msg(
                3,
                0,
                &[
                    amf_string(name),
                    Amf0Value::Number(txid),
                    Amf0Value::Null,
                    amf_string(&parsed.stream_key),
                ],
            );
            session
                .send(&msg, write_timeout)
                .await
                .map_err(|e| format!("{name} send failed: {e}"))?;
        }
        let create = command_msg(
            3,
            0,
            &[
                amf_string("createStream"),
                Amf0Value::Number(4.0),
                Amf0Value::Null,
            ],
        );
        session
            .send(&create, write_timeout)
            .await
            .map_err(|e| format!("createStream send failed: {e}"))?;
        let info = session
            .wait_result(4.0, "createStream", HANDSHAKE_TIMEOUT)
            .await?;
        let stream_id = info
            .as_number()
            .or_else(|| {
                info.get_prop("streamId")
                    .and_then(Amf0Value::as_number)
            })
            .ok_or_else(|| "createStream returned no stream id".to_string())?;
        session.stream_id = stream_id.max(0.0) as u32;

        Ok(session)
    }

    async fn send(&mut self, msg: &RtmpMessage, timeout: Duration) -> io::Result<()> {
        send_message(&self.writer, &mut self.half, msg, timeout).await
    }

    async fn next_message(&mut self, timeout: Duration) -> Result<Option<RtmpMessage>, RtmpChunkError> {
        read_message_timeout(&mut self.reader, timeout).await
    }

    async fn handle_control(
        &mut self,
        msg: &RtmpMessage,
        timeout: Duration,
    ) -> io::Result<bool> {
        match msg.msg_type_id {
            MSG_SET_CHUNK_SIZE => {
                if msg.payload.len() >= 4 {
                    let size = u32::from_be_bytes([
                        msg.payload[0],
                        msg.payload[1],
                        msg.payload[2],
                        msg.payload[3],
                    ]);
                    self.reader.set_chunk_size(size);
                }
                Ok(true)
            }
            MSG_WINDOW_ACK_SIZE => {
                if msg.payload.len() >= 4 {
                    self.ctrl.peer_window_ack_size = u32::from_be_bytes([
                        msg.payload[0],
                        msg.payload[1],
                        msg.payload[2],
                        msg.payload[3],
                    ]);
                }
                Ok(true)
            }
            MSG_SET_PEER_BANDWIDTH | MSG_ACK => Ok(true),
            MSG_USER_CONTROL => {
                if msg.payload.len() >= 6 {
                    let event = u16::from_be_bytes([msg.payload[0], msg.payload[1]]);
                    let data = u32::from_be_bytes([
                        msg.payload[2],
                        msg.payload[3],
                        msg.payload[4],
                        msg.payload[5],
                    ]);
                    if event == EVT_PING_REQUEST {
                        let response = msg_user_control(EVT_PING_RESPONSE, data);
                        self.send(&response, timeout).await?;
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn wait_result(
        &mut self,
        expected_txid: f64,
        label: &str,
        timeout: Duration,
    ) -> Result<Amf0Value, String> {
        loop {
            let msg = self
                .next_message(timeout)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("connection closed while waiting for {label}"))?;
            if self
                .handle_control(&msg, timeout)
                .await
                .map_err(|e| e.to_string())?
            {
                continue;
            }
            if msg.msg_type_id != MSG_CMD_AMF0 && msg.msg_type_id != MSG_CMD_AMF3 {
                continue;
            }
            let payload = amf0_payload(&msg.payload, msg.msg_type_id == MSG_CMD_AMF3);
            let vals = decode_amf0(payload).map_err(|e| e.to_string())?;
            match vals.first().and_then(Amf0Value::as_str) {
                Some("_result") => {
                    let txid = vals.get(1).and_then(Amf0Value::as_number).unwrap_or(0.0);
                    if (txid - expected_txid).abs() < 0.5 {
                        return Ok(vals.get(3).cloned().unwrap_or(Amf0Value::Null));
                    }
                }
                Some("_error") => return Err(format!("{label} rejected by server")),
                Some("onStatus") => {
                    if let Some((level, code, description)) = parse_status(&vals) {
                        if level == "error" || level == "failed" {
                            return Err(format!("{label} rejected: {code} {description}"));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    async fn wait_status(
        &mut self,
        expected_code: &str,
        timeout: Duration,
    ) -> Result<(), String> {
        loop {
            let msg = self
                .next_message(timeout)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("connection closed while waiting for {expected_code}"))?;
            if self
                .handle_control(&msg, timeout)
                .await
                .map_err(|e| e.to_string())?
            {
                continue;
            }
            if msg.msg_type_id != MSG_CMD_AMF0 && msg.msg_type_id != MSG_CMD_AMF3 {
                continue;
            }
            let payload = amf0_payload(&msg.payload, msg.msg_type_id == MSG_CMD_AMF3);
            let vals = decode_amf0(payload).map_err(|e| e.to_string())?;
            if vals.first().and_then(Amf0Value::as_str) == Some("_error") {
                return Err(format!("server rejected with _error, expected {expected_code}"));
            }
            if let Some((level, code, description)) = parse_status(&vals) {
                if level == "error" || level == "failed" {
                    return Err(format!("{code}: {description}"));
                }
                if code == expected_code {
                    return Ok(());
                }
            }
        }
    }

    async fn maybe_send_ack(&mut self, timeout: Duration) -> io::Result<()> {
        let bytes = self.reader.bytes_received();
        let threshold = (self.ctrl.peer_window_ack_size as u64 / 2).max(1);
        if bytes.saturating_sub(self.last_ack_bytes) >= threshold {
            let seq = bytes as u32;
            self.send(&msg_ack(seq), timeout).await?;
            self.last_ack_bytes = bytes;
        }
        Ok(())
    }

    async fn send_ack(&mut self, timeout: Duration) -> io::Result<()> {
        let seq = self.reader.bytes_received() as u32;
        self.send(&msg_ack(seq), timeout).await?;
        self.last_ack_bytes = self.reader.bytes_received();
        Ok(())
    }

    async fn send_unpublish(
        &mut self,
        parsed: &ParsedRtmpUrl,
        write_timeout: Duration,
    ) {
        let timeout = if write_timeout.is_zero() {
            CLEANUP_TIMEOUT
        } else {
            write_timeout.min(CLEANUP_TIMEOUT)
        };
        let fc_unpublish = command_msg(
            3,
            0,
            &[
                amf_string("FCUnpublish"),
                Amf0Value::Number(6.0),
                Amf0Value::Null,
                amf_string(&parsed.stream_key),
            ],
        );
        let _ = self.send(&fc_unpublish, timeout).await;
        let delete_stream = command_msg(
            3,
            0,
            &[
                amf_string("deleteStream"),
                Amf0Value::Number(7.0),
                Amf0Value::Null,
                Amf0Value::Number(self.stream_id as f64),
            ],
        );
        let _ = self.send(&delete_stream, timeout).await;
    }

    async fn send_close_stream(&mut self, write_timeout: Duration) {
        let timeout = if write_timeout.is_zero() {
            CLEANUP_TIMEOUT
        } else {
            write_timeout.min(CLEANUP_TIMEOUT)
        };
        let delete_stream = command_msg(
            3,
            0,
            &[
                amf_string("deleteStream"),
                Amf0Value::Number(7.0),
                Amf0Value::Null,
                Amf0Value::Number(self.stream_id as f64),
            ],
        );
        let _ = self.send(&delete_stream, timeout).await;
    }
}

async fn send_message(
    writer: &RtmpChunkWriter,
    half: &mut OwnedWriteHalf,
    msg: &RtmpMessage,
    timeout: Duration,
) -> io::Result<()> {
    timeout_io(timeout, writer.write_message(half, msg)).await
}

async fn read_message_timeout(
    reader: &mut RtmpChunkReader<OwnedReadHalf>,
    timeout: Duration,
) -> Result<Option<RtmpMessage>, RtmpChunkError> {
    match tokio::time::timeout(timeout, reader.read_message()).await {
        Ok(res) => res,
        Err(_) => Err(RtmpChunkError::Protocol("rtmp read timeout".to_string())),
    }
}

async fn send_flv_frame(
    writer: &RtmpChunkWriter,
    half: &mut OwnedWriteHalf,
    frame: FlvFrame,
    stream_id: u32,
    timeout: Duration,
) -> io::Result<()> {
    let msg = if frame.is_video {
        RtmpMessage {
            csid: 6,
            timestamp: frame.timestamp_ms,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: stream_id,
            payload: frame.payload,
        }
    } else {
        RtmpMessage {
            csid: 4,
            timestamp: frame.timestamp_ms,
            msg_type_id: MSG_AUDIO,
            msg_stream_id: stream_id,
            payload: frame.payload,
        }
    };
    send_message(writer, half, &msg, timeout).await
}

// ---------------------------------------------------------------------------
// Push target (local hub -> remote RTMP server)
// ---------------------------------------------------------------------------

enum PushSessionOutcome {
    Shutdown,
    StreamClosed,
    Failed { streamed: bool, error: Option<String> },
}

/// RTMP egress target publishing a local hub stream to a remote RTMP server.
pub struct RtmpPushTarget {
    pub target_url: String,
    pub reconnect_initial_ms: u64,
    pub reconnect_max_ms: u64,
    pub rtmp_config: RtmpConfig,
}

impl RtmpPushTarget {
    /// Construct a push target with default reconnect bounds (500ms..10s).
    pub fn new(target_url: impl Into<String>, rtmp_config: RtmpConfig) -> Self {
        Self {
            target_url: target_url.into(),
            reconnect_initial_ms: 500,
            reconnect_max_ms: 10_000,
            rtmp_config,
        }
    }

    /// Construct a push target from a [`PushTargetConfig`].
    pub fn with_config(config: &PushTargetConfig, rtmp_config: RtmpConfig) -> Self {
        Self {
            target_url: config.url.clone(),
            reconnect_initial_ms: config.reconnect_initial_ms.max(1),
            reconnect_max_ms: config.reconnect_max_ms.max(1),
            rtmp_config,
        }
    }

    async fn run_inner(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), RelayError> {
        let parsed = parse_rtmp_url(&self.target_url)?;
        let mut sub = hub
            .subscribe_relay(&stream_path)
            .map_err(hub_error_to_relay)?;
        let gop_cache = hub.config().gop_cache;
        let initial = self.reconnect_initial_ms.max(1);
        let max = self.reconnect_max_ms.max(initial);
        let mut backoff = initial;

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            let outcome = self
                .run_session(&parsed, &mut sub, gop_cache, &shutdown)
                .await;
            match outcome {
                PushSessionOutcome::Shutdown | PushSessionOutcome::StreamClosed => return Ok(()),
                PushSessionOutcome::Failed { streamed, error } => {
                    if let Some(msg) = &error {
                        warn!(
                            target = %self.target_url,
                            error = %msg,
                            "rtmp push session ended; reconnecting"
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
        parsed: &ParsedRtmpUrl,
        sub: &mut SubscribeHandle,
        gop_cache: bool,
        shutdown: &watch::Receiver<bool>,
    ) -> PushSessionOutcome {
        let write_timeout = write_timeout_for(&self.rtmp_config);
        let fail = |msg: String| PushSessionOutcome::Failed {
            streamed: false,
            error: Some(msg),
        };
        let fail_streamed = |msg: String| PushSessionOutcome::Failed {
            streamed: true,
            error: Some(msg),
        };

        let mut session = match RtmpClientSession::connect(parsed, &self.rtmp_config).await {
            Ok(session) => session,
            Err(e) => return fail(e),
        };

        let publish = command_msg(
            4,
            session.stream_id,
            &[
                amf_string("publish"),
                Amf0Value::Number(5.0),
                Amf0Value::Null,
                amf_string(&parsed.stream_key),
                amf_string("live"),
            ],
        );
        if let Err(e) = session.send(&publish, write_timeout).await {
            return fail(format!("publish send failed: {e}"));
        }
        if let Err(e) = session
            .wait_status("NetStream.Publish.Start", HANDSHAKE_TIMEOUT)
            .await
        {
            return fail(e);
        }

        if let Some(metadata) = sub.descriptor().rtmp_metadata.clone() {
            let payload = build_set_data_frame(&metadata);
            let data_msg = RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_DATA_AMF0,
                msg_stream_id: session.stream_id,
                payload,
            };
            if let Err(e) = session.send(&data_msg, write_timeout).await {
                return fail_streamed(format!("metadata send failed: {e}"));
            }
        }

        let descriptor = sub.descriptor().clone();
        let mut converter = RtpToFlvConverter::new(&descriptor);
        // Send synthesized sequence headers for non-FLV sources, or when the
        // hub GOP cache is disabled (so downstream always gets configs).
        // When an RTMP/SRT source has GOP cache enabled the cache already
        // delivers the original config packets, so avoid duplicating them.
        let initial_frames = if !matches!(
            descriptor.ingest_protocol,
            ProtocolKind::Rtmp | ProtocolKind::Srt
        ) || !gop_cache
        {
            converter.initial_config_frames()
        } else {
            Vec::new()
        };
        for frame in initial_frames {
            if let Err(e) = send_flv_frame(
                &session.writer,
                &mut session.half,
                frame,
                session.stream_id,
                write_timeout,
            )
            .await
            {
                return fail_streamed(format!("sequence header send failed: {e}"));
            }
        }

        enum Event {
            Shutdown,
            Tick,
            Packet(Result<MediaPacket, SubscribeError>),
            Message(Result<Option<RtmpMessage>, RtmpChunkError>),
        }

        let mut ack_ticker = tokio::time::interval(ACK_INTERVAL);
        ack_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let event = {
                let mut shutdown_wait = shutdown.clone();
                tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown_wait) => Event::Shutdown,
                    res = session.reader.read_message() => Event::Message(res),
                    _ = ack_ticker.tick() => Event::Tick,
                    res = sub.recv() => Event::Packet(res),
                }
            };

            match event {
                Event::Shutdown => {
                    session.send_unpublish(parsed, write_timeout).await;
                    return PushSessionOutcome::Shutdown;
                }
                Event::Tick => {
                    if let Err(e) = session.send_ack(write_timeout).await {
                        return fail_streamed(format!("ack send failed: {e}"));
                    }
                }
                Event::Message(Ok(Some(msg))) => {
                    match session.handle_control(&msg, write_timeout).await {
                        Ok(true) => {}
                        Ok(false) => {}
                        Err(e) => return fail_streamed(format!("control reply failed: {e}")),
                    }
                    if let Err(e) = session.maybe_send_ack(write_timeout).await {
                        return fail_streamed(format!("ack send failed: {e}"));
                    }
                }
                Event::Message(Ok(None)) => {
                    return fail_streamed("remote closed connection".to_string());
                }
                Event::Message(Err(e)) => {
                    return fail_streamed(format!("rtmp read error: {e}"));
                }
                Event::Packet(Ok(pkt)) => {
                    let frames = converter.convert(&pkt);
                    for frame in frames {
                        if let Err(e) = send_flv_frame(
                            &session.writer,
                            &mut session.half,
                            frame,
                            session.stream_id,
                            write_timeout,
                        )
                        .await
                        {
                            return fail_streamed(format!("media write failed: {e}"));
                        }
                    }
                    sub.record_delivered(&pkt);
                }
                Event::Packet(Err(SubscribeError::StreamClosed)) => {
                    session.send_unpublish(parsed, write_timeout).await;
                    return PushSessionOutcome::StreamClosed;
                }
            }
        }
    }
}

impl RelayTarget for RtmpPushTarget {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Rtmp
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

// ---------------------------------------------------------------------------
// Pull source (remote RTMP server -> local hub)
// ---------------------------------------------------------------------------

enum PullSessionOutcome {
    Shutdown,
    Failed { streamed: bool, error: Option<String> },
}

/// RTMP ingest source pulling a remote stream into the local hub.
pub struct RtmpPullSource {
    pub source_url: String,
    pub reconnect_initial_ms: u64,
    pub reconnect_max_ms: u64,
    pub rtmp_config: RtmpConfig,
}

impl RtmpPullSource {
    /// Construct a pull source with default reconnect bounds (1s..15s).
    pub fn new(source_url: impl Into<String>, rtmp_config: RtmpConfig) -> Self {
        Self {
            source_url: source_url.into(),
            reconnect_initial_ms: 1_000,
            reconnect_max_ms: 15_000,
            rtmp_config,
        }
    }

    /// Construct a pull source from a [`PullSourceConfig`].
    pub fn with_config(config: &PullSourceConfig, rtmp_config: RtmpConfig) -> Self {
        Self {
            source_url: config.url.clone(),
            reconnect_initial_ms: config.reconnect_initial_ms.max(1),
            reconnect_max_ms: config.reconnect_max_ms.max(1),
            rtmp_config,
        }
    }

    async fn run_inner(
        &self,
        hub: Arc<StreamHub>,
        stream_path: String,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), RelayError> {
        let parsed = parse_rtmp_url(&self.source_url)?;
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
                        warn!(
                            source = %self.source_url,
                            error = %msg,
                            "rtmp pull session ended; reconnecting"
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
        parsed: &ParsedRtmpUrl,
        hub: &Arc<StreamHub>,
        stream_path: &str,
        shutdown: &watch::Receiver<bool>,
    ) -> PullSessionOutcome {
        let write_timeout = write_timeout_for(&self.rtmp_config);
        let fail = |msg: String| PullSessionOutcome::Failed {
            streamed: false,
            error: Some(msg),
        };
        let fail_streamed = |msg: String| PullSessionOutcome::Failed {
            streamed: true,
            error: Some(msg),
        };

        let mut session = match RtmpClientSession::connect(parsed, &self.rtmp_config).await {
            Ok(session) => session,
            Err(e) => return fail(e),
        };

        let play = command_msg(
            4,
            session.stream_id,
            &[
                amf_string("play"),
                Amf0Value::Number(6.0),
                Amf0Value::Null,
                amf_string(&parsed.stream_key),
                Amf0Value::Number(-2.0),
            ],
        );
        if let Err(e) = session.send(&play, write_timeout).await {
            return fail(format!("play send failed: {e}"));
        }
        if let Err(e) = session
            .wait_status("NetStream.Play.Start", HANDSHAKE_TIMEOUT)
            .await
        {
            return fail(e);
        }

        let mut publish = PublishSession::new(stream_path.to_string());

        enum Event {
            Shutdown,
            Tick,
            StartupTimeout,
            Message(Result<Option<RtmpMessage>, RtmpChunkError>),
        }

        let mut ack_ticker = tokio::time::interval(ACK_INTERVAL);
        ack_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let startup_deadline = publish.active_startup_deadline();
            let event = {
                let mut shutdown_wait = shutdown.clone();
                tokio::select! {
                    biased;
                    _ = wait_shutdown(&mut shutdown_wait) => Event::Shutdown,
                    _ = wait_deadline(startup_deadline), if startup_deadline.is_some() => Event::StartupTimeout,
                    res = session.reader.read_message() => Event::Message(res),
                    _ = ack_ticker.tick() => Event::Tick,
                }
            };

            match event {
                Event::Shutdown => {
                    publish.close();
                    session.send_close_stream(write_timeout).await;
                    return PullSessionOutcome::Shutdown;
                }
                Event::Tick => {
                    if let Err(e) = session.send_ack(write_timeout).await {
                        publish.close();
                        return fail_streamed(format!("ack send failed: {e}"));
                    }
                }
                Event::StartupTimeout => match publish.on_startup_timeout(hub) {
                    Ok(_) => {}
                    Err(e) => {
                        publish.close();
                        return fail_streamed(format!("hub publish failed: {e}"));
                    }
                },
                Event::Message(Ok(Some(msg))) => {
                    match session.handle_control(&msg, write_timeout).await {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => {
                            publish.close();
                            return fail_streamed(format!("control reply failed: {e}"));
                        }
                    }
                    match msg.msg_type_id {
                        MSG_DATA_AMF0 | MSG_DATA_AMF3 => {
                            let payload =
                                amf0_payload(&msg.payload, msg.msg_type_id == MSG_DATA_AMF3);
                            publish.handle_data_payload(payload);
                        }
                        MSG_VIDEO => {
                            if let Err(e) =
                                publish.on_video_payload(&msg.payload, msg.timestamp, hub)
                            {
                                publish.close();
                                return fail_streamed(format!("hub publish failed: {e}"));
                            }
                        }
                        MSG_AUDIO => {
                            if let Err(e) =
                                publish.on_audio_payload(&msg.payload, msg.timestamp, hub)
                            {
                                publish.close();
                                return fail_streamed(format!("hub publish failed: {e}"));
                            }
                        }
                        _ => {}
                    }
                    if let Err(e) = session.maybe_send_ack(write_timeout).await {
                        publish.close();
                        return fail_streamed(format!("ack send failed: {e}"));
                    }
                }
                Event::Message(Ok(None)) => {
                    publish.close();
                    return fail_streamed("upstream closed connection".to_string());
                }
                Event::Message(Err(e)) => {
                    publish.close();
                    return fail_streamed(format!("rtmp read error: {e}"));
                }
            }
        }
    }
}

impl IngestSource for RtmpPullSource {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Rtmp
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
        _ = wait_shutdown(&mut shutdown_wait) => true,
        _ = tokio::time::sleep(Duration::from_millis(ms.max(1))) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rtmp_url_standard_shape() {
        let parsed = parse_rtmp_url("rtmp://127.0.0.1:1935/live/cam1").unwrap();
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 1935);
        assert_eq!(parsed.app, "live");
        assert_eq!(parsed.stream_key, "cam1");
        assert_eq!(parsed.tc_url, "rtmp://127.0.0.1:1935/live");
    }

    #[test]
    fn parse_rtmp_url_query_in_stream_key() {
        let parsed = parse_rtmp_url("rtmp://127.0.0.1:1935/live/cam1?token=secret").unwrap();
        assert_eq!(parsed.app, "live");
        assert_eq!(parsed.stream_key, "cam1?token=secret");
        assert_eq!(parsed.tc_url, "rtmp://127.0.0.1:1935/live");
    }

    #[test]
    fn parse_rtmp_url_cdn_trailing_slash_query_shape() {
        let parsed = parse_rtmp_url(
            "rtmp://live-push.bilivideo.com/live-bvc/?streamname=live_123&key=456",
        )
        .unwrap();
        assert_eq!(parsed.host, "live-push.bilivideo.com");
        assert_eq!(parsed.port, 1935);
        assert_eq!(parsed.app, "live-bvc");
        assert_eq!(parsed.stream_key, "?streamname=live_123&key=456");
        assert_eq!(parsed.tc_url, "rtmp://live-push.bilivideo.com/live-bvc");
    }

    #[test]
    fn parse_rtmp_url_nested_stream_key() {
        let parsed = parse_rtmp_url("rtmp://host/app/sub/key").unwrap();
        assert_eq!(parsed.host, "host");
        assert_eq!(parsed.port, 1935);
        assert_eq!(parsed.app, "app");
        assert_eq!(parsed.stream_key, "sub/key");
        assert_eq!(parsed.tc_url, "rtmp://host/app");
    }

    #[test]
    fn parse_rtmp_url_errors() {
        assert!(matches!(
            parse_rtmp_url("rtsp://host/live/cam1"),
            Err(RelayError::UnsupportedProtocol(s)) if s == "rtsp"
        ));
        assert!(matches!(
            parse_rtmp_url("rtmp://"),
            Err(RelayError::InvalidUrl { .. })
        ));
        assert!(matches!(
            parse_rtmp_url("rtmp://host"),
            Err(RelayError::InvalidUrl { .. })
        ));
        assert!(matches!(
            parse_rtmp_url("rtmp://host/live"),
            Err(RelayError::InvalidUrl { .. })
        ));
        assert!(matches!(
            parse_rtmp_url("rtmp://host:notaport/live/cam1"),
            Err(RelayError::InvalidUrl { .. })
        ));
        assert!(matches!(
            parse_rtmp_url("not a url"),
            Err(RelayError::InvalidUrl { .. })
        ));
    }

    #[test]
    fn constructors_keep_reconnect_bounds() {
        let config = RtmpConfig::default();
        let push = RtmpPushTarget::new("rtmp://host/live/cam1", config.clone());
        assert_eq!(push.target_url, "rtmp://host/live/cam1");
        assert_eq!(push.reconnect_initial_ms, 500);
        assert_eq!(push.reconnect_max_ms, 10_000);
        let push = RtmpPushTarget::with_config(
            &PushTargetConfig {
                url: "rtmp://host/live/cam1".into(),
                reconnect_initial_ms: 25,
                reconnect_max_ms: 500,
                ..Default::default()
            },
            config.clone(),
        );
        assert_eq!(push.reconnect_initial_ms, 25);
        assert_eq!(push.reconnect_max_ms, 500);
        let pull = RtmpPullSource::new("rtmp://host/live/cam1", config.clone());
        assert_eq!(pull.source_url, "rtmp://host/live/cam1");
        assert_eq!(pull.reconnect_initial_ms, 1_000);
        assert_eq!(pull.reconnect_max_ms, 15_000);
        let pull = RtmpPullSource::with_config(
            &PullSourceConfig {
                stream_path: "/live/cam1".into(),
                url: "rtmp://host/live/cam1".into(),
                reconnect_initial_ms: 30,
                reconnect_max_ms: 700,
                ..Default::default()
            },
            config,
        );
        assert_eq!(pull.reconnect_initial_ms, 30);
        assert_eq!(pull.reconnect_max_ms, 700);
    }
}
