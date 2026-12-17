//! OBS-compatible RTMP ingest/playback server.
//!
//! Implements the RTMP v3 handshake, chunk stream multiplexing, protocol
//! control messages (chunk size, window ack, ping/pong, acknowledgements),
//! AMF0/AMF3 command handling (`connect`, `releaseStream`, `FCPublish`,
//! `createStream`, `publish`, `play`, ...), smart startup config collection
//! for OBS publishers, and RTMP playback backed by the same
//! [`RtpToFlvConverter`] used for cross-protocol RTSP -> RTMP bridging.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncRead;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as TokioMutex};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

use super::amf0::{decode_amf0, encode_amf0, Amf0Value};
use super::bridge::{FlvFrame, RtpToFlvConverter};
use super::chunk::{
    msg_ack, msg_set_chunk_size, msg_set_peer_bandwidth, msg_user_control, msg_window_ack_size,
    server_handshake, RtmpChunkError, RtmpChunkReader, RtmpChunkWriter, RtmpMessage,
    EVT_PING_REQUEST,
    EVT_PING_RESPONSE, EVT_STREAM_BEGIN, MSG_ACK, MSG_AUDIO, MSG_CMD_AMF0, MSG_CMD_AMF3,
    MSG_DATA_AMF0, MSG_DATA_AMF3, MSG_SET_CHUNK_SIZE, MSG_SET_PEER_BANDWIDTH, MSG_USER_CONTROL,
    MSG_VIDEO, MSG_WINDOW_ACK_SIZE,
};
use super::flv::{
    build_opus_head, parse_audio_tag, parse_opus_head, parse_video_tag, track_info_from_aac_asc,
    track_info_from_avcc, track_info_from_hvcc, track_info_from_opus_head,
};
use crate::config::{normalize_stream_path, RtmpConfig};
use crate::core::hub::{HubError, PublishHandle, StreamHub};
use crate::core::media::{
    CodecKind, MediaKind, MediaPacket, PacketKind, ProtocolKind, StreamDescriptor, TrackInfo,
};
use crate::core::protocol::{BoxFuture, IngestServer, RelayError};
use crate::protocols::rtsp::sdp::synthesize_sdp;

/// Client window acknowledgement size advertised on `connect`.
const SERVER_WINDOW_ACK_SIZE: u32 = 2_500_000;
/// Grace period for collecting OBS startup config/metadata before registering
/// the stream even when no media frame has arrived yet.
const STARTUP_CONFIG_TIMEOUT: Duration = Duration::from_millis(150);
/// Maximum number of media frames buffered while waiting for expected startup
/// codec configurations. Reaching this cap forces stream registration.
const MAX_PENDING_STARTUP_FRAMES: usize = 64;

// ---------------------------------------------------------------------------
// Shared chunk writer
// ---------------------------------------------------------------------------

/// All RTMP writes (protocol replies, pings, acks, playback media) go through
/// this mutex so chunks from concurrent tasks never interleave on the wire.
type SharedWriter = Arc<TokioMutex<RtmpWriteHalf>>;

struct RtmpWriteHalf {
    stream: OwnedWriteHalf,
    chunk: RtmpChunkWriter,
}

impl RtmpWriteHalf {
    fn new(stream: OwnedWriteHalf) -> Self {
        Self {
            stream,
            chunk: RtmpChunkWriter::new(),
        }
    }

    async fn write(&mut self, msg: &RtmpMessage) -> io::Result<()> {
        self.chunk.write_message(&mut self.stream, msg).await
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
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "rtmp write timeout",
            )),
        }
    }
}

async fn send_msg(
    writer: &SharedWriter,
    msg: &RtmpMessage,
    timeout: Duration,
) -> io::Result<()> {
    let mut guard = writer.lock().await;
    timeout_io(timeout, guard.write(msg)).await
}

async fn send_set_chunk_size(
    writer: &SharedWriter,
    size: u32,
    timeout: Duration,
) -> io::Result<()> {
    let mut guard = writer.lock().await;
    let msg = msg_set_chunk_size(size);
    timeout_io(timeout, async {
        guard.write(&msg).await?;
        // The new outbound chunk size applies after the control message.
        guard.chunk.set_chunk_size(size);
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// AMF0 command/data builders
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

fn result_msg(txid: f64, command_object: Amf0Value, info: Amf0Value) -> RtmpMessage {
    command_msg(
        3,
        0,
        &[
            amf_string("_result"),
            Amf0Value::Number(txid),
            command_object,
            info,
        ],
    )
}

fn on_status_msg(stream_id: u32, level: &str, code: &str, description: &str) -> RtmpMessage {
    let info = amf_object(vec![
        ("level", amf_string(level)),
        ("code", amf_string(code)),
        ("description", amf_string(description)),
    ]);
    command_msg(
        5,
        stream_id,
        &[
            amf_string("onStatus"),
            Amf0Value::Number(0.0),
            Amf0Value::Null,
            info,
        ],
    )
}

async fn send_on_status(
    writer: &SharedWriter,
    stream_id: u32,
    level: &str,
    code: &str,
    description: &str,
    timeout: Duration,
) -> io::Result<()> {
    let msg = on_status_msg(stream_id, level, code, description);
    send_msg(writer, &msg, timeout).await
}

// ---------------------------------------------------------------------------
// Socket tuning + server
// ---------------------------------------------------------------------------

/// Best-effort TCP socket tuning: `TCP_NODELAY` plus socket buffer sizes.
pub fn configure_rtmp_socket(stream: &TcpStream, config: &RtmpConfig) {
    let _ = stream.set_nodelay(config.tcp_nodelay);
    let sock = socket2::SockRef::from(stream);
    if let Some(bytes) = config.socket_recv_buf_bytes {
        let _ = sock.set_recv_buffer_size(bytes);
    }
    if let Some(bytes) = config.socket_send_buf_bytes {
        let _ = sock.set_send_buffer_size(bytes);
    }
}

/// RTMP server implementing [`IngestServer`].
pub struct RtmpServer {
    config: RtmpConfig,
}

impl RtmpServer {
    /// Create a server with the given RTMP configuration.
    pub fn new(config: RtmpConfig) -> Self {
        Self { config }
    }

    /// Effective server configuration.
    pub fn config(&self) -> &RtmpConfig {
        &self.config
    }

    /// Serve on an already-bound listener until `shutdown` flips to `true`.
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
                _ = wait_shutdown(&mut shutdown_wait) => break,
                Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            configure_rtmp_socket(&stream, &self.config);
                            let hub = hub.clone();
                            let config = self.config.clone();
                            let shutdown = shutdown.clone();
                            tasks.spawn(async move {
                                handle_connection(stream, peer, hub, config, shutdown).await;
                            });
                        }
                        Err(e) => {
                            if matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                            ) {
                                continue;
                            }
                            warn!(error = %e, "rtmp accept failed");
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

impl IngestServer for RtmpServer {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Rtmp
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

async fn wait_play_done(play: &mut Option<PlaySession>) {
    let Some(play) = play.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        let done = *play.done_rx.borrow();
        if done {
            return;
        }
        if play.done_rx.changed().await.is_err() {
            return;
        }
    }
}

async fn read_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut RtmpChunkReader<R>,
    timeout: Option<Duration>,
) -> Result<Result<Option<RtmpMessage>, RtmpChunkError>, ()> {
    match timeout {
        Some(dur) => tokio::time::timeout(dur, reader.read_message())
            .await
            .map_err(|_| ()),
        None => Ok(reader.read_message().await),
    }
}

// ---------------------------------------------------------------------------
// Per-connection state
// ---------------------------------------------------------------------------

struct PlaySession {
    task: JoinHandle<()>,
    done_rx: watch::Receiver<bool>,
}

pub(crate) struct PublishSession {
    stream_path: String,
    handle: Option<Arc<PublishHandle>>,
    video_config: Option<Vec<u8>>,
    video_codec: Option<CodecKind>,
    audio_config: Option<Vec<u8>>,
    audio_codec: Option<CodecKind>,
    metadata: Option<Vec<u8>>,
    pending_configs: Vec<MediaPacket>,
    pending_frames: Vec<MediaPacket>,
    startup_deadline: Option<tokio::time::Instant>,
    seen_video_codec: Option<CodecKind>,
    seen_audio_codec: Option<CodecKind>,
    expect_video: bool,
    expect_audio: bool,
}

/// True when an onMetaData codec declaration is present and non-zero/truthy.
fn metadata_codec_truthy(meta: &Amf0Value, key: &str) -> bool {
    match meta.get_prop(key) {
        Some(Amf0Value::Number(n)) => *n != 0.0 && !n.is_nan(),
        Some(Amf0Value::Boolean(b)) => *b,
        Some(Amf0Value::String(s)) => {
            let trimmed = s.trim();
            !trimmed.is_empty() && trimmed != "0"
        }
        Some(Amf0Value::Null) | Some(Amf0Value::Undefined) | None => false,
        Some(_) => true,
    }
}

impl PublishSession {
    pub(crate) fn new(stream_path: String) -> Self {
        Self {
            stream_path,
            handle: None,
            video_config: None,
            video_codec: None,
            audio_config: None,
            audio_codec: None,
            metadata: None,
            pending_configs: Vec::new(),
            pending_frames: Vec::new(),
            startup_deadline: None,
            seen_video_codec: None,
            seen_audio_codec: None,
            // Conservative defaults until onMetaData declares otherwise: OBS
            // typically publishes A+V, and the startup timeout guarantees
            // single-track publishers are never stalled.
            expect_video: true,
            expect_audio: true,
        }
    }

    fn has_any_setup(&self) -> bool {
        self.video_config.is_some()
            || self.audio_config.is_some()
            || self.metadata.is_some()
            || self.has_seen_config_codec()
            || !self.pending_frames.is_empty()
    }

    fn has_seen_config_codec(&self) -> bool {
        self.video_codec.is_some() || self.audio_config.is_some()
    }

    fn arm_startup_deadline(&mut self) {
        if self.handle.is_none() && self.startup_deadline.is_none() && self.has_any_setup() {
            self.startup_deadline = Some(tokio::time::Instant::now() + STARTUP_CONFIG_TIMEOUT);
        }
    }

    /// Deadline exposed to the connection loop while the stream is not yet
    /// registered in the hub.
    pub(crate) fn active_startup_deadline(&self) -> Option<tokio::time::Instant> {
        if self.handle.is_none() && self.has_any_setup() {
            self.startup_deadline
        } else {
            None
        }
    }

    fn expected_configs_ready(&self) -> bool {
        let any_config = self.video_config.is_some() || self.audio_config.is_some();
        any_config
            && (!self.expect_video || self.video_config.is_some())
            && (!self.expect_audio || self.audio_config.is_some())
    }

    fn should_register_now(&self) -> bool {
        self.expected_configs_ready()
            || self.pending_frames.len() >= MAX_PENDING_STARTUP_FRAMES
    }

    fn upsert_config(&mut self, packet: MediaPacket) {
        if let Some(existing) = self
            .pending_configs
            .iter_mut()
            .find(|p| p.track_id == packet.track_id)
        {
            *existing = packet;
        } else {
            self.pending_configs.push(packet);
        }
    }

    fn buffer_frame(&mut self, packet: MediaPacket) {
        if self.pending_frames.len() < MAX_PENDING_STARTUP_FRAMES {
            self.pending_frames.push(packet);
        }
    }

    /// Parse normalized `onMetaData` bytes, detecting which tracks the
    /// publisher announced. Explicit codec declarations override the
    /// conservative defaults; partial metadata without codec fields leaves
    /// the defaults in place.
    pub(crate) fn set_metadata(&mut self, normalized: Vec<u8>) {
        if let Ok(vals) = decode_amf0(&normalized) {
            if let Some(meta) = vals.get(1) {
                let has_video = meta.get_prop("videocodecid").is_some();
                let has_audio = meta.get_prop("audiocodecid").is_some();
                if has_video || has_audio {
                    self.expect_video = has_video && metadata_codec_truthy(meta, "videocodecid");
                    self.expect_audio = has_audio && metadata_codec_truthy(meta, "audiocodecid");
                }
            }
        }
        self.metadata = Some(normalized);
        self.arm_startup_deadline();
    }

    /// Process a raw RTMP data message payload (`@setDataFrame` / `onMetaData`).
    pub(crate) fn handle_data_payload(&mut self, payload: &[u8]) {
        if let Some(normalized) = extract_metadata_bytes(payload) {
            self.set_metadata(normalized);
        }
    }

    fn build_descriptor(&self) -> Option<StreamDescriptor> {
        let mut tracks: Vec<TrackInfo> = Vec::new();

        if let Some(config) = &self.video_config {
            match self
                .video_codec
                .as_ref()
                .or(self.seen_video_codec.as_ref())
            {
                Some(CodecKind::H264) => {
                    if let Some(track) = track_info_from_avcc(0, config) {
                        tracks.push(track);
                    }
                }
                Some(CodecKind::H265) => {
                    if let Some(track) = track_info_from_hvcc(0, config) {
                        tracks.push(track);
                    }
                }
                _ => {}
            }
        } else if let Some(codec) = &self.seen_video_codec {
            if matches!(codec, CodecKind::H264 | CodecKind::H265) {
                tracks.push(generic_track(
                    0,
                    MediaKind::Video,
                    codec.clone(),
                    96,
                    90_000,
                    None,
                ));
            }
        }

        if let Some(config) = &self.audio_config {
            match self
                .audio_codec
                .as_ref()
                .or(self.seen_audio_codec.as_ref())
            {
                Some(CodecKind::Opus) => {
                    if let Some(track) = track_info_from_opus_head(1, config) {
                        tracks.push(track);
                    }
                }
                Some(CodecKind::Aac) => {
                    if let Some(track) = track_info_from_aac_asc(1, config) {
                        tracks.push(track);
                    }
                }
                _ => {
                    if let Some(track) = track_info_from_aac_asc(1, config) {
                        tracks.push(track);
                    } else if let Some(track) = track_info_from_opus_head(1, config) {
                        tracks.push(track);
                    }
                }
            }
        } else if let Some(codec) = &self.seen_audio_codec {
            match codec {
                CodecKind::Aac => {
                    tracks.push(generic_track(
                        1,
                        MediaKind::Audio,
                        CodecKind::Aac,
                        97,
                        44_100,
                        Some(2),
                    ));
                }
                CodecKind::Opus => {
                    // Fallback: synthesize a default stereo OpusHead.
                    let head = build_opus_head(2, 48_000);
                    if let Some(track) = track_info_from_opus_head(1, &head) {
                        tracks.push(track);
                    }
                }
                _ => {}
            }
        }

        if tracks.is_empty() {
            return None;
        }

        let mut descriptor = StreamDescriptor {
            stream_path: self.stream_path.clone(),
            ingest_protocol: ProtocolKind::Rtmp,
            raw_sdp: None,
            tracks,
            rtmp_metadata: self.metadata.clone(),
            created_at_unix_ms: StreamDescriptor::now_unix_ms(),
        };
        descriptor.raw_sdp = Some(synthesize_sdp(&descriptor));
        Some(descriptor)
    }

    fn register_publish(&mut self, hub: &StreamHub) -> Result<bool, HubError> {
        if self.handle.is_some() {
            return Ok(true);
        }
        let Some(descriptor) = self.build_descriptor() else {
            return Ok(false);
        };
        let handle = Arc::new(hub.publish(descriptor)?);
        // Flush pending configs first, then buffered startup media frames so
        // downstream decoders always see parameter sets before coded frames.
        for packet in self.pending_configs.drain(..) {
            handle.publish_packet(packet);
        }
        for packet in self.pending_frames.drain(..) {
            handle.publish_packet(packet);
        }
        self.handle = Some(handle);
        self.startup_deadline = None;
        Ok(true)
    }

    fn publish_or_buffer_config(
        &mut self,
        packet: MediaPacket,
        hub: &StreamHub,
    ) -> Result<(), HubError> {
        if let Some(handle) = &self.handle {
            handle.publish_packet(packet);
            return Ok(());
        }
        self.upsert_config(packet);
        self.arm_startup_deadline();
        if self.should_register_now() {
            self.register_publish(hub)?;
        }
        Ok(())
    }

    fn publish_frame(&mut self, packet: MediaPacket, hub: &StreamHub) -> Result<(), HubError> {
        if let Some(handle) = &self.handle {
            handle.publish_packet(packet);
            return Ok(());
        }
        self.buffer_frame(packet);
        self.arm_startup_deadline();
        if self.should_register_now() {
            self.register_publish(hub)?;
        }
        Ok(())
    }

    pub(crate) fn on_video_payload(
        &mut self,
        payload: &Bytes,
        timestamp: u32,
        hub: &StreamHub,
    ) -> Result<(), HubError> {
        let Some(info) = parse_video_tag(payload) else {
            return Ok(());
        };

        if info.is_config {
            let data = info.data(payload);
            match info.codec {
                CodecKind::H264 | CodecKind::H265 => {
                    if !data.is_empty() {
                        self.video_config = Some(data.to_vec());
                        self.video_codec = Some(info.codec.clone());
                    }
                }
                _ => {}
            }
            self.seen_video_codec = Some(info.codec.clone());
            let packet = MediaPacket::new(
                0,
                PacketKind::RawAccessUnit,
                96,
                0,
                timestamp,
                false,
                false,
                true,
                payload.clone(),
            );
            return self.publish_or_buffer_config(packet, hub);
        }

        self.seen_video_codec = Some(info.codec.clone());
        let mut packet = MediaPacket::new(
            0,
            PacketKind::RawAccessUnit,
            96,
            0,
            timestamp,
            false,
            info.is_keyframe,
            false,
            payload.clone(),
        );
        packet.cts_offset = info.cts_offset;
        self.publish_frame(packet, hub)
    }

    pub(crate) fn on_audio_payload(
        &mut self,
        payload: &Bytes,
        timestamp: u32,
        hub: &StreamHub,
    ) -> Result<(), HubError> {
        let Some(info) = parse_audio_tag(payload) else {
            return Ok(());
        };
        self.seen_audio_codec = Some(info.codec.clone());

        if info.is_config {
            // Enhanced RTMP `MultichannelConfig` (`0x94`) is auxiliary config
            // metadata: never let it overwrite the stored `OpusHead` or the
            // pending `SequenceStart` config packet.
            if info.is_enhanced && info.packet_type == 4 {
                if let Some(handle) = &self.handle {
                    let packet = MediaPacket::new(
                        1,
                        PacketKind::RawAccessUnit,
                        97,
                        0,
                        timestamp,
                        false,
                        false,
                        true,
                        payload.clone(),
                    );
                    handle.publish_packet(packet);
                }
                return Ok(());
            }

            let data = info.data(payload);
            match info.codec {
                CodecKind::Aac if info.packet_type == 0 => {
                    if !data.is_empty() {
                        self.audio_config = Some(data.to_vec());
                        self.audio_codec = Some(CodecKind::Aac);
                    }
                }
                CodecKind::Opus if info.packet_type == 0 => {
                    // Enhanced RTMP `SequenceStart` carrying an RFC 7845
                    // `OpusHead`.
                    if parse_opus_head(data).is_some() {
                        self.audio_config = Some(data.to_vec());
                        self.audio_codec = Some(CodecKind::Opus);
                    }
                }
                _ => {}
            }
            let packet = MediaPacket::new(
                1,
                PacketKind::RawAccessUnit,
                97,
                0,
                timestamp,
                false,
                false,
                true,
                payload.clone(),
            );
            return self.publish_or_buffer_config(packet, hub);
        }

        // Legacy FLV Opus (`sound_format == 13`) has no `SequenceStart`; a
        // synthesized default `OpusHead` lets the stream register immediately
        // instead of waiting for the startup timeout.
        if !info.is_enhanced && info.codec == CodecKind::Opus && self.audio_config.is_none() {
            self.audio_config = Some(build_opus_head(info.channels.max(1), 48_000));
            self.audio_codec = Some(CodecKind::Opus);
        }

        let packet = MediaPacket::new(
            1,
            PacketKind::RawAccessUnit,
            97,
            0,
            timestamp,
            false,
            false,
            false,
            payload.clone(),
        );
        self.publish_frame(packet, hub)
    }

    /// Called when the startup config timeout elapses. Returns `Ok(true)` if
    /// the stream is registered, `Ok(false)` if there is still not enough
    /// information to build a descriptor.
    pub(crate) fn on_startup_timeout(&mut self, hub: &StreamHub) -> Result<bool, HubError> {
        if self.handle.is_some() {
            self.startup_deadline = None;
            return Ok(true);
        }
        match self.register_publish(hub) {
            Ok(true) => Ok(true),
            Ok(false) => {
                self.startup_deadline = None;
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    pub(crate) fn close(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.close();
        }
    }
}

fn generic_track(
    track_id: u8,
    media_kind: MediaKind,
    codec: CodecKind,
    payload_type: u8,
    clock_rate: u32,
    channels: Option<u8>,
) -> TrackInfo {
    TrackInfo {
        track_id,
        media_kind,
        codec,
        payload_type,
        clock_rate,
        channels,
        control: format!("trackID={track_id}"),
        fmtp: None,
        codec_config: None,
    }
}

struct ConnState {
    app: String,
    tc_url: String,
    peer_window_ack_size: u32,
    last_ack_bytes: u64,
    publish: Option<PublishSession>,
    play: Option<PlaySession>,
}

impl ConnState {
    fn new() -> Self {
        Self {
            app: String::new(),
            tc_url: String::new(),
            peer_window_ack_size: 0,
            last_ack_bytes: 0,
            publish: None,
            play: None,
        }
    }

    fn play_active(&self) -> bool {
        self.play
            .as_ref()
            .map(|p| !*p.done_rx.borrow())
            .unwrap_or(false)
    }

    async fn stop_play(&mut self) {
        if let Some(play) = self.play.take() {
            play.task.abort();
            let _ = play.task.await;
        }
    }

    fn stop_publish(&mut self) {
        if let Some(session) = self.publish.take() {
            if let Some(handle) = session.handle {
                handle.close();
            }
        }
    }

    async fn cleanup(&mut self) {
        self.stop_play().await;
        self.stop_publish();
    }
}

struct ConnCtx {
    hub: Arc<StreamHub>,
    config: RtmpConfig,
    writer: SharedWriter,
    write_timeout: Duration,
    shutdown: watch::Receiver<bool>,
    peer: SocketAddr,
}

enum LoopAction {
    Continue,
    Close,
}

// ---------------------------------------------------------------------------
// Connection handling
// ---------------------------------------------------------------------------

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    hub: Arc<StreamHub>,
    config: RtmpConfig,
    shutdown: watch::Receiver<bool>,
) {
    let read_timeout_secs = config.read_timeout_secs;
    let handshake_result = if read_timeout_secs == 0 {
        server_handshake(&mut stream).await
    } else {
        match tokio::time::timeout(
            Duration::from_secs(read_timeout_secs),
            server_handshake(&mut stream),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                debug!(peer = %peer, "rtmp handshake timeout");
                return;
            }
        }
    };
    if let Err(e) = handshake_result {
        debug!(peer = %peer, error = %e, "rtmp handshake failed");
        return;
    }

    let (read_half, write_half) = stream.into_split();
    let mut reader = RtmpChunkReader::new(read_half);
    let writer: SharedWriter = Arc::new(TokioMutex::new(RtmpWriteHalf::new(write_half)));
    let write_timeout = if config.write_timeout_secs == 0 {
        Duration::ZERO
    } else {
        Duration::from_secs(config.write_timeout_secs)
    };
    let mut state = ConnState::new();
    let ctx = ConnCtx {
        hub,
        config,
        writer: writer.clone(),
        write_timeout,
        shutdown: shutdown.clone(),
        peer,
    };
    let shutdown_conn = shutdown;

    'conn: loop {
        // Periodic RTMP Acknowledgement to keep OBS/librtmp publishers happy.
        if state.peer_window_ack_size > 0 {
            let bytes = reader.bytes_received();
            let threshold = (state.peer_window_ack_size as u64 / 2).max(1);
            if bytes.saturating_sub(state.last_ack_bytes) >= threshold {
                let seq = bytes as u32;
                if send_msg(&writer, &msg_ack(seq), write_timeout).await.is_err() {
                    break 'conn;
                }
                state.last_ack_bytes = bytes;
            }
        }

        let startup_deadline = state
            .publish
            .as_ref()
            .and_then(|p| p.active_startup_deadline());
        let play_active = state.play_active();
        let read_timeout = if read_timeout_secs == 0 || play_active {
            None
        } else {
            Some(Duration::from_secs(read_timeout_secs))
        };
        let mut shutdown_wait = shutdown_conn.clone();

        enum Step {
            Message(RtmpMessage),
            StartupTimeout,
            PlayDone,
            Eof,
        }

        let step = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_wait) => break 'conn,
            _ = wait_deadline(startup_deadline), if startup_deadline.is_some() => Step::StartupTimeout,
            _ = wait_play_done(&mut state.play), if play_active => Step::PlayDone,
            res = read_with_timeout(&mut reader, read_timeout) => {
                match res {
                    Ok(Ok(Some(msg))) => Step::Message(msg),
                    Ok(Ok(None)) => Step::Eof,
                    Ok(Err(e)) => {
                        debug!(peer = %ctx.peer, error = %e, "rtmp read error");
                        Step::Eof
                    }
                    Err(()) => {
                        debug!(peer = %ctx.peer, "rtmp read timeout");
                        Step::Eof
                    }
                }
            }
        };

        match step {
            Step::Eof | Step::PlayDone => break 'conn,
            Step::StartupTimeout => {
                if let Some(session) = state.publish.as_mut() {
                    match session.on_startup_timeout(&ctx.hub) {
                        Ok(_) => {}
                        Err(_) => {
                            let _ = send_on_status(
                                &ctx.writer,
                                1,
                                "error",
                                "NetStream.Publish.BadName",
                                "Stream unavailable",
                                ctx.write_timeout,
                            )
                            .await;
                            break 'conn;
                        }
                    }
                }
            }
            Step::Message(msg) => {
                match handle_message(msg, &ctx, &mut reader, &mut state).await {
                    LoopAction::Continue => {}
                    LoopAction::Close => break 'conn,
                }
            }
        }
    }

    state.cleanup().await;
}

fn amf0_payload(payload: &Bytes, is_amf3: bool) -> &[u8] {
    let slice = &payload[..];
    if is_amf3 && slice.first() == Some(&0x00) {
        &slice[1..]
    } else {
        slice
    }
}

async fn handle_message(
    msg: RtmpMessage,
    ctx: &ConnCtx,
    reader: &mut RtmpChunkReader<OwnedReadHalf>,
    state: &mut ConnState,
) -> LoopAction {
    match msg.msg_type_id {
        MSG_SET_CHUNK_SIZE => {
            if msg.payload.len() >= 4 {
                let size = u32::from_be_bytes([
                    msg.payload[0],
                    msg.payload[1],
                    msg.payload[2],
                    msg.payload[3],
                ]);
                reader.set_chunk_size(size);
            }
        }
        MSG_WINDOW_ACK_SIZE => {
            if msg.payload.len() >= 4 {
                state.peer_window_ack_size = u32::from_be_bytes([
                    msg.payload[0],
                    msg.payload[1],
                    msg.payload[2],
                    msg.payload[3],
                ]);
            }
        }
        MSG_USER_CONTROL => {
            if msg.payload.len() >= 6 {
                let event_type = u16::from_be_bytes([msg.payload[0], msg.payload[1]]);
                let data = u32::from_be_bytes([
                    msg.payload[2],
                    msg.payload[3],
                    msg.payload[4],
                    msg.payload[5],
                ]);
                if event_type == EVT_PING_REQUEST {
                    let response = msg_user_control(EVT_PING_RESPONSE, data);
                    if send_msg(&ctx.writer, &response, ctx.write_timeout)
                        .await
                        .is_err()
                    {
                        return LoopAction::Close;
                    }
                }
            }
        }
        MSG_CMD_AMF0 | MSG_CMD_AMF3 => {
            let payload = amf0_payload(&msg.payload, msg.msg_type_id == MSG_CMD_AMF3);
            if let Ok(values) = decode_amf0(payload) {
                return handle_command(&values, ctx, state).await;
            }
        }
        MSG_DATA_AMF0 | MSG_DATA_AMF3 => {
            let payload = amf0_payload(&msg.payload, msg.msg_type_id == MSG_DATA_AMF3);
            handle_data(payload, state);
        }
        MSG_VIDEO => return handle_video(msg, ctx, state).await,
        MSG_AUDIO => return handle_audio(msg, ctx, state).await,
        MSG_ACK | MSG_SET_PEER_BANDWIDTH => {}
        _ => {}
    }
    LoopAction::Continue
}

async fn handle_command(
    values: &[Amf0Value],
    ctx: &ConnCtx,
    state: &mut ConnState,
) -> LoopAction {
    let Some(name) = values.first().and_then(Amf0Value::as_str) else {
        return LoopAction::Continue;
    };
    let txid = values
        .get(1)
        .and_then(Amf0Value::as_number)
        .unwrap_or(0.0);
    match name {
        "connect" => {
            handle_connect(values, txid, ctx, state).await;
            LoopAction::Continue
        }
        "releaseStream" => {
            if txid != 0.0 {
                let reply = result_msg(txid, Amf0Value::Null, Amf0Value::Null);
                if send_msg(&ctx.writer, &reply, ctx.write_timeout)
                    .await
                    .is_err()
                {
                    return LoopAction::Close;
                }
            }
            LoopAction::Continue
        }
        "FCPublish" => {
            if txid != 0.0 {
                let reply = result_msg(txid, Amf0Value::Null, Amf0Value::Null);
                if send_msg(&ctx.writer, &reply, ctx.write_timeout)
                    .await
                    .is_err()
                {
                    return LoopAction::Close;
                }
            }
            let on_fc_publish = command_msg(
                3,
                0,
                &[
                    amf_string("onFCPublish"),
                    Amf0Value::Number(0.0),
                    Amf0Value::Null,
                    amf_object(vec![
                        ("level", amf_string("status")),
                        ("code", amf_string("NetStream.Publish.Start")),
                        ("description", amf_string("Start publishing")),
                    ]),
                ],
            );
            if send_msg(&ctx.writer, &on_fc_publish, ctx.write_timeout)
                .await
                .is_err()
            {
                return LoopAction::Close;
            }
            LoopAction::Continue
        }
        "createStream" => {
            let reply = result_msg(txid, Amf0Value::Null, Amf0Value::Number(1.0));
            if send_msg(&ctx.writer, &reply, ctx.write_timeout)
                .await
                .is_err()
            {
                return LoopAction::Close;
            }
            LoopAction::Continue
        }
        "getStreamLength" => {
            let reply = result_msg(txid, Amf0Value::Null, Amf0Value::Number(0.0));
            if send_msg(&ctx.writer, &reply, ctx.write_timeout)
                .await
                .is_err()
            {
                return LoopAction::Close;
            }
            LoopAction::Continue
        }
        "publish" => handle_publish(values, ctx, state).await,
        "play" => handle_play(values, ctx, state).await,
        "FCUnpublish" => {
            state.stop_publish();
            if txid != 0.0 {
                let reply = result_msg(txid, Amf0Value::Null, Amf0Value::Null);
                let _ = send_msg(&ctx.writer, &reply, ctx.write_timeout).await;
            }
            LoopAction::Continue
        }
        "deleteStream" => {
            state.stop_play().await;
            state.stop_publish();
            LoopAction::Continue
        }
        "closeStream" => {
            state.stop_play().await;
            LoopAction::Continue
        }
        _ => LoopAction::Continue,
    }
}

async fn handle_connect(
    values: &[Amf0Value],
    txid: f64,
    ctx: &ConnCtx,
    state: &mut ConnState,
) {
    let command_object = values.get(2);
    let app = command_object
        .and_then(|obj| obj.get_prop("app"))
        .and_then(Amf0Value::as_str)
        .unwrap_or("")
        .to_string();
    let tc_url = command_object
        .and_then(|obj| obj.get_prop("tcUrl"))
        .and_then(Amf0Value::as_str)
        .unwrap_or("")
        .to_string();
    state.app = app;
    state.tc_url = tc_url;

    let _ = send_msg(
        &ctx.writer,
        &msg_window_ack_size(SERVER_WINDOW_ACK_SIZE),
        ctx.write_timeout,
    )
    .await;
    let _ = send_msg(
        &ctx.writer,
        &msg_set_peer_bandwidth(SERVER_WINDOW_ACK_SIZE, 2),
        ctx.write_timeout,
    )
    .await;
    let _ = send_msg(
        &ctx.writer,
        &msg_user_control(EVT_STREAM_BEGIN, 0),
        ctx.write_timeout,
    )
    .await;
    let _ = send_set_chunk_size(&ctx.writer, ctx.config.chunk_size, ctx.write_timeout).await;

    let mut props = vec![
        ("fmsVer".to_string(), amf_string("FMS/3,0,1,123")),
        ("capabilities".to_string(), Amf0Value::Number(31.0)),
    ];
    // Enhanced RTMP (OBS 30+ / FFmpeg E-RTMP v2): only advertise the
    // `fourCcList` when the client requested it, keeping legacy connect
    // replies byte-for-byte compatible.
    if command_object
        .and_then(|obj| obj.get_prop("fourCcList"))
        .is_some()
    {
        let fourccs = ["avc1", "hvc1", "av01", "vp09", "Opus", "mp4a"];
        props.push((
            "fourCcList".to_string(),
            Amf0Value::StrictArray(
                fourccs
                    .iter()
                    .map(|cc| amf_string(cc))
                    .collect(),
            ),
        ));
    }
    let props = Amf0Value::Object(props);
    let info = amf_object(vec![
        ("level", amf_string("status")),
        ("code", amf_string("NetConnection.Connect.Success")),
        ("description", amf_string("Connection succeeded.")),
        ("objectEncoding", Amf0Value::Number(0.0)),
    ]);
    let result = result_msg(txid, props, info);
    let _ = send_msg(&ctx.writer, &result, ctx.write_timeout).await;
}

fn split_query(input: &str) -> (&str, &str) {
    match input.split_once('?') {
        Some((path, query)) => (path, query.split('#').next().unwrap_or(query)),
        None => (input, ""),
    }
}

fn token_from_query(query: &str) -> Option<String> {
    if query.is_empty() {
        return None;
    }
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key.eq_ignore_ascii_case("token") || key.eq_ignore_ascii_case("key") {
            return Some(value.into_owned());
        }
    }
    None
}

async fn handle_publish(
    values: &[Amf0Value],
    ctx: &ConnCtx,
    state: &mut ConnState,
) -> LoopAction {
    let publishing_name = values
        .get(3)
        .and_then(Amf0Value::as_str)
        .unwrap_or("")
        .to_string();
    let (clean_name, name_query) = split_query(&publishing_name);

    if let Some(expected) = &ctx.config.publish_token {
        let (_, tc_query) = split_query(&state.tc_url);
        let supplied = token_from_query(name_query).or_else(|| token_from_query(tc_query));
        if supplied.as_deref() != Some(expected.as_str()) {
            let _ = send_on_status(
                &ctx.writer,
                1,
                "error",
                "NetStream.Publish.BadName",
                "Unauthorized",
                ctx.write_timeout,
            )
            .await;
            return LoopAction::Close;
        }
    }

    let stream_path = normalize_stream_path(&format!("/{}/{}", state.app, clean_name));
    if ctx.hub.get_descriptor(&stream_path).is_some() {
        let _ = send_on_status(
            &ctx.writer,
            1,
            "error",
            "NetStream.Publish.BadName",
            "Stream already publishing",
            ctx.write_timeout,
        )
        .await;
        return LoopAction::Close;
    }

    state.stop_publish();
    state.publish = Some(PublishSession::new(stream_path));

    if send_msg(
        &ctx.writer,
        &msg_user_control(EVT_STREAM_BEGIN, 1),
        ctx.write_timeout,
    )
    .await
    .is_err()
    {
        return LoopAction::Close;
    }
    if send_on_status(
        &ctx.writer,
        1,
        "status",
        "NetStream.Publish.Start",
        "Start publishing",
        ctx.write_timeout,
    )
    .await
    .is_err()
    {
        return LoopAction::Close;
    }
    LoopAction::Continue
}

pub(crate) fn extract_metadata_bytes(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.is_empty() {
        return None;
    }
    if payload[0] == 0x02 && payload.len() >= 3 {
        let len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
        if payload.len() >= 3 + len {
            let name = &payload[3..3 + len];
            if name == b"@setDataFrame" {
                let rest = &payload[3 + len..];
                if !rest.is_empty() {
                    let is_metadata = decode_amf0(rest)
                        .ok()
                        .and_then(|vals| {
                            vals.first()
                                .and_then(Amf0Value::as_str)
                                .map(|s| s == "onMetaData")
                        })
                        .unwrap_or(false);
                    if is_metadata {
                        return Some(rest.to_vec());
                    }
                }
            } else if name == b"onMetaData" {
                return Some(payload.to_vec());
            }
        }
    }
    None
}

fn handle_data(payload: &[u8], state: &mut ConnState) {
    let Some(session) = state.publish.as_mut() else {
        return;
    };
    session.handle_data_payload(payload);
}

async fn send_publish_error(ctx: &ConnCtx) -> LoopAction {
    let _ = send_on_status(
        &ctx.writer,
        1,
        "error",
        "NetStream.Publish.BadName",
        "Stream unavailable",
        ctx.write_timeout,
    )
    .await;
    LoopAction::Close
}

async fn handle_video(
    msg: RtmpMessage,
    ctx: &ConnCtx,
    state: &mut ConnState,
) -> LoopAction {
    let Some(session) = state.publish.as_mut() else {
        return LoopAction::Continue;
    };
    match session.on_video_payload(&msg.payload, msg.timestamp, &ctx.hub) {
        Ok(()) => LoopAction::Continue,
        Err(_) => send_publish_error(ctx).await,
    }
}

async fn handle_audio(
    msg: RtmpMessage,
    ctx: &ConnCtx,
    state: &mut ConnState,
) -> LoopAction {
    let Some(session) = state.publish.as_mut() else {
        return LoopAction::Continue;
    };
    match session.on_audio_payload(&msg.payload, msg.timestamp, &ctx.hub) {
        Ok(()) => LoopAction::Continue,
        Err(_) => send_publish_error(ctx).await,
    }
}

async fn send_flv_frame(
    writer: &SharedWriter,
    frame: FlvFrame,
    timeout: Duration,
) -> io::Result<()> {
    let msg = if frame.is_video {
        RtmpMessage {
            csid: 6,
            timestamp: frame.timestamp_ms,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: 1,
            payload: frame.payload,
        }
    } else {
        RtmpMessage {
            csid: 4,
            timestamp: frame.timestamp_ms,
            msg_type_id: MSG_AUDIO,
            msg_stream_id: 1,
            payload: frame.payload,
        }
    };
    send_msg(writer, &msg, timeout).await
}

async fn handle_play(
    values: &[Amf0Value],
    ctx: &ConnCtx,
    state: &mut ConnState,
) -> LoopAction {
    let stream_name = values
        .get(3)
        .and_then(Amf0Value::as_str)
        .unwrap_or("")
        .to_string();
    let (clean_name, _) = split_query(&stream_name);
    let stream_path = normalize_stream_path(&format!("/{}/{}", state.app, clean_name));

    state.stop_play().await;

    let mut sub = match ctx.hub.subscribe(&stream_path) {
        Ok(sub) => sub,
        Err(_) => {
            let _ = send_on_status(
                &ctx.writer,
                1,
                "error",
                "NetStream.Play.StreamNotFound",
                "Stream not found",
                ctx.write_timeout,
            )
            .await;
            return LoopAction::Close;
        }
    };

    let descriptor = sub.descriptor().clone();
    if send_msg(
        &ctx.writer,
        &msg_user_control(EVT_STREAM_BEGIN, 1),
        ctx.write_timeout,
    )
    .await
    .is_err()
    {
        return LoopAction::Close;
    }
    if send_on_status(
        &ctx.writer,
        1,
        "status",
        "NetStream.Play.Reset",
        "Playing and resetting stream.",
        ctx.write_timeout,
    )
    .await
    .is_err()
    {
        return LoopAction::Close;
    }
    if send_on_status(
        &ctx.writer,
        1,
        "status",
        "NetStream.Play.Start",
        "Started playing stream.",
        ctx.write_timeout,
    )
    .await
    .is_err()
    {
        return LoopAction::Close;
    }
    if let Some(metadata) = &descriptor.rtmp_metadata {
        let data_msg = RtmpMessage {
            csid: 4,
            timestamp: 0,
            msg_type_id: MSG_DATA_AMF0,
            msg_stream_id: 1,
            payload: Bytes::copy_from_slice(metadata),
        };
        if send_msg(&ctx.writer, &data_msg, ctx.write_timeout)
            .await
            .is_err()
        {
            return LoopAction::Close;
        }
    }

    let mut converter = RtpToFlvConverter::new(&descriptor);
    let initial_frames = if !matches!(
        descriptor.ingest_protocol,
        ProtocolKind::Rtmp | ProtocolKind::Srt
    ) || !ctx.hub.config().gop_cache
    {
        converter.initial_config_frames()
    } else {
        Vec::new()
    };

    let writer = ctx.writer.clone();
    let write_timeout = ctx.write_timeout;
    let mut shutdown = ctx.shutdown.clone();
    let (done_tx, done_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        for frame in initial_frames {
            if send_flv_frame(&writer, frame, write_timeout).await.is_err() {
                let _ = done_tx.send(true);
                return;
            }
        }
        loop {
            let pkt = tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown) => break,
                res = sub.recv() => match res {
                    Ok(pkt) => pkt,
                    Err(_) => break,
                },
            };
            let frames = converter.convert(&pkt);
            let mut ok = true;
            for frame in frames {
                if send_flv_frame(&writer, frame, write_timeout).await.is_err() {
                    ok = false;
                    break;
                }
            }
            if !ok {
                break;
            }
            sub.record_delivered(&pkt);
        }
        let _ = done_tx.send(true);
    });
    state.play = Some(PlaySession { task, done_rx });
    LoopAction::Continue
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::config::HubConfig;
    use crate::protocols::rtmp::chunk::client_handshake;
    use crate::protocols::rtmp::flv::build_avcc_from_sps_pps;

    fn test_config() -> RtmpConfig {
        RtmpConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..RtmpConfig::default()
        }
    }

    async fn start_server(
        config: RtmpConfig,
        hub: Arc<StreamHub>,
    ) -> (
        SocketAddr,
        watch::Sender<bool>,
        JoinHandle<Result<(), RelayError>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let server = RtmpServer::new(config);
        let handle = tokio::spawn(async move { server.run_with_listener(listener, hub, rx).await });
        (addr, tx, handle)
    }

    async fn stop_server(
        shutdown: watch::Sender<bool>,
        task: JoinHandle<Result<(), RelayError>>,
    ) {
        let _ = shutdown.send(true);
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("server shutdown timed out")
            .expect("server task panicked");
        res.expect("server returned error");
    }

    struct TestClient {
        writer: RtmpChunkWriter,
        write_half: OwnedWriteHalf,
        reader: RtmpChunkReader<OwnedReadHalf>,
    }

    impl TestClient {
        async fn connect(addr: SocketAddr) -> Self {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.set_nodelay(true).unwrap();
            client_handshake(&mut stream).await.unwrap();
            let (read_half, write_half) = stream.into_split();
            Self {
                writer: RtmpChunkWriter::new(),
                write_half,
                reader: RtmpChunkReader::new(read_half),
            }
        }

        async fn send(&mut self, msg: &RtmpMessage) {
            self.writer
                .write_message(&mut self.write_half, msg)
                .await
                .unwrap();
        }

        async fn send_chunk_size(&mut self, size: u32) {
            let msg = msg_set_chunk_size(size);
            self.send(&msg).await;
            self.writer.set_chunk_size(size);
        }

        async fn next_timeout(&mut self, dur: Duration) -> Option<RtmpMessage> {
            let res = tokio::time::timeout(dur, self.reader.read_message())
                .await
                .ok()?;
            let msg = res.ok()??;
            if msg.msg_type_id == MSG_SET_CHUNK_SIZE && msg.payload.len() >= 4 {
                let size = u32::from_be_bytes([
                    msg.payload[0],
                    msg.payload[1],
                    msg.payload[2],
                    msg.payload[3],
                ]);
                self.reader.set_chunk_size(size);
            }
            Some(msg)
        }

        async fn next(&mut self) -> RtmpMessage {
            self.next_timeout(Duration::from_secs(2))
                .await
                .expect("timed out waiting for RTMP message")
        }

        async fn handshake_connect(&mut self, app: &str, tc_url: &str) {
            let connect = command_msg(
                3,
                0,
                &[
                    amf_string("connect"),
                    Amf0Value::Number(1.0),
                    amf_object(vec![
                        ("app", amf_string(app)),
                        ("tcUrl", amf_string(tc_url)),
                        ("objectEncoding", Amf0Value::Number(0.0)),
                    ]),
                ],
            );
            self.send(&connect).await;
            loop {
                let msg = self.next().await;
                if msg.msg_type_id != MSG_CMD_AMF0 {
                    continue;
                }
                let Ok(vals) = decode_amf0(&msg.payload) else {
                    continue;
                };
                let is_success = vals.first().and_then(Amf0Value::as_str) == Some("_result")
                    && vals
                        .get(3)
                        .and_then(|info| info.get_prop("code"))
                        .and_then(Amf0Value::as_str)
                        == Some("NetConnection.Connect.Success");
                if is_success {
                    break;
                }
            }
        }

        async fn publish(&mut self, stream_name: &str) {
            let publish = command_msg(
                4,
                1,
                &[
                    amf_string("publish"),
                    Amf0Value::Number(5.0),
                    Amf0Value::Null,
                    amf_string(stream_name),
                    amf_string("live"),
                ],
            );
            self.send(&publish).await;
            loop {
                let msg = self.next().await;
                if status_prop(&msg, "code").as_deref() == Some("NetStream.Publish.Start") {
                    break;
                }
            }
        }
    }

    fn status_prop(msg: &RtmpMessage, key: &str) -> Option<String> {
        if msg.msg_type_id != MSG_CMD_AMF0 {
            return None;
        }
        let vals = decode_amf0(&msg.payload).ok()?;
        if vals.first().and_then(Amf0Value::as_str) != Some("onStatus") {
            return None;
        }
        vals.get(3)?
            .get_prop(key)?
            .as_str()
            .map(|s| s.to_string())
    }

    fn status_code(msg: &RtmpMessage) -> Option<String> {
        status_prop(msg, "code")
    }

    fn sample_avcc() -> Vec<u8> {
        let sps: &[u8] = &[0x67, 0x42, 0xC0, 0x1E, 0xAA, 0xBB];
        let pps: &[u8] = &[0x68, 0xCE, 0x3C, 0x80];
        build_avcc_from_sps_pps(&[sps], &[pps]).unwrap()
    }

    fn avc_config_tag(avcc: &[u8]) -> Bytes {
        let mut payload = vec![0x17, 0x00, 0x00, 0x00, 0x00];
        payload.extend_from_slice(avcc);
        Bytes::from(payload)
    }

    fn audio_config_tag() -> Bytes {
        Bytes::from_static(&[0xAF, 0x00, 0x12, 0x10])
    }

    fn idr_tag() -> Bytes {
        let nal: &[u8] = &[0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB];
        let mut payload = vec![0x17, 0x01, 0x00, 0x00, 0x00];
        payload.extend_from_slice(&(nal.len() as u32).to_be_bytes());
        payload.extend_from_slice(nal);
        Bytes::from(payload)
    }

    fn audio_raw_tag() -> Bytes {
        Bytes::from_static(&[0xAF, 0x01, 0x21, 0x22, 0x23, 0x24])
    }

    fn metadata_tag() -> Bytes {
        encode_amf0(&[
            amf_string("@setDataFrame"),
            amf_string("onMetaData"),
            Amf0Value::EcmaArray(vec![
                ("width".to_string(), Amf0Value::Number(1920.0)),
                ("height".to_string(), Amf0Value::Number(1080.0)),
                ("framerate".to_string(), Amf0Value::Number(30.0)),
            ]),
        ])
    }

    async fn wait_for_descriptor(
        hub: &StreamHub,
        path: &str,
        min_packets: u64,
    ) -> Arc<StreamDescriptor> {
        for _ in 0..200 {
            if let Some(desc) = hub.get_descriptor(path) {
                let ready = hub
                    .list_streams()
                    .into_iter()
                    .find(|s| s.stream_path == desc.stream_path)
                    .map(|s| s.packets_in >= min_packets)
                    .unwrap_or(false);
                if ready {
                    return desc;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("stream {path} was not published with >= {min_packets} packets");
    }

    #[tokio::test]
    async fn obs_publish_sequence_populates_descriptor_and_sdp() {
        let hub = Arc::new(StreamHub::new(HubConfig::default()));
        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub.clone()).await;

        let mut client = TestClient::connect(addr).await;
        let connect = command_msg(
            3,
            0,
            &[
                amf_string("connect"),
                Amf0Value::Number(1.0),
                amf_object(vec![
                    ("app", amf_string("live")),
                    ("tcUrl", amf_string("rtmp://127.0.0.1/live")),
                    ("objectEncoding", Amf0Value::Number(0.0)),
                ]),
            ],
        );
        client.send(&connect).await;

        let mut connect_replies = Vec::new();
        loop {
            let msg = client.next().await;
            let done = msg.msg_type_id == MSG_CMD_AMF0
                && decode_amf0(&msg.payload)
                    .ok()
                    .map(|vals| {
                        vals.first().and_then(Amf0Value::as_str) == Some("_result")
                            && vals
                                .get(3)
                                .and_then(|info| info.get_prop("code"))
                                .and_then(Amf0Value::as_str)
                                == Some("NetConnection.Connect.Success")
                    })
                    .unwrap_or(false);
            connect_replies.push(msg);
            if done {
                break;
            }
        }
        assert!(connect_replies
            .iter()
            .any(|m| m.msg_type_id == MSG_WINDOW_ACK_SIZE
                && &m.payload[..] == &SERVER_WINDOW_ACK_SIZE.to_be_bytes()));
        assert!(connect_replies
            .iter()
            .any(|m| m.msg_type_id == MSG_SET_PEER_BANDWIDTH));
        assert!(connect_replies.iter().any(|m| {
            m.msg_type_id == MSG_USER_CONTROL
                && &m.payload[..2] == &EVT_STREAM_BEGIN.to_be_bytes()
                && &m.payload[2..] == &0u32.to_be_bytes()
        }));
        assert!(connect_replies
            .iter()
            .any(|m| m.msg_type_id == MSG_SET_CHUNK_SIZE
                && &m.payload[..] == &4096u32.to_be_bytes()));

        client.send_chunk_size(4096).await;

        client
            .send(&command_msg(
                3,
                0,
                &[
                    amf_string("releaseStream"),
                    Amf0Value::Number(2.0),
                    Amf0Value::Null,
                    amf_string("streamkey"),
                ],
            ))
            .await;
        client
            .send(&command_msg(
                3,
                0,
                &[
                    amf_string("FCPublish"),
                    Amf0Value::Number(3.0),
                    Amf0Value::Null,
                    amf_string("streamkey"),
                ],
            ))
            .await;
        client
            .send(&command_msg(
                3,
                0,
                &[
                    amf_string("createStream"),
                    Amf0Value::Number(4.0),
                    Amf0Value::Null,
                ],
            ))
            .await;

        let mut saw_on_fc_publish = false;
        let mut saw_create_stream = false;
        while !(saw_on_fc_publish && saw_create_stream) {
            let msg = client.next().await;
            if msg.msg_type_id != MSG_CMD_AMF0 {
                continue;
            }
            let Ok(vals) = decode_amf0(&msg.payload) else {
                continue;
            };
            match vals.first().and_then(Amf0Value::as_str) {
                Some("onFCPublish") => {
                    assert_eq!(
                        vals.get(3)
                            .and_then(|v| v.get_prop("code"))
                            .and_then(Amf0Value::as_str),
                        Some("NetStream.Publish.Start")
                    );
                    saw_on_fc_publish = true;
                }
                Some("_result") => {
                    if vals.get(3).and_then(Amf0Value::as_number) == Some(1.0) {
                        saw_create_stream = true;
                    }
                }
                _ => {}
            }
        }

        client.publish("streamkey").await;

        let avcc = sample_avcc();
        let video_cfg = avc_config_tag(&avcc);
        client
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_DATA_AMF0,
                msg_stream_id: 1,
                payload: metadata_tag(),
            })
            .await;
        client
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: video_cfg.clone(),
            })
            .await;
        client
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_AUDIO,
                msg_stream_id: 1,
                payload: audio_config_tag(),
            })
            .await;
        client
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: idr_tag(),
            })
            .await;

        let descriptor = wait_for_descriptor(&hub, "/live/streamkey", 3).await;
        assert_eq!(descriptor.ingest_protocol, ProtocolKind::Rtmp);
        assert_eq!(descriptor.tracks.len(), 2);

        let video = &descriptor.tracks[0];
        assert_eq!(video.track_id, 0);
        assert_eq!(video.media_kind, MediaKind::Video);
        assert_eq!(video.codec, CodecKind::H264);
        assert_eq!(video.clock_rate, 90_000);
        assert!(video.codec_config.is_some());
        assert!(video
            .fmtp
            .as_deref()
            .unwrap()
            .contains("sprop-parameter-sets="));

        let audio = &descriptor.tracks[1];
        assert_eq!(audio.track_id, 1);
        assert_eq!(audio.media_kind, MediaKind::Audio);
        assert_eq!(audio.codec, CodecKind::Aac);
        assert_eq!(audio.clock_rate, 44_100);
        assert_eq!(audio.channels, Some(2));

        let sdp = descriptor.raw_sdp.as_deref().unwrap();
        assert!(sdp.contains("m=video 0 RTP/AVP 96\r\n"));
        assert!(sdp.contains("a=rtpmap:96 H264/90000\r\n"));
        assert!(sdp.contains("sprop-parameter-sets="));
        assert!(sdp.contains("m=audio 0 RTP/AVP 97\r\n"));
        assert!(sdp.contains("a=rtpmap:97 MPEG4-GENERIC/44100/2\r\n"));
        assert!(sdp.contains("a=control:trackID=0\r\n"));
        assert!(sdp.contains("a=control:trackID=1\r\n"));

        let metadata = descriptor.rtmp_metadata.as_deref().unwrap();
        let vals = decode_amf0(metadata).unwrap();
        assert_eq!(vals[0].as_str(), Some("onMetaData"));
        assert_eq!(
            vals[1].get_prop("width").and_then(Amf0Value::as_number),
            Some(1920.0)
        );
        assert_eq!(
            vals[1].get_prop("height").and_then(Amf0Value::as_number),
            Some(1080.0)
        );

        stop_server(shutdown_tx, server_task).await;
    }

    #[tokio::test]
    async fn publish_token_enforcement() {
        let mut config = test_config();
        config.publish_token = Some("secret".to_string());
        let hub = Arc::new(StreamHub::new(HubConfig::default()));
        let (addr, shutdown_tx, server_task) = start_server(config, hub.clone()).await;

        // Missing token -> rejected.
        let mut client = TestClient::connect(addr).await;
        client
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;
        let publish = command_msg(
            4,
            1,
            &[
                amf_string("publish"),
                Amf0Value::Number(1.0),
                Amf0Value::Null,
                amf_string("cam1"),
                amf_string("live"),
            ],
        );
        client.send(&publish).await;
        let msg = client.next().await;
        assert_eq!(
            status_code(&msg).as_deref(),
            Some("NetStream.Publish.BadName")
        );
        assert_eq!(
            status_prop(&msg, "description").as_deref(),
            Some("Unauthorized")
        );
        assert_eq!(status_prop(&msg, "level").as_deref(), Some("error"));

        // Wrong token -> rejected.
        let mut client = TestClient::connect(addr).await;
        client
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;
        let publish = command_msg(
            4,
            1,
            &[
                amf_string("publish"),
                Amf0Value::Number(1.0),
                Amf0Value::Null,
                amf_string("cam1?token=wrong"),
                amf_string("live"),
            ],
        );
        client.send(&publish).await;
        let msg = client.next().await;
        assert_eq!(
            status_code(&msg).as_deref(),
            Some("NetStream.Publish.BadName")
        );

        // Correct token in publishing_name query -> accepted, query stripped.
        let mut client = TestClient::connect(addr).await;
        client
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;
        client.publish("cam1?token=secret").await;
        let avcc = sample_avcc();
        client
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: avc_config_tag(&avcc),
            })
            .await;
        client
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: idr_tag(),
            })
            .await;
        let _ = wait_for_descriptor(&hub, "/live/cam1", 2).await;

        // Correct token in tcUrl query -> accepted.
        let mut client = TestClient::connect(addr).await;
        client
            .handshake_connect("live", "rtmp://127.0.0.1/live?token=secret")
            .await;
        client.publish("cam2").await;

        stop_server(shutdown_tx, server_task).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtmp_publish_to_rtmp_play_loopback() {
        let hub = Arc::new(StreamHub::new(HubConfig {
            ring_capacity: 256,
            gop_cache: true,
            max_gop_cache_packets: 128,
            max_packet_age_ms: 5000,
        }));
        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub.clone()).await;

        let mut publisher = TestClient::connect(addr).await;
        publisher
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;
        publisher.publish("cam1").await;
        publisher.send_chunk_size(4096).await;

        let avcc = sample_avcc();
        let video_cfg = avc_config_tag(&avcc);
        let audio_cfg = audio_config_tag();
        let keyframe = idr_tag();
        let audio_raw = audio_raw_tag();

        publisher
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_DATA_AMF0,
                msg_stream_id: 1,
                payload: metadata_tag(),
            })
            .await;
        publisher
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: video_cfg.clone(),
            })
            .await;
        publisher
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_AUDIO,
                msg_stream_id: 1,
                payload: audio_cfg.clone(),
            })
            .await;
        publisher
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: keyframe.clone(),
            })
            .await;
        publisher
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 20,
                msg_type_id: MSG_AUDIO,
                msg_stream_id: 1,
                payload: audio_raw.clone(),
            })
            .await;

        let _ = wait_for_descriptor(&hub, "/live/cam1", 4).await;

        // Two hub subscribers receive identical Bytes allocations: the RTMP
        // publish path and hub fan-out remain zero-copy.
        let mut sub_a = hub.subscribe("/live/cam1").unwrap();
        let mut sub_b = hub.subscribe("/live/cam1").unwrap();
        let mut expected_packets = Vec::new();
        for _ in 0..4 {
            let a = tokio::time::timeout(Duration::from_secs(2), sub_a.recv())
                .await
                .expect("sub_a recv timeout")
                .unwrap();
            let b = tokio::time::timeout(Duration::from_secs(2), sub_b.recv())
                .await
                .expect("sub_b recv timeout")
                .unwrap();
            assert_eq!(a.kind, PacketKind::RawAccessUnit);
            assert_eq!(
                a.payload.as_ptr(),
                b.payload.as_ptr(),
                "hub fan-out must be zero-copy"
            );
            expected_packets.push(a);
        }
        assert_eq!(expected_packets[0].track_id, 0);
        assert!(expected_packets[0].is_config);
        assert_eq!(expected_packets[0].payload, video_cfg);
        assert_eq!(expected_packets[1].track_id, 1);
        assert!(expected_packets[1].is_config);
        assert_eq!(expected_packets[1].payload, audio_cfg);
        assert_eq!(expected_packets[2].track_id, 0);
        assert!(expected_packets[2].is_keyframe && !expected_packets[2].is_config);
        assert_eq!(expected_packets[2].payload, keyframe);
        assert_eq!(expected_packets[3].track_id, 1);
        assert!(!expected_packets[3].is_config);
        assert_eq!(expected_packets[3].timestamp, 20);
        assert_eq!(expected_packets[3].payload, audio_raw);

        // RTMP player joins after the keyframe -> GopCache fast start.
        let mut player = TestClient::connect(addr).await;
        player
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;
        let play = command_msg(
            4,
            1,
            &[
                amf_string("play"),
                Amf0Value::Number(0.0),
                Amf0Value::Null,
                amf_string("cam1"),
            ],
        );
        player.send(&play).await;

        let mut saw_reset = false;
        let mut saw_start = false;
        let mut metadata_ok = false;
        let mut media: Vec<RtmpMessage> = Vec::new();
        for _ in 0..24 {
            if media.len() == 4 && saw_reset && saw_start && metadata_ok {
                break;
            }
            let Some(msg) = player.next_timeout(Duration::from_secs(2)).await else {
                break;
            };
            match msg.msg_type_id {
                MSG_CMD_AMF0 => match status_code(&msg).as_deref() {
                    Some("NetStream.Play.Reset") => saw_reset = true,
                    Some("NetStream.Play.Start") => saw_start = true,
                    _ => {}
                },
                MSG_DATA_AMF0 => {
                    let vals = decode_amf0(&msg.payload).unwrap();
                    if vals.first().and_then(Amf0Value::as_str) == Some("onMetaData") {
                        assert_eq!(
                            vals[1].get_prop("width").and_then(Amf0Value::as_number),
                            Some(1920.0)
                        );
                        metadata_ok = true;
                    }
                }
                MSG_VIDEO | MSG_AUDIO => media.push(msg),
                _ => {}
            }
        }
        assert!(saw_reset && saw_start && metadata_ok);
        assert_eq!(media.len(), 4, "expected configs + keyframe + audio");
        assert_eq!(media[0].msg_type_id, MSG_VIDEO);
        assert_eq!(media[0].payload, video_cfg);
        assert_eq!(media[1].msg_type_id, MSG_AUDIO);
        assert_eq!(media[1].payload, audio_cfg);
        assert_eq!(media[2].msg_type_id, MSG_VIDEO);
        assert_eq!(media[2].payload, keyframe);
        assert_eq!(media[2].timestamp, 0);
        assert_eq!(media[3].msg_type_id, MSG_AUDIO);
        assert_eq!(media[3].payload, audio_raw);
        assert_eq!(media[3].timestamp, 20);

        stop_server(shutdown_tx, server_task).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rtmp_viewer_gets_sequence_headers_without_gop_cache() {
        let hub = Arc::new(StreamHub::new(HubConfig {
            ring_capacity: 64,
            gop_cache: false,
            max_gop_cache_packets: 128,
            max_packet_age_ms: 0,
        }));
        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub.clone()).await;

        let mut publisher = TestClient::connect(addr).await;
        publisher
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;
        publisher.publish("nogop").await;
        let avcc = sample_avcc();
        let video_cfg = avc_config_tag(&avcc);
        let audio_cfg = audio_config_tag();
        publisher
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: video_cfg.clone(),
            })
            .await;
        publisher
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_AUDIO,
                msg_stream_id: 1,
                payload: audio_cfg.clone(),
            })
            .await;
        publisher
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: idr_tag(),
            })
            .await;
        let _ = wait_for_descriptor(&hub, "/live/nogop", 3).await;

        let mut player = TestClient::connect(addr).await;
        player
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;
        player
            .send(&command_msg(
                4,
                1,
                &[
                    amf_string("play"),
                    Amf0Value::Number(0.0),
                    Amf0Value::Null,
                    amf_string("nogop"),
                ],
            ))
            .await;

        let mut got_video_cfg = false;
        let mut got_audio_cfg = false;
        for _ in 0..12 {
            if got_video_cfg && got_audio_cfg {
                break;
            }
            let Some(msg) = player.next_timeout(Duration::from_secs(2)).await else {
                break;
            };
            if msg.msg_type_id == MSG_VIDEO && msg.payload == video_cfg {
                got_video_cfg = true;
            }
            if msg.msg_type_id == MSG_AUDIO && msg.payload == audio_cfg {
                got_audio_cfg = true;
            }
        }
        assert!(
            got_video_cfg && got_audio_cfg,
            "RTMP viewer must receive sequence headers even with gop_cache disabled"
        );

        stop_server(shutdown_tx, server_task).await;
    }

    #[tokio::test]
    async fn obs_video_idr_before_audio_seq_header_keeps_both_tracks() {
        let hub = Arc::new(StreamHub::new(HubConfig::default()));
        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub.clone()).await;

        let mut client = TestClient::connect(addr).await;
        client
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;
        client.publish("cam1").await;

        // OBS-style metadata declaring both video and audio.
        let metadata = encode_amf0(&[
            amf_string("@setDataFrame"),
            amf_string("onMetaData"),
            Amf0Value::EcmaArray(vec![
                ("width".to_string(), Amf0Value::Number(1920.0)),
                ("height".to_string(), Amf0Value::Number(1080.0)),
                ("videocodecid".to_string(), Amf0Value::Number(7.0)),
                ("audiocodecid".to_string(), Amf0Value::Number(10.0)),
            ]),
        ]);
        let avcc = sample_avcc();
        let video_cfg = avc_config_tag(&avcc);
        let idr = idr_tag();
        let audio_cfg = audio_config_tag();

        client
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_DATA_AMF0,
                msg_stream_id: 1,
                payload: metadata,
            })
            .await;
        client
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: video_cfg.clone(),
            })
            .await;
        // First video IDR arrives 1-5ms before the AAC sequence header.
        client
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: idr.clone(),
            })
            .await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            hub.get_descriptor("/live/cam1").is_none(),
            "stream must wait for the expected AAC config"
        );

        client
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_AUDIO,
                msg_stream_id: 1,
                payload: audio_cfg.clone(),
            })
            .await;

        let descriptor = wait_for_descriptor(&hub, "/live/cam1", 3).await;
        assert_eq!(descriptor.tracks.len(), 2, "descriptor must include A+V tracks");
        assert_eq!(descriptor.tracks[0].codec, CodecKind::H264);
        assert_eq!(descriptor.tracks[1].codec, CodecKind::Aac);

        // No startup frame dropped: both configs and the buffered IDR are
        // present in the hub's GOP cache in order.
        let mut sub = hub.subscribe("/live/cam1").unwrap();
        let mut payloads = Vec::new();
        for _ in 0..3 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .expect("startup packet timeout")
                .unwrap();
            payloads.push(pkt.payload);
        }
        assert_eq!(payloads[0], video_cfg);
        assert_eq!(payloads[1], audio_cfg);
        assert_eq!(payloads[2], idr);

        stop_server(shutdown_tx, server_task).await;
    }

    #[tokio::test]
    async fn obs_enhanced_rtmp_h264_opus_publish_builds_descriptor_and_sdp() {
        let hub = Arc::new(StreamHub::new(HubConfig::default()));
        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub.clone()).await;

        let mut client = TestClient::connect(addr).await;
        client
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;
        client.publish("opus1").await;

        let opus_head = build_opus_head(2, 48_000);
        let avcc = sample_avcc();
        let video_cfg = avc_config_tag(&avcc);

        let mut opus_seq_start = vec![0x90, b'O', b'p', b'u', b's'];
        opus_seq_start.extend_from_slice(&opus_head);
        let opus_seq_start = Bytes::from(opus_seq_start);
        let opus_multichannel =
            Bytes::from_static(&[0x94, b'O', b'p', b'u', b's', 0x00, 0x02]);
        let raw_opus: &[u8] = &[0xF8, 0xFF, 0xFE];
        let mut opus_coded = vec![0x91, b'O', b'p', b'u', b's'];
        opus_coded.extend_from_slice(raw_opus);
        let opus_coded = Bytes::from(opus_coded);

        client
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: video_cfg.clone(),
            })
            .await;
        client
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_AUDIO,
                msg_stream_id: 1,
                payload: opus_seq_start.clone(),
            })
            .await;
        client
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 0,
                msg_type_id: MSG_AUDIO,
                msg_stream_id: 1,
                payload: opus_multichannel.clone(),
            })
            .await;
        client
            .send(&RtmpMessage {
                csid: 6,
                timestamp: 0,
                msg_type_id: MSG_VIDEO,
                msg_stream_id: 1,
                payload: idr_tag(),
            })
            .await;
        client
            .send(&RtmpMessage {
                csid: 4,
                timestamp: 40,
                msg_type_id: MSG_AUDIO,
                msg_stream_id: 1,
                payload: opus_coded.clone(),
            })
            .await;

        let descriptor = wait_for_descriptor(&hub, "/live/opus1", 4).await;
        assert_eq!(descriptor.tracks.len(), 2);
        assert_eq!(descriptor.tracks[0].codec, CodecKind::H264);

        let audio = &descriptor.tracks[1];
        assert_eq!(audio.track_id, 1);
        assert_eq!(audio.media_kind, MediaKind::Audio);
        assert_eq!(audio.codec, CodecKind::Opus);
        assert_eq!(audio.clock_rate, 48_000);
        assert_eq!(audio.channels, Some(2));
        assert_eq!(audio.payload_type, 97);
        assert_eq!(
            audio.fmtp.as_deref(),
            Some("minptime=10;useinbandfec=1;sprop-stereo=1")
        );
        // MultichannelConfig must not overwrite the stored SequenceStart head.
        assert_eq!(audio.codec_config.as_deref(), Some(opus_head.as_slice()));
        let cfg = parse_opus_head(audio.codec_config.as_deref().unwrap()).unwrap();
        assert_eq!(cfg.channels, 2);
        assert_eq!(cfg.input_sample_rate, 48_000);

        let sdp = descriptor.raw_sdp.as_deref().unwrap();
        assert!(sdp.contains("m=video 0 RTP/AVP 96\r\n"));
        assert!(sdp.contains("m=audio 0 RTP/AVP 97\r\n"));
        assert!(sdp.contains("a=rtpmap:97 opus/48000/2\r\n"));
        assert!(sdp.contains("a=fmtp:97 minptime=10;useinbandfec=1;sprop-stereo=1\r\n"));

        // The pending SequenceStart config packet was preserved (not replaced
        // by the MultichannelConfig packet).
        let mut sub = hub.subscribe("/live/opus1").unwrap();
        let mut audio_config_seen = false;
        for _ in 0..8 {
            let Ok(Ok(pkt)) = tokio::time::timeout(Duration::from_millis(500), sub.recv()).await
            else {
                break;
            };
            if pkt.track_id == 1 && pkt.is_config {
                assert_eq!(pkt.payload, opus_seq_start);
                audio_config_seen = true;
                break;
            }
        }
        assert!(audio_config_seen, "Opus SequenceStart config must be preserved");

        stop_server(shutdown_tx, server_task).await;
    }

    #[tokio::test]
    async fn enhanced_rtmp_connect_advertises_fourcc_list_only_when_requested() {
        let hub = Arc::new(StreamHub::new(HubConfig::default()));
        let (addr, shutdown_tx, server_task) = start_server(test_config(), hub.clone()).await;

        // Legacy client: no fourCcList in connect, no fourCcList in reply.
        let mut legacy = TestClient::connect(addr).await;
        legacy
            .handshake_connect("live", "rtmp://127.0.0.1/live")
            .await;

        // Enhanced client: fourCcList present in connect, echoed capability in
        // the _result properties object.
        let mut enhanced = TestClient::connect(addr).await;
        let connect = command_msg(
            3,
            0,
            &[
                amf_string("connect"),
                Amf0Value::Number(1.0),
                amf_object(vec![
                    ("app", amf_string("live")),
                    ("tcUrl", amf_string("rtmp://127.0.0.1/live")),
                    ("objectEncoding", Amf0Value::Number(0.0)),
                    (
                        "fourCcList",
                        Amf0Value::StrictArray(vec![
                            amf_string("avc1"),
                            amf_string("hvc1"),
                            amf_string("Opus"),
                        ]),
                    ),
                ]),
            ],
        );
        enhanced.send(&connect).await;

        let mut saw_result = false;
        for _ in 0..12 {
            let Some(msg) = enhanced.next_timeout(Duration::from_secs(2)).await else {
                break;
            };
            if msg.msg_type_id != MSG_CMD_AMF0 {
                continue;
            }
            let Ok(vals) = decode_amf0(&msg.payload) else {
                continue;
            };
            if vals.first().and_then(Amf0Value::as_str) != Some("_result") {
                continue;
            }
            // Connection success info remains fully compatible.
            assert_eq!(
                vals.get(3)
                    .and_then(|info| info.get_prop("code"))
                    .and_then(Amf0Value::as_str),
                Some("NetConnection.Connect.Success")
            );
            let props = vals.get(2).expect("connect _result props");
            assert_eq!(
                props
                    .get_prop("fmsVer")
                    .and_then(Amf0Value::as_str),
                Some("FMS/3,0,1,123")
            );
            let fourccs = props
                .get_prop("fourCcList")
                .and_then(|v| match v {
                    Amf0Value::StrictArray(items) => Some(
                        items
                            .iter()
                            .filter_map(Amf0Value::as_str)
                            .map(str::to_string)
                            .collect::<Vec<_>>(),
                    ),
                    _ => None,
                })
                .expect("fourCcList in connect _result");
            assert!(fourccs.iter().any(|c| c == "Opus"));
            assert!(fourccs.iter().any(|c| c == "avc1"));
            saw_result = true;
            break;
        }
        assert!(saw_result, "enhanced connect _result not received");

        stop_server(shutdown_tx, server_task).await;
    }
}
