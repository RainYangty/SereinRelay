//! Pure-Rust SRT (HSv5) server implementing [`IngestServer`].
//!
//! A single UDP socket multiplexes every SRT session by socket ID. The server
//! handles the HSv5 Induction + Conclusion handshake (listener side), tracks
//! pending cookies per peer, and spawns one publisher (ingest) or viewer
//! (egress) task per accepted session:
//!
//! - **Publisher sessions**: low-latency ARQ receiver with reorder buffer,
//!   immediate NAKs, periodic ACK, live TLPKTDROP, `TsDemuxer` -> [`StreamHub`].
//! - **Viewer sessions**: [`StreamHub`] -> `RtpToFlvConverter` -> `TsMuxer` ->
//!   1316-byte SRT data packets with a retransmission ring, ACKACK, KEEPALIVE
//!   and SHUTDOWN.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use super::mpegts::{TsDemuxer, TsEvent, TsMuxer, TS_PACKET_SIZE};
use super::packet::{
    parse_stream_id, seq_add, seq_diff, seq_next, SrtAck, SrtDataPacket, SrtHandshake,
    SrtHsExtension, SrtNak, SrtPacket, SrtStreamMode, HS_EXT_HSREQ,
    HS_REJ_BADSECRET, HS_REJ_NOTFOUND, HS_REJ_PEER, HS_TYPE_CONCLUSION, HS_TYPE_INDUCTION,
    SEQ_MASK, SRT_LIVE_FLAGS, SRT_MAGIC, SRT_VERSION_1_4_1,
};
use crate::config::SrtConfig;
use crate::core::hub::{HubError, PublishHandle, StreamHub, SubscribeError, SubscribeHandle};
use crate::core::media::{
    CodecKind, MediaKind, MediaPacket, PacketKind, ProtocolKind, StreamDescriptor, TrackInfo,
};
use crate::core::protocol::{BoxFuture, IngestServer, RelayError};
use crate::protocols::rtmp::bridge::RtpToFlvConverter;
use crate::protocols::rtmp::flv::{
    build_opus_head, track_info_from_aac_asc, track_info_from_avcc, track_info_from_hvcc,
    track_info_from_opus_head,
};
use crate::protocols::rtsp::sdp::synthesize_sdp;

/// Grace period for collecting startup config/metadata before registering the
/// stream even when no complete A+V config pair has arrived yet.
const STARTUP_CONFIG_TIMEOUT: Duration = Duration::from_millis(150);
/// Maximum number of media frames buffered while waiting for startup configs.
const MAX_PENDING_STARTUP_FRAMES: usize = 64;
/// ARQ / ACK / TLPKTDROP periodic timer interval.
const ARQ_TICK: Duration = Duration::from_millis(10);
/// Idle keepalive interval for egress sessions.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);
/// Reorder window (packets ahead of `next_expected`).
const REORDER_WINDOW: i64 = 8192;
/// Number of sent data packets retained for NAK retransmission.
const SENDER_RING_CAPACITY: usize = 2048;
/// Server secret mixed into deterministic Induction cookies.
const COOKIE_SECRET: u32 = 0x5EED_1A7E;
/// First sequentially allocated server socket ID (non-zero seed).
const SERVER_SOCKET_ID_SEED: u32 = 0x0000_1000;
/// Pending Induction cookie lifetime.
const COOKIE_LIFETIME: Duration = Duration::from_secs(30);

/// Tune UDP socket buffers via `socket2`.
pub(crate) fn tune_udp_socket(socket: &UdpSocket, config: &SrtConfig) {
    let sock = socket2::SockRef::from(socket);
    if let Some(bytes) = config.socket_recv_buf_bytes {
        let _ = sock.set_recv_buffer_size(bytes);
    }
    if let Some(bytes) = config.socket_send_buf_bytes {
        let _ = sock.set_send_buffer_size(bytes);
    }
}

/// SRT server implementing [`IngestServer`].
pub struct SrtServer {
    config: SrtConfig,
}

impl SrtServer {
    /// Create a server with the given SRT configuration.
    pub fn new(config: SrtConfig) -> Self {
        Self { config }
    }

    /// Effective server configuration.
    pub fn config(&self) -> &SrtConfig {
        &self.config
    }

    /// Serve on an already-bound UDP socket until `shutdown` flips to `true`.
    pub async fn run_with_socket(
        &self,
        socket: UdpSocket,
        hub: Arc<StreamHub>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), RelayError> {
        tune_udp_socket(&socket, &self.config);
        let socket = Arc::new(socket);
        let shared = Arc::new(ServerShared {
            socket: socket.clone(),
            config: self.config.clone(),
            hub,
            state: Mutex::new(ServerState {
                next_socket_id: SERVER_SOCKET_ID_SEED,
                cookies: HashMap::new(),
                sessions_by_id: HashMap::new(),
                session_keys: HashMap::new(),
                conclusion_replies: HashMap::new(),
            }),
        });

        let mut tasks: JoinSet<()> = JoinSet::new();
        let mut buf = vec![0u8; 65536];
        let mut cookie_tick = tokio::time::interval(Duration::from_secs(1));
        cookie_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let mut shutdown_wait = shutdown.clone();
            tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_wait) => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                _ = cookie_tick.tick() => shared.expire_cookies(),
                res = socket.recv_from(&mut buf) => {
                    match res {
                        Ok((n, peer)) => {
                            let data = Bytes::copy_from_slice(&buf[..n]);
                            let Ok(packet) = SrtPacket::decode(data) else {
                                continue;
                            };
                            match packet {
                                SrtPacket::Handshake(hs) => {
                                    shared
                                        .handle_handshake(peer, hs, &mut tasks, &shutdown)
                                        .await;
                                }
                                other => shared.dispatch(other),
                            }
                        }
                        Err(err) => {
                            if matches!(err.kind(), std::io::ErrorKind::Interrupted) {
                                continue;
                            }
                            warn!(error = %err, "srt udp recv failed");
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            }
        }

        // Give running sessions a short grace period to observe shutdown and
        // emit SRT SHUTDOWN packets before aborting any stragglers.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        while !tasks.is_empty() {
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

impl IngestServer for SrtServer {
    fn protocol(&self) -> ProtocolKind {
        ProtocolKind::Srt
    }

    fn run(
        &self,
        hub: Arc<StreamHub>,
        shutdown: watch::Receiver<bool>,
    ) -> BoxFuture<'_, Result<(), RelayError>> {
        Box::pin(async move {
            let socket = UdpSocket::bind(&self.config.listen_addr)
                .await
                .map_err(RelayError::Io)?;
            self.run_with_socket(socket, hub, shutdown).await
        })
    }
}

// ---------------------------------------------------------------------------
// Shared server state / handshake dispatch
// ---------------------------------------------------------------------------

struct CookieState {
    cookie: u32,
    issued: Instant,
}

struct ServerState {
    next_socket_id: u32,
    cookies: HashMap<SocketAddr, CookieState>,
    sessions_by_id: HashMap<u32, mpsc::Sender<SrtPacket>>,
    session_keys: HashMap<(SocketAddr, u32), u32>,
    conclusion_replies: HashMap<(SocketAddr, u32), Bytes>,
}

struct ServerShared {
    socket: Arc<UdpSocket>,
    config: SrtConfig,
    hub: Arc<StreamHub>,
    state: Mutex<ServerState>,
}

impl ServerShared {
    fn expire_cookies(&self) {
        let mut state = self.state.lock();
        state
            .cookies
            .retain(|_, cookie| cookie.issued.elapsed() < COOKIE_LIFETIME);
    }

    fn alloc_socket_id(state: &mut ServerState) -> u32 {
        loop {
            let id = state.next_socket_id;
            state.next_socket_id = state.next_socket_id.wrapping_add(1).max(1);
            if id != 0 && !state.sessions_by_id.contains_key(&id) {
                return id;
            }
        }
    }

    fn remove_session(&self, server_socket_id: u32, key: (SocketAddr, u32)) {
        let mut state = self.state.lock();
        state.sessions_by_id.remove(&server_socket_id);
        if state.session_keys.get(&key) == Some(&server_socket_id) {
            state.session_keys.remove(&key);
            state.conclusion_replies.remove(&key);
        }
    }

    fn dispatch(&self, packet: SrtPacket) {
        let dest_socket_id = match &packet {
            SrtPacket::Data(data) => data.dest_socket_id,
            SrtPacket::KeepAlive { dest_socket_id, .. }
            | SrtPacket::Ack { dest_socket_id, .. }
            | SrtPacket::AckAck { dest_socket_id, .. }
            | SrtPacket::Nak { dest_socket_id, .. }
            | SrtPacket::Shutdown { dest_socket_id, .. }
            | SrtPacket::DropReq { dest_socket_id, .. } => *dest_socket_id,
            SrtPacket::Handshake(_) => 0,
        };
        if dest_socket_id == 0 {
            return;
        }
        let sender = {
            let state = self.state.lock();
            state.sessions_by_id.get(&dest_socket_id).cloned()
        };
        if let Some(sender) = sender {
            let _ = sender.try_send(packet);
        }
    }

    async fn handle_handshake(
        self: &Arc<Self>,
        peer: SocketAddr,
        hs: SrtHandshake,
        tasks: &mut JoinSet<()>,
        shutdown: &watch::Receiver<bool>,
    ) {
        // --- Induction (request has version 4) ---------------------------
        if hs.handshake_type == HS_TYPE_INDUCTION && hs.version == 4 {
            let cookie = compute_cookie(peer, COOKIE_SECRET);
            {
                let mut state = self.state.lock();
                state.cookies.insert(
                    peer,
                    CookieState {
                        cookie,
                        issued: Instant::now(),
                    },
                );
            }
            let mut reply = SrtHandshake::live(HS_TYPE_INDUCTION);
            reply.version = 5;
            reply.encryption_field = 0;
            reply.extension_field = SRT_MAGIC;
            reply.max_packet_size = 1500;
            reply.max_flow_window_size = 8192;
            reply.srt_socket_id = 0;
            reply.syn_cookie = cookie;
            reply.dest_socket_id = hs.srt_socket_id;
            send_handshake(&self.socket, peer, &reply).await;
            return;
        }

        // --- Conclusion ---------------------------------------------------
        if hs.handshake_type != HS_TYPE_CONCLUSION || hs.version != 5 {
            return;
        }
        let caller_socket_id = hs.srt_socket_id;
        let key = (peer, caller_socket_id);

        // Idempotent retransmit of an already-accepted Conclusion.
        let existing_reply = {
            let state = self.state.lock();
            if state.session_keys.contains_key(&key) {
                state.conclusion_replies.get(&key).cloned()
            } else {
                None
            }
        };
        if let Some(reply) = existing_reply {
            let _ = self.socket.send_to(&reply, peer).await;
            return;
        }

        // Verify the Induction cookie.
        let cookie_ok = {
            let state = self.state.lock();
            state
                .cookies
                .get(&peer)
                .is_some_and(|stored| stored.cookie == hs.syn_cookie)
        };
        if !cookie_ok {
            let rejection = build_rejection(&hs, HS_REJ_BADSECRET);
            send_handshake(&self.socket, peer, &rejection).await;
            return;
        }

        let parsed = hs
            .stream_id
            .as_deref()
            .and_then(parse_stream_id)
            .or_else(|| parse_stream_id("/live/default"))
            .expect("default stream id is valid");
        let stream_path = parsed.stream_path;
        let caller_ext = hs.srt_extension.unwrap_or(SrtHsExtension {
            is_response: false,
            srt_version: SRT_VERSION_1_4_1,
            srt_flags: SRT_LIVE_FLAGS,
            recv_tsbpd_delay: 0,
            send_tsbpd_delay: 0,
        });
        let latency_ms = self
            .config
            .latency_ms
            .max(caller_ext.recv_tsbpd_delay)
            .max(caller_ext.send_tsbpd_delay)
            .clamp(20, 2000);
        let mode = match parsed.mode {
            SrtStreamMode::Publish => SrtStreamMode::Publish,
            SrtStreamMode::Request => SrtStreamMode::Request,
            SrtStreamMode::Auto => {
                if self.hub.get_descriptor(&stream_path).is_some() {
                    SrtStreamMode::Request
                } else {
                    SrtStreamMode::Publish
                }
            }
        };

        match mode {
            SrtStreamMode::Publish | SrtStreamMode::Auto => {
                if let Some(expected) = &self.config.publish_token {
                    if parsed.token.as_deref() != Some(expected.as_str()) {
                        let rejection = build_rejection(&hs, HS_REJ_BADSECRET);
                        send_handshake(&self.socket, peer, &rejection).await;
                        return;
                    }
                }
                if self.hub.get_descriptor(&stream_path).is_some() {
                    let rejection = build_rejection(&hs, HS_REJ_PEER);
                    send_handshake(&self.socket, peer, &rejection).await;
                    return;
                }
                let (tx, rx) = mpsc::channel(1024);
                let server_socket_id = {
                    let mut state = self.state.lock();
                    let id = Self::alloc_socket_id(&mut state);
                    state.sessions_by_id.insert(id, tx);
                    state.session_keys.insert(key, id);
                    id
                };
                let response = build_conclusion_response(&hs, server_socket_id, latency_ms);
                let reply_bytes = SrtPacket::Handshake(response).encode();
                {
                    let mut state = self.state.lock();
                    state.conclusion_replies.insert(key, reply_bytes.clone());
                }
                if let Err(err) = self.socket.send_to(&reply_bytes, peer).await {
                    debug!(peer = %peer, error = %err, "srt conclusion reply failed");
                    self.remove_session(server_socket_id, key);
                    return;
                }
                let shared = Arc::clone(self);
                let shutdown = shutdown.clone();
                tasks.spawn(async move {
                    run_publisher_session(
                        shared,
                        peer,
                        caller_socket_id,
                        server_socket_id,
                        stream_path,
                        latency_ms,
                        rx,
                        shutdown,
                    )
                    .await;
                });
            }
            SrtStreamMode::Request => {
                let sub = match self.hub.subscribe(&stream_path) {
                    Ok(sub) => sub,
                    Err(_) => {
                        let rejection = build_rejection(&hs, HS_REJ_NOTFOUND);
                        send_handshake(&self.socket, peer, &rejection).await;
                        return;
                    }
                };
                let (tx, rx) = mpsc::channel(1024);
                let server_socket_id = {
                    let mut state = self.state.lock();
                    let id = Self::alloc_socket_id(&mut state);
                    state.sessions_by_id.insert(id, tx);
                    state.session_keys.insert(key, id);
                    id
                };
                let response = build_conclusion_response(&hs, server_socket_id, latency_ms);
                let reply_bytes = SrtPacket::Handshake(response).encode();
                {
                    let mut state = self.state.lock();
                    state.conclusion_replies.insert(key, reply_bytes.clone());
                }
                if let Err(err) = self.socket.send_to(&reply_bytes, peer).await {
                    debug!(peer = %peer, error = %err, "srt conclusion reply failed");
                    self.remove_session(server_socket_id, key);
                    return;
                }
                let shared = Arc::clone(self);
                let shutdown = shutdown.clone();
                tasks.spawn(async move {
                    run_viewer_session(
                        shared,
                        peer,
                        caller_socket_id,
                        server_socket_id,
                        sub,
                        rx,
                        shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

fn build_conclusion_response(
    caller: &SrtHandshake,
    server_socket_id: u32,
    latency_ms: u16,
) -> SrtHandshake {
    SrtHandshake {
        version: 5,
        encryption_field: 0,
        extension_field: HS_EXT_HSREQ,
        initial_seq_num: caller.initial_seq_num,
        max_packet_size: 1500,
        max_flow_window_size: 8192,
        handshake_type: HS_TYPE_CONCLUSION,
        srt_socket_id: server_socket_id,
        syn_cookie: caller.syn_cookie,
        peer_ip: [0; 4],
        dest_socket_id: caller.srt_socket_id,
        srt_extension: Some(SrtHsExtension {
            is_response: true,
            srt_version: SRT_VERSION_1_4_1,
            srt_flags: SRT_LIVE_FLAGS,
            recv_tsbpd_delay: latency_ms,
            send_tsbpd_delay: latency_ms,
        }),
        stream_id: None,
    }
}

fn build_rejection(caller: &SrtHandshake, code: u32) -> SrtHandshake {
    SrtHandshake {
        version: 5,
        encryption_field: 0,
        extension_field: 0,
        initial_seq_num: 0,
        max_packet_size: 1500,
        max_flow_window_size: 8192,
        handshake_type: code,
        srt_socket_id: 0,
        syn_cookie: caller.syn_cookie,
        peer_ip: [0; 4],
        dest_socket_id: caller.srt_socket_id,
        srt_extension: None,
        stream_id: None,
    }
}

fn compute_cookie(peer: SocketAddr, secret: u32) -> u32 {
    let ip_bits = match peer.ip() {
        IpAddr::V4(v4) => u32::from(v4),
        IpAddr::V6(v6) => {
            let mut hash = 0u32;
            for segment in v6.segments() {
                hash = hash.rotate_left(5) ^ u32::from(segment);
            }
            hash
        }
    };
    let mut x = ip_bits ^ ((u32::from(peer.port())) << 16) ^ secret;
    x ^= x >> 16;
    x = x.wrapping_mul(0x7FEB_352D);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846C_A68B);
    x ^= x >> 16;
    if x == 0 {
        1
    } else {
        x
    }
}

async fn send_handshake(socket: &UdpSocket, peer: SocketAddr, hs: &SrtHandshake) {
    let bytes = SrtPacket::Handshake(hs.clone()).encode();
    if let Err(err) = socket.send_to(&bytes, peer).await {
        debug!(peer = %peer, error = %err, "srt handshake send failed");
    }
}

async fn send_packet(socket: &UdpSocket, peer: SocketAddr, packet: &SrtPacket) {
    let bytes = packet.encode();
    if let Err(err) = socket.send_to(&bytes, peer).await {
        debug!(peer = %peer, error = %err, "srt packet send failed");
    }
}

fn elapsed_ms(start: Instant) -> u32 {
    start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32
}

fn seq_prev(seq: u32) -> u32 {
    seq_add(seq, SEQ_MASK)
}

fn seq_in_range(seq: u32, first: u32, last: u32) -> bool {
    seq_diff(seq, first) >= 0 && seq_diff(seq, last) <= 0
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

// ---------------------------------------------------------------------------
// ARQ receiver (reorder + immediate NAK + periodic ACK + TLPKTDROP)
// ---------------------------------------------------------------------------

pub(crate) struct ArqRecvResult {
    pub(crate) payloads: Vec<Bytes>,
    pub(crate) nak: Option<SrtNak>,
}

pub(crate) struct ArqTickResult {
    pub(crate) payloads: Vec<Bytes>,
    pub(crate) nak: Option<SrtNak>,
}

pub(crate) struct SrtArqReceiver {
    latency: Duration,
    started: bool,
    seq_base: u32,
    next_rel: i64,
    next_expected_seq: u32,
    reorder: BTreeMap<i64, Bytes>,
    gap_since: Option<Instant>,
    packets_since_ack: u32,
    last_ack: Instant,
    ack_counter: u32,
}

impl SrtArqReceiver {
    pub(crate) fn new(latency_ms: u16) -> Self {
        Self {
            latency: Duration::from_millis(u64::from(latency_ms.max(1))),
            started: false,
            seq_base: 0,
            next_rel: 0,
            next_expected_seq: 0,
            reorder: BTreeMap::new(),
            gap_since: None,
            packets_since_ack: 0,
            last_ack: Instant::now(),
            ack_counter: 0,
        }
    }

    fn seq_at(&self, rel: i64) -> u32 {
        seq_add(self.seq_base, (rel as u32) & SEQ_MASK)
    }

    fn deliver(&mut self, payload: Bytes, out: &mut Vec<Bytes>) {
        out.push(payload);
        self.next_rel += 1;
        self.packets_since_ack = self.packets_since_ack.saturating_add(1);
        self.next_expected_seq = self.seq_at(self.next_rel);
    }

    fn drain_contiguous(&mut self, out: &mut Vec<Bytes>) {
        while let Some(payload) = self.reorder.remove(&self.next_rel) {
            self.deliver(payload, out);
        }
    }

    fn gap_expired(&self, now: Instant) -> bool {
        self.gap_since
            .map(|since| now.saturating_duration_since(since) >= self.latency)
            .unwrap_or(false)
    }

    /// Feed one received data packet. In-order packets are returned
    /// immediately; out-of-order packets are buffered and trigger an immediate
    /// NAK for the missing range.
    pub(crate) fn on_data(&mut self, packet: &SrtDataPacket, now: Instant) -> ArqRecvResult {
        let mut payloads = Vec::new();
        let mut nak = None;

        if !self.started {
            self.started = true;
            self.seq_base = packet.seq_num;
            self.next_rel = 0;
            self.last_ack = now;
            self.deliver(packet.payload.clone(), &mut payloads);
            return ArqRecvResult { payloads, nak };
        }

        let rel = i64::from(seq_diff(packet.seq_num, self.seq_base));
        if rel < self.next_rel {
            // Duplicate / late packet: already delivered.
            return ArqRecvResult { payloads, nak };
        }

        // Live TLPKTDROP during reception: if the oldest gap exceeded the
        // latency budget, skip straight to the earliest known packet.
        if rel > self.next_rel && self.gap_expired(now) {
            let target = self
                .reorder
                .keys()
                .next()
                .copied()
                .map_or(rel, |first| first.min(rel));
            self.next_rel = target;
            self.reorder.retain(|&key, _| key >= target);
            self.gap_since = None;
            self.drain_contiguous(&mut payloads);
        }

        if rel == self.next_rel {
            self.deliver(packet.payload.clone(), &mut payloads);
            self.drain_contiguous(&mut payloads);
        } else if rel > self.next_rel {
            if self.gap_since.is_none() {
                self.gap_since = Some(now);
            }
            if rel - self.next_rel <= REORDER_WINDOW {
                self.reorder
                    .entry(rel)
                    .or_insert_with(|| packet.payload.clone());
            }
            let start = self.seq_at(self.next_rel);
            let end = seq_prev(packet.seq_num);
            nak = Some(SrtNak {
                loss_ranges: vec![(start, end)],
            });
        }

        if self.reorder.is_empty() {
            self.gap_since = None;
        } else if self.gap_since.is_none() {
            self.gap_since = Some(now);
        }
        ArqRecvResult { payloads, nak }
    }

    /// Periodic 10ms tick: re-send NAK for still-missing gaps and apply
    /// TLPKTDROP once the oldest gap exceeds the latency budget.
    pub(crate) fn on_tick(&mut self, now: Instant) -> ArqTickResult {
        let mut payloads = Vec::new();
        let mut nak = None;
        if self.started && !self.reorder.is_empty() {
            if self.gap_expired(now) {
                if let Some(&target) = self.reorder.keys().next() {
                    if target > self.next_rel {
                        self.next_rel = target;
                        self.reorder.retain(|&key, _| key >= target);
                        self.gap_since = None;
                        self.drain_contiguous(&mut payloads);
                    }
                }
            }
            if !self.reorder.is_empty() {
                if self.gap_since.is_none() {
                    self.gap_since = Some(now);
                }
                if let Some(&max_rel) = self.reorder.keys().next_back() {
                    if max_rel > self.next_rel {
                        let start = self.seq_at(self.next_rel);
                        let end = self.seq_at(max_rel - 1);
                        nak = Some(SrtNak {
                            loss_ranges: vec![(start, end)],
                        });
                    }
                }
            }
        }
        if self.reorder.is_empty() {
            self.gap_since = None;
        }
        ArqTickResult { payloads, nak }
    }

    /// Build an ACK when 64 packets arrived or at least 10ms has elapsed
    /// since the previous ACK.
    pub(crate) fn maybe_ack(&mut self, now: Instant) -> Option<SrtAck> {
        if !self.started || self.packets_since_ack == 0 {
            return None;
        }
        let elapsed = now.saturating_duration_since(self.last_ack);
        if self.packets_since_ack >= 64 || elapsed >= Duration::from_millis(10) {
            let ack = SrtAck {
                ack_seq_num: self.ack_counter,
                last_ack_pkt_seq: self.next_expected_seq & SEQ_MASK,
                ..SrtAck::default()
            };
            self.ack_counter = self.ack_counter.wrapping_add(1);
            self.packets_since_ack = 0;
            self.last_ack = now;
            Some(ack)
        } else {
            None
        }
    }

    /// Apply a DROPREQ to the reorder buffer, skipping dropped sequences.
    pub(crate) fn drop_range(&mut self, first_seq: u32, last_seq: u32) {
        if !self.started {
            return;
        }
        let first_rel = i64::from(seq_diff(first_seq, self.seq_base));
        let last_rel = i64::from(seq_diff(last_seq, self.seq_base));
        if last_rel < first_rel {
            return;
        }
        self.reorder
            .retain(|&key, _| key < first_rel || key > last_rel);
        if self.next_rel >= first_rel && self.next_rel <= last_rel {
            self.next_rel = last_rel + 1;
            self.next_expected_seq = self.seq_at(self.next_rel);
        }
        if self.reorder.is_empty() {
            self.gap_since = None;
        }
    }

    /// Drain buffered packets that became contiguous after a DROPREQ.
    pub(crate) fn drain_ready(&mut self) -> Vec<Bytes> {
        let mut payloads = Vec::new();
        self.drain_contiguous(&mut payloads);
        if self.reorder.is_empty() {
            self.gap_since = None;
        }
        payloads
    }
}

// ---------------------------------------------------------------------------
// ARQ sender (1316-byte chunks + retransmission ring)
// ---------------------------------------------------------------------------

pub(crate) struct SrtArqSender {
    ring: VecDeque<SrtDataPacket>,
    seq_num: u32,
    msg_num: u32,
    max_chunk: usize,
    dest_socket_id: u32,
}

impl SrtArqSender {
    pub(crate) fn new(dest_socket_id: u32, max_payload_size: usize) -> Self {
        let max_chunk = max_payload_size.clamp(TS_PACKET_SIZE, 1316);
        Self {
            ring: VecDeque::with_capacity(SENDER_RING_CAPACITY),
            seq_num: 0,
            msg_num: 0,
            max_chunk,
            dest_socket_id,
        }
    }

    /// Split one muxed TS frame into data packets, recording each in the
    /// retransmission ring. Returned packets are ready to send immediately.
    pub(crate) fn encode_ts(&mut self, ts: &[u8], timestamp: u32) -> Vec<SrtDataPacket> {
        if ts.is_empty() {
            return Vec::new();
        }
        let chunk_count = (ts.len() + self.max_chunk - 1) / self.max_chunk;
        let msg_num = self.msg_num;
        self.msg_num = seq_add(self.msg_num, 1);
        let mut out = Vec::with_capacity(chunk_count);
        for (idx, chunk) in ts.chunks(self.max_chunk).enumerate() {
            let position = if chunk_count == 1 {
                0b11
            } else if idx == 0 {
                0b10
            } else if idx + 1 == chunk_count {
                0b01
            } else {
                0b00
            };
            let seq_num = self.seq_num;
            self.seq_num = seq_next(self.seq_num);
            let packet = SrtDataPacket {
                seq_num,
                position,
                in_order: true,
                encryption: 0,
                retransmitted: false,
                msg_num,
                timestamp,
                dest_socket_id: self.dest_socket_id,
                payload: Bytes::copy_from_slice(chunk),
            };
            self.ring.push_back(packet.clone());
            if self.ring.len() > SENDER_RING_CAPACITY {
                self.ring.pop_front();
            }
            out.push(packet);
        }
        out
    }

    /// Look up retransmissions for an incoming NAK loss list.
    pub(crate) fn retransmit_for_nak(&self, nak: &SrtNak) -> Vec<SrtDataPacket> {
        let mut out = Vec::new();
        for &(start, end) in &nak.loss_ranges {
            if seq_diff(end, start) < 0 {
                continue;
            }
            for stored in &self.ring {
                if seq_in_range(stored.seq_num, start, end) {
                    let mut packet = stored.clone();
                    packet.retransmitted = true;
                    out.push(packet);
                }
            }
        }
        out
    }

    /// Remove dropped messages from the retransmission ring.
    pub(crate) fn drop_range(&mut self, first_seq: u32, last_seq: u32) {
        if seq_diff(last_seq, first_seq) < 0 {
            return;
        }
        self.ring
            .retain(|packet| !seq_in_range(packet.seq_num, first_seq, last_seq));
    }
}

// ---------------------------------------------------------------------------
// Publish collector (smart A+V startup config collection)
// ---------------------------------------------------------------------------

pub(crate) struct SrtPublishCollector {
    stream_path: String,
    handle: Option<Arc<PublishHandle>>,
    video_config: Option<Vec<u8>>,
    video_codec: Option<CodecKind>,
    audio_config: Option<Vec<u8>>,
    audio_codec: Option<CodecKind>,
    pending_configs: Vec<MediaPacket>,
    pending_frames: Vec<MediaPacket>,
    startup_deadline: Option<tokio::time::Instant>,
    seen_video_codec: Option<CodecKind>,
    seen_audio_codec: Option<CodecKind>,
    expect_video: bool,
    expect_audio: bool,
}

impl SrtPublishCollector {
    pub(crate) fn new(stream_path: String) -> Self {
        Self {
            stream_path,
            handle: None,
            video_config: None,
            video_codec: None,
            audio_config: None,
            audio_codec: None,
            pending_configs: Vec::new(),
            pending_frames: Vec::new(),
            startup_deadline: None,
            seen_video_codec: None,
            seen_audio_codec: None,
            expect_video: true,
            expect_audio: true,
        }
    }

    fn has_any_setup(&self) -> bool {
        self.video_config.is_some()
            || self.audio_config.is_some()
            || self.seen_video_codec.is_some()
            || self.seen_audio_codec.is_some()
            || !self.pending_frames.is_empty()
    }

    fn arm_startup_deadline(&mut self) {
        if self.handle.is_none() && self.startup_deadline.is_none() && self.has_any_setup() {
            self.startup_deadline = Some(tokio::time::Instant::now() + STARTUP_CONFIG_TIMEOUT);
        }
    }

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
            ingest_protocol: ProtocolKind::Srt,
            raw_sdp: None,
            tracks,
            rtmp_metadata: None,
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

    pub(crate) fn on_event(&mut self, event: TsEvent, hub: &StreamHub) -> Result<(), HubError> {
        let TsEvent::Media {
            media_kind,
            codec,
            is_keyframe,
            is_config,
            dts_ms,
            cts_offset,
            flv_payload,
            codec_config,
        } = event;
        let is_video = media_kind == MediaKind::Video;
        let track_id = if is_video { 0 } else { 1 };
        let payload_type = if is_video { 96 } else { 97 };
        if is_video {
            self.seen_video_codec = Some(codec.clone());
        } else {
            self.seen_audio_codec = Some(codec.clone());
        }
        if is_config {
            if let Some(config) = codec_config {
                if is_video {
                    if matches!(codec, CodecKind::H264 | CodecKind::H265) {
                        self.video_config = Some(config);
                        self.video_codec = Some(codec);
                    }
                } else if matches!(codec, CodecKind::Aac | CodecKind::Opus) {
                    self.audio_config = Some(config);
                    self.audio_codec = Some(codec);
                }
            }
            let packet = MediaPacket::new(
                track_id,
                PacketKind::RawAccessUnit,
                payload_type,
                0,
                dts_ms,
                false,
                false,
                true,
                flv_payload,
            );
            return self.publish_or_buffer_config(packet, hub);
        }
        let mut packet = MediaPacket::new(
            track_id,
            PacketKind::RawAccessUnit,
            payload_type,
            0,
            dts_ms,
            false,
            is_keyframe,
            false,
            flv_payload,
        );
        packet.cts_offset = cts_offset;
        self.publish_frame(packet, hub)
    }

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
            Err(err) => Err(err),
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

pub(crate) fn process_demux_payloads(
    payloads: Vec<Bytes>,
    demuxer: &mut TsDemuxer,
    collector: &mut SrtPublishCollector,
    hub: &StreamHub,
) -> Result<(), HubError> {
    for payload in payloads {
        for event in demuxer.push(&payload) {
            collector.on_event(event, hub)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Publisher session (ARQ receiver + TsDemuxer -> StreamHub)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn run_publisher_session(
    shared: Arc<ServerShared>,
    peer: SocketAddr,
    client_socket_id: u32,
    server_socket_id: u32,
    stream_path: String,
    latency_ms: u16,
    mut rx: mpsc::Receiver<SrtPacket>,
    shutdown: watch::Receiver<bool>,
) {
    let session_start = Instant::now();
    let read_timeout = shared.config.read_timeout_secs;
    let mut demuxer = TsDemuxer::new();
    let mut collector = SrtPublishCollector::new(stream_path);
    let mut arq = SrtArqReceiver::new(latency_ms);
    let mut last_activity = Instant::now();
    let mut ticker = tokio::time::interval(ARQ_TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    enum Event {
        Shutdown,
        StartupTimeout,
        Tick,
        Packet(Option<SrtPacket>),
    }

    loop {
        let startup_deadline = collector.active_startup_deadline();
        let mut shutdown_wait = shutdown.clone();
        let event = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_wait) => Event::Shutdown,
            _ = wait_deadline(startup_deadline), if startup_deadline.is_some() => Event::StartupTimeout,
            packet = rx.recv() => Event::Packet(packet),
            _ = ticker.tick() => Event::Tick,
        };

        match event {
            Event::Shutdown => {
                collector.close();
                send_packet(
                    &shared.socket,
                    peer,
                    &SrtPacket::Shutdown {
                        timestamp: elapsed_ms(session_start),
                        dest_socket_id: client_socket_id,
                    },
                )
                .await;
                break;
            }
            Event::StartupTimeout => {
                if let Err(err) = collector.on_startup_timeout(&shared.hub) {
                    warn!(peer = %peer, error = %err, "srt publish registration failed");
                    collector.close();
                    break;
                }
            }
            Event::Tick => {
                let now = Instant::now();
                let tick = arq.on_tick(now);
                if !tick.payloads.is_empty() {
                    if let Err(err) =
                        process_demux_payloads(tick.payloads, &mut demuxer, &mut collector, &shared.hub)
                    {
                        warn!(peer = %peer, error = %err, "srt hub publish failed");
                        collector.close();
                        break;
                    }
                }
                if let Some(nak) = tick.nak {
                    send_packet(
                        &shared.socket,
                        peer,
                        &SrtPacket::Nak {
                            timestamp: elapsed_ms(session_start),
                            dest_socket_id: client_socket_id,
                            nak,
                        },
                    )
                    .await;
                }
                if let Some(ack) = arq.maybe_ack(now) {
                    send_packet(
                        &shared.socket,
                        peer,
                        &SrtPacket::Ack {
                            timestamp: elapsed_ms(session_start),
                            dest_socket_id: client_socket_id,
                            ack,
                        },
                    )
                    .await;
                }
                if read_timeout > 0
                    && last_activity.elapsed() >= Duration::from_secs(read_timeout)
                {
                    collector.close();
                    send_packet(
                        &shared.socket,
                        peer,
                        &SrtPacket::Shutdown {
                            timestamp: elapsed_ms(session_start),
                            dest_socket_id: client_socket_id,
                        },
                    )
                    .await;
                    break;
                }
            }
            Event::Packet(None) => {
                collector.close();
                break;
            }
            Event::Packet(Some(packet)) => match packet {
                SrtPacket::Data(data) => {
                    let now = Instant::now();
                    last_activity = now;
                    let result = arq.on_data(&data, now);
                    if !result.payloads.is_empty() {
                        if let Err(err) = process_demux_payloads(
                            result.payloads,
                            &mut demuxer,
                            &mut collector,
                            &shared.hub,
                        ) {
                            warn!(peer = %peer, error = %err, "srt hub publish failed");
                            collector.close();
                            break;
                        }
                    }
                    if let Some(nak) = result.nak {
                        send_packet(
                            &shared.socket,
                            peer,
                            &SrtPacket::Nak {
                                timestamp: elapsed_ms(session_start),
                                dest_socket_id: client_socket_id,
                                nak,
                            },
                        )
                        .await;
                    }
                    if let Some(ack) = arq.maybe_ack(now) {
                        send_packet(
                            &shared.socket,
                            peer,
                            &SrtPacket::Ack {
                                timestamp: elapsed_ms(session_start),
                                dest_socket_id: client_socket_id,
                                ack,
                            },
                        )
                        .await;
                    }
                }
                SrtPacket::KeepAlive { .. } => {
                    last_activity = Instant::now();
                }
                SrtPacket::DropReq { drop_req, .. } => {
                    last_activity = Instant::now();
                    arq.drop_range(drop_req.first_seq, drop_req.last_seq);
                    let payloads = arq.drain_ready();
                    if !payloads.is_empty() {
                        if let Err(err) = process_demux_payloads(
                            payloads,
                            &mut demuxer,
                            &mut collector,
                            &shared.hub,
                        ) {
                            warn!(peer = %peer, error = %err, "srt hub publish failed");
                            collector.close();
                            break;
                        }
                    }
                }
                SrtPacket::Shutdown { .. } => {
                    collector.close();
                    break;
                }
                SrtPacket::Ack { .. }
                | SrtPacket::AckAck { .. }
                | SrtPacket::Nak { .. }
                | SrtPacket::Handshake(_) => {}
            },
        }
    }

    shared.remove_session(server_socket_id, (peer, client_socket_id));
}

// ---------------------------------------------------------------------------
// Viewer session (StreamHub -> RtpToFlvConverter -> TsMuxer -> ARQ sender)
// ---------------------------------------------------------------------------

async fn run_viewer_session(
    shared: Arc<ServerShared>,
    peer: SocketAddr,
    client_socket_id: u32,
    server_socket_id: u32,
    mut sub: SubscribeHandle,
    mut rx: mpsc::Receiver<SrtPacket>,
    shutdown: watch::Receiver<bool>,
) {
    let session_start = Instant::now();
    let read_timeout = shared.config.read_timeout_secs;
    let descriptor = sub.descriptor().clone();
    let mut converter = RtpToFlvConverter::new(&descriptor);
    let mut muxer = TsMuxer::new(&descriptor);
    let mut sender = SrtArqSender::new(client_socket_id, shared.config.max_payload_size);
    let mut last_send = Instant::now();
    let mut last_activity = Instant::now();
    let mut ticker = tokio::time::interval(KEEPALIVE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    enum Event {
        Shutdown,
        Tick,
        Packet(Result<MediaPacket, SubscribeError>),
        Net(Option<SrtPacket>),
    }

    loop {
        let mut shutdown_wait = shutdown.clone();
        let event = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown_wait) => Event::Shutdown,
            packet = rx.recv() => Event::Net(packet),
            _ = ticker.tick() => Event::Tick,
            packet = sub.recv() => Event::Packet(packet),
        };

        match event {
            Event::Shutdown => {
                send_packet(
                    &shared.socket,
                    peer,
                    &SrtPacket::Shutdown {
                        timestamp: elapsed_ms(session_start),
                        dest_socket_id: client_socket_id,
                    },
                )
                .await;
                break;
            }
            Event::Tick => {
                let now = Instant::now();
                if now.saturating_duration_since(last_send) >= KEEPALIVE_INTERVAL {
                    send_packet(
                        &shared.socket,
                        peer,
                        &SrtPacket::KeepAlive {
                            timestamp: elapsed_ms(session_start),
                            dest_socket_id: client_socket_id,
                        },
                    )
                    .await;
                    last_send = now;
                }
                if read_timeout > 0
                    && now.saturating_duration_since(last_activity)
                        >= Duration::from_secs(read_timeout)
                {
                    send_packet(
                        &shared.socket,
                        peer,
                        &SrtPacket::Shutdown {
                            timestamp: elapsed_ms(session_start),
                            dest_socket_id: client_socket_id,
                        },
                    )
                    .await;
                    break;
                }
            }
            Event::Packet(Ok(packet)) => {
                let frames = converter.convert(&packet);
                let mut sent_any = false;
                for frame in frames {
                    let timestamp = frame.timestamp_ms;
                    let ts = muxer.mux_frame(&frame);
                    if ts.is_empty() {
                        continue;
                    }
                    for data in sender.encode_ts(&ts, timestamp) {
                        send_packet(&shared.socket, peer, &SrtPacket::Data(data)).await;
                        sent_any = true;
                    }
                }
                if sent_any {
                    last_send = Instant::now();
                }
                last_activity = Instant::now();
                sub.record_delivered(&packet);
            }
            Event::Packet(Err(SubscribeError::StreamClosed)) => {
                send_packet(
                    &shared.socket,
                    peer,
                    &SrtPacket::Shutdown {
                        timestamp: elapsed_ms(session_start),
                        dest_socket_id: client_socket_id,
                    },
                )
                .await;
                break;
            }
            Event::Net(None) => break,
            Event::Net(Some(packet)) => {
                last_activity = Instant::now();
                match packet {
                    SrtPacket::Nak { nak, .. } => {
                        for data in sender.retransmit_for_nak(&nak) {
                            send_packet(&shared.socket, peer, &SrtPacket::Data(data)).await;
                            last_send = Instant::now();
                        }
                    }
                    SrtPacket::Ack { ack, .. } => {
                        send_packet(
                            &shared.socket,
                            peer,
                            &SrtPacket::AckAck {
                                timestamp: elapsed_ms(session_start),
                                dest_socket_id: client_socket_id,
                                ack_seq_num: ack.ack_seq_num,
                            },
                        )
                        .await;
                        last_send = Instant::now();
                    }
                    SrtPacket::DropReq { drop_req, .. } => {
                        sender.drop_range(drop_req.first_seq, drop_req.last_seq);
                    }
                    SrtPacket::Shutdown { .. } => break,
                    SrtPacket::KeepAlive { .. }
                    | SrtPacket::AckAck { .. }
                    | SrtPacket::Data(_)
                    | SrtPacket::Handshake(_) => {}
                }
            }
        }
    }

    shared.remove_session(server_socket_id, (peer, client_socket_id));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_packet(seq: u32, payload: &'static [u8]) -> SrtDataPacket {
        SrtDataPacket {
            seq_num: seq,
            position: 0b11,
            in_order: true,
            encryption: 0,
            retransmitted: false,
            msg_num: seq,
            timestamp: 0,
            dest_socket_id: 7,
            payload: Bytes::from_static(payload),
        }
    }

    #[test]
    fn arq_receiver_orders_and_naks_missing_sequence() {
        let now = Instant::now();
        let mut arq = SrtArqReceiver::new(120);
        let first = arq.on_data(&data_packet(10, b"a"), now);
        assert_eq!(first.payloads.len(), 1);
        assert_eq!(first.payloads[0], Bytes::from_static(b"a"));
        assert!(first.nak.is_none());

        let third = arq.on_data(&data_packet(12, b"c"), now);
        assert!(third.payloads.is_empty());
        let nak = third.nak.expect("out-of-order packet triggers NAK");
        assert_eq!(nak.loss_ranges, vec![(11, 11)]);

        let second = arq.on_data(&data_packet(11, b"b"), now);
        assert_eq!(second.payloads.len(), 2);
        assert_eq!(second.payloads[0], Bytes::from_static(b"b"));
        assert_eq!(second.payloads[1], Bytes::from_static(b"c"));
        assert!(second.nak.is_none());

        let ack = arq.maybe_ack(now + Duration::from_millis(20)).unwrap();
        assert_eq!(ack.last_ack_pkt_seq, 13);
    }

    #[test]
    fn arq_receiver_tlpktdrop_skips_expired_gap() {
        let start = Instant::now();
        let mut arq = SrtArqReceiver::new(20);
        assert_eq!(arq.on_data(&data_packet(0, b"a"), start).payloads.len(), 1);
        assert!(arq.on_data(&data_packet(2, b"c"), start).payloads.is_empty());

        // Before latency expires nothing is dropped.
        let early = arq.on_tick(start + Duration::from_millis(5));
        assert!(early.payloads.is_empty());
        let nak = early.nak.expect("periodic NAK for still-missing gap");
        assert_eq!(nak.loss_ranges, vec![(1, 1)]);

        // After latency expires, TLPKTDROP advances past the gap.
        let dropped = arq.on_tick(start + Duration::from_millis(30));
        assert_eq!(dropped.payloads.len(), 1);
        assert_eq!(dropped.payloads[0], Bytes::from_static(b"c"));
        assert!(dropped.nak.is_none());

        let next = arq.on_data(&data_packet(3, b"d"), start + Duration::from_millis(31));
        assert_eq!(next.payloads.len(), 1);
        assert_eq!(next.payloads[0], Bytes::from_static(b"d"));
    }

    #[test]
    fn arq_sender_chunks_and_retransmits_from_ring() {
        let mut sender = SrtArqSender::new(99, 1316);
        let ts = vec![0x47u8; 1316 * 2 + 188];
        let packets = sender.encode_ts(&ts, 123);
        assert_eq!(packets.len(), 3);
        assert_eq!(packets[0].position, 0b10);
        assert_eq!(packets[1].position, 0b00);
        assert_eq!(packets[2].position, 0b01);
        assert_eq!(packets[2].payload.len(), 188);
        assert_eq!(packets[0].msg_num, packets[2].msg_num);
        assert_eq!(packets[1].seq_num, packets[0].seq_num + 1);

        let missing = packets[1].seq_num;
        let nak = SrtNak {
            loss_ranges: vec![(missing, missing)],
        };
        let retransmits = sender.retransmit_for_nak(&nak);
        assert_eq!(retransmits.len(), 1);
        assert!(retransmits[0].retransmitted);
        assert_eq!(retransmits[0].seq_num, missing);
        assert_eq!(retransmits[0].payload, packets[1].payload);
    }

    #[test]
    fn syn_cookie_is_deterministic_per_peer() {
        let peer: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:4001".parse().unwrap();
        let a = compute_cookie(peer, COOKIE_SECRET);
        let b = compute_cookie(peer, COOKIE_SECRET);
        let c = compute_cookie(other, COOKIE_SECRET);
        assert_ne!(a, 0);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
