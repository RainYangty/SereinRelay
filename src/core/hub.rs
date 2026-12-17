//! Zero-copy stream fan-out hub.
//!
//! Each published stream owns a `tokio::sync::broadcast` ring buffer plus a
//! small GOP fast-start cache (latest codec config packets + current keyframe
//! burst). Publishers never await subscribers: `publish_packet` is synchronous
//! and lock-short, so a slow subscriber can only lag and drop its own packets,
//! never block the publisher or healthy subscribers.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::broadcast;

use crate::config::{normalize_stream_path, HubConfig};
use crate::core::media::{MediaPacket, PacketKind, ProtocolKind, StreamDescriptor};
use crate::core::metrics::{
    GlobalMetrics, MetricsSnapshot, StreamMetrics, StreamMetricsSnapshot,
};

/// Capacity of the stream lifecycle event channel.
const EVENT_CHANNEL_CAPACITY: usize = 64;
/// Maximum config packets retained per track within one parameter-set burst.
const MAX_CONFIG_PACKETS_PER_TRACK: usize = 8;

/// A media packet tagged with the channel's monotonic hub sequence number.
///
/// Used internally both in the broadcast ring and in the GOP cache so a
/// subscriber can skip packets it already replayed from the GOP snapshot.
#[derive(Debug, Clone)]
struct HubPacket {
    hub_seq: u64,
    packet: MediaPacket,
}

/// A cached packet together with its hub sequence number.
#[derive(Debug, Clone)]
struct StoredPacket {
    hub_seq: u64,
    packet: MediaPacket,
}

/// Errors returned by stream publication/subscription operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HubError {
    #[error("stream already exists: {0}")]
    StreamAlreadyExists(String),
    #[error("stream not found: {0}")]
    StreamNotFound(String),
    #[error("stream closed: {0}")]
    StreamClosed(String),
}

/// Errors returned by [`SubscribeHandle::recv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubscribeError {
    #[error("stream closed")]
    StreamClosed,
}

/// Stream lifecycle notifications.
#[derive(Debug, Clone)]
pub enum StreamEvent {
    Published {
        stream_path: String,
        descriptor: Arc<StreamDescriptor>,
    },
    Closed {
        stream_path: String,
    },
}

/// Lightweight summary of an active stream.
#[derive(Debug, Clone, Serialize)]
pub struct StreamSummary {
    pub stream_path: String,
    pub ingest_protocol: ProtocolKind,
    pub track_count: usize,
    pub created_at_unix_ms: u64,
    pub active_subscribers: u64,
    pub active_relays: u64,
    pub packets_in: u64,
    pub bytes_in: u64,
}

/// Cached codec config packets for one track (SPS/PPS/VPS, ASC).
#[derive(Debug)]
struct ConfigSet {
    timestamp: u32,
    packets: Vec<StoredPacket>,
}

/// Bounded fast-start cache: latest config set per track + current keyframe GOP.
#[derive(Debug)]
struct GopCache {
    configs: HashMap<u8, ConfigSet>,
    gop: VecDeque<StoredPacket>,
    gop_active: bool,
    max_packets: usize,
}

impl GopCache {
    fn new(max_packets: usize) -> Self {
        Self {
            configs: HashMap::new(),
            gop: VecDeque::new(),
            gop_active: false,
            max_packets,
        }
    }

    fn push(&mut self, hub_seq: u64, packet: &MediaPacket) {
        if self.max_packets == 0 {
            return;
        }
        // RTCP (e.g. Sender Reports) is live-only control traffic: never cache
        // it, so it cannot evict media packets or be replayed stale later.
        if packet.kind == PacketKind::Rtcp {
            return;
        }
        if packet.is_config {
            match self.configs.get_mut(&packet.track_id) {
                // Same timestamp => same parameter-set burst (e.g. SPS then PPS):
                // append. A new timestamp replaces the older set for this track.
                Some(set)
                    if set.timestamp == packet.timestamp
                        && set.packets.len() < MAX_CONFIG_PACKETS_PER_TRACK =>
                {
                    set.packets.push(StoredPacket {
                        hub_seq,
                        packet: packet.clone(),
                    });
                }
                _ => {
                    self.configs.insert(
                        packet.track_id,
                        ConfigSet {
                            timestamp: packet.timestamp,
                            packets: vec![StoredPacket {
                                hub_seq,
                                packet: packet.clone(),
                            }],
                        },
                    );
                }
            }
            return;
        }
        if packet.is_keyframe {
            self.gop.clear();
            self.gop_active = true;
            self.gop.push_back(StoredPacket {
                hub_seq,
                packet: packet.clone(),
            });
            return;
        }
        if self.gop_active && self.gop.len() < self.max_packets {
            self.gop.push_back(StoredPacket {
                hub_seq,
                packet: packet.clone(),
            });
        }
    }

    /// Snapshot config packets (sorted by track) followed by the keyframe GOP,
    /// strictly capped at `max_packets` total.
    ///
    /// Returns the packets and the highest `hub_seq` included in the snapshot
    /// (`None` when nothing is cached), which the subscriber uses to skip any
    /// overlapping live packets received from the broadcast ring.
    fn snapshot(&self) -> (Vec<MediaPacket>, Option<u64>) {
        if self.max_packets == 0 {
            return (Vec::new(), None);
        }
        let mut out = Vec::with_capacity(self.max_packets);
        let mut max_hub_seq: Option<u64> = None;
        let mut push_stored = |stored: &StoredPacket| -> bool {
            if out.len() >= self.max_packets {
                return false;
            }
            out.push(stored.packet.clone());
            max_hub_seq = Some(match max_hub_seq {
                Some(cur) => cur.max(stored.hub_seq),
                None => stored.hub_seq,
            });
            true
        };

        let mut track_ids: Vec<u8> = self.configs.keys().copied().collect();
        track_ids.sort_unstable();
        for id in track_ids {
            if let Some(set) = self.configs.get(&id) {
                for stored in &set.packets {
                    if !push_stored(stored) {
                        return (out, max_hub_seq);
                    }
                }
            }
        }
        for stored in &self.gop {
            if !push_stored(stored) {
                break;
            }
        }
        (out, max_hub_seq)
    }

    fn clear(&mut self) {
        self.configs.clear();
        self.gop.clear();
        self.gop_active = false;
    }
}

/// Shared per-stream channel state.
struct StreamChannel {
    id: u64,
    descriptor: Arc<StreamDescriptor>,
    metrics: Arc<StreamMetrics>,
    /// `None` once the channel is closed (dropping the sender closes receivers).
    sender: RwLock<Option<broadcast::Sender<HubPacket>>>,
    gop_cache: Option<Mutex<GopCache>>,
    /// Monotonic per-channel packet sequence assigned at publish time.
    next_hub_seq: AtomicU64,
    closed: AtomicBool,
}

impl StreamChannel {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn send_packet(&self, item: HubPacket) {
        let guard = self.sender.read();
        if let Some(tx) = guard.as_ref() {
            // Non-blocking: `Err` simply means there are no active receivers.
            let _ = tx.send(item);
        }
    }

    fn subscribe_receiver(&self) -> Option<broadcast::Receiver<HubPacket>> {
        let guard = self.sender.read();
        guard.as_ref().map(|tx| tx.subscribe())
    }

    fn snapshot_gop(&self) -> (Vec<MediaPacket>, Option<u64>) {
        match &self.gop_cache {
            Some(cache) => cache.lock().snapshot(),
            None => (Vec::new(), None),
        }
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut guard = self.sender.write();
        // Dropping the sender wakes all receivers with `RecvError::Closed`.
        *guard = None;
        if let Some(cache) = &self.gop_cache {
            cache.lock().clear();
        }
    }
}

/// Subscriber class, affecting which gauge is incremented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubscriberKind {
    Client,
    Relay,
}

struct HubInner {
    channels: RwLock<HashMap<String, Arc<StreamChannel>>>,
    config: HubConfig,
    metrics: Arc<GlobalMetrics>,
    events_tx: broadcast::Sender<StreamEvent>,
    next_channel_id: AtomicU64,
}

/// Central stream hub. Cloning is cheap (`Arc`).
#[derive(Clone)]
pub struct StreamHub {
    inner: Arc<HubInner>,
}

impl StreamHub {
    /// Create a new hub with the given configuration.
    pub fn new(config: HubConfig) -> Self {
        Self::with_metrics(config, Arc::new(GlobalMetrics::new()))
    }

    /// Create a new hub using an externally owned metrics registry.
    pub fn with_metrics(config: HubConfig, metrics: Arc<GlobalMetrics>) -> Self {
        let (events_tx, _rx) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            inner: Arc::new(HubInner {
                channels: RwLock::new(HashMap::new()),
                config,
                metrics,
                events_tx,
                next_channel_id: AtomicU64::new(1),
            }),
        }
    }

    /// Hub configuration.
    pub fn config(&self) -> &HubConfig {
        &self.inner.config
    }

    /// Global metrics registry.
    pub fn metrics(&self) -> &GlobalMetrics {
        &self.inner.metrics
    }

    /// Register a new stream publisher. Rejects an active duplicate publisher.
    pub fn publish(&self, mut descriptor: StreamDescriptor) -> Result<PublishHandle, HubError> {
        let stream_path = normalize_stream_path(&descriptor.stream_path);
        descriptor.stream_path = stream_path.clone();
        let descriptor = Arc::new(descriptor);

        let channel_id = self.inner.next_channel_id.fetch_add(1, Ordering::Relaxed);
        let metrics = Arc::new(StreamMetrics::new());
        let capacity = self.inner.config.ring_capacity.max(1);
        let (tx, _rx) = broadcast::channel(capacity);
        let gop_cache = if self.inner.config.gop_cache {
            Some(Mutex::new(GopCache::new(self.inner.config.max_gop_cache_packets)))
        } else {
            None
        };
        let channel = Arc::new(StreamChannel {
            id: channel_id,
            descriptor: descriptor.clone(),
            metrics,
            sender: RwLock::new(Some(tx)),
            gop_cache,
            next_hub_seq: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        });

        {
            let mut map = self.inner.channels.write();
            match map.get(&stream_path) {
                Some(existing) if !existing.is_closed() => {
                    return Err(HubError::StreamAlreadyExists(stream_path));
                }
                Some(_) => {
                    // Stale closed channel not yet removed by its handle:
                    // replace it without changing `active_streams`.
                    map.insert(stream_path.clone(), channel.clone());
                }
                None => {
                    map.insert(stream_path.clone(), channel.clone());
                    self.inner.metrics.inc_streams();
                }
            }
        }

        let _ = self.inner.events_tx.send(StreamEvent::Published {
            stream_path: stream_path.clone(),
            descriptor,
        });

        Ok(PublishHandle {
            hub: self.clone(),
            channel,
            stream_path,
            closed: AtomicBool::new(false),
        })
    }

    /// Subscribe a client to `stream_path`.
    pub fn subscribe(&self, stream_path: &str) -> Result<SubscribeHandle, HubError> {
        self.subscribe_inner(stream_path, SubscriberKind::Client)
    }

    /// Subscribe a relay egress to `stream_path` (tracked via `active_relays`).
    pub fn subscribe_relay(&self, stream_path: &str) -> Result<SubscribeHandle, HubError> {
        self.subscribe_inner(stream_path, SubscriberKind::Relay)
    }

    fn subscribe_inner(
        &self,
        stream_path: &str,
        kind: SubscriberKind,
    ) -> Result<SubscribeHandle, HubError> {
        let normalized = normalize_stream_path(stream_path);
        let channel = {
            let map = self.inner.channels.read();
            map.get(&normalized)
                .cloned()
                .ok_or_else(|| HubError::StreamNotFound(normalized.clone()))?
        };

        // Subscribe to the broadcast ring BEFORE snapshotting the GOP cache so
        // no live packet is lost during the handoff.
        let broadcast_rx = channel
            .subscribe_receiver()
            .ok_or_else(|| HubError::StreamClosed(normalized.clone()))?;
        let (gop_packets, last_gop_hub_seq) = channel.snapshot_gop();
        let gop_pending: VecDeque<MediaPacket> = gop_packets.into();

        match kind {
            SubscriberKind::Client => {
                channel.metrics.inc_subscribers();
                self.inner.metrics.inc_subscribers();
            }
            SubscriberKind::Relay => {
                channel.metrics.inc_relays();
                self.inner.metrics.inc_relays();
            }
        }

        Ok(SubscribeHandle {
            hub: self.clone(),
            channel,
            stream_path: normalized,
            broadcast_rx,
            gop_pending,
            last_gop_hub_seq,
            kind,
        })
    }

    /// Descriptor of an active stream (path is normalized before lookup).
    pub fn get_descriptor(&self, stream_path: &str) -> Option<Arc<StreamDescriptor>> {
        let normalized = normalize_stream_path(stream_path);
        let map = self.inner.channels.read();
        map.get(&normalized).map(|c| c.descriptor.clone())
    }

    /// Summaries of all active streams, sorted by stream path.
    pub fn list_streams(&self) -> Vec<StreamSummary> {
        let map = self.inner.channels.read();
        let mut summaries: Vec<StreamSummary> = map
            .iter()
            .filter(|(_, c)| !c.is_closed())
            .map(|(path, c)| StreamSummary {
                stream_path: path.clone(),
                ingest_protocol: c.descriptor.ingest_protocol.clone(),
                track_count: c.descriptor.tracks.len(),
                created_at_unix_ms: c.descriptor.created_at_unix_ms,
                active_subscribers: c.metrics.active_subscribers.load(Ordering::Relaxed).max(0)
                    as u64,
                active_relays: c.metrics.active_relays.load(Ordering::Relaxed).max(0) as u64,
                packets_in: c.metrics.packets_in.load(Ordering::Relaxed),
                bytes_in: c.metrics.bytes_in.load(Ordering::Relaxed),
            })
            .collect();
        summaries.sort_by(|a, b| a.stream_path.cmp(&b.stream_path));
        summaries
    }

    /// Subscribe to stream lifecycle notifications.
    pub fn subscribe_events(&self) -> broadcast::Receiver<StreamEvent> {
        self.inner.events_tx.subscribe()
    }

    /// Produce a serializable metrics snapshot (global + per-stream).
    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        let streams: Vec<StreamMetricsSnapshot> = {
            let map = self.inner.channels.read();
            map.iter()
                .map(|(path, channel)| channel.metrics.snapshot(path))
                .collect()
        };
        self.inner.metrics.snapshot(streams)
    }

    /// Remove the stream only if it is still owned by `channel_id`.
    fn remove_stream_if_same(&self, stream_path: &str, channel_id: u64) -> bool {
        let mut map = self.inner.channels.write();
        if map.get(stream_path).map(|c| c.id) == Some(channel_id) {
            map.remove(stream_path);
            self.inner.metrics.dec_streams();
            true
        } else {
            false
        }
    }

    fn on_subscriber_dropped(&self, channel: &StreamChannel, kind: SubscriberKind) {
        match kind {
            SubscriberKind::Client => {
                channel.metrics.dec_subscribers();
                self.inner.metrics.dec_subscribers();
            }
            SubscriberKind::Relay => {
                channel.metrics.dec_relays();
                self.inner.metrics.dec_relays();
            }
        }
    }
}

/// Handle held by an active publisher. Dropping (or [`PublishHandle::close`])
/// removes the stream from the hub and closes all subscribers.
pub struct PublishHandle {
    hub: StreamHub,
    channel: Arc<StreamChannel>,
    stream_path: String,
    closed: AtomicBool,
}

impl std::fmt::Debug for PublishHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishHandle")
            .field("stream_path", &self.stream_path)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl PublishHandle {
    /// Publish a packet to all subscribers. Never blocks.
    pub fn publish_packet(&self, packet: MediaPacket) {
        if self.closed.load(Ordering::Acquire) || self.channel.is_closed() {
            return;
        }
        let bytes = packet.payload.len();
        self.channel.metrics.record_in(bytes);
        self.hub.inner.metrics.record_in(bytes);

        let hub_seq = self.channel.next_hub_seq.fetch_add(1, Ordering::Relaxed);
        if let Some(cache) = &self.channel.gop_cache {
            cache.lock().push(hub_seq, &packet);
        }

        self.channel.send_packet(HubPacket { hub_seq, packet });
    }

    /// Stream path this publisher owns (normalized).
    pub fn stream_path(&self) -> &str {
        &self.stream_path
    }

    /// Descriptor of this stream.
    pub fn descriptor(&self) -> &Arc<StreamDescriptor> {
        &self.channel.descriptor
    }

    /// Per-stream metrics.
    pub fn metrics(&self) -> &Arc<StreamMetrics> {
        &self.channel.metrics
    }

    /// True once this handle has been closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Close the stream: remove it from the hub, close subscribers, emit event.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.channel.close();
        let removed = self
            .hub
            .remove_stream_if_same(&self.stream_path, self.channel.id);
        if removed {
            let _ = self.hub.inner.events_tx.send(StreamEvent::Closed {
                stream_path: self.stream_path.clone(),
            });
        }
    }
}

impl Drop for PublishHandle {
    fn drop(&mut self) {
        self.close();
    }
}

/// Subscriber handle yielding zero-copy [`MediaPacket`]s.
pub struct SubscribeHandle {
    hub: StreamHub,
    channel: Arc<StreamChannel>,
    stream_path: String,
    broadcast_rx: broadcast::Receiver<HubPacket>,
    gop_pending: VecDeque<MediaPacket>,
    /// Highest hub_seq replayed from the GOP snapshot; live packets at or
    /// below it were already delivered and must be skipped.
    last_gop_hub_seq: Option<u64>,
    kind: SubscriberKind,
}

impl std::fmt::Debug for SubscribeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscribeHandle")
            .field("stream_path", &self.stream_path)
            .field("kind", &self.kind)
            .field("gop_pending", &self.gop_pending.len())
            .finish()
    }
}

impl SubscribeHandle {
    /// Descriptor of the subscribed stream.
    pub fn descriptor(&self) -> &Arc<StreamDescriptor> {
        &self.channel.descriptor
    }

    /// Per-stream metrics.
    pub fn metrics(&self) -> &Arc<StreamMetrics> {
        &self.channel.metrics
    }

    /// Normalized stream path.
    pub fn stream_path(&self) -> &str {
        &self.stream_path
    }

    /// Receive the next packet.
    ///
    /// Yields queued GOP-cache fast-start packets first (never expired by
    /// `max_packet_age_ms`), then reads from the broadcast ring. Lagged
    /// packets are counted and skipped; stale live packets are dropped.
    pub async fn recv(&mut self) -> Result<MediaPacket, SubscribeError> {
        let max_age_ms = self.hub.inner.config.max_packet_age_ms;
        loop {
            if let Some(mut packet) = self.gop_pending.pop_front() {
                // Refresh the timestamp on replay: the cached packet may have
                // been received seconds ago, and its cache age must not be
                // reported as relay latency by `record_delivered`.
                packet.received_at = Instant::now();
                return Ok(packet);
            }
            match self.broadcast_rx.recv().await {
                Ok(HubPacket { hub_seq, packet }) => {
                    // Skip live packets already replayed from the GOP snapshot
                    // during the subscribe handoff window.
                    if let Some(last) = self.last_gop_hub_seq {
                        if hub_seq <= last {
                            continue;
                        }
                    }
                    if max_age_ms > 0
                        && !packet.is_config
                        && packet.received_at.elapsed() > Duration::from_millis(max_age_ms)
                    {
                        self.channel.metrics.add_stale_dropped(1);
                        self.hub.inner.metrics.add_stale_dropped(1);
                        continue;
                    }
                    return Ok(packet);
                }
                Err(RecvError::Lagged(skipped)) => {
                    self.channel.metrics.add_dropped(skipped);
                    self.hub.inner.metrics.add_dropped(skipped);
                    continue;
                }
                Err(RecvError::Closed) => return Err(SubscribeError::StreamClosed),
            }
        }
    }

    /// Record delivery metrics for a packet at egress time (e.g. right at the
    /// socket write). Updates `packets_out`, `bytes_out` and latency.
    ///
    /// Call this exactly once per delivered packet; [`Self::recv`] does not
    /// record egress metrics, so there is no double counting.
    pub fn record_delivered(&self, packet: &MediaPacket) {
        let latency_us = packet.received_at.elapsed().as_micros() as u64;
        let bytes = packet.payload.len();
        self.channel.metrics.record_out(bytes);
        self.channel.metrics.latency.record(latency_us);
        self.hub.inner.metrics.record_out(bytes);
        self.hub.inner.metrics.record_latency_us(latency_us);
    }

    /// Convenience: `recv()` followed by `record_delivered()`.
    pub async fn recv_delivered(&mut self) -> Result<MediaPacket, SubscribeError> {
        let packet = self.recv().await?;
        self.record_delivered(&packet);
        Ok(packet)
    }
}

impl Drop for SubscribeHandle {
    fn drop(&mut self) {
        self.hub.on_subscriber_dropped(&self.channel, self.kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    use bytes::Bytes;

    use crate::core::media::{MediaKind, PacketKind, TrackInfo};

    fn base_config(ring_capacity: usize) -> HubConfig {
        HubConfig {
            ring_capacity,
            gop_cache: false,
            max_gop_cache_packets: 128,
            max_packet_age_ms: 0,
        }
    }

    fn descriptor(path: &str) -> StreamDescriptor {
        StreamDescriptor {
            stream_path: path.to_string(),
            ingest_protocol: ProtocolKind::Rtsp,
            raw_sdp: Some("v=0\r\n".to_string()),
            tracks: vec![TrackInfo {
                track_id: 0,
                media_kind: MediaKind::Video,
                codec: crate::core::media::CodecKind::H264,
                payload_type: 96,
                clock_rate: 90_000,
                channels: None,
                control: "trackID=0".to_string(),
                fmtp: None,
                codec_config: None,
            }],
            rtmp_metadata: None,
            created_at_unix_ms: StreamDescriptor::now_unix_ms(),
        }
    }

    fn packet(seq: u16, payload: &[u8]) -> MediaPacket {
        MediaPacket::new(
            0,
            PacketKind::Rtp,
            96,
            seq,
            seq as u32 * 3000,
            false,
            false,
            false,
            Bytes::copy_from_slice(payload),
        )
    }

    fn config_packet(seq: u16, timestamp: u32, payload: &[u8]) -> MediaPacket {
        MediaPacket::new(
            0,
            PacketKind::RawAccessUnit,
            96,
            seq,
            timestamp,
            false,
            false,
            true,
            Bytes::copy_from_slice(payload),
        )
    }

    fn keyframe_packet(seq: u16, timestamp: u32) -> MediaPacket {
        MediaPacket::new(
            0,
            PacketKind::Rtp,
            96,
            seq,
            timestamp,
            true,
            true,
            false,
            Bytes::from_static(b"IDR"),
        )
    }

    #[tokio::test]
    async fn zero_copy_fanout_to_multiple_subscribers() {
        let hub = StreamHub::new(base_config(64));
        let publisher = hub.publish(descriptor("live/cam1/")).unwrap();
        assert_eq!(publisher.stream_path(), "/live/cam1");

        let mut sub_a = hub.subscribe("live/cam1").unwrap();
        let mut sub_b = hub.subscribe("/live/cam1").unwrap();
        assert_eq!(sub_a.descriptor().stream_path, "/live/cam1");
        assert_eq!(sub_a.stream_path(), "/live/cam1");

        let shared = Bytes::from(vec![0xABu8; 4096]);
        let original_ptr = shared.as_ptr();
        publisher.publish_packet(MediaPacket::new(
            0,
            PacketKind::Rtp,
            96,
            7,
            9000,
            true,
            true,
            false,
            shared.clone(),
        ));

        let pkt_a = sub_a.recv().await.unwrap();
        let pkt_b = sub_b.recv().await.unwrap();

        // Same allocation -> zero-copy fan-out.
        assert_eq!(pkt_a.payload.as_ptr(), original_ptr);
        assert_eq!(pkt_b.payload.as_ptr(), original_ptr);
        assert_eq!(pkt_a.payload.as_ptr(), pkt_b.payload.as_ptr());
        assert_eq!(pkt_a.payload, shared);
        assert_eq!(pkt_b.payload, shared);
        assert_eq!(pkt_a.sequence, 7);

        assert_eq!(sub_a.metrics().packets_in.load(Ordering::Relaxed), 1);
        assert_eq!(sub_a.metrics().bytes_in.load(Ordering::Relaxed), 4096);
        assert_eq!(hub.metrics().packets_in.load(Ordering::Relaxed), 1);
        assert_eq!(hub.metrics().bytes_in.load(Ordering::Relaxed), 4096);
    }

    #[tokio::test]
    async fn duplicate_publisher_rejected_until_previous_closes() {
        let hub = StreamHub::new(base_config(16));
        let first = hub.publish(descriptor("/live/cam1")).unwrap();
        let err = hub.publish(descriptor("/live/cam1")).unwrap_err();
        assert_eq!(err, HubError::StreamAlreadyExists("/live/cam1".to_string()));
        assert_eq!(hub.metrics().active_streams.load(Ordering::Relaxed), 1);

        drop(first);
        let second = hub.publish(descriptor("/live/cam1")).unwrap();
        assert_eq!(second.stream_path(), "/live/cam1");
        assert_eq!(hub.metrics().active_streams.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn subscribe_unknown_stream_returns_not_found() {
        let hub = StreamHub::new(base_config(16));
        let err = hub.subscribe("live/missing").unwrap_err();
        assert_eq!(err, HubError::StreamNotFound("/live/missing".to_string()));
        assert!(hub.get_descriptor("/live/missing").is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fast_subscriber_receives_all_packets_while_publisher_streams() {
        // Ring holds 64 packets (> 40 sent) so a healthy subscriber that keeps
        // up can never lag, regardless of scheduling jitter.
        let hub = StreamHub::new(base_config(64));
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();
        let mut fast = hub.subscribe("/live/cam1").unwrap();
        let fast_metrics = fast.metrics().clone();

        let fast_task = tokio::spawn(async move {
            let mut seqs = Vec::new();
            for _ in 0..40 {
                match fast.recv().await {
                    Ok(p) => seqs.push(p.sequence),
                    Err(_) => break,
                }
            }
            seqs
        });

        let start = Instant::now();
        for i in 0..40u16 {
            publisher.publish_packet(packet(i, &[i as u8; 64]));
            // Cooperative yield lets the healthy subscriber drain; the
            // publisher itself never waits on any subscriber.
            tokio::task::yield_now().await;
        }
        let publish_elapsed = start.elapsed();
        assert!(publish_elapsed < Duration::from_secs(1));

        let fast_seqs = tokio::time::timeout(Duration::from_secs(2), fast_task)
            .await
            .expect("fast subscriber must finish promptly")
            .unwrap();
        assert_eq!(
            fast_seqs,
            (0..40u16).collect::<Vec<_>>(),
            "fast subscriber must not lose packets"
        );
        assert_eq!(fast_metrics.dropped_packets.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn slow_subscriber_lag_shedding_does_not_block_publisher() {
        // Ring holds 16 packets; publisher sends 40 without any consumer
        // reading, proving sends are non-blocking and slow subscribers only
        // shed their own packets.
        let hub = StreamHub::new(base_config(16));
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();
        let mut slow = hub.subscribe("/live/cam1").unwrap();

        let start = Instant::now();
        for i in 0..40u16 {
            publisher.publish_packet(packet(i, &[i as u8; 64]));
        }
        let publish_elapsed = start.elapsed();
        assert!(
            publish_elapsed < Duration::from_secs(1),
            "publishing must never block on a slow subscriber"
        );

        // The slow subscriber lagged by 24 packets (40 sent - 16 retained).
        let first = slow.recv().await.unwrap();
        assert_eq!(slow.metrics().dropped_packets.load(Ordering::Relaxed), 24);
        assert_eq!(first.sequence, 24, "oldest packet still in the ring");
        // Remaining retained packets continue in order.
        for expected in 25..40u16 {
            let p = slow.recv().await.unwrap();
            assert_eq!(p.sequence, expected);
        }
        assert_eq!(hub.metrics().dropped_packets.load(Ordering::Relaxed), 24);
    }

    #[tokio::test]
    async fn stale_packets_are_expired_unless_config() {
        let hub = StreamHub::new(HubConfig {
            ring_capacity: 16,
            gop_cache: false,
            max_gop_cache_packets: 128,
            max_packet_age_ms: 40,
        });
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();
        let mut sub = hub.subscribe("/live/cam1").unwrap();

        publisher.publish_packet(packet(1, b"old"));
        tokio::time::sleep(Duration::from_millis(80)).await;
        publisher.publish_packet(packet(2, b"fresh"));

        // seq 1 is stale by receive time and skipped; seq 2 is delivered.
        let received = sub.recv().await.unwrap();
        assert_eq!(received.sequence, 2);
        assert_eq!(
            sub.metrics().stale_dropped_packets.load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            hub.metrics().stale_dropped_packets.load(Ordering::Relaxed),
            1
        );

        // Config packets bypass stale expiry.
        publisher.publish_packet(config_packet(10, 1000, b"SPS"));
        tokio::time::sleep(Duration::from_millis(80)).await;
        publisher.publish_packet(packet(11, b"fresh2"));

        let cfg = sub.recv().await.unwrap();
        assert!(cfg.is_config);
        assert_eq!(cfg.sequence, 10);
        let fresh = sub.recv().await.unwrap();
        assert_eq!(fresh.sequence, 11);
        assert_eq!(
            sub.metrics().stale_dropped_packets.load(Ordering::Relaxed),
            1,
            "config packet must not be counted as stale"
        );
    }

    #[tokio::test]
    async fn stale_packets_kept_when_max_age_is_zero() {
        let hub = StreamHub::new(base_config(16));
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();
        let mut sub = hub.subscribe("/live/cam1").unwrap();
        publisher.publish_packet(packet(1, b"old"));
        tokio::time::sleep(Duration::from_millis(30)).await;
        let received = sub.recv().await.unwrap();
        assert_eq!(received.sequence, 1);
        assert_eq!(
            sub.metrics().stale_dropped_packets.load(Ordering::Relaxed),
            0
        );
    }

    #[tokio::test]
    async fn gop_cache_fast_start_delivers_config_and_keyframe_burst() {
        let hub = StreamHub::new(HubConfig {
            ring_capacity: 64,
            gop_cache: true,
            max_gop_cache_packets: 128,
            max_packet_age_ms: 500,
        });
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();

        // Packet before first keyframe must not enter the GOP cache.
        publisher.publish_packet(packet(1, b"pre-keyframe"));
        // SPS + PPS share a timestamp (one parameter-set burst, same track).
        publisher.publish_packet(config_packet(0, 1000, b"SPS"));
        publisher.publish_packet(config_packet(1, 1000, b"PPS"));
        // Keyframe + two delta packets.
        publisher.publish_packet(keyframe_packet(2, 9000));
        publisher.publish_packet(packet(3, b"D1"));
        publisher.publish_packet(packet(4, b"D2"));

        // Late joiner receives the cached fast-start burst first.
        let mut late = hub.subscribe("/live/cam1").unwrap();
        let expected: [&[u8]; 5] = [b"SPS", b"PPS", b"IDR", b"D1", b"D2"];
        for want in expected {
            let p = late.recv().await.unwrap();
            assert_eq!(&p.payload[..], want);
        }

        // Live packets continue seamlessly afterwards.
        publisher.publish_packet(packet(5, b"live"));
        let live = late.recv().await.unwrap();
        assert_eq!(live.sequence, 5);
        assert_eq!(&live.payload[..], b"live");

        // Early (non-late) subscriber got live packets from the start, no duplicates
        // were injected into its stream beyond what it subscribed to.
        let mut early = hub.subscribe("/live/cam1").unwrap();
        let first = early.recv().await.unwrap();
        assert_eq!(first.sequence, 0, "early joiner starts from cached SPS");
    }

    #[tokio::test]
    async fn gop_cache_is_capped_and_new_config_set_replaces_old() {
        let hub = StreamHub::new(HubConfig {
            ring_capacity: 64,
            gop_cache: true,
            max_gop_cache_packets: 4,
            max_packet_age_ms: 0,
        });
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();

        publisher.publish_packet(config_packet(0, 1000, b"SPS1"));
        publisher.publish_packet(config_packet(1, 1000, b"PPS1"));
        publisher.publish_packet(keyframe_packet(2, 9000));
        // Many deltas; cache is strictly capped at 4 total packets.
        for i in 0..10u16 {
            publisher.publish_packet(packet(3 + i, b"D"));
        }

        let mut late = hub.subscribe("/live/cam1").unwrap();
        let got: Vec<Vec<u8>> = {
            let mut v = Vec::new();
            for _ in 0..4 {
                v.push(late.recv().await.unwrap().payload.to_vec());
            }
            v
        };
        assert_eq!(
            got,
            vec![
                b"SPS1".to_vec(),
                b"PPS1".to_vec(),
                b"IDR".to_vec(),
                b"D".to_vec(),
            ]
        );

        // Next live packet after the cache snapshot is the 11th delta (seq 13).
        publisher.publish_packet(packet(13, b"LIVE"));
        let live = late.recv().await.unwrap();
        assert_eq!(live.sequence, 13);

        // New config set (different timestamp) replaces the old set, and a new
        // keyframe resets the GOP burst.
        publisher.publish_packet(config_packet(20, 5000, b"SPS2"));
        publisher.publish_packet(config_packet(21, 5000, b"PPS2"));
        publisher.publish_packet(keyframe_packet(22, 20000));

        let mut late2 = hub.subscribe("/live/cam1").unwrap();
        let p = late2.recv().await.unwrap();
        assert_eq!(&p.payload[..], b"SPS2");
        let p = late2.recv().await.unwrap();
        assert_eq!(&p.payload[..], b"PPS2");
        let p = late2.recv().await.unwrap();
        assert_eq!(&p.payload[..], b"IDR");
    }

    #[tokio::test]
    async fn lifecycle_events_published_and_closed() {
        let hub = StreamHub::new(base_config(16));
        let mut events = hub.subscribe_events();

        let publisher = hub.publish(descriptor("live/cam1")).unwrap();
        match events.recv().await.unwrap() {
            StreamEvent::Published {
                stream_path,
                descriptor,
            } => {
                assert_eq!(stream_path, "/live/cam1");
                assert_eq!(descriptor.stream_path, "/live/cam1");
                assert_eq!(descriptor.tracks.len(), 1);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let mut sub = hub.subscribe("/live/cam1").unwrap();
        drop(publisher);

        // Subscribers observe closure.
        assert_eq!(sub.recv().await.unwrap_err(), SubscribeError::StreamClosed);

        match events.recv().await.unwrap() {
            StreamEvent::Closed { stream_path } => assert_eq!(stream_path, "/live/cam1"),
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(hub.list_streams().is_empty());
    }

    #[tokio::test]
    async fn publish_handle_drop_cleanup_and_safe_republish() {
        let hub = StreamHub::new(base_config(16));
        let first = hub.publish(descriptor("/live/cam1")).unwrap();
        assert!(hub.get_descriptor("live/cam1/").is_some());
        assert_eq!(hub.list_streams().len(), 1);
        assert_eq!(hub.metrics().active_streams.load(Ordering::Relaxed), 1);

        let mut old_sub = hub.subscribe("/live/cam1").unwrap();

        // Explicit close removes the stream and closes subscribers.
        first.close();
        assert!(first.is_closed());
        assert_eq!(
            old_sub.recv().await.unwrap_err(),
            SubscribeError::StreamClosed
        );
        assert!(hub.get_descriptor("/live/cam1").is_none());
        assert!(hub.list_streams().is_empty());
        assert_eq!(hub.metrics().active_streams.load(Ordering::Relaxed), 0);

        // Re-publish on the same path succeeds cleanly.
        let second = hub.publish(descriptor("/live/cam1")).unwrap();
        assert!(hub.get_descriptor("/live/cam1").is_some());
        let mut new_sub = hub.subscribe("/live/cam1").unwrap();
        second.publish_packet(packet(42, b"new-stream"));
        assert_eq!(new_sub.recv().await.unwrap().sequence, 42);

        // Dropping the old handle again must NOT remove the new publisher.
        drop(first);
        assert!(hub.get_descriptor("/live/cam1").is_some());
        assert_eq!(hub.metrics().active_streams.load(Ordering::Relaxed), 1);

        // Dropping the active handle closes the new stream too.
        drop(second);
        assert!(hub.get_descriptor("/live/cam1").is_none());
        assert_eq!(
            new_sub.recv().await.unwrap_err(),
            SubscribeError::StreamClosed
        );
    }

    #[tokio::test]
    async fn subscriber_gauges_track_clients_and_relays() {
        let hub = StreamHub::new(base_config(16));
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();

        let client = hub.subscribe("/live/cam1").unwrap();
        let client_metrics = client.metrics().clone();
        let relay = hub.subscribe_relay("/live/cam1").unwrap();
        let relay_metrics = relay.metrics().clone();
        assert!(Arc::ptr_eq(&client_metrics, &relay_metrics));

        assert_eq!(client_metrics.active_subscribers.load(Ordering::Relaxed), 1);
        assert_eq!(client_metrics.active_relays.load(Ordering::Relaxed), 1);
        assert_eq!(hub.metrics().active_subscribers.load(Ordering::Relaxed), 1);
        assert_eq!(hub.metrics().active_relays.load(Ordering::Relaxed), 1);

        let summaries = hub.list_streams();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].active_subscribers, 1);
        assert_eq!(summaries[0].active_relays, 1);

        drop(client);
        assert_eq!(client_metrics.active_subscribers.load(Ordering::Relaxed), 0);
        assert_eq!(client_metrics.active_relays.load(Ordering::Relaxed), 1);
        assert_eq!(hub.metrics().active_subscribers.load(Ordering::Relaxed), 0);
        assert_eq!(hub.metrics().active_relays.load(Ordering::Relaxed), 1);

        let snap = hub.metrics_snapshot();
        let stream_snap = snap
            .streams
            .iter()
            .find(|s| s.stream_path == "/live/cam1")
            .unwrap();
        assert_eq!(stream_snap.active_subscribers, 0);
        assert_eq!(stream_snap.active_relays, 1);

        drop(relay);
        assert_eq!(relay_metrics.active_relays.load(Ordering::Relaxed), 0);
        assert_eq!(hub.metrics().active_relays.load(Ordering::Relaxed), 0);

        // Publisher is still alive.
        publisher.publish_packet(packet(1, b"x"));
    }

    #[tokio::test]
    async fn record_delivered_updates_egress_metrics_without_double_counting() {
        let hub = StreamHub::new(base_config(16));
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();
        let mut sub = hub.subscribe("/live/cam1").unwrap();

        publisher.publish_packet(packet(1, b"abc"));
        let p1 = sub.recv().await.unwrap();
        // `recv` alone does not record egress metrics.
        assert_eq!(sub.metrics().packets_out.load(Ordering::Relaxed), 0);
        assert_eq!(sub.metrics().bytes_out.load(Ordering::Relaxed), 0);
        assert_eq!(sub.metrics().latency.count(), 0);

        sub.record_delivered(&p1);
        assert_eq!(sub.metrics().packets_out.load(Ordering::Relaxed), 1);
        assert_eq!(sub.metrics().bytes_out.load(Ordering::Relaxed), 3);
        assert_eq!(sub.metrics().latency.count(), 1);
        assert_eq!(hub.metrics().packets_out.load(Ordering::Relaxed), 1);
        assert_eq!(hub.metrics().bytes_out.load(Ordering::Relaxed), 3);
        assert_eq!(hub.metrics().latency.count(), 1);

        publisher.publish_packet(packet(2, b"defg"));
        let p2 = sub.recv_delivered().await.unwrap();
        assert_eq!(p2.sequence, 2);
        assert_eq!(sub.metrics().packets_out.load(Ordering::Relaxed), 2);
        assert_eq!(sub.metrics().bytes_out.load(Ordering::Relaxed), 7);
        assert_eq!(sub.metrics().latency.count(), 2);
        assert_eq!(hub.metrics().packets_out.load(Ordering::Relaxed), 2);
        assert_eq!(hub.metrics().bytes_out.load(Ordering::Relaxed), 7);
        assert_eq!(hub.metrics().latency.count(), 2);
    }

    #[tokio::test]
    async fn list_streams_and_metrics_snapshot_aggregate() {
        let hub = StreamHub::new(base_config(16));
        let p1 = hub.publish(descriptor("live/cam2")).unwrap();
        let p2 = hub.publish(descriptor("/live/cam1")).unwrap();
        let _sub = hub.subscribe("/live/cam1").unwrap();

        p2.publish_packet(packet(1, b"hello"));
        p1.publish_packet(packet(1, b"world!"));

        let streams = hub.list_streams();
        assert_eq!(
            streams
                .iter()
                .map(|s| s.stream_path.as_str())
                .collect::<Vec<_>>(),
            vec!["/live/cam1", "/live/cam2"]
        );
        assert_eq!(streams[0].track_count, 1);
        assert_eq!(streams[0].active_subscribers, 1);
        assert_eq!(streams[0].packets_in, 1);
        assert_eq!(streams[0].bytes_in, 5);
        assert_eq!(streams[1].bytes_in, 6);

        let snap = hub.metrics_snapshot();
        assert_eq!(snap.total_streams, 2);
        assert_eq!(snap.packets_in, 2);
        assert_eq!(snap.bytes_in, 11);
        assert_eq!(snap.active_streams, 2);
        assert_eq!(snap.active_subscribers, 1);
        let json = serde_json::to_string(&snap).unwrap();
        let back: MetricsSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(snap, back);

        drop(p1);
        drop(p2);
        assert!(hub.list_streams().is_empty());
        assert_eq!(hub.metrics_snapshot().total_streams, 0);
    }

    #[tokio::test]
    async fn publish_after_close_is_ignored() {
        let hub = StreamHub::new(base_config(16));
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();
        let mut sub = hub.subscribe("/live/cam1").unwrap();
        publisher.close();
        // Publishing on a closed handle must not panic or resurrect the stream.
        publisher.publish_packet(packet(1, b"late"));
        assert!(hub.get_descriptor("/live/cam1").is_none());
        assert_eq!(sub.recv().await.unwrap_err(), SubscribeError::StreamClosed);
        assert_eq!(publisher.metrics().packets_in.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn gop_cache_replay_refreshes_received_at_for_latency() {
        let hub = StreamHub::new(HubConfig {
            ring_capacity: 64,
            gop_cache: true,
            max_gop_cache_packets: 128,
            // Deliberately larger than the sleep so only the refreshed
            // `received_at` (not stale bypass) keeps these packets delivered.
            max_packet_age_ms: 500,
        });
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();
        publisher.publish_packet(config_packet(0, 1000, b"SPS"));
        publisher.publish_packet(keyframe_packet(1, 9000));

        // Let the cached packets age well beyond 50ms before a late joiner
        // replays them.
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut late = hub.subscribe("/live/cam1").unwrap();
        for _ in 0..2 {
            let packet = late.recv().await.unwrap();
            assert!(
                packet.received_at.elapsed() < Duration::from_millis(50),
                "cached packet replay must refresh received_at"
            );
            late.record_delivered(&packet);
        }

        let summary = late.metrics().latency.summary();
        assert_eq!(summary.samples, 2);
        assert!(
            summary.max_us < 50_000,
            "GOP cache age polluted latency tracking: {}us",
            summary.max_us
        );
        assert!(
            summary.avg_us < 50_000,
            "GOP cache age polluted average latency: {}us",
            summary.avg_us
        );
        let global = hub.metrics().latency.summary();
        assert_eq!(global.samples, 2);
        assert!(global.max_us < 50_000);
    }

    #[tokio::test]
    async fn gop_to_live_handoff_has_no_duplicate_delivery() {
        let hub = StreamHub::new(HubConfig {
            ring_capacity: 64,
            gop_cache: true,
            max_gop_cache_packets: 128,
            max_packet_age_ms: 0,
        });
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();

        // Deterministically reproduce the subscribe handoff boundary:
        // attach to the broadcast ring, then publish packets (they land in
        // BOTH the GOP cache and the ring), then snapshot the GOP cache.
        let channel = {
            let map = hub.inner.channels.read();
            map.get("/live/cam1").cloned().unwrap()
        };
        let rx = channel.subscribe_receiver().unwrap();

        publisher.publish_packet(config_packet(0, 1000, b"SPS"));
        publisher.publish_packet(keyframe_packet(1, 9000));
        publisher.publish_packet(packet(2, b"D1"));

        let (gop_packets, last_gop_hub_seq) = channel.snapshot_gop();
        assert_eq!(gop_packets.len(), 3);
        assert_eq!(last_gop_hub_seq, Some(2));

        let mut sub = SubscribeHandle {
            hub: hub.clone(),
            channel: channel.clone(),
            stream_path: "/live/cam1".to_string(),
            broadcast_rx: rx,
            gop_pending: gop_packets.into(),
            last_gop_hub_seq,
            kind: SubscriberKind::Client,
        };
        channel.metrics.inc_subscribers();
        hub.inner.metrics.inc_subscribers();

        // Live packets after the snapshot are delivered normally.
        publisher.publish_packet(packet(3, b"D2"));

        let mut seqs = Vec::new();
        for _ in 0..4 {
            seqs.push(sub.recv().await.unwrap().sequence);
        }
        assert_eq!(
            seqs,
            vec![0, 1, 2, 3],
            "each packet must be delivered exactly once across the handoff"
        );
        // No duplicate residue remains in the ring.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), sub.recv())
                .await
                .is_err(),
            "unexpected extra packet after handoff"
        );
    }

    #[tokio::test]
    async fn rtcp_packets_are_not_cached_in_gop() {
        let hub = StreamHub::new(HubConfig {
            ring_capacity: 64,
            gop_cache: true,
            max_gop_cache_packets: 128,
            max_packet_age_ms: 0,
        });
        let publisher = hub.publish(descriptor("/live/cam1")).unwrap();

        let rtcp = |seq: u16| {
            MediaPacket::new(
                0,
                PacketKind::Rtcp,
                200,
                seq,
                0,
                false,
                false,
                false,
                Bytes::from_static(b"SR"),
            )
        };

        publisher.publish_packet(keyframe_packet(1, 9000));
        publisher.publish_packet(rtcp(2));
        publisher.publish_packet(packet(3, b"D1"));

        // Cache must hold keyframe + delta only; the RTCP between them is not
        // replayed to a late joiner.
        let mut late = hub.subscribe("/live/cam1").unwrap();
        let first = late.recv().await.unwrap();
        assert_eq!((first.sequence, first.kind), (1, PacketKind::Rtp));
        let second = late.recv().await.unwrap();
        assert_eq!((second.sequence, second.kind), (3, PacketKind::Rtp));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), late.recv())
                .await
                .is_err(),
            "RTCP must not be present in the GOP cache"
        );

        // RTCP still flows live via the broadcast ring.
        publisher.publish_packet(rtcp(4));
        let live = late.recv().await.unwrap();
        assert_eq!(live.sequence, 4);
        assert_eq!(live.kind, PacketKind::Rtcp);
    }
}
