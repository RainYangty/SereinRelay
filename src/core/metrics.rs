//! Lock-free counters and lightweight latency sampling for the relay hot path.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Number of recent latency samples retained for percentile estimation.
pub const LATENCY_RING_CAPACITY: usize = 1024;

#[derive(Debug)]
struct LatencyInner {
    ring: Vec<u64>,
    next: usize,
    filled: usize,
    count: u64,
    sum_us: u64,
    max_us: u64,
}

/// Tracks recent relay latency samples (publisher receive -> subscriber delivery)
/// in microseconds. Uses atomics-free fast path: one short `parking_lot::Mutex`
/// around a fixed-size ring, with cumulative count/sum/max kept alongside.
#[derive(Debug)]
pub struct LatencyTracker {
    inner: Mutex<LatencyInner>,
}

impl Default for LatencyTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyTracker {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(LatencyInner {
                ring: vec![0; LATENCY_RING_CAPACITY],
                next: 0,
                filled: 0,
                count: 0,
                sum_us: 0,
                max_us: 0,
            }),
        }
    }

    /// Record a latency sample in microseconds.
    pub fn record(&self, sample_us: u64) {
        let mut inner = self.inner.lock();
        let slot = inner.next;
        inner.ring[slot] = sample_us;
        inner.next = (slot + 1) % LATENCY_RING_CAPACITY;
        if inner.filled < LATENCY_RING_CAPACITY {
            inner.filled += 1;
        }
        inner.count += 1;
        inner.sum_us = inner.sum_us.saturating_add(sample_us);
        if sample_us > inner.max_us {
            inner.max_us = sample_us;
        }
    }

    /// Record a latency sample in microseconds (alias for readability at call sites).
    pub fn record_us(&self, sample_us: u64) {
        self.record(sample_us);
    }

    /// Total number of samples ever recorded.
    pub fn count(&self) -> u64 {
        self.inner.lock().count
    }

    /// Lifetime average latency in microseconds (0 if no samples).
    pub fn avg_us(&self) -> u64 {
        let inner = self.inner.lock();
        if inner.count == 0 {
            0
        } else {
            inner.sum_us / inner.count
        }
    }

    /// Maximum latency observed in microseconds.
    pub fn max_us(&self) -> u64 {
        self.inner.lock().max_us
    }

    /// Percentile (0..=100) over the most recent ring samples.
    pub fn percentile_us(&self, p: u8) -> u64 {
        let inner = self.inner.lock();
        if inner.filled == 0 {
            return 0;
        }
        let mut samples = inner.ring[..inner.filled].to_vec();
        drop(inner);
        samples.sort_unstable();
        let p = p.min(100) as usize;
        let idx = ((samples.len() - 1) * p) / 100;
        samples[idx]
    }

    /// Produce a serializable summary of the tracked latency.
    pub fn summary(&self) -> LatencySummary {
        let inner = self.inner.lock();
        let count = inner.count;
        let avg_us = if count == 0 { 0 } else { inner.sum_us / count };
        let max_us = inner.max_us;
        let filled = inner.filled;
        if filled == 0 {
            return LatencySummary {
                samples: count,
                avg_us,
                p50_us: 0,
                p95_us: 0,
                p99_us: 0,
                max_us,
            };
        }
        let mut samples = inner.ring[..filled].to_vec();
        drop(inner);
        samples.sort_unstable();
        let at = |p: usize| samples[((samples.len() - 1) * p) / 100];
        LatencySummary {
            samples: count,
            avg_us,
            p50_us: at(50),
            p95_us: at(95),
            p99_us: at(99),
            max_us,
        }
    }
}

/// Serializable latency summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LatencySummary {
    pub samples: u64,
    pub avg_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

/// Per-stream atomic counters.
#[derive(Debug, Default)]
pub struct StreamMetrics {
    pub packets_in: AtomicU64,
    pub bytes_in: AtomicU64,
    pub packets_out: AtomicU64,
    pub bytes_out: AtomicU64,
    pub dropped_packets: AtomicU64,
    pub stale_dropped_packets: AtomicU64,
    pub active_subscribers: AtomicI64,
    pub active_relays: AtomicI64,
    pub latency: LatencyTracker,
}

impl StreamMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an ingress packet (counts + payload bytes).
    pub fn record_in(&self, bytes: usize) {
        self.packets_in.fetch_add(1, Ordering::Relaxed);
        self.bytes_in.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Record a delivered (or enqueued-for-delivery) egress packet.
    pub fn record_out(&self, bytes: usize) {
        self.packets_out.fetch_add(1, Ordering::Relaxed);
        self.bytes_out.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Record packets dropped due to broadcast lag.
    pub fn add_dropped(&self, skipped: u64) {
        self.dropped_packets.fetch_add(skipped, Ordering::Relaxed);
    }

    /// Record packets dropped due to `max_packet_age_ms` expiry.
    pub fn add_stale_dropped(&self, n: u64) {
        self.stale_dropped_packets.fetch_add(n, Ordering::Relaxed);
    }

    /// Increment the active subscriber gauge.
    pub fn inc_subscribers(&self) {
        self.active_subscribers.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement the active subscriber gauge (saturating at zero).
    pub fn dec_subscribers(&self) {
        saturating_dec(&self.active_subscribers);
    }

    /// Increment the active relay gauge.
    pub fn inc_relays(&self) {
        self.active_relays.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement the active relay gauge (saturating at zero).
    pub fn dec_relays(&self) {
        saturating_dec(&self.active_relays);
    }

    /// Produce a serializable snapshot for this stream.
    pub fn snapshot(&self, stream_path: &str) -> StreamMetricsSnapshot {
        StreamMetricsSnapshot {
            stream_path: stream_path.to_string(),
            packets_in: self.packets_in.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            stale_dropped_packets: self.stale_dropped_packets.load(Ordering::Relaxed),
            active_subscribers: self.active_subscribers.load(Ordering::Relaxed).max(0) as u64,
            active_relays: self.active_relays.load(Ordering::Relaxed).max(0) as u64,
            latency: self.latency.summary(),
        }
    }
}

fn saturating_dec(counter: &AtomicI64) {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let next = if cur <= 0 { 0 } else { cur - 1 };
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => cur = actual,
        }
    }
}

/// Serializable per-stream metrics snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMetricsSnapshot {
    pub stream_path: String,
    pub packets_in: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub bytes_out: u64,
    pub dropped_packets: u64,
    pub stale_dropped_packets: u64,
    pub active_subscribers: u64,
    pub active_relays: u64,
    pub latency: LatencySummary,
}

/// Aggregated global counters across all streams.
#[derive(Debug)]
pub struct GlobalMetrics {
    started_at: Instant,
    pub packets_in: AtomicU64,
    pub bytes_in: AtomicU64,
    pub packets_out: AtomicU64,
    pub bytes_out: AtomicU64,
    pub dropped_packets: AtomicU64,
    pub stale_dropped_packets: AtomicU64,
    pub active_streams: AtomicI64,
    pub active_subscribers: AtomicI64,
    pub active_relays: AtomicI64,
    pub latency: LatencyTracker,
}

impl Default for GlobalMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl GlobalMetrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            packets_in: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            packets_out: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
            stale_dropped_packets: AtomicU64::new(0),
            active_streams: AtomicI64::new(0),
            active_subscribers: AtomicI64::new(0),
            active_relays: AtomicI64::new(0),
            latency: LatencyTracker::new(),
        }
    }

    pub fn record_in(&self, bytes: usize) {
        self.packets_in.fetch_add(1, Ordering::Relaxed);
        self.bytes_in.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_out(&self, bytes: usize) {
        self.packets_out.fetch_add(1, Ordering::Relaxed);
        self.bytes_out.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn add_dropped(&self, skipped: u64) {
        self.dropped_packets.fetch_add(skipped, Ordering::Relaxed);
    }

    pub fn add_stale_dropped(&self, n: u64) {
        self.stale_dropped_packets.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_streams(&self) {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_streams(&self) {
        saturating_dec(&self.active_streams);
    }

    pub fn inc_subscribers(&self) {
        self.active_subscribers.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_subscribers(&self) {
        saturating_dec(&self.active_subscribers);
    }

    pub fn inc_relays(&self) {
        self.active_relays.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_relays(&self) {
        saturating_dec(&self.active_relays);
    }

    /// Record a global latency sample in microseconds.
    pub fn record_latency_us(&self, sample_us: u64) {
        self.latency.record(sample_us);
    }

    /// Uptime in whole seconds.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Build a serializable snapshot aggregating per-stream snapshots.
    pub fn snapshot(&self, streams: Vec<StreamMetricsSnapshot>) -> MetricsSnapshot {
        MetricsSnapshot {
            uptime_secs: self.uptime_secs(),
            total_streams: streams.len(),
            packets_in: self.packets_in.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            stale_dropped_packets: self.stale_dropped_packets.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed).max(0) as u64,
            active_subscribers: self.active_subscribers.load(Ordering::Relaxed).max(0) as u64,
            active_relays: self.active_relays.load(Ordering::Relaxed).max(0) as u64,
            latency: self.latency.summary(),
            streams,
        }
    }
}

/// Serializable aggregate metrics snapshot exposed by the stats endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub uptime_secs: u64,
    pub total_streams: usize,
    pub packets_in: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub bytes_out: u64,
    pub dropped_packets: u64,
    pub stale_dropped_packets: u64,
    pub active_streams: u64,
    pub active_subscribers: u64,
    pub active_relays: u64,
    pub latency: LatencySummary,
    pub streams: Vec<StreamMetricsSnapshot>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_tracker_percentiles_and_summary() {
        let tracker = LatencyTracker::new();
        assert_eq!(tracker.summary(), LatencySummary::default());
        assert_eq!(tracker.avg_us(), 0);
        assert_eq!(tracker.max_us(), 0);

        for i in 1..=100u64 {
            tracker.record(i * 10);
        }
        assert_eq!(tracker.count(), 100);
        assert_eq!(tracker.avg_us(), 505);
        assert_eq!(tracker.max_us(), 1000);
        assert_eq!(tracker.percentile_us(50), 500);
        assert_eq!(tracker.percentile_us(100), 1000);

        let summary = tracker.summary();
        assert_eq!(summary.samples, 100);
        assert_eq!(summary.avg_us, 505);
        assert_eq!(summary.p50_us, 500);
        assert!(summary.p95_us >= 950 && summary.p95_us <= 960);
        assert!(summary.p99_us >= 990 && summary.p99_us <= 1000);
        assert_eq!(summary.max_us, 1000);
    }

    #[test]
    fn latency_tracker_ring_wraps_bounded() {
        let tracker = LatencyTracker::new();
        for _ in 0..(LATENCY_RING_CAPACITY * 2) {
            tracker.record(100);
        }
        assert_eq!(tracker.count() as usize, LATENCY_RING_CAPACITY * 2);
        let summary = tracker.summary();
        assert_eq!(summary.p50_us, 100);
        assert_eq!(summary.p99_us, 100);
        assert_eq!(summary.max_us, 100);
    }

    #[test]
    fn stream_metrics_counters_and_snapshot() {
        let m = StreamMetrics::new();
        m.record_in(100);
        m.record_in(50);
        m.record_out(25);
        m.add_dropped(3);
        m.add_stale_dropped(2);
        m.inc_subscribers();
        m.inc_subscribers();
        m.dec_subscribers();
        m.inc_relays();
        m.latency.record(250);

        let snap = m.snapshot("/live/cam1");
        assert_eq!(snap.stream_path, "/live/cam1");
        assert_eq!(snap.packets_in, 2);
        assert_eq!(snap.bytes_in, 150);
        assert_eq!(snap.packets_out, 1);
        assert_eq!(snap.bytes_out, 25);
        assert_eq!(snap.dropped_packets, 3);
        assert_eq!(snap.stale_dropped_packets, 2);
        assert_eq!(snap.active_subscribers, 1);
        assert_eq!(snap.active_relays, 1);
        assert_eq!(snap.latency.avg_us, 250);

        // Decrement saturates at zero.
        m.dec_relays();
        m.dec_relays();
        assert_eq!(m.active_relays.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn global_metrics_snapshot_is_serializable() {
        let g = GlobalMetrics::new();
        g.record_in(10);
        g.record_out(5);
        g.add_dropped(1);
        g.add_stale_dropped(4);
        g.inc_streams();
        g.inc_subscribers();
        g.inc_relays();
        g.record_latency_us(123);

        let stream = StreamMetrics::new().snapshot("/a");
        let snap = g.snapshot(vec![stream]);
        assert_eq!(snap.total_streams, 1);
        assert_eq!(snap.packets_in, 1);
        assert_eq!(snap.bytes_in, 10);
        assert_eq!(snap.packets_out, 1);
        assert_eq!(snap.bytes_out, 5);
        assert_eq!(snap.dropped_packets, 1);
        assert_eq!(snap.stale_dropped_packets, 4);
        assert_eq!(snap.active_streams, 1);
        assert_eq!(snap.active_subscribers, 1);
        assert_eq!(snap.active_relays, 1);
        assert_eq!(snap.latency.avg_us, 123);

        let json = serde_json::to_string(&snap).unwrap();
        let back: MetricsSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(snap, back);
    }
}
