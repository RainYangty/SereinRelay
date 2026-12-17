//! End-to-end integration tests for SRT HSv5 ingest/egress, SrtServer,
//! SrtPushTarget / SrtPullSource, RelayManager SRT forwarding, cross-protocol
//! SRT <-> RTMP/RTSP bridges, ARQ NAK recovery and publish token auth.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use serein_relay::config::{
    normalize_stream_path, HubConfig, PullSourceConfig, PushRule, PushTargetConfig, RelayConfig,
    RtmpConfig, RtspConfig, SrtConfig, TransportPreference,
};
use serein_relay::core::media::{CodecKind, PacketKind, ProtocolKind};
use serein_relay::protocols::rtmp::bridge::FlvFrame;
use serein_relay::protocols::rtmp::flv::{
    build_avcc_from_sps_pps, build_opus_head, track_info_from_aac_asc, track_info_from_avcc,
    track_info_from_opus_head,
};
use serein_relay::protocols::rtmp::{RtmpPullSource, RtmpPushTarget, RtmpServer};
use serein_relay::protocols::rtsp::{RtspPullSource, RtspPushTarget, RtspServer};
use serein_relay::protocols::srt::packet::{
    format_stream_id, SrtDataPacket, SrtHandshake, SrtHsExtension, SrtPacket, SrtStreamMode,
    HS_REJ_BADSECRET, HS_TYPE_CONCLUSION, HS_TYPE_INDUCTION, SRT_LIVE_FLAGS, SRT_MAGIC,
    SRT_VERSION_1_4_1,
};
use serein_relay::protocols::srt::{
    SrtProtocolFactory, SrtPullSource, SrtPushTarget, SrtServer, TsMuxer,
};
use serein_relay::{
    IngestSource, MediaPacket, ProtocolRegistry, RelayError, RelayManager, RelayTarget,
    StreamDescriptor, StreamHub,
};

fn test_hub_config() -> HubConfig {
    HubConfig {
        ring_capacity: 256,
        gop_cache: true,
        max_gop_cache_packets: 128,
        max_packet_age_ms: 5000,
    }
}

fn test_srt_config() -> SrtConfig {
    SrtConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        latency_ms: 120,
        ..SrtConfig::default()
    }
}

fn test_rtmp_config() -> RtmpConfig {
    RtmpConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        ..RtmpConfig::default()
    }
}

fn test_rtsp_config() -> RtspConfig {
    RtspConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        udp_port_range: (30000, 59998),
        ..RtspConfig::default()
    }
}

// ---------------------------------------------------------------------------
// Server harnesses
// ---------------------------------------------------------------------------

struct TestSrtServer {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<Result<(), RelayError>>,
}

impl TestSrtServer {
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        match timeout(Duration::from_secs(3), self.task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => panic!("srt server returned error: {err}"),
            Ok(Err(join_err)) => panic!("srt server task failed: {join_err}"),
            Err(_) => panic!("srt server shutdown timed out"),
        }
    }
}

async fn start_srt_server(hub: Arc<StreamHub>, config: SrtConfig) -> TestSrtServer {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (shutdown, rx) = watch::channel(false);
    let server = SrtServer::new(config);
    let task = tokio::spawn(async move { server.run_with_socket(socket, hub, rx).await });
    TestSrtServer {
        addr,
        shutdown,
        task,
    }
}

struct TestRtmpServer {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<Result<(), RelayError>>,
}

impl TestRtmpServer {
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        match timeout(Duration::from_secs(3), self.task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => panic!("rtmp server returned error: {err}"),
            Ok(Err(join_err)) => panic!("rtmp server task failed: {join_err}"),
            Err(_) => panic!("rtmp server shutdown timed out"),
        }
    }
}

async fn start_rtmp_server(hub: Arc<StreamHub>, config: RtmpConfig) -> TestRtmpServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, rx) = watch::channel(false);
    let server = RtmpServer::new(config);
    let task = tokio::spawn(async move { server.run_with_listener(listener, hub, rx).await });
    TestRtmpServer {
        addr,
        shutdown,
        task,
    }
}

struct TestRtspServer {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<Result<(), RelayError>>,
}

impl TestRtspServer {
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        match timeout(Duration::from_secs(3), self.task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => panic!("rtsp server returned error: {err}"),
            Ok(Err(join_err)) => panic!("rtsp server task failed: {join_err}"),
            Err(_) => panic!("rtsp server shutdown timed out"),
        }
    }
}

async fn start_rtsp_server(hub: Arc<StreamHub>, config: RtspConfig) -> TestRtspServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, rx) = watch::channel(false);
    let server = RtspServer::new(config);
    let task = tokio::spawn(async move { server.run_with_listener(listener, hub, rx).await });
    TestRtspServer {
        addr,
        shutdown,
        task,
    }
}

// ---------------------------------------------------------------------------
// Wait / collect helpers
// ---------------------------------------------------------------------------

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

async fn wait_for_stream(
    hub: &Arc<StreamHub>,
    path: &str,
    min_tracks: usize,
    wait: Duration,
) -> Arc<StreamDescriptor> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(desc) = hub.get_descriptor(path) {
            if desc.tracks.len() >= min_tracks {
                return desc;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for stream {path} with >= {min_tracks} tracks"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_packets(hub: &Arc<StreamHub>, path: &str, min_packets: u64, wait: Duration) {
    let deadline = Instant::now() + wait;
    loop {
        let packets = hub
            .list_streams()
            .into_iter()
            .find(|s| s.stream_path == normalize_stream_path(path))
            .map(|s| s.packets_in)
            .unwrap_or(0);
        if packets >= min_packets {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {min_packets} packets on {path} (have {packets})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn collect_packets(
    hub: &Arc<StreamHub>,
    path: &str,
    min_packets: usize,
    wait: Duration,
) -> Vec<MediaPacket> {
    let mut sub = hub.subscribe(path).expect("subscribe to stream");
    let deadline = Instant::now() + wait;
    let mut out = Vec::new();
    while out.len() < min_packets {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out collecting packets on {path}: have {} want {min_packets}",
            out.len()
        );
        match timeout(remaining, sub.recv()).await {
            Ok(Ok(pkt)) => out.push(pkt),
            Ok(Err(err)) => panic!("stream {path} closed while collecting: {err}"),
            Err(_) => {}
        }
    }
    out
}

async fn stop_push_task(
    shutdown: watch::Sender<bool>,
    task: JoinHandle<Result<(), RelayError>>,
) {
    let _ = shutdown.send(true);
    match timeout(Duration::from_secs(3), task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(err))) => panic!("push task returned error: {err}"),
        Ok(Err(join_err)) => panic!("push task failed: {join_err}"),
        Err(_) => panic!("push task shutdown timed out"),
    }
}

// ---------------------------------------------------------------------------
// Media fixtures (H.264 + AAC / H.264 + Opus)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestAudio {
    Aac,
    Opus,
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

fn idr_tag() -> Bytes {
    let nal: &[u8] = &[0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB];
    let mut payload = vec![0x17, 0x01, 0x00, 0x00, 0x00];
    payload.extend_from_slice(&(nal.len() as u32).to_be_bytes());
    payload.extend_from_slice(nal);
    Bytes::from(payload)
}

fn p_frame_tag() -> Bytes {
    let nal: &[u8] = &[0x41, 0x9A, 0x22, 0x33];
    let mut payload = vec![0x27, 0x01, 0x00, 0x00, 0x00];
    payload.extend_from_slice(&(nal.len() as u32).to_be_bytes());
    payload.extend_from_slice(nal);
    Bytes::from(payload)
}

fn audio_config_tag(audio: TestAudio) -> Bytes {
    match audio {
        TestAudio::Aac => Bytes::from_static(&[0xAF, 0x00, 0x12, 0x10]),
        TestAudio::Opus => {
            let head = build_opus_head(2, 48_000);
            let mut payload = vec![0x90, b'O', b'p', b'u', b's'];
            payload.extend_from_slice(&head);
            Bytes::from(payload)
        }
    }
}

fn audio_media_payload(audio: TestAudio) -> Bytes {
    match audio {
        TestAudio::Aac => Bytes::from_static(&[0xAF, 0x01, 0x21, 0x22, 0x23, 0x24]),
        TestAudio::Opus => {
            let raw: &[u8] = &[0xF8, 0xFF, 0xFE];
            let mut payload = vec![0x91, b'O', b'p', b'u', b's'];
            payload.extend_from_slice(raw);
            Bytes::from(payload)
        }
    }
}

fn build_test_descriptor(path: &str, audio: TestAudio) -> StreamDescriptor {
    let avcc = sample_avcc();
    let video = track_info_from_avcc(0, &avcc).expect("h264 track");
    let audio_track = match audio {
        TestAudio::Aac => track_info_from_aac_asc(1, &[0x12, 0x10]).expect("aac track"),
        TestAudio::Opus => {
            track_info_from_opus_head(1, &build_opus_head(2, 48_000)).expect("opus track")
        }
    };
    StreamDescriptor {
        stream_path: path.to_string(),
        ingest_protocol: ProtocolKind::Rtmp,
        raw_sdp: None,
        tracks: vec![video, audio_track],
        rtmp_metadata: None,
        created_at_unix_ms: StreamDescriptor::now_unix_ms(),
    }
}

struct MediaPump {
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MediaPump {
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = timeout(Duration::from_secs(2), self.task).await;
    }
}

fn spawn_media_publisher(hub: &Arc<StreamHub>, path: &str, audio: TestAudio) -> MediaPump {
    let descriptor = build_test_descriptor(path, audio);
    let handle = Arc::new(hub.publish(descriptor).expect("publish pump stream"));
    let (shutdown, mut shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        handle.publish_packet(MediaPacket::new(
            0,
            PacketKind::RawAccessUnit,
            96,
            0,
            0,
            false,
            false,
            true,
            avc_config_tag(&sample_avcc()),
        ));
        handle.publish_packet(MediaPacket::new(
            1,
            PacketKind::RawAccessUnit,
            97,
            0,
            0,
            false,
            false,
            true,
            audio_config_tag(audio),
        ));
        let mut ticker = tokio::time::interval(Duration::from_millis(20));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut timestamp = 0u32;
        loop {
            tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown_rx) => break,
                _ = ticker.tick() => {
                    handle.publish_packet(MediaPacket::new(
                        0,
                        PacketKind::RawAccessUnit,
                        96,
                        0,
                        timestamp,
                        false,
                        true,
                        false,
                        idr_tag(),
                    ));
                    handle.publish_packet(MediaPacket::new(
                        1,
                        PacketKind::RawAccessUnit,
                        97,
                        0,
                        timestamp,
                        false,
                        false,
                        false,
                        audio_media_payload(audio),
                    ));
                    timestamp = timestamp.wrapping_add(33);
                }
            }
        }
    });
    MediaPump { shutdown, task }
}

fn spawn_srt_push(
    hub: Arc<StreamHub>,
    stream_path: &str,
    url: &str,
    srt_config: SrtConfig,
) -> (watch::Sender<bool>, JoinHandle<Result<(), RelayError>>) {
    let target = Arc::new(SrtPushTarget::with_config(
        &PushTargetConfig {
            url: url.to_string(),
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
            ..Default::default()
        },
        srt_config,
    ));
    let (shutdown, rx) = watch::channel(false);
    let path = normalize_stream_path(stream_path);
    let task = tokio::spawn(async move { target.run(hub, path, rx).await });
    (shutdown, task)
}

fn spawn_srt_pull(
    hub: Arc<StreamHub>,
    stream_path: &str,
    url: &str,
    srt_config: SrtConfig,
) -> (watch::Sender<bool>, JoinHandle<Result<(), RelayError>>) {
    let source = Arc::new(SrtPullSource::with_config(
        &PullSourceConfig {
            stream_path: stream_path.to_string(),
            url: url.to_string(),
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
            ..Default::default()
        },
        srt_config,
    ));
    let (shutdown, rx) = watch::channel(false);
    let path = normalize_stream_path(stream_path);
    let task = tokio::spawn(async move { source.run(hub, path, rx).await });
    (shutdown, task)
}

fn assert_h264_audio_packets(packets: &[MediaPacket], audio: TestAudio) {
    assert!(
        packets.iter().any(|p| {
            p.track_id == 0 && p.is_config && p.payload == avc_config_tag(&sample_avcc())
        }),
        "expected H.264 AVCDecoderConfigurationRecord config packet"
    );
    assert!(
        packets.iter().any(|p| {
            p.track_id == 0
                && !p.is_config
                && p.is_keyframe
                && p.payload
                    .windows(6)
                    .any(|w| w == [0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB])
        }),
        "expected H.264 IDR access unit"
    );
    assert!(
        packets
            .iter()
            .any(|p| p.track_id == 1 && !p.is_config && p.payload == audio_media_payload(audio)),
        "expected audio access unit for {audio:?}"
    );
    assert!(
        packets.iter().any(|p| p.track_id == 1 && p.is_config),
        "expected audio config packet for {audio:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 1: SRT publish -> SrtServer -> SRT pull (H.264 + AAC)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn srt_publish_and_pull_h264_aac() {
    let hub_src = Arc::new(StreamHub::new(test_hub_config()));
    let hub_server = Arc::new(StreamHub::new(test_hub_config()));
    let hub_pull = Arc::new(StreamHub::new(test_hub_config()));
    let srt_config = test_srt_config();
    let server = start_srt_server(hub_server.clone(), srt_config.clone()).await;

    let pump = spawn_media_publisher(&hub_src, "/live/cam1", TestAudio::Aac);
    let url = format!("srt://127.0.0.1:{}/live/cam1", server.addr.port());
    let (push_shutdown, push_task) =
        spawn_srt_push(hub_src.clone(), "/live/cam1", &url, srt_config.clone());

    let desc_server =
        wait_for_stream(&hub_server, "/live/cam1", 2, Duration::from_secs(5)).await;
    assert_eq!(desc_server.ingest_protocol, ProtocolKind::Srt);
    assert_eq!(desc_server.tracks[0].codec, CodecKind::H264);
    assert_eq!(desc_server.tracks[1].codec, CodecKind::Aac);
    assert!(desc_server
        .raw_sdp
        .as_deref()
        .unwrap_or("")
        .contains("m=video"));

    let (pull_shutdown, pull_task) =
        spawn_srt_pull(hub_pull.clone(), "/pull/cam1", &url, srt_config.clone());
    let desc_pull = wait_for_stream(&hub_pull, "/pull/cam1", 2, Duration::from_secs(5)).await;
    assert_eq!(desc_pull.ingest_protocol, ProtocolKind::Srt);
    assert_eq!(desc_pull.tracks[0].codec, CodecKind::H264);
    assert_eq!(desc_pull.tracks[1].codec, CodecKind::Aac);
    assert_eq!(desc_pull.tracks[1].clock_rate, 44_100);
    assert!(desc_pull
        .raw_sdp
        .as_deref()
        .unwrap_or("")
        .contains("m=audio"));

    wait_for_packets(&hub_pull, "/pull/cam1", 5, Duration::from_secs(5)).await;
    let packets = collect_packets(&hub_pull, "/pull/cam1", 6, Duration::from_secs(3)).await;
    assert_h264_audio_packets(&packets, TestAudio::Aac);

    stop_push_task(pull_shutdown, pull_task).await;
    stop_push_task(push_shutdown, push_task).await;
    pump.stop().await;
    server.stop().await;
}

// ---------------------------------------------------------------------------
// Test 2: SRT publish -> SrtServer -> SRT pull (H.264 + Opus)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn srt_publish_and_pull_h264_opus() {
    let hub_src = Arc::new(StreamHub::new(test_hub_config()));
    let hub_server = Arc::new(StreamHub::new(test_hub_config()));
    let hub_pull = Arc::new(StreamHub::new(test_hub_config()));
    let srt_config = test_srt_config();
    let server = start_srt_server(hub_server.clone(), srt_config.clone()).await;

    let pump = spawn_media_publisher(&hub_src, "/live/cam1", TestAudio::Opus);
    let url = format!("srt://127.0.0.1:{}/live/cam1", server.addr.port());
    let (push_shutdown, push_task) =
        spawn_srt_push(hub_src.clone(), "/live/cam1", &url, srt_config.clone());

    let desc_server =
        wait_for_stream(&hub_server, "/live/cam1", 2, Duration::from_secs(5)).await;
    assert_eq!(desc_server.ingest_protocol, ProtocolKind::Srt);
    assert_eq!(desc_server.tracks[0].codec, CodecKind::H264);
    assert_eq!(desc_server.tracks[1].codec, CodecKind::Opus);
    assert_eq!(desc_server.tracks[1].clock_rate, 48_000);

    let (pull_shutdown, pull_task) =
        spawn_srt_pull(hub_pull.clone(), "/pull/cam1", &url, srt_config.clone());
    let desc_pull = wait_for_stream(&hub_pull, "/pull/cam1", 2, Duration::from_secs(5)).await;
    assert_eq!(desc_pull.ingest_protocol, ProtocolKind::Srt);
    assert_eq!(desc_pull.tracks[0].codec, CodecKind::H264);
    assert_eq!(desc_pull.tracks[1].codec, CodecKind::Opus);
    assert_eq!(desc_pull.tracks[1].clock_rate, 48_000);

    wait_for_packets(&hub_pull, "/pull/cam1", 5, Duration::from_secs(5)).await;
    let packets = collect_packets(&hub_pull, "/pull/cam1", 6, Duration::from_secs(3)).await;
    assert_h264_audio_packets(&packets, TestAudio::Opus);

    stop_push_task(pull_shutdown, pull_task).await;
    stop_push_task(push_shutdown, push_task).await;
    pump.stop().await;
    server.stop().await;
}

// ---------------------------------------------------------------------------
// Test 3: SRT publish -> Server A -> RelayManager active SRT push -> Server B
//         -> SRT viewer pull
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn srt_active_push_chain_via_relay_manager() {
    let hub_src = Arc::new(StreamHub::new(test_hub_config()));
    let hub_a = Arc::new(StreamHub::new(test_hub_config()));
    let hub_b = Arc::new(StreamHub::new(test_hub_config()));
    let hub_view = Arc::new(StreamHub::new(test_hub_config()));
    let srt_config = test_srt_config();
    let server_a = start_srt_server(hub_a.clone(), srt_config.clone()).await;
    let server_b = start_srt_server(hub_b.clone(), srt_config.clone()).await;

    let pump = spawn_media_publisher(&hub_src, "/live/cam1", TestAudio::Aac);
    let url_a = format!("srt://127.0.0.1:{}/live/cam1", server_a.addr.port());
    let (push_shutdown, push_task) =
        spawn_srt_push(hub_src.clone(), "/live/cam1", &url_a, srt_config.clone());

    let desc_a = wait_for_stream(&hub_a, "/live/cam1", 2, Duration::from_secs(5)).await;
    assert_eq!(desc_a.ingest_protocol, ProtocolKind::Srt);

    let registry = Arc::new(ProtocolRegistry::new());
    registry.register(Arc::new(SrtProtocolFactory::new(srt_config.clone())));
    let manager = Arc::new(RelayManager::new(
        RelayConfig {
            push_rules: vec![PushRule {
                source_pattern: "/live/*".to_string(),
                targets: vec![PushTargetConfig {
                    url: format!(
                        "srt://127.0.0.1:{}/live/{{stream_name}}",
                        server_b.addr.port()
                    ),
                    reconnect_initial_ms: 50,
                    reconnect_max_ms: 200,
                    ..Default::default()
                }],
            }],
            pull_sources: Vec::new(),
        },
        hub_a.clone(),
        registry,
    ));
    let (manager_shutdown, manager_rx) = watch::channel(false);
    let manager_task = tokio::spawn(async move { manager.run(manager_rx).await });

    let desc_b = wait_for_stream(&hub_b, "/live/cam1", 2, Duration::from_secs(6)).await;
    assert_eq!(desc_b.ingest_protocol, ProtocolKind::Srt);
    assert_eq!(desc_b.tracks[0].codec, CodecKind::H264);
    assert_eq!(desc_b.tracks[1].codec, CodecKind::Aac);

    let url_b = format!("srt://127.0.0.1:{}/live/cam1", server_b.addr.port());
    let (view_shutdown, view_task) =
        spawn_srt_pull(hub_view.clone(), "/view/cam1", &url_b, srt_config.clone());
    let desc_view = wait_for_stream(&hub_view, "/view/cam1", 2, Duration::from_secs(5)).await;
    assert_eq!(desc_view.ingest_protocol, ProtocolKind::Srt);
    wait_for_packets(&hub_view, "/view/cam1", 5, Duration::from_secs(5)).await;
    let packets = collect_packets(&hub_view, "/view/cam1", 6, Duration::from_secs(3)).await;
    assert_h264_audio_packets(&packets, TestAudio::Aac);

    stop_push_task(view_shutdown, view_task).await;
    let _ = manager_shutdown.send(true);
    timeout(Duration::from_secs(4), manager_task)
        .await
        .expect("manager shutdown")
        .unwrap()
        .unwrap();
    stop_push_task(push_shutdown, push_task).await;
    pump.stop().await;
    server_a.stop().await;
    server_b.stop().await;
}

// ---------------------------------------------------------------------------
// Test 4: SRT publish -> simultaneous RTMP and RTSP viewers on shared hub
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_way_cross_protocol_srt_to_rtmp_and_rtsp() {
    let hub_src = Arc::new(StreamHub::new(test_hub_config()));
    let hub_shared = Arc::new(StreamHub::new(test_hub_config()));
    let hub_rtmp = Arc::new(StreamHub::new(test_hub_config()));
    let hub_rtsp = Arc::new(StreamHub::new(test_hub_config()));
    let srt_config = test_srt_config();
    let rtmp_config = test_rtmp_config();
    let rtsp_config = test_rtsp_config();

    let srt_server = start_srt_server(hub_shared.clone(), srt_config.clone()).await;
    let rtmp_server = start_rtmp_server(hub_shared.clone(), rtmp_config.clone()).await;
    let rtsp_server = start_rtsp_server(hub_shared.clone(), rtsp_config.clone()).await;

    let pump = spawn_media_publisher(&hub_src, "/live/cam1", TestAudio::Aac);
    let srt_url = format!("srt://127.0.0.1:{}/live/cam1", srt_server.addr.port());
    let (push_shutdown, push_task) =
        spawn_srt_push(hub_src.clone(), "/live/cam1", &srt_url, srt_config.clone());

    let desc_shared =
        wait_for_stream(&hub_shared, "/live/cam1", 2, Duration::from_secs(5)).await;
    assert_eq!(desc_shared.ingest_protocol, ProtocolKind::Srt);

    let rtmp_url = format!("rtmp://127.0.0.1:{}/live/cam1", rtmp_server.addr.port());
    let rtmp_source = Arc::new(RtmpPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/pull/rtmp".to_string(),
            url: rtmp_url,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
            ..Default::default()
        },
        rtmp_config.clone(),
    ));
    let (rtmp_shutdown, rtmp_rx) = watch::channel(false);
    let rtmp_task = {
        let hub = hub_rtmp.clone();
        tokio::spawn(async move {
            rtmp_source
                .run(hub, "/pull/rtmp".to_string(), rtmp_rx)
                .await
        })
    };

    let rtsp_url = format!("rtsp://127.0.0.1:{}/live/cam1", rtsp_server.addr.port());
    let rtsp_source = Arc::new(RtspPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/pull/rtsp".to_string(),
            url: rtsp_url,
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        rtsp_config.clone(),
    ));
    let (rtsp_shutdown, rtsp_rx) = watch::channel(false);
    let rtsp_task = {
        let hub = hub_rtsp.clone();
        tokio::spawn(async move {
            rtsp_source
                .run(hub, "/pull/rtsp".to_string(), rtsp_rx)
                .await
        })
    };

    let desc_rtmp = wait_for_stream(&hub_rtmp, "/pull/rtmp", 2, Duration::from_secs(6)).await;
    let desc_rtsp = wait_for_stream(&hub_rtsp, "/pull/rtsp", 2, Duration::from_secs(6)).await;
    assert_eq!(desc_rtmp.tracks[0].codec, CodecKind::H264);
    assert_eq!(desc_rtmp.tracks[1].codec, CodecKind::Aac);
    assert_eq!(desc_rtsp.tracks[0].codec, CodecKind::H264);
    assert_eq!(desc_rtsp.tracks[1].codec, CodecKind::Aac);

    wait_for_packets(&hub_rtmp, "/pull/rtmp", 5, Duration::from_secs(5)).await;
    let rtmp_packets = collect_packets(&hub_rtmp, "/pull/rtmp", 6, Duration::from_secs(3)).await;
    assert_h264_audio_packets(&rtmp_packets, TestAudio::Aac);

    let rtsp_packets = collect_packets(&hub_rtsp, "/pull/rtsp", 8, Duration::from_secs(3)).await;
    let mut saw_video = false;
    let mut saw_audio = false;
    for pkt in &rtsp_packets {
        if pkt.kind != PacketKind::Rtp {
            continue;
        }
        let body = &pkt.payload[12..];
        if pkt.payload_type == 96 && body.first().map(|b| b & 0x1F) == Some(5) {
            saw_video = true;
        }
        if pkt.payload_type == 97 && body.len() >= 8 && &body[4..] == &[0x21, 0x22, 0x23, 0x24] {
            saw_audio = true;
        }
    }
    assert!(saw_video, "expected H.264 IDR RTP on RTSP pull");
    assert!(saw_audio, "expected AAC RTP on RTSP pull");

    stop_push_task(rtmp_shutdown, rtmp_task).await;
    stop_push_task(rtsp_shutdown, rtsp_task).await;
    stop_push_task(push_shutdown, push_task).await;
    pump.stop().await;
    srt_server.stop().await;
    rtmp_server.stop().await;
    rtsp_server.stop().await;
}

// ---------------------------------------------------------------------------
// Test 5: RTMP publish -> SRT pull, and RTSP publish -> SRT pull
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_protocol_rtmp_and_rtsp_to_srt() {
    // --- Flow A: RTMP publish -> SRT pull -----------------------------------
    {
        let hub_src = Arc::new(StreamHub::new(test_hub_config()));
        let hub_a = Arc::new(StreamHub::new(test_hub_config()));
        let hub_out = Arc::new(StreamHub::new(test_hub_config()));
        let rtmp_config = test_rtmp_config();
        let srt_config = test_srt_config();
        let rtmp_server = start_rtmp_server(hub_a.clone(), rtmp_config.clone()).await;
        let srt_server = start_srt_server(hub_a.clone(), srt_config.clone()).await;

        let pump = spawn_media_publisher(&hub_src, "/live/cam1", TestAudio::Aac);
        let rtmp_target = Arc::new(RtmpPushTarget::with_config(
            &PushTargetConfig {
                url: format!("rtmp://127.0.0.1:{}/live/cam1", rtmp_server.addr.port()),
                reconnect_initial_ms: 50,
                reconnect_max_ms: 200,
                ..Default::default()
            },
            rtmp_config.clone(),
        ));
        let (rtmp_shutdown, rtmp_rx) = watch::channel(false);
        let rtmp_task = {
            let hub = hub_src.clone();
            tokio::spawn(async move {
                rtmp_target
                    .run(hub, "/live/cam1".to_string(), rtmp_rx)
                    .await
            })
        };

        let desc_rtmp = wait_for_stream(&hub_a, "/live/cam1", 2, Duration::from_secs(5)).await;
        assert_eq!(desc_rtmp.ingest_protocol, ProtocolKind::Rtmp);

        let srt_url = format!("srt://127.0.0.1:{}/live/cam1", srt_server.addr.port());
        let (srt_shutdown, srt_task) =
            spawn_srt_pull(hub_out.clone(), "/pull/rtmp_to_srt", &srt_url, srt_config.clone());
        let desc_out =
            wait_for_stream(&hub_out, "/pull/rtmp_to_srt", 2, Duration::from_secs(6)).await;
        assert_eq!(desc_out.ingest_protocol, ProtocolKind::Srt);
        assert_eq!(desc_out.tracks[0].codec, CodecKind::H264);
        assert_eq!(desc_out.tracks[1].codec, CodecKind::Aac);
        wait_for_packets(&hub_out, "/pull/rtmp_to_srt", 5, Duration::from_secs(5)).await;
        let packets = collect_packets(
            &hub_out,
            "/pull/rtmp_to_srt",
            6,
            Duration::from_secs(3),
        )
        .await;
        assert_h264_audio_packets(&packets, TestAudio::Aac);

        stop_push_task(srt_shutdown, srt_task).await;
        stop_push_task(rtmp_shutdown, rtmp_task).await;
        pump.stop().await;
        srt_server.stop().await;
        rtmp_server.stop().await;
    }

    // --- Flow B: RTSP publish -> SRT pull -----------------------------------
    {
        let hub_src = Arc::new(StreamHub::new(test_hub_config()));
        let hub_b = Arc::new(StreamHub::new(test_hub_config()));
        let hub_out = Arc::new(StreamHub::new(test_hub_config()));
        let rtsp_config = test_rtsp_config();
        let srt_config = test_srt_config();
        let rtsp_server = start_rtsp_server(hub_b.clone(), rtsp_config.clone()).await;
        let srt_server = start_srt_server(hub_b.clone(), srt_config.clone()).await;

        let pump = spawn_media_publisher(&hub_src, "/live/cam1", TestAudio::Aac);
        let rtsp_target = Arc::new(RtspPushTarget::with_config(
            &PushTargetConfig {
                url: format!("rtsp://127.0.0.1:{}/live/cam1", rtsp_server.addr.port()),
                transport: TransportPreference::Tcp,
                reconnect_initial_ms: 50,
                reconnect_max_ms: 200,
            },
            rtsp_config.clone(),
        ));
        let (rtsp_shutdown, rtsp_rx) = watch::channel(false);
        let rtsp_task = {
            let hub = hub_src.clone();
            tokio::spawn(async move {
                rtsp_target
                    .run(hub, "/live/cam1".to_string(), rtsp_rx)
                    .await
            })
        };

        let desc_rtsp = wait_for_stream(&hub_b, "/live/cam1", 2, Duration::from_secs(5)).await;
        assert_eq!(desc_rtsp.ingest_protocol, ProtocolKind::Rtsp);

        let srt_url = format!("srt://127.0.0.1:{}/live/cam1", srt_server.addr.port());
        let (srt_shutdown, srt_task) =
            spawn_srt_pull(hub_out.clone(), "/pull/rtsp_to_srt", &srt_url, srt_config.clone());
        let desc_out =
            wait_for_stream(&hub_out, "/pull/rtsp_to_srt", 2, Duration::from_secs(6)).await;
        assert_eq!(desc_out.ingest_protocol, ProtocolKind::Srt);
        assert_eq!(desc_out.tracks[0].codec, CodecKind::H264);
        assert_eq!(desc_out.tracks[1].codec, CodecKind::Aac);
        wait_for_packets(&hub_out, "/pull/rtsp_to_srt", 5, Duration::from_secs(5)).await;
        let packets = collect_packets(
            &hub_out,
            "/pull/rtsp_to_srt",
            6,
            Duration::from_secs(3),
        )
        .await;
        assert_h264_audio_packets(&packets, TestAudio::Aac);

        stop_push_task(srt_shutdown, srt_task).await;
        stop_push_task(rtsp_shutdown, rtsp_task).await;
        pump.stop().await;
        srt_server.stop().await;
        rtsp_server.stop().await;
    }
}

// ---------------------------------------------------------------------------
// Raw SRT handshake helpers (for pre-standard / raw HSv5 client tests)
// ---------------------------------------------------------------------------

async fn recv_raw_packet(socket: &UdpSocket, timeout_dur: Duration) -> Option<SrtPacket> {
    let mut buf = [0u8; 65536];
    match timeout(timeout_dur, socket.recv(&mut buf)).await {
        Ok(Ok(n)) => SrtPacket::decode(Bytes::copy_from_slice(&buf[..n])).ok(),
        _ => None,
    }
}

async fn recv_raw_handshake(socket: &UdpSocket, wait: Duration) -> SrtHandshake {
    let deadline = Instant::now() + wait;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for SRT handshake");
        if let Some(SrtPacket::Handshake(hs)) = recv_raw_packet(socket, remaining).await {
            return hs;
        }
    }
}

async fn raw_srt_handshake(
    socket: &UdpSocket,
    stream_id: &str,
    client_socket_id: u32,
    latency_ms: u16,
) -> SrtHandshake {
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
    socket
        .send(&SrtPacket::Handshake(induction).encode())
        .await
        .unwrap();
    let induction_reply = recv_raw_handshake(socket, Duration::from_secs(2)).await;
    assert_eq!(induction_reply.handshake_type, HS_TYPE_INDUCTION);
    assert_eq!(induction_reply.version, 5);
    assert_eq!(induction_reply.extension_field, SRT_MAGIC);
    assert_eq!(induction_reply.srt_socket_id, 0);
    assert_eq!(induction_reply.dest_socket_id, client_socket_id);

    let conclusion = SrtHandshake {
        version: 5,
        encryption_field: 0,
        extension_field: 0,
        initial_seq_num: 0,
        max_packet_size: 1316,
        max_flow_window_size: 8192,
        handshake_type: HS_TYPE_CONCLUSION,
        srt_socket_id: client_socket_id,
        syn_cookie: induction_reply.syn_cookie,
        peer_ip: [0; 4],
        dest_socket_id: 0,
        srt_extension: Some(SrtHsExtension {
            is_response: false,
            srt_version: SRT_VERSION_1_4_1,
            srt_flags: SRT_LIVE_FLAGS,
            recv_tsbpd_delay: latency_ms,
            send_tsbpd_delay: latency_ms,
        }),
        stream_id: Some(stream_id.to_string()),
    };
    socket
        .send(&SrtPacket::Handshake(conclusion).encode())
        .await
        .unwrap();
    recv_raw_handshake(socket, Duration::from_secs(2)).await
}

fn raw_data_packet(
    seq: u32,
    dest_socket_id: u32,
    retransmitted: bool,
    payload: &[u8],
) -> SrtPacket {
    SrtPacket::Data(SrtDataPacket {
        seq_num: seq,
        position: 0b11,
        in_order: true,
        encryption: 0,
        retransmitted,
        msg_num: seq,
        timestamp: 0,
        dest_socket_id,
        payload: Bytes::copy_from_slice(payload),
    })
}

// ---------------------------------------------------------------------------
// Test 6: NAK retransmission recovers a dropped SRT data packet
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn srt_nak_retransmission_recovers_dropped_packet() {
    let hub = Arc::new(StreamHub::new(test_hub_config()));
    let server = start_srt_server(hub.clone(), test_srt_config()).await;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server.addr).await.unwrap();
    let client_socket_id = 0x0123_4567;
    let stream_id = format_stream_id("/live/cam1", SrtStreamMode::Publish, None);
    let reply = raw_srt_handshake(&socket, &stream_id, client_socket_id, 120).await;
    assert_eq!(
        reply.handshake_type, HS_TYPE_CONCLUSION,
        "expected Conclusion response, got rejection/reply 0x{:x}",
        reply.handshake_type
    );
    assert_ne!(reply.srt_socket_id, 0);
    assert_eq!(reply.dest_socket_id, client_socket_id);
    assert_eq!(reply.extension_field, 0x0001);
    let ext = reply.srt_extension.expect("Conclusion carries HSRSP");
    assert!(ext.is_response);
    assert_eq!(ext.recv_tsbpd_delay, 120);
    assert_eq!(ext.send_tsbpd_delay, 120);
    let server_socket_id = reply.srt_socket_id;

    // Mux one video keyframe, one AAC frame and one P-frame into TS chunks.
    let descriptor = build_test_descriptor("/live/cam1", TestAudio::Aac);
    let mut muxer = TsMuxer::new(&descriptor);
    let video_ts = muxer.mux_frame(&FlvFrame {
        is_video: true,
        is_config: false,
        is_keyframe: true,
        timestamp_ms: 0,
        payload: idr_tag(),
    });
    let audio_ts = muxer.mux_frame(&FlvFrame {
        is_video: false,
        is_config: false,
        is_keyframe: false,
        timestamp_ms: 0,
        payload: audio_media_payload(TestAudio::Aac),
    });
    let p_ts = muxer.mux_frame(&FlvFrame {
        is_video: true,
        is_config: false,
        is_keyframe: false,
        timestamp_ms: 33,
        payload: p_frame_tag(),
    });
    assert!(!video_ts.is_empty() && video_ts.len() <= 1316);
    assert!(!audio_ts.is_empty() && audio_ts.len() <= 1316);
    assert!(!p_ts.is_empty() && p_ts.len() <= 1316);

    // Send seq 0, then skip seq 1 and send seq 2 (out-of-order delivery).
    socket
        .send(
            &raw_data_packet(0, server_socket_id, false, &video_ts).encode(),
        )
        .await
        .unwrap();
    socket
        .send(&raw_data_packet(2, server_socket_id, false, &p_ts).encode())
        .await
        .unwrap();

    // The server must immediately NAK the missing sequence 1.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut got_nak = false;
    while !got_nak {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for SRT NAK");
        if let Some(SrtPacket::Nak {
            nak,
            dest_socket_id,
            ..
        }) = recv_raw_packet(&socket, remaining.min(Duration::from_millis(200))).await
        {
            assert_eq!(dest_socket_id, client_socket_id);
            if nak.loss_ranges.iter().any(|&(start, end)| start == 1 && end == 1) {
                got_nak = true;
            }
        }
    }

    // Retransmit seq 1; the server drains seq 1 + buffered seq 2 into the hub.
    socket
        .send(&raw_data_packet(1, server_socket_id, true, &audio_ts).encode())
        .await
        .unwrap();
    // Push two more in-order packets to flush the unbounded video PES frames.
    socket
        .send(&raw_data_packet(3, server_socket_id, false, &p_ts).encode())
        .await
        .unwrap();
    socket
        .send(&raw_data_packet(4, server_socket_id, false, &audio_ts).encode())
        .await
        .unwrap();

    let desc = wait_for_stream(&hub, "/live/cam1", 2, Duration::from_secs(3)).await;
    assert_eq!(desc.ingest_protocol, ProtocolKind::Srt);
    assert_eq!(desc.tracks[0].codec, CodecKind::H264);
    assert_eq!(desc.tracks[1].codec, CodecKind::Aac);
    wait_for_packets(&hub, "/live/cam1", 5, Duration::from_secs(3)).await;
    let packets = collect_packets(&hub, "/live/cam1", 5, Duration::from_secs(3)).await;
    assert_h264_audio_packets(&packets, TestAudio::Aac);

    drop(socket);
    server.stop().await;
}

// ---------------------------------------------------------------------------
// Test 7: SRT publish token authentication
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn srt_publish_token_auth() {
    let mut config = test_srt_config();
    config.publish_token = Some("secret".to_string());
    let hub = Arc::new(StreamHub::new(test_hub_config()));
    let server = start_srt_server(hub.clone(), config.clone()).await;

    // Missing token -> HS_REJ_BADSECRET.
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server.addr).await.unwrap();
    let sid = format_stream_id("/live/cam1", SrtStreamMode::Publish, None);
    let reply = raw_srt_handshake(&socket, &sid, 0x0100_0001, 120).await;
    assert_eq!(reply.handshake_type, HS_REJ_BADSECRET);
    assert_eq!(reply.dest_socket_id, 0x0100_0001);
    drop(socket);

    // Wrong token -> HS_REJ_BADSECRET.
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server.addr).await.unwrap();
    let sid = format_stream_id("/live/cam1", SrtStreamMode::Publish, Some("wrong"));
    let reply = raw_srt_handshake(&socket, &sid, 0x0100_0002, 120).await;
    assert_eq!(reply.handshake_type, HS_REJ_BADSECRET);
    assert_eq!(reply.dest_socket_id, 0x0100_0002);
    drop(socket);

    // Matching token -> accepted Conclusion response.
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server.addr).await.unwrap();
    let sid = format_stream_id("/live/cam1", SrtStreamMode::Publish, Some("secret"));
    let reply = raw_srt_handshake(&socket, &sid, 0x0100_0003, 120).await;
    assert_eq!(reply.handshake_type, HS_TYPE_CONCLUSION);
    assert_ne!(reply.srt_socket_id, 0);
    assert_eq!(reply.dest_socket_id, 0x0100_0003);
    drop(socket);

    // End-to-end SrtPushTarget with `p=<token>` in the OBS StreamID URL.
    let hub_src = Arc::new(StreamHub::new(test_hub_config()));
    let pump = spawn_media_publisher(&hub_src, "/live/cam1", TestAudio::Aac);
    let url = format!(
        "srt://127.0.0.1:{}?streamid=#!::r=live/cam1,m=publish,p=secret&latency=60",
        server.addr.port()
    );
    let (push_shutdown, push_task) =
        spawn_srt_push(hub_src.clone(), "/live/cam1", &url, config.clone());
    let desc = wait_for_stream(&hub, "/live/cam1", 2, Duration::from_secs(5)).await;
    assert_eq!(desc.ingest_protocol, ProtocolKind::Srt);
    assert_eq!(desc.tracks[0].codec, CodecKind::H264);
    wait_for_packets(&hub, "/live/cam1", 4, Duration::from_secs(3)).await;

    stop_push_task(push_shutdown, push_task).await;
    pump.stop().await;
    server.stop().await;
}
