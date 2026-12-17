//! End-to-end integration tests for the SereinRelay runtime:
//! RTSP ingest/egress, RelayManager push/pull rules, stats HTTP API and config.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use serein_relay::config::{
    normalize_stream_path, Config, HubConfig, PullSourceConfig, PushRule, PushTargetConfig,
    RelayConfig, RtspConfig, StatsConfig, TransportPreference,
};
use serein_relay::protocols::rtsp::{
    write_interleaved, RtspFrame, RtspMethod, RtspProtocolFactory, RtspPushTarget, RtspReader,
    RtspRequest, RtspResponse, RtspServer, TransportSpec,
};
use serein_relay::stats::StatsServer;
use serein_relay::{ProtocolRegistry, RelayError, RelayManager, RelayTarget, StreamHub};

const TEST_SDP: &str = "v=0\r\n\
o=- 0 0 IN IP4 127.0.0.1\r\n\
s=SereinRelay Integration\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
m=video 0 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n\
a=fmtp:96 packetization-mode=1\r\n\
a=control:trackID=0\r\n";

fn base_rtsp_config() -> RtspConfig {
    RtspConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        udp_port_range: (30000, 59998),
        ..RtspConfig::default()
    }
}

fn test_hub_config() -> HubConfig {
    HubConfig {
        max_packet_age_ms: 5000,
        ..HubConfig::default()
    }
}

fn ts_for(seq: u16) -> u32 {
    90_000 + u32::from(seq) * 3000
}

fn make_rtp(seq: u16, timestamp: u32, extra_bytes: usize) -> Bytes {
    let mut payload = Vec::with_capacity(13 + extra_bytes);
    payload.push(0x80);
    payload.push(96);
    payload.extend_from_slice(&seq.to_be_bytes());
    payload.extend_from_slice(&timestamp.to_be_bytes());
    payload.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    payload.push(0x65); // H.264 IDR NAL unit type 5
    payload.extend(std::iter::repeat(0x5A).take(extra_bytes));
    Bytes::from(payload)
}

fn rtp_seq(payload: &Bytes) -> u16 {
    assert!(payload.len() >= 4, "RTP payload too short: {payload:?}");
    u16::from_be_bytes([payload[2], payload[3]])
}

struct TestServer {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<Result<(), RelayError>>,
}

async fn start_server(hub: Arc<StreamHub>, config: RtspConfig) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, rx) = watch::channel(false);
    let server = RtspServer::new(config);
    let task_hub = hub.clone();
    let task = tokio::spawn(async move { server.run_with_listener(listener, task_hub, rx).await });
    TestServer {
        addr,
        shutdown,
        task,
    }
}

impl TestServer {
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

async fn wait_for_stream(hub: &Arc<StreamHub>, path: &str, wait: Duration) {
    let deadline = Instant::now() + wait;
    loop {
        if hub.get_descriptor(path).is_some() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for stream {path}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_stream_closed(hub: &Arc<StreamHub>, path: &str, wait: Duration) {
    let deadline = Instant::now() + wait;
    loop {
        if hub.get_descriptor(path).is_none() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for stream {path} to close"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_active_relays(hub: &Arc<StreamHub>, path: &str, min: u64, wait: Duration) {
    let deadline = Instant::now() + wait;
    loop {
        let count = hub
            .list_streams()
            .into_iter()
            .find(|s| s.stream_path == path)
            .map(|s| s.active_relays)
            .unwrap_or(0);
        if count >= min {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {min} active relays on {path} (have {count})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn send_request(
    writer: &mut OwnedWriteHalf,
    reader: &mut RtspReader<OwnedReadHalf>,
    request: RtspRequest,
) -> RtspResponse {
    writer
        .write_all(&request.to_bytes())
        .await
        .expect("write rtsp request");
    writer.flush().await.expect("flush rtsp request");
    loop {
        match timeout(Duration::from_secs(5), reader.read_frame()).await {
            Ok(Ok(Some(RtspFrame::Response(response)))) => return response,
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => panic!("rtsp connection closed while awaiting response"),
            Ok(Err(err)) => panic!("rtsp read error: {err}"),
            Err(_) => panic!("timed out awaiting rtsp response"),
        }
    }
}

struct TcpPublisher {
    reader: RtspReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    uri: String,
    session: String,
    cseq: u32,
}

impl TcpPublisher {
    async fn send_rtp(&mut self, payload: &Bytes) {
        write_interleaved(&mut self.writer, 0, payload)
            .await
            .expect("write interleaved rtp");
    }

    async fn teardown(mut self) {
        self.cseq += 1;
        let request = RtspRequest::new(RtspMethod::Teardown, self.uri.clone(), self.cseq)
            .with_header("Session", self.session.clone());
        let response = send_request(&mut self.writer, &mut self.reader, request).await;
        assert_eq!(response.status_code, 200, "TEARDOWN failed: {response:?}");
    }
}

async fn connect_tcp_publisher(addr: SocketAddr, path: &str) -> TcpPublisher {
    let stream = TcpStream::connect(addr).await.expect("connect publisher");
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = RtspReader::new(read_half);
    let path = normalize_stream_path(path);
    let uri = format!("rtsp://127.0.0.1:{}{path}", addr.port());

    let announce = RtspRequest::new(RtspMethod::Announce, uri.clone(), 1)
        .with_header("Content-Type", "application/sdp")
        .with_body(Bytes::from(TEST_SDP));
    let response = send_request(&mut write_half, &mut reader, announce).await;
    assert_eq!(response.status_code, 200, "ANNOUNCE failed: {response:?}");

    let setup = RtspRequest::new(RtspMethod::Setup, format!("{uri}/trackID=0"), 2).with_header(
        "Transport",
        "RTP/AVP/TCP;unicast;interleaved=0-1;mode=record",
    );
    let response = send_request(&mut write_half, &mut reader, setup).await;
    assert_eq!(response.status_code, 200, "SETUP failed: {response:?}");
    let session = response
        .session_id()
        .expect("SETUP response session")
        .to_string();

    let record = RtspRequest::new(RtspMethod::Record, uri.clone(), 3)
        .with_header("Session", session.clone());
    let response = send_request(&mut write_half, &mut reader, record).await;
    assert_eq!(response.status_code, 200, "RECORD failed: {response:?}");

    TcpPublisher {
        reader,
        writer: write_half,
        uri,
        session,
        cseq: 3,
    }
}

struct UdpPublisher {
    _reader: RtspReader<OwnedReadHalf>,
    _writer: OwnedWriteHalf,
    rtp_socket: UdpSocket,
    server_rtp: SocketAddr,
}

impl UdpPublisher {
    async fn send_rtp(&self, payload: &Bytes) {
        self.rtp_socket
            .send_to(payload, self.server_rtp)
            .await
            .expect("send udp rtp");
    }
}

async fn bind_udp_pair() -> (UdpSocket, UdpSocket, (u16, u16)) {
    let rtp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rtcp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rtp_port = rtp.local_addr().unwrap().port();
    let rtcp_port = rtcp.local_addr().unwrap().port();
    (rtp, rtcp, (rtp_port, rtcp_port))
}

async fn connect_udp_publisher(addr: SocketAddr, path: &str) -> UdpPublisher {
    let stream = TcpStream::connect(addr).await.expect("connect udp publisher");
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = RtspReader::new(read_half);
    let path = normalize_stream_path(path);
    let uri = format!("rtsp://127.0.0.1:{}{path}", addr.port());

    let announce = RtspRequest::new(RtspMethod::Announce, uri.clone(), 1)
        .with_header("Content-Type", "application/sdp")
        .with_body(Bytes::from(TEST_SDP));
    let response = send_request(&mut write_half, &mut reader, announce).await;
    assert_eq!(response.status_code, 200, "ANNOUNCE failed: {response:?}");

    let (rtp_socket, _rtcp_socket, ports) = bind_udp_pair().await;
    let setup = RtspRequest::new(RtspMethod::Setup, format!("{uri}/trackID=0"), 2).with_header(
        "Transport",
        format!(
            "RTP/AVP;unicast;client_port={}-{};mode=record",
            ports.0, ports.1
        ),
    );
    let response = send_request(&mut write_half, &mut reader, setup).await;
    assert_eq!(response.status_code, 200, "SETUP failed: {response:?}");
    let session = response
        .session_id()
        .expect("SETUP response session")
        .to_string();
    let transport = response
        .header("Transport")
        .and_then(TransportSpec::parse)
        .expect("SETUP response Transport");
    let server_port = transport.server_port.expect("server_port in Transport");

    let record = RtspRequest::new(RtspMethod::Record, uri, 3)
        .with_header("Session", session);
    let response = send_request(&mut write_half, &mut reader, record).await;
    assert_eq!(response.status_code, 200, "RECORD failed: {response:?}");

    UdpPublisher {
        _reader: reader,
        _writer: write_half,
        rtp_socket,
        server_rtp: SocketAddr::new(addr.ip(), server_port.0),
    }
}

struct TcpSubscriber {
    reader: RtspReader<OwnedReadHalf>,
    _writer: OwnedWriteHalf,
}

impl TcpSubscriber {
    async fn recv_packet(&mut self, wait: Duration) -> Option<Bytes> {
        let deadline = Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match timeout(remaining, self.reader.read_frame()).await {
                Ok(Ok(Some(RtspFrame::Interleaved {
                    channel: 0,
                    payload,
                }))) => return Some(payload),
                Ok(Ok(Some(_))) => continue,
                Ok(Ok(None)) => return None,
                Ok(Err(_)) => return None,
                Err(_) => return None,
            }
        }
    }
}

async fn connect_tcp_subscriber(addr: SocketAddr, path: &str) -> TcpSubscriber {
    let stream = TcpStream::connect(addr).await.expect("connect subscriber");
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = RtspReader::new(read_half);
    let path = normalize_stream_path(path);
    let uri = format!("rtsp://127.0.0.1:{}{path}", addr.port());

    let describe = RtspRequest::new(RtspMethod::Describe, uri.clone(), 1)
        .with_header("Accept", "application/sdp");
    let response = send_request(&mut write_half, &mut reader, describe).await;
    assert_eq!(response.status_code, 200, "DESCRIBE failed: {response:?}");

    let setup = RtspRequest::new(RtspMethod::Setup, format!("{uri}/trackID=0"), 2)
        .with_header("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1");
    let response = send_request(&mut write_half, &mut reader, setup).await;
    assert_eq!(response.status_code, 200, "SETUP failed: {response:?}");
    let session = response
        .session_id()
        .expect("SETUP response session")
        .to_string();

    let play = RtspRequest::new(RtspMethod::Play, uri, 3).with_header("Session", session);
    let response = send_request(&mut write_half, &mut reader, play).await;
    assert_eq!(response.status_code, 200, "PLAY failed: {response:?}");

    TcpSubscriber {
        reader,
        _writer: write_half,
    }
}

struct UdpSubscriber {
    _reader: RtspReader<OwnedReadHalf>,
    _writer: OwnedWriteHalf,
    rtp_socket: UdpSocket,
    _rtcp_socket: UdpSocket,
}

impl UdpSubscriber {
    async fn recv_packet(&self, wait: Duration) -> Option<Bytes> {
        let mut buf = vec![0u8; 65_535];
        match timeout(wait, self.rtp_socket.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) => Some(Bytes::copy_from_slice(&buf[..len])),
            _ => None,
        }
    }
}

async fn connect_udp_subscriber(addr: SocketAddr, path: &str) -> UdpSubscriber {
    let stream = TcpStream::connect(addr).await.expect("connect udp subscriber");
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = RtspReader::new(read_half);
    let path = normalize_stream_path(path);
    let uri = format!("rtsp://127.0.0.1:{}{path}", addr.port());

    let describe = RtspRequest::new(RtspMethod::Describe, uri.clone(), 1)
        .with_header("Accept", "application/sdp");
    let response = send_request(&mut write_half, &mut reader, describe).await;
    assert_eq!(response.status_code, 200, "DESCRIBE failed: {response:?}");

    let (rtp_socket, rtcp_socket, ports) = bind_udp_pair().await;
    let setup = RtspRequest::new(RtspMethod::Setup, format!("{uri}/trackID=0"), 2).with_header(
        "Transport",
        format!("RTP/AVP;unicast;client_port={}-{}", ports.0, ports.1),
    );
    let response = send_request(&mut write_half, &mut reader, setup).await;
    assert_eq!(response.status_code, 200, "SETUP failed: {response:?}");
    let session = response
        .session_id()
        .expect("SETUP response session")
        .to_string();

    let play = RtspRequest::new(RtspMethod::Play, uri, 3).with_header("Session", session);
    let response = send_request(&mut write_half, &mut reader, play).await;
    assert_eq!(response.status_code, 200, "PLAY failed: {response:?}");

    UdpSubscriber {
        _reader: reader,
        _writer: write_half,
        rtp_socket,
        _rtcp_socket: rtcp_socket,
    }
}

fn spawn_push_target(
    hub: Arc<StreamHub>,
    stream_path: &str,
    target_cfg: PushTargetConfig,
    rtsp_config: RtspConfig,
) -> (watch::Sender<bool>, JoinHandle<Result<(), RelayError>>) {
    let target = Arc::new(RtspPushTarget::with_config(&target_cfg, rtsp_config));
    let (shutdown, rx) = watch::channel(false);
    let path = normalize_stream_path(stream_path);
    let task = tokio::spawn(async move { target.run(hub, path, rx).await });
    (shutdown, task)
}

struct HttpReply {
    status: u16,
    head: String,
    body: String,
}

impl HttpReply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("valid JSON response body")
    }
}

async fn http_request(addr: SocketAddr, method: &str, target: &str) -> HttpReply {
    let mut stream = TcpStream::connect(addr).await.expect("connect stats server");
    let request = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("http response timeout")
        .expect("read http response");
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .map(|(h, b)| (h.to_string(), b.to_string()))
        .expect("http response contains head/body separator");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("http status code");
    HttpReply { status, head, body }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fanout_one_to_three_and_stats_api() {
    let hub = Arc::new(StreamHub::new(test_hub_config()));
    let server = start_server(hub.clone(), base_rtsp_config()).await;

    let stats_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stats_addr = stats_listener.local_addr().unwrap();
    let stats = StatsServer::new(StatsConfig {
        enabled: true,
        listen_addr: stats_addr.to_string(),
    });
    let (stats_shutdown_tx, stats_shutdown_rx) = watch::channel(false);
    let stats_hub = hub.clone();
    let stats_task = tokio::spawn(async move {
        stats
            .run_with_listener(stats_listener, stats_hub, stats_shutdown_rx)
            .await
    });

    let mut publisher = connect_tcp_publisher(server.addr, "/live/fanout").await;
    wait_for_stream(&hub, "/live/fanout", Duration::from_secs(3)).await;

    let mut subscribers = Vec::new();
    for _ in 0..3 {
        subscribers.push(connect_tcp_subscriber(server.addr, "/live/fanout").await);
    }

    let total_packets: u16 = 20;
    for seq in 1..=total_packets {
        publisher
            .send_rtp(&make_rtp(seq, ts_for(seq), 8))
            .await;
    }

    let expected_seqs: HashSet<u16> = (1..=total_packets).collect();
    for (index, subscriber) in subscribers.iter_mut().enumerate() {
        let mut received: HashMap<u16, Bytes> = HashMap::new();
        while received.len() < usize::from(total_packets) {
            let payload = subscriber
                .recv_packet(Duration::from_secs(2))
                .await
                .unwrap_or_else(|| panic!("subscriber {index} timed out waiting for packet"));
            let seq = rtp_seq(&payload);
            assert_eq!(payload, make_rtp(seq, ts_for(seq), 8));
            received.insert(seq, payload);
        }
        let got: HashSet<u16> = received.keys().copied().collect();
        assert_eq!(
            got, expected_seqs,
            "subscriber {index} did not receive every packet"
        );
    }

    // Health endpoint.
    let health = http_request(stats_addr, "GET", "/health").await;
    assert_eq!(health.status, 200);
    assert!(health
        .head
        .to_ascii_lowercase()
        .contains("content-type: application/json"));
    assert!(health
        .head
        .to_ascii_lowercase()
        .contains("connection: close"));
    let health_json = health.json();
    assert_eq!(health_json["status"], "ok");
    assert!(health_json["uptime_secs"].is_u64());
    assert!(health_json["active_streams"].as_u64().unwrap() >= 1);

    // /stats and /metrics (with query string stripped).
    let stats_reply = http_request(stats_addr, "GET", "/stats?pretty=1").await;
    assert_eq!(stats_reply.status, 200);
    let stats_json = stats_reply.json();
    assert_eq!(stats_json["total_streams"], 1);
    assert!(stats_json["packets_in"].as_u64().unwrap() >= u64::from(total_packets));
    let streams_metrics = stats_json["streams"].as_array().expect("streams array");
    assert!(streams_metrics
        .iter()
        .any(|s| s["stream_path"] == "/live/fanout"));

    let metrics_reply = http_request(stats_addr, "GET", "/metrics").await;
    assert_eq!(metrics_reply.status, 200);
    assert_eq!(metrics_reply.json()["total_streams"], 1);

    // /streams endpoint.
    let streams_reply = http_request(stats_addr, "GET", "/streams").await;
    assert_eq!(streams_reply.status, 200);
    let streams_json = streams_reply.json();
    let streams = streams_json.as_array().expect("streams JSON array");
    let stream = streams
        .iter()
        .find(|s| s["stream_path"] == "/live/fanout")
        .expect("published stream listed");
    assert_eq!(stream["ingest_protocol"], "rtsp");
    assert_eq!(stream["track_count"], 1);
    assert!(stream["active_subscribers"].as_u64().unwrap() >= 3);

    // Error handling: non-GET -> 405, unknown path -> 404.
    let method_not_allowed = http_request(stats_addr, "POST", "/stats").await;
    assert_eq!(method_not_allowed.status, 405);
    assert!(method_not_allowed.json()["error"].is_string());

    let not_found = http_request(stats_addr, "GET", "/does-not-exist").await;
    assert_eq!(not_found.status, 404);
    assert!(not_found.json()["error"].is_string());

    publisher.teardown().await;

    let _ = stats_shutdown_tx.send(true);
    let stats_result = timeout(Duration::from_secs(3), stats_task)
        .await
        .expect("stats shutdown timeout")
        .expect("stats task join");
    assert!(stats_result.is_ok(), "stats result: {stats_result:?}");

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_manager_wildcard_active_push_fanout_to_two_servers() {
    let hub_a = Arc::new(StreamHub::new(test_hub_config()));
    let hub_b = Arc::new(StreamHub::new(test_hub_config()));
    let hub_c = Arc::new(StreamHub::new(test_hub_config()));
    let rtsp_config = base_rtsp_config();

    let server_a = start_server(hub_a.clone(), rtsp_config.clone()).await;
    let server_b = start_server(hub_b.clone(), rtsp_config.clone()).await;
    let server_c = start_server(hub_c.clone(), rtsp_config.clone()).await;

    let relay_config = RelayConfig {
        push_rules: vec![PushRule {
            source_pattern: "/live/*".to_string(),
            targets: vec![
                PushTargetConfig {
                    url: format!(
                        "rtsp://127.0.0.1:{}/live/{{stream_name}}",
                        server_b.addr.port()
                    ),
                    transport: TransportPreference::Tcp,
                    reconnect_initial_ms: 50,
                    reconnect_max_ms: 200,
                },
                PushTargetConfig {
                    url: format!(
                        "rtsp://127.0.0.1:{}/live/{{stream_name}}",
                        server_c.addr.port()
                    ),
                    transport: TransportPreference::Tcp,
                    reconnect_initial_ms: 50,
                    reconnect_max_ms: 200,
                },
            ],
        }],
        pull_sources: Vec::new(),
    };

    let registry = Arc::new(ProtocolRegistry::new());
    registry.register(Arc::new(RtspProtocolFactory::new(rtsp_config.clone())));
    let manager = Arc::new(RelayManager::new(
        relay_config,
        hub_a.clone(),
        registry.clone(),
    ));
    let (manager_shutdown_tx, manager_shutdown_rx) = watch::channel(false);
    let manager_task = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.run(manager_shutdown_rx).await })
    };

    let mut publisher = connect_tcp_publisher(server_a.addr, "/live/cam1").await;
    wait_for_stream(&hub_a, "/live/cam1", Duration::from_secs(3)).await;
    wait_for_stream(&hub_b, "/live/cam1", Duration::from_secs(5)).await;
    wait_for_stream(&hub_c, "/live/cam1", Duration::from_secs(5)).await;
    wait_for_active_relays(&hub_a, "/live/cam1", 2, Duration::from_secs(5)).await;

    let mut viewer_b = connect_tcp_subscriber(server_b.addr, "/live/cam1").await;
    let mut viewer_c = connect_tcp_subscriber(server_c.addr, "/live/cam1").await;

    let total_packets: u16 = 10;
    for seq in 1..=total_packets {
        publisher
            .send_rtp(&make_rtp(seq, ts_for(seq), 8))
            .await;
    }

    let mut map_b: HashMap<u16, Bytes> = HashMap::new();
    while map_b.len() < usize::from(total_packets) {
        let payload = viewer_b
            .recv_packet(Duration::from_secs(3))
            .await
            .expect("viewer B packet");
        let seq = rtp_seq(&payload);
        assert_eq!(payload, make_rtp(seq, ts_for(seq), 8));
        map_b.insert(seq, payload);
    }
    let mut map_c: HashMap<u16, Bytes> = HashMap::new();
    while map_c.len() < usize::from(total_packets) {
        let payload = viewer_c
            .recv_packet(Duration::from_secs(3))
            .await
            .expect("viewer C packet");
        let seq = rtp_seq(&payload);
        assert_eq!(payload, make_rtp(seq, ts_for(seq), 8));
        map_c.insert(seq, payload);
    }
    let expected_seqs: HashSet<u16> = (1..=total_packets).collect();
    assert_eq!(map_b.keys().copied().collect::<HashSet<_>>(), expected_seqs);
    assert_eq!(map_c.keys().copied().collect::<HashSet<_>>(), expected_seqs);
    for seq in 1..=total_packets {
        assert_eq!(
            map_b.get(&seq).unwrap(),
            map_c.get(&seq).unwrap(),
            "downstream payloads differ for sequence {seq}"
        );
    }

    // Closing the publisher must close the relayed streams on both downstream servers.
    publisher.teardown().await;
    wait_for_stream_closed(&hub_a, "/live/cam1", Duration::from_secs(3)).await;
    wait_for_stream_closed(&hub_b, "/live/cam1", Duration::from_secs(5)).await;
    wait_for_stream_closed(&hub_c, "/live/cam1", Duration::from_secs(5)).await;

    let _ = manager_shutdown_tx.send(true);
    let manager_result = timeout(Duration::from_secs(3), manager_task)
        .await
        .expect("manager shutdown timeout")
        .expect("manager task join");
    assert!(manager_result.is_ok(), "manager result: {manager_result:?}");

    drop(viewer_b);
    drop(viewer_c);
    server_a.stop().await;
    server_b.stop().await;
    server_c.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_manager_pull_source_rehosts_stream() {
    let hub_a = Arc::new(StreamHub::new(test_hub_config()));
    let hub_b = Arc::new(StreamHub::new(test_hub_config()));
    let rtsp_config = base_rtsp_config();

    let server_a = start_server(hub_a.clone(), rtsp_config.clone()).await;
    let server_b = start_server(hub_b.clone(), rtsp_config.clone()).await;

    let mut publisher = connect_tcp_publisher(server_a.addr, "/origin/cam1").await;
    wait_for_stream(&hub_a, "/origin/cam1", Duration::from_secs(3)).await;

    let relay_config = RelayConfig {
        push_rules: Vec::new(),
        pull_sources: vec![PullSourceConfig {
            stream_path: "/rehosted/cam1".to_string(),
            url: format!(
                "rtsp://127.0.0.1:{}/origin/cam1",
                server_a.addr.port()
            ),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        }],
    };
    let registry = Arc::new(ProtocolRegistry::new());
    registry.register(Arc::new(RtspProtocolFactory::new(rtsp_config.clone())));
    let manager = Arc::new(RelayManager::new(
        relay_config,
        hub_b.clone(),
        registry.clone(),
    ));
    let (manager_shutdown_tx, manager_shutdown_rx) = watch::channel(false);
    let manager_task = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.run(manager_shutdown_rx).await })
    };

    wait_for_stream(&hub_b, "/rehosted/cam1", Duration::from_secs(5)).await;
    let descriptor = hub_b
        .get_descriptor("/rehosted/cam1")
        .expect("rehosted descriptor");
    assert_eq!(descriptor.tracks.len(), 1);

    let mut viewer = connect_tcp_subscriber(server_b.addr, "/rehosted/cam1").await;

    let total_packets: u16 = 10;
    for seq in 1..=total_packets {
        publisher
            .send_rtp(&make_rtp(seq, ts_for(seq), 8))
            .await;
    }

    let mut received: HashMap<u16, Bytes> = HashMap::new();
    while received.len() < usize::from(total_packets) {
        let payload = viewer
            .recv_packet(Duration::from_secs(3))
            .await
            .expect("rehosted viewer packet");
        let seq = rtp_seq(&payload);
        assert_eq!(payload, make_rtp(seq, ts_for(seq), 8));
        received.insert(seq, payload);
    }
    assert_eq!(
        received.keys().copied().collect::<HashSet<_>>(),
        (1..=total_packets).collect::<HashSet<_>>()
    );

    let _ = manager_shutdown_tx.send(true);
    let manager_result = timeout(Duration::from_secs(3), manager_task)
        .await
        .expect("manager shutdown timeout")
        .expect("manager task join");
    assert!(manager_result.is_ok(), "manager result: {manager_result:?}");

    drop(viewer);
    drop(publisher);
    server_a.stop().await;
    server_b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_transport_udp_to_tcp_and_tcp_to_udp() {
    let rtsp_config = base_rtsp_config();

    // --- UDP ingest on server A -> TCP push target -> TCP viewer on server B ---
    let hub_a = Arc::new(StreamHub::new(test_hub_config()));
    let hub_b = Arc::new(StreamHub::new(test_hub_config()));
    let server_a = start_server(hub_a.clone(), rtsp_config.clone()).await;
    let server_b = start_server(hub_b.clone(), rtsp_config.clone()).await;

    let udp_publisher = connect_udp_publisher(server_a.addr, "/udp/in").await;
    wait_for_stream(&hub_a, "/udp/in", Duration::from_secs(3)).await;

    let (push_a_shutdown, push_a_task) = spawn_push_target(
        hub_a.clone(),
        "/udp/in",
        PushTargetConfig {
            url: format!("rtsp://127.0.0.1:{}/tcp/out", server_b.addr.port()),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        rtsp_config.clone(),
    );
    wait_for_stream(&hub_b, "/tcp/out", Duration::from_secs(5)).await;
    let mut tcp_viewer = connect_tcp_subscriber(server_b.addr, "/tcp/out").await;

    let packets: u16 = 12;
    for seq in 1..=packets {
        udp_publisher
            .send_rtp(&make_rtp(seq, ts_for(seq), 8))
            .await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let mut got_tcp: HashMap<u16, Bytes> = HashMap::new();
    while got_tcp.len() < usize::from(packets) {
        let payload = tcp_viewer
            .recv_packet(Duration::from_secs(3))
            .await
            .expect("tcp viewer packet after udp ingest");
        let seq = rtp_seq(&payload);
        assert_eq!(payload, make_rtp(seq, ts_for(seq), 8));
        got_tcp.insert(seq, payload);
    }
    assert_eq!(
        got_tcp.keys().copied().collect::<HashSet<_>>(),
        (1..=packets).collect::<HashSet<_>>()
    );

    let _ = push_a_shutdown.send(true);
    let push_a_result = timeout(Duration::from_secs(3), push_a_task)
        .await
        .expect("push A shutdown timeout")
        .expect("push A join");
    assert!(push_a_result.is_ok(), "push A result: {push_a_result:?}");
    drop(udp_publisher);
    drop(tcp_viewer);
    server_a.stop().await;
    server_b.stop().await;

    // --- TCP ingest on server C -> UDP push target -> UDP viewer on server D ---
    let hub_c = Arc::new(StreamHub::new(test_hub_config()));
    let hub_d = Arc::new(StreamHub::new(test_hub_config()));
    let server_c = start_server(hub_c.clone(), rtsp_config.clone()).await;
    let server_d = start_server(hub_d.clone(), rtsp_config.clone()).await;

    let mut tcp_publisher = connect_tcp_publisher(server_c.addr, "/tcp/in").await;
    wait_for_stream(&hub_c, "/tcp/in", Duration::from_secs(3)).await;

    let (push_c_shutdown, push_c_task) = spawn_push_target(
        hub_c.clone(),
        "/tcp/in",
        PushTargetConfig {
            url: format!("rtsp://127.0.0.1:{}/udp/out", server_d.addr.port()),
            transport: TransportPreference::Udp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        rtsp_config.clone(),
    );
    wait_for_stream(&hub_d, "/udp/out", Duration::from_secs(5)).await;
    let udp_viewer = connect_udp_subscriber(server_d.addr, "/udp/out").await;

    for seq in 1..=packets {
        tcp_publisher
            .send_rtp(&make_rtp(seq, ts_for(seq), 8))
            .await;
    }
    let mut got_udp: HashMap<u16, Bytes> = HashMap::new();
    while got_udp.len() < usize::from(packets) {
        let payload = udp_viewer
            .recv_packet(Duration::from_secs(3))
            .await
            .expect("udp viewer packet after tcp ingest");
        let seq = rtp_seq(&payload);
        assert_eq!(payload, make_rtp(seq, ts_for(seq), 8));
        got_udp.insert(seq, payload);
    }
    assert_eq!(
        got_udp.keys().copied().collect::<HashSet<_>>(),
        (1..=packets).collect::<HashSet<_>>()
    );

    let _ = push_c_shutdown.send(true);
    let push_c_result = timeout(Duration::from_secs(3), push_c_task)
        .await
        .expect("push C shutdown timeout")
        .expect("push C join");
    assert!(push_c_result.is_ok(), "push C result: {push_c_result:?}");
    drop(udp_viewer);
    drop(tcp_publisher);
    server_c.stop().await;
    server_d.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_viewer_does_not_block_fast_viewer() {
    let hub = Arc::new(StreamHub::new(test_hub_config()));
    let mut rtsp_config = base_rtsp_config();
    rtsp_config.write_timeout_secs = 1;
    rtsp_config.socket_send_buf_bytes = Some(4096);
    let server = start_server(hub.clone(), rtsp_config).await;

    let mut publisher = connect_tcp_publisher(server.addr, "/live/slow").await;
    wait_for_stream(&hub, "/live/slow", Duration::from_secs(3)).await;

    // Stalled viewer completes PLAY but never reads media again.
    let _slow_viewer = connect_tcp_subscriber(server.addr, "/live/slow").await;
    let mut fast_viewer = connect_tcp_subscriber(server.addr, "/live/slow").await;

    let total_packets: u16 = 2500;
    let fast_task = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut count = 0u64;
        let mut max_seq = 0u16;
        while Instant::now() < deadline {
            match fast_viewer.recv_packet(Duration::from_millis(500)).await {
                Some(payload) => {
                    let seq = rtp_seq(&payload);
                    count += 1;
                    if seq > max_seq {
                        max_seq = seq;
                    }
                    if max_seq >= total_packets - 100 {
                        break;
                    }
                }
                None => {
                    if max_seq >= total_packets - 100 {
                        break;
                    }
                }
            }
        }
        (count, max_seq)
    });

    for seq in 1..=total_packets {
        let payload = make_rtp(seq, ts_for(seq), 1300);
        publisher.send_rtp(&payload).await;
        if seq % 64 == 0 {
            tokio::task::yield_now().await;
        }
    }

    let (count, max_seq) = timeout(Duration::from_secs(15), fast_task)
        .await
        .expect("fast viewer task timed out")
        .expect("fast viewer task failed");
    assert!(
        max_seq >= total_packets - 100,
        "fast viewer stalled: received {count} packets, max_seq={max_seq}"
    );
    assert!(count > 0);

    drop(publisher);
    server.stop().await;
}

#[test]
fn config_example_json_is_valid() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.json");
    let config = Config::from_file(&path).expect("config.example.json should parse");

    assert_eq!(config.log_level, "info");
    assert!(config.rtsp.enabled);
    assert_eq!(config.rtsp.listen_addr, "0.0.0.0:8554");
    assert_eq!(config.rtsp.udp_port_range, (20000, 29999));
    assert!(config.rtsp.tcp_nodelay);
    assert!(config.rtmp.enabled);
    assert_eq!(config.rtmp.listen_addr, "0.0.0.0:1935");
    assert!(config.srt.enabled);
    assert_eq!(config.srt.listen_addr, "0.0.0.0:9000");
    assert_eq!(config.srt.latency_ms, 120);
    assert_eq!(config.srt.max_payload_size, 1316);
    assert_eq!(config.srt.publish_token, None);
    assert_eq!(config.hub.ring_capacity, 256);
    assert!(config.hub.gop_cache);
    assert_eq!(config.hub.max_gop_cache_packets, 128);
    assert_eq!(config.hub.max_packet_age_ms, 500);

    assert!(config.stats.enabled);
    assert_eq!(config.stats.listen_addr, "127.0.0.1:9090");

    assert_eq!(config.relay.push_rules.len(), 1);
    let rule = &config.relay.push_rules[0];
    assert_eq!(rule.source_pattern, "/live/*");
    assert!(rule.matches("/live/cam1"));
    assert!(!rule.matches("/other/cam1"));
    assert_eq!(rule.targets.len(), 3);
    assert_eq!(
        rule.targets[0].resolve_url("/live/cam1"),
        "rtsp://127.0.0.1:8555/live/cam1"
    );
    assert_eq!(
        rule.targets[1].resolve_url("/live/cam1"),
        "rtsp://127.0.0.1:8556/live/cam1"
    );
    assert_eq!(
        rule.targets[2].resolve_url("/live/cam1"),
        "rtmp://127.0.0.1:1936/live/cam1"
    );
    assert_eq!(rule.targets[0].transport, TransportPreference::Tcp);
    assert_eq!(rule.targets[1].transport, TransportPreference::Udp);
    assert_eq!(rule.targets[2].transport, TransportPreference::Tcp);

    assert_eq!(config.relay.pull_sources.len(), 1);
    let pull = &config.relay.pull_sources[0];
    assert_eq!(pull.stream_path, "/camera/cam1");
    assert_eq!(pull.url, "rtsp://192.168.1.100:554/stream1");
    assert_eq!(pull.transport, TransportPreference::Tcp);

    // Ensure the config round-trips through JSON cleanly.
    let json = config.to_json_pretty().expect("serialize config");
    let parsed: Config = serde_json::from_str(&json).expect("reparse config");
    assert_eq!(parsed, config);
}
