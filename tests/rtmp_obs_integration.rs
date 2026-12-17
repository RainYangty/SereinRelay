//! End-to-end integration tests for RTMP ingest/egress, RTMP client relay
//! components, RelayManager multi-protocol forwarding and RTMP<->RTSP bridges.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use serein_relay::config::{
    normalize_stream_path, HubConfig, PullSourceConfig, PushRule, PushTargetConfig, RelayConfig,
    RtmpConfig, RtspConfig, TransportPreference,
};
use serein_relay::core::media::CodecKind;
use serein_relay::protocols::rtmp::amf0::{decode_amf0, encode_amf0, Amf0Value};
use serein_relay::protocols::rtmp::chunk::{
    client_handshake, msg_set_chunk_size, RtmpChunkReader, RtmpChunkWriter, RtmpMessage,
    MSG_AUDIO, MSG_CMD_AMF0, MSG_DATA_AMF0, MSG_SET_CHUNK_SIZE, MSG_VIDEO,
};
use serein_relay::protocols::rtmp::flv::{build_avcc_from_sps_pps, build_opus_head};
use serein_relay::protocols::rtmp::{
    RtmpProtocolFactory, RtmpPullSource, RtmpServer,
};
use serein_relay::protocols::rtsp::{
    write_interleaved, RtspFrame, RtspMethod, RtspProtocolFactory, RtspPullSource, RtspReader,
    RtspRequest, RtspResponse, RtspServer,
};
use serein_relay::{
    CodecKind as CoreCodecKind, IngestSource, MediaPacket, PacketKind, ProtocolRegistry,
    RelayError, RelayManager, StreamDescriptor, StreamHub,
};

fn test_hub_config() -> HubConfig {
    HubConfig {
        ring_capacity: 256,
        gop_cache: true,
        max_gop_cache_packets: 128,
        max_packet_age_ms: 5000,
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
    let task_hub = hub.clone();
    let task = tokio::spawn(async move { server.run_with_listener(listener, task_hub, rx).await });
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
    let task_hub = hub.clone();
    let task = tokio::spawn(async move { server.run_with_listener(listener, task_hub, rx).await });
    TestRtspServer {
        addr,
        shutdown,
        task,
    }
}

async fn wait_for_stream(hub: &Arc<StreamHub>, path: &str, min_tracks: usize, wait: Duration) -> Arc<StreamDescriptor> {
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

// ---------------------------------------------------------------------------
// OBS publisher simulation helpers
// ---------------------------------------------------------------------------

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

fn aac_config_tag() -> Bytes {
    Bytes::from_static(&[0xAF, 0x00, 0x12, 0x10])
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

fn audio_raw_tag() -> Bytes {
    Bytes::from_static(&[0xAF, 0x01, 0x21, 0x22, 0x23, 0x24])
}

fn opus_sequence_start_tag(head: &[u8]) -> Bytes {
    let mut payload = vec![0x90, b'O', b'p', b'u', b's'];
    payload.extend_from_slice(head);
    Bytes::from(payload)
}

fn opus_multichannel_config_tag() -> Bytes {
    Bytes::from_static(&[0x94, b'O', b'p', b'u', b's', 0x00, 0x02])
}

fn opus_coded_frames_tag(raw: &[u8]) -> Bytes {
    let mut payload = vec![0x91, b'O', b'p', b'u', b's'];
    payload.extend_from_slice(raw);
    Bytes::from(payload)
}

fn obs_metadata() -> Bytes {
    encode_amf0(&[
        Amf0Value::String("@setDataFrame".to_string()),
        Amf0Value::String("onMetaData".to_string()),
        Amf0Value::EcmaArray(vec![
            ("width".to_string(), Amf0Value::Number(1920.0)),
            ("height".to_string(), Amf0Value::Number(1080.0)),
            ("videocodecid".to_string(), Amf0Value::Number(7.0)),
            ("audiocodecid".to_string(), Amf0Value::Number(10.0)),
        ]),
    ])
}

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

struct ObsPublisher {
    writer: RtmpChunkWriter,
    write_half: OwnedWriteHalf,
    reader: RtmpChunkReader<OwnedReadHalf>,
    stream_id: u32,
}

impl ObsPublisher {
    async fn connect(addr: SocketAddr) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("connect obs");
        stream.set_nodelay(true).unwrap();
        client_handshake(&mut stream).await.expect("client handshake");
        let (read_half, write_half) = stream.into_split();
        Self {
            writer: RtmpChunkWriter::new(),
            write_half,
            reader: RtmpChunkReader::new(read_half),
            stream_id: 1,
        }
    }

    async fn send(&mut self, msg: &RtmpMessage) {
        self.writer
            .write_message(&mut self.write_half, msg)
            .await
            .expect("write rtmp message");
    }

    async fn send_chunk_size(&mut self, size: u32) {
        let msg = msg_set_chunk_size(size);
        self.send(&msg).await;
        self.writer.set_chunk_size(size);
    }

    async fn next_timeout(&mut self, dur: Duration) -> Option<RtmpMessage> {
        let res = timeout(dur, self.reader.read_message()).await.ok()?;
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
        self.next_timeout(Duration::from_secs(3))
            .await
            .expect("timed out waiting for rtmp message")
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
                    ("type", amf_string("nonprivate")),
                    ("flashVer", amf_string("FMLE/3.0 (compatible; OBS/30.0)")),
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
            let success = vals.first().and_then(Amf0Value::as_str) == Some("_result")
                && vals
                    .get(3)
                    .and_then(|info| info.get_prop("code"))
                    .and_then(Amf0Value::as_str)
                    == Some("NetConnection.Connect.Success");
            if success {
                return;
            }
        }
    }

    async fn create_stream(&mut self) -> u32 {
        for (name, txid) in [("releaseStream", 2.0), ("FCPublish", 3.0)] {
            let msg = command_msg(
                3,
                0,
                &[
                    amf_string(name),
                    Amf0Value::Number(txid),
                    Amf0Value::Null,
                    amf_string("cam1"),
                ],
            );
            self.send(&msg).await;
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
        self.send(&create).await;
        loop {
            let msg = self.next().await;
            if msg.msg_type_id != MSG_CMD_AMF0 {
                continue;
            }
            let Ok(vals) = decode_amf0(&msg.payload) else {
                continue;
            };
            if vals.first().and_then(Amf0Value::as_str) == Some("_result")
                && vals.get(1).and_then(Amf0Value::as_number) == Some(4.0)
            {
                self.stream_id = vals
                    .get(3)
                    .and_then(Amf0Value::as_number)
                    .unwrap_or(1.0) as u32;
                return self.stream_id;
            }
        }
    }

    async fn start_publish(&mut self, stream_name: &str) -> (String, String, String) {
        let publish = command_msg(
            4,
            self.stream_id,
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
            if let Some(fields) = on_status_fields(&msg) {
                return fields;
            }
        }
    }

    async fn publish(&mut self, stream_name: &str) {
        let (level, code, description) = self.start_publish(stream_name).await;
        assert_eq!(
            code, "NetStream.Publish.Start",
            "publish failed: level={level} code={code} desc={description}"
        );
    }

    async fn send_media_burst(&mut self) {
        let avcc = sample_avcc();
        let video_cfg = avc_config_tag(&avcc);
        let audio_cfg = aac_config_tag();
        let idr = idr_tag();
        let p = p_frame_tag();
        let audio = audio_raw_tag();

        self.send(&RtmpMessage {
            csid: 4,
            timestamp: 0,
            msg_type_id: MSG_DATA_AMF0,
            msg_stream_id: self.stream_id,
            payload: obs_metadata(),
        })
        .await;
        self.send(&RtmpMessage {
            csid: 6,
            timestamp: 0,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: self.stream_id,
            payload: video_cfg,
        })
        .await;
        self.send(&RtmpMessage {
            csid: 4,
            timestamp: 0,
            msg_type_id: MSG_AUDIO,
            msg_stream_id: self.stream_id,
            payload: audio_cfg,
        })
        .await;
        self.send(&RtmpMessage {
            csid: 6,
            timestamp: 0,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: self.stream_id,
            payload: idr,
        })
        .await;
        self.send(&RtmpMessage {
            csid: 6,
            timestamp: 33,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: self.stream_id,
            payload: p,
        })
        .await;
        self.send(&RtmpMessage {
            csid: 4,
            timestamp: 40,
            msg_type_id: MSG_AUDIO,
            msg_stream_id: self.stream_id,
            payload: audio,
        })
        .await;
    }
}

fn on_status_fields(msg: &RtmpMessage) -> Option<(String, String, String)> {
    if msg.msg_type_id != MSG_CMD_AMF0 {
        return None;
    }
    let vals = decode_amf0(&msg.payload).ok()?;
    if vals.first().and_then(Amf0Value::as_str) != Some("onStatus") {
        return None;
    }
    let info = vals.get(3)?;
    Some((
        info.get_prop("level")
            .and_then(Amf0Value::as_str)
            .unwrap_or("")
            .to_string(),
        info.get_prop("code")
            .and_then(Amf0Value::as_str)
            .unwrap_or("")
            .to_string(),
        info.get_prop("description")
            .and_then(Amf0Value::as_str)
            .unwrap_or("")
            .to_string(),
    ))
}

fn assert_av_tracks(desc: &StreamDescriptor) {
    assert_eq!(desc.tracks.len(), 2, "expected H264 + AAC tracks");
    assert_eq!(desc.tracks[0].codec, CodecKind::H264);
    assert_eq!(desc.tracks[1].codec, CodecKind::Aac);
}

// ---------------------------------------------------------------------------
// RTSP two-track publisher helper (H.264 + AAC RTP over TCP interleaved)
// ---------------------------------------------------------------------------

const TEST_RTSP_AV_SDP: &str = "v=0\r\n\
o=- 0 0 IN IP4 127.0.0.1\r\n\
s=SereinRelay RTMP Bridge Test\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
m=video 0 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n\
a=fmtp:96 packetization-mode=1; sprop-parameter-sets=Z0IAKeKQFAe2AtwEBAaQeJEV,aM48gA==; profile-level-id=42C01E\r\n\
a=control:trackID=0\r\n\
m=audio 0 RTP/AVP 97\r\n\
a=rtpmap:97 MPEG4-GENERIC/44100/2\r\n\
a=fmtp:97 profile-level-id=1;mode=AAC-hbr;sizelength=13;indexlength=3;indexdeltalength=3;config=1210\r\n\
a=control:trackID=1\r\n";

struct RtspAvPublisher {
    _reader: RtspReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    _uri: String,
    _session: String,
    _cseq: u32,
}

impl RtspAvPublisher {
    async fn send_rtp(&mut self, channel: u8, payload: &Bytes) {
        write_interleaved(&mut self.writer, channel, payload)
            .await
            .expect("write interleaved rtp");
    }
}

async fn rtsp_request(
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

const TEST_RTSP_AV_OPUS_SDP: &str = "v=0\r\n\
o=- 0 0 IN IP4 127.0.0.1\r\n\
s=SereinRelay RTMP Opus Bridge Test\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
m=video 0 RTP/AVP 96\r\n\
a=rtpmap:96 H264/90000\r\n\
a=fmtp:96 packetization-mode=1; sprop-parameter-sets=Z0IAKeKQFAe2AtwEBAaQeJEV,aM48gA==; profile-level-id=42C01E\r\n\
a=control:trackID=0\r\n\
m=audio 0 RTP/AVP 97\r\n\
a=rtpmap:97 opus/48000/2\r\n\
a=fmtp:97 minptime=10;useinbandfec=1;sprop-stereo=1\r\n\
a=control:trackID=1\r\n";

async fn connect_rtsp_av_publisher(addr: SocketAddr, path: &str) -> RtspAvPublisher {
    connect_rtsp_publisher(addr, path, TEST_RTSP_AV_SDP).await
}

async fn connect_rtsp_opus_publisher(addr: SocketAddr, path: &str) -> RtspAvPublisher {
    connect_rtsp_publisher(addr, path, TEST_RTSP_AV_OPUS_SDP).await
}

async fn connect_rtsp_publisher(addr: SocketAddr, path: &str, sdp: &'static str) -> RtspAvPublisher {
    let stream = TcpStream::connect(addr).await.expect("connect rtsp publisher");
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = RtspReader::new(read_half);
    let path = normalize_stream_path(path);
    let uri = format!("rtsp://127.0.0.1:{}{path}", addr.port());

    let announce = RtspRequest::new(RtspMethod::Announce, uri.clone(), 1)
        .with_header("Content-Type", "application/sdp")
        .with_body(Bytes::from(sdp));
    let response = rtsp_request(&mut write_half, &mut reader, announce).await;
    assert_eq!(response.status_code, 200, "ANNOUNCE failed: {response:?}");

    let setup_video = RtspRequest::new(RtspMethod::Setup, format!("{uri}/trackID=0"), 2)
        .with_header(
            "Transport",
            "RTP/AVP/TCP;unicast;interleaved=0-1;mode=record",
        );
    let response = rtsp_request(&mut write_half, &mut reader, setup_video).await;
    assert_eq!(response.status_code, 200, "video SETUP failed: {response:?}");
    let session = response
        .session_id()
        .expect("SETUP session")
        .to_string();

    let setup_audio = RtspRequest::new(RtspMethod::Setup, format!("{uri}/trackID=1"), 3)
        .with_header("Session", session.clone())
        .with_header(
            "Transport",
            "RTP/AVP/TCP;unicast;interleaved=2-3;mode=record",
        );
    let response = rtsp_request(&mut write_half, &mut reader, setup_audio).await;
    assert_eq!(response.status_code, 200, "audio SETUP failed: {response:?}");

    let record = RtspRequest::new(RtspMethod::Record, uri.clone(), 4)
        .with_header("Session", session.clone());
    let response = rtsp_request(&mut write_half, &mut reader, record).await;
    assert_eq!(response.status_code, 200, "RECORD failed: {response:?}");

    RtspAvPublisher {
        _reader: reader,
        writer: write_half,
        _uri: uri,
        _session: session,
        _cseq: 4,
    }
}

/// Build an H.264 IDR RTP packet (single NAL).
fn rtsp_h264_idr_rtp(seq: u16, timestamp: u32) -> Bytes {
    let mut rtp = vec![0x80u8, 0x80 | 96];
    rtp.extend_from_slice(&seq.to_be_bytes());
    rtp.extend_from_slice(&timestamp.to_be_bytes());
    rtp.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    rtp.extend_from_slice(&[0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB]);
    Bytes::from(rtp)
}

/// Build an RFC 3640 AAC RTP packet carrying one raw AU (0x21,0x22,0x23,0x24).
fn rtsp_aac_rtp(seq: u16, timestamp: u32) -> Bytes {
    let mut rtp = vec![0x80u8, 0x80 | 97];
    rtp.extend_from_slice(&seq.to_be_bytes());
    rtp.extend_from_slice(&timestamp.to_be_bytes());
    rtp.extend_from_slice(&0x5566_7788u32.to_be_bytes());
    // AU-headers-length = 16 bits; AU-header = 13-bit size (4) + 3-bit index.
    rtp.extend_from_slice(&[0x00, 0x10, 0x00, 0x20]);
    rtp.extend_from_slice(&[0x21, 0x22, 0x23, 0x24]);
    Bytes::from(rtp)
}

/// Build an RFC 7587 Opus RTP packet (raw Opus payload, no extra header).
fn rtsp_opus_rtp(seq: u16, timestamp: u32, raw_opus: &[u8]) -> Bytes {
    let mut rtp = vec![0x80u8, 97]; // marker bit unset per RFC 7587
    rtp.extend_from_slice(&seq.to_be_bytes());
    rtp.extend_from_slice(&timestamp.to_be_bytes());
    rtp.extend_from_slice(&0x99AA_BBCCu32.to_be_bytes());
    rtp.extend_from_slice(raw_opus);
    Bytes::from(rtp)
}

fn rtsp_sdp_avc_config_tag() -> Bytes {
    let sps: &[u8] = &[
        0x67, 0x42, 0x00, 0x29, 0xE2, 0x90, 0x14, 0x07, 0xB6, 0x02, 0xDC, 0x04, 0x04, 0x06, 0x90,
        0x78, 0x91, 0x15,
    ];
    let pps: &[u8] = &[0x68, 0xCE, 0x3C, 0x80];
    let avcc = build_avcc_from_sps_pps(&[sps], &[pps]).unwrap();
    avc_config_tag(&avcc)
}

fn rtp_payload_type(payload: &[u8]) -> u8 {
    payload[1] & 0x7F
}

fn rtp_body(payload: &[u8]) -> &[u8] {
    &payload[12..]
}

// ---------------------------------------------------------------------------
// Test 1: OBS RTMP publish -> 1:2 RTMP pull fan-out
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn obs_rtmp_publish_and_one_to_two_rtmp_fanout() {
    let hub_server = Arc::new(StreamHub::new(test_hub_config()));
    let server = start_rtmp_server(hub_server.clone(), test_rtmp_config()).await;

    let mut obs = ObsPublisher::connect(server.addr).await;
    obs.handshake_connect("live", &format!("rtmp://127.0.0.1:{}/live", server.addr.port()))
        .await;
    obs.send_chunk_size(4096).await;
    obs.create_stream().await;
    obs.publish("cam1").await;
    obs.send_media_burst().await;

    let desc = wait_for_stream(&hub_server, "/live/cam1", 2, Duration::from_secs(3)).await;
    assert_av_tracks(&desc);
    wait_for_packets(&hub_server, "/live/cam1", 5, Duration::from_secs(3)).await;

    let url = format!("rtmp://127.0.0.1:{}/live/cam1", server.addr.port());
    let hub_pull1 = Arc::new(StreamHub::new(test_hub_config()));
    let hub_pull2 = Arc::new(StreamHub::new(test_hub_config()));

    let source1 = Arc::new(RtmpPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/pull/cam1a".to_string(),
            url: url.clone(),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        test_rtmp_config(),
    ));
    let source2 = Arc::new(RtmpPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/pull/cam1b".to_string(),
            url,
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        test_rtmp_config(),
    ));
    let (shutdown1, rx1) = watch::channel(false);
    let (shutdown2, rx2) = watch::channel(false);
    let task1 = {
        let hub = hub_pull1.clone();
        tokio::spawn(async move { source1.run(hub, "/pull/cam1a".to_string(), rx1).await })
    };
    let task2 = {
        let hub = hub_pull2.clone();
        tokio::spawn(async move { source2.run(hub, "/pull/cam1b".to_string(), rx2).await })
    };

    let d1 = wait_for_stream(&hub_pull1, "/pull/cam1a", 2, Duration::from_secs(5)).await;
    let d2 = wait_for_stream(&hub_pull2, "/pull/cam1b", 2, Duration::from_secs(5)).await;
    assert_av_tracks(&d1);
    assert_av_tracks(&d2);
    wait_for_packets(&hub_pull1, "/pull/cam1a", 5, Duration::from_secs(5)).await;
    wait_for_packets(&hub_pull2, "/pull/cam1b", 5, Duration::from_secs(5)).await;

    let video_cfg = avc_config_tag(&sample_avcc());
    let audio_cfg = aac_config_tag();
    let idr = idr_tag();
    let p = p_frame_tag();
    let audio = audio_raw_tag();

    for (hub, path) in [(&hub_pull1, "/pull/cam1a"), (&hub_pull2, "/pull/cam1b")] {
        let packets = collect_packets(hub, path, 5, Duration::from_secs(3)).await;
        assert_eq!(packets[0].payload, video_cfg);
        assert_eq!(packets[1].payload, audio_cfg);
        assert_eq!(packets[2].payload, idr);
        assert_eq!(packets[3].payload, p);
        assert_eq!(packets[4].payload, audio);
        assert!(packets[2].is_keyframe);
    }

    let _ = shutdown1.send(true);
    let _ = shutdown2.send(true);
    timeout(Duration::from_secs(3), task1).await.unwrap().unwrap().unwrap();
    timeout(Duration::from_secs(3), task2).await.unwrap().unwrap().unwrap();
    drop(obs);
    server.stop().await;
}

// ---------------------------------------------------------------------------
// Test 2: OBS RTMP publish -> RelayManager active RTMP push chain -> viewer pull
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn obs_rtmp_active_push_chain_via_relay_manager() {
    let hub_a = Arc::new(StreamHub::new(test_hub_config()));
    let hub_b = Arc::new(StreamHub::new(test_hub_config()));
    let hub_view = Arc::new(StreamHub::new(test_hub_config()));
    let rtmp_config = test_rtmp_config();
    let server_a = start_rtmp_server(hub_a.clone(), rtmp_config.clone()).await;
    let server_b = start_rtmp_server(hub_b.clone(), rtmp_config.clone()).await;

    let registry = Arc::new(ProtocolRegistry::new());
    registry.register(Arc::new(RtmpProtocolFactory::new(rtmp_config.clone())));
    let manager = Arc::new(RelayManager::new(
        RelayConfig {
            push_rules: vec![PushRule {
                source_pattern: "/live/*".to_string(),
                targets: vec![PushTargetConfig {
                    url: format!(
                        "rtmp://127.0.0.1:{}/live/{{stream_name}}",
                        server_b.addr.port()
                    ),
                    transport: TransportPreference::Tcp,
                    reconnect_initial_ms: 50,
                    reconnect_max_ms: 200,
                }],
            }],
            pull_sources: Vec::new(),
        },
        hub_a.clone(),
        registry,
    ));
    let (manager_shutdown, manager_rx) = watch::channel(false);
    let manager_task = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.run(manager_rx).await })
    };

    let mut obs = ObsPublisher::connect(server_a.addr).await;
    obs.handshake_connect(
        "live",
        &format!("rtmp://127.0.0.1:{}/live", server_a.addr.port()),
    )
    .await;
    obs.send_chunk_size(4096).await;
    obs.create_stream().await;
    obs.publish("cam1").await;
    obs.send_media_burst().await;

    let desc_a = wait_for_stream(&hub_a, "/live/cam1", 2, Duration::from_secs(3)).await;
    assert_av_tracks(&desc_a);
    let desc_b = wait_for_stream(&hub_b, "/live/cam1", 2, Duration::from_secs(6)).await;
    assert_av_tracks(&desc_b);
    wait_for_packets(&hub_b, "/live/cam1", 5, Duration::from_secs(6)).await;

    let viewer_source = Arc::new(RtmpPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/view/cam1".to_string(),
            url: format!("rtmp://127.0.0.1:{}/live/cam1", server_b.addr.port()),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        rtmp_config,
    ));
    let (view_shutdown, view_rx) = watch::channel(false);
    let view_task = {
        let hub = hub_view.clone();
        tokio::spawn(async move { viewer_source.run(hub, "/view/cam1".to_string(), view_rx).await })
    };

    let desc_view = wait_for_stream(&hub_view, "/view/cam1", 2, Duration::from_secs(5)).await;
    assert_av_tracks(&desc_view);
    wait_for_packets(&hub_view, "/view/cam1", 5, Duration::from_secs(5)).await;
    let packets = collect_packets(&hub_view, "/view/cam1", 5, Duration::from_secs(3)).await;
    assert_eq!(packets[0].payload, avc_config_tag(&sample_avcc()));
    assert_eq!(packets[1].payload, aac_config_tag());
    assert_eq!(packets[2].payload, idr_tag());
    assert_eq!(packets[3].payload, p_frame_tag());
    assert_eq!(packets[4].payload, audio_raw_tag());

    let _ = view_shutdown.send(true);
    timeout(Duration::from_secs(3), view_task).await.unwrap().unwrap().unwrap();
    let _ = manager_shutdown.send(true);
    timeout(Duration::from_secs(4), manager_task)
        .await
        .expect("manager shutdown")
        .unwrap()
        .unwrap();
    drop(obs);
    server_a.stop().await;
    server_b.stop().await;
}

// ---------------------------------------------------------------------------
// Test 3: OBS RTMP -> RTSP pull + active RTSP push
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_protocol_obs_rtmp_to_rtsp_pull_and_push() {
    let hub_a = Arc::new(StreamHub::new(test_hub_config()));
    let hub_b = Arc::new(StreamHub::new(test_hub_config()));
    let hub_pull = Arc::new(StreamHub::new(test_hub_config()));
    let rtmp_config = test_rtmp_config();
    let rtsp_config = test_rtsp_config();

    let rtmp_server_a = start_rtmp_server(hub_a.clone(), rtmp_config.clone()).await;
    let rtsp_server_a = start_rtsp_server(hub_a.clone(), rtsp_config.clone()).await;
    let rtsp_server_b = start_rtsp_server(hub_b.clone(), rtsp_config.clone()).await;

    let registry = Arc::new(ProtocolRegistry::new());
    registry.register(Arc::new(RtspProtocolFactory::new(rtsp_config.clone())));
    registry.register(Arc::new(RtmpProtocolFactory::new(rtmp_config.clone())));
    let manager = Arc::new(RelayManager::new(
        RelayConfig {
            push_rules: vec![PushRule {
                source_pattern: "/live/*".to_string(),
                targets: vec![PushTargetConfig {
                    url: format!(
                        "rtsp://127.0.0.1:{}/live/{{stream_name}}",
                        rtsp_server_b.addr.port()
                    ),
                    transport: TransportPreference::Tcp,
                    reconnect_initial_ms: 50,
                    reconnect_max_ms: 200,
                }],
            }],
            pull_sources: Vec::new(),
        },
        hub_a.clone(),
        registry,
    ));
    let (manager_shutdown, manager_rx) = watch::channel(false);
    let manager_task = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.run(manager_rx).await })
    };

    let mut obs = ObsPublisher::connect(rtmp_server_a.addr).await;
    obs.handshake_connect(
        "live",
        &format!("rtmp://127.0.0.1:{}/live", rtmp_server_a.addr.port()),
    )
    .await;
    obs.send_chunk_size(4096).await;
    obs.create_stream().await;
    obs.publish("cam1").await;
    obs.send_media_burst().await;

    let desc_a = wait_for_stream(&hub_a, "/live/cam1", 2, Duration::from_secs(3)).await;
    assert_av_tracks(&desc_a);

    // RTSP pull from Server A (shared RTMP+RTSP hub).
    let pull_source = Arc::new(RtspPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/pull/cam1".to_string(),
            url: format!("rtsp://127.0.0.1:{}/live/cam1", rtsp_server_a.addr.port()),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        rtsp_config.clone(),
    ));
    let (pull_shutdown, pull_rx) = watch::channel(false);
    let pull_task = {
        let hub = hub_pull.clone();
        tokio::spawn(async move { pull_source.run(hub, "/pull/cam1".to_string(), pull_rx).await })
    };

    let desc_pull = wait_for_stream(&hub_pull, "/pull/cam1", 2, Duration::from_secs(5)).await;
    assert_av_tracks(&desc_pull);
    let desc_b = wait_for_stream(&hub_b, "/live/cam1", 2, Duration::from_secs(6)).await;
    assert_av_tracks(&desc_b);

    wait_for_packets(&hub_pull, "/pull/cam1", 5, Duration::from_secs(5)).await;
    wait_for_packets(&hub_b, "/live/cam1", 5, Duration::from_secs(6)).await;

    // Verify H.264 and AAC RTP packets arrive at the RTSP pull target.
    let pull_packets = collect_packets(&hub_pull, "/pull/cam1", 5, Duration::from_secs(3)).await;
    let mut saw_video_idr = false;
    let mut saw_audio = false;
    for pkt in &pull_packets {
        if pkt.kind != PacketKind::Rtp {
            continue;
        }
        match pkt.payload_type {
            96 => {
                assert_eq!(rtp_payload_type(&pkt.payload), 96);
                let body = rtp_body(&pkt.payload);
                if body.first().map(|b| b & 0x1F) == Some(5) {
                    saw_video_idr = true;
                }
            }
            97 => {
                assert_eq!(rtp_payload_type(&pkt.payload), 97);
                let body = rtp_body(&pkt.payload);
                assert_eq!(&body[..4], &[0x00, 0x10, 0x00, 0x20]);
                assert_eq!(&body[4..], &[0x21, 0x22, 0x23, 0x24]);
                saw_audio = true;
            }
            _ => {}
        }
    }
    assert!(saw_video_idr, "expected H.264 IDR RTP packet on RTSP pull");
    assert!(saw_audio, "expected AAC RTP packet on RTSP pull");

    // Verify active RTSP push delivered H.264 and AAC RTP packets to Server B.
    let pushed_packets = collect_packets(&hub_b, "/live/cam1", 5, Duration::from_secs(3)).await;
    let mut saw_pushed_video = false;
    let mut saw_pushed_audio = false;
    for pkt in &pushed_packets {
        if pkt.kind != PacketKind::Rtp {
            continue;
        }
        if pkt.payload_type == 96 {
            let body = rtp_body(&pkt.payload);
            if body.first().map(|b| b & 0x1F) == Some(5) {
                saw_pushed_video = true;
            }
        } else if pkt.payload_type == 97 {
            let body = rtp_body(&pkt.payload);
            if body.len() >= 8 && &body[4..] == &[0x21, 0x22, 0x23, 0x24] {
                saw_pushed_audio = true;
            }
        }
    }
    assert!(saw_pushed_video, "expected pushed H.264 IDR RTP on Server B");
    assert!(saw_pushed_audio, "expected pushed AAC RTP on Server B");

    let _ = pull_shutdown.send(true);
    timeout(Duration::from_secs(3), pull_task).await.unwrap().unwrap().unwrap();
    let _ = manager_shutdown.send(true);
    timeout(Duration::from_secs(4), manager_task)
        .await
        .expect("manager shutdown")
        .unwrap()
        .unwrap();
    drop(obs);
    rtmp_server_a.stop().await;
    rtsp_server_a.stop().await;
    rtsp_server_b.stop().await;
}

// ---------------------------------------------------------------------------
// Test 4: RTSP H.264+AAC publish -> RTMP pull + active RTMP push
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_protocol_rtsp_to_rtmp_pull_and_push() {
    let hub_a = Arc::new(StreamHub::new(test_hub_config()));
    let hub_b = Arc::new(StreamHub::new(test_hub_config()));
    let hub_pull = Arc::new(StreamHub::new(test_hub_config()));
    let rtmp_config = test_rtmp_config();
    let rtsp_config = test_rtsp_config();

    let rtsp_server_a = start_rtsp_server(hub_a.clone(), rtsp_config.clone()).await;
    let rtmp_server_a = start_rtmp_server(hub_a.clone(), rtmp_config.clone()).await;
    let rtmp_server_b = start_rtmp_server(hub_b.clone(), rtmp_config.clone()).await;

    let registry = Arc::new(ProtocolRegistry::new());
    registry.register(Arc::new(RtspProtocolFactory::new(rtsp_config.clone())));
    registry.register(Arc::new(RtmpProtocolFactory::new(rtmp_config.clone())));
    let manager = Arc::new(RelayManager::new(
        RelayConfig {
            push_rules: vec![PushRule {
                source_pattern: "/live/*".to_string(),
                targets: vec![PushTargetConfig {
                    url: format!(
                        "rtmp://127.0.0.1:{}/live/{{stream_name}}",
                        rtmp_server_b.addr.port()
                    ),
                    transport: TransportPreference::Tcp,
                    reconnect_initial_ms: 50,
                    reconnect_max_ms: 200,
                }],
            }],
            pull_sources: Vec::new(),
        },
        hub_a.clone(),
        registry,
    ));
    let (manager_shutdown, manager_rx) = watch::channel(false);
    let manager_task = {
        let manager = manager.clone();
        tokio::spawn(async move { manager.run(manager_rx).await })
    };

    let mut publisher = connect_rtsp_av_publisher(rtsp_server_a.addr, "/live/cam1").await;
    let desc_a = wait_for_stream(&hub_a, "/live/cam1", 2, Duration::from_secs(3)).await;
    assert_eq!(desc_a.tracks[0].codec, CoreCodecKind::H264);
    assert_eq!(desc_a.tracks[1].codec, CoreCodecKind::Aac);

    let pull_source = Arc::new(RtmpPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/pull/cam1".to_string(),
            url: format!("rtmp://127.0.0.1:{}/live/cam1", rtmp_server_a.addr.port()),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        rtmp_config.clone(),
    ));
    let (pull_shutdown, pull_rx) = watch::channel(false);
    let pull_task = {
        let hub = hub_pull.clone();
        tokio::spawn(async move { pull_source.run(hub, "/pull/cam1".to_string(), pull_rx).await })
    };

    // Both the RTMP pull source and the RTMP push target receive the
    // synthesized AVC/AAC sequence headers as soon as they subscribe.
    let desc_pull = wait_for_stream(&hub_pull, "/pull/cam1", 2, Duration::from_secs(5)).await;
    assert_av_tracks(&desc_pull);
    let desc_b = wait_for_stream(&hub_b, "/live/cam1", 2, Duration::from_secs(6)).await;
    assert_av_tracks(&desc_b);

    // Now publish live H.264 + AAC RTP media.
    publisher.send_rtp(0, &rtsp_h264_idr_rtp(1, 0)).await;
    publisher.send_rtp(2, &rtsp_aac_rtp(1, 0)).await;
    wait_for_packets(&hub_pull, "/pull/cam1", 4, Duration::from_secs(5)).await;
    wait_for_packets(&hub_b, "/live/cam1", 4, Duration::from_secs(6)).await;

    for (hub, path) in [(&hub_pull, "/pull/cam1"), (&hub_b, "/live/cam1")] {
        let packets = collect_packets(hub, path, 4, Duration::from_secs(3)).await;
        assert_eq!(packets[0].kind, PacketKind::RawAccessUnit);
        assert_eq!(packets[0].payload, rtsp_sdp_avc_config_tag());
        assert_eq!(packets[1].payload, aac_config_tag());
        assert_eq!(packets[2].track_id, 0);
        assert_eq!(&packets[2].payload[..2], &[0x17, 0x01]);
        assert!(packets[2].is_keyframe);
        assert!(
            packets[2].payload.windows(6).any(|w| w == [0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB]),
            "converted FLV video tag should contain the H.264 IDR NAL"
        );
        assert_eq!(packets[3].track_id, 1);
        assert_eq!(packets[3].payload, audio_raw_tag());
    }

    let _ = pull_shutdown.send(true);
    timeout(Duration::from_secs(3), pull_task).await.unwrap().unwrap().unwrap();
    let _ = manager_shutdown.send(true);
    timeout(Duration::from_secs(4), manager_task)
        .await
        .expect("manager shutdown")
        .unwrap()
        .unwrap();
    drop(publisher);
    rtsp_server_a.stop().await;
    rtmp_server_a.stop().await;
    rtmp_server_b.stop().await;
}

// ---------------------------------------------------------------------------
// Test 5: RTMP publish token auth
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtmp_publish_token_auth() {
    let mut config = test_rtmp_config();
    config.publish_token = Some("secret".to_string());
    let hub = Arc::new(StreamHub::new(test_hub_config()));
    let server = start_rtmp_server(hub.clone(), config).await;

    // Missing token -> rejected.
    let mut unauthorized = ObsPublisher::connect(server.addr).await;
    unauthorized
        .handshake_connect("live", &format!("rtmp://127.0.0.1:{}/live", server.addr.port()))
        .await;
    unauthorized.create_stream().await;
    let (level, code, description) = unauthorized.start_publish("cam1").await;
    assert_eq!(code, "NetStream.Publish.BadName");
    assert_eq!(description, "Unauthorized");
    assert_eq!(level, "error");

    // Wrong token -> rejected.
    let mut wrong = ObsPublisher::connect(server.addr).await;
    wrong
        .handshake_connect("live", &format!("rtmp://127.0.0.1:{}/live", server.addr.port()))
        .await;
    wrong.create_stream().await;
    let (_, code, _) = wrong.start_publish("cam1?token=wrong").await;
    assert_eq!(code, "NetStream.Publish.BadName");

    // Correct token -> accepted; query token is stripped from stream path.
    let mut authorized = ObsPublisher::connect(server.addr).await;
    authorized
        .handshake_connect("live", &format!("rtmp://127.0.0.1:{}/live", server.addr.port()))
        .await;
    authorized.create_stream().await;
    authorized.publish("cam1?token=secret").await;

    let avcc = sample_avcc();
    authorized
        .send(&RtmpMessage {
            csid: 6,
            timestamp: 0,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: authorized.stream_id,
            payload: avc_config_tag(&avcc),
        })
        .await;
    authorized
        .send(&RtmpMessage {
            csid: 6,
            timestamp: 0,
            msg_type_id: MSG_VIDEO,
            msg_stream_id: authorized.stream_id,
            payload: idr_tag(),
        })
        .await;

    // Without metadata declarations the startup timeout (150ms) registers the
    // single-track stream and flushes the buffered startup frames.
    let desc = wait_for_stream(&hub, "/live/cam1", 1, Duration::from_secs(3)).await;
    assert_eq!(desc.tracks[0].codec, CoreCodecKind::H264);
    wait_for_packets(&hub, "/live/cam1", 2, Duration::from_secs(3)).await;
    assert_eq!(desc.stream_path, "/live/cam1");

    drop(authorized);
    drop(unauthorized);
    drop(wrong);
    server.stop().await;
}

// ---------------------------------------------------------------------------
// Test 6: OBS Enhanced RTMP H.264 + Opus -> RTMP pull + RTSP pull
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn obs_rtmp_h264_opus_cross_protocol_to_rtsp() {
    let hub_a = Arc::new(StreamHub::new(test_hub_config()));
    let hub_pull_rtmp = Arc::new(StreamHub::new(test_hub_config()));
    let hub_pull_rtsp = Arc::new(StreamHub::new(test_hub_config()));
    let rtmp_config = test_rtmp_config();
    let rtsp_config = test_rtsp_config();

    let rtmp_server_a = start_rtmp_server(hub_a.clone(), rtmp_config.clone()).await;
    let rtsp_server_a = start_rtsp_server(hub_a.clone(), rtsp_config.clone()).await;

    let mut obs = ObsPublisher::connect(rtmp_server_a.addr).await;
    obs.handshake_connect(
        "live",
        &format!("rtmp://127.0.0.1:{}/live", rtmp_server_a.addr.port()),
    )
    .await;
    obs.send_chunk_size(4096).await;
    obs.create_stream().await;
    obs.publish("cam1").await;

    let opus_head = build_opus_head(2, 48_000);
    let opus_seq = opus_sequence_start_tag(&opus_head);
    let opus_multichannel = opus_multichannel_config_tag();
    let raw_opus: &[u8] = &[0xF8, 0xFF, 0xFE];
    let opus_coded = opus_coded_frames_tag(raw_opus);
    let avcc = sample_avcc();

    let metadata = encode_amf0(&[
        Amf0Value::String("@setDataFrame".to_string()),
        Amf0Value::String("onMetaData".to_string()),
        Amf0Value::EcmaArray(vec![
            ("width".to_string(), Amf0Value::Number(1920.0)),
            ("height".to_string(), Amf0Value::Number(1080.0)),
            ("videocodecid".to_string(), Amf0Value::Number(7.0)),
            ("audiocodecid".to_string(), Amf0Value::Number(13.0)),
        ]),
    ]);
    for (csid, ts, msg_type_id, payload) in [
        (4u32, 0u32, MSG_DATA_AMF0, metadata),
        (6, 0, MSG_VIDEO, avc_config_tag(&avcc)),
        (4, 0, MSG_AUDIO, opus_seq.clone()),
        (4, 0, MSG_AUDIO, opus_multichannel),
        (6, 0, MSG_VIDEO, idr_tag()),
        (4, 40, MSG_AUDIO, opus_coded.clone()),
    ] {
        obs.send(&RtmpMessage {
            csid,
            timestamp: ts,
            msg_type_id,
            msg_stream_id: obs.stream_id,
            payload,
        })
        .await;
    }

    let desc_a = wait_for_stream(&hub_a, "/live/cam1", 2, Duration::from_secs(3)).await;
    assert_eq!(desc_a.tracks[0].codec, CoreCodecKind::H264);
    assert_eq!(desc_a.tracks[1].codec, CoreCodecKind::Opus);
    assert_eq!(desc_a.tracks[1].clock_rate, 48_000);
    let sdp_a = desc_a.raw_sdp.as_deref().unwrap();
    assert!(sdp_a.contains("a=rtpmap:97 opus/48000/2\r\n"));
    assert!(sdp_a.contains("a=fmtp:97 minptime=10;useinbandfec=1;sprop-stereo=1\r\n"));

    // --- Pull via RTMP ---
    let rtmp_pull_source = Arc::new(RtmpPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/pull/cam1_rtmp".to_string(),
            url: format!("rtmp://127.0.0.1:{}/live/cam1", rtmp_server_a.addr.port()),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        rtmp_config.clone(),
    ));
    let (rtmp_pull_shutdown, rtmp_pull_rx) = watch::channel(false);
    let rtmp_pull_task = {
        let hub = hub_pull_rtmp.clone();
        tokio::spawn(async move {
            rtmp_pull_source
                .run(hub, "/pull/cam1_rtmp".to_string(), rtmp_pull_rx)
                .await
        })
    };
    let desc_rtmp =
        wait_for_stream(&hub_pull_rtmp, "/pull/cam1_rtmp", 2, Duration::from_secs(5)).await;
    assert_eq!(desc_rtmp.tracks[0].codec, CoreCodecKind::H264);
    assert_eq!(desc_rtmp.tracks[1].codec, CoreCodecKind::Opus);
    assert_eq!(desc_rtmp.tracks[1].clock_rate, 48_000);
    wait_for_packets(&hub_pull_rtmp, "/pull/cam1_rtmp", 5, Duration::from_secs(5)).await;
    let packets = collect_packets(&hub_pull_rtmp, "/pull/cam1_rtmp", 5, Duration::from_secs(3)).await;
    assert!(
        packets
            .iter()
            .any(|p| p.track_id == 1 && p.is_config && p.payload == opus_seq),
        "RTMP pull must receive the Enhanced RTMP Opus SequenceStart"
    );
    assert!(
        packets
            .iter()
            .any(|p| p.track_id == 1 && !p.is_config && p.payload == opus_coded),
        "RTMP pull must receive the Enhanced RTMP Opus CodedFrames"
    );

    // --- Pull via RTSP (RFC 7587 Opus over RTP) ---
    let rtsp_pull_source = Arc::new(RtspPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/pull/cam1_rtsp".to_string(),
            url: format!("rtsp://127.0.0.1:{}/live/cam1", rtsp_server_a.addr.port()),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        rtsp_config.clone(),
    ));
    let (rtsp_pull_shutdown, rtsp_pull_rx) = watch::channel(false);
    let rtsp_pull_task = {
        let hub = hub_pull_rtsp.clone();
        tokio::spawn(async move {
            rtsp_pull_source
                .run(hub, "/pull/cam1_rtsp".to_string(), rtsp_pull_rx)
                .await
        })
    };
    let desc_rtsp =
        wait_for_stream(&hub_pull_rtsp, "/pull/cam1_rtsp", 2, Duration::from_secs(5)).await;
    let sdp_rtsp = desc_rtsp.raw_sdp.as_deref().unwrap();
    assert!(sdp_rtsp.contains("a=rtpmap:97 opus/48000/2\r\n"));
    assert_eq!(desc_rtsp.tracks[1].codec, CoreCodecKind::Opus);
    assert_eq!(desc_rtsp.tracks[1].clock_rate, 48_000);
    wait_for_packets(&hub_pull_rtsp, "/pull/cam1_rtsp", 4, Duration::from_secs(5)).await;
    let rtp_packets =
        collect_packets(&hub_pull_rtsp, "/pull/cam1_rtsp", 4, Duration::from_secs(3)).await;
    let opus_rtp = rtp_packets
        .iter()
        .find(|p| p.kind == PacketKind::Rtp && p.payload_type == 97)
        .expect("expected RFC 7587 Opus RTP packet on RTSP pull");
    assert_eq!(rtp_payload_type(&opus_rtp.payload), 97);
    assert_eq!(
        opus_rtp.payload[1] & 0x80,
        0,
        "RFC 7587 RTP marker bit must be unset"
    );
    assert_eq!(rtp_body(&opus_rtp.payload), raw_opus);
    assert_eq!(opus_rtp.timestamp, 40 * 48, "40 ms at 48 kHz");

    let _ = rtmp_pull_shutdown.send(true);
    timeout(Duration::from_secs(3), rtmp_pull_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = rtsp_pull_shutdown.send(true);
    timeout(Duration::from_secs(3), rtsp_pull_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(obs);
    rtmp_server_a.stop().await;
    rtsp_server_a.stop().await;
}

// ---------------------------------------------------------------------------
// Test 7: RTSP H.264 + Opus (RFC 7587) -> RTMP pull (Enhanced RTMP Opus)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtsp_h264_opus_cross_protocol_to_rtmp() {
    let hub_a = Arc::new(StreamHub::new(test_hub_config()));
    let hub_pull = Arc::new(StreamHub::new(test_hub_config()));
    let rtmp_config = test_rtmp_config();
    let rtsp_config = test_rtsp_config();

    let rtsp_server_a = start_rtsp_server(hub_a.clone(), rtsp_config.clone()).await;
    let rtmp_server_a = start_rtmp_server(hub_a.clone(), rtmp_config.clone()).await;

    let mut publisher = connect_rtsp_opus_publisher(rtsp_server_a.addr, "/live/cam1").await;
    let desc_a = wait_for_stream(&hub_a, "/live/cam1", 2, Duration::from_secs(3)).await;
    assert_eq!(desc_a.tracks[0].codec, CoreCodecKind::H264);
    assert_eq!(desc_a.tracks[1].codec, CoreCodecKind::Opus);
    assert_eq!(desc_a.tracks[1].clock_rate, 48_000);
    assert_eq!(desc_a.tracks[1].channels, Some(2));
    assert!(desc_a
        .raw_sdp
        .as_deref()
        .unwrap()
        .contains("a=rtpmap:97 opus/48000/2\r\n"));

    let pull_source = Arc::new(RtmpPullSource::with_config(
        &PullSourceConfig {
            stream_path: "/pull/cam1".to_string(),
            url: format!("rtmp://127.0.0.1:{}/live/cam1", rtmp_server_a.addr.port()),
            transport: TransportPreference::Tcp,
            reconnect_initial_ms: 50,
            reconnect_max_ms: 200,
        },
        rtmp_config.clone(),
    ));
    let (pull_shutdown, pull_rx) = watch::channel(false);
    let pull_task = {
        let hub = hub_pull.clone();
        tokio::spawn(async move { pull_source.run(hub, "/pull/cam1".to_string(), pull_rx).await })
    };

    let desc_pull = wait_for_stream(&hub_pull, "/pull/cam1", 2, Duration::from_secs(5)).await;
    assert_eq!(desc_pull.tracks[0].codec, CoreCodecKind::H264);
    assert_eq!(desc_pull.tracks[1].codec, CoreCodecKind::Opus);
    assert_eq!(desc_pull.tracks[1].clock_rate, 48_000);
    assert!(desc_pull
        .raw_sdp
        .as_deref()
        .unwrap()
        .contains("a=rtpmap:97 opus/48000/2\r\n"));

    let raw_opus_1: &[u8] = &[0xF8, 0xFF, 0xFE];
    let raw_opus_2: &[u8] = &[0x78, 0x01, 0x02, 0x03];
    publisher.send_rtp(0, &rtsp_h264_idr_rtp(1, 0)).await;
    publisher.send_rtp(2, &rtsp_opus_rtp(1, 0, raw_opus_1)).await;
    publisher
        .send_rtp(2, &rtsp_opus_rtp(2, 40 * 48, raw_opus_2))
        .await;

    wait_for_packets(&hub_pull, "/pull/cam1", 5, Duration::from_secs(5)).await;
    let packets = collect_packets(&hub_pull, "/pull/cam1", 5, Duration::from_secs(3)).await;
    let expected_head = build_opus_head(2, 48_000);
    let expected_seq = opus_sequence_start_tag(&expected_head);
    assert!(
        packets
            .iter()
            .any(|p| p.track_id == 1 && p.is_config && p.payload == expected_seq),
        "RTMP pull must receive Enhanced RTMP 0x90 Opus SequenceStart with OpusHead"
    );
    assert!(
        packets.iter().any(|p| {
            p.track_id == 1
                && !p.is_config
                && p.payload == opus_coded_frames_tag(raw_opus_1)
                && p.timestamp == 0
        }),
        "RTMP pull must receive Enhanced RTMP 0x91 Opus CodedFrames (first packet)"
    );
    assert!(
        packets.iter().any(|p| {
            p.track_id == 1
                && !p.is_config
                && p.payload == opus_coded_frames_tag(raw_opus_2)
                && p.timestamp == 40
        }),
        "RTMP pull must receive Enhanced RTMP 0x91 Opus CodedFrames (second packet)"
    );
    assert!(
        packets
            .iter()
            .any(|p| p.track_id == 0 && p.payload.len() >= 2 && &p.payload[..2] == &[0x17, 0x01]),
        "RTMP pull must receive converted H.264 video"
    );

    let _ = pull_shutdown.send(true);
    timeout(Duration::from_secs(3), pull_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(publisher);
    rtsp_server_a.stop().await;
    rtmp_server_a.stop().await;
}
