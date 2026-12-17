# SereinRelay

SereinRelay 是一个超低延迟、多协议可扩展的媒体流中继服务器（Media Stream Relay Server）。

典型部署形态：

```
低上行带宽采集端 (Publisher)  ──推流 1 路──▶  SereinRelay 中继服务器  ──┬──▶ 1..N 拉流观众 (Pull / Play)
                                                                    └──▶ 1..N 主动推送目标 (Push / Relay)
```

- 采集端只需要向中继服务器推 **一路** 流（上行带宽受限的摄像头 / 编码器 / OBS / FFmpeg）。
- 中继服务器在内存中完成零拷贝扇出，支持 **1 对 N 播放（pull viewers）**。
- 同时支持 **1 对 N 主动推送（active push targets）**：例如按通配符规则把 `/live/*` 自动转发到多台下游 RTSP 服务器。
- 还支持 **主动拉流（pull source）**：把远端 RTSP 流拉入本地 Hub 并重新发布到指定路径（rehost）。

## 架构与多协议扩展性

核心分层位于 `src/`：

| 模块 | 职责 |
| --- | --- |
| `core::hub::StreamHub` | 协议无关的内存扇出中心。每个流拥有独立 broadcast ring、GOP 缓存与指标；发布者同步写入、永不 await，慢订阅者只影响自己。 |
| `core::protocol::ProtocolFactory` | 协议工厂接口：按 URL scheme 创建 `RelayTarget`（推流目标）与 `IngestSource`（拉流源）。 |
| `core::protocol::ProtocolRegistry` | 按 URL scheme（`rtsp://`、未来的 `rtmp://`、`srt://`、`webrtc://` 等）分发到已注册的工厂，新协议只需注册一个新 factory。 |
| `core::protocol::{IngestServer, RelayTarget, IngestSource}` | 统一的服务端接入、主动推送、主动拉流 trait。 |
| `protocols::rtsp` | 已完整实现的 RTSP 1.0 适配器：`RtspServer`（IngestServer）、`RtspPushTarget`（RelayTarget）、`RtspPullSource`（IngestSource）、`RtspProtocolFactory`。 |
| `protocols::rtmp` | 已实现的 RTMP v3 + Enhanced RTMP/HEVC 适配器：`RtmpServer`、`RtmpPushTarget`、`RtmpPullSource`、`RtmpProtocolFactory`。 |
| `protocols::srt` | 已实现的 SRT HSv5 适配器：`SrtServer`、`SrtPushTarget`、`SrtPullSource`、`SrtProtocolFactory`、MPEG-TS 解复用/复用、HSv5 握手与 ARQ/NAK/TLPKTDROP。 |
| `protocols::webrtc` | 预留扩展点（placeholder），后续实现对应 factory 并注册到 `ProtocolRegistry` 即可。 |
| `relay::RelayManager` | 订阅 `StreamHub` 生命周期事件，执行 push rules、管理 pull source worker、事件丢失（Lagged）时与活跃流列表对账。 |
| `stats::StatsServer` | 基于纯 `tokio::net::TcpListener` 的轻量 HTTP/1.1 JSON 统计接口，无额外 HTTP 依赖。 |

### RelayManager 行为

1. **先订阅事件再读取已有流**：`RelayManager::run` 在 `hub.list_streams()` 之前调用 `hub.subscribe_events()`，保证启动瞬间发布的流不会丢失 `StreamEvent::Published`。
2. **Push Rules**：流发布时对所有 `PushRule` 求值：
   - 支持精确路径（`"/live/cam1"`）、通配前缀（`"/live/*"`）、全局通配（`"*"`）。
   - 目标 URL 支持 `{path}` 与 `{stream_name}` 模板占位符。
   - 同一流解析出的重复 URL 会自动去重。
   - 为每个目标创建并启动 `RelayTarget::run(...)`，每个流拥有独立 `watch` 关闭信号。
3. **Pull Sources**：启动时为每个 `PullSourceConfig` 创建 `IngestSource` 并持续运行（自动重连）；不支持的 URL scheme 仅记录 warning 并跳过，不会使 manager 崩溃。
4. **流关闭清理**：收到 `StreamEvent::Closed` 后翻转该流的 shutdown sender，推流任务优雅退出（向下游发送 `TEARDOWN`）。
5. **Lagged 对账**：事件通道被挤爆时重新与 `hub.list_streams()` 对齐，补启缺失中继并停止已消失流的中继。
6. **优雅退出**：`shutdown` 变为 `true` 后翻转全部 sender，最多等待 2 秒让任务收尾，剩余任务强制 abort。

## 低延迟优化

- **零拷贝 `Bytes`**：`MediaPacket.payload` 使用引用计数的 `bytes::Bytes`，发布者与所有订阅者共享同一份缓冲区，扇出过程不复制负载。
- **`writev` 单系统调用交错帧**：RTSP TCP 交错传输使用 `IoSlice` 向量化写入（`RTP/AVP/TCP` 的 `$` 帧头 + RTP payload 同一次 `writev` 发出），避免小包拆分与多次 syscall。
- **`TCP_NODELAY`**：RTSP 服务端与客户端 socket 默认关闭 Nagle 算法，消除小包合并延迟。
- **Lag-shedding Ring**：每个流使用有界 `tokio::sync::broadcast` 环形缓冲；慢订阅者溢出时丢弃自身旧包（计入 `dropped_packets`），绝不阻塞发布者或其他健康订阅者。
- **过期包丢弃（stale-packet expiry）**：`hub.max_packet_age_ms` 控制订阅端丢弃超过时限的实时包（`stale_dropped_packets`），避免慢链路积压导致延迟膨胀。
- **GOP 快启（GOP fast-start）**：`hub.gop_cache` 缓存最近的 SPS/PPS/VPS 等配置包与当前关键帧 GOP；新观众加入时立即收到配置 + 关键帧，实现秒开。
- **UDP 大缓冲区**：RTSP UDP 端口按配置调整 socket 收发缓冲区（默认 2 MiB），降低突发抖动丢包。
- **无锁/短锁热路径**：发布路径仅做原子计数与短临界区缓存操作；指标全部使用原子计数与固定大小延迟采样环。

## 构建与运行

```bash
# 构建 release 二进制
cargo build --release

# 使用示例配置启动
./target/release/serein-relay --config config.example.json

# 或使用命令行参数直接启动
./target/release/serein-relay \
  --rtsp-listen 0.0.0.0:8554 \
  --stats-listen 127.0.0.1:9090 \
  --log-level info \
  --gop-cache true \
  --max-age-ms 500 \
  --push "/live/*=rtsp://127.0.0.1:8555/live/{stream_name}" \
  --push "/live/*=rtsp://127.0.0.1:8556/live/{stream_name}" \
  --pull "/camera/cam1=rtsp://192.168.1.100:554/stream1"
```

### CLI 参数

| 参数 | 说明 |
| --- | --- |
| `-c, --config <PATH>` | 读取 JSON 配置文件（可被后续参数覆盖） |
| `--rtsp-listen <ADDR>` | 覆盖 `rtsp.listen_addr`，例如 `0.0.0.0:8554` |
| `--rtmp-listen <ADDR>` | 覆盖 `rtmp.listen_addr`；`off` 关闭 RTMP |
| `--rtmp-token <TOKEN>` | 要求 RTMP 推流方携带 `?token=<TOKEN>` |
| `--srt-listen <ADDR>` | 覆盖 `srt.listen_addr`；`off` 关闭 SRT，例如 `0.0.0.0:9000` |
| `--srt-token <TOKEN>` | 要求 SRT 推流方在 StreamID 中携带 `p=<TOKEN>`（或 `token=`/`key=`） |
| `--srt-latency-ms <MS>` | 覆盖 `srt.latency_ms`（TSBPD / ARQ 重传时延预算，默认 120） |
| `--stats-listen <ADDR>` | 覆盖 `stats.listen_addr`；`off` 关闭统计服务 |
| `--log-level <LEVEL>` | `trace` / `debug` / `info` / `warn` / `error` |
| `--gop-cache <BOOL>` | 是否启用 GOP 快启缓存 |
| `--max-age-ms <MS>` | 订阅端丢弃超过该毫秒数的过期实时包（`0` 关闭） |
| `--push <PATTERN>=<URL>` | 追加一条推送规则（可重复），URL 支持 `{path}` / `{stream_name}` |
| `--pull <PATH>=<URL>` | 追加一条拉流源（可重复） |
| `-h, --help` / `-V, --version` | 帮助 / 版本信息 |

收到 `SIGINT`（Ctrl-C）或 `SIGTERM` 时，RTSP 服务、RelayManager、统计服务都会收到关闭信号并优雅退出；任一关键监听服务异常失败（如端口占用）时，其余服务会被联动关闭且进程以非零状态码退出。

## OBS Studio 串流接入与多平台转发指南

SereinRelay 内置 OBS 兼容的 RTMP 推流/播放服务器（RTMP v3 + Enhanced RTMP / HEVC）
以及 RTSP/RTMP 跨协议桥接，可以让 OBS 只推一路流，同时服务 RTMP 观众、RTSP 观众和多个下游平台。

### 1. OBS Studio 推流设置

1. 打开 OBS -> **设置 (Settings)** -> **直播 (Stream)**。
2. 服务 (Service) 选择 **自定义 (Custom...)**。
3. 服务器 (Server) 填写：

   ```
   rtmp://<server-ip>:1935/live
   ```

4. 串流密钥 (Stream Key) 填写流名称，例如：

   ```
   cam1
   ```

   如果启用了 `rtmp.publish_token`（或使用 `--rtmp-token`），则填写：

   ```
   cam1?token=your-secret
   ```

5. 点击 **开始串流**。SereinRelay 会在本地发布路径 `/live/cam1`。

### 2. 推荐的低延迟 OBS 编码设置

OBS -> **设置** -> **输出 (Output)** -> **输出模式：高级 (Advanced)** -> **直播**：

- 编码器：`x264`（或硬件编码 HEVC / NVENC、QSV、AMF 均可，SereinRelay 原生支持 Enhanced RTMP HEVC）。
- 码率控制：`CBR`；码率按上行带宽与画质需求设置。
- 关键帧间隔 (Keyframe Interval)：建议 `1-2s`（秒），越小首屏越快。
- 预设 (Preset)：`veryfast` / `superfast`（延迟优先可选用 `ultrafast`）。
- 调优 (Tune)：`zerolatency`（关键：关闭前瞻与 B 帧缓冲）。
- 配置 (Profile)：`high` 或 `main`。
- **B 帧 (B-frames)：`0`**（超低延迟场景务必关闭，避免重排延迟）。
- 音频：AAC（44.1kHz / 48kHz，立体声）或 **Opus**（OBS 30+ / FFmpeg Enhanced RTMP v2，`Opus` FourCC 或 legacy FLV `sound_format == 13`）。

### 3. 1 对 N 拉流播放（同时支持 RTMP 与 RTSP）

OBS 推流后，同一路流可通过不同协议被任意数量观众拉取（Hub 内零拷贝扇出）：

```bash
# RTMP 播放（OBS 推流协议）
ffplay -fflags nobuffer -flags low_delay rtmp://<server-ip>:1935/live/cam1

# RTSP 播放（跨协议桥接，RTMP -> RTP/H.264 + AAC/Opus）
ffplay -fflags nobuffer -flags low_delay -rtsp_transport tcp rtsp://<server-ip>:8554/live/cam1

# 探测流信息
ffprobe -rtsp_transport tcp -show_streams rtsp://<server-ip>:8554/live/cam1
```

RTSP 拉流地址中的路径与 RTMP 保持一致（`/live/cam1`），无需额外配置。

### 4. 主动多平台转发（1 对 N 推送）

在 `config.example.json` 中配置通配符推送规则，把 `/live/*` 一路流同时推送到多个
RTMP / RTSP 下游服务器：

```json
{
  "source_pattern": "/live/*",
  "targets": [
    { "url": "rtsp://127.0.0.1:8555/live/{stream_name}", "transport": "tcp" },
    { "url": "rtmp://127.0.0.1:1936/live/{stream_name}", "transport": "tcp" }
  ]
}
```

或通过命令行追加：

```bash
./target/release/serein-relay \
  --rtmp-listen 0.0.0.0:1935 \
  --push "/live/*=rtmp://cdn-a.example.com:1935/live/{stream_name}" \
  --push "/live/*=rtmp://cdn-b.example.com:1935/live/{stream_name}" \
  --push "/live/*=rtsp://127.0.0.1:8555/live/{stream_name}"
```

OBS 推流到 `rtmp://<server-ip>:1935/live`、Stream Key `cam1` 后，RelayManager 会自动建立
到各个目标的 RTMP / RTSP 推流会话（断线自动指数退避重连）。

### 5. 跨协议 RTMP <-> RTSP 示例

- **RTMP 推流 -> RTSP 主动推送**：OBS 推 RTMP，`--push "/live/*=rtsp://127.0.0.1:8555/live/{stream_name}"`，
  下游 RTSP 服务器直接接收标准 RTP/H.264 + RFC 3640 AAC 或 RFC 7587 Opus（`a=rtpmap:97 opus/48000/2`）。
- **RTSP 推流 -> RTMP 主动推送**：`ffmpeg -re -i input.mp4 -c copy -rtsp_transport tcp -f rtsp rtsp://127.0.0.1:8554/live/cam1`，
  `--push "/live/*=rtmp://127.0.0.1:1936/live/{stream_name}"`，下游 RTMP 服务器收到 FLV/AVC/AAC 序列头与媒体帧；
  Opus 音频会转换为 Enhanced RTMP `0x90 "Opus" OpusHead` 序列头 + `0x91 "Opus"` 编码帧。
- **RTMP 拉流源（Pull Source）**：`--pull "/rehost/cam1=rtmp://upstream:1935/live/cam1"`，
  将远端 RTMP 流拉入本地 Hub 并重新发布到 `/rehost/cam1`（可再被 RTSP/RTMP 观众拉取）。

### 6. Opus 音频支持

- **RTMP（OBS 30+ / FFmpeg Enhanced RTMP v2）**：解析 `sound_format == 9` 的 FourCC 音频标签
  `SequenceStart (0x90 "Opus" + OpusHead)`、`CodedFrames (0x91 "Opus" + raw)`、`SequenceEnd (0x92)`、
  `MultichannelConfig (0x94)`（辅助配置，不会覆盖 `OpusHead`），同时兼容 legacy FLV `sound_format == 13`。
- **RTSP（RFC 7587）**：`a=rtpmap:97 opus/48000/2`，`a=fmtp:97 minptime=10;useinbandfec=1;sprop-stereo=<0|1>`，
  RTP 负载为裸 Opus 包（无额外头）、48 kHz 时戳、marker 位为 0。
- **双向跨协议桥接**：RTMP(Opus) <-> RTSP(RFC 7587 Opus) 自动完成 `OpusHead`/RTP 裸负载互转与
  时间戳换算（48 kHz），RTMP/RTSP 同协议热路径保持零拷贝。

## SRT 弱网低延迟推流指南（OBS Studio / FFmpeg）

SereinRelay 内置纯 Rust 实现的 SRT v1.4/v1.5 (HSv5) 适配器（`SrtServer` /
`SrtPushTarget` / `SrtPullSource` / `SrtProtocolFactory`）：单个 UDP 端口按
socket ID 复用全部会话，支持 HSv5 Induction + Conclusion 握手、HSREQ/HSRSP
扩展、OBS / SRT Access Control StreamID、MPEG-TS（H.264/H.265 + AAC/Opus）
解复用与复用、立即 NAK 重传、周期 ACK、10ms ARQ 定时器以及 live TLPKTDROP，
在弱网丢包场景下仍能保持稳定低延迟。

### 1. OBS Studio SRT 推流设置

1. 打开 OBS -> **设置 (Settings)** -> **直播 (Stream)**。
2. 服务 (Service) 选择 **自定义 (Custom...)**。
3. 服务器 (Server) 填写 OBS SRT URL：

   ```
   srt://<server-ip>:9000?streamid=#!::r=live/cam1,m=publish&latency=120000
   ```

   其中 `latency=120000` 为微秒（= 120ms，TSBPD/ARQ 预算；也兼容毫秒写法
   `latency=120`）。如需开启发布鉴权（`srt.publish_token` 或 `--srt-token`），
   在 StreamID 中追加 `,p=your-secret`：

   ```
   srt://<server-ip>:9000?streamid=#!::r=live/cam1,m=publish,p=your-secret&latency=120000
   ```

4. 点击 **开始串流**。SereinRelay 会在本地发布路径 `/live/cam1`，推流协议识别为
   `srt`，并自动与 RTMP / RTSP 观众共享同一条零拷贝扇出流。
5. 编码设置与 RTMP 超低延迟建议一致：`x264`/硬件编码、`CBR`、`zerolatency`、
   **B 帧 = 0**、关键帧间隔 `1-2s`；音频支持 AAC 与 Opus（Opus-in-MPEG-TS）。

FFmpeg 推流示例：

```bash
ffmpeg -re -i input.mp4 -c copy -f mpegts \
  "srt://127.0.0.1:9000?streamid=#!::r=live/cam1,m=publish&latency=120"
```

### 2. SRT ↔ RTMP ↔ RTSP 三方互通

同一路 SRT 推流可通过 RTMP、RTSP、SRT 任意协议被观众拉取（反之亦然）：

```bash
# SRT 推流 -> RTMP 播放
ffplay -fflags nobuffer -flags low_delay rtmp://<server-ip>:1935/live/cam1

# SRT 推流 -> RTSP 播放
ffplay -fflags nobuffer -flags low_delay -rtsp_transport tcp rtsp://<server-ip>:8554/live/cam1

# SRT 推流 -> SRT 播放（注意 m=request）
ffplay -fflags nobuffer -flags low_delay \
  "srt://<server-ip>:9000?streamid=#!::r=live/cam1,m=request&latency=120"

# RTMP 推流 / RTSP 推流 -> SRT 播放（同一 StreamID 即可）
ffplay -fflags nobuffer -flags low_delay \
  "srt://<server-ip>:9000?streamid=#!::r=live/cam1,m=request"

# SRT 主动推送中继：SRT 推流到本机后自动转发到下游 SRT 服务器
./target/release/serein-relay \
  --srt-listen 0.0.0.0:9000 \
  --push "/live/*=srt://127.0.0.1:9001/live/{stream_name}"

# SRT 主动拉流并重新发布（Pull Source / Rehost）
./target/release/serein-relay \
  --pull "/rehost/cam1=srt://upstream.example:9000/live/cam1"
```

说明：

- SRT URL 支持 `srt://host:port?streamid=...&latency=...&passphrase=...&token=...`。
- 省略 `streamid` 时，路径回退规则会把 `/live/cam1` 自动转换为
  `#!::r=live/cam1,m=publish`（推流目标）或 `m=request`（拉流源）。
- 服务器根据 `streamid` 的 `m=publish|request` 区分推流/拉流；`Auto`（缺省）时，
  若流已存在则按拉流处理，否则按推流处理。
- 发布 token 可通过 `--srt-token <TOKEN>` / `srt.publish_token` 配置，推流方需在
  StreamID 中携带 `p=<TOKEN>`（或 `token=` / `key=` 查询参数）。

### 3. SRT CLI 参数

| 参数 | 说明 |
| --- | --- |
| `--srt-listen <ADDR>` | 覆盖 `srt.listen_addr`（默认 `0.0.0.0:9000`）；`off` 关闭 SRT 服务 |
| `--srt-token <TOKEN>` | 要求 SRT 推流方携带 `p=<TOKEN>`，不匹配返回 `HS_REJ_BADSECRET` |
| `--srt-latency-ms <MS>` | 覆盖 `srt.latency_ms`（TSBPD / ARQ 预算，默认 `120`） |

## FFmpeg 推流 / 拉流 / 中继示例

### 1. 推流到 SereinRelay

```bash
# 文件/摄像头推流（H.264/AAC，RTSP over TCP）
ffmpeg -re -i input.mp4 -c copy -rtsp_transport tcp -f rtsp rtsp://127.0.0.1:8554/live/cam1

# UDP 传输
ffmpeg -re -i input.mp4 -c copy -rtsp_transport udp -f rtsp rtsp://127.0.0.1:8554/live/cam1
```

### 2. 从 SereinRelay 拉流

```bash
# 低延迟播放
ffplay -fflags nobuffer -flags low_delay -rtsp_transport tcp rtsp://127.0.0.1:8554/live/cam1

# 探测流信息
ffprobe -rtsp_transport tcp -show_streams rtsp://127.0.0.1:8554/live/cam1
```

### 3. 主动推送中继（1 对 N）

在 `config.example.json` 中配置通配符规则：

```json
{
  "source_pattern": "/live/*",
  "targets": [
    { "url": "rtsp://127.0.0.1:8555/live/{stream_name}", "transport": "tcp" },
    { "url": "rtsp://127.0.0.1:8556/live/{stream_name}", "transport": "udp" }
  ]
}
```

只需向 SereinRelay 推一路流：

```bash
ffmpeg -re -i input.mp4 -c copy -rtsp_transport tcp -f rtsp rtsp://127.0.0.1:8554/live/cam1
```

RelayManager 会自动把 `/live/cam1` 同时推送到 `rtsp://127.0.0.1:8555/live/cam1` 与 `rtsp://127.0.0.1:8556/live/cam1`。下游观众直接拉取任意下游服务器：

```bash
ffplay -rtsp_transport tcp rtsp://127.0.0.1:8555/live/cam1
ffplay -rtsp_transport tcp rtsp://127.0.0.1:8556/live/cam1
```

### 4. 主动拉流并重新发布（Pull Source / Rehost）

```json
{
  "stream_path": "/camera/cam1",
  "url": "rtsp://192.168.1.100:554/stream1",
  "transport": "tcp"
}
```

或者使用 CLI：

```bash
./target/release/serein-relay --pull "/camera/cam1=rtsp://192.168.1.100:554/stream1"
```

随后拉取本地路径：

```bash
ffplay -rtsp_transport tcp rtsp://127.0.0.1:8554/camera/cam1
```

## HTTP 统计 API

默认监听 `127.0.0.1:9090`（可通过 `stats.listen_addr` 或 `--stats-listen` 修改）。所有响应均为 `Content-Type: application/json`、`Connection: close`，请求头读取与响应写入均有 5 秒超时；路由匹配前自动剥离查询字符串（例如 `/stats?pretty=1` 等价于 `/stats`）。

| 方法与路径 | 响应 |
| --- | --- |
| `GET /health` | `200 OK`：`{"status":"ok","uptime_secs":<u64>,"active_streams":<u64>}` |
| `GET /stats`、`GET /metrics` | `200 OK`：`hub.metrics_snapshot()` 的 JSON（全局计数、延迟分位数、每流指标） |
| `GET /streams` | `200 OK`：当前活跃流列表 JSON 数组（路径、协议、轨道数、订阅者/中继数、字节/包计数） |
| 非 `GET` 方法 | `405 Method Not Allowed` JSON 错误 |
| 未知路径 | `404 Not Found` JSON 错误 |

示例：

```bash
curl -s http://127.0.0.1:9090/health
curl -s http://127.0.0.1:9090/stats?pretty=1
curl -s http://127.0.0.1:9090/streams
```

## 示例配置

完整示例见 [`config.example.json`](config.example.json)，包含：

- RTSP 监听地址与 UDP 端口范围、TCP 调优、可选发布鉴权（`publish_auth`）
- RTMP 监听地址、分块大小、`publish_token`
- SRT 监听地址（`0.0.0.0:9000`）、`latency_ms`、`max_payload_size`、`publish_token`
- 低延迟 Hub 调优：`ring_capacity`、`gop_cache`、`max_gop_cache_packets`、`max_packet_age_ms`
- 通配符多目标推送规则（`"/live/*"` -> 两台下游 RTSP 服务器）
- Pull source 示例
- Stats HTTP 端点配置

## 测试

```bash
# 编译检查（零警告）
RUSTFLAGS="-D warnings" cargo check --offline --all-targets

# 全部单元测试 + 集成测试
cargo test --offline
```

集成测试位于 `tests/rtsp_relay_integration.rs`、`tests/rtmp_obs_integration.rs` 与 `tests/srt_relay_integration.rs`，覆盖：1 对 3 扇出与统计 API、通配符主动推送、Pull source rehost、UDP/TCP 跨传输中继、慢观众隔离、RTMP/RTSP/Opus 跨协议桥接、SRT HSv5 推拉流、RelayManager SRT 主动推送链、SRT <-> RTMP/RTSP 三方互通、NAK 丢包重传恢复、SRT 发布 token 鉴权与示例配置解析等。
