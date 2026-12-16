//! RTSP/1.0 message framing, parsing and serialization (RFC 2326).
//!
//! [`RtspReader`] decodes a TCP byte stream into [`RtspFrame`]s. Interleaved
//! binary frames (`$` + channel + length + payload) are sliced directly out of
//! the internal [`BytesMut`] receive buffer via `split_to(..).freeze()`, so the
//! media hot path never copies payload bytes.

use std::fmt;
use std::io::IoSlice;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum accepted RTSP header block size (header + start line).
pub const MAX_HEADER_SIZE: usize = 64 * 1024;
/// Maximum accepted RTSP message body size.
pub const MAX_BODY_SIZE: usize = 1024 * 1024;

/// RTSP method names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RtspMethod {
    Options,
    Describe,
    Announce,
    Setup,
    Play,
    Pause,
    Record,
    Teardown,
    GetParameter,
    SetParameter,
    Other(String),
}

impl RtspMethod {
    /// Parse a method token (case-insensitive for known methods).
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed.to_ascii_uppercase().as_str() {
            "OPTIONS" => RtspMethod::Options,
            "DESCRIBE" => RtspMethod::Describe,
            "ANNOUNCE" => RtspMethod::Announce,
            "SETUP" => RtspMethod::Setup,
            "PLAY" => RtspMethod::Play,
            "PAUSE" => RtspMethod::Pause,
            "RECORD" => RtspMethod::Record,
            "TEARDOWN" => RtspMethod::Teardown,
            "GET_PARAMETER" => RtspMethod::GetParameter,
            "SET_PARAMETER" => RtspMethod::SetParameter,
            _ => RtspMethod::Other(trimmed.to_string()),
        }
    }
}

impl fmt::Display for RtspMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RtspMethod::Options => f.write_str("OPTIONS"),
            RtspMethod::Describe => f.write_str("DESCRIBE"),
            RtspMethod::Announce => f.write_str("ANNOUNCE"),
            RtspMethod::Setup => f.write_str("SETUP"),
            RtspMethod::Play => f.write_str("PLAY"),
            RtspMethod::Pause => f.write_str("PAUSE"),
            RtspMethod::Record => f.write_str("RECORD"),
            RtspMethod::Teardown => f.write_str("TEARDOWN"),
            RtspMethod::GetParameter => f.write_str("GET_PARAMETER"),
            RtspMethod::SetParameter => f.write_str("SET_PARAMETER"),
            RtspMethod::Other(s) => f.write_str(s),
        }
    }
}

impl std::str::FromStr for RtspMethod {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(RtspMethod::parse(s))
    }
}

/// Case-insensitive first-match header lookup.
fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Strip `;timeout=...` and surrounding whitespace from a `Session` header value.
pub fn parse_session_id(val: &str) -> &str {
    let head = val.split(';').next().unwrap_or("");
    head.trim().trim_matches('"')
}

/// An RTSP request message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspRequest {
    pub method: RtspMethod,
    pub uri: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl RtspRequest {
    /// Construct a request with `RTSP/1.0` and a `CSeq` header.
    pub fn new(method: RtspMethod, uri: impl Into<String>, cseq: u32) -> Self {
        Self {
            method,
            uri: uri.into(),
            version: "RTSP/1.0".to_string(),
            headers: vec![("CSeq".to_string(), cseq.to_string())],
            body: Bytes::new(),
        }
    }

    /// Append a header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Set the body.
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// First header matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }

    /// Parsed `CSeq` value.
    pub fn cseq(&self) -> Option<u32> {
        self.header("CSeq").and_then(|v| v.trim().parse().ok())
    }

    /// Session id without `;timeout=` suffix.
    pub fn session_id(&self) -> Option<&str> {
        self.header("Session")
            .map(parse_session_id)
            .filter(|s| !s.is_empty())
    }

    /// Serialize to wire bytes (adds `Content-Length` when a body is present
    /// and the header is missing).
    pub fn to_bytes(&self) -> Bytes {
        let mut head = String::with_capacity(128);
        head.push_str(&format!("{} {} {}\r\n", self.method, self.uri, self.version));
        let has_len = self
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("content-length"));
        for (name, value) in &self.headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        if !self.body.is_empty() && !has_len {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        head.push_str("\r\n");
        let mut out = BytesMut::with_capacity(head.len() + self.body.len());
        out.put_slice(head.as_bytes());
        out.put_slice(&self.body);
        out.freeze()
    }
}

/// An RTSP response message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspResponse {
    pub version: String,
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl RtspResponse {
    /// `200 OK` response carrying `CSeq`.
    pub fn ok(cseq: u32) -> Self {
        Self {
            version: "RTSP/1.0".to_string(),
            status_code: 200,
            reason: "OK".to_string(),
            headers: vec![("CSeq".to_string(), cseq.to_string())],
            body: Bytes::new(),
        }
    }

    /// Error response (`status`, `reason`) carrying `CSeq`.
    pub fn error(status: u16, reason: impl Into<String>, cseq: u32) -> Self {
        Self {
            version: "RTSP/1.0".to_string(),
            status_code: status,
            reason: reason.into(),
            headers: vec![("CSeq".to_string(), cseq.to_string())],
            body: Bytes::new(),
        }
    }

    /// Append a header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Set the body.
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// First header matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }

    /// Parsed `CSeq` value.
    pub fn cseq(&self) -> Option<u32> {
        self.header("CSeq").and_then(|v| v.trim().parse().ok())
    }

    /// Session id without `;timeout=` suffix.
    pub fn session_id(&self) -> Option<&str> {
        self.header("Session")
            .map(parse_session_id)
            .filter(|s| !s.is_empty())
    }

    /// True for 2xx status codes.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status_code)
    }

    /// Serialize to wire bytes (adds `Content-Length` when a body is present
    /// and the header is missing).
    pub fn to_bytes(&self) -> Bytes {
        let mut head = String::with_capacity(128);
        head.push_str(&format!(
            "{} {} {}\r\n",
            self.version, self.status_code, self.reason
        ));
        let has_len = self
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("content-length"));
        for (name, value) in &self.headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        if !self.body.is_empty() && !has_len {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        head.push_str("\r\n");
        let mut out = BytesMut::with_capacity(head.len() + self.body.len());
        out.put_slice(head.as_bytes());
        out.put_slice(&self.body);
        out.freeze()
    }
}

/// A decoded RTSP frame from the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtspFrame {
    Request(RtspRequest),
    Response(RtspResponse),
    Interleaved { channel: u8, payload: Bytes },
}

/// Errors produced while decoding RTSP frames.
#[derive(Debug, thiserror::Error)]
pub enum RtspParseError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("header block exceeds {MAX_HEADER_SIZE} bytes")]
    HeaderTooLarge,
    #[error("message body exceeds {MAX_BODY_SIZE} bytes")]
    BodyTooLarge,
    #[error("malformed RTSP message: {0}")]
    Malformed(String),
    #[error("unexpected end of stream inside RTSP frame")]
    UnexpectedEof,
}

enum ParsedHead {
    Request {
        method: RtspMethod,
        uri: String,
        version: String,
        headers: Vec<(String, String)>,
    },
    Response {
        version: String,
        status_code: u16,
        reason: String,
        headers: Vec<(String, String)>,
    },
}

impl ParsedHead {
    fn headers(&self) -> &[(String, String)] {
        match self {
            ParsedHead::Request { headers, .. } | ParsedHead::Response { headers, .. } => headers,
        }
    }

    fn content_length(&self) -> Result<usize, RtspParseError> {
        match find_header(self.headers(), "content-length") {
            Some(v) => v
                .trim()
                .parse::<usize>()
                .map_err(|_| RtspParseError::Malformed(format!("bad Content-Length '{v}'"))),
            None => Ok(0),
        }
    }

    fn into_frame(self, body: Bytes) -> RtspFrame {
        match self {
            ParsedHead::Request {
                method,
                uri,
                version,
                headers,
            } => RtspFrame::Request(RtspRequest {
                method,
                uri,
                version,
                headers,
                body,
            }),
            ParsedHead::Response {
                version,
                status_code,
                reason,
                headers,
            } => RtspFrame::Response(RtspResponse {
                version,
                status_code,
                reason,
                headers,
                body,
            }),
        }
    }
}

fn parse_head(block: &[u8]) -> Result<ParsedHead, RtspParseError> {
    let text = std::str::from_utf8(block)
        .map_err(|_| RtspParseError::Malformed("non-UTF8 header block".to_string()))?;
    let mut lines = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l));
    let start = lines.next().unwrap_or("").trim();
    if start.is_empty() {
        return Err(RtspParseError::Malformed("empty start line".to_string()));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(RtspParseError::Malformed(format!("bad header line '{line}'")));
        };
        let name = name.trim();
        if name.is_empty() {
            return Err(RtspParseError::Malformed("empty header name".to_string()));
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }

    let start_bytes = start.as_bytes();
    if start_bytes.len() >= 5 && start_bytes[..5].eq_ignore_ascii_case(b"RTSP/") {
        let mut parts = start.splitn(3, ' ');
        let version = parts.next().unwrap_or("RTSP/1.0").to_string();
        let code = parts
            .next()
            .ok_or_else(|| RtspParseError::Malformed("missing status code".to_string()))?;
        let status_code = code
            .parse::<u16>()
            .map_err(|_| RtspParseError::Malformed(format!("bad status code '{code}'")))?;
        let reason = parts.next().unwrap_or("").trim().to_string();
        Ok(ParsedHead::Response {
            version,
            status_code,
            reason,
            headers,
        })
    } else {
        let mut parts = start.split_whitespace();
        let method_tok = parts
            .next()
            .ok_or_else(|| RtspParseError::Malformed("missing method".to_string()))?;
        let uri = parts
            .next()
            .ok_or_else(|| RtspParseError::Malformed("missing request URI".to_string()))?;
        let version = parts.next().unwrap_or("RTSP/1.0");
        Ok(ParsedHead::Request {
            method: RtspMethod::parse(method_tok),
            uri: uri.to_string(),
            version: version.to_string(),
            headers,
        })
    }
}

/// Locate the end of an RTSP header block, returning the offset just past the
/// terminating blank line. Accepts both CRLF and bare LF line endings.
fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < buf.len() {
        if buf[i] == b'\n' {
            if i + 1 < buf.len() && buf[i + 1] == b'\n' {
                return Some(i + 2);
            }
            if i + 2 < buf.len() && buf[i + 1] == b'\r' && buf[i + 2] == b'\n' {
                return Some(i + 3);
            }
        }
        i += 1;
    }
    None
}

/// Async RTSP frame reader over any [`AsyncRead`].
///
/// Maintains an internal [`BytesMut`] receive buffer; interleaved payloads and
/// message bodies are returned as zero-copy `Bytes` slices of that buffer.
pub struct RtspReader<R> {
    inner: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> RtspReader<R> {
    /// Wrap an async reader.
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: BytesMut::with_capacity(16 * 1024),
        }
    }

    /// Unwrap the inner reader, discarding any buffered bytes.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Access the inner reader.
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Number of bytes currently buffered but not yet decoded.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    async fn fill(&mut self) -> Result<usize, RtspParseError> {
        self.buf.reserve(16 * 1024);
        let n = self.inner.read_buf(&mut self.buf).await?;
        Ok(n)
    }

    fn skip_stray_newlines(&mut self) {
        let mut n = 0;
        while n < self.buf.len() && matches!(self.buf[n], b'\r' | b'\n') {
            n += 1;
        }
        if n > 0 {
            self.buf.advance(n);
        }
    }

    /// Read the next frame.
    ///
    /// Returns `Ok(None)` on clean EOF at a frame boundary.
    pub async fn read_frame(&mut self) -> Result<Option<RtspFrame>, RtspParseError> {
        loop {
            self.skip_stray_newlines();
            if self.buf.is_empty() {
                if self.fill().await? == 0 {
                    return Ok(None);
                }
                continue;
            }

            if self.buf[0] == b'$' {
                if self.buf.len() < 4 {
                    if self.fill().await? == 0 {
                        return Err(RtspParseError::UnexpectedEof);
                    }
                    continue;
                }
                let channel = self.buf[1];
                let len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
                if len > MAX_BODY_SIZE {
                    return Err(RtspParseError::BodyTooLarge);
                }
                if self.buf.len() < 4 + len {
                    if self.fill().await? == 0 {
                        return Err(RtspParseError::UnexpectedEof);
                    }
                    continue;
                }
                self.buf.advance(4);
                let payload = self.buf.split_to(len).freeze();
                return Ok(Some(RtspFrame::Interleaved { channel, payload }));
            }

            let Some(term) = find_header_terminator(&self.buf) else {
                if self.buf.len() > MAX_HEADER_SIZE {
                    return Err(RtspParseError::HeaderTooLarge);
                }
                if self.fill().await? == 0 {
                    return Err(RtspParseError::UnexpectedEof);
                }
                continue;
            };
            if term > MAX_HEADER_SIZE {
                return Err(RtspParseError::HeaderTooLarge);
            }

            // Parse the header from a borrowed slice and do not mutate `self.buf`
            // until the complete frame (header + body) is buffered. This keeps
            // `read_frame` cancel-safe: dropping this future while awaiting more
            // body bytes leaves the header intact for the next call.
            let head = parse_head(&self.buf[..term])?;
            let content_length = head.content_length()?;
            if content_length > MAX_BODY_SIZE {
                return Err(RtspParseError::BodyTooLarge);
            }
            if self.buf.len() < term + content_length {
                if self.fill().await? == 0 {
                    return Err(RtspParseError::UnexpectedEof);
                }
                continue;
            }
            self.buf.advance(term);
            let body = self.buf.split_to(content_length).freeze();
            return Ok(Some(head.into_frame(body)));
        }
    }
}

/// Write one interleaved binary frame (`$` + channel + u16be length + payload)
/// and flush immediately.
pub async fn write_interleaved<W: AsyncWrite + Unpin>(
    writer: &mut W,
    channel: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    if payload.len() > u16::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "interleaved payload exceeds 65535 bytes",
        ));
    }
    let len = payload.len() as u16;
    let header = [b'$', channel, (len >> 8) as u8, (len & 0xff) as u8];
    let mut header_off = 0usize;
    let mut payload_off = 0usize;
    while header_off < header.len() || payload_off < payload.len() {
        let n = if header_off < header.len() {
            let bufs = [
                IoSlice::new(&header[header_off..]),
                IoSlice::new(&payload[payload_off..]),
            ];
            writer.write_vectored(&bufs).await?
        } else {
            let bufs = [IoSlice::new(&payload[payload_off..])];
            writer.write_vectored(&bufs).await?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write interleaved frame",
            ));
        }
        if header_off < header.len() {
            let take_header = n.min(header.len() - header_off);
            header_off += take_header;
            payload_off += n - take_header;
        } else {
            payload_off += n;
        }
    }
    writer.flush().await
}

/// Transport protocol from an RTSP `Transport` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

/// Parsed RTSP `Transport` header offer (RFC 2326 section 12.39).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportSpec {
    pub protocol: TransportProtocol,
    pub unicast: bool,
    pub interleaved: Option<(u8, u8)>,
    pub client_port: Option<(u16, u16)>,
    pub server_port: Option<(u16, u16)>,
    pub mode: Option<String>,
    pub ssrc: Option<u32>,
}

impl TransportSpec {
    /// A unicast TCP interleaved transport using channels `c0-c1`.
    pub fn tcp(interleaved: (u8, u8)) -> Self {
        Self {
            protocol: TransportProtocol::Tcp,
            unicast: true,
            interleaved: Some(interleaved),
            client_port: None,
            server_port: None,
            mode: None,
            ssrc: None,
        }
    }

    /// A unicast UDP transport.
    pub fn udp(client_port: (u16, u16), server_port: (u16, u16)) -> Self {
        Self {
            protocol: TransportProtocol::Udp,
            unicast: true,
            interleaved: None,
            client_port: Some(client_port),
            server_port: Some(server_port),
            mode: None,
            ssrc: None,
        }
    }

    /// Parse a full `Transport` header value, returning the first supported
    /// unicast TCP or UDP offer.
    pub fn parse(header_value: &str) -> Option<Self> {
        Self::parse_all(header_value).into_iter().next()
    }

    /// Parse every supported unicast TCP/UDP offer in a `Transport` header.
    pub fn parse_all(header_value: &str) -> Vec<Self> {
        split_top_level_commas(header_value)
            .into_iter()
            .filter_map(|offer| Self::parse_single(offer.trim()))
            .filter(|spec| spec.unicast)
            .collect()
    }

    /// Parse one transport offer (no top-level comma).
    pub fn parse_single(offer: &str) -> Option<Self> {
        let mut tokens = offer.split(';').map(str::trim).filter(|t| !t.is_empty());
        let profile = tokens.next()?;
        let upper = profile.to_ascii_uppercase();
        if !upper.starts_with("RTP/") {
            return None;
        }
        let protocol = if upper.ends_with("/TCP") || upper.contains("/TCP/") {
            TransportProtocol::Tcp
        } else {
            TransportProtocol::Udp
        };
        let mut spec = TransportSpec {
            protocol,
            unicast: true,
            interleaved: None,
            client_port: None,
            server_port: None,
            mode: None,
            ssrc: None,
        };
        for token in tokens {
            let (key, value) = match token.split_once('=') {
                Some((k, v)) => (k.trim(), Some(v.trim())),
                None => (token, None),
            };
            match key.to_ascii_lowercase().as_str() {
                "unicast" => spec.unicast = true,
                "multicast" => spec.unicast = false,
                "interleaved" => {
                    if let Some(v) = value {
                        spec.interleaved = parse_u8_range(v);
                    }
                }
                "client_port" => {
                    if let Some(v) = value {
                        spec.client_port = parse_u16_range(v);
                    }
                }
                "server_port" => {
                    if let Some(v) = value {
                        spec.server_port = parse_u16_range(v);
                    }
                }
                "mode" => {
                    if let Some(v) = value {
                        let cleaned = v.trim_matches('"').trim();
                        if !cleaned.is_empty() {
                            spec.mode = Some(cleaned.to_ascii_lowercase());
                        }
                    }
                }
                "ssrc" => {
                    if let Some(v) = value {
                        let v = v.trim().trim_matches('"');
                        spec.ssrc = u32::from_str_radix(v.trim_start_matches("0x"), 16).ok();
                    }
                }
                _ => {}
            }
        }
        Some(spec)
    }

    /// Serialize into an RFC 2326 `Transport` header value.
    pub fn to_header_value(&self) -> String {
        let mut out = String::new();
        match self.protocol {
            TransportProtocol::Tcp => out.push_str("RTP/AVP/TCP"),
            TransportProtocol::Udp => out.push_str("RTP/AVP"),
        }
        if self.unicast {
            out.push_str(";unicast");
        } else {
            out.push_str(";multicast");
        }
        if let Some((c0, c1)) = self.interleaved {
            out.push_str(&format!(";interleaved={c0}-{c1}"));
        }
        if let Some((a, b)) = self.client_port {
            out.push_str(&format!(";client_port={a}-{b}"));
        }
        if let Some((c, d)) = self.server_port {
            out.push_str(&format!(";server_port={c}-{d}"));
        }
        if let Some(mode) = &self.mode {
            out.push_str(&format!(";mode={mode}"));
        }
        if let Some(ssrc) = self.ssrc {
            out.push_str(&format!(";ssrc={ssrc:08X}"));
        }
        out
    }
}

impl fmt::Display for TransportSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_header_value())
    }
}

/// Split a header value on commas that are not inside double quotes.
fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    for (idx, ch) in input.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn parse_u8_range(v: &str) -> Option<(u8, u8)> {
    let v = v.trim();
    if let Some((a, b)) = v.split_once('-') {
        Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
    } else {
        let a: u8 = v.parse().ok()?;
        Some((a, a.saturating_add(1)))
    }
}

fn parse_u16_range(v: &str) -> Option<(u16, u16)> {
    let v = v.trim();
    if let Some((a, b)) = v.split_once('-') {
        Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
    } else {
        let a: u16 = v.parse().ok()?;
        Some((a, a.saturating_add(1)))
    }
}

/// Encode `user:pass` as a full `Basic <base64>` header value.
pub fn encode_basic_auth(user: &str, pass: &str) -> String {
    let raw = format!("{user}:{pass}");
    format!("Basic {}", BASE64.encode(raw.as_bytes()))
}

/// Verify an `Authorization` header value against expected credentials.
///
/// Accepts either a full `Basic <base64>` value or bare base64 credentials.
pub fn verify_basic_auth(header_val: &str, expected_user: &str, expected_pass: &str) -> bool {
    let val = header_val.trim();
    let b64 = if val.len() >= 6 && val.as_bytes()[..6].eq_ignore_ascii_case(b"basic ") {
        val[6..].trim()
    } else {
        val
    };
    let Ok(decoded) = BASE64.decode(b64) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return false;
    };
    match text.split_once(':') {
        Some((user, pass)) => user == expected_user && pass == expected_pass,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn method_display_and_parse() {
        assert_eq!(RtspMethod::Options.to_string(), "OPTIONS");
        assert_eq!(RtspMethod::GetParameter.to_string(), "GET_PARAMETER");
        assert_eq!(RtspMethod::SetParameter.to_string(), "SET_PARAMETER");
        assert_eq!(RtspMethod::parse("describe"), RtspMethod::Describe);
        assert_eq!(RtspMethod::parse("RECORD"), RtspMethod::Record);
        assert_eq!(
            RtspMethod::parse("CUSTOM_THING"),
            RtspMethod::Other("CUSTOM_THING".to_string())
        );
        assert_eq!(
            RtspMethod::Other("X".into()).to_string(),
            "X"
        );
    }

    #[test]
    fn request_round_trip() {
        let req = RtspRequest {
            method: RtspMethod::Announce,
            uri: "rtsp://cam/live/1".to_string(),
            version: "RTSP/1.0".to_string(),
            headers: vec![
                ("CSeq".to_string(), "3".to_string()),
                ("Content-Type".to_string(), "application/sdp".to_string()),
                ("Session".to_string(), "ABC123;timeout=60".to_string()),
            ],
            body: Bytes::from_static(b"v=0\r\n"),
        };
        assert_eq!(req.header("cseq"), Some("3"));
        assert_eq!(req.header("SESSION"), Some("ABC123;timeout=60"));
        assert_eq!(req.cseq(), Some(3));
        assert_eq!(req.session_id(), Some("ABC123"));

        let raw = req.to_bytes();
        let text = std::str::from_utf8(&raw).unwrap();
        assert!(text.starts_with("ANNOUNCE rtsp://cam/live/1 RTSP/1.0\r\n"));
        assert!(text.contains("CSeq: 3\r\n"));
        assert!(text.contains("Content-Length: 5\r\n"));
        assert!(text.ends_with("\r\n\r\nv=0\r\n"));

        let parsed = parse_head(&raw[..find_header_terminator(&raw).unwrap()]).unwrap();
        match parsed {
            ParsedHead::Request {
                method,
                uri,
                version,
                headers,
            } => {
                assert_eq!(method, RtspMethod::Announce);
                assert_eq!(uri, "rtsp://cam/live/1");
                assert_eq!(version, "RTSP/1.0");
                assert_eq!(headers.len(), 4);
                assert_eq!(find_header(&headers, "content-length"), Some("5"));
            }
            _ => panic!("expected request"),
        }
    }

    #[test]
    fn response_round_trip_and_builders() {
        let ok = RtspResponse::ok(7);
        assert_eq!(ok.status_code, 200);
        assert_eq!(ok.reason, "OK");
        assert_eq!(ok.header("cseq"), Some("7"));
        assert!(ok.is_success());
        let text = String::from_utf8(ok.to_bytes().to_vec()).unwrap();
        assert_eq!(text, "RTSP/1.0 200 OK\r\nCSeq: 7\r\n\r\n");

        let err = RtspResponse::error(404, "Not Found", 9)
            .with_header("Session", "S1;timeout=30")
            .with_body(Bytes::from_static(b"nope"));
        assert_eq!(err.status_code, 404);
        assert_eq!(err.session_id(), Some("S1"));
        let raw = err.to_bytes();
        let text = std::str::from_utf8(&raw).unwrap();
        assert!(text.starts_with("RTSP/1.0 404 Not Found\r\n"));
        assert!(text.contains("Content-Length: 4\r\n"));
        assert!(text.ends_with("nope"));

        match parse_head(&raw[..find_header_terminator(&raw).unwrap()]).unwrap() {
            ParsedHead::Response {
                status_code,
                reason,
                headers,
                ..
            } => {
                assert_eq!(status_code, 404);
                assert_eq!(reason, "Not Found");
                assert_eq!(headers.len(), 3);
                assert_eq!(find_header(&headers, "content-length"), Some("4"));
            }
            _ => panic!("expected response"),
        }
    }

    #[tokio::test]
    async fn mixed_text_and_interleaved_frames_and_fragmented_reads() {
        let mut wire = Vec::new();
        wire.extend_from_slice(
            &RtspRequest::new(RtspMethod::Options, "rtsp://host/live", 1).to_bytes(),
        );
        let payload = vec![0xAAu8; 300];
        wire.extend_from_slice(&[b'$', 0, (300u16 >> 8) as u8, 0x2c]);
        wire.extend_from_slice(&payload);
        wire.extend_from_slice(&RtspResponse::ok(2).to_bytes());
        let mut body = vec![b'x'; 100];
        body[0] = b'v';
        let req_with_body =
            RtspRequest::new(RtspMethod::Announce, "rtsp://host/live", 3).with_body(body.clone());
        wire.extend_from_slice(&req_with_body.to_bytes());
        wire.extend_from_slice(&[b'$', 1, 0, 3, 1, 2, 3]);
        // Stray CRLF before a text message.
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(&[b'$', 0, 0, 0]); // empty interleaved payload

        let (mut client, mut server) = duplex(16 * 1024);
        let feeder = wire.clone();
        let feed_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            // Write in tiny fragments to exercise partial reads.
            for chunk in feeder.chunks(7) {
                server.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
            drop(server);
        });

        let mut reader = RtspReader::new(&mut client);
        let f1 = reader.read_frame().await.unwrap().unwrap();
        match f1 {
            RtspFrame::Request(r) => {
                assert_eq!(r.method, RtspMethod::Options);
                assert_eq!(r.cseq(), Some(1));
            }
            other => panic!("unexpected {other:?}"),
        }
        let f2 = reader.read_frame().await.unwrap().unwrap();
        match f2 {
            RtspFrame::Interleaved { channel, payload: p } => {
                assert_eq!(channel, 0);
                assert_eq!(p.len(), 300);
                assert_eq!(&p[..], &payload[..]);
            }
            other => panic!("unexpected {other:?}"),
        }
        let f3 = reader.read_frame().await.unwrap().unwrap();
        match f3 {
            RtspFrame::Response(r) => {
                assert_eq!(r.status_code, 200);
                assert_eq!(r.cseq(), Some(2));
            }
            other => panic!("unexpected {other:?}"),
        }
        let f4 = reader.read_frame().await.unwrap().unwrap();
        match f4 {
            RtspFrame::Request(r) => {
                assert_eq!(r.method, RtspMethod::Announce);
                assert_eq!(r.body.len(), 100);
                assert_eq!(&r.body[..], &body[..]);
            }
            other => panic!("unexpected {other:?}"),
        }
        let f5 = reader.read_frame().await.unwrap().unwrap();
        match f5 {
            RtspFrame::Interleaved { channel, payload: p } => {
                assert_eq!(channel, 1);
                assert_eq!(&p[..], &[1, 2, 3]);
            }
            other => panic!("unexpected {other:?}"),
        }
        let f6 = reader.read_frame().await.unwrap().unwrap();
        match f6 {
            RtspFrame::Interleaved { channel, payload: p } => {
                assert_eq!(channel, 0);
                assert!(p.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
        // Clean EOF.
        assert!(reader.read_frame().await.unwrap().is_none());

        feed_task.await.unwrap();
    }

    #[tokio::test]
    async fn eof_mid_frame_is_error() {
        let (mut client, mut server) = duplex(1024);
        use tokio::io::AsyncWriteExt;
        server
            .write_all(b"OPTIONS rtsp://x RTSP/1.0\r\nCSeq: 1\r\n")
            .await
            .unwrap();
        drop(server);
        let mut reader = RtspReader::new(&mut client);
        let err = reader.read_frame().await.unwrap_err();
        assert!(matches!(err, RtspParseError::UnexpectedEof));
    }

    #[tokio::test]
    async fn oversized_header_rejected() {
        let (mut client, mut server) = duplex(128 * 1024);
        use tokio::io::AsyncWriteExt;
        let task = tokio::spawn(async move {
            let junk = vec![b'X'; MAX_HEADER_SIZE + 128];
            let _ = server.write_all(&junk).await;
        });
        let mut reader = RtspReader::new(&mut client);
        let err = reader.read_frame().await.unwrap_err();
        assert!(matches!(err, RtspParseError::HeaderTooLarge));
        let _ = task.await;
    }

    #[tokio::test]
    async fn write_interleaved_format() {
        let mut out: Vec<u8> = Vec::new();
        write_interleaved(&mut out, 2, &[9, 8, 7]).await.unwrap();
        assert_eq!(out, vec![b'$', 2, 0, 3, 9, 8, 7]);
    }

    #[tokio::test]
    async fn read_frame_is_cancel_safe_while_waiting_for_body() {
        let body = b"0123456789abcdefghij".to_vec();
        let req = RtspRequest::new(RtspMethod::Announce, "rtsp://host/live", 1)
            .with_body(body.clone());
        let raw = req.to_bytes();
        let term = find_header_terminator(&raw).unwrap();

        let (mut client, mut server) = duplex(1024);
        // Send the complete header plus only a partial body.
        let partial_end = term + 5;
        server
            .write_all(&raw[..partial_end])
            .await
            .unwrap();
        server.flush().await.unwrap();

        let mut reader = RtspReader::new(&mut client);
        // Poll read_frame while the body is incomplete, then cancel it.
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            reader.read_frame(),
        )
        .await;
        assert!(cancelled.is_err(), "read_frame should wait for the body");

        // Feed the rest of the body; the header must not have been lost.
        server.write_all(&raw[partial_end..]).await.unwrap();
        server.flush().await.unwrap();

        let frame = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reader.read_frame(),
        )
        .await
        .expect("read_frame should complete after the body arrives")
        .unwrap()
        .expect("frame expected");
        match frame {
            RtspFrame::Request(parsed) => {
                assert_eq!(parsed.method, RtspMethod::Announce);
                assert_eq!(parsed.cseq(), Some(1));
                assert_eq!(&parsed.body[..], &body[..]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    struct PartialVectoredWriter {
        written: Vec<u8>,
        chunk_sizes: Vec<usize>,
        vectored_calls: usize,
        scalar_writes: usize,
        flush_calls: usize,
    }

    impl AsyncWrite for PartialVectoredWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            this.scalar_writes += 1;
            let limit = this
                .chunk_sizes
                .get(this.vectored_calls + this.scalar_writes - 1)
                .copied()
                .unwrap_or(usize::MAX);
            let take = limit.min(buf.len());
            this.written.extend_from_slice(&buf[..take]);
            std::task::Poll::Ready(Ok(take))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.get_mut().flush_calls += 1;
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_write_vectored(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            let limit = this
                .chunk_sizes
                .get(this.vectored_calls)
                .copied()
                .unwrap_or(usize::MAX);
            this.vectored_calls += 1;
            let mut written = 0usize;
            for buf in bufs {
                if written >= limit {
                    break;
                }
                let take = (limit - written).min(buf.len());
                this.written.extend_from_slice(&buf[..take]);
                written += take;
            }
            std::task::Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn write_interleaved_handles_partial_vectored_writes() {
        let payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut writer = PartialVectoredWriter {
            written: Vec::new(),
            // 2 bytes, then 5 bytes (crossing header/payload boundary), then rest.
            chunk_sizes: vec![2, 5, usize::MAX],
            vectored_calls: 0,
            scalar_writes: 0,
            flush_calls: 0,
        };
        write_interleaved(&mut writer, 2, &payload).await.unwrap();

        let mut expected = vec![b'$', 2, 0, 8];
        expected.extend_from_slice(&payload);
        assert_eq!(writer.written, expected);
        assert_eq!(writer.vectored_calls, 3);
        assert_eq!(writer.scalar_writes, 0, "must use vectored writes");
        assert_eq!(writer.flush_calls, 1, "must flush after the frame");
    }

    #[test]
    fn session_id_parsing() {
        assert_eq!(parse_session_id("ABC123"), "ABC123");
        assert_eq!(parse_session_id(" ABC123 ;timeout=60"), "ABC123");
        assert_eq!(parse_session_id("\"ABC123\""), "ABC123");
        assert_eq!(parse_session_id(""), "");
    }

    #[test]
    fn transport_header_parsing_tcp() {
        let spec = TransportSpec::parse("RTP/AVP/TCP;unicast;interleaved=0-1").unwrap();
        assert_eq!(spec.protocol, TransportProtocol::Tcp);
        assert!(spec.unicast);
        assert_eq!(spec.interleaved, Some((0, 1)));
        assert_eq!(spec.client_port, None);
        assert_eq!(spec.to_header_value(), "RTP/AVP/TCP;unicast;interleaved=0-1");
    }

    #[test]
    fn transport_header_parsing_udp_and_modes() {
        let spec =
            TransportSpec::parse("RTP/AVP;unicast;client_port=5000-5001;server_port=6000-6001;mode=\"record\";ssrc=1A2B3C4D")
                .unwrap();
        assert_eq!(spec.protocol, TransportProtocol::Udp);
        assert_eq!(spec.client_port, Some((5000, 5001)));
        assert_eq!(spec.server_port, Some((6000, 6001)));
        assert_eq!(spec.mode.as_deref(), Some("record"));
        assert_eq!(spec.ssrc, Some(0x1A2B_3C4D));

        let spec = TransportSpec::parse("RTP/AVP;unicast;client_port=5002;mode=receive").unwrap();
        assert_eq!(spec.client_port, Some((5002, 5003)));
        assert_eq!(spec.mode.as_deref(), Some("receive"));

        let spec = TransportSpec::parse("RTP/AVP/TCP;interleaved=6").unwrap();
        assert_eq!(spec.interleaved, Some((6, 7)));
    }

    #[test]
    fn transport_comma_separated_offers_pick_first_supported() {
        let header = "RTP/AVP/TCP;unicast;interleaved=0-1,RTP/AVP;unicast;client_port=8000-8001";
        let spec = TransportSpec::parse(header).unwrap();
        assert_eq!(spec.protocol, TransportProtocol::Tcp);
        assert_eq!(spec.interleaved, Some((0, 1)));

        let all = TransportSpec::parse_all(header);
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].protocol, TransportProtocol::Udp);
        assert_eq!(all[1].client_port, Some((8000, 8001)));

        // Multicast-only offer rejected.
        assert!(TransportSpec::parse("RTP/AVP;multicast;port=5000-5001").is_none());
        assert!(TransportSpec::parse("garbage").is_none());
    }

    #[test]
    fn transport_serialization_round_trip() {
        let spec = TransportSpec::udp((4000, 4001), (5000, 5001));
        let header = spec.to_header_value();
        assert_eq!(header, "RTP/AVP;unicast;client_port=4000-4001;server_port=5000-5001");
        let back = TransportSpec::parse(&header).unwrap();
        assert_eq!(back, spec);
    }

    #[test]
    fn basic_auth_encode_verify() {
        let header = encode_basic_auth("user", "pass");
        assert_eq!(header, "Basic dXNlcjpwYXNz");
        assert!(verify_basic_auth(&header, "user", "pass"));
        assert!(verify_basic_auth("basic dXNlcjpwYXNz", "user", "pass"));
        assert!(verify_basic_auth("dXNlcjpwYXNz", "user", "pass"));
        assert!(!verify_basic_auth(&header, "user", "wrong"));
        assert!(!verify_basic_auth(&header, "other", "pass"));
        assert!(!verify_basic_auth("Basic !!!not-base64!!!", "user", "pass"));
        assert!(!verify_basic_auth("", "user", "pass"));
        // Password containing colon still splits on the first colon.
        let header = encode_basic_auth("u", "p:q");
        assert!(verify_basic_auth(&header, "u", "p:q"));
    }
}
