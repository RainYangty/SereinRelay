//! Lightweight async HTTP/1.1 stats server built directly on `tokio::net`.
//!
//! Serves JSON over `GET /health`, `GET /stats`, `GET /metrics` and
//! `GET /streams` with a strict 5-second read/write timeout and
//! `Connection: close` semantics. No HTTP crate is required.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::config::StatsConfig;
use crate::core::hub::StreamHub;
use crate::core::protocol::RelayError;

/// Maximum time allowed for reading a request head and writing a response.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum accepted request head size in bytes.
const MAX_REQUEST_BYTES: usize = 16 * 1024;

/// HTTP stats/metrics endpoint.
#[derive(Debug, Clone)]
pub struct StatsServer {
    config: StatsConfig,
}

impl StatsServer {
    /// Create a stats server from configuration.
    pub fn new(config: StatsConfig) -> Self {
        Self { config }
    }

    /// Effective stats configuration.
    pub fn config(&self) -> &StatsConfig {
        &self.config
    }

    /// Bind `config.listen_addr` and serve until `shutdown` flips to `true`.
    pub async fn run(
        &self,
        hub: Arc<StreamHub>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), RelayError> {
        let listener = TcpListener::bind(&self.config.listen_addr)
            .await
            .map_err(RelayError::Io)?;
        self.run_with_listener(listener, hub, shutdown).await
    }

    /// Serve on an already-bound listener (used by tests with `127.0.0.1:0`).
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
                _ = wait_for_shutdown(&mut shutdown_wait) => break,
                Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            let hub = hub.clone();
                            tasks.spawn(async move {
                                if let Err(err) = handle_connection(stream, hub).await {
                                    tracing::debug!(error = %err, "stats connection error");
                                }
                            });
                        }
                        Err(err) => {
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::Interrupted
                            ) {
                                continue;
                            }
                            tracing::warn!(error = %err, "stats accept failed");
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

/// Wait until `rx` holds `true` (or its sender is dropped).
async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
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

/// Read one HTTP request head (up to the blank line) with a strict timeout.
async fn handle_connection(mut stream: TcpStream, hub: Arc<StreamHub>) -> std::io::Result<()> {
    let head = match tokio::time::timeout(IO_TIMEOUT, read_request_head(&mut stream)).await {
        Ok(Ok(Some(head))) => head,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(err)) => return Err(err),
        Err(_) => return Ok(()),
    };

    let response = build_response(&head, &hub);
    match tokio::time::timeout(IO_TIMEOUT, stream.write_all(&response)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err),
        Err(_) => return Ok(()),
    }
    let _ = tokio::time::timeout(IO_TIMEOUT, stream.shutdown()).await;
    Ok(())
}

/// Read bytes until the header terminator, EOF, or the size limit.
async fn read_request_head(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if has_header_terminator(&buf) {
            return Ok(Some(buf));
        }
        if buf.len() > MAX_REQUEST_BYTES {
            return Ok(None);
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(if buf.is_empty() { None } else { Some(buf) });
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn has_header_terminator(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n")
}

/// Route a raw request head to a complete HTTP response.
fn build_response(head: &[u8], hub: &StreamHub) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut parts = text.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() {
        return json_error(400, "Bad Request", "bad request");
    }
    if method != "GET" {
        return json_error(405, "Method Not Allowed", "method not allowed");
    }
    let path = target.split(['?', '#']).next().unwrap_or("");
    match path {
        "/health" => {
            let snapshot = hub.metrics_snapshot();
            let body = format!(
                r#"{{"status":"ok","uptime_secs":{},"active_streams":{}}}"#,
                snapshot.uptime_secs, snapshot.active_streams
            );
            json_response(200, "OK", body.into_bytes())
        }
        "/stats" | "/metrics" => {
            let body = serde_json::to_vec(&hub.metrics_snapshot())
                .unwrap_or_else(|_| br#"{"error":"serialization failed"}"#.to_vec());
            json_response(200, "OK", body)
        }
        "/streams" => {
            let body = serde_json::to_vec(&hub.list_streams())
                .unwrap_or_else(|_| br#"{"error":"serialization failed"}"#.to_vec());
            json_response(200, "OK", body)
        }
        _ => json_error(404, "Not Found", "not found"),
    }
}

fn json_error(status: u16, reason: &str, message: &str) -> Vec<u8> {
    let body = serde_json::json!({ "error": message }).to_string().into_bytes();
    json_response(status, reason, body)
}

fn json_response(status: u16, reason: &str, body: Vec<u8>) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HubConfig;

    fn body_of(response: &[u8]) -> String {
        let text = String::from_utf8_lossy(response);
        text.split_once("\r\n\r\n")
            .map(|(_, body)| body.to_string())
            .unwrap_or_default()
    }

    #[test]
    fn routes_health_stats_streams_and_errors() {
        let hub = StreamHub::new(HubConfig::default());

        let health = build_response(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n", &hub);
        let text = String::from_utf8_lossy(&health);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Type: application/json"));
        assert!(text.contains("Connection: close"));
        let body: serde_json::Value = serde_json::from_str(&body_of(&health)).unwrap();
        assert_eq!(body["status"], "ok");
        assert!(body["uptime_secs"].is_u64());
        assert_eq!(body["active_streams"], 0);

        let stats = build_response(b"GET /stats?pretty=1 HTTP/1.1\r\n\r\n", &hub);
        assert!(String::from_utf8_lossy(&stats).starts_with("HTTP/1.1 200 OK\r\n"));
        let metrics = build_response(b"GET /metrics HTTP/1.1\r\n\r\n", &hub);
        assert!(String::from_utf8_lossy(&metrics).starts_with("HTTP/1.1 200 OK\r\n"));
        let streams: serde_json::Value =
            serde_json::from_str(&body_of(&build_response(b"GET /streams HTTP/1.1\r\n\r\n", &hub)))
                .unwrap();
        assert_eq!(streams, serde_json::json!([]));

        let not_found = build_response(b"GET /nope HTTP/1.1\r\n\r\n", &hub);
        assert!(String::from_utf8_lossy(&not_found).starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(body_of(&not_found).contains("error"));

        let method = build_response(b"POST /stats HTTP/1.1\r\n\r\n", &hub);
        assert!(String::from_utf8_lossy(&method)
            .starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(body_of(&method).contains("error"));

        let bad = build_response(b"\r\n\r\n", &hub);
        assert!(String::from_utf8_lossy(&bad).starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }
}
