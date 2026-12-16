//! Lightweight structured logging built directly on `tracing_core`.
//!
//! We deliberately avoid pulling in `tracing-subscriber` (offline dependency
//! constraints and startup latency): this module implements a minimal
//! `tracing::Subscriber` that writes single-line, structured records to
//! `stderr` with an epoch-millisecond UTC timestamp, level, target and fields.

use std::fmt::Write as _;
use std::io::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_core::span::Current;

/// Extract the numeric verbosity ordering for a level string.
///
/// Returns `None` for unknown strings so callers can fall back to `Level::INFO`.
fn parse_level(level: &str) -> Option<Level> {
    match level.trim().to_ascii_lowercase().as_str() {
        "trace" => Some(Level::TRACE),
        "debug" => Some(Level::DEBUG),
        "info" => Some(Level::INFO),
        "warn" | "warning" => Some(Level::WARN),
        "error" => Some(Level::ERROR),
        _ => None,
    }
}

/// A minimal `tracing::Subscriber` that writes structured lines to `stderr`.
#[derive(Debug, Clone, Copy)]
pub struct StderrSubscriber {
    max_level: Level,
}

impl StderrSubscriber {
    /// Create a subscriber that emits events up to and including `max_level`.
    pub fn new(max_level: Level) -> Self {
        Self { max_level }
    }

    /// Build a subscriber from a textual level (case-insensitive).
    ///
    /// Unknown values default to `info`.
    pub fn from_level_str(level: &str) -> Self {
        Self::new(parse_level(level).unwrap_or(Level::INFO))
    }
}

/// Formats an event's fields into `out`.
struct FieldFormatter<'a> {
    out: &'a mut String,
    first: bool,
}

impl<'a> FieldFormatter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out, first: true }
    }

    fn write_sep(&mut self) {
        if self.first {
            self.first = false;
        } else {
            self.out.push(' ');
        }
    }
}

impl Visit for FieldFormatter<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.write_sep();
        // `message` is rendered bare for readability; other fields are `key=value`.
        if field.name() == "message" {
            let _ = write!(self.out, "{:?}", value);
        } else {
            let _ = write!(self.out, "{}={:?}", field.name(), value);
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.write_sep();
        if field.name() == "message" {
            let _ = write!(self.out, "{}", value);
        } else {
            let _ = write!(self.out, "{}={}", field.name(), value);
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.write_sep();
        let _ = write!(self.out, "{}={}", field.name(), value);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.write_sep();
        let _ = write!(self.out, "{}={}", field.name(), value);
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.write_sep();
        let _ = write!(self.out, "{}={}", field.name(), value);
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.write_sep();
        let _ = write!(self.out, "{}={}", field.name(), value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.write_sep();
        let _ = write!(self.out, "{}={}", field.name(), value);
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.write_sep();
        let _ = write!(self.out, "{}={}", field.name(), value);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.write_sep();
        let _ = write!(self.out, "{}={}", field.name(), value);
    }
}

impl Subscriber for StderrSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.max_level
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        // Spans are not tracked; we only need a valid Id sentinel.
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ts_ms = now.as_millis();

        let mut fields = String::with_capacity(128);
        let mut visitor = FieldFormatter::new(&mut fields);
        event.record(&mut visitor);

        let meta = event.metadata();
        let mut line = String::with_capacity(64 + fields.len());
        let _ = write!(
            line,
            "[{}] {:>5} {}: {}",
            ts_ms,
            meta.level().as_str(),
            meta.target(),
            fields
        );

        let stderr = std::io::stderr();
        let mut lock = stderr.lock();
        let _ = lock.write_all(line.as_bytes());
        let _ = lock.write_all(b"\n");
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}

    // Provide a trivial current-span store so `tracing` never panics.
    fn current_span(&self) -> Current {
        Current::none()
    }
}

/// Install the global structured logger at the given level.
///
/// Accepts `"trace" | "debug" | "info" | "warn" | "error"` (case-insensitive;
/// unknown values default to `"info"`). This function is safe to call multiple
/// times: if a global subscriber is already installed, the attempt is ignored.
pub fn init_logging(level: &str) {
    let subscriber = StderrSubscriber::from_level_str(level);
    // Ignore `SetGlobalDefaultError` when called more than once.
    let _ = tracing::subscriber::set_global_default(subscriber);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_level_is_case_insensitive() {
        assert_eq!(parse_level("TRACE"), Some(Level::TRACE));
        assert_eq!(parse_level("Debug"), Some(Level::DEBUG));
        assert_eq!(parse_level(" info "), Some(Level::INFO));
        assert_eq!(parse_level("WARN"), Some(Level::WARN));
        assert_eq!(parse_level("error"), Some(Level::ERROR));
        assert_eq!(parse_level("bogus"), None);
    }

    #[test]
    fn subscriber_enforces_max_level() {
        let sub = StderrSubscriber::from_level_str("warn");
        assert!(sub.max_level == Level::WARN);
        let sub = StderrSubscriber::from_level_str("unknown");
        assert!(sub.max_level == Level::INFO);
    }

    #[test]
    fn init_logging_is_idempotent() {
        init_logging("info");
        init_logging("debug");
    }
}
