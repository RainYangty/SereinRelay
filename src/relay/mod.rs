//! Relay manager: configured push rules and pull sources.
//!
//! [`RelayManager`] evaluates wildcard/exact [`crate::config::PushRule`]s on
//! stream lifecycle events and runs [`crate::config::PullSourceConfig`] workers,
//! delegating protocol specifics to [`crate::core::protocol::ProtocolRegistry`].

pub mod manager;

pub use manager::RelayManager;
