//! Relay manager: wires configured push rules and pull sources to protocol
//! factories from [`ProtocolRegistry`].
//!
//! The manager subscribes to [`StreamHub`] lifecycle events before inspecting
//! the existing stream list, so streams published during startup are never
//! missed. On every `StreamEvent::Published` it evaluates all matching
//! [`PushRule`]s, deduplicates resolved target URLs, and spawns one relay task
//! per destination. Pull sources run as long-lived workers for the lifetime of
//! the manager.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast::error::RecvError;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::{normalize_stream_path, PushTargetConfig, RelayConfig};
use crate::core::hub::{StreamEvent, StreamHub};
use crate::core::protocol::{ProtocolRegistry, RelayError};

/// One or more spawned tasks that share a shutdown signal.
struct TaskGroup {
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

/// Flip a group's shutdown flag and move its task handles to `retired` so they
/// can be awaited (or aborted) later. Tasks exiting gracefully send RTSP
/// `TEARDOWN` to downstream targets.
fn retire_group(group: TaskGroup, retired: &mut Vec<JoinHandle<()>>) {
    let TaskGroup { shutdown, tasks } = group;
    let _ = shutdown.send(true);
    retired.extend(tasks);
}

/// Coordinates configured push rules and pull sources against a [`StreamHub`].
pub struct RelayManager {
    config: RelayConfig,
    hub: Arc<StreamHub>,
    registry: Arc<ProtocolRegistry>,
}

impl RelayManager {
    /// Create a relay manager for `config` using `hub` and `registry`.
    pub fn new(
        config: RelayConfig,
        hub: Arc<StreamHub>,
        registry: Arc<ProtocolRegistry>,
    ) -> Self {
        Self {
            config,
            hub,
            registry,
        }
    }

    /// Effective relay configuration.
    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// Run the manager until `shutdown` flips to `true`.
    pub async fn run(&self, shutdown: watch::Receiver<bool>) -> Result<(), RelayError> {
        if *shutdown.borrow() {
            return Ok(());
        }

        // Subscribe before listing streams so no Published event can be missed
        // between inspecting existing streams and entering the event loop.
        let mut events = self.hub.subscribe_events();
        let existing = self.hub.list_streams();

        let mut stream_groups: HashMap<String, TaskGroup> = HashMap::new();
        let mut source_groups: Vec<TaskGroup> = Vec::new();
        let mut retired: Vec<JoinHandle<()>> = Vec::new();

        // Spawn one long-lived worker per configured pull source.
        for source_cfg in &self.config.pull_sources {
            let source = match self.registry.create_source_with_config(source_cfg) {
                Ok(source) => source,
                Err(err) => {
                    tracing::warn!(
                        url = %source_cfg.url,
                        error = %err,
                        "skipping pull source: unsupported or invalid URL"
                    );
                    continue;
                }
            };
            let (tx, rx) = watch::channel(false);
            let hub = self.hub.clone();
            let stream_path = normalize_stream_path(&source_cfg.stream_path);
            let url = source.source_url().to_string();
            let task = tokio::spawn(async move {
                if let Err(err) = source.run(hub, stream_path.clone(), rx).await {
                    tracing::warn!(
                        source = %url,
                        stream = %stream_path,
                        error = %err,
                        "pull source exited with error"
                    );
                }
            });
            source_groups.push(TaskGroup {
                shutdown: tx,
                tasks: vec![task],
            });
        }

        // Trigger push-rule evaluation for streams that already exist.
        for stream in existing {
            self.start_relays_for_stream(&stream.stream_path, &mut stream_groups, &mut retired);
        }

        loop {
            if *shutdown.borrow() {
                break;
            }
            let mut shutdown_wait = shutdown.clone();
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_wait) => break,
                event = events.recv() => {
                    match event {
                        Ok(StreamEvent::Published { stream_path, .. }) => {
                            self.start_relays_for_stream(
                                &stream_path,
                                &mut stream_groups,
                                &mut retired,
                            );
                        }
                        Ok(StreamEvent::Closed { stream_path }) => {
                            let path = normalize_stream_path(&stream_path);
                            if let Some(group) = stream_groups.remove(&path) {
                                retire_group(group, &mut retired);
                            }
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                skipped,
                                "relay event stream lagged; reconciling active streams"
                            );
                            self.reconcile(&mut stream_groups, &mut retired);
                        }
                        Err(RecvError::Closed) => break,
                    }
                    // Drop handles for tasks that already finished on their own.
                    retired.retain(|handle| !handle.is_finished());
                }
            }
        }

        // Stop every stream and pull-source worker, then wait briefly for
        // graceful exits before aborting whatever remains.
        let mut handles: Vec<JoinHandle<()>> = Vec::new();
        for (_, group) in stream_groups.drain() {
            let TaskGroup { shutdown, tasks } = group;
            let _ = shutdown.send(true);
            handles.extend(tasks);
        }
        for group in source_groups.drain(..) {
            let TaskGroup { shutdown, tasks } = group;
            let _ = shutdown.send(true);
            handles.extend(tasks);
        }
        handles.extend(retired);
        wait_then_abort(handles).await;

        Ok(())
    }

    /// Stop an existing group for `stream_path` (if any), evaluate all matching
    /// push rules, deduplicate resolved target URLs, and spawn relay tasks.
    fn start_relays_for_stream(
        &self,
        stream_path: &str,
        groups: &mut HashMap<String, TaskGroup>,
        retired: &mut Vec<JoinHandle<()>>,
    ) {
        let stream_path = normalize_stream_path(stream_path);
        if let Some(previous) = groups.remove(&stream_path) {
            retire_group(previous, retired);
        }

        let (shutdown, _) = watch::channel(false);
        let mut seen_urls: HashSet<String> = HashSet::new();
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();

        for rule in &self.config.push_rules {
            if !rule.matches(&stream_path) {
                continue;
            }
            for target_cfg in &rule.targets {
                let resolved_url = target_cfg.resolve_url(&stream_path);
                if !seen_urls.insert(resolved_url.clone()) {
                    continue;
                }
                let resolved_cfg = PushTargetConfig {
                    url: resolved_url.clone(),
                    ..target_cfg.clone()
                };
                let target = match self.registry.create_target_with_config(&resolved_cfg) {
                    Ok(target) => target,
                    Err(err) => {
                        tracing::warn!(
                            stream = %stream_path,
                            url = %resolved_url,
                            error = %err,
                            "skipping push target: unsupported or invalid URL"
                        );
                        continue;
                    }
                };
                let rx = shutdown.subscribe();
                let hub = self.hub.clone();
                let task_path = stream_path.clone();
                let task_url = resolved_url;
                tasks.push(tokio::spawn(async move {
                    if let Err(err) = target.run(hub, task_path.clone(), rx).await {
                        tracing::warn!(
                            stream = %task_path,
                            url = %task_url,
                            error = %err,
                            "push target exited with error"
                        );
                    }
                }));
            }
        }

        if !tasks.is_empty() {
            groups.insert(stream_path, TaskGroup { shutdown, tasks });
        }
    }

    /// Reconcile tracked relay groups against the hub's current stream list.
    fn reconcile(
        &self,
        groups: &mut HashMap<String, TaskGroup>,
        retired: &mut Vec<JoinHandle<()>>,
    ) {
        let active: HashSet<String> = self
            .hub
            .list_streams()
            .into_iter()
            .map(|stream| normalize_stream_path(&stream.stream_path))
            .collect();

        let stale: Vec<String> = groups
            .keys()
            .filter(|path| !active.contains(*path))
            .cloned()
            .collect();
        for path in stale {
            if let Some(group) = groups.remove(&path) {
                retire_group(group, retired);
            }
        }

        for path in &active {
            let needs_start = match groups.get(path) {
                Some(group) => group.tasks.iter().all(|task| task.is_finished()),
                None => true,
            };
            if needs_start {
                self.start_relays_for_stream(path, groups, retired);
            }
        }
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

/// Wait up to two seconds for `handles` to finish, then abort any stragglers.
async fn wait_then_abort(handles: Vec<JoinHandle<()>>) {
    if handles.is_empty() {
        return;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !handles.iter().all(|handle| handle.is_finished()) {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for handle in &handles {
        if !handle.is_finished() {
            handle.abort();
        }
    }
    for handle in handles {
        let _ = handle.await;
    }
}
