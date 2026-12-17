//! Binary entry point for `serein-relay`.
//!
//! Wires the RTSP ingest server, [`RelayManager`] and [`StatsServer`] into a
//! single runtime with graceful `SIGINT`/`SIGTERM` shutdown.

use std::process::ExitCode;
use std::sync::Arc;

use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{error, info};

use serein_relay::config::{CliAction, Config};
use serein_relay::logging::init_logging;
use serein_relay::protocols::rtmp::{RtmpProtocolFactory, RtmpServer};
use serein_relay::protocols::rtsp::{RtspProtocolFactory, RtspServer};
use serein_relay::protocols::srt::{SrtProtocolFactory, SrtServer};
use serein_relay::{
    IngestServer, ProtocolRegistry, RelayError, RelayManager, StatsServer, StreamHub,
};

#[tokio::main]
async fn main() -> ExitCode {
    let action = match Config::from_args(std::env::args()) {
        Ok(action) => action,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    match action {
        CliAction::PrintHelp(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        CliAction::PrintVersion(version) => {
            println!("{version}");
            ExitCode::SUCCESS
        }
        CliAction::Run(config) => run(config).await,
    }
}

async fn run(config: Config) -> ExitCode {
    init_logging(&config.log_level);

    let hub = Arc::new(StreamHub::new(config.hub.clone()));
    let registry = Arc::new(ProtocolRegistry::new());
    registry.register(Arc::new(RtspProtocolFactory::new(config.rtsp.clone())));
    registry.register(Arc::new(RtmpProtocolFactory::new(config.rtmp.clone())));
    registry.register(Arc::new(SrtProtocolFactory::new(config.srt.clone())));

    info!(
        version = env!("CARGO_PKG_VERSION"),
        rtsp_enabled = config.rtsp.enabled,
        rtsp_listen = %config.rtsp.listen_addr,
        rtmp_enabled = config.rtmp.enabled,
        rtmp_listen = %config.rtmp.listen_addr,
        srt_enabled = config.srt.enabled,
        srt_listen = %config.srt.listen_addr,
        srt_latency_ms = config.srt.latency_ms,
        stats_enabled = config.stats.enabled,
        stats_listen = %config.stats.listen_addr,
        push_rules = config.relay.push_rules.len(),
        pull_sources = config.relay.pull_sources.len(),
        ring_capacity = config.hub.ring_capacity,
        gop_cache = config.hub.gop_cache,
        max_packet_age_ms = config.hub.max_packet_age_ms,
        "starting serein-relay"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let _signal_task = tokio::spawn({
        let shutdown_tx = shutdown_tx.clone();
        async move {
            wait_for_signal().await;
            info!("shutdown signal received");
            let _ = shutdown_tx.send(true);
        }
    });

    let mut services: JoinSet<(&'static str, Result<(), RelayError>)> = JoinSet::new();

    if config.rtsp.enabled {
        let server = RtspServer::new(config.rtsp.clone());
        let hub = hub.clone();
        let rx = shutdown_rx.clone();
        services.spawn(async move {
            let result = server.run(hub, rx).await;
            ("rtsp-server", result)
        });
    } else {
        info!("rtsp server disabled by configuration");
    }

    if config.rtmp.enabled {
        let server = RtmpServer::new(config.rtmp.clone());
        let hub = hub.clone();
        let rx = shutdown_rx.clone();
        services.spawn(async move {
            let result = server.run(hub, rx).await;
            ("rtmp-server", result)
        });
    } else {
        info!("rtmp server disabled by configuration");
    }

    if config.srt.enabled {
        let server = SrtServer::new(config.srt.clone());
        let hub = hub.clone();
        let rx = shutdown_rx.clone();
        services.spawn(async move {
            let result = server.run(hub, rx).await;
            ("srt-server", result)
        });
    } else {
        info!("srt server disabled by configuration");
    }

    let manager = Arc::new(RelayManager::new(
        config.relay.clone(),
        hub.clone(),
        registry.clone(),
    ));
    {
        let manager = manager.clone();
        let rx = shutdown_rx.clone();
        services.spawn(async move {
            let result = manager.run(rx).await;
            ("relay-manager", result)
        });
    }

    if config.stats.enabled {
        let stats = StatsServer::new(config.stats.clone());
        let hub = hub.clone();
        let rx = shutdown_rx.clone();
        services.spawn(async move {
            let result = stats.run(hub, rx).await;
            ("stats-server", result)
        });
    } else {
        info!("stats server disabled by configuration");
    }
    drop(shutdown_rx);

    let mut exit_code = ExitCode::SUCCESS;
    while let Some(joined) = services.join_next().await {
        match joined {
            Ok((service, Ok(()))) => {
                info!(service, "service stopped");
            }
            Ok((service, Err(err))) => {
                error!(service, error = %err, "service failed; shutting down siblings");
                let _ = shutdown_tx.send(true);
                exit_code = ExitCode::from(1);
            }
            Err(join_err) => {
                error!(error = %join_err, "service task failed; shutting down siblings");
                let _ = shutdown_tx.send(true);
                exit_code = ExitCode::from(1);
            }
        }
    }

    info!("serein-relay stopped");
    exit_code
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM handler");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
