use antelope_firewall_lib::{
    config::{from_config, Config},
    firewall_builder::{AntelopeFirewall, AntelopeFirewallError, RoutingModeState},
};
use clap::Parser;
use command_line::Args;

use log::error;
use std::time::Duration;

mod command_line;

// Resolves on SIGTERM, the signal Kubernetes sends after the preStop hook, or
// on Ctrl-C for a local run.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            error!("Unable to listen for Ctrl-C: {}", e);
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(e) => {
                error!("Unable to listen for SIGTERM: {}", e);
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() {
    if std::env::var("RUST_LOG").is_err() {
        std::env::set_var("RUST_LOG", "info")
    }
    env_logger::init();
    let args = Args::parse();

    match &std::fs::read_to_string(args.config.clone()) {
        Ok(contents) => match toml::from_str::<Config>(contents) {
            Ok(parsed) => match from_config(parsed).await {
                Ok(firewall) => {
                    let res = firewall
                        .build()
                        .run_until(
                            shutdown_signal(),
                            Duration::from_secs(args.drain_timeout_seconds),
                        )
                        .await;
                    if let Err(e) = res {
                        error!(
                            "Error occurred while running firewall. Received error: {}",
                            e
                        );
                    }
                }
                Err(e) => {
                    error!(
                        "Error occurred while configuring firewall. Received error: {}",
                        e
                    );
                }
            },
            Err(e) => {
                error!("Unable to parse config {}. Please run antelope-firewall --help for information on how to set the config path. Parsing error: {}", args.config, e);
            }
        },
        Err(e) => {
            error!("Unable to read config {}. Please run antelope-firewall --help for information on how to set the config path. Received error: {}", args.config, e);
        }
    }
}
