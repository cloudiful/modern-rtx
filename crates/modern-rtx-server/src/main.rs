//! `modern-rtx-server` binary: local server and OpenAPI export.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;

use modern_rtx_server::auth::ProbeToken;
use modern_rtx_server::gateway::{
    ENV_MODULE_PROBE, ENV_PROBE_TOKEN, ENV_TRACE_INBOUND, LiveGatewayLimits, module_probe_enabled,
    trace_inbound_enabled,
};
use modern_rtx_server::openapi::write_openapi;
use modern_rtx_server::state::{AppState, Config, DEFAULT_BIND, parse_allowed_origin};
#[derive(Debug, Parser)]
#[command(
    name = "modern-rtx-server",
    version,
    about = "Central native server for modern-rtx (loopback bind; explicit --allow-origin opt-in)"
)]
struct Cli {
    /// Write the generated OpenAPI document to PATH and exit.
    #[arg(long, value_name = "PATH")]
    export_openapi: Option<PathBuf>,
    /// Loopback bind address.
    #[arg(long, default_value = DEFAULT_BIND)]
    bind: String,
    /// Persist accounts, sessions, messages and contacts in this SQLite file.
    /// Without it the server keeps everything in memory, including the
    /// RTX binding, and loses it on restart.
    #[arg(long, value_name = "PATH")]
    database: Option<PathBuf>,
    /// Directory for accepted image bytes. Defaults to `images` beside the
    /// database file. The database and this directory belong to the same
    /// backup set.
    #[arg(long, value_name = "PATH")]
    images_dir: Option<PathBuf>,
    /// Additional exact browser origin allowed on the HTTP and WebSocket
    /// surfaces, repeatable (for example `http://203.0.113.13:1420`). The bind
    /// stays loopback; intended for an explicit LAN setup behind the client's
    /// same-origin proxy.
    #[arg(long = "allow-origin", value_name = "ORIGIN")]
    allow_origin: Vec<String>,
}

fn main() {
    let cli = Cli::parse();

    if let Some(path) = cli.export_openapi.as_deref() {
        match write_openapi(path) {
            Ok(()) => {
                eprintln!("wrote OpenAPI document to {}", path.display());
            }
            Err(error) => {
                eprintln!("failed to write OpenAPI document: {error}");
                std::process::exit(1);
            }
        }
        return;
    }

    let addr: SocketAddr = match cli.bind.parse() {
        Ok(addr) => addr,
        Err(error) => {
            eprintln!("invalid --bind address: {error}");
            std::process::exit(2);
        }
    };
    if !addr.ip().is_loopback() {
        eprintln!("refusing non-loopback bind {addr}; the server is loopback-only");
        std::process::exit(2);
    }

    let mut config = Config::default();
    for raw in &cli.allow_origin {
        match parse_allowed_origin(raw) {
            Ok(origin) => {
                if !config
                    .allowed_origins
                    .iter()
                    .any(|existing| existing == &origin)
                {
                    config.allowed_origins.push(origin);
                }
            }
            Err(error) => {
                eprintln!("invalid --allow-origin: {error}");
                std::process::exit(2);
            }
        }
    }
    let lan_opt_in = !cli.allow_origin.is_empty();

    // The diagnostic flags are read once here, never per frame or per request:
    // the gateway only sees the resolved values.
    let module_probe = module_probe_enabled(std::env::var_os(ENV_MODULE_PROBE).as_deref());
    let gateway_limits = LiveGatewayLimits {
        trace_inbound: trace_inbound_enabled(std::env::var_os(ENV_TRACE_INBOUND).as_deref()),
        module_probe,
        ..LiveGatewayLimits::default()
    };
    // The probe token is read once here, beside the probe flag, and is ignored
    // entirely while the probe is off: an unset or empty value means "no probe
    // token". The value itself is never logged or printed.
    if module_probe {
        config.probe_token = std::env::var_os(ENV_PROBE_TOKEN)
            .and_then(|value| value.into_string().ok())
            .and_then(ProbeToken::new);
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    runtime.block_on(async move {
        if gateway_limits.trace_inbound {
            tracing::info!(
                variable = ENV_TRACE_INBOUND,
                "inbound frame tracing is enabled: unparsable chat bodies are described structurally"
            );
        }
        if gateway_limits.module_probe {
            tracing::info!(
                variable = ENV_MODULE_PROBE,
                "the module-probe endpoint is enabled: POST /v1/analysis/module rides the account's live session and never deletes anything"
            );
            if config.probe_token.is_some() {
                // The token's value is never logged; only its presence is.
                tracing::info!(
                    variable = ENV_PROBE_TOKEN,
                    "the module-probe route also accepts a probe token; it authenticates that one route only"
                );
            }
        }
        let state = match cli.database.as_deref() {
            Some(path) => {
                match AppState::from_sqlite_with_images_and_gateway_limits(
                    config,
                    path,
                    cli.images_dir.as_deref(),
                    gateway_limits,
                )
                .await
                {
                    Ok(state) => state,
                    Err(error) => {
                        eprintln!("failed to open --database {}: {error}", path.display());
                        std::process::exit(1);
                    }
                }
            }
            None => {
                if cli.images_dir.is_some() {
                    eprintln!("--images-dir requires --database");
                    std::process::exit(2);
                }
                match AppState::from_memory_with_live_gateway_limits(config, gateway_limits).await
                {
                    Ok(state) => state,
                    Err(error) => {
                        eprintln!("failed to initialise the in-memory store: {error}");
                        std::process::exit(1);
                    }
                }
            }
        };
        if let Some(path) = cli.database.as_deref() {
            tracing::info!(
                database = %path.display(),
                "persisting accounts, sessions, messages and contacts in SQLite"
            );
        } else {
            tracing::info!(
                "keeping accounts, sessions, messages, contacts and the RTX binding in memory; they are lost on restart"
            );
        }
        let state = Arc::new(state);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .expect("bind loopback listener");
        tracing::info!(address = %addr, "modern-rtx server listening (loopback only)");
        if lan_opt_in {
            tracing::warn!(
                "explicit LAN origins configured: sign-in is a real RTX account and password, but there is no TLS and no auth hardening; expose only on a trusted network"
            );
        }
        modern_rtx_server::serve(listener, state)
            .await
            .expect("run the server");
    });
}
