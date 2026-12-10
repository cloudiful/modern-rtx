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
use modern_rtx_server::rtx_endpoint::RtxEndpoint;
use modern_rtx_server::state::{AppState, Config, DEFAULT_BIND, parse_allowed_origin};

/// Environment variable that names the PostgreSQL database to use.
const ENV_DATABASE_URL: &str = "DATABASE_URL";
/// Environment variable that names the attachment root when the flag is absent.
const ENV_ATTACHMENTS_DIR: &str = "MODERN_RTX_ATTACHMENTS_DIR";
const ENV_WEB_ROOT: &str = "MODERN_RTX_WEB_ROOT";
const ENV_ALLOW_ORIGIN: &str = "MODERN_RTX_ALLOW_ORIGIN";
/// Default attachment root, relative to the working directory.
const DEFAULT_ATTACHMENTS_DIR: &str = "data/attachments";

#[derive(Debug, Parser)]
#[command(
    name = "modern-rtx-server",
    version,
    about = "Central native server for modern-rtx (loopback by default; explicit --bind and --allow-origin opt-in)"
)]
struct Cli {
    /// Write the generated OpenAPI document to PATH and exit.
    #[arg(long, value_name = "PATH")]
    export_openapi: Option<PathBuf>,
    /// Listen address. The default is loopback; an explicit non-loopback
    /// address is accepted and exposes the listener on that interface.
    #[arg(long, default_value = DEFAULT_BIND)]
    bind: String,
    /// Directory for accepted image and file bytes. Defaults to
    /// `MODERN_RTX_ATTACHMENTS_DIR`, or `data/attachments` when that variable is
    /// unset. The database and this directory belong to the same backup set.
    #[arg(long, value_name = "PATH")]
    attachments_dir: Option<PathBuf>,
    /// Serve the Web frontend from this directory. Defaults to
    /// `MODERN_RTX_WEB_ROOT` when that variable is set. The directory must
    /// contain `index.html`.
    #[arg(long, value_name = "PATH")]
    web_root: Option<PathBuf>,
    /// Additional exact browser origin allowed on the HTTP and WebSocket
    /// surfaces, repeatable (for example `https://modern-rtx.example.com`).
    /// The origins are compared exactly and are the only ones that may call
    /// this server from a browser.
    #[arg(long = "allow-origin", value_name = "ORIGIN")]
    allow_origin: Vec<String>,
}

fn main() {
    let cli = Cli::parse();

    // The OpenAPI export is a pure document task: it must work without a
    // database, without an attachment root and without any network access, so
    // it exits before the environment is read.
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

    // The RTX upstream of this process is read and validated here, once, before
    // any database, attachment directory or runtime work starts: a server that
    // cannot name its upstream refuses to start instead of falling back to a
    // stored or client-supplied address.
    let rtx_endpoint = match RtxEndpoint::from_env() {
        Ok(endpoint) => endpoint,
        Err(error) => {
            eprintln!("invalid RTX runtime configuration: {error}");
            std::process::exit(2);
        }
    };

    let addr: SocketAddr = match cli.bind.parse() {
        Ok(addr) => addr,
        Err(error) => {
            eprintln!("invalid --bind address: {error}");
            std::process::exit(2);
        }
    };
    // The default listener stays on loopback. A non-loopback address is an
    // explicit operator decision, so it is accepted rather than refused.
    let exposed = !addr.ip().is_loopback();

    // The database is required for every runtime mode: there is no in-memory
    // fallback and no file-based fallback. The URL itself is never logged.
    let database_url = match std::env::var(ENV_DATABASE_URL) {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            eprintln!(
                "{ENV_DATABASE_URL} is required: set it to a PostgreSQL connection URL \
                 (for example postgres://user:password@host:5432/modern_rtx)"
            );
            std::process::exit(2);
        }
    };
    let attachments_dir = cli
        .attachments_dir
        .clone()
        .or_else(|| {
            std::env::var_os(ENV_ATTACHMENTS_DIR)
                .map(PathBuf::from)
                .filter(|path| !path.as_os_str().is_empty())
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_ATTACHMENTS_DIR));

    let web_root = cli.web_root.clone().or_else(|| {
        std::env::var_os(ENV_WEB_ROOT)
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
    });
    if let Some(root) = web_root.as_ref()
        && (!root.is_dir() || !root.join("index.html").is_file())
    {
        eprintln!(
            "invalid --web-root: `{}` must be a directory containing index.html",
            root.display()
        );
        std::process::exit(2);
    }

    let mut config = Config {
        rtx_endpoint: Some(rtx_endpoint),
        web_root,
        ..Config::default()
    };
    let mut lan_opt_in = !cli.allow_origin.is_empty();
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
    if let Ok(raw) = std::env::var(ENV_ALLOW_ORIGIN) {
        for raw in raw.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            lan_opt_in = true;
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
                    eprintln!("invalid {ENV_ALLOW_ORIGIN}: {error}");
                    std::process::exit(2);
                }
            }
        }
    }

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
                    "the module-probe route also accepts a probe token: it authenticates that one route only"
                );
            }
        }
        let state = match AppState::from_postgres_with_gateway_limits(
            config,
            &database_url,
            &attachments_dir,
            gateway_limits,
        )
        .await
        {
            Ok(state) => state,
            Err(error) => {
                eprintln!("failed to open the PostgreSQL store: {error}");
                std::process::exit(1);
            }
        };
        tracing::info!(
            attachments = %attachments_dir.display(),
            "persisting accounts, sessions, messages, contacts and attachments in PostgreSQL"
        );
        let state = Arc::new(state);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .expect("bind listener");
        tracing::info!(address = %addr, "modern-rtx server listening");
        if exposed {
            tracing::warn!(
                "explicit non-loopback bind {addr}: the listener is exposed on that interface without TLS; put a TLS terminator in front of it and allow the exact browser origins with --allow-origin"
            );
        }
        if lan_opt_in {
            tracing::warn!(
                "explicit browser origins configured: sign-in is a real RTX account and password, but there is no TLS and no auth hardening; expose only on a trusted network"
            );
        }
        modern_rtx_server::serve(listener, state)
            .await
            .expect("run the server");
    });
}
