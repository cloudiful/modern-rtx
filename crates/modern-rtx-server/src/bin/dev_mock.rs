//! Development-only mock server.
//!
//! It serves the ordinary modern HTTP/WebSocket API over a synthetic store
//! with a fixed synthetic account directory, a sentinel password and no RTX
//! network access. It is built only with the `dev-mock` feature and is never
//! the production binary. See `doc/dev-mock.md` for scope and limitations.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;

use modern_rtx_server::dev_directory::{
    DEFAULT_DIRECTORY_DEPARTMENTS, DEFAULT_DIRECTORY_MEMBERS, SyntheticDirectoryConfig,
};
use modern_rtx_server::dev_mock::{DevMock, DevMockGateway};
use modern_rtx_server::state::{AppState, Config, parse_allowed_origin};
use modern_rtx_server::store::{MemoryStore, SqliteStore, Store};

/// Loopback port chosen apart from the production default (`8787`) and the
/// other local services used during development.
const DEV_DEFAULT_BIND: &str = "127.0.0.1:8791";

#[derive(Debug, Parser)]
#[command(
    name = "modern-rtx-dev-mock",
    version,
    about = "Development-only mock of the modern-rtx server (loopback, synthetic, no RTX connection)"
)]
struct Cli {
    /// Loopback bind address.
    #[arg(long, default_value = DEV_DEFAULT_BIND)]
    bind: String,
    /// Persist accounts, sessions, messages, contacts and the synthetic
    /// directory in this SQLite file. Without it everything is in memory.
    #[arg(long, value_name = "PATH")]
    database: Option<PathBuf>,
    /// Directory for accepted image bytes. Defaults to `images` beside the
    /// database file; requires `--database`.
    #[arg(long, value_name = "PATH")]
    images_dir: Option<PathBuf>,
    /// Number of synthetic directory members (including the fixed accounts).
    #[arg(long, value_name = "COUNT", default_value_t = DEFAULT_DIRECTORY_MEMBERS)]
    directory_members: usize,
    /// Number of synthetic directory departments.
    #[arg(long, value_name = "COUNT", default_value_t = DEFAULT_DIRECTORY_DEPARTMENTS)]
    directory_departments: usize,
    /// Additional exact browser origin allowed on the HTTP and WebSocket
    /// surfaces, repeatable. The bind itself stays loopback.
    #[arg(long = "allow-origin", value_name = "ORIGIN")]
    allow_origin: Vec<String>,
}

fn main() {
    let cli = Cli::parse();

    let addr: SocketAddr = match cli.bind.parse() {
        Ok(addr) => addr,
        Err(error) => {
            eprintln!("invalid --bind address: {error}");
            std::process::exit(2);
        }
    };
    if !addr.ip().is_loopback() {
        eprintln!("refusing non-loopback bind {addr}; the dev mock is loopback-only");
        std::process::exit(2);
    }

    let mut config = Config {
        dev_mock: true,
        ..Config::default()
    };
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
        let directory = SyntheticDirectoryConfig {
            members: cli.directory_members,
            departments: cli.directory_departments,
        };
        if let Err(error) = directory.validate() {
            eprintln!("invalid synthetic directory size: {error}");
            std::process::exit(2);
        }
        if cli.database.is_none() && cli.images_dir.is_some() {
            eprintln!("--images-dir requires --database");
            std::process::exit(2);
        }
        let store: Arc<dyn Store> = match cli.database.as_deref() {
            Some(path) => match SqliteStore::connect_dev_mock(path, cli.images_dir.as_deref())
                .await
            {
                Ok(store) => Arc::new(store),
                Err(error) => {
                    eprintln!("failed to open --database {}: {error}", path.display());
                    std::process::exit(1);
                }
            },
            None => Arc::new(MemoryStore::new()),
        };
        let dev_mock = Arc::new(DevMock::with_directory_config(directory));
        let gateway = Arc::new(DevMockGateway::new(Arc::clone(&dev_mock)));
        let state =
            AppState::with_store_components_and_dev_mock(config, store, gateway, dev_mock);
        if let Err(error) = state.seed_dev_accounts().await {
            eprintln!("failed to seed the dev accounts: {error}");
            std::process::exit(1);
        }

        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .expect("bind loopback listener");
        tracing::warn!(
            address = %addr,
            directory_members = directory.members,
            directory_departments = directory.departments,
            "DEV MOCK running: synthetic accounts and directory only, no RTX connection"
        );
        if cli.database.is_some() {
            tracing::warn!("persisting synthetic state in SQLite; the file is claimed by the dev mock");
        }
        tracing::warn!(
            accounts = "dev-alice, dev-bob, dev-carol",
            "sign in with the documented sentinel password; real RTX accounts and passwords are rejected"
        );
        modern_rtx_server::serve(listener, Arc::new(state))
            .await
            .expect("run the dev mock");
    });
}
