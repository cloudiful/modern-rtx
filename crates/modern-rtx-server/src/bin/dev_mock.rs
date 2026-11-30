//! Development-only mock server.
//!
//! It serves the ordinary modern HTTP/WebSocket API over a synthetic store
//! with a fixed synthetic account directory, a sentinel password and no RTX
//! network access. It is built only with the `dev-mock` feature and is never
//! the production binary. See `doc/dev-mock.md` for scope and limitations.
//!
//! The store is PostgreSQL, like the ordinary server, but it uses its own
//! schema: the mock claims a fresh schema with an ownership marker and refuses
//! a schema that holds another database, so the real application state is
//! never touched.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;

use modern_rtx_server::dev_directory::{
    DEFAULT_DIRECTORY_DEPARTMENTS, DEFAULT_DIRECTORY_MEMBERS, SyntheticDirectoryConfig,
};
use modern_rtx_server::dev_mock::{DevMock, DevMockGateway};
use modern_rtx_server::state::{AppState, Config, parse_allowed_origin};
use modern_rtx_server::store::{PostgresStore, Store, postgres};

/// Environment variable that names the PostgreSQL database to use.
const ENV_DATABASE_URL: &str = "DATABASE_URL";
/// Environment variable that names the attachment root when the flag is absent.
const ENV_ATTACHMENTS_DIR: &str = "MODERN_RTX_ATTACHMENTS_DIR";
/// Default attachment root, relative to the working directory.
const DEFAULT_ATTACHMENTS_DIR: &str = "data/attachments";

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
    /// Directory for accepted image and file bytes. Defaults to
    /// `MODERN_RTX_ATTACHMENTS_DIR`, or `data/attachments` when that variable is
    /// unset.
    #[arg(long, value_name = "PATH")]
    attachments_dir: Option<PathBuf>,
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

    // The database is required: the mock has no in-memory mode and no file
    // fallback. The URL itself is never logged.
    let database_url = match std::env::var(ENV_DATABASE_URL) {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            eprintln!(
                "{ENV_DATABASE_URL} is required: set it to a PostgreSQL connection URL \
                 whose search path names the schema this mock may own"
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
        let store: Arc<dyn Store> = match open_dev_mock_store(&database_url, &attachments_dir).await
        {
            Ok(store) => Arc::new(store),
            Err(error) => {
                eprintln!("failed to open the dev-mock store: {error}");
                std::process::exit(1);
            }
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
            attachments = %attachments_dir.display(),
            "DEV MOCK running: synthetic accounts and directory only, no RTX connection"
        );
        tracing::warn!(
            "persisting synthetic state in PostgreSQL; the schema is claimed by the dev mock"
        );
        tracing::warn!(
            accounts = "dev-alice, dev-bob, dev-carol",
            "sign in with the documented sentinel password; real RTX accounts and passwords are rejected"
        );
        modern_rtx_server::serve(listener, Arc::new(state))
            .await
            .expect("run the dev mock");
    });
}

/// Opens the dev mock's PostgreSQL store.
///
/// The selected schema is inspected read-only first: a fresh schema is claimed
/// with the dev mock's ownership marker, a schema that already carries that
/// exact marker is accepted for a restart, and every other schema is refused
/// without a single write. Only then is the canonical migration applied.
async fn open_dev_mock_store(
    database_url: &str,
    attachments_dir: &std::path::Path,
) -> Result<PostgresStore, modern_rtx_server::store::StoreError> {
    let mut options = sea_orm::ConnectOptions::new(database_url.to_string());
    options.sqlx_logging(false);
    let db = sea_orm::Database::connect(options).await.map_err(|_| {
        modern_rtx_server::store::StoreError::Backend("could not connect to PostgreSQL".into())
    })?;
    postgres::claim_dev_mock_schema(&db).await?;
    postgres::migrate(&db).await?;
    PostgresStore::from_connection_with_attachments(db, attachments_dir).await
}
