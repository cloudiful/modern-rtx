//! Bounded server state and the request-level policy over the durable store.
//!
//! Accounts, sessions, messages and contacts live behind [`crate::store::Store`];
//! this module keeps only the configuration, the event broadcast and the route
//! and capacity policy. [`AppState::from_postgres`] selects the durable
//! PostgreSQL backend and the live legacy gateway.
//!
//! The only sign-in is a real RTX account and password
//! ([`AppState::create_rtx_session`]); there is no synthetic account directory.
//! The store owns every account row a request references.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use modern_rtx_protocol::{Message, ModuleProbeRequest, ModuleProbeResponse};
use tokio::sync::broadcast;

use crate::error::ApiError;
use crate::gateway::{
    AuthRecordFetch, LegacyGateway, LiveGatewayLimits, LiveLegacyGateway,
    MODULE_PROBE_NO_SESSION_MESSAGE, ModuleProbeError, SimulatedGateway,
};
#[cfg(test)]
use crate::store::MemoryStore;
use crate::store::{PostgresStore, Store, StoreError};

use binding::{BindingCoordinator, MAX_INFLIGHT_MUTATIONS, MAX_RECOVERY_TASKS};
use directory::DirectorySyncCoordinator;
use inbound::AnnouncedInbound;

mod binding;
mod config;
mod contacts;
#[cfg(feature = "dev-mock")]
mod dev;
mod directory;
mod inbound;
mod messages;
mod session;
#[cfg(test)]
mod tests;

pub use config::{
    ALLOWED_ORIGINS, BROADCAST_CAPACITY, Config, DEFAULT_AUTH_TIMEOUT, DEFAULT_BIND,
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MESSAGE_CAPACITY, DEFAULT_SESSION_CAPACITY,
    DEFAULT_SESSION_TTL, MAX_BODY_BYTES, MAX_REMARK_CHARS, OriginCheck, check_origin,
    parse_allowed_origin,
};
pub use directory::format_time;
pub use inbound::InboundRelay;
pub use session::Session;

/// The account's stored legacy gateway configuration, as an internal view.
///
/// It is not a wire DTO: the public binding-management route is gone, and the
/// binding is an implementation detail of credential sign-in and of the live
/// gateway. The address fields describe this process's runtime endpoint, never
/// the address a stored row happens to carry. It never contains a password or a
/// credential digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyBindingView {
    /// RTX server host this process talks to.
    pub server_host: String,
    /// RTX server TCP port this process talks to.
    pub server_port: u16,
    /// The bound RTX account name.
    pub rtx_account: String,
    /// Whether a live legacy session is currently held for this account.
    pub session_connected: bool,
}

/// Event broadcast to authenticated WebSocket clients.
#[derive(Debug, Clone)]
pub enum ServerEvent {
    /// A newly accepted canonical message.
    Message(Box<Message>),
    /// Nonsensitive directory-change invalidation signal.
    ContactsChanged,
    /// The named account's RTX directory snapshot was replaced.
    ///
    /// It carries only the account id, so a socket of another account never
    /// receives it and no directory content is pushed.
    DirectoryChanged(String),
    /// The named account was signed out account-wide.
    ///
    /// A client whose own session was revoked receives this before the socket
    /// is closed, so it can clear its local state instead of believing it is
    /// still signed in. The event carries only the account id.
    AccessRevoked(String),
}

/// Shared application state.
///
/// Everything that must survive a restart is reached through `store`; the only
/// process-local state left is the immutable configuration, the event channel,
/// the gateway and the per-account binding coordinator.
pub struct AppState {
    pub config: Config,
    pub events: broadcast::Sender<ServerEvent>,
    store: Arc<dyn Store>,
    gateway: Arc<dyn LegacyGateway>,
    /// Per-account binding coordination: serialization and the single detached
    /// gateway reconciler. It holds no secret material.
    binding: Arc<BindingCoordinator>,
    /// One lock per in-flight `(sender, client_message_id)`.
    ///
    /// A same-key retry must never dispatch twice, so the existence check, the
    /// gateway write and the row insert are one critical section. Entries are
    /// reference-counted and dropped when no request holds or waits for them.
    send_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The dev-mock control surface, when this process is the mock.
    #[cfg(feature = "dev-mock")]
    dev_mock: Option<Arc<crate::dev_mock::DevMock>>,
}

/// Cheaply cloneable handle used as the axum router state.
pub type Shared = Arc<AppState>;

/// Opens the durable PostgreSQL backend and applies the canonical migration.
///
/// The connection URL is passed to the driver as given and is never logged,
/// printed or stored in the state.
async fn open_postgres_store(
    database_url: &str,
    attachments_dir: impl AsRef<Path>,
) -> Result<PostgresStore, StoreError> {
    let mut options = sea_orm::ConnectOptions::new(database_url.to_string());
    // The driver's own statement logging is off: it would print the
    // connection's parameters, and the state never logs the URL either.
    options.sqlx_logging(false);
    let db = sea_orm::Database::connect(options)
        .await
        .map_err(|_| StoreError::Backend("could not connect to PostgreSQL".into()))?;
    // The ordinary runtime refuses the dev mock's synthetic schema before it
    // writes anything: the schema is inspected, never modified.
    crate::store::postgres::ensure_not_dev_mock(&db).await?;
    crate::store::postgres::migrate(&db).await?;
    PostgresStore::from_connection_with_attachments(db, attachments_dir.as_ref()).await
}

impl AppState {
    /// Build state with the mock gateway and the in-memory backend.
    ///
    /// The in-memory backend is a test-only double: it is compiled only for
    /// the crate's own tests, never into a release binary.
    #[cfg(test)]
    pub fn new(config: Config) -> Self {
        Self::with_components(config, Arc::new(SimulatedGateway))
    }

    /// Build state with an injected gateway over the in-memory backend
    /// (tests only).
    #[cfg(test)]
    pub fn with_components(config: Config, gateway: Arc<dyn LegacyGateway>) -> Self {
        Self::with_store_and_components(config, Arc::new(MemoryStore::new()), gateway)
    }

    /// Build state with an explicit backend and the mock gateway.
    ///
    /// The caller owns the store rows; no account is created here.
    pub fn with_store(config: Config, store: Arc<dyn Store>) -> Self {
        Self::with_store_and_components(config, store, Arc::new(SimulatedGateway))
    }

    /// Open the durable PostgreSQL backend and build state over it.
    ///
    /// The gateway is the live legacy gateway over the same store: an account
    /// with a persisted legacy binding gets a real LOGIN session, while an
    /// unbound account reports `unavailable` instead of simulating.
    ///
    /// `database_url` is a PostgreSQL connection URL. It is never logged, and
    /// it is not part of the state: the state only holds the opened pool.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] for an unreachable database, a failed migration
    /// or an unusable attachment directory.
    pub async fn from_postgres(
        config: Config,
        database_url: &str,
        attachments_dir: impl AsRef<Path>,
    ) -> Result<Self, StoreError> {
        Self::from_postgres_with_gateway_limits(
            config,
            database_url,
            attachments_dir,
            LiveGatewayLimits::default(),
        )
        .await
    }

    /// [`AppState::from_postgres`] with explicit live-gateway budgets.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] when the configuration carries no runtime RTX
    /// endpoint: a production gateway is built for exactly one upstream and has
    /// no path that would fall back to a stored address.
    pub async fn from_postgres_with_gateway_limits(
        config: Config,
        database_url: &str,
        attachments_dir: impl AsRef<Path>,
        limits: LiveGatewayLimits,
    ) -> Result<Self, StoreError> {
        let Some(endpoint) = config.rtx_endpoint.clone() else {
            return Err(StoreError::Backend(
                "the runtime RTX endpoint is not configured".into(),
            ));
        };
        let store = Arc::new(open_postgres_store(database_url, attachments_dir).await?);
        let gateway = Arc::new(LiveLegacyGateway::with_endpoint(
            store.clone(),
            limits,
            endpoint,
        ));
        Ok(Self::with_store_and_components(config, store, gateway))
    }

    /// Build state with both an explicit backend and an injected gateway.
    ///
    /// The inbound relay is attached to the gateway here: it owns the durable
    /// row and the event broadcast for the messages the legacy server pushes
    /// to a bound account.
    pub fn with_store_and_components(
        config: Config,
        store: Arc<dyn Store>,
        gateway: Arc<dyn LegacyGateway>,
    ) -> Self {
        let (events, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        gateway.attach_inbound_sink(Arc::new(InboundRelay {
            store: store.clone(),
            events: events.clone(),
            capacity: config.message_capacity,
            announced: std::sync::Mutex::new(AnnouncedInbound::default()),
            #[cfg(test)]
            delivery_gate: None,
        }));
        let binding = Arc::new(BindingCoordinator {
            store: store.clone(),
            gateway: gateway.clone(),
            events: events.clone(),
            accounts: std::sync::Mutex::new(HashMap::new()),
            inflight: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_MUTATIONS)),
            recovery: Arc::new(tokio::sync::Semaphore::new(MAX_RECOVERY_TASKS)),
            directory: DirectorySyncCoordinator::default(),
            #[cfg(feature = "dev-mock")]
            dev_mock_directory: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            commit_handoff_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            activation_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            send_authorization_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            send_gate_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            directory_commit_pause: std::sync::Mutex::new(None),
        });
        AppState {
            config,
            events,
            store,
            gateway,
            binding,
            send_locks: std::sync::Mutex::new(HashMap::new()),
            #[cfg(feature = "dev-mock")]
            dev_mock: None,
        }
    }

    /// The backend this state is built over.
    ///
    /// Exposed so a caller can inspect the durable rows a request wrote
    /// without going through the HTTP surface.
    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    /// Whether the module-probe route is enabled.
    ///
    /// The flag lives in the gateway's limits, which the binary resolves once
    /// at startup. When it is off the route is not registered at all.
    pub fn module_probe_enabled(&self) -> bool {
        self.gateway.module_probe_enabled()
    }

    /// Runs one module-RPC probe for the caller's account.
    pub async fn probe_module(
        &self,
        user_id: &str,
        request: ModuleProbeRequest,
    ) -> Result<ModuleProbeResponse, ModuleProbeError> {
        self.gateway.probe_module(user_id, request).await
    }

    /// Re-sends the `0x0803` auth-record request for the caller's account.
    ///
    /// `word: None` sends the empty plaintext observed in the capture;
    /// `word: Some` sends the four-byte experiment. The result carries lengths
    /// and a parse verdict only; the record bytes never leave the live session.
    pub async fn probe_auth_record(
        &self,
        user_id: &str,
        word: Option<u32>,
        timeout: Duration,
    ) -> Result<AuthRecordFetch, ModuleProbeError> {
        self.gateway.probe_auth_record(user_id, word, timeout).await
    }

    /// The accounts that currently hold a live legacy session.
    pub async fn live_session_accounts(&self) -> Vec<String> {
        self.gateway.live_session_accounts().await
    }

    /// Resolves the account the probe token stands for.
    ///
    /// The probe token names no account, so the server resolves it from the
    /// accounts that hold a live legacy session: exactly one qualifies, none
    /// or several are a conflict. The server never guesses.
    pub async fn probe_account(&self) -> Result<String, ApiError> {
        let accounts = self.live_session_accounts().await;
        match accounts.as_slice() {
            [only] => Ok(only.clone()),
            [] => Err(ApiError::Conflict(
                MODULE_PROBE_NO_SESSION_MESSAGE.to_string(),
            )),
            _ => Err(ApiError::Conflict(
                "several accounts hold a live RTX session; sign in with a normal session token instead"
                    .to_string(),
            )),
        }
    }
}
