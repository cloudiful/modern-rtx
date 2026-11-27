//! Bounded server state and the request-level policy over the durable store.
//!
//! Accounts, sessions, messages and contacts live behind [`crate::store::Store`];
//! this module keeps only the configuration, the event broadcast and the route
//! and capacity policy. [`AppState::new`] selects the in-memory backend and the
//! mock gateway, [`AppState::from_sqlite`] selects the durable backend and
//! [`AppState::from_memory_with_live_gateway`] selects the in-memory backend
//! with a real legacy gateway.
//!
//! The only sign-in is a real RTX account and password
//! ([`AppState::create_rtx_session`]); there is no synthetic account directory.
//! The store owns every account row a request references.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use modern_rtx_legacy_protocol::credential::{
    CredentialDigests, MAX_CREDENTIAL_WIDE_COUNT, NarrowedPassword, derive_credential_digests,
};

use modern_rtx_protocol::{
    Contact, ContactSource, ConversationSummary, CreateSessionResponse, DirectoryEntry,
    DirectoryResponse, DirectoryStatus, GatewayOutcome, Message, ModuleProbeRequest,
    ModuleProbeResponse, Realm, Route, SendMessageFile, SendMessageImage, SendMessageRequest,
    SessionResponse, User,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::broadcast;
use url::Url;

use crate::auth::ProbeToken;
use crate::error::ApiError;
use crate::gateway::{
    AttachmentAnnouncement, AuthRecordFetch, DirectoryDownload, DirectorySyncError, InboundMessage,
    InboundSink, LegacyDelivery, LegacyFile, LegacyGateway, LegacyImage, LiveGatewayLimits,
    LiveLegacyGateway, LoginOutcome, MAX_OUTBOUND_IMAGE_BYTES, MODULE_PROBE_NO_SESSION_MESSAGE,
    ModuleProbeError, ReceiveGate, SessionGate, SimulatedGateway, validate_recipient_name,
};
use crate::provider::Account;
use crate::store::{
    AccountLogout, DirectoryFailureCode, DirectoryStatusRecord, DirectorySyncState, LegacyBinding,
    LegacyConfig, MAX_DIRECTORY_ENTRY_PAGE, MAX_RECENT_CONVERSATIONS, MemoryStore, NewMessage,
    NewMessageAttachment, NewMessageFile, NewMessageImage, SqliteStore, Store, StoreError,
    TokenDigest,
};
use modern_rtx_legacy_protocol::{AttachmentKind, MAX_FILE_BYTES};

/// Default loopback bind address.
pub const DEFAULT_BIND: &str = "127.0.0.1:8787";
/// Default session lifetime (twelve hours).
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(43_200);
/// Default maximum number of live sessions.
pub const DEFAULT_SESSION_CAPACITY: usize = 64;
/// Default maximum number of stored messages (globally).
pub const DEFAULT_MESSAGE_CAPACITY: usize = 1000;
/// Default WebSocket first-frame authentication timeout.
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// Default maximum WebSocket frame size.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024;
/// Maximum accepted length, in characters, of a local contact remark.
pub const MAX_REMARK_CHARS: usize = 64;

/// Maximum accepted message body size in UTF-8 bytes.
pub const MAX_BODY_BYTES: usize = 4096;
/// Broadcast channel capacity; a lagging subscriber is closed to force catch-up.
pub const BROADCAST_CAPACITY: usize = 128;

/// The validated bytes of one outbound attachment.
///
/// One type serves both kinds: the difference is the media type and the wire
/// name an image derives, versus the display name a file keeps.
struct OutboundAttachmentData {
    bytes: Vec<u8>,
    kind: AttachmentKind,
    /// Media type of an image; empty for a file.
    content_type: &'static str,
    /// Wire/display name: generated for an image, the validated basename for a
    /// file.
    file_name: String,
}

/// Decodes, bounds and sniffs one outbound image.
///
/// The media type is derived from magic bytes, so a caller cannot store
/// arbitrary bytes under an `image/*` label. The wire name is generated from a
/// fresh UUID and the sniffed extension, so no caller string can carry a path,
/// a separator or an unbounded name.
fn decode_outbound_image(image: &SendMessageImage) -> Result<OutboundAttachmentData, ApiError> {
    let max_base64 = MAX_OUTBOUND_IMAGE_BYTES
        .saturating_div(3)
        .saturating_mul(4)
        .saturating_add(4);
    if image.data_base64.len() > max_base64 {
        return Err(ApiError::PayloadTooLarge(format!(
            "image exceeds {MAX_OUTBOUND_IMAGE_BYTES} bytes"
        )));
    }
    let bytes = base64_decode_strict(&image.data_base64)
        .ok_or_else(|| ApiError::InvalidRequest("image data is not valid base64".to_string()))?;
    if bytes.is_empty() || bytes.len() > MAX_OUTBOUND_IMAGE_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "image exceeds {MAX_OUTBOUND_IMAGE_BYTES} bytes"
        )));
    }
    let (content_type, extension) = sniff_image_content_type(&bytes).ok_or_else(|| {
        ApiError::InvalidRequest("image is not a recognised PNG, JPEG, GIF or WebP".to_string())
    })?;
    let file_name = format!("{{{}}}.{extension}", uuid::Uuid::new_v4().as_hyphenated());
    Ok(OutboundAttachmentData {
        bytes,
        kind: AttachmentKind::Image,
        content_type,
        file_name,
    })
}

/// Decodes and bounds one outbound ordinary file.
///
/// The base64 length is checked before decoding, so an oversized body is
/// rejected without allocating its decoded form. The display name is validated
/// as a basename by the shared attachment rules, including the upload codec's
/// 127-unit bound, so a name accepted here can never be refused later by the
/// upload or chat codec. It is never used as a path, and the stored bytes are
/// keyed by an opaque server-side id.
fn decode_outbound_file(file: &SendMessageFile) -> Result<OutboundAttachmentData, ApiError> {
    let max_base64 = MAX_FILE_BYTES
        .saturating_div(3)
        .saturating_mul(4)
        .saturating_add(4);
    if file.data_base64.len() > max_base64 {
        return Err(ApiError::PayloadTooLarge(format!(
            "file exceeds {MAX_FILE_BYTES} bytes"
        )));
    }
    let name_units: Vec<u16> = file.file_name.encode_utf16().collect();
    let name = modern_rtx_legacy_protocol::validate_outbound_basename(&name_units)
        .map_err(|error| ApiError::InvalidRequest(format!("file name is not allowed: {error}")))?;
    let file_name = String::from_utf16(name)
        .map_err(|_| ApiError::InvalidRequest("file name is not valid UTF-16".to_string()))?;
    let bytes = base64_decode_strict(&file.data_base64)
        .ok_or_else(|| ApiError::InvalidRequest("file data is not valid base64".to_string()))?;
    if bytes.is_empty() || bytes.len() > MAX_FILE_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "file exceeds {MAX_FILE_BYTES} bytes"
        )));
    }
    Ok(OutboundAttachmentData {
        bytes,
        kind: AttachmentKind::File,
        content_type: "",
        file_name,
    })
}

/// Standard base64 decoder that rejects whitespace, URL alphabet and bad
/// padding. The server never accepts unchecked bytes.
fn base64_decode_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let mut values = [0_u8; 4];
        let mut padding = 0_usize;
        for (index, byte) in chunk.iter().copied().enumerate() {
            if padding > 0 {
                if byte != b'=' {
                    return None;
                }
                padding += 1;
                continue;
            }
            values[index] = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if index >= 2 => {
                    padding = 1;
                    0
                }
                _ => return None,
            };
        }
        if padding > 2 {
            return None;
        }
        out.push((values[0] << 2) | (values[1] >> 4));
        if padding < 2 {
            out.push((values[1] << 4) | (values[2] >> 2));
        }
        if padding < 1 {
            out.push((values[2] << 6) | values[3]);
        }
    }
    Some(out)
}

/// The store-side form of one decoded outbound attachment.
fn new_message_attachment(attachment: &OutboundAttachmentData) -> NewMessageAttachment<'_> {
    if attachment.kind.is_image() {
        NewMessageAttachment::Image(NewMessageImage {
            content_type: attachment.content_type,
            bytes: &attachment.bytes,
        })
    } else {
        NewMessageAttachment::File(NewMessageFile {
            file_name: &attachment.file_name,
            bytes: &attachment.bytes,
        })
    }
}

/// The media type and display extension of a recognised image.
fn sniff_image_content_type(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(("image/png", "png"));
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(("image/jpeg", "jpg"));
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(("image/gif", "gif"));
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("image/webp", "webp"));
    }
    None
}

/// Origins allowed by the local HTTP and WebSocket surfaces.
///
/// The extra `11420` origin is the isolated UI port used by the project's own
/// test harness; it is not a LAN or production origin.
pub const ALLOWED_ORIGINS: &[&str] = &[
    "http://127.0.0.1:1420",
    "http://localhost:1420",
    "http://127.0.0.1:11420",
    "tauri://localhost",
    "http://tauri.localhost",
];

/// Runtime configuration. Defaults implement the documented local limits;
/// tests may build a smaller configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub session_ttl: Duration,
    pub session_capacity: usize,
    pub message_capacity: usize,
    pub auth_timeout: Duration,
    pub max_frame_bytes: usize,
    pub allowed_origins: Vec<String>,
    /// The optional probe token that authenticates the analysis route.
    ///
    /// It is `None` unless the server was started with the probe token
    /// variable, and it is ignored entirely while the probe itself is off.
    pub probe_token: Option<ProbeToken>,
    /// Whether this process is the development-only mock.
    ///
    /// Only the `dev-mock` feature compiles this flag and the routes that read
    /// it. A production build has neither.
    #[cfg(feature = "dev-mock")]
    pub dev_mock: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            session_ttl: DEFAULT_SESSION_TTL,
            session_capacity: DEFAULT_SESSION_CAPACITY,
            message_capacity: DEFAULT_MESSAGE_CAPACITY,
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            allowed_origins: ALLOWED_ORIGINS.iter().map(|s| (*s).to_string()).collect(),
            probe_token: None,
            #[cfg(feature = "dev-mock")]
            dev_mock: false,
        }
    }
}

/// Result of checking a request `Origin` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginCheck {
    /// The provided origin is on the allowlist.
    Allowed,
    /// No origin was provided (native or test client); still requires auth.
    Missing,
    /// The provided origin is not on the allowlist.
    Rejected,
}

/// Check an optional `Origin` header value against the allowlist.
pub fn check_origin(origin: Option<&str>, allowed: &[String]) -> OriginCheck {
    match origin {
        None => OriginCheck::Missing,
        Some(value) => {
            let trimmed = value.trim();
            if allowed.iter().any(|candidate| candidate == trimmed) {
                OriginCheck::Allowed
            } else {
                OriginCheck::Rejected
            }
        }
    }
}

/// Validate and normalize one explicit origin supplied through `--allow-origin`.
///
/// Uses the URL standard host parser, so a bracketed address must be a real
/// IPv6 literal. Only an exact serialized `http`/`https` origin is accepted: a
/// scheme, a valid host and an optional port, with no userinfo, path, query,
/// fragment, wildcard or the opaque `null` origin. The returned value is the
/// canonical lowercase origin that `check_origin` compares exactly, so a
/// configured origin only ever matches itself.
pub fn parse_allowed_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("origin must not be empty".to_string());
    }
    if trimmed.eq_ignore_ascii_case("null") {
        return Err("the opaque `null` origin is not allowed".to_string());
    }
    if trimmed.contains('*') {
        return Err(format!("origin must not contain a wildcard: `{trimmed}`"));
    }
    let url = Url::parse(trimmed).map_err(|_| format!("invalid origin: `{trimmed}`"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(format!("origin scheme must be http or https: `{trimmed}`"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("origin must not contain userinfo: `{trimmed}`"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "origin must not contain a query or fragment: `{trimmed}`"
        ));
    }
    if url.path() != "/" {
        return Err(format!("origin must not contain a path: `{trimmed}`"));
    }
    let canonical = url.origin().ascii_serialization();
    if !canonical.starts_with("http://") && !canonical.starts_with("https://") {
        return Err(format!("origin must be a tuple origin: `{trimmed}`"));
    }
    if canonical != trimmed.to_ascii_lowercase() {
        return Err(format!(
            "origin must be serialized exactly as scheme://host[:port]: `{trimmed}`"
        ));
    }
    Ok(canonical)
}

/// A live web session.
#[derive(Clone)]
pub struct Session {
    pub user_id: String,
    pub expires_at: OffsetDateTime,
    /// Digest of the bearer token that authenticated this session.
    ///
    /// It is kept so a handler can revalidate **this** session inside a later
    /// critical section instead of trusting the identity captured earlier. It
    /// is a one-way digest, never the token, and is not printed by `Debug`.
    pub(crate) digest: TokenDigest,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// The account's stored legacy gateway configuration, as an internal view.
///
/// It is not a wire DTO: the public binding-management route is gone, and the
/// binding is an implementation detail of credential sign-in and of the live
/// gateway. It never contains a password or a credential digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyBindingView {
    /// RTX server host currently configured.
    pub server_host: String,
    /// RTX server TCP port currently configured.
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

/// The relay that stores and announces inbound legacy messages.
///
/// The legacy gateway parses the pushed frames; this relay owns the durable
/// row and the event broadcast. The inbound identity is the frame's
/// `im_message_id` **together with the owning account**: the sixteen bytes
/// identify the message, not the delivery, so the same message pushed to two
/// bound accounts is two deliveries and must produce two rows.
pub struct InboundRelay {
    store: Arc<dyn Store>,
    events: broadcast::Sender<ServerEvent>,
    capacity: usize,
    /// Rows whose live event was already sent.
    ///
    /// The store keeps a repeated delivery idempotent, but it returns the
    /// existing row with a different generated id. Without this set a delivery
    /// cancelled after the insert and before the broadcast would never be
    /// announced, because every retry would look like a duplicate. The set is
    /// bounded: if an id is evicted, a very old repeated delivery may announce
    /// again, which is preferable to losing the event.
    announced: std::sync::Mutex<AnnouncedInbound>,
    /// Test-only pause points around the insert/broadcast boundary.
    #[cfg(test)]
    delivery_gate: Option<Arc<DeliveryGate>>,
}

/// Bounded recent inbound rows whose event was published.
#[derive(Default)]
struct AnnouncedInbound {
    ids: HashSet<String>,
    order: VecDeque<String>,
}

const MAX_ANNOUNCED_INBOUND: usize = 4096;

impl AnnouncedInbound {
    /// Claims the row for announcement; `false` when it was already sent.
    fn claim(&mut self, message_id: &str) -> bool {
        if !self.ids.insert(message_id.to_string()) {
            return false;
        }
        self.order.push_back(message_id.to_string());
        while self.order.len() > MAX_ANNOUNCED_INBOUND {
            if let Some(old) = self.order.pop_front() {
                self.ids.remove(&old);
            }
        }
        true
    }
}

#[cfg(test)]
struct DeliveryGate {
    before_insert: tokio::sync::watch::Sender<bool>,
    after_insert: tokio::sync::watch::Sender<bool>,
    before_reached: std::sync::atomic::AtomicUsize,
    after_reached: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
async fn wait_gate(gate: &tokio::sync::watch::Sender<bool>) -> Result<(), ()> {
    let mut rx = gate.subscribe();
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return Err(());
        }
    }
    Ok(())
}

#[async_trait::async_trait]
impl InboundSink for InboundRelay {
    async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
        // The idempotency key of an inbound message is the frame's message id
        // scoped to the account that received it: the store keys rows by
        // `(sender, client_message_id)`, and the sender here is the peer's RTX
        // account name. Without the owning account the same RTX message
        // delivered to two accounts would collide, and the second delivery
        // would be dropped as a conflict.
        //
        // The `im:` prefix keeps the inbound key space apart from the
        // outbound one, whose `client_message_id` is always a UUID.
        let client_message_id = format!(
            "im:{}:{}",
            message.account_id,
            message.message_id.key_text()
        );
        #[cfg(test)]
        if let Some(gate) = &self.delivery_gate {
            gate.before_reached
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if wait_gate(&gate.before_insert).await.is_err() {
                return None;
            }
        }
        let message_id = uuid::Uuid::new_v4().to_string();
        let stored = match self
            .store
            .insert_message(
                NewMessage {
                    message_id: &message_id,
                    sender_id: &message.peer,
                    recipient_id: &message.account_id,
                    client_message_id: &client_message_id,
                    body: &message.text,
                    route: Route::LegacyInbound,
                    gateway_outcome: GatewayOutcome::Received,
                    created_at: OffsetDateTime::now_utc(),
                },
                self.capacity,
            )
            .await
        {
            Ok(stored) => stored,
            Err(error) => {
                // The error carries no message text and no credential.
                tracing::warn!(error = %error, "inbound legacy message could not be stored");
                return None;
            }
        };
        #[cfg(test)]
        if let Some(gate) = &self.delivery_gate {
            gate.after_reached
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if wait_gate(&gate.after_insert).await.is_err() {
                return None;
            }
        }
        // The peer is recorded as soon as the row is stored, so the caller's
        // contact list and 通讯录 know a name that has written to it even if no
        // outbound message ever mentions that name. The alias is the RTX account
        // name the frame carried; no display name is invented.
        if let Err(error) = self
            .store
            .upsert_legacy_peer(
                &message.account_id,
                &message.peer,
                Some(&message.peer),
                OffsetDateTime::now_utc(),
            )
            .await
        {
            tracing::warn!(error = %error, "inbound legacy peer could not be recorded");
        }

        // A repeated delivery returns the row that is already stored, with its
        // original id. Announcement is claimed by that id, not by "did this
        // call insert": a delivery that persisted but was cancelled before the
        // broadcast is announced by the retry, while a retry after a real
        // broadcast does not emit a second event.
        let stored_id = stored.message_id.clone();
        let claimed = self
            .announced
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .claim(&stored_id);
        if claimed {
            let _ = self.events.send(ServerEvent::Message(Box::new(stored)));
        }
        Some(stored_id)
    }

    async fn attachment_ready(
        &self,
        _account_id: &str,
        message_id: &str,
    ) -> AttachmentAnnouncement {
        // Re-announce the refreshed row: the attachment arrived after the message
        // event, so a client must see the message again with `image` set.
        match self.store.message(message_id).await {
            Ok(Some(message)) => {
                // `send` fails only when there is no live subscriber. That is
                // "nobody to tell right now", not a failed publication, so it
                // must not make the pull retry or claim a delivery failure.
                let _ = self.events.send(ServerEvent::Message(Box::new(message)));
                AttachmentAnnouncement::Published
            }
            Ok(None) => AttachmentAnnouncement::Missing,
            Err(error) => {
                tracing::warn!(error = %error, "stored inbound attachment could not be re-announced");
                AttachmentAnnouncement::Failed
            }
        }
    }
}

/// The binding state a failed or cancelled sign-in must restore.
type PreviousBinding = (Option<LegacyConfig>, Option<LegacyBinding>);
/// A stored legacy binding snapshot (`None` = no configuration).
type StoredBinding = Option<(LegacyConfig, Option<LegacyBinding>)>;

/// Per-account coordination state, always accessed under the account lock.
#[derive(Default)]
struct BindingState {
    /// The snapshot the live gateway was last reconciled to.
    last: StoredBinding,
    /// Whether `last` is meaningful (a gateway reconcile has completed).
    reconciled: bool,
    /// The restore point of a sign-in that holds a temporary binding. Cleared
    /// when the attempt succeeds or is rolled back; if the request disappears,
    /// the rollback watchdog restores it.
    pending_rollback: Option<PreviousBinding>,
    /// Reconciliation exhausted its bounded retries. The next mutation, or a
    /// state query, surfaces this instead of pretending the gateway is current.
    reconcile_deferred: bool,
    /// A sign-in transaction currently owns the account; the watchdog uses this
    /// to reconcile if the request disappears after clearing the restore point.
    transaction_active: bool,
    /// A bounded background recovery owner is already trying to resolve the
    /// deferred state for this account. Prevents one task per failed attempt.
    recovery_active: bool,
    /// Number of detached gateway teardowns currently retiring a generation for
    /// this account. Replacement reconciliation waits for this to reach zero so
    /// a teardown task that has not yet taken its snapshot cannot retire a newer
    /// generation installed by recovery.
    teardown_pending: Arc<std::sync::atomic::AtomicUsize>,
    /// Wakes a waiter when a teardown count reaches zero.
    teardown_done: Arc<tokio::sync::Notify>,
    /// Invalidation epoch for in-flight receive-start requests. A quiesce or
    /// unbind bumps it so a receive-start spawned earlier cannot install a
    /// session after the account stopped receiving.
    receive_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// Receive-start tasks that have not reported completion yet. Reclaim and
    /// eviction leave such an entry alone.
    receive_starts_pending: Arc<std::sync::atomic::AtomicUsize>,
    /// The durable account-wide logout suppression, as last read from the
    /// store.
    suppressed: bool,
    /// Whether [`Self::suppressed`] reflects the store for this entry.
    suppression_loaded: bool,
    /// A sign-in lifted the suppression in memory before its final reconcile;
    /// a rollback must put the in-memory state back. The durable flag is only
    /// cleared when the provisional session is first used, so a rollback never
    /// has to write it back and a restart stays signed out.
    suppression_restore_pending: bool,
}

/// How long a request waits for its detached mutation to complete.
const MUTATION_WAIT: Duration = Duration::from_secs(5);
/// Bounded reconciliation attempts before the failure is surfaced.
const RECONCILE_MAX_ATTEMPTS: u32 = 10;
/// First reconciliation backoff.
const RECONCILE_BACKOFF: Duration = Duration::from_millis(20);
/// Cap on the reconciliation backoff.
const RECONCILE_MAX_BACKOFF: Duration = Duration::from_millis(200);
/// Attempts after which a slow reconciliation is logged at warning level.
const RECONCILE_FAST_ATTEMPTS: u32 = 5;
/// Upper bound on per-account coordinator entries kept in memory.
const MAX_BINDING_ACCOUNTS: usize = 4096;
/// Upper bound on simultaneously running binding owner tasks.
const MAX_INFLIGHT_MUTATIONS: usize = 32;
/// How many rounds a background recovery owner attempts before leaving the
/// account gated for the next mutation.
const RECOVERY_MAX_ROUNDS: u32 = 3;
/// Pause between recovery rounds.
const RECOVERY_ROUND_BACKOFF: Duration = Duration::from_millis(250);
/// Upper bound on simultaneous recovery owner tasks.
const MAX_RECOVERY_TASKS: usize = 8;
/// How long a deferred transition may spend tearing down the stale gateway.
const QUIESCE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long recovery/mutations wait for an in-flight teardown before leaving
/// the account gated instead of starting a replacement.
const TEARDOWN_WAIT: Duration = Duration::from_secs(10);

/// Exponential backoff capped at [`RECONCILE_MAX_BACKOFF`].
fn reconcile_backoff(attempt: u32) -> Duration {
    let exponent = attempt.min(6);
    RECONCILE_BACKOFF
        .saturating_mul(1u32 << exponent)
        .min(RECONCILE_MAX_BACKOFF)
}

/// Address of the next binding-instance identity.
///
/// One process-wide counter: a binding instance is never given the same identity
/// twice, even after its coordinator entry was reclaimed and a fresh instance was
/// created for the same account.
static NEXT_BINDING_LIFECYCLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Allocates one binding-instance identity.
///
/// `None` when the counter is exhausted: the caller must then fail closed
/// instead of treating a wrapped identity as a new lifecycle.
fn next_binding_lifecycle() -> Option<u64> {
    NEXT_BINDING_LIFECYCLE
        .try_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |current| current.checked_add(1),
        )
        .ok()
}

/// Per-account coordination: one async lock serializes the whole write and
/// gateway reconciliation of a mutation, or an entire sign-in transaction.
struct AccountBinding {
    /// Never-reused identity of this binding instance.
    ///
    /// The numeric receive epoch alone is not a lifecycle identity: an entry that
    /// was reclaimed and recreated starts its epoch over, so the same number can
    /// describe two different sessions. `None` means the identity counter was
    /// exhausted, which fails the directory sync closed.
    lifecycle: Option<u64>,
    state: Arc<tokio::sync::Mutex<BindingState>>,
    /// Invalidation epoch for authorized sends. A quiesce, unbind or effective
    /// binding replacement advances it so a send authorized earlier cannot
    /// install or use a session after the change. It is a `watch` so an
    /// in-flight frame write can be cancelled race-safely.
    send_epoch: Arc<tokio::sync::watch::Sender<u64>>,
    /// Lifecycle authorization gate for this account.
    ///
    /// A send holds it for reading across the authenticated-token validation
    /// **and** the whole accepted operation (idempotency lookup, durable row,
    /// native insert or gateway dispatch). A credential sign-in and an
    /// account-wide logout take it for writing, so neither can complete between
    /// a send's validation and its dispatch. Every path takes this gate before
    /// [`Self::state`], so the lock order is consistent and cannot deadlock.
    auth: Arc<tokio::sync::RwLock<()>>,
    /// Whether a first use's durable activation committed but its in-memory
    /// application (suppression lift plus receive-path reconcile) has not.
    ///
    /// A request can be cancelled, or its reconcile can fail, between the store
    /// transaction and the work that must follow it. The session is no longer
    /// provisional at that point, so the next authentication cannot rely on the
    /// flag alone. The marker is account-level and carries no token: the work
    /// left over is "apply the account's durable sign-in state", which any later
    /// authorized request of that account can drive. It is re-validated against
    /// the durable suppression under the lifecycle write gate, so a logout that
    /// committed in between keeps the account signed out instead of being
    /// undone by a stale first use.
    reconcile_required: std::sync::atomic::AtomicBool,
}

impl Default for AccountBinding {
    fn default() -> Self {
        Self {
            lifecycle: next_binding_lifecycle(),
            state: Arc::new(tokio::sync::Mutex::new(BindingState::default())),
            send_epoch: Arc::new(tokio::sync::watch::channel(0).0),
            auth: Arc::new(tokio::sync::RwLock::new(())),
            reconcile_required: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// Runs one account's binding mutations and reconciles the gateway as part of
/// the same locked operation.
///
/// A bind or unbind is executed by a detached task ([`run_bind`],
/// [`run_unbind`]) that the request merely awaits: the task owns the write and
/// the reconciliation from before the commit begins, so dropping the request
/// cannot leave a half-applied mutation. No revision is announced before the
/// store changes, so an unchanged/no-op or failed write never triggers a
/// retirement. Sign-in keeps its own request-owned lock and uses
/// [`spawn_rollback_watchdog`] as the cancellation-independent completion owner
/// of its temporary binding.
///
/// The tasks capture only the account id and the already-derived binding
/// material; no cleartext password enters them, and each touches only its own
/// account.
struct BindingCoordinator {
    store: Arc<dyn Store>,
    gateway: Arc<dyn LegacyGateway>,
    /// Event broadcast used to tell revoked WebSocket clients that their
    /// account was signed out.
    events: broadcast::Sender<ServerEvent>,
    accounts: std::sync::Mutex<HashMap<String, Arc<AccountBinding>>>,
    /// Bounds simultaneously running owner tasks (bind/unbind/sign-in/watchdog).
    inflight: Arc<tokio::sync::Semaphore>,
    /// Bounds the background recovery tasks that retry a deferred reconcile
    /// without waiting for an unrelated mutation.
    recovery: Arc<tokio::sync::Semaphore>,
    /// In-memory directory sync coordination: one active sync per account, the
    /// coalescing cooldown and the `syncing` status overlay.
    directory: DirectorySyncCoordinator,
    /// Whether this coordinator belongs to the development-only mock, which has
    /// no durable legacy binding for its synthetic directory source.
    #[cfg(feature = "dev-mock")]
    dev_mock_directory: std::sync::atomic::AtomicBool,
    /// Test-only pause after a sign-in's durable suppression clear committed,
    /// before the owner hands the commit to the caller.
    #[cfg(test)]
    commit_handoff_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
    /// Test-only pause after a session's durable activation, while the account's
    /// lifecycle write gate is held.
    #[cfg(test)]
    activation_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
    /// Test-only pause after authentication and before a send takes the
    /// lifecycle authorization gate.
    #[cfg(test)]
    send_authorization_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
    /// Test-only pause inside a send's authorization, after the token check.
    #[cfg(test)]
    send_gate_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
    /// Test-only pause inside a directory commit, after revalidation and while
    /// the account's lifecycle gates are held.
    #[cfg(test)]
    directory_commit_pause: std::sync::Mutex<Option<Arc<HandoffPause>>>,
}

impl BindingCoordinator {
    /// Reserves a slot for one owner task, or reports explicit overload.
    ///
    /// Called **before** spawning, so a burst cannot create unbounded tasks.
    fn try_reserve(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
        Arc::clone(&self.inflight).try_acquire_owned().map_err(|_| {
            ApiError::CapacityExceeded(
                "legacy binding coordination is busy; retry shortly".to_string(),
            )
        })
    }

    /// Test-only: install a pause after a sign-in's reconcile, before the
    /// commit handoff.
    #[cfg(test)]
    fn set_commit_handoff_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .commit_handoff_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: pause after the binding reconcile, before the commit handoff.
    ///
    /// One-shot: the installed pause is consumed by the first commit it sees, so
    /// a later sign-in in the same test does not block on a signal the test will
    /// never send.
    #[cfg(test)]
    async fn pause_before_commit_handoff(&self) {
        let pause = self
            .commit_handoff_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Test-only: install a pause after a session's durable activation.
    #[cfg(test)]
    fn set_activation_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .activation_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: pause after the durable activation, still holding the
    /// account's lifecycle write gate and before the receive path is
    /// reconciled.
    ///
    /// One-shot, so one installed pause covers exactly one activation.
    #[cfg(test)]
    async fn pause_after_activation(&self) {
        let pause = self
            .activation_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Test-only: install a pause after authentication, before a send takes the
    /// lifecycle authorization gate.
    #[cfg(test)]
    fn set_send_authorization_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .send_authorization_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: pause after authentication, before the send gate.
    ///
    /// One-shot, so one installed pause covers exactly one send.
    #[cfg(test)]
    async fn pause_before_send_gate(&self) {
        let pause = self
            .send_authorization_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Test-only: install a pause inside a send, after its token check.
    #[cfg(test)]
    fn set_send_gate_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .send_gate_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: install a pause inside a directory commit, after revalidation.
    #[cfg(test)]
    fn set_directory_commit_pause_for_test(&self, pause: Arc<HandoffPause>) {
        *self
            .directory_commit_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pause);
    }

    /// Test-only: pause inside a directory commit, after revalidation and while
    /// the account's lifecycle gates are held.
    ///
    /// One-shot, so one installed pause covers exactly one commit.
    #[cfg(test)]
    async fn pause_before_directory_write(&self) {
        let pause = self
            .directory_commit_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Test-only: pause inside the send authorization, after the token check and
    /// before the idempotency lookup and dispatch.
    ///
    /// One-shot, so one installed pause covers exactly one send.
    #[cfg(test)]
    async fn pause_after_send_check(&self) {
        let pause = self
            .send_gate_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    /// Looks up or creates one account's coordination entry.
    ///
    /// At the hard cap it evicts only an entry that no other holder references
    /// (`Arc::strong_count == 1` under the map lock, so no request or task can
    /// be using it) and that has no unresolved state. If no such entry exists it
    /// reports explicit overload instead of growing the map or splitting a lock.
    fn account(&self, account: &str) -> Result<Arc<AccountBinding>, ApiError> {
        let mut accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = accounts.get(account) {
            return Ok(Arc::clone(existing));
        }
        if accounts.len() >= MAX_BINDING_ACCOUNTS {
            let evict = accounts.iter().find_map(|(key, value)| {
                if Arc::strong_count(value) != 1 || Self::reconcile_required_entry(value) {
                    return None;
                }
                let guard = value.state.try_lock().ok()?;
                if guard.pending_rollback.is_none()
                    && !guard.reconcile_deferred
                    && !guard.transaction_active
                    && !guard.recovery_active
                    && guard
                        .teardown_pending
                        .load(std::sync::atomic::Ordering::Acquire)
                        == 0
                    && guard
                        .receive_starts_pending
                        .load(std::sync::atomic::Ordering::Acquire)
                        == 0
                {
                    Some(key.clone())
                } else {
                    None
                }
            });
            match evict {
                Some(key) => {
                    accounts.remove(&key);
                }
                None => {
                    return Err(ApiError::CapacityExceeded(
                        "legacy binding coordinator is at capacity; retry shortly".to_string(),
                    ));
                }
            }
        }
        Ok(Arc::clone(accounts.entry(account.to_string()).or_default()))
    }

    /// Drops an idle account entry once no other holder references it, so the
    /// map does not grow with every account ever touched.
    fn reclaim(&self, account: &str, binding: &Arc<AccountBinding>) {
        let mut accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let removable = {
            let Some(entry) = accounts.get(account) else {
                return;
            };
            // `binding` plus the map entry: any request clone raises the count.
            if !Arc::ptr_eq(entry, binding) || Arc::strong_count(binding) != 2 {
                false
            } else if Self::reconcile_required_entry(entry) {
                // An unresolved first use: dropping the entry would lose the
                // only record that its receive path still has to be reconciled.
                false
            } else {
                match entry.state.try_lock() {
                    Ok(guard) => {
                        guard.pending_rollback.is_none()
                            && !guard.reconcile_deferred
                            && !guard.transaction_active
                            && !guard.recovery_active
                            && guard
                                .teardown_pending
                                .load(std::sync::atomic::Ordering::Acquire)
                                == 0
                            && guard
                                .receive_starts_pending
                                .load(std::sync::atomic::Ordering::Acquire)
                                == 0
                    }
                    Err(_) => false,
                }
            }
        };
        if removable {
            accounts.remove(account);
        }
    }

    /// Whether the account's gateway is known to be un-reconciled, without
    /// creating a coordinator entry.
    async fn reconcile_deferred(&self, account: &str) -> bool {
        let binding = {
            let accounts = self
                .accounts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            accounts.get(account).cloned()
        };
        match binding {
            Some(binding) => {
                Arc::clone(&binding.state)
                    .lock_owned()
                    .await
                    .reconcile_deferred
            }
            None => false,
        }
    }

    async fn lock(
        &self,
        account: &str,
    ) -> Result<
        (
            Arc<AccountBinding>,
            tokio::sync::OwnedMutexGuard<BindingState>,
        ),
        ApiError,
    > {
        let binding = self.account(account)?;
        let guard = self.lock_held(account, &binding).await?;
        Ok((binding, guard))
    }

    /// [`Self::lock`] for a caller that already holds the account's entry, so
    /// the authorization guard it took and the state lock name the same entry.
    async fn lock_held(
        &self,
        account: &str,
        binding: &Arc<AccountBinding>,
    ) -> Result<tokio::sync::OwnedMutexGuard<BindingState>, ApiError> {
        let mut guard = Arc::clone(&binding.state).lock_owned().await;
        if !guard.suppression_loaded {
            // A first access after restart has no cached suppression, and the
            // durable flag is what decides whether a reconnect is allowed.
            if let Err(error) = self.refresh_suppression(account, &mut guard).await {
                drop(guard);
                self.reclaim(account, binding);
                return Err(error.into());
            }
        }
        Ok(guard)
    }

    /// Takes the account's lifecycle authorization gate for reading.
    ///
    /// The returned entry clone keeps the gate (and its identity) alive while
    /// the guard is held, so a reclaim or eviction cannot replace it with a
    /// fresh gate a concurrent writer would not see.
    async fn auth_read(
        &self,
        account: &str,
    ) -> Result<(Arc<AccountBinding>, tokio::sync::OwnedRwLockReadGuard<()>), ApiError> {
        let binding = self.account(account)?;
        let guard = Arc::clone(&binding.auth).read_owned().await;
        Ok((binding, guard))
    }

    /// Takes the account's lifecycle authorization gate for writing.
    ///
    /// A sign-in and a logout hold this for their whole transaction, so no send
    /// can validate its token before the change and dispatch after it.
    async fn auth_write(
        &self,
        account: &str,
    ) -> Result<(Arc<AccountBinding>, tokio::sync::OwnedRwLockWriteGuard<()>), ApiError> {
        let binding = self.account(account)?;
        let guard = Arc::clone(&binding.auth).write_owned().await;
        Ok((binding, guard))
    }

    /// Activates a provisional sign-in session on its first use.
    ///
    /// The durable activation (which also clears `session_suppressed`), the
    /// in-memory suppression lift and the receive-path reconcile run as one
    /// serialized step under the account's lifecycle authorization gate taken
    /// for writing and then the account lock — the same gates, in the same
    /// order, that a credential sign-in and an account-wide logout take. A
    /// logout therefore cannot commit between the activation and the receive
    /// start it must perform, and an activation that started before a later
    /// logout cannot clear the suppression that logout wrote.
    ///
    /// Nothing takes this path while already holding the gate: authentication
    /// happens in the extractor, before any handler, so a send's read gate and
    /// this write gate never nest.
    async fn activate_session(
        self: &Arc<Self>,
        account: &str,
        digest: &TokenDigest,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let (auth_binding, auth) = self.auth_write(account).await?;
        // Set before the durable write: a cancellation after the commit then
        // leaves a marker the next authorized request can act on. The store
        // call is idempotent for a live session, so re-running it is safe.
        auth_binding
            .reconcile_required
            .store(true, std::sync::atomic::Ordering::Release);
        let outcome = match self.store.consume_provisional_session(digest, now).await {
            Ok(true) => {
                // Test seam: durably activated, the caller has not been told.
                #[cfg(test)]
                self.pause_after_activation().await;
                self.apply_activated_state(account, &auth_binding).await
            }
            // Unknown, expired or revoked: nothing is usable here. The marker is
            // deliberately left as it was, so an earlier unresolved first use is
            // not forgotten because this attempt failed.
            Ok(false) => Err(ApiError::Unauthorized),
            Err(error) => Err(error.into()),
        };
        drop(auth);
        self.reclaim(account, &auth_binding);
        outcome
    }

    /// Whether this account has an unresolved first use.
    ///
    /// A read-only map lookup: normal requests take this path on every
    /// authenticated call, so it must neither create an entry nor reconcile.
    fn reconcile_required(&self, account: &str) -> bool {
        let accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        accounts
            .get(account)
            .is_some_and(|binding| Self::reconcile_required_entry(binding))
    }

    /// [`Self::reconcile_required`] for an entry the caller already holds.
    fn reconcile_required_entry(binding: &AccountBinding) -> bool {
        binding
            .reconcile_required
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Applies the account's durable sign-in state to memory and the gateway.
    ///
    /// Runs under the lifecycle write gate. The durable suppression is read
    /// again instead of being assumed: a logout that committed after a
    /// cancelled first use keeps the account signed out, while a commit that was
    /// never applied still has to clear the suppression and start the receive
    /// path a stale logout quiesced. A failed reconcile keeps the marker so the
    /// next authorized request retries.
    async fn apply_activated_state(
        self: &Arc<Self>,
        account: &str,
        binding: &Arc<AccountBinding>,
    ) -> Result<(), ApiError> {
        let mut state = Arc::clone(&binding.state).lock_owned().await;
        let previously_suppressed = state.suppressed;
        let result = async {
            self.refresh_suppression(account, &mut state)
                .await
                .map_err(ApiError::from)?;
            if state.suppressed {
                // The account is durably signed out: nothing may start
                // receiving. A logout of ours already tore the gateway down;
                // only an in-memory lift that was never reconciled is closed
                // here.
                if !previously_suppressed {
                    self.quiesce(account, &mut state).await;
                }
                Ok(())
            } else {
                state.suppression_restore_pending = false;
                self.reconcile_locked(account, &mut state).await
            }
        }
        .await;
        let (epoch, suppressed) = (
            state
                .receive_epoch
                .load(std::sync::atomic::Ordering::Acquire),
            state.suppressed,
        );
        drop(state);
        if result.is_ok() {
            binding
                .reconcile_required
                .store(false, std::sync::atomic::Ordering::Release);
        }
        if result.is_ok() && !suppressed {
            // The account's first use after a real credential login is the one
            // trigger: the token is consumed and the receive path is running, so
            // the directory sync may use the live session. The epoch keeps a
            // late task from writing after a logout or re-bind.
            self.spawn_directory_sync(account, Arc::clone(binding), epoch);
        }
        result
    }

    /// Starts one directory sync for the account, coalescing with a running
    /// attempt or the cooldown.
    ///
    /// The account's lifecycle epoch and its in-memory suppression flag are
    /// captured under the account lock; a signed-out account starts nothing.
    async fn start_directory_sync(self: &Arc<Self>, account: &str) -> Result<(), ApiError> {
        let binding = self.account(account)?;
        let (epoch, suppressed) = {
            let state = binding.state.lock().await;
            (
                state
                    .receive_epoch
                    .load(std::sync::atomic::Ordering::Acquire),
                state.suppressed,
            )
        };
        if suppressed {
            return Ok(());
        }
        self.spawn_directory_sync(account, binding, epoch);
        Ok(())
    }

    /// Spawns one detached sync bound to the account's current lifecycle.
    ///
    /// The binding and its activation epoch are the revalidation token: a sync
    /// that finishes after a logout, a quiesce or a re-bind never writes. The
    /// coordinator keys the attempt by a never-reused lifecycle identity, so a
    /// numeric epoch that starts over on a recreated binding is still a new
    /// lifecycle. One wire transfer runs per account, so a newer lifecycle that
    /// arrives while an older transfer is in flight is queued and started when
    /// that transfer releases it; an older candidate is refused, never queued.
    fn spawn_directory_sync(
        self: &Arc<Self>,
        account: &str,
        binding: Arc<AccountBinding>,
        epoch: u64,
    ) {
        let Some(lifecycle) = binding
            .lifecycle
            .map(|id| DirectoryLifecycle { binding: id, epoch })
        else {
            // The identity counter is exhausted: refuse the sync rather than let
            // a reused number stand in for a lifecycle.
            tracing::warn!(
                account,
                "directory sync lifecycle identity exhausted; refusing to start"
            );
            return;
        };
        match self
            .directory
            .begin(account, lifecycle, Arc::clone(&binding))
        {
            DirectoryBegin::Claimed => {}
            // The running attempt hands the queued lifecycle over when it ends,
            // so a sign-out followed by a sign-in still syncs.
            DirectoryBegin::Queued | DirectoryBegin::Coalesced => return,
        }
        let this = Arc::clone(self);
        let account_owned = account.to_string();
        tokio::spawn(async move {
            this.run_directory_sync(account_owned, binding, lifecycle)
                .await;
        });
    }

    /// How long one automatic sync waits for the account's live connection.
    ///
    /// The first use of a signed-in session starts the sync before the receive
    /// path is necessarily connected, so the sync waits a bounded time for it
    /// instead of silently doing nothing.
    const DIRECTORY_CONNECT_WAIT: Duration = Duration::from_secs(30);
    /// Poll interval while waiting for the live connection.
    const DIRECTORY_CONNECT_POLL: Duration = Duration::from_millis(50);

    /// Runs one directory sync and commits it only under the account lifecycle.
    ///
    /// The download needs the account's live session, which the first-use
    /// trigger may not have installed yet, so the wait is bounded and
    /// lifecycle-revalidated. A commit that finds the account signed out, re-bound
    /// or replaced writes nothing and announces nothing; one that records a
    /// success or a failure announces the change only after the `syncing`
    /// overlay is cleared, so a client never observes a finished attempt as
    /// still running. Releasing the wire starts an attempt that was waiting for
    /// this one, so a newer lifecycle is never left without its sync.
    async fn run_directory_sync(
        self: Arc<Self>,
        account: String,
        binding: Arc<AccountBinding>,
        lifecycle: DirectoryLifecycle,
    ) {
        let epoch = lifecycle.epoch;
        let deadline = tokio::time::Instant::now() + Self::DIRECTORY_CONNECT_WAIT;
        let download = loop {
            if !self.directory_lifecycle_current(&binding, epoch).await {
                self.release_directory_sync(&account, lifecycle).await;
                return;
            }
            if self.gateway.is_connected(&account).await {
                break Some(self.gateway.directory_download(&account).await);
            }
            if tokio::time::Instant::now() >= deadline {
                break None;
            }
            tokio::time::sleep(Self::DIRECTORY_CONNECT_POLL).await;
        };

        let wrote = self
            .commit_directory_sync(&account, &binding, epoch, download)
            .await;
        // The overlay is cleared before any announcement, so the client that
        // refetches the status sees the final state, not `syncing`.
        self.release_directory_sync(&account, lifecycle).await;
        if wrote {
            let _ = self
                .events
                .send(ServerEvent::DirectoryChanged(account.clone()));
        }
    }

    /// Ends this attempt and starts the lifecycle that waited for the wire.
    async fn release_directory_sync(
        self: &Arc<Self>,
        account: &str,
        lifecycle: DirectoryLifecycle,
    ) {
        let DirectoryRelease::Released(Some(queued)) = self.directory.finish(account, lifecycle)
        else {
            return;
        };
        self.spawn_directory_sync(account, queued.binding, queued.lifecycle.epoch);
    }

    /// Whether the account is still the one this sync was started for.
    ///
    /// This is the cheap in-memory half of the revalidation: the durable checks
    /// run once, under the commit's lifecycle gates.
    async fn directory_lifecycle_current(&self, binding: &Arc<AccountBinding>, epoch: u64) -> bool {
        let state = binding.state.lock().await;
        state
            .receive_epoch
            .load(std::sync::atomic::Ordering::Acquire)
            == epoch
            && !state.suppressed
    }

    /// Whether the account still holds a durable legacy binding.
    async fn account_is_bound(&self, account: &str) -> bool {
        matches!(
            self.store.legacy_binding_and_config(account).await,
            Ok(Some(_))
        ) && !self
            .store
            .is_session_suppressed(account)
            .await
            .unwrap_or(true)
    }

    /// Whether this account may commit a directory snapshot.
    ///
    /// A production account needs a durable legacy binding and must not be
    /// signed out. The dev mock has no binding, so a synthetic account joins the
    /// same commit gate only when this process is really the mock and the
    /// account is not durably suppressed. Every lifecycle/epoch check still runs
    /// before this call, and no mock path is compiled into a production build.
    async fn directory_source_available(&self, account: &str) -> bool {
        #[cfg(feature = "dev-mock")]
        if self
            .dev_mock_directory
            .load(std::sync::atomic::Ordering::Acquire)
            && crate::dev_mock::is_dev_account(account)
        {
            return !self
                .store
                .is_session_suppressed(account)
                .await
                .unwrap_or(true);
        }
        self.account_is_bound(account).await
    }

    /// Stores one download result and reports whether anything was written.
    ///
    /// The revalidation and every write run under the same account lifecycle
    /// serialization: the read half of the account's authorization gate (which
    /// a credential sign-in and an account-wide logout take for writing) and the
    /// account lock, in the canonical gate order. A logout therefore cannot
    /// commit between the validation and the writes, and a late task never
    /// writes a snapshot or a status for an account it no longer represents.
    /// Nothing is written when the attempt is unavailable: the caller records an
    /// explicit failure instead.
    async fn commit_directory_sync(
        &self,
        account: &str,
        binding: &Arc<AccountBinding>,
        epoch: u64,
        download: Option<Result<DirectoryDownload, DirectorySyncError>>,
    ) -> bool {
        let _auth = Arc::clone(&binding.auth).read_owned().await;
        let state = Arc::clone(&binding.state).lock_owned().await;
        let lifecycle_current = state
            .receive_epoch
            .load(std::sync::atomic::Ordering::Acquire)
            == epoch
            && !state.suppressed;
        if !lifecycle_current || !self.directory_source_available(account).await {
            return false;
        }
        #[cfg(test)]
        self.pause_before_directory_write().await;

        let now = OffsetDateTime::now_utc();
        match download {
            Some(Ok(DirectoryDownload {
                snapshot,
                metadata: _,
            })) => match self.store.replace_directory(account, &snapshot, now).await {
                Ok(()) => true,
                Err(error) => {
                    tracing::warn!(%error, "directory snapshot could not be stored");
                    self.store
                        .record_directory_failure(account, DirectoryFailureCode::Storage, now)
                        .await
                        .is_ok()
                }
            },
            Some(Err(error)) => self
                .store
                .record_directory_failure(account, directory_failure_code(error), now)
                .await
                .is_ok(),
            // The bounded wait expired without a live connection: that is an
            // explicit failure, never a silent no-op that would hide itself
            // behind the `syncing` overlay.
            None => self
                .store
                .record_directory_failure(account, DirectoryFailureCode::Transport, now)
                .await
                .is_ok(),
        }
    }

    /// Re-reads the durable suppression into `state`, replacing the cached one.
    async fn refresh_suppression(
        &self,
        account: &str,
        state: &mut BindingState,
    ) -> Result<(), StoreError> {
        state.suppressed = self.store.is_session_suppressed(account).await?;
        state.suppression_loaded = true;
        Ok(())
    }

    /// Restores a rollback a dropped sign-in left behind without announcing a
    /// separate revision; the caller reconciles afterwards. Returns whether a
    /// write happened.
    async fn resolve_rollback_locked(
        &self,
        account: &str,
        state: &mut BindingState,
    ) -> Result<bool, StoreError> {
        let Some(previous) = state.pending_rollback.clone() else {
            return Ok(false);
        };
        let now = OffsetDateTime::now_utc();
        // Restoring a different binding makes it visible in the store; retire
        // sends authorized under the temporary binding first.
        self.bump_send_epoch(account);
        let result = match previous {
            (Some(config), Some(binding)) => {
                self.store.bind_legacy(account, binding, config, now).await
            }
            (Some(config), None) => match self.store.clear_legacy_binding(account).await {
                Ok(_) => self.store.set_legacy_config(account, config, now).await,
                Err(error) => Err(error),
            },
            (None, _) => self.store.unbind_legacy(account).await.map(|_| ()),
        };
        result?;
        state.pending_rollback = None;
        Ok(true)
    }

    /// Brings the gateway to the stored binding.
    ///
    /// Skips every gateway call when the store still matches what was last
    /// reconciled, so a no-op or uncommitted write cannot retire a generation.
    /// Retries a transient store read a bounded number of times, then records
    /// `reconcile_deferred`, quiesces the gateway (so no stale inbound keeps
    /// running against a binding we cannot confirm) and schedules a bounded
    /// recovery owner.
    async fn reconcile_locked(
        self: &Arc<Self>,
        account: &str,
        state: &mut BindingState,
    ) -> Result<(), ApiError> {
        // Never install/restart a replacement while a detached teardown for
        // this account is still running: the teardown could not yet have taken
        // its generation snapshot and would retire the replacement. If the
        // teardown does not finish in the bound, remain gated instead.
        if !self.await_teardown(state).await {
            state.reconcile_deferred = true;
            tracing::error!(
                account = %account,
                "a gateway teardown is still pending; reconciliation stays deferred"
            );
            self.schedule_recovery_locked(account, state);
            return Err(ApiError::Internal);
        }
        let result = self.reconcile_attempts(account, state).await;
        if result.is_err() {
            self.schedule_recovery_locked(account, state);
        }
        result
    }

    /// Spawns an epoch-gated receive-start under the account lock.
    ///
    /// The gate binds the start to the epoch read here, so any later quiesce or
    /// unbind invalidates it. It is used both by reconciliation and by the
    /// identical-bind fast path, so neither can install a session after the
    /// account was told to stop receiving.
    fn start_receiving_locked(&self, account: &str, state: &BindingState) {
        // An account-wide logout blocks every reconnect, including one that a
        // recovery or a failed sign-in rollback would otherwise start. Only a
        // successful credential sign-in clears the durable suppression and
        // starts receiving again.
        if state.suppressed {
            return;
        }
        let epoch = Arc::clone(&state.receive_epoch);
        let expected = epoch.load(std::sync::atomic::Ordering::Acquire);
        let pending = Arc::clone(&state.receive_starts_pending);
        pending.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let gate =
            ReceiveGate::new(move || epoch.load(std::sync::atomic::Ordering::Acquire) == expected)
                .with_completion(move || {
                    pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                });
        self.gateway.start_receiving_gated(account, gate);
    }

    /// Builds the send authorization gate for `account`.
    ///
    /// The gate is tied to the epoch read while the account lock is held, so a
    /// later quiesce or unbind invalidates it. Building it before the deferred
    /// read means a quiesce that runs between the two still fails the send.
    async fn session_gate(&self, account: &str) -> Result<SessionGate, ApiError> {
        let binding = self.account(account)?;
        let epoch_rx = binding.send_epoch.subscribe();
        let expected = *epoch_rx.borrow();
        let epoch = Arc::clone(&binding.send_epoch);
        // Holding the entry keeps reclaim/eviction from removing it (and its
        // epoch) while a send may still be paused before use. The watch lets an
        // in-flight frame write be cancelled race-safely.
        Ok(SessionGate::watched(
            move || {
                let _held = &binding;
                *epoch.borrow() == expected
            },
            epoch_rx,
            expected,
        ))
    }

    /// Advances the send epoch so any authorization issued before this point
    /// fails closed, and wakes any in-flight write that is waiting on it.
    fn bump_send_epoch(&self, account: &str) {
        if let Ok(binding) = self.account(account) {
            binding
                .send_epoch
                .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        }
    }

    /// The bounded read/apply loop behind [`BindingCoordinator::reconcile_locked`].
    async fn reconcile_attempts(
        &self,
        account: &str,
        state: &mut BindingState,
    ) -> Result<(), ApiError> {
        for attempt in 0..RECONCILE_MAX_ATTEMPTS {
            let snapshot = match self.store.legacy_binding_and_config(account).await {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    tracing::warn!(
                        %error,
                        attempt,
                        "legacy binding reconciliation could not read the stored binding; retrying"
                    );
                    if attempt == RECONCILE_FAST_ATTEMPTS {
                        tracing::warn!(
                            account = %account,
                            "legacy binding reconciliation is still pending after repeated transient failures"
                        );
                    }
                    tokio::time::sleep(reconcile_backoff(attempt)).await;
                    continue;
                }
            };
            if state.reconciled && state.last == snapshot {
                state.reconcile_deferred = false;
                return Ok(());
            }
            match &snapshot {
                Some((_config, _binding)) => {
                    // The send epoch is advanced by the mutation that made this
                    // binding visible, before its store write. Reconciling the
                    // same snapshot again (recovery) must not invalidate anew.
                    if state.suppressed {
                        // A signed-out account keeps its stored binding but must
                        // not hold or re-establish a legacy session.
                        self.gateway.disconnect(account).await;
                    } else {
                        self.gateway.disconnect_stale(account).await;
                        self.start_receiving_locked(account, state);
                    }
                }
                None => {
                    state
                        .receive_epoch
                        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    // The unbind that removed the binding advanced the send
                    // epoch before its store write.
                    self.gateway.disconnect(account).await;
                }
            }
            state.last = snapshot;
            state.reconciled = true;
            state.reconcile_deferred = false;
            return Ok(());
        }
        state.reconcile_deferred = true;
        tracing::error!(
            account = %account,
            "legacy binding reconciliation deferred after bounded retries; a bounded recovery owner retries it"
        );
        self.quiesce(account, state).await;
        Err(ApiError::Internal)
    }

    /// Stops inbound delivery and tears down the live gateway session for an
    /// account whose binding could not be confirmed.
    ///
    /// The teardown runs in its own task: a slow runner/actor/image pump must
    /// finish retiring **this** generation even if the awaiting transition
    /// times out or its caller is cancelled. Dropping the `JoinHandle` detaches
    /// the task, it does not abort the teardown.
    async fn quiesce(&self, account: &str, state: &mut BindingState) {
        // The gateway is about to stop receiving. Mark the reconcile as not
        // applied, so a recovery that reads the *same* stored snapshot still
        // restarts the receive path instead of clearing the gate over a
        // quiesced gateway.
        state.reconciled = false;
        // Invalidate any receive-start spawned before this teardown, so a start
        // that only runs later cannot install a session after we stopped.
        state
            .receive_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        // Also invalidate sends authorized before this teardown, so none can
        // install or use a session after the account stopped.
        self.bump_send_epoch(account);
        state
            .teardown_pending
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let completion = TeardownCompletion {
            pending: Arc::clone(&state.teardown_pending),
            done: Arc::clone(&state.teardown_done),
        };
        let gateway = Arc::clone(&self.gateway);
        let account_owned = account.to_string();
        let teardown = tokio::spawn(async move {
            let _completion = completion;
            gateway.disconnect(&account_owned).await;
        });
        if tokio::time::timeout(QUIESCE_TIMEOUT, teardown)
            .await
            .is_err()
        {
            tracing::warn!(
                account = %account,
                "gateway teardown is still running; it continues detached so the retiring generation finishes"
            );
        }
    }

    /// Waits (bounded) until every detached teardown for this account finished.
    ///
    /// Replacement reconciliation and clearing the deferred gate both require
    /// this barrier: a teardown task that has not yet taken its generation
    /// snapshot could otherwise retire a replacement installed by recovery.
    async fn await_teardown(&self, state: &BindingState) -> bool {
        let wait = async {
            loop {
                let notified = state.teardown_done.notified();
                if state
                    .teardown_pending
                    .load(std::sync::atomic::Ordering::Acquire)
                    == 0
                {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(TEARDOWN_WAIT, wait).await.is_ok()
    }

    /// Deletes the session of a sign-in the client never consumed and restores
    /// prior enrollment.
    ///
    /// Called with the account lock held, either by the drop guard of a request
    /// cancelled before the handoff or by the owner when the caller leaves
    /// before consuming the commit. The row is provisional, so a failed delete
    /// leaves a token that authenticates nothing and does not count as a live
    /// session; it disappears with the next expiry purge. After deleting this
    /// attempt's token it checks for any remaining live session: a later sign-in
    /// inserts its session before activating, so a remaining session means the
    /// enrollment belongs to that newer attempt and is left alone.
    async fn delete_unconsumed_session(
        &self,
        account: &str,
        digest: TokenDigest,
        prior_enrolled: bool,
    ) {
        if let Err(error) = self.store.delete_session(&digest).await {
            tracing::error!(%error, "could not delete a sign-in session the client never consumed");
        }
        if !prior_enrolled
            && let Ok(false) = self
                .store
                .session_exists_for_user(account, OffsetDateTime::now_utc())
                .await
            && let Err(error) = self
                .store
                .clear_enrolled(account, OffsetDateTime::now_utc())
                .await
        {
            tracing::error!(%error, "could not restore enrollment after an uncommitted sign-in");
        }
    }

    /// Compensation for a sign-in cancelled before its handoff: takes the
    /// account lock and deletes the token.
    async fn compensate_session(
        self: &Arc<Self>,
        binding: &Arc<AccountBinding>,
        account: &str,
        digest: TokenDigest,
        prior_enrolled: bool,
    ) {
        // Lock the exact entry this attempt used, which the guard keeps alive.
        let state = Arc::clone(&binding.state).lock_owned().await;
        self.delete_unconsumed_session(account, digest, prior_enrolled)
            .await;
        drop(state);
        self.reclaim(account, binding);
    }

    /// Starts one bounded recovery owner for this deferral episode.
    ///
    /// The account lock is already held, so the spawned task waits for the
    /// caller to finish without interleaving. A missing slot is not an error:
    /// the account stays explicitly gated and the next mutation retries.
    fn schedule_recovery_locked(self: &Arc<Self>, account: &str, state: &mut BindingState) {
        if state.recovery_active {
            return;
        }
        let Ok(permit) = Arc::clone(&self.recovery).try_acquire_owned() else {
            tracing::warn!(
                account = %account,
                "no recovery owner slot is free; leaving reconciliation gated for the next mutation"
            );
            return;
        };
        state.recovery_active = true;
        let coordinator = Arc::clone(self);
        let account = account.to_string();
        tokio::spawn(async move {
            let _permit = permit;
            coordinator.recover_deferred(account).await;
        });
    }

    /// Retries a deferred reconcile in bounded rounds, independent of any
    /// unrelated mutation, then leaves the gate on if it still cannot recover.
    async fn recover_deferred(self: Arc<Self>, account: String) {
        for round in 0..RECOVERY_MAX_ROUNDS {
            if round > 0 {
                tokio::time::sleep(RECOVERY_ROUND_BACKOFF).await;
            }
            let Ok((binding, mut state)) = self.lock(&account).await else {
                return;
            };
            if !state.reconcile_deferred {
                state.recovery_active = false;
                drop(state);
                self.reclaim(&account, &binding);
                return;
            }
            if !self.await_teardown(&state).await {
                tracing::warn!(
                    account = %account,
                    "recovery is waiting for a pending gateway teardown; retrying"
                );
                state.reconcile_deferred = true;
                drop(state);
                continue;
            }
            if state.pending_rollback.is_some()
                && let Err(error) = self.resolve_rollback_locked(&account, &mut state).await
            {
                tracing::warn!(%error, "recovery could not restore the prior binding; retrying");
                state.reconcile_deferred = true;
                drop(state);
                continue;
            }
            let _ = self.reconcile_attempts(&account, &mut state).await;
            if !state.reconcile_deferred {
                state.recovery_active = false;
                drop(state);
                self.reclaim(&account, &binding);
                return;
            }
            drop(state);
        }
        if let Ok((binding, mut state)) = self.lock(&account).await {
            // Exhausted this episode. The state stays deferred and gated; a
            // later mutation may schedule a fresh bounded episode.
            state.recovery_active = false;
            drop(state);
            self.reclaim(&account, &binding);
        }
    }

    /// Writes a bind if it changes the stored binding; returns whether it did.
    ///
    /// It performs no gateway call: the caller reconciles only when this returns
    /// `true`, so a no-op write never retires a generation.
    async fn bind_locked(
        &self,
        account: &str,
        host: &str,
        port: u16,
        rtx_account: &str,
        digests: &CredentialDigests,
    ) -> Result<bool, ApiError> {
        let (existing_config, existing_binding) =
            match self.store.legacy_binding_and_config(account).await? {
                Some((config, binding)) => (Some(config), binding),
                None => (None, None),
            };
        let binding = match existing_config.as_ref() {
            Some(config) if config.rtx_account == rtx_account => LegacyBinding::new(
                *digests.primary(),
                Some(*digests.secondary()),
                existing_binding.and_then(|bound| bound.opaque_dword()),
            ),
            _ => LegacyBinding::new(
                *digests.primary(),
                Some(*digests.secondary()),
                Some(allocate_opaque_dword(digests)),
            ),
        };
        if let Some(owner) = self.store.legacy_config_owner(rtx_account).await?
            && owner != account
        {
            return Err(ApiError::Conflict(
                "this RTX account is already bound to another web account".to_string(),
            ));
        }
        let config = LegacyConfig {
            rtx_host: host.to_string(),
            rtx_port: port,
            rtx_account: rtx_account.to_string(),
        };
        if existing_config.as_ref() == Some(&config) && existing_binding.as_ref() == Some(&binding)
        {
            return Ok(false);
        }
        // Retire sends authorized under the old binding *before* the new one
        // becomes visible in the store. An unchanged bind returned above, so it
        // never invalidates. A failed write only wastes one reconnect; a
        // successful one is already covered before visibility.
        self.bump_send_epoch(account);
        self.store
            .bind_legacy(account, binding, config, OffsetDateTime::now_utc())
            .await?;
        Ok(true)
    }

    /// The detached bind mutation: lock, write, reconcile, return.
    async fn run_bind(
        self: Arc<Self>,
        account: String,
        host: String,
        port: u16,
        rtx_account: String,
        digests: CredentialDigests,
    ) -> Result<(), ApiError> {
        let (binding, mut state) = self.lock(&account).await?;
        let mut dirty = match self.resolve_rollback_locked(&account, &mut state).await {
            Ok(dirty) => dirty,
            Err(error) => {
                tracing::error!(%error, "could not resolve a dropped sign-in before a bind");
                state.reconcile_deferred = true;
                drop(state);
                self.reclaim(&account, &binding);
                return Err(ApiError::Internal);
            }
        };
        match self
            .bind_locked(&account, &host, port, &rtx_account, &digests)
            .await
        {
            Ok(changed) => dirty |= changed,
            Err(error) => {
                if dirty || state.reconcile_deferred {
                    let _ = self.reconcile_locked(&account, &mut state).await;
                }
                drop(state);
                self.reclaim(&account, &binding);
                return Err(error);
            }
        }
        let result = if dirty || state.reconcile_deferred {
            self.reconcile_locked(&account, &mut state).await
        } else {
            // Same binding, nothing pending: reuse the live session/actor.
            // Still use the epoch-gated start so a later quiesce supersedes it.
            self.start_receiving_locked(&account, &state);
            Ok(())
        };
        drop(state);
        self.reclaim(&account, &binding);
        result
    }

    /// The detached unbind mutation: lock, delete, reconcile, return.
    async fn run_unbind(self: Arc<Self>, account: String) -> Result<bool, ApiError> {
        let (binding, mut state) = self.lock(&account).await?;
        let mut dirty = match self.resolve_rollback_locked(&account, &mut state).await {
            Ok(dirty) => dirty,
            Err(error) => {
                tracing::error!(%error, "could not resolve a dropped sign-in before an unbind");
                state.reconcile_deferred = true;
                drop(state);
                self.reclaim(&account, &binding);
                return Err(ApiError::Internal);
            }
        };
        // The removal makes the binding disappear from the store; retire sends
        // authorized under it before that visibility.
        self.bump_send_epoch(&account);
        let removed = match self.store.unbind_legacy(&account).await {
            Ok(removed) => removed,
            Err(error) => {
                if dirty || state.reconcile_deferred {
                    let _ = self.reconcile_locked(&account, &mut state).await;
                }
                drop(state);
                self.reclaim(&account, &binding);
                return Err(error.into());
            }
        };
        dirty |= removed;
        let result = if dirty || state.reconcile_deferred {
            self.reconcile_locked(&account, &mut state)
                .await
                .map(|()| removed)
        } else {
            Ok(removed)
        };
        drop(state);
        self.reclaim(&account, &binding);
        result
    }

    /// The detached account-wide logout mutation.
    ///
    /// It takes the account's lifecycle gate for writing before the sign-in
    /// lock, so no send can validate a token before this change and dispatch
    /// after it: a send that started earlier holds the gate for reading and
    /// completes first, and one that starts later validates against the new
    /// state. It then runs under the same per-account lock as a sign-in, so the
    /// two cannot interleave: a logout committed before a sign-in is lifted by
    /// that sign-in, and a logout committed after it revokes what it issued.
    /// The durable store call only revokes sessions that existed at `cutoff`; a
    /// session a later sign-in created survives, so a stale logout cannot
    /// defeat a later login.
    async fn run_logout(
        self: Arc<Self>,
        account: String,
        cutoff: OffsetDateTime,
    ) -> Result<AccountLogout, ApiError> {
        let (auth_binding, auth) = self.auth_write(&account).await?;
        let (binding, mut state) = self.lock(&account).await?;
        let outcome = match self
            .store
            .logout_account(&account, cutoff, OffsetDateTime::now_utc())
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                drop(state);
                drop(auth);
                self.reclaim(&account, &auth_binding);
                return Err(error.into());
            }
        };
        state.suppressed = outcome.suppressed;
        state.suppression_loaded = true;
        state.suppression_restore_pending = false;
        if outcome.suppressed {
            // The durable suppression is written first, so a send that reads it
            // is never told the account is active while this teardown runs.
            // `quiesce` then invalidates every authorization issued before it
            // and closes the live session, stopping the reconnect supervisor.
            self.quiesce(&account, &mut state).await;
            // Only this branch leaves the gateway in a settled signed-out state,
            // so only it may settle an unresolved first use. A stale logout that
            // kept a newer active session (`suppressed == false`) neither
            // quiesced nor reconciled, so clearing the marker here would lose
            // the receive recovery that newer session still needs; the next
            // authorized request re-validates and applies it instead.
            auth_binding
                .reconcile_required
                .store(false, std::sync::atomic::Ordering::Release);
        }
        // Announce whenever sessions were revoked, including a stale logout
        // that left a newer sign-in alive (`suppressed == false`): the older
        // sockets must still learn that their own tokens are gone, while the
        // newer one revalidates and stays open.
        if outcome.revoked_sessions > 0 {
            let _ = self
                .events
                .send(ServerEvent::AccessRevoked(account.clone()));
        }
        drop(state);
        drop(auth);
        self.reclaim(&account, &binding);
        Ok(outcome)
    }

    /// Restores the temporary binding, then reconciles the prior gateway state.
    ///
    /// A failed restore is recorded as deferred so it is surfaced and retried by
    /// the next mutation/query instead of being silently dropped.
    async fn rollback_and_reconcile_locked(
        self: &Arc<Self>,
        account: &str,
        state: &mut BindingState,
    ) {
        // A sign-in that lifted an account-wide logout did so only in memory:
        // the durable flag is cleared when the provisional session is first
        // used (see `AppState::consume_provisional`), so a rolled-back attempt
        // still has it set in the store and a restart stays signed out.
        // Restoring the in-memory state is therefore enough, and there is no
        // restore write that could fail.
        if state.suppression_restore_pending {
            state.suppressed = true;
            state.suppression_loaded = true;
            state.suppression_restore_pending = false;
        }
        if let Err(error) = self.resolve_rollback_locked(account, state).await {
            tracing::error!(%error, "failed to roll back a sign-in's temporary binding");
            state.reconcile_deferred = true;
            // The live gateway may still be serving the temporary binding:
            // stop it before returning so no stale inbound stays active.
            self.quiesce(account, state).await;
            self.schedule_recovery_locked(account, state);
            return;
        }
        let _ = self.reconcile_locked(account, state).await;
    }

    /// The cancellation-independent owner of a sign-in's whole temporary-bind →
    /// LOGIN → rollback transaction.
    ///
    /// It holds the account lock for the entire transaction, so a concurrent
    /// mutation cannot interleave. The temporary write is awaited to completion
    /// *before* the cancellation flag is consulted, so a delayed SQLite commit
    /// always settles before the rollback. `cancel` is set by the caller's drop
    /// guard; if it is set at any point the task restores the prior binding and
    /// gateway (tearing down any session the LOGIN established) and reports
    /// success without a web session being issued.
    #[allow(clippy::too_many_arguments)]
    async fn run_sign_in(
        self: Arc<Self>,
        account: String,
        host: String,
        port: u16,
        digests: CredentialDigests,
        cancel: Arc<std::sync::atomic::AtomicBool>,
        ready: tokio::sync::oneshot::Sender<Result<SignInReady, ApiError>>,
        decision: tokio::sync::oneshot::Receiver<SignInDecision>,
        commit: tokio::sync::oneshot::Sender<Result<(), ApiError>>,
        consumed: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<(), ApiError> {
        let cancelled = || cancel.load(std::sync::atomic::Ordering::SeqCst);
        // Hold the lifecycle gate for the whole transaction so no send can
        // validate a token before this sign-in and dispatch after it. It is
        // taken before the account lock, matching the send path's order.
        let (_auth_binding, auth) = self.auth_write(&account).await?;
        let (binding, mut state) = self.lock(&account).await?;

        if let Err(error) = self.resolve_rollback_locked(&account, &mut state).await {
            tracing::error!(%error, "could not resolve a dropped sign-in before a new attempt");
            state.reconcile_deferred = true;
            drop(state);
            self.reclaim(&account, &binding);
            return Err(ApiError::Internal);
        }
        // The caller may already be gone before the lock was taken: nothing has
        // been written, so there is nothing to roll back.
        if cancelled() {
            drop(state);
            self.reclaim(&account, &binding);
            return Ok(());
        }

        // A sign-in establishes a new live session too. Do not do that while a
        // detached teardown for this account is still pending: the teardown may
        // not yet have taken its generation snapshot and could retire the session
        // this attempt establishes. If it does not clear in the bound, stay gated.
        if !self.await_teardown(&state).await {
            tracing::error!(
                account = %account,
                "a gateway teardown is still pending; the sign-in stays gated"
            );
            state.reconcile_deferred = true;
            self.schedule_recovery_locked(&account, &mut state);
            drop(state);
            self.reclaim(&account, &binding);
            return Err(ApiError::Internal);
        }

        // Captured under the account lock, so a concurrent sign-in cannot
        // change it between this read and the session write.
        let prior_enrolled = match self.store.is_enrolled(&account).await {
            Ok(enrolled) => enrolled,
            Err(error) => {
                tracing::error!(%error, "could not read the prior enrollment state");
                drop(state);
                self.reclaim(&account, &binding);
                return Err(ApiError::Internal);
            }
        };

        let previous = match self.store.legacy_binding_and_config(&account).await? {
            Some((config, binding)) => (Some(config), binding),
            None => (None, None),
        };
        self.store
            .upsert_account(&account, &account, Realm::Rtx, OffsetDateTime::now_utc())
            .await?;

        state.pending_rollback = Some(previous);
        state.transaction_active = true;
        state.reconciled = false;

        // The temporary write is awaited fully before cancellation is checked.
        // A delayed commit therefore lands *before* any rollback.
        if let Err(error) = self
            .bind_locked(&account, &host, port, &account, &digests)
            .await
        {
            self.rollback_and_reconcile_locked(&account, &mut state)
                .await;
            state.transaction_active = false;
            drop(state);
            self.reclaim(&account, &binding);
            return Err(error);
        }

        if cancelled() {
            self.rollback_and_reconcile_locked(&account, &mut state)
                .await;
            state.transaction_active = false;
            drop(state);
            self.reclaim(&account, &binding);
            return Ok(());
        }

        let outcome = self.gateway.sign_in(&account).await;
        if cancelled() {
            // The LOGIN completed but the caller is gone: discard the session.
            self.rollback_and_reconcile_locked(&account, &mut state)
                .await;
            state.transaction_active = false;
            drop(state);
            self.reclaim(&account, &binding);
            return Ok(());
        }

        // Three-phase handoff. The owner publishes readiness and keeps the
        // lifecycle lock while the request issues the web session and accepts.
        // After its own final commit it hands the commit to the request and
        // waits for the request to confirm it actually returned the session.
        // A request dropped before either step is observed here, under the same
        // lock, so its token is compensated before a queued logout can run.
        match login_failure(outcome) {
            Some(error) => {
                self.rollback_and_reconcile_locked(&account, &mut state)
                    .await;
                let _ = ready.send(Err(error));
                false
            }
            None => {
                if ready
                    .send(Ok(SignInReady {
                        prior_enrolled,
                        binding: Arc::clone(&binding),
                    }))
                    .is_err()
                {
                    // The request disappeared before the handoff.
                    self.rollback_and_reconcile_locked(&account, &mut state)
                        .await;
                    false
                } else {
                    match decision.await {
                        Ok(SignInDecision::Accept { digest }) => {
                            if cancelled() {
                                // The caller withdrew before the final commit:
                                // keep the restore point and put the prior
                                // binding back. Its guard deletes the token.
                                self.rollback_and_reconcile_locked(&account, &mut state)
                                    .await;
                                false
                            } else {
                                // A successful credential login is the only event
                                // that lifts an account-wide logout. It lifts it
                                // in memory now so the final reconcile may restart
                                // the receive path, but the durable flag is left
                                // set: the issued session is provisional and its
                                // first use activates it and clears the flag in
                                // one store transaction. A crash, a rollback or a
                                // client that never uses the token therefore
                                // leaves the account durably signed out.
                                if state.suppressed {
                                    state.suppression_restore_pending = true;
                                    state.suppressed = false;
                                    state.suppression_loaded = true;
                                }
                                // The restore point stays until the final
                                // reconcile commits, so a failure or withdrawal
                                // can still undo the temporary binding.
                                match self.reconcile_locked(&account, &mut state).await {
                                    Ok(()) if !cancelled() => {
                                        // Test seam: the binding is reconciled,
                                        // the caller has not received the token.
                                        #[cfg(test)]
                                        self.pause_before_commit_handoff().await;
                                        // Hand the commit to the caller and wait
                                        // for it to consume the result, still
                                        // holding the lifecycle lock. A caller
                                        // that leaves first never received the
                                        // token, so this attempt is compensated
                                        // here. Deletion failure is harmless: a
                                        // provisional row authenticates nothing
                                        // and does not count as a live session.
                                        let handed = commit.send(Ok(())).is_ok();
                                        let consumed = handed && consumed.await.is_ok();
                                        if consumed {
                                            state.pending_rollback = None;
                                            state.suppression_restore_pending = false;
                                            true
                                        } else {
                                            self.delete_unconsumed_session(
                                                &account,
                                                digest,
                                                prior_enrolled,
                                            )
                                            .await;
                                            if state.suppression_restore_pending {
                                                // Never durably lifted, so putting
                                                // the in-memory signed-out state
                                                // back is the whole compensation.
                                                state.suppressed = true;
                                                state.suppression_loaded = true;
                                                self.quiesce(&account, &mut state).await;
                                            }
                                            state.suppression_restore_pending = false;
                                            state.pending_rollback = None;
                                            false
                                        }
                                    }
                                    _ => {
                                        // The token was already written by the
                                        // caller and is unconsumed: delete it,
                                        // then restore the prior binding (the
                                        // rollback restores the in-memory
                                        // suppression, which the provisional
                                        // session never lifted durably).
                                        self.delete_unconsumed_session(
                                            &account,
                                            digest,
                                            prior_enrolled,
                                        )
                                        .await;
                                        self.rollback_and_reconcile_locked(&account, &mut state)
                                            .await;
                                        let _ = commit.send(Err(ApiError::Internal));
                                        false
                                    }
                                }
                            }
                        }
                        _ => {
                            // Rejected, or the request dropped its decision
                            // sender before the handoff.
                            self.rollback_and_reconcile_locked(&account, &mut state)
                                .await;
                            false
                        }
                    }
                }
            }
        };
        state.transaction_active = false;
        drop(state);
        drop(auth);
        self.reclaim(&account, &binding);
        Ok(())
    }
}

/// The request's answer to a successful LOGIN handoff.
enum SignInDecision {
    /// The web session was issued; finalize the binding. The digest names the
    /// token the owner must compensate if the caller never consumes it.
    Accept { digest: TokenDigest },
    /// Session issuance failed or the request withdrew; roll back.
    Reject,
}

/// What the owner hands the request when the LOGIN succeeds and a web session
/// may be issued.
struct SignInReady {
    /// Whether the account was already active before this attempt. A cancelled
    /// or failed hand-off restores exactly this state instead of blindly
    /// clearing an enrollment that predates the attempt.
    prior_enrolled: bool,
    /// The exact per-account entry this attempt used, kept alive by the guard so
    /// a reclaimed map entry cannot split the lifecycle serialization.
    binding: Arc<AccountBinding>,
}

/// Owns the cancellation-independent issuance task and compensates it.
///
/// The session writes run in a detached task, so dropping the request cannot
/// cancel them midway. This guard keeps that task's handle: on drop it awaits
/// the handle first (**waiting for an uncertain commit to settle**), then
/// acquires the account lock and deletes the digest. It clears enrollment only
/// when no live session remains, so a later successful sign-in keeps its
/// activation.
///
/// It is disarmed once the request has accepted the handoff: from then on the
/// owner knows the digest and compensates an unconsumed token itself, under the
/// same lifecycle lock that a queued logout would have to take.
struct SessionCompensation {
    coordinator: Arc<BindingCoordinator>,
    binding: Arc<AccountBinding>,
    account: String,
    digest: TokenDigest,
    prior_enrolled: bool,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    issuance: Option<tokio::task::JoinHandle<()>>,
    armed: bool,
}

impl SessionCompensation {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SessionCompensation {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let handle = self.issuance.take();
        let permit = self.permit.take();
        let coordinator = Arc::clone(&self.coordinator);
        let binding = Arc::clone(&self.binding);
        let account = self.account.clone();
        let digest = self.digest;
        let prior_enrolled = self.prior_enrolled;
        tokio::spawn(async move {
            // Retain the reserved slot until this compensation is fully done.
            let _permit = permit;
            // The issuance task may still be inside a delayed-visible write.
            // Its completion is the barrier before any compensating delete.
            if let Some(handle) = handle {
                let _ = handle.await;
            }
            coordinator
                .compensate_session(&binding, &account, digest, prior_enrolled)
                .await;
        });
    }
}

/// Maps a LOGIN outcome to the error a failed sign-in reports.
fn login_failure(outcome: LoginOutcome) -> Option<ApiError> {
    match outcome {
        LoginOutcome::Connected => None,
        LoginOutcome::Rejected => Some(ApiError::RtxLoginRejected(
            "the RTX server rejected this RTX account name or password".to_string(),
        )),
        LoginOutcome::Unreachable => Some(ApiError::RtxServerUnreachable(
            "the RTX server could not be reached, or did not answer the login handshake"
                .to_string(),
        )),
        LoginOutcome::Unavailable => Some(ApiError::ProviderUnavailable(
            "this server has no live legacy gateway, so an RTX password cannot be verified"
                .to_string(),
        )),
    }
}

/// Sets a cancellation flag when the awaiting request future is dropped.
///
/// The sign-in owner reads the flag after the temporary write settles and after
/// the LOGIN, so a dropped caller makes it restore the prior state rather than
/// leave a temporary binding or an orphan session.
struct CancelOnDrop(Arc<std::sync::atomic::AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Decrements a teardown counter when the detached teardown finishes, including
/// on a panic or abort.
struct TeardownCompletion {
    pending: Arc<std::sync::atomic::AtomicUsize>,
    done: Arc<tokio::sync::Notify>,
}

impl Drop for TeardownCompletion {
    fn drop(&mut self) {
        if self
            .pending
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.done.notify_waiters();
        }
    }
}

/// Test-only handoff pause: `reached` fires after the owner committed and
/// `release` resumes the request before it consumes the result.
#[cfg(test)]
struct HandoffPause {
    reached: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

/// The session-writing half of a sign-in, detached from the request future.
///
/// It owns only cloned handles, so it can run in a spawned task while the
/// request is cancelled; the request observes the outcome through a oneshot and
/// the compensation guard waits for this task before deleting anything.
struct SessionIssuer {
    store: Arc<dyn Store>,
    events: broadcast::Sender<ServerEvent>,
    session_ttl: Duration,
    session_capacity: usize,
}

impl SessionIssuer {
    fn from_state(state: &AppState) -> Self {
        Self {
            store: Arc::clone(&state.store),
            events: state.events.clone(),
            session_ttl: state.config.session_ttl,
            session_capacity: state.config.session_capacity,
        }
    }

    async fn issue(
        &self,
        account: &Account,
        session_connected: bool,
        token: &str,
        provisional: bool,
    ) -> Result<CreateSessionResponse, ApiError> {
        let now = OffsetDateTime::now_utc();
        let expires_at = now + time::Duration::seconds(self.session_ttl.as_secs() as i64);

        self.store
            .upsert_account(&account.user_id, &account.display_name, account.realm, now)
            .await?;
        self.store
            .create_session(
                TokenDigest::of(token),
                &account.user_id,
                now,
                expires_at,
                self.session_capacity,
                provisional,
            )
            .await
            .map_err(|error| match error {
                StoreError::SessionCapacity { .. } => ApiError::CapacityExceeded(
                    "session capacity reached; retry after sessions expire".to_string(),
                ),
                other => ApiError::from(other),
            })?;
        self.store.set_enrolled(&account.user_id, now).await?;

        let native_enrolled = self.store.is_enrolled(&account.user_id).await?;
        let user = User {
            user_id: account.user_id.clone(),
            display_name: account.display_name.clone(),
            realm: account.realm,
            native_enrolled,
        };
        // Directory change is announced after the writes are complete.
        let _ = self.events.send(ServerEvent::ContactsChanged);
        Ok(CreateSessionResponse {
            token: token.to_string(),
            user,
            expires_at: format_time(expires_at),
            protocol_version: modern_rtx_protocol::PROTOCOL_VERSION,
            session_connected,
        })
    }
}

/// In-memory coordination of one account's directory syncs.
///
/// `syncing` is never persisted: a restart cannot leave a status stuck on
/// `syncing`, and an aborted task releases its entry, so a later authenticated
/// request starts a fresh attempt.
///
/// Every attempt is keyed by a [`DirectoryLifecycle`], never by a bare epoch.
/// One wire transfer runs at a time, but it belongs to exactly one lifecycle: a
/// newer lifecycle that arrives while an older transfer is still in flight is
/// queued and handed over when that transfer ends, so a sign-out followed by a
/// new sign-in cannot leave the new session without a sync. An attempt that is
/// older than the active one is refused instead of queued — handing the wire to
/// a task that exits at once would only blink the `syncing` overlay. The
/// cooldown is scoped to the lifecycle that started, and a stale task only ever
/// releases its own claim.
#[derive(Default)]
struct DirectorySyncCoordinator {
    accounts: std::sync::Mutex<HashMap<String, DirectoryAccountSync>>,
}

/// Never-reused identity of the lifecycle an attempt was started for.
///
/// The numeric receive epoch alone is not an identity: a reclaimed coordinator
/// entry is recreated with a fresh [`AccountBinding`] whose epoch starts over, so
/// the same number can describe two different sessions. Pairing the instance
/// identity with the epoch gives a total order that matches creation order:
/// a newer binding always compares greater, and within one binding a later
/// activation always compares greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DirectoryLifecycle {
    /// Identity of the binding instance that owns the epoch.
    binding: u64,
    /// Activation epoch inside that binding.
    epoch: u64,
}

/// One account's in-memory directory-sync state.
#[derive(Default)]
struct DirectoryAccountSync {
    /// The lifecycle whose attempt is using the wire, if any.
    active: Option<DirectoryLifecycle>,
    /// The newest lifecycle waiting for the wire, with its binding.
    queued: Option<QueuedDirectorySync>,
    /// The lifecycle that last started, with its start time.
    last_started: Option<(DirectoryLifecycle, std::time::Instant)>,
}

/// One attempt waiting behind the active one.
struct QueuedDirectorySync {
    lifecycle: DirectoryLifecycle,
    binding: Arc<AccountBinding>,
}

/// What a start request may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectoryBegin {
    /// The caller holds the wire and must run the attempt.
    Claimed,
    /// This lifecycle already runs or is cooling down, or it is older than the
    /// one on the wire; nothing to start.
    Coalesced,
    /// A newer lifecycle waits behind the active transfer and is started on its
    /// release.
    Queued,
}

/// What ended attempt left behind.
enum DirectoryRelease {
    /// The attempt owned the wire; a lifecycle may now follow it.
    Released(Option<QueuedDirectorySync>),
    /// The attempt was no longer the active one and owned nothing.
    Stale,
}

/// The shortest interval between two directory sync starts for one account.
const DIRECTORY_REFRESH_COOLDOWN: Duration = Duration::from_secs(15);
/// Above this many tracked accounts, fully idle entries are pruned.
const DIRECTORY_COORDINATOR_ACCOUNTS: usize = 4096;

impl DirectorySyncCoordinator {
    /// Asks to start one attempt for a lifecycle.
    fn begin(
        &self,
        account: &str,
        lifecycle: DirectoryLifecycle,
        binding: Arc<AccountBinding>,
    ) -> DirectoryBegin {
        let mut accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if accounts.len() >= DIRECTORY_COORDINATOR_ACCOUNTS {
            accounts.retain(|_, state| {
                state.active.is_some()
                    || state.queued.is_some()
                    || state
                        .last_started
                        .is_some_and(|(_, at)| at.elapsed() < DIRECTORY_REFRESH_COOLDOWN)
            });
        }
        let state = accounts.entry(account.to_string()).or_default();
        if state.active == Some(lifecycle) {
            return DirectoryBegin::Coalesced;
        }
        // `last_started` is a monotonic watermark, not just a cooldown stamp: a
        // candidate older than the newest lifecycle that ever started is refused
        // even when the wire is idle, so a delayed old request can neither take
        // the wire, blink the `syncing` overlay, nor rewind the watermark and let
        // the current lifecycle bypass its cooldown.
        if state
            .last_started
            .is_some_and(|(started, _)| lifecycle < started)
        {
            return DirectoryBegin::Coalesced;
        }
        if let Some(active) = state.active {
            if lifecycle <= active {
                // Older than (or equal to) the attempt on the wire: queueing it
                // would hand the wire to a task that must exit at once, so it is
                // refused here and cannot touch the overlay or the announcement.
                return DirectoryBegin::Coalesced;
            }
            // The wire belongs to an older lifecycle: queue the newest one,
            // never replacing a newer waiter with an older attempt.
            if state
                .queued
                .as_ref()
                .is_none_or(|queued| queued.lifecycle < lifecycle)
            {
                state.queued = Some(QueuedDirectorySync { lifecycle, binding });
            }
            return DirectoryBegin::Queued;
        }
        if state.last_started.is_some_and(|(started, at)| {
            started == lifecycle && at.elapsed() < DIRECTORY_REFRESH_COOLDOWN
        }) {
            return DirectoryBegin::Coalesced;
        }
        state.active = Some(lifecycle);
        // Equal-or-newer only: the watermark never moves backwards.
        state.last_started = Some((lifecycle, std::time::Instant::now()));
        DirectoryBegin::Claimed
    }

    /// Releases this attempt's claim and reports what happened.
    ///
    /// A stale attempt (its lifecycle is no longer the active one) releases
    /// nothing, so it cannot clear a newer lifecycle's claim or hand its wire
    /// over.
    fn finish(&self, account: &str, lifecycle: DirectoryLifecycle) -> DirectoryRelease {
        let mut accounts = self
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(state) = accounts.get_mut(account) else {
            return DirectoryRelease::Stale;
        };
        if state.active != Some(lifecycle) {
            return DirectoryRelease::Stale;
        }
        state.active = None;
        DirectoryRelease::Released(state.queued.take())
    }

    /// Whether an attempt is running or waiting for this account.
    fn is_syncing(&self, account: &str) -> bool {
        self.accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account)
            .is_some_and(|state| state.active.is_some() || state.queued.is_some())
    }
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

/// One in-flight `(sender, client_message_id)` send lock, held as a guard.
///
/// The entry is removed when the guard is dropped, which includes a caller
/// future being cancelled while it waits for or holds the gate. Pruning in a
/// plain `Drop` (not after the awaited work) is what keeps the map bounded by
/// concurrent sends rather than by cancelled history.
struct SendLockGuard<'a> {
    locks: &'a std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    key: String,
    gate: Arc<tokio::sync::Mutex<()>>,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for SendLockGuard<'_> {
    fn drop(&mut self) {
        // Release the gate before deciding whether the entry is still used.
        self.held.take();
        let mut locks = self
            .locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The map plus this local handle: nobody else holds or waits for it.
        if Arc::strong_count(&self.gate) == 2
            && locks
                .get(&self.key)
                .is_some_and(|entry| Arc::ptr_eq(entry, &self.gate))
        {
            locks.remove(&self.key);
        }
    }
}

impl AppState {
    /// Build state with the mock gateway and the in-memory backend.
    pub fn new(config: Config) -> Self {
        Self::with_components(config, Arc::new(SimulatedGateway))
    }

    /// Build state with an injected gateway over the in-memory backend
    /// (tests only).
    pub fn with_components(config: Config, gateway: Arc<dyn LegacyGateway>) -> Self {
        Self::with_store_and_components(config, Arc::new(MemoryStore::new()), gateway)
    }

    /// Build state with an explicit backend and the mock gateway.
    ///
    /// The caller owns the store rows; no account is created here.
    pub fn with_store(config: Config, store: Arc<dyn Store>) -> Self {
        Self::with_store_and_components(config, store, Arc::new(SimulatedGateway))
    }

    /// Open the durable SQLite backend at `path` and build state over it.
    ///
    /// The gateway is the live legacy gateway over the same store: an account
    /// with a persisted legacy binding gets a real LOGIN session, while an
    /// unbound account reports `unavailable` instead of simulating.
    ///
    /// # Errors
    ///
    /// Whatever [`SqliteStore::connect`] reports: an unopenable file, a failed
    /// PRAGMA or a failed migration.
    pub async fn from_sqlite(config: Config, path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::from_sqlite_with_gateway_limits(config, path, LiveGatewayLimits::default()).await
    }

    /// [`AppState::from_sqlite`] with explicit live-gateway budgets (tests).
    pub async fn from_sqlite_with_gateway_limits(
        config: Config,
        path: impl AsRef<Path>,
        limits: LiveGatewayLimits,
    ) -> Result<Self, StoreError> {
        Self::from_sqlite_with_images_and_gateway_limits(config, path, None::<PathBuf>, limits)
            .await
    }

    /// [`AppState::from_sqlite`] with an explicit images directory.
    ///
    /// `None` keeps the default `images` directory beside the database file.
    pub async fn from_sqlite_with_image_dir(
        config: Config,
        path: impl AsRef<Path>,
        images_dir: Option<impl AsRef<Path>>,
    ) -> Result<Self, StoreError> {
        Self::from_sqlite_with_images_and_gateway_limits(
            config,
            path,
            images_dir,
            LiveGatewayLimits::default(),
        )
        .await
    }

    /// [`AppState::from_sqlite_with_image_dir`] with explicit gateway budgets.
    pub async fn from_sqlite_with_images_and_gateway_limits(
        config: Config,
        path: impl AsRef<Path>,
        images_dir: Option<impl AsRef<Path>>,
        limits: LiveGatewayLimits,
    ) -> Result<Self, StoreError> {
        let store = match images_dir {
            Some(images_dir) => Arc::new(SqliteStore::connect_with_images(path, images_dir).await?),
            None => Arc::new(SqliteStore::connect(path).await?),
        };
        let gateway = Arc::new(LiveLegacyGateway::with_limits(store.clone(), limits));
        Ok(Self::with_store_and_components(config, store, gateway))
    }

    /// Build state over the in-memory backend with a **real** live legacy
    /// gateway.
    ///
    /// The in-memory backend implements the whole store contract, so it holds a
    /// legacy binding and a live legacy session exactly like the durable
    /// backend does; only the durability differs: everything is lost when the
    /// process exits. This is what running without `--database` uses, so a
    /// credential sign-in can reach a real RTX server in that configuration too.
    pub async fn from_memory_with_live_gateway(config: Config) -> Result<Self, StoreError> {
        Self::from_memory_with_live_gateway_limits(config, LiveGatewayLimits::default()).await
    }

    /// [`AppState::from_memory_with_live_gateway`] with explicit live-gateway
    /// budgets (tests).
    pub async fn from_memory_with_live_gateway_limits(
        config: Config,
        limits: LiveGatewayLimits,
    ) -> Result<Self, StoreError> {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let gateway = Arc::new(LiveLegacyGateway::with_limits(store.clone(), limits));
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

    /// Builds the state of the development-only mock.
    ///
    /// The gateway must be the [`crate::dev_mock::DevMockGateway`] built from
    /// the same control value. The store is expected to be in-memory; nothing
    /// here opens a socket.
    #[cfg(feature = "dev-mock")]
    pub fn with_store_components_and_dev_mock(
        config: Config,
        store: Arc<dyn Store>,
        gateway: Arc<dyn LegacyGateway>,
        dev_mock: Arc<crate::dev_mock::DevMock>,
    ) -> Self {
        dev_mock.text().attach_store(Arc::clone(&store));
        let mut state = Self::with_store_and_components(config, store, gateway);
        state.dev_mock = Some(dev_mock);
        state
            .binding
            .dev_mock_directory
            .store(true, std::sync::atomic::Ordering::Release);
        state
    }

    /// The backend this state is built over.
    ///
    /// Exposed so a caller can inspect the durable rows a request wrote
    /// without going through the HTTP surface.
    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    /// Awaits a detached mutation, failing rather than reporting success when it
    /// has not completed within [`MUTATION_WAIT`].
    ///
    /// Dropping the timeout future drops the `JoinHandle`, which detaches the
    /// mutation instead of cancelling it; the task still completes the write and
    /// reconciliation in the background.
    async fn await_mutation<T>(
        handle: tokio::task::JoinHandle<Result<T, ApiError>>,
    ) -> Result<T, ApiError> {
        match tokio::time::timeout(MUTATION_WAIT, handle).await {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => {
                tracing::error!(%error, "legacy binding mutation task ended unexpectedly");
                Err(ApiError::Internal)
            }
            Err(_) => {
                tracing::warn!(
                    "legacy binding mutation is still reconciling; reporting failure instead of success"
                );
                Err(ApiError::Internal)
            }
        }
    }

    /// Test-only: whether the account has an unresolved first use.
    #[cfg(test)]
    fn reconcile_required_for_test(&self, user_id: &str) -> bool {
        self.binding.reconcile_required(user_id)
    }

    /// Test-only: hold the account binding lock to observe serialization.
    #[cfg(test)]
    async fn binding_guard_for_test(
        &self,
        user_id: &str,
    ) -> tokio::sync::OwnedMutexGuard<BindingState> {
        self.binding
            .lock(user_id)
            .await
            .expect("binding lock reservation")
            .1
    }

    /// Test-only: number of per-account coordinator entries currently held.
    #[cfg(test)]
    fn binding_account_count_for_test(&self) -> usize {
        self.binding
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Test-only: whether the account's detached mutation has finished and left
    /// no rollback or deferred reconciliation behind.
    #[cfg(test)]
    async fn binding_settled_for_test(&self, user_id: &str) -> bool {
        let binding = {
            let accounts = self
                .binding
                .accounts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            accounts.get(user_id).cloned()
        };
        match binding {
            None => true,
            Some(binding) => match binding.state.try_lock() {
                Ok(guard) => {
                    !guard.reconcile_deferred
                        && !guard.transaction_active
                        && !guard.recovery_active
                        && guard.pending_rollback.is_none()
                        && guard
                            .teardown_pending
                            .load(std::sync::atomic::Ordering::Acquire)
                            == 0
                        && guard
                            .receive_starts_pending
                            .load(std::sync::atomic::Ordering::Acquire)
                            == 0
                }
                Err(_) => false,
            },
        }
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

    /// Whether an account is activated in the native system.
    ///
    /// # Errors
    ///
    /// [`ApiError::Internal`] if the backend cannot be read.
    pub async fn is_enrolled(&self, user_id: &str) -> Result<bool, ApiError> {
        Ok(self.store.is_enrolled(user_id).await?)
    }

    /// Look up an account as a wire `User`.
    ///
    /// Every account is a stored row written by a sign-in or by traffic.
    ///
    /// `Ok(None)` means the store does not know the name; a backend failure is
    /// an error rather than a silent `None`, so a WebSocket caller can tell
    /// "unknown user" from "database unavailable".
    pub async fn user(&self, user_id: &str) -> Result<Option<User>, ApiError> {
        Ok(self.store.account(user_id).await?.map(|record| User {
            user_id: record.user_id,
            display_name: record.display_name,
            realm: record.realm,
            native_enrolled: record.native_enrolled,
        }))
    }

    /// Drop expired sessions; returns the number removed. Enrollment is not
    /// affected by session expiry.
    pub async fn purge_expired(&self, now: OffsetDateTime) -> Result<usize, ApiError> {
        Ok(self.store.purge_expired(now).await?)
    }

    /// Issues a web session for an already-verified account and activates it.
    ///
    /// The caller must have verified the identity first. The session row
    /// references the account, so the identity columns are written first;
    /// enrollment is a separate write *after* the insert, so a capacity
    /// rejection leaves an inert account row, never an activated one.
    ///
    /// The sign-in path calls [`SessionIssuer`] directly, so this remains for
    /// the unit tests and the mock sign-in.
    #[cfg(any(test, feature = "dev-mock"))]
    pub(crate) async fn issue_session(
        &self,
        account: &Account,
        session_connected: bool,
    ) -> Result<CreateSessionResponse, ApiError> {
        let token = uuid::Uuid::new_v4().to_string();
        self.issue_session_with_token(account, session_connected, &token)
            .await
    }

    /// [`AppState::issue_session`] with a caller-chosen token.
    ///
    /// The sign-in path chooses the token first so it can register a
    /// cancellation-safe compensation guard *before* the first write: if the
    /// request disappears after the session row exists, the guard still knows
    /// the digest to delete.
    #[cfg(any(test, feature = "dev-mock"))]
    async fn issue_session_with_token(
        &self,
        account: &Account,
        session_connected: bool,
        token: &str,
    ) -> Result<CreateSessionResponse, ApiError> {
        let response = SessionIssuer::from_state(self)
            .issue(account, session_connected, token, false)
            .await?;
        // A mock or fixture sign-in is still an explicit sign-in: it lifts an
        // account-wide logout exactly like a real credential LOGIN does.
        self.store
            .clear_session_suppressed(&account.user_id, OffsetDateTime::now_utc())
            .await?;
        Ok(response)
    }

    /// Signs a web user in with their real RTX server, RTX account and
    /// password.
    ///
    /// This is the only sign-in path. The password is verified the only way the
    /// legacy protocol allows: by attempting a real LOGIN. The derivation, the
    /// persisted binding and the LOGIN all happen inside this call; the
    /// password is borrowed from the request and is not retained anywhere.
    ///
    /// # Ordering
    ///
    /// 1. Validate the host, port, account and password shape; nothing is
    ///    written for an invalid request.
    /// 2. Persist the legacy configuration and the credential binding through
    ///    the ordinary bind path, so the one-RTX-account-per-web-account rule
    ///    and the atomic replace still hold.
    /// 3. Attempt the LOGIN and keep the resulting live session.
    /// 4. **Only on success** issue the web session and activate the account.
    ///
    /// A failed LOGIN therefore never leaves a usable web session, because the
    /// session row is written after the handshake. The binding it replaced is
    /// restored (or removed when there was none) before the error is returned,
    /// so a failed attempt leaves no half-finished binding either.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidRequest`] for an invalid host, port, account or
    /// password; [`ApiError::Conflict`] when another web account already holds
    /// the RTX account; [`ApiError::RtxLoginRejected`] when the server declined
    /// the credentials; [`ApiError::RtxServerUnreachable`] when the server
    /// could not be reached; [`ApiError::ProviderUnavailable`] when this state
    /// has no live gateway; [`ApiError::Internal`] when the binding could not
    /// be rolled back.
    pub async fn create_rtx_session(
        &self,
        server_host: &str,
        server_port: u16,
        rtx_account: &str,
        password: &str,
    ) -> Result<CreateSessionResponse, ApiError> {
        validate_rtx_sign_in(server_host, server_port, rtx_account, password)?;
        let narrowed = NarrowedPassword {
            bytes: password.as_bytes(),
            wide_count: password.len(),
        };
        let digests = derive_password_digests(&narrowed)?;

        // A burst cannot create unbounded entries/tasks: reserve before
        // spawning; the detached owner holds the permit. Issuance and its
        // compensation each reserve a slot too, retained until they finish.
        let permit = self.binding.try_reserve()?;
        let issuer_permit = self.binding.try_reserve()?;
        let compensation_permit = self.binding.try_reserve()?;

        // Explicit cancellation signal, set by this guard if the request future
        // is dropped before the owner finishes.
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _guard = CancelOnDrop(Arc::clone(&cancel));

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
        let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
        let (consumed_tx, consumed_rx) = tokio::sync::oneshot::channel();

        let coordinator = Arc::clone(&self.binding);
        let account = rtx_account.to_string();
        let host = server_host.to_string();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            coordinator
                .run_sign_in(
                    account,
                    host,
                    server_port,
                    digests,
                    cancel,
                    ready_tx,
                    decision_rx,
                    commit_tx,
                    consumed_rx,
                )
                .await
        });

        // Phase 1: wait for the owner to accept the LOGIN or report a failure.
        // The join handle is polled at most once on every path.
        let ready = match tokio::time::timeout(MUTATION_WAIT, ready_rx).await {
            Ok(Ok(Ok(ready))) => Ok(ready),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => {
                // The owner ended before publishing. Join it once and surface its
                // own error; `return` keeps the handle from being awaited twice.
                return match handle.await {
                    Ok(Err(error)) => Err(error),
                    _ => Err(ApiError::Internal),
                };
            }
            Err(_) => {
                // Stalled: withdraw and let the owner roll back.
                drop(decision_tx);
                drop(handle);
                return Err(ApiError::Internal);
            }
        };

        match ready {
            Ok(ready) => {
                // Phase 2: the owner still holds the account lock, so issuing the
                // web session here cannot be overtaken by a concurrent binding
                // mutation. Only then do we accept the handoff.
                let account = Account {
                    user_id: rtx_account.to_string(),
                    display_name: rtx_account.to_string(),
                    realm: Realm::Rtx,
                };
                let token = uuid::Uuid::new_v4().to_string();
                // The session writes are owned by a detached task: dropping this
                // request cannot cancel a commit midway, and the guard waits for
                // it before any compensating delete.
                let (issued_tx, issued_rx) = tokio::sync::oneshot::channel();
                let issuer = SessionIssuer::from_state(self);
                let issuance_account = account.clone();
                let issuance_token = token.clone();
                let issuance = tokio::spawn(async move {
                    // Retain the reserved slot for the whole issuance lifetime.
                    let _issuer_permit = issuer_permit;
                    let result = issuer
                        .issue(&issuance_account, true, &issuance_token, true)
                        .await;
                    let _ = issued_tx.send(result);
                });
                let mut compensation = SessionCompensation {
                    coordinator: Arc::clone(&self.binding),
                    binding: Arc::clone(&ready.binding),
                    account: account.user_id.clone(),
                    digest: TokenDigest::of(&token),
                    prior_enrolled: ready.prior_enrolled,
                    permit: Some(compensation_permit),
                    issuance: Some(issuance),
                    armed: true,
                };
                let issued = match issued_rx.await {
                    Ok(result) => result,
                    Err(_) => Err(ApiError::Internal),
                };
                let response = match issued {
                    Ok(response) => response,
                    Err(error) => {
                        let _ = decision_tx.send(SignInDecision::Reject);
                        let _ = handle.await;
                        // `compensation` drops here and removes any partial row.
                        return Err(error);
                    }
                };
                // The owner takes over compensation from this point: it knows
                // the digest and holds the lifecycle lock, so a token the
                // request never delivers cannot outlive the attempt behind a
                // queued logout.
                match decision_tx.send(SignInDecision::Accept {
                    digest: TokenDigest::of(&token),
                }) {
                    Ok(()) => compensation.disarm(),
                    Err(_) => {
                        let _ = handle.await;
                        return Err(ApiError::Internal);
                    }
                }
                // The owner commits under the lifecycle lock and reports the
                // outcome. Until it does, no logout or newer sign-in can pass.
                match commit_rx.await {
                    Ok(Ok(())) => {
                        // Consumption is the last synchronous step: no await
                        // can cancel the request between this signal and the
                        // successful return, so the owner never compensates a
                        // session the client actually received.
                        let _ = consumed_tx.send(());
                        Ok(response)
                    }
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(ApiError::Internal),
                }
            }
            Err(error) => {
                let _ = handle.await;
                Err(error)
            }
        }
    }

    /// Whether this process was started as the development-only mock.
    #[cfg(feature = "dev-mock")]
    pub fn is_dev_mock(&self) -> bool {
        self.config.dev_mock && self.dev_mock.is_some()
    }

    /// The fixed synthetic accounts the dev mock exposes.
    #[cfg(feature = "dev-mock")]
    pub fn dev_accounts(&self) -> Vec<(String, String)> {
        crate::dev_mock::DEV_ACCOUNTS
            .iter()
            .map(|(id, display)| ((*id).to_string(), (*display).to_string()))
            .collect()
    }

    /// Writes the fixed synthetic accounts into the in-memory store.
    ///
    /// They are activated from the start, so a message to an account that is
    /// not currently signed in is stored as the recipient's history instead of
    /// being routed to a network gateway.
    #[cfg(feature = "dev-mock")]
    pub async fn seed_dev_accounts(&self) -> Result<(), ApiError> {
        let now = OffsetDateTime::now_utc();
        for (id, display) in crate::dev_mock::DEV_ACCOUNTS {
            self.store
                .upsert_account(id, display, Realm::Rtx, now)
                .await?;
            self.store.set_enrolled(id, now).await?;
        }
        Ok(())
    }

    /// Dev-only sign-in.
    ///
    /// It accepts only a fixed synthetic account and the fixed sentinel
    /// password, and it never derives a persisted credential, writes a legacy
    /// binding or contacts a real RTX server. Any other account name or password
    /// is `401`, so a real RTX credential can never be accepted by the mock.
    #[cfg(feature = "dev-mock")]
    pub async fn dev_sign_in(
        &self,
        user_id: &str,
        password: &str,
    ) -> Result<CreateSessionResponse, ApiError> {
        if !crate::dev_mock::is_dev_account(user_id)
            || password != crate::dev_mock::DEV_SENTINEL_PASSWORD
        {
            return Err(ApiError::Unauthorized);
        }
        let Some(_dev_mock) = self.dev_mock.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        };
        // The sign-in is only reported as a success after the real 0400/0412
        // LOGIN against this process's loopback port-8000 peer completes. A
        // synthetic account name and the sentinel password are not enough.
        if !matches!(
            self.gateway.sign_in(user_id).await,
            crate::gateway::LoginOutcome::Connected
        ) {
            return Err(ApiError::ProviderUnavailable(
                "the dev-mock loopback session did not complete LOGIN".to_string(),
            ));
        }
        let display = crate::dev_mock::dev_display_name(user_id).unwrap_or(user_id);
        let account = Account {
            user_id: user_id.to_string(),
            display_name: display.to_string(),
            realm: Realm::Rtx,
        };
        let response = self.issue_session(&account, true).await?;
        // Sign-in cleared the durable logout suppression; bring the cached
        // in-memory flag in line so the directory sync is allowed to start, then
        // run the ordinary coordinator path. There is no direct snapshot write.
        let binding = self.binding.account(user_id)?;
        {
            let mut state = binding.state.lock().await;
            self.binding
                .refresh_suppression(user_id, &mut state)
                .await
                .map_err(ApiError::from)?;
        }
        self.binding.start_directory_sync(user_id).await?;
        Ok(response)
    }

    /// Selects the synthetic directory fixture and scenario, then starts a real
    /// sync through the ordinary coordinator.
    ///
    /// The new settings take effect for the next transfer and apply to every
    /// synthetic account: this is one process-wide dev control. The sync is
    /// subject to the same coalescing and cooldown as any other refresh.
    #[cfg(feature = "dev-mock")]
    pub async fn dev_configure_directory(
        &self,
        user_id: &str,
        scenario: &str,
        members: Option<usize>,
        departments: Option<usize>,
    ) -> Result<
        (
            crate::dev_directory::DirectoryScenario,
            crate::dev_directory::SyntheticDirectoryConfig,
            DirectoryStatus,
        ),
        ApiError,
    > {
        use crate::dev_directory::{DirectoryScenario, SyntheticDirectoryConfig};

        if !crate::dev_mock::is_dev_account(user_id) {
            return Err(ApiError::InvalidRequest(
                "the dev mock only controls its fixed synthetic accounts".to_string(),
            ));
        }
        let Some(dev_mock) = self.dev_mock.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        };
        let scenario = DirectoryScenario::parse(scenario)
            .ok_or_else(|| ApiError::InvalidRequest("unknown directory scenario".to_string()))?;
        let current = dev_mock.directory_settings().0;
        let config = SyntheticDirectoryConfig {
            members: members.unwrap_or(current.members),
            departments: departments.unwrap_or(current.departments),
        };
        config
            .validate()
            .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
        dev_mock.configure_directory(config, scenario);
        let status = self.refresh_directory(user_id).await?;
        Ok((scenario, config, status))
    }

    /// Sets the synthetic legacy connection state of one dev account.
    ///
    /// `false` closes the loopback text session and every socket it owns;
    /// `true` re-establishes a new one and completes LOGIN before reporting the
    /// answer. The returned flag is read back from the real session, never
    /// assumed.
    #[cfg(feature = "dev-mock")]
    pub async fn dev_set_connected(
        &self,
        user_id: &str,
        connected: bool,
    ) -> Result<bool, ApiError> {
        if !crate::dev_mock::is_dev_account(user_id) {
            return Err(ApiError::InvalidRequest(
                "the dev mock only controls its fixed synthetic accounts".to_string(),
            ));
        }
        if self.dev_mock.is_none() {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        }
        if connected {
            if !matches!(
                self.gateway.sign_in(user_id).await,
                crate::gateway::LoginOutcome::Connected
            ) {
                return Ok(false);
            }
        } else {
            self.gateway.disconnect(user_id).await;
        }
        Ok(self.gateway.is_connected(user_id).await)
    }

    /// Selects the one-shot fault the next text send of `user_id` consumes.
    #[cfg(feature = "dev-mock")]
    pub fn dev_set_fault(
        &self,
        user_id: &str,
        fault: Option<crate::dev_text::DevTextFault>,
    ) -> Result<Option<crate::dev_text::DevTextFault>, ApiError> {
        if !crate::dev_mock::is_dev_account(user_id) {
            return Err(ApiError::InvalidRequest(
                "the dev mock only controls its fixed synthetic accounts".to_string(),
            ));
        }
        let Some(dev_mock) = self.dev_mock.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        };
        dev_mock.text().set_fault(user_id, fault);
        Ok(dev_mock.text().fault(user_id))
    }

    /// The safe loopback text counters of this process.
    #[cfg(feature = "dev-mock")]
    pub fn dev_text_snapshot(&self) -> Option<crate::dev_text::DevTextSnapshot> {
        self.dev_mock.as_ref().map(|mock| mock.text().snapshot())
    }

    /// Selects the one-shot file fault the next relevant transfer consumes.
    #[cfg(feature = "dev-mock")]
    pub fn dev_set_attachment_fault(
        &self,
        user_id: &str,
        fault: Option<crate::dev_files::DevAttachmentFault>,
    ) -> Result<Option<crate::dev_files::DevAttachmentFault>, ApiError> {
        if !crate::dev_mock::is_dev_account(user_id) {
            return Err(ApiError::InvalidRequest(
                "the dev mock only controls its fixed synthetic accounts".to_string(),
            ));
        }
        let Some(dev_mock) = self.dev_mock.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this process is not the development-only mock".to_string(),
            ));
        };
        dev_mock.text().set_attachment_fault(user_id, fault);
        Ok(dev_mock.text().attachment_fault(user_id))
    }

    /// Stores a simulated incoming message from a synthetic peer.
    ///
    /// The message goes through the ordinary accept path and store, so it is
    /// announced on the WebSocket and is part of the recipient's history. With
    /// `with_image` or `with_file`, a fixed synthetic attachment is written
    /// afterwards; neither is a real capture and neither ever leaves this
    /// process's memory.
    #[cfg(feature = "dev-mock")]
    pub async fn dev_inject_incoming(
        &self,
        recipient_id: &str,
        peer: &str,
        body: &str,
        with_image: bool,
        with_file: bool,
    ) -> Result<Message, ApiError> {
        if !crate::dev_mock::is_dev_account(recipient_id) || !crate::dev_mock::is_dev_account(peer)
        {
            return Err(ApiError::InvalidRequest(
                "the dev mock only injects between its fixed synthetic accounts".to_string(),
            ));
        }
        if with_image && with_file {
            return Err(ApiError::InvalidRequest(
                "one simulated message may carry an image or a file, not both".to_string(),
            ));
        }
        if recipient_id == peer {
            return Err(ApiError::InvalidRequest(
                "the simulated peer must differ from the recipient".to_string(),
            ));
        }
        let mut message = self
            .accept_message_for_account(
                peer,
                SendMessageRequest {
                    recipient_id: recipient_id.to_string(),
                    client_message_id: uuid::Uuid::new_v4().to_string(),
                    body: body.to_string(),
                    image: None,
                    file: None,
                },
            )
            .await?;
        let saved = if with_image {
            self.store
                .save_message_image(
                    &message.message_id,
                    "image/png",
                    crate::dev_mock::DEV_IMAGE_PNG,
                    OffsetDateTime::now_utc(),
                )
                .await
        } else if with_file {
            self.store
                .save_message_file(
                    &message.message_id,
                    crate::dev_mock::DEV_FILE_NAME,
                    crate::dev_mock::DEV_FILE_BYTES,
                    OffsetDateTime::now_utc(),
                )
                .await
        } else {
            return Ok(message);
        };
        saved?;
        if let Some(refreshed) = self.store.message(&message.message_id).await? {
            let _ = self
                .events
                .send(ServerEvent::Message(Box::new(refreshed.clone())));
            message = refreshed;
        }
        Ok(message)
    }

    /// Resolve a bearer token to a non-expired session.
    ///
    /// Only the digest of the token reaches the store; the raw token stays in
    /// the response and the caller's memory.
    pub async fn authenticate(&self, token: &str) -> Result<Session, ApiError> {
        let now = OffsetDateTime::now_utc();
        self.store.purge_expired(now).await?;
        let digest = TokenDigest::of(token);
        match self.store.session(&digest).await? {
            Some(session) if session.expires_at > now => {
                // A first use is not only the provisional flag: a request
                // cancelled (or whose reconcile failed) after the store commit
                // leaves an active row whose in-memory state and receive path
                // were never applied. That pending work is account-level, so any
                // authorized request of this account resumes it.
                if session.provisional || self.binding.reconcile_required(&session.user_id) {
                    self.binding
                        .activate_session(&session.user_id, &digest, now)
                        .await?;
                }
                Ok(Session {
                    user_id: session.user_id,
                    expires_at: session.expires_at,
                    digest,
                })
            }
            _ => Err(ApiError::Unauthorized),
        }
    }

    /// Whether the exact presented token still names a live session.
    ///
    /// The event stream uses it when an account-wide logout is announced: only
    /// a socket whose own token is gone is revoked, so a newer sign-in that
    /// survived a stale logout keeps its socket. Unlike [`Self::authenticate`]
    /// it does not purge expired rows and it takes the account so a reissued
    /// token for another account can never satisfy a stale socket.
    pub async fn token_is_live(&self, token: &str, user_id: &str) -> Result<bool, ApiError> {
        let now = OffsetDateTime::now_utc();
        Ok(match self.store.session(&TokenDigest::of(token)).await? {
            Some(session) => {
                session.user_id == user_id && !session.provisional && session.expires_at > now
            }
            None => false,
        })
    }

    /// Removes one session by the presented token; returns whether it existed.
    pub async fn delete_session(&self, token: &str) -> Result<bool, ApiError> {
        Ok(self.store.delete_session(&TokenDigest::of(token)).await?)
    }

    /// The identity and expiry behind an already-authenticated session.
    ///
    /// Used by `GET /v1/session` so a client can revalidate a persisted token
    /// without re-sending any credential. The response never carries the token
    /// or any derived material.
    pub async fn session_response(&self, session: &Session) -> Result<SessionResponse, ApiError> {
        let user = self
            .user(&session.user_id)
            .await?
            .ok_or(ApiError::Unauthorized)?;
        let session_connected = self.gateway.is_connected(&user.user_id).await;
        Ok(SessionResponse {
            user,
            expires_at: format_time(session.expires_at),
            protocol_version: modern_rtx_protocol::PROTOCOL_VERSION,
            session_connected,
        })
    }

    /// The directory status of one account, with the `syncing` overlay.
    ///
    /// The overlay is in-memory only, so a restart never reports `syncing` for
    /// an attempt that no longer exists.
    pub async fn directory_status(&self, user_id: &str) -> Result<DirectoryStatus, ApiError> {
        let record = self.store.directory_status(user_id).await?;
        Ok(self.directory_status_view(user_id, record))
    }

    /// Builds the DTO from a stored record plus the live coordination state.
    fn directory_status_view(
        &self,
        user_id: &str,
        record: Option<DirectoryStatusRecord>,
    ) -> DirectoryStatus {
        let syncing = self.binding.directory.is_syncing(user_id);
        match record {
            Some(record) => DirectoryStatus {
                state: if syncing {
                    "syncing".to_string()
                } else {
                    record.state.as_str().to_string()
                },
                failure_code: match record.state {
                    DirectorySyncState::Failed => {
                        record.failure.map(|code| code.as_str().to_string())
                    }
                    _ => None,
                },
                member_count: record.member_count,
                department_count: record.department_count,
                synced_at: record.synced_at.map(format_time),
                last_attempt_at: Some(format_time(record.last_attempt_at)),
            },
            None => DirectoryStatus {
                state: if syncing { "syncing" } else { "never" }.to_string(),
                failure_code: None,
                member_count: 0,
                department_count: 0,
                synced_at: None,
                last_attempt_at: None,
            },
        }
    }

    /// One bounded page of the account's directory.
    ///
    /// An empty or whitespace-only `q` reads the whole book, so one endpoint
    /// covers browsing and search. `limit` is clamped to
    /// [`MAX_DIRECTORY_ENTRY_PAGE`]; the status counts always describe the whole
    /// stored snapshot, never this page.
    pub async fn directory_page(
        &self,
        user_id: &str,
        offset: usize,
        limit: usize,
        query: Option<&str>,
    ) -> Result<DirectoryResponse, ApiError> {
        let limit = limit.clamp(1, MAX_DIRECTORY_ENTRY_PAGE);
        let entries = match query.map(str::trim).filter(|query| !query.is_empty()) {
            Some(query) => {
                self.store
                    .search_directory(user_id, query, offset, limit)
                    .await?
            }
            None => self.store.directory_entries(user_id, offset, limit).await?,
        };
        let status = self.directory_status(user_id).await?;
        Ok(DirectoryResponse {
            status,
            entries: entries
                .into_iter()
                .map(|entry| DirectoryEntry {
                    account: entry.account,
                    display_name: entry.display_name,
                })
                .collect(),
            offset,
            limit,
        })
    }

    /// Starts an explicit directory refresh and returns the current status.
    ///
    /// One sync per account runs at a time and a start inside the cooldown is
    /// coalesced into the running/recent attempt, so a client cannot create a
    /// retry storm. The response is the status, not the download.
    pub async fn refresh_directory(&self, user_id: &str) -> Result<DirectoryStatus, ApiError> {
        self.binding.start_directory_sync(user_id).await?;
        self.directory_status(user_id).await
    }

    /// Binds the web account's own legacy RTX account.
    ///
    /// Internal wiring, not a product endpoint: the HTTP binding route is gone
    /// and the only sign-in is a credential LOGIN, which uses the same store
    /// mechanics. The password borrow is used here and only here: it is
    /// narrowed and hashed into the two compatibility digests inside this call,
    /// and no reachable code path past this point can retain it. The stored row
    /// holds the digests, the server address and the RTX account name — never
    /// the password, never a digest in any response.
    ///
    /// The opaque dword of an existing binding for the same RTX account is
    /// reused; a binding to a different RTX account gets a fresh dword. The
    /// binding and configuration are replaced together in one store
    /// transaction, so no orphaned configuration is left behind.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidRequest`] for an invalid host, port, account or
    /// password shape; [`ApiError::Conflict`] when another web account already
    /// holds the RTX account; [`ApiError::Internal`] for backend failures.
    pub async fn bind_legacy(
        &self,
        user_id: &str,
        server_host: &str,
        server_port: u16,
        rtx_account: &str,
        password: &NarrowedPassword<'_>,
    ) -> Result<LegacyBindingView, ApiError> {
        // Validate and derive before touching the coordinator: an invalid
        // request must not create a per-account coordinator entry.
        LegacyConfig::validate(server_host, server_port, rtx_account)
            .map_err(legacy_config_api_error)?;
        let digests = derive_password_digests(password)?;

        // Reserve before spawning so a burst cannot create unbounded owner
        // tasks; an exhausted budget is an explicit overload error.
        let permit = self.binding.try_reserve()?;
        // The detached task owns the write and the reconciliation from before
        // the commit. Dropping this request only drops the `JoinHandle`; the
        // task finishes the mutation.
        let coordinator = Arc::clone(&self.binding);
        let account = user_id.to_string();
        let host = server_host.to_string();
        let rtx = rtx_account.to_string();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            coordinator
                .run_bind(account, host, server_port, rtx, digests)
                .await
        });
        Self::await_mutation(handle).await?;

        Ok(LegacyBindingView {
            server_host: server_host.to_string(),
            server_port,
            rtx_account: rtx_account.to_string(),
            session_connected: self.gateway.is_connected(user_id).await,
        })
    }

    /// Removes the web account's legacy binding and configuration.
    ///
    /// Any live legacy session for the account is closed; the next message to
    /// the account therefore reports `unavailable` instead of pretending a
    /// session still exists.
    pub async fn unbind_legacy(&self, user_id: &str) -> Result<bool, ApiError> {
        let permit = self.binding.try_reserve()?;
        let coordinator = Arc::clone(&self.binding);
        let account = user_id.to_string();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            coordinator.run_unbind(account).await
        });
        Self::await_mutation(handle).await
    }

    /// The web account's legacy binding state, excluding every secret.
    ///
    /// `Ok(None)` means the account has no binding; a backend failure is an
    /// error rather than a silent `None`.
    pub async fn legacy_binding_state(
        &self,
        user_id: &str,
    ) -> Result<Option<LegacyBindingView>, ApiError> {
        // Surface a gateway that could not be reconciled instead of serving the
        // stored binding as if it were live. This lookup never creates an entry.
        if self.binding.reconcile_deferred(user_id).await {
            return Err(ApiError::Internal);
        }
        let Some(config) = self.store.legacy_config(user_id).await? else {
            return Ok(None);
        };
        let session_connected = self.gateway.is_connected(user_id).await;
        Ok(Some(LegacyBindingView {
            server_host: config.rtx_host,
            server_port: config.rtx_port,
            rtx_account: config.rtx_account,
            session_connected,
        }))
    }

    /// Signs the account out everywhere.
    ///
    /// It revokes every session that existed when the request arrived, records
    /// a durable suppression and closes the live legacy session, so no queued
    /// send or background reconnect can sign the account back in. The stored
    /// binding, account row, messages and images are preserved, and only a new
    /// successful credential sign-in clears the suppression.
    ///
    /// The mutation runs in a detached task so a dropped request cannot leave a
    /// partially signed-out account; a newer sign-in that completed after
    /// `cutoff` survives and is reported by `suppressed == false`.
    pub async fn logout_account(
        &self,
        user_id: &str,
        cutoff: OffsetDateTime,
    ) -> Result<AccountLogout, ApiError> {
        let permit = self.binding.try_reserve()?;
        let coordinator = Arc::clone(&self.binding);
        let account = user_id.to_string();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            coordinator.run_logout(account, cutoff).await
        });
        Self::await_mutation(handle).await
    }

    /// Contacts visible to `user_id`.
    ///
    /// The address book is exactly the caller's peers: names recorded by
    /// traffic and manual entries the user added. No compiled directory is
    /// mixed in, so an account that never exchanged traffic is not a contact.
    pub async fn contacts(&self, user_id: &str) -> Result<Vec<Contact>, ApiError> {
        let mut contacts = self.peers(user_id).await?;
        contacts.sort_by(|left, right| left.user_id.cmp(&right.user_id));
        Ok(contacts)
    }

    /// Peers the caller has actually addressed or heard from.
    ///
    /// The union of the recorded legacy peers and every peer with a stored
    /// message, so a name that only received an inbound legacy message is
    /// present even before anything is sent to it. The RTX server's own roster
    /// is not synced.
    pub async fn peers(&self, user_id: &str) -> Result<Vec<Contact>, ApiError> {
        let mut peers = Vec::new();
        for record in self.store.legacy_peers(user_id).await? {
            if record.peer_id == user_id {
                continue;
            }
            peers.push(
                self.contact_user(
                    &record.peer_id,
                    record.alias.as_deref(),
                    contact_source(record.source),
                    record.remark.as_deref(),
                )
                .await?,
            );
        }
        for summary in self
            .recent_conversations(user_id, MAX_RECENT_CONVERSATIONS)
            .await?
        {
            if peers.iter().any(|peer| peer.user_id == summary.peer_id) {
                continue;
            }
            peers.push(
                self.contact_user(&summary.peer_id, None, ContactSource::Rtx, None)
                    .await?,
            );
        }
        peers.sort_by(|left, right| left.user_id.cmp(&right.user_id));
        Ok(peers)
    }

    /// Builds an address-book entry, preferring a stored account over a name.
    ///
    /// `remark` is carried through untouched: it is a local label and takes
    /// part in no identity, routing or wire decision.
    async fn contact_user(
        &self,
        peer_id: &str,
        alias: Option<&str>,
        source: ContactSource,
        remark: Option<&str>,
    ) -> Result<Contact, ApiError> {
        let remark = remark.map(str::to_string);
        if let Some(record) = self.store.account(peer_id).await? {
            return Ok(Contact {
                user_id: record.user_id,
                display_name: alias.map(str::to_string).unwrap_or(record.display_name),
                realm: record.realm,
                native_enrolled: record.native_enrolled,
                source,
                remark,
            });
        }
        Ok(Contact {
            user_id: peer_id.to_string(),
            display_name: alias
                .map(str::to_string)
                .unwrap_or_else(|| peer_id.to_string()),
            realm: Realm::Rtx,
            native_enrolled: false,
            source,
            remark,
        })
    }

    /// Adds a manual contact, or refreshes an existing manual entry.
    ///
    /// Adding a name that traffic already recorded is refused with `409`
    /// instead of quietly attaching the remark to an `rtx` row. The row is a
    /// single peer record owned by the protocol; promoting it would make a
    /// traffic-derived entry editable and a later traffic upsert would have to
    /// either lose the remark or take ownership of the user's label. Refusing
    /// loses nothing and tells the caller why.
    pub async fn add_contact(
        &self,
        user_id: &str,
        peer_id: &str,
        remark: Option<&str>,
    ) -> Result<Contact, ApiError> {
        let peer_id = peer_id.trim();
        validate_recipient_name(peer_id)
            .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
        if peer_id == user_id {
            return Err(ApiError::InvalidRequest(
                "contact must differ from self".to_string(),
            ));
        }
        let remark = validate_remark(remark)?;
        let record = self
            .store
            .add_manual_contact(
                user_id,
                peer_id,
                remark.as_deref(),
                OffsetDateTime::now_utc(),
            )
            .await?;
        // The store leaves a traffic-derived row untouched; the caller sees a
        // typed conflict rather than a silent no-op.
        if record.source == crate::store::ContactSource::Rtx {
            return Err(ApiError::Conflict(
                "this name already exists as an RTX contact and cannot be added to 我的联系人"
                    .to_string(),
            ));
        }
        self.contact_user(
            &record.peer_id,
            record.alias.as_deref(),
            ContactSource::Manual,
            record.remark.as_deref(),
        )
        .await
    }

    /// Sets or clears the local remark of a manual contact.
    ///
    /// A traffic-derived peer is refused with `409`: the read-only address book
    /// is owned by the protocol, not by this user.
    pub async fn set_contact_remark(
        &self,
        user_id: &str,
        peer_id: &str,
        remark: Option<&str>,
    ) -> Result<Contact, ApiError> {
        let remark = validate_remark(remark)?;
        let record = self
            .store
            .set_contact_remark(
                user_id,
                peer_id,
                remark.as_deref(),
                OffsetDateTime::now_utc(),
            )
            .await?;
        self.contact_user(
            &record.peer_id,
            record.alias.as_deref(),
            contact_source(record.source),
            record.remark.as_deref(),
        )
        .await
    }

    /// Removes a manual contact. Its messages are untouched.
    pub async fn delete_contact(&self, user_id: &str, peer_id: &str) -> Result<bool, ApiError> {
        Ok(self.store.delete_contact(user_id, peer_id).await?)
    }

    /// Deletes the caller's messages with one peer and reports how many rows
    /// were removed. The contact entry and the peer's own rows stay.
    pub async fn delete_conversation(
        &self,
        user_id: &str,
        peer_id: &str,
    ) -> Result<usize, ApiError> {
        if peer_id == user_id {
            return Err(ApiError::InvalidRequest(
                "peer must differ from self".to_string(),
            ));
        }
        Ok(self.store.delete_conversation(user_id, peer_id).await?)
    }

    /// The caller's conversations, newest first.
    pub async fn recent_conversations(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<ConversationSummary>, ApiError> {
        Ok(self
            .store
            .recent_conversations(user_id, limit)
            .await?
            .into_iter()
            .map(|record| ConversationSummary {
                peer_id: record.peer_id,
                last_message_at: format_time(record.last_message_at),
                last_body: record.last_body,
                last_route: record.last_route,
                native: record.native,
            })
            .collect())
    }

    /// Store and accept a validated message, selecting its route once.
    ///
    /// The recipient is an **RTX account name**. It may or may not have an
    /// account row here: a name that names an enrolled native account stays
    /// native, and every other name is handed to the legacy gateway. No
    /// account row is created for a name that does not exist. The route depends
    /// on the recipient's native enrollment, never on gateway liveness, so an
    /// image to a native recipient is stored locally and never uploaded to
    /// port 8003.
    ///
    /// Accepts a message from an authenticated web session.
    ///
    /// The session's token is revalidated inside the send critical section
    /// ([`Self::accept_message_locked`]), not only when the request arrived: a
    /// request that was authorized before an account-wide logout and resumes
    /// after a newer sign-in has cleared the suppression must still fail
    /// closed, so it can never dispatch through the new session's gate.
    ///
    /// The `(sender, client_message_id)` record is checked before any
    /// route/gateway work. For a legacy recipient the row and its image are
    /// written **before** the gateway is asked to send, and the outcome is
    /// recorded afterwards: a crash, a cancellation or a storage failure after
    /// the gateway accepted therefore cannot erase the idempotency record and
    /// make a retry send a second frame. The row stays `pending` when the
    /// result could not be stored, which claims nothing about the wire.
    /// Capacity is checked before the gateway too, so a rejected message is
    /// never dispatched.
    pub async fn accept_message(
        &self,
        session: &Session,
        request: SendMessageRequest,
    ) -> Result<Message, ApiError> {
        self.accept_message_authorized(&session.user_id, Some(session), request)
            .await
    }

    /// Accepts a message for an account whose identity was established
    /// in-process: the development mock's inbound injection and unit tests.
    ///
    /// There is no token to revalidate here, so the caller is trusted by
    /// construction. The HTTP route uses [`Self::accept_message`] instead.
    #[cfg(any(test, feature = "dev-mock"))]
    pub async fn accept_message_for_account(
        &self,
        sender_id: &str,
        request: SendMessageRequest,
    ) -> Result<Message, ApiError> {
        self.accept_message_authorized(sender_id, None, request)
            .await
    }

    async fn accept_message_authorized(
        &self,
        sender_id: &str,
        session: Option<&Session>,
        request: SendMessageRequest,
    ) -> Result<Message, ApiError> {
        validate_recipient_name(&request.recipient_id)
            .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
        if request.recipient_id == sender_id {
            return Err(ApiError::InvalidRequest(
                "recipient must differ from sender".to_string(),
            ));
        }
        if request.image.is_some() && request.file.is_some() {
            return Err(ApiError::InvalidRequest(
                "one message may carry an image or a file, not both".to_string(),
            ));
        }
        if request.body.trim().is_empty() && request.image.is_none() && request.file.is_none() {
            return Err(ApiError::InvalidRequest(
                "body must not be blank".to_string(),
            ));
        }
        if request.body.len() > MAX_BODY_BYTES {
            return Err(ApiError::PayloadTooLarge(format!(
                "body exceeds {MAX_BODY_BYTES} bytes"
            )));
        }
        if uuid::Uuid::parse_str(&request.client_message_id).is_err() {
            return Err(ApiError::InvalidRequest(
                "client_message_id must be a UUID".to_string(),
            ));
        }

        // One idempotency key is one critical section. The existence check, the
        // gateway dispatch and the row writes must not interleave with
        // themselves, or two concurrent retries both reach the wire.
        let client_message_id = request.client_message_id.clone();
        // Test seam: the caller is authenticated but has not entered the
        // lifecycle gate yet.
        #[cfg(test)]
        self.binding.pause_before_send_gate().await;
        self.with_send_lock(sender_id, &client_message_id, async move {
            self.accept_message_locked(sender_id, session, request)
                .await
        })
        .await
    }

    /// Whether the session's own token is still live and activated for its
    /// account.
    ///
    /// Called while a send holds the lifecycle gate for reading, so it must not
    /// activate a provisional row: activation takes that same gate for writing
    /// and would deadlock against it. Authentication already activated the
    /// token before the handler ran, so a provisional row here means the token
    /// was revoked or replaced, and the send fails closed.
    async fn ensure_session_live(&self, session: &Session) -> Result<(), ApiError> {
        let now = OffsetDateTime::now_utc();
        match self.store.session(&session.digest).await? {
            Some(stored)
                if stored.user_id == session.user_id
                    && !stored.provisional
                    && stored.expires_at > now =>
            {
                Ok(())
            }
            _ => Err(ApiError::Unauthorized),
        }
    }

    async fn accept_message_locked(
        &self,
        sender_id: &str,
        session: Option<&Session>,
        request: SendMessageRequest,
    ) -> Result<Message, ApiError> {
        // Take the account's lifecycle gate for reading before validating the
        // token, and keep it for the entire accepted operation. A sign-in or an
        // account-wide logout must take the same gate for writing, so neither
        // can complete between this validation and the dispatch below: the
        // request either dispatches before the change or is rejected by the
        // validation, never both.
        let (_auth_binding, _auth) = self.binding.auth_read(sender_id).await?;
        // Revalidate the caller inside the critical section, before the
        // idempotency lookup: a request paused here across a logout must not
        // even return the earlier row, because its authorization is gone.
        if let Some(session) = session {
            self.ensure_session_live(session).await?;
        }
        // Test seam: the token check passed and the operation is still holding
        // the read gate, before the gate or native insert.
        #[cfg(test)]
        self.binding.pause_after_send_check().await;
        let attachment = match (request.image.as_ref(), request.file.as_ref()) {
            (Some(image), _) => Some(decode_outbound_image(image)?),
            (None, Some(file)) => Some(decode_outbound_file(file)?),
            (None, None) => None,
        };

        if let Some(existing) = self
            .store
            .find_by_client_id(sender_id, &request.client_message_id)
            .await?
        {
            if existing.recipient_id != request.recipient_id || existing.body != request.body {
                return Err(ApiError::Conflict(
                    "client_message_id already used with different content".to_string(),
                ));
            }
            // A row still marked `pending` is a dispatch that began but never
            // recorded a result. It is returned as stored and never re-sent,
            // because the frames may already be on the wire.
            return self
                .confirm_stored_attachment(existing, attachment.as_ref())
                .await;
        }

        // Capacity is checked before any route or gateway work. The store
        // re-checks on insert, which stays the authoritative decision.
        if self.store.message_count().await? >= self.config.message_capacity {
            return Err(ApiError::CapacityExceeded(
                "message capacity reached; server will not evict silently".to_string(),
            ));
        }

        // A recipient that has been activated by a successful sign-in is
        // signed in to this service and stays native; every other name can only
        // be reached through RTX. The account row is the authority: a name that
        // never signed in has no activated row.
        let native = match self.store.account(&request.recipient_id).await? {
            Some(record) => record.native_enrolled,
            None => false,
        };
        let message_id = uuid::Uuid::new_v4().to_string();
        let created_at = OffsetDateTime::now_utc();

        if native {
            // The native route writes no gateway frame and therefore has no
            // epoch gate, so it revalidates the caller here as well: a logout
            // that landed between the check above and this insert must not be
            // overtaken by a native row. An in-process caller has no token.
            if let Some(session) = session {
                self.ensure_session_live(session).await?;
                if self.store.is_session_suppressed(sender_id).await? {
                    return Err(ApiError::ProviderUnavailable(
                        "the account is signed out; sign in again".to_string(),
                    ));
                }
            }
            let inserted = self
                .store
                .insert_message_with_attachment(
                    NewMessage {
                        message_id: &message_id,
                        sender_id,
                        recipient_id: &request.recipient_id,
                        client_message_id: &request.client_message_id,
                        body: &request.body,
                        route: Route::Native,
                        gateway_outcome: GatewayOutcome::NotApplicable,
                        created_at,
                    },
                    attachment.as_ref().map(new_message_attachment),
                    self.config.message_capacity,
                )
                .await?;
            // A writer in another process can win the key between our lookup
            // and the insert; its row is the accepted one, and the same content
            // rules apply.
            let stored = if inserted.message_id == message_id {
                inserted
            } else {
                self.confirm_stored_attachment(inserted, attachment.as_ref())
                    .await?
            };
            if stored.message_id == message_id {
                let _ = self
                    .events
                    .send(ServerEvent::Message(Box::new(stored.clone())));
            }
            return Ok(stored);
        }

        // Build the authorization gate before the deferred read: a quiesce
        // that runs between the read and the gateway use still invalidates the
        // gate, so a stale post-quiescence session is never installed or used.
        let gate = self.binding.session_gate(sender_id).await?;
        // A signed-out account must not reconnect through a stale send. The
        // store write of the suppression happens before the logout bumps the
        // send epoch, so this check and the gate together close the race.
        if self.store.is_session_suppressed(sender_id).await? {
            return Err(ApiError::ProviderUnavailable(
                "the account is signed out; sign in with the RTX password again".to_string(),
            ));
        }
        // A binding whose gateway reconcile was deferred must not send through
        // the stale session. Both preconditions run before the durable row so
        // no `pending` row can exist for a send that was never attempted.
        if self.binding.reconcile_deferred(sender_id).await {
            return Err(ApiError::ProviderUnavailable(
                "the account's legacy binding is still being reconciled; retry shortly".to_string(),
            ));
        }

        // The row and its attachment are one write, and that write happens before
        // the dispatch: the outcome update below may fail, but the evidence
        // that this key was accepted does not depend on it.
        let inserted = self
            .store
            .insert_message_with_attachment(
                NewMessage {
                    message_id: &message_id,
                    sender_id,
                    recipient_id: &request.recipient_id,
                    client_message_id: &request.client_message_id,
                    body: &request.body,
                    route: Route::LegacyGateway,
                    gateway_outcome: GatewayOutcome::Pending,
                    created_at,
                },
                attachment.as_ref().map(new_message_attachment),
                self.config.message_capacity,
            )
            .await?;
        let pending = if inserted.message_id == message_id {
            inserted
        } else {
            // Another writer owns this key; it owns the dispatch too, so this
            // request must not reach the wire.
            return self
                .confirm_stored_attachment(inserted, attachment.as_ref())
                .await;
        };

        let delivery = LegacyDelivery {
            recipient: &request.recipient_id,
            body: &request.body,
            image: attachment
                .as_ref()
                .filter(|attachment| attachment.kind.is_image())
                .map(|image| LegacyImage {
                    file_name: &image.file_name,
                    bytes: &image.bytes,
                }),
            file: attachment
                .as_ref()
                .filter(|attachment| attachment.kind.is_file())
                .map(|file| LegacyFile {
                    file_name: &file.file_name,
                    bytes: &file.bytes,
                }),
        };
        let outcome = self.gateway.deliver_gated(sender_id, &delivery, gate).await;
        let stored = match self
            .store
            .record_gateway_outcome(&message_id, outcome)
            .await
        {
            Ok(updated) => updated,
            Err(error) => {
                // The result could not be made durable. The row keeps
                // `pending`, which claims nothing about the wire and keeps the
                // key so a retry never sends a second frame; it must not be
                // reported as the observed success either.
                tracing::warn!(
                    error = %error,
                    outcome = ?outcome,
                    "gateway outcome could not be stored; message stays pending"
                );
                pending
            }
        };

        // A name accepted for the legacy gateway becomes one of the sender's
        // peers, so it appears in 最近聊天/通讯录 even if the thread is later
        // trimmed from memory. Native recipients are accounts, not legacy peers.
        if let Err(error) = self
            .store
            .upsert_legacy_peer(
                sender_id,
                &request.recipient_id,
                Some(&request.recipient_id),
                OffsetDateTime::now_utc(),
            )
            .await
        {
            tracing::warn!(error = %error, "outbound legacy peer could not be recorded");
        }

        let _ = self
            .events
            .send(ServerEvent::Message(Box::new(stored.clone())));
        Ok(stored)
    }

    /// Accepts an identical retry only when it really carries the same content.
    ///
    /// The inline attachment is part of the message content, not an optional
    /// extra: the same key with different bytes, a different kind, a different
    /// media type or a different attachment presence is a conflict, never a
    /// silent replacement or an upgrade of a stored text message.
    async fn confirm_stored_attachment(
        &self,
        existing: Message,
        attachment: Option<&OutboundAttachmentData>,
    ) -> Result<Message, ApiError> {
        match (
            existing.image.is_some(),
            existing.file.is_some(),
            attachment,
        ) {
            (false, false, None) => Ok(existing),
            (true, false, Some(image)) if image.kind.is_image() => {
                let stored = self
                    .store
                    .message_image(&existing.message_id)
                    .await?
                    .ok_or(ApiError::Internal)?;
                if stored.content_type == image.content_type && stored.bytes == image.bytes {
                    Ok(existing)
                } else {
                    Err(ApiError::Conflict(
                        "client_message_id already used with a different image".to_string(),
                    ))
                }
            }
            (false, true, Some(file)) if file.kind.is_file() => {
                let stored = self
                    .store
                    .message_file(&existing.message_id)
                    .await?
                    .ok_or(ApiError::Internal)?;
                if stored.file_name == file.file_name && stored.bytes == file.bytes {
                    Ok(existing)
                } else {
                    Err(ApiError::Conflict(
                        "client_message_id already used with a different file".to_string(),
                    ))
                }
            }
            _ => Err(ApiError::Conflict(
                "client_message_id already used with different content".to_string(),
            )),
        }
    }

    /// Runs `work` under the per-key send lock.
    ///
    /// The entry is reference-counted and removed by [`SendLockGuard`] on drop,
    /// including when this future is cancelled while it waits for or holds the
    /// gate. The map is therefore bounded by concurrent sends, never by
    /// cancelled history.
    async fn with_send_lock<T>(
        &self,
        sender_id: &str,
        client_message_id: &str,
        work: impl Future<Output = T>,
    ) -> T {
        let key = format!("{sender_id}\u{1f}{client_message_id}");
        let gate = {
            let mut locks = self
                .send_locks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Arc::clone(
                locks
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        // The guard is built before awaiting the gate, so a cancellation while
        // waiting still runs its `Drop` and prunes the entry. The gate handle
        // lives only in the guard, so an unused entry is exactly the map's
        // reference plus this one.
        let mut guard = SendLockGuard {
            locks: &self.send_locks,
            key,
            gate,
            held: None,
        };
        let held = Arc::clone(&guard.gate).lock_owned().await;
        guard.held = Some(held);
        work.await
    }

    /// Messages exchanged between `user_id` and `peer`, oldest first.
    ///
    /// A peer is accepted when it has an account row or the caller already
    /// has rows with it. A legacy peer that only wrote to (or was written by)
    /// this caller therefore keeps its history readable, while a name that
    /// never appears in any row is still rejected.
    pub async fn conversation(&self, user_id: &str, peer: &str) -> Result<Vec<Message>, ApiError> {
        if peer == user_id {
            return Err(ApiError::InvalidRequest(
                "peer must differ from self".to_string(),
            ));
        }
        let messages = self.store.conversation(user_id, peer).await?;
        if messages.is_empty() && self.store.account(peer).await?.is_none() {
            return Err(ApiError::InvalidRequest("unknown peer".to_string()));
        }
        Ok(messages)
    }

    /// Every stored message, oldest first (diagnostics and tests).
    pub async fn messages(&self) -> Result<Vec<Message>, ApiError> {
        Ok(self.store.messages().await?)
    }

    /// The stored image of one message, when the caller is a participant.
    ///
    /// A message that does not exist, a caller who is neither sender nor
    /// recipient, and a message with no image all return `None`, so the route
    /// cannot be used to probe which message ids exist.
    pub async fn message_image(
        &self,
        user_id: &str,
        message_id: &str,
    ) -> Result<Option<crate::store::StoredMessageImage>, ApiError> {
        let Some(message) = self.store.message(message_id).await? else {
            return Ok(None);
        };
        if message.sender_id != user_id && message.recipient_id != user_id {
            return Ok(None);
        }
        Ok(self.store.message_image(message_id).await?)
    }

    /// The stored ordinary file of one message, when the caller is a
    /// participant.
    ///
    /// The same participation rule as [`Self::message_image`]: a missing message,
    /// a non-participant and a message without a file all return `None`, so the
    /// route cannot probe which message ids exist.
    pub async fn message_file(
        &self,
        user_id: &str,
        message_id: &str,
    ) -> Result<Option<crate::store::StoredMessageFile>, ApiError> {
        let Some(message) = self.store.message(message_id).await? else {
            return Ok(None);
        };
        if message.sender_id != user_id && message.recipient_id != user_id {
            return Ok(None);
        }
        Ok(self.store.message_file(message_id).await?)
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound { entity } => ApiError::NotFound(format!("{entity} not found")),
            StoreError::IdempotencyConflict => ApiError::Conflict(
                "client_message_id already used with different content".to_string(),
            ),
            StoreError::SessionCapacity { max } => ApiError::CapacityExceeded(format!(
                "session capacity of {max} reached; retry after sessions expire"
            )),
            StoreError::MessageCapacity { max } => ApiError::CapacityExceeded(format!(
                "message capacity of {max} reached; server will not evict silently"
            )),
            StoreError::ForeignKeyViolation(ref detail) => {
                // A foreign key violation means the server wrote a row that
                // references an account the store does not know. That is a
                // programming error, not a client mistake: it stays a 500,
                // but the log line says what happened instead of hiding it
                // behind a generic backend failure.
                tracing::error!(error = %error, detail = %detail, "durable store foreign key violation");
                ApiError::Internal
            }
            StoreError::CredentialLength { .. }
            | StoreError::OpaqueDwordRange { .. }
            | StoreError::Backend(_) => {
                // The message is a backend/SQLite diagnostic and never carries
                // credential bytes; the client only sees `internal`.
                tracing::error!(error = %error, "durable store failure");
                ApiError::Internal
            }
            StoreError::ImageTooLarge { max, actual } => {
                tracing::error!(max, actual, "an accepted image exceeded the store bound");
                ApiError::CapacityExceeded(format!(
                    "image of {actual} bytes exceeds the {max}-byte limit"
                ))
            }
            StoreError::InvalidImageContentType => {
                tracing::error!("an invalid image media type reached the store");
                ApiError::Internal
            }
            StoreError::ImageUnavailable => {
                // The row exists but its bytes cannot be read. This is a
                // deployment fault (a lost or replaced file); it is reported as
                // a server failure rather than pretending the image is absent.
                tracing::error!("a referenced image file is missing or unreadable");
                ApiError::Internal
            }
            StoreError::FileTooLarge { max, actual } => {
                tracing::error!(max, actual, "an accepted file exceeded the store bound");
                ApiError::CapacityExceeded(format!(
                    "file of {actual} bytes exceeds the {max}-byte limit"
                ))
            }
            StoreError::InvalidFileName => {
                tracing::error!("an invalid file name reached the store");
                ApiError::Internal
            }
            StoreError::FileUnavailable => {
                // As for images: a committed row whose bytes cannot be read is a
                // deployment fault, never a 404 that hides it.
                tracing::error!("a referenced file is missing or unreadable");
                ApiError::Internal
            }
            StoreError::LegacyAccountInUse => ApiError::Conflict(
                "this RTX account is already bound to another web account".to_string(),
            ),
            StoreError::ContactReadOnly => ApiError::Conflict(
                "this contact comes from RTX and cannot be edited here".to_string(),
            ),
            StoreError::InvalidLegacyConfig(_) => {
                // Only reachable through `set_legacy_config` called directly;
                // the HTTP path validates first and maps this to 400 there.
                tracing::error!(error = %error, "invalid legacy configuration accepted");
                ApiError::Internal
            }
            StoreError::DirectoryPageTooLarge { max } => {
                ApiError::InvalidRequest(format!("directory page exceeds the {max}-row limit"))
            }
            StoreError::InvalidDirectoryQuery => {
                ApiError::InvalidRequest("directory query is not acceptable".to_string())
            }
            StoreError::InvalidDirectorySnapshot(reason) => {
                // A caller handed the store a snapshot the parser would never
                // produce: a programming error, not a client mistake.
                tracing::error!(reason, "an invalid directory snapshot reached the store");
                ApiError::Internal
            }
            #[cfg(feature = "dev-mock")]
            StoreError::DevMockDatabaseOwnership(_) => {
                tracing::error!(error = %error, "refused a database that the dev mock does not own");
                ApiError::Internal
            }
        }
    }
}

/// Render a timestamp as RFC 3339 UTC.
pub fn format_time(value: OffsetDateTime) -> String {
    value
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Maps a directory download failure to the bounded stored code.
fn directory_failure_code(error: DirectorySyncError) -> DirectoryFailureCode {
    match error {
        DirectorySyncError::NoSession | DirectorySyncError::Transport => {
            DirectoryFailureCode::Transport
        }
        DirectorySyncError::Protocol => DirectoryFailureCode::Protocol,
        DirectorySyncError::Timeout => DirectoryFailureCode::Timeout,
        DirectorySyncError::Container => DirectoryFailureCode::Container,
        DirectorySyncError::Document => DirectoryFailureCode::Document,
    }
}

/// Converts a stored contact source to its wire-facing value.///
/// The two are deliberately separate types: the store owns the persisted
/// vocabulary, the protocol owns the API vocabulary.
fn contact_source(source: crate::store::ContactSource) -> ContactSource {
    match source {
        crate::store::ContactSource::Rtx => ContactSource::Rtx,
        crate::store::ContactSource::Manual => ContactSource::Manual,
    }
}

/// Validates and normalises a local contact remark.
///
/// The remark is a display-only label: it never reaches the wire, so it is not
/// validated against the recipient-name rules. It is trimmed, bounded and kept
/// to a single line. An empty or whitespace-only value clears the remark.
fn validate_remark(remark: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = remark else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_REMARK_CHARS {
        return Err(ApiError::InvalidRequest(format!(
            "remark exceeds {MAX_REMARK_CHARS} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ApiError::InvalidRequest(
            "remark must be a single line without control characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Derives the legacy credential digests from a narrowed password.
///
/// The password must be ASCII, where the narrow byte length and the wide
/// (UTF-16) code-unit count agree exactly; a non-ASCII password is rejected
/// rather than silently deriving digests a real client would never send. This
/// runs in the request before the detached task exists, so no cleartext
/// password ever enters a spawned task.
fn derive_password_digests(password: &NarrowedPassword<'_>) -> Result<CredentialDigests, ApiError> {
    if !password.bytes.iter().all(|byte| byte.is_ascii()) {
        return Err(ApiError::InvalidRequest(
            "password must be ASCII: this build cannot narrow a non-ASCII password to the legacy code page, and a wrong narrowing would derive credential digests the legacy server rejects"
                .to_string(),
        ));
    }
    if password.wide_count != password.bytes.len() {
        return Err(ApiError::InvalidRequest(
            "the password's wide code-unit count does not match its narrowed byte length"
                .to_string(),
        ));
    }
    derive_credential_digests(password).map_err(|error| {
        // The credential error carries counts only, never password bytes.
        ApiError::InvalidRequest(format!("password is not usable: {error}"))
    })
}

/// Validates the inputs of a credential sign-in before anything is derived or
/// written.
///
/// The host, port and account rules are the legacy configuration's own; the
/// account additionally must be addressable as a recipient (no NUL, no `;`).
/// The password is ASCII-only and at most 16 characters for the same reason as
/// a bind: this build has no code-page converter, and the legacy digest split
/// indexes a 16-byte window.
fn validate_rtx_sign_in(
    server_host: &str,
    server_port: u16,
    rtx_account: &str,
    password: &str,
) -> Result<(), ApiError> {
    LegacyConfig::validate(server_host, server_port, rtx_account)
        .map_err(legacy_config_api_error)?;
    validate_recipient_name(rtx_account)
        .map_err(|error| ApiError::InvalidRequest(format!("invalid RTX account: {error}")))?;
    if password.is_empty() {
        return Err(ApiError::InvalidRequest(
            "password must not be empty".to_string(),
        ));
    }
    if !password.bytes().all(|byte| byte.is_ascii()) {
        return Err(ApiError::InvalidRequest(
            "password must be ASCII: this build cannot narrow a non-ASCII password to the legacy code page"
                .to_string(),
        ));
    }
    if password.len() > MAX_CREDENTIAL_WIDE_COUNT {
        return Err(ApiError::InvalidRequest(format!(
            "password must be at most {MAX_CREDENTIAL_WIDE_COUNT} characters"
        )));
    }
    Ok(())
}

/// Maps a configuration validation failure to its client-facing error.
fn legacy_config_api_error(error: StoreError) -> ApiError {
    match error {
        StoreError::InvalidLegacyConfig(detail) => ApiError::InvalidRequest(detail),
        // Validation can produce no other variant today; any future variant
        // stays an opaque internal failure.
        _ => ApiError::Internal,
    }
}

/// Allocates a nonzero opaque dword from derived material.
///
/// The dword is an opaque legacy value echoed in response frames; the legacy
/// server's own allocation is likewise meaning-free. The digest bytes give a
/// stable value per identity without introducing a counter that a restart
/// would reset.
fn allocate_opaque_dword(digests: &CredentialDigests) -> u32 {
    let bytes = digests.primary();
    let candidate = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if candidate == 0 {
        u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7] ^ 0x01])
    } else {
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ApiError;
    use crate::store::{CommitGate, CommitMethod};

    fn state() -> AppState {
        AppState::new(Config::default())
    }

    fn request(client_message_id: &str, recipient_id: &str, body: &str) -> SendMessageRequest {
        SendMessageRequest {
            client_message_id: client_message_id.to_string(),
            recipient_id: recipient_id.to_string(),
            body: body.to_string(),
            image: None,
            file: None,
        }
    }

    fn image_request(
        client_message_id: &str,
        recipient_id: &str,
        body: &str,
        bytes: &[u8],
    ) -> SendMessageRequest {
        SendMessageRequest {
            client_message_id: client_message_id.to_string(),
            recipient_id: recipient_id.to_string(),
            body: body.to_string(),
            image: Some(SendMessageImage {
                data_base64: encode_base64(bytes),
            }),
            file: None,
        }
    }

    fn encode_base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            out.push(ALPHABET[(b[0] >> 2) as usize] as char);
            out.push(ALPHABET[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
            out.push(if chunk.len() > 1 {
                ALPHABET[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                ALPHABET[(b[2] & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    /// A gateway that counts dispatches and can be held inside one.
    struct CountingGateway {
        dispatches: std::sync::atomic::AtomicUsize,
        outcome: GatewayOutcome,
        gated: bool,
        entered: tokio::sync::watch::Sender<bool>,
        release: tokio::sync::watch::Sender<bool>,
    }

    impl CountingGateway {
        fn new(outcome: GatewayOutcome, gated: bool) -> Self {
            Self {
                dispatches: std::sync::atomic::AtomicUsize::new(0),
                outcome,
                gated,
                entered: tokio::sync::watch::channel(false).0,
                release: tokio::sync::watch::channel(false).0,
            }
        }

        fn dispatches(&self) -> usize {
            self.dispatches.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn release(&self) {
            self.release.send_replace(true);
        }

        async fn wait_entered(&self) {
            wait_gate(&self.entered).await;
        }
    }

    #[async_trait::async_trait]
    impl LegacyGateway for CountingGateway {
        async fn deliver(
            &self,
            _sender_id: &str,
            _delivery: &LegacyDelivery<'_>,
        ) -> GatewayOutcome {
            self.dispatches
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.entered.send_replace(true);
            if self.gated {
                wait_gate(&self.release).await;
            }
            self.outcome
        }
    }

    fn send_lock_key(sender_id: &str, client_message_id: &str) -> String {
        format!("{sender_id}\u{1f}{client_message_id}")
    }

    fn send_lock_entries(state: &AppState) -> usize {
        state
            .send_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    fn send_lock_refs(state: &AppState, key: &str) -> usize {
        state
            .send_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(key)
            .map_or(0, Arc::strong_count)
    }

    const UUID_A: &str = "11111111-1111-4111-8111-111111111111";
    const UUID_B: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn origin_check_is_bounded() {
        let allowed: Vec<String> = ALLOWED_ORIGINS.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(check_origin(None, &allowed), OriginCheck::Missing);
        assert_eq!(
            check_origin(Some("http://localhost:1420"), &allowed),
            OriginCheck::Allowed
        );
        assert_eq!(
            check_origin(Some("http://evil.example"), &allowed),
            OriginCheck::Rejected
        );
        // Exact match only: no prefix, suffix or case-insensitive matching.
        assert_eq!(
            check_origin(Some("http://localhost:1420.evil.example"), &allowed),
            OriginCheck::Rejected
        );
        assert_eq!(
            check_origin(Some("HTTP://LOCALHOST:1420"), &allowed),
            OriginCheck::Rejected
        );
    }

    #[test]
    fn explicit_origins_are_validated_and_normalized() {
        assert_eq!(
            parse_allowed_origin("http://203.0.113.13:1420").unwrap(),
            "http://203.0.113.13:1420"
        );
        assert_eq!(
            parse_allowed_origin("https://example.com").unwrap(),
            "https://example.com"
        );
        assert_eq!(
            parse_allowed_origin("http://[::1]:1420").unwrap(),
            "http://[::1]:1420"
        );
        assert_eq!(
            parse_allowed_origin(" http://203.0.113.13:1420 ").unwrap(),
            "http://203.0.113.13:1420"
        );

        for bad in [
            "",
            "   ",
            "null",
            "*",
            "http://*",
            "http://203.0.113.13:1420/",
            "http://203.0.113.13:1420/path",
            "http://203.0.113.13:1420?x=1",
            "http://203.0.113.13:1420#f",
            "http://user@203.0.113.13:1420",
            "http://203.0.113.13:notaport",
            "http://203.0.113.13:99999",
            "http://203.0.113.13:",
            "ws://203.0.113.13:1420",
            "ftp://203.0.113.13:1420",
            "203.0.113.13:1420",
            "http://:1420",
            "http://[garbage]",
            "http://[garbage]:1420",
            "http://[::1",
            "http://[]",
            "http://[::1]extra",
            "http://[gggg::1]:1420",
        ] {
            assert!(
                parse_allowed_origin(bad).is_err(),
                "`{bad}` must be rejected"
            );
        }
    }

    #[test]
    fn configured_origin_only_matches_itself() {
        let mut allowed: Vec<String> = ALLOWED_ORIGINS.iter().map(|s| (*s).to_string()).collect();
        allowed.push(parse_allowed_origin("http://203.0.113.13:1420").unwrap());
        assert_eq!(
            check_origin(Some("http://203.0.113.13:1420"), &allowed),
            OriginCheck::Allowed
        );
        assert_eq!(
            check_origin(Some("http://203.0.113.13:1421"), &allowed),
            OriginCheck::Rejected
        );
        assert_eq!(
            check_origin(Some("http://203.0.113.13:1420/"), &allowed),
            OriginCheck::Rejected
        );
    }

    #[tokio::test]
    async fn expired_sessions_are_purged() {
        let state = state();
        state
            .issue_session(
                &Account {
                    user_id: "alice".to_string(),
                    display_name: "alice".to_string(),
                    realm: Realm::Rtx,
                },
                false,
            )
            .await
            .unwrap();
        assert_eq!(
            state
                .purge_expired(OffsetDateTime::now_utc())
                .await
                .unwrap(),
            0
        );
        let later = OffsetDateTime::now_utc() + time::Duration::hours(13);
        assert_eq!(state.purge_expired(later).await.unwrap(), 1);
        assert_eq!(state.store.session_count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn accept_message_rejects_invalid_inputs() {
        let state = state();
        assert!(matches!(
            state
                .accept_message_for_account("alice", request(UUID_A, "alice", "hi"))
                .await,
            Err(ApiError::InvalidRequest(_))
        ));
        assert!(matches!(
            state
                .accept_message_for_account("alice", request(UUID_A, "bob", "   "))
                .await,
            Err(ApiError::InvalidRequest(_))
        ));
        assert!(matches!(
            state
                .accept_message_for_account("alice", request("nope", "bob", "hi"))
                .await,
            Err(ApiError::InvalidRequest(_))
        ));
        assert!(matches!(
            state
                .accept_message_for_account("alice", request(UUID_A, "bad;name", "hi"))
                .await,
            Err(ApiError::InvalidRequest(_))
        ));
        assert!(matches!(
            state
                .accept_message_for_account("alice", request(UUID_A, "", "hi"))
                .await,
            Err(ApiError::InvalidRequest(_))
        ));
        assert!(matches!(
            state
                .accept_message_for_account("alice", request(UUID_A, "bad\0name", "hi"))
                .await,
            Err(ApiError::InvalidRequest(_))
        ));
        let big = "x".repeat(MAX_BODY_BYTES + 1);
        assert!(matches!(
            state
                .accept_message_for_account("alice", request(UUID_A, "bob", &big))
                .await,
            Err(ApiError::PayloadTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn accept_message_is_idempotent_and_detects_conflict() {
        let state = state();
        let first = state
            .accept_message_for_account("alice", request(UUID_A, "bob", "hi"))
            .await
            .unwrap();
        let retry = state
            .accept_message_for_account("alice", request(UUID_A, "bob", "hi"))
            .await
            .unwrap();
        assert_eq!(first.message_id, retry.message_id);
        assert_eq!(first.route, retry.route);
        assert_eq!(first.gateway_outcome, retry.gateway_outcome);
        assert!(matches!(
            state
                .accept_message_for_account("alice", request(UUID_A, "bob", "changed"))
                .await,
            Err(ApiError::Conflict(_))
        ));
    }

    /// A request authorized by a session that a logout revoked must not reach
    /// either dispatch route after a newer sign-in has cleared the suppression
    /// and re-established the gateway. This is the "old request resumes after
    /// logout + new login" case: the send lock revalidates the caller's token
    /// inside the critical section instead of trusting the identity captured
    /// when the request arrived.
    #[tokio::test]
    async fn a_revoked_session_cannot_dispatch_after_a_new_sign_in() {
        let state = state();
        let store = Arc::clone(state.store());
        let alice = Account {
            user_id: "alice".to_string(),
            display_name: "alice".to_string(),
            realm: Realm::Rtx,
        };
        let bob = Account {
            user_id: "bob".to_string(),
            display_name: "bob".to_string(),
            realm: Realm::Rtx,
        };
        let old = state
            .issue_session(&alice, true)
            .await
            .expect("old session");
        let old_session = state
            .authenticate(&old.token)
            .await
            .expect("the old token authenticates");
        // Bob is activated, so a message to him takes the native route.
        state.issue_session(&bob, true).await.expect("bob signs in");

        state
            .logout_account("alice", OffsetDateTime::now_utc())
            .await
            .expect("logout");
        assert!(store.is_session_suppressed("alice").await.unwrap());
        // The newer sign-in clears the durable suppression and leaves the
        // legacy binding and the native route usable again.
        let fresh = state
            .issue_session(&alice, true)
            .await
            .expect("a newer sign-in");
        assert!(!store.is_session_suppressed("alice").await.unwrap());
        let fresh_session = state
            .authenticate(&fresh.token)
            .await
            .expect("the newer token authenticates");

        let before = store.message_count().await.unwrap();
        for (client_message_id, recipient_id) in [(UUID_A, "peer-legacy"), (UUID_B, "bob")] {
            let error = state
                .accept_message(
                    &old_session,
                    request(client_message_id, recipient_id, "late"),
                )
                .await
                .expect_err("a revoked session may not send");
            assert!(
                matches!(error, ApiError::Unauthorized),
                "the revoked token must fail closed on {recipient_id}, got {error:?}"
            );
        }
        assert_eq!(
            store.message_count().await.unwrap(),
            before,
            "no idempotency row may be written for a revoked request"
        );

        // The session the sign-in actually issued is still able to send.
        let accepted = state
            .accept_message(
                &fresh_session,
                request(UUID_A, "peer-legacy", "after the new sign-in"),
            )
            .await
            .expect("the newer session sends");
        assert_eq!(accepted.sender_id, "alice");
    }

    /// A request that was authenticated before an account-wide logout cannot
    /// dispatch after a newer sign-in: entering the lifecycle gate revalidates
    /// the token, which the logout revoked.
    #[tokio::test]
    async fn a_request_authenticated_before_a_logout_cannot_dispatch_after_a_new_sign_in() {
        let state = Arc::new(state());
        let store = Arc::clone(state.store());
        let alice = Account {
            user_id: "alice".to_string(),
            display_name: "alice".to_string(),
            realm: Realm::Rtx,
        };
        let bob = Account {
            user_id: "bob".to_string(),
            display_name: "bob".to_string(),
            realm: Realm::Rtx,
        };
        let old = state
            .issue_session(&alice, true)
            .await
            .expect("old session");
        let old_session = state
            .authenticate(&old.token)
            .await
            .expect("the old token authenticates");
        // Bob is activated, so a message to him takes the native route.
        state.issue_session(&bob, true).await.expect("bob signs in");
        let before = store.message_count().await.unwrap();

        for (client_message_id, recipient_id) in [(UUID_A, "peer-legacy"), (UUID_B, "bob")] {
            let pause = Arc::new(HandoffPause {
                reached: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            });
            state
                .binding
                .set_send_authorization_pause_for_test(Arc::clone(&pause));
            let send = {
                let state = Arc::clone(&state);
                let session = old_session.clone();
                tokio::spawn(async move {
                    state
                        .accept_message(&session, request(client_message_id, recipient_id, "late"))
                        .await
                })
            };
            within("the pre-gate pause", pause.reached.notified()).await;

            state
                .logout_account("alice", OffsetDateTime::now_utc())
                .await
                .expect("logout");
            state
                .issue_session(&alice, true)
                .await
                .expect("a newer sign-in");

            pause.release.notify_one();
            let error = within("the send", send)
                .await
                .expect("join send")
                .expect_err("a request authenticated before the logout may not send");
            assert!(
                matches!(error, ApiError::Unauthorized),
                "the revoked token must fail closed on {recipient_id}, got {error:?}"
            );
        }
        assert_eq!(
            store.message_count().await.unwrap(),
            before,
            "no idempotency row may be written for a request that lost its authorization"
        );
    }

    /// The lifecycle gate couples the token check and the whole accepted
    /// operation: a logout requested after the check cannot complete before the
    /// dispatch it would have revoked.
    #[tokio::test]
    async fn a_logout_cannot_interleave_between_a_send_check_and_dispatch() {
        let state = Arc::new(state());
        let store = Arc::clone(state.store());
        let alice = Account {
            user_id: "alice".to_string(),
            display_name: "alice".to_string(),
            realm: Realm::Rtx,
        };
        let signed_in = state
            .issue_session(&alice, true)
            .await
            .expect("alice signs in");
        let session = state
            .authenticate(&signed_in.token)
            .await
            .expect("the token authenticates");

        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_send_gate_pause_for_test(Arc::clone(&pause));
        let send = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .accept_message(
                        &session,
                        request(UUID_A, "peer-legacy", "before the logout"),
                    )
                    .await
            })
        };
        // The token check passed and the send holds the read gate.
        within("the in-gate pause", pause.reached.notified()).await;

        let mut logout = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .logout_account("alice", OffsetDateTime::now_utc())
                    .await
            })
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut logout)
                .await
                .is_err(),
            "a logout must not pass a send that already validated its token"
        );

        pause.release.notify_one();
        let message = within("the send", send)
            .await
            .expect("join send")
            .expect("the authorized send dispatches");
        assert_eq!(message.sender_id, "alice");
        within("the queued logout", logout)
            .await
            .expect("join logout")
            .expect("the logout completes after the send");
        assert_eq!(
            store.message_count().await.unwrap(),
            1,
            "the send that was authorized first is accepted"
        );
    }

    /// A caller cancelled before it consumed the session leaves the account
    /// durably signed out: the token was provisional and its row is deleted, so
    /// no orphan can defeat a later logout.
    #[tokio::test]
    async fn a_cancelled_sign_in_leaves_the_account_signed_out() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        store
            .logout_account("alice", now, now)
            .await
            .expect("signed out");
        assert!(store.is_session_suppressed("alice").await.unwrap());
        gateway.release_sign_in();

        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_commit_handoff_pause_for_test(Arc::clone(&pause));
        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        within("the commit handoff pause", pause.reached.notified()).await;
        let pending = store.session_count().await.expect("session count");
        assert_eq!(
            pending, 1,
            "the caller already wrote the session it has not delivered"
        );
        assert!(
            store
                .is_session_suppressed("alice")
                .await
                .expect("suppressed"),
            "the issued session is provisional, so the durable sign-out stands"
        );

        sign_in.abort();
        let _ = sign_in.await;
        pause.release.notify_one();

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if store.session_count().await.expect("session count") == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the unconsumed provisional token is deleted");
        assert!(
            store
                .is_session_suppressed("alice")
                .await
                .expect("suppressed"),
            "a cancelled sign-in never lifts the durable sign-out"
        );
        assert!(
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1,
            "the live session the sign-in started is closed again"
        );
    }

    /// Even when the compensating delete fails, the orphan row is provisional:
    /// a queued logout still suppresses the account and the token is unusable.
    #[tokio::test]
    async fn a_failed_compensation_delete_cannot_defeat_a_queued_logout() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        store
            .logout_account("alice", now, now)
            .await
            .expect("signed out");
        gateway.release_sign_in();

        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_commit_handoff_pause_for_test(Arc::clone(&pause));
        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        within("the commit handoff pause", pause.reached.notified()).await;
        store.fail_next_session_deletes(1);
        sign_in.abort();
        let _ = sign_in.await;
        pause.release.notify_one();

        // The delete is dropped on the floor, but the row is still provisional.
        within("the compensation", async {
            while store.session_count().await.expect("session count") != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            store
                .is_session_suppressed("alice")
                .await
                .expect("suppressed"),
            "the failed compensation never lifted the durable sign-out"
        );

        // A queued logout that covers the failed attempt must still suppress.
        let cutoff = OffsetDateTime::now_utc() + time::Duration::seconds(1);
        let outcome = state
            .logout_account("alice", cutoff)
            .await
            .expect("the queued logout runs");
        assert!(outcome.suppressed);
        assert_eq!(
            store.session_count().await.expect("session count"),
            0,
            "the provisional row is revoked with the account's sessions"
        );

        // A restart reads the durable flag and stays signed out.
        let restarted =
            AppState::with_store_and_components(Config::default(), store.clone(), gateway.clone());
        let guard = restarted.binding_guard_for_test("alice").await;
        assert!(guard.suppressed, "a restart stays signed out");
    }

    /// A failed activation on first use keeps the account signed out and the
    /// token provisional; a later retry can still activate it.
    #[tokio::test]
    async fn a_failed_activation_keeps_the_account_signed_out() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        gateway.release_sign_in();
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        store
            .logout_account("alice", now, now)
            .await
            .expect("signed out");
        let response = state
            .create_rtx_session("rtx.example", 8000, "alice", "pw")
            .await
            .expect("the sign-in succeeds");

        store.fail_next_session_consumes(1);
        assert!(
            state.authenticate(&response.token).await.is_err(),
            "a failed activation must not authenticate"
        );
        assert!(
            store
                .is_session_suppressed("alice")
                .await
                .expect("suppressed"),
            "the durable sign-out survives a failed activation"
        );
        assert!(!state.token_is_live(&response.token, "alice").await.unwrap());

        assert!(
            state.authenticate(&response.token).await.is_ok(),
            "a later use activates the still-provisional token"
        );
        assert!(
            !store
                .is_session_suppressed("alice")
                .await
                .expect("suppressed")
        );
    }

    /// A logout captured before a sign-in started must still suppress the
    /// account when that sign-in's caller is cancelled: the unconsumed token is
    /// provisional and never lifted the durable sign-out.
    #[tokio::test]
    async fn a_queued_older_logout_still_suppresses_after_a_cancelled_sign_in() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        store
            .logout_account("alice", now, now)
            .await
            .expect("signed out");
        gateway.release_sign_in();

        let cutoff = OffsetDateTime::now_utc();
        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_commit_handoff_pause_for_test(Arc::clone(&pause));
        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        within("the commit handoff pause", pause.reached.notified()).await;

        let mut logout = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.logout_account("alice", cutoff).await })
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut logout)
                .await
                .is_err(),
            "the older logout is queued behind the sign-in's lifecycle"
        );

        sign_in.abort();
        let _ = sign_in.await;
        pause.release.notify_one();

        let outcome = within("the queued older logout", logout)
            .await
            .expect("join logout")
            .expect("the older logout completes");
        assert!(
            outcome.suppressed,
            "the queued older logout suppresses once the unconsumed token is gone"
        );
        assert!(store.is_session_suppressed("alice").await.unwrap());
        assert_eq!(
            store.session_count().await.expect("session count"),
            0,
            "the orphan session created after the cutoff was compensated"
        );
    }

    /// A logout whose cutoff leaves a newer sign-in alive still has to announce
    /// the revocation: the older sockets exist and their own tokens are gone,
    /// so they must be told to revalidate and clear their local session.
    #[tokio::test]
    async fn a_stale_logout_still_announces_the_revocation() {
        let store = Arc::new(MemoryStore::new());
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        let expiry = now + time::Duration::hours(1);
        store
            .create_session(TokenDigest::of("older"), "alice", now, expiry, 8, false)
            .await
            .unwrap();
        let cutoff = now + time::Duration::seconds(1);
        store
            .create_session(
                TokenDigest::of("newer"),
                "alice",
                cutoff + time::Duration::seconds(1),
                expiry,
                8,
                false,
            )
            .await
            .unwrap();
        let state = AppState::with_store(Config::default(), store.clone());
        let mut events = state.events.subscribe();

        let outcome = state.logout_account("alice", cutoff).await.unwrap();

        assert_eq!(outcome.revoked_sessions, 1);
        assert!(!outcome.suppressed, "the newer session is still live");
        match tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
            Ok(Ok(ServerEvent::AccessRevoked(account))) => assert_eq!(account, "alice"),
            other => panic!("expected an access-revoked announcement, got {other:?}"),
        }
        assert!(
            !state.token_is_live("older", "alice").await.unwrap(),
            "the older token is gone"
        );
        assert!(
            state.token_is_live("newer", "alice").await.unwrap(),
            "the newer token keeps its socket"
        );
    }

    /// A rolled-back sign-in must not lift the durable account-wide logout: the
    /// suppression is cleared only at the successful commit, so a failed
    /// attempt — or a restart after one — can never reconnect the account.
    #[tokio::test]
    async fn a_rolled_back_sign_in_keeps_the_durable_logout() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Rejected, false, false));
        gateway.release_sign_in();
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        store
            .logout_account("alice", now, now)
            .await
            .expect("signed out");
        assert!(store.is_session_suppressed("alice").await.unwrap());

        let result = state
            .create_rtx_session("rtx.example", 8000, "alice", "pw")
            .await;
        assert!(result.is_err(), "the RTX server rejected the credential");

        assert!(
            store.is_session_suppressed("alice").await.unwrap(),
            "a failed sign-in must leave the durable suppression set"
        );
        // A restart rebuilds the coordinator from the durable flag; it must
        // read the account as signed out rather than reconnect it.
        let restarted =
            AppState::with_store_and_components(Config::default(), store.clone(), gateway.clone());
        let guard = restarted.binding_guard_for_test("alice").await;
        assert!(guard.suppressed, "a restart stays signed out");
    }

    /// A successful credential sign-in issues a provisional session; its first
    /// use activates it and durably lifts the suppression together.
    #[tokio::test]
    async fn a_successful_sign_in_lifts_the_durable_logout_on_first_use() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        gateway.release_sign_in();
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        store
            .logout_account("alice", now, now)
            .await
            .expect("signed out");

        let response = state
            .create_rtx_session("rtx.example", 8000, "alice", "pw")
            .await
            .expect("the sign-in succeeds");

        assert!(
            store.is_session_suppressed("alice").await.unwrap(),
            "an unused sign-in token has not lifted the durable sign-out"
        );
        assert!(
            !state.token_is_live(&response.token, "alice").await.unwrap(),
            "a provisional token is not live"
        );
        assert!(
            state.authenticate(&response.token).await.is_ok(),
            "the first use activates the issued session"
        );
        assert!(
            !store.is_session_suppressed("alice").await.unwrap(),
            "activation clears the durable suppression in the same write"
        );
        assert!(state.token_is_live(&response.token, "alice").await.unwrap());
    }

    /// Two requests can carry the same fresh token and both be its first use.
    /// The one that loses the activation race still gets a usable session, so
    /// neither a contacts nor a peers request fails on a signed-out account's
    /// first use.
    #[tokio::test]
    async fn two_concurrent_first_uses_of_one_token_both_succeed() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        gateway.release_sign_in();
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        store
            .logout_account("alice", now, now)
            .await
            .expect("signed out");
        let response = state
            .create_rtx_session("rtx.example", 8000, "alice", "pw")
            .await
            .expect("the sign-in succeeds");

        // Each request authenticates in its own extractor before the handler,
        // exactly as two concurrent requests would.
        let contacts = {
            let state = Arc::clone(&state);
            let token = response.token.clone();
            tokio::spawn(async move {
                let session = state.authenticate(&token).await?;
                state.contacts(&session.user_id).await
            })
        };
        let peers = {
            let state = Arc::clone(&state);
            let token = response.token.clone();
            tokio::spawn(async move {
                let session = state.authenticate(&token).await?;
                state.peers(&session.user_id).await
            })
        };
        within("the contacts request", contacts)
            .await
            .expect("contacts task")
            .expect("the first use authenticates and lists contacts");
        within("the peers request", peers)
            .await
            .expect("peers task")
            .expect("the loser of the activation race is not rejected");

        assert!(
            !store.is_session_suppressed("alice").await.unwrap(),
            "one activation lifted the durable sign-out"
        );
        assert!(state.token_is_live(&response.token, "alice").await.unwrap());
    }

    /// A logout must not commit between a session's durable activation and the
    /// receive path that activation starts: both run under the same lifecycle
    /// write gate.
    #[tokio::test]
    async fn a_logout_cannot_commit_inside_a_sessions_first_use() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        gateway.release_sign_in();
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        store
            .logout_account("alice", now, now)
            .await
            .expect("signed out");
        let response = state
            .create_rtx_session("rtx.example", 8000, "alice", "pw")
            .await
            .expect("the sign-in succeeds");

        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_activation_pause_for_test(Arc::clone(&pause));
        let activation = {
            let state = Arc::clone(&state);
            let token = response.token.clone();
            tokio::spawn(async move { state.authenticate(&token).await })
        };
        within("the activation pause", pause.reached.notified()).await;

        let cutoff = OffsetDateTime::now_utc() + time::Duration::seconds(1);
        let mut logout = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.logout_account("alice", cutoff).await })
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut logout)
                .await
                .is_err(),
            "a logout must not commit while a session's first use is unfinished"
        );

        pause.release.notify_one();
        within("the activation", activation)
            .await
            .expect("activation task")
            .expect("the first use activates the session");
        let outcome = within("the queued logout", logout)
            .await
            .expect("logout task")
            .expect("the logout runs");

        assert!(
            outcome.suppressed,
            "the logout ran after the activation and signed the account out"
        );
        assert!(
            store.is_session_suppressed("alice").await.unwrap(),
            "the later logout owns the durable state"
        );
        assert!(
            !state.token_is_live(&response.token, "alice").await.unwrap(),
            "the logout revoked the session the first use had activated"
        );
    }

    /// A logout whose cutoff predates a newer sign-in leaves that provisional
    /// session alive but does not count it as live, so it quiesces the account.
    /// The first use must therefore restart the receive path, not only clear the
    /// flag, or a valid newer login stays disconnected.
    #[tokio::test]
    async fn a_first_use_reconnects_the_account_a_stale_logout_quiesced() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        // A stored binding gives reconciliation a receive path to restart.
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        let digests = derive_password_digests(&password).expect("digests");
        store
            .bind_legacy(
                "alice",
                LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
                LegacyConfig {
                    rtx_host: "rtx.example".to_string(),
                    rtx_port: 8000,
                    rtx_account: "alice".to_string(),
                },
                now,
            )
            .await
            .expect("seed binding");
        let pending = TokenDigest::of("fresh");
        store
            .create_session(
                pending,
                "alice",
                now,
                now + time::Duration::hours(1),
                8,
                true,
            )
            .await
            .expect("issue a provisional session");

        let outcome = state
            .logout_account("alice", now - time::Duration::seconds(1))
            .await
            .expect("the stale logout runs");
        assert!(
            outcome.suppressed,
            "a provisional session is not a live session for the logout decision"
        );
        assert_eq!(
            outcome.revoked_sessions, 0,
            "the newer session survives the stale cutoff"
        );
        assert_eq!(
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the stale logout quiesced the receive path"
        );

        state
            .authenticate("fresh")
            .await
            .expect("the first use activates the session");

        wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
        assert!(
            !store.is_session_suppressed("alice").await.unwrap(),
            "the first use lifted the durable sign-out"
        );
        assert!(
            state.token_is_live("fresh", "alice").await.unwrap(),
            "the surviving session is live after its first use"
        );
    }

    /// A request can be cancelled after its first use committed durably. The
    /// row is then no longer provisional, so the next authentication must resume
    /// the pending activation rather than treat the account as settled.
    #[tokio::test]
    async fn a_cancelled_first_use_is_resumed_by_the_next_authentication() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        let digests = derive_password_digests(&password).expect("digests");
        store
            .bind_legacy(
                "alice",
                LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
                LegacyConfig {
                    rtx_host: "rtx.example".to_string(),
                    rtx_port: 8000,
                    rtx_account: "alice".to_string(),
                },
                now,
            )
            .await
            .expect("seed binding");
        let pending = TokenDigest::of("fresh");
        store
            .create_session(
                pending,
                "alice",
                now,
                now + time::Duration::hours(1),
                8,
                true,
            )
            .await
            .expect("issue a provisional session");
        // A stale logout quiesces the account while the newer row survives.
        let outcome = state
            .logout_account("alice", now - time::Duration::seconds(1))
            .await
            .expect("the stale logout runs");
        assert!(outcome.suppressed);

        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_activation_pause_for_test(Arc::clone(&pause));
        let first_use = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.authenticate("fresh").await })
        };
        within("the activation pause", pause.reached.notified()).await;
        first_use.abort();
        let _ = first_use.await;

        assert!(
            !store
                .session(&pending)
                .await
                .expect("session")
                .expect("row")
                .provisional,
            "the durable activation committed before the request was cancelled"
        );
        {
            let guard = state.binding_guard_for_test("alice").await;
            assert!(
                guard.suppressed,
                "the in-memory state was never lifted by the cancelled request"
            );
            assert!(
                !guard.reconciled,
                "the quiesced receive path was never reconciled"
            );
        }
        assert_eq!(
            gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no receive path was started by the cancelled request"
        );
        assert!(
            state.reconcile_required_for_test("alice"),
            "the first use is still pending"
        );
        {
            // A later request on the same account must not drop the only record
            // that the receive path still has to be reconciled.
            let entry = state.binding.account("alice").expect("coordinator entry");
            state.binding.reclaim("alice", &entry);
            assert_eq!(
                state.binding_account_count_for_test(),
                1,
                "a pending first use keeps its coordinator entry"
            );
        }

        state
            .authenticate("fresh")
            .await
            .expect("the next authentication resumes the first use");

        wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
        {
            let guard = state.binding_guard_for_test("alice").await;
            assert!(
                !guard.suppressed,
                "the resumed first use lifted the in-memory sign-out"
            );
        }
        assert!(
            !store.is_session_suppressed("alice").await.unwrap(),
            "the durable state stays lifted"
        );
        assert!(
            !state.reconcile_required_for_test("alice"),
            "a resumed first use that settles leaves nothing pending"
        );
    }

    /// A reconcile failure on the resumed first use keeps it pending, so the
    /// next authentication still restores the receive path instead of accepting
    /// the account as settled.
    #[tokio::test]
    async fn a_failed_reconcile_keeps_the_first_use_pending() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        let digests = derive_password_digests(&password).expect("digests");
        store
            .bind_legacy(
                "alice",
                LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
                LegacyConfig {
                    rtx_host: "rtx.example".to_string(),
                    rtx_port: 8000,
                    rtx_account: "alice".to_string(),
                },
                now,
            )
            .await
            .expect("seed binding");
        let pending = TokenDigest::of("fresh");
        store
            .create_session(
                pending,
                "alice",
                now,
                now + time::Duration::hours(1),
                8,
                true,
            )
            .await
            .expect("issue a provisional session");
        let outcome = state
            .logout_account("alice", now - time::Duration::seconds(1))
            .await
            .expect("the stale logout runs");
        assert!(outcome.suppressed);

        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_activation_pause_for_test(Arc::clone(&pause));
        let first_use = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.authenticate("fresh").await })
        };
        within("the activation pause", pause.reached.notified()).await;
        first_use.abort();
        let _ = first_use.await;

        // Every reconciliation read in the resumed attempt fails.
        store.fail_next_reads(RECONCILE_MAX_ATTEMPTS);
        let error = state
            .authenticate("fresh")
            .await
            .expect_err("the resumed first use reports the failed reconcile");
        assert!(matches!(error, ApiError::Internal));
        assert!(
            state.reconcile_required_for_test("alice"),
            "a failed reconcile does not settle the first use"
        );

        wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
        state
            .authenticate("fresh")
            .await
            .expect("a later authentication settles the pending first use");
        assert!(
            !state.reconcile_required_for_test("alice"),
            "the settled first use leaves nothing pending"
        );
    }

    /// An account that is durably signed out, quiesced, and holds a seeded
    /// binding so an applied first use has a receive path to restart.
    async fn quiesced_account(
        store: &Arc<MemoryStore>,
        state: &Arc<AppState>,
        now: OffsetDateTime,
    ) {
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        let digests = derive_password_digests(&password).expect("digests");
        store
            .bind_legacy(
                "alice",
                LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
                LegacyConfig {
                    rtx_host: "rtx.example".to_string(),
                    rtx_port: 8000,
                    rtx_account: "alice".to_string(),
                },
                now,
            )
            .await
            .expect("seed binding");
        let outcome = state
            .logout_account("alice", now)
            .await
            .expect("the logout quiesces the account");
        assert!(outcome.suppressed);
    }

    /// Issues a provisional session that survives the logout above.
    async fn issue_provisional(store: &Arc<MemoryStore>, token: &str, now: OffsetDateTime) {
        store
            .create_session(
                TokenDigest::of(token),
                "alice",
                now,
                now + time::Duration::hours(1),
                8,
                true,
            )
            .await
            .expect("issue a provisional session");
    }

    /// Starts a first use and cancels it after its durable activation.
    async fn cancel_first_use(state: &Arc<AppState>, token: &'static str) {
        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_activation_pause_for_test(Arc::clone(&pause));
        let first_use = {
            let state = Arc::clone(state);
            tokio::spawn(async move { state.authenticate(token).await })
        };
        within("the activation pause", pause.reached.notified()).await;
        first_use.abort();
        let _ = first_use.await;
        assert!(
            state.reconcile_required_for_test("alice"),
            "the cancelled first use is still pending"
        );
    }

    /// Capacity pressure must never evict the only record of an unresolved
    /// first use, and the retry must still restore the receive path.
    #[tokio::test]
    async fn capacity_pressure_keeps_an_unresolved_first_use() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        quiesced_account(&store, &state, now).await;
        issue_provisional(&store, "fresh", now).await;
        cancel_first_use(&state, "fresh").await;

        // Fill the coordinator to its hard cap with idle entries, then force one
        // more: eviction must pick an idle entry, never the unresolved account.
        for index in 0..MAX_BINDING_ACCOUNTS - 1 {
            state
                .binding
                .account(&format!("filler-{index}"))
                .expect("filler entry");
        }
        assert_eq!(
            state.binding_account_count_for_test(),
            MAX_BINDING_ACCOUNTS,
            "the coordinator is at its cap"
        );
        state
            .binding
            .account("newcomer")
            .expect("capacity pressure evicts an idle entry, not the pending one");
        assert!(
            state.reconcile_required_for_test("alice"),
            "the unresolved first use survived eviction"
        );

        state
            .authenticate("fresh")
            .await
            .expect("the retry still restores the account");
        wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
        assert!(
            !state.reconcile_required_for_test("alice"),
            "the restored first use is settled"
        );
    }

    /// A second first use that fails before its own durable write must not
    /// forget an earlier cancelled one: the earlier session's next use has to
    /// restore the receive path.
    #[tokio::test]
    async fn a_failed_second_first_use_keeps_the_unresolved_one() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        quiesced_account(&store, &state, now).await;
        issue_provisional(&store, "first", now).await;
        issue_provisional(&store, "second", now).await;
        cancel_first_use(&state, "first").await;

        store.fail_next_session_consumes(1);
        assert!(
            state.authenticate("second").await.is_err(),
            "the second first use fails at its durable write"
        );
        assert!(
            state.reconcile_required_for_test("alice"),
            "the earlier cancelled first use is still pending"
        );
        assert!(
            store
                .session(&TokenDigest::of("second"))
                .await
                .expect("session")
                .expect("row")
                .provisional,
            "the failed attempt changed nothing durably"
        );

        state
            .authenticate("first")
            .await
            .expect("the earlier session's next use restores the account");
        wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
        assert!(
            !state.reconcile_required_for_test("alice"),
            "the restored first use is settled"
        );
        assert!(state.token_is_live("first", "alice").await.unwrap());
    }

    /// A stale logout whose cutoff predates a newer active session keeps the
    /// account signed in but neither quiesces nor reconciles. It must not settle
    /// an unresolved first use, or that newer session never gets its receive
    /// path back.
    #[tokio::test]
    async fn a_stale_logout_keeps_an_unresolved_first_use() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        quiesced_account(&store, &state, now).await;
        issue_provisional(&store, "fresh", now).await;
        cancel_first_use(&state, "fresh").await;
        assert_eq!(
            gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the cancelled first use never started receiving"
        );

        let outcome = state
            .logout_account("alice", now - time::Duration::seconds(1))
            .await
            .expect("the stale logout runs");
        assert!(
            !outcome.suppressed,
            "the newer activated session survives the older cutoff"
        );
        assert_eq!(outcome.revoked_sessions, 0);
        assert_eq!(
            gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the stale logout reconciles nothing"
        );
        assert!(
            state.reconcile_required_for_test("alice"),
            "the unresolved first use survives a logout that settled nothing"
        );

        state
            .authenticate("fresh")
            .await
            .expect("the surviving session's next use restores the account");
        wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
        assert!(
            !state.reconcile_required_for_test("alice"),
            "the restored first use is settled"
        );
    }

    #[tokio::test]
    async fn an_accepted_dispatch_is_not_repeated_after_a_failed_outcome_write() {
        const PNG: &[u8] = b"\x89PNG\r\n\x1a\nsynthetic-outbound-image";
        let store = Arc::new(MemoryStore::new());
        let gateway = Arc::new(CountingGateway::new(GatewayOutcome::Accepted, false));
        let state =
            AppState::with_store_and_components(Config::default(), store.clone(), gateway.clone());

        // The dispatch succeeds; storing its result fails. The evidence must
        // already be durable, so the retry below is idempotent.
        store.fail_next_outcome_writes(1);
        let first = state
            .accept_message_for_account("alice", image_request(UUID_A, "bob", "with image", PNG))
            .await
            .expect("the durable row is accepted even when the outcome write fails");
        assert_eq!(gateway.dispatches(), 1);
        assert_eq!(
            first.gateway_outcome,
            GatewayOutcome::Pending,
            "a result that could not be stored must not be reported as accepted"
        );
        assert!(first.image.is_some(), "the image was stored with the row");

        let retry = state
            .accept_message_for_account("alice", image_request(UUID_A, "bob", "with image", PNG))
            .await
            .expect("the retry returns the stored row");
        assert_eq!(retry.message_id, first.message_id);
        assert_eq!(
            gateway.dispatches(),
            1,
            "the retry must not send a second frame"
        );
        assert_eq!(state.messages().await.unwrap().len(), 1);
        assert_eq!(
            store
                .message_image(&first.message_id)
                .await
                .unwrap()
                .expect("image")
                .bytes,
            PNG
        );
    }

    #[tokio::test]
    async fn a_cancelled_dispatch_leaves_a_durable_pending_row_and_no_stuck_lock() {
        const PNG: &[u8] = b"\x89PNG\r\n\x1a\nsynthetic-cancelled-image";
        let store = Arc::new(MemoryStore::new());
        let gateway = Arc::new(CountingGateway::new(GatewayOutcome::Accepted, true));
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let key = send_lock_key("alice", UUID_A);

        let task = tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                state
                    .accept_message_for_account(
                        "alice",
                        image_request(UUID_A, "bob", "in flight", PNG),
                    )
                    .await
            }
        });
        gateway.wait_entered().await;
        task.abort();
        assert!(task.await.is_err(), "the task was cancelled");

        // The row and its image were durable before the dispatch, so the
        // cancellation cannot erase them.
        let rows = state.messages().await.unwrap();
        assert_eq!(rows.len(), 1, "the pre-dispatch row survived");
        assert_eq!(
            rows[0].gateway_outcome,
            GatewayOutcome::Pending,
            "the interrupted dispatch claims nothing about the wire"
        );
        assert!(
            store
                .message_image(&rows[0].message_id)
                .await
                .unwrap()
                .is_some(),
            "the image was stored with the row"
        );
        wait_until(|| send_lock_entries(&state) == 0).await;
        assert_eq!(send_lock_refs(&state, &key), 0);

        // The retry is the ambiguous outcome: the frames may be on the wire, so
        // it returns the pending row instead of dispatching again.
        let retry = state
            .accept_message_for_account("alice", image_request(UUID_A, "bob", "in flight", PNG))
            .await
            .expect("the retry returns the pending row");
        assert_eq!(retry.message_id, rows[0].message_id);
        assert_eq!(retry.gateway_outcome, GatewayOutcome::Pending);
        assert_eq!(
            gateway.dispatches(),
            1,
            "an ambiguous dispatch is never re-sent automatically"
        );
        assert_eq!(send_lock_entries(&state), 0);
    }

    #[tokio::test]
    async fn a_cancelled_waiter_leaves_no_stuck_send_lock() {
        let gateway = Arc::new(CountingGateway::new(GatewayOutcome::Accepted, true));
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            Arc::new(MemoryStore::new()),
            gateway.clone(),
        ));
        let key = send_lock_key("alice", UUID_A);

        let first = tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                state
                    .accept_message_for_account("alice", request(UUID_A, "bob", "one"))
                    .await
            }
        });
        gateway.wait_entered().await;
        assert_eq!(send_lock_entries(&state), 1);

        // A second request for the same key waits on the gate; cancelling it
        // must not keep the entry alive after the holder finishes. Reference
        // counts here are the map entry, the holder's guard and its owned gate
        // guard (three), plus the waiter's guard while it waits (four).
        let second = tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                state
                    .accept_message_for_account("alice", request(UUID_A, "bob", "one"))
                    .await
            }
        });
        wait_until(|| send_lock_refs(&state, &key) >= 4).await;
        second.abort();
        assert!(second.await.is_err(), "the waiter was cancelled");
        wait_until(|| send_lock_refs(&state, &key) == 3).await;

        gateway.release();
        let first = first
            .await
            .expect("the holder finishes")
            .expect("the first send is accepted");
        assert_eq!(first.gateway_outcome, GatewayOutcome::Accepted);
        wait_until(|| send_lock_entries(&state) == 0).await;

        // The key is free again: a new send with a fresh id works normally.
        let next = state
            .accept_message_for_account("alice", request(UUID_B, "bob", "two"))
            .await
            .expect("a new send after cleanup");
        assert_eq!(next.gateway_outcome, GatewayOutcome::Accepted);
        assert_eq!(send_lock_entries(&state), 0);
    }

    #[tokio::test]
    async fn message_capacity_is_rejected_not_evicted() {
        let state = AppState::new(Config {
            message_capacity: 1,
            ..Config::default()
        });
        state
            .accept_message_for_account("alice", request(UUID_A, "bob", "one"))
            .await
            .unwrap();
        assert!(matches!(
            state
                .accept_message_for_account("alice", request(UUID_B, "bob", "two"))
                .await,
            Err(ApiError::CapacityExceeded(_))
        ));
        assert_eq!(state.messages().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn conversation_requires_distinct_known_peer() {
        let state = state();
        assert!(state.conversation("alice", "alice").await.is_err());
        assert!(state.conversation("alice", "mallory").await.is_err());
        state
            .accept_message_for_account("alice", request(UUID_A, "bob", "hi"))
            .await
            .unwrap();
        assert_eq!(state.conversation("alice", "bob").await.unwrap().len(), 1);
        assert_eq!(state.conversation("bob", "alice").await.unwrap().len(), 1);
    }

    fn offline_relay(store: Arc<dyn Store>) -> InboundRelay {
        let (events, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        InboundRelay {
            store,
            events,
            capacity: DEFAULT_MESSAGE_CAPACITY,
            announced: std::sync::Mutex::new(AnnouncedInbound::default()),
            delivery_gate: None,
        }
    }

    async fn wait_for_gate(
        counter: &std::sync::atomic::AtomicUsize,
        expected: usize,
        timeout: Duration,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if counter.load(std::sync::atomic::Ordering::Acquire) >= expected {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn gated_relay(
        store: Arc<dyn Store>,
        gate: Arc<DeliveryGate>,
    ) -> (Arc<InboundRelay>, broadcast::Receiver<ServerEvent>) {
        let (events, rx) = broadcast::channel(BROADCAST_CAPACITY);
        (
            Arc::new(InboundRelay {
                store,
                events,
                capacity: DEFAULT_MESSAGE_CAPACITY,
                announced: std::sync::Mutex::new(AnnouncedInbound::default()),
                delivery_gate: Some(gate),
            }),
            rx,
        )
    }

    #[test]
    fn the_announced_inbound_set_is_bounded() {
        let mut announced = AnnouncedInbound::default();
        for index in 0..MAX_ANNOUNCED_INBOUND + 32 {
            assert!(announced.claim(&format!("id-{index}")));
        }
        assert_eq!(announced.ids.len(), MAX_ANNOUNCED_INBOUND);
        assert_eq!(announced.order.len(), MAX_ANNOUNCED_INBOUND);
        // The newest id is still deduplicated.
        let newest = format!("id-{}", MAX_ANNOUNCED_INBOUND + 31);
        assert!(!announced.claim(&newest));
    }

    #[tokio::test]
    async fn a_delivery_cancelled_before_insert_is_announced_once_on_retry() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let gate = Arc::new(DeliveryGate {
            before_insert: tokio::sync::watch::channel(false).0,
            after_insert: tokio::sync::watch::channel(true).0,
            before_reached: std::sync::atomic::AtomicUsize::new(0),
            after_reached: std::sync::atomic::AtomicUsize::new(0),
        });
        let (relay, mut events) = gated_relay(Arc::clone(&store), Arc::clone(&gate));
        let message = offline_message(None, "before-insert");

        let first = tokio::spawn({
            let relay = Arc::clone(&relay);
            let message = message.clone();
            async move { relay.deliver_inbound(message).await }
        });
        assert!(
            wait_for_gate(&gate.before_reached, 1, Duration::from_secs(2)).await,
            "the delivery reached the pre-insert pause"
        );
        first.abort();
        let _ = first.await;
        assert_eq!(
            store.message_count().await.expect("count"),
            0,
            "a delivery cancelled before the insert has no row"
        );
        assert!(events.try_recv().is_err(), "nothing was announced");

        gate.before_insert.send_replace(true);
        let id = relay
            .deliver_inbound(message.clone())
            .await
            .expect("the retry stores the message");
        assert_eq!(store.message_count().await.expect("count"), 1);
        assert!(matches!(
            events.recv().await.expect("announced once"),
            ServerEvent::Message(_)
        ));
        assert!(events.try_recv().is_err(), "one event only");

        let again = relay
            .deliver_inbound(message)
            .await
            .expect("a repeated delivery is idempotent");
        assert_eq!(again, id);
        assert_eq!(store.message_count().await.expect("count"), 1);
        assert!(
            events.try_recv().is_err(),
            "a repeated delivery emits no second event"
        );
    }

    #[tokio::test]
    async fn a_delivery_cancelled_after_insert_is_announced_once_on_retry() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let gate = Arc::new(DeliveryGate {
            before_insert: tokio::sync::watch::channel(true).0,
            after_insert: tokio::sync::watch::channel(false).0,
            before_reached: std::sync::atomic::AtomicUsize::new(0),
            after_reached: std::sync::atomic::AtomicUsize::new(0),
        });
        let (relay, mut events) = gated_relay(Arc::clone(&store), Arc::clone(&gate));
        let message = offline_message(None, "after-insert");

        let first = tokio::spawn({
            let relay = Arc::clone(&relay);
            let message = message.clone();
            async move { relay.deliver_inbound(message).await }
        });
        assert!(
            wait_for_gate(&gate.after_reached, 1, Duration::from_secs(2)).await,
            "the delivery reached the post-insert pause"
        );
        first.abort();
        let _ = first.await;
        assert_eq!(
            store.message_count().await.expect("count"),
            1,
            "the row was persisted before the broadcast"
        );
        assert!(
            events.try_recv().is_err(),
            "the cancelled delivery did not announce"
        );

        gate.after_insert.send_replace(true);
        let id = relay
            .deliver_inbound(message.clone())
            .await
            .expect("the retry finds the stored row");
        assert_eq!(store.message_count().await.expect("count"), 1);
        assert!(matches!(
            events.recv().await.expect("the retry announces the row"),
            ServerEvent::Message(_)
        ));
        assert!(events.try_recv().is_err(), "one event only");

        let again = relay
            .deliver_inbound(message)
            .await
            .expect("a repeated delivery is idempotent");
        assert_eq!(again, id);
        assert!(
            events.try_recv().is_err(),
            "the retry did not emit a duplicate event"
        );
    }

    fn offline_message(create_time: Option<u32>, title: &str) -> InboundMessage {
        InboundMessage {
            account_id: "acct".to_string(),
            peer: "peer".to_string(),
            text: title.to_string(),
            message_id: crate::gateway::InboundMessageId::Offline {
                msg_id: "{THREAD}".to_string(),
                create_time,
                title: title.to_string(),
            },
            prefix: None,
        }
    }

    #[tokio::test]
    async fn two_messages_of_one_offline_thread_are_stored_separately() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let relay = offline_relay(Arc::clone(&store));

        let first = relay
            .deliver_inbound(offline_message(Some(1_700_000_000), "one"))
            .await
            .expect("first record");
        let second = relay
            .deliver_inbound(offline_message(Some(1_700_000_050), "two"))
            .await
            .expect("second record");

        assert_ne!(
            first, second,
            "a shared MsgID must not collapse two queued messages"
        );
        assert_eq!(store.message_count().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn two_messages_of_one_thread_in_one_second_are_separated_by_title() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let relay = offline_relay(Arc::clone(&store));

        let first = relay
            .deliver_inbound(offline_message(Some(1_700_000_000), "<图片: one.png>"))
            .await
            .expect("first record");
        let second = relay
            .deliver_inbound(offline_message(Some(1_700_000_000), "<图片: two.png>"))
            .await
            .expect("second record");

        assert_ne!(
            first, second,
            "the same second and thread id must not collapse two different titles"
        );
        assert_eq!(store.message_count().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn an_identical_offline_record_is_the_only_indistinguishable_case() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let relay = offline_relay(Arc::clone(&store));

        let first = relay
            .deliver_inbound(offline_message(Some(1_700_000_000), "same"))
            .await
            .expect("first delivery");
        let second = relay
            .deliver_inbound(offline_message(Some(1_700_000_000), "same"))
            .await
            .expect("identical delivery");

        assert_eq!(
            first, second,
            "id, second and title are all equal: nothing on the wire separates them"
        );
        assert_eq!(store.message_count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_repeated_offline_delivery_stores_one_row() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let relay = offline_relay(Arc::clone(&store));

        let first = relay
            .deliver_inbound(offline_message(Some(1_700_000_000), "one"))
            .await
            .expect("first delivery");
        let second = relay
            .deliver_inbound(offline_message(Some(1_700_000_000), "one"))
            .await
            .expect("repeated delivery");

        assert_eq!(
            first, second,
            "a re-pulled record is the same message, not a new one"
        );
        assert_eq!(store.message_count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_record_without_a_timestamp_falls_back_to_its_title() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let relay = offline_relay(Arc::clone(&store));

        assert!(
            relay
                .deliver_inbound(offline_message(None, "one"))
                .await
                .is_some()
        );
        assert!(
            relay
                .deliver_inbound(offline_message(None, "two"))
                .await
                .is_some()
        );
        assert_eq!(store.message_count().await.unwrap(), 2);

        // The residual ambiguity is real: with no timestamp and the same title,
        // nothing on the wire separates the two records.
        assert!(
            relay
                .deliver_inbound(offline_message(None, "one"))
                .await
                .is_some()
        );
        assert_eq!(store.message_count().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn an_image_refresh_without_subscribers_is_still_published() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // `offline_relay` drops its only receiver, so the broadcast has no
        // live subscriber at all.
        let relay = offline_relay(Arc::clone(&store));
        let id = relay
            .deliver_inbound(offline_message(None, "with-image"))
            .await
            .expect("message stored");
        store
            .save_message_image(&id, "image/png", b"png", OffsetDateTime::now_utc())
            .await
            .expect("image stored");

        assert_eq!(
            relay.attachment_ready("acct", &id).await,
            AttachmentAnnouncement::Published,
            "no live recipient is not a publication failure"
        );
    }

    #[tokio::test]
    async fn an_image_refresh_is_published_to_an_unrelated_subscriber() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let (events, mut rx) = broadcast::channel(BROADCAST_CAPACITY);
        let relay = InboundRelay {
            store: Arc::clone(&store),
            events,
            capacity: DEFAULT_MESSAGE_CAPACITY,
            announced: std::sync::Mutex::new(AnnouncedInbound::default()),
            delivery_gate: None,
        };
        let id = relay
            .deliver_inbound(offline_message(None, "with-image"))
            .await
            .expect("message stored");
        store
            .save_message_image(&id, "image/png", b"png", OffsetDateTime::now_utc())
            .await
            .expect("image stored");
        while rx.try_recv().is_ok() {}

        assert_eq!(
            relay.attachment_ready("acct", &id).await,
            AttachmentAnnouncement::Published
        );
        let event = rx.try_recv().expect("the refresh was published");
        match event {
            ServerEvent::Message(message) => assert_eq!(message.message_id, id),
            _ => panic!("an image refresh publishes the refreshed message"),
        }
    }

    #[derive(Default)]
    struct RecordingGateway {
        retirements: std::sync::atomic::AtomicUsize,
        disconnects: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LegacyGateway for RecordingGateway {
        async fn deliver(
            &self,
            _sender_id: &str,
            _delivery: &LegacyDelivery<'_>,
        ) -> GatewayOutcome {
            GatewayOutcome::Simulated
        }

        async fn disconnect_stale(&self, _user_id: &str) {
            self.retirements
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        async fn disconnect(&self, _user_id: &str) {
            self.disconnects
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Waits until a test releases a gateway gate.
    async fn wait_gate(gate: &tokio::sync::watch::Sender<bool>) {
        let mut released = gate.subscribe();
        while !*released.borrow() {
            if released.changed().await.is_err() {
                break;
            }
        }
    }

    /// A gateway whose sign-in and first retirement/disconnect can be held at a
    /// known point, so a test can cancel a request mid-transaction.
    struct GateGateway {
        retirements: std::sync::atomic::AtomicUsize,
        retirement_starts: std::sync::atomic::AtomicUsize,
        disconnects: std::sync::atomic::AtomicUsize,
        disconnect_starts: std::sync::atomic::AtomicUsize,
        sign_in_calls: std::sync::atomic::AtomicUsize,
        sign_in_result: LoginOutcome,
        sign_in_gate: tokio::sync::watch::Sender<bool>,
        retirement_gate: tokio::sync::watch::Sender<bool>,
        disconnect_gate: tokio::sync::watch::Sender<bool>,
        block_first_retirement: bool,
        block_first_disconnect: bool,
    }

    impl GateGateway {
        fn new(
            sign_in_result: LoginOutcome,
            block_first_retirement: bool,
            block_first_disconnect: bool,
        ) -> Self {
            let gate = || tokio::sync::watch::channel(false).0;
            Self {
                retirements: std::sync::atomic::AtomicUsize::new(0),
                retirement_starts: std::sync::atomic::AtomicUsize::new(0),
                disconnects: std::sync::atomic::AtomicUsize::new(0),
                disconnect_starts: std::sync::atomic::AtomicUsize::new(0),
                sign_in_calls: std::sync::atomic::AtomicUsize::new(0),
                sign_in_result,
                sign_in_gate: gate(),
                retirement_gate: gate(),
                disconnect_gate: gate(),
                block_first_retirement,
                block_first_disconnect,
            }
        }

        fn release_sign_in(&self) {
            self.sign_in_gate.send_replace(true);
        }

        fn release_retirement(&self) {
            self.retirement_gate.send_replace(true);
        }

        fn release_disconnect(&self) {
            self.disconnect_gate.send_replace(true);
        }
    }

    #[async_trait::async_trait]
    impl LegacyGateway for GateGateway {
        async fn deliver(
            &self,
            _sender_id: &str,
            _delivery: &LegacyDelivery<'_>,
        ) -> GatewayOutcome {
            GatewayOutcome::Simulated
        }

        async fn sign_in(&self, _user_id: &str) -> LoginOutcome {
            self.sign_in_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            wait_gate(&self.sign_in_gate).await;
            self.sign_in_result
        }

        async fn disconnect_stale(&self, _user_id: &str) {
            let index = self
                .retirement_starts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.block_first_retirement && index == 0 {
                wait_gate(&self.retirement_gate).await;
            }
            self.retirements
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        async fn disconnect(&self, _user_id: &str) {
            let index = self
                .disconnect_starts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.block_first_disconnect && index == 0 {
                wait_gate(&self.disconnect_gate).await;
            }
            self.disconnects
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// A gateway whose receive-start and send can be paused, recording how
    /// many receive-starts/sends actually installed or used a session.
    struct ReceiveGateway {
        retirements: Arc<std::sync::atomic::AtomicUsize>,
        disconnects: Arc<std::sync::atomic::AtomicUsize>,
        receive_starts: Arc<std::sync::atomic::AtomicUsize>,
        installs: Arc<std::sync::atomic::AtomicUsize>,
        sends: Arc<std::sync::atomic::AtomicUsize>,
        paused_receive: Arc<tokio::sync::Notify>,
        receive_pause: tokio::sync::watch::Sender<bool>,
        pause_receive_at: Arc<std::sync::atomic::AtomicUsize>,
        paused_send: Arc<tokio::sync::Notify>,
        send_pause: tokio::sync::watch::Sender<bool>,
        stale_starts: Arc<std::sync::atomic::AtomicUsize>,
        paused_stale: Arc<tokio::sync::Notify>,
        stale_pause: tokio::sync::watch::Sender<bool>,
        pause_stale_at: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ReceiveGateway {
        fn new() -> Self {
            let atomic = || Arc::new(std::sync::atomic::AtomicUsize::new(0));
            Self {
                retirements: atomic(),
                disconnects: atomic(),
                receive_starts: atomic(),
                installs: atomic(),
                sends: atomic(),
                paused_receive: Arc::new(tokio::sync::Notify::new()),
                receive_pause: tokio::sync::watch::channel(false).0,
                pause_receive_at: Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX)),
                paused_send: Arc::new(tokio::sync::Notify::new()),
                send_pause: tokio::sync::watch::channel(false).0,
                stale_starts: atomic(),
                paused_stale: Arc::new(tokio::sync::Notify::new()),
                stale_pause: tokio::sync::watch::channel(false).0,
                pause_stale_at: Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX)),
            }
        }

        /// Pauses the receive-start with this zero-based index.
        fn pause_receive_at(&self, index: usize) {
            self.pause_receive_at
                .store(index, std::sync::atomic::Ordering::SeqCst);
        }

        fn release_receive(&self) {
            self.receive_pause.send_replace(true);
        }

        fn release_send(&self) {
            self.send_pause.send_replace(true);
        }

        /// Pauses the `disconnect_stale` call with this zero-based index.
        fn pause_stale_at(&self, index: usize) {
            self.pause_stale_at
                .store(index, std::sync::atomic::Ordering::SeqCst);
        }

        fn release_stale(&self) {
            self.stale_pause.send_replace(true);
        }
    }

    #[async_trait::async_trait]
    impl LegacyGateway for ReceiveGateway {
        async fn deliver(
            &self,
            _sender_id: &str,
            _delivery: &LegacyDelivery<'_>,
        ) -> GatewayOutcome {
            GatewayOutcome::Simulated
        }

        async fn deliver_gated(
            &self,
            _sender_id: &str,
            _delivery: &LegacyDelivery<'_>,
            gate: SessionGate,
        ) -> GatewayOutcome {
            // Model the live gateway: pause after the coordinator's deferred
            // check, then only use a session while the authorization holds.
            self.paused_send.notify_one();
            let mut pause = self.send_pause.subscribe();
            while !*pause.borrow() {
                if pause.changed().await.is_err() {
                    break;
                }
            }
            if gate.is_current() {
                self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                GatewayOutcome::Accepted
            } else {
                GatewayOutcome::Unavailable
            }
        }

        async fn disconnect_stale(&self, _user_id: &str) {
            let index = self
                .stale_starts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if index
                == self
                    .pause_stale_at
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                self.paused_stale.notify_one();
                let mut pause = self.stale_pause.subscribe();
                while !*pause.borrow() {
                    if pause.changed().await.is_err() {
                        break;
                    }
                }
            }
            self.retirements
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        async fn disconnect(&self, _user_id: &str) {
            self.disconnects
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        fn start_receiving_gated(&self, _user_id: &str, gate: ReceiveGate) {
            let index = self
                .receive_starts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let block = index
                == self
                    .pause_receive_at
                    .load(std::sync::atomic::Ordering::SeqCst);
            let installs = Arc::clone(&self.installs);
            let paused = Arc::clone(&self.paused_receive);
            let mut pause = self.receive_pause.subscribe();
            tokio::spawn(async move {
                // Model the live gateway: keep the gate until this start is
                // done, and only install while the account still wants it.
                if block {
                    paused.notify_one();
                    while !*pause.borrow() {
                        if pause.changed().await.is_err() {
                            break;
                        }
                    }
                }
                if gate.is_current() {
                    installs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    }

    /// Wait until `condition` holds, yielding to the runtime.
    async fn wait_until(mut condition: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition reached before the deadline");
    }

    /// Await one step of an async race test under a deadline, so a stuck lock or
    /// missed signal fails the test instead of hanging the suite.
    async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
    }

    /// Wait until the account's detached mutation has finished and left no
    /// rollback or deferred reconciliation behind.
    async fn wait_settled(state: &AppState, account: &str) {
        tokio::time::timeout(Duration::from_secs(20), async {
            while !state.binding_settled_for_test(account).await {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("binding reconciliation settled");
    }

    /// C→B→C re-binds each observe a change and retire exactly once; the
    /// consistent snapshot ends on the last written binding.
    #[tokio::test]
    async fn rebind_c_b_c_retires_each_change_and_ends_at_the_last_binding() {
        let gateway = Arc::new(RecordingGateway::default());
        let state = Arc::new(AppState::with_components(
            Config::default(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        state
            .store
            .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "c.example", 8000, "acct-c", &password)
            .await
            .expect("bind C");
        state
            .bind_legacy("alice", "b.example", 8001, "acct-b", &password)
            .await
            .expect("bind B");
        state
            .bind_legacy("alice", "c.example", 8000, "acct-c", &password)
            .await
            .expect("bind C again");

        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            3,
            "every change retires the previous generation"
        );
        // An identical retry after the change is already applied must not
        // disturb the live session/actor again.
        state
            .bind_legacy("alice", "c.example", 8000, "acct-c", &password)
            .await
            .expect("idempotent retry");
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            3,
            "an identical retry retires nothing"
        );
        let config = state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("config exists");
        assert_eq!(config.rtx_host, "c.example");
        assert_eq!(config.rtx_account, "acct-c");
        let (_config, binding) = state
            .store
            .legacy_binding_and_config("alice")
            .await
            .expect("consistent read")
            .expect("snapshot exists");
        assert!(binding.is_some(), "the snapshot carries the binding");
    }

    /// A bind or unbind holds the account lock across its store write and
    /// gateway retirement, so a concurrent operation cannot interleave.
    #[tokio::test]
    async fn a_bind_and_unbind_hold_the_account_lock() {
        let gateway = Arc::new(RecordingGateway::default());
        let state = Arc::new(AppState::with_components(
            Config::default(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        state
            .store
            .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
            .await
            .expect("upsert alice");

        let guard = state.binding_guard_for_test("alice").await;
        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            state
                .store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "the bind waits for the lock before writing"
        );
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        drop(guard);
        bind.await.expect("join bind").expect("bind succeeds");
        assert!(
            state
                .store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_some()
        );
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        let guard = state.binding_guard_for_test("alice").await;
        let unbind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.unbind_legacy("alice").await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            state
                .store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_some(),
            "the unbind waits for the lock"
        );
        drop(guard);
        assert!(unbind.await.expect("join unbind").expect("unbind"));
        assert!(
            state
                .store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none()
        );
        assert_eq!(
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    /// A failed sign-in's bind/rollback transaction is serialized with a
    /// concurrent bind: the bind waits, then commits over the rolled-back state
    /// and is not overwritten by the rollback.
    #[tokio::test]
    async fn a_failed_login_transaction_serializes_with_a_concurrent_bind() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Rejected, false, false));
        let state = Arc::new(AppState::with_components(
            Config::default(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        state
            .store
            .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
            .await
            .expect("upsert alice");

        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        wait_until(|| {
            gateway
                .sign_in_calls
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;

        let concurrent_bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "other.example", 8001, "acct-other", &password)
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !concurrent_bind.is_finished(),
            "the concurrent bind waits for the whole sign-in transaction"
        );
        let during = state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("the attempted binding is committed while the login runs");
        assert_eq!(during.rtx_host, "rtx.example");

        gateway.release_sign_in();
        assert!(
            sign_in.await.expect("join sign-in").is_err(),
            "the login is rejected"
        );
        concurrent_bind
            .await
            .expect("join bind")
            .expect("the concurrent bind succeeds after the rollback");

        let final_config = state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("the concurrent bind's config");
        assert_eq!(final_config.rtx_host, "other.example");
        assert_eq!(final_config.rtx_account, "acct-other");
        // Whichever path applies last, the gateway converges on the final
        // binding exactly once; the rolled-back temporary binding never becomes
        // the account's usable state.
        assert!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1,
            "the final binding was applied to the gateway"
        );
        assert!(
            !state
                .store
                .is_enrolled("alice")
                .await
                .expect("read enrollment"),
            "a rejected sign-in never enrolls the account"
        );
    }

    /// A bind dropped after its store write but before its gateway retirement
    /// is completed by the detached supervisor; an identical retry does not
    /// retire the applied state again.
    #[tokio::test]
    async fn a_cancelled_bind_is_completed_by_the_detached_supervisor() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, true, false));
        let state = Arc::new(AppState::with_components(
            Config::default(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        state
            .store
            .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
            .await
            .expect("upsert alice");

        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                    .await
            })
        };
        // The transfer starts only after the store write committed.
        wait_until(|| {
            gateway
                .retirement_starts
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;
        bind.abort();
        let _ = bind.await;
        assert!(
            state
                .store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_some(),
            "the store write committed before the cancellation"
        );

        // Only the detached task owns the gateway transition; releasing its
        // first retirement lets it complete exactly once.
        gateway.release_retirement();
        wait_settled(&state, "alice").await;
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "exactly one retirement for the committed revision"
        );

        let before = gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed);
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("identical retry");
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            before,
            "an identical retry after the applied state retires nothing"
        );
    }

    /// An unbind dropped after its delete but before its gateway disconnect is
    /// completed by the detached supervisor; an identical retry is a no-op.
    #[tokio::test]
    async fn a_cancelled_unbind_is_completed_by_the_detached_supervisor() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, true));
        let state = Arc::new(AppState::with_components(
            Config::default(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        state
            .store
            .upsert_account("alice", "alice", modern_rtx_protocol::Realm::Rtx, now)
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("bind");

        let unbind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.unbind_legacy("alice").await })
        };
        // The disconnect starts only after the delete committed.
        wait_until(|| {
            gateway
                .disconnect_starts
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;
        unbind.abort();
        let _ = unbind.await;
        assert!(
            state
                .store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "the delete committed before the cancellation"
        );

        gateway.release_disconnect();
        wait_settled(&state, "alice").await;
        assert_eq!(
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "exactly one disconnect for the committed delete"
        );

        let before = gateway
            .disconnects
            .load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            !state.unbind_legacy("alice").await.expect("identical retry"),
            "the binding is already gone"
        );
        assert_eq!(
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::Relaxed),
            before,
            "an identical retry after the applied state disconnects nothing"
        );
    }

    /// Cancelling a request while the store has committed but not yet returned
    /// still leaves the bind owned and reconciled.
    #[tokio::test]
    async fn a_bind_whose_store_commit_outlives_the_request_is_reconciled() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
        store.set_commit_gate(Some(gate));

        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                    .await
            })
        };
        // The gate fires after the inner write committed but before the store
        // call returns to the request.
        reached.changed().await.expect("commit reached");
        bind.abort();
        let _ = bind.await;
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_some(),
            "the write committed even though the caller never saw the result"
        );

        release.send_replace(true);
        wait_settled(&state, "alice").await;
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the detached task reconciles the uncertain commit exactly once"
        );
    }

    /// Cancelling a request while the store has committed a delete but not yet
    /// returned still leaves the unbind owned and reconciled.
    #[tokio::test]
    async fn an_unbind_whose_store_delete_outlives_the_request_is_reconciled() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("bind");

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Unbind, false);
        store.set_commit_gate(Some(gate));

        let unbind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.unbind_legacy("alice").await })
        };
        reached.changed().await.expect("delete reached");
        unbind.abort();
        let _ = unbind.await;
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "the delete committed even though the caller never saw the result"
        );

        release.send_replace(true);
        wait_settled(&state, "alice").await;
        assert_eq!(
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the detached task disconnects exactly once for the uncertain delete"
        );
    }

    /// Cancelling a request while the rollback store write has committed but not
    /// returned still restores the previous binding.
    #[tokio::test]
    async fn a_rollback_whose_store_write_outlives_the_request_is_completed() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Rejected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");

        // The rollback of an unbound account is an unbind; gate only that.
        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Unbind, false);
        store.set_commit_gate(Some(gate));

        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        // Let the LOGIN be rejected at once so the attempt reaches its rollback;
        // the rollback's delete is what the gate pauses.
        gateway.release_sign_in();
        reached.changed().await.expect("rollback write reached");
        sign_in.abort();
        let _ = sign_in.await;
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "the rollback delete committed before the request was dropped"
        );

        release.send_replace(true);
        wait_settled(&state, "alice").await;
        let guard = state.binding_guard_for_test("alice").await;
        assert!(
            guard.pending_rollback.is_none(),
            "the restore point was cleared after the rollback"
        );
        drop(guard);
        assert!(
            !store.is_enrolled("alice").await.expect("read enrollment"),
            "the cancelled sign-in never enrolled the account"
        );
    }

    /// Cancelling a sign-in during the LOGIN rolls the temporary binding back
    /// before a later mutation can observe or keep it.
    #[tokio::test]
    async fn a_cancelled_sign_in_rolls_back_before_a_concurrent_mutation() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Rejected, false, false));
        let state = Arc::new(AppState::with_components(
            Config::default(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        state
            .store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
            .await
            .expect("initial bind");

        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        wait_until(|| {
            gateway
                .sign_in_calls
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;
        let during = state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("the temporary binding is committed while the login runs");
        assert_eq!(during.rtx_host, "rtx.example");

        sign_in.abort();
        let _ = sign_in.await;
        // The owner is still inside the gated LOGIN; let it return so it can
        // observe the cancellation and roll back.
        gateway.release_sign_in();

        // The later mutation blocks on the sign-in's account lock, then runs
        // against the restored binding.
        assert!(
            state
                .unbind_legacy("alice")
                .await
                .expect("concurrent unbind"),
            "the restored binding is the one the unbind removes"
        );
        assert!(
            state
                .store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none()
        );
        assert!(
            !state
                .store
                .is_enrolled("alice")
                .await
                .expect("read enrollment"),
            "the cancelled sign-in never enrolled the account"
        );
        wait_settled(&state, "alice").await;
    }

    /// A transient store failure never silently abandons reconciliation: the
    /// detached task keeps retrying past its fast-attempt window.
    #[tokio::test]
    async fn a_transient_store_failure_does_not_abandon_reconciliation() {
        let gateway = Arc::new(RecordingGateway::default());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
        store.set_commit_gate(Some(gate));
        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                    .await
            })
        };
        reached.changed().await.expect("commit reached");
        // More failures than the fast-attempt window; recovery must continue.
        store.fail_next_reads(RECONCILE_FAST_ATTEMPTS + 1);
        release.send_replace(true);
        bind.await
            .expect("join bind")
            .expect("the committed bind returns");
        wait_settled(&state, "alice").await;
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the revision is applied after the transient failures clear"
        );
    }

    /// The store write belongs to the detached owner, so it becomes visible only
    /// after the request is cancelled — never while the request is still live.
    #[tokio::test]
    async fn a_cancelled_bind_commits_after_the_request_is_gone() {
        let gateway = Arc::new(RecordingGateway::default());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, true);
        store.set_commit_gate(Some(gate));
        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                    .await
            })
        };
        reached.changed().await.expect("pre-commit reached");
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "the write is not visible while the request is still running"
        );

        bind.abort();
        let _ = bind.await;
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "the write is still not visible right after the request is cancelled"
        );

        release.send_replace(true);
        wait_settled(&state, "alice").await;
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_some(),
            "the detached owner commits the write after the request is gone"
        );
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    /// A cancelled no-op or a write that never commits must not retire a live
    /// actor.
    #[tokio::test]
    async fn a_cancelled_no_op_or_failed_write_does_not_retire() {
        let gateway = Arc::new(RecordingGateway::default());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("bind");
        let after_bind = gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(after_bind, 1);

        // A write that fails before committing is never reconciled.
        store.fail_next_writes(1);
        assert!(
            state
                .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
                .await
                .is_err(),
            "the write failure is reported"
        );
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            after_bind,
            "an uncommitted write does not retire the live actor"
        );

        // A request cancelled before its write commits does not retire either,
        // even though a live actor exists for the account.
        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, true);
        store.set_commit_gate(Some(gate));
        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "z.example", 8002, "acct-z", &password)
                    .await
            })
        };
        reached.changed().await.expect("pre-commit reached");
        bind.abort();
        let _ = bind.await;
        // Arm a write failure while the detached owner is paused before commit,
        // so the write never lands.
        store.fail_next_writes(1);
        release.send_replace(true);
        wait_settled(&state, "alice").await;
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            after_bind,
            "a cancelled, never-committed write does not retire the live actor"
        );
    }

    /// A reconciliation that outlives the request window is reported as a
    /// failure, and the detached owner still completes it.
    #[tokio::test]
    async fn a_reconciliation_past_the_request_window_reports_failure_then_recovers() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, true, false));
        let state = Arc::new(AppState::with_components(
            Config::default(),
            gateway.clone(),
        ));
        state
            .store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };

        // The first retirement is gated, so the request cannot settle inside
        // its window.
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            state.bind_legacy("alice", "x.example", 8000, "acct-x", &password),
        )
        .await
        .expect("bind returns");
        assert!(
            result.is_err(),
            "a pending transition must not report success"
        );
        assert!(
            state
                .store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_some(),
            "the durable write is still committed"
        );

        gateway.release_retirement();
        wait_settled(&state, "alice").await;
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the detached owner recovers and retires exactly once"
        );
        assert!(
            state
                .legacy_binding_state("alice")
                .await
                .expect("settled binding state")
                .is_some()
        );
    }

    /// Invalid accounts allocate no coordinator entry, and the map is
    /// hard-bounded even under heavy use.
    #[tokio::test]
    async fn invalid_accounts_do_not_grow_the_coordinator() {
        let state = AppState::new(Config::default());
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        for index in 0..500 {
            let user = format!("user-{index}");
            assert!(
                state
                    .bind_legacy(&user, "bad host", 8000, "acct", &password)
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            state.binding_account_count_for_test(),
            0,
            "validation happens before coordinator allocation"
        );

        for index in 0..(MAX_BINDING_ACCOUNTS + 64) {
            let _ = state.binding.account(&format!("acct-{index}"));
        }
        assert!(
            state.binding_account_count_for_test() <= MAX_BINDING_ACCOUNTS,
            "the coordinator map is hard-bounded"
        );
    }

    /// A permanently failing reconciliation stops after its bounded retries,
    /// keeps the durable write, and surfaces the failure instead of succeeding.
    #[tokio::test]
    async fn a_permanently_failing_reconciliation_defers_without_losing_the_write() {
        let gateway = Arc::new(RecordingGateway::default());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
        store.set_commit_gate(Some(gate));
        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                    .await
            })
        };
        reached.changed().await.expect("commit reached");
        // Every subsequent snapshot read fails, so reconciliation exhausts its
        // bounded retries.
        store.fail_next_reads(u32::MAX);
        release.send_replace(true);

        assert!(
            bind.await.expect("join bind").is_err(),
            "an un-reconciled transition is not reported as success"
        );
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_some(),
            "the durable write survives the deferred reconciliation"
        );

        // The bounded retry task has exited (the lock is free) and the failure
        // is surfaced rather than served as if it were current.
        let guard = state.binding_guard_for_test("alice").await;
        assert!(guard.reconcile_deferred);
        drop(guard);
        assert!(
            state.legacy_binding_state("alice").await.is_err(),
            "stale usage is surfaced"
        );
    }

    /// A burst above the in-flight owner budget is rejected before spawning.
    #[tokio::test]
    async fn a_request_burst_above_the_inflight_budget_is_rejected() {
        let state = Arc::new(AppState::new(Config::default()));
        let mut permits = Vec::new();
        for _ in 0..MAX_INFLIGHT_MUTATIONS {
            permits.push(state.binding.try_reserve().expect("reserve"));
        }
        assert!(
            state.binding.try_reserve().is_err(),
            "an exhausted budget is an explicit overload"
        );
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        assert!(matches!(
            state
                .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                .await,
            Err(ApiError::CapacityExceeded(_))
        ));
        drop(permits);
    }

    /// A full coordinator whose entries all hold unresolved state reports
    /// overload instead of splitting a lock or growing without bound.
    #[tokio::test]
    async fn a_full_coordinator_with_unresolved_state_reports_overload() {
        let state = AppState::new(Config::default());
        for index in 0..MAX_BINDING_ACCOUNTS {
            let binding = state
                .binding
                .account(&format!("acct-{index}"))
                .expect("account entry");
            Arc::clone(&binding.state)
                .lock_owned()
                .await
                .reconcile_deferred = true;
        }
        assert!(matches!(
            state.binding.account("new-account"),
            Err(ApiError::CapacityExceeded(_))
        ));
    }

    /// A caller cancelled while the temporary sign-in write is still in flight
    /// leaves the write to settle, then rolls it back to the prior binding.
    #[tokio::test]
    async fn a_cancelled_sign_in_settles_a_delayed_commit_and_restores_the_prior_binding() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
            .await
            .expect("prior bind");

        // Pause the temporary write before it commits.
        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, true);
        store.set_commit_gate(Some(gate));
        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8001, "alice", "pw")
                    .await
            })
        };
        reached.changed().await.expect("temporary write reached");
        assert_eq!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .expect("prior binding")
                .rtx_host,
            "old.example",
            "the delayed commit has not become visible yet"
        );

        sign_in.abort();
        let _ = sign_in.await;

        // The commit is now allowed to settle after the caller is gone; the
        // owner must let it land, then restore the prior binding.
        release.send_replace(true);
        wait_settled(&state, "alice").await;

        let restored = store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("the prior binding is restored, not the temporary one");
        assert_eq!(restored.rtx_host, "old.example");
        assert_eq!(restored.rtx_account, "acct-old");
        assert!(
            !store.is_enrolled("alice").await.expect("read enrollment"),
            "the cancelled sign-in never enrolls the account"
        );
        let view = state
            .legacy_binding_state("alice")
            .await
            .expect("settled binding state")
            .expect("prior binding visible");
        assert_eq!(view.server_host, "old.example");
    }

    /// A later mutation queued behind a cancelled sign-in's transaction runs
    /// after the rollback and wins.
    #[tokio::test]
    async fn a_mutation_queued_behind_a_cancelled_sign_in_runs_after_the_rollback() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
            .await
            .expect("prior bind");

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, true);
        store.set_commit_gate(Some(gate));
        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8001, "alice", "pw")
                    .await
            })
        };
        reached.changed().await.expect("temporary write reached");

        let queued = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "new.example", 8002, "acct-new", &password)
                    .await
            })
        };
        sign_in.abort();
        let _ = sign_in.await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !queued.is_finished(),
            "the queued mutation waits for the sign-in transaction lock"
        );

        release.send_replace(true);
        queued
            .await
            .expect("join queued bind")
            .expect("the queued bind runs after the rollback");
        wait_settled(&state, "alice").await;

        let final_config = store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("the queued bind's config");
        assert_eq!(final_config.rtx_host, "new.example");
        assert_eq!(final_config.rtx_account, "acct-new");
        assert!(
            !store.is_enrolled("alice").await.expect("read enrollment"),
            "the cancelled sign-in never enrolls the account"
        );
    }

    /// A request that rejects the handoff (its session could not be issued)
    /// makes the still-owning task roll the committed binding back.
    #[tokio::test]
    async fn a_rejected_sign_in_handoff_rolls_back_the_committed_binding() {
        let config = Config {
            session_capacity: 0,
            ..Config::default()
        };
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let state = Arc::new(AppState::with_components(config, gateway.clone()));
        state
            .store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
            .await
            .expect("prior bind");

        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8001, "alice", "pw")
                    .await
            })
        };
        wait_until(|| {
            gateway
                .sign_in_calls
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;
        gateway.release_sign_in();
        assert!(
            sign_in.await.expect("join sign-in").is_err(),
            "session issuance failed, so the sign-in must fail"
        );
        wait_settled(&state, "alice").await;

        let restored = state
            .store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("prior binding restored");
        assert_eq!(restored.rtx_host, "old.example");
        assert!(
            !state
                .store
                .is_enrolled("alice")
                .await
                .expect("read enrollment"),
            "a rejected handoff never enrolls the account"
        );
    }

    /// A failed rollback keeps the temp binding pending/deferred and never marks
    /// it reconciled; a later mutation retries and completes the restore.
    #[tokio::test]
    async fn a_failed_rollback_stays_deferred_and_is_retried() {
        let gateway = Arc::new(RecordingGateway::default());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "old.example", 8000, "acct-old", &password)
            .await
            .expect("prior bind");
        let previous = state
            .store
            .legacy_binding_and_config("alice")
            .await
            .expect("snapshot")
            .expect("prior snapshot");
        let digests = derive_password_digests(&password).expect("digests");

        let (binding, mut state_guard) = state.binding.lock("alice").await.expect("lock");
        state
            .binding
            .bind_locked("alice", "rtx.example", 8001, "acct-new", &digests)
            .await
            .expect("temporary write");
        state_guard.pending_rollback = Some((Some(previous.0), previous.1));

        store.fail_next_writes(1);
        state
            .binding
            .rollback_and_reconcile_locked("alice", &mut state_guard)
            .await;
        assert!(state_guard.pending_rollback.is_some());
        assert!(state_guard.reconcile_deferred);
        assert!(
            !state_guard.reconciled,
            "the temporary binding is never marked reconciled"
        );
        drop(state_guard);
        drop(binding);
        assert!(
            state.legacy_binding_state("alice").await.is_err(),
            "the deferred state is surfaced"
        );

        state
            .unbind_legacy("alice")
            .await
            .expect("a later mutation retries the pending restore");
        assert!(
            state
                .store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "the pending restore ran before the later delete"
        );
    }

    /// A concurrent unbind cannot run before the web session is issued: the
    /// owner holds the account lock through issuance and finalize.
    #[tokio::test]
    async fn a_concurrent_unbind_cannot_run_before_the_session_is_issued() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, true, false));
        let state = Arc::new(AppState::with_components(
            Config::default(),
            gateway.clone(),
        ));
        state
            .store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        wait_until(|| {
            gateway
                .sign_in_calls
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;
        gateway.release_sign_in();
        wait_until(|| {
            gateway
                .retirement_starts
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;

        let unbind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.unbind_legacy("alice").await })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !unbind.is_finished(),
            "the unbind cannot interleave before the session is issued"
        );

        gateway.release_retirement();
        let session = sign_in
            .await
            .expect("join sign-in")
            .expect("the session is issued");
        assert!(!session.token.is_empty());
        assert!(
            unbind.await.expect("join unbind").expect("unbind"),
            "the unbind runs after issuance"
        );
    }

    /// A final reconciliation failure after the LOGIN and the web-session write
    /// must not be reported as a successful sign-in: the session token and the
    /// enrollment are compensated, and the deferred state is surfaced.
    #[tokio::test]
    async fn a_final_reconcile_failure_after_session_issuance_fails_and_drops_the_session() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "old.example", 8001, "acct-old", &password)
            .await
            .expect("prior bind");

        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        wait_until(|| {
            gateway
                .sign_in_calls
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;
        // The owner succeeds at the LOGIN; only the final reconcile read fails.
        store.fail_next_reads(u32::MAX);
        gateway.release_sign_in();

        assert!(
            sign_in.await.expect("join sign-in").is_err(),
            "an un-reconciled commit is never returned as a successful session"
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let sessions = store.session_count().await.expect("session count");
                let enrolled = store.is_enrolled("alice").await.expect("enrollment");
                if sessions == 0 && !enrolled {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the uncommitted session and enrollment are compensated");
        let restored = store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("the prior binding is restored");
        assert_eq!(restored.rtx_host, "old.example");
        assert_eq!(restored.rtx_port, 8001);
        assert!(
            state.legacy_binding_state("alice").await.is_err(),
            "the deferred reconciliation stays gated"
        );
    }

    /// Dropping the request after the session row is inserted (but before the
    /// call returns) deletes that row and leaves no orphan enrollment once the
    /// binding rolls back.
    #[tokio::test]
    async fn a_cancelled_sign_in_after_the_session_insert_compensates_it() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        gateway.release_sign_in();

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::CreateSession, false);
        store.set_commit_gate(Some(gate));
        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        reached.changed().await.expect("session insert reached");
        sign_in.abort();
        let _ = sign_in.await;
        release.send_replace(true);

        wait_settled(&state, "alice").await;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let sessions = store.session_count().await.expect("session count");
                let enrolled = store.is_enrolled("alice").await.expect("enrollment");
                if sessions == 0 && !enrolled {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the cancelled session row is deleted");
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "the temporary binding rolled back"
        );
    }

    /// Dropping the request after enrollment has committed (the last session
    /// write) still removes the token and restores the prior enrollment state.
    #[tokio::test]
    async fn a_cancelled_sign_in_after_enrollment_compensates_it() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        gateway.release_sign_in();

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::SetEnrolled, false);
        store.set_commit_gate(Some(gate));
        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        reached.changed().await.expect("enrollment reached");
        sign_in.abort();
        let _ = sign_in.await;
        release.send_replace(true);

        wait_settled(&state, "alice").await;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let sessions = store.session_count().await.expect("session count");
                let enrolled = store.is_enrolled("alice").await.expect("enrollment");
                if sessions == 0 && !enrolled {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the token and enrollment are compensated");
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "the temporary binding rolled back"
        );
    }

    /// A deferred reconcile quiesces the gateway, then a bounded recovery owner
    /// retries on its own (no unrelated mutation) and lifts the gate.
    #[tokio::test]
    async fn a_deferred_reconcile_is_quiesced_and_recovered_by_its_owner() {
        let gateway = Arc::new(RecordingGateway::default());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        // The write commits, then every read fails long enough to defer; the
        // recovery owner consumes the remaining failures and succeeds.
        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
        store.set_commit_gate(Some(gate));
        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                    .await
            })
        };
        reached.changed().await.expect("bind commit reached");
        store.fail_next_reads(15);
        release.send_replace(true);
        assert!(
            bind.await.expect("join bind").is_err(),
            "an un-reconciled bind reports failure"
        );
        assert!(
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1,
            "the stale gateway is quiesced when the reconcile defers"
        );

        wait_settled(&state, "alice").await;
        let view = state
            .legacy_binding_state("alice")
            .await
            .expect("the recovery owner lifts the gate without another mutation")
            .expect("binding present");
        assert_eq!(view.server_host, "x.example");
        assert!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1,
            "the recovered reconcile applies the binding to the gateway"
        );
    }

    /// A later successful sign-in must keep its enrollment when an earlier,
    /// delayed-visible issuance is compensated after the fact.
    #[tokio::test]
    async fn a_late_compensation_cannot_clear_a_newer_sign_in_enrollment() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        gateway.release_sign_in();

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::CreateSession, false);
        store.set_commit_gate(Some(gate));
        let first = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        reached
            .changed()
            .await
            .expect("first session insert reached");
        store.set_commit_gate(None);
        first.abort();
        let _ = first.await;

        // The second sign-in runs while the first issuance is still parked.
        let second = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        let second = second
            .await
            .expect("join second sign-in")
            .expect("the second sign-in succeeds");

        // Let the first, delayed-visible commit complete and compensate.
        release.send_replace(true);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if store.session_count().await.expect("session count") == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the earlier session is deleted, leaving exactly the later one");
        assert!(
            store
                .session(&TokenDigest::of(&second.token))
                .await
                .expect("read session")
                .is_some(),
            "the later session survives the earlier compensation"
        );
        assert!(
            store.is_enrolled("alice").await.expect("enrollment"),
            "the later sign-in's enrollment is not cleared by the earlier compensation"
        );
    }

    /// A caller that withdraws after accepting the handoff still gets the prior
    /// binding restored; the restore point is kept through the final reconcile.
    #[tokio::test]
    async fn a_caller_withdrawal_after_acceptance_rolls_the_binding_back() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, true, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .expect("upsert alice");
        // Seed the prior binding directly so the blocking retirement is only
        // consumed by the sign-in's final reconcile.
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        let digests = derive_password_digests(&password).expect("digests");
        store
            .bind_legacy(
                "alice",
                LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
                LegacyConfig {
                    rtx_host: "old.example".to_string(),
                    rtx_port: 8001,
                    rtx_account: "acct-old".to_string(),
                },
                now,
            )
            .await
            .expect("seed prior binding");
        gateway.release_sign_in();

        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        wait_until(|| {
            gateway
                .retirement_starts
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;
        // The session exists and Accept was sent; withdraw during final reconcile.
        sign_in.abort();
        let _ = sign_in.await;
        gateway.release_retirement();

        wait_settled(&state, "alice").await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while store.session_count().await.expect("session count") != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the withdrawn session is compensated");
        let restored = store
            .legacy_config("alice")
            .await
            .expect("read config")
            .expect("prior binding restored");
        assert_eq!(restored.rtx_host, "old.example");
        assert_eq!(
            store.session_count().await.expect("session count"),
            0,
            "the withdrawn session is compensated"
        );
        assert!(
            !store.is_enrolled("alice").await.expect("enrollment"),
            "the withdrawn sign-in leaves no enrollment"
        );
    }

    /// A cancelled caller cannot cancel the gateway teardown: the retiring
    /// generation finishes after the gate is released.
    #[tokio::test]
    async fn a_cancelled_quiesce_still_finishes_the_gateway_teardown() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, true));
        let state = Arc::new(AppState::with_components(
            Config::default(),
            gateway.clone(),
        ));
        let caller = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let mut binding_state = BindingState::default();
                state.binding.quiesce("alice", &mut binding_state).await;
            })
        };
        wait_until(|| {
            gateway
                .disconnect_starts
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;
        caller.abort();
        let _ = caller.await;
        // The teardown task was detached, not cancelled with the caller.
        gateway.release_disconnect();
        wait_until(|| {
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;
    }

    /// Recovery over the *same* stored snapshot after quiescence must restart the
    /// gateway before clearing the deferred gate.
    #[tokio::test]
    async fn recovery_of_the_same_snapshot_restarts_the_gateway() {
        let gateway = Arc::new(RecordingGateway::default());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "old.example", 8001, "acct-old", &password)
            .await
            .expect("bind");
        let retirements_before = gateway
            .retirements
            .load(std::sync::atomic::Ordering::Relaxed);
        assert!(retirements_before >= 1, "the bind applied the snapshot");

        let (_, mut guard) = state.binding.lock("alice").await.expect("lock");
        store.fail_next_reads(15);
        assert!(
            state
                .binding
                .reconcile_locked("alice", &mut guard)
                .await
                .is_err()
        );
        assert!(
            !guard.reconciled,
            "quiescence invalidates the applied snapshot"
        );
        drop(guard);

        wait_settled(&state, "alice").await;
        assert!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed)
                > retirements_before,
            "recovery restarts the receive path even for the same snapshot"
        );
        state
            .legacy_binding_state("alice")
            .await
            .expect("the gate is lifted")
            .expect("binding present");
    }

    /// A caller cancelled after the owner's commit, but before consuming the
    /// session, never received the token. The owner compensates it under the
    /// lifecycle lock: no orphan row survives to defeat a later logout.
    #[tokio::test]
    async fn a_cancelled_caller_after_the_commit_compensates_the_unconsumed_session() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        gateway.release_sign_in();

        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_commit_handoff_pause_for_test(Arc::clone(&pause));
        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        within("the commit pause", pause.reached.notified()).await;
        sign_in.abort();
        let _ = sign_in.await;
        pause.release.notify_one();

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let sessions = store.session_count().await.expect("session count");
                let enrolled = store.is_enrolled("alice").await.expect("enrollment");
                if sessions == 0 && !enrolled {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the unconsumed session and its activation are compensated");
        assert!(
            !store
                .is_session_suppressed("alice")
                .await
                .expect("suppressed"),
            "an account that was not signed out stays reachable"
        );
    }

    /// While a detached teardown is still pending, recovery must not start a
    /// replacement or clear the gate; once released, it may.
    #[tokio::test]
    async fn recovery_waits_for_the_pending_teardown_before_replacing_the_gateway() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Unavailable, false, true));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
        store.set_commit_gate(Some(gate));
        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                    .await
            })
        };
        reached.changed().await.expect("bind commit reached");
        store.fail_next_reads(15);
        release.send_replace(true);
        assert!(bind.await.expect("join bind").is_err());
        wait_until(|| {
            gateway
                .disconnect_starts
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;

        // The teardown is stalled: recovery is waiting on it, so no replacement
        // start (retirement) may happen and the gate stays deferred.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "recovery must not install a replacement before the teardown finishes"
        );
        assert!(state.legacy_binding_state("alice").await.is_err());

        gateway.release_disconnect();
        wait_settled(&state, "alice").await;
        assert!(
            gateway
                .retirements
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1,
            "recovery applies the binding after the teardown barrier"
        );
        state
            .legacy_binding_state("alice")
            .await
            .expect("the gate is lifted after the teardown")
            .expect("binding present");
    }

    /// A burst that leaves no issuance slot is rejected explicitly before any
    /// owner, issuer or compensation task is spawned or any write happens.
    #[tokio::test]
    async fn a_stalled_issuance_slot_shortage_is_an_explicit_overload() {
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            Arc::new(GateGateway::new(LoginOutcome::Connected, false, false)),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let mut held = Vec::new();
        for _ in 0..(MAX_INFLIGHT_MUTATIONS - 1) {
            held.push(state.binding.try_reserve().expect("reserve all but one"));
        }
        assert!(matches!(
            state
                .create_rtx_session("rtx.example", 8000, "alice", "pw")
                .await,
            Err(ApiError::CapacityExceeded(_))
        ));
        assert_eq!(
            store.session_count().await.expect("session count"),
            0,
            "no session write happens when the issuance slot is unavailable"
        );
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_none(),
            "no binding write happens when the issuance slot is unavailable"
        );
        drop(held);
    }

    /// A new sign-in must not establish its LOGIN while a detached teardown is
    /// still pending; once the teardown finishes, it proceeds.
    #[tokio::test]
    async fn a_sign_in_waits_for_a_pending_teardown_before_the_login() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, true));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        gateway.release_sign_in();

        // Create a deferred bind whose teardown is held open.
        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
        store.set_commit_gate(Some(gate));
        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
                    .await
            })
        };
        reached.changed().await.expect("bind commit reached");
        store.fail_next_reads(15);
        release.send_replace(true);
        assert!(bind.await.expect("join bind").is_err());
        wait_until(|| {
            gateway
                .disconnect_starts
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        })
        .await;

        let sign_in = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            gateway
                .sign_in_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no LOGIN may run while the teardown is pending"
        );

        gateway.release_disconnect();
        sign_in
            .await
            .expect("join sign-in")
            .expect("the sign-in proceeds after the teardown barrier");
        wait_settled(&state, "alice").await;
    }

    /// An earlier attempt whose caller never consumed its session is
    /// compensated before a newer sign-in starts, so the compensation cannot
    /// delete the newer session or clear its activation afterwards.
    #[tokio::test]
    async fn an_earlier_unconsumed_commit_does_not_delete_a_newer_sign_in() {
        let gateway = Arc::new(GateGateway::new(LoginOutcome::Connected, false, false));
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");
        gateway.release_sign_in();

        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_commit_handoff_pause_for_test(Arc::clone(&pause));

        // A commits, then its caller is cancelled before consuming the result.
        let first = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        within("the commit pause", pause.reached.notified()).await;
        first.abort();
        let _ = first.await;

        // B queues behind A's lifecycle: it cannot issue while A is deciding.
        let second = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .create_rtx_session("rtx.example", 8000, "alice", "pw")
                    .await
            })
        };
        pause.release.notify_one();
        within("the second sign-in", second)
            .await
            .expect("join second sign-in")
            .expect("the second sign-in succeeds");
        assert_eq!(
            store.session_count().await.expect("session count"),
            1,
            "the unconsumed session is compensated and the delivered one remains"
        );
        assert!(
            store.is_enrolled("alice").await.expect("enrollment"),
            "the later sign-in's enrollment survives the earlier compensation"
        );
    }

    /// A receive-start spawned before a quiesce must not install a session when
    /// it only runs after the quiesce; recovery's later start does.
    #[tokio::test]
    async fn a_delayed_receive_start_is_invalidated_by_quiescence() {
        let gateway = Arc::new(ReceiveGateway::new());
        gateway.pause_receive_at(0);
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        // The first bind applies a snapshot and spawns a receive-start, which is
        // held before it could install a session.
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("the first bind applies");
        tokio::time::timeout(Duration::from_secs(5), gateway.paused_receive.notified())
            .await
            .expect("the first receive-start reached its pause");
        assert_eq!(
            gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        // A second bind writes, but its reconcile cannot read the binding back:
        // the account is quiesced (epoch bumped, disconnect) and recovery is
        // scheduled.
        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
        store.set_commit_gate(Some(gate));
        let bind = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
                    .await
            })
        };
        reached.changed().await.expect("second bind commit reached");
        store.fail_next_reads(15);
        release.send_replace(true);
        assert!(bind.await.expect("join bind").is_err());
        wait_until(|| {
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 1
        })
        .await;

        // Release the stale start: it must decline to install a session.
        gateway.release_receive();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a receive-start spawned before quiescence must not install"
        );

        // Recovery reconciles the stored binding and starts receiving again;
        // that start observes the current epoch and installs.
        wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
        assert!(
            gateway
                .receive_starts
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2,
            "recovery issues a fresh receive-start"
        );
    }

    /// An identical bind's receive-start uses the epoch gate: a quiesce that
    /// runs while it is paused supersedes it, so it never installs.
    #[tokio::test]
    async fn an_identical_bind_receive_start_is_invalidated_by_quiescence() {
        let gateway = Arc::new(ReceiveGateway::new());
        // The first (applying) bind's start runs; the identical bind's does not.
        gateway.pause_receive_at(1);
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("the first bind applies");
        wait_until(|| gateway.installs.load(std::sync::atomic::Ordering::SeqCst) >= 1).await;
        let installs_before = gateway.installs.load(std::sync::atomic::Ordering::SeqCst);

        // The identical bind takes the fast path, which must still use the
        // gated receive-start.
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("the identical bind is a no-op");
        tokio::time::timeout(Duration::from_secs(5), gateway.paused_receive.notified())
            .await
            .expect("the identical bind's receive-start is paused");

        // Quiesce via an unbind whose reconcile cannot read the binding back.
        store.fail_next_reads(15);
        let _ = state.unbind_legacy("alice").await;
        wait_until(|| {
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 1
        })
        .await;

        // Release the superseded identical-bind start: it must not install.
        gateway.release_receive();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
            installs_before,
            "a receive-start superseded by quiescence must not install"
        );
        wait_settled(&state, "alice").await;
        assert_eq!(
            gateway.installs.load(std::sync::atomic::Ordering::SeqCst),
            installs_before,
            "no post-quiescence session is installed"
        );
    }

    /// A send authorized before a quiesce but paused before the gateway uses a
    /// session must fail closed and never touch a stale post-quiescence session.
    #[tokio::test]
    async fn a_send_authorized_before_quiescence_is_not_used_after_it() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("the bind applies");

        let send = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .accept_message_for_account(
                        "alice",
                        SendMessageRequest {
                            client_message_id: UUID_A.to_string(),
                            recipient_id: "peer".to_string(),
                            body: "hello".to_string(),
                            image: None,
                            file: None,
                        },
                    )
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
            .await
            .expect("the send pauses after the deferred check");

        // Quiesce while the send is paused, before it uses a session.
        store.fail_next_reads(15);
        let _ = state.unbind_legacy("alice").await;
        wait_until(|| {
            gateway
                .disconnects
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 1
        })
        .await;

        gateway.release_send();
        let message = send
            .await
            .expect("join send")
            .expect("the send is recorded with a failed outcome");
        assert_eq!(
            gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a send authorized before quiescence must not use a session after it"
        );
        assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);
        wait_settled(&state, "alice").await;
    }

    /// A send authorized under binding A must not transmit on the session a
    /// successful replacement to binding B installs.
    #[tokio::test]
    async fn a_send_authorized_under_one_binding_does_not_transmit_on_a_replacement() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("binding A applies");

        let send = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .accept_message_for_account(
                        "alice",
                        SendMessageRequest {
                            client_message_id: UUID_A.to_string(),
                            recipient_id: "peer".to_string(),
                            body: "hello".to_string(),
                            image: None,
                            file: None,
                        },
                    )
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
            .await
            .expect("the send pauses after the deferred check");

        // A different, effective binding replacement installs a new session.
        state
            .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
            .await
            .expect("binding B replaces A");

        gateway.release_send();
        let message = send
            .await
            .expect("join send")
            .expect("the send is recorded with a failed outcome");
        assert_eq!(
            gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a send authorized under A must not transmit on B's session"
        );
        assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);
        wait_settled(&state, "alice").await;
    }

    /// A replacement must invalidate the send epoch *before* `disconnect_stale`
    /// can adopt or install the new session. The send is paused and the
    /// replacement is parked inside `disconnect_stale`; releasing the send then
    /// must already find its authorization withdrawn.
    #[tokio::test]
    async fn a_replacement_invalidates_sends_before_disconnect_stale_can_adopt() {
        let gateway = Arc::new(ReceiveGateway::new());
        // Index 0 is the first bind's replacement; park the next one.
        gateway.pause_stale_at(1);
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("binding A applies");

        let send = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .accept_message_for_account(
                        "alice",
                        SendMessageRequest {
                            client_message_id: UUID_A.to_string(),
                            recipient_id: "peer".to_string(),
                            body: "hello".to_string(),
                            image: None,
                            file: None,
                        },
                    )
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
            .await
            .expect("the send pauses after the deferred check");

        let replace = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), gateway.paused_stale.notified())
            .await
            .expect("the replacement is parked inside disconnect_stale");

        // Release the send while the replacement is still parked. The epoch
        // must already be advanced, so the send must not transmit.
        gateway.release_send();
        let message = send
            .await
            .expect("join send")
            .expect("the send is recorded with a failed outcome");
        assert_eq!(
            gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the send epoch is advanced before disconnect_stale can adopt a session"
        );
        assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);

        gateway.release_stale();
        replace
            .await
            .expect("join replacement")
            .expect("binding B applies");
        wait_settled(&state, "alice").await;
    }

    /// The send epoch must advance *before* the changed binding becomes visible
    /// in the store. The store commits B and pauses before returning; a send
    /// authorized under A, released in that window, must not use B.
    #[tokio::test]
    async fn a_send_authorized_under_a_cannot_use_b_once_b_is_visible_in_the_store() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("binding A applies");

        let send = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .accept_message_for_account(
                        "alice",
                        SendMessageRequest {
                            client_message_id: UUID_A.to_string(),
                            recipient_id: "peer".to_string(),
                            body: "hello".to_string(),
                            image: None,
                            file: None,
                        },
                    )
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
            .await
            .expect("the send pauses after the deferred check");

        // The store commits B, then pauses before `bind_legacy` returns, so B is
        // visible while the old send is still parked.
        let (gate, mut reached, release) = CommitGate::new(CommitMethod::Bind, false);
        store.set_commit_gate(Some(gate));
        let replace = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let password = NarrowedPassword {
                    bytes: b"pw",
                    wide_count: 2,
                };
                state
                    .bind_legacy("alice", "y.example", 8001, "acct-y", &password)
                    .await
            })
        };
        reached.changed().await.expect("B is committed and visible");
        assert!(
            store
                .legacy_config("alice")
                .await
                .expect("read config")
                .is_some_and(|config| config.rtx_account == "acct-y"),
            "the store already shows binding B while the write has not returned"
        );

        // Release the send in this window: it must already be invalidated.
        gateway.release_send();
        let message = send
            .await
            .expect("join send")
            .expect("the send is recorded with a failed outcome");
        assert_eq!(
            gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "an A send must not use B even before bind_legacy returns"
        );
        assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);

        release.send_replace(true);
        replace
            .await
            .expect("join replacement")
            .expect("binding B applies");
        wait_settled(&state, "alice").await;
    }

    /// An unchanged (identical) bind must not invalidate a live authorization.
    #[tokio::test]
    async fn an_identical_bind_does_not_invalidate_a_send() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("binding A applies");

        let send = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .accept_message_for_account(
                        "alice",
                        SendMessageRequest {
                            client_message_id: UUID_A.to_string(),
                            recipient_id: "peer".to_string(),
                            body: "hello".to_string(),
                            image: None,
                            file: None,
                        },
                    )
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
            .await
            .expect("the send pauses after the deferred check");

        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("the identical bind is a no-op");

        gateway.release_send();
        let message = send
            .await
            .expect("join send")
            .expect("the send is recorded");
        assert_eq!(
            gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "an identical bind must not invalidate a current authorization"
        );
        assert_eq!(message.gateway_outcome, GatewayOutcome::Accepted);
        wait_settled(&state, "alice").await;
    }

    /// A clean unbind advances the send epoch before the binding is removed, so
    /// a send authorized under it cannot transmit.
    #[tokio::test]
    async fn a_send_authorized_before_an_unbind_is_not_used() {
        let gateway = Arc::new(ReceiveGateway::new());
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway.clone(),
        ));
        store
            .upsert_account("alice", "alice", Realm::Rtx, OffsetDateTime::now_utc())
            .await
            .expect("upsert alice");

        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        state
            .bind_legacy("alice", "x.example", 8000, "acct-x", &password)
            .await
            .expect("binding A applies");

        let send = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                state
                    .accept_message_for_account(
                        "alice",
                        SendMessageRequest {
                            client_message_id: UUID_A.to_string(),
                            recipient_id: "peer".to_string(),
                            body: "hello".to_string(),
                            image: None,
                            file: None,
                        },
                    )
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), gateway.paused_send.notified())
            .await
            .expect("the send pauses after the deferred check");

        state.unbind_legacy("alice").await.expect("unbind applies");

        gateway.release_send();
        let message = send
            .await
            .expect("join send")
            .expect("the send is recorded with a failed outcome");
        assert_eq!(
            gateway.sends.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a send authorized before an unbind must not transmit"
        );
        assert_eq!(message.gateway_outcome, GatewayOutcome::Unavailable);
        wait_settled(&state, "alice").await;
    }

    /// A gateway whose directory download can be held open and made to fail.
    struct DirectoryGateway {
        downloads: std::sync::atomic::AtomicUsize,
        connected: std::sync::atomic::AtomicBool,
        entered: tokio::sync::watch::Sender<bool>,
        release: tokio::sync::watch::Sender<bool>,
        fail: bool,
    }

    impl DirectoryGateway {
        fn new(fail: bool) -> Self {
            Self {
                downloads: std::sync::atomic::AtomicUsize::new(0),
                connected: std::sync::atomic::AtomicBool::new(true),
                entered: tokio::sync::watch::channel(false).0,
                release: tokio::sync::watch::channel(false).0,
                fail,
            }
        }

        /// Simulates a session whose receive path has not connected yet.
        fn disconnect(&self) {
            self.connected
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }

        fn connect(&self) {
            self.connected
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        async fn wait_entered(&self) {
            wait_gate(&self.entered).await;
        }

        fn release(&self) {
            self.release.send_replace(true);
        }

        fn snapshot() -> modern_rtx_legacy_protocol::DirectorySnapshot {
            use modern_rtx_legacy_protocol::{
                DirectoryDepartment, DirectoryMember, DirectorySnapshot,
            };
            DirectorySnapshot {
                pro_version: "1".to_string(),
                dept_version: "1".to_string(),
                departments: vec![DirectoryDepartment {
                    id: "1".to_string(),
                    version: "1".to_string(),
                }],
                members: vec![
                    DirectoryMember {
                        uin: 1,
                        nick: "nick-a".to_string(),
                        name: "Alice".to_string(),
                        gender: "0".to_string(),
                        departments: vec!["1".to_string()],
                    },
                    DirectoryMember {
                        uin: 2,
                        nick: "nick-b".to_string(),
                        name: "Bob".to_string(),
                        gender: "0".to_string(),
                        departments: vec!["1".to_string()],
                    },
                ],
            }
        }

        fn metadata() -> modern_rtx_legacy_protocol::VisitInfo {
            use modern_rtx_legacy_protocol::visit_info::VisitInfo;
            VisitInfo {
                proto_version: String::new(),
                org_version: "0000000000000001".to_string(),
                info_svr_ip: std::net::Ipv4Addr::new(192, 0, 2, 10),
                info_svr_port: 8010,
                org_file_dir: "OrgFiles".to_string(),
                org_file_name: "Orgstruct_1.zip".to_string(),
                user_list_file_dir: "OrgFiles".to_string(),
                user_list_file_name: "UserList_1.zip".to_string(),
                user_list_version: "1".to_string(),
                root_user_version: "1".to_string(),
            }
        }
    }

    #[async_trait::async_trait]
    impl LegacyGateway for DirectoryGateway {
        async fn deliver(
            &self,
            _sender_id: &str,
            _delivery: &LegacyDelivery<'_>,
        ) -> GatewayOutcome {
            GatewayOutcome::Simulated
        }

        async fn sign_in(&self, _user_id: &str) -> LoginOutcome {
            LoginOutcome::Connected
        }

        async fn is_connected(&self, _user_id: &str) -> bool {
            self.connected.load(std::sync::atomic::Ordering::SeqCst)
        }

        async fn directory_download(
            &self,
            _user_id: &str,
        ) -> Result<DirectoryDownload, DirectorySyncError> {
            self.downloads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.entered.send_replace(true);
            wait_gate(&self.release).await;
            if self.fail {
                return Err(DirectorySyncError::Transport);
            }
            Ok(DirectoryDownload {
                metadata: Self::metadata(),
                snapshot: Self::snapshot(),
            })
        }
    }

    async fn directory_state(gateway: Arc<DirectoryGateway>) -> Arc<AppState> {
        let store = Arc::new(MemoryStore::new());
        let state = Arc::new(AppState::with_store_and_components(
            Config::default(),
            store.clone(),
            gateway,
        ));
        let now = OffsetDateTime::now_utc();
        store
            .upsert_account("alice", "alice", Realm::Rtx, now)
            .await
            .unwrap();
        let password = NarrowedPassword {
            bytes: b"pw",
            wide_count: 2,
        };
        let digests = derive_password_digests(&password).expect("digests");
        store
            .bind_legacy(
                "alice",
                LegacyBinding::new(*digests.primary(), Some(*digests.secondary()), Some(1)),
                LegacyConfig {
                    rtx_host: "rtx.example".to_string(),
                    rtx_port: 8000,
                    rtx_account: "alice".to_string(),
                },
                now,
            )
            .await
            .expect("seed binding");
        state
    }

    /// Waits (bounded) until the account is no longer marked syncing.
    async fn wait_directory_settled(state: &AppState, account: &str) {
        for _ in 0..200 {
            if !state.binding.directory.is_syncing(account) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the directory sync did not finish");
    }

    /// Waits (bounded) until the gateway has started the given number of
    /// directory downloads.
    async fn wait_directory_downloads(gateway: &DirectoryGateway, expected: usize) {
        for _ in 0..400 {
            if gateway.downloads.load(std::sync::atomic::Ordering::SeqCst) >= expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the directory download did not start");
    }

    /// Counts the `DirectoryChanged` events that arrive in a short window.
    async fn count_directory_changes(
        events: &mut tokio::sync::broadcast::Receiver<ServerEvent>,
    ) -> usize {
        let mut announced = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(20), events.recv()).await {
                Ok(Ok(ServerEvent::DirectoryChanged(_))) => announced += 1,
                Ok(Ok(_)) => {}
                Ok(Err(_)) => break,
                Err(_) => {}
            }
        }
        announced
    }

    #[test]
    fn the_directory_coordinator_runs_one_wire_per_lifecycle() {
        let coordinator = DirectorySyncCoordinator::default();
        let binding = Arc::new(AccountBinding::default());
        let lifecycle = |epoch: u64| DirectoryLifecycle {
            binding: binding.lifecycle.expect("binding identity"),
            epoch,
        };
        let start = |epoch: u64| coordinator.begin("alice", lifecycle(epoch), Arc::clone(&binding));

        assert_eq!(start(1), DirectoryBegin::Claimed);
        assert_eq!(
            start(1),
            DirectoryBegin::Coalesced,
            "one attempt runs per lifecycle"
        );
        assert_eq!(
            start(2),
            DirectoryBegin::Queued,
            "a newer lifecycle waits behind the active wire"
        );
        assert!(coordinator.is_syncing("alice"));

        let DirectoryRelease::Released(Some(queued)) = coordinator.finish("alice", lifecycle(1))
        else {
            panic!("the release hands the wire over");
        };
        assert_eq!(queued.lifecycle, lifecycle(2));
        assert_eq!(start(2), DirectoryBegin::Claimed);

        assert!(
            matches!(
                coordinator.finish("alice", lifecycle(1)),
                DirectoryRelease::Stale
            ),
            "a stale attempt releases nothing"
        );
        assert!(
            coordinator.is_syncing("alice"),
            "the new lifecycle keeps its claim after a stale finish"
        );

        assert!(
            matches!(
                coordinator.finish("alice", lifecycle(2)),
                DirectoryRelease::Released(None)
            ),
            "the second attempt owned the wire and nothing was waiting"
        );
        assert_eq!(
            start(2),
            DirectoryBegin::Coalesced,
            "the cooldown belongs to the lifecycle that started"
        );
        assert_eq!(
            start(3),
            DirectoryBegin::Claimed,
            "a newer lifecycle is not blocked by the old cooldown"
        );
    }

    #[test]
    fn an_older_attempt_after_an_idle_finish_cannot_rewind_the_watermark() {
        let coordinator = DirectorySyncCoordinator::default();
        let binding = Arc::new(AccountBinding::default());
        let lifecycle = |epoch: u64| DirectoryLifecycle {
            binding: binding.lifecycle.expect("binding identity"),
            epoch,
        };

        assert_eq!(
            coordinator.begin("alice", lifecycle(5), Arc::clone(&binding)),
            DirectoryBegin::Claimed
        );
        assert!(matches!(
            coordinator.finish("alice", lifecycle(5)),
            DirectoryRelease::Released(None)
        ));

        // Delayed old request while the wire is idle and its own cooldown is long
        // gone: it must not be accepted, because accepting it would put the
        // overlay on, publish nothing, and move the watermark back.
        assert_eq!(
            coordinator.begin("alice", lifecycle(4), Arc::clone(&binding)),
            DirectoryBegin::Coalesced,
            "a lifecycle older than the newest start is refused even when idle"
        );
        assert!(
            !coordinator.is_syncing("alice"),
            "the refused candidate never took the overlay"
        );
        assert_eq!(
            coordinator.begin("alice", lifecycle(5), Arc::clone(&binding)),
            DirectoryBegin::Coalesced,
            "the current lifecycle still owns the cooldown; its watermark was not rewound"
        );
        assert_eq!(
            coordinator.begin("alice", lifecycle(6), Arc::clone(&binding)),
            DirectoryBegin::Claimed,
            "a genuinely newer lifecycle still starts"
        );
    }

    #[test]
    fn an_attempt_older_than_the_active_one_is_refused_not_queued() {
        let coordinator = DirectorySyncCoordinator::default();
        let binding = Arc::new(AccountBinding::default());
        let lifecycle = |epoch: u64| DirectoryLifecycle {
            binding: binding.lifecycle.expect("binding identity"),
            epoch,
        };

        assert_eq!(
            coordinator.begin("alice", lifecycle(5), Arc::clone(&binding)),
            DirectoryBegin::Claimed
        );
        // A delayed request of an older epoch must not wait behind the wire: the
        // handoff would start a task that exits at once and blinks the overlay.
        assert_eq!(
            coordinator.begin("alice", lifecycle(4), Arc::clone(&binding)),
            DirectoryBegin::Coalesced
        );
        assert!(
            matches!(
                coordinator.finish("alice", lifecycle(5)),
                DirectoryRelease::Released(None)
            ),
            "no stale attempt was queued behind the new one"
        );
        assert!(
            !coordinator.is_syncing("alice"),
            "the overlay is released with the only attempt"
        );
    }

    #[tokio::test]
    async fn a_recreated_binding_with_the_same_epoch_is_a_new_lifecycle() {
        let coordinator = DirectorySyncCoordinator::default();
        let first = Arc::new(AccountBinding::default());
        let second = Arc::new(AccountBinding::default());
        let first_id = first.lifecycle.expect("first binding identity");
        let second_id = second.lifecycle.expect("second binding identity");
        assert_ne!(
            first_id, second_id,
            "a recreated binding never reuses an identity"
        );
        {
            let first_state = first.state.lock().await;
            let second_state = second.state.lock().await;
            assert_eq!(
                first_state
                    .receive_epoch
                    .load(std::sync::atomic::Ordering::Acquire),
                0
            );
            assert_eq!(
                second_state
                    .receive_epoch
                    .load(std::sync::atomic::Ordering::Acquire),
                0,
                "a recreated binding restarts its numeric epoch"
            );
        }

        let first_lifecycle = DirectoryLifecycle {
            binding: first_id,
            epoch: 0,
        };
        let second_lifecycle = DirectoryLifecycle {
            binding: second_id,
            epoch: 0,
        };
        assert_eq!(
            coordinator.begin("alice", first_lifecycle, Arc::clone(&first)),
            DirectoryBegin::Claimed
        );
        assert!(
            matches!(
                coordinator.finish("alice", first_lifecycle),
                DirectoryRelease::Released(None)
            ),
            "the first lifecycle owned the wire and had nothing waiting"
        );
        // The same numeric epoch on the recreated binding is inside the first
        // lifecycle's cooldown but is not that lifecycle, so it must not coalesce.
        assert_eq!(
            coordinator.begin("alice", second_lifecycle, Arc::clone(&second)),
            DirectoryBegin::Claimed
        );
    }

    #[tokio::test]
    async fn a_new_sign_in_syncs_once_after_a_paused_transfer_of_the_old_session() {
        let gateway = Arc::new(DirectoryGateway::new(false));
        let state = directory_state(gateway.clone()).await;
        let mut events = state.events.subscribe();

        // The old session holds the wire in an unfinished download.
        state.refresh_directory("alice").await.expect("accepted");
        gateway.wait_entered().await;

        // It signs out and back in while that transfer is still open.
        state
            .logout_account("alice", OffsetDateTime::now_utc())
            .await
            .expect("the logout applies");
        let response = state
            .create_rtx_session("rtx.example", 8000, "alice", "pw")
            .await
            .expect("the sign-in succeeds");
        state
            .authenticate(&response.token)
            .await
            .expect("the first use activates the session");
        assert_eq!(
            state.directory_status("alice").await.expect("status").state,
            "syncing",
            "the new first use waits for the wire instead of being dropped"
        );

        // The stale transfer ends; it must write nothing and hand the wire over.
        gateway.release();
        wait_directory_downloads(&gateway, 2).await;
        wait_directory_settled(&state, "alice").await;

        let status = state.directory_status("alice").await.expect("status");
        assert_eq!(status.state, "synced");
        assert_eq!(status.member_count, 2);
        assert_eq!(
            gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the old transfer plus exactly one for the new session"
        );
        assert_eq!(
            count_directory_changes(&mut events).await,
            1,
            "only the new attempt committed, so exactly one change is announced"
        );
    }

    #[tokio::test]
    async fn a_delayed_start_of_an_older_lifecycle_is_refused_and_holds_no_overlay() {
        // Allocate an identity before the state's binding so it sorts older.
        let older = Arc::new(AccountBinding::default());
        let gateway = Arc::new(DirectoryGateway::new(false));
        let state = directory_state(gateway.clone()).await;
        let mut events = state.events.subscribe();

        // The current lifecycle holds the wire in an unfinished download.
        state.refresh_directory("alice").await.expect("accepted");
        gateway.wait_entered().await;

        // A delayed start of the older lifecycle arrives. Queueing it would hand
        // the wire to a task that exits at once, so it must be refused outright.
        state
            .binding
            .spawn_directory_sync("alice", Arc::clone(&older), 0);

        gateway.release();
        wait_directory_settled(&state, "alice").await;

        assert_eq!(
            gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the older candidate never ran a wire transfer"
        );
        let status = state.directory_status("alice").await.expect("status");
        assert_eq!(
            status.state, "synced",
            "the delayed older start did not leave the overlay on"
        );
        assert_eq!(status.member_count, 2);
        assert_eq!(
            count_directory_changes(&mut events).await,
            1,
            "only the current attempt committed, so exactly one change is announced"
        );
    }

    #[tokio::test]
    async fn a_delayed_older_start_after_the_wire_is_idle_is_refused() {
        // Allocate an identity before the state's binding so it sorts older.
        let older = Arc::new(AccountBinding::default());
        let gateway = Arc::new(DirectoryGateway::new(false));
        let state = directory_state(gateway.clone()).await;
        let mut events = state.events.subscribe();

        // The current lifecycle finishes a sync, so the wire is idle.
        state.refresh_directory("alice").await.expect("accepted");
        gateway.wait_entered().await;
        gateway.release();
        wait_directory_settled(&state, "alice").await;
        assert_eq!(
            state.directory_status("alice").await.expect("status").state,
            "synced"
        );

        // A delayed start of the older lifecycle arrives now. Accepting it would
        // blink `syncing`, commit nothing, announce nothing, and move the
        // watermark back so the current refresh bypasses its cooldown.
        state
            .binding
            .spawn_directory_sync("alice", Arc::clone(&older), 0);
        assert!(
            !state.binding.directory.is_syncing("alice"),
            "the older candidate never took the wire"
        );
        assert_eq!(
            state.directory_status("alice").await.expect("status").state,
            "synced",
            "the refused candidate left no `syncing` overlay"
        );
        assert_eq!(
            gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the older candidate never ran a wire transfer"
        );
        assert_eq!(
            count_directory_changes(&mut events).await,
            1,
            "the refused candidate announces nothing"
        );
        // The current lifecycle still owns its cooldown, so an immediate repeat
        // refresh joins it instead of bypassing it.
        assert_eq!(
            state
                .refresh_directory("alice")
                .await
                .expect("coalesced")
                .state,
            "synced",
            "the current refresh was not unblocked by the refused candidate"
        );
        assert_eq!(
            gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the cooldown still holds"
        );
    }

    #[tokio::test]
    async fn a_second_refresh_joins_the_running_sync() {
        let gateway = Arc::new(DirectoryGateway::new(false));
        let state = directory_state(gateway.clone()).await;
        let first = state.refresh_directory("alice").await.expect("accepted");
        assert_eq!(first.state, "syncing");
        gateway.wait_entered().await;

        let second = state.refresh_directory("alice").await.expect("coalesced");
        assert_eq!(second.state, "syncing");
        assert_eq!(
            gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one active sync per account"
        );

        gateway.release();
        wait_directory_settled(&state, "alice").await;
        let status = state.directory_status("alice").await.expect("status");
        assert_eq!(status.state, "synced");
        assert_eq!(status.member_count, 2);
    }

    #[tokio::test]
    async fn a_late_sync_does_not_write_after_a_logout() {
        let gateway = Arc::new(DirectoryGateway::new(false));
        let state = directory_state(gateway.clone()).await;
        state.refresh_directory("alice").await.expect("accepted");
        gateway.wait_entered().await;

        let mut events = state.events.subscribe();
        state
            .logout_account("alice", OffsetDateTime::now_utc())
            .await
            .expect("the logout applies");
        gateway.release();
        wait_directory_settled(&state, "alice").await;

        assert!(
            state
                .store
                .directory_status("alice")
                .await
                .unwrap()
                .is_none(),
            "a sync that finishes after a logout must not commit"
        );
        assert!(
            state
                .store
                .directory_entries("alice", 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let announced = tokio::time::timeout(Duration::from_millis(300), async {
            loop {
                match events.recv().await {
                    Ok(ServerEvent::DirectoryChanged(_)) => return true,
                    Ok(_) => continue,
                    Err(error) => panic!("the event channel closed: {error}"),
                }
            }
        })
        .await;
        assert!(
            announced.is_err(),
            "a stale sync must not announce a directory it refused to write"
        );
    }

    #[tokio::test]
    async fn a_failed_sync_records_only_a_bounded_code() {
        let gateway = Arc::new(DirectoryGateway::new(true));
        let state = directory_state(gateway.clone()).await;
        state.refresh_directory("alice").await.expect("accepted");
        gateway.wait_entered().await;
        gateway.release();
        wait_directory_settled(&state, "alice").await;

        let status = state.directory_status("alice").await.expect("status");
        assert_eq!(status.state, "failed");
        assert_eq!(status.failure_code.as_deref(), Some("transport"));
        assert_eq!(status.member_count, 0);
    }

    #[tokio::test]
    async fn the_first_use_after_a_sign_in_starts_the_directory_sync() {
        let gateway = Arc::new(DirectoryGateway::new(false));
        let state = directory_state(gateway.clone()).await;
        let response = state
            .create_rtx_session("rtx.example", 8000, "alice", "pw")
            .await
            .expect("the sign-in succeeds");
        assert_eq!(
            gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "an unconsumed sign-in token starts nothing"
        );

        state
            .authenticate(&response.token)
            .await
            .expect("the first use activates the session");
        gateway.wait_entered().await;

        gateway.release();
        wait_directory_settled(&state, "alice").await;
        let status = state.directory_status("alice").await.expect("status");
        assert_eq!(status.state, "synced");
        assert_eq!(status.member_count, 2);
    }

    #[tokio::test]
    async fn the_first_use_waits_for_the_connection_before_downloading() {
        let gateway = Arc::new(DirectoryGateway::new(false));
        gateway.disconnect();
        let state = directory_state(gateway.clone()).await;
        let response = state
            .create_rtx_session("rtx.example", 8000, "alice", "pw")
            .await
            .expect("the sign-in succeeds");
        state
            .authenticate(&response.token)
            .await
            .expect("the first use activates the session");

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nothing is downloaded while the session has no live connection"
        );
        assert_eq!(
            state.directory_status("alice").await.expect("status").state,
            "syncing",
            "the waiting sync is reported as running rather than silently skipped"
        );

        // A second trigger coalesces with the wait instead of queueing a download.
        state.refresh_directory("alice").await.expect("coalesced");
        assert_eq!(
            gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        gateway.connect();
        gateway.wait_entered().await;
        gateway.release();
        wait_directory_settled(&state, "alice").await;

        assert_eq!(
            gateway.downloads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the delayed connection still produces exactly one download"
        );
        let status = state.directory_status("alice").await.expect("status");
        assert_eq!(status.state, "synced");
        assert_eq!(status.member_count, 2);
    }

    #[tokio::test]
    async fn a_failed_sync_announces_only_after_it_stops_syncing() {
        let gateway = Arc::new(DirectoryGateway::new(true));
        let state = directory_state(gateway.clone()).await;
        let mut events = state.events.subscribe();
        state.refresh_directory("alice").await.expect("accepted");
        gateway.wait_entered().await;
        gateway.release();

        let account = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match events.recv().await {
                    Ok(ServerEvent::DirectoryChanged(account)) => return account,
                    Ok(_) => continue,
                    Err(_) => panic!("the directory event channel closed"),
                }
            }
        })
        .await
        .expect("a failed attempt still announces the change");
        assert_eq!(account, "alice");
        assert!(
            !state.binding.directory.is_syncing("alice"),
            "the overlay is cleared before the announcement"
        );
        let status = state.directory_status("alice").await.expect("status");
        assert_eq!(status.state, "failed");
        assert_eq!(status.failure_code.as_deref(), Some("transport"));
    }

    #[tokio::test]
    async fn a_logout_cannot_interleave_a_directory_commit() {
        let gateway = Arc::new(DirectoryGateway::new(false));
        let state = directory_state(gateway.clone()).await;
        let pause = Arc::new(HandoffPause {
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        state
            .binding
            .set_directory_commit_pause_for_test(Arc::clone(&pause));
        state.refresh_directory("alice").await.expect("accepted");
        gateway.wait_entered().await;
        gateway.release();
        tokio::time::timeout(Duration::from_secs(5), pause.reached.notified())
            .await
            .expect("the commit pauses between revalidation and the write");

        let mut logout = Box::pin({
            let state = Arc::clone(&state);
            async move {
                state
                    .logout_account("alice", OffsetDateTime::now_utc())
                    .await
            }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut logout)
                .await
                .is_err(),
            "the logout waits for the commit it would otherwise race"
        );

        pause.release.notify_one();
        logout.await.expect("the logout applies after the commit");
        wait_directory_settled(&state, "alice").await;

        let status = state.directory_status("alice").await.expect("status");
        assert_eq!(
            status.state, "synced",
            "the commit validated before the logout and wrote before it, \
             so the logout never made it refuse the write"
        );
        assert_eq!(status.member_count, 2);
    }

    #[tokio::test]
    async fn an_accepted_sync_publishes_the_directory_invalidation() {
        let gateway = Arc::new(DirectoryGateway::new(false));
        let state = directory_state(gateway.clone()).await;
        let mut events = state.events.subscribe();
        state.refresh_directory("alice").await.expect("accepted");
        gateway.wait_entered().await;
        gateway.release();
        wait_directory_settled(&state, "alice").await;

        let account = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match events.recv().await {
                    Ok(ServerEvent::DirectoryChanged(account)) => return account,
                    Ok(_) => continue,
                    Err(_) => panic!("the directory event channel closed"),
                }
            }
        })
        .await
        .expect("the commit did not announce the new directory");
        assert_eq!(account, "alice");
    }
}
