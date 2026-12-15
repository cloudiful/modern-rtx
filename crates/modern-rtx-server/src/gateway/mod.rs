//! Compile-time legacy gateway boundary.
//!
//! [`LegacyGateway`] is the seam between message acceptance and the legacy
//! RTX network. [`SimulatedGateway`] is a compiled mock that fabricates
//! receipts; [`LiveLegacyGateway`] holds
//! real, per-account legacy LOGIN sessions over TCP, sends chat frames on them
//! and reads the frames the legacy server pushes back.
//!
//! A simulated outcome is a synthetic receipt, never legacy delivery or read.
//!
//! # What a live send claims
//!
//! The live gateway writes the observed three-frame sequence (session update,
//! login-mode query, chat message) and then waits for the `0x0c00` reply under
//! a deadline. The reply's status byte selects the outcome:
//!
//! * `0x01` → [`GatewayOutcome::Accepted`]: the legacy server accepted the
//!   frame. That is **all** it claims. It does not claim that the peer
//!   received, displayed or read the message.
//! * `0x02` → [`GatewayOutcome::Refused`].
//! * an empty or unrecognised reply body → [`GatewayOutcome::UnrecognisedReply`].
//! * no reply before the deadline → [`GatewayOutcome::ReplyTimeout`].
//!
//! Every other path is a typed failure: not configured
//! ([`GatewayOutcome::Unavailable`]), connect or handshake failure
//! ([`GatewayOutcome::Unreachable`]), a session that died mid-send
//! ([`GatewayOutcome::ConnectionLost`]) or a body that cannot be encoded
//! ([`GatewayOutcome::NotEncodable`]).
//!
//! # The receive path
//!
//! One session per bound account carries both directions. The connection is
//! split into a read half and a write half (see
//! [`modern_rtx_legacy_transport::FramedTcp::split`]), so the receive loop owns
//! the read half outright and the send path owns the write half:
//!
//! * the receive loop reads every inbound frame. A `0x0c01` chat frame is
//!   parsed and handed to the [`InboundSink`]; a `0x0c01` frame whose body
//!   parses as a `Tencent.RTX.*` module class other than chat is an expected
//!   module RPC reply and is only tallied by class; a `0x0c00` frame is the
//!   reply to a pending send and is routed to it; a `0x0805` heartbeat reply is
//!   counted and otherwise ignored; anything else is counted and ignored.
//!
//! # Offline messages
//!
//! The server keeps messages that were sent while an account had no live
//! session and hands them out over the **same** `0x0c00`/`0x0c01` session:
//! `GET_OFFMSG_SUM` reports how many are queued and `GET_OFFMSG_INDEX_3`
//! returns one `0x0c01` module reply per message. A pull runs once when a
//! session becomes readable — the same point the heartbeat starts — and again
//! for every session a reconnect establishes. The receive loop tees its frames
//! to the pull without changing their normal handling, so a live chat frame
//! that arrives during the window is still stored and announced.
//!
//! The pull never sends a `DEL_*` command: the server keeps its copy, so the
//! pull can be repeated after a reconnect. Each fetched record is handed to the
//! same [`InboundSink`] a live frame uses, keyed by the message's own id, so a
//! repeat stores nothing twice.
//! * the send path writes the three outbound frames and then waits for the
//!   reply the receive loop routes to it.
//! * one heartbeat task per session writes a `0x0805` frame every
//!   [`LiveGatewayLimits::heartbeat_interval`], under the same writer lock and
//!   sequence allocator as a send, so a heartbeat can never interleave with the
//!   three frames of a message.
//!
//! Neither direction can block the other: the read half is used by exactly one
//! task and the write half by exactly one other, so no frame can interleave
//! with another and the sequence counter stays monotonic.
//!
//! # Heartbeats
//!
//! The capture shows the real client writing `0x0805` roughly every 20–60
//! seconds. The header is the ordinary outbound shape (`0x02`, `0x01`, `0x01`,
//! a fresh sequence and the LOGIN-issued opaque dword) and the body is a
//! level-2 protection of an **empty** plaintext: decrypting it with the session
//! key yields zero bytes. The server answers with `0x0805` carrying the same
//! sequence and another level-2 protected empty body. That reply is evidence the
//! session is still accepted; it is **not** a chat reply and is never handed to
//! a pending send.
//!
//! # Session lifetime and reconnects
//!
//! The transport's byte and frame budgets are cumulative per connection, so the
//! gateway sizes them for a full session at the heartbeat cadence rather than
//! for one operation. The operative lifetime rule is [`LiveGatewayLimits::read_timeout`]:
//! an **idle** deadline, refreshed by every received frame (heartbeat replies
//! included), not an absolute cap that would sever a healthy long session. The
//! transport still carries a fixed multi-day ceiling as a last-resort bound.
//! The reconnect budget is **per outage**: a session that proved itself with at
//! least one heartbeat acknowledgement resets it, while a server that accepts
//! and immediately drops connections still exhausts it and ends in an honest
//! `is_connected == false`.
//!
//! # The opaque recipient byte
//!
//! The `0x0c00` body carries one opaque recipient byte per eight receiver
//! tokens. Its producer was never located, and the capture only shows that the
//! real client wrote several different values (`0x02`, `0x18`, `0x31`, `0x48`,
//! `0x5c`, `0xb0`, `0xb8`, `0xf8`) while every inbound frame used `0x01`.
//! Whether a server accepts an arbitrary value is **unverified**. This
//! implementation therefore treats the byte as explicit configuration
//! ([`LiveGatewayLimits::recipient_opaque_byte`]) that defaults to `0x01`, and
//! never derives it from the message, the recipient or anything else.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use data_encoding::HEXLOWER;
#[cfg(test)]
use modern_rtx_legacy_protocol::attachment::AttachmentKind;
use modern_rtx_legacy_protocol::attachment::MAX_FILE_BYTES;
use modern_rtx_legacy_protocol::attachment_transfer::{
    AttachmentTransferMetadata, extract_attachments,
};
use modern_rtx_legacy_protocol::c00_reply::{
    C00ReplyBody, C00ReplyLimits, MAX_REPLY_FRAME_TOTAL, MAX_REPLY_PLAINTEXT_BYTES,
    parse_c00_reply_status,
};
use modern_rtx_legacy_protocol::chat_message::{
    ChatMessageError, ChatMessageInput, LoginModeQueryInput, OutboundFile, OutboundImage,
    SessionUpdateInput, build_chat_message_body, build_chat_message_frame,
    build_login_mode_query_body, build_login_mode_query_frame, build_session_update_body,
    build_session_update_frame,
};
use modern_rtx_legacy_protocol::credential::{CredentialDigests, Digest16};
use modern_rtx_legacy_protocol::directory::DirectorySnapshot;
use modern_rtx_legacy_protocol::frame::{FrameError, FrameHeader, decode, encode};
use modern_rtx_legacy_protocol::info_server::auth_record::{
    AUTH_RECORD_COMMAND, AuthRecord, build_auth_record_request_frame_from_plaintext,
    decrypt_auth_record,
};
use modern_rtx_legacy_protocol::message_c00::{MESSAGE_C00_COMMAND, MessageC00Header};
#[cfg(test)]
use modern_rtx_legacy_protocol::offline_record::{
    MAX_OFFLINE_FIELD_BYTES, MAX_OFFLINE_RECORD_BYTES, OFFMSG_COUNT_COMMAND, OFFMSG_INDEX_COMMAND,
    OFFMSG_MODULE_CLASS, OfflineRecordLimits, parse_offline_record,
};
use modern_rtx_legacy_protocol::protection::{
    ProtectError, ProtectionLevel, envelope_len, protect_level,
};
use modern_rtx_legacy_protocol::receive_c01::{
    C01DecryptLimits, MAX_C01_FRAME_TOTAL, MAX_C01_PLAINTEXT_BYTES, MESSAGE_C01_COMMAND,
    decrypt_message_c01,
};
use modern_rtx_legacy_protocol::receive_chat::{
    ChatBodyField, INBOUND_CHAT_COMMAND, InboundChatLimits, MAX_INBOUND_PLAINTEXT_BYTES,
    ReceiveChatError, parse_chat_items, parse_inbound_chat_body, parse_inbound_chat_frame,
    parse_inner_message,
};
use modern_rtx_legacy_protocol::session_key::frame_key_from_seed;
use modern_rtx_legacy_protocol::tea::Key16;
use modern_rtx_legacy_protocol::visit_info::{VisitInfo, VisitInfoError};
use modern_rtx_legacy_server::client::{
    Client, ClientError, ClientOutcome, ClientState, LOGIN_SEQUENCE,
};
use modern_rtx_legacy_server::module_rpc::{
    ModuleRequestFields, ModuleRequestItem, build_module_request_body, build_module_request_frame,
    observed_recip_byte,
};
use modern_rtx_legacy_server::session::{CounterByteSource, MessageKey};
use modern_rtx_legacy_transport::{
    FramedReader, FramedTcp, FramedWriter, TransportConfig, TransportError,
};
use modern_rtx_protocol::{GatewayOutcome, ModuleProbeRequest, ModuleProbeResponse};
use time::OffsetDateTime;
use tokio::sync::{Mutex, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

use crate::rtx_endpoint::RtxEndpoint;
use crate::store::{LegacyBinding, LegacyConfig, Store};

mod attachments;
mod auth_record;
mod connection;
mod delivery;
mod directory;
mod heartbeat;
mod inbound;
mod offline;
mod outbound;
mod probe;
mod session;
mod supervision;

use attachments::{
    AnnouncedAttachments, AttachmentQueue, IMAGE_QUEUE_TIMEOUT, ImageCoordinator,
    LiveAttachmentBacklog, stop_live_attachment_pump,
};
#[cfg(test)]
use attachments::{
    DeferredLiveAttachment, LIVE_ATTACHMENT_DEFER_LIFETIME, LIVE_ATTACHMENT_RETRY_BACKOFF,
    MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS, MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES,
    MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS, QueuedAttachment, QueuedKind, finish_expiry,
};
pub use attachments::{
    MAX_ATTACHMENT_BYTES_PER_SESSION, MAX_ATTACHMENT_QUEUE_PER_SESSION,
    MAX_ATTACHMENT_TASKS_PER_SESSION,
};

#[cfg(test)]
use offline::OfflinePullIdentities;
use offline::{
    BodyOutcome, MAX_OFFLINE_BATCH_ATTEMPTS, MAX_OFFLINE_QUEUE_ATTEMPTS,
    OFFLINE_BATCH_RETRY_BACKOFF, OFFLINE_BODY_RETRY_BACKOFF, OFFLINE_BODY_TIMEOUT,
    OFFLINE_QUEUE_POLL, OFFLINE_QUEUE_WAIT, OfflineAdmission, OfflineAttempt, OfflineBatch,
    OfflineBatchReport, OfflineBodyTask, OfflineCollector, OfflineExpectation, OfflinePullTuning,
    join_offline_batch, offline_lifetime,
};
pub use offline::{DEFAULT_OFFLINE_PULL_TIMEOUT, OFFMSG_MODULE_GUID, OfflinePullError};

pub use probe::{
    DEFAULT_MODULE_PROBE_TIMEOUT_MS, MAX_MODULE_PROBE_TIMEOUT_MS, MIN_MODULE_PROBE_TIMEOUT_MS,
    MODULE_PROBE_NO_SESSION_MESSAGE, ModuleProbeError,
};
use probe::{MODULE_PROBE_CHANNEL_CAPACITY, ProbeCollector, ProbeSlotGuard, module_probe_entropy};

/// Wire byte `+0` of every observed outbound `0x0c00` frame.
const OUTBOUND_BYTE0: u8 = 0x02;

/// Wire byte `+3` of every observed outbound `0x0c00` frame.
const OUTBOUND_BYTE3: u8 = 0x01;

/// Wire byte `+4` of every observed outbound `0x0c00` frame.
const OUTBOUND_BYTE4: u8 = 0x01;

/// The `a7` value of the captured chat frame.
const CHAT_VALUE_A7: u32 = 0;

/// The heartbeat command word, as observed in both directions.
///
/// Its body is a level-2 protection of an empty plaintext; the server answers
/// with the same sequence. Only the existence and shape of this exchange are
/// evidenced, not the server's tolerance for a missing heartbeat.
pub const HEARTBEAT_COMMAND: u16 = 0x0805;

/// Absolute transport ceiling for one connection.
///
/// This is **not** the session lifetime rule: it only bounds a connection that
/// somehow keeps receiving frames forever. The operative rule is the idle
/// [`LiveGatewayLimits::read_timeout`], which a healthy session keeps refreshing
/// with heartbeat replies.
const TRANSPORT_LIFETIME_CEILING: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The class of a captured chat frame.
const CHAT_CLASS: &str = "Tencent.RTX.IM";

/// Font name written into the inner `RTXMsg` document.
///
/// The capture carried 8-bit legacy bytes in this attribute, which are not
/// valid UTF-16 text; this implementation writes a plain ASCII name instead.
/// Whether a real server accepts a clean UTF-16 font name is **unverified**.
const FONT_NAME: &str = "Tahoma";

/// One message handed to the legacy gateway.
///
/// The recipient is the peer's RTX account name: the legacy receiver field is a
/// `;`-delimited token list, so a name containing `;` would address several
/// peers at once and is rejected before it reaches the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyDelivery<'a> {
    /// The peer's RTX account name.
    pub recipient: &'a str,
    /// The message text.
    pub body: &'a str,
    /// An optional outbound image transferred over port 8003 first.
    pub image: Option<LegacyImage<'a>>,
    /// An optional outbound ordinary file transferred over port 8003 first.
    ///
    /// At most one of `image` and `file` is set.
    pub file: Option<LegacyFile<'a>>,
}

/// One outbound ordinary file handed to the legacy gateway.
///
/// `file_name` is the validated display name the upload uses and the `<File
/// FileName>` attribute repeats, mirroring [`LegacyImage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyFile<'a> {
    /// Validated display name (a basename, never a path).
    pub file_name: &'a str,
    /// File bytes.
    pub bytes: &'a [u8],
}

/// One outbound image handed to the legacy gateway.
///
/// `file_name` is the already-sanitised basename plus extension. It is both the
/// `cmd 2` upload name and the `<Img FileName>` display name, because
/// the descriptor name comes from the same FileName the
/// upload used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyImage<'a> {
    /// Basename plus extension.
    pub file_name: &'a str,
    /// Image bytes.
    pub bytes: &'a [u8],
}

/// Where an inbound legacy message's identity comes from.
///
/// A live chat frame carries sixteen raw `im_message_id` bytes; an offline
/// record carries the server's message id as text. Both are the same identity
/// to the store, so both render into the same `im:{account}:{id}` key space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundMessageId {
    /// The sixteen raw `im_message_id` bytes of a live chat frame.
    Chat([u8; 16]),
    /// The identity of an offline record.
    ///
    /// `MsgID` alone is **not** a message identity: the server gives every
    /// message queued in one offline session the same value
    /// (`REPORT-8015-offmsg-identity.md` §3). The per-message discriminators are
    /// the record's trailing `CreateTime` and, when no timestamp was carried,
    /// its title.
    Offline {
        /// The record's `MsgID`, the shared thread id, kept verbatim.
        msg_id: String,
        /// The record's trailing `CreateTime`, when it carried one.
        create_time: Option<u32>,
        /// The record's title, used only when no `CreateTime` was carried.
        title: String,
    },
}

impl InboundMessageId {
    /// Renders the id the way the inbound key space spells it.
    ///
    /// The live sixteen bytes are rendered as their canonical UUID text, which
    /// is what the receive path has always used. An offline record renders as
    /// `thread@time@title` (or `thread@title` when the record carried no
    /// timestamp). The title is part of the identity because the observed
    /// `MsgID` is a thread id and `CreateTime` has one-second resolution: two
    /// different messages of one thread can share both, and their titles then
    /// separate them. A repeated delivery of the same record reproduces its key
    /// exactly, so it stays idempotent.
    ///
    /// The truly indistinguishable case is a record with the same thread id,
    /// the same `CreateTime` and the same title: nothing on either channel
    /// separates those, so they share a key and the later one is treated as a
    /// replay. That residual ambiguity is a documented limitation.
    pub fn key_text(&self) -> String {
        match self {
            Self::Chat(bytes) => Uuid::from_bytes(*bytes).to_string(),
            Self::Offline {
                msg_id,
                create_time: Some(create_time),
                title,
            } => format!("{msg_id}@{create_time}@{title}"),
            Self::Offline {
                msg_id,
                create_time: None,
                title,
            } => format!("{msg_id}@{title}"),
        }
    }
}

/// One inbound legacy message the legacy server pushed to a bound account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundMessage {
    /// The web account that owns the legacy session.
    pub account_id: String,
    /// The peer's RTX account name: the sender of the inbound frame.
    pub peer: String,
    /// The message text, taken from the inner `RTXMsg` document.
    pub text: String,
    /// The message's identity, in the form its source carried it.
    ///
    /// The same id means the same message, so a repeated delivery — a live
    /// replay or a second offline pull — is recognised as a duplicate.
    pub message_id: InboundMessageId,
    /// The eight unexplained leading bytes of the inbound body.
    ///
    /// The meaning is **unproven**, so the bytes are preserved verbatim and
    /// never interpreted. An offline record has no such prefix.
    pub prefix: Option<[u8; 8]>,
}

/// Where an inbound legacy message is handed to.
///
/// The gateway never stores a message itself: it parses the frame and hands
/// the result to this sink, which owns the durable row and the event
/// broadcast.
#[async_trait]
pub trait InboundSink: Send + Sync {
    /// Stores and announces one inbound chat message.
    ///
    /// Returns the stored message id, or `None` when the row could not be
    /// written. The id lets a later inline image be attached to the message.
    async fn deliver_inbound(&self, message: InboundMessage) -> Option<String>;

    /// Announces that an image was stored for an existing message.
    ///
    /// The default reports success because a sink with no broadcast has nothing
    /// to deliver. A sink that broadcasts message events re-announces the
    /// refreshed row so clients can render the image, and must report whether
    /// that broadcast actually happened: a missing row or a store error is not
    /// an announcement.
    async fn attachment_ready(&self, account_id: &str, message_id: &str) -> AttachmentAnnouncement {
        let _ = (account_id, message_id);
        AttachmentAnnouncement::Published
    }
}

/// The outcome of one image-refresh announcement.
///
/// It reports what the **broadcast** did, not whether any particular end client
/// received it: a broadcast with no live subscriber is still published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentAnnouncement {
    /// The refreshed row was read and the event was handed to the broadcast.
    ///
    /// Zero subscribers is still `Published`: there was simply no live
    /// recipient, which is not an error.
    Published,
    /// The refreshed row was not found, so nothing could be published.
    Missing,
    /// Reading the refreshed row or handing it to the broadcast failed.
    Failed,
}

/// Why a recipient name cannot be addressed on the legacy wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientError {
    /// The name is empty.
    Empty,
    /// The name is longer than the legacy account-name limit.
    TooLong {
        /// Observed length in UTF-8 bytes.
        bytes: usize,
        /// Accepted maximum in UTF-8 bytes.
        max_bytes: usize,
        /// Observed length in UTF-16 code units.
        units: usize,
        /// Accepted maximum in UTF-16 code units.
        max_units: usize,
    },
    /// The name contains a NUL code unit.
    EmbeddedNul,
    /// The name contains `;`, which would split the receiver token list.
    TokenSeparator,
}

impl core::fmt::Display for RecipientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("recipient name must not be empty"),
            Self::TooLong {
                bytes,
                max_bytes,
                units,
                max_units,
            } => write!(
                f,
                "recipient name is {bytes} bytes/{units} code units, maximum {max_bytes} bytes/{max_units} code units"
            ),
            Self::EmbeddedNul => f.write_str("recipient name must not contain a NUL"),
            Self::TokenSeparator => {
                f.write_str("recipient name must not contain `;`: it would split the receiver list")
            }
        }
    }
}

impl std::error::Error for RecipientError {}

/// Maximum accepted recipient name length in UTF-8 bytes.
pub const MAX_RECIPIENT_NAME_BYTES: usize = crate::store::MAX_ACCOUNT_NAME_BYTES;

/// Maximum accepted recipient name length in UTF-16 code units.
pub const MAX_RECIPIENT_NAME_UNITS: usize = crate::store::MAX_ACCOUNT_UNITS;

/// Validates one recipient name for the legacy receiver field.
///
/// The name must be non-empty, fit the legacy account-name limits, contain no
/// NUL code unit and contain no `;`. The `;` rule is the important one: the
/// receiver field is a `;`-delimited token list, so a name containing one
/// would silently address more than one peer.
pub fn validate_recipient_name(name: &str) -> Result<(), RecipientError> {
    if name.is_empty() {
        return Err(RecipientError::Empty);
    }
    let units = name.encode_utf16().count();
    if name.len() > MAX_RECIPIENT_NAME_BYTES || units > MAX_RECIPIENT_NAME_UNITS {
        return Err(RecipientError::TooLong {
            bytes: name.len(),
            max_bytes: MAX_RECIPIENT_NAME_BYTES,
            units,
            max_units: MAX_RECIPIENT_NAME_UNITS,
        });
    }
    if name.encode_utf16().any(|unit| unit == 0) {
        return Err(RecipientError::EmbeddedNul);
    }
    if name.contains(';') {
        return Err(RecipientError::TokenSeparator);
    }
    Ok(())
}

/// A one-shot permission tied to an account's binding epoch.
///
/// The coordinator builds one when it authorizes an operation and invalidates
/// it (by advancing the epoch) when it quiesces or unbinds the account. An
/// operation authorized earlier that only reaches the gateway later then
/// observes a stale gate and fails closed instead of installing or using a
/// post-quiescence session.
#[derive(Clone)]
pub struct SessionGate {
    is_current: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Notified when the epoch advances; `None` for a gate that only answers
    /// `is_current` (tests and non-waiting callers).
    invalidation: Option<tokio::sync::watch::Receiver<u64>>,
    expected: u64,
}

impl SessionGate {
    /// A gate that stays current until its `is_current` answer changes.
    pub fn new(is_current: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            is_current: Arc::new(is_current),
            invalidation: None,
            expected: 0,
        }
    }

    /// A gate whose invalidation also wakes an in-flight wait.
    ///
    /// `is_current` must read the same epoch as `epoch`; `expected` is the value
    /// it considers current. The watch is race-safe: a value change that
    /// happened before a waiter subscribed is still observed.
    pub fn watched(
        is_current: impl Fn() -> bool + Send + Sync + 'static,
        epoch: tokio::sync::watch::Receiver<u64>,
        expected: u64,
    ) -> Self {
        Self {
            is_current: Arc::new(is_current),
            invalidation: Some(epoch),
            expected,
        }
    }

    /// Whether the account still authorizes this operation.
    pub fn is_current(&self) -> bool {
        (self.is_current)()
    }

    /// Waits until the authorization is invalidated.
    ///
    /// Returns immediately if it was already invalidated. A gate without an
    /// invalidation watch never completes this wait.
    pub async fn invalidated(&self) {
        let Some(mut epoch) = self.invalidation.clone() else {
            std::future::pending::<()>().await;
            return;
        };
        // `borrow_and_update` marks the current version seen, so a change that
        // raced the subscription is reported by the loop condition.
        while *epoch.borrow_and_update() == self.expected {
            if epoch.changed().await.is_err() {
                return;
            }
        }
    }
}

/// Permission a background receive-start needs before it installs a session.
///
/// The coordinator builds one when it starts receiving and invalidates it when
/// it quiesces or unbinds the account. A receive-start that was spawned earlier
/// but only runs later then observes a stale gate and declines to install a
/// session. Dropping the gate reports completion so the coordinator's pending
/// bookkeeping stays bounded and it can safely reclaim idle entries.
pub struct ReceiveGate {
    session: SessionGate,
    finished: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl ReceiveGate {
    /// A gate that stays current until its `is_current` answer changes.
    pub fn new(is_current: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            session: SessionGate::new(is_current),
            finished: None,
        }
    }

    /// Attaches a callback run exactly once when the gate is dropped.
    pub fn with_completion(mut self, finished: impl FnOnce() + Send + Sync + 'static) -> Self {
        self.finished = Some(Box::new(finished));
        self
    }

    /// Whether the account still wants this receive-start.
    pub fn is_current(&self) -> bool {
        self.session.is_current()
    }

    fn session(&self) -> &SessionGate {
        &self.session
    }
}

impl Drop for ReceiveGate {
    fn drop(&mut self) {
        if let Some(finished) = self.finished.take() {
            finished();
        }
    }
}

/// Server-side handoff of a message routed to a legacy recipient.
///
/// The trait is asynchronous because a live gateway establishes its TCP
/// connection and LOGIN handshake inside `deliver`; a synchronous signature
/// would force blocking network I/O onto a worker thread.
#[async_trait]
pub trait LegacyGateway: Send + Sync {
    /// Hand `delivery` off to the legacy network as `sender_id`.
    ///
    /// `sender_id` is the **owning** web account: the legacy session, the
    /// server address and the sender's own RTX account name all come from that
    /// account's binding. `delivery.recipient` is the peer's RTX account name.
    ///
    /// The outcome is honest by construction: only [`SimulatedGateway`]
    /// returns `Simulated`, and no implementation reports a delivered or
    /// simulated success for a real connection.
    async fn deliver(&self, sender_id: &str, delivery: &LegacyDelivery<'_>) -> GatewayOutcome;

    /// Like [`Self::deliver`], but the authorization is invalidated if the
    /// account is quiesced or unbound before the session is installed or used.
    ///
    /// The default ignores the gate and delegates to [`Self::deliver`]; a
    /// gateway that establishes or uses a live session must check
    /// [`SessionGate::is_current`] while installing and immediately before use.
    async fn deliver_gated(
        &self,
        sender_id: &str,
        delivery: &LegacyDelivery<'_>,
        gate: SessionGate,
    ) -> GatewayOutcome {
        let _ = gate;
        self.deliver(sender_id, delivery).await
    }

    /// Whether a live legacy session is currently held for `user_id`.
    ///
    /// The mock implementations always answer `false`; only
    /// [`LiveLegacyGateway`] can answer `true`.
    async fn is_connected(&self, user_id: &str) -> bool {
        let _ = user_id;
        false
    }

    /// Closes any live legacy session held for `user_id`.
    ///
    /// Called when an account unbinds. The default does nothing.
    async fn disconnect(&self, user_id: &str) {
        let _ = user_id;
    }

    /// Applies a replaced binding: retires the previous generation and closes
    /// the live session that does not serve the account's current binding.
    ///
    /// This runs after a bind write, including a credential-only replacement on
    /// the same host, port and account. It must retire the previous generation
    /// even when no session exists, so no queued frame, carry or transfer key
    /// survives into the new binding. A session that already serves the new
    /// binding (same host, port, account and credentials) is adopted rather than
    /// torn down. The default does nothing.
    async fn disconnect_stale(&self, user_id: &str) {
        let _ = user_id;
    }

    /// Starts the receive path for `user_id`.
    ///
    /// The call returns immediately: the session is established and the
    /// receive loop is started in the background. The default does nothing.
    fn start_receiving(&self, user_id: &str) {
        let _ = user_id;
    }

    /// Starts the receive path under a gate the coordinator may invalidate.
    ///
    /// The coordinator builds the gate when it starts receiving and invalidates
    /// it when it quiesces the account, so a receive-start that was spawned
    /// earlier but only runs later cannot install a session after the account
    /// stopped receiving. The default drops the gate (completing it) and
    /// delegates to [`Self::start_receiving`]; a gateway that actually
    /// establishes a session must check [`ReceiveGate::is_current`] while it
    /// holds the install lock and keep the gate alive until the background
    /// start finishes.
    fn start_receiving_gated(&self, user_id: &str, gate: ReceiveGate) {
        let _ = gate;
        self.start_receiving(user_id);
    }

    /// Attaches the sink that receives inbound legacy messages.
    ///
    /// The default does nothing.
    fn attach_inbound_sink(&self, sink: Arc<dyn InboundSink>) {
        let _ = sink;
    }

    /// Establishes the account's live legacy session after a credential
    /// sign-in, without a message to carry.
    ///
    /// This is the verification behind a password sign-in: the only way to
    /// prove a legacy password is a real LOGIN, and the session that proves it
    /// is the one later messages use. The mock gateways hold no real session
    /// and answer [`LoginOutcome::Unavailable`].
    async fn sign_in(&self, user_id: &str) -> LoginOutcome {
        let _ = user_id;
        LoginOutcome::Unavailable
    }

    /// Whether the module-probe endpoint is routed on this gateway.
    ///
    /// The mock gateways hold no legacy session and answer `false`.
    fn module_probe_enabled(&self) -> bool {
        false
    }

    /// The accounts that currently hold a live legacy session.
    ///
    /// The probe token names no account, so the server resolves the caller
    /// from this list: exactly one account qualifies, none or several are a
    /// conflict. The mock gateways hold no session and answer an empty list.
    async fn live_session_accounts(&self) -> Vec<String> {
        Vec::new()
    }

    /// Runs one module-RPC probe on the account's live legacy session.
    ///
    /// The probe writes a single module request frame and collects whatever the
    /// server answers while the window is open. It never records a message,
    /// never touches a peer and never deletes anything.
    ///
    /// The mock gateways hold no session and answer
    /// [`ModuleProbeError::NoSession`].
    async fn probe_module(
        &self,
        user_id: &str,
        request: ModuleProbeRequest,
    ) -> Result<ModuleProbeResponse, ModuleProbeError> {
        let _ = (user_id, request);
        Err(ModuleProbeError::NoSession)
    }

    /// Re-sends the `0x0803` auth-record request on the account's live session.
    ///
    /// This is the probing path for the request word: it never logs in, never
    /// changes the stored record and returns only lengths and a parse verdict.
    /// A request issued while the login's own request is still waiting answers
    /// [`ModuleProbeError::Busy`]. The mock gateways hold no session and answer
    /// [`ModuleProbeError::NoSession`].
    async fn probe_auth_record(
        &self,
        user_id: &str,
        word: Option<u32>,
        timeout: Duration,
    ) -> Result<AuthRecordFetch, ModuleProbeError> {
        let _ = (user_id, word, timeout);
        Err(ModuleProbeError::NoSession)
    }

    /// Downloads and parses the RTX directory for one account.
    ///
    /// This runs the whole proven chain on the account's own live session: the
    /// `VISITINFO` module request, the 8010 user-list download under the session
    /// auth record, and the bounded container/document decode. It never logs in,
    /// never asks for credentials and never writes a file. The mock gateways
    /// answer [`DirectorySyncError::NoSession`].
    async fn directory_download(
        &self,
        user_id: &str,
    ) -> Result<DirectoryDownload, DirectorySyncError> {
        let _ = user_id;
        Err(DirectorySyncError::NoSession)
    }
}

/// What one directory download produced.
pub struct DirectoryDownload {
    /// The metadata the reply carried.
    pub metadata: VisitInfo,
    /// The parsed user-list snapshot.
    pub snapshot: DirectorySnapshot,
}

/// Why one directory download could not produce a snapshot.
///
/// No variant carries a server message, a host name, a path or payload text, so
/// the value is safe to store and to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectorySyncError {
    /// The account holds no live legacy session.
    NoSession,
    /// The reply or the transfer did not match the evidenced protocol.
    Protocol,
    /// The info-server connection could not be opened or dropped.
    Transport,
    /// The download did not finish inside its deadline.
    Timeout,
    /// The container failed `BQQZIP` validation.
    Container,
    /// The document failed the address-book parser.
    Document,
}

/// Typed result of a credential sign-in attempt for an already-bound account.
///
/// No variant carries credential material: the outcome names what happened,
/// never what was tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginOutcome {
    /// The LOGIN handshake completed and a live session is held for the
    /// account.
    Connected,
    /// The server accepted the prelogin exchange and then declined the login.
    ///
    /// In the legacy protocol the only observable form of a refused sign-in is
    /// a connection that ends after prelogin without a login reply.
    Rejected,
    /// The server could not be reached, or the handshake failed before the
    /// login could be decided.
    Unreachable,
    /// No live gateway can serve this account: no binding, a mock gateway, or
    /// a binding that was replaced while the attempt ran.
    Unavailable,
}

/// Why the live session path could not produce a usable session.
///
/// This keeps the richer sign-in classification of [`LoginOutcome`] while
/// mapping down to the existing [`GatewayOutcome`] for message delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionFailure {
    /// No binding, or a mock gateway.
    Unavailable,
    /// The connection or the handshake before login failed.
    Unreachable,
    /// The login step itself was declined.
    Rejected,
}

impl SessionFailure {
    /// The delivery-side outcome for a failed session attempt.
    fn outcome(self) -> GatewayOutcome {
        match self {
            Self::Unavailable => GatewayOutcome::Unavailable,
            Self::Unreachable | Self::Rejected => GatewayOutcome::Unreachable,
        }
    }
}

/// Deterministic in-process mock with a simulated receipt.
pub struct SimulatedGateway;

#[async_trait]
impl LegacyGateway for SimulatedGateway {
    async fn deliver(&self, _sender_id: &str, _delivery: &LegacyDelivery<'_>) -> GatewayOutcome {
        GatewayOutcome::Simulated
    }
}

/// Transport budgets for one legacy session, handshake and sends included.
///
/// The byte, frame and idle-time budgets bound what one connection may consume;
/// none of them is an absolute cap on how long a *healthy* session lasts. The
/// frame and byte budgets are sized for a multi-hour session at the heartbeat
/// cadence, so they cannot kill a session the protocol is keeping alive.
#[derive(Debug, Clone, Copy)]
pub struct LiveGatewayLimits {
    /// Deadline for opening the TCP connection.
    pub connect_timeout: Duration,
    /// Idle read deadline: the longest time the session may receive nothing.
    ///
    /// This is the operative lifetime rule. Every received frame — heartbeat
    /// replies included — refreshes it, so a connection the server keeps
    /// answering is never severed by a clock. A session that goes silent past
    /// this deadline is treated as dead and re-established.
    pub read_timeout: Duration,
    /// Deadline for writing one frame.
    pub write_timeout: Duration,
    /// Deadline for the whole LOGIN handshake, connect included.
    pub handshake_timeout: Duration,
    /// Deadline for the `0x0c00` reply to one chat frame.
    pub reply_timeout: Duration,
    /// How often the session writes a `0x0805` heartbeat.
    ///
    /// The capture showed a cadence of roughly 20–60 seconds; 30 seconds is the
    /// conservative middle of that range. Must be nonzero.
    pub heartbeat_interval: Duration,
    /// Maximum accepted complete frame size.
    pub max_frame_total: usize,
    /// Cumulative receive-byte budget.
    ///
    /// Sized for a full session at the heartbeat cadence (about 30 bytes per
    /// heartbeat and its reply) plus ordinary chat traffic, not for a single
    /// operation.
    pub max_received_bytes: usize,
    /// Cumulative send-byte budget.
    pub max_sent_bytes: usize,
    /// Cumulative receive-frame budget.
    ///
    /// One heartbeat per 30 seconds over twelve hours is 1440 frames, and the
    /// server's reply is another 1440; the default leaves room for roughly two
    /// days of that exchange plus chat traffic.
    pub max_received_frames: usize,
    /// Cumulative send-frame budget.
    pub max_sent_frames: usize,
    /// The opaque recipient byte written into every outbound `0x0c00` body.
    ///
    /// # Unverified
    ///
    /// The producer of these bits was never located. The capture observed the
    /// values `0x02`, `0x18`, `0x31`, `0x48`, `0x5c`, `0xb0`, `0xb8` and
    /// `0xf8` in outbound frames and `0x01` in every inbound frame; whether a
    /// server accepts an arbitrary value is **unverified**. The default is
    /// therefore the only inbound-observed value, `0x01`, and it is a
    /// configuration knob rather than a derived constant.
    pub recipient_opaque_byte: u8,
    /// How many reconnect attempts one **outage** may make.
    ///
    /// The budget is per outage, not for the lifetime of the supervisor: a
    /// session that stayed up long enough to complete at least one heartbeat
    /// exchange resets it, because that session proved the server accepts and
    /// maintains connections. A server that accepts a connection and drops it
    /// immediately never produces an acknowledgement, so the budget still ends
    /// a tight loop. When it is spent the loop stops and says so; it does not
    /// pretend to be live.
    pub max_reconnect_attempts: usize,
    /// The backoff before the first reconnect attempt.
    ///
    /// The wait grows linearly with the attempt number, so one outage's total
    /// delay is bounded by `reconnect_backoff * max_reconnect_attempts`.
    pub reconnect_backoff: Duration,
    /// Whether an inbound body that fails to parse is described structurally.
    ///
    /// Off by default. The startup path sets it from
    /// [`ENV_TRACE_INBOUND`]; nothing reads the environment per frame.
    pub trace_inbound: bool,
    /// Whether a live session pulls the account's queued offline messages.
    ///
    /// On by default. When it is off, a session sends no `GET_OFFMSG_SUM`
    /// query; tests that only exercise another path use that to keep the wire
    /// quiet.
    pub offline_pull: bool,
    /// The window one offline-message pull may take.
    ///
    /// The count query and the fetch each get this window; a pull that sees no
    /// answer inside it gives up and logs one warning. Must be nonzero.
    pub offline_pull_timeout: Duration,
    /// Whether the module-probe endpoint is routed.
    ///
    /// Off by default. The startup path sets it from [`ENV_MODULE_PROBE`];
    /// nothing reads the environment per request. When it is off the route is
    /// not registered at all, so the path behaves like any unknown path.
    pub module_probe: bool,
    /// Port of the outbound image upload on the configured RTX host.
    ///
    /// Production uses the fixed [`IMAGE_SERVER_PORT`] (8003). It is a knob only
    /// so a loopback test can point one synthetic upload peer at an ephemeral
    /// port; nothing in a request can change it.
    pub image_port: u16,
}

impl Default for LiveGatewayLimits {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(300),
            write_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(15),
            reply_timeout: Duration::from_secs(5),
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            max_frame_total: 8192,
            max_received_bytes: 1024 * 1024,
            max_sent_bytes: 1024 * 1024,
            max_received_frames: 8192,
            max_sent_frames: 8192,
            recipient_opaque_byte: DEFAULT_RECIPIENT_OPAQUE_BYTE,
            max_reconnect_attempts: DEFAULT_MAX_RECONNECT_ATTEMPTS,
            reconnect_backoff: DEFAULT_RECONNECT_BACKOFF,
            trace_inbound: false,
            offline_pull: true,
            offline_pull_timeout: DEFAULT_OFFLINE_PULL_TIMEOUT,
            module_probe: false,
            image_port: IMAGE_SERVER_PORT,
        }
    }
}

/// The environment variable that turns the inbound body trace on.
///
/// It is read once at startup by the binary, never per frame.
pub const ENV_TRACE_INBOUND: &str = "MODERN_RTX_TRACE_INBOUND";

/// Whether the inbound trace is enabled by the given environment value.
///
/// Only the exact value `1` enables it; anything else, including an unset
/// variable, leaves the default behaviour untouched.
pub fn trace_inbound_enabled(value: Option<&std::ffi::OsStr>) -> bool {
    value == Some(std::ffi::OsStr::new("1"))
}

/// The environment variable that turns the module-probe endpoint on.
///
/// It is read once at startup by the binary, never per request.
pub const ENV_MODULE_PROBE: &str = "MODERN_RTX_MODULE_PROBE";

/// The environment variable that carries the probe token.
///
/// The token is read once at startup by the binary, beside
/// [`ENV_MODULE_PROBE`], and is ignored entirely when the probe is off.
pub const ENV_PROBE_TOKEN: &str = "MODERN_RTX_PROBE_TOKEN";

/// Whether the module-probe endpoint is enabled by the given environment value.
///
/// Only the exact value `1` enables it; anything else, including an unset
/// variable, leaves the route unregistered.
pub fn module_probe_enabled(value: Option<&std::ffi::OsStr>) -> bool {
    value == Some(std::ffi::OsStr::new("1"))
}

/// The default heartbeat cadence.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// How many accepted inbound deliveries may wait for the store/announcer.
///
/// The queue is independent of any session: a dead session's accepted messages
/// are still stored and announced, and it survives reconnects. Frames are read
/// before they are admitted, so a control frame ahead of a full queue is
/// handled immediately. A chat frame that finds the queue full is held (bounded
/// backpressure) rather than dropped; reading stops until room frees.
const MAX_PENDING_INBOUND_DELIVERIES: usize = 64;

/// The default number of reconnects one outage may attempt.
pub const DEFAULT_MAX_RECONNECT_ATTEMPTS: usize = 5;

/// The default backoff before the first reconnect attempt.
pub const DEFAULT_RECONNECT_BACKOFF: Duration = Duration::from_secs(1);

/// The default opaque recipient byte.
///
/// It is the only value every inbound frame carried, and it is **unverified**
/// as an accepted outbound value: see [`LiveGatewayLimits::recipient_opaque_byte`].
pub const DEFAULT_RECIPIENT_OPAQUE_BYTE: u8 = 0x01;

/// The fixed port of the RTX file service on the configured server.
///
/// The chat descriptor's own `FSIP`/`FSP` is never used: only the configured
/// RTX host, on this fixed port, is contacted, so a malicious descriptor cannot
/// redirect the server to another host.
pub const IMAGE_SERVER_PORT: u16 = 8003;

/// Largest image this server will receive and store.
pub const MAX_INLINE_IMAGE_BYTES: usize = 32 * 1024 * 1024;

/// Largest image a client may send outbound.
///
/// It is deliberately well below [`MAX_INLINE_IMAGE_BYTES`]: the bytes travel
/// through the authenticated JSON request before being uploaded to RTX, so the
/// request body has to stay bounded. It is still far above the captured
/// 128 716-byte screenshot.
pub const MAX_OUTBOUND_IMAGE_BYTES: usize = 8 * 1024 * 1024;

impl LiveGatewayLimits {
    fn transport_config(self) -> TransportConfig {
        TransportConfig {
            max_frame_total: self.max_frame_total,
            max_received_bytes: self.max_received_bytes,
            max_sent_bytes: self.max_sent_bytes,
            max_received_frames: self.max_received_frames,
            max_sent_frames: self.max_sent_frames,
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            write_timeout: self.write_timeout,
            overall_timeout: TRANSPORT_LIFETIME_CEILING,
        }
    }
}

/// One live legacy LOGIN session for one owning web account.
///
/// The container keeps the write half of the connection, the negotiated
/// message key, the LOGIN-issued opaque dword, the next frame sequence and the
/// session GUID after a completed handshake. The read half lives here only
/// until the receive loop takes it. It also keeps the identity the session was
/// opened for, so a re-bound account never sends through the old connection.
/// It has no `Debug` implementation, so the negotiated key inside it cannot
/// reach an incidental log through this type.
struct LiveSession {
    writer: Mutex<FramedWriter>,
    reader: Mutex<Option<FramedReader>>,
    pending_replies: Mutex<Vec<PendingReply>>,
    dead: AtomicBool,
    /// Wakes the receive loop as soon as the session dies.
    ///
    /// Without it a session marked dead by a cancelled frame write would keep
    /// the supervisor blocked in `recv_frame` until the transport's read
    /// deadline. The watch also stores the value, so a death that happens
    /// before the loop subscribes is not lost.
    death: watch::Sender<bool>,
    message_key: MessageKey,
    opaque_dword: u32,
    next_sequence: AtomicU16,
    session_guid: Vec<u16>,
    /// The configured host the session was opened for.
    ///
    /// The host is kept as the **configured** string, not as a resolved
    /// address: a hostname may resolve to several addresses, and a session
    /// must be matched against the binding that named it.
    host: String,
    /// The configured port the session was opened for.
    port: u16,
    /// The RTX account name the session was opened for.
    account: String,
    /// Process-unique identity of this connection.
    ///
    /// Two sessions of the same account differ here even when they reuse the
    /// same binding, so a deferred live image can distinguish a new attempt
    /// from a retry on the connection that just failed.
    id: u64,
    /// The slot binding generation this connection currently serves.
    ///
    /// It is set when the session is established and only advanced by a
    /// coordinated rebind that finds this session already serving the new
    /// binding (an adopted session). A later unbind or a rebind that does not
    /// adopt it cannot make this connection deliver into a newer generation's
    /// actor: its generation stays older than the slot's and its admissions
    /// fail.
    binding_generation: AtomicU64,
    /// The compatibility binding the session was established with.
    ///
    /// Kept only so a rebind can tell a same-credential reconnect from a
    /// credential-only replacement. It is never logged, persisted or returned;
    /// [`LegacyBinding`]'s own `Debug` already hides the digests, and
    /// `LiveSession` has no `Debug`.
    binding: LegacyBinding,
    /// Wakes the receiver when this session is adopted into a newer generation.
    relabel: tokio::sync::Notify,
    /// How many `0x0805` replies this session received.
    ///
    /// One acknowledgement is the evidence that the server accepts and
    /// maintains this connection, so the supervisor treats it as a healthy
    /// session and resets its reconnect budget.
    heartbeat_acks: AtomicU64,
    /// The `Token` / `TokenKcs` record the server pushed for this session.
    ///
    /// It is written by the receive loop when a `0x0803` reply parses. It is
    /// kept for the info-server handshake and is deliberately never logged,
    /// persisted or returned by an API: the diagnostics report only its shape.
    auth_record: std::sync::Mutex<Option<AuthRecord>>,
    /// The waiter of one in-flight `0x0803` request, if any.
    ///
    /// The receive loop hands the reply facts to it. The lock is a plain mutex
    /// held only for short, non-blocking sections, never across an await.
    auth_waiter: std::sync::Mutex<Option<oneshot::Sender<AuthReply>>>,
    /// Cancellation for every image transfer of this session.
    ///
    /// Sends `true` once the session dies, is logged out or is replaced, so a
    /// stalled 8003 transfer is abandoned instead of outliving its session.
    image_cancel: watch::Sender<bool>,
    /// Transfers waiting for an auth record or for a free task slot.
    attachment_queue: std::sync::Mutex<AttachmentQueue>,
    /// How many image transfers this session is running.
    attachment_active: AtomicUsize,
    /// Whether the queue's active-expiry watchdog is running.
    ///
    /// `0` means no watchdog owns the queue; any other value is the current
    /// owner's epoch. Only that owner may release the flag.
    image_expiry: AtomicU64,
    /// Source of watchdog epochs.
    image_expiry_seq: AtomicU64,
    /// How many detached offline batches failed after their bounded retries.
    ///
    /// The batch cannot return an error to the pull that admitted it, so it
    /// records the failure here and logs one warning; a later pull can surface
    /// the count. No key, token or message text is involved.
    offline_failures: AtomicUsize,
    /// Images whose announcement this session already delivered.
    ///
    /// An image is persisted before it is announced. If the batch is cancelled
    /// while the announcement is in flight the store still holds the image, but
    /// no event reached the client. The next pull's continuation skips the
    /// stored bytes; this set lets it distinguish "stored and already announced"
    /// from "stored but the announcement was lost" and re-announce only the
    /// latter. It is bounded, so a long session cannot grow it without limit.
    announced_attachments: std::sync::Mutex<AnnouncedAttachments>,
}

/// The facts a parsed `0x0803` reply produced; never its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuthReply {
    /// Complete frame length of the reply.
    bytes: usize,
    /// Whether the body decrypted and parsed as a record.
    parsed: bool,
}

/// What one `0x0803` request produced.
///
/// The record itself is stored in the session, not here: this carries only
/// lengths and a parse verdict, so it is safe to log and to return from the
/// analysis route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthRecordFetch {
    /// Sequence written into the request frame.
    pub sequence: u16,
    /// The experiment word the request carried, or `None` for the observed
    /// empty plaintext.
    pub word: Option<u32>,
    /// Plaintext length of the request: 0 for the observed capture, 4 for the
    /// explicit word experiment.
    pub plaintext_bytes: usize,
    /// Complete reply frame length, when a reply arrived.
    pub reply_bytes: Option<usize>,
    /// Whether the reply decrypted and parsed as a record.
    pub parsed: bool,
    /// Length of the parsed token, when one was stored.
    pub token_bytes: Option<usize>,
}

/// Which frame of one outbound message a pending reply belongs to.
///
/// The three frames of a message are answered individually by the server, so
/// every one of them gets its own pending slot. The role tells the sender
/// which frame a reply belongs to; only the chat frame's reply may decide the
/// message's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameRole {
    /// The session-update prelude.
    SessionUpdate,
    /// The login-mode-query prelude.
    LoginQuery,
    /// The chat frame itself.
    Chat,
}

/// One pending send waiting for the `0x0c00` reply of one frame.
struct PendingReply {
    /// The sequence of the frame this reply answers.
    sequence: u16,
    /// Which frame of the message this reply belongs to.
    role: FrameRole,
    /// The message this slot belongs to.
    ///
    /// The slots of one message are removed together, so a late reply of a
    /// finished send cannot be mistaken for the answer of a later one.
    send_id: u64,
    /// The channel the reply is handed to.
    sender: oneshot::Sender<Vec<u8>>,
}

/// What one pending reply produced.
enum ReplyOutcome {
    /// The frame was answered with a status byte.
    Answered(C00ReplyBody),
    /// The frame was not answered before the deadline.
    Missing,
    /// The session ended before the reply arrived.
    Lost,
    /// The reply arrived but its status could not be read.
    Unreadable,
}

/// The state one account's slot holds.
struct SlotState {
    /// The live session, when one is established.
    session: Option<Arc<LiveSession>>,
    /// The running receive supervisor, when one is running.
    runner: Option<RunnerHandle>,
    /// Bumped by every disconnect.
    ///
    /// A connection attempt that started before the bump is discarded instead
    /// of installed, so an unbind or a re-bind cannot leave a stale session
    /// behind.
    generation: u64,
}

/// The handle of a running receive supervisor.
struct RunnerHandle {
    /// The cancellation signal.
    cancel: watch::Sender<bool>,
    /// The task itself.
    handle: JoinHandle<()>,
}

impl RunnerHandle {
    /// Whether the supervisor task is still running.
    fn is_running(&self) -> bool {
        !self.handle.is_finished()
    }

    /// Signals the loop to stop and waits for it, bounded.
    ///
    /// The wait happens outside every session lock: the loop takes no lock on
    /// its way out, so the two cannot deadlock. When the task does not stop
    /// within the timeout it is **aborted**: dropping the join handle would
    /// only detach it and let it keep delivering inbound frames after the
    /// account unbound.
    async fn stop(self, timeout: Duration) {
        let _ = self.cancel.send(true);
        let mut handle = self.handle;
        if tokio::time::timeout(timeout, &mut handle).await.is_err() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

/// Per-account live session slot.
///
/// The slot has two locks with different jobs. The `connect` lock serialises
/// connection attempts for one account, so two concurrent sends never open two
/// sockets; it is held across the network work. The `state` lock holds the
/// live session and the supervisor handle and is only ever held for short,
/// non-blocking sections, so a status read or a teardown never waits on a
/// handshake.
struct AccountSlot {
    connect: Mutex<()>,
    state: Mutex<SlotState>,
}

/// Cumulative counts of inbound frames the receive loop skipped, by reason.
///
/// The counters are process-wide: one summary line shows the rate of a
/// repeated skip without tracing every frame. Module frames are counted apart
/// from chat-class bodies: a module RPC reply is expected traffic, while a
/// chat-class body that cannot be parsed is a real message drop.
#[derive(Debug, Default)]
struct SkipCounters {
    malformed_frames: AtomicU64,
    unparsable_frames: AtomicU64,
    /// Chat-class bodies that failed to parse; a module frame is counted in
    /// [`Self::module_frames`] instead.
    unparsable_bodies: AtomicU64,
    unparsable_properties: AtomicU64,
    unparsable_inner_documents: AtomicU64,
    invalid_senders: AtomicU64,
    invalid_texts: AtomicU64,
    /// Inbound `0x0c01` bodies recognised as module RPC replies.
    module_frames: AtomicU64,
    /// Module frames per protocol class name; bounded to
    /// [`MAX_TRACKED_MODULE_CLASSES`] distinct names.
    module_classes: std::sync::Mutex<HashMap<String, u64>>,
    /// Module frames whose class name was not tracked separately.
    module_classes_untracked: AtomicU64,
}

impl SkipCounters {
    /// Adds one to `counter` and returns the new value.
    fn bump(counter: &AtomicU64) -> u64 {
        counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    /// Counts one module frame under its protocol class name.
    ///
    /// The class name is a protocol constant. It is the only string this tally
    /// keeps: no payload bytes, message text, keys or digests are recorded.
    fn record_module_frame(&self, class: &str) {
        self.module_frames.fetch_add(1, Ordering::Relaxed);
        let Ok(mut classes) = self.module_classes.lock() else {
            // A poisoned lock only loses the per-class detail; the frame
            // itself has already been counted above.
            return;
        };
        if classes.len() < MAX_TRACKED_MODULE_CLASSES || classes.contains_key(class) {
            let count = classes.entry(class.to_string()).or_insert(0);
            *count = count.wrapping_add(1);
        } else {
            self.module_classes_untracked
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Renders the per-class module tally, most frequent first.
    ///
    /// It is one bounded line: at most [`MAX_MODULE_CLASSES_IN_SUMMARY`]
    /// classes are named, the rest collapse into a single `+N more` suffix.
    fn module_class_summary(&self) -> String {
        use core::fmt::Write as _;

        let Ok(classes) = self.module_classes.lock() else {
            return String::from("unavailable");
        };
        let mut entries: Vec<(&str, u64)> = classes
            .iter()
            .map(|(class, count)| (class.as_str(), *count))
            .collect();
        entries.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));

        let shown = entries.len().min(MAX_MODULE_CLASSES_IN_SUMMARY);
        let mut out = String::new();
        for (index, (class, count)) in entries.iter().take(shown).enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{class}={count}");
        }
        let remaining = u64::try_from(entries.len().saturating_sub(shown)).unwrap_or(0)
            + self.module_classes_untracked.load(Ordering::Relaxed);
        if remaining > 0 {
            let _ = write!(out, " (+{remaining} more)");
        }
        if out.is_empty() {
            out.push_str("none");
        }
        out
    }

    fn total(&self) -> u64 {
        self.malformed_frames.load(Ordering::Relaxed)
            + self.unparsable_frames.load(Ordering::Relaxed)
            + self.unparsable_bodies.load(Ordering::Relaxed)
            + self.unparsable_properties.load(Ordering::Relaxed)
            + self.unparsable_inner_documents.load(Ordering::Relaxed)
            + self.invalid_senders.load(Ordering::Relaxed)
            + self.invalid_texts.load(Ordering::Relaxed)
            + self.module_frames.load(Ordering::Relaxed)
    }
}

/// Distinct module class names the tally keeps apart.
const MAX_TRACKED_MODULE_CLASSES: usize = 32;

/// Module class names one tally line prints before collapsing the rest.
const MAX_MODULE_CLASSES_IN_SUMMARY: usize = 8;

/// How many leading plaintext bytes the opt-in trace records.
const INBOUND_TRACE_HEAD_BYTES: usize = 24;

/// The structural description of an inbound body that failed to parse.
///
/// The recorded head is **structure only**: its first bytes are two big-endian
/// dwords followed by the first counted length prefix, which is what tells the
/// modelled layout apart from a different body shape. Do not widen it into a
/// content dump: the same plaintext carries the message text and was produced
/// from the session key, so neither may reach a log.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InboundBodyTrace {
    plaintext_len: usize,
    head_hex: String,
    field: Option<ChatBodyField>,
}

impl InboundBodyTrace {
    fn new(plaintext: &[u8], error: &ReceiveChatError) -> Self {
        Self {
            plaintext_len: plaintext.len(),
            head_hex: head_hex(plaintext),
            field: attempted_body_field(error),
        }
    }
}

/// Formats the first [`INBOUND_TRACE_HEAD_BYTES`] bytes as lowercase hex.
fn head_hex(plaintext: &[u8]) -> String {
    HEXLOWER.encode(&plaintext[..plaintext.len().min(INBOUND_TRACE_HEAD_BYTES)])
}

/// The body field a parse failure had reached, when the error names one.
fn attempted_body_field(error: &ReceiveChatError) -> Option<ChatBodyField> {
    match error {
        ReceiveChatError::StringOddLength { field, .. }
        | ReceiveChatError::StringMissingNul { field }
        | ReceiveChatError::StringEmbeddedNul { field, .. }
        | ReceiveChatError::StringTooLong { field, .. } => Some(*field),
        _ => None,
    }
}

/// Where the class byte count starts in both inbound body shapes.
///
/// A chat body has an 8-byte prefix followed by `a7` and `a6`; a module body
/// has a 12-byte prefix followed by `a6`. In both shapes the class count lands
/// at offset 16, which is what lets one sniff cover both.
const CLASS_COUNT_OFFSET: usize = 16;

/// Largest class byte count the sniff converts to text.
///
/// The observed class names are at most 48 bytes; the cap bounds the transient
/// UTF-16 buffer even for a hostile frame.
const SNIFF_CLASS_MAX_BYTES: usize = 128;

/// The class family of an inbound module RPC reply.
const MODULE_CLASS_PREFIX: &str = "Tencent.RTX.";

/// Reads the protocol class name from a body that failed the chat parse.
///
/// Only a `Tencent.RTX.` class other than [`CHAT_CLASS`] is accepted: such a
/// frame is a module RPC reply, expected traffic on this command word. The
/// module layout's one-byte count excludes the terminator while the chat
/// layout's includes it, so a trailing NUL unit is trimmed before comparing.
/// Anything that cannot be read as a class yields `None`, and the caller keeps
/// the loud chat-failure warning.
///
/// The class name is a protocol constant, never a user string. No payload
/// byte, message text, key or digest is read here.
fn sniff_module_class(plaintext: &[u8]) -> Option<String> {
    let count = usize::from(*plaintext.get(CLASS_COUNT_OFFSET)?);
    if count == 0 || count % 2 != 0 || count > SNIFF_CLASS_MAX_BYTES {
        return None;
    }
    let start = CLASS_COUNT_OFFSET + 1;
    let bytes = plaintext.get(start..start.checked_add(count)?)?;
    let mut units = Vec::with_capacity(count / 2);
    for pair in bytes.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes(*pair));
    }
    let class = String::from_utf16(&units).ok()?;
    let class = class.trim_end_matches('\u{0}');
    if class == CHAT_CLASS || !class.starts_with(MODULE_CLASS_PREFIX) {
        return None;
    }
    Some(class.to_string())
}

/// How a body that failed `parse_inbound_chat_body` is accounted for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BodyParseFailure {
    /// A module RPC reply; `class` is its protocol class name.
    ModuleFrame { class: String },
    /// A chat-class body, or one whose class cannot be read: a real drop.
    ChatClass,
}

/// The shared state of the live gateway.
///
/// It is held behind an [`Arc`] so that the background tasks — the session
/// starter and the receive loop — can keep it alive without borrowing the
/// gateway itself.
struct Inner {
    store: Arc<dyn Store>,
    limits: LiveGatewayLimits,
    /// The one authoritative RTX upstream of this process.
    ///
    /// Every connection, reconnect and session match goes through it, so a
    /// persisted address row can never select another server.
    endpoint: RtxEndpoint,
    slots: Mutex<HashMap<String, Arc<AccountSlot>>>,
    next_key_seed: AtomicU32,
    next_send_id: AtomicU64,
    sink: std::sync::OnceLock<Arc<dyn InboundSink>>,
    skips: SkipCounters,
    /// The one running module probe, if any.
    ///
    /// The lock is a plain mutex and is never held across an await point: it
    /// guards a slot that is read and written in short, non-blocking sections,
    /// so the receive loop's tee can never wait on a probe's network window.
    probe: std::sync::Mutex<Option<ProbeCollector>>,
    /// The one running offline-message pull, if any.
    ///
    /// Like the probe slot it is a plain mutex held only for short sections;
    /// the receive loop tees a copy of the account's inbound frames into it.
    offline: std::sync::Mutex<Option<OfflineCollector>>,
    /// FIFO admission to that collector.
    ///
    /// A pull registers a ticket and waits until it is the front; later arrivals
    /// queue behind it, so a healthy waiter is never overtaken by a newer one.
    /// The queue length is bounded, and dropping the wait (cancellation) removes
    /// the ticket and wakes the next waiter.
    offline_admission: Arc<OfflineAdmission>,
    /// Runs image transfers and owns their admission queue.
    image_coord: Arc<ImageCoordinator>,
    /// Timings for offline pulls and their same-session continuations.
    offline_pull: OfflinePullTuning,
    /// One bounded delivery actor per account.
    ///
    /// A stalled sink for one account therefore only fills that account's
    /// queue; other accounts keep delivering. Each actor is supervised by the
    /// gateway lifetime (it holds only a weak gateway reference) and is removed
    /// when the account unbinds.
    inbound_deliveries: std::sync::Mutex<HashMap<String, AccountDeliveryActor>>,
    /// Pending delivery acknowledgements, one per accepted message.
    inbound_delivery_pending: Arc<AtomicUsize>,
    /// Live image descriptors kept across session replacement.
    live_attachments: std::sync::Mutex<HashMap<String, LiveAttachmentBacklog>>,
}

/// One account's delivery actor and the admission gate its receiver uses.
///
/// The actor is per-account and per-generation. It survives a reconnect of the
/// same binding (so queued deliveries are not lost) but is replaced, joined and
/// dropped when the account unbinds or rebinds (so a stale transfer key is never
/// sent on a new binding).
struct AccountDeliveryActor {
    admission: DeliveryAdmission,
    cancel: watch::Sender<bool>,
    join: JoinHandle<()>,
}

/// The receiver-side half of an account delivery actor.
///
/// Frames are read first and admitted after, so a control frame ahead of a full
/// queue is handled immediately. A chat frame is appended to the bounded queue;
/// when the queue is full the reader **waits** for room instead of dropping it
/// (bounded backpressure). Control frames that arrive after the blocked chat
/// therefore wait too — this design does not claim unlimited control progress
/// while storage is stalled.
#[derive(Clone)]
struct DeliveryAdmission {
    account: String,
    generation: u64,
    /// Set when this generation is retired. A blocked reader observes it and
    /// stops waiting instead of parking forever on a stopped worker's queue.
    retired: Arc<AtomicBool>,
    queue: Arc<std::sync::Mutex<VecDeque<InboundDeliveryJob>>>,
    /// Frames read but not admitted by a supervisor that stopped while the
    /// queue was full.
    ///
    /// This is the generation's handoff slot: the worker delivers it after the
    /// queue (its frames were read first), and a replacement reader of the
    /// same generation waits for it to drain before reading anything new, so
    /// a replacement preserves order without a detached task.
    carry: Arc<std::sync::Mutex<VecDeque<InboundDeliveryJob>>>,
    /// Wakes the delivery worker when a job is queued.
    work: Arc<tokio::sync::Notify>,
    /// Wakes a blocked reader when a queue slot frees.
    room: Arc<tokio::sync::Notify>,
    /// Wakes a reader waiting for the handoff carry to drain.
    carry_drained: Arc<tokio::sync::Notify>,
}

/// Result of one admission attempt.
enum AdmissionPush {
    /// The job is in this actor's bounded queue.
    Pushed,
    /// The queue is full; the caller keeps the job and waits for room.
    Full(Box<InboundDeliveryJob>),
    /// The job belongs to another account or generation. It must never enter
    /// this queue; the caller drops it with its transfer keys.
    Rejected(Box<InboundDeliveryJob>),
}

/// What one receive-loop run left behind.
struct ReadOutcome {
    /// The owner asked the loop to stop (unbind or replacement).
    cancelled: bool,
    /// Parsed chat frames not yet admitted, in read order.
    carry: Vec<InboundDeliveryJob>,
}

/// The result of asking for the connection's admission actor.
enum ReadAdmission {
    /// The actor for the connection's current generation.
    Ready(DeliveryAdmission),
    /// The same connection was adopted into a newer generation while the
    /// request ran; retry with that generation.
    Relabeled,
    /// The connection's generation is truly retired.
    Retired,
}

/// Why an admission attempt stopped.
enum AdmitOutcome {
    /// The frame is in the delivery queue.
    Admitted,
    /// The owner asked to stop; the frame is handed back so the supervisor can
    /// preserve it across a same-binding replacement.
    Cancelled(Box<InboundDeliveryJob>),
    /// The session ended before there was room; the frame must be carried.
    Dead(Box<InboundDeliveryJob>),
    /// The actor no longer serves this generation (it was retired). The frame
    /// is returned so a reader that was adopted into a newer generation can
    /// move it there; otherwise it is dropped, never queued or delivered.
    Retired(Box<InboundDeliveryJob>),
    /// A coordinated rebind adopted this connection into a newer generation.
    /// The frame is returned so the reader can retag it and admit it to the new
    /// generation's actor.
    Relabeled(Box<InboundDeliveryJob>),
}

/// One accepted inbound message owned by an account delivery worker.
struct InboundDeliveryJob {
    account: String,
    /// The slot generation the frame was accepted under.
    generation: u64,
    /// The configured host the frame was received from.
    host: String,
    message: InboundMessage,
    pending_attachments: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
    sink: Arc<dyn InboundSink>,
    _pending: PendingDelivery,
}

/// Identifier of one queued deferred transfer.
///
/// A chat message can be delivered more than once (the store's idempotency
/// returns the existing row, so the delivery actor sees it again), and each
/// delivery can queue another descriptor for the same `message_id`. The queue
/// id, not the message id, identifies the descriptor an attempt actually ran
/// on, so its retry counters cannot be applied to a different duplicate.
static NEXT_DEFERRED_QUEUE_ID: AtomicU64 = AtomicU64::new(1);

/// Counts an accepted delivery until its job is finished or dropped.
struct PendingDelivery {
    count: Arc<AtomicUsize>,
}

impl PendingDelivery {
    fn new(count: Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self { count }
    }
}

impl Drop for PendingDelivery {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
}

impl InboundDeliveryJob {
    fn new(
        account: String,
        generation: u64,
        host: String,
        message: InboundMessage,
        pending_attachments: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
        sink: Arc<dyn InboundSink>,
        pending: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            account,
            generation,
            host,
            message,
            pending_attachments,
            sink,
            _pending: PendingDelivery::new(pending),
        }
    }
}

/// How long the directory metadata reply may take.
///
/// The module window is a single reply, so the same bounded budget as a probe
/// applies; a reply that does not arrive is a timeout, not a hang.
pub const DIRECTORY_METADATA_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one directory transfer may take overall.
pub const DIRECTORY_TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);

///
/// Sessions are created lazily inside [`LegacyGateway::deliver`] — there is
/// no background task and no timer. The connection is driven by the legacy
/// server crate's client handshake state machine over the transport, using the
/// stored credential digests. No password is involved because none survives
/// the bind operation.
///
/// The session is keyed by the binding it was opened for: a re-bound account
/// never sends through the connection of its previous server or identity.
pub struct LiveLegacyGateway {
    inner: Arc<Inner>,
}

impl LiveLegacyGateway {
    /// Builds a live gateway over the durable store for one runtime endpoint.
    ///
    /// The endpoint is the only address this gateway ever resolves, connects
    /// to or matches a session against; a stored address row is never consulted
    /// for the target.
    pub fn with_endpoint(
        store: Arc<dyn Store>,
        limits: LiveGatewayLimits,
        endpoint: RtxEndpoint,
    ) -> Self {
        let image_coord = Arc::new(ImageCoordinator {
            store: Arc::clone(&store),
            connect_timeout: limits.connect_timeout,
            server_port: IMAGE_SERVER_PORT,
            offline_port: crate::offline_fetch::OFFLINE_SERVER_PORT,
            queue_timeout: IMAGE_QUEUE_TIMEOUT,
            body_timeout: OFFLINE_BODY_TIMEOUT,
        });
        Self {
            inner: Arc::new(Inner {
                store,
                limits,
                endpoint,
                slots: Mutex::new(HashMap::new()),
                next_key_seed: AtomicU32::new(0),
                next_send_id: AtomicU64::new(1),
                sink: std::sync::OnceLock::new(),
                skips: SkipCounters::default(),
                probe: std::sync::Mutex::new(None),
                offline: std::sync::Mutex::new(None),
                offline_admission: Arc::new(OfflineAdmission::new()),
                image_coord,
                offline_pull: OfflinePullTuning::default(),
                inbound_deliveries: std::sync::Mutex::new(HashMap::new()),
                inbound_delivery_pending: Arc::new(AtomicUsize::new(0)),
                live_attachments: std::sync::Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Returns the account's slot, creating it if this is the first use.
    async fn slot(&self, user_id: &str) -> Arc<AccountSlot> {
        self.inner.slot(user_id).await
    }
}

/// Poisons the transport if a frame write is cancelled before it completes.
///
/// A timeout can drop the write future between two `write_all` poll steps, which
/// leaves a partial frame on the wire. The next frame would then be read as the
/// tail of this one, so the session must not be reused: marking it dead makes
/// the supervisor close and reconnect instead. A write that runs to completion
/// calls [`Self::finish`] and leaves the session healthy.
struct FrameWriteGuard<'a> {
    session: &'a LiveSession,
    finished: bool,
}

impl<'a> FrameWriteGuard<'a> {
    fn new(session: &'a LiveSession) -> Self {
        Self {
            session,
            finished: false,
        }
    }

    fn finish(&mut self) {
        self.finished = true;
    }
}

impl Drop for FrameWriteGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            // Cancelled mid-write: the byte stream may hold a partial frame.
            self.session.mark_dead();
        }
    }
}

/// Writes one frame, but stops immediately when the session dies or the
/// operation's authorization is invalidated.
///
/// A plain `send_frame` can wait up to its write deadline on a backpressured
/// socket. If the session dies meanwhile (for example because the receive loop
/// failed), or a quiesce/rebind withdraws the authorization, the writer must
/// stop that write, poison the session and close the old socket before the
/// supervisor reconnects. The death signal is subscribed **before** the
/// liveness check, and the gate is a race-safe `watch`, so a race with either
/// is still observed. The write future is dropped mid-frame on either signal,
/// so a possibly partial frame is closed rather than reused.
async fn write_frame(
    session: &LiveSession,
    writer: &mut FramedWriter,
    frame: &[u8],
    gate: Option<&SessionGate>,
) -> Result<(), TransportError> {
    let mut guard = FrameWriteGuard::new(session);
    let mut death = session.death_watch();
    if !session.is_alive() {
        writer.close();
        return Err(TransportError::Closed);
    }
    if gate.is_some_and(|gate| !gate.is_current()) {
        // Already withdrawn before any byte was written: fail closed anyway.
        session.mark_dead();
        writer.close();
        return Err(TransportError::Closed);
    }
    let invalidated = async {
        match gate {
            Some(gate) => gate.invalidated().await,
            None => std::future::pending::<()>().await,
        }
    };
    let result = tokio::select! {
        biased;
        changed = death.changed() => {
            if changed.is_err() || *death.borrow() {
                writer.close();
                Err(TransportError::Closed)
            } else {
                writer.send_frame(frame).await
            }
        }
        _ = invalidated => {
            // The authorization was withdrawn while the frame may already be
            // partially on the wire: poison and close so it is never reused.
            writer.close();
            Err(TransportError::Closed)
        }
        result = writer.send_frame(frame) => result,
    };
    match result {
        Ok(()) => {
            guard.finish();
            Ok(())
        }
        Err(error) => {
            session.mark_dead();
            writer.close();
            Err(error)
        }
    }
}

/// The auth record's token and key-check value, when the session has one.
fn auth_snapshot(session: &LiveSession) -> Option<(Vec<u8>, [u8; 16])> {
    let guard = session
        .auth_record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .as_ref()
        .map(|record| (record.token.clone(), record.token_kcs))
}

/// How far a reply's server timestamp may trail the request start.
///
/// `a6` is the server's wall clock, so this tolerance covers ordinary clock
/// skew; anything older is treated as a reply to an earlier request.
pub const DIRECTORY_REPLY_MAX_AGE_SKEW_SECONDS: i64 = 300;

/// Which correlation check decided one parsed `VISITINFO` reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectoryReplyMatch {
    Matched,
    WrongAccount,
    StaleA6,
}

/// Classifies one parsed `VISITINFO` reply against the request this account sent.
///
/// The reply names the account it answers for, so a reply for a different
/// account is refused even when its module identity matches. The leading `u16`
/// of the body is unverified and nothing echoes the request, so the only other
/// discriminator the protocol carries is the wall-clock `a6`: a reply older than
/// the request window plus [`DIRECTORY_REPLY_MAX_AGE_SKEW_SECONDS`] is stale.
fn classify_directory_reply(
    reply: &modern_rtx_legacy_protocol::VisitInfoReply,
    account: &str,
    request_started_unix: i64,
) -> DirectoryReplyMatch {
    if reply.account != account {
        return DirectoryReplyMatch::WrongAccount;
    }
    if i64::from(reply.a6) < request_started_unix - DIRECTORY_REPLY_MAX_AGE_SKEW_SECONDS {
        return DirectoryReplyMatch::StaleA6;
    }
    DirectoryReplyMatch::Matched
}

/// Counts one `VISITINFO` reply window by outcome.
///
/// Every branch of the wait loop increments exactly one counter, so the
/// end-of-window summary separates "no frame arrived" from "a frame arrived but
/// was rejected, and at which stage". It keeps only counts, byte sizes and a
/// clamped clock skew — never a payload, class, account, GUID or document.
#[derive(Default)]
struct VisitInfoWaitTally {
    frames: u64,
    bytes: u64,
    not_c01: u64,
    decode_failed: u64,
    decrypt_failed: u64,
    parse_malformed: u64,
    parse_wrong_module: u64,
    parse_wrong_guid: u64,
    parse_wrong_command: u64,
    parse_refused: u64,
    parse_document: u64,
    wrong_account: u64,
    stale_a6: u64,
    matched: u64,
    skew_seconds: Option<i64>,
}

impl VisitInfoWaitTally {
    fn record_frame(&mut self, len: usize) {
        self.frames += 1;
        self.bytes += u64::try_from(len).unwrap_or(u64::MAX);
    }

    fn record_parse_failure(&mut self, error: VisitInfoError) {
        match error {
            VisitInfoError::WrongModule => self.parse_wrong_module += 1,
            VisitInfoError::WrongModuleGuid => self.parse_wrong_guid += 1,
            VisitInfoError::WrongCommand => self.parse_wrong_command += 1,
            VisitInfoError::Refused => self.parse_refused += 1,
            VisitInfoError::Missing(_)
            | VisitInfoError::Duplicate(_)
            | VisitInfoError::InvalidValue(_)
            | VisitInfoError::TooManyItems { .. }
            | VisitInfoError::UnexpectedRoot
            | VisitInfoError::UnexpectedElement
            | VisitInfoError::NestedItem
            | VisitInfoError::DtdForbidden => self.parse_document += 1,
            VisitInfoError::TooLarge { .. }
            | VisitInfoError::Encoding
            | VisitInfoError::Malformed => self.parse_malformed += 1,
        }
    }

    fn record_skew(&mut self, a6: u32, request_started_unix: i64) {
        let skew = i64::from(a6).saturating_sub(request_started_unix);
        self.skew_seconds = Some(skew.clamp(-86_400, 86_400));
    }

    fn log(&self, elapsed: std::time::Duration) {
        info!(
            frames = self.frames,
            bytes = self.bytes,
            not_c01 = self.not_c01,
            decode_failed = self.decode_failed,
            decrypt_failed = self.decrypt_failed,
            parse_malformed = self.parse_malformed,
            parse_wrong_module = self.parse_wrong_module,
            parse_wrong_guid = self.parse_wrong_guid,
            parse_wrong_command = self.parse_wrong_command,
            parse_refused = self.parse_refused,
            parse_document = self.parse_document,
            wrong_account = self.wrong_account,
            stale_a6 = self.stale_a6,
            matched = self.matched,
            skew_seconds = self.skew_seconds,
            elapsed_ms = elapsed.as_millis(),
            "legacy VISITINFO reply window closed"
        );
    }
}

/// Maps one info-fetch failure to the bounded directory code.
pub(crate) fn map_directory_fetch_error(
    error: crate::offline_fetch::OfflineFetchError,
) -> DirectorySyncError {
    use crate::offline_fetch::OfflineFetchError as Fetch;
    match error {
        Fetch::Transport(_) | Fetch::NoAddress | Fetch::Closed => DirectorySyncError::Transport,
        Fetch::Handshake(_) | Fetch::HandshakeStatus { .. } => DirectorySyncError::Protocol,
        Fetch::Frame(_)
        | Fetch::UnexpectedCommand { .. }
        | Fetch::Service(_)
        | Fetch::Refused { .. }
        | Fetch::FileTooLarge { .. }
        | Fetch::TooManyBlocks { .. }
        | Fetch::BlockIndex { .. }
        | Fetch::BlockLength { .. }
        | Fetch::SizeMismatch { .. }
        | Fetch::BlockStatus { .. } => DirectorySyncError::Protocol,
        Fetch::Inflate => DirectorySyncError::Container,
        Fetch::Utf16 | Fetch::Document => DirectorySyncError::Document,
    }
}

/// Maps one payload failure to the bounded directory code.
pub(crate) fn map_directory_payload_error(
    error: modern_rtx_legacy_protocol::DirectoryPayloadError,
) -> DirectorySyncError {
    use modern_rtx_legacy_protocol::DirectoryPayloadError as Payload;
    match error {
        Payload::Bqqzip(_) | Payload::PkzipUnsupported => DirectorySyncError::Container,
        Payload::Document(_) => DirectorySyncError::Document,
    }
}

/// The explicit inputs of one outbound message.
struct SendPlan<'a> {
    /// The sender's own RTX account name, in UTF-16 code units.
    own: &'a [u16],
    /// The peer's RTX account name, in UTF-16 code units.
    peer: &'a [u16],
    /// The message text, in UTF-16 code units.
    text: &'a [u16],
    /// The pre-formatted session-create date, in UTF-16 code units.
    create_date: &'a [u16],
    /// Unix seconds at send time.
    unix_seconds: u32,
    /// The opaque recipient bytes.
    opaque: &'a [u8],
    /// The 16 raw `im_message_id` bytes.
    message_id: &'a [u8],
    /// The outbound image descriptor, present only after a completed upload.
    image: Option<OutboundImage<'a>>,
    /// The outbound ordinary-file descriptor, present only after a completed
    /// upload.
    file: Option<OutboundFile<'a>>,
}

/// The process-wide `FSeq` allocator.
///
/// `FSeq` is `AllocSeq`, a module-global
/// monotonically increasing counter, not a per-session one. The initial value is
/// unobservable (the observed value is a small integer from a fresh process), so
/// this starts at `1`.
static NEXT_FSEQ: AtomicU32 = AtomicU32::new(1);

fn next_fseq() -> u32 {
    NEXT_FSEQ.fetch_add(1, Ordering::Relaxed)
}

/// `FSIP`: the decimal value of the little-endian image of the network-order
/// IPv4 address.
pub(crate) fn descriptor_fsip(address: SocketAddr) -> Option<u32> {
    match address.ip() {
        IpAddr::V4(v4) => Some(u32::from_le_bytes(v4.octets())),
        IpAddr::V6(_) => None,
    }
}

/// `FSP`: the decimal value of the little-endian image of the network-order
/// port (`8003` renders as `17183`).
pub(crate) fn descriptor_fsp(port: u16) -> u16 {
    u16::from_le_bytes(port.to_be_bytes())
}

/// Typed failure of one connection attempt.
///
/// No variant carries credential, key or other secret material: the transport
/// and handshake error types are payload-free by their own contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectFailure {
    /// The transport rejected a step: a deadline, a budget or I/O.
    Transport(TransportError),
    /// The peer closed before the handshake completed.
    Closed,
    /// The LOGIN handshake state machine rejected a step.
    Handshake(ClientError),
    /// The server accepted the prelogin request and then ended the connection
    /// without answering the login request.
    ///
    /// The legacy protocol has no error frame for a refused login: a server
    /// that rejects the credentials simply drops the connection after the
    /// prelogin exchange. That is the only evidence of a rejected sign-in this
    /// client can observe, and it is kept apart from a connection that never
    /// got that far.
    LoginRefused,
    /// No address could be tried at all.
    NoAddress,
}

impl core::fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "transport: {error}"),
            Self::Closed => f.write_str("peer closed before the handshake completed"),
            Self::Handshake(error) => write!(f, "login handshake: {error}"),
            Self::LoginRefused => {
                f.write_str("the server ended the connection after the prelogin exchange")
            }
            Self::NoAddress => f.write_str("no address could be tried"),
        }
    }
}

impl std::error::Error for ConnectFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::Closed | Self::LoginRefused | Self::NoAddress => None,
        }
    }
}

/// Why a configured host could not be turned into a socket address.
///
/// The variants carry no host name: the configured host is user input and
/// does not belong in a log line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolveFailure {
    /// The system resolver failed.
    Lookup(String),
    /// The resolver did not answer before the deadline.
    Timeout,
    /// The host resolved to no address.
    NoAddress,
}

impl core::fmt::Display for ResolveFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Lookup(error) => write!(f, "the host could not be resolved: {error}"),
            Self::Timeout => f.write_str("the host could not be resolved before the deadline"),
            Self::NoAddress => f.write_str("the host resolved to no address"),
        }
    }
}

impl std::error::Error for ResolveFailure {}

/// Builds the fresh entropy a level-2 protected body needs.
///
/// The protection wrapper wants exactly `padding + 3` bytes: one count byte,
/// the padding bytes and two salt bytes. The bytes come from the operating
/// system's CSPRNG through a UUID v4; the receiver ignores all of them except
/// the low three bits of the count byte, but a live sender must not repeat a
/// fixed value.
/// Eight fresh random bytes for an `enc2` prefix.
fn prefix8() -> [u8; 8] {
    let mut prefix = [0_u8; 8];
    prefix.copy_from_slice(&Uuid::new_v4().as_bytes()[..8]);
    prefix
}

/// Resolves a configured host and port under one connect deadline.
async fn resolve_host(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, ResolveFailure> {
    let literal = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    let literal = literal.unwrap_or(host);
    if let Ok(ip) = literal.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let lookup = tokio::net::lookup_host((host, port));
    let addresses = match tokio::time::timeout(timeout, lookup).await {
        Ok(Ok(addresses)) => addresses.collect::<Vec<_>>(),
        Ok(Err(error)) => return Err(ResolveFailure::Lookup(error.to_string())),
        Err(_elapsed) => return Err(ResolveFailure::Timeout),
    };
    if addresses.is_empty() {
        return Err(ResolveFailure::NoAddress);
    }
    Ok(addresses)
}

fn entropy_for(plaintext_len: usize) -> Result<Vec<u8>, ChatMessageError> {
    let total = envelope_len(plaintext_len).ok_or(ChatMessageError::LengthOverflow)?;
    let padding = total
        .checked_sub(plaintext_len)
        .and_then(|value| value.checked_sub(10))
        .ok_or(ChatMessageError::LengthOverflow)?;
    let len = padding
        .checked_add(3)
        .ok_or(ChatMessageError::LengthOverflow)?;
    let random = Uuid::new_v4();
    let bytes = random.as_bytes();
    if bytes.len() < len {
        return Err(ChatMessageError::LengthOverflow);
    }
    Ok(bytes[..len].to_vec())
}

/// Builds the braced session GUID used as the `Key` property.
///
/// The native client's generator was not located, so this is a fresh UUID v4
/// in the observed `{8-4-4-4-12}` shape. It is a per-session identifier, not
/// a credential, and it is never logged.
fn session_guid_units() -> Vec<u16> {
    format!("{{{}}}", Uuid::new_v4()).encode_utf16().collect()
}

/// Allocates a process-unique identity for one live session.
///
/// A deferred live image uses it to tell a repeated failure on the same
/// connection from a failure on a replacement, without retaining the session
/// (or its token) itself.
fn next_session_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Formats the session-create date the way the captured prelude carried it.
///
/// The native formatter's locale and time zone are **unverified**; this writes
/// the observed `M/D/YYYY h:mm:ss AM/PM` shape in UTC.
pub(crate) fn format_create_date(now: OffsetDateTime) -> String {
    let hour = now.hour();
    let hour12 = match hour % 12 {
        0 => 12,
        other => other,
    };
    format!(
        "{}/{}/{} {}:{:02}:{:02} {}",
        u8::from(now.month()),
        now.day(),
        now.year(),
        hour12,
        now.minute(),
        now.second(),
        if hour < 12 { "AM" } else { "PM" }
    )
}

/// Whether the class field of an inbound body names the IM class.
fn is_chat_class(class: &[u16]) -> bool {
    class.iter().copied().eq(CHAT_CLASS.encode_utf16())
}

/// Matches one reply frame to the pending slot of the frame it answers.
///
/// The match is by the **exact** sequence of the frame. A reply that matches
/// no slot is dropped: it may be the late answer of a send that already
/// timed out, and handing it to another send would report an outcome for a
/// frame the server never judged.
fn route_reply_to_pending(
    pending: &mut Vec<PendingReply>,
    bytes: &[u8],
    max_frame_total: u16,
) -> Option<PendingReply> {
    let sequence = decode(bytes, max_frame_total)
        .ok()
        .map(|frame| frame.header.sequence)?;
    let index = pending
        .iter()
        .position(|entry| entry.sequence == sequence)?;
    Some(pending.remove(index))
}

#[async_trait]
impl LegacyGateway for LiveLegacyGateway {
    async fn deliver(&self, sender_id: &str, delivery: &LegacyDelivery<'_>) -> GatewayOutcome {
        self.deliver_gated(sender_id, delivery, SessionGate::new(|| true))
            .await
    }

    async fn deliver_gated(
        &self,
        sender_id: &str,
        delivery: &LegacyDelivery<'_>,
        gate: SessionGate,
    ) -> GatewayOutcome {
        if let Err(error) = validate_recipient_name(delivery.recipient) {
            warn!(error = %error, "legacy gateway rejected the recipient name");
            // The name cannot be addressed on the legacy wire: the message
            // was never handed to the gateway. `not_encodable` says exactly
            // that, while `unavailable` would claim the account has no
            // gateway at all.
            return GatewayOutcome::NotEncodable;
        }

        let session = match self.inner.ensure_session_for_send(sender_id, &gate).await {
            Ok(session) => session,
            Err(outcome) => return outcome,
        };
        // Re-check immediately before use: a quiesce that ran after the session
        // was installed (or reused) must still fail this send closed.
        if !gate.is_current() {
            return GatewayOutcome::Unavailable;
        }
        let own_account = session.account.clone();
        self.inner
            .send_message(&session, &own_account, delivery, &gate)
            .await
    }

    async fn is_connected(&self, user_id: &str) -> bool {
        let slot = self.slot(user_id).await;
        let state = slot.state.lock().await;
        state
            .session
            .as_ref()
            .is_some_and(|session| session.is_alive())
    }

    /// Whether the module-probe route is enabled for this gateway.
    fn module_probe_enabled(&self) -> bool {
        self.inner.limits.module_probe
    }

    /// The accounts that currently hold a live legacy session.
    async fn live_session_accounts(&self) -> Vec<String> {
        self.inner.live_session_accounts().await
    }

    /// Runs one module-RPC probe on the account's live session.
    async fn probe_module(
        &self,
        user_id: &str,
        request: ModuleProbeRequest,
    ) -> Result<ModuleProbeResponse, ModuleProbeError> {
        self.inner.probe_module(user_id, request).await
    }

    /// Re-sends the `0x0803` auth-record request on the live session.
    async fn probe_auth_record(
        &self,
        user_id: &str,
        word: Option<u32>,
        timeout: Duration,
    ) -> Result<AuthRecordFetch, ModuleProbeError> {
        let session = self
            .inner
            .live_session(user_id)
            .await
            .ok_or(ModuleProbeError::NoSession)?;
        self.inner
            .request_auth_record(&session, word, timeout)
            .await
    }

    /// Downloads and parses the account's RTX directory.
    async fn directory_download(
        &self,
        user_id: &str,
    ) -> Result<DirectoryDownload, DirectorySyncError> {
        self.inner.directory_download(user_id).await
    }

    /// Establishes the account's live session and reports the typed result.
    ///
    /// The session lock is taken for the whole attempt, exactly like a send:
    /// a concurrent background receiver either establishes the session first
    /// (and this call reuses it) or waits for this one.
    async fn sign_in(&self, user_id: &str) -> LoginOutcome {
        let slot = self.slot(user_id).await;
        let _connect = slot.connect.lock().await;
        match self.inner.session_for(user_id, &slot, true, None).await {
            Ok(_) => LoginOutcome::Connected,
            Err(SessionFailure::Rejected) => LoginOutcome::Rejected,
            Err(SessionFailure::Unreachable) => LoginOutcome::Unreachable,
            Err(SessionFailure::Unavailable) => LoginOutcome::Unavailable,
        }
    }

    async fn disconnect(&self, user_id: &str) {
        let slot = self.slot(user_id).await;
        // The supervisor is taken out of the slot first and stopped outside
        // every lock: the loop takes no lock on its way out, so the two cannot
        // deadlock. The generation is bumped so a connection attempt that is
        // already running cannot install a session afterwards.
        let (runner, closing, retiring) = {
            let mut state = slot.state.lock().await;
            let retiring = state.generation;
            state.generation = state.generation.wrapping_add(1);
            (state.runner.take(), state.session.take(), retiring)
        };
        if let Some(session) = closing {
            // Logout must stop image transfers too: they hold the session's
            // token and keys, and a stalled 8003 connection would otherwise
            // outlive the account's session.
            session.mark_dead();
        }
        if let Some(runner) = runner {
            runner.stop(Duration::from_secs(2)).await;
        }
        // An unbind retires exactly the generation it is closing: a newer actor
        // or backlog that raced in must be left alone.
        self.inner.remove_inbound_delivery(user_id, retiring).await;
    }

    async fn disconnect_stale(&self, user_id: &str) {
        // A completed bind write always retires the previous generation. When
        // the stored binding is gone this is an unbind, which also closes every
        // session.
        if self
            .inner
            .store
            .legacy_config(user_id)
            .await
            .ok()
            .flatten()
            .is_none()
        {
            self.disconnect(user_id).await;
            return;
        }
        self.inner.rebind_binding(user_id).await;
    }

    fn start_receiving(&self, user_id: &str) {
        self.start_receiving_gated(user_id, ReceiveGate::new(|| true));
    }

    fn start_receiving_gated(&self, user_id: &str, gate: ReceiveGate) {
        let inner = Arc::clone(&self.inner);
        let user_id = user_id.to_string();
        tokio::spawn(async move {
            // The gate stays owned by this task until the start finishes, so a
            // later quiesce that invalidates it is visible before the session
            // is installed, and the coordinator learns when this start ended.
            if let Err(outcome) = inner.ensure_session_gated(&user_id, &gate).await {
                warn!(
                    account = %user_id,
                    outcome = ?outcome,
                    "legacy receiver could not establish a session"
                );
            }
        });
    }

    fn attach_inbound_sink(&self, sink: Arc<dyn InboundSink>) {
        let _ = self.inner.sink.set(sink);
    }
}

#[cfg(test)]
mod tests;
