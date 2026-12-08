//! Compile-time legacy gateway boundary.
//!
//! [`LegacyGateway`] is the seam between message acceptance and the legacy
//! RTX network. [`SimulatedGateway`] is a compiled mock that fabricates
//! receipts; [`UnavailableGateway`] fails closed; [`LiveLegacyGateway`] holds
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

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use modern_rtx_legacy_protocol::attachment::{AttachmentKind, MAX_FILE_BYTES, validate_basename};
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
use modern_rtx_legacy_protocol::image_fragment::ImageFragmentLimits;
use modern_rtx_legacy_protocol::info_server::auth_record::{
    AUTH_RECORD_COMMAND, AuthRecord, build_auth_record_request_frame_from_plaintext,
    decrypt_auth_record,
};
use modern_rtx_legacy_protocol::message_c00::{MESSAGE_C00_COMMAND, MessageC00Header};
use modern_rtx_legacy_protocol::offline_record::{
    MAX_OFFLINE_FIELD_BYTES, MAX_OFFLINE_RECORD_BYTES, OFFMSG_COUNT_COMMAND, OFFMSG_INDEX_COMMAND,
    OFFMSG_MODULE_CLASS, OfflineRecordLimits, parse_offline_record, scan_offline_count,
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
    MODULE_REPLY_MAX_PREVIEW_BYTES, MODULE_REPLY_MIN_PREVIEW_BYTES, MODULE_REPLY_PREVIEW_BYTES,
    ModuleCommandError, ModuleItemError, ModuleRequestFields, ModuleRequestItem,
    ReceiverTokenError, build_module_request_body, build_module_request_frame, observed_recip_byte,
    payload_contains_text, summarize_module_reply, validate_module_command,
    validate_receiver_token,
};
use modern_rtx_legacy_server::session::{CounterByteSource, MessageKey};
use modern_rtx_legacy_transport::{
    FramedReader, FramedTcp, FramedWriter, TransportConfig, TransportError,
};
use modern_rtx_protocol::{
    GatewayOutcome, ModuleProbeReply, ModuleProbeRequest, ModuleProbeResponse, ModuleProbeSent,
    ModuleProbeStatusReply,
};
use time::OffsetDateTime;
use tokio::sync::{Mutex, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

use crate::attachment_fetch::{
    AttachmentFetchError, AttachmentFetchParams, fetch_attachment, fetch_image,
};
use crate::attachment_send::{
    AttachmentSendError, AttachmentSendParams, MAX_IPV4_ADDRESS_TEXT_UNITS, SentAttachment,
    max_upload_sent_bytes, max_upload_sent_frames, send_attachment,
};
use crate::rtx_endpoint::RtxEndpoint;
use crate::store::{LegacyBinding, LegacyConfig, Store};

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

/// Fail-closed gateway used to exercise the unavailable outcome.
pub struct UnavailableGateway;

#[async_trait]
impl LegacyGateway for UnavailableGateway {
    async fn deliver(&self, _sender_id: &str, _delivery: &LegacyDelivery<'_>) -> GatewayOutcome {
        GatewayOutcome::Unavailable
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

/// The message both "no live session" answers carry.
///
/// The probe token resolves a caller from the live sessions, so it answers
/// with the same message as a probe without a session.
pub const MODULE_PROBE_NO_SESSION_MESSAGE: &str =
    "the account must be signed in with a live RTX session before a module probe can run";

/// The default heartbeat cadence.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// The default window of one offline-message pull.
pub const DEFAULT_OFFLINE_PULL_TIMEOUT: Duration = Duration::from_secs(4);

/// The module's server-side GUID, the receiver token every offline query uses.
///
/// It was observed on the wire; nothing derives it.
pub const OFFMSG_MODULE_GUID: &str = "{4708038A-6184-4446-BCE9-BB1AD83D9329}";

/// How many fetched records one pull accepts, however large the count is.
const MAX_OFFLINE_PULL_RECORDS: usize = 256;

/// How many replayed records one pull may read on top of its distinct budget.
///
/// The server's count can include a record it then hands out twice; such a
/// replay must not consume the distinct-record budget, but it must not let the
/// read run unbounded either.
const MAX_OFFLINE_PULL_DUPLICATES: usize = 64;

/// How long a pull waits for the batch it admitted to report.
///
/// Covers the batch's queue wait plus its bounded download and body attempts; a
/// session that ends earlier cancels the batch and the wait ends with it. A
/// batch that outlives this bound is **cancelled and joined** — its running
/// bodies are dropped (sockets closed), its queue entry and reservations are
/// released — before the pull reports the batch incomplete. No body can store or
/// announce an image after that join.
const OFFLINE_BATCH_REPORT_TIMEOUT: Duration = Duration::from_secs(600);

/// How many frames one pull buffers before the receive loop drops them.
const OFFLINE_PULL_CHANNEL_CAPACITY: usize = 256;

/// How many accepted inbound deliveries may wait for the store/announcer.
///
/// The queue is independent of any session: a dead session's accepted messages
/// are still stored and announced, and it survives reconnects. Frames are read
/// before they are admitted, so a control frame ahead of a full queue is
/// handled immediately. A chat frame that finds the queue full is held (bounded
/// backpressure) rather than dropped; reading stops until room frees.
const MAX_PENDING_INBOUND_DELIVERIES: usize = 64;

/// Deferred live images kept for one account across session replacement.
const MAX_DEFERRED_LIVE_ATTACHMENTS: usize = 8;
/// Total declared bytes of deferred live images kept for one account.
const MAX_DEFERRED_LIVE_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;
/// How many *distinct* sessions a deferred live image may be tried on before it
/// is abandoned with a warning.
///
/// A repeated failure on the same session is counted separately: it does not
/// consume the replacement budget, but it is still bounded so one session that
/// keeps failing cannot retry forever.
const MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS: u32 = 3;
/// How many times a deferred live image may fail on the *same* session before
/// it stops retrying it and waits for a replacement.
const MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES: u32 = 3;
/// How long a deferred live image may wait for a usable replacement session.
const LIVE_ATTACHMENT_DEFER_LIFETIME: Duration = Duration::from_secs(10 * 60);
/// Backoff between attempts when no authenticated replacement session exists.
const LIVE_ATTACHMENT_RETRY_BACKOFF: Duration = Duration::from_millis(200);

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

/// Largest per-fragment payload a 0x0005 body may carry.
const MAX_IMAGE_FRAGMENT_PAYLOAD: usize = 4096;

/// How many image transfers one session may run at once.
pub const MAX_ATTACHMENT_TASKS_PER_SESSION: usize = 2;

/// How many image transfers one session may hold waiting for a slot or for
/// the auth record that authorises the 8003 handshake.
pub const MAX_ATTACHMENT_QUEUE_PER_SESSION: usize = 8;

/// Aggregate declared image bytes one session may hold in flight or queued.
pub const MAX_ATTACHMENT_BYTES_PER_SESSION: usize = 128 * 1024 * 1024;

/// How long a queued transfer may wait before it is dropped.
const IMAGE_QUEUE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long an offline batch may wait for a free queue slot.
///
/// Backpressure, not loss: the batch waits for room instead of dropping an
/// accepted pull. A session that is torn down ends the wait immediately. The
/// budget only stops a pathological session from pinning a dispatch loop
/// forever; when it expires the batch is reported incomplete and the next
/// reconnect retries it.
const OFFLINE_QUEUE_WAIT: Duration = Duration::from_secs(300);

/// How often a waiting offline batch rechecks the queue.
const OFFLINE_QUEUE_POLL: Duration = Duration::from_millis(25);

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

/// Bounded set of images whose `attachment_ready` announcement was delivered.
#[derive(Default)]
struct AnnouncedAttachments {
    ids: HashSet<String>,
    order: VecDeque<String>,
}

/// How many announced image ids one session remembers before the oldest are
/// forgotten. Forgetting only causes a redundant (idempotent) re-announcement.
const MAX_ANNOUNCED_ATTACHMENTS: usize = 4096;

impl AnnouncedAttachments {
    fn contains(&self, message_id: &str) -> bool {
        self.ids.contains(message_id)
    }

    fn record(&mut self, message_id: &str) {
        if !self.ids.insert(message_id.to_string()) {
            return;
        }
        self.order.push_back(message_id.to_string());
        if self.order.len() > MAX_ANNOUNCED_ATTACHMENTS
            && let Some(oldest) = self.order.pop_front()
        {
            self.ids.remove(&oldest);
        }
    }
}

/// One inbound transfer waiting to run.
///
/// It holds the per-transfer `KEY`, so the type has no `Debug`: the lock is
/// short-lived and the entries are dropped on cancellation.
struct QueuedAttachment {
    account: String,
    message_id: String,
    sink: Arc<dyn InboundSink>,
    declared_bytes: usize,
    queued_at: tokio::time::Instant,
    origin: QueueOrigin,
    /// Where an offline batch reports to the pull that queued it.
    ///
    /// Only the batch entry carries one; a live descriptor has no reporter. A
    /// dropped entry drops the sender, so the pull sees a failure instead of a
    /// silent loss.
    completion: Option<oneshot::Sender<OfflineBatchReport>>,
    /// The batch this entry belongs to, so cancellation can find it in the
    /// queue and join the task that is already running it.
    batch: Option<Arc<OfflineBatch>>,
    /// How many times a queued offline batch already outlived its lifetime.
    ///
    /// Queue expiry retries a missing-auth batch a bounded number of times while
    /// the session stays connected, so a late auth record still starts it.
    queue_attempts: u32,
    kind: QueuedKind,
}

/// Why an entry is queued.
///
/// A live descriptor may be dropped once it waited too long: the server sends
/// the same message again on the next connect. Accepted offline work has a
/// **bounded** lifetime instead ([`OFFLINE_QUEUE_LIFETIME_FACTOR`] live
/// timeouts, retried [`MAX_OFFLINE_QUEUE_ATTEMPTS`] times): it is either
/// processed, or removed with an explicit failure report. A late auth record can
/// start a retried entry, but never resurrect a removed one. The queue and byte
/// budgets still bound how many can wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueOrigin {
    /// A live chat descriptor.
    ///
    /// The production live path now uses the account's deferred image backlog;
    /// this variant remains for the queue's own transfer fixtures and for the
    /// queue-expiry contract the offline tests exercise.
    #[cfg_attr(not(test), allow(dead_code))]
    Live,
    /// Work derived from an accepted offline pull.
    Offline,
}

/// What a queued entry must do.
enum QueuedKind {
    /// Live chat descriptors: fetch each over 8003.
    #[cfg_attr(not(test), allow(dead_code))]
    Live(Vec<(Vec<u16>, AttachmentTransferMetadata)>),
    /// Offline placeholders: retrieve the 8015 index/file, then fetch the
    /// descriptors of the matching records.
    Offline {
        expectations: Vec<OfflineExpectation>,
    },
}

/// What one attempt of an offline batch produced.
///
/// A download failure is `Transient`: nothing was fetched, so a retry is safe. A
/// per-slice problem is a permanent `refused` record. A body that was fetched but
/// did not reach the store is returned in `failed`, so only those expectations
/// are retried.
#[derive(Debug)]
enum OfflineAttempt {
    /// The index and file were read. `refused` records could not be matched or
    /// had no usable image descriptor; `failed` bodies did not persist. The
    /// batch's `stored` counter records the bodies this attempt did persist.
    Done {
        refused: usize,
        failed: Vec<OfflineExpectation>,
    },
    /// The index or file could not be obtained; nothing was queued.
    Transient,
    /// The session ended or the queue never made room.
    Aborted,
}

/// How often one offline batch is attempted before it reports failure.
const MAX_OFFLINE_BATCH_ATTEMPTS: u32 = 3;

/// How long to wait between two attempts of one offline batch.
const OFFLINE_BATCH_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// How long to wait between two attempts to retrieve one body.
const OFFLINE_BODY_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// How many times a stored image's refresh announcement is retried in place.
///
/// The bytes are already stored, so a retry only re-reads the row and
/// re-publishes the event; it never downloads or stores the image again.
const MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS: u32 = 3;

/// Backoff between those announcement retries.
const IMAGE_ANNOUNCE_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// How long one batch waits for all of its bodies to persist.
///
/// A body is one 8003 transfer with bounded transport timeouts (120 s); a body
/// that outlives this bound is dropped (closing its socket) and its expectation
/// is retried. This only bounds a pathological session.
const OFFLINE_BODY_TIMEOUT: Duration = Duration::from_secs(600);

/// How many times a live queue timeout an accepted offline entry may wait.
///
/// An offline entry that never leaves the queue (no auth record, or both
/// transfer slots stalled) is retried after this factor, up to
/// [`MAX_OFFLINE_QUEUE_ATTEMPTS`] times, so a late auth record still starts it.
/// Once the attempts are spent its reservation is released and its batch
/// reports `Failed`; a later auth record therefore cannot resurrect it.
const OFFLINE_QUEUE_LIFETIME_FACTOR: u32 = 4;

/// How often a missing-auth offline batch may be retried after its queue
/// lifetime expired.
///
/// The retry keeps the same reservation and completion channel: only the clock
/// restarts. It is bounded so a session that is connected but never receives an
/// auth record cannot hold a queue slot forever.
const MAX_OFFLINE_QUEUE_ATTEMPTS: u32 = 3;

/// Whether one queued body stored its image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyOutcome {
    /// The image was fetched and written to the store.
    Stored,
    /// The fetch or the store failed.
    Failed,
}

/// What one detached offline batch reports to the pull that queued it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfflineBatchReport {
    /// Every matched body was fetched **and** persisted.
    ///
    /// `refused` counts records the index could not match unambiguously (or at
    /// all): choosing one would be a guess, and retrying cannot change a
    /// permanent refusal.
    Done { refused: usize, stored: usize },
    /// A body or a download survived the bounded retries, the batch lifetime
    /// expired, or the session ended. `stored` is how many bodies this batch did
    /// persist before it stopped. The pull must not claim success.
    Failed { stored: usize },
}

/// Cancellation and termination of one offline batch.
///
/// The pull holds one of these, so a batch that outlives its report budget is
/// not merely abandoned: the pull cancels it and waits until the task that runs
/// it has released its slot and its reservation. A batch never spawns detached
/// body tasks, so cancelling the one runner also cancels every body it is
/// fetching and closes their sockets.
struct OfflineBatch {
    cancel: watch::Sender<bool>,
    state: std::sync::Mutex<BatchState>,
    /// Bodies this batch newly persisted, including ones stored by a future the
    /// batch dropped when it was cancelled.
    ///
    /// The counter lives on the batch, not in a transfer future, so a cancelled
    /// body cannot hide the progress it already made: the pull reads this to
    /// distinguish a progress-making continuation from a no-progress retry.
    stored: AtomicUsize,
    /// Wakes a joiner when a running task finishes.
    finished: tokio::sync::Notify,
}

#[derive(Default)]
struct BatchState {
    cancelled: bool,
    /// Runs that own a dequeued entry and have not finished.
    ///
    /// It is incremented **under the queue lock** as soon as an entry of this
    /// batch leaves the queue, so a concurrent `cancel` + `join` cannot observe
    /// zero while a dequeued entry still holds a reservation. The runner (or the
    /// rejected-admission path) decrements it only after the reservation and the
    /// slot are released.
    scheduled: usize,
}

impl OfflineBatch {
    fn new() -> Self {
        Self {
            cancel: watch::channel(false).0,
            state: std::sync::Mutex::new(BatchState::default()),
            stored: AtomicUsize::new(0),
            finished: tokio::sync::Notify::new(),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cancelled
    }

    /// A receiver body transfers watch so they stop when the batch is cancelled.
    fn receiver(&self) -> watch::Receiver<bool> {
        self.cancel.subscribe()
    }

    /// Declares that one entry of this batch was taken out of the queue.
    ///
    /// The caller must call [`Self::finish_run`] once after it has released the
    /// entry's reservation and slot, whether it started a runner or dropped the
    /// entry because the batch was cancelled.
    fn note_dequeued(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.scheduled += 1;
    }

    /// Whether the batch may still start a dequeued entry.
    fn admit(&self) -> bool {
        !self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cancelled
    }

    /// Marks one dequeued entry fully released and wakes the joiner.
    fn finish_run(&self) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.scheduled = state.scheduled.saturating_sub(1);
        }
        self.finished.notify_one();
    }

    /// Tells the batch and every body it runs to stop.
    ///
    /// `send_replace` retains the value even when no task has subscribed yet, so
    /// a cancellation that lands between the dequeue and the runner's first poll
    /// is not lost: the runner sees it when it subscribes.
    fn cancel(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.cancelled = true;
        drop(state);
        self.cancel.send_replace(true);
    }

    /// Waits until every dequeued entry of this batch has released its work.
    ///
    /// Together with [`Self::cancel`] this is the join that keeps a timed-out
    /// pull honest: when it returns, every runner has released its transfer slot
    /// and its queue reservation, and no body can still reach the store.
    async fn join(&self) {
        loop {
            let notified = self.finished.notified();
            if self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .scheduled
                == 0
            {
                return;
            }
            notified.await;
        }
    }
}

/// A reserved transfer slot that is released when the body future is dropped.
///
/// An offline body may be cancelled at any await point; the guard makes an
/// aborted future unable to leak one of the session's two slots or its share of
/// the per-session byte budget.
struct ImageSlotGuard {
    session: Arc<LiveSession>,
    coordinator: Arc<ImageCoordinator>,
    reserved_bytes: usize,
}

impl Drop for ImageSlotGuard {
    fn drop(&mut self) {
        self.session
            .attachment_active
            .fetch_sub(1, Ordering::AcqRel);
        {
            let mut queue = self
                .session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.reserved_bytes = queue.reserved_bytes.saturating_sub(self.reserved_bytes);
        }
        self.coordinator.start_ready(&self.session);
    }
}

/// Cancels the batch it owns when the pull is dropped.
///
/// A pull future can be dropped when its session is cancelled, so it cannot
/// always await the join. The lease still signals cancellation synchronously so
/// the running batch stops and cleans up instead of storing an image after the
/// pull is gone. The normal path disarms it and joins explicitly.
struct BatchLease {
    coordinator: Arc<ImageCoordinator>,
    session: Arc<LiveSession>,
    batch: Arc<OfflineBatch>,
    armed: bool,
}

impl BatchLease {
    fn new(
        coordinator: &Arc<ImageCoordinator>,
        session: &Arc<LiveSession>,
        batch: &Arc<OfflineBatch>,
    ) -> Self {
        Self {
            coordinator: Arc::clone(coordinator),
            session: Arc::clone(session),
            batch: Arc::clone(batch),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BatchLease {
    fn drop(&mut self) {
        if self.armed {
            self.coordinator
                .cancel_offline_batch_now(&self.session, &self.batch);
        }
    }
}

/// One pull's record phase result.
struct OfflineRecordBatch {
    count: u32,
    delivered: usize,
    duplicates: usize,
    expectations: Vec<OfflineExpectation>,
}

/// One offline record that needs its body retrieved.
///
/// The 8015 index is matched on the fields both channels carry: `MsgID` (the
/// shared thread id), the trailing `CreateTime`, and — only to narrow a still
/// ambiguous set — the title, the sender and the receiver list. A record whose
/// index entries stay ambiguous is skipped rather than guessed.
#[derive(Debug, Clone)]
struct OfflineExpectation {
    /// The port-8000 record's `MsgID`.
    offline_msg_id: String,
    /// The port-8000 record's trailing `CreateTime`, when it carried one.
    create_time: Option<u32>,
    /// The record's title.
    title: String,
    /// The peer's RTX account name.
    sender: String,
    /// The record's whole receiver list.
    receivers: String,
    /// The row the record was stored as, so the fetched image attaches to it.
    stored_message_id: String,
}

impl OfflineExpectation {
    /// Borrows the fields the index matcher joins on.
    fn match_key(&self) -> modern_rtx_legacy_protocol::offline_correlation::OfflineMatchKey<'_> {
        modern_rtx_legacy_protocol::offline_correlation::OfflineMatchKey {
            msg_id: &self.offline_msg_id,
            create_time: self.create_time,
            title: &self.title,
            sender: &self.sender,
            receivers: &self.receivers,
        }
    }
}

/// One matched record whose image still has to be fetched over 8003.
struct OfflineBodyTask {
    expectation: OfflineExpectation,
    transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
}

/// Tracks the record identities one pull has already accepted.
///
/// The server's count may include a record it then hands out twice; a replay is
/// the same message, so it neither consumes the distinct-record budget nor
/// produces a second body expectation.
#[derive(Debug, Default)]
struct OfflinePullIdentities {
    seen: std::collections::BTreeSet<(String, Option<u32>, String)>,
    duplicates: usize,
}

impl OfflinePullIdentities {
    /// Whether this pull already stored the record.
    fn contains(&self, msg_id: &str, create_time: Option<u32>, title: &str) -> bool {
        self.seen
            .contains(&(msg_id.to_string(), create_time, title.to_string()))
    }

    /// Marks a record this pull stored.
    ///
    /// It is called **after** the store accepted the row, so a record whose
    /// first store failed is still eligible when the server replays it later in
    /// the same pull.
    fn record(&mut self, msg_id: &str, create_time: Option<u32>, title: &str) {
        self.seen
            .insert((msg_id.to_string(), create_time, title.to_string()));
    }

    /// Counts one replayed record that was not stored again.
    fn duplicate(&mut self) {
        self.duplicates += 1;
    }
}

/// Bounded per-session image backlog.
struct AttachmentQueue {
    items: VecDeque<QueuedAttachment>,
    reserved_bytes: usize,
}

impl AttachmentQueue {
    fn new() -> Self {
        Self {
            items: VecDeque::new(),
            reserved_bytes: 0,
        }
    }

    fn clear(&mut self) {
        self.items.clear();
        self.reserved_bytes = 0;
    }

    /// Retries or drops entries that outlived their bounded lifetime, releasing
    /// reservations of the dropped ones.
    ///
    /// A live entry expires after `live_timeout`: the server re-sends the same
    /// message on the next connect. An offline entry expires after
    /// [`OFFLINE_QUEUE_LIFETIME_FACTOR`] times that; while the session stays
    /// connected it is retried up to [`MAX_OFFLINE_QUEUE_ATTEMPTS`] times with a
    /// fresh clock and the **same** reservation, so a late auth record still
    /// starts it. Once the attempts are spent (or the pull cancelled the batch)
    /// the entry is dropped and its reporter is told the batch failed, so a pull
    /// never treats a removed job as delivered.
    fn expire(&mut self, live_timeout: Duration) {
        if self.items.is_empty() {
            return;
        }
        let offline_lifetime = offline_lifetime(live_timeout);
        let now = tokio::time::Instant::now();
        let mut kept = VecDeque::with_capacity(self.items.len());
        for mut item in self.items.drain(..) {
            let lifetime = match item.origin {
                QueueOrigin::Live => live_timeout,
                QueueOrigin::Offline => offline_lifetime,
            };
            if item.queued_at.elapsed() < lifetime {
                kept.push_back(item);
                continue;
            }
            if item.origin == QueueOrigin::Offline
                && item.queue_attempts + 1 < MAX_OFFLINE_QUEUE_ATTEMPTS
                && !item
                    .batch
                    .as_ref()
                    .is_some_and(|batch| batch.is_cancelled())
            {
                item.queue_attempts += 1;
                item.queued_at = now;
                tracing::debug!(
                    attempt = item.queue_attempts,
                    "legacy offline image work expired in the queue; it is retried"
                );
                kept.push_back(item);
                continue;
            }
            self.reserved_bytes = self.reserved_bytes.saturating_sub(item.declared_bytes);
            if matches!(item.origin, QueueOrigin::Offline) {
                tracing::warn!(
                    "legacy offline image work expired in the queue before it could run"
                );
                if let Some(completion) = item.completion {
                    let _ = completion.send(OfflineBatchReport::Failed { stored: 0 });
                }
            } else {
                tracing::debug!("legacy image fetch dropped: it waited past the queue timeout");
            }
        }
        self.items = kept;
    }

    /// How long until the next entry expires, if one is queued.
    fn next_expiry(&self, live_timeout: Duration) -> Option<Duration> {
        let offline_lifetime = offline_lifetime(live_timeout);
        self.items
            .iter()
            .map(|item| {
                let lifetime = match item.origin {
                    QueueOrigin::Live => live_timeout,
                    QueueOrigin::Offline => offline_lifetime,
                };
                lifetime
                    .saturating_sub(item.queued_at.elapsed())
                    .max(Duration::from_millis(1))
            })
            .min()
    }
}

/// The bounded queue lifetime of accepted offline work.
fn offline_lifetime(live_timeout: Duration) -> Duration {
    live_timeout.saturating_mul(OFFLINE_QUEUE_LIFETIME_FACTOR)
}

/// Waits one retry backoff, returning `true` when the batch was cancelled.
///
/// A pull that gave up must not be delayed by a batch that is about to retry,
/// and the retry must not start after cancellation.
async fn backoff_or_cancel(cancel: &mut watch::Receiver<bool>, backoff: Duration) -> bool {
    if *cancel.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        _ = cancel.changed() => true,
        _ = tokio::time::sleep(backoff) => false,
    }
}

/// Owns the store/limits needed to run image transfers off the read loop.
///
/// The coordinator is shared by the session and every task, so a task that
/// finishes can start the next queued transfer without the caller's `Inner`.
struct ImageCoordinator {
    store: Arc<dyn Store>,
    connect_timeout: Duration,
    /// Port contacted on the configured RTX host (8003 in production).
    server_port: u16,
    /// Port of the offline-message service (8015 in production).
    offline_port: u16,
    /// How long a queued transfer may wait before it is dropped.
    queue_timeout: Duration,
    /// How long one batch attempt may wait for all of its bodies.
    ///
    /// Production uses [`OFFLINE_BODY_TIMEOUT`]; a test may shorten it to
    /// exercise the timeout/cancel path without waiting.
    body_timeout: Duration,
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

impl LiveSession {
    /// Whether the session is still usable.
    ///
    /// A session is dead once its receive loop ended or a write failed; the
    /// next send establishes a new one.
    fn is_alive(&self) -> bool {
        !self.dead.load(Ordering::Acquire)
    }

    /// Marks the session as unusable.
    ///
    /// The death signal is published before the image cancellation so the
    /// receive loop stops waiting on the socket immediately, even when the
    /// death came from a write task rather than from a failed read.
    fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
        self.death.send_replace(true);
        self.cancel_attachments();
    }

    /// Subscribes to the session's death signal.
    fn death_watch(&self) -> watch::Receiver<bool> {
        self.death.subscribe()
    }

    /// Abandons every queued or running image transfer of this session.
    ///
    /// The queue's per-transfer keys are dropped with their entries.
    fn cancel_attachments(&self) {
        // `send_replace` updates the value even when no task subscribed yet.
        self.image_cancel.send_replace(true);
        let mut queue = self
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        queue.clear();
        // Disarm any watchdog under the same lock enqueue/arm use.
        self.image_expiry.store(0, Ordering::Release);
    }

    /// Whether this session's image transfers were cancelled.
    fn attachments_cancelled(&self) -> bool {
        *self.image_cancel.borrow()
    }

    /// Whether this session was opened for the given binding.
    ///
    /// A binding can be replaced while a session is alive; the old connection
    /// then points at the old server and must not carry a message. The
    /// comparison is against the **binding**, not against the values the
    /// session was built from, so it can actually fail.
    fn matches(&self, config: &LegacyConfig) -> bool {
        self.host == config.rtx_host
            && self.port == config.rtx_port
            && self.account == config.rtx_account
    }

    /// The binding generation this connection currently serves.
    fn binding_generation(&self) -> u64 {
        self.binding_generation.load(Ordering::Acquire)
    }

    /// Advances this connection to a newer generation after a rebind adopted
    /// it.
    ///
    /// Only a rebind that verified this session already serves the stored
    /// binding may call this. The store is release-ordered before the notify so
    /// the receiver observes the new generation when it wakes.
    fn adopt_generation(&self, generation: u64) {
        self.binding_generation.store(generation, Ordering::Release);
        // Wake a receiver already parked on the frame read, and leave a permit
        // for one that is between select iterations.
        self.relabel.notify_waiters();
        self.relabel.notify_one();
    }

    /// Waits until this connection is adopted into a newer generation.
    async fn relabeled(&self) {
        self.relabel.notified().await;
    }

    /// Whether this session was established for exactly this binding.
    ///
    /// The comparison includes the credential digests, so a credential-only
    /// rebind on the same host, port and account is not mistaken for the same
    /// binding.
    fn serves(&self, config: &LegacyConfig, binding: &LegacyBinding) -> bool {
        self.matches(config) && self.binding == *binding
    }

    /// Hands the read half to the receive loop.
    async fn take_reader(&self) -> Option<FramedReader> {
        self.reader.lock().await.take()
    }

    /// Length of the stored token, if an auth record was already parsed.
    fn auth_record_token_len(&self) -> Option<usize> {
        self.auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|record| record.token.len())
    }

    /// Clears the in-flight auth-record waiter.
    fn clear_auth_waiter(&self) {
        *self
            .auth_waiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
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
    use core::fmt::Write as _;

    let mut out = String::with_capacity(INBOUND_TRACE_HEAD_BYTES * 2);
    for byte in plaintext.iter().take(INBOUND_TRACE_HEAD_BYTES) {
        let _ = write!(out, "{byte:02x}");
    }
    out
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

impl AccountDeliveryActor {
    /// Signals the worker to stop and waits for it, aborting on timeout.
    ///
    /// A stalled sink is exactly the case this must handle: the worker may be
    /// parked in `deliver_inbound` with a transfer key in hand, so the wait is
    /// bounded and the task is aborted rather than detached.
    async fn stop(self, timeout: Duration) {
        let admission = self.admission.clone();
        // Wake a reader parked on this generation before waiting for the
        // worker to exit, so it can move to an adopted generation promptly.
        admission.retire();
        let _ = self.cancel.send(true);
        let mut join = self.join;
        if tokio::time::timeout(timeout, &mut join).await.is_err() {
            join.abort();
            let _ = join.await;
        }
        // The worker is gone; drop any frame it did not take and any handed-off
        // frame. This releases the pending counter and, with it, the transfer
        // keys of every frame that was accepted but never delivered, so a
        // retired generation cannot leak them into a newer binding.
        admission
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        admission
            .carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        admission.retire();
    }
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

impl DeliveryAdmission {
    /// Whether this actor may ever hold `job`.
    fn accepts(&self, job: &InboundDeliveryJob) -> bool {
        job.account == self.account && job.generation == self.generation
    }

    /// Marks this generation retired and wakes any blocked reader.
    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        // Wake a reader parked on a full queue and one waiting for the carry.
        self.room.notify_one();
        self.carry_drained.notify_one();
    }

    fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    /// Pushes a job when the queue has room, otherwise returns it unchanged.
    ///
    /// The queue/job invariant is enforced here as well as at the worker and
    /// handoff boundaries: a stale reader can never place its frame in a newer
    /// generation's queue, and a retired generation accepts nothing.
    fn try_push(&self, job: InboundDeliveryJob) -> AdmissionPush {
        if self.is_retired() {
            return AdmissionPush::Rejected(Box::new(job));
        }
        if !self.accepts(&job) {
            return AdmissionPush::Rejected(Box::new(job));
        }
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if queue.len() >= MAX_PENDING_INBOUND_DELIVERIES {
            return AdmissionPush::Full(Box::new(job));
        }
        queue.push_back(job);
        drop(queue);
        self.work.notify_one();
        AdmissionPush::Pushed
    }

    /// Waits until the queue may have room.
    ///
    /// `Notify` stores one permit, so a room release that races the wait is not
    /// lost: the caller always re-tries `try_push` after this resolves.
    async fn wait_for_room(&self) {
        self.room.notified().await;
    }

    /// Signals one freed queue slot to a blocked reader.
    fn release_room(&self) {
        self.room.notify_one();
    }

    /// Preserves frames read by a supervisor that is stopping.
    ///
    /// The worker delivers them after the queue, and the next reader of this
    /// generation waits for them to drain before reading, so nothing read is
    /// dropped and order is kept. The bound is structural: one supervisor can
    /// only hand off the frames it read but did not admit (at most the
    /// transport's buffered burst plus the one being admitted).
    fn stash_carry(&self, carry: Vec<InboundDeliveryJob>) {
        if carry.is_empty() {
            return;
        }
        let mut kept = Vec::with_capacity(carry.len());
        let mut rejected = 0_usize;
        for job in carry {
            if self.accepts(&job) {
                kept.push(job);
            } else {
                rejected += 1;
            }
        }
        if rejected > 0 {
            tracing::warn!(
                account = %self.account,
                generation = self.generation,
                frames = rejected,
                "legacy receive carry rejected at the actor boundary: another generation"
            );
        }
        if kept.is_empty() {
            return;
        }
        self.carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend(kept);
        self.work.notify_one();
    }

    /// Takes the oldest handed-off frame.
    ///
    /// The worker calls this only while the bounded queue is empty, so a
    /// queued frame always precedes a handed-off one.
    fn take_handoff(&self) -> Option<InboundDeliveryJob> {
        let mut carry = self
            .carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let job = carry.pop_front();
        let drained = carry.is_empty();
        drop(carry);
        if drained && job.is_some() {
            self.carry_drained.notify_one();
        }
        job
    }

    async fn wait_carry_drained(&self) {
        self.carry_drained.notified().await;
    }

    fn carry_is_empty(&self) -> bool {
        self.carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn depth(&self) -> usize {
        self.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    #[cfg(test)]
    fn carry_len(&self) -> usize {
        self.carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Test convenience: pushes when there is room and the job matches.
    #[cfg(test)]
    fn accept(&self, job: InboundDeliveryJob) -> bool {
        matches!(self.try_push(job), AdmissionPush::Pushed)
    }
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

#[derive(Clone)]
struct DeferredLiveAttachment {
    /// Unique per queued descriptor, however often a message is redelivered.
    queue_id: u64,
    message_id: String,
    transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
    sink: Arc<dyn InboundSink>,
    declared_bytes: usize,
    queued_at: tokio::time::Instant,
    /// The binding generation and host that produced this descriptor.
    ///
    /// A descriptor is only fetched while the account still has that same
    /// generation and host, so a stale per-transfer key is never sent to a
    /// different binding.
    generation: u64,
    host: String,
    /// Distinct sessions this descriptor was attempted on.
    sessions_tried: u32,
    /// Failures on the session currently being retried.
    same_session_failures: u32,
    /// Identity of the session the last attempt ran on.
    last_session: Option<u64>,
}

#[derive(Default)]
struct LiveAttachmentBacklog {
    items: VecDeque<DeferredLiveAttachment>,
    bytes: usize,
    /// Cancels the pump that drains this backlog.
    cancel: Option<watch::Sender<bool>>,
    /// The pump task, so an unbind can join it instead of detaching it.
    join: Option<JoinHandle<()>>,
}

impl LiveAttachmentBacklog {
    fn pump_running(&self) -> bool {
        self.join.as_ref().is_some_and(|join| !join.is_finished())
    }
}

/// Delivers one account's queued frames until it is cancelled.
///
/// The worker holds only a weak gateway reference while it waits on the sink, so
/// a stalled sink cannot keep the gateway (or shutdown) alive. Its queue is the
/// same one the receiver admits into; on cancellation the remaining jobs (and
/// their transfer keys) are dropped.
///
/// The sink call is raced against the cancel signal: when the actor is stopped
/// (unbind, rebind, gateway drop) a stalled delivery is cancelled instead of
/// being left to finish after the account is gone. A *session* death is not an
/// actor cancellation, so a delivery that a dying session already started still
/// finishes and is announced on the surviving worker.
async fn run_delivery_actor(
    gateway: std::sync::Weak<Inner>,
    admission: DeliveryAdmission,
    mut cancel: watch::Receiver<bool>,
) {
    loop {
        if *cancel.borrow() {
            break;
        }
        let queued = admission
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front();
        // Queue frames were read before any handed-off carry, so they are
        // delivered first. The carry only moves while the queue is empty, and
        // a reader never adds a queue frame while the carry is non-empty.
        let (job, from_queue) = match queued {
            Some(job) => (Some(job), true),
            None => (admission.take_handoff(), false),
        };
        let Some(job) = (match job {
            Some(job) => Some(job),
            None => tokio::select! {
                biased;
                changed = cancel.changed() => {
                    let _ = changed;
                    None
                }
                _ = admission.work.notified() => continue,
            },
        }) else {
            break;
        };
        if from_queue {
            // A slot just freed: wake a reader that is applying backpressure.
            admission.release_room();
        }
        // Worker-boundary invariant: even if a stale frame reached a queue or
        // the handoff slot through a bug, it is never delivered by an actor of
        // another generation (and its transfer keys are dropped here).
        if !admission.accepts(&job) {
            tracing::warn!(
                account = %admission.account,
                generation = admission.generation,
                job_generation = job.generation,
                "legacy delivery dropped at the worker boundary: another generation"
            );
            continue;
        }
        let sink = Arc::clone(&job.sink);
        let pending_attachments = job.pending_attachments;
        let generation = job.generation;
        let host = job.host;
        let job_account = job.account;
        let stored = tokio::select! {
            biased;
            changed = cancel.changed() => {
                let _ = changed;
                None
            }
            stored = job.sink.deliver_inbound(job.message) => Some(stored),
        };
        let Some(stored) = stored else {
            break;
        };
        if let Some(message_id) = stored
            && !pending_attachments.is_empty()
        {
            let Some(gateway) = gateway.upgrade() else {
                break;
            };
            gateway.defer_live_attachments(
                &job_account,
                generation,
                &host,
                &message_id,
                pending_attachments,
                sink,
            );
        }
    }
}

/// Stops and joins one account's deferred-image pump.
async fn stop_live_attachment_pump(backlog: LiveAttachmentBacklog) {
    if let Some(cancel) = backlog.cancel {
        let _ = cancel.send(true);
    }
    if let Some(mut join) = backlog.join
        && tokio::time::timeout(Duration::from_secs(2), &mut join)
            .await
            .is_err()
    {
        join.abort();
        let _ = join.await;
    }
}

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

/// Timings for one offline pull and the continuations it may run in place.
///
/// The pull's report budget, its wait for the shared record collector and the
/// continuation policy are injectable so a test can exercise a real report
/// timeout, real collector contention and a real continuation without waiting
/// for production windows.
#[derive(Debug, Clone, Copy)]
struct OfflinePullTuning {
    /// How long one pull waits for its image batch to report.
    report_timeout: Duration,
    /// How long the whole record phase may run while holding the collector.
    ///
    /// This covers the count/index queries **and** every sink/store delivery, so
    /// a stuck sink or storage backend cannot pin the collector (and block the
    /// FIFO queue) forever. On expiry the guard is dropped and the next queued
    /// account proceeds.
    record_timeout: Duration,
    /// Consecutive record-phase timeouts a pull retries on the same session.
    ///
    /// The phase is idempotent (records are re-delivered and deduplicated), so a
    /// transiently stuck sink/store is retried in place. If the timeout dropped
    /// a frame write, the transport is poisoned and the session is not reused;
    /// the retry then waits for the supervisor's reconnect.
    record_retry_limit: usize,
    /// How many pulls may queue for the one global record collector.
    ///
    /// Admission is FIFO and time does not evict a waiter; this is the bound.
    /// A pull arriving when the queue is full reports [`OfflinePullError::Busy`]
    /// and retries, so a burst cannot grow the queue without limit.
    collector_queue_limit: usize,
    /// Poll interval for the rare direct holder that bypassed the fair queue.
    collector_poll: Duration,
    /// Consecutive `Busy` results a pull may report before it stops.
    ///
    /// Contention is **not** a failing body: it has its own budget so a busy
    /// collector cannot consume the no-progress retries meant for images that
    /// can never be stored.
    collector_retry_limit: usize,
    /// Cumulative newly persisted bodies a pull may keep continuing for.
    ///
    /// A progress-making continuation (one that stored at least one body) is
    /// allowed while the running total stays under this cap. It is a **work**
    /// budget, not an attempt count, so a large batch finishes over several
    /// continuations, but the total work one session may spend is bounded.
    continuation_work_limit: usize,
    /// Consecutive continuations that stored **nothing** before a pull stops.
    ///
    /// This separates a permanently failing body from a slow one: a failing
    /// batch is retried only this many times, then the pull stops until the next
    /// reconnect instead of spinning forever.
    continuation_no_progress_limit: usize,
    /// Backoff before a continuation, cancellable with the session.
    continuation_backoff: Duration,
}

impl Default for OfflinePullTuning {
    fn default() -> Self {
        Self {
            report_timeout: OFFLINE_BATCH_REPORT_TIMEOUT,
            record_timeout: Duration::from_secs(60),
            record_retry_limit: 3,
            collector_queue_limit: 16,
            collector_poll: Duration::from_millis(25),
            collector_retry_limit: 8,
            continuation_work_limit: MAX_OFFLINE_PULL_RECORDS,
            continuation_no_progress_limit: 3,
            continuation_backoff: Duration::from_secs(1),
        }
    }
}

/// The collector of one running offline-message pull.
///
/// The receive loop tees a copy of every inbound frame of the pull's account
/// into the channel; the frame itself continues through the normal path, so a
/// live chat message that arrives during the pull is still stored and
/// announced.
struct OfflineCollector {
    /// The account the pull runs for.
    account: String,
    /// The tee the receive loop writes into.
    frames: tokio::sync::mpsc::Sender<Vec<u8>>,
}

/// The collector of one running module probe.
///
/// The receive loop tees a copy of every inbound frame of the probe's account
/// into the channel; the frame itself continues through the normal path
/// unchanged.
struct ProbeCollector {
    /// The account the probe runs for.
    account: String,
    /// The tee the receive loop writes into.
    frames: tokio::sync::mpsc::Sender<Vec<u8>>,
}

/// Why a module probe could not run.
///
/// No variant carries a key, a seed, a digest or a session token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleProbeError {
    /// The account holds no live legacy session.
    NoSession,
    /// Another module probe is already running.
    Busy,
    /// The command name was rejected.
    Command(ModuleCommandError),
    /// The receiver token was rejected.
    Receiver(ReceiverTokenError),
    /// An extra request item was rejected.
    Item(ModuleItemError),
    /// The request frame could not be built.
    NotEncodable,
}

impl core::fmt::Display for ModuleProbeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSession => f.write_str(MODULE_PROBE_NO_SESSION_MESSAGE),
            Self::Busy => f.write_str("another module probe is already running"),
            Self::Command(error) => write!(f, "command: {error}"),
            Self::Receiver(error) => write!(f, "receiver: {error}"),
            Self::Item(error) => write!(f, "argument: {error}"),
            Self::NotEncodable => f.write_str("the module request could not be encoded"),
        }
    }
}

impl std::error::Error for ModuleProbeError {}

/// The default module-probe window in milliseconds.
pub const DEFAULT_MODULE_PROBE_TIMEOUT_MS: u32 = 5_000;

/// How long the directory metadata reply may take.
///
/// The module window is a single reply, so the same bounded budget as a probe
/// applies; a reply that does not arrive is a timeout, not a hang.
pub const DIRECTORY_METADATA_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one directory transfer may take overall.
pub const DIRECTORY_TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);

/// The shortest module-probe window a caller may ask for.
pub const MIN_MODULE_PROBE_TIMEOUT_MS: u32 = 200;

/// The longest module-probe window a caller may ask for.
pub const MAX_MODULE_PROBE_TIMEOUT_MS: u32 = 30_000;

/// How many teed frames one probe buffers.
///
/// The buffer is bounded: a server that floods the session cannot make the
/// receive loop wait, and a probe that falls behind loses frames instead of
/// stalling the session.
const MODULE_PROBE_CHANNEL_CAPACITY: usize = 256;

/// What one teed frame turned out to be.
enum ProbeFrame {
    /// A module reply (`0x0c01`) and whether it correlates with this probe.
    Reply {
        /// The rendered reply.
        reply: ModuleProbeReply,
        /// Whether the reply carries this probe's receiver token or the
        /// requested module's class.
        related: bool,
    },
    /// A status reply (`0x0c00`).
    Status(ModuleProbeStatusReply),
}

/// Builds the deterministic zero entropy of a module request.
///
/// The receivers ignore every entropy byte except the low three bits of the
/// count byte, so a fixed placeholder keeps the probe reproducible.
fn module_probe_entropy(plaintext_len: usize) -> Option<Vec<u8>> {
    let total = envelope_len(plaintext_len)?;
    let padding = total.checked_sub(plaintext_len)?.checked_sub(10)?;
    Some(vec![0_u8; padding.checked_add(3)?])
}

/// Releases the probe slot when the probe ends, however it ends.
///
/// The slot is cleared on drop, so a cancelled request, a timeout and a
/// completed probe all leave the server ready for the next one.
struct ProbeSlotGuard {
    inner: Arc<Inner>,
}

impl Drop for ProbeSlotGuard {
    fn drop(&mut self) {
        let mut slot = self
            .inner
            .probe
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = None;
    }
}

/// Releases the offline-pull slot when the pull ends, however it ends.
///
/// The slot is cleared on drop, so a completed pull, a timeout and a cancelled
/// task all leave the next session able to pull.
struct OfflineSlotGuard {
    inner: Arc<Inner>,
    /// The admission queue this holder must wake on release.
    ///
    /// The custom `drop` clears the collector slot first, so the next waiter
    /// always finds it free.
    admission: Option<Arc<OfflineAdmission>>,
}

impl Drop for OfflineSlotGuard {
    fn drop(&mut self) {
        let mut slot = self
            .inner
            .offline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = None;
        if let Some(admission) = &self.admission {
            admission.notify_one();
        }
    }
}

/// FIFO admission to the one global offline collector.
///
/// A waiter registers a ticket once and keeps it while it waits, so later
/// arrivals cannot overtake it; the collector slot is handed from ticket to
/// ticket in order. The number of queued tickets is bounded, which is the
/// admission bound: a burst beyond it is told to retry (`Busy`) instead of
/// waiting. Time does not evict a healthy waiter, because the holder's record
/// phase is itself bounded by the session's protocol windows and a cancelled
/// holder still releases its ticket.
struct OfflineAdmission {
    state: std::sync::Mutex<AdmissionState>,
    notify: tokio::sync::Notify,
}

struct AdmissionState {
    queue: VecDeque<u64>,
    next: u64,
}

impl OfflineAdmission {
    fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(AdmissionState {
                queue: VecDeque::new(),
                next: 0,
            }),
            notify: tokio::sync::Notify::new(),
        }
    }

    /// Registers a ticket, or `None` when the queue is already full.
    fn register(self: &Arc<Self>, limit: usize) -> Option<AdmissionTicket> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.queue.len() >= limit {
            return None;
        }
        let id = state.next;
        state.next += 1;
        state.queue.push_back(id);
        Some(AdmissionTicket {
            admission: Arc::clone(self),
            id,
            armed: true,
        })
    }

    fn is_front(&self, id: u64) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .queue
            .front()
            .is_some_and(|front| *front == id)
    }

    /// Drops one ticket; when it was the front, wakes the next waiter.
    fn remove(&self, id: u64) {
        let was_front = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let was_front = state.queue.front().is_some_and(|front| *front == id);
            state.queue.retain(|ticket| *ticket != id);
            was_front
        };
        if was_front {
            self.notify.notify_one();
        }
    }

    /// Grants the front ticket and wakes the next waiter.
    fn grant(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.queue.pop_front();
        drop(state);
        self.notify.notify_one();
    }

    fn notify_one(&self) {
        self.notify.notify_one();
    }
}

/// One waiter's place in the collector admission queue.
struct AdmissionTicket {
    admission: Arc<OfflineAdmission>,
    id: u64,
    /// Whether dropping the ticket must release its queue place.
    armed: bool,
}

impl AdmissionTicket {
    fn is_front(&self) -> bool {
        self.admission.is_front(self.id)
    }

    /// Transfers ownership of the front place to the collector guard.
    fn grant(&mut self) {
        self.armed = false;
        self.admission.grant();
    }
}

impl Drop for AdmissionTicket {
    fn drop(&mut self) {
        if self.armed {
            self.admission.remove(self.id);
        }
    }
}

/// Why one offline-message pull could not complete.
///
/// No variant carries a key, a message id, an account name or message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflinePullError {
    /// The session ended before or during the pull.
    NoSession,
    /// The record phase (count, index or a sink/store delivery) outlived its
    /// whole-phase budget.
    ///
    /// The collector guard is dropped before this is returned, so the next
    /// queued account proceeds. The phase is idempotent, so the pull loop
    /// retries it on the same session within its record budget — unless the
    /// timeout dropped a frame write, in which case the transport is poisoned
    /// and the session is not reused (the supervisor reconnects).
    RecordTimeout,
    /// A query could not be encoded.
    NotEncodable,
    /// Writing a query failed.
    Write,
    /// The count query was not answered inside its window.
    CountTimeout,
    /// The fetch produced no record inside its window.
    FetchTimeout,
    /// The fetch read records but could not finish them: a row was not stored,
    /// or an offline body never got a queue slot before the batch budget ended.
    ///
    /// `stored` is how many image bodies this attempt newly persisted, so a
    /// caller can tell a progress-making continuation from a no-progress retry.
    /// The caller must not present a partial pull as complete.
    Incomplete { stored: usize },
    /// Another account's pull holds the one global record collector for longer
    /// than the bounded wait.
    ///
    /// This is retryable: the caller has not pulled anything yet and must not
    /// treat the attempt as a completed pull.
    Busy,
}

impl core::fmt::Display for OfflinePullError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSession => f.write_str("the session ended during the offline pull"),
            Self::RecordTimeout => f.write_str("the offline record phase outlived its budget"),
            Self::NotEncodable => f.write_str("the offline query could not be encoded"),
            Self::Write => f.write_str("the offline query could not be written"),
            Self::CountTimeout => f.write_str("the offline count query was not answered"),
            Self::FetchTimeout => f.write_str("the offline fetch produced no record"),
            Self::Incomplete { .. } => f.write_str("the offline pull did not finish every record"),
            Self::Busy => f.write_str("another account's pull holds the offline record collector"),
        }
    }
}

impl std::error::Error for OfflinePullError {}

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

/// Announces a stored image and reports whether it was delivered.
///
/// The store write happens before this call. If the batch is cancelled while
/// the announcement is in flight, the id is not recorded, so the next pull's
/// continuation (which skips the stored bytes) re-announces it. The id is
/// recorded **only** when the sink reports a real broadcast; a missing refreshed
/// row or a store error stays unannounced so recovery can retry it.
///
/// Returns `true` when the image is announced (now or earlier), `false` when the
/// caller must retry.
async fn announce_attachment_ready(
    session: &LiveSession,
    sink: &Arc<dyn InboundSink>,
    account: &str,
    message_id: &str,
) -> bool {
    {
        let announced = session
            .announced_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if announced.contains(message_id) {
            return true;
        }
    }
    match sink.attachment_ready(account, message_id).await {
        AttachmentAnnouncement::Published => {
            session
                .announced_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .record(message_id);
            true
        }
        AttachmentAnnouncement::Missing | AttachmentAnnouncement::Failed => false,
    }
}

/// Announces a stored image with a bounded, cancellation-aware retry.
///
/// Only the refresh read/publish is retried; the image bytes were stored before
/// this call, so no attempt downloads or stores them again. The retry stops as
/// soon as the session is cancelled, so a stopped session never keeps
/// announcing.
async fn announce_attachment_with_retry(
    session: &LiveSession,
    sink: &Arc<dyn InboundSink>,
    account: &str,
    message_id: &str,
) -> bool {
    let mut cancel = session.image_cancel.subscribe();
    for attempt in 0..MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS {
        if session.attachments_cancelled() {
            return false;
        }
        if announce_attachment_ready(session, sink, account, message_id).await {
            return true;
        }
        if attempt + 1 >= MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS {
            break;
        }
        tokio::select! {
            biased;
            _ = cancel.changed() => return false,
            _ = tokio::time::sleep(IMAGE_ANNOUNCE_RETRY_BACKOFF) => {}
        }
    }
    false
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

impl ImageCoordinator {
    /// Queues one inbound transfer.
    ///
    /// Returns the transfer back when the session budget is full, so a caller
    /// that must not lose it (the offline batch) can wait for room and retry.
    fn enqueue(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        queued: QueuedAttachment,
    ) -> Result<(), Box<QueuedAttachment>> {
        {
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.expire(self.queue_timeout);
            // Recheck under the lock: a cancellation between the caller's
            // decision and this point must not leave a key in the queue.
            if session.attachments_cancelled() {
                queue.clear();
                return Err(Box::new(queued));
            }
            if queue.items.len() >= MAX_ATTACHMENT_QUEUE_PER_SESSION
                || queue.reserved_bytes.saturating_add(queued.declared_bytes)
                    > MAX_ATTACHMENT_BYTES_PER_SESSION
            {
                tracing::debug!(
                    declared_bytes = queued.declared_bytes,
                    queued = queue.items.len(),
                    "legacy image fetch dropped: the per-session image budget is full"
                );
                return Err(Box::new(queued));
            }
            queue.reserved_bytes = queue.reserved_bytes.saturating_add(queued.declared_bytes);
            queue.items.push_back(queued);
        }
        self.arm_expiry(session);
        self.start_ready(session);
        Ok(())
    }

    /// Queues the bodies of offline image placeholders.
    ///
    /// The batch downloads the 8015 index and file once, joins records to index
    /// entries through [`OfflineExpectation::match_key`], fetches each matched
    /// body over 8003, and waits for it to persist. It waits for the session auth
    /// record exactly like a live transfer, and only that long: a queued batch
    /// has a bounded lifetime.
    ///
    /// Returns the batch's control handle, or `None` when the batch could not be
    /// queued at all (cancellation or a budget that never freed); the caller
    /// reports the pull as incomplete rather than counting a body it never
    /// retrieved. Admission is **not** success: the batch reports its own outcome
    /// on `completion`, which the pull awaits. The handle lets that same call
    /// cancel the batch and wait for it when the report budget expires.
    async fn enqueue_offline(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        expectations: Vec<OfflineExpectation>,
        sink: Arc<dyn InboundSink>,
        completion: Option<oneshot::Sender<OfflineBatchReport>>,
    ) -> Option<Arc<OfflineBatch>> {
        let batch = Arc::new(OfflineBatch::new());
        if expectations.is_empty() {
            if let Some(completion) = completion {
                let _ = completion.send(OfflineBatchReport::Done {
                    refused: 0,
                    stored: 0,
                });
            }
            return Some(batch);
        }
        let declared = crate::offline_fetch::MAX_OFFLINE_FILE_BYTES;
        let admitted = self
            .enqueue_waiting(
                session,
                QueuedAttachment {
                    account: account.to_string(),
                    message_id: String::new(),
                    sink,
                    declared_bytes: declared,
                    queued_at: tokio::time::Instant::now(),
                    origin: QueueOrigin::Offline,
                    completion,
                    batch: Some(Arc::clone(&batch)),
                    queue_attempts: 0,
                    kind: QueuedKind::Offline { expectations },
                },
            )
            .await;
        if !admitted {
            tracing::warn!(
                "legacy offline batch was not admitted; its pull is reported incomplete"
            );
            return None;
        }
        Some(batch)
    }

    /// Stops one offline batch and waits until it has fully terminated.
    ///
    /// It first tells the batch to stop, then removes entries of that batch that
    /// are still queued and releases their reservations, then waits for the task
    /// already running it. A body future is owned by the batch runner, so
    /// joining the runner also drops every in-flight transfer (closing its
    /// socket) and releases its transfer slot. When this returns, no body of the
    /// batch can still store or announce an image.
    async fn cancel_offline_batch(&self, session: &Arc<LiveSession>, batch: &Arc<OfflineBatch>) {
        batch.cancel();
        {
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let items = std::mem::take(&mut queue.items);
            let mut kept = VecDeque::with_capacity(items.len());
            for item in items {
                if item
                    .batch
                    .as_ref()
                    .is_some_and(|queued| Arc::ptr_eq(queued, batch))
                {
                    queue.reserved_bytes = queue.reserved_bytes.saturating_sub(item.declared_bytes);
                } else {
                    kept.push_back(item);
                }
            }
            queue.items = kept;
        }
        batch.join().await;
    }

    /// Stops one offline batch without waiting for it.
    ///
    /// Used when the pull is dropped (session cancelled) and cannot await. The
    /// running task observes the same signal and performs its own cleanup.
    fn cancel_offline_batch_now(&self, session: &LiveSession, batch: &Arc<OfflineBatch>) {
        batch.cancel();
        let mut queue = session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut kept = VecDeque::with_capacity(queue.items.len());
        let items = std::mem::take(&mut queue.items);
        for item in items {
            if item
                .batch
                .as_ref()
                .is_some_and(|queued| Arc::ptr_eq(queued, batch))
            {
                queue.reserved_bytes = queue.reserved_bytes.saturating_sub(item.declared_bytes);
            } else {
                kept.push_back(item);
            }
        }
        queue.items = kept;
    }

    /// Queues the offline batch entry, waiting for room while the session budget
    /// is full.
    ///
    /// A live descriptor that does not fit is dropped, because the server will
    /// send the same message again on the next connect. An offline batch is not
    /// re-pushed unprompted, so it applies backpressure instead of silently
    /// losing the pull. The wait is bounded and ends with the session; when it
    /// expires the caller reports the batch as incomplete and the next reconnect
    /// retries the whole pull.
    async fn enqueue_waiting(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        mut queued: QueuedAttachment,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + OFFLINE_QUEUE_WAIT;
        loop {
            if session.attachments_cancelled() {
                return false;
            }
            match self.enqueue(session, queued) {
                Ok(()) => return true,
                Err(returned) => queued = *returned,
            }
            if tokio::time::Instant::now() >= deadline {
                tracing::warn!("legacy offline image body was not queued within the batch budget");
                return false;
            }
            tokio::time::sleep(OFFLINE_QUEUE_POLL).await;
        }
    }

    /// Starts the active-expiry watchdog if it is not already running.
    ///
    /// A queue with no auth record and no further events would otherwise keep
    /// its transfer keys until something happened to touch it.
    fn arm_expiry(self: &Arc<Self>, session: &Arc<LiveSession>) {
        let epoch = session
            .image_expiry_seq
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
            .max(1);
        {
            let queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if queue.items.is_empty() || session.attachments_cancelled() {
                return;
            }
            if session
                .image_expiry
                .compare_exchange(0, epoch, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
        }
        let session = Arc::clone(session);
        let timeout = self.queue_timeout;
        tokio::spawn(async move {
            expiry_loop(session, timeout, epoch).await;
        });
    }

    /// Starts queued transfers while the session has an auth record and a free
    /// slot. Called when a transfer arrives, when the auth record arrives, and
    /// when a running transfer finishes.
    fn start_ready(self: &Arc<Self>, session: &Arc<LiveSession>) {
        if session.attachments_cancelled() {
            return;
        }
        let Some((token, token_kcs)) = auth_snapshot(session) else {
            return;
        };
        loop {
            let Some((queued, counted)) = take_queued(session, self.queue_timeout) else {
                return;
            };
            let batch = queued.batch.clone();
            if let Some(batch) = &batch
                && !batch.admit()
            {
                // The pull gave up while this entry was handed to us: it must
                // not start. Release what the dequeue took from the queue, then
                // finish the handoff so a concurrent join can return.
                if counted {
                    session.attachment_active.fetch_sub(1, Ordering::AcqRel);
                }
                {
                    let mut queue = session
                        .attachment_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    queue.reserved_bytes =
                        queue.reserved_bytes.saturating_sub(queued.declared_bytes);
                }
                batch.finish_run();
                continue;
            }
            let coordinator = Arc::clone(self);
            let session = Arc::clone(session);
            let host = session.host.clone();
            let token = token.clone();
            tokio::spawn(async move {
                coordinator
                    .run(session, queued, counted, host, token, token_kcs)
                    .await;
            });
        }
    }

    /// Runs one queued entry and then offers its slot to the next entry.
    ///
    /// `counted` says whether the entry consumed one of the session's transfer
    /// slots; an offline batch does not, so it never starves the transfers its
    /// own bodies need.
    async fn run(
        self: Arc<Self>,
        session: Arc<LiveSession>,
        queued: QueuedAttachment,
        counted: bool,
        host: String,
        token: Vec<u8>,
        token_kcs: [u8; 16],
    ) {
        let declared_bytes = queued.declared_bytes;
        let batch = queued.batch.clone();
        let QueuedAttachment {
            account,
            message_id,
            sink,
            completion,
            kind,
            ..
        } = queued;
        let mut session_cancel = session.image_cancel.subscribe();
        // The batch's own cancellation is cooperative: `fetch_offline` watches
        // it and still sends its final report (`Failed { stored }`) so the pull
        // can distinguish progress-making continuations from no-progress ones.
        // Only a session teardown aborts the future outright.
        if !*session_cancel.borrow() {
            let execute = self.execute(
                session.clone(),
                account,
                message_id,
                sink,
                completion,
                kind,
                batch.clone(),
                &host,
                token,
                token_kcs,
            );
            let _ = tokio::select! {
                biased;
                _ = session_cancel.changed() => None,
                _ = execute => Some(()),
            };
        }

        if counted {
            session.attachment_active.fetch_sub(1, Ordering::AcqRel);
        }
        {
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.reserved_bytes = queue.reserved_bytes.saturating_sub(declared_bytes);
        }
        if let Some(batch) = batch {
            batch.finish_run();
        }
        self.start_ready(&session);
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute(
        self: &Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
        message_id: String,
        sink: Arc<dyn InboundSink>,
        completion: Option<oneshot::Sender<OfflineBatchReport>>,
        kind: QueuedKind,
        batch: Option<Arc<OfflineBatch>>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
    ) {
        match kind {
            QueuedKind::Live(transfers) => {
                self.fetch_live(
                    account, message_id, sink, transfers, host, token, token_kcs, None, &session,
                )
                .await;
            }
            QueuedKind::Offline { expectations } => {
                let Some(batch) = batch else {
                    tracing::warn!("legacy offline batch lost its cancellation handle");
                    return;
                };
                self.fetch_offline(
                    session,
                    account,
                    sink,
                    expectations,
                    host,
                    token,
                    token_kcs,
                    completion,
                    batch,
                )
                .await;
            }
        }
    }

    /// Fetches one deferred live image under the session's shared image budget.
    ///
    /// The deferred path is a live transfer like any other: it waits for one of
    /// the session's [`MAX_ATTACHMENT_TASKS_PER_SESSION`] slots and reserves its
    /// declared bytes against [`MAX_ATTACHMENT_BYTES_PER_SESSION`] before it starts,
    /// so a deferred image cannot evict or overrun a queued transfer. The guard
    /// releases both when the attempt ends, however it ends.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_live_deferred(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: String,
        message_id: String,
        sink: Arc<dyn InboundSink>,
        transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
        cancel: &mut watch::Receiver<bool>,
    ) -> bool {
        let declared = transfers
            .iter()
            .map(|(_, transfer)| transfer.file_size as usize)
            .max()
            .unwrap_or(0)
            .min(MAX_INLINE_IMAGE_BYTES);
        let Some(_slot) = self
            .acquire_attachment_slot(session, declared, cancel)
            .await
        else {
            return false;
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return false;
        }
        tokio::select! {
            biased;
            _ = cancel.changed() => false,
            stored = self.fetch_live(
                account,
                message_id,
                sink,
                transfers,
                host,
                token,
                token_kcs,
                None,
                session,
            ) => stored,
        }
    }

    /// Resolves, fetches and stores one message's live attachment.
    ///
    /// Both kinds run on the same 8003 transfer; only the size bound and the
    /// store call differ. Returns `true` only when the bytes were fetched **and**
    /// the store accepted them; an offline batch uses that to decide whether its
    /// body is complete.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_live(
        &self,
        account: String,
        message_id: String,
        sink: Arc<dyn InboundSink>,
        transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
        stored: Option<&AtomicUsize>,
        session: &LiveSession,
    ) -> bool {
        // One attachment per message: the first transfer that completes wins.
        for (key, transfer) in transfers {
            let max_bytes = match transfer.kind {
                AttachmentKind::Image => MAX_INLINE_IMAGE_BYTES,
                AttachmentKind::File => MAX_FILE_BYTES,
            };
            if transfer.file_size as usize > max_bytes {
                tracing::debug!(
                    file_size = transfer.file_size,
                    "legacy attachment fetch skipped: declared size exceeds the local limit"
                );
                continue;
            }
            let addresses = match resolve_host(host, self.server_port, self.connect_timeout).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    tracing::debug!(
                        error = %error,
                        "legacy attachment fetch could not resolve the configured server"
                    );
                    continue;
                }
            };
            let addresses_count = addresses.len();
            let key_units = key.len();
            let params = AttachmentFetchParams {
                addresses,
                token: token.clone(),
                token_kcs,
                fid: transfer.fid.clone(),
                file_key: key,
                expected_size: transfer.file_size,
                challenge_x: session.opaque_dword,
                challenge_prefix: prefix8(),
                request_prefix: prefix8(),
                transport: TransportConfig {
                    max_frame_total: 8192,
                    max_received_bytes: max_bytes.saturating_add(1024 * 1024),
                    max_sent_bytes: 1024 * 1024,
                    max_received_frames: 65536,
                    max_sent_frames: 8192,
                    connect_timeout: Duration::from_secs(5),
                    read_timeout: Duration::from_secs(30),
                    write_timeout: Duration::from_secs(5),
                    overall_timeout: Duration::from_secs(120),
                },
                fragment_limits: ImageFragmentLimits {
                    max_frame_total: 8192,
                    max_name_units: 1024,
                    max_payload_bytes: MAX_IMAGE_FRAGMENT_PAYLOAD,
                    max_fragments: 65536,
                    max_image_bytes: max_bytes,
                },
            };
            // An image's media type comes from its magic bytes, so a descriptor
            // cannot label arbitrary bytes `image/*`. A file keeps the sender's
            // display name, reduced to a safe basename.
            let stored_bytes = match transfer.kind {
                AttachmentKind::Image => match fetch_image(params).await {
                    Ok(image) => FetchedAttachmentStored {
                        bytes: image.bytes,
                        content_type: Some(image.content_type.to_string()),
                        file_name: None,
                    },
                    Err(error) => {
                        self.log_attachment_fetch_failure(
                            &account,
                            &message_id,
                            &transfer,
                            &error,
                            addresses_count,
                            key_units,
                            &token,
                            token_kcs,
                            session,
                        );
                        continue;
                    }
                },
                AttachmentKind::File => {
                    let name = match validate_basename(&transfer.file_name)
                        .ok()
                        .and_then(|name| String::from_utf16(name).ok())
                    {
                        Some(name) => name,
                        None => {
                            tracing::warn!(
                                message_id = %message_id,
                                file_name_units = transfer.file_name.len(),
                                "legacy inbound file has an unusable display name; bytes not stored"
                            );
                            continue;
                        }
                    };
                    match fetch_attachment(params).await {
                        Ok(file) => FetchedAttachmentStored {
                            bytes: file.bytes,
                            content_type: None,
                            file_name: Some(name),
                        },
                        Err(error) => {
                            self.log_attachment_fetch_failure(
                                &account,
                                &message_id,
                                &transfer,
                                &error,
                                addresses_count,
                                key_units,
                                &token,
                                token_kcs,
                                session,
                            );
                            continue;
                        }
                    }
                }
            };
            let byte_len = stored_bytes.bytes.len();
            let stored_result = match (&stored_bytes.content_type, &stored_bytes.file_name) {
                (Some(content_type), _) => {
                    self.store
                        .save_message_image(
                            &message_id,
                            content_type,
                            &stored_bytes.bytes,
                            OffsetDateTime::now_utc(),
                        )
                        .await
                }
                (None, Some(file_name)) => {
                    self.store
                        .save_message_file(
                            &message_id,
                            file_name,
                            &stored_bytes.bytes,
                            OffsetDateTime::now_utc(),
                        )
                        .await
                }
                (None, None) => Ok(()),
            };
            match stored_result {
                Ok(()) => {
                    // Count the store at the moment it happened, so a later
                    // cancellation of this future cannot hide the progress it
                    // already made from the pull.
                    if let Some(stored) = stored {
                        stored.fetch_add(1, Ordering::AcqRel);
                    }
                    tracing::debug!(
                        byte_len,
                        kind = transfer.kind.element(),
                        "legacy attachment stored for an inbound message"
                    );
                    let delivered =
                        announce_attachment_with_retry(session, &sink, &account, &message_id).await;
                    // A store whose announcement did not reach a client is not a
                    // completed body: the batch retries it, and the retry finds
                    // the stored row and re-announces it without fetching the
                    // bytes again.
                    return delivered;
                }
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        kind = transfer.kind.element(),
                        "legacy attachment bytes could not be stored"
                    );
                    return false;
                }
            }
        }
        false
    }

    /// Logs a failed 8003 fetch with shape-only fields.
    ///
    /// Nothing here carries the token, the transfer key, a nonce, a frame body
    /// or any received byte.
    #[allow(clippy::too_many_arguments)]
    fn log_attachment_fetch_failure(
        &self,
        account: &str,
        message_id: &str,
        transfer: &AttachmentTransferMetadata,
        error: &AttachmentFetchError,
        addresses_count: usize,
        key_units: usize,
        token: &[u8],
        token_kcs: [u8; 16],
        session: &LiveSession,
    ) {
        // Shape-only diagnostics, at the default level: the next live test must
        // be able to tell a handshake failure from a request or fragment failure
        // without a debug build.
        tracing::info!(
            account = %account,
            message_id = %message_id,
            kind = transfer.kind.element(),
            stage = error.stage(),
            error = %error,
            addresses = addresses_count,
            token_bytes = token.len(),
            token_kcs_bytes = token_kcs.len(),
            fid_units = transfer.fid.len(),
            key_units = key_units,
            expected_size = transfer.file_size,
            challenge_x_zero = session.opaque_dword == 0,
            "legacy attachment fetch did not complete"
        );
    }

    /// Retrieves the 8015 index and file, joins each record to its index entry
    /// by `(MsgID, CreateTime)` (never by `MsgID` alone), then fetches every
    /// matched image over 8003 and waits for each body to reach the store.
    ///
    /// The bodies run inside this task, never as detached tasks, so cancelling
    /// the batch (or this future being dropped) closes their sockets and
    /// releases their slots instead of leaving a late store behind.
    ///
    /// # Bounded retry policy
    ///
    /// One batch is attempted at most [`MAX_OFFLINE_BATCH_ATTEMPTS`] times.
    /// A download failure retries the whole download after
    /// [`OFFLINE_BATCH_RETRY_BACKOFF`]; a body that did not persist retries only
    /// **its own** expectation after [`OFFLINE_BODY_RETRY_BACKOFF`], so a
    /// success is never fetched twice and a timed-out body is dropped (and its
    /// socket closed) before the retry starts. An ambiguous or absent index entry
    /// is a permanent refusal: it is counted, never retried, and never guessed.
    /// Exhausting the attempts reports [`OfflineBatchReport::Failed`] and
    /// increments the session's failure counter, so a pull never mistakes
    /// admission for success.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_offline(
        self: &Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
        sink: Arc<dyn InboundSink>,
        expectations: Vec<OfflineExpectation>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
        completion: Option<oneshot::Sender<OfflineBatchReport>>,
        batch: Arc<OfflineBatch>,
    ) {
        let mut cancel = batch.receiver();
        let mut attempt = 0_u32;
        let mut pending = expectations;
        let mut refused = 0_usize;
        let report = loop {
            let stored = batch.stored.load(Ordering::Acquire);
            if *cancel.borrow() || session.attachments_cancelled() {
                break OfflineBatchReport::Failed { stored };
            }
            let mut once_cancel = cancel.clone();
            let outcome = tokio::select! {
                biased;
                _ = cancel.changed() => None,
                outcome = self.fetch_offline_once(
                    &session,
                    &account,
                    &sink,
                    &pending,
                    host,
                    &token,
                    token_kcs,
                    &mut once_cancel,
                    &batch.stored,
                ) => Some(outcome),
            };
            let Some(outcome) = outcome else {
                break OfflineBatchReport::Failed {
                    stored: batch.stored.load(Ordering::Acquire),
                };
            };
            match outcome {
                OfflineAttempt::Done {
                    refused: refused_now,
                    failed,
                } => {
                    refused += refused_now;
                    let stored = batch.stored.load(Ordering::Acquire);
                    if failed.is_empty() {
                        break OfflineBatchReport::Done { refused, stored };
                    }
                    if attempt + 1 >= MAX_OFFLINE_BATCH_ATTEMPTS {
                        session.offline_failures.fetch_add(1, Ordering::AcqRel);
                        tracing::warn!(
                            attempts = attempt + 1,
                            failed = failed.len(),
                            "legacy offline bodies were not persisted after the bounded retries"
                        );
                        break OfflineBatchReport::Failed { stored };
                    }
                    attempt += 1;
                    tracing::debug!(
                        attempt,
                        failed = failed.len(),
                        "legacy offline bodies did not persist; only those are retried"
                    );
                    if backoff_or_cancel(&mut cancel, OFFLINE_BODY_RETRY_BACKOFF).await {
                        break OfflineBatchReport::Failed {
                            stored: batch.stored.load(Ordering::Acquire),
                        };
                    }
                    pending = failed;
                }
                OfflineAttempt::Aborted => {
                    break OfflineBatchReport::Failed {
                        stored: batch.stored.load(Ordering::Acquire),
                    };
                }
                OfflineAttempt::Transient if attempt + 1 < MAX_OFFLINE_BATCH_ATTEMPTS => {
                    attempt += 1;
                    tracing::debug!(
                        attempt,
                        "legacy offline batch hit a transient failure; it is retried"
                    );
                    if backoff_or_cancel(&mut cancel, OFFLINE_BATCH_RETRY_BACKOFF).await {
                        break OfflineBatchReport::Failed {
                            stored: batch.stored.load(Ordering::Acquire),
                        };
                    }
                }
                OfflineAttempt::Transient => {
                    session.offline_failures.fetch_add(1, Ordering::AcqRel);
                    tracing::warn!(
                        attempts = attempt + 1,
                        "legacy offline batch failed after its bounded retries"
                    );
                    break OfflineBatchReport::Failed {
                        stored: batch.stored.load(Ordering::Acquire),
                    };
                }
            }
        };
        if let Some(completion) = completion {
            let _ = completion.send(report);
        }
    }

    /// Runs one matched body over 8003 inside the batch task.
    ///
    /// The transfer slot is released by [`ImageSlotGuard`] even when the future
    /// is dropped at a timeout, so a cancelled body cannot leak a slot. A body
    /// cancelled while fetching drops the transfer future, which closes its
    /// socket before any store or announcement can happen.
    #[allow(clippy::too_many_arguments)]
    async fn run_offline_body(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        task: &OfflineBodyTask,
        sink: &Arc<dyn InboundSink>,
        host: &str,
        token: &[u8],
        token_kcs: [u8; 16],
        mut cancel: watch::Receiver<bool>,
        stored: &AtomicUsize,
    ) -> BodyOutcome {
        let declared = task
            .transfers
            .iter()
            .map(|(_, transfer)| transfer.file_size as usize)
            .max()
            .unwrap_or(0)
            .min(MAX_INLINE_IMAGE_BYTES);
        let Some(_slot) = self
            .acquire_attachment_slot(session, declared, &mut cancel)
            .await
        else {
            return BodyOutcome::Failed;
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return BodyOutcome::Failed;
        }
        let fetch = self.fetch_live(
            account.to_string(),
            task.expectation.stored_message_id.clone(),
            Arc::clone(sink),
            task.transfers.clone(),
            host,
            token.to_vec(),
            token_kcs,
            Some(stored),
            session,
        );
        tokio::select! {
            biased;
            _ = cancel.changed() => BodyOutcome::Failed,
            stored = fetch => {
                if stored { BodyOutcome::Stored } else { BodyOutcome::Failed }
            }
        }
    }

    /// Waits for one of the session's transfer slots, cancellation-aware.
    ///
    /// The wait is bounded by the caller's body deadline and ends with the
    /// session or the batch, so an offline body never pins another transfer's
    /// slot or waits forever behind two stalled live transfers.
    async fn acquire_attachment_slot(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        declared_bytes: usize,
        cancel: &mut watch::Receiver<bool>,
    ) -> Option<ImageSlotGuard> {
        loop {
            if *cancel.borrow() || session.attachments_cancelled() {
                return None;
            }
            {
                let mut queue = session
                    .attachment_queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                queue.expire(self.queue_timeout);
                let has_slot = session.attachment_active.load(Ordering::Acquire)
                    < MAX_ATTACHMENT_TASKS_PER_SESSION;
                let has_bytes = queue.reserved_bytes.saturating_add(declared_bytes)
                    <= MAX_ATTACHMENT_BYTES_PER_SESSION;
                if has_slot && has_bytes {
                    session.attachment_active.fetch_add(1, Ordering::AcqRel);
                    queue.reserved_bytes = queue.reserved_bytes.saturating_add(declared_bytes);
                    return Some(ImageSlotGuard {
                        session: Arc::clone(session),
                        coordinator: Arc::clone(self),
                        reserved_bytes: declared_bytes,
                    });
                }
            }
            tokio::select! {
                biased;
                _ = cancel.changed() => return None,
                _ = tokio::time::sleep(OFFLINE_QUEUE_POLL) => {}
            }
        }
    }

    /// One attempt of [`Self::fetch_offline`].
    ///
    /// A download failure is `Transient` and fetches nothing, so a retry is safe.
    /// Per-slice problems are permanent refusals. Images already in the store are
    /// skipped, so a partial earlier pull keeps its progress. Bodies run here, at
    /// most [`MAX_ATTACHMENT_TASKS_PER_SESSION`] at a time, each with its **own**
    /// [`ImageCoordinator::body_timeout`] budget, so a slow chunk cannot starve a
    /// later image. The ones that did not persist are returned for a bounded
    /// retry; a timed-out body is dropped in place (closing its socket and
    /// releasing its slot and bytes) **before** the retry, so one message never
    /// has two transfers in flight.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_offline_once(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        sink: &Arc<dyn InboundSink>,
        expectations: &[OfflineExpectation],
        host: &str,
        token: &[u8],
        token_kcs: [u8; 16],
        cancel: &mut watch::Receiver<bool>,
        stored: &AtomicUsize,
    ) -> OfflineAttempt {
        let addresses = match resolve_host(host, self.offline_port, self.connect_timeout).await {
            Ok(addresses) => addresses,
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    "legacy offline image fetch could not resolve the configured server"
                );
                return OfflineAttempt::Transient;
            }
        };
        let transport = TransportConfig {
            max_frame_total: 8192,
            max_received_bytes: crate::offline_fetch::MAX_OFFLINE_FILE_BYTES + 1024 * 1024,
            max_sent_bytes: 1024 * 1024,
            max_received_frames: usize::try_from(crate::offline_fetch::MAX_OFFLINE_BLOCKS)
                .unwrap_or(usize::MAX)
                .saturating_add(16),
            max_sent_frames: usize::try_from(crate::offline_fetch::MAX_OFFLINE_BLOCKS)
                .unwrap_or(usize::MAX)
                .saturating_add(16),
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(5),
            overall_timeout: Duration::from_secs(120),
        };
        let params = crate::offline_fetch::OfflineFetchParams {
            addresses,
            token: token.to_vec(),
            token_kcs,
            challenge_x: session.opaque_dword,
            challenge_prefix: prefix8(),
            request_prefix: prefix8(),
            transport,
            limits: crate::offline_fetch::OfflineFetchLimits::default(),
        };
        let index_name = format!(
            "{account}{}",
            modern_rtx_legacy_protocol::offline_service::OFFLINE_INDEX_SUFFIX
        );
        let index = match crate::offline_fetch::fetch_offline_file_bytes(
            &params,
            modern_rtx_legacy_protocol::offline_service::OFFLINE_CATEGORY_INDEX,
            &index_name,
            modern_rtx_legacy_protocol::offline_index::MAX_OFFLINE_INDEX_BYTES,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::debug!(error = %error, "legacy offline index fetch did not complete");
                return OfflineAttempt::Transient;
            }
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return OfflineAttempt::Aborted;
        }
        let entries = match modern_rtx_legacy_protocol::offline_index::parse_offline_index(&index) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::debug!(error = %error, "legacy offline index could not be parsed");
                return OfflineAttempt::Transient;
            }
        };

        // A body that is already stored is not fetched again: a previous pull
        // may have persisted it before its report budget ran out. Skipping it
        // preserves that progress across reconnects instead of restarting the
        // whole batch, and it is bounded by the pull's record budget.
        //
        // The store write precedes the announcement, so a batch cancelled while
        // announcing leaves a persisted image whose event never reached a
        // client. Re-announcing a stored image the session has not announced yet
        // recovers that case without transferring the bytes again.
        let mut active: Vec<OfflineExpectation> = Vec::with_capacity(expectations.len());
        let mut skipped = 0_usize;
        for expectation in expectations {
            match self
                .store
                .message_image(&expectation.stored_message_id)
                .await
            {
                Ok(Some(_)) => {
                    skipped += 1;
                    if !announce_attachment_ready(
                        session,
                        sink,
                        account,
                        &expectation.stored_message_id,
                    )
                    .await
                    {
                        tracing::debug!(
                            "a stored offline image could not be re-announced; the batch retries"
                        );
                        return OfflineAttempt::Transient;
                    }
                }
                _ => active.push(expectation.clone()),
            }
        }
        if skipped > 0 {
            tracing::debug!(
                skipped,
                "legacy offline images already stored; they are skipped"
            );
        }
        if active.is_empty() {
            return OfflineAttempt::Done {
                refused: 0,
                failed: Vec::new(),
            };
        }

        // Join each port-8000 record to one index entry. The join key is the
        // thread id plus the record's own `CreateTime`; the title and the
        // receiver fields only narrow a set that is still ambiguous. A record
        // that stays ambiguous is refused: choosing would be a guess.
        let (matched, mut refused) = join_offline_batch(&entries, &active);
        if refused > 0 {
            tracing::debug!(
                refused,
                "legacy offline records could not be matched unambiguously; they are refused"
            );
        }
        if matched.is_empty() {
            tracing::debug!(
                records = entries.len(),
                "legacy offline index has no matching message id"
            );
            return OfflineAttempt::Done {
                refused,
                failed: Vec::new(),
            };
        }

        let file_name = format!(
            "{account}{}",
            modern_rtx_legacy_protocol::offline_service::OFFLINE_FILE_SUFFIX
        );
        let file = match crate::offline_fetch::fetch_offline_file_bytes(
            &params,
            modern_rtx_legacy_protocol::offline_service::OFFLINE_CATEGORY_FILE,
            &file_name,
            crate::offline_fetch::MAX_OFFLINE_FILE_BYTES,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::debug!(error = %error, "legacy offline file fetch did not complete");
                return OfflineAttempt::Transient;
            }
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return OfflineAttempt::Aborted;
        }

        let mut tasks: Vec<OfflineBodyTask> = Vec::new();
        for (expectation, entry) in matched {
            let Some(end) = entry.end().ok().and_then(|end| usize::try_from(end).ok()) else {
                tracing::debug!("legacy offline index range overflows this host");
                refused += 1;
                continue;
            };
            let start = match usize::try_from(entry.addr) {
                Ok(start) => start,
                Err(_) => {
                    refused += 1;
                    continue;
                }
            };
            let Some(slice) = file.get(start..end) else {
                tracing::debug!("legacy offline index range is outside the file");
                refused += 1;
                continue;
            };
            let inflated = match crate::offline_fetch::inflate_offline_slice(
                slice,
                crate::offline_fetch::MAX_OFFLINE_INFLATED_BYTES,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::debug!(error = %error, "legacy offline slice did not inflate");
                    refused += 1;
                    continue;
                }
            };
            let attachments = match crate::offline_fetch::offline_attachments(&inflated) {
                Ok(attachments) => attachments,
                Err(error) => {
                    tracing::debug!(error = %error, "legacy offline slice has no image element");
                    refused += 1;
                    continue;
                }
            };
            let mut transfers = Vec::new();
            for attachment in &attachments {
                if attachment.key.is_empty() {
                    continue;
                }
                match AttachmentTransferMetadata::try_from(attachment) {
                    Ok(transfer) => transfers.push((attachment.key.clone(), transfer)),
                    Err(error) => {
                        tracing::debug!(error = %error, "legacy offline image descriptor is unusable");
                    }
                }
            }
            if transfers.is_empty() {
                refused += 1;
                continue;
            }
            tasks.push(OfflineBodyTask {
                expectation: expectation.clone(),
                transfers,
            });
        }

        // Fetch the bodies at most `MAX_ATTACHMENT_TASKS_PER_SESSION` at a time.
        // Each body gets its **own** `body_timeout` budget, measured when its
        // chunk starts: a slow transfer in one chunk can never consume the budget
        // of a later image, so a batch larger than the concurrency limit still
        // makes progress. Dropping a timed-out future closes its socket and
        // releases its slot before the next chunk (or the retry) starts.
        let mut failed = Vec::new();
        let mut cursor = 0_usize;
        while cursor < tasks.len() {
            if *cancel.borrow() || session.attachments_cancelled() {
                return OfflineAttempt::Aborted;
            }
            let end = (cursor + MAX_ATTACHMENT_TASKS_PER_SESSION).min(tasks.len());
            let chunk = &tasks[cursor..end];
            let mut outcomes = Vec::with_capacity(chunk.len());
            if chunk.len() == 1 {
                let outcome = tokio::time::timeout(
                    self.body_timeout,
                    self.run_offline_body(
                        session,
                        account,
                        &chunk[0],
                        sink,
                        host,
                        token,
                        token_kcs,
                        cancel.clone(),
                        stored,
                    ),
                )
                .await
                .unwrap_or(BodyOutcome::Failed);
                outcomes.push(outcome);
            } else {
                let first = tokio::time::timeout(
                    self.body_timeout,
                    self.run_offline_body(
                        session,
                        account,
                        &chunk[0],
                        sink,
                        host,
                        token,
                        token_kcs,
                        cancel.clone(),
                        stored,
                    ),
                );
                let second = tokio::time::timeout(
                    self.body_timeout,
                    self.run_offline_body(
                        session,
                        account,
                        &chunk[1],
                        sink,
                        host,
                        token,
                        token_kcs,
                        cancel.clone(),
                        stored,
                    ),
                );
                let (first, second) = tokio::join!(first, second);
                outcomes.push(first.unwrap_or(BodyOutcome::Failed));
                outcomes.push(second.unwrap_or(BodyOutcome::Failed));
            }
            for (task, outcome) in chunk.iter().zip(outcomes) {
                if outcome != BodyOutcome::Stored {
                    failed.push(task.expectation.clone());
                }
            }
            cursor = end;
        }
        OfflineAttempt::Done { refused, failed }
    }
}

/// Joins one batch of expectations to one parsed index without guessing.
///
/// Returns the unique matches and the number of records refused permanently:
/// an ambiguous or absent index entry is not retried, because the same index
/// would refuse it again. Only a failed download is transient.
fn join_offline_batch<'a>(
    entries: &'a [modern_rtx_legacy_protocol::offline_index::OfflineIndexEntry],
    expectations: &'a [OfflineExpectation],
) -> (
    Vec<(
        &'a OfflineExpectation,
        &'a modern_rtx_legacy_protocol::offline_index::OfflineIndexEntry,
    )>,
    usize,
) {
    use modern_rtx_legacy_protocol::offline_correlation::{OfflineIndexMatcher, OfflineMatch};

    let mut matcher = OfflineIndexMatcher::new(entries);
    let mut matched = Vec::new();
    let mut refused = 0_usize;
    for expectation in expectations {
        match matcher.match_record(&expectation.match_key()) {
            OfflineMatch::Unique(entry) => matched.push((expectation, entry)),
            OfflineMatch::Ambiguous | OfflineMatch::NotFound => refused += 1,
        }
    }
    (matched, refused)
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

/// Pops the next runnable entry, enforcing the slot limit under the queue lock.
///
/// The returned flag says whether the entry consumed a transfer slot. An
/// offline batch never does: it only prepares 8003 transfers, so it may run
/// while both slots are taken and must not take one from the bodies it
/// enqueues.
fn take_queued(session: &Arc<LiveSession>, timeout: Duration) -> Option<(QueuedAttachment, bool)> {
    let mut queue = session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if session.attachments_cancelled() {
        queue.clear();
        return None;
    }
    queue.expire(timeout);
    let full =
        session.attachment_active.load(Ordering::Acquire) >= MAX_ATTACHMENT_TASKS_PER_SESSION;
    if full {
        let index = queue
            .items
            .iter()
            .position(|item| matches!(item.kind, QueuedKind::Offline { .. }))?;
        let entry = queue.items.remove(index)?;
        // Count the handoff while the queue lock still covers the removal, so a
        // concurrent cancel+join cannot observe zero before the reservation is
        // released.
        if let Some(batch) = &entry.batch {
            batch.note_dequeued();
        }
        return Some((entry, false));
    }
    let entry = queue.items.pop_front()?;
    let counted = matches!(entry.kind, QueuedKind::Live(_));
    if let Some(batch) = &entry.batch {
        batch.note_dequeued();
    }
    if counted {
        session.attachment_active.fetch_add(1, Ordering::AcqRel);
    }
    Some((entry, counted))
}

/// Drops expired entries even with no auth record and no further gateway
/// events.
///
/// The loop stops when the session is cancelled, when another watchdog owns the
/// flag, or when no entry is left to expire. An expired offline batch reports
/// `Failed` from the queue lock, so a waiting pull learns that its job is gone
/// instead of waiting for the report budget.
async fn expiry_loop(session: Arc<LiveSession>, timeout: Duration, epoch: u64) {
    let mut cancel = session.image_cancel.subscribe();
    loop {
        if session.attachments_cancelled() || session.image_expiry.load(Ordering::Acquire) != epoch
        {
            break;
        }
        let wait = {
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.expire(timeout);
            queue.next_expiry(timeout)
        };
        let Some(wait) = wait else {
            // Decide under the lock: an enqueue after this check must see the
            // flag cleared and start a new watchdog.
            let mut queue = session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.expire(timeout);
            if queue.next_expiry(timeout).is_none() {
                release_expiry(&session, epoch);
                break;
            }
            continue;
        };
        tokio::select! {
            _ = cancel.changed() => break,
            _ = tokio::time::sleep(wait) => {}
        }
    }
    finish_expiry(&session, epoch);
}

/// Releases the watchdog flag only while `epoch` still owns it.
///
/// The check and the store happen under the queue lock, so a watchdog that
/// already released and a newly armed one cannot interleave into a spurious
/// clear.
fn release_expiry(session: &LiveSession, epoch: u64) {
    let _ = session
        .image_expiry
        .compare_exchange(epoch, 0, Ordering::AcqRel, Ordering::Acquire);
}

/// Final cleanup for one watchdog; never clears a newer owner's flag.
fn finish_expiry(session: &LiveSession, epoch: u64) {
    let mut queue = session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if session.attachments_cancelled() {
        queue.clear();
    }
    if queue.items.is_empty() {
        release_expiry(session, epoch);
    }
}

impl Inner {
    /// The stored configuration with this process's runtime endpoint applied.
    ///
    /// The RTX account stays what the store holds; the address always comes
    /// from the runtime endpoint. A stale row, a row written by an older server
    /// or a row any client influenced can therefore never move a connection,
    /// a reconnect or a session match to another server.
    fn effective_config(&self, stored: LegacyConfig) -> LegacyConfig {
        LegacyConfig {
            rtx_host: self.endpoint.host().to_string(),
            rtx_port: self.endpoint.port(),
            rtx_account: stored.rtx_account,
        }
    }

    /// Takes the one global offline collector for a pull.
    ///
    /// Returns `None` when another account's pull still owns it. The guard is
    /// dropped as soon as the records are collected, so the slow image phase of
    /// one pull never blocks another account's record phase.
    fn take_offline_collector(
        self: &Arc<Self>,
        account: &str,
        frames: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Option<OfflineSlotGuard> {
        let mut slot = self
            .offline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_some() {
            return None;
        }
        *slot = Some(OfflineCollector {
            account: account.to_string(),
            frames,
        });
        Some(OfflineSlotGuard {
            inner: Arc::clone(self),
            admission: Some(Arc::clone(&self.offline_admission)),
        })
    }

    /// Waits for the one global offline collector in fair, bounded admission.
    ///
    /// A waiter registers one FIFO ticket and keeps it for the whole wait, so a
    /// later arrival queues behind it and never overtakes it. Time does not drop
    /// a healthy ticket: the holder's record phase is bounded by the session's
    /// protocol windows and releases the slot (and wakes the next waiter) even
    /// when cancelled. The **bound** is the queue length: a burst beyond
    /// [`OfflinePullTuning::collector_queue_limit`] gets `None`, which the caller
    /// reports as retryable [`OfflinePullError::Busy`]. Dropping this future
    /// (cancellation or session death) removes the ticket and wakes the next.
    async fn await_offline_collector(
        self: &Arc<Self>,
        session: &LiveSession,
        account: &str,
        frames: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Option<OfflineSlotGuard> {
        let mut ticket = self
            .offline_admission
            .register(self.offline_pull.collector_queue_limit)?;
        let poll = self
            .offline_pull
            .collector_poll
            .max(Duration::from_millis(1));
        loop {
            if !session.is_alive() {
                return None;
            }
            if ticket.is_front()
                && let Some(mut guard) = self.take_offline_collector(account, frames.clone())
            {
                ticket.grant();
                guard.admission = Some(Arc::clone(&self.offline_admission));
                return Some(guard);
            }
            tokio::select! {
                biased;
                _ = self.offline_admission.notify.notified() => {}
                // Only a direct (non-queued) holder needs this safety poll.
                _ = tokio::time::sleep(poll) => {}
            }
        }
    }

    /// Returns the account's slot, creating it if this is the first use.
    async fn slot(&self, user_id: &str) -> Arc<AccountSlot> {
        let mut slots = self.slots.lock().await;
        slots
            .entry(user_id.to_string())
            .or_insert_with(|| {
                Arc::new(AccountSlot {
                    connect: Mutex::new(()),
                    state: Mutex::new(SlotState {
                        session: None,
                        runner: None,
                        generation: 0,
                    }),
                })
            })
            .clone()
    }

    /// Returns the accounts that currently hold a live legacy session.
    ///
    /// The slots are collected under the slots lock and the lock is released
    /// before any slot's state lock is taken: the supervisor takes a state lock
    /// and then the slots lock, so the reverse order here could deadlock.
    async fn live_session_accounts(&self) -> Vec<String> {
        let slots: Vec<(String, Arc<AccountSlot>)> = {
            let guard = self.slots.lock().await;
            guard
                .iter()
                .map(|(user_id, slot)| (user_id.clone(), slot.clone()))
                .collect()
        };
        let mut accounts = Vec::new();
        for (user_id, slot) in slots {
            let alive = slot
                .state
                .lock()
                .await
                .session
                .as_ref()
                .is_some_and(|session| session.is_alive());
            if alive {
                accounts.push(user_id);
            }
        }
        accounts
    }

    /// Returns the account's live session, if it holds one.    ///
    /// The session must be alive and must serve the account's **current**
    /// binding: a session of a replaced binding is never used. No session is
    /// created here — the probe rides an existing session, it never logs in.
    async fn live_session(&self, user_id: &str) -> Option<Arc<LiveSession>> {
        let slot = self.slot(user_id).await;
        let session = slot.state.lock().await.session.clone()?;
        if !session.is_alive() {
            return None;
        }
        let config = match self.store.legacy_config(user_id).await {
            Ok(Some(config)) => self.effective_config(config),
            _ => return None,
        };
        session.matches(&config).then_some(session)
    }

    /// Runs one module-RPC probe on the account's live session.
    ///
    /// The probe writes a single `0x0c00` module request and then collects
    /// whatever the server answers while the window is open. The frames it
    /// writes are not messages: no pending reply is registered for them, no
    /// peer is touched and nothing is stored.
    async fn probe_module(
        self: &Arc<Self>,
        user_id: &str,
        request: ModuleProbeRequest,
    ) -> Result<ModuleProbeResponse, ModuleProbeError> {
        validate_module_command(&request.command).map_err(ModuleProbeError::Command)?;
        let session = self
            .live_session(user_id)
            .await
            .ok_or(ModuleProbeError::NoSession)?;

        let receiver = match request.receiver.as_deref() {
            Some(receiver) => {
                validate_receiver_token(receiver).map_err(ModuleProbeError::Receiver)?;
                receiver.to_string()
            }
            None => session.account.clone(),
        };
        let recip = request
            .recip
            .unwrap_or_else(|| observed_recip_byte(&request.module));
        let max_bytes = request
            .max_bytes
            .unwrap_or(MODULE_REPLY_PREVIEW_BYTES as u32)
            .clamp(
                MODULE_REPLY_MIN_PREVIEW_BYTES as u32,
                MODULE_REPLY_MAX_PREVIEW_BYTES as u32,
            ) as usize;
        // The extra items are written after the `Command` item, in the order
        // the request body listed them.
        let extra_items: Vec<ModuleRequestItem<'_>> = request
            .args
            .iter()
            .flat_map(|args| args.items.iter())
            .map(|item| ModuleRequestItem {
                key: &item.key,
                value: &item.value,
            })
            .collect();
        let timeout = Duration::from_millis(u64::from(
            request
                .timeout_ms
                .unwrap_or(DEFAULT_MODULE_PROBE_TIMEOUT_MS)
                .clamp(MIN_MODULE_PROBE_TIMEOUT_MS, MAX_MODULE_PROBE_TIMEOUT_MS),
        ));

        // The slot is taken before the frame goes out, so two probes never
        // share a window, and it is released on every path out of this
        // function — including a cancelled request.
        let (frames_tx, mut frames_rx) =
            tokio::sync::mpsc::channel::<Vec<u8>>(MODULE_PROBE_CHANNEL_CAPACITY);
        {
            let mut slot = self
                .probe
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if slot.is_some() {
                return Err(ModuleProbeError::Busy);
            }
            *slot = Some(ProbeCollector {
                account: user_id.to_string(),
                frames: frames_tx,
            });
        }
        let _guard = ProbeSlotGuard {
            inner: Arc::clone(self),
        };

        let fields = ModuleRequestFields {
            module: &request.module,
            account: &session.account,
            receivers: &receiver,
            command: &request.command,
            unix_seconds: u32::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0),
            opaque_recipient_byte: recip,
            extra_items: &extra_items,
        };
        let (plaintext, _property) =
            build_module_request_body(&fields).map_err(|_| ModuleProbeError::NotEncodable)?;
        let entropy =
            module_probe_entropy(plaintext.len()).ok_or(ModuleProbeError::NotEncodable)?;

        let mut writer = session.writer.lock().await;
        if !session.is_alive() {
            return Err(ModuleProbeError::NoSession);
        }
        let sequence = session.next_sequence.fetch_add(1, Ordering::SeqCst);
        let header = MessageC00Header {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            sequence,
            client_dword_5ebc: session.opaque_dword,
        };
        let built = build_module_request_frame(&fields, &header, &session.message_key, &entropy)
            .map_err(|_| ModuleProbeError::NotEncodable)?;
        if let Err(error) = write_frame(&session, &mut writer, &built.frame, None).await {
            warn!(error = %error, "legacy gateway lost the session while probing a module");
            return Err(ModuleProbeError::NoSession);
        }
        drop(writer);

        let deadline = tokio::time::Instant::now() + timeout;
        let mut collected: Vec<Vec<u8>> = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, frames_rx.recv()).await {
                Ok(Some(bytes)) => collected.push(bytes),
                Ok(None) => break,
                Err(_elapsed) => break,
            }
        }

        let mut replies = Vec::new();
        let mut unrelated = Vec::new();
        let mut status_replies = Vec::new();
        for bytes in &collected {
            match self.decode_probe_frame(&session, bytes, &request.module, &receiver, max_bytes) {
                Some(ProbeFrame::Reply { reply, related }) => {
                    if related {
                        replies.push(reply);
                    } else {
                        unrelated.push(reply);
                    }
                }
                Some(ProbeFrame::Status(status)) => status_replies.push(status),
                None => {}
            }
        }

        Ok(ModuleProbeResponse {
            sent: ModuleProbeSent {
                sequence,
                class: request.module.clone(),
                recip,
                receiver,
            },
            replies,
            unrelated,
            status_replies,
        })
    }

    /// Runs one module-RPC probe on the account's live session and, on success,
    /// starts the information the directory needs.
    ///
    /// The download uses the account's own live session and auth record. It
    /// contacts only [`crate::offline_fetch::DIRECTORY_INFO_HOST`] on the one
    /// evidenced port, so a reply can never redirect it to another service.
    async fn directory_download(
        self: &Arc<Self>,
        user_id: &str,
    ) -> Result<DirectoryDownload, DirectorySyncError> {
        let session = self
            .live_session(user_id)
            .await
            .ok_or(DirectorySyncError::NoSession)?;
        let (token, token_kcs) = self
            .directory_auth(&session)
            .await
            .ok_or(DirectorySyncError::NoSession)?;
        let metadata = self.request_visit_info(&session).await?;
        if metadata.info_svr_port != crate::offline_fetch::DIRECTORY_INFO_PORT {
            return Err(DirectorySyncError::Protocol);
        }
        if !session.is_alive() {
            return Err(DirectorySyncError::NoSession);
        }
        let addresses = vec![SocketAddr::new(
            IpAddr::V4(crate::offline_fetch::DIRECTORY_INFO_HOST),
            crate::offline_fetch::DIRECTORY_INFO_PORT,
        )];
        let blocks = u32::try_from(
            modern_rtx_legacy_protocol::MAX_BQQZIP_CONTAINER_BYTES
                .div_ceil(modern_rtx_legacy_protocol::offline_service::OFFLINE_BLOCK_SIZE),
        )
        .unwrap_or(u32::MAX);
        let params = crate::offline_fetch::InfoFileParams {
            addresses,
            token,
            token_kcs,
            challenge_x: session.opaque_dword,
            challenge_prefix: prefix8(),
            request_prefix: prefix8(),
            transport: TransportConfig {
                max_frame_total: 8192,
                max_received_bytes: modern_rtx_legacy_protocol::MAX_BQQZIP_CONTAINER_BYTES
                    .saturating_add(1024 * 1024),
                max_sent_bytes: 1024 * 1024,
                max_received_frames: usize::try_from(blocks)
                    .unwrap_or(usize::MAX)
                    .saturating_add(32),
                max_sent_frames: usize::try_from(blocks)
                    .unwrap_or(usize::MAX)
                    .saturating_add(32),
                connect_timeout: Duration::from_secs(5),
                read_timeout: Duration::from_secs(10),
                write_timeout: Duration::from_secs(5),
                overall_timeout: DIRECTORY_TRANSFER_TIMEOUT,
            },
            limits: crate::offline_fetch::OfflineFetchLimits {
                max_file_bytes: modern_rtx_legacy_protocol::MAX_BQQZIP_CONTAINER_BYTES,
                max_blocks: blocks,
            },
            sequence: crate::offline_fetch::InfoFetchSequence::Zero,
        };
        let (category, identifier) = metadata.user_list_target();
        let container = crate::offline_fetch::fetch_info_file_bytes(
            &params,
            category,
            identifier,
            modern_rtx_legacy_protocol::MAX_BQQZIP_CONTAINER_BYTES,
        )
        .await
        .map_err(map_directory_fetch_error)?;
        let snapshot = modern_rtx_legacy_protocol::parse_user_list_payload(&container)
            .map_err(map_directory_payload_error)?;
        Ok(DirectoryDownload { metadata, snapshot })
    }

    /// Returns the session's auth record, requesting it when it has not arrived.
    ///
    /// The request is the existing `0x0803` flow: no credential is asked for and
    /// a missing reply surfaces as `None`.
    async fn directory_auth(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
    ) -> Option<(Vec<u8>, [u8; 16])> {
        if let Some(snapshot) = auth_snapshot(session) {
            return Some(snapshot);
        }
        let timeout = self.limits.reply_timeout;
        let _ = self.request_auth_record(session, None, timeout).await;
        auth_snapshot(session)
    }

    /// Sends the `VISITINFO` request and waits for its correlated reply.
    ///
    /// The probe slot is shared with the analysis probe, so two module windows
    /// never overlap on one server. A reply is accepted only when the whole body
    /// names `Tencent.RTX.OrgStruct` with the constant GUID, the document echoes
    /// the command and `Result` is `0`.
    async fn request_visit_info(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
    ) -> Result<modern_rtx_legacy_protocol::VisitInfo, DirectorySyncError> {
        let (frames_tx, mut frames_rx) =
            tokio::sync::mpsc::channel::<Vec<u8>>(MODULE_PROBE_CHANNEL_CAPACITY);
        {
            let mut slot = self
                .probe
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if slot.is_some() {
                return Err(DirectorySyncError::Protocol);
            }
            *slot = Some(ProbeCollector {
                account: session.account.clone(),
                frames: frames_tx,
            });
        }
        let _guard = ProbeSlotGuard {
            inner: Arc::clone(self),
        };

        let extra_items = [ModuleRequestItem {
            key: modern_rtx_legacy_protocol::VISIT_INFO_USER_NAME_KEY,
            value: &session.account,
        }];
        let fields = ModuleRequestFields {
            module: modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
            account: &session.account,
            receivers: modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID,
            command: modern_rtx_legacy_protocol::VISIT_INFO_COMMAND,
            unix_seconds: u32::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0),
            opaque_recipient_byte: observed_recip_byte(
                modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
            ),
            extra_items: &extra_items,
        };
        let (plaintext, _property) =
            build_module_request_body(&fields).map_err(|_| DirectorySyncError::Protocol)?;
        let entropy = module_probe_entropy(plaintext.len()).ok_or(DirectorySyncError::Protocol)?;
        // Taken before the write so a reply whose `a6` is compared against this
        // window can never be judged stale by the time the request reached the
        // socket.
        let request_started = OffsetDateTime::now_utc().unix_timestamp();
        let mut writer = session.writer.lock().await;
        if !session.is_alive() {
            return Err(DirectorySyncError::NoSession);
        }
        let sequence = session.next_sequence.fetch_add(1, Ordering::SeqCst);
        let header = MessageC00Header {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            sequence,
            client_dword_5ebc: session.opaque_dword,
        };
        let built = build_module_request_frame(&fields, &header, &session.message_key, &entropy)
            .map_err(|_| DirectorySyncError::Protocol)?;
        if let Err(error) = write_frame(session, &mut writer, &built.frame, None).await {
            warn!(error = %error, "legacy gateway lost the session while requesting directory metadata");
            return Err(DirectorySyncError::NoSession);
        }
        drop(writer);

        let max_frame_total =
            u16::try_from(self.limits.max_frame_total).map_err(|_| DirectorySyncError::Protocol)?;
        let limits = C01DecryptLimits {
            max_frame_total: MAX_C01_FRAME_TOTAL,
            max_plaintext_len: MAX_C01_PLAINTEXT_BYTES,
        };
        // The reply's `a6` is the server's wall clock, so a
        // reply is only accepted when it is not older than the request window
        // plus clock tolerance. There is no unique echo to match: `a7` is `0/1`,
        // the leading `u16` is unverified and no GUID is echoed, so a reply the
        // same account produced for an earlier attempt inside the tolerance
        // cannot be told apart. The single-waiter slot and the sync cooldown
        // keep that from happening in practice; it is a documented limit.
        let started = tokio::time::Instant::now();
        let deadline = started + DIRECTORY_METADATA_TIMEOUT;
        let mut tally = VisitInfoWaitTally::default();
        let outcome = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break Err(DirectorySyncError::Timeout);
            }
            match tokio::time::timeout(remaining, frames_rx.recv()).await {
                Ok(Some(bytes)) => {
                    tally.record_frame(bytes.len());
                    if !session.is_alive() {
                        break Err(DirectorySyncError::NoSession);
                    }
                    let Ok(decoded) = decode(&bytes, max_frame_total) else {
                        tally.decode_failed += 1;
                        continue;
                    };
                    if decoded.header.type_word != MESSAGE_C01_COMMAND {
                        tally.not_c01 += 1;
                        continue;
                    }
                    let Ok(decrypted) = decrypt_message_c01(&bytes, &session.message_key, &limits)
                    else {
                        tally.decrypt_failed += 1;
                        continue;
                    };
                    let reply = match modern_rtx_legacy_protocol::parse_visit_info_reply(
                        &decrypted.plaintext,
                    ) {
                        Ok(reply) => reply,
                        Err(error) => {
                            tally.record_parse_failure(error);
                            continue;
                        }
                    };
                    tally.record_skew(reply.a6, request_started);
                    match classify_directory_reply(&reply, &session.account, request_started) {
                        DirectoryReplyMatch::Matched => {
                            tally.matched += 1;
                            break Ok(reply.info);
                        }
                        DirectoryReplyMatch::WrongAccount => tally.wrong_account += 1,
                        DirectoryReplyMatch::StaleA6 => tally.stale_a6 += 1,
                    }
                }
                Ok(None) | Err(_) => break Err(DirectorySyncError::Timeout),
            }
        };
        tally.log(started.elapsed());
        outcome
    }

    /// Decodes one frame the receive loop tee'd into the probe.
    ///
    /// A module reply correlates with this probe when it carries the probe's
    /// receiver token or when its class equals the requested module; the
    /// others are rendered but kept apart.
    fn decode_probe_frame(
        &self,
        session: &LiveSession,
        bytes: &[u8],
        module: &str,
        receiver: &str,
        max_bytes: usize,
    ) -> Option<ProbeFrame> {
        let decoded = decode(bytes, self.limits.max_frame_total as u16).ok()?;
        match decoded.header.type_word {
            MESSAGE_C01_COMMAND => {
                let limits = C01DecryptLimits {
                    max_frame_total: MAX_C01_FRAME_TOTAL,
                    max_plaintext_len: MAX_C01_PLAINTEXT_BYTES,
                };
                let decrypted = decrypt_message_c01(bytes, &session.message_key, &limits).ok()?;
                let summary = summarize_module_reply(&decrypted.plaintext, max_bytes);
                let related = summary.class.as_deref() == Some(module)
                    || payload_contains_text(&decrypted.plaintext, receiver);
                Some(ProbeFrame::Reply {
                    reply: ModuleProbeReply {
                        command_word: format!("{:#06x}", MESSAGE_C01_COMMAND),
                        class: summary.class,
                        guid: summary.guid,
                        command_item: summary.command_item,
                        plaintext_hex: summary.plaintext_hex,
                        plaintext_text: summary.plaintext_text,
                    },
                    related,
                })
            }
            MESSAGE_C00_COMMAND => {
                let limits = C00ReplyLimits {
                    max_frame_total: MAX_REPLY_FRAME_TOTAL,
                    max_plaintext_len: MAX_REPLY_PLAINTEXT_BYTES,
                };
                let body = parse_c00_reply_status(bytes, &session.message_key, &limits).ok()?;
                let status = match body {
                    C00ReplyBody::Accepted => "accepted",
                    C00ReplyBody::Refused => "refused",
                    C00ReplyBody::Empty => "empty",
                    C00ReplyBody::UnrecognisedStatus { .. } => "unrecognised",
                };
                Some(ProbeFrame::Status(ModuleProbeStatusReply {
                    command_word: format!("{:#06x}", MESSAGE_C00_COMMAND),
                    status: status.to_string(),
                }))
            }
            _ => None,
        }
    }

    /// Ensures a live session and a running receive loop exist for `user_id`.
    ///
    /// The connection attempt is serialised by the slot's `connect` lock, so
    /// two concurrent callers open one socket between them. The `state` lock
    /// is **not** held across the network work: a status read or a teardown
    /// never waits for a handshake.
    ///
    /// A session that is dead, or that belongs to a replaced binding, is
    /// replaced. Restricted to a receive-start the coordinator may have
    /// invalidated in the meantime.
    async fn ensure_session_gated(
        self: &Arc<Self>,
        user_id: &str,
        gate: &ReceiveGate,
    ) -> Result<Arc<LiveSession>, GatewayOutcome> {
        let slot = self.slot(user_id).await;
        let _connect = slot.connect.lock().await;
        self.session_for(user_id, &slot, true, Some(gate.session()))
            .await
            .map_err(SessionFailure::outcome)
    }

    /// Like [`Self::ensure_session_gated`], restricted to a send authorization
    /// the coordinator may have invalidated in the meantime.
    async fn ensure_session_for_send(
        self: &Arc<Self>,
        user_id: &str,
        gate: &SessionGate,
    ) -> Result<Arc<LiveSession>, GatewayOutcome> {
        let slot = self.slot(user_id).await;
        let _connect = slot.connect.lock().await;
        self.session_for(user_id, &slot, true, Some(gate))
            .await
            .map_err(SessionFailure::outcome)
    }

    /// Returns the account's live session, establishing one if needed.
    ///
    /// `install_supervisor` is false when the supervisor itself asks for a
    /// session: it must not replace the supervisor task that is calling it.
    /// The caller must hold the slot's `connect` lock.
    async fn session_for(
        self: &Arc<Self>,
        user_id: &str,
        slot: &Arc<AccountSlot>,
        install_supervisor: bool,
        gate: Option<&SessionGate>,
    ) -> Result<Arc<LiveSession>, SessionFailure> {
        // A superseded authorization must not reuse or install a session.
        if gate.is_some_and(|gate| !gate.is_current()) {
            return Err(SessionFailure::Unreachable);
        }
        // One consistent snapshot: a config from one bind must never be paired
        // with a credential binding from another. The address comes from the
        // runtime endpoint, never from the stored row.
        let (config, binding) = match self.store.legacy_binding_and_config(user_id).await {
            Ok(Some((config, Some(binding)))) => (self.effective_config(config), binding),
            Ok(_) => return Err(SessionFailure::Unavailable),
            Err(error) => {
                warn!(%error, "legacy gateway could not read the account binding");
                return Err(SessionFailure::Unavailable);
            }
        };

        // A live session for the **current** binding is reused. The check is
        // against the binding, so a replaced binding never reuses the old
        // connection.
        {
            let state = slot.state.lock().await;
            if let Some(session) = state.session.as_ref()
                && session.is_alive()
                && session.serves(&config, &binding)
                && session.binding_generation() == state.generation
            {
                return Ok(session.clone());
            }
        }

        let generation = slot.state.lock().await.generation;
        let addresses = match self.resolve(&config.rtx_host, config.rtx_port).await {
            Ok(addresses) => addresses,
            Err(failure) => {
                warn!(
                    account = %user_id,
                    failure = %failure,
                    "legacy gateway could not resolve the configured server"
                );
                return Err(SessionFailure::Unreachable);
            }
        };

        let session = match tokio::time::timeout(
            self.limits.handshake_timeout,
            self.establish(&addresses, &config, &binding, generation),
        )
        .await
        {
            Ok(Ok(session)) => Arc::new(session),
            Ok(Err(failure)) => {
                warn!(
                    account = %user_id,
                    failure = %failure,
                    "legacy gateway session is unreachable"
                );
                return Err(match failure {
                    ConnectFailure::LoginRefused => SessionFailure::Rejected,
                    ConnectFailure::Transport(_)
                    | ConnectFailure::Closed
                    | ConnectFailure::Handshake(_)
                    | ConnectFailure::NoAddress => SessionFailure::Unreachable,
                });
            }
            Err(_elapsed) => {
                warn!(
                    account = %user_id,
                    "legacy gateway handshake deadline expired"
                );
                return Err(SessionFailure::Unreachable);
            }
        };

        // The binding may have been replaced while the handshake ran: the
        // session then points at the old server and is discarded.
        let (current_config, current_binding) =
            match self.store.legacy_binding_and_config(user_id).await {
                Ok(Some((config, Some(binding)))) => (self.effective_config(config), binding),
                _ => return Err(SessionFailure::Unavailable),
            };
        if !session.serves(&current_config, &current_binding) {
            warn!(
                account = %user_id,
                "legacy gateway discarded a session whose binding was replaced"
            );
            return Err(SessionFailure::Unreachable);
        }

        let mut state = slot.state.lock().await;
        // A quiesce or unbind invalidates the gate before it takes this lock.
        // Checking here, under the same lock as the install, means the session
        // is either torn down by that teardown or never installed at all.
        if gate.is_some_and(|gate| !gate.is_current()) {
            return Err(SessionFailure::Unreachable);
        }
        if state.generation != generation {
            // The account was unbound or rebound while the handshake ran.
            return Err(SessionFailure::Unreachable);
        }
        // A replacement session gets a supervisor of its own. The old runner
        // is taken out here, not merely tested: it may still be alive and
        // reading the socket of the **old** session, and leaving it in place
        // would leave the new connection with nobody reading it.
        let stale_runner = if install_supervisor {
            state.runner.take()
        } else {
            None
        };
        let replaced = state.session.replace(session.clone());
        drop(state);

        if let Some(old) = replaced
            && !Arc::ptr_eq(&old, &session)
        {
            // A replaced session must not keep an image transfer alive with
            // its old token, connection or transfer keys.
            old.mark_dead();
        }

        // The stop happens outside the state lock: the loop takes that lock
        // on its way out, so stopping it under the lock could deadlock.
        if let Some(runner) = stale_runner {
            runner.stop(Duration::from_secs(2)).await;
        }

        if install_supervisor {
            let mut state = slot.state.lock().await;
            let installed = state
                .session
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &session));
            if state.generation != generation {
                // A rebind ran while the old runner was stopping. If it
                // adopted this very session, the connection serves the stored
                // binding: keep it and make sure it has a supervisor. Any other
                // outcome was an unbind or a non-serving rebind, so discard.
                if installed {
                    self.ensure_supervisor(user_id, &mut state, &session);
                    return Ok(session);
                }
                return Err(SessionFailure::Unreachable);
            }
            // `connect` is held, so no other connect replaced this session; a
            // teardown would have bumped the generation above.
            if installed {
                self.ensure_supervisor(user_id, &mut state, &session);
            }
        }
        Ok(session)
    }

    /// Resolves the configured host and port into socket addresses.
    ///
    /// A numeric literal is used as it is; an IPv6 literal may be written
    /// bare (`::1`) or in brackets (`[::1]`). A hostname is resolved with the
    /// system resolver under the connect deadline.
    ///
    /// # The target is the operator's runtime endpoint
    ///
    /// The host and port come from this process's validated runtime
    /// configuration, never from a client or from a stored binding row, so no
    /// account can point the server at another address. The address is never
    /// fetched from a URL and the port is never taken from the host, so the
    /// reachable surface is exactly one TCP connect.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ResolveFailure> {
        resolve_host(host, port, self.limits.connect_timeout).await
    }

    /// Establishes the account's legacy session: connect, then run the
    /// two-step LOGIN handshake with the stored digests.
    ///
    /// Every failure is typed and every partial connection is dropped with the
    /// local `transport` binding, so a failed attempt never lingers as a
    /// half-open session. The handshake is bounded by the caller's
    /// [`LiveGatewayLimits::handshake_timeout`].
    ///
    /// A hostname may resolve to several addresses; each candidate is tried
    /// in turn, so a host that answers on IPv6 is reached even when IPv4 is
    /// listed first.
    async fn establish(
        &self,
        addresses: &[SocketAddr],
        config: &LegacyConfig,
        binding: &LegacyBinding,
        generation: u64,
    ) -> Result<LiveSession, ConnectFailure> {
        let mut failure = ConnectFailure::NoAddress;
        for address in addresses {
            match self
                .establish_one(*address, config, binding, generation)
                .await
            {
                Ok(session) => return Ok(session),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    /// Establishes the session on one resolved address.
    async fn establish_one(
        &self,
        address: SocketAddr,
        config: &LegacyConfig,
        binding: &LegacyBinding,
        generation: u64,
    ) -> Result<LiveSession, ConnectFailure> {
        let transport = FramedTcp::connect(address, self.limits.transport_config())
            .await
            .map_err(ConnectFailure::Transport)?;
        let (mut reader, mut writer) = transport.split().map_err(ConnectFailure::Transport)?;

        // The connection-local level-1 frame key is echoed in clear in every
        // request, so it is not a shared secret; a per-attempt deterministic
        // seed keeps runs reproducible without pretending it is cryptography.
        let seed = self.next_key_seed.fetch_add(1, Ordering::Relaxed);
        let k14 = Key16::from_bytes(frame_key_from_seed(seed));
        let credential = CredentialDigests::from_digests(
            Digest16::from_bytes(*binding.primary()),
            Digest16::from_bytes(match binding.secondary() {
                Some(secondary) => *secondary,
                None => *binding.primary(),
            }),
        );
        let mut client: Client<CounterByteSource> = Client::from_digests(
            &config.rtx_account,
            credential,
            k14,
            CounterByteSource::new(1),
        )
        .map_err(ConnectFailure::Handshake)?;

        // Three bounded passes cover the whole handshake: the prelogin
        // request out, the login request out after the prelogin reply, and
        // the terminal `Done` after the login reply.
        for _ in 0..3 {
            match client.advance(None) {
                ClientOutcome::Send(frame) => {
                    writer
                        .send_frame(&frame)
                        .await
                        .map_err(ConnectFailure::Transport)?;
                }
                ClientOutcome::AwaitFrame => {
                    let state_before = client.state();
                    let frame = reader
                        .recv_frame()
                        .await
                        .map_err(ConnectFailure::Transport)?
                        .ok_or({
                            // A server that refuses a legacy login does not
                            // send an error frame; it ends the connection after
                            // the prelogin exchange. That is the only
                            // observable form of a refused sign-in.
                            if state_before == ClientState::AwaitLoginReply {
                                ConnectFailure::LoginRefused
                            } else {
                                ConnectFailure::Closed
                            }
                        })?;
                    match client.step(&frame) {
                        ClientOutcome::Send(frame) => {
                            writer
                                .send_frame(&frame)
                                .await
                                .map_err(ConnectFailure::Transport)?;
                        }
                        ClientOutcome::Done {
                            message_key,
                            opaque_dword,
                        } => {
                            return Ok(LiveSession {
                                writer: Mutex::new(writer),
                                reader: Mutex::new(Some(reader)),
                                pending_replies: Mutex::new(Vec::new()),
                                dead: AtomicBool::new(false),
                                death: watch::channel(false).0,
                                message_key,
                                opaque_dword,
                                // The handshake wrote sequences 1 and 2; the
                                // first `0x0c00` frame continues the same
                                // counter.
                                next_sequence: AtomicU16::new(LOGIN_SEQUENCE + 1),
                                session_guid: session_guid_units(),
                                host: config.rtx_host.clone(),
                                port: config.rtx_port,
                                account: config.rtx_account.clone(),
                                id: next_session_id(),
                                binding_generation: AtomicU64::new(generation),
                                binding: *binding,
                                relabel: tokio::sync::Notify::new(),
                                heartbeat_acks: AtomicU64::new(0),
                                auth_record: std::sync::Mutex::new(None),
                                auth_waiter: std::sync::Mutex::new(None),
                                image_cancel: watch::channel(false).0,
                                attachment_queue: std::sync::Mutex::new(AttachmentQueue::new()),
                                attachment_active: AtomicUsize::new(0),
                                image_expiry: AtomicU64::new(0),
                                image_expiry_seq: AtomicU64::new(0),
                                offline_failures: AtomicUsize::new(0),
                                announced_attachments: std::sync::Mutex::new(
                                    AnnouncedAttachments::default(),
                                ),
                            });
                        }
                        ClientOutcome::Failed(error) => {
                            // A login-step failure is the credential decision;
                            // a prelogin-step failure is not.
                            return Err(if state_before == ClientState::AwaitLoginReply {
                                ConnectFailure::LoginRefused
                            } else {
                                ConnectFailure::Handshake(error)
                            });
                        }
                        ClientOutcome::AwaitFrame => {
                            return Err(ConnectFailure::Handshake(ClientError::UnexpectedState {
                                state: client.state(),
                            }));
                        }
                    }
                }
                ClientOutcome::Done {
                    message_key,
                    opaque_dword,
                } => {
                    return Ok(LiveSession {
                        writer: Mutex::new(writer),
                        reader: Mutex::new(Some(reader)),
                        pending_replies: Mutex::new(Vec::new()),
                        dead: AtomicBool::new(false),
                        death: watch::channel(false).0,
                        message_key,
                        opaque_dword,
                        next_sequence: AtomicU16::new(LOGIN_SEQUENCE + 1),
                        session_guid: session_guid_units(),
                        host: config.rtx_host.clone(),
                        port: config.rtx_port,
                        account: config.rtx_account.clone(),
                        id: next_session_id(),
                        binding_generation: AtomicU64::new(generation),
                        binding: *binding,
                        relabel: tokio::sync::Notify::new(),
                        heartbeat_acks: AtomicU64::new(0),
                        auth_record: std::sync::Mutex::new(None),
                        auth_waiter: std::sync::Mutex::new(None),
                        image_cancel: watch::channel(false).0,
                        attachment_queue: std::sync::Mutex::new(AttachmentQueue::new()),
                        attachment_active: AtomicUsize::new(0),
                        image_expiry: AtomicU64::new(0),
                        image_expiry_seq: AtomicU64::new(0),
                        offline_failures: AtomicUsize::new(0),
                        announced_attachments: std::sync::Mutex::new(
                            AnnouncedAttachments::default(),
                        ),
                    });
                }
                ClientOutcome::Failed(error) => return Err(ConnectFailure::Handshake(error)),
            }
        }
        Err(ConnectFailure::Handshake(ClientError::UnexpectedState {
            state: client.state(),
        }))
    }

    /// Starts the receive supervisor of a session.
    ///
    /// The supervisor owns the read half of the connection: no other task ever
    /// reads this session, so a frame can never be read twice or half-read.
    /// It also keeps the session alive — when the connection ends it
    /// re-establishes one, with a bounded backoff and a bounded number of
    /// attempts.
    fn spawn_supervisor(
        self: &Arc<Self>,
        user_id: &str,
        session: Arc<LiveSession>,
    ) -> RunnerHandle {
        let (cancel, cancel_rx) = watch::channel(false);
        let inner = Arc::clone(self);
        let account = user_id.to_string();
        let handle = tokio::spawn(async move {
            inner.supervise(session, account, cancel_rx).await;
        });
        RunnerHandle { cancel, handle }
    }

    /// Ensures the session installed in the slot has a live supervisor.
    ///
    /// The caller must hold the slot state lock. A finished handle is treated
    /// as absent, so a supervisor that exited without clearing the slot cannot
    /// leave an adopted connection unread.
    fn ensure_supervisor(
        self: &Arc<Self>,
        account: &str,
        state: &mut SlotState,
        session: &Arc<LiveSession>,
    ) {
        if !state
            .session
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            return;
        }
        if state.runner.as_ref().is_some_and(RunnerHandle::is_running) {
            return;
        }
        state.runner = Some(self.spawn_supervisor(account, Arc::clone(session)));
    }

    /// Starts the heartbeat task of one session.
    ///
    /// There is exactly one heartbeat task per session. It is stopped by
    /// [`RunnerHandle::stop`] as soon as the session's read loop ends, so a
    /// replacement session never inherits the previous cadence and no task
    /// outlives its connection.
    fn spawn_heartbeat(self: &Arc<Self>, session: Arc<LiveSession>) -> RunnerHandle {
        let (cancel, cancel_rx) = watch::channel(false);
        let inner = Arc::clone(self);
        let handle = tokio::spawn(async move {
            inner.heartbeat_loop(session, cancel_rx).await;
        });
        RunnerHandle { cancel, handle }
    }

    /// Starts one offline-message pull for a freshly ready session.
    ///
    /// The pull task is stopped with the session, exactly like the heartbeat:
    /// it is spawned when a session becomes readable — the same point the
    /// heartbeat starts — and again for the session a reconnect establishes.
    fn spawn_offline_pull(
        self: &Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
    ) -> RunnerHandle {
        let (cancel, cancel_rx) = watch::channel(false);
        let inner = Arc::clone(self);
        let handle = tokio::spawn(async move {
            inner.offline_pull_loop(session, account, cancel_rx).await;
        });
        RunnerHandle { cancel, handle }
    }

    /// Runs one pull, then continues an incomplete one on the same session.
    ///
    /// A batch that outlives its report budget is cancelled and joined by
    /// [`Self::pull_offline`], which returns [`OfflinePullError::Incomplete`]
    /// carrying how many bodies that attempt persisted. Instead of waiting for
    /// the next reconnect, the loop re-pulls on the same connected session:
    /// records are re-delivered idempotently and images a previous attempt
    /// already stored are skipped, so each continuation makes progress.
    ///
    /// Two separate budgets bound the loop, because a slow batch and a
    /// permanently failing one need different answers:
    ///
    /// - a continuation that stored at least one body is **progress**, allowed
    ///   while the cumulative newly stored work stays under
    ///   [`OfflinePullTuning::continuation_work_limit`];
    /// - a continuation that stored nothing is a **no-progress** retry, allowed
    ///   only [`OfflinePullTuning::continuation_no_progress_limit`] times in a
    ///   row, so a body that can never be stored stops instead of spinning.
    ///
    /// [`OfflinePullError::Busy`] is retryable collector contention. It has its
    /// own bounded budget, separate from the image no-progress budget: normal
    /// contention must not consume the retries meant for a body that can never
    /// be stored. Every wait is cancellable with the session.
    ///
    /// Any other failure is contained here: it logs one warning with the error
    /// kind only — no key, message id, account name or message text — and the
    /// session keeps serving.
    async fn offline_pull_loop(
        self: Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
        mut cancel: watch::Receiver<bool>,
    ) {
        if !self.limits.offline_pull {
            return;
        }
        let mut work_done = 0_usize;
        let mut no_progress = 0_usize;
        let mut busy_retries = 0_usize;
        let mut record_retries = 0_usize;
        loop {
            let pull = self.pull_offline(&session, &account);
            tokio::pin!(pull);
            let result = tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return;
                    }
                    pull.await
                }
                result = &mut pull => result,
            };
            let stored = match result {
                Ok(()) => return,
                Err(OfflinePullError::Incomplete { stored }) if session.is_alive() => {
                    busy_retries = 0;
                    record_retries = 0;
                    if stored > 0 {
                        work_done = work_done.saturating_add(stored);
                        no_progress = 0;
                        if work_done >= self.offline_pull.continuation_work_limit {
                            tracing::debug!(
                                stored = work_done,
                                "legacy offline-message pull reached its continuation work budget"
                            );
                            return;
                        }
                    } else {
                        no_progress += 1;
                        if no_progress >= self.offline_pull.continuation_no_progress_limit {
                            warn!(
                                attempts = no_progress,
                                "legacy offline-message pull stored nothing across its retries; it stops until the next reconnect"
                            );
                            return;
                        }
                    }
                    stored
                }
                Err(OfflinePullError::RecordTimeout) if session.is_alive() => {
                    record_retries += 1;
                    if record_retries >= self.offline_pull.record_retry_limit {
                        warn!(
                            attempts = record_retries,
                            "legacy offline-message record phase kept timing out; it stops until the next reconnect"
                        );
                        return;
                    }
                    0
                }
                Err(OfflinePullError::Busy) if session.is_alive() => {
                    busy_retries += 1;
                    if busy_retries >= self.offline_pull.collector_retry_limit {
                        warn!(
                            attempts = busy_retries,
                            "legacy offline-message pull could not take the record collector; it stops until the next reconnect"
                        );
                        return;
                    }
                    0
                }
                Err(error) => {
                    warn!(
                        account = %account,
                        error = %error,
                        "legacy offline-message pull failed"
                    );
                    return;
                }
            };
            tracing::debug!(
                stored,
                work_done,
                no_progress,
                "legacy offline-message pull was incomplete; it continues on the same session"
            );
            let wait = self.offline_pull.continuation_backoff;
            tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// Asks how many messages are queued, fetches them and hands each to the
    /// inbound sink.
    ///
    /// # Offline images
    ///
    /// `GET_OFFMSG_INDEX_3` records carry a title only; an image record's title
    /// is the server-generated `<图片: …>` placeholder, with no `FID`, `KEY`,
    /// `FileSize` or server address. The body — which carries the `<Img>`
    /// descriptor — is downloaded from port 8015 (`cmd 3`/`cmd 4`) and inflated,
    /// then each matched index slice is handed to the ordinary 8003 fetch.
    ///
    /// # Identity
    ///
    /// The record's `MsgID` is an offline-session (thread) id, not a message id:
    /// every message queued in one session shares it, and `CreateTime` has
    /// one-second resolution. The stored key therefore includes the record's
    /// own `CreateTime` **and** its title, so two messages of one thread become
    /// two rows while a repeated pull of the same record stays idempotent. A
    /// record with the same id, second and title remains indistinguishable from
    /// the wire fields and is deduplicated; that residual ambiguity is a
    /// documented limitation, not a correlation guess.
    ///
    /// # Completion
    ///
    /// A record's identity is marked only after the sink stored it (or returned
    /// the row of an identical earlier delivery), so a record whose first store
    /// failed is retried when the server replays it inside the same pull. A
    /// replayed record that was stored neither consumes the distinct-record
    /// budget nor produces a second body. Admission of the body batch is **not**
    /// success: the batch fetches every body over 8003, waits for the store to
    /// accept each one, retries only the bodies that did not persist (bounded),
    /// treats an ambiguous or absent index entry as a permanent refusal, and the
    /// pull returns [`OfflinePullError::Incomplete { stored }`] whenever a body
    /// is missing; `stored` says how many bodies this attempt persisted. The pull
    /// loop then continues on the same connected session (bounded by
    /// [`OfflinePullTuning::continuation_work_limit`] while progress is made and
    /// [`OfflinePullTuning::continuation_no_progress_limit`] otherwise); the next
    /// attempt skips images this one already stored, so a batch larger than one
    /// report window still makes progress without waiting for a reconnect.
    ///
    /// The global 8000 collector is released as soon as the records are read, so
    /// the slow image phase of one account never blocks another account's pull.
    /// A pull that cannot take the collector waits its turn in a bounded,
    /// cancellation-aware FIFO queue; if it is still held it returns
    /// [`OfflinePullError::Busy`] (retryable) rather than pretending to have
    /// pulled.
    ///
    /// The query and the fetch are ordinary module requests on the live
    /// session; the replies arrive as `0x0c01` frames the receive loop tees to
    /// this pull. Nothing is deleted: the server keeps its copy, so a pull can
    /// be repeated after every reconnect without consuming anything.
    async fn pull_offline(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
    ) -> Result<(), OfflinePullError> {
        if !session.is_alive() {
            return Err(OfflinePullError::NoSession);
        }
        let (frames_tx, frames_rx) =
            tokio::sync::mpsc::channel::<Vec<u8>>(OFFLINE_PULL_CHANNEL_CAPACITY);
        let Some(guard) = self
            .await_offline_collector(session, account, frames_tx)
            .await
        else {
            if !session.is_alive() {
                return Err(OfflinePullError::NoSession);
            }
            return Err(OfflinePullError::Busy);
        };

        let records = match tokio::time::timeout(
            self.offline_pull.record_timeout,
            self.collect_offline_records(session, account, guard, frames_rx),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => return Err(OfflinePullError::RecordTimeout),
        };
        let count = records.count;
        let delivered = records.delivered;
        let duplicates = records.duplicates;
        let expectations = records.expectations;
        if count == 0 {
            return Ok(());
        }

        if delivered == 0 {
            return Err(OfflinePullError::FetchTimeout);
        }

        // Admission is not success: wait for the batch's own outcome so a
        // transient download failure is reported as an incomplete pull instead
        // of a completed one. A batch that outlives this budget is cancelled and
        // joined, so it cannot still store or announce an image afterwards.
        let mut refused = 0_usize;
        if !expectations.is_empty()
            && let Some(sink) = self.sink.get()
        {
            let (completion, report) = oneshot::channel();
            let Some(batch) = self
                .image_coord
                .enqueue_offline(
                    session,
                    account,
                    expectations,
                    Arc::clone(sink),
                    Some(completion),
                )
                .await
            else {
                return Err(OfflinePullError::Incomplete { stored: 0 });
            };
            let mut lease = BatchLease::new(&self.image_coord, session, &batch);
            let report = report;
            tokio::pin!(report);
            match tokio::time::timeout(self.offline_pull.report_timeout, report.as_mut()).await {
                Ok(Ok(OfflineBatchReport::Done { refused: count, .. })) => {
                    lease.disarm();
                    refused = count;
                }
                Ok(Ok(OfflineBatchReport::Failed {
                    stored: body_stored,
                })) => {
                    lease.disarm();
                    self.image_coord.cancel_offline_batch(session, &batch).await;
                    return Err(OfflinePullError::Incomplete {
                        stored: body_stored,
                    });
                }
                Ok(Err(_)) => {
                    lease.disarm();
                    self.image_coord.cancel_offline_batch(session, &batch).await;
                    return Err(OfflinePullError::Incomplete { stored: 0 });
                }
                Err(_) => {
                    // The report budget expired while bodies were still running.
                    // Cancel and join, then read the final report the batch still
                    // sends: it carries how many bodies this attempt persisted,
                    // which is what tells the continuation whether it made
                    // progress or is retrying a permanently failing body.
                    lease.disarm();
                    self.image_coord.cancel_offline_batch(session, &batch).await;
                    let stored = match report.await {
                        Ok(OfflineBatchReport::Done { stored, .. }) => stored,
                        Ok(OfflineBatchReport::Failed { stored }) => stored,
                        Err(_) => 0,
                    };
                    return Err(OfflinePullError::Incomplete { stored });
                }
            }
        }

        // The server can report more queued records than it hands out; keep the
        // observed numbers visible without another probe. No content is logged.
        tracing::debug!(
            count = count,
            delivered = delivered,
            duplicates = duplicates,
            refused = refused,
            "legacy offline-message pull finished"
        );
        Ok(())
    }

    /// One pull's record phase: the count and every matched record, read while
    /// holding the global collector.
    ///
    /// The caller bounds this phase with [`OfflinePullTuning::record_timeout`].
    /// Returning or being dropped releases the collector (the guard is owned
    /// here), so a stuck sink or store cannot keep the next queued account
    /// waiting.
    async fn collect_offline_records(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        guard: OfflineSlotGuard,
        mut frames_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> Result<OfflineRecordBatch, OfflinePullError> {
        let _guard = guard;
        let window = self
            .limits
            .offline_pull_timeout
            .max(Duration::from_millis(50));
        self.send_offline_command(session, account, OFFMSG_COUNT_COMMAND)
            .await?;

        let count_deadline = tokio::time::Instant::now() + window;
        let count = self
            .await_offline_count(session, &mut frames_rx, count_deadline)
            .await?;
        if count == 0 {
            return Ok(OfflineRecordBatch {
                count,
                delivered: 0,
                duplicates: 0,
                expectations: Vec::new(),
            });
        }
        let expected = usize::try_from(count)
            .unwrap_or(usize::MAX)
            .min(MAX_OFFLINE_PULL_RECORDS);

        self.send_offline_command(session, account, OFFMSG_INDEX_COMMAND)
            .await?;

        let limits = OfflineRecordLimits {
            max_body_bytes: MAX_OFFLINE_RECORD_BYTES,
            max_field_bytes: MAX_OFFLINE_FIELD_BYTES,
        };
        let deadline = tokio::time::Instant::now() + window;
        let mut delivered = 0_usize;
        let mut identities = OfflinePullIdentities::default();
        let mut expectations = Vec::new();
        // Duplicates must not consume the distinct-record budget (the server's
        // count may include a replayed record), but they must not extend the
        // read forever either.
        let frame_budget = expected.saturating_add(MAX_OFFLINE_PULL_DUPLICATES);
        let mut frames_read = 0_usize;
        while delivered < expected && frames_read < frame_budget {
            frames_read += 1;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let bytes = match tokio::time::timeout(remaining, frames_rx.recv()).await {
                Ok(Some(bytes)) => bytes,
                _ => break,
            };
            let Some(plaintext) = self.decrypt_c01_plaintext(session, &bytes) else {
                continue;
            };
            let Ok(record) = parse_offline_record(&plaintext, account, &limits) else {
                // A count document and any non-record reply land here; they
                // are not records and are simply skipped.
                continue;
            };
            if record.sender == account {
                // A record whose receiver list names only the owner has no
                // peer to attribute the message to.
                continue;
            }
            // One identity is one message: a record replayed inside the same
            // pull is not a second message, does not consume the budget and
            // must not produce a second body expectation. The identity is only
            // marked after a successful store below, so a record whose store
            // failed is retried when the server replays it.
            if identities.contains(&record.msg_id, record.create_time, &record.title) {
                identities.duplicate();
                continue;
            }
            let needs_offline_body =
                record.title.starts_with("<图片:") || record.title.starts_with("<文件:");
            if needs_offline_body {
                // `GET_OFFMSG_INDEX_3` carries only this placeholder, never the
                // `<Img>` descriptor. The body is retrieved from port 8015 and
                // joined to its index entry by the record's `MsgID` plus its
                // own `CreateTime`; the placeholder title only narrows.
                tracing::debug!(
                    "legacy offline record is an image/file placeholder; its body is queued"
                );
            }
            let Some(sink) = self.sink.get() else {
                warn!("legacy offline-message pull has no sink; the record is dropped");
                break;
            };
            let offline_msg_id = record.msg_id;
            let create_time = record.create_time;
            let title = record.title;
            let sender = record.sender;
            let receivers = record.receivers;
            // The stored identity is per message, not per thread: the same
            // `MsgID` names every message of one offline session, and
            // `CreateTime` has one-second resolution, so the key also carries
            // the record's title. Two messages of one thread therefore produce
            // two rows while a repeated delivery still deduplicates. Only a
            // record with the same id, second and title is indistinguishable.
            let stored = sink
                .deliver_inbound(InboundMessage {
                    account_id: account.to_string(),
                    peer: sender.clone(),
                    text: title.clone(),
                    message_id: InboundMessageId::Offline {
                        msg_id: offline_msg_id.clone(),
                        create_time,
                        title: title.clone(),
                    },
                    prefix: None,
                })
                .await;
            let Some(stored_message_id) = stored else {
                // A row that could not be written is not a delivered record:
                // counting it would stop the pull early and hide the loss. Its
                // identity stays unmarked, so a replay in this pull retries it.
                tracing::warn!("legacy offline record could not be stored");
                continue;
            };
            identities.record(&offline_msg_id, create_time, &title);
            if needs_offline_body {
                expectations.push(OfflineExpectation {
                    offline_msg_id,
                    create_time,
                    title,
                    sender,
                    receivers,
                    stored_message_id,
                });
            }
            delivered += 1;
        }

        Ok(OfflineRecordBatch {
            count,
            delivered,
            duplicates: identities.duplicates,
            expectations,
        })
    }

    /// Waits for the count query's reply and reads its `Count` item.
    async fn await_offline_count(
        &self,
        session: &LiveSession,
        frames: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
        deadline: tokio::time::Instant,
    ) -> Result<u32, OfflinePullError> {
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(OfflinePullError::CountTimeout);
            }
            let bytes = match tokio::time::timeout(remaining, frames.recv()).await {
                Ok(Some(bytes)) => bytes,
                _ => return Err(OfflinePullError::CountTimeout),
            };
            let Some(plaintext) = self.decrypt_c01_plaintext(session, &bytes) else {
                continue;
            };
            if let Some(count) = scan_offline_count(&plaintext) {
                return Ok(count);
            }
        }
    }

    /// Writes one `Tencent.RTX.OffMsgModule` command on the session.
    async fn send_offline_command(
        &self,
        session: &LiveSession,
        account: &str,
        command: &str,
    ) -> Result<(), OfflinePullError> {
        let fields = ModuleRequestFields {
            module: OFFMSG_MODULE_CLASS,
            account,
            receivers: OFFMSG_MODULE_GUID,
            command,
            unix_seconds: u32::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0),
            opaque_recipient_byte: 0,
            extra_items: &[],
        };
        let (plaintext, _property) =
            build_module_request_body(&fields).map_err(|_| OfflinePullError::NotEncodable)?;
        let entropy = entropy_for(plaintext.len()).map_err(|_| OfflinePullError::NotEncodable)?;

        let mut writer = session.writer.lock().await;
        if !session.is_alive() {
            return Err(OfflinePullError::NoSession);
        }
        let sequence = session.next_sequence.fetch_add(1, Ordering::SeqCst);
        let header = MessageC00Header {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            sequence,
            client_dword_5ebc: session.opaque_dword,
        };
        let built = build_module_request_frame(&fields, &header, &session.message_key, &entropy)
            .map_err(|_| OfflinePullError::NotEncodable)?;
        write_frame(session, &mut writer, &built.frame, None)
            .await
            .map_err(|_| OfflinePullError::Write)
    }

    /// Decrypts one inbound `0x0c01` frame the tee captured.
    fn decrypt_c01_plaintext(&self, session: &LiveSession, bytes: &[u8]) -> Option<Vec<u8>> {
        let limits = C01DecryptLimits {
            max_frame_total: MAX_C01_FRAME_TOTAL,
            max_plaintext_len: MAX_C01_PLAINTEXT_BYTES,
        };
        decrypt_message_c01(bytes, &session.message_key, &limits)
            .ok()
            .map(|decrypted| decrypted.plaintext)
    }

    /// Writes a heartbeat every [`LiveGatewayLimits::heartbeat_interval`].
    ///
    /// The first tick of a Tokio interval is immediate, so it is consumed
    /// before the loop: the first heartbeat is written one full interval after
    /// the session is established, matching the observed cadence rather than
    /// firing at connect time.
    async fn heartbeat_loop(
        self: Arc<Self>,
        session: Arc<LiveSession>,
        mut cancel: watch::Receiver<bool>,
    ) {
        let interval = self.limits.heartbeat_interval.max(Duration::from_millis(1));
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return;
                    }
                }
                _ = ticker.tick() => {
                    if !session.is_alive() {
                        return;
                    }
                    self.send_heartbeat(&session).await;
                    self.log_skip_summary();
                }
            }
        }
    }

    /// Classifies a failed body and records it in the skip tally.
    ///
    /// A `Tencent.RTX.*` class other than the chat class makes the frame a
    /// module RPC reply; everything else stays a chat-class failure and keeps
    /// the `warn` at the call site.
    fn classify_body_failure(&self, plaintext: &[u8]) -> BodyParseFailure {
        match sniff_module_class(plaintext) {
            Some(class) => {
                self.skips.record_module_frame(&class);
                BodyParseFailure::ModuleFrame { class }
            }
            None => {
                SkipCounters::bump(&self.skips.unparsable_bodies);
                BodyParseFailure::ChatClass
            }
        }
    }

    /// Logs the cumulative skip counters once per heartbeat tick.
    ///
    /// It stays silent while nothing has been skipped, so a healthy session
    /// adds no line. Once a frame has been skipped the tally repeats at the
    /// heartbeat cadence, which is how the skip rate is read without the
    /// opt-in per-frame trace. Module frames are grouped by protocol class
    /// (bounded to [`MAX_MODULE_CLASSES_IN_SUMMARY`] names) and kept apart from
    /// chat-class bodies that failed to parse.
    fn log_skip_summary(&self) {
        let skips = &self.skips;
        let total = skips.total();
        if total == 0 {
            return;
        }
        tracing::info!(
            skipped_malformed_frames = skips.malformed_frames.load(Ordering::Relaxed),
            skipped_unparsable_frames = skips.unparsable_frames.load(Ordering::Relaxed),
            skipped_module_frames = skips.module_frames.load(Ordering::Relaxed),
            skipped_module_classes = %skips.module_class_summary(),
            skipped_unparsable_bodies = skips.unparsable_bodies.load(Ordering::Relaxed),
            skipped_unparsable_properties = skips.unparsable_properties.load(Ordering::Relaxed),
            skipped_unparsable_inner_documents =
                skips.unparsable_inner_documents.load(Ordering::Relaxed),
            skipped_invalid_senders = skips.invalid_senders.load(Ordering::Relaxed),
            skipped_invalid_texts = skips.invalid_texts.load(Ordering::Relaxed),
            skipped_total = total,
            trace_inbound = self.limits.trace_inbound,
            "legacy receive loop skip tally"
        );
    }

    /// Writes one `0x0805` heartbeat on the session.
    ///
    /// The writer lock and the sequence allocator are the same ones a send
    /// uses, so a heartbeat cannot be written between the three frames of a
    /// message, and no sequence is reused. A heartbeat registers **no** pending
    /// reply: the server's answer is counted by the read loop and dropped, not
    /// handed to a chat waiter.
    async fn send_heartbeat(&self, session: &Arc<LiveSession>) {
        let mut writer = session.writer.lock().await;
        if !session.is_alive() {
            return;
        }
        let sequence = session.next_sequence.fetch_add(1, Ordering::SeqCst);
        let frame = match build_heartbeat_frame(session, sequence) {
            Ok(frame) => frame,
            Err(error) => {
                warn!(error = %error, "legacy gateway could not encode a heartbeat");
                return;
            }
        };
        if let Err(error) = write_frame(session, &mut writer, &frame, None).await {
            warn!(error = %error, "legacy gateway lost the session while sending a heartbeat");
        }
    }

    /// Opens one received `0x0803` body and stores the record it carries.
    ///
    /// Only the shapes are logged — the reply length, the token length and the
    /// presence of `TokenKcs` — never the bytes. A body that does not open or
    /// parse is a debug line, not a session failure.
    fn handle_auth_record(&self, session: &Arc<LiveSession>, bytes: &[u8]) {
        let parsed = self.parse_auth_record_frame(session, bytes);
        if parsed.is_some() {
            // A transfer that arrived before this reply was queued, not
            // dropped; it starts now that the handshake can be authorised.
            self.image_coord.start_ready(session);
        }
        let reply = AuthReply {
            bytes: bytes.len(),
            parsed: parsed.is_some(),
        };
        if let Some(sender) = session
            .auth_waiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let _ = sender.send(reply);
        }
    }

    /// Decrypts and parses one auth-record frame and stores its token.
    ///
    /// Returns the token length on success. The decrypt key is the session's
    /// `0x0412` key, exactly the slot the native receiver uses for `0x0803`.
    fn parse_auth_record_frame(&self, session: &Arc<LiveSession>, bytes: &[u8]) -> Option<usize> {
        let frame = decode(bytes, self.limits.max_frame_total as u16).ok()?;
        let record = match decrypt_auth_record(frame.body, &session.message_key) {
            Ok(record) => record,
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    reply_bytes = bytes.len(),
                    "legacy gateway could not open an auth-record reply"
                );
                return None;
            }
        };
        let token_bytes = record.token.len();
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(record);
        tracing::debug!(
            reply_bytes = bytes.len(),
            token_bytes,
            token_kcs = "present",
            "legacy gateway stored the auth record"
        );
        Some(token_bytes)
    }

    /// Sends one `0x0803` request and waits for the reply the read loop routes.
    ///
    /// The request plaintext is empty, matching the observed client body; an
    /// explicit `word` builds the four-byte experiment instead. It is protected
    /// with the session key. The reply is matched by command in
    /// [`Self::dispatch`], decrypted and parsed there; this function only waits
    /// for its facts. A missing reply is reported as
    /// `reply_bytes: None`, never as an error on the session.
    async fn request_auth_record(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        word: Option<u32>,
        timeout: Duration,
    ) -> Result<AuthRecordFetch, ModuleProbeError> {
        if !session.is_alive() {
            return Err(ModuleProbeError::NoSession);
        }
        let (sender, receiver) = oneshot::channel();
        {
            let mut waiter = session
                .auth_waiter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if waiter.is_some() {
                return Err(ModuleProbeError::Busy);
            }
            *waiter = Some(sender);
        }

        let plaintext = word.map(u32::to_be_bytes);
        let plaintext: &[u8] = plaintext.as_ref().map_or(&[], |bytes| bytes);
        let entropy = match entropy_for(plaintext.len()) {
            Ok(entropy) => entropy,
            Err(_) => {
                session.clear_auth_waiter();
                return Err(ModuleProbeError::NotEncodable);
            }
        };
        let sequence = session.next_sequence.fetch_add(1, Ordering::SeqCst);
        let header = FrameHeader {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            type_word: AUTH_RECORD_COMMAND,
            sequence,
            opaque: session.opaque_dword,
        };
        let frame = match build_auth_record_request_frame_from_plaintext(
            &header,
            plaintext,
            &session.message_key,
            &entropy,
        ) {
            Ok(frame) => frame,
            Err(error) => {
                session.clear_auth_waiter();
                tracing::debug!(error = %error, "legacy gateway could not encode an auth-record request");
                return Err(ModuleProbeError::NotEncodable);
            }
        };

        {
            let mut writer = session.writer.lock().await;
            if !session.is_alive() {
                session.clear_auth_waiter();
                return Err(ModuleProbeError::NoSession);
            }
            if let Err(error) = write_frame(session, &mut writer, &frame, None).await {
                warn!(error = %error, "legacy gateway lost the session while requesting an auth record");
                session.clear_auth_waiter();
                return Err(ModuleProbeError::NoSession);
            }
        }

        let reply = match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(reply)) => Some(reply),
            Ok(Err(_)) | Err(_) => None,
        };
        // A timeout leaves the sender in the slot; clearing it keeps the next
        // request from answering a waiter that is already gone.
        session.clear_auth_waiter();

        let token_bytes = if reply.is_some_and(|reply| reply.parsed) {
            session.auth_record_token_len()
        } else {
            None
        };
        Ok(AuthRecordFetch {
            sequence,
            word,
            plaintext_bytes: plaintext.len(),
            reply_bytes: reply.map(|reply| reply.bytes),
            parsed: reply.is_some_and(|reply| reply.parsed),
            token_bytes,
        })
    }

    /// Issues one `0x0803` request for a freshly readable session.
    ///
    /// The outcome is a debug line only: an absent or unparsable reply must
    /// never fail a login, and the request plaintext is empty exactly as in the
    /// observed outbound capture, not a guessed word.
    fn spawn_auth_record_fetch(self: &Arc<Self>, session: Arc<LiveSession>) {
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            let timeout = inner.limits.reply_timeout;
            match inner.request_auth_record(&session, None, timeout).await {
                Ok(fetch) if fetch.parsed => tracing::debug!(
                    sequence = fetch.sequence,
                    word = ?fetch.word,
                    plaintext_bytes = fetch.plaintext_bytes,
                    reply_bytes = ?fetch.reply_bytes,
                    token_bytes = fetch.token_bytes.unwrap_or(0),
                    token_kcs = "present",
                    "legacy auth-record reply parsed"
                ),
                Ok(fetch) => tracing::debug!(
                    sequence = fetch.sequence,
                    word = ?fetch.word,
                    plaintext_bytes = fetch.plaintext_bytes,
                    reply_bytes = ?fetch.reply_bytes,
                    parsed = false,
                    "legacy auth-record reply absent or unparsable"
                ),
                Err(error) => tracing::debug!(
                    error = %error,
                    "legacy auth-record request did not run"
                ),
            }
        });
    }

    /// Keeps one account's legacy session alive.
    ///
    /// Every session runs its own heartbeat task and its own read loop. When a
    /// session ends, the heartbeat task is stopped before anything else, so it
    /// can never write on a replacement connection with the old cadence.
    ///
    /// The reconnect budget is **per outage**: it is reset when the session
    /// that just ended had received at least one heartbeat acknowledgement,
    /// which is the protocol's own evidence that the server accepts and
    /// maintains connections. A server that accepts and immediately drops
    /// connections never acknowledges one, so the budget still bounds that
    /// loop, and when it is spent the account honestly reports disconnected.
    async fn supervise(
        self: Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
        mut cancel: watch::Receiver<bool>,
    ) {
        let slot = self.slot(&account).await;
        let mut current = session;
        let mut attempt = 0_usize;
        // Parsed chats the last session could not admit; handed to the next one.
        let mut carry: Vec<InboundDeliveryJob> = Vec::new();
        let mut cancelled: bool;
        loop {
            let heartbeat = self.spawn_heartbeat(current.clone());
            // One offline pull per ready session, and therefore one per
            // reconnect too: the queue is drained against the same 8000
            // session that carries live chat frames.
            let pull = self.spawn_offline_pull(current.clone(), account.clone());
            // The auth-record request rides the readable session and is a
            // debug-only, best-effort step: its reply is never required for
            // the session to stay usable.
            self.spawn_auth_record_fetch(current.clone());
            // The delivery actor is keyed by the connection's own generation,
            // never by a fresh read of the mutable slot. The read loop follows
            // the connection when a rebind adopts it into a newer generation,
            // and a disconnect or rebind that does not adopt it leaves the
            // generation behind the slot's, so its admissions fail.
            let outcome = self
                .read_loop(&current, &account, &mut cancel, std::mem::take(&mut carry))
                .await;
            carry = outcome.carry;
            cancelled = outcome.cancelled;
            // A same-binding replacement stops this task under a deadline and
            // may abort it. Preserve the recovered frames in the generation's
            // actor *now*, before heartbeat/pull shutdown, the writer lock or
            // any other cleanup can block past that deadline. The check inside
            // `stash_carry` drops them instead when the generation was retired.
            let recovered = std::mem::take(&mut carry);
            self.stash_carry(&account, current.binding_generation(), recovered)
                .await;
            heartbeat.stop(Duration::from_secs(2)).await;
            pull.stop(Duration::from_secs(2)).await;
            current.mark_dead();
            // Close the damaged connection before reconnecting instead of
            // waiting for the last owner of the session to drop it. A write
            // cancelled midway left a partial frame on the wire; shutting the
            // write direction down makes the peer discard the connection
            // before the replacement. Every writer observes the death signal
            // and drops its write future, so this wait cannot outlive a
            // blocked network write or leave the old socket alive.
            current.writer.lock().await.close();
            // Every pending send is woken: its reply will never arrive.
            let pending = std::mem::take(&mut *current.pending_replies.lock().await);
            for entry in pending {
                // Dropping the sender closes the channel: the sender reads it
                // as a lost connection.
                drop(entry.sender);
            }
            {
                // The slot must not keep pointing at the dead session.
                let mut state = slot.state.lock().await;
                if state
                    .session
                    .as_ref()
                    .is_some_and(|session| Arc::ptr_eq(session, &current))
                {
                    state.session = None;
                }
            }
            if cancelled {
                break;
            }
            // A session that completed at least one heartbeat exchange proved
            // the server maintains connections; the outage that ended it was
            // not a tight accept-and-drop loop, so the budget starts over.
            if current.heartbeat_acks.load(Ordering::Relaxed) > 0 {
                attempt = 0;
            }
            attempt += 1;
            if attempt > self.limits.max_reconnect_attempts {
                warn!(
                    account = %account,
                    attempts = attempt,
                    "legacy receive loop stopped: the reconnect budget is spent"
                );
                break;
            }
            let backoff = self
                .limits
                .reconnect_backoff
                .saturating_mul(u32::try_from(attempt).unwrap_or(u32::MAX));
            if Self::wait_for(&mut cancel, backoff).await {
                break;
            }
            // The connect slot is taken cancellation-aware: a replacement
            // session stops this supervisor while it holds that slot, so
            // waiting for it uninterruptibly would make the stop time out and
            // end in an abort.
            let _connect = tokio::select! {
                biased;
                _ = cancel.changed() => break,
                guard = slot.connect.lock() => guard,
            };
            match self.session_for(&account, &slot, false, None).await {
                Ok(session) => current = session,
                Err(SessionFailure::Unavailable) => {
                    warn!(
                        account = %account,
                        "legacy receive loop stopped: the account is no longer bound"
                    );
                    break;
                }
                Err(outcome) => {
                    warn!(
                        account = %account,
                        outcome = ?outcome,
                        "legacy receive loop could not re-establish the session"
                    );
                }
            }
        }
    }

    /// Preserves parsed-but-unadmitted chats for a same-binding replacement.
    ///
    /// The handoff is generation-scoped: it only lives in the current actor's
    /// queue, so it is cancelled and joined with that actor and can never be
    /// delivered into a newer binding. Retirement is decided by the slot
    /// generation, not by why the supervisor stopped: an unbind or rebind has
    /// already bumped it, so the frames are dropped with their keys instead of
    /// being handed to an actor that is about to be retired.
    async fn stash_carry(&self, account: &str, generation: u64, carry: Vec<InboundDeliveryJob>) {
        if carry.is_empty() {
            return;
        }
        let slot = self.slot(account).await;
        let current = slot.state.lock().await.generation;
        let admission = if current == generation {
            self.inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(account)
                .filter(|actor| actor.admission.generation == generation)
                .map(|actor| actor.admission.clone())
        } else {
            None
        };
        match admission {
            Some(admission) => admission.stash_carry(carry),
            None => {
                tracing::warn!(
                    account = %account,
                    frames = carry.len(),
                    "legacy receive carry retired with its binding generation"
                );
            }
        }
    }

    /// Waits for the given duration.
    ///
    /// Returns `true` when the wait was cut short by the cancellation signal.
    async fn wait_for(cancel: &mut watch::Receiver<bool>, duration: Duration) -> bool {
        tokio::select! {
            biased;
            changed = cancel.changed() => changed.is_err() || *cancel.borrow(),
            _ = tokio::time::sleep(duration) => false,
        }
    }

    /// Reads the frames of one session until the connection ends.
    ///
    /// Frames are read first, so a control frame ahead of a full delivery queue
    /// is handled immediately. A chat frame is admitted with bounded
    /// backpressure: when the queue is full the reader waits for room instead
    /// of dropping it. That stops reading further frames (control included)
    /// until room frees, which is the deliberate trade-off: progress is bounded
    /// by the sink, not unlimited.
    ///
    /// A parsed chat that could not be admitted by the time the session dies is
    /// returned in `carry` (together with any frames the transport already
    /// parsed from a coalesced read). The supervisor hands `carry` to the next
    /// session, which admits it before reading anything new, so no accepted
    /// chat is lost and the carry stays bounded by the transport's frame buffer.
    ///
    /// A coordinated rebind that adopts this connection into a newer generation
    /// restarts the loop on that generation's actor; the previous generation's
    /// carry is abandoned rather than delivered into the new binding.
    async fn read_loop(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        cancel: &mut watch::Receiver<bool>,
        mut carry: Vec<InboundDeliveryJob>,
    ) -> ReadOutcome {
        let Some(mut reader) = session.take_reader().await else {
            return ReadOutcome {
                cancelled: false,
                carry,
            };
        };
        // Subscribe before the first death check so a death that happens now
        // cannot be missed.
        let mut death = session.death_watch();

        // A coordinated rebind can adopt this connection into a newer
        // generation. The loop is re-entered then: the old generation's actor
        // is retired, its carry is abandoned (never leaked into the new
        // binding), and the reader continues on the new actor.
        'generation: loop {
            let mut generation = session.binding_generation();
            let mut admission = loop {
                match self.read_admission(session, account, generation).await {
                    ReadAdmission::Ready(admission) => break admission,
                    // The same connection was adopted while the request ran:
                    // retry on its new generation instead of treating this as
                    // retirement.
                    ReadAdmission::Relabeled => {
                        generation = session.binding_generation();
                    }
                    // This connection's generation was truly retired while it
                    // was paused; it must not obtain or write into a newer
                    // actor.
                    ReadAdmission::Retired => {
                        return ReadOutcome {
                            cancelled: false,
                            carry,
                        };
                    }
                }
            };

            // A supervisor that was replaced while its queue was full left the
            // frames it had read in this generation's handoff slot. Deliver them
            // before reading (or admitting) anything newer: a replacement must not
            // reorder the carry behind the new session's frames, and it must not
            // read without bound while that carry waits.
            loop {
                if admission.carry_is_empty() || admission.is_retired() {
                    break;
                }
                tokio::select! {
                    biased;
                    changed = cancel.changed() => {
                        if changed.is_err() || *cancel.borrow() {
                            self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                                .await;
                            return ReadOutcome {
                                cancelled: true,
                                carry,
                            };
                        }
                    }
                    changed = death.changed() => {
                        if changed.is_err() || *death.borrow() || !session.is_alive() {
                            self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                                .await;
                            return ReadOutcome {
                                cancelled: false,
                                carry,
                            };
                        }
                    }
                    _ = session.relabeled() => {
                        if session.binding_generation() != generation {
                            carry.clear();
                            continue 'generation;
                        }
                    }
                    _ = admission.wait_carry_drained() => {}
                }
            }
            if admission.is_retired() {
                // The old generation's handoff must not cross into an adopted one.
                if session.binding_generation() != generation {
                    carry.clear();
                    continue 'generation;
                }
                return ReadOutcome {
                    cancelled: false,
                    carry: Vec::new(),
                };
            }

            // Admit work carried from a previous session before reading new frames.
            while !carry.is_empty() {
                if *death.borrow() || !session.is_alive() {
                    return ReadOutcome {
                        cancelled: false,
                        carry,
                    };
                }
                let job = carry.remove(0);
                match Self::admit_delivery(&admission, job, cancel, &mut death, session).await {
                    AdmitOutcome::Admitted => {}
                    AdmitOutcome::Cancelled(job) => {
                        carry.insert(0, *job);
                        self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                            .await;
                        return ReadOutcome {
                            cancelled: true,
                            carry,
                        };
                    }
                    AdmitOutcome::Dead(job) => {
                        carry.insert(0, *job);
                        self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                            .await;
                        return ReadOutcome {
                            cancelled: false,
                            carry,
                        };
                    }
                    AdmitOutcome::Retired(_job) | AdmitOutcome::Relabeled(_job) => {
                        // The old generation's carry must not leak into an adopted
                        // one. If this connection was adopted, restart on the new
                        // actor; otherwise stop and drop the retired carry.
                        if session.binding_generation() != generation {
                            carry.clear();
                            continue 'generation;
                        }
                        return ReadOutcome {
                            cancelled: false,
                            carry: Vec::new(),
                        };
                    }
                }
            }

            loop {
                if *death.borrow() || !session.is_alive() {
                    self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                        .await;
                    return ReadOutcome {
                        cancelled: false,
                        carry,
                    };
                }
                // An adoption that landed between frames is applied before the
                // next read. The socket read itself is never cancelled to
                // observe it: a cancelled read poisons the transport half.
                if session.binding_generation() != generation {
                    carry.clear();
                    continue 'generation;
                }
                let frame = tokio::select! {
                    biased;
                    // The cancellation signal wins over a pending read: the
                    // session is being torn down, so losing the read is fine.
                    changed = cancel.changed() => {
                        if changed.is_err() || *cancel.borrow() {
                            // A replacement cancels this reader while the queue is
                            // full; frames the transport already parsed from the
                            // same coalesced read must travel in the carry too.
                            self.drain_buffered(
                                &mut reader,
                                session,
                                account,
                                generation,
                                &mut carry,
                            )
                            .await;
                            return ReadOutcome {
                                cancelled: true,
                                carry,
                            };
                        }
                        continue;
                    }
                    // A session poisoned by a cancelled write must stop the loop
                    // now, not at the transport's read deadline. Frames the
                    // transport already parsed are drained into the carry first.
                    changed = death.changed() => {
                        if changed.is_err() || *death.borrow() {
                            self.drain_buffered(
                                &mut reader,
                                session,
                                account,
                                generation,
                                &mut carry,
                            )
                            .await;
                            return ReadOutcome {
                                cancelled: false,
                                carry,
                            };
                        }
                        continue;
                    }
                    // The transport buffers coalesced frames and returns them one
                    // at a time, so this loop still processes a burst in order.
                    result = reader.recv_frame() => result,
                };
                let bytes = match frame {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => {
                        return ReadOutcome {
                            cancelled: false,
                            carry,
                        };
                    }
                    Err(error) => {
                        warn!(error = %error, "legacy receive loop ended on a transport failure");
                        return ReadOutcome {
                            cancelled: false,
                            carry,
                        };
                    }
                };
                // The frame may have been read while a rebind adopted this
                // connection. Attribute it to the generation the connection now
                // serves, acquiring that generation's actor before parsing.
                if session.binding_generation() != generation {
                    carry.clear();
                    generation = session.binding_generation();
                    admission = loop {
                        match self.read_admission(session, account, generation).await {
                            ReadAdmission::Ready(admission) => break admission,
                            ReadAdmission::Relabeled => {
                                generation = session.binding_generation();
                            }
                            ReadAdmission::Retired => {
                                return ReadOutcome {
                                    cancelled: false,
                                    carry,
                                };
                            }
                        }
                    };
                }
                let command = match decode(&bytes, self.limits.max_frame_total as u16) {
                    Ok(frame) => frame.header.type_word,
                    Err(error) => {
                        SkipCounters::bump(&self.skips.malformed_frames);
                        warn!(error = %error, "legacy receive loop skipped a malformed frame");
                        continue;
                    }
                };
                // A running probe or offline pull of this account sees a copy of
                // the frame. The copies are best effort and the frame itself
                // continues through the normal path unchanged.
                self.tee_to_probe(account, &bytes);
                self.tee_to_offline(account, &bytes);
                if command == INBOUND_CHAT_COMMAND {
                    let Some(job) = self.parse_inbound_chat(session, account, generation, &bytes)
                    else {
                        continue;
                    };
                    match Self::admit_delivery(&admission, job, cancel, &mut death, session).await {
                        AdmitOutcome::Admitted => {}
                        AdmitOutcome::Cancelled(job) => {
                            // The blocked frame itself is older than any frame the
                            // transport buffered from the same read, so it stays in
                            // front of the drained remainder.
                            carry.push(*job);
                            self.drain_buffered(
                                &mut reader,
                                session,
                                account,
                                generation,
                                &mut carry,
                            )
                            .await;
                            return ReadOutcome {
                                cancelled: true,
                                carry,
                            };
                        }
                        AdmitOutcome::Dead(job) => {
                            carry.push(*job);
                            self.drain_buffered(
                                &mut reader,
                                session,
                                account,
                                generation,
                                &mut carry,
                            )
                            .await;
                            return ReadOutcome {
                                cancelled: false,
                                carry,
                            };
                        }
                        AdmitOutcome::Retired(job) | AdmitOutcome::Relabeled(job) => {
                            let next = session.binding_generation();
                            if next != generation {
                                // This frame was read on the connection the rebind
                                // adopted; move it to the new generation's actor
                                // instead of dropping it.
                                let mut job = *job;
                                job.generation = next;
                                carry.clear();
                                carry.insert(0, job);
                                continue 'generation;
                            }
                            // The generation is retired: drop the frame with its
                            // transfer keys, never handing it to a newer actor.
                            return ReadOutcome {
                                cancelled: false,
                                carry,
                            };
                        }
                    }
                } else {
                    self.handle_control(session, &bytes, command).await;
                }
            }
        }
    }

    /// Admits one parsed chat frame, waiting for queue room instead of dropping.
    async fn admit_delivery(
        admission: &DeliveryAdmission,
        job: InboundDeliveryJob,
        cancel: &mut watch::Receiver<bool>,
        death: &mut watch::Receiver<bool>,
        session: &LiveSession,
    ) -> AdmitOutcome {
        let generation = job.generation;
        let mut job = job;
        loop {
            match admission.try_push(job) {
                AdmissionPush::Pushed => return AdmitOutcome::Admitted,
                AdmissionPush::Rejected(job) => return AdmitOutcome::Retired(job),
                AdmissionPush::Full(returned) => job = *returned,
            }
            if *cancel.borrow() {
                return AdmitOutcome::Cancelled(Box::new(job));
            }
            if *death.borrow() {
                return AdmitOutcome::Dead(Box::new(job));
            }
            tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return AdmitOutcome::Cancelled(Box::new(job));
                    }
                }
                changed = death.changed() => {
                    if changed.is_err() || *death.borrow() {
                        return AdmitOutcome::Dead(Box::new(job));
                    }
                }
                _ = session.relabeled() => {
                    if session.binding_generation() != generation {
                        return AdmitOutcome::Relabeled(Box::new(job));
                    }
                }
                _ = admission.wait_for_room() => {}
            }
        }
    }

    /// Drains frames the transport already parsed from a coalesced read.
    ///
    /// Called when the session stops reading early. Parsed chat frames are
    /// appended to `carry` in read order; control frames are still handled.
    async fn drain_buffered(
        &self,
        reader: &mut FramedReader,
        session: &Arc<LiveSession>,
        account: &str,
        generation: u64,
        carry: &mut Vec<InboundDeliveryJob>,
    ) {
        while let Some(bytes) = reader.try_recv_frame() {
            let Ok(frame) = decode(&bytes, self.limits.max_frame_total as u16) else {
                continue;
            };
            let command = frame.header.type_word;
            self.tee_to_probe(account, &bytes);
            self.tee_to_offline(account, &bytes);
            if command == INBOUND_CHAT_COMMAND {
                if let Some(job) = self.parse_inbound_chat(session, account, generation, &bytes) {
                    carry.push(job);
                }
            } else {
                self.handle_control(session, &bytes, command).await;
            }
        }
    }

    /// Returns the account's delivery admission for one binding generation.
    ///
    /// A reconnect of the same binding reuses the actor, so its queued
    /// deliveries are kept. A disconnect or rebind bumps the generation: the old
    /// actor is stopped and joined, dropping any queued frame (and its transfer
    /// keys) before a new one is created.
    async fn delivery_admission(
        self: &Arc<Self>,
        account: &str,
        generation: u64,
    ) -> Option<DeliveryAdmission> {
        // Lock order, used everywhere and never reversed:
        //   slot.state -> inbound_deliveries -> admission queue/carry.
        //
        // The slot lock is held across the generation check *and* the actor
        // insertion, so retirement (which takes the same slot lock first in
        // `remove_inbound_delivery`) cannot slip between them. Without that, a
        // disconnect that bumped the generation and removed the actor could
        // finish before a paused reader installed its now-retired actor again.
        let slot = self.slot(account).await;
        let state = slot.state.lock().await;
        if generation < state.generation {
            // The caller's generation was retired; it must fail, not obtain or
            // create an actor. This also covers the window where the old actor
            // was removed and no newer one exists yet.
            return None;
        }
        {
            let map = self
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match map.get(account) {
                // The same generation reuses the actor, keeping its queue.
                Some(actor) if actor.admission.generation == generation => {
                    return Some(actor.admission.clone());
                }
                // A newer actor already won the race: never hand it out.
                Some(actor) if actor.admission.generation > generation => return None,
                _ => {}
            }
        }

        let queue = Arc::new(std::sync::Mutex::new(VecDeque::<InboundDeliveryJob>::new()));
        let admission = DeliveryAdmission {
            account: account.to_string(),
            generation,
            retired: Arc::new(AtomicBool::new(false)),
            queue,
            carry: Arc::new(std::sync::Mutex::new(VecDeque::<InboundDeliveryJob>::new())),
            work: Arc::new(tokio::sync::Notify::new()),
            room: Arc::new(tokio::sync::Notify::new()),
            carry_drained: Arc::new(tokio::sync::Notify::new()),
        };
        let (cancel, cancel_rx) = watch::channel(false);
        let gateway = Arc::downgrade(self);
        let join = tokio::spawn(run_delivery_actor(gateway, admission.clone(), cancel_rx));
        let actor = AccountDeliveryActor {
            admission: admission.clone(),
            cancel,
            join,
        };

        // Still under the slot lock: no retirement and no concurrent admission
        // for this account can interleave here. Any occupant is an older
        // generation and is replaced; its actor is stopped after the locks are
        // dropped.
        let replaced = {
            let mut map = self
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match map.get(account) {
                Some(existing) if existing.admission.generation == generation => {
                    // Defensive: a same-generation actor appeared. Keep it.
                    let existing = existing.admission.clone();
                    drop(map);
                    let _ = actor.cancel.send(true);
                    return Some(existing);
                }
                Some(existing) if existing.admission.generation > generation => {
                    // Defensive: refuse to clobber a newer actor.
                    drop(map);
                    let _ = actor.cancel.send(true);
                    return None;
                }
                _ => map.insert(account.to_string(), actor),
            }
        };
        drop(state);
        // Stop the replaced actor outside the slot and map locks: its worker
        // takes neither, but joining can wait for a bounded sink call.
        if let Some(old) = replaced {
            old.stop(Duration::from_secs(2)).await;
        }
        Some(admission)
    }

    /// Resolves one read loop's admission, distinguishing adoption from
    /// retirement.
    ///
    /// The connection's generation is read before the actor request. If the
    /// request fails because a coordinated rebind adopted this same connection
    /// in the meantime, the loop must restart on the new generation; only an
    /// unchanged generation means true retirement.
    async fn read_admission(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        generation: u64,
    ) -> ReadAdmission {
        match self.delivery_admission(account, generation).await {
            Some(admission) => ReadAdmission::Ready(admission),
            None if session.binding_generation() != generation => ReadAdmission::Relabeled,
            None => ReadAdmission::Retired,
        }
    }

    /// Test convenience: an admission for a generation the slot still serves.
    #[cfg(test)]
    async fn test_delivery_admission(
        self: &Arc<Self>,
        account: &str,
        generation: u64,
    ) -> DeliveryAdmission {
        self.delivery_admission(account, generation)
            .await
            .expect("test delivery admission")
    }

    /// Applies a completed binding write to the account's live state.
    ///
    /// The replaced binding generation is retired even when no session exists:
    /// otherwise a stale actor (with its queued frames and transfer keys) would
    /// be reused by the next binding. A connection that already serves the
    /// stored binding — same host, port, account **and credentials** — is
    /// adopted into the new generation instead of being torn down, so the
    /// concurrent send that established it keeps its reader.
    async fn rebind_binding(self: &Arc<Self>, account: &str) {
        // One consistent snapshot of the stored identity, never a config from
        // one bind paired with a binding from another. The address is this
        // process's runtime endpoint, never the stored row.
        let stored = self
            .store
            .legacy_binding_and_config(account)
            .await
            .ok()
            .flatten()
            .map(|(config, binding)| (self.effective_config(config), binding));
        let slot = self.slot(account).await;
        let (runner, closing, retiring) = {
            // The generation bump, the adoption decision and re-labelling all
            // happen under the slot lock, so a concurrent installation sees
            // either the old or the new generation, never a mix.
            let mut state = slot.state.lock().await;
            let retiring = state.generation;
            let new_generation = retiring.wrapping_add(1);
            let serves = match (&stored, state.session.as_ref()) {
                (Some((config, Some(binding))), Some(session)) => {
                    session.is_alive() && session.serves(config, binding)
                }
                _ => false,
            };
            state.generation = new_generation;
            if serves {
                let session = state.session.clone();
                if let Some(session) = session {
                    session.adopt_generation(new_generation);
                    // A concurrent installer may have taken the old runner and
                    // be stopping it; the adopted connection must still have a
                    // supervisor of its own.
                    self.ensure_supervisor(account, &mut state, &session);
                }
                (None, None, retiring)
            } else {
                (state.runner.take(), state.session.take(), retiring)
            }
        };
        if let Some(session) = closing {
            session.mark_dead();
        }
        // Stop the old runner outside the slot lock: its cleanup takes the lock
        // on the way out.
        if let Some(runner) = runner {
            runner.stop(Duration::from_secs(2)).await;
        }
        // Retire the replaced generation's actor and deferred images whether or
        // not a session existed.
        self.remove_inbound_delivery(account, retiring).await;
    }

    /// Retires only the actor and deferred images of one generation.
    ///
    /// An unbind or rebind bumps the slot generation; a late cleanup of the
    /// retiring generation must not touch an actor or backlog that a newer
    /// generation already installed. Only a matching actor is stopped, and only
    /// items tagged with that generation are dropped.
    async fn remove_inbound_delivery(&self, account: &str, generation: u64) {
        let slot = self.slot(account).await;
        let actor = {
            // Lock order: slot.state -> inbound_deliveries. Taking the slot
            // lock here pairs with `delivery_admission`: a paused reader either
            // observes the bumped generation before installing anything, or its
            // actor is installed before this removal and is removed here.
            let _state = slot.state.lock().await;
            let mut map = self
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if map
                .get(account)
                .is_some_and(|actor| actor.admission.generation == generation)
            {
                map.remove(account)
            } else {
                None
            }
        };
        let backlog = {
            let mut map = self
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match map.get_mut(account) {
                Some(backlog) => {
                    let before = backlog.items.len();
                    backlog.items.retain(|item| item.generation != generation);
                    if backlog.items.len() != before {
                        backlog.bytes = backlog
                            .items
                            .iter()
                            .map(|item| item.declared_bytes)
                            .fold(0_usize, usize::saturating_add);
                    }
                    if backlog.items.is_empty() {
                        map.remove(account)
                    } else {
                        None
                    }
                }
                None => None,
            }
        };
        self.finish_removal(actor, backlog).await;
    }

    async fn finish_removal(
        &self,
        actor: Option<AccountDeliveryActor>,
        backlog: Option<LiveAttachmentBacklog>,
    ) {
        if let Some(actor) = actor {
            actor.stop(Duration::from_secs(2)).await;
        }
        if let Some(backlog) = backlog {
            stop_live_attachment_pump(backlog).await;
        }
    }

    /// Handles one already-decoded non-chat frame.
    async fn handle_control(&self, session: &Arc<LiveSession>, bytes: &[u8], command: u16) {
        match command {
            MESSAGE_C00_COMMAND => self.route_reply(session, bytes).await,
            HEARTBEAT_COMMAND => {
                // The answer to our own `0x0805`: a protected empty body with
                // the same sequence. It is evidence the session is accepted, so
                // it is counted, and it is **not** a chat frame, not a module
                // query, and never a pending send's reply.
                session.heartbeat_acks.fetch_add(1, Ordering::Relaxed);
            }
            AUTH_RECORD_COMMAND => self.handle_auth_record(session, bytes),
            _ => {
                // Every other command is a server-side signal this build does
                // not implement: it is ignored, never stored, never announced.
            }
        }
    }

    /// Copies one inbound frame into the running probe, if there is one.
    ///
    /// The copy never blocks the receive loop: the channel is bounded and the
    /// send is best effort. Nothing about the frame's own handling changes.
    fn tee_to_probe(&self, account: &str, bytes: &[u8]) {
        let slot = self
            .probe
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(collector) = slot.as_ref() else {
            return;
        };
        if collector.account != account {
            return;
        }
        let _ = collector.frames.try_send(bytes.to_vec());
    }

    /// Copies one inbound frame into the running offline pull, if there is one.
    ///
    /// Like the probe tee it is best effort and never blocks the receive loop,
    /// and the frame still takes the normal path: a chat frame that arrives
    /// during the pull window is delivered as a message.
    fn tee_to_offline(&self, account: &str, bytes: &[u8]) {
        let slot = self
            .offline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(collector) = slot.as_ref() else {
            return;
        };
        if collector.account != account {
            return;
        }
        let _ = collector.frames.try_send(bytes.to_vec());
    }

    /// Parses one inbound `0x0c01` frame into a delivery job.
    ///
    /// Returns `None` for anything that is not a valid chat message. The job is
    /// **not** admitted here: the reader applies bounded backpressure when the
    /// delivery queue is full, so a parsed chat frame is never dropped.
    fn parse_inbound_chat(
        &self,
        session: &Arc<LiveSession>,
        account: &str,
        generation: u64,
        bytes: &[u8],
    ) -> Option<InboundDeliveryJob> {
        let limits = InboundChatLimits {
            max_frame_total: self.limits.max_frame_total as u16,
            max_plaintext_len: MAX_INBOUND_PLAINTEXT_BYTES,
        };
        let frame = match parse_inbound_chat_frame(bytes, &session.message_key, &limits) {
            Ok(frame) => frame,
            Err(error) => {
                SkipCounters::bump(&self.skips.unparsable_frames);
                warn!(error = %error, "legacy receive loop skipped an unparsable chat frame");
                return None;
            }
        };
        let body = match parse_inbound_chat_body(&frame.plaintext) {
            Ok(body) => body,
            Err(error) => {
                match self.classify_body_failure(&frame.plaintext) {
                    BodyParseFailure::ModuleFrame { class } => {
                        // An expected module RPC reply, not chat. Only the
                        // protocol class name is logged: no payload bytes,
                        // message text, key or digest.
                        tracing::debug!(
                            class = %class,
                            error = %error,
                            "legacy receive loop skipped an inbound module frame"
                        );
                    }
                    BodyParseFailure::ChatClass => {
                        // A chat-class body we cannot parse is a real drop and
                        // stays loud.
                        if self.limits.trace_inbound {
                            let trace = InboundBodyTrace::new(&frame.plaintext, &error);
                            warn!(
                                error = %error,
                                plaintext_len = trace.plaintext_len,
                                head_hex = %trace.head_hex,
                                field = ?trace.field,
                                "legacy receive loop skipped an unparsable chat body"
                            );
                        } else {
                            warn!(error = %error, "legacy receive loop skipped an unparsable chat body");
                        }
                    }
                }
                return None;
            }
        };
        // A module query and a chat message share the command word; only the
        // chat profile carries `a7 = 0` and the IM class.
        if body.a7 != CHAT_VALUE_A7 || !is_chat_class(&body.class) {
            return None;
        }
        let items = match parse_chat_items(&body.property) {
            Ok(items) => items,
            Err(error) => {
                SkipCounters::bump(&self.skips.unparsable_properties);
                warn!(error = %error, "legacy receive loop skipped an unparsable property document");
                return None;
            }
        };
        let inner = match parse_inner_message(&items.content) {
            Ok(inner) => inner,
            Err(error) => {
                SkipCounters::bump(&self.skips.unparsable_inner_documents);
                warn!(error = %error, "legacy receive loop skipped an unparsable inner document");
                return None;
            }
        };
        let mut pending_attachments: Vec<(Vec<u16>, AttachmentTransferMetadata)> = Vec::new();
        if !inner.attachments.is_empty() {
            // The image bytes travel over a separate protocol on port 8003.
            // Only the transfer's shape is logged: never the FID, the display
            // name or the per-transfer KEY.
            match extract_attachments(&inner) {
                Ok(transfers) => {
                    for (attachment, transfer) in inner.attachments.iter().zip(transfers) {
                        tracing::debug!(
                            index = transfer.index,
                            file_size = transfer.file_size,
                            trans_type = transfer.trans_type,
                            fseq = transfer.fseq,
                            file_name_units = transfer.file_name.len(),
                            fid_units = transfer.fid.len(),
                            "legacy receive loop read an image transfer descriptor"
                        );
                        if !attachment.key.is_empty() {
                            pending_attachments.push((attachment.key.clone(), transfer));
                        }
                    }
                }
                Err(error) => {
                    warn!(
                        error = %error,
                        "legacy receive loop received an image message with an unusable transfer descriptor"
                    );
                }
            }
        }
        let peer = match String::from_utf16(&body.sender) {
            Ok(peer) => peer,
            Err(_) => {
                SkipCounters::bump(&self.skips.invalid_senders);
                warn!("legacy receive loop skipped a chat frame with an invalid sender");
                return None;
            }
        };
        let text = match String::from_utf16(&inner.text) {
            Ok(text) => text,
            Err(_) => {
                SkipCounters::bump(&self.skips.invalid_texts);
                warn!("legacy receive loop skipped a chat frame with invalid text");
                return None;
            }
        };

        let stash = self.sink.get().map(Arc::clone);
        let Some(sink) = stash else {
            warn!("legacy receive loop has no sink; the inbound message is dropped");
            return None;
        };
        Some(InboundDeliveryJob::new(
            account.to_string(),
            generation,
            session.host.clone(),
            InboundMessage {
                account_id: account.to_string(),
                peer,
                text,
                message_id: InboundMessageId::Chat(items.im_message_id),
                prefix: Some(body.prefix),
            },
            pending_attachments,
            sink,
            Arc::clone(&self.inbound_delivery_pending),
        ))
    }

    /// Retains the inline images of one accepted live message.
    ///
    /// The descriptors are no longer tied to the session that carried them:
    /// the account backlog retries them on the account's current authenticated
    /// session, including a replacement after the original died. The backlog
    /// is bounded per account by count and declared bytes; when it is full the
    /// newest descriptor is dropped with a warning (explicit failure policy).
    fn defer_live_attachments(
        self: &Arc<Self>,
        account: &str,
        generation: u64,
        host: &str,
        message_id: &str,
        transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
        sink: Arc<dyn InboundSink>,
    ) {
        if transfers.is_empty() {
            return;
        }
        let declared_bytes = transfers
            .iter()
            .map(|(_, transfer)| transfer.file_size as usize)
            .max()
            .unwrap_or(0)
            .min(MAX_INLINE_IMAGE_BYTES);
        let mut map = self
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.entry(account.to_string()).or_default();
        Self::expire_live_attachments(backlog, account);
        // A redelivery of the same message returns the existing stored row, so
        // the delivery actor queues the descriptor again. Keep one descriptor
        // per (message, binding generation): a newer generation replaces an
        // older one, and a same-or-older redelivery is ignored. Without this a
        // redelivered message would re-arm the retry loop for every copy.
        if let Some(position) = backlog
            .items
            .iter()
            .position(|item| item.message_id == message_id)
        {
            if backlog.items[position].generation >= generation {
                return;
            }
            let stale = backlog.items.remove(position).expect("position exists");
            backlog.bytes = backlog.bytes.saturating_sub(stale.declared_bytes);
        }
        if backlog.items.len() >= MAX_DEFERRED_LIVE_ATTACHMENTS
            || backlog.bytes.saturating_add(declared_bytes) > MAX_DEFERRED_LIVE_ATTACHMENT_BYTES
        {
            tracing::warn!(
                account = %account,
                queued = backlog.items.len(),
                "legacy live image descriptor dropped: the per-account backlog is full"
            );
            return;
        }
        backlog.items.push_back(DeferredLiveAttachment {
            queue_id: NEXT_DEFERRED_QUEUE_ID.fetch_add(1, Ordering::Relaxed),
            message_id: message_id.to_string(),
            transfers,
            sink,
            declared_bytes,
            queued_at: tokio::time::Instant::now(),
            generation,
            host: host.to_string(),
            sessions_tried: 0,
            same_session_failures: 0,
            last_session: None,
        });
        backlog.bytes = backlog.bytes.saturating_add(declared_bytes);
        if !backlog.pump_running() {
            let (cancel, cancel_rx) = watch::channel(false);
            backlog.cancel = Some(cancel);
            backlog.join = Some(self.spawn_live_attachment_pump(account.to_string(), cancel_rx));
        }
    }

    /// Records the outcome of one attempt and enforces both retry bounds.
    ///
    /// `queue_id` identifies the exact descriptor the attempt ran on. Looking it
    /// up by `message_id` would let a redelivered duplicate absorb the counters
    /// of the descriptor that was actually tried, leaving that descriptor's own
    /// retry budget untouched and retrying it forever.
    fn record_deferred_outcome(
        &self,
        account: &str,
        queue_id: u64,
        session_id: u64,
        succeeded: bool,
    ) {
        let mut map = self
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(backlog) = map.get_mut(account) else {
            return;
        };
        let Some(position) = backlog
            .items
            .iter()
            .position(|item| item.queue_id == queue_id)
        else {
            return;
        };
        if succeeded {
            let done = backlog.items.remove(position).expect("position exists");
            backlog.bytes = backlog.bytes.saturating_sub(done.declared_bytes);
            return;
        }
        let (sessions_tried, same_session_failures) = {
            let item = &mut backlog.items[position];
            if item.last_session == Some(session_id) {
                item.same_session_failures = item.same_session_failures.saturating_add(1);
            } else {
                // A new connection: this consumes the replacement budget, and
                // the same-session counter starts over for that connection.
                item.last_session = Some(session_id);
                item.sessions_tried = item.sessions_tried.saturating_add(1);
                item.same_session_failures = 1;
            }
            (item.sessions_tried, item.same_session_failures)
        };
        // The same-session cap stops retrying *this* connection, but the
        // descriptor is retained so a replacement session can still fetch it.
        // Only the distinct-session budget (or the TTL) abandons it.
        if sessions_tried >= MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS {
            let failed = backlog.items.remove(position).expect("position exists");
            backlog.bytes = backlog.bytes.saturating_sub(failed.declared_bytes);
            tracing::warn!(
                account = %account,
                message_id = %failed.message_id,
                queue_id,
                sessions_tried,
                same_session_failures,
                "legacy live image descriptor abandoned: its session budget is spent"
            );
        }
    }

    /// Whether a descriptor has exhausted its retries on the given session.
    ///
    /// Such a descriptor is held (not dropped) and the pump waits for a
    /// replacement session or the TTL.
    fn deferred_exhausted_for_session(item: &DeferredLiveAttachment, session_id: u64) -> bool {
        item.last_session == Some(session_id)
            && item.same_session_failures >= MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES
    }

    /// Waits one retry backoff, returning `true` when the pump was cancelled.
    async fn wait_live_attachment_backoff(cancel: &mut watch::Receiver<bool>) -> bool {
        if *cancel.borrow() {
            return true;
        }
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                let _ = changed;
                true
            }
            _ = tokio::time::sleep(LIVE_ATTACHMENT_RETRY_BACKOFF) => false,
        }
    }

    fn expire_live_attachments(backlog: &mut LiveAttachmentBacklog, account: &str) {
        let mut expired = 0_usize;
        backlog.items.retain(|item| {
            if item.queued_at.elapsed() < LIVE_ATTACHMENT_DEFER_LIFETIME {
                return true;
            }
            tracing::warn!(
                account = %account,
                message_id = %item.message_id,
                "legacy live image descriptor abandoned: it outlived its retry lifetime"
            );
            expired += 1;
            false
        });
        if expired > 0 {
            backlog.bytes = backlog
                .items
                .iter()
                .map(|item| item.declared_bytes)
                .fold(0_usize, usize::saturating_add);
        }
    }

    /// Selects the next descriptor that may run on the current session.
    ///
    /// Only descriptors *older* than the caller's generation snapshot are
    /// dropped: a snapshot taken before a rebind must never delete a
    /// newer-generation backlog that another pump now owns. Descriptors of the
    /// snapshot's own generation whose session budget is spent or whose host no
    /// longer matches are dropped too. Among the rest, the first one that has
    /// *not* exhausted this session's retries is chosen, so one exhausted
    /// descriptor does not block the ones behind it. When every remaining
    /// descriptor is exhausted for this session, `None` is returned and the
    /// pump waits for a replacement (or the TTL).
    fn next_deferred(
        &self,
        account: &str,
        generation: u64,
        session: Option<&LiveSession>,
    ) -> Option<DeferredLiveAttachment> {
        let mut map = self
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = map.get_mut(account)?;
        Self::expire_live_attachments(backlog, account);
        let mut changed = false;
        backlog.items.retain(|item| {
            if item.generation < generation {
                tracing::warn!(
                    account = %account,
                    message_id = %item.message_id,
                    "legacy live image descriptor dropped: the binding generation changed"
                );
                changed = true;
                return false;
            }
            if item.generation == generation
                && item.sessions_tried >= MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS
            {
                tracing::warn!(
                    account = %account,
                    message_id = %item.message_id,
                    "legacy live image descriptor abandoned: its session budget is spent"
                );
                changed = true;
                return false;
            }
            true
        });
        if changed {
            backlog.bytes = backlog
                .items
                .iter()
                .map(|item| item.declared_bytes)
                .fold(0_usize, usize::saturating_add);
        }

        let Some(session) = session else {
            if backlog.items.is_empty() {
                map.remove(account);
            }
            return None;
        };
        let mut changed = false;
        backlog.items.retain(|item| {
            // A newer generation is not this pump's to validate or delete.
            if item.generation == generation && item.host != session.host {
                tracing::warn!(
                    account = %account,
                    message_id = %item.message_id,
                    "legacy live image descriptor dropped: the configured host changed"
                );
                changed = true;
                return false;
            }
            true
        });
        if changed {
            backlog.bytes = backlog
                .items
                .iter()
                .map(|item| item.declared_bytes)
                .fold(0_usize, usize::saturating_add);
        }
        let chosen = backlog
            .items
            .iter()
            .find(|item| {
                item.generation == generation
                    && !Self::deferred_exhausted_for_session(item, session.id)
            })
            .cloned();
        if backlog.items.is_empty() {
            map.remove(account);
        }
        chosen
    }

    fn spawn_live_attachment_pump(
        self: &Arc<Self>,
        account: String,
        mut cancel: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let gateway = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                if *cancel.borrow() {
                    break;
                }
                let Some(gateway) = gateway.upgrade() else {
                    break;
                };
                let (current_generation, session) = {
                    let slot = gateway.slot(&account).await;
                    let state = slot.state.lock().await;
                    (state.generation, state.session.clone())
                };
                let session = session.filter(|session| session.is_alive());

                // Selecting drops stale generation/host/expired descriptors and
                // rotates past descriptors exhausted on this session, so one of
                // them never blocks the ones behind it.
                let Some(next) =
                    gateway.next_deferred(&account, current_generation, session.as_deref())
                else {
                    drop(gateway);
                    if Self::wait_live_attachment_backoff(&mut cancel).await {
                        break;
                    }
                    continue;
                };
                let Some(session) = session else {
                    // No live session: wait for a replacement or the TTL.
                    drop(gateway);
                    if Self::wait_live_attachment_backoff(&mut cancel).await {
                        break;
                    }
                    continue;
                };

                // Subscribe before the liveness check so a death that already
                // happened is observed instead of waiting for a change that
                // will never come.
                let mut death = session.death_watch();
                if *death.borrow() || !session.is_alive() {
                    drop(gateway);
                    if Self::wait_live_attachment_backoff(&mut cancel).await {
                        break;
                    }
                    continue;
                }
                let auth = session
                    .auth_record
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref()
                    .map(|record| (record.token.clone(), record.token_kcs));
                let Some((token, token_kcs)) = auth else {
                    // A replacement session has not received its auth record
                    // yet; the supervisor's auth fetch is the trigger.
                    drop(gateway);
                    if Self::wait_live_attachment_backoff(&mut cancel).await {
                        break;
                    }
                    continue;
                };
                let host = session.host.clone();
                let session_id = session.id;
                let mut session_cancel = session.image_cancel.subscribe();
                let outcome = tokio::select! {
                    biased;
                    changed = cancel.changed() => {
                        let _ = changed;
                        break;
                    }
                    changed = death.changed() => {
                        let _ = changed;
                        None
                    }
                    done = gateway.image_coord.fetch_live_deferred(
                        &session,
                        account.clone(),
                        next.message_id.clone(),
                        Arc::clone(&next.sink),
                        next.transfers.clone(),
                        &host,
                        token,
                        token_kcs,
                        &mut session_cancel,
                    ) => Some(done),
                };
                gateway.record_deferred_outcome(
                    &account,
                    next.queue_id,
                    session_id,
                    outcome == Some(true),
                );
                drop(gateway);
                if Self::wait_live_attachment_backoff(&mut cancel).await {
                    break;
                }
            }
        })
    }

    /// Hands a `0x0c00` reply to the frame it answers.
    ///
    /// The server answers **every** frame of a message individually, so a
    /// reply is matched by the exact sequence of the frame it answers. A reply
    /// that matches no pending frame is dropped: it may be the late answer of
    /// a send that already timed out, and handing it to another send would
    /// report an outcome for a frame the server never judged.
    async fn route_reply(&self, session: &Arc<LiveSession>, bytes: &[u8]) {
        let mut pending = session.pending_replies.lock().await;
        let Some(entry) =
            route_reply_to_pending(&mut pending, bytes, self.limits.max_frame_total as u16)
        else {
            // The reply answers a frame nobody is waiting for: a late answer
            // of a send that already gave up. It is dropped, never guessed.
            return;
        };
        tracing::debug!(
            sequence = entry.sequence,
            role = ?entry.role,
            "legacy reply routed to its frame"
        );
        let _ = entry.sender.send(bytes.to_vec());
    }

    /// Uploads one inline attachment to the configured RTX server over port
    /// 8003.
    ///
    /// Both kinds use the same upload; `max_bytes` is the kind's local bound.
    /// The destination is always `session.host` on the fixed file-service port;
    /// nothing from the request or a chat descriptor is dialled. The receiver
    /// count is `1`, because this gateway only accepts a single recipient per
    /// message.
    async fn upload_attachment(
        &self,
        session: &LiveSession,
        file_name_text: &str,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<SentAttachment, AttachmentSendError> {
        let Some((token, token_kcs)) = auth_snapshot(session) else {
            return Err(AttachmentSendError::NoAuthRecord);
        };
        if bytes.is_empty() || bytes.len() > max_bytes {
            return Err(AttachmentSendError::InvalidSize);
        }
        let file_name: Vec<u16> = file_name_text.encode_utf16().collect();
        if file_name.is_empty() || file_name.contains(&0) {
            return Err(AttachmentSendError::InvalidSize);
        }
        // The budget is the transfer's own size, computed from the framing that
        // the upload actually writes: every chunk repeats the whole FID, so a
        // payload-only bound would abort a large transfer mid-way. `None` means
        // the counters cannot represent this transfer, so it is refused here.
        let Some(max_sent_bytes) = max_upload_sent_bytes(
            token.len(),
            bytes.len(),
            file_name.len(),
            0,
            MAX_IPV4_ADDRESS_TEXT_UNITS,
        ) else {
            return Err(AttachmentSendError::InvalidSize);
        };
        let Some(max_sent_frames) = max_upload_sent_frames(bytes.len()) else {
            return Err(AttachmentSendError::InvalidSize);
        };
        let addresses = resolve_host(
            &session.host,
            self.limits.image_port,
            self.limits.connect_timeout,
        )
        .await
        .map_err(|_| AttachmentSendError::NoAddress)?;
        let params = AttachmentSendParams {
            addresses,
            token,
            token_kcs,
            challenge_x: session.opaque_dword,
            challenge_prefix: prefix8(),
            apply_prefix: prefix8(),
            finish_prefix: prefix8(),
            receiver_count: 1,
            file_name,
            owner_text: Vec::new(),
            bytes: bytes.to_vec(),
            transport: TransportConfig {
                max_frame_total: 8192,
                max_received_bytes: 1024 * 1024,
                max_sent_bytes,
                max_received_frames: 64,
                max_sent_frames,
                connect_timeout: Duration::from_secs(5),
                read_timeout: Duration::from_secs(30),
                write_timeout: Duration::from_secs(5),
                overall_timeout: Duration::from_secs(120),
            },
        };
        send_attachment(params).await
    }

    /// Writes the observed three-frame sequence and waits for the replies.
    ///
    /// The frames are built before the first one is written, so a body that
    /// cannot be encoded never reaches the wire at all.
    ///
    /// Every frame gets its own pending slot: the server answers each of the
    /// three frames individually, so only the reply whose sequence equals the
    /// chat frame's sequence may decide the message's outcome. A reply for a
    /// prelude frame never decides the chat frame's outcome; a **refusal** of
    /// a prelude frame does, because the chat frame is written after the
    /// preludes and is meaningless without them.
    ///
    /// The wait is bounded by [`LiveGatewayLimits::reply_timeout`].
    async fn send_message(
        &self,
        session: &Arc<LiveSession>,
        own_account: &str,
        delivery: &LegacyDelivery<'_>,
        gate: &SessionGate,
    ) -> GatewayOutcome {
        let own: Vec<u16> = own_account.encode_utf16().collect();
        let peer: Vec<u16> = delivery.recipient.encode_utf16().collect();
        let text: Vec<u16> = delivery.body.encode_utf16().collect();
        let now = OffsetDateTime::now_utc();
        let unix_seconds = u32::try_from(now.unix_timestamp()).unwrap_or(0);
        let create_date: Vec<u16> = format_create_date(now).encode_utf16().collect();
        let opaque = [self.limits.recipient_opaque_byte];
        let message_id = Uuid::new_v4();
        let message_id_bytes = message_id.as_bytes();

        if !gate.is_current() {
            return GatewayOutcome::Unavailable;
        }
        // `FSeq` is allocated when the message is prepared, which is before the
        // upload completes.
        let fseq = next_fseq();
        // The upload must complete before the chat frame: the descriptor carries
        // the server-assigned FID/KEY and the observed flow sends the IM after
        // `cmd 8` succeeds.
        let (uploaded, file_name_text) = if let Some(image) = delivery.image {
            let sent = match self
                .upload_attachment(
                    session,
                    image.file_name,
                    image.bytes,
                    MAX_OUTBOUND_IMAGE_BYTES,
                )
                .await
            {
                Ok(sent) => sent,
                Err(error) => {
                    tracing::warn!(
                        stage = error.stage(),
                        error = %error,
                        "legacy image upload did not complete"
                    );
                    return GatewayOutcome::ImageUploadFailed;
                }
            };
            (Some(sent), image.file_name)
        } else if let Some(file) = delivery.file {
            let sent = match self
                .upload_attachment(session, file.file_name, file.bytes, MAX_FILE_BYTES)
                .await
            {
                Ok(sent) => sent,
                Err(error) => {
                    tracing::warn!(
                        stage = error.stage(),
                        error = %error,
                        "legacy file upload did not complete"
                    );
                    return GatewayOutcome::FileUploadFailed;
                }
            };
            (Some(sent), file.file_name)
        } else {
            (None, "")
        };
        if !gate.is_current() || !session.is_alive() {
            return GatewayOutcome::Unavailable;
        }

        let file_name_units: Vec<u16> = file_name_text.encode_utf16().collect();
        let mut fid_units: Vec<u16> = Vec::new();
        let mut key_units: Vec<u16> = Vec::new();
        let mut domain_units: Vec<u16> = Vec::new();
        let mut fsip = 0_u32;
        let mut fsp = 0_u16;
        if let Some(sent) = &uploaded {
            fid_units = sent.fid.clone();
            key_units = sent.file_key.clone();
            domain_units = sent.server.ip().to_string().encode_utf16().collect();
            fsip = descriptor_fsip(sent.server).unwrap_or(0);
            fsp = descriptor_fsp(sent.server.port());
        }
        let file_size = uploaded.as_ref().map_or(0, |sent| sent.byte_len);
        let image_descriptor = delivery
            .image
            .and(uploaded.as_ref())
            .map(|_| OutboundImage {
                hash: &[],
                file_name: &file_name_units,
                file_size,
                trans_type: 1,
                fseq,
                fid: &fid_units,
                key: &key_units,
                fsip,
                fsp,
                fs_domain: &domain_units,
            });
        let file_descriptor = delivery.file.and(uploaded.as_ref()).map(|_| OutboundFile {
            file_name: &file_name_units,
            file_size,
            trans_type: 1,
            fseq,
            fid: &fid_units,
            key: &key_units,
            fsip,
            fsp,
            fs_domain: &domain_units,
        });

        let mut writer = session.writer.lock().await;
        // Authorization is carried through writer acquisition: a quiesce or
        // rebind that ran while this send waited for the writer must not write
        // a single frame.
        if !gate.is_current() {
            return GatewayOutcome::Unavailable;
        }
        // The three frames take consecutive sequence numbers, allocated under
        // the write lock so a concurrent send cannot interleave them.
        let base_sequence = session.next_sequence.fetch_add(3, Ordering::SeqCst);
        let plan = SendPlan {
            own: &own,
            peer: &peer,
            text: &text,
            create_date: &create_date,
            unix_seconds,
            opaque: &opaque,
            message_id: message_id_bytes,
            image: image_descriptor,
            file: file_descriptor,
        };
        let frames = match self.build_send_frames(session, &plan, base_sequence) {
            Ok(frames) => frames,
            Err(error) => {
                warn!(
                    error = %error,
                    "legacy gateway could not encode the message body"
                );
                return GatewayOutcome::NotEncodable;
            }
        };

        // One pending slot per frame: the server answers the three frames
        // individually, so each answer has its own waiter.
        let send_id = self.next_send_id.fetch_add(1, Ordering::Relaxed);
        let (session_tx, session_rx) = oneshot::channel();
        let (login_tx, login_rx) = oneshot::channel();
        let (chat_tx, chat_rx) = oneshot::channel();
        {
            let mut pending = session.pending_replies.lock().await;
            pending.push(PendingReply {
                sequence: base_sequence,
                role: FrameRole::SessionUpdate,
                send_id,
                sender: session_tx,
            });
            pending.push(PendingReply {
                sequence: base_sequence.wrapping_add(1),
                role: FrameRole::LoginQuery,
                send_id,
                sender: login_tx,
            });
            pending.push(PendingReply {
                sequence: base_sequence.wrapping_add(2),
                role: FrameRole::Chat,
                send_id,
                sender: chat_tx,
            });
        }

        // The three frames form one message, so a cancellation between them is
        // just as damaging as a partial frame: the peer would see a message it
        // can never complete. Each frame also re-checks the session *and* the
        // authorization, so no frame is written after either stopped being
        // valid.
        for (index, frame) in frames.iter().enumerate() {
            if !gate.is_current() {
                self.drop_pending(session, send_id).await;
                if index > 0 {
                    // A prelude already reached the wire: poison the transport
                    // so the half-message can never be resumed or misread.
                    session.mark_dead();
                    writer.close();
                }
                drop(writer);
                return GatewayOutcome::Unavailable;
            }
            if let Err(error) = write_frame(session, &mut writer, frame, Some(gate)).await {
                warn!(error = %error, "legacy gateway lost the session while sending");
                self.drop_pending(session, send_id).await;
                // A frame write stopped either because the session died or
                // because the authorization was withdrawn; report the honest
                // cause instead of blaming the transport for a withdrawn send.
                return if gate.is_current() {
                    GatewayOutcome::ConnectionLost
                } else {
                    GatewayOutcome::Unavailable
                };
            }
        }
        drop(writer);

        let deadline = tokio::time::Instant::now() + self.limits.reply_timeout;
        let (chat_reply, session_reply, login_reply) = tokio::join!(
            tokio::time::timeout_at(deadline, chat_rx),
            tokio::time::timeout_at(deadline, session_rx),
            tokio::time::timeout_at(deadline, login_rx),
        );
        // Whatever is left of this send's slots is dropped: a late reply finds
        // no waiter and is discarded by the router.
        self.drop_pending(session, send_id).await;

        let chat = self.classify_reply(session, chat_reply);
        let session_prelude = self.classify_reply(session, session_reply);
        let login_prelude = self.classify_reply(session, login_reply);

        // A refused prelude makes the chat frame meaningless: the message
        // failed, and the outcome names the prelude rather than the chat
        // frame. Only an explicit refusal counts; a missing or unreadable
        // prelude reply leaves the chat frame's own reply in charge.
        if matches!(
            session_prelude,
            ReplyOutcome::Answered(C00ReplyBody::Refused)
        ) || matches!(login_prelude, ReplyOutcome::Answered(C00ReplyBody::Refused))
        {
            return GatewayOutcome::PreludeRefused;
        }

        match chat {
            ReplyOutcome::Answered(C00ReplyBody::Accepted) => GatewayOutcome::Accepted,
            ReplyOutcome::Answered(C00ReplyBody::Refused) => GatewayOutcome::Refused,
            ReplyOutcome::Answered(C00ReplyBody::Empty)
            | ReplyOutcome::Answered(C00ReplyBody::UnrecognisedStatus { .. })
            | ReplyOutcome::Unreadable => GatewayOutcome::UnrecognisedReply,
            ReplyOutcome::Lost => GatewayOutcome::ConnectionLost,
            ReplyOutcome::Missing => GatewayOutcome::ReplyTimeout,
        }
    }

    /// Reads the status of one pending reply.
    fn classify_reply(
        &self,
        session: &LiveSession,
        reply: Result<
            Result<Vec<u8>, tokio::sync::oneshot::error::RecvError>,
            tokio::time::error::Elapsed,
        >,
    ) -> ReplyOutcome {
        match reply {
            Ok(Ok(bytes)) => {
                let limits = C00ReplyLimits {
                    max_frame_total: u16::try_from(self.limits.max_frame_total)
                        .unwrap_or(MAX_REPLY_FRAME_TOTAL),
                    max_plaintext_len: MAX_REPLY_PLAINTEXT_BYTES,
                };
                match parse_c00_reply_status(&bytes, &session.message_key, &limits) {
                    Ok(body) => ReplyOutcome::Answered(body),
                    Err(_) => ReplyOutcome::Unreadable,
                }
            }
            Ok(Err(_closed)) => ReplyOutcome::Lost,
            Err(_elapsed) => ReplyOutcome::Missing,
        }
    }

    /// Removes every pending slot of one send.
    async fn drop_pending(&self, session: &LiveSession, send_id: u64) {
        session
            .pending_replies
            .lock()
            .await
            .retain(|entry| entry.send_id != send_id);
    }

    /// Builds the session-update, login-mode-query and chat frames.
    ///
    /// All three carry the same header shape (`0x02`, `0x01`, `0x01`), the
    /// LOGIN-issued opaque dword and consecutive sequence numbers, exactly as
    /// the captured burst did.
    fn build_send_frames(
        &self,
        session: &LiveSession,
        plan: &SendPlan<'_>,
        base_sequence: u16,
    ) -> Result<Vec<Vec<u8>>, ChatMessageError> {
        let font: Vec<u16> = FONT_NAME.encode_utf16().collect();
        let session_guid = session.session_guid.as_slice();

        let session_input = SessionUpdateInput {
            own_account: plan.own,
            peer_account: plan.peer,
            session_guid,
            create_date: plan.create_date,
            unix_seconds: plan.unix_seconds,
            opaque_recipient_bytes: plan.opaque,
        };
        let login_input = LoginModeQueryInput {
            own_account: plan.own,
            peer_account: plan.peer,
            session_guid,
            unix_seconds: plan.unix_seconds,
            opaque_recipient_bytes: plan.opaque,
        };
        let chat_input = ChatMessageInput {
            own_account: plan.own,
            peer_account: plan.peer,
            text: plan.text,
            title: plan.text,
            session_guid,
            font_name: &font,
            im_message_id: plan.message_id,
            opaque_recipient_bytes: plan.opaque,
            unix_seconds: plan.unix_seconds,
            value_a7: CHAT_VALUE_A7,
            image: plan.image,
            file: plan.file,
        };

        let session_body = build_session_update_body(&session_input)?;
        let login_body = build_login_mode_query_body(&login_input)?;
        let chat_body = build_chat_message_body(&chat_input)?;

        let header = |sequence: u16| MessageC00Header {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            sequence,
            client_dword_5ebc: session.opaque_dword,
        };

        let session_frame = build_session_update_frame(
            &header(base_sequence),
            &session_input,
            &session.message_key,
            &entropy_for(session_body.len())?,
        )?;
        let login_frame = build_login_mode_query_frame(
            &header(base_sequence.wrapping_add(1)),
            &login_input,
            &session.message_key,
            &entropy_for(login_body.len())?,
        )?;
        let chat_frame = build_chat_message_frame(
            &header(base_sequence.wrapping_add(2)),
            &chat_input,
            &session.message_key,
            &entropy_for(chat_body.len())?,
        )?;

        Ok(vec![session_frame, login_frame, chat_frame])
    }
}

/// Builds one `0x0805` heartbeat frame.
///
/// The header is the ordinary outbound shape with a fresh sequence and the
/// LOGIN-issued opaque dword; the body is a level-2 protection of an **empty**
/// plaintext, exactly as the capture showed. The reply is not correlated here:
/// the gateway never registers a pending slot for a heartbeat.
fn build_heartbeat_frame(session: &LiveSession, sequence: u16) -> Result<Vec<u8>, HeartbeatError> {
    let entropy = entropy_for(0).map_err(|_| HeartbeatError::Entropy)?;
    let body = protect_level(ProtectionLevel::Level2, &[], &session.message_key, &entropy)
        .map_err(HeartbeatError::Protect)?;
    encode(
        &FrameHeader {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            type_word: HEARTBEAT_COMMAND,
            sequence,
            opaque: session.opaque_dword,
        },
        &body,
    )
    .map_err(HeartbeatError::Frame)
}

/// Failure while building one heartbeat frame.
///
/// It carries no key or plaintext: the protection and frame errors are typed
/// and payload-free.
#[derive(Debug)]
enum HeartbeatError {
    /// The empty preamble could not be protected.
    Protect(ProtectError),
    /// The frame could not be encoded.
    Frame(FrameError),
    /// The entropy for an empty plaintext could not be built.
    Entropy,
}

impl core::fmt::Display for HeartbeatError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Protect(error) => write!(f, "heartbeat protection: {error}"),
            Self::Frame(error) => write!(f, "heartbeat frame: {error}"),
            Self::Entropy => f.write_str("heartbeat entropy could not be built"),
        }
    }
}

impl std::error::Error for HeartbeatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protect(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Entropy => None,
        }
    }
}

/// Fetched bytes plus what the store needs to record them.
///
/// Exactly one of `content_type` (an image) and `file_name` (a file) is set.
struct FetchedAttachmentStored {
    bytes: Vec<u8>,
    content_type: Option<String>,
    file_name: Option<String>,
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
fn format_create_date(now: OffsetDateTime) -> String {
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
mod tests {
    use super::*;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    /// A sink that only records how often an image was re-announced.
    #[derive(Default)]
    struct RecordingSink {
        ready: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl InboundSink for RecordingSink {
        async fn deliver_inbound(&self, _message: InboundMessage) -> Option<String> {
            None
        }

        async fn attachment_ready(
            &self,
            _account_id: &str,
            _message_id: &str,
        ) -> AttachmentAnnouncement {
            self.ready.fetch_add(1, Ordering::AcqRel);
            AttachmentAnnouncement::Published
        }
    }

    fn test_transport() -> TransportConfig {
        TransportConfig {
            max_frame_total: 8192,
            max_received_bytes: 1024 * 1024,
            max_sent_bytes: 1024 * 1024,
            max_received_frames: 64,
            max_sent_frames: 64,
            connect_timeout: Duration::from_secs(1),
            read_timeout: Duration::from_secs(1),
            write_timeout: Duration::from_secs(1),
            overall_timeout: Duration::from_secs(5),
        }
    }

    /// A session backed by a real loopback socket pair, with no peer traffic.
    async fn live_session_fixture(host: &str) -> Arc<LiveSession> {
        live_session_fixture_opaque(host, 0).await
    }

    /// Like [`live_session_fixture`], with an explicit `0x0400` first `BE32`.
    async fn live_session_fixture_opaque(host: &str, opaque_dword: u32) -> Arc<LiveSession> {
        live_session_fixture_full(
            host,
            8000,
            "fixture-account",
            LegacyBinding::new([0_u8; 16], Some([0_u8; 16]), None),
            0,
            test_transport(),
            false,
            None,
            opaque_dword,
        )
        .await
        .0
    }

    fn queued_attachment(declared_bytes: usize) -> QueuedAttachment {
        QueuedAttachment {
            account: "fixture-account".to_string(),
            message_id: "fixture-message".to_string(),
            sink: Arc::new(RecordingSink::default()),
            declared_bytes,
            queued_at: tokio::time::Instant::now(),
            origin: QueueOrigin::Live,
            completion: None,
            batch: None,
            queue_attempts: 0,
            kind: QueuedKind::Live(Vec::new()),
        }
    }

    /// A transfer that really reaches the 8003 codec and can stall on a peer.
    fn queued_transfer(port: u16, message_id: &str) -> QueuedAttachment {
        let transfer = AttachmentTransferMetadata {
            kind: AttachmentKind::Image,
            index: 0,
            pos: 0,
            hash: Vec::new(),
            file_name: "fixture.png".encode_utf16().collect(),
            file_size: 128,
            trans_type: 1,
            fseq: 1,
            fid: "fixture-fid".encode_utf16().collect(),
            file_server_ip: std::net::Ipv4Addr::LOCALHOST,
            file_server_port: port,
            fs_domain: Vec::new(),
        };
        QueuedAttachment {
            account: "fixture-account".to_string(),
            message_id: message_id.to_string(),
            sink: Arc::new(RecordingSink::default()),
            declared_bytes: 128,
            queued_at: tokio::time::Instant::now(),
            origin: QueueOrigin::Live,
            completion: None,
            batch: None,
            queue_attempts: 0,
            kind: QueuedKind::Live(vec![("fixture-key".encode_utf16().collect(), transfer)]),
        }
    }

    async fn read_peer_frame(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut head = [0_u8; 3];
        stream.read_exact(&mut head).await.expect("read frame head");
        let total = u16::from_be_bytes([head[1], head[2]]) as usize;
        let mut frame = Vec::with_capacity(total);
        frame.extend_from_slice(&head);
        frame.resize(total, 0);
        stream
            .read_exact(&mut frame[3..])
            .await
            .expect("read frame body");
        frame
    }

    fn queued_len(session: &LiveSession) -> usize {
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .items
            .len()
    }

    async fn wait_idle(session: &LiveSession) -> bool {
        for _ in 0..200 {
            if session.attachment_active.load(Ordering::Acquire) == 0 && queued_len(session) == 0 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn an_attachment_queued_before_the_auth_record_starts_when_it_arrives() {
        let inner = resolver_inner();
        let session = live_session_fixture("127.0.0.1").await;

        let _ = inner.image_coord.enqueue(&session, queued_attachment(128));
        assert_eq!(
            queued_len(&session),
            1,
            "the transfer waits for the auth record"
        );

        // A real `0x0803` reply: `00 | TokenKcs[16] | len | Token`, protected
        // with the session's message key.
        let mut plaintext = vec![0_u8];
        plaintext.extend_from_slice(&[0x11_u8; 16]);
        plaintext.push(3);
        plaintext.extend_from_slice(&[1, 2, 3]);
        let body = modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
            &plaintext,
            session.message_key.as_bytes(),
            [0_u8; 8],
        );
        let frame = encode(
            &FrameHeader {
                byte0: 0x02,
                byte3: 0x01,
                byte4: 0x01,
                type_word: AUTH_RECORD_COMMAND,
                sequence: 1,
                opaque: 0,
            },
            &body,
        )
        .expect("frame the auth record");
        inner.handle_auth_record(&session, &frame);

        assert!(
            session
                .auth_record
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_some(),
            "the reply must store the record"
        );
        assert!(
            wait_idle(&session).await,
            "the queued transfer must start and leave the queue"
        );
    }

    #[tokio::test]
    async fn the_default_auth_record_request_is_the_observed_empty_body() {
        let inner = Arc::new(resolver_inner());
        let (session, mut peer) = live_session_fixture_with_peer("127.0.0.1").await;

        let request = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move {
                inner
                    .request_auth_record(&session, None, Duration::from_millis(100))
                    .await
            }
        });

        let wire = read_packet(&mut peer).await.expect("auth-record request");
        let decoded = decode(&wire, 8192).expect("decode the request");
        assert_eq!(decoded.header.type_word, AUTH_RECORD_COMMAND);
        assert_eq!(
            decoded.body.len(),
            16,
            "the observed request is the minimum envelope"
        );
        let opened = modern_rtx_legacy_protocol::protection::unprotect_level(
            ProtectionLevel::Level2,
            decoded.body,
            Some(&session.message_key),
            0,
        )
        .expect("open the request");
        assert!(opened.is_empty(), "the observed request carries no word");

        let fetch = request.await.expect("request task").expect("fetch");
        assert_eq!(fetch.word, None);
        assert_eq!(fetch.plaintext_bytes, 0);
        assert_eq!(fetch.reply_bytes, None);
    }

    #[tokio::test]
    async fn a_burst_is_bounded_by_the_per_session_queue_and_byte_budget() {
        let inner = resolver_inner();
        let session = live_session_fixture("127.0.0.1").await;

        for _ in 0..(MAX_ATTACHMENT_QUEUE_PER_SESSION + 4) {
            let _ = inner.image_coord.enqueue(&session, queued_attachment(1));
        }
        assert_eq!(
            queued_len(&session),
            MAX_ATTACHMENT_QUEUE_PER_SESSION,
            "the queue is bounded"
        );

        let other = live_session_fixture("127.0.0.1").await;
        let _ = inner.image_coord.enqueue(
            &other,
            queued_attachment(MAX_ATTACHMENT_BYTES_PER_SESSION + 1),
        );
        assert_eq!(
            queued_len(&other),
            0,
            "one transfer over the byte budget is dropped"
        );
    }

    #[tokio::test]
    async fn a_batch_larger_than_the_queue_and_slot_capacity_is_queued_without_loss() {
        let inner = resolver_inner();
        let session = live_session_fixture("127.0.0.1").await;
        let total = MAX_ATTACHMENT_QUEUE_PER_SESSION + MAX_ATTACHMENT_TASKS_PER_SESSION + 3;

        let consumer = {
            let session = Arc::clone(&session);
            tokio::spawn(async move {
                let mut seen = Vec::new();
                while seen.len() < total {
                    let next = {
                        let mut queue = session
                            .attachment_queue
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        queue.items.pop_front()
                    };
                    if let Some(item) = next {
                        let mut queue = session
                            .attachment_queue
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        queue.reserved_bytes =
                            queue.reserved_bytes.saturating_sub(item.declared_bytes);
                        seen.push(item.message_id);
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                seen
            })
        };

        let producer = tokio::time::timeout(Duration::from_secs(10), async {
            for index in 0..total {
                let queued = QueuedAttachment {
                    account: "fixture-account".to_string(),
                    message_id: format!("offline-{index}"),
                    sink: Arc::new(RecordingSink::default()),
                    declared_bytes: 1,
                    queued_at: tokio::time::Instant::now(),
                    origin: QueueOrigin::Live,
                    completion: None,
                    batch: None,
                    queue_attempts: 0,
                    kind: QueuedKind::Live(Vec::new()),
                };
                assert!(
                    inner.image_coord.enqueue_waiting(&session, queued).await,
                    "an offline body must wait for a slot, never be dropped"
                );
            }
        })
        .await;
        assert!(producer.is_ok(), "the batch must not stall forever");

        let seen = consumer.await.expect("consumer");
        assert_eq!(
            seen.len(),
            total,
            "every body of a batch larger than the queue is queued exactly once"
        );
        let unique: std::collections::BTreeSet<&String> = seen.iter().collect();
        assert_eq!(unique.len(), total, "no body is queued twice");
    }

    #[tokio::test]
    async fn a_waiting_offline_body_stops_when_the_session_is_cancelled() {
        let inner = resolver_inner();
        let session = live_session_fixture("127.0.0.1").await;
        for _ in 0..MAX_ATTACHMENT_QUEUE_PER_SESSION {
            let _ = inner.image_coord.enqueue(&session, queued_attachment(1));
        }

        let wait = tokio::spawn({
            let coordinator = Arc::clone(&inner.image_coord);
            let session = Arc::clone(&session);
            async move {
                coordinator
                    .enqueue_waiting(&session, queued_attachment(1))
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        session.mark_dead();

        let accepted = tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("a cancelled wait ends promptly")
            .expect("join");
        assert!(!accepted, "a cancelled session accepts no new body");
    }

    #[tokio::test]
    async fn logout_cancels_queued_and_running_image_transfers() {
        let inner = resolver_inner();
        let session = live_session_fixture("127.0.0.1").await;

        let _ = inner.image_coord.enqueue(&session, queued_attachment(128));
        assert_eq!(queued_len(&session), 1);

        // `mark_dead` is the path logout and a replaced binding use.
        session.mark_dead();

        assert!(session.attachments_cancelled());
        assert_eq!(queued_len(&session), 0, "queued transfers are dropped");
        assert_eq!(
            session.attachment_active.load(Ordering::Acquire),
            0,
            "no transfer survives logout"
        );

        // A late auth record must not revive a cancelled session.
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: [0_u8; 16],
            token: vec![1, 2, 3],
        });
        inner.image_coord.start_ready(&session);
        assert_eq!(queued_len(&session), 0);
    }

    #[tokio::test]
    async fn an_offline_batch_waits_then_is_dropped_after_cancellation() {
        let inner = resolver_inner();
        let session = live_session_fixture("127.0.0.1").await;
        let expectations = vec![OfflineExpectation {
            offline_msg_id: "{AAAA}".to_string(),
            create_time: Some(10),
            title: "<图片: a.png>".to_string(),
            sender: "peer".to_string(),
            receivers: "peer;acct".to_string(),
            stored_message_id: "stored-1".to_string(),
        }];

        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    expectations,
                    Arc::new(RecordingSink::default()),
                    None,
                )
                .await
                .is_some(),
            "the batch is queued while the session is alive"
        );
        assert_eq!(
            queued_len(&session),
            1,
            "the offline batch waits for the auth record"
        );

        session.mark_dead();
        assert_eq!(
            queued_len(&session),
            0,
            "logout drops the offline batch like any other transfer"
        );
        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    vec![OfflineExpectation {
                        offline_msg_id: "{AAAA}".to_string(),
                        create_time: Some(10),
                        title: "<图片: a.png>".to_string(),
                        sender: "peer".to_string(),
                        receivers: "peer;acct".to_string(),
                        stored_message_id: "stored-1".to_string(),
                    }],
                    Arc::new(RecordingSink::default()),
                    None,
                )
                .await
                .is_none(),
            "a cancelled session reports the batch as not queued, so the pull is not counted complete"
        );
    }

    #[tokio::test]
    async fn an_empty_offline_batch_is_not_queued() {
        let inner = resolver_inner();
        let session = live_session_fixture("127.0.0.1").await;

        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    Vec::new(),
                    Arc::new(RecordingSink::default()),
                    None,
                )
                .await
                .is_some()
        );
        assert_eq!(queued_len(&session), 0);
    }

    fn offline_expectation(
        msg_id: &str,
        create_time: Option<u32>,
        title: &str,
        stored_message_id: &str,
    ) -> OfflineExpectation {
        OfflineExpectation {
            offline_msg_id: msg_id.to_string(),
            create_time,
            title: title.to_string(),
            sender: "peer".to_string(),
            receivers: "peer;acct".to_string(),
            stored_message_id: stored_message_id.to_string(),
        }
    }

    fn offline_queued(session: &LiveSession) -> usize {
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .items
            .iter()
            .filter(|item| item.origin == QueueOrigin::Offline)
            .count()
    }

    fn index_entry(
        msg_id: &str,
        create_time: Option<u64>,
        title: &str,
        addr: u64,
    ) -> modern_rtx_legacy_protocol::offline_index::OfflineIndexEntry {
        modern_rtx_legacy_protocol::offline_index::OfflineIndexEntry {
            msg_id: msg_id.to_string(),
            addr,
            len: 1,
            create_time,
            title: Some(title.to_string()),
            sender: Some("peer".to_string()),
            receivers: Some("peer;acct".to_string()),
            record_type: None,
        }
    }

    #[test]
    fn a_replayed_placeholder_does_not_consume_the_distinct_budget() {
        // The first and the third record are distinct images; the second is a
        // replay of the first. The replay must not consume the distinct-record
        // budget, so the distinct record after it still gets its own body.
        let records = [
            ("{THREAD}", Some(10_u32), "<图片: a.png>"),
            ("{THREAD}", Some(10_u32), "<图片: a.png>"),
            ("{THREAD}", Some(10_u32), "<图片: b.png>"),
        ];
        let mut identities = OfflinePullIdentities::default();
        let mut bodies = Vec::new();
        for (index, (msg_id, create_time, title)) in records.iter().enumerate() {
            if identities.contains(msg_id, *create_time, title) {
                identities.duplicate();
                continue;
            }
            // The store accepted this record before the identity is marked.
            identities.record(msg_id, *create_time, title);
            bodies.push(format!("stored-{index}"));
        }
        assert_eq!(identities.duplicates, 1);
        assert_eq!(
            bodies,
            vec!["stored-0", "stored-2"],
            "the duplicate adds no body; the distinct record after it is kept"
        );
    }

    #[test]
    fn a_record_whose_store_failed_is_retried_on_replay() {
        // The first delivery fails to store, so its identity must stay
        // unmarked; the server's replay stores it exactly once. A third replay
        // is then recognised as the same stored message.
        let mut identities = OfflinePullIdentities::default();
        let mut stores = 0_usize;
        let mut delivered = 0_usize;
        for store_succeeds in [false, true, true] {
            if identities.contains("{THREAD}", Some(10), "<图片: a.png>") {
                identities.duplicate();
                continue;
            }
            if !store_succeeds {
                continue;
            }
            identities.record("{THREAD}", Some(10), "<图片: a.png>");
            stores += 1;
            delivered += 1;
        }
        assert_eq!(stores, 1, "the failed store is retried and stored once");
        assert_eq!(delivered, 1, "the retried record counts once");
        assert_eq!(identities.duplicates, 1, "the later replay is a duplicate");
    }

    #[test]
    fn join_offline_batch_refuses_ambiguous_and_absent_records() {
        let entries = vec![
            index_entry("{A}", Some(10), "same", 0),
            index_entry("{A}", Some(10), "same", 1),
            index_entry("{B}", Some(20), "b", 2),
        ];
        let expectations = vec![
            offline_expectation("{A}", Some(10), "same", "stored-a"),
            offline_expectation("{B}", Some(20), "b", "stored-b"),
            offline_expectation("{C}", Some(30), "c", "stored-c"),
        ];
        let (matched, refused) = join_offline_batch(&entries, &expectations);
        assert_eq!(matched.len(), 1, "only the unambiguous record matches");
        assert_eq!(matched[0].0.stored_message_id, "stored-b");
        assert_eq!(
            refused, 2,
            "an ambiguous record and an absent id are permanent refusals, not retries"
        );
    }

    #[tokio::test]
    async fn a_missing_auth_offline_batch_is_retried_and_a_late_auth_starts_it() {
        let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
        let offline_port =
            spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
        let image_port = spawn_image_loopback(LOOPBACK_IMAGE.to_vec()).await;
        let inner = resolver_inner_with_ports(Duration::from_millis(50), image_port, offline_port);
        insert_stored_row(&inner).await;
        let session = live_session_fixture("127.0.0.1").await;

        let (completion, mut report) = oneshot::channel();
        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    vec![offline_body_expectation()],
                    Arc::new(RecordingSink::default()),
                    Some(completion),
                )
                .await
                .is_some()
        );
        assert_eq!(offline_queued(&session), 1);
        let reserved = session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes;
        assert!(reserved > 0, "the queued batch reserves its budget");

        // Past one offline queue lifetime with no auth record and no event: the
        // job is retried with the same reservation instead of being failed, and
        // the pull keeps waiting.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            offline_queued(&session),
            1,
            "a missing-auth offline batch is retried, not dropped"
        );
        assert_eq!(
            session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reserved_bytes,
            reserved,
            "the retry keeps the same reservation"
        );
        assert!(report.try_recv().is_err(), "the pull has no verdict yet");

        // A late auth record starts the retried job; it is not a resurrection of
        // a removed entry, because the entry never left the queue.
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        inner.image_coord.start_ready(&session);

        let report = tokio::time::timeout(Duration::from_secs(10), report)
            .await
            .expect("the late auth record starts the retried batch")
            .expect("report sent");
        assert_eq!(
            report,
            OfflineBatchReport::Done {
                refused: 0,
                stored: 1
            }
        );
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("read stored image")
                .is_some(),
            "the retried batch stored the body"
        );
        assert_eq!(queued_len(&session), 0);
        assert_eq!(
            session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reserved_bytes,
            0,
            "the finished batch releases its reservation"
        );
        session.mark_dead();
    }

    #[tokio::test]
    async fn a_stalled_active_transfer_reports_an_offline_batch_failure() {
        use std::net::Ipv4Addr;

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind stalled peer");
        let port = listener.local_addr().expect("peer address").port();
        let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let acceptor = tokio::spawn({
            let peers = Arc::clone(&peers);
            async move {
                while let Ok((stream, _peer)) = listener.accept().await {
                    peers
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(stream);
                }
            }
        });

        let inner = resolver_inner_with_ports(
            Duration::from_millis(50),
            port,
            1, // nothing listens on 127.0.0.1:1, so the 8015 download is refused
        );
        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: [0_u8; 16],
            token: vec![1, 2, 3],
        });

        for index in 0..MAX_ATTACHMENT_TASKS_PER_SESSION {
            let _ = inner
                .image_coord
                .enqueue(&session, queued_transfer(port, &format!("stalled-{index}")));
        }
        let mut stalled = false;
        for _ in 0..200 {
            if session.attachment_active.load(Ordering::Acquire) == MAX_ATTACHMENT_TASKS_PER_SESSION
            {
                stalled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(stalled, "both transfer slots are held by stalled peers");

        let (completion, report) = oneshot::channel();
        let started = tokio::time::Instant::now();
        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    vec![offline_expectation(
                        "{A}",
                        Some(10),
                        "<图片: a.png>",
                        "stored-a"
                    )],
                    Arc::new(RecordingSink::default()),
                    Some(completion),
                )
                .await
                .is_some()
        );
        let report = tokio::time::timeout(Duration::from_secs(10), report)
            .await
            .expect("the batch reports instead of disappearing")
            .expect("report sent");
        assert_eq!(report, OfflineBatchReport::Failed { stored: 0 });
        assert_eq!(
            session.offline_failures.load(Ordering::Acquire),
            1,
            "the detached failure is recorded, not hidden"
        );
        assert!(
            started.elapsed() >= OFFLINE_BATCH_RETRY_BACKOFF,
            "the batch retried before reporting failure"
        );

        session.mark_dead();
        assert_eq!(queued_len(&session), 0);
        let mut stopped = false;
        for _ in 0..200 {
            if session.attachment_active.load(Ordering::Acquire) == 0 {
                stopped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(stopped, "cancellation abandons the stalled transfers");
        acceptor.abort();
    }

    #[tokio::test]
    async fn an_empty_offline_batch_reports_done() {
        let inner = resolver_inner();
        let session = live_session_fixture("127.0.0.1").await;
        let (completion, report) = oneshot::channel();
        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    Vec::new(),
                    Arc::new(RecordingSink::default()),
                    Some(completion),
                )
                .await
                .is_some()
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), report)
                .await
                .expect("an empty batch reports immediately")
                .expect("report sent"),
            OfflineBatchReport::Done {
                refused: 0,
                stored: 0
            }
        );
    }

    #[tokio::test]
    async fn an_enqueue_after_cancellation_does_not_resurrect_the_queue() {
        let inner = resolver_inner();
        let session = live_session_fixture("127.0.0.1").await;

        // Cancellation happens before enqueue, so the under-lock recheck is the
        // only thing that can keep the transfer (and its key) out of the queue.
        session.mark_dead();
        let _ = inner.image_coord.enqueue(&session, queued_attachment(128));

        assert!(session.attachments_cancelled());
        assert_eq!(queued_len(&session), 0);
        let reserved = session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes;
        assert_eq!(reserved, 0);
    }

    #[tokio::test]
    async fn an_idle_queue_expires_without_auth_or_events() {
        let inner = resolver_inner_with(Duration::from_millis(20), IMAGE_SERVER_PORT);
        let session = live_session_fixture("127.0.0.1").await;

        let _ = inner.image_coord.enqueue(&session, queued_attachment(128));
        assert_eq!(queued_len(&session), 1, "the transfer is queued");

        // No auth record, no event: only the watchdog can drop it.
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(queued_len(&session), 0, "the idle queue expires itself");
        let reserved = session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes;
        assert_eq!(reserved, 0);
    }

    #[tokio::test]
    async fn a_finishing_expiry_owner_cannot_clear_a_new_owner() {
        let session = live_session_fixture("127.0.0.1").await;

        // Owner A releases an empty queue.
        session.image_expiry.store(1, Ordering::Release);
        finish_expiry(&session, 1);
        assert_eq!(session.image_expiry.load(Ordering::Acquire), 0);

        // Owner B arms while A's finalisation is still in flight.
        session.image_expiry.store(2, Ordering::Release);
        assert_eq!(
            session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .items
                .len(),
            0
        );
        finish_expiry(&session, 1);

        assert_eq!(
            session.image_expiry.load(Ordering::Acquire),
            2,
            "a stale owner must not disarm the new watchdog"
        );

        finish_expiry(&session, 2);
        assert_eq!(session.image_expiry.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn a_stalled_loopback_transfer_is_cancelled_and_active_is_bounded() {
        use std::net::Ipv4Addr;

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind stalled peer");
        let port = listener.local_addr().expect("peer address").port();
        let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::unbounded_channel();
        let acceptor = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                if accepted_tx.send(stream).is_err() {
                    break;
                }
            }
        });

        let inner = resolver_inner_with(IMAGE_QUEUE_TIMEOUT, port);
        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: [0_u8; 16],
            token: vec![1, 2, 3],
        });

        for index in 0..(MAX_ATTACHMENT_TASKS_PER_SESSION + 2) {
            let _ = inner
                .image_coord
                .enqueue(&session, queued_transfer(port, &format!("stalled-{index}")));
        }

        // Both running transfers must actually reach the peer and write their
        // 8003 handshake before the "no third connection" check is meaningful.
        let mut peers = Vec::new();
        for _ in 0..MAX_ATTACHMENT_TASKS_PER_SESSION {
            let mut stream = tokio::time::timeout(Duration::from_secs(2), accepted_rx.recv())
                .await
                .expect("a stalled peer connection")
                .expect("the accept channel is open");
            let frame = tokio::time::timeout(Duration::from_secs(2), read_peer_frame(&mut stream))
                .await
                .expect("a handshake frame");
            assert!(
                frame.len() > 13,
                "the running transfer writes a complete handshake frame"
            );
            peers.push(stream);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(300), accepted_rx.recv())
                .await
                .is_err(),
            "the active limit must prevent a third connection while both are stalled"
        );

        let mut reached = false;
        for _ in 0..200 {
            if session.attachment_active.load(Ordering::Acquire) == MAX_ATTACHMENT_TASKS_PER_SESSION
                && queued_len(&session) == 2
            {
                reached = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            reached,
            "active={} queued={}",
            session.attachment_active.load(Ordering::Acquire),
            queued_len(&session)
        );

        session.mark_dead();

        let mut stopped = false;
        for _ in 0..200 {
            if session.attachment_active.load(Ordering::Acquire) == 0 && queued_len(&session) == 0 {
                stopped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            stopped,
            "a logout must abandon the stalled transfers: active={} queued={}",
            session.attachment_active.load(Ordering::Acquire),
            queued_len(&session)
        );

        use tokio::io::AsyncReadExt;
        for mut peer in peers {
            let mut byte = [0_u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut byte))
                .await
                .expect("the cancelled transfer closes its socket")
                .expect("the peer socket is readable");
            assert_eq!(read, 0, "each stalled socket must close on cancellation");
        }

        acceptor.abort();
    }

    #[tokio::test]
    async fn a_receive_task_that_ignores_cancellation_is_aborted() {
        /// Sets a flag when the task's future is dropped.
        struct DropFlag(Arc<AtomicBool>);

        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let (cancel, cancel_rx) = watch::channel(false);
        let flag = DropFlag(Arc::clone(&dropped));
        let handle = tokio::spawn(async move {
            let _flag = flag;
            let mut cancel_rx = cancel_rx;
            loop {
                // The task ignores the cancellation signal on purpose.
                let _ = cancel_rx.borrow_and_update();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let runner = RunnerHandle { cancel, handle };

        runner.stop(Duration::from_millis(100)).await;

        assert!(
            dropped.load(Ordering::SeqCst),
            "the task was aborted and dropped, not detached"
        );
    }

    #[tokio::test]
    async fn a_reply_is_only_routed_to_the_frame_with_the_same_sequence() {
        let (matched_tx, mut matched_rx) = oneshot::channel();
        let (other_tx, mut other_rx) = oneshot::channel();
        let mut pending = vec![
            PendingReply {
                sequence: 7,
                role: FrameRole::Chat,
                send_id: 1,
                sender: matched_tx,
            },
            PendingReply {
                sequence: 9,
                role: FrameRole::Chat,
                send_id: 2,
                sender: other_tx,
            },
        ];

        // A reply whose sequence matches no pending frame is dropped.
        let stray = encode_reply(11);
        assert!(
            route_reply_to_pending(&mut pending, &stray, 8192).is_none(),
            "the stray reply matched no frame"
        );
        assert!(
            matched_rx.try_recv().is_err(),
            "the stray reply reached the wrong waiter"
        );
        assert!(other_rx.try_recv().is_err());

        // A reply whose sequence matches is delivered to that waiter only.
        let hit = encode_reply(7);
        let routed = route_reply_to_pending(&mut pending, &hit, 8192).expect("the reply matches");
        assert_eq!(routed.sequence, 7);
        let _ = routed.sender.send(hit.clone());
        assert!(
            matched_rx.try_recv().is_ok(),
            "the reply reached its waiter"
        );
        assert!(
            other_rx.try_recv().is_err(),
            "the other waiter was not woken"
        );
        assert_eq!(pending.len(), 1, "only the matched slot was removed");
    }

    /// Builds one `0x0c00` reply frame with the given sequence.
    fn encode_reply(sequence: u16) -> Vec<u8> {
        modern_rtx_legacy_protocol::frame::encode(
            &modern_rtx_legacy_protocol::FrameHeader {
                byte0: 0x02,
                byte3: 0x01,
                byte4: 0x01,
                type_word: 0x0c00,
                sequence,
                opaque: 0,
            },
            &[0x01],
        )
        .expect("encode the reply")
    }

    /// Builds the shared state the resolver test needs.
    fn resolver_inner() -> Inner {
        resolver_inner_with(IMAGE_QUEUE_TIMEOUT, IMAGE_SERVER_PORT)
    }

    /// Writes one account's legacy config and binding into the test store.
    async fn store_legacy_binding(
        inner: &Inner,
        account: &str,
        config: LegacyConfig,
        binding: LegacyBinding,
    ) {
        let now = time::OffsetDateTime::now_utc();
        inner
            .store
            .upsert_account(account, account, modern_rtx_protocol::Realm::Rtx, now)
            .await
            .expect("upsert the test account");
        inner
            .store
            .bind_legacy(account, binding, config, now)
            .await
            .expect("write the test legacy binding");
    }

    fn fixture_config() -> LegacyConfig {
        LegacyConfig {
            rtx_host: "127.0.0.1".to_string(),
            rtx_port: 8000,
            rtx_account: "fixture-account".to_string(),
        }
    }

    fn fixture_binding(byte: u8) -> LegacyBinding {
        LegacyBinding::new([byte; 16], Some([byte; 16]), Some(7))
    }

    fn resolver_inner_with(queue_timeout: Duration, server_port: u16) -> Inner {
        resolver_inner_with_ports(
            queue_timeout,
            server_port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        )
    }

    fn resolver_inner_with_ports(
        queue_timeout: Duration,
        server_port: u16,
        offline_port: u16,
    ) -> Inner {
        resolver_inner_with_body_timeout(
            queue_timeout,
            server_port,
            offline_port,
            OFFLINE_BODY_TIMEOUT,
        )
    }

    fn resolver_inner_with_body_timeout(
        queue_timeout: Duration,
        server_port: u16,
        offline_port: u16,
        body_timeout: Duration,
    ) -> Inner {
        resolver_inner_with_tuning(
            queue_timeout,
            server_port,
            offline_port,
            body_timeout,
            OfflinePullTuning::default(),
        )
    }

    fn resolver_inner_with_tuning(
        queue_timeout: Duration,
        server_port: u16,
        offline_port: u16,
        body_timeout: Duration,
        offline_pull: OfflinePullTuning,
    ) -> Inner {
        Inner {
            store: Arc::new(crate::store::MemoryStore::new()),
            limits: LiveGatewayLimits::default(),
            endpoint: RtxEndpoint::parse(Some("127.0.0.1"), Some("8000")).expect("test endpoint"),
            slots: Mutex::new(HashMap::new()),
            next_key_seed: AtomicU32::new(0),
            next_send_id: AtomicU64::new(1),
            sink: std::sync::OnceLock::new(),
            skips: SkipCounters::default(),
            probe: std::sync::Mutex::new(None),
            offline: std::sync::Mutex::new(None),
            offline_admission: Arc::new(OfflineAdmission::new()),
            image_coord: Arc::new(ImageCoordinator {
                store: Arc::new(crate::store::MemoryStore::new()),
                connect_timeout: Duration::from_secs(5),
                server_port,
                offline_port,
                queue_timeout,
                body_timeout,
            }),
            offline_pull,
            inbound_deliveries: std::sync::Mutex::new(HashMap::new()),
            inbound_delivery_pending: Arc::new(AtomicUsize::new(0)),
            live_attachments: std::sync::Mutex::new(HashMap::new()),
        }
    }

    #[tokio::test]
    async fn resolve_accepts_numeric_and_bracketed_literals() {
        let inner = resolver_inner();

        // A numeric IPv4 literal is used as it is.
        assert_eq!(
            inner.resolve("127.0.0.1", 8000).await,
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], 8000))]),
            "a numeric IPv4 literal is not resolved"
        );

        // A bare IPv6 literal is accepted without brackets.
        assert_eq!(
            inner.resolve("::1", 8000).await,
            Ok(vec![SocketAddr::from((
                std::net::Ipv6Addr::LOCALHOST,
                8000
            ))]),
            "a bare IPv6 literal is accepted"
        );

        // A bracketed IPv6 literal is accepted with its brackets.
        assert_eq!(
            inner.resolve("[::1]", 8000).await,
            Ok(vec![SocketAddr::from((
                std::net::Ipv6Addr::LOCALHOST,
                8000
            ))]),
            "a bracketed IPv6 literal is accepted"
        );

        // The brackets are stripped exactly once, so a bracketed IPv4 literal
        // still becomes a plain `SocketAddr` instead of a malformed
        // `"[127.0.0.1]:8000"` that the address parser would reject.
        assert_eq!(
            inner.resolve("[127.0.0.1]", 8000).await,
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], 8000))]),
            "the brackets are stripped once, not kept or doubled"
        );
    }

    #[test]
    fn the_inbound_trace_is_off_by_default() {
        assert!(
            !LiveGatewayLimits::default().trace_inbound,
            "an unset flag keeps the default behaviour"
        );
        assert!(
            !trace_inbound_enabled(None),
            "an unset environment variable leaves the trace off"
        );
    }

    #[test]
    fn only_the_exact_value_one_enables_the_inbound_trace() {
        let one = std::ffi::OsStr::new("1");
        assert!(trace_inbound_enabled(Some(one)));
        for other in ["0", "true", "yes", "", " 1"] {
            assert!(
                !trace_inbound_enabled(Some(std::ffi::OsStr::new(other))),
                "`{other}` must not enable the trace"
            );
        }
    }

    #[test]
    fn a_failing_body_trace_records_only_the_structural_head() {
        let mut body: Vec<u8> = (0_u8..24).collect();
        body.extend_from_slice(b"SECRET CONTENT");
        let error = ReceiveChatError::StringOddLength {
            field: ChatBodyField::Class,
            bytes: 53,
        };

        let trace = InboundBodyTrace::new(&body, &error);

        assert_eq!(trace.plaintext_len, body.len());
        assert_eq!(
            trace.head_hex, "000102030405060708090a0b0c0d0e0f1011121314151617",
            "exactly the first 24 bytes, lowercase hex"
        );
        assert_eq!(
            trace.head_hex.len(),
            INBOUND_TRACE_HEAD_BYTES * 2,
            "the head does not grow with the body"
        );
        assert_eq!(trace.field, Some(ChatBodyField::Class));
        assert!(
            !trace.head_hex.contains("53454352"),
            "no byte past the structural head reaches the trace"
        );
    }

    #[test]
    fn a_short_failing_body_trace_is_bounded_by_the_body() {
        let body = [0xde, 0xad, 0xbe, 0xef];
        let error = ReceiveChatError::StringMissingNul {
            field: ChatBodyField::MessageType,
        };

        let trace = InboundBodyTrace::new(&body, &error);

        assert_eq!(trace.plaintext_len, 4);
        assert_eq!(trace.head_hex, "deadbeef");
        assert_eq!(trace.field, Some(ChatBodyField::MessageType));
    }

    #[test]
    fn a_trace_of_a_non_field_failure_names_no_field() {
        let body = [0_u8; 8];
        let trace = InboundBodyTrace::new(
            &body,
            &ReceiveChatError::TruncatedBody {
                offset: 8,
                needed: 4,
            },
        );

        assert_eq!(trace.plaintext_len, 8);
        assert_eq!(trace.head_hex, "0000000000000000");
        assert_eq!(trace.field, None);
    }

    /// Builds a module-layout body: a 12-byte prefix, `a6`, the class byte
    /// count and the class bytes without a terminator.
    fn module_body(class: &str) -> Vec<u8> {
        let units: Vec<u16> = class.encode_utf16().collect();
        let mut body = vec![0_u8; CLASS_COUNT_OFFSET];
        body[0..4].copy_from_slice(&0x0102_0304_u32.to_be_bytes());
        body[12..16].copy_from_slice(&1_700_000_000_u32.to_be_bytes());
        let count = u8::try_from(units.len() * 2).expect("the class fits a one-byte count");
        body.push(count);
        for unit in units {
            body.extend_from_slice(&unit.to_le_bytes());
        }
        body
    }

    /// Builds a chat-layout body through the class field, terminator included.
    fn chat_class_body(class: &str) -> Vec<u8> {
        let units: Vec<u16> = class.encode_utf16().collect();
        let mut body = vec![0_u8; CLASS_COUNT_OFFSET];
        let count = u8::try_from((units.len() + 1) * 2).expect("the class fits a one-byte count");
        body.push(count);
        for unit in units {
            body.extend_from_slice(&unit.to_le_bytes());
        }
        body.extend_from_slice(&0_u16.to_le_bytes());
        body
    }

    #[test]
    fn a_module_frame_is_classified_and_tallied_without_a_chat_warning() {
        let inner = resolver_inner();
        let body = module_body("Tencent.RTX.RTXCPro");

        assert_eq!(
            sniff_module_class(&body),
            Some(String::from("Tencent.RTX.RTXCPro")),
            "the class is read from the module layout"
        );
        assert_eq!(
            inner.classify_body_failure(&body),
            BodyParseFailure::ModuleFrame {
                class: String::from("Tencent.RTX.RTXCPro"),
            },
            "a module class takes the debug path, not the chat warning"
        );
        assert_eq!(inner.skips.module_frames.load(Ordering::Relaxed), 1);
        assert_eq!(
            inner.skips.unparsable_bodies.load(Ordering::Relaxed),
            0,
            "a module frame is not a chat-class failure"
        );
        assert_eq!(
            inner.skips.module_class_summary(),
            "Tencent.RTX.RTXCPro=1",
            "the tally groups module frames by class"
        );

        // A second module frame of another class is grouped separately.
        inner.classify_body_failure(&module_body("Tencent.RTX.OrgStruct"));
        assert_eq!(inner.skips.module_frames.load(Ordering::Relaxed), 2);
        assert_eq!(
            inner.skips.module_class_summary(),
            "Tencent.RTX.OrgStruct=1, Tencent.RTX.RTXCPro=1"
        );
    }

    #[test]
    fn a_chat_class_body_keeps_the_warning_path() {
        let inner = resolver_inner();
        let body = chat_class_body(CHAT_CLASS);

        assert!(
            parse_inbound_chat_body(&body).is_err(),
            "the synthetic body is genuinely unparsable as chat"
        );
        assert_eq!(
            sniff_module_class(&body),
            None,
            "the chat class is never treated as a module"
        );
        assert_eq!(
            inner.classify_body_failure(&body),
            BodyParseFailure::ChatClass
        );
        assert_eq!(
            inner.skips.unparsable_bodies.load(Ordering::Relaxed),
            1,
            "a chat-class failure stays counted as a chat failure"
        );
        assert_eq!(inner.skips.module_frames.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_unreadable_class_keeps_the_warning_path() {
        let inner = resolver_inner();

        let too_short = vec![0_u8; CLASS_COUNT_OFFSET];
        assert_eq!(sniff_module_class(&too_short), None);

        let mut odd_count = vec![0_u8; CLASS_COUNT_OFFSET];
        odd_count.push(3);
        odd_count.extend_from_slice(&[0x41, 0x00, 0x42]);
        assert_eq!(
            sniff_module_class(&odd_count),
            None,
            "an odd count is not a class"
        );

        let mut unpaired_surrogate = vec![0_u8; CLASS_COUNT_OFFSET];
        unpaired_surrogate.push(2);
        unpaired_surrogate.extend_from_slice(&[0x00, 0xd8]);
        assert_eq!(
            sniff_module_class(&unpaired_surrogate),
            None,
            "an invalid UTF-16 class is not a module class"
        );

        let mut oversized = vec![0_u8; CLASS_COUNT_OFFSET];
        let mut units: Vec<u16> = MODULE_CLASS_PREFIX.encode_utf16().collect();
        units.resize(SNIFF_CLASS_MAX_BYTES / 2 + 1, u16::from(b'A'));
        let count = u8::try_from(units.len() * 2).expect("fits a byte");
        oversized.push(count);
        for unit in units {
            oversized.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(
            sniff_module_class(&oversized),
            None,
            "the class cap is enforced"
        );

        let foreign = module_body("Other.Protocol");
        assert_eq!(
            sniff_module_class(&foreign),
            None,
            "only Tencent.RTX.* classes are module frames"
        );

        for body in [
            &too_short,
            &odd_count,
            &unpaired_surrogate,
            &oversized,
            &foreign,
        ] {
            assert_eq!(
                inner.classify_body_failure(body),
                BodyParseFailure::ChatClass,
                "an unreadable class keeps the warning path"
            );
        }
        assert_eq!(inner.skips.unparsable_bodies.load(Ordering::Relaxed), 5);
        assert_eq!(inner.skips.module_frames.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_module_tally_is_bounded_to_eight_classes() {
        let skips = SkipCounters::default();
        for index in 0..10 {
            skips.record_module_frame(&format!("Tencent.RTX.Mod{index}"));
        }

        let summary = skips.module_class_summary();

        assert_eq!(
            summary.matches("Tencent.RTX.Mod").count(),
            MAX_MODULE_CLASSES_IN_SUMMARY,
            "at most eight classes are named"
        );
        assert!(
            summary.ends_with("(+2 more)"),
            "the rest collapse into a suffix: {summary}"
        );
        assert_eq!(skips.module_frames.load(Ordering::Relaxed), 10);
    }

    // ---------------------------------------------------------------------
    // Offline body loopback: 8015 index/file plus one 8003 transfer.
    // ---------------------------------------------------------------------

    const LOOPBACK_TOKEN: &[u8] = b"fixture-offline-body-token";
    const LOOPBACK_TOKEN_KCS: [u8; 16] = [
        0x20, 0x42, 0x64, 0x86, 0xa8, 0xca, 0xec, 0x0e, 0x13, 0x35, 0x57, 0x79, 0x9b, 0xbd, 0xdf,
        0xf1,
    ];
    const OFFLINE_BODY_SESSION_KEY: [u8; 16] = [
        0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb,
        0xaa,
    ];
    const IMAGE_BODY_SESSION_KEY: [u8; 16] = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99,
    ];
    const LOOPBACK_FID: &str = "{aaaaaaaa-0000-1111-2222-333333333333}";
    const LOOPBACK_KEY: &str = "fixture-offline-key";
    const LOOPBACK_IMAGE: &[u8] = b"\x89PNG\r\n\x1a\nfixture-offline-image-payload";
    const STORED_ROW: &str = "stored-offline-body";

    async fn read_packet(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let mut head = [0_u8; 3];
        stream.read_exact(&mut head).await.ok()?;
        let total = usize::from(u16::from_be_bytes([head[1], head[2]]));
        let mut frame = vec![0_u8; total];
        frame[..3].copy_from_slice(&head);
        stream.read_exact(&mut frame[3..]).await.ok()?;
        Some(frame)
    }

    async fn write_packet(
        stream: &mut tokio::net::TcpStream,
        command: u16,
        body: &[u8],
    ) -> Option<()> {
        use tokio::io::AsyncWriteExt;
        let frame = modern_rtx_legacy_protocol::info_server::packet::encode(command, body).ok()?;
        stream.write_all(&frame).await.ok()
    }

    fn wide_z(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn take_wide_string(body: &[u8], offset: &mut usize) -> String {
        let len = usize::from(u16::from_be_bytes([body[*offset], body[*offset + 1]]));
        *offset += 2;
        let end = *offset + len;
        let units: Vec<u16> = body[*offset..end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|unit| *unit != 0)
            .collect();
        *offset = end;
        String::from_utf16_lossy(&units)
    }

    fn escape_xml(text: &str) -> String {
        let mut out = String::new();
        for character in text.chars() {
            match character {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                _ => out.push(character),
            }
        }
        out
    }

    /// The zlib-compressed RTXCData body an offline image slice carries.
    fn offline_image_slice(size: u32) -> Vec<u8> {
        let inner = format!(
            "<RTXMsg Ver=\"1.0\">\r\n<Content>\r\n<Txt>picture</Txt>\r\n\
<Font Name=\"Arial\" CharSet=\"134\" PAF=\"49\" Size=\"9\" YOffset=\"0\" Effects=\"0\" Color=\"0\"/>\r\n\
<Obj><Img Index=\"0\" Pos=\"0\" Hash=\"\" FileName=\"shot.png\" FileSize=\"{size}\" \
TransType=\"1\" FSeq=\"20\" FID=\"{LOOPBACK_FID}\" KEY=\"{LOOPBACK_KEY}\" FSIP=\"16909060\" \
FSP=\"4242\" FSDomain=\"192.0.2.1\"/></Obj>\r\n\
</Content>\r\n</RTXMsg>"
        );
        let mut raw = 16_u32.to_le_bytes().to_vec();
        raw.extend(0xc0_u8..=0xcf);
        let document = format!(
            "<RTXCData>\
<Item Key=\"Mode\" Type=\"Long\">0</Item>\
<Item Key=\"Content\" Type=\"String\">{}</Item>\
<Item Key=\"Initiator\" Type=\"String\">peer</Item>\
<Item Key=\"Key\" Type=\"String\">{{aaaaaaaa-0000-1111-2222-333333333333}}</Item>\
<Item Key=\"Title\" Type=\"String\">picture</Item>\
<Item Key=\"im_message_id\" Type=\"Buffer\">{}</Item>\
</RTXCData>",
            escape_xml(&inner),
            base64(&raw)
        );
        miniz_oxide::deflate::compress_to_vec_zlib(&wide_z(&document), 6)
    }

    fn base64(bytes: &[u8]) -> String {
        STANDARD.encode(bytes)
    }

    fn offline_index_document(len: u64) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\"?><OffMsgIndexData Count=\"1\">\
<OffMsgRec CreateTime=\"10\" Addr=\"0\" Len=\"{len}\" \
Title=\"&lt;图片: a.png&gt;\" MsgID=\"{{THREAD}}\"/>\
</OffMsgIndexData>"
        )
        .into_bytes()
    }

    /// Builds an index for several records of one offline thread.
    ///
    /// Each record gets its own `CreateTime`, so `(MsgID, CreateTime)` matches
    /// exactly one of them.
    fn offline_index_document_for(slices: &[Vec<u8>], times: &[u32]) -> Vec<u8> {
        let mut records = String::new();
        let mut addr = 0_u64;
        for (slice, time) in slices.iter().zip(times) {
            records.push_str(&format!(
                "<OffMsgRec CreateTime=\"{time}\" Addr=\"{addr}\" Len=\"{}\" \
Title=\"&lt;图片: a.png&gt;\" MsgID=\"{{THREAD}}\"/>",
                slice.len()
            ));
            addr += slice.len() as u64;
        }
        format!(
            "<?xml version=\"1.0\"?><OffMsgIndexData Count=\"{}\">{records}</OffMsgIndexData>",
            slices.len()
        )
        .into_bytes()
    }

    /// A loopback 8003 peer that delays each served transfer and records how
    /// many connections it accepted and how many ran at once.
    struct SlowImagePeer {
        port: u16,
        connections: Arc<AtomicUsize>,
        /// Transfers that actually completed a fragment reply.
        served: Arc<AtomicUsize>,
        max_active: Arc<AtomicUsize>,
    }

    async fn spawn_slow_image_loopback(bytes: Vec<u8>, delay: Duration) -> SlowImagePeer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind slow 8003 loopback");
        let port = listener.local_addr().expect("8003 address").port();
        let connections = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        {
            let connections = Arc::clone(&connections);
            let served = Arc::clone(&served);
            let active = Arc::clone(&active);
            let max_active = Arc::clone(&max_active);
            tokio::spawn(async move {
                while let Ok((mut stream, _peer)) = listener.accept().await {
                    connections.fetch_add(1, Ordering::AcqRel);
                    let bytes = bytes.clone();
                    let served = Arc::clone(&served);
                    let active = Arc::clone(&active);
                    let max_active = Arc::clone(&max_active);
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        // Count only the window in which the peer is actually
                        // serving; connections the client already cancelled drop
                        // out of the handshake immediately and do not inflate
                        // the concurrency bound.
                        let now = active.fetch_add(1, Ordering::AcqRel) + 1;
                        max_active.fetch_max(now, Ordering::AcqRel);
                        if serve_image_connection(&mut stream, bytes).await.is_some() {
                            served.fetch_add(1, Ordering::AcqRel);
                        }
                        active.fetch_sub(1, Ordering::AcqRel);
                    });
                }
            });
        }
        SlowImagePeer {
            port,
            connections,
            served,
            max_active,
        }
    }

    // ---------------------------------------------------------------------
    // Synthetic port-8000 offline replies for the pull continuation test.
    // ---------------------------------------------------------------------

    const PULL_ACCOUNT: &str = "acct";
    const PULL_PEER: &str = "peer";
    const PULL_MSG_ID: &str = "{THREAD}";
    const PULL_GUID: &str = "{4d36e96e-e325-11ce-bfc1-08002be10318}";

    fn push_u8_wide(out: &mut Vec<u8>, text: &str) {
        let bytes: Vec<u8> = text
            .encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        out.push(u8::try_from(bytes.len()).expect("field fits the u8 count"));
        out.extend_from_slice(&bytes);
    }

    fn push_u16_wide(out: &mut Vec<u8>, text: &str) {
        let bytes: Vec<u8> = text
            .encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        out.extend_from_slice(
            &u16::try_from(bytes.len())
                .expect("field fits the u16 count")
                .to_be_bytes(),
        );
        out.extend_from_slice(&bytes);
    }

    fn offline_envelope(account: &str) -> (Vec<u8>, usize) {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x22, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        body.extend_from_slice(&1_700_000_000_u32.to_be_bytes());
        push_u8_wide(&mut body, OFFMSG_MODULE_CLASS);
        push_u16_wide(&mut body, OFFMSG_MODULE_CLASS);
        push_u8_wide(&mut body, PULL_GUID);
        push_u16_wide(&mut body, account);
        body.push(1);
        body.push(0x01);
        let length_at = body.len();
        body.extend_from_slice(&[0, 0]);
        (body, length_at)
    }

    fn finish_envelope(mut body: Vec<u8>, length_at: usize) -> Vec<u8> {
        let declared = u16::try_from(body.len() - (length_at + 2)).expect("record fits a u16");
        body[length_at..length_at + 2].copy_from_slice(&declared.to_be_bytes());
        body
    }

    fn offline_count_body(account: &str, count: u32) -> Vec<u8> {
        let (mut body, length_at) = offline_envelope(account);
        push_u8_wide(&mut body, OFFMSG_COUNT_COMMAND);
        body.push(0);
        let document = format!(
            "<RTXCData><Item Key=\"Command\" Type=\"String\">{OFFMSG_COUNT_COMMAND}</Item>\0\0\
             <Item Key=\"Count\" Type=\"Long\">{count}</Item>\0\0</RTXCData>"
        );
        body.extend(document.encode_utf16().flat_map(u16::to_le_bytes));
        finish_envelope(body, length_at)
    }

    /// Builds one image-placeholder record with an explicit `CreateTime`.
    fn offline_record_body_at(account: &str, create_time: u32, title: &str) -> Vec<u8> {
        let (mut body, length_at) = offline_envelope(account);
        push_u8_wide(&mut body, OFFMSG_INDEX_COMMAND);
        body.push(0);
        push_u8_wide(&mut body, PULL_MSG_ID);
        push_u8_wide(&mut body, "Tencent.RTX.IM");
        push_u16_wide(&mut body, &format!("{PULL_PEER};{account}"));
        let title_payload: Vec<u8> = title
            .encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        body.push(u8::try_from(title_payload.len()).expect("title fits the u8 count"));
        body.extend_from_slice(&title_payload);
        // Trailing block: marker, message kind (2: placeholder), CreateTime.
        body.push(0x02);
        body.extend_from_slice(&2_u32.to_be_bytes());
        body.extend_from_slice(&create_time.to_be_bytes());
        finish_envelope(body, length_at)
    }

    /// Wraps a `0x0c01` plaintext in the level-2 protection this client reads.
    fn protected_c01(key: &Key16, plaintext: &[u8], sequence: u16, opaque: u32) -> Vec<u8> {
        let total = envelope_len(plaintext.len()).expect("bounded plaintext length");
        let padding = total - plaintext.len() - 10;
        let entropy = vec![0_u8; padding + 3];
        let protected =
            protect_level(ProtectionLevel::Level2, plaintext, key, &entropy).expect("protect body");
        encode(
            &FrameHeader {
                byte0: 0x02,
                byte3: 0x01,
                byte4: 0x01,
                type_word: MESSAGE_C01_COMMAND,
                sequence,
                opaque,
            },
            &protected,
        )
        .expect("encode frame")
    }

    /// A sink that stores offline records and counts image announcements.
    struct StoringSink {
        store: Arc<dyn Store>,
        ids: std::sync::Mutex<Vec<String>>,
        ready: AtomicUsize,
    }

    impl StoringSink {
        fn new(store: Arc<dyn Store>) -> Self {
            Self {
                store,
                ids: std::sync::Mutex::new(Vec::new()),
                ready: AtomicUsize::new(0),
            }
        }

        fn ids(&self) -> Vec<String> {
            self.ids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        }
    }

    #[async_trait::async_trait]
    impl InboundSink for StoringSink {
        async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
            let key = message.message_id.key_text();
            let client_message_id = format!("offline:{key}");
            let stored = self
                .store
                .insert_message(
                    crate::store::NewMessage {
                        message_id: &key,
                        sender_id: &message.peer,
                        recipient_id: &message.account_id,
                        client_message_id: &client_message_id,
                        body: &message.text,
                        route: modern_rtx_protocol::Route::LegacyInbound,
                        gateway_outcome: modern_rtx_protocol::GatewayOutcome::Received,
                        created_at: OffsetDateTime::now_utc(),
                    },
                    100,
                )
                .await
                .ok()?;
            let mut ids = self
                .ids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !ids.iter().any(|id| id == &stored.message_id) {
                ids.push(stored.message_id.clone());
            }
            Some(stored.message_id)
        }

        async fn attachment_ready(
            &self,
            _account_id: &str,
            _message_id: &str,
        ) -> AttachmentAnnouncement {
            self.ready.fetch_add(1, Ordering::AcqRel);
            AttachmentAnnouncement::Published
        }
    }

    /// A sink whose image announcements wait for the test to open a gate.
    ///
    /// It lets a test hold the batch inside `attachment_ready`, after the store write
    /// has already succeeded, and cancel it there.
    struct PausedSink {
        inner: StoringSink,
        entered: AtomicUsize,
        announced: AtomicUsize,
        gate: watch::Sender<bool>,
    }

    impl PausedSink {
        fn new(store: Arc<dyn Store>) -> Self {
            Self {
                inner: StoringSink::new(store),
                entered: AtomicUsize::new(0),
                announced: AtomicUsize::new(0),
                gate: watch::channel(false).0,
            }
        }

        fn open(&self) {
            self.gate.send_replace(true);
        }

        fn entered(&self) -> usize {
            self.entered.load(Ordering::Acquire)
        }

        fn announced(&self) -> usize {
            self.announced.load(Ordering::Acquire)
        }

        fn ids(&self) -> Vec<String> {
            self.inner.ids()
        }
    }

    #[async_trait::async_trait]
    impl InboundSink for PausedSink {
        async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
            self.inner.deliver_inbound(message).await
        }

        async fn attachment_ready(
            &self,
            account_id: &str,
            message_id: &str,
        ) -> AttachmentAnnouncement {
            self.entered.fetch_add(1, Ordering::AcqRel);
            let mut gate = self.gate.subscribe();
            while !*gate.borrow() {
                if gate.changed().await.is_err() {
                    return AttachmentAnnouncement::Failed;
                }
            }
            let delivered = self.inner.attachment_ready(account_id, message_id).await;
            if delivered == AttachmentAnnouncement::Published {
                self.announced.fetch_add(1, Ordering::AcqRel);
            }
            delivered
        }
    }

    /// A sink whose first few refreshed-row announcements fail, then succeed.
    ///
    /// Models a transient store read failure: the image is already persisted,
    /// but the announcement could not be delivered until a later attempt.
    struct FlakyReadySink {
        inner: StoringSink,
        failures_remaining: AtomicUsize,
        attempts: AtomicUsize,
        delivered: AtomicUsize,
    }

    impl FlakyReadySink {
        fn new(store: Arc<dyn Store>, failures: usize) -> Self {
            Self {
                inner: StoringSink::new(store),
                failures_remaining: AtomicUsize::new(failures),
                attempts: AtomicUsize::new(0),
                delivered: AtomicUsize::new(0),
            }
        }

        fn attempts(&self) -> usize {
            self.attempts.load(Ordering::Acquire)
        }

        fn delivered(&self) -> usize {
            self.delivered.load(Ordering::Acquire)
        }

        fn ids(&self) -> Vec<String> {
            self.inner.ids()
        }
    }

    #[async_trait::async_trait]
    impl InboundSink for FlakyReadySink {
        async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
            self.inner.deliver_inbound(message).await
        }

        async fn attachment_ready(
            &self,
            account_id: &str,
            message_id: &str,
        ) -> AttachmentAnnouncement {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            let remaining = self.failures_remaining.load(Ordering::Acquire);
            if remaining > 0 {
                self.failures_remaining
                    .store(remaining - 1, Ordering::Release);
                return AttachmentAnnouncement::Failed;
            }
            let outcome = self.inner.attachment_ready(account_id, message_id).await;
            if outcome == AttachmentAnnouncement::Published {
                self.delivered.fetch_add(1, Ordering::AcqRel);
            }
            outcome
        }
    }

    /// A sink that stalls record delivery for one account, then delegates.
    ///
    /// Used to prove the record phase as a whole is bounded: the stalled pull
    /// must release the collector so the next queued account proceeds.
    struct StallingAccountSink {
        inner: StoringSink,
        stalled_account: &'static str,
        entered: AtomicUsize,
        gate: watch::Sender<bool>,
    }

    impl StallingAccountSink {
        fn new(store: Arc<dyn Store>, stalled_account: &'static str) -> Self {
            Self {
                inner: StoringSink::new(store),
                stalled_account,
                entered: AtomicUsize::new(0),
                gate: watch::channel(false).0,
            }
        }

        fn entered(&self) -> usize {
            self.entered.load(Ordering::Acquire)
        }

        fn open(&self) {
            self.gate.send_replace(true);
        }

        fn ids(&self) -> Vec<String> {
            self.inner.ids()
        }
    }

    #[async_trait::async_trait]
    impl InboundSink for StallingAccountSink {
        async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
            let first = self.entered.fetch_add(1, Ordering::AcqRel) == 0;
            if message.account_id == self.stalled_account && first {
                let mut gate = self.gate.subscribe();
                while !*gate.borrow() {
                    if gate.changed().await.is_err() {
                        return None;
                    }
                }
            }
            self.inner.deliver_inbound(message).await
        }

        async fn attachment_ready(
            &self,
            account_id: &str,
            message_id: &str,
        ) -> AttachmentAnnouncement {
            self.inner.attachment_ready(account_id, message_id).await
        }
    }

    /// A sink whose delivery parks until the future is dropped or gated open.
    ///
    /// It records whether the parked future was cancelled, which is how an
    /// actor drop (unbind or gateway drop) is observed.
    struct CancelSink {
        entered: AtomicUsize,
        cancelled: Arc<AtomicBool>,
        gate: watch::Sender<bool>,
    }

    impl Default for CancelSink {
        fn default() -> Self {
            Self {
                entered: AtomicUsize::new(0),
                cancelled: Arc::new(AtomicBool::new(false)),
                gate: watch::channel(false).0,
            }
        }
    }

    impl CancelSink {
        fn entered(&self) -> usize {
            self.entered.load(Ordering::Acquire)
        }

        fn cancelled(&self) -> bool {
            self.cancelled.load(Ordering::Acquire)
        }
    }

    struct CancelOnDrop(Arc<AtomicBool>);

    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[async_trait::async_trait]
    impl InboundSink for CancelSink {
        async fn deliver_inbound(&self, _message: InboundMessage) -> Option<String> {
            self.entered.fetch_add(1, Ordering::AcqRel);
            let _guard = CancelOnDrop(Arc::clone(&self.cancelled));
            if *self.gate.borrow() {
                return None;
            }
            let mut gate = self.gate.subscribe();
            while !*gate.borrow() {
                if gate.changed().await.is_err() {
                    return None;
                }
            }
            None
        }
    }

    /// Like [`live_session_fixture`], but keeps the peer side of the socket open
    /// so a pull can write its module requests without an immediate reset.
    async fn live_session_fixture_with_peer(
        host: &str,
    ) -> (Arc<LiveSession>, tokio::net::TcpStream) {
        live_session_fixture_with(host, test_transport(), false, None).await
    }

    /// Builds a live session over a real loopback socket, with explicit control
    /// over the transport budgets, whether the receive half stays in the
    /// session, and the peer's receive buffer.
    async fn live_session_fixture_with(
        host: &str,
        transport: TransportConfig,
        keep_reader: bool,
        peer_receive_buffer: Option<u32>,
    ) -> (Arc<LiveSession>, tokio::net::TcpStream) {
        live_session_fixture_full(
            host,
            8000,
            "fixture-account",
            LegacyBinding::new([0_u8; 16], Some([0_u8; 16]), None),
            0,
            transport,
            keep_reader,
            peer_receive_buffer,
            0,
        )
        .await
    }

    /// Builds a session with a chosen identity/binding/generation over a real
    /// loopback socket.
    #[allow(clippy::too_many_arguments)]
    async fn live_session_fixture_full(
        host: &str,
        port: u16,
        account: &str,
        binding: LegacyBinding,
        generation: u64,
        transport: TransportConfig,
        keep_reader: bool,
        peer_receive_buffer: Option<u32>,
        opaque_dword: u32,
    ) -> (Arc<LiveSession>, tokio::net::TcpStream) {
        let socket = tokio::net::TcpSocket::new_v4().expect("create fixture socket");
        if let Some(size) = peer_receive_buffer {
            socket
                .set_recv_buffer_size(size)
                .expect("set the fixture receive buffer");
        }
        socket
            .bind("127.0.0.1:0".parse().expect("fixture address"))
            .expect("bind fixture listener");
        let listener = socket.listen(16).expect("listen on the fixture socket");
        let address = listener.local_addr().expect("fixture address");
        let (accepted, connect) =
            tokio::join!(listener.accept(), FramedTcp::connect(address, transport));
        let (peer, _peer_address) = accepted.expect("accept fixture peer");
        let (reader, writer) = connect.expect("connect fixture").split().expect("split");
        let reader = if keep_reader {
            Some(reader)
        } else {
            drop(reader);
            None
        };
        let session = Arc::new(LiveSession {
            writer: Mutex::new(writer),
            reader: Mutex::new(reader),
            pending_replies: Mutex::new(Vec::new()),
            dead: AtomicBool::new(false),
            death: watch::channel(false).0,
            message_key: Key16::from_bytes([0_u8; 16]),
            opaque_dword,
            next_sequence: AtomicU16::new(1),
            session_guid: Vec::new(),
            host: host.to_string(),
            port,
            account: account.to_string(),
            id: next_session_id(),
            binding_generation: AtomicU64::new(generation),
            binding,
            relabel: tokio::sync::Notify::new(),
            heartbeat_acks: AtomicU64::new(0),
            auth_record: std::sync::Mutex::new(None),
            auth_waiter: std::sync::Mutex::new(None),
            image_cancel: watch::channel(false).0,
            attachment_queue: std::sync::Mutex::new(AttachmentQueue::new()),
            attachment_active: AtomicUsize::new(0),
            image_expiry: AtomicU64::new(0),
            image_expiry_seq: AtomicU64::new(0),
            offline_failures: AtomicUsize::new(0),
            announced_attachments: std::sync::Mutex::new(AnnouncedAttachments::default()),
        });
        (session, peer)
    }

    fn offline_download_reply(name: &str, size: u32) -> Vec<u8> {
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&0_i32.to_be_bytes());
        plaintext.extend_from_slice(&size.to_be_bytes());
        let units: Vec<u16> = name.encode_utf16().collect();
        plaintext.extend_from_slice(&((units.len() * 2) as u16).to_be_bytes());
        for unit in &units {
            plaintext.extend_from_slice(&unit.to_le_bytes());
        }
        modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
            &plaintext,
            &OFFLINE_BODY_SESSION_KEY,
            prefix8(),
        )
    }

    /// Serves the 8015 index and file of one offline image message.
    ///
    /// Every connection is independent, so the batch's bounded retries can
    /// download the same pair again.
    async fn spawn_offline_loopback(index: Vec<u8>, file: Vec<u8>) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind 8015 loopback");
        let port = listener.local_addr().expect("8015 address").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _peer)) = listener.accept().await else {
                    break;
                };
                let index = index.clone();
                let file = file.clone();
                tokio::spawn(async move {
                    let _ = serve_offline_connection(&mut stream, index, file).await;
                });
            }
        });
        port
    }

    async fn serve_offline_connection(
        stream: &mut tokio::net::TcpStream,
        index: Vec<u8>,
        file: Vec<u8>,
    ) -> Option<()> {
        let handshake = read_packet(stream).await?;
        assert_eq!(
            u16::from_be_bytes([handshake[5], handshake[6]]),
            modern_rtx_legacy_protocol::offline_service::OFFLINE_HANDSHAKE_COMMAND
        );
        let mut plaintext = vec![0_u8; 20];
        plaintext[4..20].copy_from_slice(&OFFLINE_BODY_SESSION_KEY);
        let reply = modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
            &plaintext,
            &LOOPBACK_TOKEN_KCS,
            prefix8(),
        );
        write_packet(
            stream,
            modern_rtx_legacy_protocol::offline_service::OFFLINE_HANDSHAKE_COMMAND,
            &reply,
        )
        .await?;

        let mut current = Vec::new();
        while let Some(request) = read_packet(stream).await {
            let command = u16::from_be_bytes([request[5], request[6]]);
            let body = &request[13..request.len() - 1];
            match command {
                modern_rtx_legacy_protocol::offline_service::OFFLINE_DOWNLOAD_COMMAND => {
                    let opened = modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
                        body,
                        &OFFLINE_BODY_SESSION_KEY,
                    )
                    .ok()?;
                    let mut offset = 0;
                    let category = take_wide_string(&opened, &mut offset);
                    let _name = take_wide_string(&opened, &mut offset);
                    let data = if category == "OffMsgIndex" {
                        &index
                    } else {
                        &file
                    };
                    current = data.clone();
                    let reply = offline_download_reply("acct.xml", data.len() as u32);
                    write_packet(
                        stream,
                        modern_rtx_legacy_protocol::offline_service::OFFLINE_DOWNLOAD_COMMAND,
                        &reply,
                    )
                    .await?;
                }
                modern_rtx_legacy_protocol::offline_service::OFFLINE_BLOCK_COMMAND => {
                    let opened = modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
                        body,
                        &OFFLINE_BODY_SESSION_KEY,
                    )
                    .ok()?;
                    let index_no = u32::from_be_bytes([opened[0], opened[1], opened[2], opened[3]]);
                    let block = modern_rtx_legacy_protocol::offline_service::OFFLINE_BLOCK_SIZE;
                    let start = index_no as usize * block;
                    let end = (start + block).min(current.len());
                    let chunk = current.get(start..end).unwrap_or(&[]);
                    let mut reply = Vec::new();
                    reply.extend_from_slice(&index_no.to_be_bytes());
                    reply.extend_from_slice(&0_i32.to_be_bytes());
                    reply.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                    reply.extend_from_slice(chunk);
                    write_packet(
                        stream,
                        modern_rtx_legacy_protocol::offline_service::OFFLINE_BLOCK_COMMAND,
                        &reply,
                    )
                    .await?;
                }
                _ => return None,
            }
        }
        Some(())
    }

    /// Serves one complete 8003 image transfer.
    async fn spawn_image_loopback(bytes: Vec<u8>) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind 8003 loopback");
        let port = listener.local_addr().expect("8003 address").port();
        tokio::spawn(async move {
            while let Ok((mut stream, _peer)) = listener.accept().await {
                let bytes = bytes.clone();
                tokio::spawn(async move {
                    let _ = serve_image_connection(&mut stream, bytes).await;
                });
            }
        });
        port
    }

    async fn serve_image_connection(
        stream: &mut tokio::net::TcpStream,
        bytes: Vec<u8>,
    ) -> Option<()> {
        use modern_rtx_legacy_protocol::image_service::{
            IMAGE_FRAGMENT_REPLY_COMMAND, IMAGE_HANDSHAKE_COMMAND, IMAGE_REPLY_PLAINTEXT_LEN,
            IMAGE_REQUEST_COMMAND,
        };

        let handshake = read_packet(stream).await?;
        assert_eq!(
            u16::from_be_bytes([handshake[5], handshake[6]]),
            IMAGE_HANDSHAKE_COMMAND
        );
        let mut plaintext = vec![0_u8; 20];
        plaintext[4..20].copy_from_slice(&IMAGE_BODY_SESSION_KEY);
        let reply = modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
            &plaintext,
            &LOOPBACK_TOKEN_KCS,
            prefix8(),
        );
        write_packet(stream, IMAGE_HANDSHAKE_COMMAND, &reply).await?;

        let request = read_packet(stream).await?;
        assert_eq!(
            u16::from_be_bytes([request[5], request[6]]),
            IMAGE_REQUEST_COMMAND
        );
        let _ = modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
            &request[13..request.len() - 1],
            &IMAGE_BODY_SESSION_KEY,
        )
        .ok()?;
        let reply = modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
            &[0_u8; IMAGE_REPLY_PLAINTEXT_LEN],
            &IMAGE_BODY_SESSION_KEY,
            prefix8(),
        );
        write_packet(stream, IMAGE_REQUEST_COMMAND, &reply).await?;

        let name: Vec<u16> = LOOPBACK_FID.encode_utf16().collect();
        let mut fragment = Vec::new();
        fragment.extend_from_slice(&((name.len() * 2 + 2) as u16).to_be_bytes());
        for unit in &name {
            fragment.extend_from_slice(&unit.to_le_bytes());
        }
        fragment.extend_from_slice(&0_u16.to_le_bytes());
        fragment.extend_from_slice(&1_u32.to_be_bytes());
        fragment.extend_from_slice(&0_u32.to_be_bytes());
        fragment.extend_from_slice(&0_u32.to_be_bytes());
        fragment.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        fragment.extend_from_slice(&bytes);
        write_packet(stream, IMAGE_FRAGMENT_REPLY_COMMAND, &fragment).await?;
        Some(())
    }

    async fn insert_stored_row(inner: &Inner) {
        insert_stored_row_named(inner, STORED_ROW).await;
    }

    async fn insert_stored_row_named(inner: &Inner, message_id: &str) {
        let client_message_id = format!("im:acct:{message_id}");
        inner
            .image_coord
            .store
            .insert_message(
                crate::store::NewMessage {
                    message_id,
                    sender_id: "peer",
                    recipient_id: "acct",
                    client_message_id: &client_message_id,
                    body: "<图片: a.png>",
                    route: modern_rtx_protocol::Route::LegacyInbound,
                    gateway_outcome: modern_rtx_protocol::GatewayOutcome::Received,
                    created_at: OffsetDateTime::now_utc(),
                },
                100,
            )
            .await
            .expect("insert the row the image attaches to");
    }

    fn offline_body_expectation() -> OfflineExpectation {
        offline_expectation("{THREAD}", Some(10), "<图片: a.png>", STORED_ROW)
    }

    /// An 8015-downloaded body must be fetched over 8003 **and** persisted
    /// before the batch reports success.
    #[tokio::test]
    async fn an_offline_body_is_reported_done_only_after_it_is_stored() {
        let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
        let offline_port =
            spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
        let image_port = spawn_image_loopback(LOOPBACK_IMAGE.to_vec()).await;
        let inner = resolver_inner_with_ports(Duration::from_millis(50), image_port, offline_port);
        insert_stored_row(&inner).await;

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let sink = Arc::new(RecordingSink::default());
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let (completion, report) = oneshot::channel();
        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    vec![offline_body_expectation()],
                    sink_dyn,
                    Some(completion),
                )
                .await
                .is_some()
        );

        let report = tokio::time::timeout(Duration::from_secs(10), report)
            .await
            .expect("the batch reports")
            .expect("report sent");
        assert_eq!(
            report,
            OfflineBatchReport::Done {
                refused: 0,
                stored: 1
            }
        );
        let stored = inner
            .image_coord
            .store
            .message_image(STORED_ROW)
            .await
            .expect("read stored image")
            .expect("the body was persisted");
        assert_eq!(stored.bytes, LOOPBACK_IMAGE);
        assert_eq!(stored.content_type, "image/png");
        assert_eq!(
            sink.ready.load(Ordering::Acquire),
            1,
            "the stored image is announced once"
        );
        session.mark_dead();
    }

    /// 8015 succeeds but the 8003 transfer cannot; the batch must report
    /// failure, retry a bounded number of times, and never claim a stored body.
    #[tokio::test]
    async fn an_8015_success_with_an_8003_failure_is_reported_as_failed() {
        let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
        let offline_port =
            spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
        // Nothing listens here, so every 8003 attempt is refused.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a port to close");
        let image_port = closed.local_addr().expect("closed address").port();
        drop(closed);
        let inner = resolver_inner_with_ports(Duration::from_millis(50), image_port, offline_port);
        insert_stored_row(&inner).await;

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let (completion, report) = oneshot::channel();
        let started = tokio::time::Instant::now();
        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    vec![offline_body_expectation()],
                    Arc::new(RecordingSink::default()),
                    Some(completion),
                )
                .await
                .is_some()
        );

        let report = tokio::time::timeout(Duration::from_secs(10), report)
            .await
            .expect("the batch reports instead of pretending success")
            .expect("report sent");
        assert_eq!(report, OfflineBatchReport::Failed { stored: 0 });
        assert_eq!(
            session.offline_failures.load(Ordering::Acquire),
            1,
            "the failed bodies are counted"
        );
        assert!(
            started.elapsed() >= OFFLINE_BODY_RETRY_BACKOFF,
            "the bodies were retried before the failure was reported"
        );
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("read stored image")
                .is_none(),
            "an 8003 failure must not store anything"
        );
        session.mark_dead();
    }

    /// A loopback 8003 peer that stalls its first connection.
    ///
    /// The first accepted connection reads the handshake and then waits for the
    /// client to close it; `first_closed` becomes true only then. Later
    /// connections are served normally **after** `first_closed`, so a test can
    /// prove the retry never overlapped the cancelled original.
    struct StallingImagePeer {
        port: u16,
        first_closed: Arc<AtomicBool>,
        connections: Arc<AtomicUsize>,
    }

    async fn spawn_image_loopback_stalling_first(bytes: Vec<u8>) -> StallingImagePeer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalling 8003 loopback");
        let port = listener.local_addr().expect("8003 address").port();
        let first_closed = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));
        {
            let first_closed = Arc::clone(&first_closed);
            let connections = Arc::clone(&connections);
            tokio::spawn(async move {
                let mut first = true;
                while let Ok((mut stream, _peer)) = listener.accept().await {
                    connections.fetch_add(1, Ordering::AcqRel);
                    if first {
                        first = false;
                        let first_closed = Arc::clone(&first_closed);
                        tokio::spawn(async move {
                            use tokio::io::AsyncReadExt;
                            let _ = read_packet(&mut stream).await;
                            let mut scratch = [0_u8; 64];
                            while matches!(stream.read(&mut scratch).await, Ok(read) if read > 0) {}
                            first_closed.store(true, Ordering::Release);
                        });
                    } else {
                        let bytes = bytes.clone();
                        let first_closed = Arc::clone(&first_closed);
                        tokio::spawn(async move {
                            for _ in 0..400 {
                                if first_closed.load(Ordering::Acquire) {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                            let _ = serve_image_connection(&mut stream, bytes).await;
                        });
                    }
                }
            });
        }
        StallingImagePeer {
            port,
            first_closed,
            connections,
        }
    }

    /// A body that outlives the batch report budget must be cancelled and joined
    /// with its reservation released, and it must not store or announce later.
    #[tokio::test]
    async fn a_stalled_offline_batch_is_cancelled_and_joined_without_a_late_store() {
        let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
        let offline_port =
            spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
        let peer = spawn_image_loopback_stalling_first(LOOPBACK_IMAGE.to_vec()).await;
        let inner = resolver_inner_with_ports(Duration::from_millis(50), peer.port, offline_port);
        insert_stored_row(&inner).await;

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let sink = Arc::new(RecordingSink::default());
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let (completion, mut report) = oneshot::channel();
        let batch = inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                vec![offline_body_expectation()],
                sink_dyn,
                Some(completion),
            )
            .await
            .expect("the batch is admitted");

        // Wait until the body really holds the session's transfer slot.
        let mut stalled = false;
        for _ in 0..200 {
            if session.attachment_active.load(Ordering::Acquire) == 1
                && peer.connections.load(Ordering::Acquire) >= 1
            {
                stalled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(stalled, "the body is stalled in a real 8003 transfer");
        let reserved = session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes;
        assert!(
            reserved > 0,
            "the running batch still holds its reservation"
        );

        // This is what the pull does when the report budget expires.
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut report)
                .await
                .is_err(),
            "the batch outlives its report budget"
        );
        inner
            .image_coord
            .cancel_offline_batch(&session, &batch)
            .await;

        // The join closes the client side; the peer observes EOF promptly.
        let mut closed = false;
        for _ in 0..200 {
            if peer.first_closed.load(Ordering::Acquire) {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            closed,
            "the cancelled batch must close the stalled socket before the join returns"
        );
        assert_eq!(
            session.attachment_active.load(Ordering::Acquire),
            0,
            "the cancelled body releases its transfer slot"
        );
        assert_eq!(queued_len(&session), 0, "no queued work is left");
        assert_eq!(
            session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reserved_bytes,
            0,
            "the cancelled batch releases its reservation"
        );

        // Neither a late store nor a late announcement may follow the join.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("read stored image")
                .is_none(),
            "a cancelled batch must not store a late body"
        );
        assert_eq!(
            sink.ready.load(Ordering::Acquire),
            0,
            "a cancelled batch must not announce a late image"
        );
        session.mark_dead();
    }

    /// A body that times out is dropped (socket closed, slot released) before the
    /// retry starts, so one message never has two transfers in flight and the
    /// image is stored exactly once.
    #[tokio::test]
    async fn a_timed_out_offline_body_is_cancelled_before_it_is_retried() {
        let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
        let offline_port =
            spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
        let peer = spawn_image_loopback_stalling_first(LOOPBACK_IMAGE.to_vec()).await;
        let inner = resolver_inner_with_body_timeout(
            Duration::from_millis(50),
            peer.port,
            offline_port,
            Duration::from_millis(200),
        );
        insert_stored_row(&inner).await;

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let sink = Arc::new(RecordingSink::default());
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let (completion, report) = oneshot::channel();
        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    vec![offline_body_expectation()],
                    sink_dyn,
                    Some(completion),
                )
                .await
                .is_some()
        );

        let report = tokio::time::timeout(Duration::from_secs(10), report)
            .await
            .expect("the retried body reports")
            .expect("report sent");
        assert_eq!(
            report,
            OfflineBatchReport::Done {
                refused: 0,
                stored: 1
            },
            "the retry stored the body after the first attempt timed out"
        );
        assert!(
            peer.first_closed.load(Ordering::Acquire),
            "the timed-out transfer was cancelled before the retry"
        );
        assert_eq!(
            peer.connections.load(Ordering::Acquire),
            2,
            "the first attempt and exactly one retry connect; no duplicate transfer"
        );
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("read stored image")
                .is_some(),
            "the retried body is stored"
        );
        assert_eq!(
            sink.ready.load(Ordering::Acquire),
            1,
            "the image is announced exactly once"
        );
        assert_eq!(
            session.attachment_active.load(Ordering::Acquire),
            0,
            "every body released its slot"
        );
        session.mark_dead();
    }

    /// A cancellation between the queue handoff and the runner's first poll must
    /// be retained, not lost.
    ///
    /// `#[tokio::test]` runs on a current-thread runtime and there is no `.await`
    /// between `enqueue_offline` returning (which spawns the runner) and
    /// `batch.cancel()`, so the runner cannot have subscribed yet. A `send` that
    /// dropped the value would therefore let the batch start and store the image;
    /// the retained `send_replace` prevents it.
    #[tokio::test]
    async fn a_cancel_sent_before_the_runner_subscribes_is_not_lost() {
        let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
        let offline_port =
            spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
        let image_port = spawn_image_loopback(LOOPBACK_IMAGE.to_vec()).await;
        let inner = resolver_inner_with_ports(Duration::from_millis(50), image_port, offline_port);
        insert_stored_row(&inner).await;

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let sink = Arc::new(RecordingSink::default());
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let (completion, _report) = oneshot::channel();
        let batch = inner
            .image_coord
            .enqueue_offline(
                &session,
                "acct",
                vec![offline_body_expectation()],
                sink_dyn,
                Some(completion),
            )
            .await
            .expect("the batch is admitted");

        // The runner was spawned by `enqueue_offline` but has not been polled.
        batch.cancel();
        assert!(batch.is_cancelled());
        tokio::task::yield_now().await;
        batch.join().await;

        assert_eq!(
            session.attachment_active.load(Ordering::Acquire),
            0,
            "the cancelled runner releases its slot"
        );
        assert_eq!(queued_len(&session), 0);
        assert_eq!(
            session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reserved_bytes,
            0,
            "the cancelled runner releases its reservation"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("read stored image")
                .is_none(),
            "a retained cancellation must prevent a late store"
        );
        assert_eq!(
            sink.ready.load(Ordering::Acquire),
            0,
            "a retained cancellation must prevent a late announcement"
        );
        session.mark_dead();
    }

    /// The join must cover the dequeue handoff, not only an admitted runner:
    /// while an entry is dequeued but not yet released, `join` cannot return.
    #[tokio::test]
    async fn a_dequeued_entry_keeps_the_join_waiting_until_it_releases_its_work() {
        let batch = OfflineBatch::new();
        batch.note_dequeued();
        batch.cancel();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), batch.join())
                .await
                .is_err(),
            "a dequeued entry keeps the join waiting"
        );
        batch.finish_run();
        tokio::time::timeout(Duration::from_secs(1), batch.join())
            .await
            .expect("the join completes once the entry released its work");
    }

    /// Every body gets its own budget, so a slow chunk cannot starve a later
    /// image even when the batch is larger than the transfer concurrency limit.
    #[tokio::test]
    async fn slow_offline_bodies_make_progress_past_the_transfer_capacity() {
        // More bodies than may run at once, each transfer slower than the
        // remaining time a *shared* batch deadline would leave for the later
        // chunk.
        let total = MAX_ATTACHMENT_TASKS_PER_SESSION + 2;
        let slices: Vec<Vec<u8>> = (0..total)
            .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
            .collect();
        let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
        let index = offline_index_document_for(&slices, &times);
        let mut file = Vec::new();
        for slice in &slices {
            file.extend_from_slice(slice);
        }
        let offline_port = spawn_offline_loopback(index, file).await;
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(140)).await;
        let inner = resolver_inner_with_body_timeout(
            Duration::from_millis(50),
            peer.port,
            offline_port,
            Duration::from_millis(220),
        );

        let mut expectations = Vec::new();
        for (index, time) in times.iter().enumerate() {
            let row = format!("stored-slow-{index}");
            insert_stored_row_named(&inner, &row).await;
            expectations.push(offline_expectation(
                "{THREAD}",
                Some(*time),
                "<图片: a.png>",
                &row,
            ));
        }

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let sink = Arc::new(RecordingSink::default());
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let (completion, report) = oneshot::channel();
        assert!(
            inner
                .image_coord
                .enqueue_offline(&session, "acct", expectations, sink_dyn, Some(completion))
                .await
                .is_some()
        );

        let report = tokio::time::timeout(Duration::from_secs(15), report)
            .await
            .expect("the batch progresses instead of starving later images")
            .expect("report sent");
        assert_eq!(
            report,
            OfflineBatchReport::Done {
                refused: 0,
                stored: total
            }
        );
        assert_eq!(
            peer.connections.load(Ordering::Acquire),
            total,
            "every image of the batch was fetched exactly once"
        );
        assert_eq!(
            peer.max_active.load(Ordering::Acquire),
            MAX_ATTACHMENT_TASKS_PER_SESSION,
            "the batch never exceeds the session's transfer concurrency"
        );
        assert_eq!(
            sink.ready.load(Ordering::Acquire),
            total,
            "every image is stored and announced"
        );
        for index in 0..total {
            let row = format!("stored-slow-{index}");
            assert!(
                inner
                    .image_coord
                    .store
                    .message_image(&row)
                    .await
                    .expect("read stored image")
                    .is_some(),
                "image {index} was stored"
            );
        }
        assert_eq!(
            session.attachment_active.load(Ordering::Acquire),
            0,
            "every body released its slot"
        );
        session.mark_dead();
    }

    /// An image a previous pull already stored is skipped on the next pull: the
    /// batch does neither transfer it again nor announce it twice.
    #[tokio::test]
    async fn an_already_stored_offline_image_is_skipped_on_the_next_pull() {
        let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
        let offline_port =
            spawn_offline_loopback(offline_index_document(slice.len() as u64), slice).await;
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = resolver_inner_with_ports(Duration::from_millis(50), peer.port, offline_port);
        insert_stored_row(&inner).await;
        inner
            .image_coord
            .store
            .save_message_image(
                STORED_ROW,
                "image/png",
                LOOPBACK_IMAGE,
                OffsetDateTime::now_utc(),
            )
            .await
            .expect("pre-store the image an earlier pull already fetched");

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let sink = Arc::new(RecordingSink::default());
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let (completion, report) = oneshot::channel();
        assert!(
            inner
                .image_coord
                .enqueue_offline(
                    &session,
                    "acct",
                    vec![offline_body_expectation()],
                    sink_dyn,
                    Some(completion),
                )
                .await
                .is_some()
        );

        let report = tokio::time::timeout(Duration::from_secs(10), report)
            .await
            .expect("the skipped batch reports")
            .expect("report sent");
        assert_eq!(
            report,
            OfflineBatchReport::Done {
                refused: 0,
                stored: 0
            }
        );
        assert_eq!(
            peer.connections.load(Ordering::Acquire),
            0,
            "an already stored image is not transferred again"
        );
        assert_eq!(
            sink.ready.load(Ordering::Acquire),
            1,
            "the stored image is announced to recover an announcement that never reached a client"
        );
        session.mark_dead();
    }

    /// An incomplete pull (its image batch outlively the report budget) continues
    /// on the same connected session instead of waiting for a reconnect.
    ///
    /// The batch holds more transfer work than one report window, so the first
    /// pull stores only the first chunk and times out; the continuation re-pulls
    /// the records and skips the images already stored. Every image is served
    /// exactly once, which proves the completed ones were not refetched.
    #[tokio::test]
    async fn an_incomplete_pull_continues_on_the_same_session() {
        let total = MAX_ATTACHMENT_TASKS_PER_SESSION + 2;
        let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
        let slices: Vec<Vec<u8>> = (0..total)
            .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
            .collect();
        let index = offline_index_document_for(&slices, &times);
        // The synthetic record must parse exactly like a real one.
        let limits = OfflineRecordLimits {
            max_body_bytes: MAX_OFFLINE_RECORD_BYTES,
            max_field_bytes: MAX_OFFLINE_FIELD_BYTES,
        };
        let sample = offline_record_body_at(PULL_ACCOUNT, 10, "<图片: a.png>");
        let parsed = parse_offline_record(&sample, PULL_ACCOUNT, &limits)
            .expect("the synthetic record parses");
        assert_eq!(parsed.create_time, Some(10));
        assert_eq!(parsed.title, "<图片: a.png>");
        assert_eq!(parsed.sender, PULL_PEER);
        let mut file = Vec::new();
        for slice in &slices {
            file.extend_from_slice(slice);
        }
        let offline_port = spawn_offline_loopback(index, file).await;
        // One chunk (2 bodies) finishes inside the window; the next chunk's
        // transfers need longer, so the first pull times out with work left.
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(180)).await;
        let continuation_work_limit = 8;
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            peer.port,
            offline_port,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_millis(330),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 16,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                continuation_work_limit,
                continuation_no_progress_limit: 3,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        let sink = Arc::new(StoringSink::new(Arc::clone(&inner.image_coord.store)));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

        let (session, _peer_stream) = live_session_fixture_with_peer("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });

        let count = protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, total as u32),
            1,
            session.opaque_dword,
        );
        let mut frames = vec![count];
        for (index, time) in times.iter().enumerate() {
            frames.push(protected_c01(
                &session.message_key,
                &offline_record_body_at(PULL_ACCOUNT, *time, "<图片: a.png>"),
                u16::try_from(index + 2).expect("sequence fits"),
                session.opaque_dword,
            ));
        }

        // Feed one count + all records for every pull that installs a collector.
        let feeds = Arc::new(AtomicUsize::new(0));
        let feeder = tokio::spawn({
            let inner = Arc::clone(&inner);
            let frames = frames.clone();
            let feeds = Arc::clone(&feeds);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                let mut armed = true;
                while tokio::time::Instant::now() < deadline {
                    let present = inner
                        .offline
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .is_some();
                    if present && armed {
                        for frame in &frames {
                            inner.tee_to_offline(PULL_ACCOUNT, frame);
                        }
                        feeds.fetch_add(1, Ordering::AcqRel);
                        armed = false;
                    } else if !present {
                        armed = true;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        });

        let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
        tokio::time::timeout(Duration::from_secs(10), runner.handle)
            .await
            .expect("the pull loop finishes after its continuation")
            .expect("the pull task does not panic");
        feeder.abort();
        let feed_count = feeds.load(Ordering::Acquire);
        assert!(
            feed_count >= 2,
            "the incomplete pull must continue on the same session, not wait for a reconnect"
        );
        assert!(
            feed_count <= continuation_work_limit + 1,
            "the continuation budget stays bounded"
        );

        assert_eq!(
            peer.served.load(Ordering::Acquire),
            total,
            "each image is transferred exactly once; stored images are skipped"
        );
        assert!(
            peer.connections.load(Ordering::Acquire) > total,
            "the timed-out attempt connected but did not serve its transfers"
        );
        assert!(
            peer.max_active.load(Ordering::Acquire) <= MAX_ATTACHMENT_TASKS_PER_SESSION,
            "offline bodies never exceed the session's transfer concurrency"
        );
        assert_eq!(
            sink.ready.load(Ordering::Acquire),
            total,
            "every image is stored and announced once"
        );
        let ids = sink.ids();
        assert_eq!(ids.len(), total, "one stored row per record");
        for id in &ids {
            let stored = inner
                .image_coord
                .store
                .message_image(id)
                .await
                .expect("read stored image")
                .expect("the image is persisted");
            assert_eq!(stored.bytes, LOOPBACK_IMAGE);
        }
        assert_eq!(
            session.attachment_active.load(Ordering::Acquire),
            0,
            "no transfer is left running after the continuation"
        );
        session.mark_dead();
    }

    /// A continuation wait is cancellable: once the session/pull is stopped, the
    /// loop must not sit out its backoff.
    #[tokio::test]
    async fn an_offline_pull_continuation_stops_when_cancelled() {
        let total = MAX_ATTACHMENT_TASKS_PER_SESSION + 2;
        let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
        let slices: Vec<Vec<u8>> = (0..total)
            .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
            .collect();
        let index = offline_index_document_for(&slices, &times);
        let mut file = Vec::new();
        for slice in &slices {
            file.extend_from_slice(slice);
        }
        let offline_port = spawn_offline_loopback(index, file).await;
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(180)).await;
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            peer.port,
            offline_port,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_millis(330),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 16,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                continuation_work_limit: 16,
                continuation_no_progress_limit: 3,
                // Long enough that a non-cancellable loop could not finish in
                // the assertion's window.
                continuation_backoff: Duration::from_secs(3),
            },
        ));
        let sink = Arc::new(StoringSink::new(Arc::clone(&inner.image_coord.store)));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        assert!(inner.sink.set(sink_dyn).is_ok());

        let (session, _peer_stream) = live_session_fixture_with_peer("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });

        let frames = {
            let mut frames = vec![protected_c01(
                &session.message_key,
                &offline_count_body(PULL_ACCOUNT, total as u32),
                1,
                session.opaque_dword,
            )];
            for (index, time) in times.iter().enumerate() {
                frames.push(protected_c01(
                    &session.message_key,
                    &offline_record_body_at(PULL_ACCOUNT, *time, "<图片: a.png>"),
                    u16::try_from(index + 2).expect("sequence fits"),
                    session.opaque_dword,
                ));
            }
            frames
        };
        let feeder = tokio::spawn({
            let inner = Arc::clone(&inner);
            let frames = frames.clone();
            async move {
                let mut armed = true;
                loop {
                    let present = inner
                        .offline
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .is_some();
                    if present && armed {
                        for frame in &frames {
                            inner.tee_to_offline(PULL_ACCOUNT, frame);
                        }
                        armed = false;
                    } else if !present {
                        armed = true;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        });

        let RunnerHandle { cancel, handle } =
            inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
        // Past the report timeout: the first pull timed out and the loop is in
        // its (long) continuation backoff.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(
            !handle.is_finished(),
            "the loop waits in its continuation backoff"
        );
        let _ = cancel.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("a cancelled continuation stops promptly instead of waiting out the backoff")
            .expect("the pull task does not panic");
        feeder.abort();

        assert_eq!(
            session.attachment_active.load(Ordering::Acquire),
            0,
            "no transfer survives the cancellation"
        );
        assert_eq!(queued_len(&session), 0);
        assert_eq!(
            session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reserved_bytes,
            0
        );
        session.mark_dead();
    }

    /// A batch whose work needs more than two report windows still finishes on
    /// the same session: each continuation stores its chunk and the next one
    /// skips those images.
    ///
    /// Eight images with two transfer slots and a 180 ms transfer take four
    /// chunks, but one 330 ms report window covers only one chunk. That needs
    /// three progress-making continuations, which the work budget (not a fixed
    /// attempt count) must allow.
    #[tokio::test]
    async fn an_incomplete_pull_needs_more_than_two_progress_continuations() {
        let total = 8_usize;
        assert!(total > 2 * 2, "the scenario needs more than two chunks");
        let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
        let slices: Vec<Vec<u8>> = (0..total)
            .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
            .collect();
        let index = offline_index_document_for(&slices, &times);
        let mut file = Vec::new();
        for slice in &slices {
            file.extend_from_slice(slice);
        }
        let offline_port = spawn_offline_loopback(index, file).await;
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(250)).await;
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            peer.port,
            offline_port,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_millis(380),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 16,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                // Generous work budget: the point is that three continuations
                // are allowed because each one stores bodies.
                continuation_work_limit: 32,
                continuation_no_progress_limit: 2,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        let sink = Arc::new(StoringSink::new(Arc::clone(&inner.image_coord.store)));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

        let (session, _peer_stream) = live_session_fixture_with_peer("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });

        let mut frames = vec![protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, total as u32),
            1,
            session.opaque_dword,
        )];
        for (index, time) in times.iter().enumerate() {
            frames.push(protected_c01(
                &session.message_key,
                &offline_record_body_at(PULL_ACCOUNT, *time, "<图片: a.png>"),
                u16::try_from(index + 2).expect("sequence fits"),
                session.opaque_dword,
            ));
        }

        let feeds = Arc::new(AtomicUsize::new(0));
        let feeder = tokio::spawn({
            let inner = Arc::clone(&inner);
            let frames = frames.clone();
            let feeds = Arc::clone(&feeds);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
                let mut armed = true;
                while tokio::time::Instant::now() < deadline {
                    let present = inner
                        .offline
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .is_some();
                    if present && armed {
                        for frame in &frames {
                            inner.tee_to_offline(PULL_ACCOUNT, frame);
                        }
                        feeds.fetch_add(1, Ordering::AcqRel);
                        armed = false;
                    } else if !present {
                        armed = true;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        });

        let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
        tokio::time::timeout(Duration::from_secs(15), runner.handle)
            .await
            .expect("the pull loop finishes after all progress continuations")
            .expect("the pull task does not panic");
        feeder.abort();
        let feed_count = feeds.load(Ordering::Acquire);
        assert!(
            feed_count >= 4,
            "the pull needs the initial attempt plus more than two continuations (feeds = {feed_count})"
        );
        assert!(
            feed_count <= 8,
            "progress continuations stay bounded by the work budget"
        );

        assert_eq!(
            peer.served.load(Ordering::Acquire),
            total,
            "every image is served exactly once; stored ones are never refetched"
        );
        assert!(
            peer.max_active.load(Ordering::Acquire) <= MAX_ATTACHMENT_TASKS_PER_SESSION,
            "offline bodies never exceed the session's transfer concurrency"
        );
        assert_eq!(sink.ready.load(Ordering::Acquire), total);
        assert_eq!(sink.ids().len(), total);
        assert_eq!(
            session.attachment_active.load(Ordering::Acquire),
            0,
            "no transfer is left running"
        );
        session.mark_dead();
    }

    /// A permanently failing body stops after the no-progress budget instead of
    /// being retried forever.
    #[tokio::test]
    async fn a_permanently_failing_offline_image_stops_after_bounded_retries() {
        let total = 2_usize;
        let times: Vec<u32> = (0..total as u32).map(|index| 10 + index).collect();
        let slices: Vec<Vec<u8>> = (0..total)
            .map(|_| offline_image_slice(LOOPBACK_IMAGE.len() as u32))
            .collect();
        let index = offline_index_document_for(&slices, &times);
        let mut file = Vec::new();
        for slice in &slices {
            file.extend_from_slice(slice);
        }
        let offline_port = spawn_offline_loopback(index, file).await;
        // A port with nothing listening: every 8003 transfer fails.
        let dead_port = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind a dead port");
            listener.local_addr().expect("dead address").port()
        };
        let no_progress_limit = 2_usize;
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            dead_port,
            offline_port,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_millis(200),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 16,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                continuation_work_limit: 32,
                continuation_no_progress_limit: no_progress_limit,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        let sink = Arc::new(StoringSink::new(Arc::clone(&inner.image_coord.store)));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

        let (session, _peer_stream) = live_session_fixture_with_peer("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });

        let mut frames = vec![protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, total as u32),
            1,
            session.opaque_dword,
        )];
        for (index, time) in times.iter().enumerate() {
            frames.push(protected_c01(
                &session.message_key,
                &offline_record_body_at(PULL_ACCOUNT, *time, "<图片: a.png>"),
                u16::try_from(index + 2).expect("sequence fits"),
                session.opaque_dword,
            ));
        }

        let feeds = Arc::new(AtomicUsize::new(0));
        let feeder = tokio::spawn({
            let inner = Arc::clone(&inner);
            let frames = frames.clone();
            let feeds = Arc::clone(&feeds);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                let mut armed = true;
                while tokio::time::Instant::now() < deadline {
                    let present = inner
                        .offline
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .is_some();
                    if present && armed {
                        for frame in &frames {
                            inner.tee_to_offline(PULL_ACCOUNT, frame);
                        }
                        feeds.fetch_add(1, Ordering::AcqRel);
                        armed = false;
                    } else if !present {
                        armed = true;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        });

        let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
        tokio::time::timeout(Duration::from_secs(10), runner.handle)
            .await
            .expect("a permanently failing batch stops instead of spinning")
            .expect("the pull task does not panic");
        feeder.abort();
        let feed_count = feeds.load(Ordering::Acquire);
        assert_eq!(
            feed_count, no_progress_limit,
            "the pull stops exactly at its no-progress budget"
        );
        assert_eq!(
            sink.ready.load(Ordering::Acquire),
            0,
            "nothing was ever stored"
        );
        assert_eq!(queued_len(&session), 0);
        assert_eq!(
            session
                .attachment_queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .reserved_bytes,
            0,
            "the failed batch released its reservations"
        );
        assert_eq!(session.attachment_active.load(Ordering::Acquire), 0);
        session.mark_dead();
    }

    /// A queued pull keeps its place while the holder works and then runs; a
    /// long wait is not turned into a rejection.
    #[tokio::test]
    async fn a_pull_waits_for_the_collector_then_runs_after_release() {
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            1,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_secs(1),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 16,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                continuation_work_limit: 32,
                continuation_no_progress_limit: 3,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        let sink = Arc::new(StoringSink::new(Arc::clone(&inner.image_coord.store)));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

        let (session, _peer_stream) = live_session_fixture_with_peer("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });

        // Account A holds the collector during its record phase.
        let (frames_a, _rx_a) = tokio::sync::mpsc::channel(8);
        let guard_a = inner
            .take_offline_collector("acct-a", frames_a)
            .expect("A holds the collector");

        let frames = {
            let mut frames = vec![protected_c01(
                &session.message_key,
                &offline_count_body(PULL_ACCOUNT, 1),
                1,
                session.opaque_dword,
            )];
            frames.push(protected_c01(
                &session.message_key,
                &offline_record_body_at(PULL_ACCOUNT, 10, "hello"),
                2,
                session.opaque_dword,
            ));
            frames
        };
        let feeds = Arc::new(AtomicUsize::new(0));
        let feeder = tokio::spawn({
            let inner = Arc::clone(&inner);
            let feeds = Arc::clone(&feeds);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let mut armed = true;
                while tokio::time::Instant::now() < deadline {
                    let ours = inner
                        .offline
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .is_some_and(|collector| collector.account == PULL_ACCOUNT);
                    if ours && armed {
                        for frame in &frames {
                            inner.tee_to_offline(PULL_ACCOUNT, frame);
                        }
                        feeds.fetch_add(1, Ordering::AcqRel);
                        armed = false;
                    } else if !ours {
                        armed = true;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        });
        let started = tokio::time::Instant::now();
        let _releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(guard_a);
        });

        let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
        tokio::time::timeout(Duration::from_secs(5), runner.handle)
            .await
            .expect("the queued pull is admitted after the holder releases")
            .expect("the pull task does not panic");
        feeder.abort();
        assert!(
            started.elapsed() >= Duration::from_millis(300),
            "the pull waited for the holder instead of being rejected and re-queued"
        );
        assert!(
            feeds.load(Ordering::Acquire) >= 1,
            "the pull really ran after it took the collector"
        );
        assert_eq!(
            sink.ids().len(),
            1,
            "the pull stored its record after taking the collector"
        );
        session.mark_dead();
    }

    /// A burst beyond the admission capacity is told to retry, while the
    /// waiters already queued keep their places.
    #[tokio::test]
    async fn collector_admission_is_bounded_by_its_queue() {
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            1,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_secs(1),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 1,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                continuation_work_limit: 32,
                continuation_no_progress_limit: 3,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        let session = live_session_fixture("127.0.0.1").await;
        let (frames_a, _rx_a) = tokio::sync::mpsc::channel(8);
        let guard_a = inner
            .take_offline_collector("holder", frames_a)
            .expect("the holder owns the collector");

        let (frames_b, _rx_b) = tokio::sync::mpsc::channel(8);
        let waiter = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move {
                let guard = inner
                    .await_offline_collector(&session, "acct-b", frames_b)
                    .await;
                let admitted = guard.is_some();
                drop(guard);
                admitted
            }
        });
        for _ in 0..200 {
            if inner
                .offline_admission
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .queue
                .len()
                == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(
            inner
                .offline_admission
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .queue
                .len(),
            1,
            "one waiter is queued"
        );

        let (frames_c, _rx_c) = tokio::sync::mpsc::channel(8);
        let refused = inner
            .await_offline_collector(&session, "acct-c", frames_c)
            .await;
        assert!(
            refused.is_none(),
            "a burst beyond the admission bound is refused, not queued without limit"
        );

        drop(guard_a);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), waiter)
                .await
                .expect("the queued waiter keeps its place and is admitted")
                .expect("waiter task joins"),
            "the queued waiter took the collector"
        );
        session.mark_dead();
    }

    /// A waiter that has already queued keeps its place beyond the old
    /// per-wait bound; later arrivals queue behind it.
    #[tokio::test]
    async fn a_queued_collector_waiter_is_not_overtaken_by_later_arrivals() {
        fn spawn_waiter(
            inner: Arc<Inner>,
            session: Arc<LiveSession>,
            account: &'static str,
            order: Arc<std::sync::Mutex<Vec<String>>>,
        ) -> tokio::task::JoinHandle<()> {
            tokio::spawn(async move {
                let (frames, _rx) = tokio::sync::mpsc::channel(8);
                let guard = inner
                    .await_offline_collector(&session, account, frames)
                    .await
                    .expect("a queued waiter is admitted");
                order
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(account.to_string());
                drop(guard);
            })
        }

        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            1,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_secs(1),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 8,
                collector_poll: Duration::from_millis(5),
                collector_retry_limit: 8,
                continuation_work_limit: 32,
                continuation_no_progress_limit: 3,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let holder_session = live_session_fixture("127.0.0.1").await;
        let (frames_h, _rx_h) = tokio::sync::mpsc::channel(8);
        let holder = inner
            .take_offline_collector("holder", frames_h)
            .expect("the holder owns the collector");

        let started = tokio::time::Instant::now();
        let b = spawn_waiter(
            Arc::clone(&inner),
            live_session_fixture("127.0.0.1").await,
            "acct-b",
            Arc::clone(&order),
        );
        for _ in 0..200 {
            if inner
                .offline_admission
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .queue
                .len()
                == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // B has been queued for longer than the old per-wait bound when these
        // later arrivals show up; it must still be served before them.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let c = spawn_waiter(
            Arc::clone(&inner),
            live_session_fixture("127.0.0.1").await,
            "acct-c",
            Arc::clone(&order),
        );
        let d = spawn_waiter(
            Arc::clone(&inner),
            live_session_fixture("127.0.0.1").await,
            "acct-d",
            Arc::clone(&order),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(holder);

        for (index, waiter) in [b, c, d].into_iter().enumerate() {
            tokio::time::timeout(Duration::from_secs(5), waiter)
                .await
                .unwrap_or_else(|_| panic!("waiter {index} was starved"))
                .expect("waiter task joins");
        }
        assert!(
            started.elapsed() >= Duration::from_millis(300),
            "the first waiter really did wait beyond the old bound"
        );
        assert_eq!(
            *order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            vec![
                "acct-b".to_string(),
                "acct-c".to_string(),
                "acct-d".to_string()
            ],
            "later arrivals queue behind the healthy waiter instead of overtaking it"
        );
        drop(holder_session);
    }

    /// A live image descriptor accepted with a message survives the original
    /// session's death and fetches on the replacement session's auth, without
    /// any offline replay.
    #[tokio::test]
    async fn a_live_image_descriptor_is_retried_on_the_replacement_session() {
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;

        let old = live_session_fixture("127.0.0.1").await;
        let replacement = live_session_fixture("127.0.0.1").await;
        *replacement
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&old));

        let sink = Arc::new(RecordingSink::default());
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let transfer = AttachmentTransferMetadata {
            kind: AttachmentKind::Image,
            index: 0,
            pos: 0,
            hash: Vec::new(),
            file_name: "fixture.png".encode_utf16().collect(),
            file_size: LOOPBACK_IMAGE.len() as u32,
            trans_type: 1,
            fseq: 1,
            fid: LOOPBACK_FID.encode_utf16().collect(),
            file_server_ip: std::net::Ipv4Addr::LOCALHOST,
            file_server_port: peer.port,
            fs_domain: Vec::new(),
        };
        inner.defer_live_attachments(
            "acct",
            0,
            "127.0.0.1",
            STORED_ROW,
            vec![("fixture-key".encode_utf16().collect(), transfer)],
            sink_dyn,
        );

        // The original session has no auth record: the descriptor waits.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_none(),
            "the descriptor waits for a usable session"
        );

        old.mark_dead();
        slot.state.lock().await.session = Some(Arc::clone(&replacement));
        let stored = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if inner
                    .image_coord
                    .store
                    .message_image(STORED_ROW)
                    .await
                    .expect("image lookup")
                    .is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            stored.is_ok(),
            "the descriptor fetched on the replacement session"
        );
        assert!(
            sink.ready.load(Ordering::Acquire) >= 1,
            "the replacement session announced the image"
        );
        replacement.mark_dead();
    }

    fn deferred_transfer(port: u16) -> AttachmentTransferMetadata {
        AttachmentTransferMetadata {
            kind: AttachmentKind::Image,
            index: 0,
            pos: 0,
            hash: Vec::new(),
            file_name: "fixture.png".encode_utf16().collect(),
            file_size: LOOPBACK_IMAGE.len() as u32,
            trans_type: 1,
            fseq: 1,
            fid: LOOPBACK_FID.encode_utf16().collect(),
            file_server_ip: std::net::Ipv4Addr::LOCALHOST,
            file_server_port: port,
            fs_domain: Vec::new(),
        }
    }

    /// A deferred descriptor is never fetched against a different configured
    /// host: its per-transfer key belonged to the original binding.
    #[tokio::test]
    async fn a_deferred_live_image_is_not_fetched_after_the_host_changes() {
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;

        let replacement = live_session_fixture("127.0.0.2").await;
        *replacement
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&replacement));

        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        inner.defer_live_attachments(
            "acct",
            0,
            "127.0.0.1",
            STORED_ROW,
            vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            sink,
        );

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_none(),
            "a stale key is not sent to the replacement host"
        );
        let empty = {
            let map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.get("acct")
                .map(|backlog| backlog.items.is_empty())
                .unwrap_or(true)
        };
        assert!(empty, "the stale descriptor was dropped");
        replacement.mark_dead();
    }

    /// A deferred fetch obeys the session's shared image-slot budget: it waits
    /// while every slot is occupied and proceeds only after one frees.
    #[tokio::test]
    async fn a_deferred_live_image_waits_for_an_occupied_image_slot() {
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&session));
        // Occupy every transfer slot, exactly as live transfers would.
        session
            .attachment_active
            .store(MAX_ATTACHMENT_TASKS_PER_SESSION, Ordering::Release);

        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        inner.defer_live_attachments(
            "acct",
            0,
            "127.0.0.1",
            STORED_ROW,
            vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            sink,
        );

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_none(),
            "the deferred fetch waits for an image slot"
        );

        session.attachment_active.fetch_sub(1, Ordering::AcqRel);
        let stored = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if inner
                    .image_coord
                    .store
                    .message_image(STORED_ROW)
                    .await
                    .expect("image lookup")
                    .is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(stored.is_ok(), "the fetch runs once a slot frees");
        session.mark_dead();
    }

    /// A deferred fetch also obeys the session's shared byte budget, not just
    /// its slot count.
    #[tokio::test]
    async fn a_deferred_live_image_waits_for_the_shared_byte_budget() {
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&session));
        // All slots free, but the byte budget is already reserved.
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes = MAX_ATTACHMENT_BYTES_PER_SESSION;

        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        inner.defer_live_attachments(
            "acct",
            0,
            "127.0.0.1",
            STORED_ROW,
            vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            sink,
        );

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_none(),
            "the deferred fetch waits for the byte budget"
        );
        session
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reserved_bytes = 0;

        let stored = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if inner
                    .image_coord
                    .store
                    .message_image(STORED_ROW)
                    .await
                    .expect("image lookup")
                    .is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(stored.is_ok(), "the fetch runs once the bytes free");
        session.mark_dead();
    }

    /// A descriptor that resolves to an already-dead session is skipped without
    /// burning an attempt, so the death-subscription race cannot lose it.
    #[tokio::test]
    async fn a_deferred_live_image_skips_an_already_dead_session() {
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        session.mark_dead();
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&session));

        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        inner.defer_live_attachments(
            "acct",
            0,
            "127.0.0.1",
            STORED_ROW,
            vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            sink,
        );

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_none(),
            "a dead session is not used"
        );
        let map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let item = map
            .get("acct")
            .and_then(|backlog| backlog.items.front())
            .expect("the descriptor is retained");
        assert_eq!(
            item.sessions_tried, 0,
            "a skipped dead session is not an attempt"
        );
        assert_eq!(item.same_session_failures, 0);
    }

    /// A live image whose store succeeded but whose refresh failed is retried
    /// in place, without another 8003 download.
    #[tokio::test]
    async fn a_live_image_announcement_is_retried_without_redownload() {
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;
        let session = live_session_fixture("127.0.0.1").await;
        let sink = Arc::new(FlakyReadySink::new(Arc::clone(&inner.image_coord.store), 2));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();

        let transfer = AttachmentTransferMetadata {
            kind: AttachmentKind::Image,
            index: 0,
            pos: 0,
            hash: Vec::new(),
            file_name: "fixture.png".encode_utf16().collect(),
            file_size: LOOPBACK_IMAGE.len() as u32,
            trans_type: 1,
            fseq: 1,
            fid: LOOPBACK_FID.encode_utf16().collect(),
            file_server_ip: std::net::Ipv4Addr::LOCALHOST,
            file_server_port: peer.port,
            fs_domain: Vec::new(),
        };
        let stored = inner
            .image_coord
            .fetch_live(
                "acct".to_string(),
                STORED_ROW.to_string(),
                sink_dyn,
                vec![("fixture-key".encode_utf16().collect(), transfer)],
                "127.0.0.1",
                LOOPBACK_TOKEN.to_vec(),
                LOOPBACK_TOKEN_KCS,
                None,
                &session,
            )
            .await;

        assert!(stored, "the image is stored after the announcement retries");
        assert_eq!(
            sink.attempts(),
            3,
            "the refresh is retried a bounded number of times"
        );
        assert_eq!(sink.delivered(), 1, "the refresh is published once");
        assert_eq!(
            peer.connections.load(Ordering::Acquire),
            1,
            "retries never download the stored image again"
        );
        assert_eq!(peer.served.load(Ordering::Acquire), 1);
        session.mark_dead();
    }

    /// The 8003 handshake challenge is the live session's `0x0400` first
    /// `BE32`, never a constant: a replacement session's fetch carries its own
    /// value.
    #[tokio::test]
    async fn a_live_image_handshake_carries_the_sessions_opaque_dword() {
        use modern_rtx_legacy_protocol::image_service::IMAGE_HANDSHAKE_COMMAND;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind challenge loopback");
        let port = listener.local_addr().expect("address").port();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _peer)) = listener.accept().await else {
                    return;
                };
                let Some(handshake) = read_packet(&mut stream).await else {
                    return;
                };
                let body = &handshake[13..handshake.len() - 1];
                let token_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
                let (challenge_at, challenge_len) = {
                    let at = 2 + token_len;
                    (
                        at,
                        usize::from(u16::from_be_bytes([body[at], body[at + 1]])),
                    )
                };
                let opened = modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
                    &body[challenge_at + 2..challenge_at + 2 + challenge_len],
                    &LOOPBACK_TOKEN_KCS,
                )
                .expect("open the challenge");
                let x = u32::from_be_bytes([opened[4], opened[5], opened[6], opened[7]]);
                let _ = seen_tx.send(x);
                // A plaintext status refusal ends the fetch before `cmd 4`.
                let _ = write_packet(
                    &mut stream,
                    IMAGE_HANDSHAKE_COMMAND,
                    &(-1_i32).to_be_bytes(),
                )
                .await;
            }
        });

        for x in [0x1020_3040_u32, 0x5060_7080] {
            let inner = Arc::new(resolver_inner_with_ports(
                Duration::from_millis(50),
                port,
                crate::offline_fetch::OFFLINE_SERVER_PORT,
            ));
            let session = live_session_fixture_opaque("127.0.0.1", x).await;
            let transfer = AttachmentTransferMetadata {
                kind: AttachmentKind::Image,
                index: 0,
                pos: 0,
                hash: Vec::new(),
                file_name: "fixture.png".encode_utf16().collect(),
                file_size: LOOPBACK_IMAGE.len() as u32,
                trans_type: 1,
                fseq: 1,
                fid: LOOPBACK_FID.encode_utf16().collect(),
                file_server_ip: std::net::Ipv4Addr::LOCALHOST,
                file_server_port: port,
                fs_domain: Vec::new(),
            };
            let stored = inner
                .image_coord
                .fetch_live(
                    "acct".to_string(),
                    STORED_ROW.to_string(),
                    Arc::new(RecordingSink::default()),
                    vec![("fixture-key".encode_utf16().collect(), transfer)],
                    "127.0.0.1",
                    LOOPBACK_TOKEN.to_vec(),
                    LOOPBACK_TOKEN_KCS,
                    None,
                    &session,
                )
                .await;
            assert!(!stored, "a plaintext refusal stores nothing");
            assert_eq!(
                seen_rx.recv_timeout(Duration::from_secs(5)),
                Ok(x),
                "the handshake must carry this session's opaque dword"
            );
            session.mark_dead();
        }
    }

    /// A cancelled session stops the announcement retries instead of running
    /// out the whole budget.
    #[tokio::test]
    async fn a_cancelled_live_announcement_retry_stops() {
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;
        let session = live_session_fixture("127.0.0.1").await;
        let sink = Arc::new(FlakyReadySink::new(
            Arc::clone(&inner.image_coord.store),
            100,
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let transfer = AttachmentTransferMetadata {
            kind: AttachmentKind::Image,
            index: 0,
            pos: 0,
            hash: Vec::new(),
            file_name: "fixture.png".encode_utf16().collect(),
            file_size: LOOPBACK_IMAGE.len() as u32,
            trans_type: 1,
            fseq: 1,
            fid: LOOPBACK_FID.encode_utf16().collect(),
            file_server_ip: std::net::Ipv4Addr::LOCALHOST,
            file_server_port: peer.port,
            fs_domain: Vec::new(),
        };
        let coordinator = Arc::clone(&inner.image_coord);
        let session_for_task = Arc::clone(&session);
        let handle = tokio::spawn(async move {
            coordinator
                .fetch_live(
                    "acct".to_string(),
                    STORED_ROW.to_string(),
                    sink_dyn,
                    vec![("fixture-key".encode_utf16().collect(), transfer)],
                    "127.0.0.1",
                    LOOPBACK_TOKEN.to_vec(),
                    LOOPBACK_TOKEN_KCS,
                    None,
                    &session_for_task,
                )
                .await
        });
        for _ in 0..200 {
            if sink.attempts() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        session.mark_dead();
        let stored = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("cancellation stops the announcement retries promptly")
            .expect("the fetch task joins");
        assert!(!stored, "the announcement did not succeed");
        assert!(
            sink.attempts() < MAX_ATTACHMENT_ANNOUNCE_ATTEMPTS as usize,
            "cancellation stops the retry loop before its budget is exhausted"
        );
        assert_eq!(peer.connections.load(Ordering::Acquire), 1);
    }

    /// A store that succeeded before its announcement was cancelled is
    /// re-announced by the continuation instead of staying silent forever.
    ///
    /// The sink holds `attachment_ready` until the test opens its gate. The report
    /// budget expires while the store is already persisted and the announcement
    /// is in flight, so the batch is cancelled there. The continuation sees the
    /// stored image, skips the bytes (one transfer in total) and re-announces it.
    #[tokio::test]
    async fn a_cancelled_announcement_is_recovered_by_the_continuation() {
        let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
        let times = [10_u32];
        let index = offline_index_document_for(std::slice::from_ref(&slice), &times);
        let offline_port = spawn_offline_loopback(index, slice).await;
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            peer.port,
            offline_port,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_millis(500),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 16,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                continuation_work_limit: 32,
                continuation_no_progress_limit: 3,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        let sink = Arc::new(PausedSink::new(Arc::clone(&inner.image_coord.store)));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

        let (session, _peer_stream) = live_session_fixture_with_peer("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });

        let frames = vec![
            protected_c01(
                &session.message_key,
                &offline_count_body(PULL_ACCOUNT, 1),
                1,
                session.opaque_dword,
            ),
            protected_c01(
                &session.message_key,
                &offline_record_body_at(PULL_ACCOUNT, 10, "<图片: a.png>"),
                2,
                session.opaque_dword,
            ),
        ];
        let feeds = Arc::new(AtomicUsize::new(0));
        let feeder = tokio::spawn({
            let inner = Arc::clone(&inner);
            let feeds = Arc::clone(&feeds);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                let mut armed = true;
                while tokio::time::Instant::now() < deadline {
                    let ours = inner
                        .offline
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .is_some_and(|collector| collector.account == PULL_ACCOUNT);
                    if ours && armed {
                        for frame in &frames {
                            inner.tee_to_offline(PULL_ACCOUNT, frame);
                        }
                        feeds.fetch_add(1, Ordering::AcqRel);
                        armed = false;
                    } else if !ours {
                        armed = true;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        });

        let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
        // Wait until the first announcement is paused, the report budget has
        // cancelled it, and the continuation has installed the collector and
        // reached the recovery announcement for the stored image.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if feeds.load(Ordering::Acquire) >= 2 && sink.entered() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            feeds.load(Ordering::Acquire) >= 2,
            "the continuation re-pulled the records"
        );
        assert!(
            sink.entered() >= 2,
            "the continuation re-announced the stored image"
        );
        assert_eq!(
            sink.announced(),
            0,
            "neither the cancelled announcement nor the paused recovery was delivered yet"
        );
        sink.open();
        tokio::time::timeout(Duration::from_secs(5), runner.handle)
            .await
            .expect("the continuation finishes after recovering the announcement")
            .expect("the pull task does not panic");
        feeder.abort();

        assert!(
            sink.entered() >= 2,
            "the continuation re-announced the stored image"
        );
        assert_eq!(
            sink.announced(),
            1,
            "exactly one announcement reaches a client"
        );
        assert_eq!(sink.ids().len(), 1, "one stored row");
        assert_eq!(
            peer.connections.load(Ordering::Acquire),
            1,
            "the continuation skipped the stored bytes instead of refetching them"
        );
        assert_eq!(peer.served.load(Ordering::Acquire), 1);
        assert_eq!(session.attachment_active.load(Ordering::Acquire), 0);
        session.mark_dead();
    }

    /// A transient refreshed-row read failure is retried; the announcement is
    /// recorded only when it actually succeeds, and the continuation recovers it
    /// without refetching the stored image.
    #[tokio::test]
    async fn a_transient_announcement_failure_recovers_on_the_next_continuation() {
        let slice = offline_image_slice(LOOPBACK_IMAGE.len() as u32);
        let index = offline_index_document_for(std::slice::from_ref(&slice), &[10_u32]);
        let offline_port = spawn_offline_loopback(index, slice).await;
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            peer.port,
            offline_port,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_secs(2),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 16,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                continuation_work_limit: 32,
                continuation_no_progress_limit: 3,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        // Three failed announcements exhaust the first batch, three more (two
        // failing, one succeeding) exhaust the continuation's batch and recover.
        let sink = Arc::new(FlakyReadySink::new(Arc::clone(&inner.image_coord.store), 5));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

        let (session, _peer_stream) = live_session_fixture_with_peer("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });

        let frames = vec![
            protected_c01(
                &session.message_key,
                &offline_count_body(PULL_ACCOUNT, 1),
                1,
                session.opaque_dword,
            ),
            protected_c01(
                &session.message_key,
                &offline_record_body_at(PULL_ACCOUNT, 10, "<图片: a.png>"),
                2,
                session.opaque_dword,
            ),
        ];
        let feeds = Arc::new(AtomicUsize::new(0));
        let feeder = tokio::spawn({
            let inner = Arc::clone(&inner);
            let feeds = Arc::clone(&feeds);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                let mut armed = true;
                while tokio::time::Instant::now() < deadline {
                    let ours = inner
                        .offline
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .is_some_and(|collector| collector.account == PULL_ACCOUNT);
                    if ours && armed {
                        for frame in &frames {
                            inner.tee_to_offline(PULL_ACCOUNT, frame);
                        }
                        feeds.fetch_add(1, Ordering::AcqRel);
                        armed = false;
                    } else if !ours {
                        armed = true;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        });

        let runner = inner.spawn_offline_pull(Arc::clone(&session), PULL_ACCOUNT.to_string());
        tokio::time::timeout(Duration::from_secs(10), runner.handle)
            .await
            .expect("the pull loop continues until the announcement succeeds")
            .expect("the pull task does not panic");
        feeder.abort();

        assert!(
            feeds.load(Ordering::Acquire) >= 2,
            "the announcement failure was retried on a same-session continuation"
        );
        assert_eq!(
            sink.attempts(),
            6,
            "the failed announcements were retried, not recorded as delivered"
        );
        assert_eq!(
            sink.delivered(),
            1,
            "the refreshed row is broadcast exactly once, after it succeeds"
        );
        assert_eq!(sink.ids().len(), 1);
        assert_eq!(
            peer.connections.load(Ordering::Acquire),
            1,
            "recovery never refetches the stored image"
        );
        assert_eq!(peer.served.load(Ordering::Acquire), 1);
        assert_eq!(session.attachment_active.load(Ordering::Acquire), 0);
        session.mark_dead();
    }

    /// A frame write cancelled in flight poisons the transport and the damaged
    /// connection is closed, so the peer sees the end of the stream instead of
    /// a frame that can never be completed. A completed write does not.
    #[tokio::test]
    async fn a_cancelled_frame_write_poisons_the_transport() {
        use tokio::io::AsyncReadExt;

        // A peer that never reads, with a small receive window, makes the
        // loopback send buffer fill; one more write then stays in flight until
        // it is cancelled. The generous budgets keep a fast path from ending
        // the loop before the socket is actually backpressured.
        let transport = TransportConfig {
            max_sent_bytes: 64 * 1024 * 1024,
            max_sent_frames: 1_000_000,
            write_timeout: Duration::from_secs(30),
            overall_timeout: Duration::from_secs(120),
            ..test_transport()
        };
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", transport, false, Some(1024)).await;
        let frame = protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, 1),
            1,
            session.opaque_dword,
        );

        let mut writer = session.writer.lock().await;
        let mut cancelled_in_flight = false;
        for _ in 0..1_000_000 {
            let mut guard = FrameWriteGuard::new(&session);
            match tokio::time::timeout(Duration::from_millis(5), writer.send_frame(&frame)).await {
                Ok(Ok(())) => guard.finish(),
                Ok(Err(error)) => panic!("the fixture write failed before backpressure: {error}"),
                Err(_) => {
                    // The timeout dropped the send future mid-write; dropping
                    // the guard records the terminal cancellation.
                    cancelled_in_flight = true;
                    break;
                }
            }
        }
        assert!(
            cancelled_in_flight,
            "the peer never applied backpressure, so no write was cancelled in flight"
        );
        assert!(
            !session.is_alive(),
            "a write cancelled mid-frame must not be reused"
        );

        // The supervisor closes a poisoned transport instead of waiting for
        // the session to be dropped. The peer then reads the already-sent
        // bytes and a clean EOF.
        writer.close();
        drop(writer);
        let mut drained = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
            .await
            .expect("the peer observes the close")
            .expect("the peer stream is readable");
        assert!(
            read > 0,
            "the cancelled write left earlier frames on the wire"
        );
        assert!(!drained.is_empty(), "the peer drained the buffered frames");

        let completed = live_session_fixture("127.0.0.1").await;
        let mut guard = FrameWriteGuard::new(&completed);
        guard.finish();
        drop(guard);
        assert!(
            completed.is_alive(),
            "a write that ran to completion leaves the transport healthy"
        );
    }

    /// A writer deliberately held in a backpressured frame observes the death
    /// signal, releases the old socket, and writes no further frame. The
    /// replacement is only used after the old connection has drained and
    /// closed.
    #[tokio::test]
    async fn a_death_cancels_a_backpressured_writer_before_a_replacement() {
        use tokio::io::AsyncReadExt;

        let transport = TransportConfig {
            max_sent_bytes: 64 * 1024 * 1024,
            max_sent_frames: 1_000_000,
            write_timeout: Duration::from_secs(30),
            overall_timeout: Duration::from_secs(120),
            ..test_transport()
        };
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", transport, false, Some(1024)).await;
        let frame = protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, 1),
            1,
            session.opaque_dword,
        );
        let completed = Arc::new(AtomicUsize::new(0));
        let writer_task = tokio::spawn({
            let session = Arc::clone(&session);
            let frame = frame.clone();
            let completed = Arc::clone(&completed);
            async move {
                let mut writer = session.writer.lock().await;
                while write_frame(&session, &mut writer, &frame, None)
                    .await
                    .is_ok()
                {
                    completed.fetch_add(1, Ordering::AcqRel);
                }
            }
        });

        // Wait until the writer stops completing frames: it is then parked in
        // a real backpressured write while holding the writer lock.
        let mut last = completed.load(Ordering::Acquire);
        let mut stable_since = tokio::time::Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let now = completed.load(Ordering::Acquire);
            if now != last {
                last = now;
                stable_since = tokio::time::Instant::now();
            } else if stable_since.elapsed() >= Duration::from_millis(100) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the writer never reached backpressure"
            );
        }
        assert!(last > 0, "some frames were written before backpressure");

        session.mark_dead();
        let mut writer = tokio::time::timeout(Duration::from_secs(1), session.writer.lock())
            .await
            .expect("the writer releases the old socket promptly");
        tokio::time::timeout(Duration::from_secs(1), writer_task)
            .await
            .expect("the backpressured writer stops after the death signal")
            .expect("the writer task does not panic");

        let settled = completed.load(Ordering::Acquire);
        assert!(
            settled <= last + 1,
            "at most the in-flight frame may have completed after the measurement"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            completed.load(Ordering::Acquire),
            settled,
            "no frame is written after the death signal"
        );

        // The supervisor's close: the peer drains the already-sent bytes and
        // sees EOF before any replacement connection is used.
        writer.close();
        drop(writer);
        let mut drained = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
            .await
            .expect("the peer observes the close")
            .expect("the peer stream is readable");
        assert!(read > 0, "the old socket carried the pre-death frames");
        assert!(!drained.is_empty());

        let replacement = live_session_fixture("127.0.0.1").await;
        assert!(
            replacement.is_alive(),
            "the replacement is only used after the old socket closed"
        );
    }

    /// A send that waits for the writer lock and is invalidated meanwhile must
    /// write no frame at all once it finally acquires the writer.
    #[tokio::test]
    async fn an_invalidated_send_writes_no_frame_after_waiting_for_the_writer() {
        use tokio::io::AsyncReadExt;

        let inner = Arc::new(resolver_inner());
        let (session, mut peer) = live_session_fixture_with_peer("127.0.0.1").await;
        let current = Arc::new(AtomicBool::new(true));
        let gate = {
            let current = Arc::clone(&current);
            SessionGate::new(move || current.load(Ordering::Acquire))
        };

        // Hold the writer so the send parks after its pre-use gate check.
        let writer_guard = session.writer.lock().await;
        let send = {
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            tokio::spawn(async move {
                inner
                    .send_message(
                        &session,
                        "fixture-account",
                        &LegacyDelivery {
                            recipient: "peer",
                            body: "hello",
                            image: None,
                            file: None,
                        },
                        &gate,
                    )
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Invalidate the authorization while the send still waits for the lock.
        current.store(false, Ordering::Release);
        drop(writer_guard);

        let outcome = tokio::time::timeout(Duration::from_secs(2), send)
            .await
            .expect("the send finishes once the writer is released")
            .expect("join send");
        assert_eq!(outcome, GatewayOutcome::Unavailable);

        // Nothing must reach the peer: not even the prelude frames.
        let mut buffer = [0_u8; 64];
        let read = tokio::time::timeout(Duration::from_millis(100), peer.read(&mut buffer)).await;
        assert!(
            read.is_err(),
            "no frame may be written after the authorization was invalidated"
        );
    }

    /// A frame write that is actually parked in a backpressured socket is
    /// cancelled when the gate is invalidated: the transport is poisoned and
    /// closed, and no further frame completes.
    #[tokio::test]
    async fn a_gate_invalidation_cancels_a_backpressured_frame_write() {
        use tokio::io::AsyncReadExt;

        // A tiny peer receive buffer and a huge send budget park a real write.
        let transport = TransportConfig {
            max_sent_bytes: 64 * 1024 * 1024,
            max_sent_frames: 1_000_000,
            write_timeout: Duration::from_secs(30),
            overall_timeout: Duration::from_secs(120),
            ..test_transport()
        };
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", transport, false, Some(1024)).await;

        let (epoch_tx, epoch_rx) = tokio::sync::watch::channel(0u64);
        let gate = {
            let rx = epoch_rx.clone();
            SessionGate::watched(move || *rx.borrow() == 0, epoch_rx, 0)
        };

        let frame = protected_c01(
            &session.message_key,
            &offline_count_body(PULL_ACCOUNT, 1),
            1,
            session.opaque_dword,
        );
        let completed = Arc::new(AtomicUsize::new(0));
        let writer_task = tokio::spawn({
            let session = Arc::clone(&session);
            let frame = frame.clone();
            let completed = Arc::clone(&completed);
            let gate = gate.clone();
            async move {
                let mut writer = session.writer.lock().await;
                while write_frame(&session, &mut writer, &frame, Some(&gate))
                    .await
                    .is_ok()
                {
                    completed.fetch_add(1, Ordering::AcqRel);
                }
            }
        });

        // Wait until the writer is parked in a real backpressured write.
        let mut last = completed.load(Ordering::Acquire);
        let mut stable_since = tokio::time::Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let now = completed.load(Ordering::Acquire);
            if now != last {
                last = now;
                stable_since = tokio::time::Instant::now();
            } else if stable_since.elapsed() >= Duration::from_millis(100) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the writer never reached backpressure"
            );
        }
        assert!(last > 0, "some frames were written before backpressure");

        // Withdraw the authorization mid-write.
        epoch_tx.send_replace(1);
        tokio::time::timeout(Duration::from_secs(2), writer_task)
            .await
            .expect("the parked write stops on invalidation")
            .expect("the writer task does not panic");
        assert!(
            !session.is_alive(),
            "a possibly partial frame poisons the session"
        );

        let settled = completed.load(Ordering::Acquire);
        assert!(
            settled <= last + 1,
            "at most the in-flight frame may have completed after the measurement"
        );

        // The close lets the peer drain and observe EOF.
        let mut writer = tokio::time::timeout(Duration::from_secs(1), session.writer.lock())
            .await
            .expect("the writer releases the socket promptly");
        writer.close();
        drop(writer);
        let mut drained = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
            .await
            .expect("the peer observes the close")
            .expect("the peer stream is readable");
        assert!(read > 0, "the pre-invalidation frames reached the wire");
    }

    fn delivery_job(
        inner: &Arc<Inner>,
        account: &str,
        generation: u64,
        host: &str,
        index: usize,
        sink: Arc<dyn InboundSink>,
    ) -> InboundDeliveryJob {
        InboundDeliveryJob::new(
            account.to_string(),
            generation,
            host.to_string(),
            InboundMessage {
                account_id: account.to_string(),
                peer: "peer".to_string(),
                text: format!("{account}-{index}"),
                message_id: InboundMessageId::Chat(
                    [u8::try_from(index % 251).expect("small index"); 16],
                ),
                prefix: None,
            },
            Vec::new(),
            sink,
            Arc::clone(&inner.inbound_delivery_pending),
        )
    }

    fn heartbeat_frame(sequence: u16, opaque: u32) -> Vec<u8> {
        encode(
            &FrameHeader {
                byte0: 0x02,
                byte3: 0x01,
                byte4: 0x01,
                type_word: HEARTBEAT_COMMAND,
                sequence,
                opaque,
            },
            &[],
        )
        .expect("encode heartbeat frame")
    }

    fn synthetic_chat_frame(
        key: &Key16,
        opaque: u32,
        sequence: u16,
        text: &str,
        message_id: [u8; 16],
    ) -> Vec<u8> {
        use modern_rtx_legacy_protocol::chat_message::{ChatMessageInput, build_chat_message_body};
        let sender: Vec<u16> = "peer".encode_utf16().collect();
        let receiver: Vec<u16> = "acct".encode_utf16().collect();
        let text_units: Vec<u16> = text.encode_utf16().collect();
        let guid: Vec<u16> = "{11111111-2222-3333-4444-555555555555}"
            .encode_utf16()
            .collect();
        let font: Vec<u16> = "Tahoma".encode_utf16().collect();
        let input = ChatMessageInput {
            own_account: &sender,
            peer_account: &receiver,
            text: &text_units,
            title: &text_units,
            session_guid: &guid,
            font_name: &font,
            im_message_id: &message_id,
            opaque_recipient_bytes: &[0x01],
            unix_seconds: 1_700_000_000,
            value_a7: 0,
            image: None,
            file: None,
        };
        let body = build_chat_message_body(&input).expect("chat body");
        let mut plaintext = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        plaintext.extend_from_slice(&body);
        protected_c01(key, &plaintext, sequence, opaque)
    }

    /// The delivery queue is bounded, accounts for every accepted job, and
    /// drains after the sink is released.
    #[tokio::test]
    async fn the_inbound_delivery_queue_is_bounded_and_drains() {
        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let admission = inner.test_delivery_admission("acct", 0).await;

        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the worker took the first job"
        );
        let bound = MAX_PENDING_INBOUND_DELIVERIES;
        let mut accepted = 0_usize;
        while accepted < bound
            && admission.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                accepted + 1,
                Arc::clone(&sink_dyn),
            ))
        {
            accepted += 1;
        }
        assert_eq!(admission.depth(), bound);
        assert!(
            !admission.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                bound + 2,
                Arc::clone(&sink_dyn)
            )),
            "the queue and overflow are a hard bound"
        );
        assert_eq!(
            inner.inbound_delivery_pending.load(Ordering::Acquire),
            bound + 1,
            "every accepted job is accounted for"
        );

        sink.open();
        let drained = tokio::time::timeout(Duration::from_secs(5), async {
            while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(drained.is_ok(), "the queue drains after the sink opens");
    }

    /// A stalled sink for one account does not block another account, and the
    /// workers hold no strong gateway reference, so shutdown does not wait on
    /// them.
    #[tokio::test]
    async fn a_stalled_account_delivery_does_not_block_another_account_or_shutdown() {
        let inner = Arc::new(resolver_inner());
        let store = Arc::clone(&inner.image_coord.store);
        let stalled = Arc::new(StallingAccountSink::new(Arc::clone(&store), "acct-a"));
        let other = Arc::new(StoringSink::new(Arc::clone(&store)));
        let stalled_dyn: Arc<dyn InboundSink> = stalled.clone();
        let other_dyn: Arc<dyn InboundSink> = other.clone();
        let admission_a = inner.test_delivery_admission("acct-a", 0).await;
        let admission_b = inner.test_delivery_admission("acct-b", 0).await;
        assert!(admission_a.accept(delivery_job(
            &inner,
            "acct-a",
            0,
            "127.0.0.1",
            0,
            stalled_dyn
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while stalled.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "A is parked in its sink"
        );
        assert!(admission_b.accept(delivery_job(&inner, "acct-b", 0, "127.0.0.1", 1, other_dyn)));
        let delivered = tokio::time::timeout(Duration::from_secs(2), async {
            while other.ids().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(delivered.is_ok(), "B delivers while A is stalled");
        assert_eq!(other.ids().len(), 1);

        let weak = Arc::downgrade(&inner);
        drop(inner);
        drop(admission_a);
        drop(admission_b);
        assert!(
            weak.upgrade().is_none(),
            "a stalled worker must not keep the gateway alive"
        );
        stalled.open();
    }

    /// Dropping the gateway cancels a delivery parked in an arbitrarily stalled
    /// sink instead of detaching it to finish later.
    #[tokio::test]
    async fn a_gateway_drop_cancels_a_stalled_delivery() {
        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(CancelSink::default());
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(&inner, "acct", 0, "127.0.0.1", 0, sink_dyn)));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the delivery is parked in the sink"
        );

        let weak = Arc::downgrade(&inner);
        drop(inner);
        drop(admission);
        let cancelled = tokio::time::timeout(Duration::from_secs(2), async {
            while !sink.cancelled() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(cancelled.is_ok(), "a dropped gateway cancels the delivery");
        assert!(
            weak.upgrade().is_none(),
            "the worker holds no strong gateway"
        );
    }

    /// A parsed chat that cannot be admitted because the queue is full is
    /// barrier-held (bounded backpressure), and when the session dies the held
    /// frame is returned for handoff instead of being dropped.
    #[tokio::test]
    async fn a_full_queue_keeps_an_already_read_frame_across_death() {
        let inner = Arc::new(resolver_inner());
        let session = live_session_fixture("127.0.0.1").await;
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let admission = inner.test_delivery_admission("acct", 0).await;

        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the worker picked up the parked delivery"
        );
        let mut next = 1_usize;
        while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
            assert!(admission.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                next,
                Arc::clone(&sink_dyn)
            )));
            next += 1;
        }
        assert_eq!(admission.depth(), MAX_PENDING_INBOUND_DELIVERIES);

        // A parsed chat cannot be admitted; it parks in the bounded barrier.
        let held = delivery_job(&inner, "acct", 0, "127.0.0.1", next, Arc::clone(&sink_dyn));
        let (_cancel_tx, mut cancel) = watch::channel(false);
        let mut death = session.death_watch();
        let admit_session = Arc::clone(&session);
        let waiting = tokio::spawn({
            let admission = admission.clone();
            async move {
                Inner::admit_delivery(&admission, held, &mut cancel, &mut death, &admit_session)
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!waiting.is_finished(), "a full queue holds the reader");

        session.mark_dead();
        let outcome = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("the barrier observes the death")
            .expect("the admit task does not panic");
        let carried = match outcome {
            AdmitOutcome::Dead(job) => job,
            _ => panic!("a dead session must hand the held frame back"),
        };

        // The held frame is still accounted for and can be admitted as soon as
        // the sink frees room; nothing was dropped.
        sink.open();
        let drained = tokio::time::timeout(Duration::from_secs(5), async {
            while admission.depth() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(drained.is_ok(), "the queue drains");
        assert!(
            matches!(admission.try_push(*carried), AdmissionPush::Pushed),
            "the held frame is admitted once there is room"
        );
        let settled = tokio::time::timeout(Duration::from_secs(5), async {
            while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(settled.is_ok(), "the surviving actor drains the queue");
        assert_eq!(
            sink.ids().len(),
            MAX_PENDING_INBOUND_DELIVERIES + 2,
            "every admitted frame is delivered exactly once"
        );
    }

    /// Ordering survives `>4` reconnect resolutions: the same binding generation
    /// reuses one queue, so frames stay in read order.
    #[tokio::test]
    async fn account_delivery_survives_many_reconnects_and_keeps_order() {
        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let admission = inner.test_delivery_admission("acct", 0).await;

        let total = 10_usize;
        for index in 0..total {
            let again = inner.test_delivery_admission("acct", 0).await;
            assert!(
                std::ptr::eq(Arc::as_ptr(&again.queue), Arc::as_ptr(&admission.queue)),
                "a reconnect reuses the account queue"
            );
            assert!(again.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                index,
                Arc::clone(&sink_dyn)
            )));
        }
        assert_eq!(admission.depth(), total, "all {} frames queued", total);

        sink.open();
        let drained = tokio::time::timeout(Duration::from_secs(5), async {
            while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(drained.is_ok(), "the queue drains after the sink opens");

        let expected: Vec<String> = (0..total)
            .map(|index| {
                InboundMessageId::Chat([u8::try_from(index % 251).expect("small index"); 16])
                    .key_text()
            })
            .collect();
        assert_eq!(sink.ids(), expected, "every frame is delivered in order");
    }

    /// A full delivery queue does not starve a control frame: the read loop
    /// keeps reading and processes a heartbeat immediately.
    #[tokio::test]
    async fn a_full_delivery_queue_does_not_starve_a_control_frame() {
        use tokio::io::AsyncWriteExt;

        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        inner.sink.set(Arc::clone(&sink_dyn)).ok();
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the sink is parked"
        );
        while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
            let index = admission.depth();
            assert!(admission.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                index,
                Arc::clone(&sink_dyn)
            )));
        }

        let (_cancel_tx, mut cancel) = watch::channel(false);
        let looped = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move {
                inner
                    .read_loop(&session, "acct", &mut cancel, Vec::new())
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        peer.write_all(&heartbeat_frame(1, 0))
            .await
            .expect("write a heartbeat");
        let acked = tokio::time::timeout(Duration::from_secs(2), async {
            while session.heartbeat_acks.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            acked.is_ok(),
            "a control frame is processed while the queue is full"
        );

        session.mark_dead();
        let _ = tokio::time::timeout(Duration::from_secs(1), looped).await;
        sink.open();
    }

    /// Coalesced frames are dispatched one by one before the session ends: a
    /// burst is not lost when the connection closes right after it.
    #[tokio::test]
    async fn coalesced_frames_are_dispatched_before_the_session_dies() {
        use tokio::io::AsyncWriteExt;

        let inner = Arc::new(resolver_inner());
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;
        let (_cancel_tx, mut cancel) = watch::channel(false);
        let looped = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move {
                inner
                    .read_loop(&session, "acct", &mut cancel, Vec::new())
                    .await
            }
        });

        let mut burst = heartbeat_frame(1, 0);
        burst.extend(heartbeat_frame(2, 0));
        peer.write_all(&burst).await.expect("write a frame burst");
        peer.shutdown().await.expect("close the peer");

        let acked = tokio::time::timeout(Duration::from_secs(2), async {
            while session.heartbeat_acks.load(Ordering::Relaxed) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            acked.is_ok(),
            "both coalesced frames were dispatched before EOF"
        );
        let ended = tokio::time::timeout(Duration::from_secs(1), looped)
            .await
            .expect("the loop ends on EOF")
            .expect("the loop task does not panic");
        assert!(!ended.cancelled, "the session ended on its own");
    }

    /// Two chat frames arrive in one coalesced read. The first is parsed and
    /// parks on a full delivery queue; the session then dies (not EOF). Both
    /// frames must survive in the carry, in order, for the next session.
    #[tokio::test]
    async fn coalesced_chat_frames_survive_a_death_after_the_first_dispatch() {
        use tokio::io::AsyncWriteExt;

        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        inner.sink.set(Arc::clone(&sink_dyn)).ok();
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

        // Fill the queue so the first parsed chat parks in the barrier.
        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the sink is parked"
        );
        while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
            let index = admission.depth();
            assert!(admission.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                index,
                Arc::clone(&sink_dyn)
            )));
        }

        let (_cancel_tx, mut cancel) = watch::channel(false);
        let looped = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move {
                inner
                    .read_loop(&session, "acct", &mut cancel, Vec::new())
                    .await
            }
        });

        let mut burst = synthetic_chat_frame(&session.message_key, 0, 1, "one", [1_u8; 16]);
        burst.extend(synthetic_chat_frame(
            &session.message_key,
            0,
            2,
            "two",
            [2_u8; 16],
        ));
        peer.write_all(&burst).await.expect("write a chat burst");
        // Let the loop parse the first chat and park on the full queue.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !looped.is_finished(),
            "the first chat is held by the full queue"
        );
        session.mark_dead();

        let outcome = tokio::time::timeout(Duration::from_secs(2), looped)
            .await
            .expect("the peer barrier observes the death")
            .expect("the read loop does not panic");
        assert!(!outcome.cancelled, "a session death is not a cancellation");
        let texts: Vec<String> = outcome
            .carry
            .iter()
            .map(|job| job.message.text.clone())
            .collect();
        assert_eq!(
            texts,
            vec!["one".to_string(), "two".to_string()],
            "the held chat and the buffered coalesced chat survive in order"
        );
    }

    /// An owner cancellation (a same-binding replacement) while the first
    /// coalesced chat is blocked on a full queue must still carry that blocked
    /// frame **and** the frame the transport already parsed behind it.
    #[tokio::test]
    async fn coalesced_chat_frames_survive_owner_cancellation_after_the_first_dispatch() {
        use tokio::io::AsyncWriteExt;

        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        inner.sink.set(Arc::clone(&sink_dyn)).ok();
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the sink is parked"
        );
        while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
            let index = admission.depth();
            assert!(admission.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                index,
                Arc::clone(&sink_dyn)
            )));
        }

        let (cancel_tx, mut cancel) = watch::channel(false);
        let looped = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move {
                inner
                    .read_loop(&session, "acct", &mut cancel, Vec::new())
                    .await
            }
        });

        let mut burst = synthetic_chat_frame(&session.message_key, 0, 1, "one", [0xB1; 16]);
        burst.extend(synthetic_chat_frame(
            &session.message_key,
            0,
            2,
            "two",
            [0xB2; 16],
        ));
        peer.write_all(&burst).await.expect("write a chat burst");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !looped.is_finished(),
            "the first chat is held by the full queue and the second is buffered"
        );

        // Owner cancellation only: the session stays alive.
        cancel_tx.send(true).expect("signal the owner cancellation");
        let outcome = tokio::time::timeout(Duration::from_secs(2), looped)
            .await
            .expect("the cancelled reader stops")
            .expect("the read loop does not panic");
        assert!(outcome.cancelled, "the owner cancelled this supervisor");
        let texts: Vec<String> = outcome
            .carry
            .iter()
            .map(|job| job.message.text.clone())
            .collect();
        assert_eq!(
            texts,
            vec!["one".to_string(), "two".to_string()],
            "the blocked frame and the transport-buffered frame both survive"
        );
    }

    /// A same-binding replacement stops the supervisor under a deadline and
    /// aborts it when cleanup blocks. The recovered carry must already be in
    /// the generation's actor at that point, in read order, not lost with the
    /// aborted task.
    #[tokio::test]
    async fn an_aborted_replacement_cleanup_keeps_the_recovered_carry_in_order() {
        use tokio::io::AsyncWriteExt;

        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        inner.sink.set(Arc::clone(&sink_dyn)).ok();
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the sink is parked"
        );
        while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
            let index = admission.depth();
            assert!(admission.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                index,
                Arc::clone(&sink_dyn)
            )));
        }

        // Block the writer so the supervisor's cleanup cannot finish before
        // the replacement's stop deadline. The carry must be transferred
        // *before* this point.
        let writer_guard = session.writer.lock().await;
        let (cancel_tx, cancel) = watch::channel(false);
        let supervised = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move { inner.supervise(session, "acct".to_string(), cancel).await }
        });

        let mut burst = synthetic_chat_frame(&session.message_key, 0, 1, "one", [0xC1; 16]);
        burst.extend(synthetic_chat_frame(
            &session.message_key,
            0,
            2,
            "two",
            [0xC2; 16],
        ));
        peer.write_all(&burst).await.expect("write a chat burst");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !supervised.is_finished(),
            "the first chat is held by the full queue"
        );

        // Owner cancellation begins replacement cleanup.
        cancel_tx.send(true).expect("signal the owner cancellation");
        let stashed = tokio::time::timeout(Duration::from_secs(1), async {
            while admission.carry_len() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            stashed.is_ok(),
            "the carry reaches the generation-scoped actor before cleanup"
        );
        assert!(
            !supervised.is_finished(),
            "cleanup is still blocked on the held writer"
        );

        // The parent aborts the supervisor at its deadline; the carry was
        // already safe, so aborting must not lose it.
        supervised.abort();
        let _ = supervised.await;
        session.mark_dead();
        drop(writer_guard);

        sink.open();
        let settled = tokio::time::timeout(Duration::from_secs(5), async {
            while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(settled.is_ok(), "the actor drains the queue and the carry");

        let ids = sink.ids();
        assert_eq!(
            &ids[ids.len() - 2..],
            &[
                InboundMessageId::Chat([0xC1; 16]).key_text(),
                InboundMessageId::Chat([0xC2; 16]).key_text(),
            ],
            "the recovered carry keeps read order after the abort"
        );
    }

    /// A same-binding supervisor replacement cancels the reader while its
    /// queue is full. The frame it had already read must survive in the
    /// generation's handoff slot, and the replacement must deliver it before
    /// any frame the new session reads.
    #[tokio::test]
    async fn a_replacement_preserves_a_held_frame_before_reading_again() {
        use tokio::io::AsyncWriteExt;

        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        inner.sink.set(Arc::clone(&sink_dyn)).ok();
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;

        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the sink is parked"
        );
        while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
            let index = admission.depth();
            assert!(admission.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                index,
                Arc::clone(&sink_dyn)
            )));
        }

        let (cancel_tx, mut cancel) = watch::channel(false);
        let looped = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move {
                inner
                    .read_loop(&session, "acct", &mut cancel, Vec::new())
                    .await
            }
        });
        peer.write_all(&synthetic_chat_frame(
            &session.message_key,
            0,
            1,
            "held",
            [0xA1; 16],
        ))
        .await
        .expect("write the held frame");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!looped.is_finished(), "the full queue holds the reader");

        // Same-binding replacement: the owner cancels, and the session dies at
        // the same time. Either signal may win; both must hand the frame back.
        cancel_tx.send(true).expect("signal the owner cancellation");
        session.mark_dead();
        let outcome = tokio::time::timeout(Duration::from_secs(2), looped)
            .await
            .expect("the cancelled reader stops")
            .expect("the read loop does not panic");
        assert!(outcome.cancelled, "the owner cancelled this supervisor");
        let texts: Vec<String> = outcome
            .carry
            .iter()
            .map(|job| job.message.text.clone())
            .collect();
        assert_eq!(texts, vec!["held".to_string()], "the held frame is carried");

        // The supervisor's replacement policy: same generation, so stash it
        // for the actor; the replacement reader adopts it first.
        inner.stash_carry("acct", 0, outcome.carry).await;
        assert_eq!(admission.carry_len(), 1);

        let (replacement, mut peer2) =
            live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;
        let (_cancel2_tx, mut cancel2) = watch::channel(false);
        let replaced = tokio::spawn({
            let inner = Arc::clone(&inner);
            let replacement = Arc::clone(&replacement);
            async move {
                inner
                    .read_loop(&replacement, "acct", &mut cancel2, Vec::new())
                    .await
            }
        });
        peer2
            .write_all(&synthetic_chat_frame(
                &replacement.message_key,
                0,
                2,
                "after",
                [0xA2; 16],
            ))
            .await
            .expect("write the later frame");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !replaced.is_finished(),
            "the replacement waits for the carried frame to drain before reading"
        );

        sink.open();
        let ended = tokio::time::timeout(Duration::from_secs(5), replaced)
            .await
            .expect("the replacement reads after the carry drains")
            .expect("the replacement loop does not panic");
        assert!(!ended.cancelled);
        let settled = tokio::time::timeout(Duration::from_secs(5), async {
            while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(settled.is_ok(), "the actor drains the queue and the carry");

        let ids = sink.ids();
        assert_eq!(
            &ids[ids.len() - 2..],
            &[
                InboundMessageId::Chat([0xA1; 16]).key_text(),
                InboundMessageId::Chat([0xA2; 16]).key_text(),
            ],
            "the held frame is delivered before the replacement's frame"
        );
    }

    /// A supervisor that ended with a carry (its reconnect budget was spent)
    /// while the queue was full keeps it only for its own generation: an
    /// unbind or rebind retires the carry with the actor, even under load.
    #[tokio::test]
    async fn a_pending_carry_is_retired_with_its_generation_while_the_queue_is_full() {
        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let admission = inner.test_delivery_admission("acct", 0).await;

        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the sink is parked"
        );
        while admission.depth() < MAX_PENDING_INBOUND_DELIVERIES {
            let index = admission.depth();
            assert!(admission.accept(delivery_job(
                &inner,
                "acct",
                0,
                "127.0.0.1",
                index,
                Arc::clone(&sink_dyn)
            )));
        }
        assert_eq!(
            inner.inbound_delivery_pending.load(Ordering::Acquire),
            MAX_PENDING_INBOUND_DELIVERIES + 1
        );

        // The exhausted supervisor left one frame behind.
        inner
            .stash_carry(
                "acct",
                0,
                vec![delivery_job(
                    &inner,
                    "acct",
                    0,
                    "127.0.0.1",
                    900,
                    Arc::clone(&sink_dyn),
                )],
            )
            .await;
        assert_eq!(admission.carry_len(), 1);
        // The test's own admission clone must not keep the retired carry alive;
        // production drops it when the read loop returns.
        drop(admission);

        // Disconnect/rebind bumps the slot generation first, then retires the
        // old actor, while the queue and handoff are still full.
        {
            let slot = inner.slot("acct").await;
            slot.state.lock().await.generation = 1;
        }
        inner.remove_inbound_delivery("acct", 0).await;
        assert_eq!(
            inner.inbound_delivery_pending.load(Ordering::Acquire),
            0,
            "the retired queue and carry release every delivery key"
        );
        assert!(
            sink.ids().is_empty(),
            "no frame of the retired generation reached the sink"
        );

        let fresh = inner.test_delivery_admission("acct", 1).await;
        assert_eq!(fresh.depth(), 0, "a new generation starts empty");
        assert_eq!(fresh.carry_len(), 0, "and inherits no handoff carry");

        // A late stash tagged with the retired generation cannot resurrect it.
        inner
            .stash_carry(
                "acct",
                0,
                vec![delivery_job(
                    &inner,
                    "acct",
                    0,
                    "127.0.0.1",
                    901,
                    Arc::clone(&sink_dyn),
                )],
            )
            .await;
        assert_eq!(fresh.carry_len(), 0);
        assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
    }

    /// A generation bump before the old session dies retires the old session's
    /// in-flight chat, and the still-open connection cannot feed the new
    /// generation: the supervisor keys its read loop to the generation bound
    /// to the session, never to a fresh read of the bumped slot.
    #[tokio::test]
    async fn a_generation_bump_before_session_death_retires_the_old_sessions_chat() {
        use tokio::io::AsyncWriteExt;

        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        inner.sink.set(Arc::clone(&sink_dyn)).ok();
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", test_transport(), true, None).await;
        assert_eq!(session.binding_generation(), 0);

        // A chat of the old generation is in flight and parked in the sink.
        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the old chat is parked in the sink"
        );
        drop(admission);

        // The account is rebound while the old session is still usable: the
        // slot generation moves, and the old actor is retired with its
        // generation before the session dies on its own.
        {
            let slot = inner.slot("acct").await;
            slot.state.lock().await.generation = 1;
        }
        inner.remove_inbound_delivery("acct", 0).await;
        assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
        assert!(
            sink.ids().is_empty(),
            "the in-flight chat is retired, not delivered"
        );

        // The supervisor of the still-open old session starts after the bump.
        let (cancel_tx, cancel) = watch::channel(false);
        let supervised = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move { inner.supervise(session, "acct".to_string(), cancel).await }
        });

        // The old connection still carries a frame. Its session-bound
        // generation is retired, so the reader must stop instead of feeding a
        // generation-1 actor.
        peer.write_all(&synthetic_chat_frame(
            &session.message_key,
            0,
            1,
            "old",
            [0xD1; 16],
        ))
        .await
        .expect("write the old session's chat");
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
        assert!(
            sink.ids().is_empty(),
            "nothing from the retired connection is delivered"
        );
        assert!(
            inner
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get("acct")
                .is_none(),
            "the old session never installs a newer-generation actor"
        );

        cancel_tx.send(true).expect("stop the supervisor");
        let _ = tokio::time::timeout(Duration::from_secs(5), supervised).await;
        session.mark_dead();
    }

    async fn wait_for_entered(sink: &StallingAccountSink) {
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the sink is parked"
        );
    }

    /// A rebind retires the old generation's queued and handed-off work even
    /// when the account has no live session at all, so nothing leaks into the
    /// binding that replaces it.
    #[tokio::test]
    async fn a_rebind_retires_queued_and_carried_work_with_no_session() {
        let inner = Arc::new(resolver_inner());
        store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(1)).await;
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        wait_for_entered(&sink).await;
        inner
            .stash_carry(
                "acct",
                0,
                vec![delivery_job(
                    &inner,
                    "acct",
                    0,
                    "127.0.0.1",
                    1,
                    Arc::clone(&sink_dyn),
                )],
            )
            .await;
        assert_eq!(admission.carry_len(), 1);
        assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 2);

        // A different binding is stored while the slot holds no session.
        store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(2)).await;
        inner.rebind_binding("acct").await;

        assert_eq!(
            inner.inbound_delivery_pending.load(Ordering::Acquire),
            0,
            "the retired queue and carry release every delivery key"
        );
        assert!(
            sink.ids().is_empty(),
            "no frame of the replaced generation is delivered"
        );
        let fresh = inner.test_delivery_admission("acct", 1).await;
        assert_eq!(fresh.depth(), 0, "the new generation starts empty");
        assert_eq!(fresh.carry_len(), 0);
    }

    /// A credential-only replacement on the same host, port and account still
    /// retires the old connection and its generation.
    #[tokio::test]
    async fn a_credential_only_rebind_replaces_the_old_session_and_generation() {
        let inner = Arc::new(resolver_inner());
        let old_binding = fixture_binding(1);
        store_legacy_binding(&inner, "acct", fixture_config(), old_binding).await;
        let (session, _peer) = live_session_fixture_full(
            "127.0.0.1",
            8000,
            "fixture-account",
            old_binding,
            0,
            test_transport(),
            false,
            None,
            0,
        )
        .await;
        {
            let slot = inner.slot("acct").await;
            slot.state.lock().await.session = Some(Arc::clone(&session));
        }
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink) as Arc<dyn InboundSink>
        )));
        wait_for_entered(&sink).await;

        // Same host, port and account; only the credentials change.
        store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(2)).await;
        inner.rebind_binding("acct").await;

        assert!(
            !session.is_alive(),
            "the old-credential connection is closed"
        );
        assert!(
            sink.ids().is_empty(),
            "the old credential session delivered nothing"
        );
        assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
        let slot = inner.slot("acct").await;
        let state = slot.state.lock().await;
        assert!(state.session.is_none(), "the replaced session is removed");
        assert_eq!(state.generation, 1);
    }

    /// A stored address row can never move the gateway's target: the effective
    /// configuration and the session match use this process's runtime endpoint.
    #[tokio::test]
    async fn a_stale_stored_address_cannot_move_the_effective_endpoint_or_the_match() {
        let inner = Arc::new(resolver_inner());
        let stale = LegacyConfig {
            rtx_host: "stale.example".to_string(),
            rtx_port: 9999,
            rtx_account: "fixture-account".to_string(),
        };
        let effective = inner.effective_config(stale.clone());
        assert_eq!(effective.rtx_host, "127.0.0.1");
        assert_eq!(effective.rtx_port, 8000);
        assert_eq!(effective.rtx_account, stale.rtx_account);

        // The match a probe and a directory download ride is taken against the
        // effective endpoint, so a stale row cannot retire the live session.
        let binding = fixture_binding(1);
        store_legacy_binding(&inner, "acct", stale, binding).await;
        let (session, _peer) = live_session_fixture_full(
            "127.0.0.1",
            8000,
            "fixture-account",
            binding,
            0,
            test_transport(),
            false,
            None,
            0,
        )
        .await;
        {
            let slot = inner.slot("acct").await;
            slot.state.lock().await.session = Some(Arc::clone(&session));
        }
        assert!(
            inner.live_session("acct").await.is_some(),
            "the runtime endpoint, not the stored row, decides the match"
        );
        session.mark_dead();
    }

    /// A session already serving the stored binding is adopted into the new
    /// generation instead of being torn down, but the old actor is retired.
    #[tokio::test]
    async fn a_rebind_adopts_a_session_that_already_serves_the_stored_binding() {
        let inner = Arc::new(resolver_inner());
        let binding = fixture_binding(1);
        store_legacy_binding(&inner, "acct", fixture_config(), binding).await;
        let (session, _peer) = live_session_fixture_full(
            "127.0.0.1",
            8000,
            "fixture-account",
            binding,
            0,
            test_transport(),
            false,
            None,
            0,
        )
        .await;
        {
            let slot = inner.slot("acct").await;
            slot.state.lock().await.session = Some(Arc::clone(&session));
        }
        let older = inner.test_delivery_admission("acct", 0).await;

        inner.rebind_binding("acct").await;

        assert!(session.is_alive(), "the serving connection is kept");
        assert_eq!(
            session.binding_generation(),
            1,
            "the adopted connection moves to the new generation"
        );
        {
            let slot = inner.slot("acct").await;
            let state = slot.state.lock().await;
            assert_eq!(state.generation, 1);
            assert!(
                state
                    .session
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &session)),
                "the same connection remains installed"
            );
        }
        let fresh = inner.test_delivery_admission("acct", 1).await;
        assert_eq!(fresh.depth(), 0);
        assert_eq!(fresh.carry_len(), 0);
        assert!(
            older.is_retired(),
            "the old generation's actor is retired, not reused"
        );
        assert!(
            inner.delivery_admission("acct", 0).await.is_none(),
            "the old generation can no longer obtain an actor"
        );
    }

    /// A new actor installation racing a rebind never leaves the replaced
    /// generation installed; the new generation always starts fresh.
    #[tokio::test]
    async fn an_actor_install_racing_a_rebind_never_leaves_the_old_generation() {
        for round in 0..48_u32 {
            let inner = Arc::new(resolver_inner());
            store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(1)).await;
            let install = {
                let inner = Arc::clone(&inner);
                async move { inner.delivery_admission("acct", 0).await }
            };
            let rebind = {
                let inner = Arc::clone(&inner);
                async move {
                    store_legacy_binding(&inner, "acct", fixture_config(), fixture_binding(2))
                        .await;
                    inner.rebind_binding("acct").await;
                }
            };
            if round % 2 == 0 {
                let _ = tokio::join!(rebind, install);
            } else {
                let _ = tokio::join!(install, rebind);
            }
            let installed = {
                let map = inner
                    .inbound_deliveries
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                map.get("acct").map(|actor| actor.admission.generation)
            };
            assert_eq!(
                installed, None,
                "the replaced generation's actor must not survive the rebind"
            );
            assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
            let fresh = inner.test_delivery_admission("acct", 1).await;
            assert_eq!(fresh.depth(), 0, "the new generation starts empty");
        }
    }

    /// A failed admission is a restart when the same connection was adopted,
    /// and a stop only when its generation is truly retired.
    #[tokio::test]
    async fn a_read_admission_restarts_after_adoption_but_not_retirement() {
        let inner = Arc::new(resolver_inner());
        let (session, _peer) = live_session_fixture_full(
            "127.0.0.1",
            8000,
            "fixture-account",
            fixture_binding(1),
            0,
            test_transport(),
            true,
            None,
            0,
        )
        .await;

        // The slot moved to generation 1 and adopted this very connection.
        {
            let slot = inner.slot("acct").await;
            slot.state.lock().await.generation = 1;
        }
        session.adopt_generation(1);
        assert!(
            matches!(
                inner.read_admission(&session, "acct", 0).await,
                ReadAdmission::Relabeled
            ),
            "a stale read of an adopted connection must restart, not retire"
        );
        assert!(matches!(
            inner.read_admission(&session, "acct", 1).await,
            ReadAdmission::Ready(_)
        ));

        // The slot moves on again without adopting this connection: its own
        // generation is now truly retired.
        {
            let slot = inner.slot("acct").await;
            slot.state.lock().await.generation = 2;
        }
        assert!(
            matches!(
                inner.read_admission(&session, "acct", 1).await,
                ReadAdmission::Retired
            ),
            "an unchanged generation is true retirement"
        );
    }

    /// An adoption that lands while the old runner was taken out (before its
    /// replacement was spawned) must leave the installed session with a
    /// functioning supervisor.
    #[tokio::test]
    async fn an_adopted_session_gets_a_supervisor_when_the_old_runner_was_taken() {
        use tokio::io::AsyncWriteExt;

        let inner = Arc::new(resolver_inner());
        let binding = fixture_binding(1);
        store_legacy_binding(&inner, "acct", fixture_config(), binding).await;
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        inner.sink.set(Arc::clone(&sink_dyn)).ok();
        let (session, mut peer) = live_session_fixture_full(
            "127.0.0.1",
            8000,
            "fixture-account",
            binding,
            0,
            test_transport(),
            true,
            None,
            0,
        )
        .await;
        let slot = inner.slot("acct").await;
        // The installer has put this session in the slot and taken the old
        // runner out, but has not spawned its replacement yet.
        {
            let mut state = slot.state.lock().await;
            state.session = Some(Arc::clone(&session));
            assert!(state.runner.take().is_none());
        }

        inner.rebind_binding("acct").await;

        {
            let state = slot.state.lock().await;
            assert_eq!(state.generation, 1);
            assert!(
                state
                    .runner
                    .as_ref()
                    .is_some_and(|runner| runner.is_running()),
                "the adopted session must get a supervisor"
            );
        }
        peer.write_all(&synthetic_chat_frame(
            &session.message_key,
            0,
            1,
            "after adoption",
            [0xE1; 16],
        ))
        .await
        .expect("write the adopted session's chat");
        wait_for_entered(&sink).await;
        sink.open();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), async {
                while sink.ids().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the spawned supervisor reads the adopted session"
        );
        assert_eq!(
            sink.ids(),
            vec![InboundMessageId::Chat([0xE1; 16]).key_text()],
            "the frame is delivered under the adopted generation"
        );

        if let Some(runner) = slot.state.lock().await.runner.take() {
            runner.stop(Duration::from_secs(2)).await;
        }
        session.mark_dead();
    }

    /// A supervisor already stalled in `recv_frame` wakes when the connection
    /// is adopted and continues reading under the new generation.
    #[tokio::test]
    async fn a_stalled_runner_wakes_on_adoption_and_reads_under_the_new_generation() {
        use tokio::io::AsyncWriteExt;

        let inner = Arc::new(resolver_inner());
        let binding = fixture_binding(1);
        store_legacy_binding(&inner, "acct", fixture_config(), binding).await;
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        inner.sink.set(Arc::clone(&sink_dyn)).ok();
        let (session, mut peer) = live_session_fixture_full(
            "127.0.0.1",
            8000,
            "fixture-account",
            binding,
            0,
            test_transport(),
            true,
            None,
            0,
        )
        .await;
        let slot = inner.slot("acct").await;
        let runner = inner.spawn_supervisor("acct", Arc::clone(&session));
        {
            let mut state = slot.state.lock().await;
            state.session = Some(Arc::clone(&session));
            state.runner = Some(runner);
        }
        // Let the read loop reach the blocking frame read.
        tokio::time::sleep(Duration::from_millis(50)).await;

        inner.rebind_binding("acct").await;
        assert_eq!(session.binding_generation(), 1);

        peer.write_all(&synthetic_chat_frame(
            &session.message_key,
            0,
            1,
            "stalled then adopted",
            [0xE2; 16],
        ))
        .await
        .expect("write the chat");
        wait_for_entered(&sink).await;
        sink.open();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), async {
                while sink.ids().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the stalled reader wakes on the adoption and reads again"
        );
        assert_eq!(
            sink.ids(),
            vec![InboundMessageId::Chat([0xE2; 16]).key_text()]
        );

        if let Some(runner) = slot.state.lock().await.runner.take() {
            runner.stop(Duration::from_secs(2)).await;
        }
        session.mark_dead();
    }

    /// Disconnect joins the account actor and drops its queued frames (and
    /// their transfer keys); a new generation starts from an empty queue.
    #[tokio::test]
    async fn a_disconnect_joins_the_actor_and_isolates_the_next_generation() {
        let inner = Arc::new(resolver_inner());
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        let admission = inner.test_delivery_admission("acct", 0).await;
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            0,
            Arc::clone(&sink_dyn)
        )));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), async {
                while sink.entered() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok(),
            "the first frame is parked in the sink"
        );
        assert!(admission.accept(delivery_job(
            &inner,
            "acct",
            0,
            "127.0.0.1",
            1,
            Arc::clone(&sink_dyn)
        )));
        assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 2);

        let joined = tokio::time::timeout(
            Duration::from_secs(5),
            inner.remove_inbound_delivery("acct", 0),
        )
        .await;
        assert!(joined.is_ok(), "the account actor is joined, not detached");
        assert_eq!(
            inner.inbound_delivery_pending.load(Ordering::Acquire),
            0,
            "queued frames and their keys are dropped on disconnect"
        );
        assert!(
            sink.ids().is_empty(),
            "no stale queued frame reached the sink"
        );

        let fresh = inner.test_delivery_admission("acct", 1).await;
        assert_eq!(fresh.generation, 1);
        assert_eq!(fresh.depth(), 0);
        assert!(
            !std::ptr::eq(Arc::as_ptr(&fresh.queue), Arc::as_ptr(&admission.queue)),
            "a new generation gets a new actor"
        );
    }

    /// A paused old reader must fail its admission request after a newer actor
    /// is installed (and after the slot generation is bumped), rather than
    /// obtaining the newer queue. The queue/job invariant is enforced at both
    /// the admission and worker boundaries.
    #[tokio::test]
    async fn a_paused_stale_reader_never_obtains_the_newer_generation_actor() {
        let inner = Arc::new(resolver_inner());
        let slot = inner.slot("acct").await;
        let old_generation = slot.state.lock().await.generation;

        // The old reader is paused here. A newer generation installs its actor.
        let newer = inner.test_delivery_admission("acct", 1).await;
        assert_eq!(newer.generation, 1);

        // While the slot has not been bumped yet, the map alone must reject
        // the stale request (a newer actor already exists).
        assert!(
            inner
                .delivery_admission("acct", old_generation)
                .await
                .is_none(),
            "a stale reader must not receive the newer actor"
        );

        // The rebind bumps the slot generation; the stale request still fails.
        slot.state.lock().await.generation = 1;
        assert!(
            inner
                .delivery_admission("acct", old_generation)
                .await
                .is_none()
        );

        // The newer actor was not replaced or clobbered.
        let installed = inner.test_delivery_admission("acct", 1).await;
        assert!(
            std::ptr::eq(Arc::as_ptr(&installed.queue), Arc::as_ptr(&newer.queue)),
            "the newer actor keeps its queue"
        );

        // Admission boundary: a stale job is rejected before entering the
        // queue, and its delivery reservation is released.
        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        let stale = delivery_job(&inner, "acct", old_generation, "127.0.0.1", 700, sink);
        let session = live_session_fixture("127.0.0.1").await;
        let (_cancel_tx, mut cancel) = watch::channel(false);
        let mut death = tokio::sync::watch::channel(false).1;
        let outcome =
            Inner::admit_delivery(&installed, stale, &mut cancel, &mut death, &session).await;
        let AdmitOutcome::Retired(job) = outcome else {
            panic!("a stale job must be retired");
        };
        drop(job);
        assert_eq!(installed.depth(), 0);
        assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);

        // Worker boundary: even a stale job force-inserted into the newer
        // queue is dropped instead of delivered.
        let stale: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        let stale = delivery_job(&inner, "acct", old_generation, "127.0.0.1", 701, stale);
        installed
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_back(stale);
        installed.work.notify_one();
        let drained = tokio::time::timeout(Duration::from_secs(2), async {
            while inner.inbound_delivery_pending.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(drained.is_ok(), "the worker drops the stale job");
        assert!(
            installed.depth() == 0,
            "nothing stale remains in the newer queue"
        );
    }

    /// A race between two generations never leaves the older actor installed.
    #[tokio::test]
    async fn a_generation_race_does_not_install_a_stale_actor() {
        for _ in 0..32 {
            let inner = Arc::new(resolver_inner());
            let older = {
                let inner = Arc::clone(&inner);
                // The older request may legitimately fail once the newer actor
                // is installed; either outcome is allowed, but it must never
                // replace the newer actor.
                async move { inner.delivery_admission("acct", 1).await }
            };
            let newer = {
                let inner = Arc::clone(&inner);
                async move { inner.test_delivery_admission("acct", 2).await }
            };
            let _ = tokio::join!(older, newer);
            let installed = {
                let map = inner
                    .inbound_deliveries
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                map.get("acct").map(|actor| actor.admission.generation)
            };
            assert_eq!(
                installed,
                Some(2),
                "a stale actor must not replace the newer one"
            );
        }
    }

    /// Generation validation and actor installation are atomic with
    /// retirement: a paused reader and a rebind cleanup never leave the retired
    /// generation's actor installed, whichever of them wins the slot lock.
    #[tokio::test]
    async fn a_retirement_never_interleaves_with_an_actor_install() {
        for round in 0..64_u32 {
            let inner = Arc::new(resolver_inner());
            let stale = {
                let inner = Arc::clone(&inner);
                // A reader that passed the generation check before the rebind.
                async move { inner.delivery_admission("acct", 0).await }
            };
            let rebind = {
                let inner = Arc::clone(&inner);
                async move {
                    {
                        let slot = inner.slot("acct").await;
                        let mut state = slot.state.lock().await;
                        state.generation = state.generation.wrapping_add(1);
                    }
                    inner.remove_inbound_delivery("acct", 0).await;
                }
            };
            // Alternate which future is polled first so both orders of the
            // same atomic section are exercised.
            if round % 2 == 0 {
                let _ = tokio::join!(rebind, stale);
            } else {
                let _ = tokio::join!(stale, rebind);
            }

            let installed = {
                let map = inner
                    .inbound_deliveries
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                map.get("acct").map(|actor| actor.admission.generation)
            };
            assert_eq!(
                installed, None,
                "the retired generation's actor must not survive the rebind"
            );
            assert_eq!(inner.inbound_delivery_pending.load(Ordering::Acquire), 0);
            let fresh = inner.test_delivery_admission("acct", 1).await;
            assert_eq!(fresh.generation, 1);
            assert_eq!(fresh.depth(), 0, "the new generation starts empty");
        }
    }

    /// Retiring one generation leaves a newer generation's actor and deferred
    /// backlog untouched, whatever order the two cleanups run in.
    #[tokio::test]
    async fn a_generation_cleanup_removes_only_the_retiring_generation() {
        let inner = Arc::new(resolver_inner());
        let _older = inner.test_delivery_admission("acct", 1).await;
        let newer = inner.test_delivery_admission("acct", 2).await;
        {
            let mut map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let backlog = map.entry("acct".to_string()).or_default();
            for (id, generation) in [("old", 1_u64), ("new", 2_u64)] {
                backlog.items.push_back(DeferredLiveAttachment {
                    queue_id: 100 + generation,
                    message_id: id.to_string(),
                    transfers: Vec::new(),
                    sink: Arc::new(RecordingSink::default()),
                    declared_bytes: 0,
                    queued_at: tokio::time::Instant::now(),
                    generation,
                    host: "127.0.0.1".to_string(),
                    sessions_tried: 0,
                    same_session_failures: 0,
                    last_session: None,
                });
            }
        }

        // A late cleanup of generation 1 must not touch generation 2.
        inner.remove_inbound_delivery("acct", 1).await;
        let (installed, same_queue, ids) = {
            let map = inner
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let actor = map.get("acct").expect("the newer actor remains");
            (
                actor.admission.generation,
                std::ptr::eq(
                    Arc::as_ptr(&actor.admission.queue),
                    Arc::as_ptr(&newer.queue),
                ),
                {
                    let backlogs = inner
                        .live_attachments
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    backlogs
                        .get("acct")
                        .map(|backlog| {
                            backlog
                                .items
                                .iter()
                                .map(|item| item.message_id.clone())
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default()
                },
            )
        };
        assert_eq!(installed, 2, "the newer actor is not retired");
        assert!(same_queue, "the newer actor keeps its queue");
        assert_eq!(
            ids,
            vec!["new".to_string()],
            "only the retiring backlog goes"
        );
    }

    /// A deferred image exhausted on the current session does not block a later
    /// one: the pump rotates past it and fetches the next runnable descriptor.
    #[tokio::test]
    async fn a_deferred_image_rotates_past_one_exhausted_on_the_current_session() {
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;

        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&session));

        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        {
            let mut map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let backlog = map.entry("acct".to_string()).or_default();
            backlog.items.push_back(DeferredLiveAttachment {
                queue_id: 200,
                message_id: "exhausted-id".to_string(),
                transfers: Vec::new(),
                sink: Arc::clone(&sink),
                declared_bytes: 0,
                queued_at: tokio::time::Instant::now(),
                generation: 0,
                host: "127.0.0.1".to_string(),
                sessions_tried: 1,
                same_session_failures: MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES,
                last_session: Some(session.id),
            });
            backlog.items.push_back(DeferredLiveAttachment {
                queue_id: 201,
                message_id: STORED_ROW.to_string(),
                transfers: vec![(
                    "fixture-key".encode_utf16().collect(),
                    deferred_transfer(peer.port),
                )],
                sink: Arc::clone(&sink),
                declared_bytes: LOOPBACK_IMAGE.len(),
                queued_at: tokio::time::Instant::now(),
                generation: 0,
                host: "127.0.0.1".to_string(),
                sessions_tried: 0,
                same_session_failures: 0,
                last_session: None,
            });
            backlog.bytes = LOOPBACK_IMAGE.len();
            let (cancel, cancel_rx) = watch::channel(false);
            backlog.cancel = Some(cancel);
            backlog.join = Some(inner.spawn_live_attachment_pump("acct".to_string(), cancel_rx));
        }

        let stored = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if inner
                    .image_coord
                    .store
                    .message_image(STORED_ROW)
                    .await
                    .expect("image lookup")
                    .is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            stored.is_ok(),
            "the later descriptor runs past an exhausted one"
        );
        let ids: Vec<String> = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get("acct")
            .map(|backlog| {
                backlog
                    .items
                    .iter()
                    .map(|item| item.message_id.clone())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            ids,
            vec!["exhausted-id".to_string()],
            "the exhausted descriptor is retained for a replacement"
        );
        session.mark_dead();
    }

    /// A pump that snapshotted generation 0 must not delete a backlog that a
    /// rebind installed at generation 1 between the snapshot and the selection.
    #[tokio::test]
    async fn a_stale_deferred_pump_snapshot_keeps_a_newer_generation_backlog() {
        let inner = Arc::new(resolver_inner());
        let session = live_session_fixture("127.0.0.1").await;
        {
            let mut map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let backlog = map.entry("acct".to_string()).or_default();
            for (id, sessions_tried) in [
                ("new", 0_u32),
                ("spent", MAX_LIVE_ATTACHMENT_SESSION_ATTEMPTS),
            ] {
                backlog.items.push_back(DeferredLiveAttachment {
                    queue_id: if id == "new" { 300 } else { 301 },
                    message_id: id.to_string(),
                    transfers: Vec::new(),
                    sink: Arc::new(RecordingSink::default()),
                    declared_bytes: 0,
                    queued_at: tokio::time::Instant::now(),
                    generation: 1,
                    host: "127.0.0.1".to_string(),
                    sessions_tried,
                    same_session_failures: 0,
                    last_session: None,
                });
            }
        }

        // The stale snapshot (generation 0) may neither select nor delete the
        // newer generation's descriptors, even the one whose budget is spent.
        assert!(inner.next_deferred("acct", 0, Some(&session)).is_none());
        let ids: Vec<String> = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get("acct")
            .map(|backlog| {
                backlog
                    .items
                    .iter()
                    .map(|item| item.message_id.clone())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            ids,
            vec!["new".to_string(), "spent".to_string()],
            "a stale snapshot never deletes a newer generation's backlog"
        );

        // The current snapshot selects the live descriptor and only then
        // discards the spent one of its own generation.
        let chosen = inner
            .next_deferred("acct", 1, Some(&session))
            .expect("the current generation selects its descriptor");
        assert_eq!(chosen.message_id, "new");
        let ids: Vec<String> = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get("acct")
            .map(|backlog| {
                backlog
                    .items
                    .iter()
                    .map(|item| item.message_id.clone())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(ids, vec!["new".to_string()]);
    }

    /// Deferred-image attempts count distinct sessions, so repeated failures on
    /// one session do not burn the replacement budget, while both are bounded.
    #[tokio::test]
    async fn deferred_image_attempts_separate_same_session_failures() {
        let inner = Arc::new(resolver_inner());
        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        let insert = |inner: &Arc<Inner>| {
            let item = DeferredLiveAttachment {
                queue_id: 400,
                message_id: STORED_ROW.to_string(),
                transfers: Vec::new(),
                sink: Arc::clone(&sink),
                declared_bytes: 0,
                queued_at: tokio::time::Instant::now(),
                generation: 0,
                host: "127.0.0.1".to_string(),
                sessions_tried: 0,
                same_session_failures: 0,
                last_session: None,
            };
            let mut map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let backlog = map.entry("acct".to_string()).or_default();
            backlog.items.clear();
            backlog.items.push_back(item);
            backlog.bytes = 0;
        };

        insert(&inner);
        for _ in 0..MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES {
            inner.record_deferred_outcome("acct", 400, 7, false);
        }
        {
            let map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let item = &map["acct"].items[0];
            assert_eq!(item.sessions_tried, 1, "one distinct session tried");
            assert_eq!(
                item.same_session_failures, MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES,
                "this session's retries are spent"
            );
            assert_eq!(
                map["acct"].items.len(),
                1,
                "the descriptor is retained for a replacement session"
            );
        }
        // A replacement session starts the same-session counter over and
        // consumes one distinct-session attempt.
        inner.record_deferred_outcome("acct", 400, 8, false);
        {
            let map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let item = &map["acct"].items[0];
            assert_eq!(item.sessions_tried, 2);
            assert_eq!(item.same_session_failures, 1);
        }

        insert(&inner);
        for session_id in [1_u64, 2, 3] {
            inner.record_deferred_outcome("acct", 400, session_id, false);
        }
        {
            let map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert!(
                map["acct"].items.is_empty(),
                "three distinct sessions spend the replacement budget"
            );
        }
    }

    /// A descriptor that exhausted its retries on one session is kept, not
    /// dropped, and is fetched by the next replacement session.
    #[tokio::test]
    async fn a_deferred_image_waits_for_a_replacement_after_same_session_exhaustion() {
        let peer =
            spawn_slow_image_loopback(LOOPBACK_IMAGE.to_vec(), Duration::from_millis(0)).await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;

        let first = live_session_fixture("127.0.0.1").await;
        *first
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let replacement = live_session_fixture("127.0.0.1").await;
        *replacement
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&first));

        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        {
            let mut map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let backlog = map.entry("acct".to_string()).or_default();
            backlog.items.push_back(DeferredLiveAttachment {
                queue_id: 500,
                message_id: STORED_ROW.to_string(),
                transfers: vec![(
                    "fixture-key".encode_utf16().collect(),
                    deferred_transfer(peer.port),
                )],
                sink: Arc::clone(&sink),
                declared_bytes: LOOPBACK_IMAGE.len(),
                queued_at: tokio::time::Instant::now(),
                generation: 0,
                host: "127.0.0.1".to_string(),
                sessions_tried: 1,
                same_session_failures: MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES,
                last_session: Some(first.id),
            });
            backlog.bytes = LOOPBACK_IMAGE.len();
            let (cancel, cancel_rx) = watch::channel(false);
            backlog.cancel = Some(cancel);
            backlog.join = Some(inner.spawn_live_attachment_pump("acct".to_string(), cancel_rx));
        }

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            inner
                .image_coord
                .store
                .message_image(STORED_ROW)
                .await
                .expect("image lookup")
                .is_none(),
            "the exhausted session is not retried"
        );
        assert!(
            inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get("acct")
                .is_some(),
            "the descriptor is retained"
        );

        first.mark_dead();
        slot.state.lock().await.session = Some(Arc::clone(&replacement));
        let stored = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if inner
                    .image_coord
                    .store
                    .message_image(STORED_ROW)
                    .await
                    .expect("image lookup")
                    .is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            stored.is_ok(),
            "the replacement session fetches the retained descriptor"
        );
        replacement.mark_dead();
    }

    /// A session marked dead by a write task wakes the receive loop at once,
    /// not at the transport's read deadline, and the supervisor can then close
    /// the socket so the peer sees the disconnect before reconnecting.
    #[tokio::test]
    async fn a_dead_session_wakes_the_receive_loop_immediately() {
        use tokio::io::AsyncReadExt;

        let transport = TransportConfig {
            // Long enough that only the death signal can explain a prompt exit.
            read_timeout: Duration::from_secs(30),
            overall_timeout: Duration::from_secs(60),
            ..test_transport()
        };
        let inner = Arc::new(resolver_inner());
        let (session, mut peer) =
            live_session_fixture_with("127.0.0.1", transport, true, None).await;
        let (_cancel_tx, mut cancel) = watch::channel(false);
        let looped = tokio::spawn({
            let inner = Arc::clone(&inner);
            let session = Arc::clone(&session);
            async move {
                inner
                    .read_loop(&session, "fixture-account", &mut cancel, Vec::new())
                    .await
            }
        });

        // Let the loop reach its blocking read before the death signal.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = tokio::time::Instant::now();
        session.mark_dead();
        let cancelled = tokio::time::timeout(Duration::from_secs(2), looped)
            .await
            .expect("the death signal wakes the blocked receive loop")
            .expect("the receive loop does not panic");
        assert!(
            !cancelled.cancelled,
            "a dead session is not an owner cancellation"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the receive loop must not wait for its 30 s read deadline"
        );

        // What the supervisor does next: close the damaged transport, which
        // the peer observes as a clean EOF.
        session.writer.lock().await.close();
        let mut drained = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
            .await
            .expect("the peer observes the close")
            .expect("the peer stream is readable");
        assert_eq!(read, 0, "nothing was written on this session");
    }

    /// A record phase stuck in the sink/store is bounded and retried in place,
    /// and the collector is released so the next queued account proceeds.
    ///
    /// The sink stalls only its first delivery: the timed-out attempt is dropped,
    /// the next account is served first (it was already queued), then the
    /// timed-out account retries on the same session and completes. No reconnect
    /// is involved.
    #[tokio::test]
    async fn a_stalled_record_phase_releases_the_collector_for_the_next_account() {
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            1,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_secs(1),
                record_timeout: Duration::from_millis(150),
                record_retry_limit: 3,
                collector_queue_limit: 8,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                continuation_work_limit: 32,
                continuation_no_progress_limit: 3,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        let sink = Arc::new(StallingAccountSink::new(
            Arc::clone(&inner.image_coord.store),
            "acct-a",
        ));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

        let (session_a, _peer_a) = live_session_fixture_with_peer("127.0.0.1").await;
        let (session_b, _peer_b) = live_session_fixture_with_peer("127.0.0.1").await;
        for session in [&session_a, &session_b] {
            *session
                .auth_record
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
                token_kcs: LOOPBACK_TOKEN_KCS,
                token: LOOPBACK_TOKEN.to_vec(),
            });
        }

        let frames = |session: &LiveSession, account: &'static str, title: &'static str| {
            vec![
                protected_c01(
                    &session.message_key,
                    &offline_count_body(account, 1),
                    1,
                    session.opaque_dword,
                ),
                protected_c01(
                    &session.message_key,
                    &offline_record_body_at(account, 10, title),
                    2,
                    session.opaque_dword,
                ),
            ]
        };
        let frames_a = frames(&session_a, "acct-a", "hello-a");
        let frames_b = frames(&session_b, "acct-b", "hello-b");
        let mut feeders = Vec::new();
        for (account, frames) in [("acct-a", frames_a), ("acct-b", frames_b)] {
            feeders.push(tokio::spawn({
                let inner = Arc::clone(&inner);
                async move {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                    let mut armed = true;
                    while tokio::time::Instant::now() < deadline {
                        let ours = inner
                            .offline
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .as_ref()
                            .is_some_and(|collector| collector.account == account);
                        if ours && armed {
                            for frame in &frames {
                                inner.tee_to_offline(account, frame);
                            }
                            armed = false;
                        } else if !ours {
                            armed = true;
                        }
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
            }));
        }

        let started = tokio::time::Instant::now();
        let a = inner.spawn_offline_pull(Arc::clone(&session_a), "acct-a".to_string());
        for _ in 0..500 {
            if sink.entered() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(sink.entered() > 0, "the first account is stuck in its sink");
        let b = inner.spawn_offline_pull(Arc::clone(&session_b), "acct-b".to_string());

        tokio::time::timeout(Duration::from_secs(5), a.handle)
            .await
            .expect("the stuck record phase is bounded")
            .expect("the pull task does not panic");
        assert!(
            started.elapsed() >= Duration::from_millis(150),
            "the stuck phase used its whole budget before releasing the collector"
        );
        tokio::time::timeout(Duration::from_secs(5), b.handle)
            .await
            .expect("the next queued account proceeds")
            .expect("the pull task does not panic");
        for feeder in feeders {
            feeder.abort();
        }

        let ids = sink.ids();
        assert_eq!(
            ids.len(),
            2,
            "both the next account and the retried account stored their records"
        );
        assert!(
            ids.iter().any(|id| id.contains("hello-a")),
            "the timed-out account completed on its same-session retry"
        );
        assert!(
            ids.iter().any(|id| id.contains("hello-b")),
            "the queued account was served after the stuck one was cut off"
        );
        assert!(
            sink.entered() >= 2,
            "the stalled delivery was retried, not abandoned"
        );
        assert!(
            session_a.is_alive() && session_b.is_alive(),
            "both sessions stayed usable; no reconnect was needed"
        );
        assert!(
            inner
                .offline
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_none(),
            "the collector slot is released"
        );
        assert!(
            inner
                .offline_admission
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .queue
                .is_empty(),
            "no waiter is left in the admission queue"
        );
        session_a.mark_dead();
        session_b.mark_dead();
    }

    /// Overlapping pulls of several accounts queue fairly and all complete,
    /// even when every count/record reply is delayed.
    #[tokio::test]
    async fn overlapping_account_pulls_are_served_in_turn() {
        let inner = Arc::new(resolver_inner_with_tuning(
            Duration::from_millis(50),
            1,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
            Duration::from_secs(2),
            OfflinePullTuning {
                report_timeout: Duration::from_secs(2),
                record_timeout: Duration::from_secs(5),
                record_retry_limit: 3,
                collector_queue_limit: 16,
                collector_poll: Duration::from_millis(10),
                collector_retry_limit: 8,
                continuation_work_limit: 32,
                continuation_no_progress_limit: 3,
                continuation_backoff: Duration::from_millis(20),
            },
        ));
        let sink = Arc::new(StoringSink::new(Arc::clone(&inner.image_coord.store)));
        let sink_dyn: Arc<dyn InboundSink> = sink.clone();
        assert!(inner.sink.set(sink_dyn).is_ok(), "install the test sink");

        let accounts = ["acct-a", "acct-b", "acct-c"];
        let mut sessions = Vec::new();
        let mut runners = Vec::new();
        let mut feeders = Vec::new();
        for (index, account) in accounts.iter().enumerate() {
            let (session, peer) = live_session_fixture_with_peer("127.0.0.1").await;
            *session
                .auth_record
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
                token_kcs: LOOPBACK_TOKEN_KCS,
                token: LOOPBACK_TOKEN.to_vec(),
            });
            let frames = vec![
                protected_c01(
                    &session.message_key,
                    &offline_count_body(account, 1),
                    1,
                    session.opaque_dword,
                ),
                protected_c01(
                    &session.message_key,
                    &offline_record_body_at(
                        account,
                        10 + u32::try_from(index).expect("small index"),
                        &format!("hello-{account}"),
                    ),
                    2,
                    session.opaque_dword,
                ),
            ];
            let account = account.to_string();
            feeders.push(tokio::spawn({
                let inner = Arc::clone(&inner);
                let account = account.clone();
                async move {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                    let mut armed = true;
                    while tokio::time::Instant::now() < deadline {
                        let ours = inner
                            .offline
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .as_ref()
                            .is_some_and(|collector| collector.account == account);
                        if ours && armed {
                            // Hold the collector a little, like a real record
                            // reply that is delayed by the network.
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            for frame in &frames {
                                inner.tee_to_offline(&account, frame);
                            }
                            armed = false;
                        } else if !ours {
                            armed = true;
                        }
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
            }));
            runners.push(inner.spawn_offline_pull(Arc::clone(&session), account));
            sessions.push((session, peer));
        }

        for (index, runner) in runners.into_iter().enumerate() {
            tokio::time::timeout(Duration::from_secs(10), runner.handle)
                .await
                .unwrap_or_else(|_| panic!("account {index} pull was starved"))
                .expect("a pull task does not panic");
        }
        for feeder in feeders {
            feeder.abort();
        }
        assert_eq!(
            sink.ids().len(),
            accounts.len(),
            "every account pulled and stored its record despite the shared collector"
        );
        for (session, _peer) in sessions {
            assert_eq!(session.attachment_active.load(Ordering::Acquire), 0);
            session.mark_dead();
        }
    }

    /// The first account's image phase may stall; its record phase must already
    /// have released the single global collector.
    #[tokio::test]
    async fn a_stalled_image_phase_does_not_hold_the_global_collector() {
        let inner = Arc::new(resolver_inner());
        let session = live_session_fixture("127.0.0.1").await;
        // Fill the queue so account A's image phase has nowhere to go.
        for _ in 0..MAX_ATTACHMENT_QUEUE_PER_SESSION {
            let _ = inner.image_coord.enqueue(&session, queued_attachment(1));
        }

        let (frames_a, _rx_a) = tokio::sync::mpsc::channel(8);
        let guard_a = inner
            .take_offline_collector("acct-a", frames_a)
            .expect("A collects its records");
        drop(guard_a);

        let stalled = tokio::spawn({
            let coordinator = Arc::clone(&inner.image_coord);
            let session = Arc::clone(&session);
            async move {
                coordinator
                    .enqueue_offline(
                        &session,
                        "acct",
                        vec![offline_body_expectation()],
                        Arc::new(RecordingSink::default()),
                        None,
                    )
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !stalled.is_finished(),
            "A's image phase is stalled in the queue"
        );

        // Account B can collect while A still waits for its image phase.
        let (frames_b, _rx_b) = tokio::sync::mpsc::channel(8);
        let guard_b = inner
            .take_offline_collector("acct-b", frames_b)
            .expect("B collects while A retrieves its images");
        drop(guard_b);

        session.mark_dead();
        stalled.abort();
    }

    // ---------------------------------------------------------------------
    // Deferred-image retry bounds: bounded attempts, backoff, expiry,
    // cancellation and a busy-loop regression.
    // ---------------------------------------------------------------------

    /// A loopback 8003 peer that accepts a connection, records it and closes
    /// without answering. Every fetch attempt therefore fails at the first
    /// reply read, which is the shape the retry policy must bound.
    struct DeadImagePeer {
        port: u16,
        connections: Arc<AtomicUsize>,
        accepts: Arc<std::sync::Mutex<Vec<tokio::time::Instant>>>,
    }

    async fn spawn_dead_image_loopback() -> DeadImagePeer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the dead 8003 loopback");
        let port = listener.local_addr().expect("8003 address").port();
        let connections = Arc::new(AtomicUsize::new(0));
        let accepts = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let connections = Arc::clone(&connections);
            let accepts = Arc::clone(&accepts);
            tokio::spawn(async move {
                while let Ok((stream, _peer)) = listener.accept().await {
                    connections.fetch_add(1, Ordering::AcqRel);
                    accepts
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(tokio::time::Instant::now());
                    // EOF where the handshake reply belongs.
                    drop(stream);
                }
            });
        }
        DeadImagePeer {
            port,
            connections,
            accepts,
        }
    }

    /// Installs a live, auth-ready session for `acct`.
    async fn install_deferred_session(inner: &Inner) -> Arc<LiveSession> {
        let session = live_session_fixture("127.0.0.1").await;
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        let slot = inner.slot("acct").await;
        slot.state.lock().await.session = Some(Arc::clone(&session));
        session
    }

    fn deferred_backlog_len(inner: &Inner) -> usize {
        let map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get("acct")
            .map(|backlog| backlog.items.len())
            .unwrap_or(0)
    }

    fn deferred_front(inner: &Inner) -> Option<(u32, u32)> {
        let map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.get("acct")
            .and_then(|backlog| backlog.items.front())
            .map(|item| (item.sessions_tried, item.same_session_failures))
    }

    async fn wait_for_connections(peer: &DeadImagePeer, count: usize) {
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if peer.connections.load(Ordering::Acquire) >= count {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(waited.is_ok(), "expected at least {count} connections");
    }

    async fn wait_for_backlog_empty(inner: &Inner) {
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if deferred_backlog_len(inner) == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(waited.is_ok(), "the backlog must drain");
    }

    async fn wait_for_front(inner: &Inner, expected: (u32, u32)) {
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if deferred_front(inner) == Some(expected) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            waited.is_ok(),
            "the descriptor never reached {expected:?}, last {:?}",
            deferred_front(inner)
        );
    }

    /// Even if two descriptors for the same message are present, an attempt's
    /// outcome lands on the descriptor it actually ran on, never on the first
    /// one with that message id. Otherwise the attempted descriptor would never
    /// reach its cap and the pump would retry it forever.
    #[tokio::test]
    async fn an_attempt_outcome_lands_on_the_descriptor_that_ran() {
        let inner = resolver_inner();
        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        let make = |queue_id: u64| DeferredLiveAttachment {
            queue_id,
            message_id: STORED_ROW.to_string(),
            transfers: Vec::new(),
            sink: Arc::clone(&sink),
            declared_bytes: 0,
            queued_at: tokio::time::Instant::now(),
            generation: 0,
            host: "127.0.0.1".to_string(),
            sessions_tried: 0,
            same_session_failures: 0,
            last_session: None,
        };
        {
            let mut map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let backlog = map.entry("acct".to_string()).or_default();
            backlog.items.push_back(make(1));
            backlog.items.push_back(make(2));
        }

        inner.record_deferred_outcome("acct", 2, 7, false);

        let map = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let backlog = &map["acct"];
        assert_eq!(
            (
                backlog.items[0].sessions_tried,
                backlog.items[0].same_session_failures
            ),
            (0, 0),
            "the untouched duplicate keeps its counters"
        );
        assert_eq!(
            (
                backlog.items[1].sessions_tried,
                backlog.items[1].same_session_failures
            ),
            (1, 1),
            "the attempt updated the descriptor it ran on"
        );
    }

    /// A redelivered chat message returns the stored row and queues the same
    /// descriptor again. The backlog must keep one descriptor per message; and
    /// even if a duplicate slipped in, its attempt counters must never be
    /// applied to a different copy.
    #[tokio::test]
    async fn a_redelivered_deferred_image_is_kept_once() {
        let peer = spawn_dead_image_loopback().await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;
        let session = install_deferred_session(&inner).await;
        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());

        for _ in 0..3 {
            inner.defer_live_attachments(
                "acct",
                0,
                "127.0.0.1",
                STORED_ROW,
                vec![(
                    "fixture-key".encode_utf16().collect(),
                    deferred_transfer(peer.port),
                )],
                Arc::clone(&sink),
            );
        }

        assert_eq!(
            deferred_backlog_len(&inner),
            1,
            "one message must have at most one pending descriptor"
        );

        // Three attempts on one session, then the descriptor is held without
        // any further connection: no busy retry.
        wait_for_connections(&peer, MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES as usize).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(
            peer.connections.load(Ordering::Acquire),
            MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES as usize,
            "the same-session cap stops the fetch and nothing retries in a loop"
        );
        assert_eq!(
            deferred_front(&inner),
            Some((1, MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES)),
            "the descriptor recorded its own attempts and is held"
        );

        session.mark_dead();
    }

    /// Each retry waits for the backoff: consecutive accepts are spaced by at
    /// least the configured delay, not issued back to back.
    #[tokio::test]
    async fn deferred_image_retries_are_spaced_by_the_backoff() {
        let peer = spawn_dead_image_loopback().await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;
        let session = install_deferred_session(&inner).await;
        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());

        inner.defer_live_attachments(
            "acct",
            0,
            "127.0.0.1",
            STORED_ROW,
            vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            sink,
        );

        wait_for_connections(&peer, MAX_LIVE_ATTACHMENT_SAME_SESSION_FAILURES as usize).await;
        let accepts = peer
            .accepts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        assert!(accepts.len() >= 2, "at least two attempts were made");
        for pair in accepts.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(
                gap >= LIVE_ATTACHMENT_RETRY_BACKOFF.mul_f32(0.75),
                "attempts are spaced by the backoff, observed {gap:?}"
            );
        }
        session.mark_dead();
    }

    /// The distinct-session budget bounds the total: three attempts on the
    /// first session, three on the second, and the third session's first
    /// failure spends the budget. The descriptor is then abandoned.
    #[tokio::test]
    async fn a_deferred_image_is_bounded_by_the_distinct_session_budget() {
        let peer = spawn_dead_image_loopback().await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;

        let first = install_deferred_session(&inner).await;
        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        inner.defer_live_attachments(
            "acct",
            0,
            "127.0.0.1",
            STORED_ROW,
            vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            sink,
        );

        wait_for_connections(&peer, 3).await;
        wait_for_front(&inner, (1, 3)).await;
        first.mark_dead();

        let second = live_session_fixture("127.0.0.1").await;
        *second
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        inner.slot("acct").await.state.lock().await.session = Some(Arc::clone(&second));

        wait_for_connections(&peer, 6).await;
        wait_for_front(&inner, (2, 3)).await;
        second.mark_dead();

        let third = live_session_fixture("127.0.0.1").await;
        *third
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(AuthRecord {
            token_kcs: LOOPBACK_TOKEN_KCS,
            token: LOOPBACK_TOKEN.to_vec(),
        });
        inner.slot("acct").await.state.lock().await.session = Some(Arc::clone(&third));

        wait_for_backlog_empty(&inner).await;
        assert_eq!(
            peer.connections.load(Ordering::Acquire),
            7,
            "3 + 3 + the third session's first failure, then the descriptor is abandoned"
        );
        third.mark_dead();
    }

    /// Cancelling the pump stops further connections and leaves no detached
    /// retry behind.
    #[tokio::test]
    async fn a_cancelled_deferred_pump_stops_retrying() {
        let peer = spawn_dead_image_loopback().await;
        let inner = Arc::new(resolver_inner_with_ports(
            Duration::from_millis(50),
            peer.port,
            crate::offline_fetch::OFFLINE_SERVER_PORT,
        ));
        insert_stored_row(&inner).await;
        let session = install_deferred_session(&inner).await;
        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());

        inner.defer_live_attachments(
            "acct",
            0,
            "127.0.0.1",
            STORED_ROW,
            vec![(
                "fixture-key".encode_utf16().collect(),
                deferred_transfer(peer.port),
            )],
            sink,
        );
        wait_for_connections(&peer, 1).await;

        let cancel = inner
            .live_attachments
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get("acct")
            .and_then(|backlog| backlog.cancel.clone())
            .expect("the pump has a cancel handle");
        cancel.send(true).expect("cancel the pump");

        tokio::time::sleep(Duration::from_millis(600)).await;
        let after_cancel = peer.connections.load(Ordering::Acquire);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            peer.connections.load(Ordering::Acquire),
            after_cancel,
            "a cancelled pump opens no further connection"
        );
        session.mark_dead();
    }

    /// A descriptor that outlives its lifetime is dropped before it is ever
    /// attempted again.
    #[tokio::test]
    async fn a_deferred_image_expires_after_its_lifetime() {
        let inner = resolver_inner();
        let sink: Arc<dyn InboundSink> = Arc::new(RecordingSink::default());
        let queued_at = tokio::time::Instant::now()
            .checked_sub(LIVE_ATTACHMENT_DEFER_LIFETIME + Duration::from_secs(1))
            .expect("the test instant stays in range");
        {
            let mut map = inner
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let backlog = map.entry("acct".to_string()).or_default();
            backlog.items.push_back(DeferredLiveAttachment {
                queue_id: 999,
                message_id: STORED_ROW.to_string(),
                transfers: vec![(
                    "fixture-key".encode_utf16().collect(),
                    deferred_transfer(IMAGE_SERVER_PORT),
                )],
                sink,
                declared_bytes: LOOPBACK_IMAGE.len(),
                queued_at,
                generation: 0,
                host: "127.0.0.1".to_string(),
                sessions_tried: 0,
                same_session_failures: 0,
                last_session: None,
            });
            backlog.bytes = LOOPBACK_IMAGE.len();
        }

        assert!(
            inner.next_deferred("acct", 0, None).is_none(),
            "an expired descriptor is not selected"
        );
        assert_eq!(
            deferred_backlog_len(&inner),
            0,
            "the expired descriptor is dropped from the backlog"
        );
    }

    fn synthetic_visit_reply(account: &str, a6: u32) -> modern_rtx_legacy_protocol::VisitInfoReply {
        use modern_rtx_legacy_protocol::visit_info::VisitInfo;
        modern_rtx_legacy_protocol::VisitInfoReply {
            module: modern_rtx_legacy_protocol::VISIT_INFO_MODULE.to_string(),
            guid: modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID.to_string(),
            account: account.to_string(),
            a7: 1,
            a6,
            info: VisitInfo {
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
            },
        }
    }

    #[test]
    fn a_directory_reply_must_name_the_requesting_account() {
        let started = 1_700_000_000_i64;
        let ours = synthetic_visit_reply("alice", 1_700_000_001);
        assert_eq!(
            classify_directory_reply(&ours, "alice", started),
            DirectoryReplyMatch::Matched
        );

        let other_account = synthetic_visit_reply("bob", 1_700_000_001);
        assert_eq!(
            classify_directory_reply(&other_account, "alice", started),
            DirectoryReplyMatch::WrongAccount,
            "a reply that names another account never answers ours"
        );
    }

    #[test]
    fn a_directory_reply_older_than_the_window_is_stale() {
        let started = 1_700_000_000_i64;
        let current = synthetic_visit_reply(
            "alice",
            u32::try_from(started + 1).expect("fits in u32 seconds"),
        );
        assert_eq!(
            classify_directory_reply(&current, "alice", started),
            DirectoryReplyMatch::Matched
        );

        let tolerated = synthetic_visit_reply(
            "alice",
            u32::try_from(started - DIRECTORY_REPLY_MAX_AGE_SKEW_SECONDS).expect("skew boundary"),
        );
        assert_eq!(
            classify_directory_reply(&tolerated, "alice", started),
            DirectoryReplyMatch::Matched
        );

        let stale = synthetic_visit_reply(
            "alice",
            u32::try_from(started - DIRECTORY_REPLY_MAX_AGE_SKEW_SECONDS - 1)
                .expect("just past the skew"),
        );
        assert_eq!(
            classify_directory_reply(&stale, "alice", started),
            DirectoryReplyMatch::StaleA6,
            "a reply from an earlier attempt is refused"
        );
    }

    #[test]
    fn a_reply_for_another_module_is_not_a_visit_info_reply() {
        use modern_rtx_legacy_protocol::visit_info::VisitInfoReply;
        fn units(text: &str) -> Vec<u8> {
            text.encode_utf16().flat_map(u16::to_le_bytes).collect()
        }
        fn push_u8_counted(body: &mut Vec<u8>, text: &str) {
            let bytes = units(text);
            body.push(u8::try_from(bytes.len() + 2).expect("fits"));
            body.extend_from_slice(&bytes);
            body.extend_from_slice(&[0, 0]);
        }
        fn push_u16_counted(body: &mut Vec<u8>, text: &str) {
            let bytes = units(text);
            let count = u16::try_from(bytes.len() + 2).expect("fits");
            body.extend_from_slice(&count.to_be_bytes());
            body.extend_from_slice(&bytes);
            body.extend_from_slice(&[0, 0]);
        }
        let body = |module: &str, guid: &str, command: &str| -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&1_u16.to_be_bytes());
            body.extend_from_slice(&[0; 4]);
            body.extend_from_slice(&[0; 2]);
            body.extend_from_slice(&1_u32.to_be_bytes());
            body.extend_from_slice(&1_700_000_000_u32.to_be_bytes());
            push_u8_counted(&mut body, module);
            push_u16_counted(&mut body, module);
            push_u8_counted(&mut body, guid);
            push_u16_counted(&mut body, "alice");
            body.extend_from_slice(&[0x01, 0x01]);
            let document = format!(
                "<RTXCData>\
                 <Item Key=\"Command\" Type=\"String\">{command}</Item>\
                 <Item Key=\"Result\" Type=\"Long\">0</Item>\
                 <Item Key=\"OrgVersion\" Type=\"String\">0000000000000001</Item>\
                 <Item Key=\"InfoSvrIP\" Type=\"String\">192.0.2.10</Item>\
                 <Item Key=\"InfoSvrPort\" Type=\"Long\">8010</Item>\
                 <Item Key=\"OrgFileDir\" Type=\"String\">a</Item>\
                 <Item Key=\"OrgFileName\" Type=\"String\">b</Item>\
                 <Item Key=\"UserListFileDir\" Type=\"String\">c</Item>\
                 <Item Key=\"UserListFileName\" Type=\"String\">d</Item>\
                 <Item Key=\"UserListVersion\" Type=\"String\">1</Item>\
                 <Item Key=\"RootUserVersion\" Type=\"String\">1</Item>\
                 </RTXCData>"
            );
            let bytes = units(&document);
            let count = u16::try_from(bytes.len() + 2).expect("fits");
            body.extend_from_slice(&count.to_be_bytes());
            body.extend_from_slice(&bytes);
            body.extend_from_slice(&[0, 0]);
            body
        };
        let check = |bytes: &[u8]| -> Result<VisitInfoReply, _> {
            modern_rtx_legacy_protocol::parse_visit_info_reply(bytes)
        };

        assert!(
            check(&body(
                modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
                modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID,
                modern_rtx_legacy_protocol::VISIT_INFO_COMMAND,
            ))
            .is_ok()
        );
        assert!(
            check(&body(
                "Tencent.RTX.OtherModule",
                modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID,
                modern_rtx_legacy_protocol::VISIT_INFO_COMMAND,
            ))
            .is_err()
        );
        assert!(
            check(&body(
                modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
                "{00000000-0000-0000-0000-000000000000}",
                modern_rtx_legacy_protocol::VISIT_INFO_COMMAND,
            ))
            .is_err()
        );
        assert!(
            check(&body(
                modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
                modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID,
                "GET_DEPT_VER",
            ))
            .is_err()
        );
    }

    #[test]
    fn the_wait_tally_keeps_parse_failures_distinguishable() {
        let mut tally = VisitInfoWaitTally::default();
        tally.record_frame(100);
        tally.record_parse_failure(VisitInfoError::WrongModule);
        tally.record_parse_failure(VisitInfoError::WrongModuleGuid);
        tally.record_parse_failure(VisitInfoError::Refused);
        tally.record_parse_failure(VisitInfoError::WrongCommand);
        tally.record_parse_failure(VisitInfoError::Missing("InfoSvrPort"));
        tally.record_parse_failure(VisitInfoError::Malformed);
        tally.record_parse_failure(VisitInfoError::Encoding);
        assert_eq!(tally.frames, 1);
        assert_eq!(tally.bytes, 100);
        assert_eq!(tally.parse_wrong_module, 1);
        assert_eq!(tally.parse_wrong_guid, 1);
        assert_eq!(tally.parse_wrong_command, 1);
        assert_eq!(tally.parse_refused, 1);
        assert_eq!(tally.parse_document, 1);
        assert_eq!(tally.parse_malformed, 2);
        tally.record_skew(1_700_000_500, 1_700_000_000);
        assert_eq!(tally.skew_seconds, Some(500));
        tally.record_skew(1, 1_700_000_000);
        assert_eq!(tally.skew_seconds, Some(-86_400));
    }
}
