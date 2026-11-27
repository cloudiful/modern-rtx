//! Dev-only loopback text session over the real legacy codecs.
//!
//! This module exists only under the `dev-mock` feature. It gives the mock a
//! real, in-process stand-in for the port-8000 legacy session:
//!
//! * the client half is the gateway's own [`Client`](modern_rtx_legacy_server::Client)
//!   LOGIN state machine plus [`FramedTcp`] and the production chat/protection
//!   builders, exactly the codecs the live gateway uses;
//! * the server half is an ephemeral `127.0.0.1:0` listener that drives the
//!   legacy [`Session`](modern_rtx_legacy_server::Session) handshake manually and
//!   then answers `0x0805`, `0x0803` and `0x0c00` frames and pushes `0x0c01`
//!   chat frames back.
//!
//! Nothing here emulates a real RTX server. The credentials are random bytes
//! generated in memory, the peer is loopback-only, and the inbound message is
//! an echo the peer composes, so a `Received` row is evidence that this
//! process's own loopback exchange ran, never that a real RTX peer was reached.
//! Nothing is persisted and no secret is logged.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc as StdArc, Mutex as StdMutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinHandle};

use modern_rtx_legacy_protocol::attachment::{AttachmentKind, MAX_FILE_BYTES, validate_basename};
use modern_rtx_legacy_protocol::attachment_transfer::{
    AttachmentTransferMetadata, extract_attachments,
};
use modern_rtx_legacy_protocol::c00_reply::{
    C00ReplyBody, C00ReplyLimits, MAX_REPLY_FRAME_TOTAL, MAX_REPLY_PLAINTEXT_BYTES,
    REPLY_C00_COMMAND, parse_c00_reply_status,
};
use modern_rtx_legacy_protocol::chat_message::{
    ChatMessageError, ChatMessageInput, LoginModeQueryInput, OutboundFile, OutboundImage,
    SessionUpdateInput, build_chat_message_body, build_chat_message_frame,
    build_login_mode_query_body, build_login_mode_query_frame, build_session_update_body,
    build_session_update_frame,
};
use modern_rtx_legacy_protocol::credential::{CredentialDigests, Digest16};
use modern_rtx_legacy_protocol::frame::{Frame, FrameError, FrameHeader, decode, encode};
use modern_rtx_legacy_protocol::image_fragment::ImageFragmentLimits;
use modern_rtx_legacy_protocol::image_upload::MAX_UPLOAD_STRING_UNITS;
use modern_rtx_legacy_protocol::info_server::auth_record::{
    AUTH_RECORD_COMMAND, AuthRecord, build_auth_record_request_frame_from_plaintext,
    decrypt_auth_record,
};
use modern_rtx_legacy_protocol::info_server::symmetry::encrypt2;
use modern_rtx_legacy_protocol::message_c00::{MESSAGE_C00_COMMAND, MessageC00Header};
use modern_rtx_legacy_protocol::protection::{
    ProtectionLevel, envelope_len, protect_level, unprotect_level,
};
use modern_rtx_legacy_protocol::receive_c01::MESSAGE_C01_COMMAND;
use modern_rtx_legacy_protocol::receive_chat::{
    InboundChatBody, InboundChatLimits, MAX_INBOUND_PLAINTEXT_BYTES, ReceiveChatError,
    parse_chat_items, parse_inbound_chat_body, parse_inbound_chat_frame, parse_inner_message,
};
use modern_rtx_legacy_protocol::tea::Key16;
use modern_rtx_legacy_protocol::{FrameStream, StreamError};
use modern_rtx_legacy_server::client::{Client, ClientOutcome, LOGIN_SEQUENCE};
use modern_rtx_legacy_server::enrollment::EnrollmentStore;
use modern_rtx_legacy_server::session::{
    ByteSource, ByteSourceError, MessageKey, Session, SessionConfig, SessionOutcome,
};
use modern_rtx_legacy_transport::{FramedReader, FramedTcp, FramedWriter, TransportConfig};
use modern_rtx_protocol::GatewayOutcome;

use crate::attachment_fetch::{
    AttachmentFetchError, AttachmentFetchParams, fetch_attachment, fetch_image,
};
use crate::attachment_send::{
    AttachmentSendError, AttachmentSendParams, MAX_IPV4_ADDRESS_TEXT_UNITS, SentAttachment,
    max_upload_sent_bytes, max_upload_sent_frames, send_attachment,
};
use crate::dev_directory::synthetic_peer_exists;
use crate::dev_files::{
    AttachmentFaultQueue, DevAttachmentFault, DevFileService, Shared as FileShared, UploadGrant,
};
use crate::gateway::{
    HEARTBEAT_COMMAND, InboundMessage, InboundMessageId, InboundSink, MAX_OUTBOUND_IMAGE_BYTES,
    descriptor_fsip, descriptor_fsp,
};
use crate::store::Store;

/// The class every chat frame carries.
const CHAT_CLASS: &str = "Tencent.RTX.IM";

/// The `a7` of a chat frame; the prelude frames use `1`.
const CHAT_A7: u32 = 0;
/// The `a7` of the session-update and login-mode preludes.
const PRELUDE_A7: u32 = 1;

/// The outbound header shape every observed legacy client frame uses.
const OUTBOUND_BYTE0: u8 = 0x02;
const OUTBOUND_BYTE3: u8 = 0x01;
const OUTBOUND_BYTE4: u8 = 0x01;

/// Fixed frame cap accepted by both halves of the loopback session.
const MAX_FRAME_TOTAL: usize = 8192;

/// Bytes read from the peer in one syscall.
const READ_SCRATCH: usize = 4096;

/// Deadline for one LOGIN handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Idle deadline for the synthetic peer connection.
const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Deadline for one outbound text exchange.
const SEND_TIMEOUT: Duration = Duration::from_secs(4);
/// Deadline for the post-login `0x0803` exchange.
const AUTH_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a session teardown waits for its actor to finish.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// Command queue depth of one account actor.
const COMMAND_CAPACITY: usize = 8;
/// How many inbound frames may wait for the actor.
const FRAME_CAPACITY: usize = 16;

/// The default heartbeat cadence of a synthetic session.
pub const DEV_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Deadline for an upload plus chat exchange to a directory peer.
const ATTACHMENT_SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Fragment payload accepted by the dev download path.
const DEV_FRAGMENT_PAYLOAD_BYTES: usize = 4096;

/// Inbound messages whose attachment announcement was already published.
const MAX_ANNOUNCED_ATTACHMENTS: usize = 256;

/// One outbound attachment handed to a loopback text send.
///
/// The bytes are cloned into the command so the caller's request buffer can be
/// dropped; they are uploaded through the real 8003 driver before the chat
/// frame is written.
pub struct DevOutboundAttachment {
    /// Whether the message carries an image or an ordinary file.
    pub kind: AttachmentKind,
    /// Display name used by both the upload and the descriptor.
    pub file_name: String,
    /// Attachment bytes.
    pub bytes: Vec<u8>,
}

/// A per-account, one-shot simulation of a legacy send failure.
///
/// A fault is consumed only by a send that actually reaches the loopback peer,
/// so a native in-memory delivery can never spend it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevTextFault {
    /// The peer answers the chat frame with the `0x02` refused status.
    RefusedReceipt,
    /// The peer accepts the preludes but never answers the chat frame.
    ReplyTimeout,
    /// The peer drops the connection when the chat frame arrives.
    ForcedClose,
}

impl DevTextFault {
    /// Parses the fault name used by the dev control route.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "refused_receipt" => Some(Self::RefusedReceipt),
            "reply_timeout" => Some(Self::ReplyTimeout),
            "forced_close" => Some(Self::ForcedClose),
            _ => None,
        }
    }

    /// The name the dev control route echoes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RefusedReceipt => "refused_receipt",
            Self::ReplyTimeout => "reply_timeout",
            Self::ForcedClose => "forced_close",
        }
    }
}

/// Safe counters describing what the dev text sessions actually did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DevTextSnapshot {
    /// Loopback connections that completed the LOGIN handshake.
    pub authenticated: u64,
    /// Chat exchanges that produced a correlated accepted receipt.
    pub accepted: u64,
    /// Chat exchanges that produced a correlated refused receipt.
    pub refused: u64,
    /// Chat exchanges where no receipt arrived before the deadline.
    pub timeouts: u64,
    /// Chat exchanges where the connection ended mid-send.
    pub connection_lost: u64,
    /// Inbound `0x0c01` frames the client parsed and handed to the sink.
    pub inbound_delivered: u64,
    /// `0x0803` records the client actually exchanged and parsed.
    pub auth_records: u64,
    /// Heartbeat replies the peer sent.
    pub heartbeats: u64,
    /// Attachments uploaded by the real 8003 driver before a chat frame.
    pub attachments_uploaded: u64,
    /// Attachment uploads the synthetic file service refused or dropped.
    pub attachment_upload_failures: u64,
    /// Inbound descriptors downloaded and stored through the real driver.
    pub attachments_downloaded: u64,
    /// Inbound descriptor transfers that did not store bytes.
    pub attachment_download_failures: u64,
}

#[derive(Default)]
struct Counters {
    authenticated: AtomicU64,
    accepted: AtomicU64,
    refused: AtomicU64,
    timeouts: AtomicU64,
    connection_lost: AtomicU64,
    inbound_delivered: AtomicU64,
    auth_records: AtomicU64,
    heartbeats: AtomicU64,
    attachments_uploaded: AtomicU64,
    attachment_upload_failures: AtomicU64,
    attachments_downloaded: AtomicU64,
    attachment_download_failures: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> DevTextSnapshot {
        DevTextSnapshot {
            authenticated: self.authenticated.load(Ordering::Acquire),
            accepted: self.accepted.load(Ordering::Acquire),
            refused: self.refused.load(Ordering::Acquire),
            timeouts: self.timeouts.load(Ordering::Acquire),
            connection_lost: self.connection_lost.load(Ordering::Acquire),
            inbound_delivered: self.inbound_delivered.load(Ordering::Acquire),
            auth_records: self.auth_records.load(Ordering::Acquire),
            heartbeats: self.heartbeats.load(Ordering::Acquire),
            attachments_uploaded: self.attachments_uploaded.load(Ordering::Acquire),
            attachment_upload_failures: self.attachment_upload_failures.load(Ordering::Acquire),
            attachments_downloaded: self.attachments_downloaded.load(Ordering::Acquire),
            attachment_download_failures: self.attachment_download_failures.load(Ordering::Acquire),
        }
    }
}

/// The in-memory auth record a real `0x0803` exchange produced.
///
/// It never came from a capture or a hardcoded constant: both halves derived it
/// from the loopback session's negotiated key. It is intentionally not
/// `Debug`/`Display`.
pub struct DevAuthMaterial {
    /// The opaque token bytes.
    pub token: Vec<u8>,
    /// The 16-byte `TokenKcs` key-check value.
    pub token_kcs: [u8; 16],
}

struct Inner {
    members: StdArc<AtomicUsize>,
    sink: StdMutex<Option<StdArc<dyn InboundSink>>>,
    store: StdMutex<Option<StdArc<dyn Store>>>,
    faults: StdMutex<HashMap<String, DevTextFault>>,
    attachment_faults: StdArc<AttachmentFaultQueue>,
    auth: StdMutex<HashMap<String, AuthRecord>>,
    credentials: StdMutex<HashMap<String, (CredentialDigests, u32)>>,
    accounts: StdMutex<HashMap<String, SessionHandle>>,
    heartbeat: Duration,
    counters: Counters,
}

/// The dev-only loopback text service.
///
/// One actor per signed-in synthetic account owns the client connection, the
/// peer task and every socket they use. A command is delivered over a bounded
/// channel, so no caller ever touches the socket directly.
#[derive(Clone)]
pub struct DevTextService {
    inner: StdArc<Inner>,
}

/// The outcome of establishing a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevSignInOutcome {
    /// The LOGIN handshake completed and a live loopback session is held.
    Connected,
    /// The loopback connection or handshake failed.
    Unreachable,
}

impl DevTextService {
    /// Creates an empty service with an explicit synthetic member count.
    pub fn new(members: StdArc<AtomicUsize>, heartbeat: Duration) -> Self {
        Self {
            inner: StdArc::new(Inner {
                members,
                sink: StdMutex::new(None),
                store: StdMutex::new(None),
                faults: StdMutex::new(HashMap::new()),
                attachment_faults: StdArc::new(AttachmentFaultQueue::default()),
                auth: StdMutex::new(HashMap::new()),
                credentials: StdMutex::new(HashMap::new()),
                accounts: StdMutex::new(HashMap::new()),
                heartbeat,
                counters: Counters::default(),
            }),
        }
    }

    /// Attaches the sink inbound chat frames are handed to.
    pub fn attach_sink(&self, sink: StdArc<dyn InboundSink>) {
        *self
            .inner
            .sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sink);
    }

    /// Attaches the store inbound attachment bytes are persisted through.
    pub fn attach_store(&self, store: StdArc<dyn Store>) {
        *self
            .inner
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(store);
    }

    /// Queues the one-shot file fault the next relevant transfer consumes.
    pub fn set_attachment_fault(&self, account: &str, fault: Option<DevAttachmentFault>) {
        self.inner.attachment_faults.set(account, fault);
    }

    /// The file fault currently queued for `account`.
    pub fn attachment_fault(&self, account: &str) -> Option<DevAttachmentFault> {
        self.inner.attachment_faults.get(account)
    }

    /// Sets the one-shot fault the next text send consumes, or clears it.
    pub fn set_fault(&self, account: &str, fault: Option<DevTextFault>) {
        let mut faults = self
            .inner
            .faults
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match fault {
            Some(fault) => {
                faults.insert(account.to_string(), fault);
            }
            None => {
                faults.remove(account);
            }
        }
    }

    /// The fault currently queued for `account`.
    pub fn fault(&self, account: &str) -> Option<DevTextFault> {
        self.inner
            .faults
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account)
            .copied()
    }

    /// The in-memory auth record a real `0x0803` exchange stored.
    pub fn auth_material(&self, account: &str) -> Option<DevAuthMaterial> {
        self.inner
            .auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account)
            .map(|record| DevAuthMaterial {
                token: record.token.clone(),
                token_kcs: record.token_kcs,
            })
    }

    /// The safe counters of this service.
    pub fn snapshot(&self) -> DevTextSnapshot {
        self.inner.counters.snapshot()
    }

    /// Whether `account` currently holds a live loopback text session.
    pub fn is_connected(&self, account: &str) -> bool {
        self.inner
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account)
            .is_some_and(|handle| handle.alive.load(Ordering::Acquire))
    }

    /// Establishes the account's loopback text session and completes LOGIN.
    pub async fn sign_in(&self, account: &str) -> DevSignInOutcome {
        if self.is_connected(account) {
            return DevSignInOutcome::Connected;
        }
        self.teardown(account).await;

        let (credential, opaque) = self.credentials_for(account);
        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CAPACITY);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let alive = StdArc::new(AtomicBool::new(true));
        let inner = StdArc::clone(&self.inner);
        let account_owned = account.to_string();
        let alive_task = StdArc::clone(&alive);
        let task = tokio::spawn(async move {
            run_actor(
                account_owned,
                credential,
                opaque,
                inner,
                cmd_rx,
                cancel_rx,
                ready_tx,
                alive_task,
            )
            .await;
        });

        let ready = tokio::time::timeout(
            HANDSHAKE_TIMEOUT + AUTH_TIMEOUT + Duration::from_secs(1),
            ready_rx,
        )
        .await;
        if !matches!(ready, Ok(Ok(true))) {
            alive.store(false, Ordering::Release);
            let _ = cancel_tx.send(true);
            task.abort();
            return DevSignInOutcome::Unreachable;
        }
        let handle = SessionHandle {
            cmd: cmd_tx,
            cancel: cancel_tx,
            alive,
            task,
        };
        self.inner
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(account.to_string(), handle);
        DevSignInOutcome::Connected
    }

    /// Sends one text message to a synthetic directory peer.
    pub async fn send(&self, account: &str, recipient: &str, text: &str) -> GatewayOutcome {
        self.send_with_attachment(account, recipient, text, None)
            .await
    }

    /// Sends one text message, optionally uploading an attachment first.
    ///
    /// The upload runs the real port-8003 driver against this session's
    /// loopback file service before the first chat frame is built. An upload
    /// that does not complete returns `ImageUploadFailed`/`FileUploadFailed`;
    /// no chat frame is written and nothing is claimed as accepted.
    pub async fn send_with_attachment(
        &self,
        account: &str,
        recipient: &str,
        text: &str,
        attachment: Option<DevOutboundAttachment>,
    ) -> GatewayOutcome {
        let Some((cmd, alive)) = self.account_channel(account) else {
            return GatewayOutcome::Unavailable;
        };
        if !alive.load(Ordering::Acquire) {
            return GatewayOutcome::Unavailable;
        }
        let fault = self
            .inner
            .faults
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(account);
        let reply_timeout = if attachment.is_some() {
            ATTACHMENT_SEND_TIMEOUT
        } else {
            SEND_TIMEOUT + Duration::from_secs(1)
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        let command = Command::Send {
            recipient: recipient.to_string(),
            text: text.to_string(),
            attachment,
            fault,
            reply: reply_tx,
        };
        if tokio::time::timeout(reply_timeout, cmd.send(command))
            .await
            .is_err()
        {
            return GatewayOutcome::ReplyTimeout;
        }
        match tokio::time::timeout(reply_timeout, reply_rx).await {
            Ok(Ok(outcome)) => outcome,
            _ => GatewayOutcome::ReplyTimeout,
        }
    }

    /// Stops the account's session and closes every socket it owned.
    pub async fn disconnect(&self, account: &str) {
        self.inner
            .auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(account);
        self.teardown(account).await;
    }

    fn account_channel(
        &self,
        account: &str,
    ) -> Option<(mpsc::Sender<Command>, StdArc<AtomicBool>)> {
        self.inner
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account)
            .map(|handle| (handle.cmd.clone(), StdArc::clone(&handle.alive)))
    }

    fn credentials_for(&self, account: &str) -> (CredentialDigests, u32) {
        let mut credentials = self
            .inner
            .credentials
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = credentials.get(account) {
            return *existing;
        }
        let mut primary = [0_u8; 16];
        let mut secondary = [0_u8; 16];
        let mut opaque = [0_u8; 4];
        let mut source = CryptoByteSource;
        let _ = source.fill(&mut primary);
        let _ = source.fill(&mut secondary);
        let _ = source.fill(&mut opaque);
        let opaque_dword = u32::from_be_bytes(opaque) | 1;
        let credential = CredentialDigests::from_digests(
            Digest16::from_bytes(primary),
            Digest16::from_bytes(secondary),
        );
        credentials.insert(account.to_string(), (credential, opaque_dword));
        (credential, opaque_dword)
    }

    async fn teardown(&self, account: &str) {
        let handle = self
            .inner
            .accounts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(account);
        let Some(mut handle) = handle else { return };
        handle.alive.store(false, Ordering::Release);
        let _ = handle.cancel.send(true);
        let _ = tokio::time::timeout(STOP_TIMEOUT, &mut handle.task).await;
        handle.task.abort();
    }
}

struct SessionHandle {
    cmd: mpsc::Sender<Command>,
    cancel: watch::Sender<bool>,
    alive: StdArc<AtomicBool>,
    task: JoinHandle<()>,
}

enum Command {
    Send {
        recipient: String,
        text: String,
        attachment: Option<DevOutboundAttachment>,
        fault: Option<DevTextFault>,
        reply: oneshot::Sender<GatewayOutcome>,
    },
}

/// Injects CSPRNG bytes into a state machine that asks for them.
///
/// `uuid::Uuid::new_v4` is backed by the operating system's CSPRNG; its 122
/// random bits per call are more than enough for a synthetic in-process session,
/// and this type is never used for a real credential.
struct CryptoByteSource;

impl ByteSource for CryptoByteSource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), ByteSourceError> {
        for chunk in out.chunks_mut(16) {
            let bytes = uuid::Uuid::new_v4().into_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_actor(
    account: String,
    credential: CredentialDigests,
    opaque: u32,
    inner: StdArc<Inner>,
    mut cmd_rx: mpsc::Receiver<Command>,
    mut cancel: watch::Receiver<bool>,
    ready: oneshot::Sender<bool>,
    alive: StdArc<AtomicBool>,
) {
    let Some(mut runtime) = establish(&account, credential, opaque, &inner).await else {
        let _ = ready.send(false);
        alive.store(false, Ordering::Release);
        return;
    };

    runtime.request_auth().await;
    let _ = ready.send(true);
    let mut heartbeat = tokio::time::interval(inner.heartbeat);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;

    loop {
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    break;
                }
            }
            command = cmd_rx.recv() => {
                let Some(command) = command else { break };
                let Command::Send { recipient, text, attachment, fault, reply } = command;
                let outcome = runtime
                    .send_message(&recipient, &text, attachment, fault)
                    .await;
                let _ = reply.send(outcome);
                if !runtime.alive {
                    break;
                }
            }
            frame = runtime.frames.recv() => {
                match frame {
                    Some(bytes) => {
                        runtime.handle_frame(&bytes, None).await;
                    }
                    None => {
                        runtime.alive = false;
                        break;
                    }
                }
            }
            _ = heartbeat.tick() => {
                runtime.send_heartbeat().await;
            }
        }
    }

    runtime.alive = false;
    alive.store(false, Ordering::Release);
}

struct Runtime {
    account: String,
    frames: mpsc::Receiver<Vec<u8>>,
    writer: FramedWriter,
    key: MessageKey,
    opaque: u32,
    next_sequence: u16,
    next_fseq: u32,
    session_guid: Vec<u16>,
    fault_slot: StdArc<StdMutex<Option<DevTextFault>>>,
    file: DevFileService,
    announced: AnnounceOnce,
    inner: StdArc<Inner>,
    #[allow(dead_code)]
    peer: AbortOnDrop,
    #[allow(dead_code)]
    reader_task: AbortOnDrop,
    alive: bool,
}

impl Runtime {
    async fn send_message(
        &mut self,
        recipient: &str,
        text: &str,
        attachment: Option<DevOutboundAttachment>,
        fault: Option<DevTextFault>,
    ) -> GatewayOutcome {
        if !self.alive {
            return GatewayOutcome::Unavailable;
        }
        let own: Vec<u16> = self.account.encode_utf16().collect();
        let peer: Vec<u16> = recipient.encode_utf16().collect();
        let text_units: Vec<u16> = text.encode_utf16().collect();
        let unix_seconds = unix_seconds();
        let create_date: Vec<u16> = format_create_date(unix_seconds).encode_utf16().collect();
        let opaque_bytes = [1_u8];
        let font: Vec<u16> = "Tahoma".encode_utf16().collect();
        let message_id = uuid::Uuid::new_v4().into_bytes();
        let mut upload_grant: Option<UploadGrant> = None;

        let descriptor_data = match attachment {
            Some(attachment) => {
                let (sent, grant) = match self.upload(&attachment).await {
                    Ok((sent, grant)) => (sent, grant),
                    Err(error) => {
                        tracing::debug!(
                            stage = error.stage(),
                            "dev mock attachment upload did not complete"
                        );
                        self.inner
                            .counters
                            .attachment_upload_failures
                            .fetch_add(1, Ordering::AcqRel);
                        return upload_failure(attachment.kind);
                    }
                };
                upload_grant = Some(grant);
                self.inner
                    .counters
                    .attachments_uploaded
                    .fetch_add(1, Ordering::AcqRel);
                let fseq = self.next_fseq.max(1);
                self.next_fseq = self.next_fseq.wrapping_add(1).max(1);
                Some(DescriptorData {
                    kind: attachment.kind,
                    file_name: attachment.file_name.encode_utf16().collect(),
                    file_size: sent.byte_len,
                    fseq,
                    fid: sent.fid.clone(),
                    key: sent.file_key.clone(),
                    fsip: descriptor_fsip(sent.server).unwrap_or(0),
                    fsp: descriptor_fsp(sent.server.port()),
                    fs_domain: sent.server.ip().to_string().encode_utf16().collect(),
                })
            }
            None => None,
        };
        let image_descriptor = descriptor_data
            .as_ref()
            .filter(|data| data.kind.is_image())
            .map(DescriptorData::as_image);
        let file_descriptor = descriptor_data
            .as_ref()
            .filter(|data| data.kind.is_file())
            .map(DescriptorData::as_file);

        let base = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(3);
        let header = |sequence: u16| MessageC00Header {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            sequence,
            client_dword_5ebc: self.opaque,
        };
        let session_input = SessionUpdateInput {
            own_account: &own,
            peer_account: &peer,
            session_guid: &self.session_guid,
            create_date: &create_date,
            unix_seconds,
            opaque_recipient_bytes: &opaque_bytes,
        };
        let login_input = LoginModeQueryInput {
            own_account: &own,
            peer_account: &peer,
            session_guid: &self.session_guid,
            unix_seconds,
            opaque_recipient_bytes: &opaque_bytes,
        };
        let chat_input = ChatMessageInput {
            own_account: &own,
            peer_account: &peer,
            text: &text_units,
            title: &text_units,
            session_guid: &self.session_guid,
            font_name: &font,
            im_message_id: &message_id,
            opaque_recipient_bytes: &opaque_bytes,
            unix_seconds,
            value_a7: CHAT_A7,
            image: image_descriptor,
            file: file_descriptor,
        };

        let frames = (|| -> Result<Vec<Vec<u8>>, ChatMessageError> {
            let session_body = build_session_update_body(&session_input)?;
            let login_body = build_login_mode_query_body(&login_input)?;
            let chat_body = build_chat_message_body(&chat_input)?;
            Ok(vec![
                build_session_update_frame(
                    &header(base),
                    &session_input,
                    &self.key,
                    &entropy_for(session_body.len())?,
                )?,
                build_login_mode_query_frame(
                    &header(base.wrapping_add(1)),
                    &login_input,
                    &self.key,
                    &entropy_for(login_body.len())?,
                )?,
                build_chat_message_frame(
                    &header(base.wrapping_add(2)),
                    &chat_input,
                    &self.key,
                    &entropy_for(chat_body.len())?,
                )?,
            ])
        })();
        let frames = match frames {
            Ok(frames) => frames,
            Err(_) => return GatewayOutcome::NotEncodable,
        };

        *self
            .fault_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = fault;

        for frame in &frames {
            if self.writer.send_frame(frame).await.is_err() {
                self.alive = false;
                self.inner
                    .counters
                    .connection_lost
                    .fetch_add(1, Ordering::AcqRel);
                return GatewayOutcome::ConnectionLost;
            }
        }

        let sequences = [base, base.wrapping_add(1), base.wrapping_add(2)];
        let mut replies: [Option<GatewayReply>; 3] = [None, None, None];
        let deadline = tokio::time::Instant::now() + SEND_TIMEOUT;
        loop {
            if replies.iter().all(Option::is_some) {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.frames.recv()).await {
                Ok(Some(bytes)) => {
                    self.handle_frame(&bytes, Some((&sequences, &mut replies)))
                        .await;
                }
                Ok(None) => {
                    self.alive = false;
                    self.inner
                        .counters
                        .connection_lost
                        .fetch_add(1, Ordering::AcqRel);
                    return GatewayOutcome::ConnectionLost;
                }
                // The caller's own deadline elapsed, not the peer: the socket
                // is still open, so this is a reply timeout, not a lost link.
                Err(_) => break,
            }
        }

        // A fault the peer never saw must not leak into a later send.
        *self
            .fault_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;

        let prelude_refused = matches!(replies[0], Some(GatewayReply::Refused))
            || matches!(replies[1], Some(GatewayReply::Refused));
        if prelude_refused {
            return GatewayOutcome::PreludeRefused;
        }
        match replies[2] {
            Some(GatewayReply::Accepted) => {
                if let Some(grant) = upload_grant.as_mut() {
                    grant.retain();
                }
                self.inner.counters.accepted.fetch_add(1, Ordering::AcqRel);
                GatewayOutcome::Accepted
            }
            Some(GatewayReply::Refused) => {
                self.inner.counters.refused.fetch_add(1, Ordering::AcqRel);
                GatewayOutcome::Refused
            }
            Some(GatewayReply::Unreadable) => GatewayOutcome::UnrecognisedReply,
            None => {
                self.inner.counters.timeouts.fetch_add(1, Ordering::AcqRel);
                GatewayOutcome::ReplyTimeout
            }
        }
    }

    /// Runs the real 8003 upload driver against this session's loopback file
    /// service.
    async fn upload(
        &self,
        attachment: &DevOutboundAttachment,
    ) -> Result<(SentAttachment, UploadGrant), AttachmentSendError> {
        let Some((token, token_kcs)) = self
            .inner
            .auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&self.account)
            .map(|record| (record.token.clone(), record.token_kcs))
        else {
            return Err(AttachmentSendError::NoAuthRecord);
        };
        let max_bytes = if attachment.kind.is_image() {
            MAX_OUTBOUND_IMAGE_BYTES
        } else {
            MAX_FILE_BYTES
        };
        if attachment.bytes.is_empty() || attachment.bytes.len() > max_bytes {
            return Err(AttachmentSendError::InvalidSize);
        }
        let file_name: Vec<u16> = attachment.file_name.encode_utf16().collect();
        if file_name.is_empty()
            || file_name.len() > MAX_UPLOAD_STRING_UNITS
            || file_name.contains(&0)
        {
            return Err(AttachmentSendError::InvalidSize);
        }
        let Some(max_sent_bytes) = max_upload_sent_bytes(
            token.len(),
            attachment.bytes.len(),
            file_name.len(),
            0,
            MAX_IPV4_ADDRESS_TEXT_UNITS,
        ) else {
            return Err(AttachmentSendError::InvalidSize);
        };
        let Some(max_sent_frames) = max_upload_sent_frames(attachment.bytes.len()) else {
            return Err(AttachmentSendError::InvalidSize);
        };
        let params = AttachmentSendParams {
            addresses: vec![self.file.address()],
            token,
            token_kcs,
            challenge_x: self.opaque,
            challenge_prefix: random_prefix(),
            apply_prefix: random_prefix(),
            finish_prefix: random_prefix(),
            receiver_count: 1,
            file_name,
            owner_text: Vec::new(),
            bytes: attachment.bytes.clone(),
            transport: upload_transport(max_sent_bytes, max_sent_frames),
        };
        let sent = send_attachment(params).await?;
        let grant = self.file.hold_upload(&sent.fid);
        Ok((sent, grant))
    }

    async fn request_auth(&mut self) {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let header = FrameHeader {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            type_word: AUTH_RECORD_COMMAND,
            sequence,
            opaque: self.opaque,
        };
        let Ok(frame) = build_auth_record_request_frame_from_plaintext(
            &header,
            &[],
            &self.key,
            &entropy_for(0).unwrap_or_default(),
        ) else {
            return;
        };
        if self.writer.send_frame(&frame).await.is_err() {
            return;
        }
        let deadline = tokio::time::Instant::now() + AUTH_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            match tokio::time::timeout(remaining, self.frames.recv()).await {
                Ok(Some(bytes)) => {
                    let Ok(decoded) = decode(&bytes, MAX_FRAME_TOTAL as u16) else {
                        continue;
                    };
                    if decoded.header.type_word != AUTH_RECORD_COMMAND
                        || decoded.header.sequence != sequence
                    {
                        self.handle_frame(&bytes, None).await;
                        continue;
                    }
                    let Ok(record) = decrypt_auth_record(decoded.body, &self.key) else {
                        return;
                    };
                    self.inner
                        .auth
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .insert(self.account.clone(), record);
                    self.inner
                        .counters
                        .auth_records
                        .fetch_add(1, Ordering::AcqRel);
                    return;
                }
                Ok(None) => {
                    self.alive = false;
                    return;
                }
                Err(_) => return,
            }
        }
    }

    async fn send_heartbeat(&mut self) {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let Ok(body) = protect_level(
            ProtectionLevel::Level2,
            &[],
            &self.key,
            &entropy_for(0).unwrap_or_default(),
        ) else {
            return;
        };
        let Ok(frame) = encode(
            &FrameHeader {
                byte0: OUTBOUND_BYTE0,
                byte3: OUTBOUND_BYTE3,
                byte4: OUTBOUND_BYTE4,
                type_word: HEARTBEAT_COMMAND,
                sequence,
                opaque: self.opaque,
            },
            &body,
        ) else {
            return;
        };
        if self.writer.send_frame(&frame).await.is_err() {
            self.alive = false;
        }
    }

    async fn handle_frame(
        &mut self,
        bytes: &[u8],
        mut pending: Option<(&[u16; 3], &mut [Option<GatewayReply>; 3])>,
    ) {
        let Ok(frame) = decode(bytes, MAX_FRAME_TOTAL as u16) else {
            return;
        };
        match frame.header.type_word {
            MESSAGE_C00_COMMAND => {
                let sequence = frame.header.sequence;
                let limits = C00ReplyLimits {
                    max_frame_total: MAX_REPLY_FRAME_TOTAL,
                    max_plaintext_len: MAX_REPLY_PLAINTEXT_BYTES,
                };
                let reply = match parse_c00_reply_status(bytes, &self.key, &limits) {
                    Ok(C00ReplyBody::Accepted) => GatewayReply::Accepted,
                    Ok(C00ReplyBody::Refused) => GatewayReply::Refused,
                    Ok(_) | Err(_) => GatewayReply::Unreadable,
                };
                if let Some((sequences, slots)) = pending.as_mut()
                    && let Some(index) = sequences.iter().position(|entry| *entry == sequence)
                {
                    slots[index] = Some(reply);
                }
            }
            MESSAGE_C01_COMMAND => self.handle_inbound_chat(bytes).await,
            HEARTBEAT_COMMAND | AUTH_RECORD_COMMAND => {}
            _ => {}
        }
    }

    async fn handle_inbound_chat(&mut self, bytes: &[u8]) {
        let limits = InboundChatLimits {
            max_frame_total: MAX_FRAME_TOTAL as u16,
            max_plaintext_len: MAX_INBOUND_PLAINTEXT_BYTES,
        };
        let Ok(frame) = parse_inbound_chat_frame(bytes, &self.key, &limits) else {
            return;
        };
        let Ok(body) = parse_inbound_chat_body(&frame.plaintext) else {
            return;
        };
        if body.a7 != CHAT_A7 || !is_chat_class(&body.class) {
            return;
        }
        let Ok(items) = parse_chat_items(&body.property) else {
            return;
        };
        let Ok(inner) = parse_inner_message(&items.content) else {
            return;
        };
        let Ok(peer) = String::from_utf16(&body.sender) else {
            return;
        };
        let Ok(text) = String::from_utf16(&inner.text) else {
            return;
        };
        let transfers = extract_attachments(&inner).unwrap_or_default();
        let keys: Vec<Vec<u16>> = inner
            .attachments
            .iter()
            .map(|attachment| attachment.key.clone())
            .collect();
        let chat_id = items.im_message_id;
        let Some(sink) = self
            .inner
            .sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        else {
            return;
        };
        let message = InboundMessage {
            account_id: self.account.clone(),
            peer,
            text,
            message_id: InboundMessageId::Chat(chat_id),
            prefix: Some(body.prefix),
        };
        let Some(stored_id) = sink.deliver_inbound(message).await else {
            return;
        };
        self.inner
            .counters
            .inbound_delivered
            .fetch_add(1, Ordering::AcqRel);
        for (key, transfer) in keys.iter().zip(transfers.iter()) {
            if key.is_empty() {
                continue;
            }
            self.fetch_inbound_attachment(&stored_id, &sink, transfer, key)
                .await;
        }
    }

    /// Downloads one inbound descriptor through the real 8003 driver and stores
    /// its bytes through the ordinary product store seam.
    async fn fetch_inbound_attachment(
        &mut self,
        message_id: &str,
        sink: &StdArc<dyn InboundSink>,
        transfer: &AttachmentTransferMetadata,
        file_key: &[u16],
    ) {
        let _download_lease = self.file.hold_download(&transfer.fid, file_key);
        let Some(store) = self
            .inner
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        else {
            return;
        };
        let max_bytes = match transfer.kind {
            AttachmentKind::Image => crate::gateway::MAX_INLINE_IMAGE_BYTES,
            AttachmentKind::File => MAX_FILE_BYTES,
        };
        if transfer.file_size == 0 || transfer.file_size as usize > max_bytes {
            self.inner
                .counters
                .attachment_download_failures
                .fetch_add(1, Ordering::AcqRel);
            return;
        }
        let Some((token, token_kcs)) = self
            .inner
            .auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&self.account)
            .map(|record| (record.token.clone(), record.token_kcs))
        else {
            return;
        };
        let params = AttachmentFetchParams {
            addresses: vec![self.file.address()],
            token,
            token_kcs,
            fid: transfer.fid.clone(),
            file_key: file_key.to_vec(),
            expected_size: transfer.file_size,
            challenge_x: self.opaque,
            challenge_prefix: random_prefix(),
            request_prefix: random_prefix(),
            transport: fetch_transport(max_bytes, transfer.file_size),
            fragment_limits: fragment_limits(max_bytes),
        };
        let fetched = match transfer.kind {
            AttachmentKind::Image => fetch_image(params).await.map(|image| FetchedStored {
                bytes: image.bytes,
                content_type: Some(image.content_type),
                file_name: None,
            }),
            AttachmentKind::File => {
                let Some(name) = validate_basename(&transfer.file_name)
                    .ok()
                    .and_then(|name| String::from_utf16(name).ok())
                else {
                    self.inner
                        .counters
                        .attachment_download_failures
                        .fetch_add(1, Ordering::AcqRel);
                    return;
                };
                fetch_attachment(params).await.map(|file| FetchedStored {
                    bytes: file.bytes,
                    content_type: None,
                    file_name: Some(name),
                })
            }
        };
        let fetched = match fetched {
            Ok(fetched) => fetched,
            Err(error) => {
                log_fetch_failure(&error);
                self.inner
                    .counters
                    .attachment_download_failures
                    .fetch_add(1, Ordering::AcqRel);
                return;
            }
        };
        let saved = match (fetched.content_type, fetched.file_name.as_deref()) {
            (Some(content_type), _) => {
                store
                    .save_message_image(
                        message_id,
                        content_type,
                        &fetched.bytes,
                        time::OffsetDateTime::now_utc(),
                    )
                    .await
            }
            (None, Some(file_name)) => {
                store
                    .save_message_file(
                        message_id,
                        file_name,
                        &fetched.bytes,
                        time::OffsetDateTime::now_utc(),
                    )
                    .await
            }
            (None, None) => Ok(()),
        };
        if let Err(error) = saved {
            tracing::warn!(error = %error, "synthetic inbound attachment could not be stored");
            self.inner
                .counters
                .attachment_download_failures
                .fetch_add(1, Ordering::AcqRel);
            return;
        }
        self.inner
            .counters
            .attachments_downloaded
            .fetch_add(1, Ordering::AcqRel);
        if self.announced.claim(message_id) {
            let _ = sink.attachment_ready(&self.account, message_id).await;
        }
    }
}

/// Claims each inbound message for exactly one attachment announcement.
///
/// The bound keeps a long session from growing without limit; evicting the
/// oldest id only permits a re-announcement of an already announced message.
#[derive(Default)]
struct AnnounceOnce {
    seen: HashSet<String>,
    order: VecDeque<String>,
}

impl AnnounceOnce {
    fn claim(&mut self, message_id: &str) -> bool {
        if !self.seen.insert(message_id.to_string()) {
            return false;
        }
        self.order.push_back(message_id.to_string());
        while self.order.len() > MAX_ANNOUNCED_ATTACHMENTS {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

struct FetchedStored {
    bytes: Vec<u8>,
    content_type: Option<&'static str>,
    file_name: Option<String>,
}

/// Owned descriptor fields an upload produced, kept alive until the chat input
/// borrows them.
struct DescriptorData {
    kind: AttachmentKind,
    file_name: Vec<u16>,
    file_size: u32,
    fseq: u32,
    fid: Vec<u16>,
    key: Vec<u16>,
    fsip: u32,
    fsp: u16,
    fs_domain: Vec<u16>,
}

impl DescriptorData {
    fn as_image(&self) -> OutboundImage<'_> {
        OutboundImage {
            hash: &[],
            file_name: &self.file_name,
            file_size: self.file_size,
            trans_type: 1,
            fseq: self.fseq,
            fid: &self.fid,
            key: &self.key,
            fsip: self.fsip,
            fsp: self.fsp,
            fs_domain: &self.fs_domain,
        }
    }

    fn as_file(&self) -> OutboundFile<'_> {
        OutboundFile {
            file_name: &self.file_name,
            file_size: self.file_size,
            trans_type: 1,
            fseq: self.fseq,
            fid: &self.fid,
            key: &self.key,
            fsip: self.fsip,
            fsp: self.fsp,
            fs_domain: &self.fs_domain,
        }
    }
}

fn log_fetch_failure(error: &AttachmentFetchError) {
    tracing::debug!(
        stage = error.stage(),
        "synthetic inbound attachment download did not complete"
    );
}

fn upload_failure(kind: AttachmentKind) -> GatewayOutcome {
    if kind.is_image() {
        GatewayOutcome::ImageUploadFailed
    } else {
        GatewayOutcome::FileUploadFailed
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GatewayReply {
    Accepted,
    Refused,
    Unreadable,
}

async fn establish(
    account: &str,
    credential: CredentialDigests,
    opaque: u32,
    inner: &StdArc<Inner>,
) -> Option<Runtime> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?;
    let address = listener.local_addr().ok()?;
    let fault_slot = StdArc::new(StdMutex::new(None));
    let token = random_bytes(48);
    let token_kcs = random_16();
    let file = DevFileService::start(
        account.to_string(),
        token.clone(),
        token_kcs,
        opaque,
        StdArc::clone(&inner.attachment_faults),
    )
    .await
    .ok()?;
    let file_shared = file.shared();
    let peer = tokio::spawn(serve_peer(
        listener,
        account.to_string(),
        credential,
        opaque,
        StdArc::clone(&inner.members),
        StdArc::clone(&fault_slot),
        file_shared,
        token,
        token_kcs,
    ));
    let peer = AbortOnDrop(peer.abort_handle());

    let transport = FramedTcp::connect(address, transport_config()).await.ok()?;
    let (mut reader, mut writer) = transport.split().ok()?;

    let mut k14_bytes = [0_u8; 16];
    CryptoByteSource.fill(&mut k14_bytes).ok()?;
    let k14 = Key16::from_bytes(k14_bytes);
    let mut client = Client::from_digests(account, credential, k14, CryptoByteSource).ok()?;

    let mut key = None;
    let mut opaque_dword = None;
    for _ in 0..4 {
        match client.advance(None) {
            ClientOutcome::Send(frame) => {
                if writer.send_frame(&frame).await.is_err() {
                    return None;
                }
            }
            ClientOutcome::AwaitFrame => {
                let frame = match reader.recv_frame().await {
                    Ok(Some(frame)) => frame,
                    _ => return None,
                };
                match client.step(&frame) {
                    ClientOutcome::Send(frame) => {
                        if writer.send_frame(&frame).await.is_err() {
                            return None;
                        }
                    }
                    ClientOutcome::Done {
                        message_key,
                        opaque_dword: done_opaque,
                    } => {
                        key = Some(message_key);
                        opaque_dword = Some(done_opaque);
                        break;
                    }
                    _ => return None,
                }
            }
            ClientOutcome::Done {
                message_key,
                opaque_dword: done_opaque,
            } => {
                key = Some(message_key);
                opaque_dword = Some(done_opaque);
                break;
            }
            ClientOutcome::Failed(_) => return None,
        }
    }
    let key = key?;
    let opaque_dword = opaque_dword?;
    inner.counters.authenticated.fetch_add(1, Ordering::AcqRel);

    // The reader is owned by one task and publishes frames over a bounded
    // channel. A `select!` or a `timeout` must never cancel `recv_frame`
    // itself: the transport poisons a half that is dropped mid-read.
    let (frames_tx, frames_rx) = mpsc::channel(FRAME_CAPACITY);
    let reader_task = AbortOnDrop(tokio::spawn(read_frames(reader, frames_tx)).abort_handle());

    Some(Runtime {
        account: account.to_string(),
        frames: frames_rx,
        writer,
        key,
        opaque: opaque_dword,
        next_sequence: LOGIN_SEQUENCE.wrapping_add(1),
        next_fseq: 1,
        session_guid: session_guid_units(),
        fault_slot,
        file,
        announced: AnnounceOnce::default(),
        inner: StdArc::clone(inner),
        peer,
        reader_task,
        alive: true,
    })
}

/// Reads complete frames until the transport ends and forwards each one.
///
/// The task owns the reader half outright, so no frame read is ever cancelled
/// mid-flight. When it returns, the sender drops and the actor sees `None`.
async fn read_frames(mut reader: FramedReader, frames: mpsc::Sender<Vec<u8>>) {
    loop {
        match reader.recv_frame().await {
            Ok(Some(frame)) => {
                if frames.send(frame).await.is_err() {
                    return;
                }
            }
            Ok(None) | Err(_) => return,
        }
    }
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_peer(
    listener: TcpListener,
    account: String,
    credential: CredentialDigests,
    opaque: u32,
    members: StdArc<AtomicUsize>,
    fault_slot: StdArc<StdMutex<Option<DevTextFault>>>,
    file: StdArc<FileShared>,
    token: Vec<u8>,
    token_kcs: [u8; 16],
) {
    let Ok(Ok((stream, _peer))) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT + Duration::from_secs(1),
        listener.accept(),
    )
    .await
    else {
        return;
    };
    drop(listener);
    let _ = tokio::time::timeout(
        Duration::from_secs(24 * 60 * 60),
        serve_connection(
            stream, account, credential, opaque, members, fault_slot, file, token, token_kcs,
        ),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_connection(
    mut stream: TcpStream,
    account: String,
    credential: CredentialDigests,
    opaque: u32,
    members: StdArc<AtomicUsize>,
    fault_slot: StdArc<StdMutex<Option<DevTextFault>>>,
    file: StdArc<FileShared>,
    token: Vec<u8>,
    token_kcs: [u8; 16],
) -> std::io::Result<()> {
    let mut store = EnrollmentStore::new();
    store
        .register(&account, credential, opaque)
        .map_err(|_| invalid("synthetic enrollment"))?;
    let mut session = Session::new(&store, SessionConfig::default(), CryptoByteSource);
    let mut frames = FrameStream::new(MAX_FRAME_TOTAL as u16).map_err(stream_error)?;
    let mut scratch = [0_u8; READ_SCRATCH];

    loop {
        let read = match tokio::time::timeout(PEER_IDLE_TIMEOUT, stream.read(&mut scratch)).await {
            Ok(Ok(read)) => read,
            _ => return Ok(()),
        };
        if read == 0 {
            return Ok(());
        }
        for frame in frames.push(&scratch[..read]).map_err(stream_error)? {
            match session.step(&frame) {
                SessionOutcome::Send(reply) => stream.write_all(&reply).await?,
                SessionOutcome::Failed(_) | SessionOutcome::NoReply => return Ok(()),
            }
        }
        if session.is_authenticated() {
            break;
        }
    }

    let Some(key) = session.message_key().copied() else {
        return Ok(());
    };
    let Some(owner) = session.account().map(str::to_owned) else {
        return Ok(());
    };
    let Some(opaque) = session.opaque_dword() else {
        return Ok(());
    };

    loop {
        let read = match tokio::time::timeout(PEER_IDLE_TIMEOUT, stream.read(&mut scratch)).await {
            Ok(Ok(read)) => read,
            _ => return Ok(()),
        };
        if read == 0 {
            return Ok(());
        }
        for frame in frames.push(&scratch[..read]).map_err(stream_error)? {
            let keep_serving = handle_post_login(
                &mut stream,
                &frame,
                &key,
                opaque,
                &owner,
                &members,
                &fault_slot,
                &file,
                &token,
                token_kcs,
            )
            .await?;
            if !keep_serving {
                return Ok(());
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_post_login(
    stream: &mut TcpStream,
    bytes: &[u8],
    key: &Key16,
    opaque: u32,
    owner: &str,
    members: &StdArc<AtomicUsize>,
    fault_slot: &StdArc<StdMutex<Option<DevTextFault>>>,
    file: &StdArc<FileShared>,
    token: &[u8],
    token_kcs: [u8; 16],
) -> std::io::Result<bool> {
    let frame = decode(bytes, MAX_FRAME_TOTAL as u16).map_err(frame_error)?;
    match frame.header.type_word {
        HEARTBEAT_COMMAND => {
            write_frame(
                stream,
                HEARTBEAT_COMMAND,
                frame.header.sequence,
                opaque,
                &protect_level(
                    ProtectionLevel::Level2,
                    &[],
                    key,
                    &entropy_for(0).unwrap_or_default(),
                )
                .map_err(protect_error)?,
            )
            .await?;
        }
        MESSAGE_C00_COMMAND => {
            return handle_c00(
                stream, &frame, key, opaque, owner, members, fault_slot, file,
            )
            .await;
        }
        AUTH_RECORD_COMMAND => {
            // The request is an empty level-2 plaintext in the observed shape;
            // its only job here is to prove the same key opens both directions.
            let _ = unprotect_level(ProtectionLevel::Level2, frame.body, Some(key), 16);
            let mut record = Vec::with_capacity(1 + 16 + 1 + token.len());
            record.push(0);
            record.extend_from_slice(&token_kcs);
            record.push(u8::try_from(token.len()).unwrap_or(u8::MAX));
            record.extend_from_slice(token);
            let cipher = encrypt2(&record, key.as_bytes(), random_prefix());
            write_frame(
                stream,
                AUTH_RECORD_COMMAND,
                frame.header.sequence,
                opaque,
                &cipher,
            )
            .await?;
        }
        _ => {}
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
async fn handle_c00(
    stream: &mut TcpStream,
    frame: &Frame<'_>,
    key: &Key16,
    opaque: u32,
    owner: &str,
    members: &StdArc<AtomicUsize>,
    fault_slot: &StdArc<StdMutex<Option<DevTextFault>>>,
    file: &StdArc<FileShared>,
) -> std::io::Result<bool> {
    let sequence = frame.header.sequence;
    let plaintext = match unprotect_level(
        ProtectionLevel::Level2,
        frame.body,
        Some(key),
        MAX_FRAME_TOTAL,
    ) {
        Ok(plaintext) => plaintext,
        Err(_) => {
            write_c00_reply(stream, key, opaque, sequence, false).await?;
            return Ok(true);
        }
    };
    let Ok(parsed) = parse_outbound_chat(&plaintext) else {
        write_c00_reply(stream, key, opaque, sequence, false).await?;
        return Ok(true);
    };
    let is_chat = parsed.a7 == CHAT_A7 && is_chat_class(&parsed.class);
    let is_prelude = parsed.a7 == PRELUDE_A7;
    let sender_ok = String::from_utf16(&parsed.sender).is_ok_and(|sender| sender == owner);
    let Some(peer) = single_receiver(&parsed.receivers) else {
        write_c00_reply(stream, key, opaque, sequence, false).await?;
        return Ok(true);
    };
    let peer_ok = synthetic_peer_exists(members.load(Ordering::Acquire), &peer);
    if !sender_ok || !peer_ok || (!is_chat && !is_prelude) {
        write_c00_reply(stream, key, opaque, sequence, false).await?;
        return Ok(true);
    }

    if is_prelude {
        write_c00_reply(stream, key, opaque, sequence, true).await?;
        return Ok(true);
    }

    // A chat frame's attachment descriptor is validated before the receipt:
    // the peer only grants a descriptor that names a transfer this session's
    // file service actually holds, with the KEY and size the upload returned.
    let Ok(items) = parse_chat_items(&parsed.property) else {
        write_c00_reply(stream, key, opaque, sequence, false).await?;
        return Ok(true);
    };
    let Ok(inner) = parse_inner_message(&items.content) else {
        write_c00_reply(stream, key, opaque, sequence, false).await?;
        return Ok(true);
    };
    let descriptor = match echo_descriptor(&inner, owner, file) {
        Ok(descriptor) => descriptor,
        Err(()) => {
            write_c00_reply(stream, key, opaque, sequence, false).await?;
            return Ok(true);
        }
    };

    let fault = fault_slot
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    match fault {
        Some(DevTextFault::ForcedClose) => return Ok(false),
        Some(DevTextFault::ReplyTimeout) => return Ok(true),
        Some(DevTextFault::RefusedReceipt) => {
            write_c00_reply(stream, key, opaque, sequence, false).await?;
            return Ok(true);
        }
        None => {}
    }

    // The request is valid and addressed by this peer; acknowledge the chat
    // frame, then push a real inbound `0x0c01` echo back to its owner.
    write_c00_reply(stream, key, opaque, sequence, true).await?;
    let (text, descriptor) = match descriptor {
        Some(descriptor) => (attachment_caption(&inner.text), Some(descriptor)),
        None => {
            let text = String::from_utf16(&inner.text).unwrap_or_default();
            (format!("DEV MOCK echo: {text}"), None)
        }
    };
    let reply = build_inbound_chat(
        key,
        opaque,
        &peer,
        owner,
        &text,
        descriptor.as_ref(),
        sequence,
    )
    .map_err(protect_error)?;
    stream.write_all(&reply).await?;
    Ok(true)
}

/// One validated outbound descriptor the peer echoes as an inbound transfer.
struct EchoDescriptor {
    kind: AttachmentKind,
    file_name: Vec<u16>,
    file_size: u32,
    trans_type: u32,
    fseq: u32,
    fid: Vec<u16>,
    key: Vec<u16>,
    fsip: u32,
    fsp: u16,
    fs_domain: Vec<u16>,
    hash: Vec<u16>,
}

/// Validates the outbound descriptor against the file service's grant.
///
/// `Ok(None)` is a text message. `Err(())` is a descriptor this peer must
/// refuse: more than one object, a missing KEY, a non-send `TransType`, an
/// unusable FSP, or a FID/KEY/size that no completed upload produced.
fn echo_descriptor(
    inner: &modern_rtx_legacy_protocol::receive_chat::InnerMessage,
    owner: &str,
    file: &StdArc<FileShared>,
) -> Result<Option<EchoDescriptor>, ()> {
    if inner.attachments.is_empty() {
        return Ok(None);
    }
    let transfers = extract_attachments(inner).map_err(|_| ())?;
    if transfers.len() != 1 {
        return Err(());
    }
    let attachment = &inner.attachments[0];
    let transfer = &transfers[0];
    let fsp = u16::try_from(attachment.fsp).map_err(|_| ())?;
    if attachment.key.is_empty()
        || fsp == 0
        || transfer.trans_type != 1
        || transfer.file_size == 0
        || !file.grant(owner, &transfer.fid, &attachment.key, transfer.file_size)
    {
        return Err(());
    }
    Ok(Some(EchoDescriptor {
        kind: transfer.kind,
        file_name: transfer.file_name.clone(),
        file_size: transfer.file_size,
        trans_type: transfer.trans_type,
        fseq: transfer.fseq,
        fid: transfer.fid.clone(),
        key: attachment.key.clone(),
        fsip: attachment.fsip_raw,
        fsp,
        fs_domain: transfer.fs_domain.clone(),
        hash: transfer.hash.clone(),
    }))
}

/// The caption after the leading attachment placeholder, or empty.
fn attachment_caption(text: &[u16]) -> String {
    let caption = match text.iter().position(|unit| *unit == 0x0019) {
        Some(position) => &text[position + 1..],
        None => &[],
    };
    String::from_utf16(caption).unwrap_or_default()
}

fn parse_outbound_chat(plaintext: &[u8]) -> Result<InboundChatBody, ReceiveChatError> {
    // The outbound builder writes the same counted fields as the inbound parser
    // reads, minus the eight-byte prefix. Prepending a zero prefix reuses the
    // bounded production parser instead of adding a second one.
    let mut prefixed = Vec::with_capacity(plaintext.len() + 8);
    prefixed.extend_from_slice(&[0_u8; 8]);
    prefixed.extend_from_slice(plaintext);
    parse_inbound_chat_body(&prefixed)
}

fn single_receiver(receivers: &[u16]) -> Option<String> {
    let mut tokens = receivers
        .split(|unit| *unit == 0x003b)
        .filter(|token| !token.is_empty());
    let first = tokens.next()?;
    if tokens.next().is_some() {
        return None;
    }
    String::from_utf16(first).ok()
}

async fn write_c00_reply(
    stream: &mut TcpStream,
    key: &Key16,
    opaque: u32,
    sequence: u16,
    accepted: bool,
) -> std::io::Result<()> {
    let status = if accepted { 0x01 } else { 0x02 };
    let body = protect_level(
        ProtectionLevel::Level2,
        &[status],
        key,
        &entropy_for(1).unwrap_or_default(),
    )
    .map_err(protect_error)?;
    write_frame(stream, REPLY_C00_COMMAND, sequence, opaque, &body).await
}

fn build_inbound_chat(
    key: &Key16,
    opaque: u32,
    sender: &str,
    receiver: &str,
    text: &str,
    descriptor: Option<&EchoDescriptor>,
    sequence: u16,
) -> Result<Vec<u8>, ChatMessageError> {
    let own: Vec<u16> = sender.encode_utf16().collect();
    let peer: Vec<u16> = receiver.encode_utf16().collect();
    let text_units: Vec<u16> = text.encode_utf16().collect();
    let font: Vec<u16> = "Tahoma".encode_utf16().collect();
    let guid = session_guid_units();
    let message_id = uuid::Uuid::new_v4().into_bytes();
    let opaque_bytes = [1_u8];
    let image = descriptor
        .filter(|descriptor| descriptor.kind.is_image())
        .map(|descriptor| OutboundImage {
            hash: &descriptor.hash,
            file_name: &descriptor.file_name,
            file_size: descriptor.file_size,
            trans_type: descriptor.trans_type,
            fseq: descriptor.fseq,
            fid: &descriptor.fid,
            key: &descriptor.key,
            fsip: descriptor.fsip,
            fsp: descriptor.fsp,
            fs_domain: &descriptor.fs_domain,
        });
    let file = descriptor
        .filter(|descriptor| descriptor.kind.is_file())
        .map(|descriptor| OutboundFile {
            file_name: &descriptor.file_name,
            file_size: descriptor.file_size,
            trans_type: descriptor.trans_type,
            fseq: descriptor.fseq,
            fid: &descriptor.fid,
            key: &descriptor.key,
            fsip: descriptor.fsip,
            fsp: descriptor.fsp,
            fs_domain: &descriptor.fs_domain,
        });
    let input = ChatMessageInput {
        own_account: &own,
        peer_account: &peer,
        text: &text_units,
        title: &text_units,
        session_guid: &guid,
        font_name: &font,
        im_message_id: &message_id,
        opaque_recipient_bytes: &opaque_bytes,
        unix_seconds: unix_seconds(),
        value_a7: CHAT_A7,
        image,
        file,
    };
    let body = build_chat_message_body(&input)?;
    let mut prefixed = Vec::with_capacity(body.len() + 8);
    prefixed.extend_from_slice(&random_prefix());
    prefixed.extend_from_slice(&body);
    let protected = protect_level(
        ProtectionLevel::Level2,
        &prefixed,
        key,
        &entropy_for(prefixed.len())?,
    )
    .map_err(|_| ChatMessageError::LengthOverflow)?;
    encode(
        &FrameHeader {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            type_word: MESSAGE_C01_COMMAND,
            sequence,
            opaque,
        },
        &protected,
    )
    .map_err(|_| ChatMessageError::LengthOverflow)
}

async fn write_frame(
    stream: &mut TcpStream,
    command: u16,
    sequence: u16,
    opaque: u32,
    body: &[u8],
) -> std::io::Result<()> {
    let frame = encode(
        &FrameHeader {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            type_word: command,
            sequence,
            opaque,
        },
        body,
    )
    .map_err(frame_error)?;
    stream.write_all(&frame).await
}

fn is_chat_class(class: &[u16]) -> bool {
    class.iter().copied().eq(CHAT_CLASS.encode_utf16())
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
    let random = uuid::Uuid::new_v4();
    let bytes = random.as_bytes();
    if bytes.len() < len {
        return Err(ChatMessageError::LengthOverflow);
    }
    Ok(bytes[..len].to_vec())
}

fn session_guid_units() -> Vec<u16> {
    format!("{{{}}}", uuid::Uuid::new_v4())
        .encode_utf16()
        .collect()
}

fn unix_seconds() -> u32 {
    u32::try_from(time::OffsetDateTime::now_utc().unix_timestamp().max(0)).unwrap_or(0)
}

fn format_create_date(unix_seconds: u32) -> String {
    let Ok(now) = time::OffsetDateTime::from_unix_timestamp(i64::from(unix_seconds)) else {
        return String::new();
    };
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

fn random_prefix() -> [u8; 8] {
    let mut prefix = [0_u8; 8];
    prefix.copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..8]);
    prefix
}

fn random_16() -> [u8; 16] {
    uuid::Uuid::new_v4().into_bytes()
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    out.truncate(len);
    out
}

fn transport_config() -> TransportConfig {
    TransportConfig {
        max_frame_total: MAX_FRAME_TOTAL,
        max_received_bytes: 1024 * 1024,
        max_sent_bytes: 1024 * 1024,
        max_received_frames: 4096,
        max_sent_frames: 4096,
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(60),
        write_timeout: Duration::from_secs(5),
        overall_timeout: Duration::from_secs(24 * 60 * 60),
    }
}

fn upload_transport(max_sent_bytes: usize, max_sent_frames: usize) -> TransportConfig {
    TransportConfig {
        max_frame_total: MAX_FRAME_TOTAL,
        max_received_bytes: 64 * 1024,
        max_sent_bytes,
        max_received_frames: 8,
        max_sent_frames,
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(5),
        overall_timeout: Duration::from_secs(15),
    }
}

fn fetch_transport(max_bytes: usize, expected_size: u32) -> TransportConfig {
    let fragments = usize::try_from(expected_size)
        .ok()
        .and_then(|size| size.checked_div(2048))
        .unwrap_or(0)
        .saturating_add(4);
    TransportConfig {
        max_frame_total: MAX_FRAME_TOTAL,
        max_received_bytes: max_bytes.saturating_add(1024 * 1024),
        max_sent_bytes: 1024 * 1024,
        max_received_frames: fragments.min(65536),
        max_sent_frames: 8,
        connect_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(10),
        write_timeout: Duration::from_secs(5),
        overall_timeout: Duration::from_secs(30),
    }
}

fn fragment_limits(max_bytes: usize) -> ImageFragmentLimits {
    ImageFragmentLimits {
        max_frame_total: MAX_FRAME_TOTAL as u16,
        max_name_units: 1024,
        max_payload_bytes: DEV_FRAGMENT_PAYLOAD_BYTES,
        max_fragments: 65536,
        max_image_bytes: max_bytes,
    }
}

fn invalid(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn stream_error(error: StreamError) -> std::io::Error {
    invalid(&error.to_string())
}

fn frame_error(error: FrameError) -> std::io::Error {
    invalid(&error.to_string())
}

fn protect_error(error: impl std::fmt::Display) -> std::io::Error {
    invalid(&error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use modern_rtx_legacy_protocol::receive_chat::{ChatAttachment, InnerMessage};

    #[test]
    fn the_outbound_adapter_rejects_a_truncated_body() {
        assert!(parse_outbound_chat(&[]).is_err());
        assert!(parse_outbound_chat(&[0_u8; 8]).is_err());
    }

    #[test]
    fn a_receiver_field_must_name_exactly_one_token() {
        let single: Vec<u16> = "acct-0004".encode_utf16().collect();
        assert_eq!(single_receiver(&single).as_deref(), Some("acct-0004"));
        let trailing: Vec<u16> = "acct-0004;".encode_utf16().collect();
        assert_eq!(single_receiver(&trailing).as_deref(), Some("acct-0004"));
        let two: Vec<u16> = "acct-0004;acct-0005".encode_utf16().collect();
        assert_eq!(single_receiver(&two), None);
    }

    #[test]
    fn the_synthetic_peer_predicate_only_accepts_directory_peers() {
        assert!(synthetic_peer_exists(20, "acct-0004"));
        assert!(synthetic_peer_exists(20, "acct-0020"));
        assert!(!synthetic_peer_exists(20, "acct-0021"));
        assert!(!synthetic_peer_exists(20, "dev-alice"));
        assert!(!synthetic_peer_exists(20, "acct-0001"));
        assert!(!synthetic_peer_exists(20, "acct-abc"));
    }

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn chat_attachment(
        kind: AttachmentKind,
        fid: &[u16],
        key: &[u16],
        size: u32,
    ) -> ChatAttachment {
        ChatAttachment {
            kind,
            index: 0,
            pos: 0,
            hash: Vec::new(),
            file_name: units("dev-mock.bin"),
            file_size: size,
            trans_type: 1,
            fseq: 1,
            fid: fid.to_vec(),
            key: key.to_vec(),
            fsip: Ipv4Addr::LOCALHOST,
            fsip_raw: u32::from_le_bytes(Ipv4Addr::LOCALHOST.octets()),
            fsp: 8003,
            fs_domain: units("127.0.0.1"),
        }
    }

    fn inner_with(attachments: Vec<ChatAttachment>) -> InnerMessage {
        InnerMessage {
            text: Vec::new(),
            font_element: Vec::new(),
            font_name: None,
            attachments,
        }
    }

    #[test]
    fn an_outbound_descriptor_is_granted_only_when_it_matches_the_upload() {
        let file = FileShared::for_test("dev-alice");
        let fid = units("FID-1");
        let key = units("KEY-1");
        file.grant_for_test("dev-alice", &fid, &key, 5);
        let image = chat_attachment(AttachmentKind::Image, &fid, &key, 5);
        assert!(
            echo_descriptor(&inner_with(vec![image.clone()]), "dev-alice", &file)
                .expect("granted")
                .is_some()
        );

        for refused in [
            // A wrong KEY, size, or empty KEY is not the completed upload.
            inner_with(vec![chat_attachment(
                AttachmentKind::Image,
                &fid,
                &units("KEY-2"),
                5,
            )]),
            inner_with(vec![chat_attachment(AttachmentKind::Image, &fid, &key, 6)]),
            inner_with(vec![chat_attachment(AttachmentKind::Image, &fid, &[], 5)]),
            // An unknown FID is refused even with the right KEY.
            inner_with(vec![chat_attachment(
                AttachmentKind::Image,
                &units("FID-2"),
                &key,
                5,
            )]),
            // A non-send TransType, a zero FSP, or two objects is refused.
            {
                let mut attachment = image.clone();
                attachment.trans_type = 0;
                inner_with(vec![attachment])
            },
            {
                let mut attachment = image.clone();
                attachment.fsp = 0;
                inner_with(vec![attachment])
            },
            inner_with(vec![image.clone(), image.clone()]),
        ] {
            assert!(echo_descriptor(&refused, "dev-alice", &file).is_err());
        }
        assert!(echo_descriptor(&inner_with(vec![image]), "dev-bob", &file).is_err());
        assert!(
            echo_descriptor(&inner_with(Vec::new()), "dev-alice", &file)
                .expect("text")
                .is_none()
        );
    }

    #[test]
    fn an_announcement_is_claimed_once_and_the_set_is_bounded() {
        let mut once = AnnounceOnce::default();
        assert!(once.claim("first"));
        assert!(!once.claim("first"));
        for index in 0..MAX_ANNOUNCED_ATTACHMENTS {
            once.claim(&format!("message-{index}"));
        }
        // The bound evicted the oldest id, so only its announcement may repeat.
        assert!(once.order.len() <= MAX_ANNOUNCED_ATTACHMENTS);
        assert!(once.claim("first"));
        assert!(!once.claim("message-1"));
        assert!(once.claim("message-0"));
    }

    #[test]
    fn the_caption_follows_the_placeholder_for_both_kinds() {
        assert_eq!(
            attachment_caption(&units("\u{0018}图片: dev.png\u{0019}caption")),
            "caption"
        );
        assert_eq!(
            attachment_caption(&units("\u{0018}文件: dev.txt\u{0019}")),
            ""
        );
        assert_eq!(attachment_caption(&units("no attachment")), "");
    }
}
