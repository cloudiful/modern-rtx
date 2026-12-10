use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use modern_rtx_legacy_protocol::c00_reply::{
    C00ReplyBody, C00ReplyLimits, MAX_REPLY_FRAME_TOTAL, MAX_REPLY_PLAINTEXT_BYTES,
    parse_c00_reply_status,
};
use modern_rtx_legacy_protocol::frame::decode;
use modern_rtx_legacy_protocol::message_c00::{MESSAGE_C00_COMMAND, MessageC00Header};
use modern_rtx_legacy_protocol::protection::envelope_len;
use modern_rtx_legacy_protocol::receive_c01::{
    C01DecryptLimits, MAX_C01_FRAME_TOTAL, MAX_C01_PLAINTEXT_BYTES, MESSAGE_C01_COMMAND,
    decrypt_message_c01,
};
use modern_rtx_legacy_server::module_rpc::{
    MODULE_REPLY_MAX_PREVIEW_BYTES, MODULE_REPLY_MIN_PREVIEW_BYTES, MODULE_REPLY_PREVIEW_BYTES,
    ModuleCommandError, ModuleItemError, ModuleRequestFields, ModuleRequestItem,
    ReceiverTokenError, build_module_request_body, build_module_request_frame, observed_recip_byte,
    payload_contains_text, summarize_module_reply, validate_module_command,
    validate_receiver_token,
};
use modern_rtx_protocol::{
    ModuleProbeReply, ModuleProbeRequest, ModuleProbeResponse, ModuleProbeSent,
    ModuleProbeStatusReply,
};
use time::OffsetDateTime;
use tracing::warn;

use super::{Inner, LiveSession, OUTBOUND_BYTE0, OUTBOUND_BYTE3, OUTBOUND_BYTE4, write_frame};

/// The message both "no live session" answers carry.
///
/// The probe token resolves a caller from the live sessions, so it answers
/// with the same message as a probe without a session.
pub const MODULE_PROBE_NO_SESSION_MESSAGE: &str =
    "the account must be signed in with a live RTX session before a module probe can run";

/// The collector of one running module probe.
///
/// The receive loop tees a copy of every inbound frame of the probe's account
/// into the channel; the frame itself continues through the normal path
/// unchanged.
pub(super) struct ProbeCollector {
    /// The account the probe runs for.
    pub(super) account: String,
    /// The tee the receive loop writes into.
    pub(super) frames: tokio::sync::mpsc::Sender<Vec<u8>>,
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

/// The shortest module-probe window a caller may ask for.
pub const MIN_MODULE_PROBE_TIMEOUT_MS: u32 = 200;

/// The longest module-probe window a caller may ask for.
pub const MAX_MODULE_PROBE_TIMEOUT_MS: u32 = 30_000;

/// How many teed frames one probe buffers.
///
/// The buffer is bounded: a server that floods the session cannot make the
/// receive loop wait, and a probe that falls behind loses frames instead of
/// stalling the session.
pub(super) const MODULE_PROBE_CHANNEL_CAPACITY: usize = 256;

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
pub(super) fn module_probe_entropy(plaintext_len: usize) -> Option<Vec<u8>> {
    let total = envelope_len(plaintext_len)?;
    let padding = total.checked_sub(plaintext_len)?.checked_sub(10)?;
    Some(vec![0_u8; padding.checked_add(3)?])
}

/// Releases the probe slot when the probe ends, however it ends.
///
/// The slot is cleared on drop, so a cancelled request, a timeout and a
/// completed probe all leave the server ready for the next one.
pub(super) struct ProbeSlotGuard {
    pub(super) inner: Arc<Inner>,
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

impl Inner {
    /// Runs one module-RPC probe on the account's live session.
    ///
    /// The probe writes a single `0x0c00` module request and then collects
    /// whatever the server answers while the window is open. The frames it
    /// writes are not messages: no pending reply is registered for them, no
    /// peer is touched and nothing is stored.
    pub(super) async fn probe_module(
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

    /// Copies one inbound frame into the running probe, if there is one.
    ///
    /// The copy never blocks the receive loop: the channel is bounded and the
    /// send is best effort. Nothing about the frame's own handling changes.
    pub(super) fn tee_to_probe(&self, account: &str, bytes: &[u8]) {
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
}
