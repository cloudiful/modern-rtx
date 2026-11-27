//! Transport-free legacy LOGIN client handshake state machine.
//!
//! One [`Client`] plays the client half of the two-step legacy LOGIN against a
//! caller-supplied frame stream. It mirrors [`crate::session`]: the caller feeds
//! complete inbound frames and gets back either the next request frame, a
//! "waiting for a frame" signal, the negotiated result, or a typed terminal
//! failure. There is no socket, clock or OS entropy in this module.
//!
//! # Sequence
//!
//! 1. `0x0400`, level 1 under the caller's `K14`: plaintext
//!    `02 || u8 n || account UTF-16LE || 00 00`, `n = 2 * (units + 1)`.
//! 2. inbound `0x0400`, level 2 under the same `K14`: the status-0 body is
//!    strictly parsed for the opaque dword, account echo, nonce and trailing
//!    selector byte.
//! 3. `0x0412`, level 1 under the same `K14`: `n || account || 00 00 || 01 ||
//!    10 || blob1 || 10 || blob2 || GUID(16) || 00`, with blob1 = level-2 of
//!    `BE32(nonce)` under the credential primary digest and blob2 the same under
//!    the secondary digest.
//! 4. inbound `0x0412`: the zero-prefixed level-2 envelope is opened under the
//!    primary digest and must yield `BE32(opaque) || 16-byte message key`.
//!
//! # What this does not establish
//!
//! Completing this machine means our client half accepts a server reply that
//! matches our model. It is not evidence that a real legacy server accepts
//! these frames, and no message traffic is implemented.
//!
//! # Notes on the invocation
//!
//! `K14` is echoed in clear in every request, so it is not a shared secret; it
//! only keys the two connection-local envelopes. The level-1 padding/salt bytes
//! are a deterministic zero placeholder (the native client uses random bytes);
//! the wrap is structurally valid because receivers ignore them. The GUID and
//! header bytes are unproven opaque inputs, injected by the caller.
//!
//! No password bytes are retained: [`Client::new`] borrows the narrowed password
//! only to derive the two digests. Frame keys, digests, nonces and message keys
//! have no `Debug` representation, so logging them requires deliberate effort.

use core::fmt;

use modern_rtx_legacy_protocol::credential::{
    CredentialDigests, CredentialError, NarrowedPassword, derive_credential_digests,
};
use modern_rtx_legacy_protocol::frame::{FrameError, FrameHeader, encode};
use modern_rtx_legacy_protocol::login_response::LOGIN_0412_RESPONSE_PLAINTEXT_LEN;
use modern_rtx_legacy_protocol::prelogin::{
    PRELOGIN_COMMAND, PreloginError, PreloginField, build_prelogin_body,
};
use modern_rtx_legacy_protocol::protection::{
    ProtectError, ProtectionLevel, envelope_len, protect_level,
};
use modern_rtx_legacy_protocol::receive0400::{
    MAX_0400_PLAINTEXT, Receive0400Context, Receive0400Error, receive_prelogin_status0,
};
use modern_rtx_legacy_protocol::receive0412::{
    Decrypt0412Error, MAX_0412_PLAINTEXT, decrypt_0412_zero_prefixed,
};
use modern_rtx_legacy_protocol::selector1::{
    LOGIN_SELECTOR1_COMMAND, SELECTOR1_BYTE3, SELECTOR1_BYTE4, Selector1Error, Selector1Params,
    build_selector1_body,
};
use modern_rtx_legacy_protocol::tea::Key16;

use crate::session::{ByteSource, ByteSourceError, MessageKey};

/// Wire byte `+0` this client writes in both requests.
///
/// Retained constructor evidence only; the field has no proven meaning.
pub const CLIENT_BYTE0: u8 = 0x02;

/// Wire bytes `+3`/`+4` this client writes in the `0x0400` request.
///
/// Unproven opaque fields; the `0x0412` builder fixes its own values.
pub const PRELOGIN_BYTE3: u8 = 0x00;

/// Wire byte `+4` of the `0x0400` request; see [`PRELOGIN_BYTE3`].
pub const PRELOGIN_BYTE4: u8 = 0x00;

/// Header sequence this client writes in the `0x0400` request.
///
/// No response correlation is claimed for these commands.
pub const PRELOGIN_SEQUENCE: u16 = 1;

/// Header sequence this client writes in the `0x0412` request.
pub const LOGIN_SEQUENCE: u16 = 2;

/// The raw flag byte appended to the `0x0412` request body.
///
/// Observed as `0x00`; the field has no proven meaning.
pub const LOGIN_FLAG: u8 = 0x00;

/// Caller state passed to the strict status-0 parser.
///
/// The observed response carried one trailing selector byte `0x00`, which the
/// parser maps to selector `1`. State `3` consumes no selector byte and is not
/// used here.
pub const PRELOGIN_SELECTOR_STATE: u8 = 0x00;

/// Length of the GUID field copied into the `0x0412` request.
pub const GUID_LEN: usize = 16;

/// Snapshot of the client handshake state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    /// No request has been produced yet.
    NotStarted,
    /// The `0x0400` request is sent; the status-0 reply is expected.
    AwaitPreloginReply,
    /// The `0x0412` request is sent; the login reply is expected.
    AwaitLoginReply,
    /// The login reply was accepted and the message key is available.
    Done,
    /// A typed failure ended this client; it never produces another frame.
    Failed,
}

impl fmt::Display for ClientState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotStarted => "not-started",
            Self::AwaitPreloginReply => "await-prelogin-reply",
            Self::AwaitLoginReply => "await-login-reply",
            Self::Done => "done",
            Self::Failed => "failed",
        })
    }
}

/// Typed terminal failure of the client handshake.
///
/// No variant carries a password, credential digest, frame key, nonce or
/// message key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    /// The narrowed password could not produce the two compatibility digests.
    Credential(CredentialError),
    /// The `0x0400` request body could not be built from the account units.
    Prelogin(PreloginError),
    /// The `0x0412` request body could not be built.
    Selector1(Selector1Error),
    /// The protection wrapper rejected a request body.
    Protection(ProtectError),
    /// The frame encoder rejected a request frame.
    Frame(FrameError),
    /// The injected GUID source could not supply 16 bytes.
    GuidSource(ByteSourceError),
    /// The status-0 reply could not be decoded, decrypted or parsed strictly.
    PreloginReply(Receive0400Error),
    /// The status-0 account echo differs from the account this client sent.
    AccountEchoMismatch,
    /// The login reply could not be decoded or decrypted.
    LoginReply(Decrypt0412Error),
    /// The decrypted login reply was not exactly 20 bytes.
    LoginReplyLength {
        /// Observed plaintext length.
        len: usize,
        /// Required plaintext length.
        expected: usize,
    },
    /// The login reply carried another opaque dword than the status-0 reply.
    OpaqueMismatch,
    /// Checked length arithmetic overflowed.
    LengthOverflow,
    /// A frame or request arrived in a state that cannot accept it.
    UnexpectedState {
        /// State that rejected the call.
        state: ClientState,
    },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Credential(error) => write!(f, "credential: {error}"),
            Self::Prelogin(error) => write!(f, "prelogin request: {error}"),
            Self::Selector1(error) => write!(f, "login request: {error}"),
            Self::Protection(error) => write!(f, "request protection: {error}"),
            Self::Frame(error) => write!(f, "request frame: {error}"),
            Self::GuidSource(error) => write!(f, "GUID source: {error}"),
            Self::PreloginReply(error) => write!(f, "prelogin reply: {error}"),
            Self::AccountEchoMismatch => f.write_str("prelogin account echo differs"),
            Self::LoginReply(error) => write!(f, "login reply: {error}"),
            Self::LoginReplyLength { len, expected } => {
                write!(f, "login reply plaintext is {len} bytes, need {expected}")
            }
            Self::OpaqueMismatch => f.write_str("login reply opaque dword differs from prelogin"),
            Self::LengthOverflow => f.write_str("length arithmetic overflow"),
            Self::UnexpectedState { state } => write!(f, "{state} state cannot accept this call"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Credential(error) => Some(error),
            Self::Prelogin(error) => Some(error),
            Self::Selector1(error) => Some(error),
            Self::Protection(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::GuidSource(error) => Some(error),
            Self::PreloginReply(error) => Some(error),
            Self::LoginReply(error) => Some(error),
            _ => None,
        }
    }
}

/// What the caller should do after one [`Client::advance`].
///
/// The variant holding the negotiated key deliberately has no `Debug`.
pub enum ClientOutcome {
    /// Send these exact wire bytes to the server.
    Send(Vec<u8>),
    /// No outgoing frame; supply the next inbound frame.
    AwaitFrame,
    /// The login completed.
    Done {
        /// Negotiated level-2 message key.
        message_key: MessageKey,
        /// Opaque dword echoed by both replies.
        opaque_dword: u32,
    },
    /// A typed failure ended this client.
    Failed(ClientError),
}

enum Phase {
    NotStarted,
    AwaitPreloginReply,
    AwaitLoginReply {
        opaque_dword: u32,
    },
    Done {
        message_key: MessageKey,
        opaque_dword: u32,
    },
    Failed(ClientError),
}

/// One connection's legacy LOGIN client handshake.
///
/// The container keeps the two credential digests and `K14`; it keeps no
/// password bytes. It has no `Debug` implementation so an incidental log cannot
/// print its state.
pub struct Client<S> {
    account_units: Vec<u16>,
    credential: CredentialDigests,
    k14: Key16,
    guid_source: S,
    phase: Phase,
}

impl<S: ByteSource> Client<S> {
    /// Creates a client for one account.
    ///
    /// `password` is borrowed only to derive the two compatibility digests and
    /// is not retained. `k14` is the caller's 16-byte level-1 key; `guid_source`
    /// supplies the 16 raw GUID bytes written into the `0x0412` request.
    ///
    /// # Errors
    ///
    /// [`ClientError::Credential`] when the narrowed password cannot be hashed.
    pub fn new(
        account: &str,
        password: &NarrowedPassword<'_>,
        k14: Key16,
        guid_source: S,
    ) -> Result<Self, ClientError> {
        let credential = derive_credential_digests(password).map_err(ClientError::Credential)?;
        Ok(Self {
            account_units: account.encode_utf16().collect(),
            credential,
            k14,
            guid_source,
            phase: Phase::NotStarted,
        })
    }

    /// Creates a client for one account from already-derived digests.
    ///
    /// This is the import path for a caller that holds the two compatibility
    /// digests rather than a password — a persisted binding, for example. It
    /// derives nothing and asserts no provenance, exactly like
    /// [`crate::enrollment::EnrollmentStore::register`]. Callers that hold a
    /// password use [`Client::new`] instead; no password can enter through
    /// this constructor because no parameter can carry one.
    ///
    /// # Errors
    ///
    /// Never fails today; the `Result` keeps both constructors structurally
    /// alike so a caller can treat them uniformly.
    pub fn from_digests(
        account: &str,
        credential: CredentialDigests,
        k14: Key16,
        guid_source: S,
    ) -> Result<Self, ClientError> {
        Ok(Self {
            account_units: account.encode_utf16().collect(),
            credential,
            k14,
            guid_source,
            phase: Phase::NotStarted,
        })
    }

    /// Current handshake state.
    pub fn state(&self) -> ClientState {
        match &self.phase {
            Phase::NotStarted => ClientState::NotStarted,
            Phase::AwaitPreloginReply => ClientState::AwaitPreloginReply,
            Phase::AwaitLoginReply { .. } => ClientState::AwaitLoginReply,
            Phase::Done { .. } => ClientState::Done,
            Phase::Failed(_) => ClientState::Failed,
        }
    }

    /// The negotiated message key, available only in [`ClientState::Done`].
    pub fn message_key(&self) -> Option<&MessageKey> {
        match &self.phase {
            Phase::Done { message_key, .. } => Some(message_key),
            _ => None,
        }
    }

    /// The opaque dword echoed by both replies, once known.
    pub fn opaque_dword(&self) -> Option<u32> {
        match &self.phase {
            Phase::AwaitLoginReply { opaque_dword } | Phase::Done { opaque_dword, .. } => {
                Some(*opaque_dword)
            }
            _ => None,
        }
    }

    /// Returns `true` once the login reply was accepted.
    pub fn is_done(&self) -> bool {
        matches!(self.phase, Phase::Done { .. })
    }

    /// Produces the first request frame.
    ///
    /// Equivalent to [`Client::advance`] with no inbound frame.
    pub fn start(&mut self) -> ClientOutcome {
        self.advance(None)
    }

    /// Consumes one complete inbound frame.
    ///
    /// Equivalent to [`Client::advance`] with that frame.
    pub fn step(&mut self, frame: &[u8]) -> ClientOutcome {
        self.advance(Some(frame))
    }

    /// Advances the machine with an optional inbound frame.
    ///
    /// `None` means "I have no frame yet": the call either produces the pending
    /// request after [`ClientState::NotStarted`] or returns
    /// [`ClientOutcome::AwaitFrame`]. `Done` and `Failed` are terminal and
    /// repeat their outcome without consuming a frame.
    ///
    /// Every rejection is terminal: the client moves to [`ClientState::Failed`]
    /// and later calls repeat the same typed failure.
    pub fn advance(&mut self, frame: Option<&[u8]>) -> ClientOutcome {
        match &self.phase {
            Phase::Done {
                message_key,
                opaque_dword,
            } => ClientOutcome::Done {
                message_key: *message_key,
                opaque_dword: *opaque_dword,
            },
            Phase::Failed(error) => ClientOutcome::Failed(*error),
            Phase::NotStarted => match frame {
                Some(_) => self.fail(ClientError::UnexpectedState {
                    state: ClientState::NotStarted,
                }),
                None => self.send_prelogin(),
            },
            Phase::AwaitPreloginReply => match frame {
                Some(frame) => self.handle_prelogin_reply(frame),
                None => ClientOutcome::AwaitFrame,
            },
            Phase::AwaitLoginReply { opaque_dword } => match frame {
                Some(frame) => self.handle_login_reply(frame, *opaque_dword),
                None => ClientOutcome::AwaitFrame,
            },
        }
    }

    fn fail(&mut self, error: ClientError) -> ClientOutcome {
        self.phase = Phase::Failed(error);
        ClientOutcome::Failed(error)
    }

    fn send_prelogin(&mut self) -> ClientOutcome {
        let body = match build_prelogin_body(PreloginField::Wide(&self.account_units)) {
            Ok(body) => body,
            Err(error) => return self.fail(ClientError::Prelogin(error)),
        };
        let protected = match self.protect_level1(&body) {
            Ok(protected) => protected,
            Err(error) => return self.fail(error),
        };
        let frame = match encode(
            &FrameHeader {
                byte0: CLIENT_BYTE0,
                byte3: PRELOGIN_BYTE3,
                byte4: PRELOGIN_BYTE4,
                type_word: PRELOGIN_COMMAND,
                sequence: PRELOGIN_SEQUENCE,
                opaque: 0,
            },
            &protected,
        ) {
            Ok(frame) => frame,
            Err(error) => return self.fail(ClientError::Frame(error)),
        };

        self.phase = Phase::AwaitPreloginReply;
        ClientOutcome::Send(frame)
    }

    fn handle_prelogin_reply(&mut self, frame: &[u8]) -> ClientOutcome {
        let key = self.k14;
        let context = Receive0400Context {
            caller_flag: 0,
            selector_state: PRELOGIN_SELECTOR_STATE,
            caller_key_a14: Some(&key),
            max_plaintext_len: MAX_0400_PLAINTEXT,
        };
        let received = match receive_prelogin_status0(frame, &context) {
            Ok(received) => received,
            Err(error) => return self.fail(ClientError::PreloginReply(error)),
        };

        if received.parsed.wide_units() != self.account_units.as_slice() {
            return self.fail(ClientError::AccountEchoMismatch);
        }
        let opaque_dword = received.parsed.first_u32;
        let nonce = received.parsed.second_u32;

        let mut guid = [0_u8; GUID_LEN];
        if let Err(error) = self.guid_source.fill(&mut guid) {
            return self.fail(ClientError::GuidSource(error));
        }
        let params = Selector1Params {
            byte0: CLIENT_BYTE0,
            sequence: LOGIN_SEQUENCE,
            client_dword_5ebc: opaque_dword,
            client_field_utf16: &self.account_units,
            client_dword_5f40: nonce,
            guid: Some(guid),
            flag: LOGIN_FLAG,
        };
        let body = match build_selector1_body(&params, &self.credential) {
            Ok(body) => body.body,
            Err(error) => return self.fail(ClientError::Selector1(error)),
        };
        let protected = match self.protect_level1(&body) {
            Ok(protected) => protected,
            Err(error) => return self.fail(error),
        };
        let frame = match encode(
            &FrameHeader {
                byte0: CLIENT_BYTE0,
                byte3: SELECTOR1_BYTE3,
                byte4: SELECTOR1_BYTE4,
                type_word: LOGIN_SELECTOR1_COMMAND,
                sequence: LOGIN_SEQUENCE,
                opaque: opaque_dword,
            },
            &protected,
        ) {
            Ok(frame) => frame,
            Err(error) => return self.fail(ClientError::Frame(error)),
        };

        self.phase = Phase::AwaitLoginReply { opaque_dword };
        ClientOutcome::Send(frame)
    }

    fn handle_login_reply(&mut self, frame: &[u8], expected_opaque: u32) -> ClientOutcome {
        let primary_key = Key16::from_bytes(*self.credential.primary());
        let decrypted = match decrypt_0412_zero_prefixed(frame, &primary_key, MAX_0412_PLAINTEXT) {
            Ok(decrypted) => decrypted,
            Err(error) => return self.fail(ClientError::LoginReply(error)),
        };
        let plaintext = decrypted.plaintext;
        if plaintext.len() != LOGIN_0412_RESPONSE_PLAINTEXT_LEN {
            let len = plaintext.len();
            return self.fail(ClientError::LoginReplyLength {
                len,
                expected: LOGIN_0412_RESPONSE_PLAINTEXT_LEN,
            });
        }
        let opaque_dword =
            u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
        if opaque_dword != expected_opaque {
            return self.fail(ClientError::OpaqueMismatch);
        }
        let mut key_bytes = [0_u8; 16];
        key_bytes.copy_from_slice(&plaintext[4..]);
        let message_key = MessageKey::from_bytes(key_bytes);

        self.phase = Phase::Done {
            message_key,
            opaque_dword,
        };
        ClientOutcome::Done {
            message_key,
            opaque_dword,
        }
    }

    /// Level-1 protects `body` with the connection key and deterministic
    /// zero padding/salt bytes.
    ///
    /// The native client fills those bytes from its own generator; receivers
    /// ignore them, so a fixed placeholder keeps runs reproducible without
    /// weakening the envelope's structural checks.
    fn protect_level1(&self, body: &[u8]) -> Result<Vec<u8>, ClientError> {
        let entropy = level1_entropy(body.len())?;
        protect_level(ProtectionLevel::Level1, body, &self.k14, &entropy)
            .map_err(ClientError::Protection)
    }
}

/// Builds the deterministic zero entropy/salt placeholder for a level-1 body.
fn level1_entropy(plaintext_len: usize) -> Result<Vec<u8>, ClientError> {
    let padded = envelope_len(plaintext_len).ok_or(ClientError::LengthOverflow)?;
    let pad = padded
        .checked_sub(plaintext_len)
        .and_then(|value| value.checked_sub(10))
        .ok_or(ClientError::LengthOverflow)?;
    let entropy_len = pad.checked_add(3).ok_or(ClientError::LengthOverflow)?;
    Ok(vec![0_u8; entropy_len])
}
