//! Transport-free legacy LOGIN server handshake state machine.
//!
//! One [`Session`] owns one connection's handshake state. [`Session::step`]
//! takes one complete wire frame and returns [`SessionOutcome`]: a reply frame
//! to send, no reply, or a typed terminal failure. There is no socket, no clock
//! read and no error path that panics on network input.
//!
//! # Sequence
//!
//! 1. peer `0x0400`, level 1: the 16-byte level-1 key echo is the session key
//!    `K14`, so the server needs no shared secret. Plaintext is
//!    `status || u8 n || account UTF-16LE || 00 00`.
//! 2. reply `0x0400`, level 2 under `K14`: the 23-byte status-0 body built by
//!    the protocol crate, with the account's opaque dword in header bytes
//!    `+9..+13`.
//! 3. peer `0x0412`, level 1 under the same `K14`: account, selector `1`, two
//!    16-byte inner blobs, GUID and flag.
//! 4. reply `0x0412`, level 2 under the credential primary digest: the 20-byte
//!    `BE32 opaque || 16-byte message key`, again with the opaque dword in the
//!    header.
//!
//! The inner blob keys are the credential digests stored at enrollment, never
//! anything derived from this connection. Both blobs must decrypt to the nonce
//! this server generated in step 2.
//!
//! # Not authentication proof
//!
//! A successful handshake means this implementation accepted the frames it
//! believes the legacy client sends. It is not evidence that the real server or
//! the real client interoperates.

use core::fmt;

use modern_rtx_legacy_protocol::credential::CredentialDigests;
use modern_rtx_legacy_protocol::frame::{
    Frame, FrameError, FrameHeader, RTXLOGIN_PROFILE_MAX_TOTAL, decode, encode,
};
use modern_rtx_legacy_protocol::login_response::{LoginResponseError, build_0412_response_body};
use modern_rtx_legacy_protocol::prelogin::PRELOGIN_COMMAND;
use modern_rtx_legacy_protocol::prelogin_response::{
    Status0BuildError, Status0ResponseParams, build_status0_body,
};
use modern_rtx_legacy_protocol::protection::{
    ProtectError, ProtectionLevel, UnprotectError, protect_without_entropy, unprotect_level,
};
use modern_rtx_legacy_protocol::selector1::{INNER_BLOB_LEN, LOGIN_SELECTOR1_COMMAND};
use modern_rtx_legacy_protocol::tea::Key16;

/// The negotiated level-2 message key.
///
/// This reuses the protocol crate's [`Key16`] rather than adding a parallel
/// type: it is the same 16-byte level-2 key shape, has a private field, exposes
/// only [`Key16::as_bytes`], and deliberately implements no `Debug`, `Display`
/// or `Serialize`. A `tracing::debug!(?key)` on it therefore does not compile.
///
/// ```
/// use modern_rtx_legacy_protocol::tea::Key16;
/// use modern_rtx_legacy_server::session::MessageKey;
/// let key: MessageKey = Key16::from_bytes([0_u8; 16]);
/// assert_eq!(key.as_bytes(), &[0_u8; 16]);
/// ```
///
/// ```compile_fail
/// use modern_rtx_legacy_protocol::tea::Key16;
/// use modern_rtx_legacy_server::session::MessageKey;
/// let key: MessageKey = Key16::from_bytes([0_u8; 16]);
/// assert!(!format!("{key:?}").is_empty());
/// ```
pub type MessageKey = Key16;

use crate::enrollment::{AccountDirectory, MAX_ACCOUNT_UNITS};

/// Maximum accepted complete-frame total during the handshake.
///
/// This is the retained `RTXLogin` receive profile (`0x1000`), reused from the
/// protocol crate rather than restated.
pub const HANDSHAKE_MAX_TOTAL: u16 = RTXLOGIN_PROFILE_MAX_TOTAL;

/// Maximum plaintext length accepted from a `0x0400` request.
pub const MAX_PRELOGIN_PLAINTEXT: usize = 2 + 2 * (MAX_ACCOUNT_UNITS + 1);

/// Maximum plaintext length accepted from a `0x0412` request.
///
/// `u8 n || account || 00 00 || selector || 10 || blob1 || 10 || blob2 ||
/// 16-byte GUID || flag`.
pub const MAX_LOGIN_PLAINTEXT: usize =
    1 + 2 * (MAX_ACCOUNT_UNITS + 1) + 1 + 1 + INNER_BLOB_LEN + 1 + INNER_BLOB_LEN + 16 + 1;

/// The selector byte the client writes in a selector-1 `0x0412` request.
pub const LOGIN_SELECTOR1: u8 = 1;

/// Which inner blob a check refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerBlob {
    /// First blob, keyed with the credential primary digest (`A+0x24`).
    Primary,
    /// Second blob, keyed with the credential secondary digest (`A+0xee`).
    Secondary,
}

impl fmt::Display for InnerBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Primary => f.write_str("primary"),
            Self::Secondary => f.write_str("secondary"),
        }
    }
}

/// Structural rejection of a decrypted handshake body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    /// The body ended before the required bytes.
    Truncated {
        /// Required body length.
        need: usize,
        /// Supplied body length.
        have: usize,
    },
    /// The declared account byte length is below two or odd.
    AccountLength {
        /// Declared byte length.
        n: u8,
    },
    /// The two bytes before the end of the account field are not `00 00`.
    AccountTerminatorMissing,
    /// A zero UTF-16 unit appears inside the account field.
    EmbeddedAccountNul {
        /// Content unit index.
        unit_index: usize,
    },
    /// The account field exceeds the accepted code-unit limit.
    AccountTooLong {
        /// Supplied content units.
        units: usize,
        /// Maximum accepted units.
        max: usize,
    },
    /// The account units are not valid UTF-16.
    InvalidAccountUtf16,
    /// A blob length marker is not `0x10`.
    BlobLengthMarker {
        /// Which blob.
        blob: InnerBlob,
        /// Observed marker byte.
        observed: u8,
    },
    /// Bytes remain after the exact expected body length.
    TrailingBytes {
        /// Exact expected length.
        consumed: usize,
        /// Supplied length.
        len: usize,
    },
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { need, have } => {
                write!(f, "body truncated: need {need} bytes, have {have}")
            }
            Self::AccountLength { n } => {
                write!(
                    f,
                    "account byte length {n} is not an even value of at least 2"
                )
            }
            Self::AccountTerminatorMissing => f.write_str("account terminator is not 00 00"),
            Self::EmbeddedAccountNul { unit_index } => {
                write!(f, "account contains a zero unit at index {unit_index}")
            }
            Self::AccountTooLong { units, max } => {
                write!(f, "account has {units} code units, maximum {max}")
            }
            Self::InvalidAccountUtf16 => f.write_str("account units are not valid UTF-16"),
            Self::BlobLengthMarker { blob, observed } => {
                write!(f, "{blob} blob length marker is {observed:#04x}, need 0x10")
            }
            Self::TrailingBytes { consumed, len } => {
                write!(f, "trailing bytes: consumed {consumed} of {len}")
            }
        }
    }
}

impl std::error::Error for BodyError {}

/// Why the handshake failed or a frame was rejected.
///
/// No variant carries a frame key, credential digest, nonce or message key, so
/// these values are safe to log and to return to a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// The complete frame was structurally invalid.
    Frame(FrameError),
    /// The command word is not valid for the current state.
    UnsupportedCommand {
        /// Observed command word.
        command: u16,
    },
    /// A level-1 body was too short to contain its 16-byte key echo.
    MissingLevel1Key {
        /// Supplied body length.
        body_len: usize,
    },
    /// A later level-1 body echoed a different key than the prelogin request.
    ///
    /// The client reuses the `K14` it generated for the whole handshake, so a
    /// changed echo means the peer switched keys or the frame is not part of
    /// this handshake.
    Level1KeyMismatch,
    /// The protection layer rejected a body.
    Protection(UnprotectError),
    /// The `0x0400` status byte is not the configured expected value.
    PreloginStatus {
        /// Observed status byte.
        observed: u8,
    },
    /// The `0x0400` plaintext body is structurally invalid.
    PreloginBody(BodyError),
    /// No enrolled account matches the account named in `0x0400`.
    UnknownAccount,
    /// The `0x0412` account differs from the `0x0400` account.
    AccountMismatch,
    /// The `0x0412` selector byte is not `1`.
    UnsupportedSelector {
        /// Observed selector byte.
        selector: u8,
    },
    /// The `0x0412` plaintext body is structurally invalid.
    LoginBody(BodyError),
    /// An inner blob did not open under its credential digest.
    InnerBlobUnprotect {
        /// Which blob.
        blob: InnerBlob,
        /// Protection failure.
        error: UnprotectError,
    },
    /// An inner blob opened but did not carry the expected nonce.
    InnerBlobNonceMismatch {
        /// Which blob.
        blob: InnerBlob,
    },
    /// A handshake command arrived after the session was authenticated.
    ReplayedHandshake {
        /// Observed command word.
        command: u16,
    },
    /// The status-0 response could not be built from validated inputs.
    Status0Build(Status0BuildError),
    /// The `0x0412` response could not be built from validated inputs.
    LoginResponse(LoginResponseError),
    /// The protection layer rejected a server-built response.
    ResponseProtect(ProtectError),
    /// The frame encoder rejected a server-built response.
    ResponseFrame(FrameError),
    /// The injected byte source could not supply the requested bytes.
    ByteSource(ByteSourceError),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => write!(f, "frame: {error}"),
            Self::UnsupportedCommand { command } => {
                write!(f, "unsupported command {command:#06x}")
            }
            Self::MissingLevel1Key { body_len } => write!(
                f,
                "level-1 body is {body_len} bytes, too short for the 16-byte key echo"
            ),
            Self::Level1KeyMismatch => {
                f.write_str("level-1 key echo differs from the prelogin key")
            }
            Self::Protection(error) => write!(f, "protection: {error}"),
            Self::PreloginStatus { observed } => {
                write!(
                    f,
                    "prelogin status {observed:#04x} is not the expected value"
                )
            }
            Self::PreloginBody(error) => write!(f, "prelogin body: {error}"),
            Self::UnknownAccount => f.write_str("unknown account"),
            Self::AccountMismatch => f.write_str("login account differs from prelogin account"),
            Self::UnsupportedSelector { selector } => {
                write!(f, "unsupported login selector {selector:#04x}")
            }
            Self::LoginBody(error) => write!(f, "login body: {error}"),
            Self::InnerBlobUnprotect { blob, error } => {
                write!(f, "{blob} inner blob: {error}")
            }
            Self::InnerBlobNonceMismatch { blob } => {
                write!(f, "{blob} inner blob does not carry the expected nonce")
            }
            Self::ReplayedHandshake { command } => {
                write!(f, "handshake command {command:#06x} after authentication")
            }
            Self::Status0Build(error) => write!(f, "status-0 response: {error}"),
            Self::LoginResponse(error) => write!(f, "login response: {error}"),
            Self::ResponseProtect(error) => write!(f, "response protection: {error}"),
            Self::ResponseFrame(error) => write!(f, "response frame: {error}"),
            Self::ByteSource(error) => write!(f, "byte source: {error}"),
        }
    }
}

impl std::error::Error for SessionError {}

/// Observed-handshake defaults that the caller may override.
///
/// These are recorded observations, not proven server requirements: the client
/// sent status `0x02`, the response carried selector byte `0x00`, and this
/// server accepts that combination by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionConfig {
    /// Prelogin status byte the server accepts from the client.
    pub expected_prelogin_status: u8,
    /// Trailing selector byte written into the status-0 response.
    pub response_selector_byte: u8,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            expected_prelogin_status: 0x02,
            response_selector_byte: 0x00,
        }
    }
}

/// Why a [`ByteSource`] could not fill a request.
///
/// The variant carries lengths only, never the requested bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteSourceError {
    /// The source had fewer bytes left than the request needed.
    ///
    /// Nothing was consumed, so a later, smaller request can still succeed.
    Exhausted {
        /// Bytes the caller asked for.
        needed: usize,
        /// Bytes the source still held.
        available: usize,
    },
}

impl fmt::Display for ByteSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted { needed, available } => {
                write!(f, "source exhausted: need {needed} bytes, have {available}")
            }
        }
    }
}

impl std::error::Error for ByteSourceError {}

/// Injected source of nonce and message-key bytes.
///
/// The state machine never reads a clock or OS entropy. Production callers
/// inject a CSPRNG; tests, the simulator and the replay tools inject a
/// deterministic source. A source that cannot supply the request fails with a
/// typed [`ByteSourceError`] that the session reports as
/// [`SessionError::ByteSource`]; no implementation panics.
pub trait ByteSource {
    /// Fills `out` with the next bytes of this source.
    ///
    /// # Errors
    ///
    /// [`ByteSourceError::Exhausted`] when the source cannot supply `out.len()`
    /// bytes. `out` must then be left untouched.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), ByteSourceError>;
}

/// Deterministic, non-cryptographic byte source for tests and the simulator.
///
/// Emits consecutive wrapping bytes starting at `start`. Do not use it for a
/// real deployment: the next nonce and message key are trivially predictable.
#[derive(Debug, Clone, Copy)]
pub struct CounterByteSource {
    next: u8,
}

impl CounterByteSource {
    /// Creates a source whose first emitted byte is `start`.
    pub const fn new(start: u8) -> Self {
        Self { next: start }
    }
}

impl ByteSource for CounterByteSource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), ByteSourceError> {
        for byte in out {
            *byte = self.next;
            self.next = self.next.wrapping_add(1);
        }
        Ok(())
    }
}

/// Byte source that replays one caller-supplied sequence, in order.
///
/// This is the replay path for captured material: the caller supplies exactly
/// the bytes a capture contains (a server nonce followed by a message key, for
/// example) and the session consumes them positionally. The type deliberately
/// has no `Debug` implementation, so an incidental log cannot print the
/// sequence it holds.
///
/// The source never wraps and never pads: a request larger than the remaining
/// sequence returns [`ByteSourceError::Exhausted`] and consumes nothing.
#[derive(Clone, Copy)]
pub struct FixedByteSource<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> FixedByteSource<'a> {
    /// Creates a source that yields `bytes` from the first byte onward.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// Bytes not yet consumed.
    pub const fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    /// Returns `true` once every supplied byte has been consumed.
    pub const fn is_exhausted(&self) -> bool {
        self.position >= self.bytes.len()
    }
}

impl ByteSource for FixedByteSource<'_> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), ByteSourceError> {
        let available = self.bytes.len() - self.position;
        if out.len() > available {
            return Err(ByteSourceError::Exhausted {
                needed: out.len(),
                available,
            });
        }
        let end = self.position + out.len();
        out.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        Ok(())
    }
}

/// Snapshot of the session's handshake state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Waiting for the `0x0400` prelogin request.
    AwaitPrelogin,
    /// Waiting for the `0x0412` login request.
    AwaitLogin,
    /// The handshake completed.
    Authenticated,
    /// A typed failure occurred; the session never replies again.
    Failed,
}

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AwaitPrelogin => "await-prelogin",
            Self::AwaitLogin => "await-login",
            Self::Authenticated => "authenticated",
            Self::Failed => "failed",
        })
    }
}

/// What the caller should do after one [`Session::step`].
pub enum SessionOutcome {
    /// Send these exact wire bytes to the peer.
    Send(Vec<u8>),
    /// The session is already terminal; close the connection.
    NoReply,
    /// A typed failure ended the session; close the connection.
    Failed(SessionError),
}

enum Phase {
    AwaitPrelogin,
    AwaitLogin {
        k14: Key16,
        account: String,
        credential: CredentialDigests,
        opaque_dword: u32,
        nonce: Nonce,
    },
    Authenticated {
        account: String,
        opaque_dword: u32,
        message_key: MessageKey,
    },
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    AwaitPrelogin,
    AwaitLogin,
    Authenticated,
    Failed,
}

struct LoginFields {
    account_units: Vec<u16>,
    selector: u8,
    blob1: [u8; INNER_BLOB_LEN],
    blob2: [u8; INNER_BLOB_LEN],
}

/// One connection's legacy LOGIN handshake.
///
/// The session borrows the directory for lookups and owns the injected
/// [`ByteSource`]. It keeps the negotiated message key; the container has no
/// `Debug` implementation so an incidental log cannot print it.
pub struct Session<'a, S> {
    directory: &'a dyn AccountDirectory,
    config: SessionConfig,
    source: S,
    phase: Phase,
}

impl<'a, S: ByteSource> Session<'a, S> {
    /// Creates a session in [`SessionState::AwaitPrelogin`].
    pub fn new(directory: &'a dyn AccountDirectory, config: SessionConfig, source: S) -> Self {
        Self {
            directory,
            config,
            source,
            phase: Phase::AwaitPrelogin,
        }
    }

    /// Current handshake state.
    pub fn state(&self) -> SessionState {
        match self.phase {
            Phase::AwaitPrelogin => SessionState::AwaitPrelogin,
            Phase::AwaitLogin { .. } => SessionState::AwaitLogin,
            Phase::Authenticated { .. } => SessionState::Authenticated,
            Phase::Failed => SessionState::Failed,
        }
    }

    /// The account this session is bound to, once the prelogin request named it.
    pub fn account(&self) -> Option<&str> {
        match &self.phase {
            Phase::AwaitLogin { account, .. } | Phase::Authenticated { account, .. } => {
                Some(account)
            }
            Phase::AwaitPrelogin | Phase::Failed => None,
        }
    }

    /// The enrolled account's opaque dword, once it is known.
    pub fn opaque_dword(&self) -> Option<u32> {
        match &self.phase {
            Phase::AwaitLogin { opaque_dword, .. } | Phase::Authenticated { opaque_dword, .. } => {
                Some(*opaque_dword)
            }
            Phase::AwaitPrelogin | Phase::Failed => None,
        }
    }

    /// The negotiated level-2 message key, available only after authentication.
    ///
    /// The returned [`MessageKey`] has no `Debug` or `Display`, so it cannot be
    /// formatted into a log line by accident.
    pub fn message_key(&self) -> Option<&MessageKey> {
        match &self.phase {
            Phase::Authenticated { message_key, .. } => Some(message_key),
            _ => None,
        }
    }

    /// Returns `true` once the handshake completed.
    pub fn is_authenticated(&self) -> bool {
        matches!(self.phase, Phase::Authenticated { .. })
    }

    /// Processes one complete wire frame.
    ///
    /// Every rejection is terminal: the session moves to
    /// [`SessionState::Failed`] and later calls return
    /// [`SessionOutcome::NoReply`].
    pub fn step(&mut self, frame_bytes: &[u8]) -> SessionOutcome {
        let kind = self.kind();
        if kind == Kind::Failed {
            return SessionOutcome::NoReply;
        }

        let frame = match decode(frame_bytes, HANDSHAKE_MAX_TOTAL) {
            Ok(frame) => frame,
            Err(error) => return self.fail(SessionError::Frame(error)),
        };

        match kind {
            Kind::AwaitPrelogin => self.prelogin(&frame),
            Kind::AwaitLogin => self.login(&frame),
            Kind::Authenticated => self.authenticated(frame.header.type_word),
            Kind::Failed => SessionOutcome::NoReply,
        }
    }

    fn kind(&self) -> Kind {
        match self.phase {
            Phase::AwaitPrelogin => Kind::AwaitPrelogin,
            Phase::AwaitLogin { .. } => Kind::AwaitLogin,
            Phase::Authenticated { .. } => Kind::Authenticated,
            Phase::Failed => Kind::Failed,
        }
    }

    fn fail(&mut self, error: SessionError) -> SessionOutcome {
        self.phase = Phase::Failed;
        SessionOutcome::Failed(error)
    }

    fn prelogin(&mut self, frame: &Frame<'_>) -> SessionOutcome {
        if frame.header.type_word != PRELOGIN_COMMAND {
            let command = frame.header.type_word;
            return self.fail(SessionError::UnsupportedCommand { command });
        }

        let plaintext = match unprotect_level(
            ProtectionLevel::Level1,
            frame.body,
            None,
            MAX_PRELOGIN_PLAINTEXT,
        ) {
            Ok(plaintext) => plaintext,
            Err(UnprotectError::BodyTooShort { len, .. }) => {
                return self.fail(SessionError::MissingLevel1Key { body_len: len });
            }
            Err(error) => return self.fail(SessionError::Protection(error)),
        };
        let k14 = match level1_key(frame.body) {
            Some(key) => key,
            None => {
                let body_len = frame.body.len();
                return self.fail(SessionError::MissingLevel1Key { body_len });
            }
        };

        let (status, units) = match parse_account_body(&plaintext) {
            Ok(parsed) => parsed,
            Err(error) => return self.fail(SessionError::PreloginBody(error)),
        };
        if status != self.config.expected_prelogin_status {
            return self.fail(SessionError::PreloginStatus { observed: status });
        }
        let account = match String::from_utf16(&units) {
            Ok(account) => account,
            Err(_) => return self.fail(SessionError::PreloginBody(BodyError::InvalidAccountUtf16)),
        };

        let record = match self.directory.lookup(&account) {
            Some(record) => *record,
            None => return self.fail(SessionError::UnknownAccount),
        };

        let nonce = match next_u32(&mut self.source) {
            Ok(value) => Nonce::from_u32(value),
            Err(error) => return self.fail(SessionError::ByteSource(error)),
        };
        let response_plaintext = match build_status0_body(&Status0ResponseParams {
            opaque_dword: record.opaque_dword(),
            account_units: &units,
            nonce: nonce.value(),
            selector_byte: self.config.response_selector_byte,
        }) {
            Ok(body) => body,
            Err(error) => return self.fail(SessionError::Status0Build(error)),
        };
        let protected = match protect_without_entropy(&response_plaintext, &k14) {
            Ok(body) => body,
            Err(error) => return self.fail(SessionError::ResponseProtect(error)),
        };
        let reply = match encode(
            &response_header(frame.header, PRELOGIN_COMMAND, record.opaque_dword()),
            &protected,
        ) {
            Ok(frame) => frame,
            Err(error) => return self.fail(SessionError::ResponseFrame(error)),
        };

        self.phase = Phase::AwaitLogin {
            k14,
            account,
            credential: *record.credential(),
            opaque_dword: record.opaque_dword(),
            nonce,
        };
        SessionOutcome::Send(reply)
    }

    fn login(&mut self, frame: &Frame<'_>) -> SessionOutcome {
        let (k14, account, credential, opaque_dword, nonce) = match &self.phase {
            Phase::AwaitLogin {
                k14,
                account,
                credential,
                opaque_dword,
                nonce,
            } => (*k14, account.clone(), *credential, *opaque_dword, *nonce),
            _ => return SessionOutcome::NoReply,
        };

        if frame.header.type_word != LOGIN_SELECTOR1_COMMAND {
            let command = frame.header.type_word;
            return self.fail(SessionError::UnsupportedCommand { command });
        }

        let plaintext = match unprotect_level(
            ProtectionLevel::Level1,
            frame.body,
            None,
            MAX_LOGIN_PLAINTEXT,
        ) {
            Ok(plaintext) => plaintext,
            Err(UnprotectError::BodyTooShort { len, .. }) => {
                return self.fail(SessionError::MissingLevel1Key { body_len: len });
            }
            Err(error) => return self.fail(SessionError::Protection(error)),
        };
        match level1_key(frame.body) {
            Some(echo) if echo.as_bytes() == k14.as_bytes() => {}
            Some(_) => return self.fail(SessionError::Level1KeyMismatch),
            None => {
                let body_len = frame.body.len();
                return self.fail(SessionError::MissingLevel1Key { body_len });
            }
        }

        let fields = match parse_login_body(&plaintext) {
            Ok(fields) => fields,
            Err(error) => return self.fail(SessionError::LoginBody(error)),
        };

        let login_account = match String::from_utf16(&fields.account_units) {
            Ok(value) => value,
            Err(_) => return self.fail(SessionError::LoginBody(BodyError::InvalidAccountUtf16)),
        };
        if login_account != account {
            return self.fail(SessionError::AccountMismatch);
        }
        if fields.selector != LOGIN_SELECTOR1 {
            let selector = fields.selector;
            return self.fail(SessionError::UnsupportedSelector { selector });
        }

        let expected_nonce = nonce.to_be_bytes();
        for (blob, key, bytes) in [
            (InnerBlob::Primary, credential.primary(), &fields.blob1),
            (InnerBlob::Secondary, credential.secondary(), &fields.blob2),
        ] {
            let key = Key16::from_bytes(*key);
            let blob_plaintext =
                match unprotect_level(ProtectionLevel::Level2, bytes, Some(&key), 4) {
                    Ok(value) => value,
                    Err(error) => {
                        return self.fail(SessionError::InnerBlobUnprotect { blob, error });
                    }
                };
            if blob_plaintext != expected_nonce {
                return self.fail(SessionError::InnerBlobNonceMismatch { blob });
            }
        }

        let mut message_key_bytes = [0_u8; 16];
        if let Err(error) = self.source.fill(&mut message_key_bytes) {
            return self.fail(SessionError::ByteSource(error));
        }
        let message_key = MessageKey::from_bytes(message_key_bytes);
        let primary_key = Key16::from_bytes(*credential.primary());
        let body =
            match build_0412_response_body(opaque_dword, message_key.as_bytes(), &primary_key) {
                Ok(body) => body,
                Err(error) => return self.fail(SessionError::LoginResponse(error)),
            };
        let reply = match encode(
            &response_header(frame.header, LOGIN_SELECTOR1_COMMAND, opaque_dword),
            &body,
        ) {
            Ok(frame) => frame,
            Err(error) => return self.fail(SessionError::ResponseFrame(error)),
        };

        self.phase = Phase::Authenticated {
            account,
            opaque_dword,
            message_key,
        };
        SessionOutcome::Send(reply)
    }

    fn authenticated(&mut self, command: u16) -> SessionOutcome {
        if command == PRELOGIN_COMMAND || command == LOGIN_SELECTOR1_COMMAND {
            return self.fail(SessionError::ReplayedHandshake { command });
        }
        self.fail(SessionError::UnsupportedCommand { command })
    }
}

/// Response header: the request's `byte0`, `byte3`, `byte4` and `sequence` are
/// echoed because no response-side values are known, and `opaque` is the
/// account's enrolled dword, which every reply after the prelogin request
/// carries.
fn response_header(request: FrameHeader, type_word: u16, opaque: u32) -> FrameHeader {
    FrameHeader {
        byte0: request.byte0,
        byte3: request.byte3,
        byte4: request.byte4,
        type_word,
        sequence: request.sequence,
        opaque,
    }
}

fn level1_key(body: &[u8]) -> Option<Key16> {
    let echo: &[u8; 16] = body.get(..16)?.try_into().ok()?;
    Some(Key16::from_bytes(*echo))
}

fn next_u32<S: ByteSource>(source: &mut S) -> Result<u32, ByteSourceError> {
    let mut bytes = [0_u8; 4];
    source.fill(&mut bytes)?;
    Ok(u32::from_be_bytes(bytes))
}

/// The per-handshake nonce.
///
/// It deliberately has no `Debug` or `Display`, so a nonce cannot reach a log
/// line by accident.
#[derive(Clone, Copy)]
struct Nonce(u32);

impl Nonce {
    const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    const fn value(self) -> u32 {
        self.0
    }

    const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }
}

fn decode_units(bytes: &[u8]) -> Result<Vec<u16>, BodyError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(BodyError::AccountLength {
            n: u8::try_from(bytes.len()).unwrap_or(u8::MAX),
        });
    }
    let count = bytes.len() / 2;
    if count > MAX_ACCOUNT_UNITS {
        return Err(BodyError::AccountTooLong {
            units: count,
            max: MAX_ACCOUNT_UNITS,
        });
    }
    let mut units = Vec::with_capacity(count);
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let unit = u16::from_le_bytes(*pair);
        if unit == 0 {
            return Err(BodyError::EmbeddedAccountNul { unit_index: index });
        }
        units.push(unit);
    }
    Ok(units)
}

fn parse_account_body(body: &[u8]) -> Result<(u8, Vec<u16>), BodyError> {
    let status = *body
        .first()
        .ok_or(BodyError::Truncated { need: 1, have: 0 })?;
    let length_byte = *body.get(1).ok_or(BodyError::Truncated {
        need: 2,
        have: body.len(),
    })?;
    let n = length_byte as usize;
    if n < 2 || !n.is_multiple_of(2) {
        return Err(BodyError::AccountLength { n: length_byte });
    }
    let end = 2 + n;
    if body.len() < end {
        return Err(BodyError::Truncated {
            need: end,
            have: body.len(),
        });
    }
    if body.len() > end {
        return Err(BodyError::TrailingBytes {
            consumed: end,
            len: body.len(),
        });
    }
    if body[end - 2..end] != [0x00, 0x00] {
        return Err(BodyError::AccountTerminatorMissing);
    }
    Ok((status, decode_units(&body[2..end - 2])?))
}

fn take_blob(
    body: &[u8],
    offset: &mut usize,
    blob: InnerBlob,
) -> Result<[u8; INNER_BLOB_LEN], BodyError> {
    let marker = *body.get(*offset).ok_or(BodyError::Truncated {
        need: *offset + 1,
        have: body.len(),
    })?;
    if marker != INNER_BLOB_LEN as u8 {
        return Err(BodyError::BlobLengthMarker {
            blob,
            observed: marker,
        });
    }
    let start = *offset + 1;
    let end = start + INNER_BLOB_LEN;
    if body.len() < end {
        return Err(BodyError::Truncated {
            need: end,
            have: body.len(),
        });
    }
    let mut out = [0_u8; INNER_BLOB_LEN];
    out.copy_from_slice(&body[start..end]);
    *offset = end;
    Ok(out)
}

fn parse_login_body(body: &[u8]) -> Result<LoginFields, BodyError> {
    let length_byte = *body
        .first()
        .ok_or(BodyError::Truncated { need: 1, have: 0 })?;
    let n = length_byte as usize;
    if n < 2 || !n.is_multiple_of(2) {
        return Err(BodyError::AccountLength { n: length_byte });
    }
    let account_end = 1 + n;
    if body.len() < account_end {
        return Err(BodyError::Truncated {
            need: account_end,
            have: body.len(),
        });
    }
    if body[account_end - 2..account_end] != [0x00, 0x00] {
        return Err(BodyError::AccountTerminatorMissing);
    }
    let account_units = decode_units(&body[1..account_end - 2])?;

    let selector = *body.get(account_end).ok_or(BodyError::Truncated {
        need: account_end + 1,
        have: body.len(),
    })?;
    let mut offset = account_end + 1;
    let blob1 = take_blob(body, &mut offset, InnerBlob::Primary)?;
    let blob2 = take_blob(body, &mut offset, InnerBlob::Secondary)?;

    let end = offset + 16 + 1;
    if body.len() < end {
        return Err(BodyError::Truncated {
            need: end,
            have: body.len(),
        });
    }
    if body.len() > end {
        return Err(BodyError::TrailingBytes {
            consumed: end,
            len: body.len(),
        });
    }

    Ok(LoginFields {
        account_units,
        selector,
        blob1,
        blob2,
    })
}

#[cfg(test)]
mod tests {
    use super::{ByteSource, ByteSourceError, CounterByteSource, FixedByteSource};

    #[test]
    fn fixed_source_yields_the_supplied_bytes_in_order() {
        let mut source = FixedByteSource::new(&[1, 2, 3, 4, 5, 6]);
        assert_eq!(source.remaining(), 6);

        let mut nonce = [0_u8; 4];
        assert_eq!(source.fill(&mut nonce), Ok(()));
        assert_eq!(nonce, [1, 2, 3, 4]);

        let mut tail = [0_u8; 2];
        assert_eq!(source.fill(&mut tail), Ok(()));
        assert_eq!(tail, [5, 6]);

        assert_eq!(source.remaining(), 0);
        assert!(source.is_exhausted());
    }

    #[test]
    fn fixed_source_exhaustion_is_typed_and_consumes_nothing() {
        let mut source = FixedByteSource::new(&[0xaa, 0xbb]);
        let mut out = [0x11_u8; 4];
        assert_eq!(
            source.fill(&mut out),
            Err(ByteSourceError::Exhausted {
                needed: 4,
                available: 2,
            })
        );
        assert_eq!(out, [0x11; 4]);
        assert_eq!(source.remaining(), 2);

        let mut smaller = [0_u8; 2];
        assert_eq!(source.fill(&mut smaller), Ok(()));
        assert_eq!(smaller, [0xaa, 0xbb]);
    }

    #[test]
    fn fixed_source_accepts_an_empty_request_when_exhausted() {
        let mut source = FixedByteSource::new(&[]);
        assert!(source.is_exhausted());
        assert_eq!(source.fill(&mut []), Ok(()));
    }

    #[test]
    fn counter_source_never_exhausts() {
        let mut source = CounterByteSource::new(u8::MAX);
        let mut out = [0_u8; 3];
        assert_eq!(source.fill(&mut out), Ok(()));
        assert_eq!(out, [u8::MAX, 0, 1]);
    }
}
