//! Strict encrypted `0x0400` receive composition.
//!
//! The caller supplies a complete frame, an explicit caller flag selecting the
//! observed receive mode, an explicit API-side selector state and an optional
//! caller key. The module decodes the P27 frame, rejects any command other than
//! `0x0400`, applies the P28 level-1 or level-2 unprotect, and optionally feeds
//! the resulting known plaintext into the strict P31 status-0 parser.
//!
//! The flag is not a header field and is never inferred from `byte0`, `byte3`,
//! `byte4`, the opaque dword, the embedded key-prefix bytes or the called
//! network direction. Mode 1 uses only the in-frame key; mode 2 uses only the
//! explicit caller key. There is no fallback or retry between modes or keys.
//!
//! No authentication, session, clock, challenge or business-role result is
//! produced. A successful unprotect is structural only and the parser proves
//! syntax, not authenticity.
//!
//! [`Receive0400CallbackEvent`] is an additive local-callback selector. Its
//! `PacketArrival` (3) and `QueueDelivery` (5) values are callback identifiers,
//! never wire values. The raw `caller_flag` API remains the primary interface;
//! the callback constructor only maps those two events to the existing flags.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, decode};
use crate::prelogin_response::{
    PreloginStatus0, PreloginStatus0Error, parse_prelogin_status0_exact,
};
use crate::protection::{ProtectionLevel, UnprotectError, unprotect_level};
use crate::tea::Key16;

/// Maximum effective body after `total - 14`, from the observed receive guard.
pub const MAX_0400_BODY: usize = 0xff2;

/// Maximum frame total derived from [`MAX_0400_BODY`].
pub const MAX_0400_TOTAL: u16 = 0x1000;

/// Maximum caller plaintext output limit, from the original decrypt workspace.
pub const MAX_0400_PLAINTEXT: usize = 0x1200;

/// The effective receive mode selected by the explicit caller flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Receive0400Mode {
    /// Caller flag is non-zero: in-frame key, ciphertext after the 17-byte prefix.
    Mode1EmbeddedKey,
    /// Caller flag is zero: whole body is ciphertext, explicit caller key required.
    Mode2CallerKey,
}

impl fmt::Display for Receive0400Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mode1EmbeddedKey => f.write_str("mode 1 embedded key"),
            Self::Mode2CallerKey => f.write_str("mode 2 caller key"),
        }
    }
}

/// A local callback event that can select the strict `0x0400` receive context.
///
/// `PacketArrival` is the observed event-3 receive path and maps to caller flag
/// 0 (mode 2, explicit caller key). `QueueDelivery` is the observed event-5
/// queue-drain path and maps to caller flag 1 (mode 1, in-frame key). These are
/// local callback indices, not wire values or server commands. Callback
/// eligibility (including the old node-key comparison) is established by the
/// caller and is not modeled here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Receive0400CallbackEvent {
    /// Observed event 3 (`OnPackCome` path); maps to caller flag 0.
    PacketArrival,
    /// Observed event 5 (queue-drain path); maps to caller flag 1.
    QueueDelivery,
}

impl fmt::Display for Receive0400CallbackEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketArrival => f.write_str("packet arrival"),
            Self::QueueDelivery => f.write_str("queue delivery"),
        }
    }
}

/// A local callback value outside the two strict `0x0400` adapter events.
///
/// The raw value is retained so a caller can log or route it without treating
/// it as invalid in the original dispatcher. No packet or key material is
/// stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedReceive0400CallbackEvent {
    /// The rejected local callback event value.
    pub event: u32,
}

impl fmt::Display for UnsupportedReceive0400CallbackEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported receive callback event {}", self.event)
    }
}

impl std::error::Error for UnsupportedReceive0400CallbackEvent {}

impl TryFrom<u32> for Receive0400CallbackEvent {
    type Error = UnsupportedReceive0400CallbackEvent;

    fn try_from(event: u32) -> Result<Self, Self::Error> {
        match event {
            3 => Ok(Self::PacketArrival),
            5 => Ok(Self::QueueDelivery),
            _ => Err(UnsupportedReceive0400CallbackEvent { event }),
        }
    }
}

/// Explicit receive context.
///
/// `caller_flag` is the caller's non-zero/zero selector, not a header byte.
/// `selector_state` is used only by the combined P31 parse. `caller_key_a14`
/// is required for mode 2 and ignored by mode 1. `max_plaintext_len` may be any
/// value up to [`MAX_0400_PLAINTEXT`].
#[derive(Clone, Copy)]
pub struct Receive0400Context<'a> {
    /// Explicit receive flag: non-zero selects mode 1, zero selects mode 2.
    pub caller_flag: i32,
    /// API-side selector state for the combined P31 parse.
    pub selector_state: u8,
    /// Caller key for mode 2; ignored by mode 1.
    pub caller_key_a14: Option<&'a Key16>,
    /// Explicit maximum plaintext length, at most 0x1200.
    pub max_plaintext_len: usize,
}

impl<'a> Receive0400Context<'a> {
    /// Builds a context from one supported local callback event.
    ///
    /// `PacketArrival` maps to caller flag 0 and requires `caller_key_a14` when
    /// decryption reaches mode 2. `QueueDelivery` maps to caller flag 1 and
    /// ignores the key. All other fields are supplied explicitly; this
    /// constructor performs no key or limit validation.
    pub const fn from_callback_event(
        event: Receive0400CallbackEvent,
        selector_state: u8,
        caller_key_a14: Option<&'a Key16>,
        max_plaintext_len: usize,
    ) -> Self {
        let caller_flag = match event {
            Receive0400CallbackEvent::PacketArrival => 0,
            Receive0400CallbackEvent::QueueDelivery => 1,
        };
        Self {
            caller_flag,
            selector_state,
            caller_key_a14,
            max_plaintext_len,
        }
    }
}

/// A structurally successful decrypt result.
pub struct Decrypted0400 {
    /// Effective mode selected by the caller flag.
    pub mode: Receive0400Mode,
    /// Opaque frame header; the raw frame is not modified.
    pub header: FrameHeader,
    /// Newly owned plaintext bytes.
    pub plaintext: Vec<u8>,
}

/// A decrypted and strictly parsed status-0 result.
pub struct ReceivedPreloginStatus0 {
    /// Effective mode selected by the caller flag.
    pub mode: Receive0400Mode,
    /// Opaque frame header; the raw frame is not modified.
    pub header: FrameHeader,
    /// Newly owned plaintext bytes.
    pub plaintext: Vec<u8>,
    /// Strict P31 parse of the plaintext.
    pub parsed: PreloginStatus0,
}

/// Failure while decoding, decrypting or parsing a `0x0400` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Receive0400Error {
    /// The complete frame was invalid.
    Frame(FrameError),
    /// The frame command word is not `0x0400`.
    UnsupportedCommand {
        /// Observed command word.
        command: u16,
    },
    /// The effective body is empty; the original early return was not decryption.
    EmptyNoPlaintext,
    /// The effective body exceeds the observed receive guard.
    BodyTooLarge {
        /// Supplied effective body length.
        len: usize,
        /// Maximum accepted body length.
        max: usize,
    },
    /// Mode 1 needs the 16-byte embedded key and length byte before the cipher.
    ShortEmbeddedEnvelope {
        /// Supplied body length.
        len: usize,
        /// Minimum accepted mode-1 body length.
        min: usize,
    },
    /// Mode 2 was selected without its explicit caller key.
    MissingCallerKey,
    /// The caller output limit exceeds the decrypt workspace bound.
    InvalidOutputLimit {
        /// Supplied limit.
        limit: usize,
        /// Maximum accepted limit.
        max: usize,
    },
    /// The protection layer rejected the body structurally.
    Unprotect(UnprotectError),
    /// The strict P31 status-0 parser rejected the plaintext.
    Parse(PreloginStatus0Error),
}

impl fmt::Display for Receive0400Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => write!(f, "frame: {error}"),
            Self::UnsupportedCommand { command } => {
                write!(f, "unsupported command {command:#06x}")
            }
            Self::EmptyNoPlaintext => f.write_str("empty body has no plaintext"),
            Self::BodyTooLarge { len, max } => {
                write!(f, "body length {len} exceeds {max}")
            }
            Self::ShortEmbeddedEnvelope { len, min } => {
                write!(f, "mode-1 body length {len} is below {min}")
            }
            Self::MissingCallerKey => f.write_str("mode 2 requires the caller key"),
            Self::InvalidOutputLimit { limit, max } => {
                write!(f, "output limit {limit} exceeds {max}")
            }
            Self::Unprotect(error) => write!(f, "unprotect: {error}"),
            Self::Parse(error) => write!(f, "parse: {error}"),
        }
    }
}

impl std::error::Error for Receive0400Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::Unprotect(error) => Some(error),
            Self::Parse(error) => Some(error),
            _ => None,
        }
    }
}

impl From<FrameError> for Receive0400Error {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

fn mode_for(flag: i32) -> Receive0400Mode {
    if flag != 0 {
        Receive0400Mode::Mode1EmbeddedKey
    } else {
        Receive0400Mode::Mode2CallerKey
    }
}

/// Decodes and decrypts one complete `0x0400` frame without parsing status.
///
/// The full frame is decoded with `max_total = 0x1000` derived from the
/// observed effective-body guard; this is not a claim about every receiver.
/// The command must be `0x0400` before any decryption. An empty effective body
/// is [`Receive0400Error::EmptyNoPlaintext`] before key or mode handling.
///
/// Mode 1 takes the in-frame key and the actual ciphertext after the 17-byte
/// prefix; the declared length byte is informational and the outgoing level-1
/// `L + 17 <= 255` cap is not applied to the incoming body. Mode 2 treats the
/// whole body as ciphertext and requires the explicit caller key.
pub fn decrypt_0400(
    frame_bytes: &[u8],
    context: &Receive0400Context<'_>,
) -> Result<Decrypted0400, Receive0400Error> {
    if context.max_plaintext_len > MAX_0400_PLAINTEXT {
        return Err(Receive0400Error::InvalidOutputLimit {
            limit: context.max_plaintext_len,
            max: MAX_0400_PLAINTEXT,
        });
    }

    let frame = decode(frame_bytes, MAX_0400_TOTAL)?;
    if frame.header.type_word != 0x0400 {
        return Err(Receive0400Error::UnsupportedCommand {
            command: frame.header.type_word,
        });
    }
    if frame.body.is_empty() {
        return Err(Receive0400Error::EmptyNoPlaintext);
    }
    if frame.body.len() > MAX_0400_BODY {
        return Err(Receive0400Error::BodyTooLarge {
            len: frame.body.len(),
            max: MAX_0400_BODY,
        });
    }

    let mode = mode_for(context.caller_flag);
    let plaintext = match mode {
        Receive0400Mode::Mode1EmbeddedKey => {
            if frame.body.len() < 17 {
                return Err(Receive0400Error::ShortEmbeddedEnvelope {
                    len: frame.body.len(),
                    min: 17,
                });
            }
            unprotect_level(
                ProtectionLevel::Level1,
                frame.body,
                None,
                context.max_plaintext_len,
            )
            .map_err(Receive0400Error::Unprotect)?
        }
        Receive0400Mode::Mode2CallerKey => {
            let key = context
                .caller_key_a14
                .ok_or(Receive0400Error::MissingCallerKey)?;
            unprotect_level(
                ProtectionLevel::Level2,
                frame.body,
                Some(key),
                context.max_plaintext_len,
            )
            .map_err(Receive0400Error::Unprotect)?
        }
    };

    Ok(Decrypted0400 {
        mode,
        header: frame.header,
        plaintext,
    })
}

/// Decrypts one complete `0x0400` frame and strictly parses its status-0 body.
///
/// The P31 parse uses `context.selector_state` explicitly; no default selector
/// is synthesized. The raw frame is only borrowed and is never modified.
pub fn receive_prelogin_status0(
    frame_bytes: &[u8],
    context: &Receive0400Context<'_>,
) -> Result<ReceivedPreloginStatus0, Receive0400Error> {
    let decrypted = decrypt_0400(frame_bytes, context)?;
    let parsed = parse_prelogin_status0_exact(&decrypted.plaintext, context.selector_state)
        .map_err(Receive0400Error::Parse)?;
    Ok(ReceivedPreloginStatus0 {
        mode: decrypted.mode,
        header: decrypted.header,
        plaintext: decrypted.plaintext,
        parsed,
    })
}
