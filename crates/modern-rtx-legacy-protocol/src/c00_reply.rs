//! Strict `0x0c00` reply status parser.
//!
//! [`parse_c00_reply_status`] takes one complete reply frame, an explicit caller
//! key and explicit limits, strictly decodes the frame, requires command
//! `0x0c00`, applies the existing level-2 unprotect with the caller plaintext
//! cap, and classifies the resulting body:
//!
//! * empty body — [`C00ReplyBody::Empty`], there is no status byte at all;
//! * exactly one byte `0x01` — [`C00ReplyBody::Accepted`];
//! * exactly one byte `0x02` — [`C00ReplyBody::Refused`];
//! * any other length or value — [`C00ReplyBody::UnrecognisedStatus`], which
//!   carries the observed length and first byte and never guesses acceptance.
//!
//! # Evidence and limits
//!
//! In the captured login session `0x01` and `0x02` were the only two status
//! values observed across all 45 inbound `0x0c00` reply bodies, and the `0x01`
//! reply accompanied the one chat text message. "Accepted by the server" is
//! **not** proven to mean delivered, read, stored or addressed to the intended
//! peer. A structural parse succeeds only over the caller's key and limits; it
//! is not an authenticity or integrity check, and a wrong key can decrypt into
//! a well-formed-looking body.

use core::fmt;

use crate::frame::decode;
use crate::protection::{ProtectionLevel, unprotect_level};
use crate::tea::Key16;

/// The command word required on a `0x0c00` reply frame.
pub const REPLY_C00_COMMAND: u16 = 0x0c00;

/// Local maximum accepted reply frame total length, a profile bound.
pub const MAX_REPLY_FRAME_TOTAL: u16 = 8192;

/// Local maximum accepted decrypted reply plaintext length, a profile bound.
///
/// The observed replies were empty or one byte; sixteen bytes leave room for a
/// small status word without accepting an arbitrary blob.
pub const MAX_REPLY_PLAINTEXT_BYTES: usize = 16;

/// Explicit caller limits for [`parse_c00_reply_status`].
///
/// There is no default. `max_frame_total` must be in `14..=8192` and
/// `max_plaintext_len` in `0..=16`; anything else is
/// [`C00ReplyError::InvalidLimits`] before any frame work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C00ReplyLimits {
    /// Maximum accepted total frame length, in `14..=8192`.
    pub max_frame_total: u16,
    /// Maximum accepted decrypted plaintext length, in `0..=16`.
    pub max_plaintext_len: usize,
}

/// Classification of one decrypted `0x0c00` reply body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C00ReplyBody {
    /// The body was empty; the reply carries no status byte.
    Empty,
    /// The body was the single byte `0x01`.
    Accepted,
    /// The body was the single byte `0x02`.
    Refused,
    /// The body was some other length or value.
    UnrecognisedStatus {
        /// Observed body length in bytes.
        len: usize,
        /// First body byte, or `0` for an empty body (already covered by [`Self::Empty`]).
        first: u8,
    },
}

impl fmt::Display for C00ReplyBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty reply body"),
            Self::Accepted => f.write_str("accepted (0x01)"),
            Self::Refused => f.write_str("refused (0x02)"),
            Self::UnrecognisedStatus { len, first } => {
                write!(f, "unrecognised status: {len} bytes, first {first:#04x}")
            }
        }
    }
}

/// Failure while validating limits, decoding a frame or unprotecting a body.
///
/// The variants are unit-only: no frame error, command word, key byte or
/// decrypted body byte is carried or formatted through a source chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C00ReplyError {
    /// A caller limit is outside the local profile range.
    InvalidLimits,
    /// The complete frame was structurally invalid.
    InvalidFrame,
    /// The frame command word is not [`REPLY_C00_COMMAND`].
    UnexpectedCommand,
    /// The level-2 unprotect rejected the body structurally.
    Unprotect,
}

impl fmt::Display for C00ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid limits"),
            Self::InvalidFrame => f.write_str("invalid frame"),
            Self::UnexpectedCommand => f.write_str("unexpected command"),
            Self::Unprotect => f.write_str("unprotect failure"),
        }
    }
}

impl std::error::Error for C00ReplyError {}

fn classify(plaintext: &[u8]) -> C00ReplyBody {
    match plaintext {
        [] => C00ReplyBody::Empty,
        [0x01] => C00ReplyBody::Accepted,
        [0x02] => C00ReplyBody::Refused,
        [first, ..] => C00ReplyBody::UnrecognisedStatus {
            len: plaintext.len(),
            first: *first,
        },
    }
}

/// Decrypts and classifies one complete `0x0c00` reply frame.
///
/// Validation order is limits legality, strict frame decode, exact command
/// check, then the existing level-2 unprotect with the caller plaintext cap. The
/// key is never derived, selected from the header or taken from a previous
/// exchange. The caller frame, key and limits are borrowed read-only.
///
/// A returned [`C00ReplyBody::Accepted`] means only that the server replied with
/// `0x01`; delivery, read state and intended recipient are unproven.
pub fn parse_c00_reply_status(
    frame_bytes: &[u8],
    key: &Key16,
    limits: &C00ReplyLimits,
) -> Result<C00ReplyBody, C00ReplyError> {
    if limits.max_frame_total < crate::frame::LENGTH_BASE
        || limits.max_frame_total > MAX_REPLY_FRAME_TOTAL
        || limits.max_plaintext_len > MAX_REPLY_PLAINTEXT_BYTES
    {
        return Err(C00ReplyError::InvalidLimits);
    }

    let frame =
        decode(frame_bytes, limits.max_frame_total).map_err(|_| C00ReplyError::InvalidFrame)?;
    if frame.header.type_word != REPLY_C00_COMMAND {
        return Err(C00ReplyError::UnexpectedCommand);
    }
    let plaintext = unprotect_level(
        ProtectionLevel::Level2,
        frame.body,
        Some(key),
        limits.max_plaintext_len,
    )
    .map_err(|_| C00ReplyError::Unprotect)?;

    Ok(classify(&plaintext))
}
