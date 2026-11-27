//! Strict offline `0x0c01` decrypt and raw offline-message TXT field split.
//!
//! [`decrypt_message_c01`] takes one complete frame, an explicit caller key and
//! explicit limits, strictly decodes the frame, requires command `0x0c01`, and
//! applies the existing level-2 unprotect. [`parse_offmsg_txt`] then splits the
//! retained TXT branch field sequence `F1..F26` from an explicit plaintext body
//! without allocating or interpreting field content.
//!
//! Nothing here reads a network, keeps a session, dispatches a callback,
//! authenticates a key, decides a charset or produces displayable text. A
//! structural success is not evidence of data authenticity or of acceptance by
//! a real legacy server. The frame header is returned verbatim and is never
//! correlated with a previous exchange.
//!
//! The TXT field widths and their declared-byte-length prefixes follow the
//! `0x1004a620` decode path. The native path also
//! builds CString copies that are not bounded by the declared prefix and falls
//! back to initialized defaults on bounds failures; this module does neither.
//! It returns exact borrowed raw spans, including any terminator byte and any
//! embedded zero, and leaves later interpretation to the caller. Declared field
//! lengths are checked against the caller field cap before the remaining length,
//! so an over-cap declaration is reported as a field-cap failure rather than a
//! truncation.
//!
//! The module and command selectors are compared as little-endian UTF-16 code
//! units against their retained ASCII literals. The payload must have an even
//! byte count and every code unit must be ASCII (`< 0x80`, high byte zero) and
//! equal to the corresponding literal unit under ASCII-only case folding
//! (`A-Z`/`a-z`); the payload must be the literal units or those units followed
//! by exactly one `U+0000` unit. Odd counts, embedded `U+0000` units,
//! non-ASCII units and extra content are rejected. This is an ASCII case
//! profile, not the native locale/wide comparison and not Unicode case folding:
//! only the 26 ASCII letters are folded, no locale or Turkish-I rule applies,
//! and no trimming, NUL scan or normalization occurs.

use core::fmt;

use crate::frame::{FrameHeader, decode};
use crate::protection::{ProtectionLevel, unprotect_level};
use crate::tea::Key16;

/// The command word required on a `0x0c01` receive frame.
pub const MESSAGE_C01_COMMAND: u16 = 0x0c01;

/// Local maximum accepted frame total length, a profile bound.
///
/// This is not a universal RTX receiver limit.
pub const MAX_C01_FRAME_TOTAL: u16 = 8192;

/// Local maximum accepted decrypted plaintext length, a profile bound.
pub const MAX_C01_PLAINTEXT_BYTES: usize = 8192;

/// Local maximum accepted length of any single TXT field payload.
pub const MAX_OFFMSG_FIELD_BYTES: usize = 8192;

/// Retained selector literals, as ASCII code units compared against little-endian
/// UTF-16 pairs.
const MODULE_LITERAL: &[u8] = b"Tencent.RTX.OffMsgModule";
const COMMAND_LITERAL: &[u8] = b"GET_OFFMSG_TXT_EX3";

/// Explicit caller limits for [`decrypt_message_c01`].
///
/// There is no default. `max_frame_total` must be in `14..=8192` and
/// `max_plaintext_len` in `0..=8192`; anything else is rejected as
/// [`C01DecryptError::InvalidLimits`] before any frame work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C01DecryptLimits {
    /// Maximum accepted total frame length, in `14..=8192`.
    pub max_frame_total: u16,
    /// Maximum accepted decrypted plaintext length, in `0..=8192`.
    pub max_plaintext_len: usize,
}

/// A structurally successful `0x0c01` decrypt result.
///
/// The header is the raw decoded header and the plaintext is newly owned. No
/// authenticity, correlation or business result is implied.
pub struct DecryptedMessageC01 {
    /// Opaque frame header; the raw frame is not modified.
    pub header: FrameHeader,
    /// Newly owned decrypted plaintext bytes.
    pub plaintext: Vec<u8>,
}

/// Failure while validating limits, decoding a frame or unprotecting a body.
///
/// The variants are unit-only: no frame error, observed terminator byte,
/// decrypted trailer byte, command word, key byte or raw frame byte is carried
/// or formatted, directly or through a source chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C01DecryptError {
    /// A caller limit is outside the local profile range.
    InvalidLimits,
    /// The complete frame was structurally invalid.
    InvalidFrame,
    /// The frame command word is not [`MESSAGE_C01_COMMAND`].
    UnexpectedCommand,
    /// The level-2 unprotect rejected the body structurally.
    Unprotect,
}

impl fmt::Display for C01DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid limits"),
            Self::InvalidFrame => f.write_str("invalid frame"),
            Self::UnexpectedCommand => f.write_str("unexpected command"),
            Self::Unprotect => f.write_str("unprotect failure"),
        }
    }
}

impl std::error::Error for C01DecryptError {}

/// Decodes and level-2 decrypts one complete `0x0c01` frame.
///
/// Validation order is limits legality, strict frame decode, exact command
/// check, then the existing level-2 unprotect with the caller plaintext cap.
/// The key is never derived, selected from the header or taken from a previous
/// exchange; there is no zero-prefix handling and no key fallback. The caller
/// frame, key and limits are borrowed read-only and are not modified.
pub fn decrypt_message_c01(
    frame_bytes: &[u8],
    key: &Key16,
    limits: &C01DecryptLimits,
) -> Result<DecryptedMessageC01, C01DecryptError> {
    if limits.max_frame_total < crate::frame::LENGTH_BASE
        || limits.max_frame_total > MAX_C01_FRAME_TOTAL
        || limits.max_plaintext_len > MAX_C01_PLAINTEXT_BYTES
    {
        return Err(C01DecryptError::InvalidLimits);
    }

    let frame =
        decode(frame_bytes, limits.max_frame_total).map_err(|_| C01DecryptError::InvalidFrame)?;
    if frame.header.type_word != MESSAGE_C01_COMMAND {
        return Err(C01DecryptError::UnexpectedCommand);
    }
    let plaintext = unprotect_level(
        ProtectionLevel::Level2,
        frame.body,
        Some(key),
        limits.max_plaintext_len,
    )
    .map_err(|_| C01DecryptError::Unprotect)?;

    Ok(DecryptedMessageC01 {
        header: frame.header,
        plaintext,
    })
}

/// Explicit caller limits for [`parse_offmsg_txt`].
///
/// There is no default. Both bounds must be in `0..=8192`; anything else is
/// [`OffMsgError::InvalidLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffMsgLimits {
    /// Maximum accepted body length, in `0..=8192`.
    pub max_body_bytes: usize,
    /// Maximum accepted length of one field payload, in `0..=8192`.
    pub max_field_bytes: usize,
}

/// One numbered TXT-branch field, used for error positions only.
///
/// Both a length prefix and its payload use their own field number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffMsgField {
    /// First big-endian `u16`.
    F1,
    /// First big-endian `u32`.
    F2,
    /// Second big-endian `u16`.
    F3,
    /// First discarded big-endian `u32`, retained as an opaque number.
    F4,
    /// Third big-endian `u32`.
    F5,
    /// Module length prefix (`u8`).
    F6,
    /// Module string payload.
    F7,
    /// Second field length prefix (`u16`).
    F8,
    /// Second string payload.
    F9,
    /// Third field length prefix (`u8`).
    F10,
    /// Third string payload.
    F11,
    /// Fourth field length prefix (`u16`).
    F12,
    /// Fourth string payload.
    F13,
    /// Fifth field length prefix (`u8`).
    F14,
    /// Fifth payload, an opaque binary blob.
    F15,
    /// Second discarded big-endian `u16`, retained as an opaque number.
    F16,
    /// Command length prefix (`u8`).
    F17,
    /// Command payload.
    F18,
    /// Control byte.
    F19,
    /// Message-type length prefix (`u8`).
    F20,
    /// Message-type payload.
    F21,
    /// Receiver length prefix (`u16`).
    F22,
    /// Receiver payload.
    F23,
    /// Message-text length prefix (`u16`).
    F24,
    /// Message-text payload.
    F25,
    /// Trailing big-endian `u32`.
    F26,
}

/// A strictly split TXT-branch envelope over the caller's body.
///
/// Every slice is an exact borrowed byte span from the input body, including a
/// possible zero terminator and any embedded zero. No slice is decoded, trimmed
/// or converted, and no derived string is produced. `f4` and `f16` are retained
/// as opaque numbers even though the native path discards them. Their business
/// meanings are unknown.
///
/// The receiver field keeps the modern spelling; the native property literal is
/// `Reciever`.
pub struct OffMsgTxtEnvelope<'a> {
    /// First big-endian `u16`, opaque.
    pub f1: u16,
    /// First big-endian `u32`, opaque.
    pub f2: u32,
    /// Second big-endian `u16`, opaque.
    pub f3: u16,
    /// First discarded big-endian `u32`, opaque.
    pub f4: u32,
    /// Third big-endian `u32`, opaque.
    pub f5: u32,
    /// Module string payload, raw bytes.
    pub module: &'a [u8],
    /// Second string payload, raw bytes.
    pub f9: &'a [u8],
    /// Third string payload, raw bytes.
    pub f11: &'a [u8],
    /// Fourth string payload, raw bytes.
    pub f13: &'a [u8],
    /// Fifth payload, raw binary bytes.
    pub f15: &'a [u8],
    /// Second discarded big-endian `u16`, opaque.
    pub f16: u16,
    /// Command payload, raw bytes.
    pub command: &'a [u8],
    /// Control byte; the parsed profile only accepts zero.
    pub control: u8,
    /// Message-type payload, raw bytes.
    pub msg_type: &'a [u8],
    /// Receiver payload, raw bytes.
    pub receiver: &'a [u8],
    /// Message-text payload, raw bytes.
    pub msg_txt: &'a [u8],
    /// Trailing big-endian `u32`, opaque.
    pub f26: u32,
}

/// Failure while validating limits or splitting the TXT field sequence.
///
/// Variants carry only a field number, an offset, a length or a count; no body
/// byte, field value or selector content is stored or formatted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffMsgError {
    /// A caller limit is outside the local profile range.
    InvalidLimits,
    /// The body exceeds the caller body cap.
    BodyTooLarge {
        /// Supplied body length.
        len: usize,
        /// Caller maximum.
        max: usize,
    },
    /// The body ended before a field prefix or payload could be read.
    Truncated {
        /// Field whose read needed more bytes.
        field: OffMsgField,
        /// Body byte offset of the read.
        offset: usize,
        /// Bytes the read needed.
        needed: usize,
        /// Bytes remaining at that offset.
        remaining: usize,
    },
    /// A declared payload length exceeds the caller field cap.
    FieldTooLong {
        /// Payload field with the declared length.
        field: OffMsgField,
        /// Declared payload length.
        len: usize,
        /// Caller maximum.
        max: usize,
    },
    /// The module selector is not the strict expected literal.
    UnsupportedModule,
    /// The command selector is not the strict expected literal.
    UnsupportedCommand,
    /// The control byte is nonzero.
    UnsupportedControl,
    /// Bytes remain after `F26`.
    TrailingBytes {
        /// Remaining byte count.
        len: usize,
    },
    /// Checked cursor arithmetic overflowed.
    LengthOverflow,
}

impl fmt::Display for OffMsgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid limits"),
            Self::BodyTooLarge { len, max } => {
                write!(f, "body length {len} exceeds {max}")
            }
            Self::Truncated {
                field,
                offset,
                needed,
                remaining,
            } => write!(
                f,
                "{field:?} at offset {offset} needs {needed} bytes, {remaining} remain"
            ),
            Self::FieldTooLong { field, len, max } => {
                write!(f, "{field:?} length {len} exceeds {max}")
            }
            Self::UnsupportedModule => f.write_str("unsupported module"),
            Self::UnsupportedCommand => f.write_str("unsupported command"),
            Self::UnsupportedControl => f.write_str("unsupported control"),
            Self::TrailingBytes { len } => write!(f, "{len} trailing bytes"),
            Self::LengthOverflow => f.write_str("length calculation overflowed"),
        }
    }
}

impl std::error::Error for OffMsgError {}

struct Cursor<'a> {
    body: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn remaining(&self) -> usize {
        self.body.len() - self.offset
    }

    fn truncated(&self, field: OffMsgField, needed: usize) -> OffMsgError {
        OffMsgError::Truncated {
            field,
            offset: self.offset,
            needed,
            remaining: self.remaining(),
        }
    }

    fn read_u8(&mut self, field: OffMsgField) -> Result<u8, OffMsgError> {
        if self.remaining() < 1 {
            return Err(self.truncated(field, 1));
        }
        let value = self.body[self.offset];
        self.offset += 1;
        Ok(value)
    }

    fn read_be16(&mut self, field: OffMsgField) -> Result<u16, OffMsgError> {
        if self.remaining() < 2 {
            return Err(self.truncated(field, 2));
        }
        let value = u16::from_be_bytes([self.body[self.offset], self.body[self.offset + 1]]);
        self.offset += 2;
        Ok(value)
    }

    fn read_be32(&mut self, field: OffMsgField) -> Result<u32, OffMsgError> {
        if self.remaining() < 4 {
            return Err(self.truncated(field, 4));
        }
        let value = u32::from_be_bytes([
            self.body[self.offset],
            self.body[self.offset + 1],
            self.body[self.offset + 2],
            self.body[self.offset + 3],
        ]);
        self.offset += 4;
        Ok(value)
    }

    fn take(
        &mut self,
        field: OffMsgField,
        len: usize,
        max_field_bytes: usize,
    ) -> Result<&'a [u8], OffMsgError> {
        if len > max_field_bytes {
            return Err(OffMsgError::FieldTooLong {
                field,
                len,
                max: max_field_bytes,
            });
        }
        if self.remaining() < len {
            return Err(self.truncated(field, len));
        }
        let start = self.offset;
        self.offset = self
            .offset
            .checked_add(len)
            .ok_or(OffMsgError::LengthOverflow)?;
        Ok(&self.body[start..self.offset])
    }
}

fn matches_selector(value: &[u8], literal: &[u8]) -> bool {
    if !value.len().is_multiple_of(2) {
        return false;
    }
    let units = value.len() / 2;
    if units != literal.len() && units != literal.len() + 1 {
        return false;
    }
    for (index, &expected) in literal.iter().enumerate() {
        let low = value[2 * index];
        let high = value[2 * index + 1];
        if high != 0 || !low.eq_ignore_ascii_case(&expected) {
            return false;
        }
    }
    if units == literal.len() + 1 {
        return value[2 * literal.len()] == 0 && value[2 * literal.len() + 1] == 0;
    }
    true
}

/// Splits the retained `GET_OFFMSG_TXT_EX3` field sequence from `body`.
///
/// Validation order is limits legality, body length cap, then the strict
/// `F1..F26` sequence. Each declared payload length is checked against the
/// caller field cap before the remaining body length. The module selector must
/// be the little-endian UTF-16 encoding of `Tencent.RTX.OffMsgModule` and the
/// command selector the little-endian UTF-16 encoding of `GET_OFFMSG_TXT_EX3`,
/// each compared unit by unit with ASCII-only case folding and optionally one
/// terminating `U+0000` unit; a nonzero control byte stops the parse before the
/// TXT fields. The body must end exactly after `F26`.
///
/// The result borrows `body`, performs no allocation, converts no field and
/// synthesizes no default. A successful split is structure only: no charset,
/// terminated-length convention, authenticity or delivery conclusion follows.
pub fn parse_offmsg_txt<'a>(
    body: &'a [u8],
    limits: &OffMsgLimits,
) -> Result<OffMsgTxtEnvelope<'a>, OffMsgError> {
    if limits.max_body_bytes > MAX_C01_PLAINTEXT_BYTES
        || limits.max_field_bytes > MAX_OFFMSG_FIELD_BYTES
    {
        return Err(OffMsgError::InvalidLimits);
    }
    if body.len() > limits.max_body_bytes {
        return Err(OffMsgError::BodyTooLarge {
            len: body.len(),
            max: limits.max_body_bytes,
        });
    }

    let mut cursor = Cursor { body, offset: 0 };
    let f1 = cursor.read_be16(OffMsgField::F1)?;
    let f2 = cursor.read_be32(OffMsgField::F2)?;
    let f3 = cursor.read_be16(OffMsgField::F3)?;
    let f4 = cursor.read_be32(OffMsgField::F4)?;
    let f5 = cursor.read_be32(OffMsgField::F5)?;
    let module_len = usize::from(cursor.read_u8(OffMsgField::F6)?);
    let module = cursor.take(OffMsgField::F7, module_len, limits.max_field_bytes)?;
    if !matches_selector(module, MODULE_LITERAL) {
        return Err(OffMsgError::UnsupportedModule);
    }
    let f9_len = usize::from(cursor.read_be16(OffMsgField::F8)?);
    let f9 = cursor.take(OffMsgField::F9, f9_len, limits.max_field_bytes)?;
    let f11_len = usize::from(cursor.read_u8(OffMsgField::F10)?);
    let f11 = cursor.take(OffMsgField::F11, f11_len, limits.max_field_bytes)?;
    let f13_len = usize::from(cursor.read_be16(OffMsgField::F12)?);
    let f13 = cursor.take(OffMsgField::F13, f13_len, limits.max_field_bytes)?;
    let f15_len = usize::from(cursor.read_u8(OffMsgField::F14)?);
    let f15 = cursor.take(OffMsgField::F15, f15_len, limits.max_field_bytes)?;
    let f16 = cursor.read_be16(OffMsgField::F16)?;
    let command_len = usize::from(cursor.read_u8(OffMsgField::F17)?);
    let command = cursor.take(OffMsgField::F18, command_len, limits.max_field_bytes)?;
    if !matches_selector(command, COMMAND_LITERAL) {
        return Err(OffMsgError::UnsupportedCommand);
    }
    let control = cursor.read_u8(OffMsgField::F19)?;
    if control != 0 {
        return Err(OffMsgError::UnsupportedControl);
    }
    let msg_type_len = usize::from(cursor.read_u8(OffMsgField::F20)?);
    let msg_type = cursor.take(OffMsgField::F21, msg_type_len, limits.max_field_bytes)?;
    let receiver_len = usize::from(cursor.read_be16(OffMsgField::F22)?);
    let receiver = cursor.take(OffMsgField::F23, receiver_len, limits.max_field_bytes)?;
    let msg_txt_len = usize::from(cursor.read_be16(OffMsgField::F24)?);
    let msg_txt = cursor.take(OffMsgField::F25, msg_txt_len, limits.max_field_bytes)?;
    let f26 = cursor.read_be32(OffMsgField::F26)?;

    if cursor.offset != body.len() {
        return Err(OffMsgError::TrailingBytes {
            len: body.len() - cursor.offset,
        });
    }

    Ok(OffMsgTxtEnvelope {
        f1,
        f2,
        f3,
        f4,
        f5,
        module,
        f9,
        f11,
        f13,
        f15,
        f16,
        command,
        control,
        msg_type,
        receiver,
        msg_txt,
        f26,
    })
}
