//! Strict known-plaintext parser and offline builder for the legacy `0x0400`
//! status-0 response.
//!
//! The caller must already have routed and decrypted a `0x400` payload to a
//! plaintext body; this module does not decrypt, validate authentication or
//! derive a selector default. It parses one complete canonical status-0 body
//! and exposes response-side wide units independently of selector-1 input.
//!
//! [`build_status0_body`] emits the observed 23-byte status-0 layout for
//! explicit caller inputs. Producing a well-formed body proves nothing about a
//! real server's acceptance, and no parsed or built value is an authentication
//! result.
//!
//! Field business roles are unproven. The two integers are returned raw, not
//! named time, challenge, password or account, and no server acceptance or
//! login-success state is produced.

use core::fmt;

/// Stage that failed while reading a status-0 body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreloginStatus0Stage {
    /// Status byte at offset `0`.
    Status,
    /// First big-endian `u32` at `1..5`.
    FirstU32,
    /// UTF-16 byte-length byte at offset `5`.
    LengthByte,
    /// UTF-16 field starting at offset `6`.
    String,
    /// Second big-endian `u32` after the string field.
    SecondU32,
}

impl fmt::Display for PreloginStatus0Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status => f.write_str("status"),
            Self::FirstU32 => f.write_str("first u32"),
            Self::LengthByte => f.write_str("length byte"),
            Self::String => f.write_str("string"),
            Self::SecondU32 => f.write_str("second u32"),
        }
    }
}

/// Why a UTF-16 field is not canonical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonCanonicalStringReason {
    /// The byte length is below the two-byte terminator.
    TooShort {
        /// Declared byte length.
        length: u8,
    },
    /// The byte length is odd.
    OddLength {
        /// Declared byte length.
        length: u8,
    },
    /// The byte length exceeds the 126-unit maximum.
    TooLong {
        /// Declared byte length.
        length: u8,
    },
    /// The final two bytes are not `00 00`.
    MissingTerminator {
        /// Absolute body index of the expected terminator.
        index: usize,
    },
    /// A zero UTF-16 unit occurs before the terminator.
    EmbeddedNul {
        /// Content unit index (terminator excluded).
        unit_index: usize,
    },
}

impl fmt::Display for NonCanonicalStringReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { length } => write!(f, "string byte length {length} is too short"),
            Self::OddLength { length } => write!(f, "string byte length {length} is odd"),
            Self::TooLong { length } => write!(f, "string byte length {length} exceeds 254"),
            Self::MissingTerminator { index } => {
                write!(f, "string terminator missing at body index {index}")
            }
            Self::EmbeddedNul { unit_index } => {
                write!(
                    f,
                    "string contains a zero unit at content index {unit_index}"
                )
            }
        }
    }
}

/// Failure while parsing a status-0 body or requiring selector 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreloginStatus0Error {
    /// The body ended before the stage's required bytes.
    Truncated {
        /// Stage being read.
        stage: PreloginStatus0Stage,
        /// Required body length.
        need: usize,
        /// Supplied body length.
        have: usize,
    },
    /// The first body byte is not status `0x00`.
    UnsupportedStatus(u8),
    /// The UTF-16 field is not canonical.
    NonCanonicalString(NonCanonicalStringReason),
    /// A non-`3` selector state requires one trailing selector byte.
    MissingSelectorByte {
        /// Caller-supplied initial selector state.
        state: u8,
        /// Required body length.
        need: usize,
        /// Supplied body length.
        have: usize,
    },
    /// Bytes remain after the exact expected body length.
    TrailingBytes {
        /// Exact expected length.
        consumed: usize,
        /// Supplied length.
        len: usize,
    },
    /// The parsed effective selector is not selector 1.
    SelectorMismatch {
        /// Parsed effective selector.
        selector: u8,
    },
}

impl fmt::Display for PreloginStatus0Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { stage, need, have } => {
                write!(f, "truncated {stage}: need {need} bytes, have {have}")
            }
            Self::UnsupportedStatus(status) => {
                write!(f, "unsupported prelogin status {status:#04x}")
            }
            Self::NonCanonicalString(reason) => write!(f, "non-canonical string: {reason}"),
            Self::MissingSelectorByte { state, need, have } => write!(
                f,
                "missing selector byte for state {state:#04x}: need {need}, have {have}"
            ),
            Self::TrailingBytes { consumed, len } => {
                write!(f, "trailing bytes: consumed {consumed} of {len}")
            }
            Self::SelectorMismatch { selector } => {
                write!(f, "effective selector {selector} is not selector 1")
            }
        }
    }
}

impl std::error::Error for PreloginStatus0Error {}

/// A completely validated `0x0400` status-0 body.
#[derive(Clone, PartialEq, Eq)]
pub struct PreloginStatus0 {
    /// First big-endian `u32` at body offset `1`; role unknown.
    pub first_u32: u32,
    /// Raw UTF-16LE content units, terminator excluded.
    pub string_units: Vec<u16>,
    /// Declared UTF-16 field byte length, including the terminator.
    pub string_byte_len: u8,
    /// Raw second big-endian `u32` after the string field; role unknown.
    pub second_u32: u32,
    /// Raw selector byte, absent only when the caller state is `3`.
    pub selector_byte: Option<u8>,
    /// Effective selector: `raw.wrapping_add(1)`, or `3` for state `3`.
    pub selector: u8,
}

impl PreloginStatus0 {
    /// Borrows response-side UTF-16 content units, not a selector-1 digest count.
    pub fn wide_units(&self) -> &[u16] {
        &self.string_units
    }
}

fn truncated(stage: PreloginStatus0Stage, need: usize, have: usize) -> PreloginStatus0Error {
    PreloginStatus0Error::Truncated { stage, need, have }
}

/// Strictly parses one complete canonical status-0 body.
///
/// The input is explicit caller-known plaintext for a `0x400` payload, not a
/// wire `Frame` and not proof of authenticity. `selector_state` is the
/// caller-supplied one-byte consumer state (`this+0x25c`); no default `0` is
/// assumed. When the state is `3`, no selector byte is consumed and the
/// effective selector is `3`; otherwise one byte is required and the effective
/// selector is `raw.wrapping_add(1)`.
///
/// A missing selector byte is an error even though the old consumer's memory
/// fallback would increment a zeroed state to `1`. Trailing bytes are rejected
/// explicitly although the old consumer ignored them. No field is synthesized
/// and no parsed value is an authentication result.
pub fn parse_prelogin_status0_exact(
    body: &[u8],
    selector_state: u8,
) -> Result<PreloginStatus0, PreloginStatus0Error> {
    if body.is_empty() {
        return Err(truncated(PreloginStatus0Stage::Status, 1, 0));
    }
    if body[0] != 0x00 {
        return Err(PreloginStatus0Error::UnsupportedStatus(body[0]));
    }

    if body.len() < 5 {
        return Err(truncated(PreloginStatus0Stage::FirstU32, 5, body.len()));
    }
    let first_u32 = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);

    if body.len() < 6 {
        return Err(truncated(PreloginStatus0Stage::LengthByte, 6, body.len()));
    }
    let byte_len = body[5];
    let length = byte_len as usize;

    let string_end = 6_usize.checked_add(length).ok_or(truncated(
        PreloginStatus0Stage::String,
        usize::MAX,
        body.len(),
    ))?;
    if body.len() < string_end {
        return Err(truncated(
            PreloginStatus0Stage::String,
            string_end,
            body.len(),
        ));
    }

    if length < 2 {
        return Err(PreloginStatus0Error::NonCanonicalString(
            NonCanonicalStringReason::TooShort { length: byte_len },
        ));
    }
    if length > 254 {
        return Err(PreloginStatus0Error::NonCanonicalString(
            NonCanonicalStringReason::TooLong { length: byte_len },
        ));
    }
    if !length.is_multiple_of(2) {
        return Err(PreloginStatus0Error::NonCanonicalString(
            NonCanonicalStringReason::OddLength { length: byte_len },
        ));
    }

    let terminator = string_end - 2;
    if body[terminator] != 0 || body[terminator + 1] != 0 {
        return Err(PreloginStatus0Error::NonCanonicalString(
            NonCanonicalStringReason::MissingTerminator { index: terminator },
        ));
    }
    let unit_count = (length - 2) / 2;
    for unit_index in 0..unit_count {
        let offset = 6 + unit_index * 2;
        if body[offset] == 0 && body[offset + 1] == 0 {
            return Err(PreloginStatus0Error::NonCanonicalString(
                NonCanonicalStringReason::EmbeddedNul { unit_index },
            ));
        }
    }

    let second_start = string_end;
    let second_end = second_start + 4;
    if body.len() < second_end {
        return Err(truncated(
            PreloginStatus0Stage::SecondU32,
            second_end,
            body.len(),
        ));
    }
    let second_u32 = u32::from_be_bytes([
        body[second_start],
        body[second_start + 1],
        body[second_start + 2],
        body[second_start + 3],
    ]);

    let selector_offset = second_end;
    let (selector_byte, selector, consumed) = if selector_state == 3 {
        (None, 3, selector_offset)
    } else {
        if body.len() <= selector_offset {
            return Err(PreloginStatus0Error::MissingSelectorByte {
                state: selector_state,
                need: selector_offset + 1,
                have: body.len(),
            });
        }
        let raw = body[selector_offset];
        (Some(raw), raw.wrapping_add(1), selector_offset + 1)
    };

    if body.len() != consumed {
        return Err(PreloginStatus0Error::TrailingBytes {
            consumed,
            len: body.len(),
        });
    }

    let mut string_units = Vec::with_capacity(unit_count);
    for unit_index in 0..unit_count {
        let offset = 6 + unit_index * 2;
        string_units.push(u16::from_le_bytes([body[offset], body[offset + 1]]));
    }

    Ok(PreloginStatus0 {
        first_u32,
        string_units,
        string_byte_len: byte_len,
        second_u32,
        selector_byte,
        selector,
    })
}

/// Strict status-0 parse that additionally requires effective selector `1`.
///
/// This is not an authentication result. It only rejects a parsed effective
/// selector other than `1`.
pub fn parse_prelogin_status0_selector1_exact(
    body: &[u8],
    selector_state: u8,
) -> Result<PreloginStatus0, PreloginStatus0Error> {
    let parsed = parse_prelogin_status0_exact(body, selector_state)?;
    if parsed.selector != 1 {
        return Err(PreloginStatus0Error::SelectorMismatch {
            selector: parsed.selector,
        });
    }
    Ok(parsed)
}

/// Maximum status-0 response account content units.
///
/// The declared UTF-16 byte length is `2 * (units + 1)` and must fit the one
/// byte the parser reads, so 127 units would exceed `254`.
pub const MAX_STATUS0_ACCOUNT_UNITS: usize = 126;

/// Explicit caller inputs for the status-0 response builder.
///
/// None of these fields is user configuration and none is an authentication
/// result; the names mirror the parser's evidence-scoped fields.
#[derive(Clone, Copy)]
pub struct Status0ResponseParams<'a> {
    /// First big-endian `u32` at body offset `1`; role unknown.
    pub opaque_dword: u32,
    /// Account UTF-16 content units, terminator excluded.
    ///
    /// At most [`MAX_STATUS0_ACCOUNT_UNITS`] units and no zero unit.
    pub account_units: &'a [u16],
    /// Second big-endian `u32` after the string field; role unknown.
    pub nonce: u32,
    /// Raw selector byte at the end of the body.
    ///
    /// The parser computes `selector = raw.wrapping_add(1)` for every caller
    /// state other than `3`. State `3` consumes no selector byte at all, so
    /// this builder's single trailing byte is rejected as trailing data there;
    /// see [`build_status0_body`].
    pub selector_byte: u8,
}

/// Failure while building a status-0 response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status0BuildError {
    /// The account field exceeds the parser's declared-length bound.
    AccountTooLong {
        /// Supplied content units.
        units: usize,
        /// Maximum accepted units.
        max: usize,
    },
    /// The account field contains a zero code unit, which the parser rejects.
    EmbeddedAccountNul {
        /// Content unit index.
        unit_index: usize,
    },
}

impl fmt::Display for Status0BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccountTooLong { units, max } => {
                write!(f, "account field has {units} code units, maximum {max}")
            }
            Self::EmbeddedAccountNul { unit_index } => {
                write!(f, "account field contains a zero at code unit {unit_index}")
            }
        }
    }
}

impl std::error::Error for Status0BuildError {}

/// Builds the canonical status-0 response body.
///
/// The layout is `00 || BE32(opaque) || u8(n) || account UTF-16LE || 00 00 ||
/// BE32(nonce) || selector`, where `n = 2 * (units + 1)`. With four content
/// units the body is exactly 23 bytes. The account field is validated with the
/// same rules as [`parse_prelogin_status0_exact`]: no zero unit and
/// `n <= 254`.
///
/// Every body produced here carries one trailing selector byte, so the strict
/// parser accepts it at `selector_state` `0`, `1`, `2` and `4` (and any other
/// state except `3`) and rejects it at state `3`, which consumes no selector
/// byte. Building this body is a structural exercise only; it does not predict
/// or prove a real server's acceptance.
pub fn build_status0_body(
    params: &Status0ResponseParams<'_>,
) -> Result<Vec<u8>, Status0BuildError> {
    if params.account_units.len() > MAX_STATUS0_ACCOUNT_UNITS {
        return Err(Status0BuildError::AccountTooLong {
            units: params.account_units.len(),
            max: MAX_STATUS0_ACCOUNT_UNITS,
        });
    }
    if let Some(unit_index) = params.account_units.iter().position(|&unit| unit == 0) {
        return Err(Status0BuildError::EmbeddedAccountNul { unit_index });
    }

    let byte_len = (params.account_units.len() + 1) * 2;
    let mut body = Vec::with_capacity(6 + byte_len + 5);
    body.push(0x00);
    body.extend_from_slice(&params.opaque_dword.to_be_bytes());
    body.push(byte_len as u8);
    for &unit in params.account_units {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(&params.nonce.to_be_bytes());
    body.push(params.selector_byte);
    Ok(body)
}
