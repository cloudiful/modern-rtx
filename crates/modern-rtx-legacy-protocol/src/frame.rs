//! Neutral encoder and strict decoder for the observed 13-byte legacy header.
//!
//! The encoder derives the total length from the body, so no caller-supplied
//! length can disagree with the bytes written. The decoder is a complete-frame
//! parser over a borrowed slice with an explicit caller limit; it is not a
//! stream parser and never resynchronizes.

use core::fmt;

/// Length of the fixed wire header, in bytes.
pub const HEADER_LEN: usize = 13;

/// Total length of an empty frame: header plus a single terminator.
///
/// `total_length = LENGTH_BASE + body.len()`.
pub const LENGTH_BASE: u16 = 0x0e;

/// The single trailing terminator byte.
pub const TERMINATOR: u8 = 0x03;

/// Serializer limit: total length at most `0x2000`, from the guard
/// `total < 0x2001` in `FUN_10003660`.
pub const MAX_ENCODE_TOTAL: u16 = 0x2000;

/// Observed `RTXLogin` parser limit (`FUN_1001f9e0` rejects `total > 0x1000`).
///
/// This is a named receive profile, not a universal receive cap. Callers that
/// model another receiver pass their own decoded limit explicitly.
pub const RTXLOGIN_PROFILE_MAX_TOTAL: u16 = 0x1000;

/// Raw header fields with no asserted semantics.
///
/// The total length is deliberately absent: [`encode`] derives it from the
/// body. The decoder returns it as [`Frame::total_length`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Wire byte `+0`; unproven raw value.
    pub byte0: u8,
    /// Wire byte `+3`; unproven raw value.
    pub byte3: u8,
    /// Wire byte `+4`; unproven raw value.
    pub byte4: u8,
    /// Wire bytes `+5..+7`, big-endian type/command word.
    pub type_word: u16,
    /// Wire bytes `+7..+9`, big-endian sequence.
    ///
    /// Proven for `0xc00` request/response correlation only; it is not
    /// generalized to other type words.
    pub sequence: u16,
    /// Wire bytes `+9..+13`, big-endian opaque dword with no established role.
    pub opaque: u32,
}

/// A decoded complete frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Raw header fields.
    pub header: FrameHeader,
    /// Total wire length declared in header bytes `1..3`.
    ///
    /// This decoded fact always equals `LENGTH_BASE + body.len()`.
    pub total_length: u16,
    /// Opaque body bytes (`bytes[13..total_length - 1]`), copied verbatim.
    pub body: &'a [u8],
}

/// Rejection reasons for encoding and strict decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Fewer than [`HEADER_LEN`] bytes were supplied.
    ShortHeader {
        /// Number of bytes actually supplied.
        available: usize,
    },
    /// The caller-supplied decode limit is below [`LENGTH_BASE`].
    InvalidLimit {
        /// The rejected limit.
        max_total: u16,
    },
    /// The declared total length is below [`LENGTH_BASE`].
    InvalidTotal {
        /// The declared total.
        total: u16,
    },
    /// The total length exceeds the applicable limit.
    OverLimit {
        /// The rejected total length.
        total: usize,
        /// The limit in force.
        max_total: usize,
    },
    /// The declared total length exceeds the supplied bytes.
    Truncated {
        /// The declared total.
        declared: usize,
        /// Number of bytes actually supplied.
        available: usize,
    },
    /// Bytes remain after the declared total length.
    TrailingBytes {
        /// The declared total.
        declared: usize,
        /// Number of bytes actually supplied.
        available: usize,
    },
    /// The byte at `total_length - 1` is not [`TERMINATOR`].
    MissingTerminator {
        /// Index of the expected terminator.
        index: usize,
        /// The byte observed there.
        observed: u8,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortHeader { available } => {
                write!(
                    f,
                    "short header: {available} bytes, need at least {HEADER_LEN}"
                )
            }
            Self::InvalidLimit { max_total } => {
                write!(
                    f,
                    "invalid decode limit {max_total}, need at least {LENGTH_BASE}"
                )
            }
            Self::InvalidTotal { total } => {
                write!(f, "invalid total {total}, need at least {LENGTH_BASE}")
            }
            Self::OverLimit { total, max_total } => {
                write!(f, "total {total} exceeds limit {max_total}")
            }
            Self::Truncated {
                declared,
                available,
            } => {
                write!(
                    f,
                    "declared total {declared} exceeds {available} available bytes"
                )
            }
            Self::TrailingBytes {
                declared,
                available,
            } => {
                write!(f, "declared total {declared} leaves {available} bytes")
            }
            Self::MissingTerminator { index, observed } => {
                write!(f, "missing terminator at {index}: observed {observed:#04x}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// Returns the total wire length for a body of `body_len` bytes.
///
/// The result is `Some(LENGTH_BASE + body_len)` when that sum fits in a `usize`;
/// this helper checks neither the wire-field range nor the encoder cap. [`encode`] enforces
/// [`MAX_ENCODE_TOTAL`], and a decoder caller chooses its own limit.
pub fn encoded_len(body_len: usize) -> Option<usize> {
    body_len.checked_add(LENGTH_BASE as usize)
}

/// Encodes one complete frame.
///
/// The total length field is derived from `body`, multi-byte header fields are
/// written big-endian, the body is copied verbatim and exactly one
/// [`TERMINATOR`] is appended. A total above [`MAX_ENCODE_TOTAL`] is rejected
/// before allocation.
pub fn encode(header: &FrameHeader, body: &[u8]) -> Result<Vec<u8>, FrameError> {
    let total = encoded_len(body.len()).ok_or(FrameError::OverLimit {
        total: usize::MAX,
        max_total: MAX_ENCODE_TOTAL as usize,
    })?;
    let total_field = u16::try_from(total).map_err(|_| FrameError::OverLimit {
        total,
        max_total: MAX_ENCODE_TOTAL as usize,
    })?;
    if total_field > MAX_ENCODE_TOTAL {
        return Err(FrameError::OverLimit {
            total,
            max_total: MAX_ENCODE_TOTAL as usize,
        });
    }

    let body_end = HEADER_LEN + body.len();
    let mut bytes = vec![0_u8; total];
    bytes[0] = header.byte0;
    bytes[1..3].copy_from_slice(&total_field.to_be_bytes());
    bytes[3] = header.byte3;
    bytes[4] = header.byte4;
    bytes[5..7].copy_from_slice(&header.type_word.to_be_bytes());
    bytes[7..9].copy_from_slice(&header.sequence.to_be_bytes());
    bytes[9..13].copy_from_slice(&header.opaque.to_be_bytes());
    bytes[HEADER_LEN..body_end].copy_from_slice(body);
    bytes[total - 1] = TERMINATOR;
    Ok(bytes)
}

/// Strictly decodes one complete frame from `bytes`.
///
/// The caller supplies `max_total`, the maximum accepted total length. It may
/// range from [`LENGTH_BASE`] to [`u16::MAX`]; use
/// [`RTXLOGIN_PROFILE_MAX_TOTAL`] only when modelling that specific observed
/// receiver. The decoder requires `bytes.len() == total_length` and
/// `bytes[total_length - 1] == TERMINATOR`, returns a borrowed body and
/// performs no resynchronization or stream buffering.
pub fn decode(bytes: &[u8], max_total: u16) -> Result<Frame<'_>, FrameError> {
    if max_total < LENGTH_BASE {
        return Err(FrameError::InvalidLimit { max_total });
    }
    if bytes.len() < HEADER_LEN {
        return Err(FrameError::ShortHeader {
            available: bytes.len(),
        });
    }

    let total = u16::from_be_bytes([bytes[1], bytes[2]]);
    if total < LENGTH_BASE {
        return Err(FrameError::InvalidTotal { total });
    }
    if total > max_total {
        return Err(FrameError::OverLimit {
            total: total as usize,
            max_total: max_total as usize,
        });
    }

    let declared = total as usize;
    if declared > bytes.len() {
        return Err(FrameError::Truncated {
            declared,
            available: bytes.len(),
        });
    }
    if declared < bytes.len() {
        return Err(FrameError::TrailingBytes {
            declared,
            available: bytes.len(),
        });
    }

    let terminator_index = declared - 1;
    if bytes[terminator_index] != TERMINATOR {
        return Err(FrameError::MissingTerminator {
            index: terminator_index,
            observed: bytes[terminator_index],
        });
    }

    Ok(Frame {
        header: FrameHeader {
            byte0: bytes[0],
            byte3: bytes[3],
            byte4: bytes[4],
            type_word: u16::from_be_bytes([bytes[5], bytes[6]]),
            sequence: u16::from_be_bytes([bytes[7], bytes[8]]),
            opaque: u32::from_be_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]),
        },
        total_length: total,
        body: &bytes[HEADER_LEN..terminator_index],
    })
}
