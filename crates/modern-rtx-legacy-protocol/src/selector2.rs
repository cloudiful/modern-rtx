//! Offline `0x0412` LOGIN selector-2 material and request composition.
//!
//! This module implements the observed selector-2 branch with explicit inputs:
//! the MD5 of the client UTF-16LE field (terminator excluded) keys one
//! variable-length inner protected blob. The common body carries that blob and
//! a zero second-blob length, then optionally the raw GUID and flag. The body
//! can be emitted unprotected for inspection or wrapped by the accepted P28
//! level-1 protection and P27 frame encoder.
//!
//! The module performs no `CP_ACP` conversion, no password or credential
//! handling, no outer/session key-source derivation, no RNG, no client-state
//! mutation and no transport. Converted bytes are caller-owned protocol
//! material; their production and codepage correctness remain the adapter's
//! responsibility. The digest is legacy compatibility material, not a
//! password, account or session key, and no authentication result is produced.

use core::fmt;

use md5::{Digest, Md5};

use crate::credential::{ConvertedLoginInput, Digest16};
use crate::frame::{FrameError, FrameHeader, encode};
use crate::protection::{ProtectError, ProtectionLevel, envelope_len, protect, protect_level};
use crate::tea::Key16;

/// The LOGIN selector-2 command word.
pub const LOGIN_SELECTOR2_COMMAND: u16 = 0x0412;

/// Fixed wire byte `+3` in this builder.
pub const SELECTOR2_BYTE3: u8 = 1;

/// Fixed wire byte `+4` in this builder.
pub const SELECTOR2_BYTE4: u8 = 1;

/// The selector byte written into the common body.
pub const SELECTOR2_VALUE: u8 = 2;

/// Maximum already-converted byte length accepted for the inner plaintext.
pub const MAX_SELECTOR2_CONVERTED_BYTES: usize = 112;

/// Maximum client-field UTF-16 content units (`n <= 254`).
pub const MAX_SELECTOR2_CLIENT_WIDE_UNITS: usize = 126;

/// Maximum observed inner ciphertext length.
pub const MAX_SELECTOR2_INNER_CIPHER: usize = 128;

/// Explicit header and common-body parameters for the selector-2 branch.
///
/// None of these fields is user configuration. Their business roles are
/// unknown; the names are evidence-scoped mechanical aliases.
#[derive(Clone, Copy)]
pub struct Selector2Params<'a> {
    /// Wire byte `+0`, supplied explicitly. Fixtures use `0x02` from retained
    /// constructor evidence; there is no hidden default.
    pub byte0: u8,
    /// Caller-supplied header sequence; no RNG or correlation promise.
    pub sequence: u16,
    /// Header bytes `+9..+13` from `client+0x5ebc`; role unknown.
    pub client_dword_5ebc: u32,
    /// Client field content from `client+0x5ec0`, without a terminator.
    ///
    /// At most [`MAX_SELECTOR2_CLIENT_WIDE_UNITS`] units and no embedded zero;
    /// unpaired surrogates are preserved. This field is both the common-body
    /// wide content and the MD5 source. Role unknown.
    pub client_field_utf16: &'a [u16],
    /// Host-order dword from `client+0x5f40`, serialized big-endian into the
    /// inner plaintext. Role unknown.
    pub client_dword_5f40: u32,
    /// Optional 16 raw bytes copied verbatim, with no GUID endian rewrite and
    /// no length prefix.
    pub guid: Option<[u8; 16]>,
    /// Raw one-byte flag; all bits are retained.
    pub flag: u8,
}

/// Result of building the unprotected selector-2 common body.
pub struct Selector2Body {
    /// The unprotected body (`W || client || 02 || C || blob || 00 || [GUID] || flag`).
    pub body: Vec<u8>,
    /// Derived client-field compatibility digest, suitable for adapter
    /// inspection only. The builder performs no automatic A-field write.
    pub digest: Digest16,
}

/// Result of building a composed selector-2 frame.
pub struct Selector2Frame {
    /// One complete frame, protected or unprotected depending on the builder.
    pub frame: Vec<u8>,
    /// Derived client-field compatibility digest, suitable for adapter
    /// inspection only. The builder performs no automatic A-field write.
    pub digest: Digest16,
}

/// Failure while deriving selector-2 material or composing its body/frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selector2Error {
    /// The converted bytes exceed the observed inner cipher capacity.
    ConvertedTooLong {
        /// Supplied byte length, excluding the C NUL.
        len: usize,
        /// Maximum accepted byte length.
        max: usize,
    },
    /// The converted bytes contain an embedded zero.
    EmbeddedConvertedNul {
        /// Index of the first zero.
        index: usize,
    },
    /// Non-empty converted bytes were supplied with a zero wide count.
    ContradictoryConversion,
    /// The converted output exceeds the original conversion capacity.
    ConvertedCapacityExceeded {
        /// Supplied converted byte length, excluding the C NUL.
        bytes: usize,
        /// Original wide code-unit count.
        wide_count: usize,
        /// `2 * wide_count + 2`.
        capacity: usize,
    },
    /// Checked length arithmetic overflowed.
    LengthOverflow,
    /// The client field exceeds the common-body unit limit.
    ClientWideTooLong {
        /// Supplied content units.
        units: usize,
        /// Maximum accepted units.
        max: usize,
    },
    /// The client field contains an embedded zero code unit.
    EmbeddedClientNul {
        /// Index of the first zero.
        index: usize,
    },
    /// The inner entropy is not the exact P28 `P + 3` length.
    InnerEntropyLength {
        /// Required length.
        expected: usize,
        /// Supplied length.
        actual: usize,
    },
    /// The produced inner cipher exceeds the observed 128-byte capacity.
    InnerCipherTooLong {
        /// Required ciphertext length.
        len: usize,
        /// Maximum accepted length.
        max: usize,
    },
    /// The protection layer rejected an input.
    Protect(ProtectError),
    /// The frame encoder rejected the composed frame.
    Frame(FrameError),
}

impl fmt::Display for Selector2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConvertedTooLong { len, max } => {
                write!(f, "converted length {len} exceeds {max}")
            }
            Self::EmbeddedConvertedNul { index } => {
                write!(f, "converted bytes contain a zero at index {index}")
            }
            Self::ContradictoryConversion => {
                f.write_str("non-empty converted bytes with zero wide count")
            }
            Self::ConvertedCapacityExceeded {
                bytes,
                wide_count,
                capacity,
            } => write!(
                f,
                "converted length {bytes} (plus NUL) exceeds capacity {capacity} for {wide_count} code units"
            ),
            Self::LengthOverflow => f.write_str("length arithmetic overflow"),
            Self::ClientWideTooLong { units, max } => {
                write!(f, "client field has {units} code units, maximum {max}")
            }
            Self::EmbeddedClientNul { index } => {
                write!(f, "client field contains a zero at code unit {index}")
            }
            Self::InnerEntropyLength { expected, actual } => {
                write!(f, "inner entropy length {actual}, need {expected}")
            }
            Self::InnerCipherTooLong { len, max } => {
                write!(f, "inner cipher length {len} exceeds {max}")
            }
            Self::Protect(error) => write!(f, "protection: {error}"),
            Self::Frame(error) => write!(f, "frame: {error}"),
        }
    }
}

impl std::error::Error for Selector2Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protect(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

fn client_digest_bytes(units: &[u16]) -> [u8; 16] {
    let mut hasher = Md5::new();
    for &unit in units {
        hasher.update(unit.to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn validate_client_units(units: &[u16]) -> Result<usize, Selector2Error> {
    if units.len() > MAX_SELECTOR2_CLIENT_WIDE_UNITS {
        return Err(Selector2Error::ClientWideTooLong {
            units: units.len(),
            max: MAX_SELECTOR2_CLIENT_WIDE_UNITS,
        });
    }
    if let Some(index) = units.iter().position(|&unit| unit == 0) {
        return Err(Selector2Error::EmbeddedClientNul { index });
    }
    units
        .len()
        .checked_add(1)
        .and_then(|value| value.checked_mul(2))
        .ok_or(Selector2Error::LengthOverflow)
}

/// Derives the legacy compatibility digest from the client UTF-16LE field.
///
/// The digest covers exactly `2 * units.len()` bytes, excluding the terminator.
/// Empty content produces `MD5("")`. More than 126 units or an embedded zero
/// code unit are rejected before hashing.
pub fn derive_selector2_client_digest(client_units: &[u16]) -> Result<Digest16, Selector2Error> {
    validate_client_units(client_units)?;
    Ok(Digest16::from_bytes(client_digest_bytes(client_units)))
}

fn validate_converted(converted: &ConvertedLoginInput<'_>) -> Result<(), Selector2Error> {
    if converted.bytes.len() > MAX_SELECTOR2_CONVERTED_BYTES {
        return Err(Selector2Error::ConvertedTooLong {
            len: converted.bytes.len(),
            max: MAX_SELECTOR2_CONVERTED_BYTES,
        });
    }
    if let Some(index) = converted.bytes.iter().position(|&byte| byte == 0) {
        return Err(Selector2Error::EmbeddedConvertedNul { index });
    }
    if converted.wide_count == 0 && !converted.bytes.is_empty() {
        return Err(Selector2Error::ContradictoryConversion);
    }

    let capacity = converted
        .wide_count
        .checked_mul(2)
        .and_then(|value| value.checked_add(2))
        .ok_or(Selector2Error::LengthOverflow)?;
    let required = converted
        .bytes
        .len()
        .checked_add(1)
        .ok_or(Selector2Error::LengthOverflow)?;
    if required > capacity {
        return Err(Selector2Error::ConvertedCapacityExceeded {
            bytes: converted.bytes.len(),
            wide_count: converted.wide_count,
            capacity,
        });
    }
    Ok(())
}

fn inner_plaintext(converted: &[u8], client_dword_5f40: u32) -> Result<Vec<u8>, Selector2Error> {
    let prefix = converted
        .len()
        .checked_add(1)
        .ok_or(Selector2Error::LengthOverflow)?;
    let prefix = u8::try_from(prefix).map_err(|_| Selector2Error::ConvertedTooLong {
        len: converted.len(),
        max: MAX_SELECTOR2_CONVERTED_BYTES,
    })?;
    let capacity = converted
        .len()
        .checked_add(6)
        .ok_or(Selector2Error::LengthOverflow)?;
    let mut plaintext = Vec::with_capacity(capacity);
    plaintext.push(prefix);
    plaintext.extend_from_slice(converted);
    plaintext.push(0x00);
    plaintext.extend_from_slice(&client_dword_5f40.to_be_bytes());
    Ok(plaintext)
}

fn inner_entropy_len(plaintext_len: usize) -> Result<usize, Selector2Error> {
    let total = plaintext_len
        .checked_add(10)
        .ok_or(Selector2Error::LengthOverflow)?;
    let remainder = total % 8;
    let padding = if remainder == 0 { 0 } else { 8 - remainder };
    padding.checked_add(3).ok_or(Selector2Error::LengthOverflow)
}

/// Builds the unprotected selector-2 common body and returns its digest.
///
/// The body is `W || client UTF-16LE with 0000 || 02 || C || blob || 00 ||
/// [16 raw GUID bytes] || flag`, where `W = 2 * (units + 1)`, `C` is the
/// protected inner length and `blob` is `protect([u8(converted.len() + 1)] ||
/// converted || 00 || be32(client_dword_5f40), MD5(client UTF-16LE content),
/// inner_entropy)`. The second blob length is always zero and has no bytes.
pub fn build_selector2_body(
    params: &Selector2Params<'_>,
    converted: &ConvertedLoginInput<'_>,
    inner_entropy: &[u8],
) -> Result<Selector2Body, Selector2Error> {
    let client_bytes = validate_client_units(params.client_field_utf16)?;
    validate_converted(converted)?;
    let digest = Digest16::from_bytes(client_digest_bytes(params.client_field_utf16));

    let plaintext = inner_plaintext(converted.bytes, params.client_dword_5f40)?;
    let expected_entropy = inner_entropy_len(plaintext.len())?;
    if inner_entropy.len() != expected_entropy {
        return Err(Selector2Error::InnerEntropyLength {
            expected: expected_entropy,
            actual: inner_entropy.len(),
        });
    }
    let cipher_len = envelope_len(plaintext.len()).ok_or(Selector2Error::LengthOverflow)?;
    if cipher_len > MAX_SELECTOR2_INNER_CIPHER {
        return Err(Selector2Error::InnerCipherTooLong {
            len: cipher_len,
            max: MAX_SELECTOR2_INNER_CIPHER,
        });
    }
    let key = Key16::from_bytes(*digest.as_bytes());
    let ciphertext = protect(&plaintext, &key, inner_entropy).map_err(Selector2Error::Protect)?;
    let client_prefix =
        u8::try_from(client_bytes).map_err(|_| Selector2Error::ClientWideTooLong {
            units: params.client_field_utf16.len(),
            max: MAX_SELECTOR2_CLIENT_WIDE_UNITS,
        })?;
    let cipher_prefix =
        u8::try_from(ciphertext.len()).map_err(|_| Selector2Error::InnerCipherTooLong {
            len: ciphertext.len(),
            max: MAX_SELECTOR2_INNER_CIPHER,
        })?;

    let optional = if params.guid.is_some() { 16 } else { 0 };
    let body_len = client_bytes
        .checked_add(ciphertext.len())
        .and_then(|value| value.checked_add(5))
        .and_then(|value| value.checked_add(optional))
        .ok_or(Selector2Error::LengthOverflow)?;
    let mut body = Vec::with_capacity(body_len);
    body.push(client_prefix);
    for &unit in params.client_field_utf16 {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    body.extend_from_slice(&[0x00, 0x00]);
    body.push(SELECTOR2_VALUE);
    body.push(cipher_prefix);
    body.extend_from_slice(&ciphertext);
    body.push(0x00);
    if let Some(guid) = params.guid {
        body.extend_from_slice(&guid);
    }
    body.push(params.flag);

    Ok(Selector2Body { body, digest })
}

fn frame_header(params: &Selector2Params<'_>) -> FrameHeader {
    FrameHeader {
        byte0: params.byte0,
        byte3: SELECTOR2_BYTE3,
        byte4: SELECTOR2_BYTE4,
        type_word: LOGIN_SELECTOR2_COMMAND,
        sequence: params.sequence,
        opaque: params.client_dword_5ebc,
    }
}

/// Builds an unprotected selector-2 frame for offline inspection only.
///
/// This is a plain intermediate, not an on-wire authentication packet. It sets
/// command `0x0412` and fixed bytes `+3 = +4 = 1`.
pub fn build_selector2_unprotected_frame(
    params: &Selector2Params<'_>,
    converted: &ConvertedLoginInput<'_>,
    inner_entropy: &[u8],
) -> Result<Selector2Frame, Selector2Error> {
    let material = build_selector2_body(params, converted, inner_entropy)?;
    let frame = encode(&frame_header(params), &material.body).map_err(Selector2Error::Frame)?;
    Ok(Selector2Frame {
        frame,
        digest: material.digest,
    })
}

/// Builds the composed level-1 protected selector-2 frame.
///
/// The whole unprotected body is protected with P28
/// `protect_level(Level1, body, outer_key, outer_entropy)` and then framed with
/// the P27 encoder, which appends exactly one wire terminal. The outer `L` is
/// derived from the whole body, not from the inner blob length.
pub fn build_selector2_protected_frame(
    params: &Selector2Params<'_>,
    converted: &ConvertedLoginInput<'_>,
    inner_entropy: &[u8],
    outer_key: &Key16,
    outer_entropy: &[u8],
) -> Result<Selector2Frame, Selector2Error> {
    let material = build_selector2_body(params, converted, inner_entropy)?;
    let protected = protect_level(
        ProtectionLevel::Level1,
        &material.body,
        outer_key,
        outer_entropy,
    )
    .map_err(Selector2Error::Protect)?;
    let frame = encode(&frame_header(params), &protected).map_err(Selector2Error::Frame)?;
    Ok(Selector2Frame {
        frame,
        digest: material.digest,
    })
}
