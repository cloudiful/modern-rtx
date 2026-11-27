//! Offline `0x0412` LOGIN selector-1 material and request composition.
//!
//! This module implements one evidence-backed branch of the legacy LOGIN
//! builder: two caller-supplied credential digests become the keys of two
//! 16-byte inner blobs, each protecting the same caller-supplied client dword,
//! and those blobs are placed in the observed common body. The body can then be
//! wrapped by the P28 level-1 protection and P27 frame encoder.
//!
//! The native branch (`FUN_1000d570`, `0x1000d570..0x1000de7b`) derives both
//! digests from its **password** argument, never from `client+0x5ec0`. This
//! module therefore takes them as
//! [`CredentialDigests`](crate::credential::CredentialDigests) instead of
//! deriving anything. `client_field_utf16` is the response-side account string
//! (`client+0x5ec0`); the client dwords, GUID, flag and submit index stay opaque
//! fields with no asserted role.
//!
//! The two native `oi_symmetry_encrypt2(in, 4, key, out, out_len)` calls at
//! `0x1000d6f2` and `0x1000d709` take no entropy argument, so the inner blobs
//! use [`protect_without_entropy`](crate::protection::protect_without_entropy);
//! only the outer level-1 body takes a caller-supplied entropy slice.
//!
//! The module performs no `CP_ACP` conversion, no digest derivation, no
//! outer/session key-source derivation, no RNG, no client-state mutation and no
//! transport.

use core::fmt;

use crate::credential::CredentialDigests;
use crate::frame::{FrameError, FrameHeader, encode};
use crate::protection::{ProtectError, ProtectionLevel, protect_level, protect_without_entropy};
use crate::tea::Key16;

/// The LOGIN selector-1 command word.
pub const LOGIN_SELECTOR1_COMMAND: u16 = 0x0412;

/// Fixed wire byte `+3` in this builder.
pub const SELECTOR1_BYTE3: u8 = 1;

/// Fixed wire byte `+4` in this builder.
pub const SELECTOR1_BYTE4: u8 = 1;

/// The selector byte written into the common body.
pub const SELECTOR1_VALUE: u8 = 1;

/// Maximum client-field UTF-16 content units (`n <= 254`).
pub const MAX_CLIENT_WIDE_UNITS: usize = 126;

/// Inner blob length.
pub const INNER_BLOB_LEN: usize = 16;

/// Explicit header and common-body parameters for the selector-1 branch.
///
/// None of these fields is user configuration. Their business roles are
/// unknown; the names are evidence-scoped mechanical aliases.
#[derive(Clone, Copy)]
pub struct Selector1Params<'a> {
    /// Wire byte `+0`, supplied explicitly. Fixtures use `0x02` from retained
    /// constructor evidence; there is no hidden default.
    pub byte0: u8,
    /// Caller-supplied header sequence; no RNG or correlation promise.
    pub sequence: u16,
    /// Header bytes `+9..+13` from `client+0x5ebc`; role unknown.
    pub client_dword_5ebc: u32,
    /// Account string content from `client+0x5ec0`, without a terminator.
    ///
    /// At most [`MAX_CLIENT_WIDE_UNITS`] units and no embedded zero; unpaired
    /// surrogates are preserved. This is the value the `0x0400` status-0
    /// response carries; no meaning beyond that string is asserted.
    pub client_field_utf16: &'a [u16],
    /// Host-order dword from `client+0x5f40`, serialized big-endian into both
    /// inner blobs. Role unknown.
    pub client_dword_5f40: u32,
    /// Optional 16 raw bytes copied verbatim, with no GUID endian rewrite and
    /// no length prefix.
    pub guid: Option<[u8; 16]>,
    /// Raw one-byte flag; all bits are retained.
    pub flag: u8,
}

/// Result of building the unprotected common body.
pub struct Selector1Body {
    /// The unprotected body (`n || client || 01 || blobs || [guid] || flag`).
    pub body: Vec<u8>,
    /// Caller-supplied credential digests, mirrored for adapter use only.
    pub credential: CredentialDigests,
}

/// Result of building a composed frame.
pub struct Selector1Frame {
    /// One complete frame, protected or unprotected depending on the builder.
    pub frame: Vec<u8>,
    /// Caller-supplied credential digests, mirrored for adapter use only.
    pub credential: CredentialDigests,
}

/// Failure while composing the selector-1 body or frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selector1Error {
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
    /// An inner blob did not have the expected fixed length.
    InnerBlobLength {
        /// Observed length.
        actual: usize,
        /// Required length.
        expected: usize,
    },
    /// Checked length arithmetic overflowed.
    LengthOverflow,
    /// The protection layer rejected an input.
    Protect(ProtectError),
    /// The frame encoder rejected the composed frame.
    Frame(FrameError),
}

impl fmt::Display for Selector1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientWideTooLong { units, max } => {
                write!(f, "client field has {units} code units, maximum {max}")
            }
            Self::EmbeddedClientNul { index } => {
                write!(f, "client field contains a zero at code unit {index}")
            }
            Self::InnerBlobLength { actual, expected } => {
                write!(f, "inner blob length {actual}, need {expected}")
            }
            Self::LengthOverflow => f.write_str("length arithmetic overflow"),
            Self::Protect(error) => write!(f, "protection: {error}"),
            Self::Frame(error) => write!(f, "frame: {error}"),
        }
    }
}

impl std::error::Error for Selector1Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protect(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

fn inner_blob(raw: [u8; 4], key: &[u8; 16]) -> Result<[u8; INNER_BLOB_LEN], Selector1Error> {
    let key = Key16::from_bytes(*key);
    let ciphertext = protect_without_entropy(&raw, &key).map_err(Selector1Error::Protect)?;
    if ciphertext.len() != INNER_BLOB_LEN {
        return Err(Selector1Error::InnerBlobLength {
            actual: ciphertext.len(),
            expected: INNER_BLOB_LEN,
        });
    }
    let mut blob = [0_u8; INNER_BLOB_LEN];
    blob.copy_from_slice(&ciphertext);
    Ok(blob)
}

fn validate_client_field(units: &[u16]) -> Result<usize, Selector1Error> {
    if units.len() > MAX_CLIENT_WIDE_UNITS {
        return Err(Selector1Error::ClientWideTooLong {
            units: units.len(),
            max: MAX_CLIENT_WIDE_UNITS,
        });
    }
    if let Some(index) = units.iter().position(|&unit| unit == 0) {
        return Err(Selector1Error::EmbeddedClientNul { index });
    }
    units
        .len()
        .checked_add(1)
        .and_then(|value| value.checked_mul(2))
        .ok_or(Selector1Error::LengthOverflow)
}

/// Builds the unprotected selector-1 common body and mirrors its credential.
///
/// The body is `n || client UTF-16LE with 0000 || 01 || 10 || blob1 || 10 ||
/// blob2 || [16 raw GUID bytes] || flag`, where `n = 2 * (units + 1)` over the
/// **account** field. Blob 1 protects the big-endian client dword with the
/// primary (`A+0x24`) digest and blob 2 with the secondary (`A+0xee`) digest;
/// both use the deterministic no-entropy envelope of the native five-argument
/// call.
pub fn build_selector1_body(
    params: &Selector1Params<'_>,
    credential: &CredentialDigests,
) -> Result<Selector1Body, Selector1Error> {
    let client_bytes = validate_client_field(params.client_field_utf16)?;

    let raw = params.client_dword_5f40.to_be_bytes();
    let blob1 = inner_blob(raw, credential.primary())?;
    let blob2 = inner_blob(raw, credential.secondary())?;

    let optional = if params.guid.is_some() { 16 } else { 0 };
    let body_len = client_bytes
        .checked_add(37)
        .and_then(|value| value.checked_add(optional))
        .ok_or(Selector1Error::LengthOverflow)?;
    let mut body = Vec::with_capacity(body_len);
    body.push(client_bytes as u8);
    for &unit in params.client_field_utf16 {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    body.extend_from_slice(&[0x00, 0x00]);
    body.push(SELECTOR1_VALUE);
    body.push(0x10);
    body.extend_from_slice(&blob1);
    body.push(0x10);
    body.extend_from_slice(&blob2);
    if let Some(guid) = params.guid {
        body.extend_from_slice(&guid);
    }
    body.push(params.flag);

    Ok(Selector1Body {
        body,
        credential: *credential,
    })
}

fn frame_header(params: &Selector1Params<'_>) -> FrameHeader {
    FrameHeader {
        byte0: params.byte0,
        byte3: SELECTOR1_BYTE3,
        byte4: SELECTOR1_BYTE4,
        type_word: LOGIN_SELECTOR1_COMMAND,
        sequence: params.sequence,
        opaque: params.client_dword_5ebc,
    }
}

/// Builds an unprotected selector-1 frame for offline inspection only.
///
/// This is a plain intermediate, not an on-wire authentication packet. It sets
/// command `0x0412` and fixed bytes `+3 = +4 = 1`.
pub fn build_selector1_unprotected_frame(
    params: &Selector1Params<'_>,
    credential: &CredentialDigests,
) -> Result<Selector1Frame, Selector1Error> {
    let material = build_selector1_body(params, credential)?;
    let frame = encode(&frame_header(params), &material.body).map_err(Selector1Error::Frame)?;
    Ok(Selector1Frame {
        frame,
        credential: material.credential,
    })
}

/// Builds the composed level-1 protected selector-1 frame.
///
/// The whole unprotected body is protected with P28
/// `protect_level(Level1, body, outer_key, outer_entropy)` and then framed with
/// the P27 encoder, which appends exactly one wire terminal. The outer `L` is
/// derived from the whole body, not from an inner blob length. The outer key is
/// the native `A+0x14` frame key, which the caller supplies explicitly.
pub fn build_selector1_protected_frame(
    params: &Selector1Params<'_>,
    credential: &CredentialDigests,
    outer_key: &Key16,
    outer_entropy: &[u8],
) -> Result<Selector1Frame, Selector1Error> {
    let material = build_selector1_body(params, credential)?;
    let protected = protect_level(
        ProtectionLevel::Level1,
        &material.body,
        outer_key,
        outer_entropy,
    )
    .map_err(Selector1Error::Protect)?;
    let frame = encode(&frame_header(params), &protected).map_err(Selector1Error::Frame)?;
    Ok(Selector1Frame {
        frame,
        credential: material.credential,
    })
}
