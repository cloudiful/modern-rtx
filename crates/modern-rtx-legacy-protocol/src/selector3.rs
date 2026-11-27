//! Offline `0x0412` LOGIN selector-3 decoded-input material.
//!
//! This module implements the safe selector-3 subset: the caller supplies
//! already-decoded bytes of length `0..=32`, the bytes are copied raw into a
//! zero-padded 32-byte body field, and their MD5 is returned as compatibility
//! material. The common body and optional level-1 outer frame use the same
//! mechanical header/protection layers as the other selectors.
//!
//! No Base64, `CP_ACP` or text conversion is implemented. The caller owns
//! decoding correctness and must not use this API for longer legacy inputs.
//! There is no inner TEA blob, no client dword, no RNG, no state mutation and no
//! authentication result. The digest is not a password, account or session key.

use core::fmt;

use md5::{Digest, Md5};

use crate::credential::Digest16;
use crate::frame::{FrameError, FrameHeader, encode};
use crate::protection::{ProtectError, ProtectionLevel, protect_level};
use crate::tea::Key16;

/// The LOGIN selector-3 command word.
pub const LOGIN_SELECTOR3_COMMAND: u16 = 0x0412;

/// Fixed wire byte `+3` in this builder.
pub const SELECTOR3_BYTE3: u8 = 1;

/// Fixed wire byte `+4` in this builder.
pub const SELECTOR3_BYTE4: u8 = 1;

/// The selector byte written into the common body.
pub const SELECTOR3_VALUE: u8 = 3;

/// Fixed raw decoded-blob length in the common body.
pub const SELECTOR3_BLOB_LEN: usize = 32;

/// Maximum decoded byte length accepted by the safe subset.
pub const MAX_SELECTOR3_DECODED_BYTES: usize = 32;

/// Maximum client-field UTF-16 content units (`n <= 254`).
pub const MAX_SELECTOR3_CLIENT_WIDE_UNITS: usize = 126;

/// Explicit header and common-body parameters for the selector-3 branch.
///
/// None of these fields is user configuration. Their business roles are
/// unknown; the names are evidence-scoped mechanical aliases.
#[derive(Clone, Copy)]
pub struct Selector3Params<'a> {
    /// Wire byte `+0`, supplied explicitly. Fixtures use `0x02` from retained
    /// constructor evidence; there is no hidden default.
    pub byte0: u8,
    /// Caller-supplied header sequence; no RNG or correlation promise.
    pub sequence: u16,
    /// Header bytes `+9..+13` from `client+0x5ebc`; role unknown.
    pub client_dword_5ebc: u32,
    /// Client field content from `client+0x5ec0`, without a terminator.
    ///
    /// At most [`MAX_SELECTOR3_CLIENT_WIDE_UNITS`] units and no embedded zero;
    /// unpaired surrogates are preserved. Role unknown.
    pub client_field_utf16: &'a [u16],
    /// Optional 16 raw bytes copied verbatim, with no GUID endian rewrite and
    /// no length prefix.
    pub guid: Option<[u8; 16]>,
    /// Raw one-byte flag; all bits are retained.
    pub flag: u8,
}

/// Result of building the unprotected selector-3 common body.
pub struct Selector3Body {
    /// The unprotected body (`W || client || 03 || 20 || blob32 || 00 || [GUID] || flag`).
    pub body: Vec<u8>,
    /// Derived decoded-input compatibility digest, suitable for adapter
    /// inspection only. The builder performs no automatic A-field write.
    pub digest: Digest16,
}

/// Result of building a composed selector-3 frame.
pub struct Selector3Frame {
    /// One complete frame, protected or unprotected depending on the builder.
    pub frame: Vec<u8>,
    /// Derived decoded-input compatibility digest, suitable for adapter
    /// inspection only. The builder performs no automatic A-field write.
    pub digest: Digest16,
}

/// Failure while deriving selector-3 material or composing its body/frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selector3Error {
    /// The decoded input exceeds the safe 32-byte subset.
    DecodedTooLong {
        /// Supplied decoded byte length.
        len: usize,
        /// Maximum accepted byte length.
        max: usize,
    },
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
    /// Checked length arithmetic overflowed.
    LengthOverflow,
    /// The protection layer rejected an input.
    Protect(ProtectError),
    /// The frame encoder rejected the composed frame.
    Frame(FrameError),
}

impl fmt::Display for Selector3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DecodedTooLong { len, max } => {
                write!(f, "decoded length {len} exceeds {max}")
            }
            Self::ClientWideTooLong { units, max } => {
                write!(f, "client field has {units} code units, maximum {max}")
            }
            Self::EmbeddedClientNul { index } => {
                write!(f, "client field contains a zero at code unit {index}")
            }
            Self::LengthOverflow => f.write_str("length arithmetic overflow"),
            Self::Protect(error) => write!(f, "protection: {error}"),
            Self::Frame(error) => write!(f, "frame: {error}"),
        }
    }
}

impl std::error::Error for Selector3Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protect(error) => Some(error),
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

fn md5_bytes(bytes: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn validate_decoded(decoded: &[u8]) -> Result<(), Selector3Error> {
    if decoded.len() > MAX_SELECTOR3_DECODED_BYTES {
        return Err(Selector3Error::DecodedTooLong {
            len: decoded.len(),
            max: MAX_SELECTOR3_DECODED_BYTES,
        });
    }
    Ok(())
}

fn validate_client_units(units: &[u16]) -> Result<usize, Selector3Error> {
    if units.len() > MAX_SELECTOR3_CLIENT_WIDE_UNITS {
        return Err(Selector3Error::ClientWideTooLong {
            units: units.len(),
            max: MAX_SELECTOR3_CLIENT_WIDE_UNITS,
        });
    }
    if let Some(index) = units.iter().position(|&unit| unit == 0) {
        return Err(Selector3Error::EmbeddedClientNul { index });
    }
    units
        .len()
        .checked_add(1)
        .and_then(|value| value.checked_mul(2))
        .ok_or(Selector3Error::LengthOverflow)
}

/// Derives the legacy compatibility digest from decoded selector-3 bytes.
///
/// The digest covers exactly the supplied bytes, never the zero-padded body
/// field. Empty input produces `MD5("")`. More than 32 bytes are rejected
/// before hashing.
pub fn derive_selector3_digest(decoded: &[u8]) -> Result<Digest16, Selector3Error> {
    validate_decoded(decoded)?;
    Ok(Digest16::from_bytes(md5_bytes(decoded)))
}

/// Builds the unprotected selector-3 common body and returns its digest.
///
/// The body is `W || client UTF-16LE with 0000 || 03 || 20 || blob32 || 00 ||
/// [16 raw GUID bytes] || flag`, where `W = 2 * (units + 1)`. `blob32` is the
/// decoded input copied raw and zero-padded to 32 bytes; the digest is over the
/// exact decoded input, not the padded blob.
pub fn build_selector3_body(
    params: &Selector3Params<'_>,
    decoded: &[u8],
) -> Result<Selector3Body, Selector3Error> {
    validate_decoded(decoded)?;
    let client_bytes = validate_client_units(params.client_field_utf16)?;
    let digest = Digest16::from_bytes(md5_bytes(decoded));

    let mut blob = [0_u8; SELECTOR3_BLOB_LEN];
    blob[..decoded.len()].copy_from_slice(decoded);

    let optional = if params.guid.is_some() { 16 } else { 0 };
    let body_len = client_bytes
        .checked_add(37)
        .and_then(|value| value.checked_add(optional))
        .ok_or(Selector3Error::LengthOverflow)?;
    let client_prefix =
        u8::try_from(client_bytes).map_err(|_| Selector3Error::ClientWideTooLong {
            units: params.client_field_utf16.len(),
            max: MAX_SELECTOR3_CLIENT_WIDE_UNITS,
        })?;

    let mut body = Vec::with_capacity(body_len);
    body.push(client_prefix);
    for &unit in params.client_field_utf16 {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    body.extend_from_slice(&[0x00, 0x00]);
    body.push(SELECTOR3_VALUE);
    body.push(SELECTOR3_BLOB_LEN as u8);
    body.extend_from_slice(&blob);
    body.push(0x00);
    if let Some(guid) = params.guid {
        body.extend_from_slice(&guid);
    }
    body.push(params.flag);

    Ok(Selector3Body { body, digest })
}

fn frame_header(params: &Selector3Params<'_>) -> FrameHeader {
    FrameHeader {
        byte0: params.byte0,
        byte3: SELECTOR3_BYTE3,
        byte4: SELECTOR3_BYTE4,
        type_word: LOGIN_SELECTOR3_COMMAND,
        sequence: params.sequence,
        opaque: params.client_dword_5ebc,
    }
}

/// Builds an unprotected selector-3 frame for offline inspection only.
///
/// This is a plain intermediate, not an on-wire authentication packet. It sets
/// command `0x0412` and fixed bytes `+3 = +4 = 1`.
pub fn build_selector3_unprotected_frame(
    params: &Selector3Params<'_>,
    decoded: &[u8],
) -> Result<Selector3Frame, Selector3Error> {
    let material = build_selector3_body(params, decoded)?;
    let frame = encode(&frame_header(params), &material.body).map_err(Selector3Error::Frame)?;
    Ok(Selector3Frame {
        frame,
        digest: material.digest,
    })
}

/// Builds the composed level-1 protected selector-3 frame.
///
/// The whole unprotected body is protected with P28
/// `protect_level(Level1, body, outer_key, outer_entropy)` and then framed with
/// the P27 encoder, which appends exactly one wire terminal. The outer `L` is
/// derived from the whole body; no inner entropy or inner protection is used.
pub fn build_selector3_protected_frame(
    params: &Selector3Params<'_>,
    decoded: &[u8],
    outer_key: &Key16,
    outer_entropy: &[u8],
) -> Result<Selector3Frame, Selector3Error> {
    let material = build_selector3_body(params, decoded)?;
    let protected = protect_level(
        ProtectionLevel::Level1,
        &material.body,
        outer_key,
        outer_entropy,
    )
    .map_err(Selector3Error::Protect)?;
    let frame = encode(&frame_header(params), &protected).map_err(Selector3Error::Frame)?;
    Ok(Selector3Frame {
        frame,
        digest: material.digest,
    })
}
