//! Evidence-backed `0x0400` prelogin request builder.
//!
//! The builder reproduces only the observed unprotected body and frame layout
//! of the legacy prelogin request. The body inputs and the client dword remain
//! opaque: no field is named account, password, host or IP, and this module
//! makes no authentication, session or transport claim.
//!
//! Two layers are exposed deliberately:
//!
//! - [`build_prelogin_body`] produces the unprotected request body;
//! - [`build_unprotected_prelogin_frame`] composes header, body and the single
//!   frame terminal for offline inspection only;
//! - [`build_protected_prelogin_frame`] composes the same body with the P28
//!   level-1 protection wrapper and the P27 frame encoder.
//!
//! The key and entropy are explicit machine-caller inputs. No sequence
//! generation, key source or credential collection is implemented.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, encode};
use crate::protection::{ProtectError, ProtectionLevel, protect_level};
use crate::tea::Key16;

/// The prelogin command word set inside the frame header.
pub const PRELOGIN_COMMAND: u16 = 0x0400;

/// Maximum `Wide` content length in UTF-16 code units.
///
/// A surrogate pair counts as two code units. The legacy guard is 100 bytes,
/// i.e. 49 code units plus the terminating `0x0000`.
pub const MAX_WIDE_CODE_UNITS: usize = 49;

/// One selected prelogin body input.
///
/// The variants are mutually exclusive at the API level. Their business roles
/// are unknown; use them as opaque protocol values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreloginField<'a> {
    /// A host-order dword serialized as `01 || be32(value)` (5 body bytes).
    Dword(u32),
    /// Content UTF-16 code units without the terminating `0x0000`.
    ///
    /// Serialized as `02 || u8(2 * (units + 1)) || UTF-16LE units || 0x0000`.
    /// At most [`MAX_WIDE_CODE_UNITS`] units and no embedded `0x0000`; unpaired
    /// surrogates and arbitrary code units are preserved verbatim.
    Wide(&'a [u16]),
}

/// Explicit frame header inputs for the prelogin request.
///
/// The command word is set internally to [`PRELOGIN_COMMAND`]. `byte0`,
/// `byte3`, `byte4`, `sequence` and `client_dword` are caller inputs because
/// their roles are not verified; do not treat this type as user configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreloginHeader {
    /// Wire byte `+0`; test fixtures use `0x02` from retained constructor
    /// evidence, but the constructor provenance is not raw-verified here.
    pub byte0: u8,
    /// Wire byte `+3`.
    pub byte3: u8,
    /// Wire byte `+4`.
    pub byte4: u8,
    /// Wire bytes `+7..+9`, caller-supplied sequence.
    pub sequence: u16,
    /// Wire bytes `+9..+13`, observed from the client object; role unknown.
    pub client_dword: u32,
}

/// Failure while selecting or building a prelogin body/frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreloginError {
    /// Both the dword and the wide input are absent.
    NoInput,
    /// The wide input exceeds the strict local code-unit limit.
    WideTooLong {
        /// Supplied code units, excluding the terminator.
        units: usize,
        /// Maximum accepted code units.
        max: usize,
    },
    /// The wide input contains an embedded zero code unit.
    EmbeddedNul {
        /// Index of the first embedded zero.
        index: usize,
    },
    /// The frame encoder rejected the composed frame.
    Frame(FrameError),
    /// The protection wrapper rejected the body.
    Protect(ProtectError),
}

impl fmt::Display for PreloginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoInput => f.write_str("no prelogin input selected"),
            Self::WideTooLong { units, max } => {
                write!(f, "wide input has {units} code units, maximum {max}")
            }
            Self::EmbeddedNul { index } => {
                write!(
                    f,
                    "wide input contains an embedded zero at code unit {index}"
                )
            }
            Self::Frame(error) => write!(f, "frame: {error}"),
            Self::Protect(error) => write!(f, "protection: {error}"),
        }
    }
}

impl std::error::Error for PreloginError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::Protect(error) => Some(error),
            Self::NoInput | Self::WideTooLong { .. } | Self::EmbeddedNul { .. } => None,
        }
    }
}

/// Selects the dword branch when present, otherwise the wide branch.
///
/// Both absent is [`PreloginError::NoInput`]. A present dword wins and the wide
/// input is ignored completely, including any invalid or over-limit value.
pub fn select_prelogin_field<'a>(
    dword: Option<u32>,
    wide: Option<&'a [u16]>,
) -> Result<PreloginField<'a>, PreloginError> {
    if let Some(value) = dword {
        return Ok(PreloginField::Dword(value));
    }
    match wide {
        Some(units) => Ok(PreloginField::Wide(units)),
        None => Err(PreloginError::NoInput),
    }
}

fn wide_body(units: &[u16]) -> Result<Vec<u8>, PreloginError> {
    if units.len() > MAX_WIDE_CODE_UNITS {
        return Err(PreloginError::WideTooLong {
            units: units.len(),
            max: MAX_WIDE_CODE_UNITS,
        });
    }
    if let Some(index) = units.iter().position(|&unit| unit == 0) {
        return Err(PreloginError::EmbeddedNul { index });
    }

    let byte_len = units
        .len()
        .checked_add(1)
        .and_then(|units_with_nul| units_with_nul.checked_mul(2))
        .ok_or(PreloginError::WideTooLong {
            units: units.len(),
            max: MAX_WIDE_CODE_UNITS,
        })?;
    let byte_len_field = u8::try_from(byte_len).map_err(|_| PreloginError::WideTooLong {
        units: units.len(),
        max: MAX_WIDE_CODE_UNITS,
    })?;

    let mut body = Vec::with_capacity(2 + byte_len);
    body.push(0x02);
    body.push(byte_len_field);
    for &unit in units {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    body.extend_from_slice(&[0x00, 0x00]);
    Ok(body)
}

/// Builds the unprotected `0x0400` prelogin body.
///
/// The dword branch is exactly `01 || be32(value)`; the wide branch is
/// `02 || u8(byte_len) || UTF-16LE units || 0x0000`. Local bounds are checked
/// before allocation. No wire terminal is included; the frame encoder owns it.
pub fn build_prelogin_body(field: PreloginField<'_>) -> Result<Vec<u8>, PreloginError> {
    match field {
        PreloginField::Dword(value) => {
            let mut body = Vec::with_capacity(5);
            body.push(0x01);
            body.extend_from_slice(&value.to_be_bytes());
            Ok(body)
        }
        PreloginField::Wide(units) => wide_body(units),
    }
}

fn frame_header(header: &PreloginHeader) -> FrameHeader {
    FrameHeader {
        byte0: header.byte0,
        byte3: header.byte3,
        byte4: header.byte4,
        type_word: PRELOGIN_COMMAND,
        sequence: header.sequence,
        opaque: header.client_dword,
    }
}

/// Builds an unprotected prelogin frame for offline inspection only.
///
/// This is a plain intermediate, not an on-wire authentication packet. It
/// composes the explicit header, the selected body and exactly one frame
/// terminal. The protected on-wire composition is
/// [`build_protected_prelogin_frame`].
pub fn build_unprotected_prelogin_frame(
    header: &PreloginHeader,
    field: PreloginField<'_>,
) -> Result<Vec<u8>, PreloginError> {
    let body = build_prelogin_body(field)?;
    encode(&frame_header(header), &body).map_err(PreloginError::Frame)
}

/// Builds the composed level-1 protected prelogin frame.
///
/// The selected body is protected with P28
/// `protect_level(Level1, body, key, entropy)` and then framed with the P27
/// encoder, which appends the single wire terminal. `key` and `entropy` are
/// machine-caller inputs, not user configuration; entropy must be exactly
/// `P + 3` bytes for the selected body.
pub fn build_protected_prelogin_frame(
    header: &PreloginHeader,
    field: PreloginField<'_>,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, PreloginError> {
    let body = build_prelogin_body(field)?;
    let protected = protect_level(ProtectionLevel::Level1, &body, key, entropy)
        .map_err(PreloginError::Protect)?;
    encode(&frame_header(header), &protected).map_err(PreloginError::Frame)
}
