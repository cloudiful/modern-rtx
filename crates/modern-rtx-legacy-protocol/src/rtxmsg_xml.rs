//! Offline strictly bounded inner `RTXMsg` text serializer.
//!
//! This module builds the source-backed observed-shape inner document from an
//! explicit caller version and text. The output is UTF-16 code units without a
//! terminator, declaration, byte-order mark or formatting whitespace:
//! `<RTXMsg Ver="1.0"><Content><Txt>TEXT</Txt></Content></RTXMsg>`.
//!
//! The shape is the retained AVInvite/reply skeleton (`FUN_1004b450` with
//! `Ver="1.0"`, `Content`, `Txt` carrying the caller text). No ordinary
//! user-chat text construction site is proven, and this profile does not claim
//! one. `Key`, `Title`, `Initiator` and `AutoReply` are independent outer
//! property setters and are never compiled into this inner document; whether
//! `AutoReply` is typed non-`String` is left to the outer layer, which this
//! module does not constrain.
//!
//! Text escaping follows the same text context as the outer serializer:
//! `&`/`<`/`>` become `&amp;`/`&lt;`/`&gt;`, carriage return becomes `&#13;`,
//! while line feed, tab and both quotes are preserved. Valid surrogate pairs
//! are preserved as their original two units; nested markup, CDATA, DTD and
//! entity literals are treated as ordinary text. The caller version must be
//! exactly `1.0`; it is validated with the same strict profile and then
//! emitted as the caller value, which equals the literal. Passing this inner
//! output to the outer serializer escapes it again as text, matching the
//! native `put_text` path; it must never be skipped or pre-unescaped. Native
//! exact lexical bytes and ordinary-chat acceptance remain unverified.
//!
//! Output length excludes any terminator. Success here does not guarantee that
//! the outer or frame caps will accept the bytes.

use core::fmt;

use crate::xml_text::{XmlContext, XmlTextError, escaped_len, push_escaped, validate};

/// Maximum accepted serialized output code units, excluding any terminator.
///
/// This is a local serializer bound, not a universal RTX limit. It is
/// independent of the outer and `0x0c00` body/cipher caps.
pub const MAX_RTXMSG_XML_UNITS: usize = 32_766;

/// Exact required version code units (`1.0`).
const EXPECTED_VERSION: &[u16] = &[0x0031, 0x002E, 0x0030];

/// One borrowed inner version/text pair for [`build_rtxmsg_xml`].
pub struct RtxMsgText<'a> {
    /// Version code units without a terminator; only exactly `1.0` is accepted.
    pub version: &'a [u16],
    /// Text code units without a terminator; may be empty.
    pub text: &'a [u16],
}

/// Explicit caller limits for [`build_rtxmsg_xml`].
///
/// There is no default; every caller supplies the bound explicitly. A value
/// above [`MAX_RTXMSG_XML_UNITS`] is rejected with
/// [`RtxMsgXmlError::InvalidLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtxMsgXmlLimits {
    /// Maximum accepted serialized output units, in `0..=32766`.
    pub max_output_units: usize,
}

/// A field inside one [`RtxMsgText`], used in validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtxMsgXmlField {
    /// The version field.
    Version,
    /// The text field.
    Text,
}

impl fmt::Display for RtxMsgXmlField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version => f.write_str("version"),
            Self::Text => f.write_str("text"),
        }
    }
}

/// Failure while validating or serializing an inner `RTXMsg` document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtxMsgXmlError {
    /// Limits exceed the local profile bounds.
    InvalidLimits,
    /// A field contains an embedded NUL code unit.
    EmbeddedNul {
        /// Field containing the NUL.
        field: RtxMsgXmlField,
        /// Raw `u16` index of the NUL within the field.
        index: usize,
    },
    /// A field contains a lone or truncated surrogate at the raw index.
    InvalidUtf16 {
        /// Field containing the malformed unit.
        field: RtxMsgXmlField,
        /// Raw `u16` index of the offending unit within the field.
        index: usize,
    },
    /// A field contains a code unit outside the XML `Char` profile.
    InvalidXmlChar {
        /// Field containing the rejected character.
        field: RtxMsgXmlField,
        /// Raw `u16` index of the offending unit within the field.
        index: usize,
    },
    /// The version is well-formed but is not exactly `1.0`.
    UnsupportedVersion {
        /// Supplied version code units, retained without echoing the value.
        units: usize,
    },
    /// The fully escaped output exceeds the caller output cap.
    TooLong {
        /// Calculated escaped output units, excluding any terminator.
        units: usize,
        /// Caller maximum.
        max: usize,
    },
    /// A checked length calculation overflowed.
    LengthOverflow,
}

impl fmt::Display for RtxMsgXmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid limits"),
            Self::EmbeddedNul { field, index } => {
                write!(f, "{field} contains an embedded NUL at code unit {index}")
            }
            Self::InvalidUtf16 { field, index } => {
                write!(f, "{field} contains malformed UTF-16 at code unit {index}")
            }
            Self::InvalidXmlChar { field, index } => {
                write!(
                    f,
                    "{field} contains a rejected XML character at code unit {index}"
                )
            }
            Self::UnsupportedVersion { units } => {
                write!(f, "unsupported version with {units} code units")
            }
            Self::TooLong { units, max } => {
                write!(f, "output has {units} code units, maximum {max}")
            }
            Self::LengthOverflow => f.write_str("output length calculation overflowed"),
        }
    }
}

impl std::error::Error for RtxMsgXmlError {}

const OPEN_PREFIX: &[u16] = &[
    0x003C, 0x0052, 0x0054, 0x0058, 0x004D, 0x0073, 0x0067, 0x0020, 0x0056, 0x0065, 0x0072, 0x003D,
    0x0022,
];
const MIDDLE: &[u16] = &[
    0x0022, 0x003E, 0x003C, 0x0043, 0x006F, 0x006E, 0x0074, 0x0065, 0x006E, 0x0074, 0x003E, 0x003C,
    0x0054, 0x0078, 0x0074, 0x003E,
];
const CLOSE: &[u16] = &[
    0x003C, 0x002F, 0x0054, 0x0078, 0x0074, 0x003E, 0x003C, 0x002F, 0x0043, 0x006F, 0x006E, 0x0074,
    0x0065, 0x006E, 0x0074, 0x003E, 0x003C, 0x002F, 0x0052, 0x0054, 0x0058, 0x004D, 0x0073, 0x0067,
    0x003E,
];

fn map_error(field: RtxMsgXmlField, error: XmlTextError) -> RtxMsgXmlError {
    match error {
        XmlTextError::EmbeddedNul { index } => RtxMsgXmlError::EmbeddedNul { field, index },
        XmlTextError::InvalidUtf16 { index } => RtxMsgXmlError::InvalidUtf16 { field, index },
        XmlTextError::InvalidXmlChar { index } => RtxMsgXmlError::InvalidXmlChar { field, index },
        XmlTextError::LengthOverflow => RtxMsgXmlError::LengthOverflow,
    }
}

/// Builds a strictly bounded inner `RTXMsg` document.
///
/// Validation order is limits, version character scan, exact `1.0` version
/// check, text scan, then the fully escaped output length against the caller
/// cap. No partial output is returned and the inputs are never modified. The
/// returned units exclude any terminator.
pub fn build_rtxmsg_xml(
    input: &RtxMsgText<'_>,
    limits: &RtxMsgXmlLimits,
) -> Result<Vec<u16>, RtxMsgXmlError> {
    if limits.max_output_units > MAX_RTXMSG_XML_UNITS {
        return Err(RtxMsgXmlError::InvalidLimits);
    }
    validate(input.version).map_err(|error| map_error(RtxMsgXmlField::Version, error))?;
    if input.version != EXPECTED_VERSION {
        return Err(RtxMsgXmlError::UnsupportedVersion {
            units: input.version.len(),
        });
    }
    validate(input.text).map_err(|error| map_error(RtxMsgXmlField::Text, error))?;
    let text_len =
        escaped_len(input.text, XmlContext::Text).map_err(|_| RtxMsgXmlError::LengthOverflow)?;
    let mut total = OPEN_PREFIX
        .len()
        .checked_add(input.version.len())
        .ok_or(RtxMsgXmlError::LengthOverflow)?;
    total = total
        .checked_add(MIDDLE.len())
        .ok_or(RtxMsgXmlError::LengthOverflow)?;
    total = total
        .checked_add(text_len)
        .ok_or(RtxMsgXmlError::LengthOverflow)?;
    total = total
        .checked_add(CLOSE.len())
        .ok_or(RtxMsgXmlError::LengthOverflow)?;
    if total > limits.max_output_units {
        return Err(RtxMsgXmlError::TooLong {
            units: total,
            max: limits.max_output_units,
        });
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(OPEN_PREFIX);
    out.extend_from_slice(input.version);
    out.extend_from_slice(MIDDLE);
    push_escaped(&mut out, input.text, XmlContext::Text);
    out.extend_from_slice(CLOSE);
    debug_assert_eq!(out.len(), total);
    Ok(out)
}
