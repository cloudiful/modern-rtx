//! Offline builder for the observed `0x0701` request layout.
//!
//! The four string fields are caller-supplied UTF-16 code units and A4 is an
//! explicit nonzero raw `u32`. This module does not serialize XML, infer field
//! meanings, derive keys or entropy, send requests, or activate runtime state.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, encode};
use crate::protection::{ProtectError, ProtectionLevel, protect_level};
use crate::tea::Key16;

/// The command word set in a `0x0701` request frame.
pub const MESSAGE_0701_COMMAND: u16 = 0x0701;

/// Fixed wire header byte `+3` for command `0x0701`.
pub const MESSAGE_0701_BYTE3: u8 = 1;

/// Fixed wire header byte `+4` for command `0x0701`.
pub const MESSAGE_0701_BYTE4: u8 = 1;

/// Maximum code units for the one-byte-counted `class` and `sender` fields.
pub const MAX_0701_U8_CODE_UNITS: usize = 126;

/// Maximum code units for the two-byte-counted `message_type` and `property_xml` fields.
pub const MAX_0701_U16_CODE_UNITS: usize = 32_766;

const MAX_0701_BODY_LEN: usize = 0x0ff2;

/// Explicit raw header inputs for a `0x0701` frame.
///
/// Header bytes `+3` and `+4` and the command word are fixed by this codec.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Message0701Header {
    /// Wire byte `+0`.
    pub byte0: u8,
    /// Big-endian wire bytes `+7..+9`.
    pub sequence: u16,
    /// Big-endian wire bytes `+9..+13`, corresponding to the caller's raw dword.
    pub client_dword_5ebc: u32,
}

/// Explicit source fields for a `0x0701` plaintext body.
///
/// The four string slices contain UTF-16 code units without their final NUL.
/// `value_a4` is a numeric nonzero `u32`, not a pointer or byte segment. No XML
/// or business-field interpretation is applied to any input.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Message0701Body<'a> {
    /// UTF-16 code units serialized with a one-byte byte count.
    pub class: &'a [u16],
    /// UTF-16 code units serialized with a two-byte byte count.
    pub message_type: &'a [u16],
    /// UTF-16 code units serialized with a one-byte byte count.
    pub sender: &'a [u16],
    /// Explicit raw nonzero `u32`, serialized as big-endian in append position 9.
    pub value_a4: u32,
    /// Opaque caller UTF-16 code units serialized with a two-byte byte count.
    pub property_xml: &'a [u16],
    /// Second numeric append, encoded as big-endian `u32`.
    pub value_a6: u32,
    /// First numeric append, encoded as big-endian `u32`.
    pub value_a7: u32,
}

/// A string field in a `0x0701` body, used in validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message0701Field {
    /// The class field.
    Class,
    /// The message-type field.
    MessageType,
    /// The sender field.
    Sender,
    /// The property-XML field.
    PropertyXml,
}

impl fmt::Display for Message0701Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Class => f.write_str("class"),
            Self::MessageType => f.write_str("message_type"),
            Self::Sender => f.write_str("sender"),
            Self::PropertyXml => f.write_str("property_xml"),
        }
    }
}

/// Failure while validating or building a `0x0701` body or protected frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message0701Error {
    /// A string contains an embedded NUL code unit.
    EmbeddedNul {
        /// Field containing the NUL.
        field: Message0701Field,
        /// Index of the first NUL code unit.
        index: usize,
    },
    /// A string exceeds its strict non-wrapping code-unit limit.
    WideTooLong {
        /// Field exceeding its limit.
        field: Message0701Field,
        /// Supplied code units, excluding the terminator.
        units: usize,
        /// Maximum accepted code units.
        max: usize,
    },
    /// The raw A4 value must be nonzero.
    ZeroValueA4,
    /// The plaintext body exceeds the strict protected-input limit.
    InputTooLong {
        /// Calculated plaintext body length.
        len: usize,
        /// Maximum accepted plaintext length.
        max: usize,
    },
    /// A checked length calculation overflowed.
    LengthOverflow,
    /// The existing level-2 protection wrapper rejected the body or entropy.
    Protect(ProtectError),
    /// The existing frame encoder rejected the composed frame.
    Frame(FrameError),
}

impl fmt::Display for Message0701Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmbeddedNul { field, index } => {
                write!(f, "{field} contains an embedded NUL at code unit {index}")
            }
            Self::WideTooLong { field, units, max } => {
                write!(f, "{field} has {units} code units, maximum {max}")
            }
            Self::ZeroValueA4 => f.write_str("raw A4 value must be nonzero"),
            Self::InputTooLong { len, max } => {
                write!(f, "body has {len} bytes, maximum {max}")
            }
            Self::LengthOverflow => f.write_str("body length calculation overflowed"),
            Self::Protect(error) => write!(f, "protection: {error}"),
            Self::Frame(error) => write!(f, "frame: {error}"),
        }
    }
}

impl std::error::Error for Message0701Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protect(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::EmbeddedNul { .. }
            | Self::WideTooLong { .. }
            | Self::ZeroValueA4
            | Self::InputTooLong { .. }
            | Self::LengthOverflow => None,
        }
    }
}

struct Message0701Layout {
    class_count: u8,
    message_type_count: u16,
    sender_count: u8,
    property_xml_count: u16,
    total_len: usize,
}

fn validate_wide(
    field: Message0701Field,
    units: &[u16],
    max: usize,
) -> Result<usize, Message0701Error> {
    if let Some(index) = units.iter().position(|&unit| unit == 0) {
        return Err(Message0701Error::EmbeddedNul { field, index });
    }
    if units.len() > max {
        return Err(Message0701Error::WideTooLong {
            field,
            units: units.len(),
            max,
        });
    }
    units
        .len()
        .checked_add(1)
        .and_then(|length| length.checked_mul(2))
        .ok_or(Message0701Error::LengthOverflow)
}

fn add_len(total: &mut usize, amount: usize) -> Result<(), Message0701Error> {
    *total = total
        .checked_add(amount)
        .ok_or(Message0701Error::LengthOverflow)?;
    Ok(())
}

fn layout(body: &Message0701Body<'_>) -> Result<Message0701Layout, Message0701Error> {
    let class_bytes = validate_wide(Message0701Field::Class, body.class, MAX_0701_U8_CODE_UNITS)?;
    let message_type_bytes = validate_wide(
        Message0701Field::MessageType,
        body.message_type,
        MAX_0701_U16_CODE_UNITS,
    )?;
    let sender_bytes = validate_wide(
        Message0701Field::Sender,
        body.sender,
        MAX_0701_U8_CODE_UNITS,
    )?;
    let property_xml_bytes = validate_wide(
        Message0701Field::PropertyXml,
        body.property_xml,
        MAX_0701_U16_CODE_UNITS,
    )?;

    if body.value_a4 == 0 {
        return Err(Message0701Error::ZeroValueA4);
    }

    let class_count = u8::try_from(class_bytes).map_err(|_| Message0701Error::LengthOverflow)?;
    let message_type_count =
        u16::try_from(message_type_bytes).map_err(|_| Message0701Error::LengthOverflow)?;
    let sender_count = u8::try_from(sender_bytes).map_err(|_| Message0701Error::LengthOverflow)?;
    let property_xml_count =
        u16::try_from(property_xml_bytes).map_err(|_| Message0701Error::LengthOverflow)?;

    let mut total_len = 12_usize;
    for (prefix_len, value_len) in [
        (1_usize, class_bytes),
        (2, message_type_bytes),
        (1, sender_bytes),
        (2, property_xml_bytes),
    ] {
        let component_len = prefix_len
            .checked_add(value_len)
            .ok_or(Message0701Error::LengthOverflow)?;
        add_len(&mut total_len, component_len)?;
    }
    if total_len > MAX_0701_BODY_LEN {
        return Err(Message0701Error::InputTooLong {
            len: total_len,
            max: MAX_0701_BODY_LEN,
        });
    }

    Ok(Message0701Layout {
        class_count,
        message_type_count,
        sender_count,
        property_xml_count,
        total_len,
    })
}

fn append_wide(out: &mut Vec<u8>, units: &[u16]) {
    for &unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
}

/// Builds the exact unprotected `0x0701` plaintext body.
///
/// The eleven append values are emitted in source order. String counts include
/// the UTF-16LE NUL terminators. The native cursor marker is outside the
/// protected plaintext, and all validation and the body cap precede allocation.
pub fn build_message_0701_body(body: &Message0701Body<'_>) -> Result<Vec<u8>, Message0701Error> {
    let layout = layout(body)?;
    let mut out = Vec::with_capacity(layout.total_len);
    out.extend_from_slice(&body.value_a7.to_be_bytes());
    out.extend_from_slice(&body.value_a6.to_be_bytes());
    out.push(layout.class_count);
    append_wide(&mut out, body.class);
    out.extend_from_slice(&layout.message_type_count.to_be_bytes());
    append_wide(&mut out, body.message_type);
    out.push(layout.sender_count);
    append_wide(&mut out, body.sender);
    out.extend_from_slice(&body.value_a4.to_be_bytes());
    out.extend_from_slice(&layout.property_xml_count.to_be_bytes());
    append_wide(&mut out, body.property_xml);
    debug_assert_eq!(out.len(), layout.total_len);
    Ok(out)
}

fn frame_header(header: &Message0701Header) -> FrameHeader {
    FrameHeader {
        byte0: header.byte0,
        byte3: MESSAGE_0701_BYTE3,
        byte4: MESSAGE_0701_BYTE4,
        type_word: MESSAGE_0701_COMMAND,
        sequence: header.sequence,
        opaque: header.client_dword_5ebc,
    }
}

/// Builds a level-2 protected `0x0701` frame for offline use.
///
/// Header byte `+0`, sequence, client dword, key, entropy and body values are
/// explicit inputs. Header bytes `+3` and `+4` are fixed at one. The existing
/// frame encoder appends the sole wire `0x03` after the ciphertext. This does
/// not send the frame or interpret it as authentication, text delivery, or a
/// server acceptance result.
pub fn build_message_0701_frame(
    header: &Message0701Header,
    body: &Message0701Body<'_>,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, Message0701Error> {
    let plaintext = build_message_0701_body(body)?;
    let protected = protect_level(ProtectionLevel::Level2, &plaintext, key, entropy)
        .map_err(Message0701Error::Protect)?;
    encode(&frame_header(header), &protected).map_err(Message0701Error::Frame)
}
