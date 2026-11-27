//! Offline builder for the observed `0x0c00` metadata-envelope request.
//!
//! The body combines explicit UTF-16 code units, numeric metadata and a required
//! opaque recipient segment. The segment's values have no established business
//! meaning and are never inferred or generated. The builder performs no XML
//! serialization, key derivation, transport, session work or authentication.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, encode};
use crate::protection::{ProtectError, ProtectionLevel, protect_level};
use crate::tea::Key16;

/// The command word set in a `0x0c00` request frame.
pub const MESSAGE_C00_COMMAND: u16 = 0x0c00;

/// Maximum code units for the `class` and `sender` one-byte-counted fields.
pub const MAX_C00_U8_CODE_UNITS: usize = 126;

/// Maximum code units for the two-byte-counted fields.
pub const MAX_C00_U16_CODE_UNITS: usize = 32_766;

/// Maximum number of counted receiver tokens.
pub const MAX_C00_RECIPIENTS: usize = 2040;

const MAX_C00_BODY_LEN: usize = 0x0ff2;

/// Explicit raw header inputs for a `0x0c00` frame.
///
/// The command is fixed by [`MESSAGE_C00_COMMAND`]. The remaining fields are
/// caller-supplied because their runtime values or meanings are not inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageC00Header {
    /// Wire byte `+0`.
    pub byte0: u8,
    /// Wire byte `+3`.
    pub byte3: u8,
    /// Wire byte `+4`.
    pub byte4: u8,
    /// Big-endian wire bytes `+7..+9`.
    pub sequence: u16,
    /// Big-endian wire bytes `+9..+13`, corresponding to the caller's raw dword.
    pub client_dword_5ebc: u32,
}

/// Explicit source fields for the `0x0c00` metadata-envelope body.
///
/// Each string is a slice of UTF-16 code units without its final NUL. The
/// receiver units are serialized unchanged; only their semicolon-delimited token
/// count determines the required length of `opaque_recipient_bytes`.
///
/// The opaque segment is mandatory caller input. It is copied verbatim, and its
/// byte values have no established recipient-bit semantics.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MessageC00Body<'a> {
    /// UTF-16 code units serialized with a one-byte byte count.
    pub class: &'a [u16],
    /// UTF-16 code units serialized with a two-byte byte count.
    pub message_type: &'a [u16],
    /// UTF-16 code units serialized with a one-byte byte count.
    pub sender: &'a [u16],
    /// Original receiver-list code units, serialized without token rewriting.
    pub receivers: &'a [u16],
    /// Opaque property-XML code units; no XML parsing or transformation occurs.
    pub property_xml: &'a [u16],
    /// Second numeric append, encoded as big-endian `u32`.
    pub value_a6: u32,
    /// First numeric append, encoded as big-endian `u32`.
    pub value_a7: u32,
    /// Required opaque caller bytes, exactly `ceil(counted_receivers / 8)` bytes.
    pub opaque_recipient_bytes: &'a [u8],
}

/// A string field in a `0x0c00` body, used in validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageC00Field {
    /// The class field.
    Class,
    /// The message-type field.
    MessageType,
    /// The sender field.
    Sender,
    /// The receiver-list field.
    Receivers,
    /// The property-XML field.
    PropertyXml,
}

impl fmt::Display for MessageC00Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Class => f.write_str("class"),
            Self::MessageType => f.write_str("message_type"),
            Self::Sender => f.write_str("sender"),
            Self::Receivers => f.write_str("receivers"),
            Self::PropertyXml => f.write_str("property_xml"),
        }
    }
}

/// Failure while validating or building a `0x0c00` body or protected frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageC00Error {
    /// A string contains an embedded NUL code unit.
    EmbeddedNul {
        /// Field containing the NUL.
        field: MessageC00Field,
        /// Index of the first NUL code unit.
        index: usize,
    },
    /// A string exceeds its strict non-wrapping code-unit limit.
    WideTooLong {
        /// Field exceeding its limit.
        field: MessageC00Field,
        /// Supplied code units, excluding the terminator.
        units: usize,
        /// Maximum accepted code units.
        max: usize,
    },
    /// The receiver list contains no counted tokens.
    NoRecipients,
    /// The receiver list has more than the supported number of counted tokens.
    TooManyRecipients {
        /// Number of counted receiver tokens.
        count: usize,
        /// Maximum accepted token count.
        max: usize,
    },
    /// Opaque recipient bytes do not match the required computed length.
    RecipientBytesLength {
        /// Exact required byte count.
        expected: usize,
        /// Caller-supplied byte count.
        actual: usize,
    },
    /// The body exceeds the strict protected-input limit.
    InputTooLong {
        /// Calculated plaintext body length.
        len: usize,
        /// Maximum accepted plaintext length.
        max: usize,
    },
    /// A checked length or count calculation overflowed.
    LengthOverflow,
    /// The existing level-2 protection wrapper rejected the body or entropy.
    Protect(ProtectError),
    /// The existing frame encoder rejected the composed frame.
    Frame(FrameError),
}

impl fmt::Display for MessageC00Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmbeddedNul { field, index } => {
                write!(f, "{field} contains an embedded NUL at code unit {index}")
            }
            Self::WideTooLong { field, units, max } => {
                write!(f, "{field} has {units} code units, maximum {max}")
            }
            Self::NoRecipients => f.write_str("receiver list has no counted tokens"),
            Self::TooManyRecipients { count, max } => {
                write!(f, "receiver list has {count} counted tokens, maximum {max}")
            }
            Self::RecipientBytesLength { expected, actual } => {
                write!(
                    f,
                    "opaque recipient segment has {actual} bytes, expected {expected}"
                )
            }
            Self::InputTooLong { len, max } => {
                write!(f, "body has {len} bytes, maximum {max}")
            }
            Self::LengthOverflow => f.write_str("body length calculation overflowed"),
            Self::Protect(error) => write!(f, "protection: {error}"),
            Self::Frame(error) => write!(f, "frame: {error}"),
        }
    }
}

impl std::error::Error for MessageC00Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protect(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::EmbeddedNul { .. }
            | Self::WideTooLong { .. }
            | Self::NoRecipients
            | Self::TooManyRecipients { .. }
            | Self::RecipientBytesLength { .. }
            | Self::InputTooLong { .. }
            | Self::LengthOverflow => None,
        }
    }
}

struct MessageC00Layout {
    class_count: u8,
    message_type_count: u16,
    sender_count: u8,
    receivers_count: u16,
    recipient_bytes_count: u8,
    property_xml_count: u16,
    total_len: usize,
}

fn validate_wide(
    field: MessageC00Field,
    units: &[u16],
    max: usize,
) -> Result<usize, MessageC00Error> {
    if let Some(index) = units.iter().position(|&unit| unit == 0) {
        return Err(MessageC00Error::EmbeddedNul { field, index });
    }
    if units.len() > max {
        return Err(MessageC00Error::WideTooLong {
            field,
            units: units.len(),
            max,
        });
    }
    units
        .len()
        .checked_add(1)
        .and_then(|length| length.checked_mul(2))
        .ok_or(MessageC00Error::LengthOverflow)
}

fn count_receiver_tokens(receivers: &[u16]) -> Result<usize, MessageC00Error> {
    let mut count = 0_usize;
    for token in receivers.split(|&unit| unit == 0x003b) {
        if token.is_empty() || (token.len() == 1 && token[0] == 0x0060) {
            continue;
        }
        count = count
            .checked_add(1)
            .ok_or(MessageC00Error::LengthOverflow)?;
    }
    if count == 0 {
        return Err(MessageC00Error::NoRecipients);
    }
    if count > MAX_C00_RECIPIENTS {
        return Err(MessageC00Error::TooManyRecipients {
            count,
            max: MAX_C00_RECIPIENTS,
        });
    }
    Ok(count)
}

fn add_len(total: &mut usize, amount: usize) -> Result<(), MessageC00Error> {
    *total = total
        .checked_add(amount)
        .ok_or(MessageC00Error::LengthOverflow)?;
    Ok(())
}

fn layout(body: &MessageC00Body<'_>) -> Result<MessageC00Layout, MessageC00Error> {
    let class_bytes = validate_wide(MessageC00Field::Class, body.class, MAX_C00_U8_CODE_UNITS)?;
    let message_type_bytes = validate_wide(
        MessageC00Field::MessageType,
        body.message_type,
        MAX_C00_U16_CODE_UNITS,
    )?;
    let sender_bytes = validate_wide(MessageC00Field::Sender, body.sender, MAX_C00_U8_CODE_UNITS)?;
    let receivers_bytes = validate_wide(
        MessageC00Field::Receivers,
        body.receivers,
        MAX_C00_U16_CODE_UNITS,
    )?;
    let property_xml_bytes = validate_wide(
        MessageC00Field::PropertyXml,
        body.property_xml,
        MAX_C00_U16_CODE_UNITS,
    )?;

    let receiver_count = count_receiver_tokens(body.receivers)?;
    let recipient_bytes_len = receiver_count
        .checked_add(7)
        .ok_or(MessageC00Error::LengthOverflow)?
        / 8;
    let recipient_bytes_count =
        u8::try_from(recipient_bytes_len).map_err(|_| MessageC00Error::LengthOverflow)?;
    if body.opaque_recipient_bytes.len() != recipient_bytes_len {
        return Err(MessageC00Error::RecipientBytesLength {
            expected: recipient_bytes_len,
            actual: body.opaque_recipient_bytes.len(),
        });
    }

    let class_count = u8::try_from(class_bytes).map_err(|_| MessageC00Error::LengthOverflow)?;
    let message_type_count =
        u16::try_from(message_type_bytes).map_err(|_| MessageC00Error::LengthOverflow)?;
    let sender_count = u8::try_from(sender_bytes).map_err(|_| MessageC00Error::LengthOverflow)?;
    let receivers_count =
        u16::try_from(receivers_bytes).map_err(|_| MessageC00Error::LengthOverflow)?;
    let property_xml_count =
        u16::try_from(property_xml_bytes).map_err(|_| MessageC00Error::LengthOverflow)?;

    let mut total_len = 8_usize;
    for (prefix_len, value_len) in [
        (1_usize, class_bytes),
        (2, message_type_bytes),
        (1, sender_bytes),
        (2, receivers_bytes),
        (1, recipient_bytes_len),
        (2, property_xml_bytes),
    ] {
        let component_len = prefix_len
            .checked_add(value_len)
            .ok_or(MessageC00Error::LengthOverflow)?;
        add_len(&mut total_len, component_len)?;
    }
    if total_len > MAX_C00_BODY_LEN {
        return Err(MessageC00Error::InputTooLong {
            len: total_len,
            max: MAX_C00_BODY_LEN,
        });
    }

    Ok(MessageC00Layout {
        class_count,
        message_type_count,
        sender_count,
        receivers_count,
        recipient_bytes_count,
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

/// Builds the exact unprotected `0x0c00` metadata-envelope plaintext.
///
/// The body is the 14 native append values in order, without the native cursor
/// marker or a frame terminator. String counts include each UTF-16LE NUL. All
/// field validation and the body-size cap are checked before allocation.
pub fn build_message_c00_body(body: &MessageC00Body<'_>) -> Result<Vec<u8>, MessageC00Error> {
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
    out.extend_from_slice(&layout.receivers_count.to_be_bytes());
    append_wide(&mut out, body.receivers);
    out.push(layout.recipient_bytes_count);
    out.extend_from_slice(body.opaque_recipient_bytes);
    out.extend_from_slice(&layout.property_xml_count.to_be_bytes());
    append_wide(&mut out, body.property_xml);
    debug_assert_eq!(out.len(), layout.total_len);
    Ok(out)
}

fn frame_header(header: &MessageC00Header) -> FrameHeader {
    FrameHeader {
        byte0: header.byte0,
        byte3: header.byte3,
        byte4: header.byte4,
        type_word: MESSAGE_C00_COMMAND,
        sequence: header.sequence,
        opaque: header.client_dword_5ebc,
    }
}

/// Builds a level-2 protected `0x0c00` frame for offline use.
///
/// The header values, key and entropy are explicit caller inputs. The protected
/// body contains the 14-append plaintext only; the existing frame encoder adds
/// the sole wire `0x03` terminator. This function does not send the frame,
/// serialize XML, derive keys or interpret an authentication result.
pub fn build_message_c00_frame(
    header: &MessageC00Header,
    body: &MessageC00Body<'_>,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, MessageC00Error> {
    let plaintext = build_message_c00_body(body)?;
    let protected = protect_level(ProtectionLevel::Level2, &plaintext, key, entropy)
        .map_err(MessageC00Error::Protect)?;
    encode(&frame_header(header), &protected).map_err(MessageC00Error::Frame)
}
