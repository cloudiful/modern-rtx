//! Strict offline parser for the observed inbound `0x0c01` chat frames.
//!
//! Two real captures were decoded by hand first: 52 inbound frames (11 + 41)
//! parsed at an 8-byte prefix followed by exactly the outbound `0x0c00` field
//! layout, with zero trailing bytes in every case. This module turns that shape
//! into strict, bounded offline parsing:
//!
//! * [`parse_inbound_chat_frame`] decodes one complete `0x0c01` frame, checks
//!   the command word and applies the existing level-2 unprotect with explicit
//!   caller key and limits;
//! * [`parse_inbound_chat_body`] splits the plaintext into the raw 8-byte
//!   prefix, `a7`, `a6`, class, message type, sender, receivers, the recipient
//!   bytes and the property document;
//! * [`parse_chat_items`] reads the typed `RTXCData` document and extracts the
//!   six chat items, tolerating unknown extra items;
//! * [`parse_inner_message`] parses the escaped `<RTXMsg>` document carried in
//!   `Content`, including the lenient `Font` element and the optional `<Obj>`
//!   image attachment metadata.
//!
//! # The 8-byte prefix
//!
//! `prefix` is the raw first eight plaintext bytes, returned verbatim. Bytes
//! `4..8` were `00 00 00 00` in all 52 frames; bytes `0..4` varied (observed
//! high 16 bits differed per frame, low 16 bits zero). **Its meaning is
//! unproven** and it is deliberately not named after a guess. This module does
//! not enforce the observed zero half: an unproven field is preserved, not
//! constrained.
//!
//! # The recipient bytes
//!
//! The recipient segment keeps the outbound layout (`u8` byte count, then the
//! bytes). Every captured single-recipient frame carried one byte of `0x01`.
//! The meaning of that byte and any multi-recipient behaviour are unproven, so
//! the parser returns the bytes verbatim and does not re-derive or check the
//! `ceil(token_count / 8)` rule here.
//!
//! # What this module is not
//!
//! It is not an attachment transfer implementation: the bytes referenced by an
//! `<Img>` or `<File>` element are transferred over a separate protocol to a
//! separate port (`8003` in the capture) and nothing here fetches, sends or
//! decodes them. It is also not an endorsement of an inbound message: parsing
//! proves shape only, and there is no delivery, read or authenticity judgement.

use core::fmt;
use std::net::Ipv4Addr;

use base64::Engine;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

use crate::attachment::AttachmentKind;
use crate::frame::{FrameHeader, decode};
use crate::message_c00::{MAX_C00_U8_CODE_UNITS, MAX_C00_U16_CODE_UNITS};
use crate::property_xml::MAX_PROPERTY_XML_UNITS;
use crate::protection::{ProtectionLevel, unprotect_level};
use crate::tea::Key16;

/// The command word required on an inbound chat frame.
pub const INBOUND_CHAT_COMMAND: u16 = 0x0c01;

/// Length of the observed but unexplained inbound body prefix, in bytes.
pub const INBOUND_PREFIX_LEN: usize = 8;

/// Local maximum accepted inbound frame total length, a profile bound.
pub const MAX_INBOUND_FRAME_TOTAL: u16 = 8192;

/// Local maximum accepted decrypted inbound plaintext length, a profile bound.
pub const MAX_INBOUND_PLAINTEXT_BYTES: usize = 8192;

/// Maximum accepted `<Img>`/`<File>` elements inside one `<Obj>`.
pub const MAX_INBOUND_ATTACHMENTS: usize = 8;

/// Maximum accepted element nesting depth.
pub const MAX_XML_DEPTH: usize = 8;

/// Maximum accepted attributes on one element.
pub const MAX_XML_ATTRIBUTES: usize = 16;

/// Maximum accepted code units in one attribute value.
pub const MAX_XML_ATTRIBUTE_UNITS: usize = 1024;

/// Length of one `im_message_id` payload, in bytes.
pub const INBOUND_MESSAGE_ID_BYTES: usize = 16;

const MAX_ENTITY_UNITS: usize = 12;

/// Explicit caller limits for [`parse_inbound_chat_frame`].
///
/// There is no default. `max_frame_total` must be in `14..=8192` and
/// `max_plaintext_len` in `0..=8192`; anything else is
/// [`ReceiveChatError::InvalidLimits`] before any frame work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundChatLimits {
    /// Maximum accepted total frame length, in `14..=8192`.
    pub max_frame_total: u16,
    /// Maximum accepted decrypted plaintext length, in `0..=8192`.
    pub max_plaintext_len: usize,
}

/// One successfully decoded inbound chat frame.
///
/// The header is the raw decoded header; the plaintext is newly owned and still
/// undecoded layout-wise (see [`parse_inbound_chat_body`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundChatFrame {
    /// Opaque frame header; the caller frame is not modified.
    pub header: FrameHeader,
    /// Newly owned decrypted plaintext bytes.
    pub plaintext: Vec<u8>,
}

/// A string field in the inbound body, used in validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatBodyField {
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

impl fmt::Display for ChatBodyField {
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

/// A known chat property item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatItem {
    /// `Mode`, `Type="Long"`.
    Mode,
    /// `Content`, `Type="String"`, the escaped inner document.
    Content,
    /// `Initiator`, `Type="String"`.
    Initiator,
    /// `Key`, `Type="String"`.
    Key,
    /// `Title`, `Type="String"`.
    Title,
    /// `im_message_id`, `Type="Buffer"`.
    ImMessageId,
}

impl ChatItem {
    const ALL: [Self; 6] = [
        Self::Mode,
        Self::Content,
        Self::Initiator,
        Self::Key,
        Self::Title,
        Self::ImMessageId,
    ];

    /// Byte offset in the fixed item table, used as an index by this module.
    fn index(self) -> usize {
        self as usize
    }

    /// Expected `Type` attribute literal for this item.
    fn expected_type(self) -> &'static str {
        match self {
            Self::Mode => "Long",
            Self::Content | Self::Initiator | Self::Key | Self::Title => "String",
            Self::ImMessageId => "Buffer",
        }
    }
}

impl fmt::Display for ChatItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mode => f.write_str("Mode"),
            Self::Content => f.write_str("Content"),
            Self::Initiator => f.write_str("Initiator"),
            Self::Key => f.write_str("Key"),
            Self::Title => f.write_str("Title"),
            Self::ImMessageId => f.write_str("im_message_id"),
        }
    }
}

/// One `<Img>` attribute, used in validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentField {
    /// Decimal `Index`.
    Index,
    /// Decimal `Pos`.
    Pos,
    /// Text `Hash`.
    Hash,
    /// Text `FileName`.
    FileName,
    /// Decimal `FileSize`.
    FileSize,
    /// Decimal `TransType`.
    TransType,
    /// Decimal `FSeq`.
    FSeq,
    /// Text `FID`.
    Fid,
    /// Text `KEY`.
    Key,
    /// Decimal `FSIP`, a little-endian IPv4 address.
    Fsip,
    /// Decimal `FSP`.
    Fsp,
    /// Text `FSDomain`.
    FsDomain,
}

impl AttachmentField {
    const ALL: [Self; 12] = [
        Self::Index,
        Self::Pos,
        Self::Hash,
        Self::FileName,
        Self::FileSize,
        Self::TransType,
        Self::FSeq,
        Self::Fid,
        Self::Key,
        Self::Fsip,
        Self::Fsp,
        Self::FsDomain,
    ];

    fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for AttachmentField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Index => f.write_str("Index"),
            Self::Pos => f.write_str("Pos"),
            Self::Hash => f.write_str("Hash"),
            Self::FileName => f.write_str("FileName"),
            Self::FileSize => f.write_str("FileSize"),
            Self::TransType => f.write_str("TransType"),
            Self::FSeq => f.write_str("FSeq"),
            Self::Fid => f.write_str("FID"),
            Self::Key => f.write_str("KEY"),
            Self::Fsip => f.write_str("FSIP"),
            Self::Fsp => f.write_str("FSP"),
            Self::FsDomain => f.write_str("FSDomain"),
        }
    }
}

/// The subset-XML failure kind, always reported with a code-unit offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlErrorKind {
    /// The input ended inside an element, attribute or text run.
    UnexpectedEnd,
    /// A name did not start with a letter, `_` or `:`.
    BadName,
    /// Markup outside the accepted subset (self-closing root, non-empty `Font`,
    /// processing instruction, comment, CDATA or unexpected `/>`).
    UnsupportedMarkup,
    /// `RTXMsg Ver` was present but not exactly `1.0`.
    UnsupportedVersion,
    /// An attribute outside the fixed names of this subset.
    UnknownAttribute,
    /// The same attribute appeared twice on one element.
    DuplicateAttribute,
    /// A required attribute or root version attribute was missing.
    MissingAttribute,
    /// An attribute had no `=` or an unquoted value.
    MalformedAttribute,
    /// A quoted value exceeded [`MAX_XML_ATTRIBUTE_UNITS`].
    AttributeTooLong {
        /// Supplied units.
        len: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// An element had more than [`MAX_XML_ATTRIBUTES`] attributes.
    TooManyAttributes {
        /// Supplied count.
        count: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// A required element start or end tag was missing.
    ExpectedElement {
        /// Expected element name.
        name: &'static str,
    },
    /// A required child element was absent.
    MissingElement {
        /// Missing element name.
        name: &'static str,
    },
    /// The element nesting exceeded [`MAX_XML_DEPTH`].
    DepthExceeded {
        /// Accepted maximum.
        max: usize,
    },
    /// `&` introduced an entity outside the accepted set.
    UnsupportedEntity,
    /// A numeric entity was empty, out of range, or a surrogate.
    InvalidNumericEntity,
    /// Units remained after the root end tag.
    TrailingUnits {
        /// Remaining unit count.
        len: usize,
    },
    /// A numeric attribute was not a plain decimal `u32`.
    InvalidNumber {
        /// Attribute that failed to parse.
        field: AttachmentField,
    },
}

impl fmt::Display for XmlErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEnd => f.write_str("unexpected end of XML input"),
            Self::BadName => f.write_str("bad XML name"),
            Self::UnsupportedMarkup => f.write_str("markup outside the accepted subset"),
            Self::UnsupportedVersion => f.write_str("unsupported RTXMsg version"),
            Self::UnknownAttribute => f.write_str("unknown attribute"),
            Self::DuplicateAttribute => f.write_str("duplicate attribute"),
            Self::MissingAttribute => f.write_str("missing attribute"),
            Self::MalformedAttribute => f.write_str("malformed attribute"),
            Self::AttributeTooLong { len, max } => {
                write!(f, "attribute value has {len} units, maximum {max}")
            }
            Self::TooManyAttributes { count, max } => {
                write!(f, "{count} attributes, maximum {max}")
            }
            Self::ExpectedElement { name } => write!(f, "expected element {name}"),
            Self::MissingElement { name } => write!(f, "missing element {name}"),
            Self::DepthExceeded { max } => write!(f, "nesting depth exceeds {max}"),
            Self::UnsupportedEntity => f.write_str("unsupported XML entity"),
            Self::InvalidNumericEntity => f.write_str("invalid numeric entity"),
            Self::TrailingUnits { len } => write!(f, "{len} trailing units"),
            Self::InvalidNumber { field } => write!(f, "{field} is not a decimal u32"),
        }
    }
}

/// Failure while decoding a frame, splitting a body or parsing the XML subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveChatError {
    /// A caller limit is outside the local profile range.
    InvalidLimits,
    /// The complete frame was structurally invalid.
    InvalidFrame,
    /// The frame command word is not [`INBOUND_CHAT_COMMAND`].
    UnexpectedCommand,
    /// The level-2 unprotect rejected the body structurally.
    Unprotect,
    /// The plaintext exceeds the caller body cap.
    BodyTooLarge {
        /// Supplied length.
        len: usize,
        /// Caller maximum.
        max: usize,
    },
    /// The body ended before a counted field could be read.
    TruncatedBody {
        /// Body byte offset of the read.
        offset: usize,
        /// Bytes the read needed.
        needed: usize,
    },
    /// A counted string had an odd byte count.
    StringOddLength {
        /// Field with the odd count.
        field: ChatBodyField,
        /// Declared byte count.
        bytes: usize,
    },
    /// A counted string did not end with its terminating NUL unit.
    StringMissingNul {
        /// Field missing the terminator.
        field: ChatBodyField,
    },
    /// A counted string contained an interior NUL unit.
    StringEmbeddedNul {
        /// Field containing the NUL.
        field: ChatBodyField,
        /// Code-unit index of the first NUL.
        index: usize,
    },
    /// A counted string exceeded its profile limit.
    StringTooLong {
        /// Field exceeding the limit.
        field: ChatBodyField,
        /// Supplied code units, excluding the terminator.
        units: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// Bytes remained after the property document.
    TrailingBodyBytes {
        /// Remaining byte count.
        len: usize,
    },
    /// The subset XML parser rejected the document.
    Xml {
        /// Failure kind.
        kind: XmlErrorKind,
        /// Code-unit offset in the document being parsed.
        offset: usize,
    },
    /// A known item appeared more than once.
    DuplicateItem {
        /// Repeated item.
        item: ChatItem,
    },
    /// A required known item was absent.
    MissingItem {
        /// Absent item.
        item: ChatItem,
    },
    /// A known item carried the wrong `Type` tag.
    WrongItemType {
        /// Item with the wrong tag.
        item: ChatItem,
    },
    /// An `<Img>` attribute was absent.
    MissingAttachmentAttribute {
        /// Absent attribute.
        field: AttachmentField,
    },
    /// An `<Img>` attribute appeared twice.
    DuplicateAttachmentAttribute {
        /// Repeated attribute.
        field: AttachmentField,
    },
    /// `Mode` was not a decimal `i64`.
    InvalidLong {
        /// Item that failed to parse.
        item: ChatItem,
    },
    /// `im_message_id` was not strict base64.
    InvalidBase64 {
        /// Item that failed to decode.
        item: ChatItem,
    },
    /// `im_message_id` did not decode to a four-byte length prefix plus
    /// [`INBOUND_MESSAGE_ID_BYTES`] bytes.
    MessageIdLength {
        /// Required decoded byte count (`4 + 16`).
        expected: usize,
        /// Decoded byte count.
        actual: usize,
    },
    /// The `im_message_id` length prefix was not `16`.
    MessageIdPrefix {
        /// Decoded little-endian prefix value.
        value: u32,
    },
    /// More than [`MAX_INBOUND_ATTACHMENTS`] `<Img>` elements were present.
    TooManyAttachments {
        /// Supplied count.
        count: usize,
        /// Accepted maximum.
        max: usize,
    },
}

impl fmt::Display for ReceiveChatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid limits"),
            Self::InvalidFrame => f.write_str("invalid frame"),
            Self::UnexpectedCommand => f.write_str("unexpected command"),
            Self::Unprotect => f.write_str("unprotect failure"),
            Self::BodyTooLarge { len, max } => write!(f, "body length {len} exceeds {max}"),
            Self::TruncatedBody { offset, needed } => {
                write!(f, "body truncated at {offset}, needed {needed} bytes")
            }
            Self::StringOddLength { field, bytes } => {
                write!(f, "{field} has odd byte count {bytes}")
            }
            Self::StringMissingNul { field } => write!(f, "{field} has no terminating NUL"),
            Self::StringEmbeddedNul { field, index } => {
                write!(f, "{field} contains an embedded NUL at unit {index}")
            }
            Self::StringTooLong { field, units, max } => {
                write!(f, "{field} has {units} units, maximum {max}")
            }
            Self::TrailingBodyBytes { len } => write!(f, "{len} trailing body bytes"),
            Self::Xml { kind, offset } => write!(f, "xml at unit {offset}: {kind}"),
            Self::DuplicateItem { item } => write!(f, "duplicate item {item}"),
            Self::MissingItem { item } => write!(f, "missing item {item}"),
            Self::WrongItemType { item } => write!(f, "wrong type tag for {item}"),
            Self::MissingAttachmentAttribute { field } => {
                write!(f, "missing <Img> attribute {field}")
            }
            Self::DuplicateAttachmentAttribute { field } => {
                write!(f, "duplicate <Img> attribute {field}")
            }
            Self::InvalidLong { item } => write!(f, "{item} is not a decimal integer"),
            Self::InvalidBase64 { item } => write!(f, "{item} is not strict base64"),
            Self::MessageIdLength { expected, actual } => {
                write!(f, "im_message_id has {actual} bytes, expected {expected}")
            }
            Self::MessageIdPrefix { value } => {
                write!(f, "im_message_id length prefix is {value}, expected 16")
            }
            Self::TooManyAttachments { count, max } => {
                write!(f, "{count} attachments, maximum {max}")
            }
        }
    }
}

impl std::error::Error for ReceiveChatError {}

/// The split inbound `0x0c01` body.
///
/// All strings are owned, decoded UTF-16 code units without the counted
/// terminator. The property document is the raw `RTXCData` units, still
/// escaped; feed it to [`parse_chat_items`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundChatBody {
    /// Raw first eight plaintext bytes, returned verbatim.
    pub prefix: [u8; INBOUND_PREFIX_LEN],
    /// First numeric append, big-endian. `0` for chat, `1` for module queries.
    pub a7: u32,
    /// Second numeric append, big-endian; Unix seconds at send time.
    pub a6: u32,
    /// Class code units.
    pub class: Vec<u16>,
    /// Message-type code units.
    pub message_type: Vec<u16>,
    /// Sender code units; inbound this was the peer.
    pub sender: Vec<u16>,
    /// Receiver-list code units; inbound this was us.
    pub receivers: Vec<u16>,
    /// Opaque recipient bytes, verbatim.
    pub recipient_bytes: Vec<u8>,
    /// Raw `RTXCData` code units, excluding the terminator.
    pub property: Vec<u16>,
}

/// The six known chat items, already type-checked and decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatItems {
    /// `Mode` as a decimal `Long`.
    pub mode: i64,
    /// `Content` after XML entity decoding: the inner `<RTXMsg>` document.
    pub content: Vec<u16>,
    /// `Initiator` after XML entity decoding.
    pub initiator: Vec<u16>,
    /// `Key` after XML entity decoding.
    pub key: Vec<u16>,
    /// `Title` after XML entity decoding.
    pub title: Vec<u16>,
    /// `im_message_id` `Buffer`: the four-byte little-endian length prefix was
    /// `16` and the remaining sixteen bytes are returned here.
    pub im_message_id: [u8; INBOUND_MESSAGE_ID_BYTES],
}

/// One parsed inner `<RTXMsg>` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerMessage {
    /// `Txt` text after XML entity decoding.
    pub text: Vec<u16>,
    /// The complete raw `<Font .../>` element, preserved verbatim.
    ///
    /// It is not validated, decoded or required to be valid UTF-16 text: one
    /// capture carried attribute bytes that were not valid UTF-16.
    pub font_element: Vec<u16>,
    /// Raw `Name` attribute units of the font element, if present.
    pub font_name: Option<Vec<u16>>,
    /// Attachments parsed out of the optional `<Obj>` element.
    pub attachments: Vec<ChatAttachment>,
}

/// One `<Img>` or `<File>` attachment metadata element.
///
/// The referenced bytes are **not** part of the chat frame; both kinds fetch
/// them over the same separate TCP protocol on port 8003.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatAttachment {
    /// Whether this element was `<Img>` or `<File>`.
    pub kind: AttachmentKind,
    /// Decimal `Index`.
    pub index: u32,
    /// Decimal `Pos`.
    pub pos: u32,
    /// Text `Hash`; always empty for an ordinary file, which has no `Hash`.
    pub hash: Vec<u16>,
    /// Text `FileName`.
    pub file_name: Vec<u16>,
    /// Decimal `FileSize`, in bytes.
    pub file_size: u32,
    /// Decimal `TransType`.
    pub trans_type: u32,
    /// Decimal `FSeq`.
    pub fseq: u32,
    /// Text `FID`.
    pub fid: Vec<u16>,
    /// Text `KEY`.
    pub key: Vec<u16>,
    /// Decimal `FSIP` interpreted as a little-endian `u32` IPv4 address.
    pub fsip: Ipv4Addr,
    /// The raw `FSIP` number, before the little-endian interpretation.
    pub fsip_raw: u32,
    /// Decimal `FSP`.
    pub fsp: u32,
    /// Text `FSDomain`.
    pub fs_domain: Vec<u16>,
}

/// Decodes and level-2 decrypts one complete inbound `0x0c01` frame.
///
/// Validation order is limits legality, strict frame decode, exact command
/// check, then the existing level-2 unprotect with the caller plaintext cap.
/// The key is never derived or taken from the frame. A structural success is
/// not an authenticity, integrity or delivery result.
pub fn parse_inbound_chat_frame(
    frame_bytes: &[u8],
    key: &Key16,
    limits: &InboundChatLimits,
) -> Result<InboundChatFrame, ReceiveChatError> {
    if limits.max_frame_total < crate::frame::LENGTH_BASE
        || limits.max_frame_total > MAX_INBOUND_FRAME_TOTAL
        || limits.max_plaintext_len > MAX_INBOUND_PLAINTEXT_BYTES
    {
        return Err(ReceiveChatError::InvalidLimits);
    }

    let frame =
        decode(frame_bytes, limits.max_frame_total).map_err(|_| ReceiveChatError::InvalidFrame)?;
    if frame.header.type_word != INBOUND_CHAT_COMMAND {
        return Err(ReceiveChatError::UnexpectedCommand);
    }
    let plaintext = unprotect_level(
        ProtectionLevel::Level2,
        frame.body,
        Some(key),
        limits.max_plaintext_len,
    )
    .map_err(|_| ReceiveChatError::Unprotect)?;

    Ok(InboundChatFrame {
        header: frame.header,
        plaintext,
    })
}

struct BodyCursor<'a> {
    body: &'a [u8],
    offset: usize,
}

impl<'a> BodyCursor<'a> {
    fn remaining(&self) -> usize {
        self.body.len() - self.offset
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ReceiveChatError> {
        if self.remaining() < len {
            return Err(ReceiveChatError::TruncatedBody {
                offset: self.offset,
                needed: len,
            });
        }
        let start = self.offset;
        self.offset += len;
        Ok(&self.body[start..self.offset])
    }

    fn u8(&mut self) -> Result<u8, ReceiveChatError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ReceiveChatError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ReceiveChatError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

fn read_wide(
    field: ChatBodyField,
    bytes: &[u8],
    max_units: usize,
) -> Result<Vec<u16>, ReceiveChatError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(ReceiveChatError::StringOddLength {
            field,
            bytes: bytes.len(),
        });
    }
    if bytes.is_empty() {
        return Err(ReceiveChatError::StringMissingNul { field });
    }
    let unit_count = bytes.len() / 2;
    if unit_count - 1 > max_units {
        return Err(ReceiveChatError::StringTooLong {
            field,
            units: unit_count - 1,
            max: max_units,
        });
    }
    let mut out = Vec::with_capacity(unit_count - 1);
    for index in 0..unit_count {
        let unit = u16::from_le_bytes([bytes[2 * index], bytes[2 * index + 1]]);
        if unit != 0 {
            if index + 1 == unit_count {
                return Err(ReceiveChatError::StringMissingNul { field });
            }
            out.push(unit);
        } else if index + 1 == unit_count {
            // Terminator; already excluded from `out`.
        } else {
            return Err(ReceiveChatError::StringEmbeddedNul { field, index });
        }
    }
    Ok(out)
}

fn read_counted_wide(
    cursor: &mut BodyCursor<'_>,
    field: ChatBodyField,
    byte_count: usize,
    max_units: usize,
) -> Result<Vec<u16>, ReceiveChatError> {
    let bytes = cursor.take(byte_count)?;
    read_wide(field, bytes, max_units)
}

/// Splits the inbound `0x0c01` plaintext at the observed layout.
///
/// The first eight bytes are returned verbatim as [`InboundChatBody::prefix`].
/// After them the layout is the outbound fourteen-append order: `a7`, `a6`,
/// counted class, counted message type, counted sender, counted receivers,
/// counted recipient bytes and the counted property document, which must end
/// exactly at the body end. Counts are byte counts including the terminating
/// UTF-16LE NUL; strings must be even-sized, carry exactly one final NUL and no
/// interior NUL.
///
/// The prefix meaning, the recipient-byte meaning and multi-recipient sizing
/// are not interpreted.
pub fn parse_inbound_chat_body(body: &[u8]) -> Result<InboundChatBody, ReceiveChatError> {
    if body.len() > MAX_INBOUND_PLAINTEXT_BYTES {
        return Err(ReceiveChatError::BodyTooLarge {
            len: body.len(),
            max: MAX_INBOUND_PLAINTEXT_BYTES,
        });
    }
    let mut cursor = BodyCursor { body, offset: 0 };
    let prefix_bytes = cursor.take(INBOUND_PREFIX_LEN)?;
    let mut prefix = [0_u8; INBOUND_PREFIX_LEN];
    prefix.copy_from_slice(prefix_bytes);

    let a7 = cursor.u32()?;
    let a6 = cursor.u32()?;
    let class_count = usize::from(cursor.u8()?);
    let class = read_counted_wide(
        &mut cursor,
        ChatBodyField::Class,
        class_count,
        MAX_C00_U8_CODE_UNITS,
    )?;
    let type_count = usize::from(cursor.u16()?);
    let message_type = read_counted_wide(
        &mut cursor,
        ChatBodyField::MessageType,
        type_count,
        MAX_C00_U16_CODE_UNITS,
    )?;
    let sender_count = usize::from(cursor.u8()?);
    let sender = read_counted_wide(
        &mut cursor,
        ChatBodyField::Sender,
        sender_count,
        MAX_C00_U8_CODE_UNITS,
    )?;
    let receivers_count = usize::from(cursor.u16()?);
    let receivers = read_counted_wide(
        &mut cursor,
        ChatBodyField::Receivers,
        receivers_count,
        MAX_C00_U16_CODE_UNITS,
    )?;
    let recipient_count = usize::from(cursor.u8()?);
    let recipient_bytes = cursor.take(recipient_count)?.to_vec();
    let property_count = usize::from(cursor.u16()?);
    let property = read_counted_wide(
        &mut cursor,
        ChatBodyField::PropertyXml,
        property_count,
        MAX_PROPERTY_XML_UNITS,
    )?;

    if cursor.offset != body.len() {
        return Err(ReceiveChatError::TrailingBodyBytes {
            len: body.len() - cursor.offset,
        });
    }

    Ok(InboundChatBody {
        prefix,
        a7,
        a6,
        class,
        message_type,
        sender,
        receivers,
        recipient_bytes,
        property,
    })
}

fn ascii_eq(units: &[u16], text: &str) -> bool {
    units.iter().copied().eq(text.encode_utf16())
}

fn matches_at(units: &[u16], offset: usize, text: &str) -> bool {
    text.encode_utf16()
        .enumerate()
        .all(|(index, unit)| units.get(offset + index) == Some(&unit))
}

fn is_name_start(unit: u16) -> bool {
    (0x0041..=0x005a).contains(&unit)
        || (0x0061..=0x007a).contains(&unit)
        || unit == 0x005f
        || unit == 0x003a
}

fn is_name_char(unit: u16) -> bool {
    is_name_start(unit) || (0x0030..=0x0039).contains(&unit) || unit == 0x002d || unit == 0x002e
}

struct Scan<'a> {
    units: &'a [u16],
    offset: usize,
    depth: usize,
}

impl<'a> Scan<'a> {
    fn error(&self, kind: XmlErrorKind) -> ReceiveChatError {
        ReceiveChatError::Xml {
            kind,
            offset: self.offset,
        }
    }

    fn error_at(&self, kind: XmlErrorKind, offset: usize) -> ReceiveChatError {
        ReceiveChatError::Xml { kind, offset }
    }

    fn peek(&self) -> Option<u16> {
        self.units.get(self.offset).copied()
    }

    fn bump(&mut self) -> Result<u16, ReceiveChatError> {
        let unit = self
            .peek()
            .ok_or_else(|| self.error(XmlErrorKind::UnexpectedEnd))?;
        self.offset += 1;
        Ok(unit)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(0x0020 | 0x0009 | 0x000a | 0x000d)) {
            self.offset += 1;
        }
    }

    fn expect_unit(&mut self, expected: u16) -> Result<(), ReceiveChatError> {
        if self.bump()? != expected {
            return Err(self.error(XmlErrorKind::MalformedAttribute));
        }
        Ok(())
    }

    fn enter(&mut self) -> Result<(), ReceiveChatError> {
        self.depth += 1;
        if self.depth > MAX_XML_DEPTH {
            return Err(self.error(XmlErrorKind::DepthExceeded { max: MAX_XML_DEPTH }));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn expect_open(&mut self, name: &'static str) -> Result<(), ReceiveChatError> {
        self.expect_unit(0x003c)?;
        if !matches_at(self.units, self.offset, name) {
            return Err(self.error(XmlErrorKind::ExpectedElement { name }));
        }
        self.offset += name.encode_utf16().count();
        Ok(())
    }

    fn expect_close(&mut self, name: &'static str) -> Result<(), ReceiveChatError> {
        self.expect_unit(0x003c)?;
        self.expect_unit(0x002f)?;
        if !matches_at(self.units, self.offset, name) {
            return Err(self.error(XmlErrorKind::ExpectedElement { name }));
        }
        self.offset += name.encode_utf16().count();
        self.skip_ws();
        self.expect_unit(0x003e)?;
        Ok(())
    }

    fn read_name(&mut self) -> Result<(usize, usize), ReceiveChatError> {
        let start = self.offset;
        let first = self
            .peek()
            .ok_or_else(|| self.error(XmlErrorKind::UnexpectedEnd))?;
        if !is_name_start(first) {
            return Err(self.error_at(XmlErrorKind::BadName, start));
        }
        self.offset += 1;
        while matches!(self.peek(), Some(unit) if is_name_char(unit)) {
            self.offset += 1;
        }
        Ok((start, self.offset))
    }

    fn read_quoted_raw(&mut self) -> Result<(usize, usize), ReceiveChatError> {
        let quote = self.bump()?;
        if quote != 0x0022 && quote != 0x0027 {
            return Err(self.error(XmlErrorKind::MalformedAttribute));
        }
        let start = self.offset;
        loop {
            let unit = self.bump()?;
            if unit == quote {
                let end = self.offset - 1;
                let len = end - start;
                if len > MAX_XML_ATTRIBUTE_UNITS {
                    return Err(self.error_at(
                        XmlErrorKind::AttributeTooLong {
                            len,
                            max: MAX_XML_ATTRIBUTE_UNITS,
                        },
                        start,
                    ));
                }
                return Ok((start, end));
            }
        }
    }

    fn read_quoted_decoded(&mut self) -> Result<Vec<u16>, ReceiveChatError> {
        let (start, end) = self.read_quoted_raw()?;
        decode_entities(self.units, start, end)
    }

    fn read_attribute(&mut self) -> Result<(Vec<u16>, Vec<u16>), ReceiveChatError> {
        let (start, end) = self.read_name()?;
        let name = self.units[start..end].to_vec();
        self.skip_ws();
        self.expect_unit(0x003d)?;
        self.skip_ws();
        let value = self.read_quoted_decoded()?;
        Ok((name, value))
    }

    fn read_text(&mut self) -> Result<Vec<u16>, ReceiveChatError> {
        let start = self.offset;
        while matches!(self.peek(), Some(unit) if unit != 0x003c) {
            self.offset += 1;
        }
        decode_entities(self.units, start, self.offset)
    }

    fn close_start_tag(&mut self) -> Result<(), ReceiveChatError> {
        self.skip_ws();
        self.expect_unit(0x003e)
    }
}

fn numeric_entity(digits: &[u16], radix: u32) -> Option<u32> {
    if digits.is_empty() || digits.len() > 7 {
        return None;
    }
    let mut value = 0_u32;
    for &unit in digits {
        let digit = match unit {
            0x0030..=0x0039 => unit - 0x0030,
            0x0041..=0x0046 => unit - 0x0041 + 10,
            0x0061..=0x0066 => unit - 0x0061 + 10,
            _ => return None,
        };
        if u32::from(digit) >= radix {
            return None;
        }
        value = value.checked_mul(radix)?.checked_add(u32::from(digit))?;
    }
    Some(value)
}

fn push_char(out: &mut Vec<u16>, value: u32) -> Result<(), ReceiveChatError> {
    let character = char::from_u32(value).ok_or(ReceiveChatError::Xml {
        kind: XmlErrorKind::InvalidNumericEntity,
        offset: 0,
    })?;
    let mut buffer = [0_u16; 2];
    let encoded = character.encode_utf16(&mut buffer);
    out.extend_from_slice(encoded);
    Ok(())
}

fn decode_entities(units: &[u16], start: usize, end: usize) -> Result<Vec<u16>, ReceiveChatError> {
    let mut out = Vec::with_capacity(end - start);
    let mut index = start;
    while index < end {
        let unit = units[index];
        if unit != 0x0026 {
            out.push(unit);
            index += 1;
            continue;
        }
        let entity_start = index;
        let limit = end.min(entity_start + MAX_ENTITY_UNITS);
        let mut cursor = entity_start + 1;
        while cursor < limit && units[cursor] != 0x003b {
            cursor += 1;
        }
        if cursor >= limit || units[cursor] != 0x003b || cursor == entity_start + 1 {
            return Err(ReceiveChatError::Xml {
                kind: XmlErrorKind::UnsupportedEntity,
                offset: entity_start,
            });
        }
        let name = &units[entity_start + 1..cursor];
        if name[0] == 0x0023 {
            let rest = &name[1..];
            let (radix, digits) = match rest.first() {
                Some(&0x0078) | Some(&0x0058) => (16, &rest[1..]),
                _ => (10, rest),
            };
            let value = numeric_entity(digits, radix).ok_or(ReceiveChatError::Xml {
                kind: XmlErrorKind::InvalidNumericEntity,
                offset: entity_start,
            })?;
            push_char(&mut out, value).map_err(|_| ReceiveChatError::Xml {
                kind: XmlErrorKind::InvalidNumericEntity,
                offset: entity_start,
            })?;
        } else if ascii_eq(name, "lt") {
            out.push(0x003c);
        } else if ascii_eq(name, "gt") {
            out.push(0x003e);
        } else if ascii_eq(name, "amp") {
            out.push(0x0026);
        } else if ascii_eq(name, "quot") {
            out.push(0x0022);
        } else if ascii_eq(name, "apos") {
            out.push(0x0027);
        } else {
            return Err(ReceiveChatError::Xml {
                kind: XmlErrorKind::UnsupportedEntity,
                offset: entity_start,
            });
        }
        index = cursor + 1;
    }
    Ok(out)
}

fn take_slot(
    slots: &mut [Option<Vec<u16>>; 12],
    field: AttachmentField,
) -> Result<Vec<u16>, ReceiveChatError> {
    slots[field.index()]
        .take()
        .ok_or(ReceiveChatError::MissingAttachmentAttribute { field })
}

fn take_number(
    scan: &Scan<'_>,
    slots: &mut [Option<Vec<u16>>; 12],
    field: AttachmentField,
) -> Result<u32, ReceiveChatError> {
    let value = take_slot(slots, field)?;
    parse_u32_units(&value).ok_or(ReceiveChatError::Xml {
        kind: XmlErrorKind::InvalidNumber { field },
        offset: scan.offset,
    })
}

fn parse_u32_units(units: &[u16]) -> Option<u32> {
    if units.is_empty() || units.len() > 10 {
        return None;
    }
    let mut value = 0_u32;
    for &unit in units {
        if !(0x0030..=0x0039).contains(&unit) {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u32::from(unit - 0x0030))?;
    }
    Some(value)
}

fn attachment_field(name: &[u16]) -> Option<AttachmentField> {
    AttachmentField::ALL
        .into_iter()
        .find(|field| ascii_eq(name, attachment_name(*field)))
}

fn attachment_name(field: AttachmentField) -> &'static str {
    match field {
        AttachmentField::Index => "Index",
        AttachmentField::Pos => "Pos",
        AttachmentField::Hash => "Hash",
        AttachmentField::FileName => "FileName",
        AttachmentField::FileSize => "FileSize",
        AttachmentField::TransType => "TransType",
        AttachmentField::FSeq => "FSeq",
        AttachmentField::Fid => "FID",
        AttachmentField::Key => "KEY",
        AttachmentField::Fsip => "FSIP",
        AttachmentField::Fsp => "FSP",
        AttachmentField::FsDomain => "FSDomain",
    }
}

fn parse_attachment(
    scan: &mut Scan<'_>,
    kind: AttachmentKind,
) -> Result<ChatAttachment, ReceiveChatError> {
    scan.expect_open(kind.element())?;
    scan.enter()?;
    let mut slots: [Option<Vec<u16>>; 12] = std::array::from_fn(|_| None);
    let mut attributes = 0_usize;
    loop {
        scan.skip_ws();
        match scan.peek() {
            None => return Err(scan.error(XmlErrorKind::UnexpectedEnd)),
            Some(0x002f) => {
                scan.offset += 1;
                scan.expect_unit(0x003e)?;
                break;
            }
            Some(0x003e) => {
                return Err(scan.error(XmlErrorKind::UnsupportedMarkup));
            }
            Some(_) => {}
        }
        attributes += 1;
        if attributes > MAX_XML_ATTRIBUTES {
            return Err(scan.error(XmlErrorKind::TooManyAttributes {
                count: attributes,
                max: MAX_XML_ATTRIBUTES,
            }));
        }
        let (name_start, name_end) = scan.read_name()?;
        let field = attachment_field(&scan.units[name_start..name_end])
            .ok_or_else(|| scan.error(XmlErrorKind::UnknownAttribute))?;
        scan.skip_ws();
        scan.expect_unit(0x003d)?;
        scan.skip_ws();
        let value = scan.read_quoted_decoded()?;
        if slots[field.index()].is_some() {
            return Err(ReceiveChatError::DuplicateAttachmentAttribute { field });
        }
        slots[field.index()] = Some(value);
    }
    scan.leave();

    let index = take_number(scan, &mut slots, AttachmentField::Index)?;
    let pos = take_number(scan, &mut slots, AttachmentField::Pos)?;
    let file_size = take_number(scan, &mut slots, AttachmentField::FileSize)?;
    let trans_type = take_number(scan, &mut slots, AttachmentField::TransType)?;
    let fseq = take_number(scan, &mut slots, AttachmentField::FSeq)?;
    let fsip_raw = take_number(scan, &mut slots, AttachmentField::Fsip)?;
    let fsp = take_number(scan, &mut slots, AttachmentField::Fsp)?;

    Ok(ChatAttachment {
        kind,
        index,
        pos,
        // `Hash` is image-only on the wire; an ordinary file has no such
        // attribute, so its absence is a valid empty value here.
        hash: slots[AttachmentField::Hash.index()]
            .take()
            .unwrap_or_default(),
        file_name: take_slot(&mut slots, AttachmentField::FileName)?,
        file_size,
        trans_type,
        fseq,
        fid: take_slot(&mut slots, AttachmentField::Fid)?,
        key: take_slot(&mut slots, AttachmentField::Key)?,
        fsip: Ipv4Addr::from(fsip_raw.to_le_bytes()),
        fsip_raw,
        fsp,
        fs_domain: take_slot(&mut slots, AttachmentField::FsDomain)?,
    })
}

fn parse_font_element(
    scan: &mut Scan<'_>,
) -> Result<(Vec<u16>, Option<Vec<u16>>), ReceiveChatError> {
    let start = scan.offset;
    scan.expect_open("Font")?;
    scan.enter()?;
    let mut font_name = None;
    let mut attributes = 0_usize;
    loop {
        scan.skip_ws();
        match scan.peek() {
            None => return Err(scan.error(XmlErrorKind::UnexpectedEnd)),
            Some(0x002f) => {
                scan.offset += 1;
                scan.expect_unit(0x003e)?;
                break;
            }
            Some(0x003e) => {
                return Err(scan.error(XmlErrorKind::UnsupportedMarkup));
            }
            Some(_) => {}
        }
        attributes += 1;
        if attributes > MAX_XML_ATTRIBUTES {
            return Err(scan.error(XmlErrorKind::TooManyAttributes {
                count: attributes,
                max: MAX_XML_ATTRIBUTES,
            }));
        }
        let (name_start, name_end) = scan.read_name()?;
        scan.skip_ws();
        scan.expect_unit(0x003d)?;
        scan.skip_ws();
        // Font attributes are kept raw on purpose: one capture carried bytes
        // that are not valid UTF-16 text, so this element is never decoded.
        let (value_start, value_end) = scan.read_quoted_raw()?;
        if ascii_eq(&scan.units[name_start..name_end], "Name") && font_name.is_none() {
            font_name = Some(scan.units[value_start..value_end].to_vec());
        }
    }
    scan.leave();
    let element = scan.units[start..scan.offset].to_vec();
    Ok((element, font_name))
}

fn parse_object(scan: &mut Scan<'_>) -> Result<Vec<ChatAttachment>, ReceiveChatError> {
    scan.expect_open("Obj")?;
    scan.enter()?;
    scan.close_start_tag()?;
    let mut attachments = Vec::new();
    loop {
        scan.skip_ws();
        if matches_at(scan.units, scan.offset, "</Obj") {
            break;
        }
        if !matches_at(scan.units, scan.offset, "<Img") {
            if !matches_at(scan.units, scan.offset, "<File") {
                return Err(scan.error(XmlErrorKind::ExpectedElement {
                    name: "Img or File",
                }));
            }
            if attachments.len() == MAX_INBOUND_ATTACHMENTS {
                return Err(ReceiveChatError::TooManyAttachments {
                    count: attachments.len() + 1,
                    max: MAX_INBOUND_ATTACHMENTS,
                });
            }
            attachments.push(parse_attachment(scan, AttachmentKind::File)?);
            continue;
        }
        if attachments.len() == MAX_INBOUND_ATTACHMENTS {
            return Err(ReceiveChatError::TooManyAttachments {
                count: attachments.len() + 1,
                max: MAX_INBOUND_ATTACHMENTS,
            });
        }
        attachments.push(parse_attachment(scan, AttachmentKind::Image)?);
    }
    if attachments.is_empty() {
        return Err(scan.error(XmlErrorKind::MissingElement { name: "Img" }));
    }
    scan.expect_close("Obj")?;
    scan.leave();
    Ok(attachments)
}

/// Parses one inner `<RTXMsg Ver="1.0">` document.
///
/// Accepted subset, exactly:
///
/// ```text
/// <RTXMsg Ver="1.0"> <Content> <Txt>TEXT</Txt> <Font .../>
///     [<Obj><Img .../>|<File .../>...</Obj>] </Content> </RTXMsg>
/// ```
///
/// Whitespace (space, tab, CR, LF) is allowed between elements; the captured
/// documents use CRLF there and the earlier outbound sample used two spaces.
/// `Ver` must be exactly `1.0`; the root, `Content`, `Txt` and `Obj` carry no
/// other attributes, and `Font`/`Img`/`File` are empty elements.
///
/// `Txt` text and `Img` attribute values are entity-decoded with `&lt;`,
/// `&gt;`, `&amp;`, `&quot;`, `&apos;`, `&#DDDD;` and `&#xHHHH;` accepted;
/// any other `&` form is an error. Text is not trimmed.
///
/// The `Font` element is opaque: its attribute values are copied verbatim
/// without entity decoding or UTF-16 validation, so a name whose bytes are not
/// valid UTF-16 cannot fail the parse. Only its structure (quoted values,
/// bounded count and length, self-closing) is checked.
///
/// `<Img>` accepts exactly the twelve observed attributes in any order, each
/// once, with decimal `u32` values for the numeric ones. `<File>` accepts the
/// same set without `Hash`. Unknown attributes, nested elements inside `Obj`
/// other than `Img`/`File`, comments, CDATA, processing instructions and
/// declaration markup are rejected with a typed error.
pub fn parse_inner_message(document: &[u16]) -> Result<InnerMessage, ReceiveChatError> {
    let mut scan = Scan {
        units: document,
        offset: 0,
        depth: 0,
    };
    scan.skip_ws();
    scan.expect_open("RTXMsg")?;
    scan.enter()?;
    let mut version_seen = false;
    let mut attributes = 0_usize;
    loop {
        scan.skip_ws();
        match scan.peek() {
            None => return Err(scan.error(XmlErrorKind::UnexpectedEnd)),
            Some(0x003e) => {
                scan.offset += 1;
                break;
            }
            Some(0x002f) => {
                return Err(scan.error(XmlErrorKind::UnsupportedMarkup));
            }
            Some(_) => {}
        }
        attributes += 1;
        if attributes > MAX_XML_ATTRIBUTES {
            return Err(scan.error(XmlErrorKind::TooManyAttributes {
                count: attributes,
                max: MAX_XML_ATTRIBUTES,
            }));
        }
        let (name, value) = scan.read_attribute()?;
        if !ascii_eq(&name, "Ver") {
            return Err(scan.error(XmlErrorKind::UnknownAttribute));
        }
        if version_seen {
            return Err(scan.error(XmlErrorKind::DuplicateAttribute));
        }
        if !ascii_eq(&value, "1.0") {
            return Err(scan.error(XmlErrorKind::UnsupportedVersion));
        }
        version_seen = true;
    }
    if !version_seen {
        return Err(scan.error(XmlErrorKind::MissingAttribute));
    }

    scan.skip_ws();
    scan.expect_open("Content")?;
    scan.enter()?;
    scan.close_start_tag()?;
    scan.skip_ws();
    scan.expect_open("Txt")?;
    scan.enter()?;
    scan.close_start_tag()?;
    let text = scan.read_text()?;
    scan.expect_close("Txt")?;
    scan.leave();

    scan.skip_ws();
    let (font_element, font_name) = parse_font_element(&mut scan)?;

    scan.skip_ws();
    let attachments = if matches_at(scan.units, scan.offset, "<Obj") {
        let parsed = parse_object(&mut scan)?;
        scan.skip_ws();
        parsed
    } else {
        Vec::new()
    };

    scan.expect_close("Content")?;
    scan.leave();
    scan.skip_ws();
    scan.expect_close("RTXMsg")?;
    scan.leave();
    scan.skip_ws();
    if scan.offset != document.len() {
        return Err(ReceiveChatError::Xml {
            kind: XmlErrorKind::TrailingUnits {
                len: document.len() - scan.offset,
            },
            offset: scan.offset,
        });
    }

    Ok(InnerMessage {
        text,
        font_element,
        font_name,
        attachments,
    })
}

fn chat_item(name: &[u16]) -> Option<ChatItem> {
    ChatItem::ALL
        .into_iter()
        .find(|item| ascii_eq(name, chat_item_name(*item)))
}

fn chat_item_name(item: ChatItem) -> &'static str {
    match item {
        ChatItem::Mode => "Mode",
        ChatItem::Content => "Content",
        ChatItem::Initiator => "Initiator",
        ChatItem::Key => "Key",
        ChatItem::Title => "Title",
        ChatItem::ImMessageId => "im_message_id",
    }
}

fn parse_long(units: &[u16]) -> Option<i64> {
    let (negative, digits) = match units.first() {
        Some(&0x002d) => (true, &units[1..]),
        _ => (false, units),
    };
    if digits.is_empty() {
        return None;
    }
    let mut value = 0_i64;
    for &unit in digits {
        if !(0x0030..=0x0039).contains(&unit) {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(i64::from(unit - 0x0030))?;
    }
    Some(if negative { -value } else { value })
}

/// The inbound base64 engine.
///
/// The native padding of `im_message_id` is not established, so the decoder
/// accepts a value with or without `=` padding. The unused bits of the last
/// symbol are still refused, so a value that is not canonical for its own
/// length stays invalid.
const INBOUND_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Decodes one base64 value held as UTF-16 code units.
///
/// The value is ASCII in the standard alphabet. Padding is optional, but a
/// padded value must have a total length that is a multiple of four, and the
/// unused bits of the last symbol must be zero.
fn decode_base64(units: &[u16]) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(units.len());
    let mut padded = false;
    for &unit in units {
        if unit > 0x007f {
            return None;
        }
        let byte = unit as u8;
        padded |= byte == b'=';
        bytes.push(byte);
    }
    if padded && !units.len().is_multiple_of(4) {
        return None;
    }
    INBOUND_BASE64.decode(&bytes).ok()
}

fn take_item(
    values: &mut [Option<Vec<u16>>; 6],
    item: ChatItem,
) -> Result<Vec<u16>, ReceiveChatError> {
    values[item.index()]
        .take()
        .ok_or(ReceiveChatError::MissingItem { item })
}

/// Parses the `RTXCData` property document and extracts the six chat items.
///
/// Accepted subset: `<RTXCData>` containing only `<Item Key="K" Type="T">VALUE
/// </Item>` elements; `Key` and `Type` are required exactly once each, in any
/// order, `VALUE` is entity-decoded text with no nested markup. Items whose
/// `Key` is not one of the six known names are parsed for structure and then
/// ignored, so extra items do not fail the parse.
///
/// `Mode` must be `Type="Long"` and hold a decimal `i64`; `Content`,
/// `Initiator`, `Key` and `Title` must be `Type="String"`; `im_message_id`
/// must be `Type="Buffer"` and hold strict base64 decoding to a twenty-byte
/// buffer, a four-byte little-endian prefix of `16` followed by the sixteen id
/// bytes. A missing required item, a wrong type tag, a duplicate known item or
/// an undecodable value is a typed error.
///
/// `Content` is returned entity-decoded, i.e. as the inner `<RTXMsg>` document
/// for [`parse_inner_message`].
pub fn parse_chat_items(document: &[u16]) -> Result<ChatItems, ReceiveChatError> {
    let mut scan = Scan {
        units: document,
        offset: 0,
        depth: 0,
    };
    scan.skip_ws();
    scan.expect_open("RTXCData")?;
    scan.enter()?;
    scan.close_start_tag()?;

    let mut values: [Option<Vec<u16>>; 6] = std::array::from_fn(|_| None);
    loop {
        scan.skip_ws();
        if matches_at(scan.units, scan.offset, "</RTXCData") {
            break;
        }
        if !matches_at(scan.units, scan.offset, "<Item") {
            return Err(scan.error(XmlErrorKind::ExpectedElement { name: "Item" }));
        }
        scan.expect_open("Item")?;
        scan.enter()?;
        let mut key: Option<Vec<u16>> = None;
        let mut type_tag: Option<Vec<u16>> = None;
        let mut attributes = 0_usize;
        loop {
            scan.skip_ws();
            match scan.peek() {
                None => return Err(scan.error(XmlErrorKind::UnexpectedEnd)),
                Some(0x003e) => {
                    scan.offset += 1;
                    break;
                }
                Some(0x002f) => {
                    return Err(scan.error(XmlErrorKind::UnsupportedMarkup));
                }
                Some(_) => {}
            }
            attributes += 1;
            if attributes > MAX_XML_ATTRIBUTES {
                return Err(scan.error(XmlErrorKind::TooManyAttributes {
                    count: attributes,
                    max: MAX_XML_ATTRIBUTES,
                }));
            }
            let (name, value) = scan.read_attribute()?;
            if ascii_eq(&name, "Key") {
                if key.is_some() {
                    return Err(scan.error(XmlErrorKind::DuplicateAttribute));
                }
                key = Some(value);
            } else if ascii_eq(&name, "Type") {
                if type_tag.is_some() {
                    return Err(scan.error(XmlErrorKind::DuplicateAttribute));
                }
                type_tag = Some(value);
            } else {
                return Err(scan.error(XmlErrorKind::UnknownAttribute));
            }
        }
        let key = key.ok_or_else(|| scan.error(XmlErrorKind::MissingAttribute))?;
        let type_tag = type_tag.ok_or_else(|| scan.error(XmlErrorKind::MissingAttribute))?;
        let value = scan.read_text()?;
        scan.expect_close("Item")?;
        scan.leave();

        if let Some(item) = chat_item(&key) {
            if values[item.index()].is_some() {
                return Err(ReceiveChatError::DuplicateItem { item });
            }
            if !ascii_eq(&type_tag, item.expected_type()) {
                return Err(ReceiveChatError::WrongItemType { item });
            }
            values[item.index()] = Some(value);
        }
    }
    scan.expect_close("RTXCData")?;
    scan.leave();
    scan.skip_ws();
    if scan.offset != document.len() {
        return Err(ReceiveChatError::Xml {
            kind: XmlErrorKind::TrailingUnits {
                len: document.len() - scan.offset,
            },
            offset: scan.offset,
        });
    }

    let mode_units = take_item(&mut values, ChatItem::Mode)?;
    let mode = parse_long(&mode_units).ok_or(ReceiveChatError::InvalidLong {
        item: ChatItem::Mode,
    })?;
    let content = take_item(&mut values, ChatItem::Content)?;
    let initiator = take_item(&mut values, ChatItem::Initiator)?;
    let key = take_item(&mut values, ChatItem::Key)?;
    let title = take_item(&mut values, ChatItem::Title)?;
    let message_id_units = take_item(&mut values, ChatItem::ImMessageId)?;
    let decoded = decode_base64(&message_id_units).ok_or(ReceiveChatError::InvalidBase64 {
        item: ChatItem::ImMessageId,
    })?;
    let decoded_len = decoded.len();
    if decoded_len != 4 + INBOUND_MESSAGE_ID_BYTES {
        return Err(ReceiveChatError::MessageIdLength {
            expected: 4 + INBOUND_MESSAGE_ID_BYTES,
            actual: decoded_len,
        });
    }
    let mut prefix = [0_u8; 4];
    prefix.copy_from_slice(&decoded[..4]);
    let length = u32::from_le_bytes(prefix);
    if length != INBOUND_MESSAGE_ID_BYTES as u32 {
        return Err(ReceiveChatError::MessageIdPrefix { value: length });
    }
    let mut im_message_id = [0_u8; INBOUND_MESSAGE_ID_BYTES];
    im_message_id.copy_from_slice(&decoded[4..]);

    Ok(ChatItems {
        mode,
        content,
        initiator,
        key,
        title,
        im_message_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn a_file_element_parses_without_a_hash_attribute() {
        let document = units(concat!(
            "<RTXMsg Ver=\"1.0\">  <Content>  <Txt>\u{18}附件: report.pdf\u{19}see attached</Txt>",
            "  <Font Name=\"Arial\" CharSet=\"0\" PAF=\"49\" Size=\"24\" YOffset=\"0\"",
            " Effects=\"5\" Color=\"15711743\"/>  <Obj><File Index=\"0\" Pos=\"0\"",
            " FileName=\"report.pdf\" FileSize=\"2048\" TransType=\"1\" FSeq=\"31\"",
            " FID=\"8475D2DF-BE81-4D84-9652-4A74DDF5ABB1\" KEY=\"synthetic-key\"",
            " FSIP=\"167903424\" FSP=\"4242\" FSDomain=\"192.0.2.10\"/></Obj>",
            "  </Content>  </RTXMsg>"
        ));

        let inner = parse_inner_message(&document).expect("the file document parses");
        assert_eq!(inner.attachments.len(), 1);
        let attachment = &inner.attachments[0];
        assert_eq!(attachment.kind, AttachmentKind::File);
        assert!(attachment.hash.is_empty(), "a file has no Hash attribute");
        assert_eq!(attachment.index, 0);
        assert_eq!(attachment.pos, 0);
        assert_eq!(attachment.file_size, 2048);
        assert_eq!(
            String::from_utf16(&attachment.file_name).expect("name"),
            "report.pdf"
        );
    }

    #[test]
    fn an_unknown_object_element_is_still_refused() {
        let document = units(concat!(
            "<RTXMsg Ver=\"1.0\">  <Content>  <Txt>hi</Txt>",
            "  <Font Name=\"Arial\" CharSet=\"0\" PAF=\"49\" Size=\"24\" YOffset=\"0\"",
            " Effects=\"5\" Color=\"15711743\"/>  <Obj><Audio Index=\"0\"/></Obj>",
            "  </Content>  </RTXMsg>"
        ));
        assert!(parse_inner_message(&document).is_err());
    }

    /// The twenty-byte `im_message_id` buffer: a four-byte little-endian
    /// length prefix of `16` followed by the sixteen id bytes.
    fn message_id_bytes() -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&16_u32.to_le_bytes());
        raw.extend_from_slice(&[0x11_u8; 16]);
        raw
    }

    /// The same buffer in the standard alphabet, with and without padding.
    ///
    /// The padded form is the recorded golden vector: the four-byte
    /// little-endian length prefix `16` followed by sixteen `0x11` bytes.
    fn message_id_texts() -> (String, String) {
        let padded = "EAAAABERERERERERERERERERERE=".to_string();
        let unpadded = padded.trim_end_matches('=').to_string();
        (padded, unpadded)
    }

    #[test]
    fn a_padded_message_id_decodes() {
        let (padded, _) = message_id_texts();
        assert_eq!(decode_base64(&units(&padded)), Some(message_id_bytes()));
    }

    #[test]
    fn an_unpadded_message_id_decodes() {
        let (_, unpadded) = message_id_texts();
        assert_eq!(decode_base64(&units(&unpadded)), Some(message_id_bytes()));
    }

    #[test]
    fn a_partial_padding_is_refused() {
        // Padding is optional, but a padded value must be a multiple of four.
        assert_eq!(decode_base64(&units("AA=")), None);
        assert_eq!(decode_base64(&units("AAAA=")), None);
        // A canonical padded value of the same length is still accepted.
        assert_eq!(decode_base64(&units("AA==")), Some(vec![0x00]));
        assert_eq!(decode_base64(&units("AAA=")), Some(vec![0x00, 0x00]));
    }

    #[test]
    fn a_non_ascii_value_is_refused() {
        assert_eq!(decode_base64(&[0x00e9]), None);
        let mut mixed = units("AA");
        mixed.push(0x0100);
        assert_eq!(decode_base64(&mixed), None);
        // A space is ASCII but is not in the standard alphabet.
        assert_eq!(decode_base64(&units("AA A")), None);
    }

    #[test]
    fn non_zero_trailing_bits_are_refused() {
        // The unused bits of the last symbol must be zero.
        assert_eq!(decode_base64(&units("AB")), None);
        assert_eq!(decode_base64(&units("AAB")), None);
        // The same values with the unused bits cleared decode.
        assert_eq!(decode_base64(&units("AA")), Some(vec![0x00]));
        assert_eq!(decode_base64(&units("AAA")), Some(vec![0x00, 0x00]));
    }

    #[test]
    fn a_value_of_a_length_the_base64_shape_forbids_is_refused() {
        // One leftover symbol, and padding in the middle, are both invalid.
        assert_eq!(decode_base64(&units("A")), None);
        assert_eq!(decode_base64(&units("AAAAA")), None);
        assert_eq!(decode_base64(&units("AA==AAAA")), None);
        assert_eq!(decode_base64(&units("=A")), None);
    }
}
