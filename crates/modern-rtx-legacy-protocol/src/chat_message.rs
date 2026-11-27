//! Observed `0x0c00` live chat body, plus the two login/session preludes.
//!
//! The layout is the existing fourteen-append `0x0c00` body from
//! [`crate::message_c00`]; only the *profile* filled into it is new, and that
//! profile comes from one captured real client session: 45 outbound `0x0c00`
//! bodies were decrypted, exactly one carried a chat text message, and the
//! server answered that one with an inbound `0x0c00` body of the single byte
//! `0x01`.
//!
//! # What the capture supports
//!
//! * `a7 = 0` for the chat frame (the module-query frames used `1`).
//! * `a6` is Unix seconds at send time, big-endian `u32`. Proven, not assumed:
//!   one frame's `a6` was byte-equal to the `SessionInitTime` value carried by a
//!   session frame sent in the same second.
//! * class and message type are both `Tencent.RTX.IM`.
//! * sender is the signed-in account and the receiver field is a `;`-delimited
//!   token list; the captured chat frame carried the single peer token, and a
//!   trailing `;` was accepted in the neighbouring frames.
//! * the opaque recipient segment is `ceil(token_count / 8)` bytes. In the
//!   captured single-peer case it was one byte. **The producer of those bits was
//!   not located**; static evidence suggests a per-receiver bitmask, so the
//!   bytes stay mandatory caller input and this module never invents or
//!   hardcodes them.
//! * the property document is `<RTXCData>` with exactly six items in the order
//!   `Mode` (`Long`, `0`), `Content` (`String`, the escaped inner document),
//!   `Initiator` (`String`), `Key` (`String`, braced GUID), `Title` (`String`,
//!   the text) and `im_message_id` (`Buffer`, base64 of a 4-byte little-endian
//!   length prefix `16` followed by the 16 raw bytes).
//! * the inner `Content` document is `<RTXMsg Ver="1.0">` with `<Txt>TEXT</Txt>`
//!   and a single `<Font .../>` element, two spaces between elements.
//! * an image message instead writes the captured inline grammar in `Txt`:
//!   `0x18 图片: <fileName> 0x19 <caption>`, with the `<Img>` element after
//!   `Font`. `im.dll!FUN_10078790` inserts the object only when the opener has a
//!   matching closer, and selects it by the opener's character offset, which is
//!   what the builder writes into `Pos`.
//!
//! # Known divergence
//!
//! In the capture the `Font Name` attribute contained 8-bit legacy bytes that
//! are not valid UTF-16 text: the native client wrote an ANSI font name into a
//! UTF-16 document. This module does not reproduce that. The font name is
//! caller-supplied and is validated as strict UTF-16 plus an XML attribute
//! value, so it is escaped rather than copied as raw bytes. Whether a real
//! server accepts a clean UTF-16 font name is **unverified**.
//!
//! # What this module does not claim
//!
//! Nothing here sends a frame, derives a key, formats a date, allocates a
//! recipient bitmap, parses a response or decides that a message was delivered
//! or read. A server accepted an identically shaped frame from the real client;
//! acceptance of a frame built by this module is not demonstrated. The two
//! prelude builders (`Session` update and login-mode query) are the neighbouring
//! frames of the same successful flow, but their necessity for the chat path is
//! unproven.
//!
//! # Prelude profile
//!
//! `Session` update: `a7 = 1`, class `Tencent.RTX.Session`, type
//! `RTX__MSG_TYPE_SESSION`, receivers `peer;`, items `SessionInitTime` (`Long`),
//! `Command`, `SessionAppName`, `SessionCreateDate`, `SessionID`,
//! `SessionInitiator`, `SessionParticipant`, `SessionTopic`, `SessionType`.
//! Login-mode query: `a7 = 1`, class and type `Tencent.RTX.IM`, receivers
//! `peer`, items `Cmd`, `Identifier`, `Initiator`, `Key`, `Receiver`, `Sender`,
//! `Title`. The differing key spellings `Command`/`Cmd` and the `Receiver` item
//! versus the receiver body field are observed and preserved.
//!
//! `SessionCreateDate` is a pre-formatted caller string: the locale and time
//! zone of the native formatter are unverified, so this module performs no date
//! formatting.

use core::fmt;

use crate::attachment::{
    ATTACHMENT_CLOSE, ATTACHMENT_OPEN, AttachmentKind, MAX_OUTBOUND_FILE_NAME_UNITS,
};
use crate::frame::encode;
use crate::message_c00::{
    MessageC00Body, MessageC00Error, MessageC00Header, build_message_c00_body,
};
use crate::property_xml::MAX_PROPERTY_XML_UNITS;
use crate::protection::{ProtectionLevel, protect_level};
use crate::tea::Key16;
use crate::xml_text::{XmlContext, XmlTextError, escaped_len, push_escaped, validate};

/// Length of one `im_message_id` payload, in bytes.
pub const IM_MESSAGE_ID_BYTES: usize = 16;

/// The `a7` value used by the two observed prelude frames.
pub const PRELUDE_A7: u32 = 1;

const IM_BUFFER_BYTES: usize = 4 + IM_MESSAGE_ID_BYTES;
const IM_BUFFER_BASE64_LEN: usize = 28;

/// ASCII literal `Tencent.RTX.IM` as UTF-16 code units.
const fn ascii_units<const N: usize>(bytes: &[u8; N]) -> [u16; N] {
    let mut out = [0_u16; N];
    let mut index = 0;
    while index < N {
        out[index] = bytes[index] as u16;
        index += 1;
    }
    out
}

const TENCENT_RTX_IM: [u16; 14] = ascii_units(b"Tencent.RTX.IM");
const TENCENT_RTX_SESSION: [u16; 19] = ascii_units(b"Tencent.RTX.Session");
const RTX_MSG_TYPE_SESSION: [u16; 21] = ascii_units(b"RTX__MSG_TYPE_SESSION");
const UPDATE_SESSION_PART: [u16; 19] = ascii_units(b"Update_Session_Part");
const QUERY_LOGIN_MODE: [u16; 14] = ascii_units(b"QueryLoginMode");

const ROOT_OPEN: &str = "<RTXCData>";
const ROOT_CLOSE: &str = "</RTXCData>";
const ITEM_OPEN: &str = "<Item Key=\"";
const ITEM_TYPE_OPEN: &str = "\" Type=\"";
const ITEM_VALUE_OPEN: &str = "\">";
const ITEM_CLOSE: &str = "</Item>";

const INNER_PREFIX: &str = "<RTXMsg Ver=\"1.0\">  <Content>  <Txt>";
const INNER_BEFORE_FONT: &str = "</Txt>  <Font Name=\"";
const INNER_FONT_SUFFIX: &str =
    "\" CharSet=\"0\" PAF=\"49\" Size=\"24\" YOffset=\"0\" Effects=\"5\" Color=\"15711743\"/>";
const INNER_CLOSE: &str = "  </Content>  </RTXMsg>";
const INNER_IMAGE_OPEN: &str = "  <Obj><Img Index=\"";
const INNER_FILE_OPEN: &str = "  <Obj><File Index=\"";

/// First code unit of an attachment message's `Txt`: the inline-object opener.
///
/// Every observed image message carried it, from two different senders, both
/// with and without stored image bytes: `Txt` is
/// `0x18 图片: <name> 0x19 <caption>` and the text position holds the
/// inline-object placeholder followed by the sender's caption
/// (see `doc/live-chat-frame.md` and `doc/info-server-8010.md`). The builder
/// writes the control units
/// itself: they are outside the XML `Char` profile that caller text must obey.
const ATTACHMENT_TXT_MARKER: u16 = ATTACHMENT_OPEN;

/// The code unit that closes an inline object's text span.
///
/// `im.dll!FUN_10078790` scans forward from the opener to the first `0x19` and
/// only inserts the element when it finds one; without it
/// the marker is drawn as ordinary text.
const ATTACHMENT_TXT_CLOSE: u16 = ATTACHMENT_CLOSE;

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A caller-supplied string inside the chat documents, used in errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatMessageField {
    /// The inner `Txt` text.
    Text,
    /// The outer `Title` value.
    Title,
    /// The inner `Font Name` attribute.
    FontName,
    /// The session-create date passed to the `Session` prelude.
    SessionCreateDate,
    /// The descriptor's `FID`.
    ImageFileId,
    /// The descriptor's `KEY`.
    ImageKey,
    /// The descriptor's `FileName`.
    ImageFileName,
    /// The descriptor's `FSDomain`.
    ImageDomain,
    /// The descriptor's `Hash`.
    ImageHash,
    /// The ordinary-file descriptor's `FileName`.
    FileFileName,
}

impl fmt::Display for ChatMessageField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text => f.write_str("text"),
            Self::Title => f.write_str("title"),
            Self::FontName => f.write_str("font_name"),
            Self::SessionCreateDate => f.write_str("session_create_date"),
            Self::ImageFileId => f.write_str("image_fid"),
            Self::ImageKey => f.write_str("image_key"),
            Self::ImageFileName => f.write_str("image_file_name"),
            Self::ImageDomain => f.write_str("image_domain"),
            Self::ImageHash => f.write_str("image_hash"),
            Self::FileFileName => f.write_str("file_file_name"),
        }
    }
}

/// Failure while validating or building a chat body, a prelude body or a frame.
///
/// [`Self::Body`] carries the existing `0x0c00` body/frame errors, including the
/// receiver-token count, the opaque recipient length, the body cap, the
/// protection wrapper and the frame encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatMessageError {
    /// The session `Key` is not the braced canonical-hex GUID shape.
    GuidShape {
        /// Supplied code-unit count.
        units: usize,
    },
    /// The `im_message_id` payload is not exactly [`IM_MESSAGE_ID_BYTES`] bytes.
    MessageIdLength {
        /// Exact required byte count.
        expected: usize,
        /// Caller-supplied byte count.
        actual: usize,
    },
    /// A string contains an embedded NUL code unit.
    EmbeddedNul {
        /// Field containing the NUL.
        field: ChatMessageField,
        /// Index of the first NUL code unit.
        index: usize,
    },
    /// A string contains a lone or truncated surrogate.
    InvalidUtf16 {
        /// Field containing the malformed unit.
        field: ChatMessageField,
        /// Raw `u16` index of the malformed unit.
        index: usize,
    },
    /// A string contains a code unit outside the XML `Char` profile.
    InvalidXmlChar {
        /// Field containing the rejected character.
        field: ChatMessageField,
        /// Raw `u16` index of the rejected unit.
        index: usize,
    },
    /// The serialized property document exceeds the local property cap.
    PropertyXmlTooLong {
        /// Calculated output units, excluding any terminator.
        units: usize,
        /// Maximum accepted units.
        max: usize,
    },
    /// A checked length calculation overflowed.
    LengthOverflow,
    /// One message carried both an image and an ordinary file.
    AmbiguousAttachment,
    /// A sent ordinary-file name exceeds the upload codec's bound.
    AttachmentNameTooLong {
        /// Supplied code units.
        units: usize,
        /// Maximum accepted units.
        max: usize,
    },
    /// The existing `0x0c00` body or frame builder rejected the composition.
    Body(MessageC00Error),
}

impl fmt::Display for ChatMessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GuidShape { units } => {
                write!(
                    f,
                    "session key has {units} code units, expected a braced GUID"
                )
            }
            Self::MessageIdLength { expected, actual } => {
                write!(f, "im_message_id has {actual} bytes, expected {expected}")
            }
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
            Self::PropertyXmlTooLong { units, max } => {
                write!(f, "property document has {units} units, maximum {max}")
            }
            Self::LengthOverflow => f.write_str("length calculation overflowed"),
            Self::AmbiguousAttachment => {
                f.write_str("one message must not carry both an image and a file")
            }
            Self::AttachmentNameTooLong { units, max } => {
                write!(f, "file name has {units} code units, maximum {max}")
            }
            Self::Body(error) => write!(f, "body: {error}"),
        }
    }
}

impl std::error::Error for ChatMessageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Body(error) => Some(error),
            Self::GuidShape { .. }
            | Self::MessageIdLength { .. }
            | Self::EmbeddedNul { .. }
            | Self::InvalidUtf16 { .. }
            | Self::InvalidXmlChar { .. }
            | Self::PropertyXmlTooLong { .. }
            | Self::LengthOverflow
            | Self::AmbiguousAttachment
            | Self::AttachmentNameTooLong { .. } => None,
        }
    }
}

/// One outbound `<Img>` descriptor carried inside the chat `Content`.
///
/// The attribute set and order are the observed one. `fid`
/// and `key` are the server-assigned upload identity; `trans_type = 1` is the
/// client's send constant, and `fseq` is the client-local sequence allocated
/// before the message is prepared.
///
/// `Index` and `Pos` are not caller inputs: the builder derives both from where
/// it actually writes the opener `0x18` inside `Txt`, because the renderer
/// selects the element by comparing its stored `Pos` with that character offset.
/// For the single image an image message carries,
/// that offset is `0`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OutboundImage<'a> {
    /// Text `Hash`; empty in the captured descriptor.
    pub hash: &'a [u16],
    /// Text `FileName`, the message-local display name.
    pub file_name: &'a [u16],
    /// Decimal `FileSize`, the uploaded byte count.
    pub file_size: u32,
    /// Decimal `TransType`; `1` means send.
    pub trans_type: u32,
    /// Decimal `FSeq`, a process-wide client counter.
    pub fseq: u32,
    /// Text `FID`, the upload's transfer id.
    pub fid: &'a [u16],
    /// Text `KEY`, the upload's per-transfer secret.
    pub key: &'a [u16],
    /// Decimal `FSIP`, the little-endian image of the file server address.
    pub fsip: u32,
    /// Decimal `FSP`, the file server port.
    pub fsp: u16,
    /// Text `FSDomain`, the file server address as text.
    pub fs_domain: &'a [u16],
}

impl fmt::Debug for OutboundImage<'_> {
    /// Redacts `KEY`: it is a per-transfer secret, and `ChatMessageInput` derives
    /// `Debug`, which would otherwise make an incidental `{:?}` leak it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundImage")
            .field("hash", &self.hash)
            .field("file_name", &self.file_name)
            .field("file_size", &self.file_size)
            .field("trans_type", &self.trans_type)
            .field("fseq", &self.fseq)
            .field("fid", &self.fid)
            .field("key", &"<redacted>")
            .field("fsip", &self.fsip)
            .field("fsp", &self.fsp)
            .field("fs_domain", &self.fs_domain)
            .finish()
    }
}

/// The ordinary-file descriptor of one outbound message.
///
/// It carries the same transfer fields as [`OutboundImage`] except `Hash`:
/// an ordinary file has 11 attributes, not 12. `Index`
/// and `Pos` are still derived by the builder, not caller inputs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OutboundFile<'a> {
    /// Text `FileName`, the uploaded basename.
    pub file_name: &'a [u16],
    /// Decimal `FileSize`, the uploaded byte count.
    pub file_size: u32,
    /// Decimal `TransType`; `1` means send.
    pub trans_type: u32,
    /// Decimal `FSeq`, a process-wide client counter.
    pub fseq: u32,
    /// Text `FID`, the upload's transfer id.
    pub fid: &'a [u16],
    /// Text `KEY`, the upload's per-transfer secret.
    pub key: &'a [u16],
    /// Decimal `FSIP`, the little-endian image of the file server address.
    pub fsip: u32,
    /// Decimal `FSP`, the file server port.
    pub fsp: u16,
    /// Text `FSDomain`, the file server address as text.
    pub fs_domain: &'a [u16],
}

impl fmt::Debug for OutboundFile<'_> {
    /// Redacts `KEY`: it is a per-transfer secret.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundFile")
            .field("file_name", &self.file_name)
            .field("file_size", &self.file_size)
            .field("trans_type", &self.trans_type)
            .field("fseq", &self.fseq)
            .field("fid", &self.fid)
            .field("key", &"<redacted>")
            .field("fsip", &self.fsip)
            .field("fsp", &self.fsp)
            .field("fs_domain", &self.fs_domain)
            .finish()
    }
}

/// Explicit source fields for the captured-shape `0x0c00` chat body.
///
/// Every slice is UTF-16 code units without a terminator unless the field says
/// otherwise. The text appears twice by design: escaped inside the inner
/// `RTXMsg` document (`Content`) and as the outer `Title` value; callers pass
/// both because the capture carried both and this module does not choose a
/// second value.
///
/// `opaque_recipient_bytes` is mandatory caller input copied verbatim. It has
/// no located producer in this crate; the builder only checks that its length is
/// `ceil(token_count / 8)` for the receiver list it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatMessageInput<'a> {
    /// Signed-in account code units; used as sender and inner `Initiator`.
    pub own_account: &'a [u16],
    /// Peer account code units; serialized verbatim as the receiver field.
    pub peer_account: &'a [u16],
    /// Message text for the inner `Txt` element.
    ///
    /// An image message writes the captured inline placeholder and then this
    /// text inside `Txt`; the same text also follows the placeholder in
    /// [`Self::title`].
    pub text: &'a [u16],
    /// Message text for the outer `Title` item.
    ///
    /// An image message prefixes it with the captured `<图片: name>` placeholder.
    pub title: &'a [u16],
    /// Session GUID text in the braced canonical-hex shape, e.g. `{...}`.
    pub session_guid: &'a [u16],
    /// Font name for the inner `Font Name` attribute; see the module divergence note.
    pub font_name: &'a [u16],
    /// Exactly [`IM_MESSAGE_ID_BYTES`] raw bytes; the item value is base64 of a
    /// little-endian `u32` length prefix and these bytes.
    pub im_message_id: &'a [u8],
    /// Required opaque recipient segment, exactly `ceil(token_count / 8)` bytes.
    pub opaque_recipient_bytes: &'a [u8],
    /// `a6`: Unix seconds at send time, written big-endian.
    pub unix_seconds: u32,
    /// `a7`: `0` in the captured chat frame.
    pub value_a7: u32,
    /// An optional outbound image descriptor carried by this message.
    pub image: Option<OutboundImage<'a>>,
    /// An optional outbound ordinary-file descriptor carried by this message.
    ///
    /// At most one of `image` and `file` may be set; both is an error.
    pub file: Option<OutboundFile<'a>>,
}

/// Explicit source fields for the observed `Tencent.RTX.Session` update body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionUpdateInput<'a> {
    /// Signed-in account code units.
    pub own_account: &'a [u16],
    /// Peer account code units.
    pub peer_account: &'a [u16],
    /// Session GUID text in the braced canonical-hex shape.
    pub session_guid: &'a [u16],
    /// Pre-formatted `M/D/YYYY h:mm:ss AM/PM` string; locale and time zone unverified.
    pub create_date: &'a [u16],
    /// `a6` and `SessionInitTime`: Unix seconds.
    pub unix_seconds: u32,
    /// Required opaque recipient segment, `ceil(token_count / 8)` bytes.
    pub opaque_recipient_bytes: &'a [u8],
}

/// Explicit source fields for the observed login-mode query body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginModeQueryInput<'a> {
    /// Signed-in account code units.
    pub own_account: &'a [u16],
    /// Peer account code units.
    pub peer_account: &'a [u16],
    /// Session GUID text in the braced canonical-hex shape.
    pub session_guid: &'a [u16],
    /// `a6`: Unix seconds.
    pub unix_seconds: u32,
    /// Required opaque recipient segment, `ceil(token_count / 8)` bytes.
    pub opaque_recipient_bytes: &'a [u8],
}

enum PropertyValue<'a> {
    Long(u32),
    Text(&'a [u16]),
    ImMessageId(&'a [u8]),
}

impl PropertyValue<'_> {
    fn type_name(&self) -> &'static str {
        match self {
            Self::Long(_) => "Long",
            Self::Text(_) => "String",
            Self::ImMessageId(_) => "Buffer",
        }
    }
}

struct PropertyItem<'a> {
    key: &'static str,
    value: PropertyValue<'a>,
}

fn validate_field(field: ChatMessageField, units: &[u16]) -> Result<(), ChatMessageError> {
    validate(units).map_err(|error| match error {
        XmlTextError::EmbeddedNul { index } => ChatMessageError::EmbeddedNul { field, index },
        XmlTextError::InvalidUtf16 { index } => ChatMessageError::InvalidUtf16 { field, index },
        XmlTextError::InvalidXmlChar { index } => ChatMessageError::InvalidXmlChar { field, index },
        XmlTextError::LengthOverflow => ChatMessageError::LengthOverflow,
    })
}

fn escaped(units: &[u16], context: XmlContext) -> Result<usize, ChatMessageError> {
    escaped_len(units, context).map_err(|_| ChatMessageError::LengthOverflow)
}

fn validate_guid(units: &[u16]) -> Result<(), ChatMessageError> {
    const LEN: usize = 38;
    if units.len() != LEN {
        return Err(ChatMessageError::GuidShape { units: units.len() });
    }
    let mut bytes = [0_u8; LEN];
    for (index, &unit) in units.iter().enumerate() {
        if unit >= 0x80 {
            return Err(ChatMessageError::GuidShape { units: units.len() });
        }
        bytes[index] = unit as u8;
    }
    if bytes[0] != b'{' || bytes[LEN - 1] != b'}' {
        return Err(ChatMessageError::GuidShape { units: units.len() });
    }
    for position in [9, 14, 19, 24] {
        if bytes[position] != b'-' {
            return Err(ChatMessageError::GuidShape { units: units.len() });
        }
    }
    for (start, count) in [(1, 8), (10, 4), (15, 4), (20, 4), (25, 12)] {
        for byte in &bytes[start..start + count] {
            if !byte.is_ascii_hexdigit() {
                return Err(ChatMessageError::GuidShape { units: units.len() });
            }
        }
    }
    Ok(())
}

fn push_ascii(out: &mut Vec<u16>, text: &str) {
    out.extend(text.encode_utf16());
}

fn decimal_len(value: u32) -> usize {
    let mut digits = 1_usize;
    let mut rest = value;
    while rest >= 10 {
        rest /= 10;
        digits += 1;
    }
    digits
}

fn push_decimal(out: &mut Vec<u16>, value: u32) {
    let mut buffer = [0_u8; 10];
    let mut rest = value;
    let mut index = buffer.len();
    loop {
        index -= 1;
        buffer[index] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    for &byte in &buffer[index..] {
        out.push(u16::from(byte));
    }
}

fn base64_encode(input: &[u8; IM_BUFFER_BYTES]) -> [u8; IM_BUFFER_BASE64_LEN] {
    let mut out = [b'='; IM_BUFFER_BASE64_LEN];
    let mut src = 0_usize;
    let mut dst = 0_usize;
    while src + 3 <= input.len() {
        let first = input[src];
        let second = input[src + 1];
        let third = input[src + 2];
        out[dst] = BASE64[usize::from(first >> 2)];
        out[dst + 1] = BASE64[usize::from(((first & 0x03) << 4) | (second >> 4))];
        out[dst + 2] = BASE64[usize::from(((second & 0x0f) << 2) | (third >> 6))];
        out[dst + 3] = BASE64[usize::from(third & 0x3f)];
        src += 3;
        dst += 4;
    }
    let remaining = input.len() - src;
    if remaining == 2 {
        let first = input[src];
        let second = input[src + 1];
        out[dst] = BASE64[usize::from(first >> 2)];
        out[dst + 1] = BASE64[usize::from(((first & 0x03) << 4) | (second >> 4))];
        out[dst + 2] = BASE64[usize::from((second & 0x0f) << 2)];
        out[dst + 3] = b'=';
    }
    out
}

fn encode_im_message_id(id: &[u8]) -> Result<[u8; IM_BUFFER_BASE64_LEN], ChatMessageError> {
    if id.len() != IM_MESSAGE_ID_BYTES {
        return Err(ChatMessageError::MessageIdLength {
            expected: IM_MESSAGE_ID_BYTES,
            actual: id.len(),
        });
    }
    let mut raw = [0_u8; IM_BUFFER_BYTES];
    raw[..4].copy_from_slice(&(IM_MESSAGE_ID_BYTES as u32).to_le_bytes());
    raw[4..].copy_from_slice(id);
    Ok(base64_encode(&raw))
}

fn value_len(value: &PropertyValue<'_>) -> Result<usize, ChatMessageError> {
    match value {
        PropertyValue::Long(number) => Ok(decimal_len(*number)),
        PropertyValue::Text(units) => escaped(units, XmlContext::Text),
        PropertyValue::ImMessageId(id) => {
            encode_im_message_id(id)?;
            Ok(IM_BUFFER_BASE64_LEN)
        }
    }
}

fn build_typed_property_document(items: &[PropertyItem<'_>]) -> Result<Vec<u16>, ChatMessageError> {
    let mut total = ROOT_OPEN
        .len()
        .checked_add(ROOT_CLOSE.len())
        .ok_or(ChatMessageError::LengthOverflow)?;
    for item in items {
        let key_len = item.key.len();
        let type_len = item.value.type_name().len();
        let value_len = value_len(&item.value)?;
        let component = ITEM_OPEN
            .len()
            .checked_add(key_len)
            .and_then(|len| len.checked_add(ITEM_TYPE_OPEN.len()))
            .and_then(|len| len.checked_add(type_len))
            .and_then(|len| len.checked_add(ITEM_VALUE_OPEN.len()))
            .and_then(|len| len.checked_add(value_len))
            .and_then(|len| len.checked_add(ITEM_CLOSE.len()))
            .ok_or(ChatMessageError::LengthOverflow)?;
        total = total
            .checked_add(component)
            .ok_or(ChatMessageError::LengthOverflow)?;
    }
    if total > MAX_PROPERTY_XML_UNITS {
        return Err(ChatMessageError::PropertyXmlTooLong {
            units: total,
            max: MAX_PROPERTY_XML_UNITS,
        });
    }

    let mut out = Vec::with_capacity(total);
    push_ascii(&mut out, ROOT_OPEN);
    for item in items {
        push_ascii(&mut out, ITEM_OPEN);
        push_ascii(&mut out, item.key);
        push_ascii(&mut out, ITEM_TYPE_OPEN);
        push_ascii(&mut out, item.value.type_name());
        push_ascii(&mut out, ITEM_VALUE_OPEN);
        match &item.value {
            PropertyValue::Long(number) => push_decimal(&mut out, *number),
            PropertyValue::Text(units) => push_escaped(&mut out, units, XmlContext::Text),
            PropertyValue::ImMessageId(id) => {
                let encoded = encode_im_message_id(id)?;
                for &byte in &encoded {
                    out.push(u16::from(byte));
                }
            }
        }
        push_ascii(&mut out, ITEM_CLOSE);
    }
    push_ascii(&mut out, ROOT_CLOSE);
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

fn build_inner_document(input: &ChatMessageInput<'_>) -> Result<Vec<u16>, ChatMessageError> {
    validate_field(ChatMessageField::Text, input.text)?;
    validate_field(ChatMessageField::FontName, input.font_name)?;
    if input.image.is_some() && input.file.is_some() {
        return Err(ChatMessageError::AmbiguousAttachment);
    }
    let mut out = Vec::new();
    push_ascii(&mut out, INNER_PREFIX);
    // The single inline object is written before the caption, so its opener is
    // the first code unit of `Txt`. `Title` repeats the same placeholder ahead
    // of the caption.
    let (kind, file_name) = match (input.image, input.file) {
        (Some(image), _) => (AttachmentKind::Image, image.file_name),
        (None, Some(file)) => (AttachmentKind::File, file.file_name),
        (None, None) => {
            push_escaped(&mut out, input.text, XmlContext::Text);
            push_ascii(&mut out, INNER_BEFORE_FONT);
            push_escaped(&mut out, input.font_name, XmlContext::Attribute);
            push_ascii(&mut out, INNER_FONT_SUFFIX);
            push_ascii(&mut out, INNER_CLOSE);
            return Ok(out);
        }
    };
    push_attachment_placeholder(&mut out, kind, file_name, input.text);
    push_ascii(&mut out, INNER_BEFORE_FONT);
    push_escaped(&mut out, input.font_name, XmlContext::Attribute);
    push_ascii(&mut out, INNER_FONT_SUFFIX);
    // `Pos` is the opener's character offset inside the `Txt` data;
    // the opener is the first `Txt` code unit.
    let pos = 0_u32;
    match (input.image, input.file) {
        (Some(image), _) => push_attachment_descriptor(
            &mut out,
            AttachmentKind::Image,
            image.file_name,
            image.file_size,
            image.trans_type,
            image.fseq,
            image.fid,
            image.key,
            image.fsip,
            image.fsp,
            image.fs_domain,
            Some(image.hash),
            pos,
        )?,
        (None, Some(file)) => push_attachment_descriptor(
            &mut out,
            AttachmentKind::File,
            file.file_name,
            file.file_size,
            file.trans_type,
            file.fseq,
            file.fid,
            file.key,
            file.fsip,
            file.fsp,
            file.fs_domain,
            None,
            pos,
        )?,
        (None, None) => {}
    }
    push_ascii(&mut out, INNER_CLOSE);
    if out.len() > MAX_PROPERTY_XML_UNITS {
        return Err(ChatMessageError::PropertyXmlTooLong {
            units: out.len(),
            max: MAX_PROPERTY_XML_UNITS,
        });
    }
    Ok(out)
}

/// Writes the captured `Txt` placeholder of one attachment.
///
/// The data is `0x18 <label><name> 0x19 <caption>`: the opener, the placeholder
/// span, the closer the renderer scans for, then the sender's own text.
/// The caption is validated caller text, so it can carry
/// no control unit of its own; it is escaped like any text.
fn push_attachment_placeholder(
    out: &mut Vec<u16>,
    kind: AttachmentKind,
    file_name: &[u16],
    caption: &[u16],
) {
    out.push(ATTACHMENT_TXT_MARKER);
    push_ascii(out, kind.label());
    push_escaped(out, file_name, XmlContext::Text);
    out.push(ATTACHMENT_TXT_CLOSE);
    push_escaped(out, caption, XmlContext::Text);
}

/// The captured `Title` of an attachment message: `<label name>` plus caption.
///
/// The same placeholder appears in the server's offline index
/// (see `doc/info-server-8010.md`), and the observed form has the angle brackets
/// escaped on the wire. A text message keeps its title unchanged.
fn attachment_title(input: &ChatMessageInput<'_>) -> Result<Vec<u16>, ChatMessageError> {
    let (kind, file_name) = match (input.image, input.file) {
        (Some(image), _) => (AttachmentKind::Image, image.file_name),
        (None, Some(file)) => (AttachmentKind::File, file.file_name),
        (None, None) => return Ok(input.title.to_vec()),
    };
    let mut title =
        Vec::with_capacity(kind.label().len() + 2 + file_name.len() + input.title.len());
    push_ascii(&mut title, "<");
    push_ascii(&mut title, kind.label());
    title.extend_from_slice(file_name);
    push_ascii(&mut title, ">");
    title.extend_from_slice(input.title);
    Ok(title)
}

#[allow(clippy::too_many_arguments)]
fn push_attachment_descriptor(
    out: &mut Vec<u16>,
    kind: AttachmentKind,
    file_name: &[u16],
    file_size: u32,
    trans_type: u32,
    fseq: u32,
    fid: &[u16],
    key: &[u16],
    fsip: u32,
    fsp: u16,
    fs_domain: &[u16],
    hash: Option<&[u16]>,
    pos: u32,
) -> Result<(), ChatMessageError> {
    if kind.is_image() {
        validate_field(ChatMessageField::ImageFileName, file_name)?;
        validate_field(ChatMessageField::ImageHash, hash.unwrap_or_default())?;
    } else {
        validate_field(ChatMessageField::FileFileName, file_name)?;
        // The same name is uploaded through the port-8003 codec, whose
        // one-byte length field caps it at this many code units. Rejecting it
        // here keeps a descriptor from announcing a file the upload would
        // refuse.
        if file_name.len() > MAX_OUTBOUND_FILE_NAME_UNITS {
            return Err(ChatMessageError::AttachmentNameTooLong {
                units: file_name.len(),
                max: MAX_OUTBOUND_FILE_NAME_UNITS,
            });
        }
    }
    validate_field(ChatMessageField::ImageFileId, fid)?;
    validate_field(ChatMessageField::ImageKey, key)?;
    validate_field(ChatMessageField::ImageDomain, fs_domain)?;
    push_ascii(
        out,
        if kind.is_image() {
            INNER_IMAGE_OPEN
        } else {
            INNER_FILE_OPEN
        },
    );
    // `Index` is the 0-based object ordinal; one message carries one object.
    push_decimal(out, 0);
    push_ascii(out, "\" Pos=\"");
    push_decimal(out, pos);
    if let Some(hash) = hash {
        push_ascii(out, "\" Hash=\"");
        push_escaped(out, hash, XmlContext::Attribute);
    }
    push_ascii(out, "\" FileName=\"");
    push_escaped(out, file_name, XmlContext::Attribute);
    push_ascii(out, "\" FileSize=\"");
    push_decimal(out, file_size);
    push_ascii(out, "\" TransType=\"");
    push_decimal(out, trans_type);
    push_ascii(out, "\" FSeq=\"");
    push_decimal(out, fseq);
    push_ascii(out, "\" FID=\"");
    push_escaped(out, fid, XmlContext::Attribute);
    push_ascii(out, "\" KEY=\"");
    push_escaped(out, key, XmlContext::Attribute);
    push_ascii(out, "\" FSIP=\"");
    push_decimal(out, fsip);
    push_ascii(out, "\" FSP=\"");
    push_decimal(out, u32::from(fsp));
    push_ascii(out, "\" FSDomain=\"");
    push_escaped(out, fs_domain, XmlContext::Attribute);
    push_ascii(out, "\"/></Obj>");
    Ok(())
}

fn build_chat_property_document(
    input: &ChatMessageInput<'_>,
) -> Result<Vec<u16>, ChatMessageError> {
    validate_guid(input.session_guid)?;
    validate_field(ChatMessageField::Title, input.title)?;
    let inner = build_inner_document(input)?;
    let title = attachment_title(input)?;
    let items = [
        PropertyItem {
            key: "Mode",
            value: PropertyValue::Long(0),
        },
        PropertyItem {
            key: "Content",
            value: PropertyValue::Text(&inner),
        },
        PropertyItem {
            key: "Initiator",
            value: PropertyValue::Text(input.own_account),
        },
        PropertyItem {
            key: "Key",
            value: PropertyValue::Text(input.session_guid),
        },
        PropertyItem {
            key: "Title",
            value: PropertyValue::Text(&title),
        },
        PropertyItem {
            key: "im_message_id",
            value: PropertyValue::ImMessageId(input.im_message_id),
        },
    ];
    build_typed_property_document(&items)
}

fn chat_body<'a>(input: &'a ChatMessageInput<'a>, property_xml: &'a [u16]) -> MessageC00Body<'a> {
    MessageC00Body {
        class: &TENCENT_RTX_IM,
        message_type: &TENCENT_RTX_IM,
        sender: input.own_account,
        receivers: input.peer_account,
        property_xml,
        value_a7: input.value_a7,
        value_a6: input.unix_seconds,
        opaque_recipient_bytes: input.opaque_recipient_bytes,
    }
}

/// Builds the exact unprotected `0x0c00` chat plaintext.
///
/// The body is the existing fourteen-append layout with `a7 = input.value_a7`
/// (the capture used `0`) and `a6 = input.unix_seconds`. Validation covers the
/// GUID shape, the string profiles, the `im_message_id` length, the property cap
/// and then the existing receiver-token, opaque-byte, body-cap and frame checks.
/// Nothing is truncated: an over-cap body is an error.
pub fn build_chat_message_body(input: &ChatMessageInput<'_>) -> Result<Vec<u8>, ChatMessageError> {
    let property_xml = build_chat_property_document(input)?;
    build_message_c00_body(&chat_body(input, &property_xml)).map_err(ChatMessageError::Body)
}

/// Builds a level-2 protected `0x0c00` chat frame.
///
/// The header, key and entropy are explicit caller inputs. The inner document is
/// escaped once into `Content`; the frame encoder adds the sole wire `0x03`
/// terminator. This function does not send, derive keys or claim acceptance.
pub fn build_chat_message_frame(
    header: &MessageC00Header,
    input: &ChatMessageInput<'_>,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ChatMessageError> {
    let property_xml = build_chat_property_document(input)?;
    let plaintext =
        build_message_c00_body(&chat_body(input, &property_xml)).map_err(ChatMessageError::Body)?;
    let protected = protect_level(ProtectionLevel::Level2, &plaintext, key, entropy)
        .map_err(|error| ChatMessageError::Body(MessageC00Error::Protect(error)))?;
    encode(&frame_header(header), &protected)
        .map_err(|error| ChatMessageError::Body(MessageC00Error::Frame(error)))
}

fn frame_header(header: &MessageC00Header) -> crate::frame::FrameHeader {
    crate::frame::FrameHeader {
        byte0: header.byte0,
        byte3: header.byte3,
        byte4: header.byte4,
        type_word: crate::message_c00::MESSAGE_C00_COMMAND,
        sequence: header.sequence,
        opaque: header.client_dword_5ebc,
    }
}

fn joined_units(parts: &[(&[u16], bool)]) -> Result<Vec<u16>, ChatMessageError> {
    let mut total = 0_usize;
    for (part, separator) in parts {
        total = total
            .checked_add(part.len())
            .and_then(|len| len.checked_add(usize::from(*separator)))
            .ok_or(ChatMessageError::LengthOverflow)?;
    }
    let mut out = Vec::with_capacity(total);
    for (part, separator) in parts {
        out.extend_from_slice(part);
        if *separator {
            out.push(0x003b);
        }
    }
    Ok(out)
}

/// Builds the observed `Tencent.RTX.Session` update plaintext.
///
/// `a7` is [`PRELUDE_A7`], `a6` and `SessionInitTime` are the caller's Unix
/// seconds, and the receiver field is `peer;`. The item order is fixed:
/// `SessionInitTime`, `Command`, `SessionAppName`, `SessionCreateDate`,
/// `SessionID`, `SessionInitiator`, `SessionParticipant`, `SessionTopic`,
/// `SessionType`. `create_date` is copied, never generated; the native
/// formatter's locale and time zone are unverified.
pub fn build_session_update_body(
    input: &SessionUpdateInput<'_>,
) -> Result<Vec<u8>, ChatMessageError> {
    validate_guid(input.session_guid)?;
    validate_field(ChatMessageField::SessionCreateDate, input.create_date)?;
    let receivers = joined_units(&[(input.peer_account, true)])?;
    let participant = joined_units(&[(input.peer_account, true), (input.own_account, true)])?;
    let items = [
        PropertyItem {
            key: "SessionInitTime",
            value: PropertyValue::Long(input.unix_seconds),
        },
        PropertyItem {
            key: "Command",
            value: PropertyValue::Text(&UPDATE_SESSION_PART),
        },
        PropertyItem {
            key: "SessionAppName",
            value: PropertyValue::Text(&[]),
        },
        PropertyItem {
            key: "SessionCreateDate",
            value: PropertyValue::Text(input.create_date),
        },
        PropertyItem {
            key: "SessionID",
            value: PropertyValue::Text(input.session_guid),
        },
        PropertyItem {
            key: "SessionInitiator",
            value: PropertyValue::Text(input.own_account),
        },
        PropertyItem {
            key: "SessionParticipant",
            value: PropertyValue::Text(&participant),
        },
        PropertyItem {
            key: "SessionTopic",
            value: PropertyValue::Text(&[]),
        },
        PropertyItem {
            key: "SessionType",
            value: PropertyValue::Text(&TENCENT_RTX_IM),
        },
    ];
    let property_xml = build_typed_property_document(&items)?;
    let body = MessageC00Body {
        class: &TENCENT_RTX_SESSION,
        message_type: &RTX_MSG_TYPE_SESSION,
        sender: input.own_account,
        receivers: &receivers,
        property_xml: &property_xml,
        value_a7: PRELUDE_A7,
        value_a6: input.unix_seconds,
        opaque_recipient_bytes: input.opaque_recipient_bytes,
    };
    build_message_c00_body(&body).map_err(ChatMessageError::Body)
}

/// Builds a level-2 protected `0x0c00` `Session` update frame.
///
/// The header, key and entropy are explicit caller inputs; see
/// [`build_session_update_body`] for the body profile.
pub fn build_session_update_frame(
    header: &MessageC00Header,
    input: &SessionUpdateInput<'_>,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ChatMessageError> {
    let plaintext = build_session_update_body(input)?;
    let protected = protect_level(ProtectionLevel::Level2, &plaintext, key, entropy)
        .map_err(|error| ChatMessageError::Body(MessageC00Error::Protect(error)))?;
    encode(&frame_header(header), &protected)
        .map_err(|error| ChatMessageError::Body(MessageC00Error::Frame(error)))
}

/// Builds the observed login-mode query plaintext.
///
/// `a7` is [`PRELUDE_A7`], `a6` is the caller's Unix seconds, class and type are
/// `Tencent.RTX.IM`, the receiver body field is `peer`, and the items are
/// `Cmd`, `Identifier`, `Initiator`, `Key`, `Receiver`, `Sender`, `Title`. The
/// item value `Receiver` is `peer;own;`, which differs from the body receiver
/// field; that asymmetry is observed and preserved.
pub fn build_login_mode_query_body(
    input: &LoginModeQueryInput<'_>,
) -> Result<Vec<u8>, ChatMessageError> {
    validate_guid(input.session_guid)?;
    let receiver_item = joined_units(&[(input.peer_account, true), (input.own_account, true)])?;
    let items = [
        PropertyItem {
            key: "Cmd",
            value: PropertyValue::Text(&QUERY_LOGIN_MODE),
        },
        PropertyItem {
            key: "Identifier",
            value: PropertyValue::Text(&TENCENT_RTX_IM),
        },
        PropertyItem {
            key: "Initiator",
            value: PropertyValue::Text(input.own_account),
        },
        PropertyItem {
            key: "Key",
            value: PropertyValue::Text(input.session_guid),
        },
        PropertyItem {
            key: "Receiver",
            value: PropertyValue::Text(&receiver_item),
        },
        PropertyItem {
            key: "Sender",
            value: PropertyValue::Text(input.own_account),
        },
        PropertyItem {
            key: "Title",
            value: PropertyValue::Text(&[]),
        },
    ];
    let property_xml = build_typed_property_document(&items)?;
    let body = MessageC00Body {
        class: &TENCENT_RTX_IM,
        message_type: &TENCENT_RTX_IM,
        sender: input.own_account,
        receivers: input.peer_account,
        property_xml: &property_xml,
        value_a7: PRELUDE_A7,
        value_a6: input.unix_seconds,
        opaque_recipient_bytes: input.opaque_recipient_bytes,
    };
    build_message_c00_body(&body).map_err(ChatMessageError::Body)
}

/// Builds a level-2 protected `0x0c00` login-mode query frame.
///
/// The header, key and entropy are explicit caller inputs; see
/// [`build_login_mode_query_body`] for the body profile.
pub fn build_login_mode_query_frame(
    header: &MessageC00Header,
    input: &LoginModeQueryInput<'_>,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ChatMessageError> {
    let plaintext = build_login_mode_query_body(input)?;
    let protected = protect_level(ProtectionLevel::Level2, &plaintext, key, entropy)
        .map_err(|error| ChatMessageError::Body(MessageC00Error::Protect(error)))?;
    encode(&frame_header(header), &protected)
        .map_err(|error| ChatMessageError::Body(MessageC00Error::Frame(error)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachment::{FILE_LABEL, IMAGE_LABEL};
    use crate::receive_chat::{ChatAttachment, parse_chat_items, parse_inner_message};

    const GUID: &str = "{2f8f6a1c-0c3b-4f6a-9f2e-1d2c3b4a5968}";
    const IMAGE_NAME: &str = "0b5f0b4e-1e6a-4b0e-9f2c-2a1b3c4d5e6f.png";

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn parse(document: &[u16]) -> (Vec<u16>, Vec<u16>, Vec<u16>, Vec<ChatAttachment>) {
        let items = parse_chat_items(document).expect("the property document parses");
        let inner = parse_inner_message(&items.content).expect("the inner document parses");
        (inner.text, items.title, items.content, inner.attachments)
    }

    #[test]
    fn an_image_message_writes_the_captured_inline_grammar_and_opener_pos() {
        let guid = units(GUID);
        let name = units(IMAGE_NAME);
        let caption = units("look at this");
        let own = units("user-one");
        let peer = units("user-two");
        let font = units("Arial");
        let domain = units("192.0.2.10");
        let key = units("synthetic-key");
        let message_id = [0x11_u8; IM_MESSAGE_ID_BYTES];
        let input = ChatMessageInput {
            own_account: &own,
            peer_account: &peer,
            text: &caption,
            title: &caption,
            session_guid: &guid,
            font_name: &font,
            im_message_id: &message_id,
            opaque_recipient_bytes: &[1],
            unix_seconds: 1_700_000_000,
            value_a7: 0,
            image: Some(OutboundImage {
                hash: &[],
                file_name: &name,
                file_size: 1234,
                trans_type: 1,
                fseq: 20,
                fid: &name,
                key: &key,
                fsip: u32::from_le_bytes([192, 0, 2, 10]),
                fsp: 4242,
                fs_domain: &domain,
            }),
            file: None,
        };

        let document = build_chat_property_document(&input).expect("the property document builds");
        let (text, title, _content, attachments) = parse(&document);

        // Exactly `0x18 图片: <name> 0x19 <caption>`: the renderer only inserts
        // the object when it finds the closing unit, and only the text after it
        // is ordinary caption text.
        let mut expected_text = vec![ATTACHMENT_TXT_MARKER];
        expected_text.extend(units(IMAGE_LABEL));
        expected_text.extend(name.iter().copied());
        expected_text.push(ATTACHMENT_TXT_CLOSE);
        expected_text.extend(caption.iter().copied());
        assert_eq!(
            text, expected_text,
            "Txt is opener, label, uploaded name, closer, caption"
        );
        assert_eq!(
            text.iter()
                .filter(|unit| **unit == ATTACHMENT_TXT_MARKER)
                .count(),
            1,
            "one opener"
        );
        assert_eq!(
            text.iter()
                .filter(|unit| **unit == ATTACHMENT_TXT_CLOSE)
                .count(),
            1,
            "one closer, so the opener is always matched"
        );
        assert_eq!(
            text.iter().position(|unit| *unit == ATTACHMENT_TXT_MARKER),
            Some(0),
            "the opener is the first unit of the Txt data"
        );
        assert_eq!(
            String::from_utf16(&title).expect("title text"),
            format!("<图片: {IMAGE_NAME}>look at this"),
            "Title keeps the placeholder and the sender's caption"
        );
        assert_eq!(attachments.len(), 1, "the descriptor is still published");
        // The renderer selects the element by the opener's character offset and
        // stores it under `Pos`; `Index` is unused but captured equal to it.
        assert_eq!(attachments[0].pos, 0, "Pos is the opener offset");
        assert_eq!(attachments[0].index, 0);
        assert_eq!(attachments[0].file_name, name);

        build_chat_message_body(&input).expect("the whole chat body still encodes");
    }

    #[test]
    fn an_image_message_without_a_caption_keeps_the_closed_span() {
        let guid = units(GUID);
        let name = units(IMAGE_NAME);
        let caption = units("");
        let own = units("user-one");
        let peer = units("user-two");
        let font = units("Arial");
        let domain = units("192.0.2.10");
        let key = units("synthetic-key");
        let message_id = [0x33_u8; IM_MESSAGE_ID_BYTES];
        let input = ChatMessageInput {
            own_account: &own,
            peer_account: &peer,
            text: &caption,
            title: &caption,
            session_guid: &guid,
            font_name: &font,
            im_message_id: &message_id,
            opaque_recipient_bytes: &[1],
            unix_seconds: 1_700_000_000,
            value_a7: 0,
            image: Some(OutboundImage {
                hash: &[],
                file_name: &name,
                file_size: 1234,
                trans_type: 1,
                fseq: 21,
                fid: &name,
                key: &key,
                fsip: u32::from_le_bytes([192, 0, 2, 10]),
                fsp: 4242,
                fs_domain: &domain,
            }),
            file: None,
        };

        let document = build_chat_property_document(&input).expect("the property document builds");
        let (text, title, _content, _attachments) = parse(&document);

        let mut expected_text = vec![ATTACHMENT_TXT_MARKER];
        expected_text.extend(units(IMAGE_LABEL));
        expected_text.extend(name.iter().copied());
        expected_text.push(ATTACHMENT_TXT_CLOSE);
        assert_eq!(
            text, expected_text,
            "an empty caption still closes the span; nothing follows it"
        );
        assert_eq!(
            String::from_utf16(&title).expect("title text"),
            format!("<图片: {IMAGE_NAME}>"),
            "an empty caption leaves only the placeholder in Title"
        );
    }

    #[test]
    fn a_text_message_keeps_its_text_and_title() {
        let guid = units(GUID);
        let text = units("hello");
        let own = units("user-one");
        let peer = units("user-two");
        let font = units("Arial");
        let message_id = [0x22_u8; IM_MESSAGE_ID_BYTES];
        let input = ChatMessageInput {
            own_account: &own,
            peer_account: &peer,
            text: &text,
            title: &text,
            session_guid: &guid,
            font_name: &font,
            im_message_id: &message_id,
            opaque_recipient_bytes: &[1],
            unix_seconds: 1_700_000_000,
            value_a7: 0,
            image: None,
            file: None,
        };

        let document = build_chat_property_document(&input).expect("the property document builds");
        let (inner_text, title, content, attachments) = parse(&document);

        assert_eq!(inner_text, text, "no placeholder without an image");
        assert_eq!(title, text, "the title is the caller's text");
        assert!(attachments.is_empty());
        assert!(
            !content.contains(&ATTACHMENT_TXT_MARKER),
            "a text message carries no image marker"
        );
    }

    const FILE_NAME: &str = "quarterly report.pdf";

    #[allow(clippy::too_many_arguments)]
    fn file_input<'a>(
        name: &'a [u16],
        caption: &'a [u16],
        key: &'a [u16],
        domain: &'a [u16],
        guid: &'a [u16],
        own: &'a [u16],
        peer: &'a [u16],
        font: &'a [u16],
        message_id: &'a [u8; IM_MESSAGE_ID_BYTES],
        file: bool,
        image: bool,
    ) -> ChatMessageInput<'a> {
        ChatMessageInput {
            own_account: own,
            peer_account: peer,
            text: caption,
            title: caption,
            session_guid: guid,
            font_name: font,
            im_message_id: message_id,
            opaque_recipient_bytes: &[1],
            unix_seconds: 1_700_000_000,
            value_a7: 0,
            image: image.then(|| OutboundImage {
                hash: &[],
                file_name: name,
                file_size: 2048,
                trans_type: 1,
                fseq: 30,
                fid: name,
                key,
                fsip: u32::from_le_bytes([192, 0, 2, 10]),
                fsp: 4242,
                fs_domain: domain,
            }),
            file: file.then(|| OutboundFile {
                file_name: name,
                file_size: 2048,
                trans_type: 1,
                fseq: 31,
                fid: name,
                key,
                fsip: u32::from_le_bytes([192, 0, 2, 10]),
                fsp: 4242,
                fs_domain: domain,
            }),
        }
    }

    #[test]
    fn a_file_message_writes_the_file_grammar_and_eleven_attributes() {
        let guid = units(GUID);
        let name = units(FILE_NAME);
        let caption = units("see attached");
        let own = units("user-one");
        let peer = units("user-two");
        let font = units("Arial");
        let domain = units("192.0.2.10");
        let key = units("synthetic-key");
        let message_id = [0x44_u8; IM_MESSAGE_ID_BYTES];
        let input = file_input(
            &name,
            &caption,
            &key,
            &domain,
            &guid,
            &own,
            &peer,
            &font,
            &message_id,
            true,
            false,
        );

        let document = build_chat_property_document(&input).expect("the property document builds");
        let (text, title, content, attachments) = parse(&document);
        let inner = String::from_utf16(&content).expect("text");

        let mut expected_text = vec![ATTACHMENT_TXT_MARKER];
        expected_text.extend(units(FILE_LABEL));
        expected_text.extend(name.iter().copied());
        expected_text.push(ATTACHMENT_TXT_CLOSE);
        expected_text.extend(caption.iter().copied());
        assert_eq!(text, expected_text, "Txt uses the file label and markers");
        assert_eq!(
            String::from_utf16(&title).expect("title"),
            format!("<附件: {FILE_NAME}>see attached")
        );

        assert_eq!(attachments.len(), 1);
        assert!(attachments[0].kind.is_file());
        assert!(attachments[0].hash.is_empty(), "a file has no Hash");
        assert_eq!(attachments[0].pos, 0);
        assert_eq!(attachments[0].index, 0);
        assert_eq!(attachments[0].file_name, name);

        assert!(
            inner.contains("<File Index=\"0\" Pos=\"0\" FileName=\""),
            "{inner}"
        );
        assert!(!inner.contains("<Img"), "no image element");
        assert!(
            !inner.contains("Hash="),
            "an ordinary file has 11 attributes"
        );

        build_chat_message_body(&input).expect("the whole chat body still encodes");
    }

    #[test]
    fn an_image_and_a_file_together_are_refused() {
        let guid = units(GUID);
        let name = units(FILE_NAME);
        let caption = units("both");
        let own = units("user-one");
        let peer = units("user-two");
        let font = units("Arial");
        let domain = units("192.0.2.10");
        let key = units("synthetic-key");
        let message_id = [0x55_u8; IM_MESSAGE_ID_BYTES];
        let input = file_input(
            &name,
            &caption,
            &key,
            &domain,
            &guid,
            &own,
            &peer,
            &font,
            &message_id,
            true,
            true,
        );

        assert_eq!(
            build_chat_property_document(&input).err(),
            Some(ChatMessageError::AmbiguousAttachment)
        );
    }

    #[test]
    fn a_file_name_above_the_upload_codec_bound_is_refused() {
        let guid = units(GUID);
        let caption = units("");
        let own = units("user-one");
        let peer = units("user-two");
        let font = units("Arial");
        let domain = units("192.0.2.10");
        let key = units("synthetic-key");
        let message_id = [0x55_u8; IM_MESSAGE_ID_BYTES];

        let exact = vec![b'a' as u16; MAX_OUTBOUND_FILE_NAME_UNITS];
        let input = file_input(
            &exact,
            &caption,
            &key,
            &domain,
            &guid,
            &own,
            &peer,
            &font,
            &message_id,
            true,
            false,
        );
        build_chat_property_document(&input).expect("127 code units are encodable");

        let mut over = exact;
        over.push(b'b' as u16);
        let input = file_input(
            &over,
            &caption,
            &key,
            &domain,
            &guid,
            &own,
            &peer,
            &font,
            &message_id,
            true,
            false,
        );
        assert_eq!(
            build_chat_property_document(&input).err(),
            Some(ChatMessageError::AttachmentNameTooLong {
                units: MAX_OUTBOUND_FILE_NAME_UNITS + 1,
                max: MAX_OUTBOUND_FILE_NAME_UNITS,
            })
        );
    }
}
