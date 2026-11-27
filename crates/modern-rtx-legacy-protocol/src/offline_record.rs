//! Strict parser for the offline-message records one `Tencent.RTX.OffMsgModule`
//! reply carries.
//!
//! The captured `GET_OFFMSG_INDEX_3` samples (four frames carrying two distinct
//! messages) were decoded byte by byte before this module was written. Their
//! body is the ordinary module envelope — a twelve-byte opaque prefix, `a6`,
//! then the `0x0c00` body layout — but the record after the envelope is **not**
//! a property document:
//!
//! ```text
//! 0..12        twelve opaque bytes (the request layout's `a7`/`a6` head minus `a6`)
//! 12..16       a6, big-endian unix seconds
//! 16           u8 byte count of the outer class, 50
//! 17..67       "Tencent.RTX.OffMsgModule" as UTF-16LE, 48 bytes plus a NUL unit
//! 67..69       u16 big-endian byte count of the type, 50
//! 69..119      the same class again
//! 119          u8 byte count of the module GUID, 78
//! 120..198     the module GUID, 38 characters plus a NUL unit
//! 198..200     u16 big-endian byte count of the account, 12
//! 200..212     the account, plus a NUL unit
//! 212          u8 count of the opaque recipient bytes, 1
//! 213          one opaque recipient byte
//! 214..216     u16 big-endian byte count of the record that follows
//! record:
//!   u8, command "GET_OFFMSG_INDEX_3" as UTF-16LE
//!   u8 control, zero
//!   u8, message id as UTF-16LE
//!   u8, message class as UTF-16LE
//!   u16, receiver list as UTF-16LE
//!   u8, title length
//!   title payload, `title length` bytes:
//!     - a real text message starts with a two-byte little-endian source length
//!       (the captured value was 117, i.e. `75 00`) followed by the text;
//!     - a generated `<图片: …>` / `<文件: …>` placeholder is the text itself.
//!   either way the text ends with a NUL code unit
//!   nine-byte trailing block: `u8 0x02`, big-endian `u32` message kind and
//!   big-endian `u32` timestamp; kind `1` is a text message, kind `2` an
//!   image/file placeholder
//! ```
//!
//! The two captured frames agreed on every offset and on the record length:
//! `214..216` is exactly the number of bytes that follow it. The record parser
//! checks that equality, so a frame whose declared record length disagrees with
//! its body is rejected instead of silently truncated.
//!
//! The source-length prefix is the trap this parser exists to avoid. The title
//! payload of the captured text record began with the two-byte source length
//! `75 00`: the `75` is the low byte of the 117-byte source length, not a text
//! character. The payload of the captured image record began with `<` and no
//! prefix, because a placeholder is produced by the server rather than copied
//! from a source message. That is why the trailing message kind decides whether
//! the first two payload bytes are skipped.
//!
//! The parser is strict about structure and allocation: every declared length
//! is checked against both the caller cap and the remaining bytes before it is
//! used, every text field must have an even byte count, valid UTF-16 and no
//! embedded NUL, and the body must end exactly after the record's trailing
//! bytes. It is tolerant only where the capture is: the count document carries
//! stray NUL code units between its items, so [`scan_offline_count`] searches
//! it as text instead of parsing XML.
//!
//! Nothing here decrypts a frame, reads a socket or authenticates anything: the
//! caller supplies the already decrypted `0x0c01` plaintext. The record's
//! sender is derived from the receiver list, never from the envelope's GUID.
//!
//! # Image records
//!
//! An image record carries only the `<图片: …>` placeholder in its title. The
//! `<Img>` descriptor (`FID`, `KEY`, `FileSize`, `FSIP`) is in the message body,
//! which arrives through the port-8015 offline download (REPORT-8015 §8/§12).
//! This parser therefore exposes no transfer metadata, and the receive path
//! must not infer one from the title.
//!
//! # Identity
//!
//! The record's `MsgID` is a **thread** id: every message queued in one
//! offline session carries the same value
//! (`REPORT-8015-offmsg-identity.md` §3). The per-message discriminators this
//! record carries are its trailing `CreateTime` and its title. The parser
//! exposes both so the receive path can key a stored row by
//! `(MsgID, CreateTime)` instead of by `MsgID` alone.

use core::fmt;

/// The module class of every offline-message envelope.
pub const OFFMSG_MODULE_CLASS: &str = "Tencent.RTX.OffMsgModule";

/// The command whose reply carries the queued-message count.
pub const OFFMSG_COUNT_COMMAND: &str = "GET_OFFMSG_SUM";

/// The command whose reply carries one record per queued message.
pub const OFFMSG_INDEX_COMMAND: &str = "GET_OFFMSG_INDEX_3";

/// Local maximum accepted record body length.
pub const MAX_OFFLINE_RECORD_BYTES: usize = 8192;

/// Local maximum accepted length of one record text field.
pub const MAX_OFFLINE_FIELD_BYTES: usize = 4096;

/// Maximum accepted trailing bytes after the title field.
///
/// The capture carried exactly nine; the bound leaves room for a minor variant
/// without letting a corrupt title length swallow the rest of the body.
pub const MAX_OFFLINE_TAIL_BYTES: usize = 16;

/// Length of the observed trailing record block.
const OFFLINE_TAIL_BYTES: usize = 9;

/// Offset of the message-kind dword inside the trailing block.
const OFFLINE_TAIL_KIND_OFFSET: usize = 1;

/// The message kind of a real text message.
///
/// A text record's title payload begins with a two-byte little-endian source
/// length copied from the original message. The captured value was `117`, so
/// the first payload byte is `0x75` — printable ASCII, which is exactly what
/// made the prefix easy to mistake for the first character of the title.
const OFFLINE_KIND_TEXT: u32 = 1;

/// The message kind of a generated image/file placeholder.
const OFFLINE_KIND_PLACEHOLDER: u32 = 2;

/// The number of leading title-payload bytes that carry the source length.
const TITLE_SOURCE_LENGTH_BYTES: usize = 2;

/// Explicit caller limits for [`parse_offline_record`].
///
/// There is no default. Both bounds must be at most
/// [`MAX_OFFLINE_RECORD_BYTES`] and [`MAX_OFFLINE_FIELD_BYTES`]; anything else
/// is [`OfflineRecordError::InvalidLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineRecordLimits {
    /// Maximum accepted body length.
    pub max_body_bytes: usize,
    /// Maximum accepted length of one text field payload.
    pub max_field_bytes: usize,
}

/// One structural field, used for error positions only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineRecordField {
    /// The opaque twelve-byte prefix.
    Prefix,
    /// The big-endian unix-seconds field.
    A6,
    /// The outer class length byte.
    ClassLength,
    /// The outer class payload.
    Class,
    /// The type length.
    TypeLength,
    /// The type payload.
    Type,
    /// The module GUID length byte.
    ModuleGuidLength,
    /// The module GUID payload.
    ModuleGuid,
    /// The account length.
    AccountLength,
    /// The account payload.
    Account,
    /// The opaque recipient byte count.
    OpaqueLength,
    /// The opaque recipient bytes.
    Opaque,
    /// The record length.
    RecordLength,
    /// The command length byte.
    CommandLength,
    /// The command payload.
    Command,
    /// The control byte.
    Control,
    /// The message-id length byte.
    MessageIdLength,
    /// The message-id payload.
    MessageId,
    /// The message-class length byte.
    MessageClassLength,
    /// The message-class payload.
    MessageClass,
    /// The receiver-list length.
    ReceiverListLength,
    /// The receiver-list payload.
    ReceiverList,
    /// The title length byte.
    TitleLength,
    /// The title payload.
    Title,
    /// The record's trailing bytes.
    Tail,
}

/// Why an offline record was rejected.
///
/// Variants carry field numbers, offsets, lengths and declared/actual counts;
/// no body byte, account name, message id or message text is stored or
/// formatted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineRecordError {
    /// A caller limit is outside the local profile range.
    InvalidLimits,
    /// The body exceeds the caller body cap.
    BodyTooLarge {
        /// Supplied body length.
        len: usize,
        /// Caller maximum.
        max: usize,
    },
    /// The body ended before a field prefix or payload could be read.
    Truncated {
        /// Field whose read needed more bytes.
        field: OfflineRecordField,
        /// Body byte offset of the read.
        offset: usize,
        /// Bytes the read needed.
        needed: usize,
        /// Bytes remaining at that offset.
        remaining: usize,
    },
    /// A declared payload length exceeds the caller field cap.
    FieldTooLong {
        /// Payload field with the declared length.
        field: OfflineRecordField,
        /// Declared payload length.
        len: usize,
        /// Caller maximum.
        max: usize,
    },
    /// The outer class length byte is not the captured value.
    UnexpectedOuterClass {
        /// The observed length byte.
        len: u8,
    },
    /// The outer class or the type is not [`OFFMSG_MODULE_CLASS`].
    UnsupportedModule,
    /// The record's command is not [`OFFMSG_INDEX_COMMAND`].
    UnsupportedCommand,
    /// The control byte is nonzero.
    UnsupportedControl,
    /// A wide field declared an odd byte count.
    OddLength {
        /// The odd field.
        field: OfflineRecordField,
        /// Declared byte count.
        len: usize,
    },
    /// A wide field is not valid UTF-16 or contains an embedded NUL.
    InvalidText {
        /// The offending field.
        field: OfflineRecordField,
    },
    /// A field that must carry text is empty.
    EmptyField {
        /// The empty field.
        field: OfflineRecordField,
    },
    /// The receiver list names no account other than the owning one.
    NoMessageSender,
    /// The declared record length disagrees with the bytes after it.
    RecordLengthMismatch {
        /// The declared record length.
        declared: usize,
        /// The bytes actually following the length.
        actual: usize,
    },
    /// More than [`MAX_OFFLINE_TAIL_BYTES`] bytes remain after the title.
    TrailingBytes {
        /// Remaining byte count.
        len: usize,
    },
    /// Checked cursor arithmetic overflowed.
    LengthOverflow,
}

impl fmt::Display for OfflineRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid limits"),
            Self::BodyTooLarge { len, max } => write!(f, "body length {len} exceeds {max}"),
            Self::Truncated {
                field,
                offset,
                needed,
                remaining,
            } => write!(
                f,
                "{field:?} at offset {offset} needs {needed} bytes, {remaining} remain"
            ),
            Self::FieldTooLong { field, len, max } => {
                write!(f, "{field:?} length {len} exceeds {max}")
            }
            Self::UnexpectedOuterClass { len } => {
                write!(f, "outer class length {len} is not the captured value")
            }
            Self::UnsupportedModule => f.write_str("unsupported module"),
            Self::UnsupportedCommand => f.write_str("unsupported command"),
            Self::UnsupportedControl => f.write_str("unsupported control"),
            Self::OddLength { field, len } => {
                write!(f, "{field:?} has an odd byte length {len}")
            }
            Self::InvalidText { field } => write!(f, "{field:?} is not valid UTF-16 text"),
            Self::EmptyField { field } => write!(f, "{field:?} is empty"),
            Self::NoMessageSender => {
                f.write_str("the receiver list names no account other than the owner")
            }
            Self::RecordLengthMismatch { declared, actual } => {
                write!(f, "record length {declared} disagrees with {actual} bytes")
            }
            Self::TrailingBytes { len } => write!(f, "{len} trailing bytes"),
            Self::LengthOverflow => f.write_str("length calculation overflowed"),
        }
    }
}

impl std::error::Error for OfflineRecordError {}

/// One queued offline message, decoded from one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineRecord {
    /// The message id the server assigned, exactly as the record carried it.
    ///
    /// It is **not** a message identity: `REPORT-8015-offmsg-identity.md` §3
    /// shows that every message queued in one offline session carries the same
    /// value, so it identifies a thread, not a message. The gateway therefore
    /// keys the stored row by the message id **together with** the record's
    /// `create_time`.
    pub msg_id: String,
    /// The message class, for example `Tencent.RTX.IM`.
    pub class: String,
    /// The whole receiver list, including the owning account.
    pub receivers: String,
    /// The receiver token that is not the owning account.
    pub sender: String,
    /// The record's title: the message text, or an image/file placeholder.
    pub title: String,
    /// The record's trailing timestamp, the message's `CreateTime`.
    ///
    /// It is the trailing big-endian dword of the nine-byte tail and is the
    /// only per-message discriminator the port-8000 channel carries besides
    /// the title. It is `None` when the record's tail was not the captured
    /// nine bytes, because a missing value must not be guessed.
    pub create_time: Option<u32>,
    /// The record's message kind: `1` for a text message, `2` for an
    /// image/file placeholder.
    pub kind: Option<u32>,
}

struct Cursor<'a> {
    body: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn remaining(&self) -> usize {
        self.body.len() - self.offset
    }

    fn truncated(&self, field: OfflineRecordField, needed: usize) -> OfflineRecordError {
        OfflineRecordError::Truncated {
            field,
            offset: self.offset,
            needed,
            remaining: self.remaining(),
        }
    }

    fn read_u8(&mut self, field: OfflineRecordField) -> Result<u8, OfflineRecordError> {
        if self.remaining() < 1 {
            return Err(self.truncated(field, 1));
        }
        let value = self.body[self.offset];
        self.offset += 1;
        Ok(value)
    }

    fn read_be16(&mut self, field: OfflineRecordField) -> Result<u16, OfflineRecordError> {
        if self.remaining() < 2 {
            return Err(self.truncated(field, 2));
        }
        let value = u16::from_be_bytes([self.body[self.offset], self.body[self.offset + 1]]);
        self.offset += 2;
        Ok(value)
    }

    fn take(
        &mut self,
        field: OfflineRecordField,
        len: usize,
        max_field_bytes: usize,
    ) -> Result<&'a [u8], OfflineRecordError> {
        if len > max_field_bytes {
            return Err(OfflineRecordError::FieldTooLong {
                field,
                len,
                max: max_field_bytes,
            });
        }
        if self.remaining() < len {
            return Err(self.truncated(field, len));
        }
        let start = self.offset;
        self.offset = self
            .offset
            .checked_add(len)
            .ok_or(OfflineRecordError::LengthOverflow)?;
        Ok(&self.body[start..self.offset])
    }

    /// Reads one length-prefixed UTF-16LE string with a trailing NUL unit.
    fn read_wide(
        &mut self,
        length_field: OfflineRecordField,
        field: OfflineRecordField,
        max_field_bytes: usize,
    ) -> Result<String, OfflineRecordError> {
        let len = usize::from(self.read_u8(length_field)?);
        if !len.is_multiple_of(2) {
            return Err(OfflineRecordError::OddLength { field, len });
        }
        let bytes = self.take(field, len, max_field_bytes)?;
        decode_wide(bytes, field)
    }

    /// Reads one `u16`-length-prefixed UTF-16LE string with a trailing NUL unit.
    fn read_wide16(
        &mut self,
        length_field: OfflineRecordField,
        field: OfflineRecordField,
        max_field_bytes: usize,
    ) -> Result<String, OfflineRecordError> {
        let len = usize::from(self.read_be16(length_field)?);
        if !len.is_multiple_of(2) {
            return Err(OfflineRecordError::OddLength { field, len });
        }
        let bytes = self.take(field, len, max_field_bytes)?;
        decode_wide(bytes, field)
    }
}

/// Decodes a UTF-16LE payload, trimming the trailing NUL units.
///
/// An embedded NUL is rejected: no captured field carries one, and treating it
/// as text would let the same bytes produce two different names.
fn decode_wide(bytes: &[u8], field: OfflineRecordField) -> Result<String, OfflineRecordError> {
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    if units.contains(&0) {
        return Err(OfflineRecordError::InvalidText { field });
    }
    String::from_utf16(&units).map_err(|_| OfflineRecordError::InvalidText { field })
}

/// Reads the message kind and the message's `CreateTime` out of the trailing
/// record block.
///
/// The captured block is nine bytes: `u8 0x02`, a big-endian `u32` kind and a
/// big-endian `u32` timestamp. Kind `1` marks a real text message and kind `2`
/// an image/file placeholder. The timestamp is the message's `CreateTime`: it
/// is per message, not per session, and it is the only per-message field the
/// port-8000 channel carries besides the title.
///
/// When the block is not the captured nine bytes, both values are unknown: the
/// caller then treats the title as a plain (unprefixed) string and must not
/// invent a timestamp.
fn read_tail(body: &[u8], offset: usize, tail_len: usize) -> Option<(u32, u32)> {
    if tail_len != OFFLINE_TAIL_BYTES {
        return None;
    }
    let kind_at = offset + OFFLINE_TAIL_KIND_OFFSET;
    let kind = u32::from_be_bytes(body.get(kind_at..kind_at + 4)?.try_into().ok()?);
    let time_at = kind_at + 4;
    let create_time = u32::from_be_bytes(body.get(time_at..time_at + 4)?.try_into().ok()?);
    Some((kind, create_time))
}

///
/// `own_account` is the account the session belongs to; the record's `sender`
/// is the receiver-list token that differs from it. Validation order is limits
/// legality, body length cap, the fixed envelope, the declared record length,
/// then the record fields. Every declared length is checked against the caller
/// field cap before the remaining bytes, and the record must end exactly at the
/// body's end.
pub fn parse_offline_record(
    body: &[u8],
    own_account: &str,
    limits: &OfflineRecordLimits,
) -> Result<OfflineRecord, OfflineRecordError> {
    if limits.max_body_bytes > MAX_OFFLINE_RECORD_BYTES
        || limits.max_field_bytes > MAX_OFFLINE_FIELD_BYTES
    {
        return Err(OfflineRecordError::InvalidLimits);
    }
    if body.len() > limits.max_body_bytes {
        return Err(OfflineRecordError::BodyTooLarge {
            len: body.len(),
            max: limits.max_body_bytes,
        });
    }

    let mut cursor = Cursor { body, offset: 0 };
    let _prefix = cursor.take(OfflineRecordField::Prefix, 12, limits.max_field_bytes)?;
    // F5: unix seconds. The value is not interpreted.
    let _a6 = cursor.take(OfflineRecordField::A6, 4, limits.max_field_bytes)?;

    let class_len = cursor.read_u8(OfflineRecordField::ClassLength)?;
    if class_len != 0x32 {
        return Err(OfflineRecordError::UnexpectedOuterClass { len: class_len });
    }
    let class_bytes = cursor.take(
        OfflineRecordField::Class,
        usize::from(class_len),
        limits.max_field_bytes,
    )?;
    let class = decode_wide(class_bytes, OfflineRecordField::Class)?;
    if class != OFFMSG_MODULE_CLASS {
        return Err(OfflineRecordError::UnsupportedModule);
    }

    let type_len = cursor.read_be16(OfflineRecordField::TypeLength)?;
    let type_bytes = cursor.take(
        OfflineRecordField::Type,
        usize::from(type_len),
        limits.max_field_bytes,
    )?;
    let message_type = decode_wide(type_bytes, OfflineRecordField::Type)?;
    if message_type != OFFMSG_MODULE_CLASS {
        return Err(OfflineRecordError::UnsupportedModule);
    }

    // The envelope's sender is the module's server-side GUID; it is consumed
    // but not exposed, because the record's sender comes from the receiver list.
    let guid_len = cursor.read_u8(OfflineRecordField::ModuleGuidLength)?;
    let _guid = cursor.take(
        OfflineRecordField::ModuleGuid,
        usize::from(guid_len),
        limits.max_field_bytes,
    )?;
    if !guid_len.is_multiple_of(2) {
        return Err(OfflineRecordError::OddLength {
            field: OfflineRecordField::ModuleGuid,
            len: usize::from(guid_len),
        });
    }

    let account_len = cursor.read_be16(OfflineRecordField::AccountLength)?;
    let _account = cursor.take(
        OfflineRecordField::Account,
        usize::from(account_len),
        limits.max_field_bytes,
    )?;
    if !account_len.is_multiple_of(2) {
        return Err(OfflineRecordError::OddLength {
            field: OfflineRecordField::Account,
            len: usize::from(account_len),
        });
    }

    let opaque_len = cursor.read_u8(OfflineRecordField::OpaqueLength)?;
    let _opaque = cursor.take(
        OfflineRecordField::Opaque,
        usize::from(opaque_len),
        limits.max_field_bytes,
    )?;

    let record_len = usize::from(cursor.read_be16(OfflineRecordField::RecordLength)?);
    let actual = cursor.remaining();
    if record_len != actual {
        return Err(OfflineRecordError::RecordLengthMismatch {
            declared: record_len,
            actual,
        });
    }

    let command = cursor.read_wide(
        OfflineRecordField::CommandLength,
        OfflineRecordField::Command,
        limits.max_field_bytes,
    )?;
    if !command.eq_ignore_ascii_case(OFFMSG_INDEX_COMMAND) {
        return Err(OfflineRecordError::UnsupportedCommand);
    }

    let control = cursor.read_u8(OfflineRecordField::Control)?;
    if control != 0 {
        return Err(OfflineRecordError::UnsupportedControl);
    }

    let msg_id = cursor.read_wide(
        OfflineRecordField::MessageIdLength,
        OfflineRecordField::MessageId,
        limits.max_field_bytes,
    )?;
    if msg_id.is_empty() {
        return Err(OfflineRecordError::EmptyField {
            field: OfflineRecordField::MessageId,
        });
    }
    let class = cursor.read_wide(
        OfflineRecordField::MessageClassLength,
        OfflineRecordField::MessageClass,
        limits.max_field_bytes,
    )?;
    let receivers = cursor.read_wide16(
        OfflineRecordField::ReceiverListLength,
        OfflineRecordField::ReceiverList,
        limits.max_field_bytes,
    )?;
    if receivers.is_empty() {
        return Err(OfflineRecordError::EmptyField {
            field: OfflineRecordField::ReceiverList,
        });
    }
    let title_len = usize::from(cursor.read_u8(OfflineRecordField::TitleLength)?);
    let title_payload =
        cursor.take(OfflineRecordField::Title, title_len, limits.max_field_bytes)?;

    let tail_len = cursor.remaining();
    if tail_len > MAX_OFFLINE_TAIL_BYTES {
        return Err(OfflineRecordError::TrailingBytes { len: tail_len });
    }
    let kind = read_tail(cursor.body, cursor.offset, tail_len).map(|(kind, _)| kind);

    // A real text message's title is prefixed by a two-byte source length; a
    // generated image/file placeholder is not. Reading the prefix as text is
    // exactly the bug this branch prevents.
    let title_bytes = match kind {
        Some(OFFLINE_KIND_TEXT) => {
            if title_payload.len() < TITLE_SOURCE_LENGTH_BYTES {
                return Err(OfflineRecordError::Truncated {
                    field: OfflineRecordField::Title,
                    offset: cursor.offset - title_payload.len() - 1,
                    needed: TITLE_SOURCE_LENGTH_BYTES,
                    remaining: title_payload.len(),
                });
            }
            &title_payload[TITLE_SOURCE_LENGTH_BYTES..]
        }
        Some(OFFLINE_KIND_PLACEHOLDER) | None | Some(_) => title_payload,
    };
    if !title_bytes.len().is_multiple_of(2) {
        return Err(OfflineRecordError::OddLength {
            field: OfflineRecordField::Title,
            len: title_bytes.len(),
        });
    }
    let title = decode_wide(title_bytes, OfflineRecordField::Title)?;

    let sender = receivers
        .split(';')
        .find(|token| *token != own_account)
        .ok_or(OfflineRecordError::NoMessageSender)?
        .to_string();

    Ok(OfflineRecord {
        msg_id,
        class,
        receivers,
        sender,
        title,
        create_time: read_tail(cursor.body, cursor.offset, tail_len).map(|(_, time)| time),
        kind,
    })
}

/// Reads the queued-message count out of a `GET_OFFMSG_SUM` reply body.
///
/// The document is not clean XML: the captured reply carries stray NUL code
/// units between its items, so a strict XML parse would reject an otherwise
/// valid reply. The scan therefore converts the body to text and looks for
/// `Key="Count"`, then reads the decimal integer after the following
/// `Type="Long">`. Returns `None` when the body carries no `Count` item or the
/// value is not a decimal integer.
pub fn scan_offline_count(body: &[u8]) -> Option<u32> {
    let text: String = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let unit = u16::from_le_bytes([pair[0], pair[1]]);
            char::from_u32(u32::from(unit)).unwrap_or('\u{fffd}')
        })
        .collect();
    let key = text.find("Key=\"Count\"")?;
    let after_key = &text[key..];
    let type_at = after_key.find("Type=\"Long\"")?;
    let after_type = &after_key[type_at + "Type=\"Long\"".len()..];
    let value_at = after_type.find('>')?;
    let digits: String = after_type[value_at + 1..]
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Reads the queued-message count, treating a document without `Count` as zero.
pub fn parse_offline_count(body: &[u8]) -> u32 {
    scan_offline_count(body).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODULE: &str = OFFMSG_MODULE_CLASS;
    const GUID: &str = "{00000000-0000-4000-8000-000000000001}";
    const OWN: &str = "alice";
    const PEER: &str = "bob";
    const MSG_ID: &str = "{AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE}";

    fn limits() -> OfflineRecordLimits {
        OfflineRecordLimits {
            max_body_bytes: MAX_OFFLINE_RECORD_BYTES,
            max_field_bytes: MAX_OFFLINE_FIELD_BYTES,
        }
    }

    fn push_u8_wide(out: &mut Vec<u8>, text: &str) {
        let bytes: Vec<u8> = text
            .encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        out.push(u8::try_from(bytes.len()).expect("field fits the u8 count"));
        out.extend_from_slice(&bytes);
    }

    fn push_u16_wide(out: &mut Vec<u8>, text: &str) {
        let bytes: Vec<u8> = text
            .encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        out.extend_from_slice(
            &u16::try_from(bytes.len())
                .expect("field fits the u16 count")
                .to_be_bytes(),
        );
        out.extend_from_slice(&bytes);
    }

    /// Builds one synthetic text record body to the captured offsets.
    fn record_body(title: &str) -> Vec<u8> {
        record_body_with(OFFLINE_KIND_TEXT, 0x0075, &format!("{PEER};{OWN}"), title)
    }

    /// Builds one record with an explicit kind, source length and receiver list.
    fn record_body_with(kind: u32, source_len: u16, receivers: &str, title: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x11, 0x22, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        body.extend_from_slice(&1_700_000_000_u32.to_be_bytes());
        push_u8_wide(&mut body, MODULE);
        push_u16_wide(&mut body, MODULE);
        push_u8_wide(&mut body, GUID);
        push_u16_wide(&mut body, OWN);
        body.push(1);
        body.push(0x01);

        let length_at = body.len();
        body.extend_from_slice(&[0, 0]);
        let record_at = body.len();
        push_u8_wide(&mut body, OFFMSG_INDEX_COMMAND);
        body.push(0);
        push_u8_wide(&mut body, MSG_ID);
        push_u8_wide(&mut body, "Tencent.RTX.IM");
        push_u16_wide(&mut body, receivers);

        let mut title_payload = Vec::new();
        if kind == OFFLINE_KIND_TEXT {
            title_payload.extend_from_slice(&source_len.to_le_bytes());
        }
        title_payload.extend(
            title
                .encode_utf16()
                .chain(core::iter::once(0))
                .flat_map(u16::to_le_bytes),
        );
        body.push(u8::try_from(title_payload.len()).expect("title fits the u8 count"));
        body.extend_from_slice(&title_payload);

        body.push(0x02);
        body.extend_from_slice(&kind.to_be_bytes());
        body.extend_from_slice(&[0x6a, 0xe9, 0x99, 0x3f]);

        let record_len = u16::try_from(body.len() - record_at).expect("record fits a u16");
        body[length_at..length_at + 2].copy_from_slice(&record_len.to_be_bytes());
        body
    }

    #[test]
    fn a_captured_shape_record_yields_its_fields() {
        let body = record_body("hello bob");
        let record = parse_offline_record(&body, OWN, &limits()).expect("the record parses");

        assert_eq!(record.msg_id, MSG_ID);
        assert_eq!(record.class, "Tencent.RTX.IM");
        assert_eq!(record.receivers, format!("{PEER};{OWN}"));
        assert_eq!(record.sender, PEER);
        assert_eq!(record.title, "hello bob");
    }

    #[test]
    fn the_sender_is_the_token_that_is_not_our_account() {
        let mut body = record_body("hi");
        // Rewrite the receiver list in place with the owner first.
        let original = format!("{PEER};{OWN}");
        let replacement = format!("{OWN};{PEER}");
        assert_eq!(original.len(), replacement.len());
        let needle: Vec<u8> = original.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let at = body
            .windows(needle.len())
            .position(|window| window == needle.as_slice())
            .expect("receiver list is present");
        let encoded: Vec<u8> = replacement
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        body[at..at + encoded.len()].copy_from_slice(&encoded);

        let record = parse_offline_record(&body, OWN, &limits()).expect("the record parses");
        assert_eq!(record.sender, PEER);
    }

    #[test]
    fn a_text_source_length_is_not_part_of_the_title() {
        // The captured text record carried source length 117, whose low byte
        // `0x75` is printable ASCII and used to be stored as a leading `u`.
        let title = "queued while away";
        let body = record_body_with(OFFLINE_KIND_TEXT, 0x0075, &format!("{PEER};{OWN}"), title);
        let record = parse_offline_record(&body, OWN, &limits()).expect("the record parses");
        assert_eq!(record.title, title);
        assert!(!record.title.starts_with('u'), "{}", record.title);
    }

    #[test]
    fn a_non_printable_source_length_is_not_part_of_the_title() {
        let title = "a deliberately longer synthetic body";
        let body = record_body_with(OFFLINE_KIND_TEXT, 0x0010, &format!("{PEER};{OWN}"), title);
        let record = parse_offline_record(&body, OWN, &limits()).expect("the record parses");
        assert_eq!(record.title, title);
    }

    #[test]
    fn a_longer_receiver_list_keeps_every_field_aligned() {
        let receivers = "carol;alice-the-second-account";
        let title = "aligned despite a longer receiver list";
        let body = record_body_with(OFFLINE_KIND_TEXT, 0x0075, receivers, title);
        let record = parse_offline_record(&body, "alice-the-second-account", &limits())
            .expect("the record parses");
        assert_eq!(record.msg_id, MSG_ID);
        assert_eq!(record.class, "Tencent.RTX.IM");
        assert_eq!(record.receivers, receivers);
        assert_eq!(record.sender, "carol");
        assert_eq!(record.title, title);
    }

    #[test]
    fn an_image_placeholder_title_is_kept_verbatim() {
        let title = "<图片: photo.png>";
        let body = record_body_with(OFFLINE_KIND_PLACEHOLDER, 0, &format!("{PEER};{OWN}"), title);
        let record = parse_offline_record(&body, OWN, &limits()).expect("the record parses");
        assert_eq!(record.title, title);
    }

    #[test]
    fn a_truncated_body_is_rejected() {
        let mut body = record_body("hello");
        body.truncate(130);
        assert!(matches!(
            parse_offline_record(&body, OWN, &limits()),
            Err(OfflineRecordError::Truncated { .. })
                | Err(OfflineRecordError::RecordLengthMismatch { .. })
        ));
    }

    #[test]
    fn a_field_length_that_overruns_the_buffer_is_rejected() {
        let mut body = record_body("hello");
        // The receiver-list count sits after the message class; enlarge it far
        // beyond the remaining bytes.
        let class_at = body
            .windows("Tencent.RTX.IM".len() * 2)
            .position(|window| {
                window
                    == "Tencent.RTX.IM"
                        .encode_utf16()
                        .flat_map(u16::to_le_bytes)
                        .collect::<Vec<_>>()
                        .as_slice()
            })
            .expect("message class is present");
        let receiver_len_at = class_at + "Tencent.RTX.IM".len() * 2 + 2;
        body[receiver_len_at..receiver_len_at + 2].copy_from_slice(&0x0100_u16.to_be_bytes());
        assert!(matches!(
            parse_offline_record(&body, OWN, &limits()),
            Err(OfflineRecordError::FieldTooLong { .. })
                | Err(OfflineRecordError::Truncated { .. })
        ));
    }

    #[test]
    fn an_odd_field_length_is_rejected() {
        let body = record_body("hello");
        let mut broken = body.clone();
        // The message-id length byte follows the command and the control byte.
        let command_at = 216;
        let id_len_at = command_at + 1 + OFFMSG_INDEX_COMMAND.len() * 2 + 2 + 1;
        assert_eq!(broken[id_len_at] % 2, 0, "the synthetic id is even");
        broken[id_len_at] += 1;
        assert_eq!(
            parse_offline_record(&broken, OWN, &limits()),
            Err(OfflineRecordError::OddLength {
                field: OfflineRecordField::MessageId,
                len: usize::from(broken[id_len_at]),
            })
        );
    }

    #[test]
    fn a_non_captured_outer_class_length_is_rejected() {
        let mut body = record_body("hello");
        body[16] = 0x31;
        assert_eq!(
            parse_offline_record(&body, OWN, &limits()),
            Err(OfflineRecordError::UnexpectedOuterClass { len: 0x31 })
        );
    }

    #[test]
    fn a_foreign_module_class_is_rejected() {
        let mut body = record_body("hello");
        let needle: Vec<u8> = MODULE.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let at = body
            .windows(needle.len())
            .position(|window| window == needle.as_slice())
            .expect("module class is present");
        body[at] ^= 0x01;
        assert_eq!(
            parse_offline_record(&body, OWN, &limits()),
            Err(OfflineRecordError::UnsupportedModule)
        );
    }

    #[test]
    fn the_count_document_parses_with_and_without_stray_nuls() {
        let clean = "<RTXCData><Item Key=\"Command\" Type=\"String\">GET_OFFMSG_SUM</Item><Item Key=\"Count\" Type=\"Long\">3</Item></RTXCData>";
        let stray = "<RTXCData><Item Key=\"Command\" Type=\"String\">GET_OFFMSG_SUM</Item>\0\0<Item Key=\"Count\" Type=\"Long\">3</Item>\0\0</RTXCData>";
        let wide =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        assert_eq!(scan_offline_count(&wide(clean)), Some(3));
        assert_eq!(scan_offline_count(&wide(stray)), Some(3));
        assert_eq!(parse_offline_count(&wide(clean)), 3);
        assert_eq!(parse_offline_count(&wide(stray)), 3);
    }

    #[test]
    fn a_count_document_without_count_is_zero() {
        let text =
            "<RTXCData><Item Key=\"Command\" Type=\"String\">GET_OFFMSG_SUM</Item></RTXCData>";
        let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(scan_offline_count(&wide), None);
        assert_eq!(parse_offline_count(&wide), 0);
    }
}
