//! `0x0c00` module-RPC request builder for the analysis probe.
//!
//! One captured outbound module request had these body values: `a7 = 1`, `a6` =
//! Unix seconds, `class` and `type` both `Tencent.RTX.OffMsgModule`, the sender
//! account, a fresh braced GUID in the receiver field, a one-byte zero opaque
//! recipient segment, and an `RTXCData` document carrying one `Command` String
//! item. This module fills the existing [`MessageC00Body`] layout with exactly
//! that profile; it does not interpret the reply, derive a key or open a socket.
//!
//! The GUID is caller input because the native client generated a fresh one per
//! request and no generator was located. It is a per-request identifier, not a
//! credential; this crate never derives or stores it.
//!
//! The entropy argument of [`build_module_request_frame`] is explicit, like every
//! other builder in the protocol crate: the count byte's upper bits, the padding
//! bytes and the two salt bytes are ignored by receivers, but a live sender must
//! supply fresh bytes instead of a fixed placeholder.

use core::fmt;

use modern_rtx_legacy_protocol::message_c00::{
    MAX_C00_U16_CODE_UNITS, MessageC00Body, MessageC00Error, MessageC00Header,
    build_message_c00_body, build_message_c00_frame,
};
use modern_rtx_legacy_protocol::property_xml::{
    MAX_PROPERTY_XML_UNITS, PropertyXmlError, PropertyXmlLimits, StringProperty, build_property_xml,
};
use modern_rtx_legacy_protocol::tea::Key16;

/// `a7` value observed on the module request.
pub const MODULE_REQUEST_A7: u32 = 1;

/// The opaque `recip` byte observed for `Tencent.RTX.OffMsgModule` requests.
///
/// The byte is per module, not per command: a real capture shows `0xf8` for
/// `Tencent.RTX.OrgStruct` and `0x5c` for `Tencent.RTX.RTXCPro`. These are
/// observed values; nothing derives them.
pub const MODULE_OPAQUE_RECIPIENT: u8 = 0x00;

/// The `recip` byte observed for one module class.
///
/// The values come from real captures, not from a derivation: `0xf8` for
/// `Tencent.RTX.OrgStruct`, `0x5c` for `Tencent.RTX.RTXCPro` and `0x00` for
/// every other module, `Tencent.RTX.OffMsgModule` included.
pub fn observed_recip_byte(module: &str) -> u8 {
    match module {
        "Tencent.RTX.OrgStruct" => 0xf8,
        "Tencent.RTX.RTXCPro" => 0x5c,
        _ => MODULE_OPAQUE_RECIPIENT,
    }
}

/// Why an opaque `recip` byte was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipByteError {
    /// The text was empty.
    Empty,
    /// The text was not one or two hexadecimal digits.
    NotOneByte,
}

impl fmt::Display for RecipByteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the recip byte is empty"),
            Self::NotOneByte => f.write_str("the recip byte must be one hexadecimal byte"),
        }
    }
}

impl std::error::Error for RecipByteError {}

/// Parses one opaque `recip` byte from text.
///
/// `f8`, `0xf8` and `00` are the same byte written three ways. Anything that
/// is not exactly one byte of hexadecimal digits is rejected: `1f8` is two
/// digits too many, `0x-1` is not hexadecimal and `f` is a half byte.
pub fn parse_recip_byte(text: &str) -> Result<u8, RecipByteError> {
    if text.is_empty() {
        return Err(RecipByteError::Empty);
    }
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if digits.is_empty() || digits.len() > 2 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(RecipByteError::NotOneByte);
    }
    u8::from_str_radix(digits, 16).map_err(|_| RecipByteError::NotOneByte)
}

/// Why a receiver-list token was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverTokenError {
    /// The token was empty.
    Empty,
    /// The token exceeds the receiver field's code-unit limit.
    TooLong {
        /// The token's code units, excluding the terminator.
        units: usize,
        /// The maximum accepted code units.
        max: usize,
    },
    /// The token contains a NUL code unit.
    EmbeddedNul {
        /// Index of the first NUL code unit.
        index: usize,
    },
    /// The token contains the `;` that separates receiver tokens.
    ContainsSeparator,
}

impl fmt::Display for ReceiverTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the receiver token is empty"),
            Self::TooLong { units, max } => {
                write!(
                    f,
                    "the receiver token has {units} code units, maximum {max}"
                )
            }
            Self::EmbeddedNul { index } => {
                write!(f, "the receiver token contains a NUL at code unit {index}")
            }
            Self::ContainsSeparator => {
                f.write_str("the receiver token contains the ';' token separator")
            }
        }
    }
}

impl std::error::Error for ReceiverTokenError {}

/// Checks one receiver-list token the way the receiver field validates it.
///
/// The token must be non-empty, must fit the receiver field's code-unit limit,
/// must not contain a NUL and must not contain the `;` that separates tokens:
/// a literal receiver is one token, not a list.
pub fn validate_receiver_token(token: &str) -> Result<(), ReceiverTokenError> {
    if token.is_empty() {
        return Err(ReceiverTokenError::Empty);
    }
    let units: Vec<u16> = token.encode_utf16().collect();
    if let Some(index) = units.iter().position(|&unit| unit == 0) {
        return Err(ReceiverTokenError::EmbeddedNul { index });
    }
    if units.len() > MAX_C00_U16_CODE_UNITS {
        return Err(ReceiverTokenError::TooLong {
            units: units.len(),
            max: MAX_C00_U16_CODE_UNITS,
        });
    }
    if units.contains(&0x003b) {
        return Err(ReceiverTokenError::ContainsSeparator);
    }
    Ok(())
}

/// The only property key this builder writes on its own.
pub const COMMAND_ITEM_KEY: &str = "Command";

/// Maximum number of items in one module request document.
///
/// The `Command` item counts: a request carries it plus the extra items.
pub const MAX_MODULE_REQUEST_ITEMS: usize = 32;

/// Maximum accepted length of one extra item key, in UTF-8 bytes.
pub const MAX_MODULE_ITEM_KEY_BYTES: usize = 64;

/// Maximum accepted length of one extra item value, in UTF-8 bytes.
pub const MAX_MODULE_ITEM_VALUE_BYTES: usize = 1024;

/// One extra property item of a module request.
///
/// The item is written as `<Item Key="<key>" Type="String"><value></Item>`
/// after the `Command` item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleRequestItem<'a> {
    /// The item key, for example `MsgID`.
    pub key: &'a str,
    /// The item value.
    pub value: &'a str,
}

/// Why an extra module request item was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleItemError {
    /// The key was empty.
    EmptyKey,
    /// The key exceeded [`MAX_MODULE_ITEM_KEY_BYTES`].
    KeyTooLong {
        /// The key's length in UTF-8 bytes.
        len: usize,
        /// The maximum accepted length in UTF-8 bytes.
        max: usize,
    },
    /// The key contains a NUL code unit.
    KeyContainsNul,
    /// The key contains the `;` that separates receiver tokens.
    KeyContainsSeparator,
    /// The key contains `<` or `>`.
    KeyContainsMarkup,
    /// The value exceeded [`MAX_MODULE_ITEM_VALUE_BYTES`].
    ValueTooLong {
        /// The value's length in UTF-8 bytes.
        len: usize,
        /// The maximum accepted length in UTF-8 bytes.
        max: usize,
    },
    /// The request would carry more items than the document profile allows.
    TooManyItems {
        /// The number of items the request would carry.
        count: usize,
        /// The maximum accepted number of items.
        max: usize,
    },
}

impl fmt::Display for ModuleItemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKey => f.write_str("the item key is empty"),
            Self::KeyTooLong { len, max } => {
                write!(f, "the item key is {len} bytes, maximum {max}")
            }
            Self::KeyContainsNul => f.write_str("the item key contains a NUL"),
            Self::KeyContainsSeparator => {
                f.write_str("the item key contains the ';' token separator")
            }
            Self::KeyContainsMarkup => f.write_str("the item key contains '<' or '>'"),
            Self::ValueTooLong { len, max } => {
                write!(f, "the item value is {len} bytes, maximum {max}")
            }
            Self::TooManyItems { count, max } => {
                write!(f, "the request would carry {count} items, maximum {max}")
            }
        }
    }
}

impl std::error::Error for ModuleItemError {}

/// Checks one extra item key.
///
/// The key is written into an XML attribute, so it must be non-empty, bounded,
/// free of a NUL and free of the characters that would change the document's
/// structure: the `;` that separates receiver tokens, and `<` and `>`.
pub fn validate_module_item_key(key: &str) -> Result<(), ModuleItemError> {
    if key.is_empty() {
        return Err(ModuleItemError::EmptyKey);
    }
    if key.len() > MAX_MODULE_ITEM_KEY_BYTES {
        return Err(ModuleItemError::KeyTooLong {
            len: key.len(),
            max: MAX_MODULE_ITEM_KEY_BYTES,
        });
    }
    if key.contains('\0') {
        return Err(ModuleItemError::KeyContainsNul);
    }
    if key.contains(';') {
        return Err(ModuleItemError::KeyContainsSeparator);
    }
    if key.contains('<') || key.contains('>') {
        return Err(ModuleItemError::KeyContainsMarkup);
    }
    Ok(())
}

/// Checks one extra item value.
///
/// The value is written as element text, so the existing property builder
/// escapes it; the only rule here is that it is bounded. A NUL, a malformed
/// surrogate or a character outside the XML profile is rejected by the
/// builder itself.
pub fn validate_module_item_value(value: &str) -> Result<(), ModuleItemError> {
    if value.len() > MAX_MODULE_ITEM_VALUE_BYTES {
        return Err(ModuleItemError::ValueTooLong {
            len: value.len(),
            max: MAX_MODULE_ITEM_VALUE_BYTES,
        });
    }
    Ok(())
}

/// Maximum accepted command name length in UTF-8 bytes.
///
/// A command travels inside the property document, which is bounded by
/// [`MAX_PROPERTY_XML_UNITS`] code units; this bound is the tighter of the two
/// for a command name.
pub const MAX_COMMAND_NAME_BYTES: usize = 64;

/// Whether a command name asks the server to delete something.
///
/// The probe never sends such a command: a deletion is not recoverable and is
/// out of scope for an analysis endpoint.
pub fn is_delete_command(command: &str) -> bool {
    command
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("DEL_"))
}

/// Why a module command name was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleCommandError {
    /// The command name was empty.
    Empty,
    /// The command name exceeded [`MAX_COMMAND_NAME_BYTES`].
    TooLong {
        /// The command name's length in UTF-8 bytes.
        len: usize,
        /// The maximum accepted length in UTF-8 bytes.
        max: usize,
    },
    /// The command name asks the server to delete something.
    DeleteCommand,
    /// The command name cannot be written into the property document.
    Invalid,
}

impl fmt::Display for ModuleCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the command name is empty"),
            Self::TooLong { len, max } => {
                write!(f, "the command name is {len} bytes, maximum {max}")
            }
            Self::DeleteCommand => f.write_str("the probe never sends a deletion command"),
            Self::Invalid => f.write_str("the command name cannot be written as a property item"),
        }
    }
}

impl std::error::Error for ModuleCommandError {}

/// Checks one module command name.
///
/// The name must be non-empty, bounded, and expressible as the `Command`
/// property item. A name that starts with `DEL_` is refused: the probe never
/// deletes anything.
pub fn validate_module_command(command: &str) -> Result<(), ModuleCommandError> {
    if command.is_empty() {
        return Err(ModuleCommandError::Empty);
    }
    if command.len() > MAX_COMMAND_NAME_BYTES {
        return Err(ModuleCommandError::TooLong {
            len: command.len(),
            max: MAX_COMMAND_NAME_BYTES,
        });
    }
    if is_delete_command(command) {
        return Err(ModuleCommandError::DeleteCommand);
    }
    build_property_command_document(command).map_err(|_| ModuleCommandError::Invalid)?;
    Ok(())
}

/// How many plaintext bytes a rendered preview carries by default.
pub const MODULE_REPLY_PREVIEW_BYTES: usize = 512;

/// The shortest rendering a caller may ask for.
pub const MODULE_REPLY_MIN_PREVIEW_BYTES: usize = 128;

/// The longest rendering a caller may ask for.
pub const MODULE_REPLY_MAX_PREVIEW_BYTES: usize = 65_536;

/// What a module reply's decrypted payload carried.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModuleReplySummary {
    /// The module class, when the payload carried one.
    pub class: Option<String>,
    /// The echoed request GUID, when the payload carried one.
    pub guid: Option<String>,
    /// The `Command` item, when the payload carried one.
    pub command_item: Option<String>,
    /// The payload as hexadecimal, bounded to the requested preview length.
    pub plaintext_hex: String,
    /// The payload as printable UTF-16 text.
    pub plaintext_text: String,
}

/// Summarises one decrypted module reply payload.
///
/// The payload of a module reply is **not** a parsed document: its field order
/// is not modelled and it may end in raw bytes. The summary therefore reads
/// the class, the GUID and the `Command` item best-effort and always renders
/// the raw bytes, bounded to `max_bytes`.
pub fn summarize_module_reply(plaintext: &[u8], max_bytes: usize) -> ModuleReplySummary {
    let shown = plaintext.len().min(max_bytes);
    let bounded = &plaintext[..shown];
    ModuleReplySummary {
        class: find_module_class(bounded),
        guid: find_braced_guid(bounded),
        command_item: find_property_item(&wide_units(bounded), COMMAND_ITEM_KEY),
        plaintext_hex: hex_bytes(bounded),
        plaintext_text: printable_wide_text(bounded),
    }
}

/// Whether the payload carries the given text as UTF-16LE.
///
/// The search covers the **whole** payload, not only the rendered preview: a
/// token near the end of a long payload still counts as carried.
pub fn payload_contains_text(payload: &[u8], needle: &str) -> bool {
    find_wide(payload, needle).is_some()
}

/// Renders bytes as lowercase hexadecimal, space separated.
pub fn hex_bytes(bytes: &[u8]) -> String {
    use fmt::Write as _;

    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Splits bytes into little-endian UTF-16 code units.
fn wide_units(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect()
}

/// Renders UTF-16LE code units, replacing control units with `.`.
pub fn printable_wide_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() / 2);
    for unit in wide_units(bytes) {
        match char::from_u32(u32::from(unit)) {
            Some(character) if !character.is_control() => out.push(character),
            _ => out.push('.'),
        }
    }
    out
}

/// Returns the byte offset of the UTF-16LE encoding of `needle`.
fn find_wide(haystack: &[u8], needle: &str) -> Option<usize> {
    let units = wide_units(haystack);
    let pattern: Vec<u16> = needle.encode_utf16().collect();
    if pattern.is_empty() || units.len() < pattern.len() {
        return None;
    }
    units
        .windows(pattern.len())
        .position(|window| window == pattern.as_slice())
        .map(|index| index * 2)
}

/// Reads a bounded run of wide ASCII starting at a byte offset.
fn read_wide_ascii(bytes: &[u8], offset: usize, max_units: usize) -> String {
    let mut out = String::new();
    let mut index = offset;
    while out.len() < max_units {
        let Some(pair) = bytes.get(index..index + 2) else {
            break;
        };
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        let Some(character) = char::from_u32(u32::from(unit)) else {
            break;
        };
        if !character.is_ascii_graphic() && character != '.' && character != '_' {
            break;
        }
        out.push(character);
        index += 2;
    }
    out
}

/// Best-effort class extraction, gated on the `Tencent.RTX.` prefix.
fn find_module_class(payload: &[u8]) -> Option<String> {
    let offset = find_wide(payload, "Tencent.RTX.")?;
    let text = read_wide_ascii(payload, offset, 96);
    if text.starts_with("Tencent.RTX.") {
        Some(text)
    } else {
        None
    }
}

/// Best-effort echoed-GUID extraction: a braced 8-4-4-4-12 wide ASCII run.
fn find_braced_guid(payload: &[u8]) -> Option<String> {
    let units = wide_units(payload);
    for (index, &unit) in units.iter().enumerate() {
        if unit != u16::from(b'{') {
            continue;
        }
        let mut text = String::from("{");
        for &next in units.iter().skip(index + 1).take(38) {
            let Some(character) = char::from_u32(u32::from(next)) else {
                break;
            };
            text.push(character);
            if character == '}' {
                return (text.len() == 38).then_some(text);
            }
            if !character.is_ascii_hexdigit() && character != '-' {
                break;
            }
        }
    }
    None
}

/// Finds `<Item ... Key="KEY" ...>VALUE</Item>` and returns `VALUE`.
///
/// Tolerant by design: the inbound module payload is not a parsed document and
/// its exact field order is not modelled. Every read is bounds-checked.
fn find_property_item(units: &[u16], key: &str) -> Option<String> {
    let pattern: Vec<u16> = "<Item".encode_utf16().collect();
    let key_prefix: Vec<u16> = "Key=\"".encode_utf16().collect();
    let key_units: Vec<u16> = key.encode_utf16().collect();

    let mut index = 0;
    while index + pattern.len() <= units.len() {
        if units[index..index + pattern.len()] != pattern {
            index += 1;
            continue;
        }
        let attribute_end = units[index..]
            .iter()
            .position(|&unit| unit == u16::from(b'>'))
            .map(|offset| index + offset)?;
        let attributes = &units[index..attribute_end];
        if !has_key_attribute(attributes, &key_prefix, &key_units) {
            index = attribute_end + 1;
            continue;
        }
        let value_start = attribute_end + 1;
        let value_end = units[value_start..]
            .iter()
            .position(|&unit| unit == u16::from(b'<'))
            .map(|offset| value_start + offset)?;
        return Some(String::from_utf16_lossy(&units[value_start..value_end]));
    }
    None
}

fn has_key_attribute(attributes: &[u16], prefix: &[u16], key: &[u16]) -> bool {
    if prefix.is_empty() || attributes.len() < prefix.len() + key.len() + 1 {
        return false;
    }
    for start in 0..=attributes.len() - prefix.len() {
        if attributes[start..start + prefix.len()] != *prefix {
            continue;
        }
        let value_start = start + prefix.len();
        let value_end = value_start + key.len();
        if attributes.len() < value_end + 1 {
            continue;
        }
        if attributes[value_start..value_end] == *key && attributes[value_end] == u16::from(b'"') {
            return true;
        }
    }
    false
}

/// Caller fields of one module request.
///
/// `module` fills both `class` and `type`. `account` is the sender. `receivers`
/// is the single receiver token: either the fresh braced GUID of the capture or
/// the account name, depending on what the caller is testing.
/// `opaque_recipient_byte` is the module's one-byte `recip` segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleRequestFields<'a> {
    /// Module class and message type, e.g. `Tencent.RTX.OffMsgModule`.
    pub module: &'a str,
    /// Signed-in account name, used as the sender.
    pub account: &'a str,
    /// Single receiver token, serialized verbatim.
    pub receivers: &'a str,
    /// Command name written into the `Command` property item.
    pub command: &'a str,
    /// `a6`: Unix seconds at send time.
    pub unix_seconds: u32,
    /// The opaque `recip` byte of the module.
    pub opaque_recipient_byte: u8,
    /// The extra property items, appended after the `Command` item.
    ///
    /// They are written in the order they are given.
    pub extra_items: &'a [ModuleRequestItem<'a>],
}

/// A built request plus its intermediate values.
///
/// The plaintext and the property document are returned so a probe can check
/// exactly what it composed without decrypting its own frame.
pub struct BuiltModuleRequest {
    /// The level-2 protected `0x0c00` wire frame.
    pub frame: Vec<u8>,
    /// The unprotected body the frame carries.
    pub plaintext: Vec<u8>,
    /// The property document code units, without a terminator.
    pub property_document: Vec<u16>,
}

/// Failure while composing a module request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleRequestError {
    /// The `Command` property document was rejected.
    Property(PropertyXmlError),
    /// An extra request item was rejected.
    Item(ModuleItemError),
    /// The existing `0x0c00` body or frame builder rejected the composition.
    Body(MessageC00Error),
}

impl fmt::Display for ModuleRequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Property(error) => write!(f, "property document: {error}"),
            Self::Item(error) => write!(f, "request item: {error}"),
            Self::Body(error) => write!(f, "request body: {error}"),
        }
    }
}

impl std::error::Error for ModuleRequestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Property(error) => Some(error),
            Self::Item(error) => Some(error),
            Self::Body(error) => Some(error),
        }
    }
}

/// Builds `<RTXCData><Item Key="Command" Type="String">CMD</Item></RTXCData>`.
///
/// The existing strict serializer performs the escaping and validation, so the
/// result is exactly UTF-16 code units with no declaration, BOM or terminator.
pub fn build_property_command_document(command: &str) -> Result<Vec<u16>, ModuleRequestError> {
    build_property_command_document_with(command, &[])
}

/// Builds the request document with the extra items after the `Command` item.
///
/// The items are written in the order the caller supplied them: the `Command`
/// item first, then the extra items in the order they were given. The
/// serializer keeps the caller's order — it never sorts — so the same request
/// always produces the same bytes.
pub fn build_property_command_document_with(
    command: &str,
    extra_items: &[ModuleRequestItem<'_>],
) -> Result<Vec<u16>, ModuleRequestError> {
    let total = extra_items.len().saturating_add(1);
    if total > MAX_MODULE_REQUEST_ITEMS {
        return Err(ModuleRequestError::Item(ModuleItemError::TooManyItems {
            count: total,
            max: MAX_MODULE_REQUEST_ITEMS,
        }));
    }
    for item in extra_items {
        validate_module_item_key(item.key).map_err(ModuleRequestError::Item)?;
        validate_module_item_value(item.value).map_err(ModuleRequestError::Item)?;
    }

    let key: Vec<u16> = COMMAND_ITEM_KEY.encode_utf16().collect();
    let value: Vec<u16> = command.encode_utf16().collect();
    let mut encoded: Vec<(Vec<u16>, Vec<u16>)> = Vec::with_capacity(total);
    encoded.push((key, value));
    for item in extra_items {
        encoded.push((
            item.key.encode_utf16().collect(),
            item.value.encode_utf16().collect(),
        ));
    }
    let properties: Vec<StringProperty<'_>> = encoded
        .iter()
        .map(|(key, value)| StringProperty { key, value })
        .collect();
    build_property_xml(
        &properties,
        &PropertyXmlLimits {
            max_items: MAX_MODULE_REQUEST_ITEMS,
            max_output_units: MAX_PROPERTY_XML_UNITS,
        },
    )
    .map_err(ModuleRequestError::Property)
}

struct OwnedBody {
    class: Vec<u16>,
    sender: Vec<u16>,
    receivers: Vec<u16>,
    property: Vec<u16>,
    opaque: [u8; 1],
}

impl OwnedBody {
    fn new(fields: &ModuleRequestFields<'_>, property: Vec<u16>) -> Self {
        Self {
            class: fields.module.encode_utf16().collect(),
            sender: fields.account.encode_utf16().collect(),
            receivers: fields.receivers.encode_utf16().collect(),
            property,
            opaque: [fields.opaque_recipient_byte],
        }
    }
    fn as_body(&self, unix_seconds: u32) -> MessageC00Body<'_> {
        MessageC00Body {
            class: &self.class,
            message_type: &self.class,
            sender: &self.sender,
            receivers: &self.receivers,
            property_xml: &self.property,
            value_a6: unix_seconds,
            value_a7: MODULE_REQUEST_A7,
            opaque_recipient_bytes: &self.opaque,
        }
    }
}

/// Builds the unprotected `0x0c00` module-request body.
///
/// Returns the plaintext and the property document it embeds. All validation and
/// the body-size cap belong to the existing body builder.
pub fn build_module_request_body(
    fields: &ModuleRequestFields<'_>,
) -> Result<(Vec<u8>, Vec<u16>), ModuleRequestError> {
    let property = build_property_command_document_with(fields.command, fields.extra_items)?;
    let owned = OwnedBody::new(fields, property);
    let plaintext = build_message_c00_body(&owned.as_body(fields.unix_seconds))
        .map_err(ModuleRequestError::Body)?;
    Ok((plaintext, owned.property))
}

/// Builds the level-2 protected `0x0c00` module-request frame.
///
/// `header` supplies every frame-header field, including the caller's sequence
/// number and opaque dword; `key` is the negotiated message key and `entropy`
/// must be exactly `padding + 3` bytes for this plaintext. This performs no
/// transport work and claims no server acceptance.
pub fn build_module_request_frame(
    fields: &ModuleRequestFields<'_>,
    header: &MessageC00Header,
    key: &Key16,
    entropy: &[u8],
) -> Result<BuiltModuleRequest, ModuleRequestError> {
    let property = build_property_command_document_with(fields.command, fields.extra_items)?;
    let owned = OwnedBody::new(fields, property);
    let body = owned.as_body(fields.unix_seconds);
    let plaintext = build_message_c00_body(&body).map_err(ModuleRequestError::Body)?;
    let frame =
        build_message_c00_frame(header, &body, key, entropy).map_err(ModuleRequestError::Body)?;
    Ok(BuiltModuleRequest {
        frame,
        plaintext,
        property_document: owned.property,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use modern_rtx_legacy_protocol::frame::decode;
    use modern_rtx_legacy_protocol::message_c00::MESSAGE_C00_COMMAND;
    use modern_rtx_legacy_protocol::protection::{ProtectionLevel, envelope_len, unprotect_level};

    const MODULE: &str = "Tencent.RTX.OffMsgModule";
    const ACCOUNT: &str = "alice";
    const GUID: &str = "{00000000-0000-4000-8000-000000000001}";
    const COMMAND: &str = "GET_OFFMSG_SERVERCONFIG";
    const UNIX_SECONDS: u32 = 1_700_000_000;
    const FRAME_TOTAL_LIMIT: u16 = 8192;
    const KEY: [u8; 16] = [0x11; 16];

    /// The `0x0c00` body layout: `a7`, `a6`, a `u8`-counted class, a
    /// `u16`-counted type, a `u8`-counted sender, a `u16`-counted receiver
    /// list, a `u8`-counted opaque recipient segment and a `u16`-counted
    /// property document. Every count is a byte count of UTF-16LE code units.
    struct ParsedBody {
        value_a7: u32,
        value_a6: u32,
        class: String,
        message_type: String,
        sender: String,
        receivers: String,
        recipient_bytes: Vec<u8>,
        property_xml: String,
        property_range: (usize, usize),
    }

    struct Cursor<'a> {
        bytes: &'a [u8],
        at: usize,
    }

    impl<'a> Cursor<'a> {
        fn take(&mut self, count: usize) -> Option<&'a [u8]> {
            let end = self.at.checked_add(count)?;
            let slice = self.bytes.get(self.at..end)?;
            self.at = end;
            Some(slice)
        }

        fn u8(&mut self) -> Option<u8> {
            Some(self.take(1)?[0])
        }

        fn be_u16(&mut self) -> Option<u16> {
            let bytes = self.take(2)?;
            Some(u16::from_be_bytes([bytes[0], bytes[1]]))
        }

        fn be_u32(&mut self) -> Option<u32> {
            let bytes = self.take(4)?;
            Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }

        /// Reads `count` bytes of UTF-16LE and stops at the first zero unit.
        fn wide(&mut self, count: usize) -> Option<String> {
            let bytes = self.take(count)?;
            let units = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
            Some(
                units
                    .take_while(|unit| *unit != 0)
                    .map(|unit| char::from_u32(u32::from(unit)).unwrap_or('\u{fffd}'))
                    .collect(),
            )
        }
    }

    /// Parses one unprotected `0x0c00` body.
    fn parse_body(plaintext: &[u8]) -> Option<ParsedBody> {
        let mut cursor = Cursor {
            bytes: plaintext,
            at: 0,
        };
        let value_a7 = cursor.be_u32()?;
        let value_a6 = cursor.be_u32()?;
        let class_count = usize::from(cursor.u8()?);
        let class = cursor.wide(class_count)?;
        let type_count = usize::from(cursor.be_u16()?);
        let message_type = cursor.wide(type_count)?;
        let sender_count = usize::from(cursor.u8()?);
        let sender = cursor.wide(sender_count)?;
        let receivers_count = usize::from(cursor.be_u16()?);
        let receivers = cursor.wide(receivers_count)?;
        let recipient_count = usize::from(cursor.u8()?);
        let recipient_bytes = cursor.take(recipient_count)?.to_vec();
        let property_count = usize::from(cursor.be_u16()?);
        let property_start = cursor.at;
        let property_xml = cursor.wide(property_count)?;
        let property_end = cursor.at;
        if cursor.at != plaintext.len() {
            return None;
        }
        Some(ParsedBody {
            value_a7,
            value_a6,
            class,
            message_type,
            sender,
            receivers,
            recipient_bytes,
            property_xml,
            property_range: (property_start, property_end),
        })
    }

    fn entropy_for(plaintext_len: usize) -> Vec<u8> {
        let total = envelope_len(plaintext_len).expect("envelope length is representable");
        let padding = total
            .checked_sub(plaintext_len)
            .and_then(|value| value.checked_sub(10))
            .expect("envelope overhead fits");
        vec![0x5a; padding + 3]
    }

    fn header() -> MessageC00Header {
        MessageC00Header {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            sequence: 7,
            client_dword_5ebc: 0x0102_0304,
        }
    }

    fn fields<'a>(command: &'a str, receivers: &'a str) -> ModuleRequestFields<'a> {
        fields_with(command, receivers, &[])
    }

    fn fields_with<'a>(
        command: &'a str,
        receivers: &'a str,
        extra_items: &'a [ModuleRequestItem<'a>],
    ) -> ModuleRequestFields<'a> {
        ModuleRequestFields {
            module: MODULE,
            account: ACCOUNT,
            receivers,
            command,
            unix_seconds: UNIX_SECONDS,
            opaque_recipient_byte: MODULE_OPAQUE_RECIPIENT,
            extra_items,
        }
    }

    #[test]
    fn captured_serverconfig_request_round_trips() {
        let body_bytes = build_module_request_body(&fields(COMMAND, GUID))
            .expect("body builds")
            .0;
        let built = build_module_request_frame(
            &fields(COMMAND, GUID),
            &header(),
            &Key16::from_bytes(KEY),
            &entropy_for(body_bytes.len()),
        )
        .expect("frame builds");

        let decoded = decode(&built.frame, FRAME_TOTAL_LIMIT).expect("frame decodes");
        assert_eq!(decoded.header.type_word, MESSAGE_C00_COMMAND);
        assert_eq!(decoded.header.sequence, 7);
        assert_eq!(decoded.header.opaque, 0x0102_0304);
        assert_eq!(decoded.header.byte0, 0x02);
        assert_eq!(decoded.header.byte3, 0x01);
        assert_eq!(decoded.header.byte4, 0x01);

        let plaintext = unprotect_level(
            ProtectionLevel::Level2,
            decoded.body,
            Some(&Key16::from_bytes(KEY)),
            built.plaintext.len(),
        )
        .expect("protected body opens");
        assert_eq!(plaintext, built.plaintext, "the frame carries the body");

        let parsed = parse_body(&plaintext).expect("the body parses like a captured one");
        assert_eq!(parsed.value_a7, MODULE_REQUEST_A7);
        assert_eq!(parsed.value_a6, UNIX_SECONDS);
        assert_eq!(parsed.class, MODULE);
        assert_eq!(parsed.message_type, MODULE);
        assert_eq!(parsed.sender, ACCOUNT);
        assert_eq!(parsed.receivers, GUID);
        assert_eq!(parsed.recipient_bytes, vec![MODULE_OPAQUE_RECIPIENT]);
        assert_eq!(
            parsed.property_xml,
            format!("<RTXCData><Item Key=\"Command\" Type=\"String\">{COMMAND}</Item></RTXCData>")
        );

        let property_bytes = &plaintext[parsed.property_range.0..parsed.property_range.1];
        let mut expected_property = built
            .property_document
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect::<Vec<u8>>();
        expected_property.extend_from_slice(&[0, 0]);
        assert_eq!(
            property_bytes,
            expected_property.as_slice(),
            "the parsed property range is the built document and its terminator"
        );
    }

    #[test]
    fn long_command_name_is_counted_correctly() {
        let command = format!("GET_OFFMSG_{}", "X".repeat(200));
        let (body, property) =
            build_module_request_body(&fields(&command, GUID)).expect("body builds");

        let expected =
            format!("<RTXCData><Item Key=\"Command\" Type=\"String\">{command}</Item></RTXCData>");
        let expected_units: Vec<u16> = expected.encode_utf16().collect();
        assert_eq!(property, expected_units);
        assert_eq!(property.len(), expected_units.len());

        let parsed = parse_body(&body).expect("the body parses");
        assert_eq!(parsed.property_xml, expected);
        assert_eq!(
            parsed.property_range.1 - parsed.property_range.0,
            2 * (property.len() + 1),
            "the declared count covers the document and its terminator"
        );
    }

    #[test]
    fn property_document_is_exact_utf16le() {
        let (body, property) =
            build_module_request_body(&fields(COMMAND, GUID)).expect("body builds");

        let parsed = parse_body(&body).expect("the body parses");
        let property_bytes = &body[parsed.property_range.0..parsed.property_range.1];
        let mut expected = property
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect::<Vec<u8>>();
        expected.extend_from_slice(&[0, 0]);
        assert_eq!(property_bytes, expected.as_slice());
        assert_eq!(
            property_bytes.len(),
            2 * (property.len() + 1),
            "the document and its terminator are the declared count"
        );
        assert_ne!(property.first(), Some(&0xFEFF), "no byte-order mark");
        assert_eq!(property.first(), Some(&u16::from(b'<')));
        assert!(property.ends_with(&"</RTXCData>".encode_utf16().collect::<Vec<_>>()));
    }

    #[test]
    fn recip_byte_parses_from_three_spellings() {
        assert_eq!(parse_recip_byte("f8"), Ok(0xf8));
        assert_eq!(parse_recip_byte("0xf8"), Ok(0xf8));
        assert_eq!(parse_recip_byte("00"), Ok(0x00));
        assert_eq!(parse_recip_byte("5c"), Ok(0x5c));
        assert_eq!(parse_recip_byte("0x00"), Ok(0x00));
    }

    #[test]
    fn recip_byte_rejects_anything_but_one_byte() {
        assert_eq!(parse_recip_byte("1f8"), Err(RecipByteError::NotOneByte));
        assert_eq!(parse_recip_byte("0x-1"), Err(RecipByteError::NotOneByte));
        assert_eq!(parse_recip_byte("zz"), Err(RecipByteError::NotOneByte));
        assert_eq!(parse_recip_byte("0x"), Err(RecipByteError::NotOneByte));
        assert_eq!(parse_recip_byte(""), Err(RecipByteError::Empty));
    }

    #[test]
    fn per_module_recip_defaults_are_the_observed_values() {
        assert_eq!(observed_recip_byte("Tencent.RTX.OrgStruct"), 0xf8);
        assert_eq!(observed_recip_byte("Tencent.RTX.RTXCPro"), 0x5c);
        assert_eq!(observed_recip_byte("Tencent.RTX.OffMsgModule"), 0x00);
        assert_eq!(observed_recip_byte("Tencent.RTX.Unknown"), 0x00);
        assert_eq!(observed_recip_byte(""), 0x00);
    }

    #[test]
    fn literal_receiver_token_is_serialized_verbatim() {
        let literal = "{TEST-GUID}";
        let (body, _property) =
            build_module_request_body(&fields(COMMAND, literal)).expect("body builds");

        let parsed = parse_body(&body).expect("the body parses");
        assert_eq!(parsed.receivers, literal);
        assert_eq!(
            parsed.recipient_bytes.len(),
            1,
            "one token needs one opaque recipient byte"
        );

        let mut cursor = Cursor {
            bytes: &body,
            at: 0,
        };
        let _a7 = cursor.be_u32();
        let _a6 = cursor.be_u32();
        let class_count = usize::from(cursor.u8().expect("class count"));
        cursor.wide(class_count).expect("class");
        let type_count = usize::from(cursor.be_u16().expect("type count"));
        cursor.wide(type_count).expect("type");
        let sender_count = usize::from(cursor.u8().expect("sender count"));
        cursor.wide(sender_count).expect("sender");
        let declared = usize::from(cursor.be_u16().expect("receiver count"));
        let units = literal.encode_utf16().count();
        assert_eq!(
            declared,
            2 * (units + 1),
            "the declared count covers one token and its terminator"
        );
    }

    #[test]
    fn receiver_token_validation_rejects_bad_tokens() {
        assert_eq!(validate_receiver_token(""), Err(ReceiverTokenError::Empty));
        assert_eq!(
            validate_receiver_token("a\0b"),
            Err(ReceiverTokenError::EmbeddedNul { index: 1 })
        );
        assert_eq!(
            validate_receiver_token("a;b"),
            Err(ReceiverTokenError::ContainsSeparator)
        );
        assert_eq!(
            validate_receiver_token(&"x".repeat(MAX_C00_U16_CODE_UNITS + 1)),
            Err(ReceiverTokenError::TooLong {
                units: MAX_C00_U16_CODE_UNITS + 1,
                max: MAX_C00_U16_CODE_UNITS,
            })
        );
        assert_eq!(validate_receiver_token("{TEST-GUID}"), Ok(()));
        assert_eq!(validate_receiver_token("alice"), Ok(()));
    }

    #[test]
    fn extra_items_follow_the_command_item_in_supplied_order() {
        let msg_id = "{11111111-2222-4333-8444-555555555555}";
        let extra = [
            ModuleRequestItem {
                key: "MsgID",
                value: msg_id,
            },
            ModuleRequestItem {
                key: "Sender",
                value: "alice",
            },
        ];
        let (body, property) =
            build_module_request_body(&fields_with(COMMAND, GUID, &extra)).expect("body builds");

        let expected = format!(
            "<RTXCData>\
             <Item Key=\"Command\" Type=\"String\">{COMMAND}</Item>\
             <Item Key=\"MsgID\" Type=\"String\">{msg_id}</Item>\
             <Item Key=\"Sender\" Type=\"String\">alice</Item>\
             </RTXCData>"
        );
        assert_eq!(property, expected.encode_utf16().collect::<Vec<_>>());

        let parsed = parse_body(&body).expect("the body still parses");
        assert_eq!(parsed.property_xml, expected);

        let reversed = [
            ModuleRequestItem {
                key: "Sender",
                value: "alice",
            },
            ModuleRequestItem {
                key: "MsgID",
                value: msg_id,
            },
        ];
        let (_body, reversed_property) =
            build_module_request_body(&fields_with(COMMAND, GUID, &reversed)).expect("body builds");
        assert!(
            reversed_property != property,
            "the builder keeps the caller's order instead of sorting"
        );
    }

    #[test]
    fn extra_item_values_are_escaped_by_the_property_builder() {
        let extra = [ModuleRequestItem {
            key: "Title",
            value: "a<b>&c",
        }];
        let (_body, property) =
            build_module_request_body(&fields_with(COMMAND, GUID, &extra)).expect("body builds");
        let rendered = property
            .iter()
            .map(|unit| char::from_u32(u32::from(*unit)).unwrap_or('\u{fffd}'))
            .collect::<String>();
        assert!(
            rendered.contains("<Item Key=\"Title\" Type=\"String\">a&lt;b&gt;&amp;c</Item>"),
            "unexpected escaped value in {rendered}"
        );
    }

    #[test]
    fn extra_item_key_validation_rejects_bad_keys() {
        assert_eq!(validate_module_item_key(""), Err(ModuleItemError::EmptyKey));
        assert_eq!(
            validate_module_item_key("a<b"),
            Err(ModuleItemError::KeyContainsMarkup)
        );
        assert_eq!(
            validate_module_item_key("a>b"),
            Err(ModuleItemError::KeyContainsMarkup)
        );
        assert_eq!(
            validate_module_item_key("a;b"),
            Err(ModuleItemError::KeyContainsSeparator)
        );
        assert_eq!(
            validate_module_item_key("a\0b"),
            Err(ModuleItemError::KeyContainsNul)
        );
        assert_eq!(
            validate_module_item_key(&"k".repeat(MAX_MODULE_ITEM_KEY_BYTES + 1)),
            Err(ModuleItemError::KeyTooLong {
                len: MAX_MODULE_ITEM_KEY_BYTES + 1,
                max: MAX_MODULE_ITEM_KEY_BYTES,
            })
        );
        assert_eq!(validate_module_item_key("MsgID"), Ok(()));
    }

    #[test]
    fn extra_item_value_must_stay_bounded() {
        assert_eq!(validate_module_item_value("alice"), Ok(()));
        assert_eq!(
            validate_module_item_value(&"v".repeat(MAX_MODULE_ITEM_VALUE_BYTES + 1)),
            Err(ModuleItemError::ValueTooLong {
                len: MAX_MODULE_ITEM_VALUE_BYTES + 1,
                max: MAX_MODULE_ITEM_VALUE_BYTES,
            })
        );
    }

    #[test]
    fn too_many_extra_items_are_rejected_before_anything_is_built() {
        let owned: Vec<(String, String)> = (0..MAX_MODULE_REQUEST_ITEMS)
            .map(|index| (format!("Key{index}"), "value".to_owned()))
            .collect();
        let extra: Vec<ModuleRequestItem<'_>> = owned
            .iter()
            .map(|(key, value)| ModuleRequestItem {
                key: key.as_str(),
                value: value.as_str(),
            })
            .collect();

        assert_eq!(
            build_property_command_document_with(COMMAND, &extra),
            Err(ModuleRequestError::Item(ModuleItemError::TooManyItems {
                count: MAX_MODULE_REQUEST_ITEMS + 1,
                max: MAX_MODULE_REQUEST_ITEMS,
            })),
            "the Command item counts against the cap"
        );

        let fitting = &extra[..MAX_MODULE_REQUEST_ITEMS - 1];
        assert!(
            build_property_command_document_with(COMMAND, fitting).is_ok(),
            "the last fitting item still builds"
        );
    }

    #[test]
    fn reply_summary_honours_the_preview_bound() {
        let payload = format!(
            "<RTXCData><Item Key=\"Command\" Type=\"String\">GET_OFFMSG_TXT_EX3</Item>\
             <Item Key=\"Title\" Type=\"String\">{}</Item>TAILMARKER</RTXCData>",
            "x".repeat(100)
        );
        let units: Vec<u16> = payload.encode_utf16().collect();
        let bytes: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();

        let full = summarize_module_reply(&bytes, MODULE_REPLY_MAX_PREVIEW_BYTES);
        assert_eq!(full.plaintext_text, payload);
        assert_eq!(
            full.plaintext_hex.matches(' ').count(),
            bytes.len() - 1,
            "the hex dump covers the whole payload"
        );

        let short = summarize_module_reply(&bytes, MODULE_REPLY_MIN_PREVIEW_BYTES);
        assert_eq!(
            short.plaintext_hex.matches(' ').count(),
            MODULE_REPLY_MIN_PREVIEW_BYTES - 1,
            "the hex dump honours the requested bound"
        );
        assert!(
            !short.plaintext_text.contains("TAILMARKER"),
            "the short preview stops before the tail"
        );

        let default = summarize_module_reply(&bytes, MODULE_REPLY_PREVIEW_BYTES);
        assert_eq!(
            default.plaintext_hex.matches(' ').count(),
            bytes.len().min(MODULE_REPLY_PREVIEW_BYTES) - 1,
            "the default preview is capped at 512 bytes"
        );
        assert!(
            default.plaintext_text.contains("TAILMARKER"),
            "512 bytes already cover this payload"
        );
    }

    #[test]
    fn payload_search_covers_the_whole_payload() {
        let mut bytes = vec![0x41; 4096];
        let needle = "{PROBE-TOKEN}";
        bytes.extend(needle.encode_utf16().flat_map(|unit| unit.to_le_bytes()));
        assert!(payload_contains_text(&bytes, needle));
        assert!(!payload_contains_text(&bytes, "{OTHER-TOKEN}"));
    }
}
