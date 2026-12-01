//! The `GET_ORGFILE_INFOSVR_VISITINFO` exchange.
//!
//! The directory sync starts with one module message to
//! `Tencent.RTX.OrgStruct` on the ordinary chat connection: a request carrying
//! `Command` and `UserName`, and a reply naming the info server and the
//! user-list file. See `doc/info-server-8010.md`.
//!
//! The reply is the ordinary inbound `0x0c01` module envelope, read here by the
//! same [`crate::receive_chat::parse_inbound_chat_body`] that is live-verified
//! for chat. A captured native `GET_ORGFILE_INFOSVR_VISITINFO` reply confirms the
//! byte layout:
//!
//! - the decrypted `0x0c01` body is `u16 id | u32 0 | u16 0 | u32 a7 |
//!   u32 a6 | u8-counted module | u16-counted module | u8-counted GUID |
//!   u16-counted account | u8 recipient-byte count + bytes |
//!   u16-counted document`;
//! - every counted string is a byte count that includes the terminating
//!   UTF-16LE NUL, and the two module occurrences use different count widths —
//!   `u8` for the class, `u16` for the repeated type — exactly as chat does;
//! - the recipient byte is `0x01` for this reply, matching the captured frames;
//! - the document root is `RTXCData` with no attributes, and all twelve items
//!   are root-level siblings — `Result` is not a wrapper;
//! - `Type` is a name (`String`, `Long` or `Buffer`), never a numeric code;
//! - `ProtoVersion` is optional and read by nothing;
//! - `OrgVersion`, `UserListVersion` and `RootUserVersion` are `String` items
//!   kept as bounded opaque text; only `Result` and `InfoSvrPort` are numeric.
//!
//! Correlation is the module identity (name twice and GUID), the echoed
//! `Command` and `Result = 0`. Nothing is guessed: a reply that does not match
//! all three is refused rather than interpreted.

use std::fmt;
use std::net::Ipv4Addr;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use crate::receive_chat::parse_inbound_chat_body;

/// The document's root element name.
const ROOT_ELEMENT: &str = "RTXCData";

/// The only child element name the document may use.
const ITEM_ELEMENT: &str = "Item";

/// The request and reply `Command` this document carries.
pub const VISIT_INFO_COMMAND: &str = "GET_ORGFILE_INFOSVR_VISITINFO";

/// The request item naming the signed-in account.
pub const VISIT_INFO_USER_NAME_KEY: &str = "UserName";

/// The module class the request and reply belong to.
pub const VISIT_INFO_MODULE: &str = "Tencent.RTX.OrgStruct";

/// The compiled-in OrgStruct module GUID.
pub const ORG_STRUCT_MODULE_GUID: &str = "{6076B83A-D86C-48C0-BC14-ECC1BE42C812}";

/// Largest reply document this parser reads, in bytes.
pub const MAX_VISIT_INFO_DOCUMENT_BYTES: usize = 64 * 1024;

/// Largest number of items the document may carry.
pub const MAX_VISIT_INFO_ITEMS: usize = 32;

/// Largest accepted value of one field, in characters.
pub const MAX_VISIT_INFO_VALUE_CHARS: usize = 512;

/// The exact character count of `OrgVersion`.
pub const ORG_VERSION_CHARS: usize = 16;

/// Explicit reading bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisitInfoLimits {
    /// Largest accepted document in bytes.
    pub max_document_bytes: usize,
    /// Largest accepted number of items.
    pub max_items: usize,
    /// Largest accepted field value in characters.
    pub max_value_chars: usize,
}

impl Default for VisitInfoLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: MAX_VISIT_INFO_DOCUMENT_BYTES,
            max_items: MAX_VISIT_INFO_ITEMS,
            max_value_chars: MAX_VISIT_INFO_VALUE_CHARS,
        }
    }
}

/// The transfer parameters one reply supplies.
///
/// No field is a local path: the two directory names and the two file names are
/// request parameters of the info-server download, never joined with a
/// filesystem path.
#[derive(Clone, PartialEq, Eq)]
pub struct VisitInfo {
    /// Echoed `ProtoVersion`; empty when the item is absent or empty.
    pub proto_version: String,
    /// `OrgVersion`, kept as the hexadecimal text the server sent.
    pub org_version: String,
    /// `InfoSvrIP` exactly as sent; the download uses the configured host.
    pub info_svr_ip: Ipv4Addr,
    /// `InfoSvrPort`; the download accepts only the configured constant.
    pub info_svr_port: u16,
    /// `OrgFileDir` (org archive category).
    pub org_file_dir: String,
    /// `OrgFileName` (org archive identifier).
    pub org_file_name: String,
    /// `UserListFileDir` (user-list category).
    pub user_list_file_dir: String,
    /// `UserListFileName` (user-list identifier).
    pub user_list_file_name: String,
    /// `UserListVersion`, a bounded opaque token.
    pub user_list_version: String,
    /// `RootUserVersion`, a bounded opaque token.
    pub root_user_version: String,
}

impl fmt::Debug for VisitInfo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VisitInfo")
            .field("proto_version", &self.proto_version)
            .field("org_version", &self.org_version)
            .field("info_svr_ip", &self.info_svr_ip)
            .field("info_svr_port", &self.info_svr_port)
            .field("org_file_dir", &self.org_file_dir)
            .field("org_file_name", &self.org_file_name)
            .field("user_list_file_dir", &self.user_list_file_dir)
            .field("user_list_file_name", &self.user_list_file_name)
            .field("user_list_version", &self.user_list_version)
            .field("root_user_version", &self.root_user_version)
            .finish()
    }
}

impl VisitInfo {
    /// The category and identifier of the user-list download.
    pub fn user_list_target(&self) -> (&str, &str) {
        (&self.user_list_file_dir, &self.user_list_file_name)
    }
}

/// A correlated reply: its module identity, the account it names and the
/// metadata document.
#[derive(Clone, PartialEq, Eq)]
pub struct VisitInfoReply {
    /// Module name, observed twice in the body.
    pub module: String,
    /// Module GUID.
    pub guid: String,
    /// The account the body names.
    pub account: String,
    /// The `a7` value the body echoed.
    pub a7: u32,
    /// The `a6` Unix-seconds value.
    pub a6: u32,
    /// The parsed metadata.
    pub info: VisitInfo,
}

impl fmt::Debug for VisitInfoReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VisitInfoReply")
            .field("module", &self.module)
            .field("guid", &self.guid)
            .field("account_units", &self.account.chars().count())
            .field("a7", &self.a7)
            .field("a6", &self.a6)
            .field("info", &self.info)
            .finish()
    }
}

/// Why a `VISITINFO` exchange could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisitInfoError {
    /// A document or body exceeds the configured bound.
    TooLarge {
        /// Accepted bytes.
        max: usize,
    },
    /// The bytes are not the expected UTF-16LE shape.
    Encoding,
    /// A count or delimiter is truncated or inconsistent.
    Malformed,
    /// More items were seen than the bound allows.
    TooManyItems {
        /// Accepted items.
        max: usize,
    },
    /// A field occurs more than once.
    Duplicate(&'static str),
    /// A required field is absent.
    Missing(&'static str),
    /// The `Command` field does not name this exchange.
    WrongCommand,
    /// `Result` is present but not `0`.
    Refused,
    /// A field does not have the shape the transfer needs.
    InvalidValue(&'static str),
    /// The body belongs to another module.
    WrongModule,
    /// The body names a different module GUID.
    WrongModuleGuid,
    /// The document root is not the expected `RTXCData` element.
    UnexpectedRoot,
    /// The document carries an element or text the reply never uses.
    UnexpectedElement,
    /// An `Item` was nested inside another one.
    NestedItem,
    /// The document carries a DTD, which the reply never does.
    DtdForbidden,
}

impl fmt::Display for VisitInfoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { max } => write!(formatter, "visit-info payload exceeds {max} bytes"),
            Self::Encoding => formatter.write_str("visit-info payload is not UTF-16LE text"),
            Self::Malformed => formatter.write_str("visit-info payload is malformed"),
            Self::TooManyItems { max } => {
                write!(formatter, "visit-info payload has more than {max} items")
            }
            Self::Duplicate(field) => write!(formatter, "visit-info field {field} repeats"),
            Self::Missing(field) => write!(formatter, "visit-info field {field} is missing"),
            Self::WrongCommand => formatter.write_str("visit-info command does not match"),
            Self::Refused => formatter.write_str("visit-info reply reports a failure"),
            Self::InvalidValue(field) => write!(formatter, "visit-info field {field} is invalid"),
            Self::WrongModule => formatter.write_str("reply belongs to another module"),
            Self::WrongModuleGuid => formatter.write_str("reply names another module GUID"),
            Self::UnexpectedRoot => formatter.write_str("visit-info document root is not RTXCData"),
            Self::UnexpectedElement => {
                formatter.write_str("visit-info document has an unexpected element or text")
            }
            Self::NestedItem => formatter.write_str("visit-info document nests an item"),
            Self::DtdForbidden => formatter.write_str("visit-info document declares a DTD"),
        }
    }
}

impl std::error::Error for VisitInfoError {}

/// The twelve fields, in the order the checks need them.
const FIELDS: [&str; 12] = [
    "Command",
    "ProtoVersion",
    "Result",
    "OrgVersion",
    "InfoSvrIP",
    "InfoSvrPort",
    "OrgFileDir",
    "OrgFileName",
    "UserListFileDir",
    "UserListFileName",
    "UserListVersion",
    "RootUserVersion",
];

/// Parses the document of one `VISITINFO` reply with the default limits.
pub fn parse_visit_info(document: &[u8]) -> Result<VisitInfo, VisitInfoError> {
    parse_visit_info_with_limits(document, &VisitInfoLimits::default())
}

/// Parses the UTF-16LE document of one reply.
///
/// The document is the `<RTXCData>` payload alone: no BOM, no declaration, no
/// trailing NUL required.
pub fn parse_visit_info_with_limits(
    document: &[u8],
    limits: &VisitInfoLimits,
) -> Result<VisitInfo, VisitInfoError> {
    if document.len() > limits.max_document_bytes {
        return Err(VisitInfoError::TooLarge {
            max: limits.max_document_bytes,
        });
    }
    if !document.len().is_multiple_of(2) {
        return Err(VisitInfoError::Encoding);
    }
    let text = decode_utf16le(document)?;
    parse_visit_info_text(&text, limits)
}

/// Parses a whole decrypted `0x0c01` body, enforcing the module identity.
pub fn parse_visit_info_reply(body: &[u8]) -> Result<VisitInfoReply, VisitInfoError> {
    parse_visit_info_reply_with_limits(body, &VisitInfoLimits::default())
}

/// Parses a whole decrypted `0x0c01` body with explicit document limits.
pub fn parse_visit_info_reply_with_limits(
    body: &[u8],
    limits: &VisitInfoLimits,
) -> Result<VisitInfoReply, VisitInfoError> {
    // The generic module envelope is shared with chat, so it is parsed once
    // there instead of re-implementing four width-sensitive counted strings.
    let envelope = parse_inbound_chat_body(body).map_err(|_| VisitInfoError::Malformed)?;
    let module = decode_units(&envelope.class)?;
    let module_again = decode_units(&envelope.message_type)?;
    if module != VISIT_INFO_MODULE || module_again != VISIT_INFO_MODULE {
        return Err(VisitInfoError::WrongModule);
    }
    let guid = decode_units(&envelope.sender)?;
    if guid != ORG_STRUCT_MODULE_GUID {
        return Err(VisitInfoError::WrongModuleGuid);
    }
    let account = decode_units(&envelope.receivers)?;
    if envelope.recipient_bytes != [0x01] {
        return Err(VisitInfoError::Malformed);
    }
    let document: Vec<u8> = envelope
        .property
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let info = parse_visit_info_with_limits(&document, limits)?;
    Ok(VisitInfoReply {
        module,
        guid,
        account,
        a7: envelope.a7,
        a6: envelope.a6,
        info,
    })
}

/// Decodes the code units a counted field held into a Rust string.
fn decode_units(units: &[u16]) -> Result<String, VisitInfoError> {
    String::from_utf16(units).map_err(|_| VisitInfoError::Encoding)
}

/// Decodes UTF-16LE bytes, rejecting an odd/incomplete trailing code unit.
fn decode_utf16le(bytes: &[u8]) -> Result<String, VisitInfoError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(VisitInfoError::Encoding);
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes(*pair));
    }
    String::from_utf16(&units).map_err(|_| VisitInfoError::Encoding)
}

/// Parses the decoded document text.
///
/// The document is read as XML, not as text: the root must be `RTXCData` with
/// no attributes, every child must be a flat `Item` carrying `Key` and `Type`,
/// a DTD is refused, entities are decoded, and each known field must use the
/// type the reply documents (`Long` for `Result`/`InfoSvrPort`, `String`
/// otherwise). Nothing is matched by substring search.
fn parse_visit_info_text(
    text: &str,
    limits: &VisitInfoLimits,
) -> Result<VisitInfo, VisitInfoError> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    reader.config_mut().trim_text_start = false;
    reader.config_mut().trim_text_end = false;
    reader.config_mut().check_comments = false;

    let mut values: [Option<String>; 12] = Default::default();
    let mut items = 0_usize;
    let mut depth = 0_usize;
    let mut root_closed = false;
    let mut current: Option<(Option<usize>, String)> = None;

    loop {
        match reader.read_event() {
            Err(_) => return Err(VisitInfoError::Malformed),
            Ok(Event::Eof) => break,
            Ok(Event::Decl(_)) | Ok(Event::PI(_)) | Ok(Event::Comment(_)) => {}
            Ok(Event::DocType(_)) => return Err(VisitInfoError::DtdForbidden),
            Ok(Event::Start(start)) => match depth {
                0 => {
                    if root_closed {
                        return Err(VisitInfoError::UnexpectedRoot);
                    }
                    open_root(&start)?;
                    depth = 1;
                }
                1 => {
                    let field = open_item(&start)?;
                    items += 1;
                    if items > limits.max_items {
                        return Err(VisitInfoError::TooManyItems {
                            max: limits.max_items,
                        });
                    }
                    current = Some((field, String::new()));
                    depth = 2;
                }
                _ => return Err(VisitInfoError::NestedItem),
            },
            Ok(Event::Empty(start)) => match depth {
                0 => {
                    if root_closed {
                        return Err(VisitInfoError::UnexpectedRoot);
                    }
                    open_root(&start)?;
                    root_closed = true;
                }
                1 => {
                    let field = open_item(&start)?;
                    items += 1;
                    if items > limits.max_items {
                        return Err(VisitInfoError::TooManyItems {
                            max: limits.max_items,
                        });
                    }
                    record_item(&mut values, field, String::new())?;
                }
                _ => return Err(VisitInfoError::NestedItem),
            },
            Ok(Event::End(_)) => match depth {
                2 => {
                    let Some((field, value)) = current.take() else {
                        return Err(VisitInfoError::Malformed);
                    };
                    record_item(&mut values, field, value)?;
                    depth = 1;
                }
                1 => {
                    root_closed = true;
                    depth = 0;
                }
                _ => return Err(VisitInfoError::Malformed),
            },
            Ok(Event::Text(text)) => {
                append_text(&mut current, text.as_ref(), depth, limits)?;
            }
            Ok(Event::GeneralRef(reference)) => {
                let raw = crate::xml_reference::reference_raw(reference.as_ref());
                let value = crate::xml_reference::decode(&raw).ok_or(VisitInfoError::Malformed)?;
                append_text(&mut current, &value, depth, limits)?;
            }
            Ok(Event::CData(data)) => {
                append_text(&mut current, data.as_ref(), depth, limits)?;
            }
        }
    }

    if depth != 0 || !root_closed || current.is_some() {
        return Err(VisitInfoError::Malformed);
    }

    let command = take_field(&mut values, 0)?;
    if command != VISIT_INFO_COMMAND {
        return Err(VisitInfoError::WrongCommand);
    }
    let proto_version = values[1].take().unwrap_or_default();
    if proto_version.chars().count() > limits.max_value_chars {
        return Err(VisitInfoError::InvalidValue("ProtoVersion"));
    }
    let result = take_field(&mut values, 2)?;
    match result.parse::<i64>() {
        Ok(0) => {}
        Ok(_) => return Err(VisitInfoError::Refused),
        Err(_) => return Err(VisitInfoError::InvalidValue("Result")),
    }
    let org_version = take_field(&mut values, 3)?;
    if org_version.chars().count() != ORG_VERSION_CHARS
        || !org_version
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(VisitInfoError::InvalidValue("OrgVersion"));
    }
    let info_svr_ip = take_field(&mut values, 4)?;
    let info_svr_ip: Ipv4Addr = info_svr_ip
        .parse()
        .map_err(|_| VisitInfoError::InvalidValue("InfoSvrIP"))?;
    let info_svr_port = take_field(&mut values, 5)?;
    let info_svr_port: u16 = info_svr_port
        .parse()
        .map_err(|_| VisitInfoError::InvalidValue("InfoSvrPort"))?;
    let org_file_dir = bounded_text(take_field(&mut values, 6)?, "OrgFileDir")?;
    let org_file_name = bounded_text(take_field(&mut values, 7)?, "OrgFileName")?;
    let user_list_file_dir = bounded_text(take_field(&mut values, 8)?, "UserListFileDir")?;
    let user_list_file_name = bounded_text(take_field(&mut values, 9)?, "UserListFileName")?;

    Ok(VisitInfo {
        proto_version,
        org_version,
        info_svr_ip,
        info_svr_port,
        org_file_dir,
        org_file_name,
        user_list_file_dir,
        user_list_file_name,
        user_list_version: bounded_text(take_field(&mut values, 10)?, "UserListVersion")?,
        root_user_version: bounded_text(take_field(&mut values, 11)?, "RootUserVersion")?,
    })
}

/// Accepts the root element only: exact name, no attributes.
fn open_root(start: &BytesStart<'_>) -> Result<(), VisitInfoError> {
    if start.name().as_ref() != ROOT_ELEMENT {
        return Err(VisitInfoError::UnexpectedRoot);
    }
    if start.attributes().next().is_some() {
        return Err(VisitInfoError::InvalidValue("RTXCData"));
    }
    Ok(())
}

/// Reads one `Item`'s `Key`/`Type` attributes.
///
/// `Key` and `Type` are the only attributes the native writer emits; anything
/// else, a duplicate, or a type outside the documented string names is refused.
/// The returned field index is `None` for a key this parser does not read, so
/// an added item stays forward-compatible instead of failing the reply.
fn open_item(start: &BytesStart<'_>) -> Result<Option<usize>, VisitInfoError> {
    if start.name().as_ref() != ITEM_ELEMENT {
        return Err(VisitInfoError::UnexpectedElement);
    }
    let mut key: Option<String> = None;
    let mut kind: Option<String> = None;
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|_| VisitInfoError::Malformed)?;
        let name = attribute.key.as_ref();
        let value = crate::xml_reference::decode(attribute.value.as_ref())
            .ok_or(VisitInfoError::Malformed)?;
        match name {
            "Key" if key.is_none() => key = Some(value),
            "Type" if kind.is_none() => kind = Some(value),
            _ => return Err(VisitInfoError::Malformed),
        }
    }
    let key = key.ok_or(VisitInfoError::Malformed)?;
    let kind = kind.ok_or(VisitInfoError::Malformed)?;
    match kind.as_str() {
        "String" | "Long" => {}
        _ => return Err(VisitInfoError::InvalidValue("Type")),
    }
    let Some(field) = field_index(&key) else {
        return Ok(None);
    };
    if kind != field_kind(field).as_str() {
        return Err(VisitInfoError::InvalidValue(FIELDS[field]));
    }
    Ok(Some(field))
}

/// Accepts only whitespace between items and records an item's text.
fn append_text(
    current: &mut Option<(Option<usize>, String)>,
    value: &str,
    depth: usize,
    limits: &VisitInfoLimits,
) -> Result<(), VisitInfoError> {
    match (depth, current.as_mut()) {
        (2, Some((_, text))) => {
            text.push_str(value);
            if text.chars().count() > limits.max_value_chars {
                return Err(VisitInfoError::InvalidValue("value"));
            }
            Ok(())
        }
        _ if value.trim().is_empty() => Ok(()),
        _ => Err(VisitInfoError::UnexpectedElement),
    }
}

/// Stores one finished item, refusing a second copy of a field this reads.
fn record_item(
    values: &mut [Option<String>; 12],
    field: Option<usize>,
    value: String,
) -> Result<(), VisitInfoError> {
    let Some(field) = field else {
        return Ok(());
    };
    if values[field].is_some() {
        return Err(VisitInfoError::Duplicate(FIELDS[field]));
    }
    values[field] = Some(value);
    Ok(())
}

/// The type a field's `Type` attribute must carry.
fn field_kind(index: usize) -> ItemKind {
    match FIELDS[index] {
        "Result" | "InfoSvrPort" => ItemKind::Long,
        _ => ItemKind::String,
    }
}

/// The documented `Type` names this exchange uses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ItemKind {
    String,
    Long,
}

impl ItemKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Long => "Long",
        }
    }
}

/// Removes one required field, reporting the literal name when it is absent.
fn take_field(values: &mut [Option<String>; 12], index: usize) -> Result<String, VisitInfoError> {
    values[index]
        .take()
        .ok_or(VisitInfoError::Missing(FIELDS[index]))
}

/// The index of one exact field literal.
fn field_index(name: &str) -> Option<usize> {
    FIELDS.iter().position(|field| *field == name)
}

/// Reads one `Name="value"` attribute from a tag's inner text.
/// Accepts non-empty, bounded, printable text.
fn bounded_text(value: String, field: &'static str) -> Result<String, VisitInfoError> {
    if value.is_empty()
        || value.chars().count() > MAX_VISIT_INFO_VALUE_CHARS
        || value.chars().any(char::is_control)
    {
        return Err(VisitInfoError::InvalidValue(field));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "alice";

    fn units(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn document(proto_version: &str) -> String {
        [
            "<RTXCData>".to_string(),
            item("Command", "String", "GET_ORGFILE_INFOSVR_VISITINFO"),
            item("ProtoVersion", "String", proto_version),
            item("Result", "Long", "0"),
            item("OrgVersion", "String", "0000000000000001"),
            item("InfoSvrIP", "String", "192.0.2.10"),
            item("InfoSvrPort", "Long", "8010"),
            item("OrgFileDir", "String", "OrgFiles"),
            item("OrgFileName", "String", "Orgstruct_1.zip"),
            item("UserListFileDir", "String", "OrgFiles"),
            item("UserListFileName", "String", "UserList_1.zip"),
            item("UserListVersion", "String", "1"),
            item("RootUserVersion", "String", "1"),
            "</RTXCData>".to_string(),
        ]
        .concat()
    }

    fn item(key: &str, kind: &str, value: &str) -> String {
        format!("<Item Key=\"{key}\" Type=\"{kind}\">{value}</Item>")
    }

    /// Appends one `u8`-counted UTF-16LE string including its NUL terminator.
    fn push_u8_counted(body: &mut Vec<u8>, text: &str) {
        let bytes = units(text);
        body.push(u8::try_from(bytes.len() + 2).expect("fits"));
        body.extend_from_slice(&bytes);
        body.extend_from_slice(&[0, 0]);
    }

    /// Appends one `u16` big-endian counted UTF-16LE string including its NUL.
    fn push_u16_counted(body: &mut Vec<u8>, text: &str) {
        let bytes = units(text);
        let count = u16::try_from(bytes.len() + 2).expect("fits");
        body.extend_from_slice(&count.to_be_bytes());
        body.extend_from_slice(&bytes);
        body.extend_from_slice(&[0, 0]);
    }

    /// The whole `0x0c01` body around one document in the captured native
    /// module envelope: `a7`/`a6`, `u8` class count, `u16` type count, `u8`
    /// GUID count, `u16` account count, one recipient byte and the counted
    /// document. Built here directly, never through a request builder or the
    /// inbound chat parser.
    fn reply_body(document: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1234_u16.to_be_bytes());
        body.extend_from_slice(&[0; 4]);
        body.extend_from_slice(&[0; 2]);
        body.extend_from_slice(&1_u32.to_be_bytes());
        body.extend_from_slice(&1_700_000_000_u32.to_be_bytes());
        push_u8_counted(&mut body, VISIT_INFO_MODULE);
        push_u16_counted(&mut body, VISIT_INFO_MODULE);
        push_u8_counted(&mut body, ORG_STRUCT_MODULE_GUID);
        push_u16_counted(&mut body, ACCOUNT);
        body.extend_from_slice(&[0x01, 0x01]);
        let bytes = units(document);
        let count = u16::try_from(bytes.len() + 2).expect("fits");
        body.extend_from_slice(&count.to_be_bytes());
        body.extend_from_slice(&bytes);
        body.extend_from_slice(&[0, 0]);
        body
    }

    /// The shape the first implementation assumed: all four strings counted
    /// with a `u8`. Kept only as a fixture this parser must reject.
    fn earlier_single_u8_reply_body(document: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1234_u16.to_be_bytes());
        body.extend_from_slice(&[0; 4]);
        body.extend_from_slice(&[0; 2]);
        body.extend_from_slice(&1_u32.to_be_bytes());
        body.extend_from_slice(&1_700_000_000_u32.to_be_bytes());
        for text in [
            VISIT_INFO_MODULE,
            VISIT_INFO_MODULE,
            ORG_STRUCT_MODULE_GUID,
            ACCOUNT,
        ] {
            push_u8_counted(&mut body, text);
        }
        body.extend_from_slice(&[0x01, 0x01]);
        let bytes = units(document);
        let count = u16::try_from(bytes.len() + 2).expect("fits");
        body.extend_from_slice(&count.to_be_bytes());
        body.extend_from_slice(&bytes);
        body.extend_from_slice(&[0, 0]);
        body
    }

    #[test]
    fn parses_the_document_exactly() {
        let info = parse_visit_info(&units(&document(""))).expect("document");
        assert_eq!(info.org_version, "0000000000000001");
        assert_eq!(info.info_svr_ip, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(info.info_svr_port, 8010);
        assert_eq!(info.user_list_target(), ("OrgFiles", "UserList_1.zip"));
        assert_eq!(info.proto_version, "");
        assert_eq!(info.user_list_version, "1");
        assert_eq!(info.root_user_version, "1");
    }

    #[test]
    fn parses_the_whole_reply_body() {
        let reply = parse_visit_info_reply(&reply_body(&document(""))).expect("reply");
        assert_eq!(reply.module, VISIT_INFO_MODULE);
        assert_eq!(reply.guid, ORG_STRUCT_MODULE_GUID);
        assert_eq!(reply.account, ACCOUNT);
        assert_eq!(reply.a7, 1);
        assert_eq!(reply.a6, 1_700_000_000);
        assert_eq!(reply.info.user_list_file_name, "UserList_1.zip");
    }

    #[test]
    fn refuses_the_earlier_single_u8_count_layout() {
        // The repeated module and the account are `u16`-counted in the captured
        // reply; reading every field with a `u8` must not parse.
        assert_eq!(
            parse_visit_info_reply(&earlier_single_u8_reply_body(&document(""))),
            Err(VisitInfoError::Malformed)
        );
    }

    #[test]
    fn refuses_a_recipient_byte_other_than_one() {
        let mut body = reply_body(&document(""));
        let recipient = body.len() - units(&document("")).len() - 5;
        assert_eq!(body[recipient], 0x01);
        body[recipient] = 0xf8;
        assert_eq!(
            parse_visit_info_reply(&body),
            Err(VisitInfoError::Malformed)
        );
    }

    #[test]
    fn proto_version_is_optional() {
        let without = document("").replace(&item("ProtoVersion", "String", ""), "");
        let info = parse_visit_info(&units(&without)).expect("document");
        assert_eq!(info.proto_version, "");
    }

    #[test]
    fn refuses_another_module_or_guid() {
        let body = reply_body(&document("")).clone();
        // Replace the GUID text with another equal-length braced token.
        let replacement = "{6076B83A-D86C-48C0-BC14-ECC1BE42C813}";
        let mut mutated = body.clone();
        let needle = units(ORG_STRUCT_MODULE_GUID);
        let replacement = units(replacement);
        let position = mutated
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("guid present");
        mutated[position..position + needle.len()].copy_from_slice(&replacement);
        assert_eq!(
            parse_visit_info_reply(&mutated),
            Err(VisitInfoError::WrongModuleGuid)
        );

        let other_module = reply_body(&document("")).clone();
        let mut mutated = other_module;
        let needle = units(VISIT_INFO_MODULE);
        let replacement = units("Tencent.RTX.OtherModX");
        let position = mutated
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("module present");
        mutated[position..position + needle.len()].copy_from_slice(&replacement);
        assert!(matches!(
            parse_visit_info_reply(&mutated),
            Err(VisitInfoError::WrongModule | VisitInfoError::Malformed)
        ));
    }

    #[test]
    fn refuses_a_failed_result() {
        let failed =
            document("").replace(&item("Result", "Long", "0"), &item("Result", "Long", "1"));
        assert_eq!(
            parse_visit_info(&units(&failed)),
            Err(VisitInfoError::Refused)
        );
    }

    #[test]
    fn refuses_a_wrong_command() {
        let wrong = document("").replace(
            &item("Command", "String", VISIT_INFO_COMMAND),
            &item("Command", "String", "GET_DEPT_VER"),
        );
        assert_eq!(
            parse_visit_info(&units(&wrong)),
            Err(VisitInfoError::WrongCommand)
        );
    }

    #[test]
    fn refuses_a_missing_field() {
        let missing = document("").replace(&item("InfoSvrPort", "Long", "8010"), "");
        assert_eq!(
            parse_visit_info(&units(&missing)),
            Err(VisitInfoError::Missing("InfoSvrPort"))
        );
    }

    #[test]
    fn refuses_a_duplicate_field() {
        let duplicated = document("").replace(
            &item("OrgFileDir", "String", "OrgFiles"),
            &(item("OrgFileDir", "String", "OrgFiles") + &item("OrgFileDir", "String", "Other")),
        );
        assert_eq!(
            parse_visit_info(&units(&duplicated)),
            Err(VisitInfoError::Duplicate("OrgFileDir"))
        );
    }

    #[test]
    fn refuses_invalid_shapes() {
        let short_version = document("").replace("0000000000000001", "0001");
        assert_eq!(
            parse_visit_info(&units(&short_version)),
            Err(VisitInfoError::InvalidValue("OrgVersion"))
        );
        let bad_port = document("").replace(">8010<", ">70000<");
        assert_eq!(
            parse_visit_info(&units(&bad_port)),
            Err(VisitInfoError::InvalidValue("InfoSvrPort"))
        );
        let bad_ip = document("").replace("192.0.2.10", "192.0.2");
        assert_eq!(
            parse_visit_info(&units(&bad_ip)),
            Err(VisitInfoError::InvalidValue("InfoSvrIP"))
        );
        let empty_name = document("").replace(">UserList_1.zip<", "><");
        assert_eq!(
            parse_visit_info(&units(&empty_name)),
            Err(VisitInfoError::InvalidValue("UserListFileName"))
        );
        assert_eq!(parse_visit_info(&[0x41]), Err(VisitInfoError::Encoding));
        assert_eq!(
            parse_visit_info(&units(&document(""))[..2]),
            Err(VisitInfoError::Malformed)
        );
    }

    #[test]
    fn bounds_the_document_and_items() {
        let bytes = units(&document(""));
        let small = VisitInfoLimits {
            max_document_bytes: 8,
            ..VisitInfoLimits::default()
        };
        assert_eq!(
            parse_visit_info_with_limits(&bytes, &small),
            Err(VisitInfoError::TooLarge { max: 8 })
        );
        let few = VisitInfoLimits {
            max_items: 2,
            ..VisitInfoLimits::default()
        };
        assert_eq!(
            parse_visit_info_with_limits(&bytes, &few),
            Err(VisitInfoError::TooManyItems { max: 2 })
        );
        let truncated = &reply_body(&document(""))[..20];
        assert_eq!(
            parse_visit_info_reply(truncated),
            Err(VisitInfoError::Malformed)
        );
    }

    #[test]
    fn decodes_entities_in_a_value() {
        let encoded = document("").replace(">OrgFiles<", ">Org&amp;Files&lt;1<");
        let info = parse_visit_info(&units(&encoded)).expect("document");
        assert_eq!(info.org_file_dir, "Org&Files<1");
    }

    #[test]
    fn refuses_a_field_with_the_wrong_type() {
        let wrong = document("").replace(
            &item("InfoSvrPort", "Long", "8010"),
            &item("InfoSvrPort", "String", "8010"),
        );
        assert_eq!(
            parse_visit_info(&units(&wrong)),
            Err(VisitInfoError::InvalidValue("InfoSvrPort"))
        );
        let numeric_string = document("").replace(
            &item("InfoSvrIP", "String", "192.0.2.10"),
            &item("InfoSvrIP", "Long", "192"),
        );
        assert_eq!(
            parse_visit_info(&units(&numeric_string)),
            Err(VisitInfoError::InvalidValue("InfoSvrIP"))
        );
        let buffer = document("").replace(
            &item("OrgFileName", "String", "Orgstruct_1.zip"),
            &item("OrgFileName", "Buffer", "Orgstruct_1.zip"),
        );
        assert_eq!(
            parse_visit_info(&units(&buffer)),
            Err(VisitInfoError::InvalidValue("Type"))
        );
    }

    #[test]
    fn refuses_structure_the_reply_never_uses() {
        let nested = document("").replace(
            &item("InfoSvrPort", "Long", "8010"),
            &format!(
                "<Item Key=\"InfoSvrPort\" Type=\"Long\">8010{}</Item>",
                item("Result", "Long", "0")
            ),
        );
        assert_eq!(
            parse_visit_info(&units(&nested)),
            Err(VisitInfoError::NestedItem)
        );

        let dtd = format!(
            "<!DOCTYPE RTXCData [<!ENTITY x \"y\">]>{}(&x;)",
            document(""),
        );
        assert_eq!(
            parse_visit_info(&units(&dtd)),
            Err(VisitInfoError::DtdForbidden)
        );

        let wrong_root = document("").replace("RTXCData", "OtherData");
        assert_eq!(
            parse_visit_info(&units(&wrong_root)),
            Err(VisitInfoError::UnexpectedRoot)
        );

        let text_between = document("").replace("<RTXCData>", "<RTXCData>stray");
        assert_eq!(
            parse_visit_info(&units(&text_between)),
            Err(VisitInfoError::UnexpectedElement)
        );

        let wrapped = document("").replace("</RTXCData>", "</RTXCData><RTXCData></RTXCData>");
        assert!(matches!(
            parse_visit_info(&units(&wrapped)),
            Err(VisitInfoError::UnexpectedRoot | VisitInfoError::Malformed)
        ));
    }

    #[test]
    fn the_counted_document_needs_its_terminating_nul() {
        let body = reply_body(&document(""));
        // The counted body always ends with the document's U+0000: replace it
        // with a non-zero unit and the reply must be refused.
        let mut missing = body.clone();
        let last = missing.len() - 2;
        missing[last] = b' ';
        assert_eq!(
            parse_visit_info_reply(&missing),
            Err(VisitInfoError::Malformed)
        );
        // A NUL inside the document is not the terminator either.
        let embedded = reply_body(&format!("{}\u{0}x", document("")));
        assert_eq!(
            parse_visit_info_reply(&embedded),
            Err(VisitInfoError::Malformed)
        );
    }
}
