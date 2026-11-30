//! Bounded parsing of the `UserList` address-book document.
//!
//! The 8010 info server answers `GET_ORGFILE_INFOSVR_VISITINFO` with a
//! `UserList_0.zip` download. The name is
//! nominal: the file is an XML document, delivered either raw or inside the
//! custom `BQQZIP` zlib container. Its content is an organisation snapshot, not
//! a live query result:
//!
//! ```text
//! <UserList ProVer="…" DeptVer="…">
//!   <Dept id="…" Ver="…">
//!     <Member UIN="…" NICK="…" NAME="…" GENDER="…"/>
//!   </Dept>
//! </UserList>
//! ```
//!
//! Only what was observed is interpreted: the root `UserList` attributes
//! `ProVer`/`DeptVer`, each child `Dept`'s `id`/`Ver`, and each member element's
//! `UIN` (stable account), `NICK` (the addressable account) and `NAME`
//! (display name, original casing preserved), `GENDER`. The member element's
//! own tag name is not constrained, attribute order is irrelevant, and one UIN
//! may appear in several departments. A department name, parent relation or a
//! group/member grouping is **not** part of this document and is never
//! invented here.
//!
//! # Bounds and refusal
//!
//! Parsing is deliberately strict and bounded: document size, event count,
//! nesting depth, attribute count, member/department counts and text lengths
//! all have hard caps, and a document is either accepted whole or rejected with
//! a typed error. DTDs, entity declarations and unknown entities are refused;
//! only UTF-8, UTF-16LE or UTF-16BE with an optional BOM are decoded, and any
//! other declared encoding is an explicit error rather than a guess. Malformed
//! text never yields a partially filled snapshot.
//!
//! # Containers
//!
//! The bytes the
//! client downloads are either the XML document itself or a **BQQZIP** stream —
//! the magic `BQQZIP`, then a repeated `[u32 LE compressed block length | zlib
//! block]` sequence, one block per megabyte of input. The declared length is the
//! compressed size of that block, and the native client decompresses block by
//! block; it is not a single zlib stream and it is not a PKZIP archive. There are
//! no ZIP entries, no central directory and no CRC table.
//!
//! [`decode_bqqzip`] implements that evidenced container with bounded block
//! counts, block lengths and total inflated size, and
//! [`parse_user_list_payload`] accepts either a BQQZIP stream or raw XML. A
//! PKZIP signature is refused explicitly instead of being guessed at, because
//! no evidence shows the user-list download uses one.

use core::fmt;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

/// Largest XML document accepted by [`parse_user_list`].
pub const MAX_DIRECTORY_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;

/// Largest BQQZIP container accepted by [`decode_bqqzip`].
pub const MAX_BQQZIP_CONTAINER_BYTES: usize = 32 * 1024 * 1024;

/// Largest compressed length one BQQZIP block may declare.
pub const MAX_BQQZIP_BLOCK_BYTES: usize = 4 * 1024 * 1024;

/// Largest number of BQQZIP blocks accepted.
pub const MAX_BQQZIP_BLOCKS: usize = 4096;

/// Largest inflated output accepted from one BQQZIP container.
pub const MAX_BQQZIP_OUTPUT_BYTES: usize = MAX_DIRECTORY_DOCUMENT_BYTES;

/// Largest number of members one snapshot may carry.
pub const MAX_DIRECTORY_MEMBERS: usize = 50_000;

/// Largest number of departments one snapshot may carry.
pub const MAX_DIRECTORY_DEPARTMENTS: usize = 5_000;

/// Largest number of XML events processed for one document.
pub const MAX_DIRECTORY_EVENTS: usize = 2_000_000;

/// Deepest nesting accepted: `UserList` > `Dept` > member.
pub const MAX_DIRECTORY_DEPTH: usize = 3;

/// Largest number of attributes accepted on one element.
pub const MAX_DIRECTORY_ATTRIBUTES: usize = 16;

/// Largest length of a display/name attribute, in UTF-16 code units.
pub const MAX_DIRECTORY_TEXT_UNITS: usize = 512;

/// Largest length of a version attribute, in UTF-16 code units.
pub const MAX_DIRECTORY_VERSION_UNITS: usize = 64;

/// Largest length of a `NICK` account, in UTF-16 code units.
pub const MAX_DIRECTORY_ACCOUNT_UNITS: usize = 64;

/// Hard bounds for one parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryLimits {
    /// Largest accepted document size in bytes.
    pub max_document_bytes: usize,
    /// Largest accepted event count.
    pub max_events: usize,
    /// Deepest accepted nesting.
    pub max_depth: usize,
    /// Largest accepted attribute count per element.
    pub max_attributes: usize,
    /// Largest accepted member count.
    pub max_members: usize,
    /// Largest accepted department count.
    pub max_departments: usize,
    /// Largest accepted text/name length in UTF-16 code units.
    pub max_text_units: usize,
    /// Largest accepted version length in UTF-16 code units.
    pub max_version_units: usize,
    /// Largest accepted `NICK` length in UTF-16 code units.
    pub max_account_units: usize,
}

impl Default for DirectoryLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: MAX_DIRECTORY_DOCUMENT_BYTES,
            max_events: MAX_DIRECTORY_EVENTS,
            max_depth: MAX_DIRECTORY_DEPTH,
            max_attributes: MAX_DIRECTORY_ATTRIBUTES,
            max_members: MAX_DIRECTORY_MEMBERS,
            max_departments: MAX_DIRECTORY_DEPARTMENTS,
            max_text_units: MAX_DIRECTORY_TEXT_UNITS,
            max_version_units: MAX_DIRECTORY_VERSION_UNITS,
            max_account_units: MAX_DIRECTORY_ACCOUNT_UNITS,
        }
    }
}

/// Why a `UserList` document was rejected.
///
/// Variants carry only structural facts (limits, counts, static field names),
/// never account names, display names or raw document text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryError {
    /// The document is empty or structurally malformed.
    MalformedXml,
    /// The bytes or the XML are not in an accepted Unicode/XML shape.
    InvalidText,
    /// The document declared an encoding this parser cannot decode.
    UnsupportedEncoding,
    /// A DTD/`DOCTYPE` declaration was present.
    DtdForbidden,
    /// The document is larger than the configured bound.
    DocumentTooLarge {
        /// Configured bound.
        max: usize,
        /// Observed length.
        actual: usize,
    },
    /// More XML events than the configured bound.
    TooManyEvents {
        /// Configured bound.
        max: usize,
    },
    /// Nesting is deeper than the configured bound.
    DepthExceeded {
        /// Configured bound.
        max: usize,
    },
    /// One element had more attributes than the configured bound.
    TooManyAttributes {
        /// Configured bound.
        max: usize,
    },
    /// More members than the configured bound.
    TooManyMembers {
        /// Configured bound.
        max: usize,
    },
    /// More departments than the configured bound.
    TooManyDepartments {
        /// Configured bound.
        max: usize,
    },
    /// An attribute value exceeds the configured bound.
    TextTooLong {
        /// Static field name.
        field: &'static str,
        /// Configured bound in UTF-16 code units.
        max: usize,
        /// Observed length in UTF-16 code units.
        actual: usize,
    },
    /// The root element is not `UserList`.
    UnexpectedRoot,
    /// An element does not belong at this position.
    UnexpectedElement,
    /// A required attribute is absent.
    MissingAttribute {
        /// Static element role.
        element: &'static str,
        /// Static attribute name.
        name: &'static str,
    },
    /// An attribute appears twice on one element.
    DuplicateAttribute {
        /// Static attribute name.
        name: &'static str,
    },
    /// A `UIN` is not a canonical non-zero decimal.
    InvalidUin,
    /// A `NICK` is empty, unsafe or too long to use as an address.
    InvalidNick,
    /// A display name or gender carries a control character.
    InvalidDisplayText,
    /// A version attribute is empty, too long or carries a control character.
    InvalidVersion,
    /// The same department id appears twice.
    DuplicateDepartment,
    /// One UIN carries conflicting member attributes.
    IdentityConflict,
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedXml => formatter.write_str("directory XML is malformed"),
            Self::InvalidText => formatter.write_str("directory text is not valid XML text"),
            Self::UnsupportedEncoding => {
                formatter.write_str("directory XML declares an unsupported encoding")
            }
            Self::DtdForbidden => formatter.write_str("directory XML carries a DTD"),
            Self::DocumentTooLarge { max, actual } => write!(
                formatter,
                "directory document is {actual} bytes, maximum {max}"
            ),
            Self::TooManyEvents { max } => {
                write!(formatter, "directory XML exceeds {max} events")
            }
            Self::DepthExceeded { max } => {
                write!(formatter, "directory XML nests deeper than {max}")
            }
            Self::TooManyAttributes { max } => {
                write!(
                    formatter,
                    "directory element has more than {max} attributes"
                )
            }
            Self::TooManyMembers { max } => {
                write!(formatter, "directory snapshot has more than {max} members")
            }
            Self::TooManyDepartments { max } => {
                write!(
                    formatter,
                    "directory snapshot has more than {max} departments"
                )
            }
            Self::TextTooLong { field, max, actual } => write!(
                formatter,
                "directory {field} is {actual} units, maximum {max}"
            ),
            Self::UnexpectedRoot => formatter.write_str("directory root is not UserList"),
            Self::UnexpectedElement => formatter.write_str("unexpected directory element"),
            Self::MissingAttribute { element, name } => {
                write!(formatter, "directory {element} lacks {name}")
            }
            Self::DuplicateAttribute { name } => {
                write!(formatter, "directory attribute {name} appears twice")
            }
            Self::InvalidUin => formatter.write_str("directory UIN is not a canonical decimal"),
            Self::InvalidNick => formatter.write_str("directory NICK is unsafe as an address"),
            Self::InvalidDisplayText => {
                formatter.write_str("directory display text carries a control character")
            }
            Self::InvalidVersion => formatter.write_str("directory version is malformed"),
            Self::DuplicateDepartment => formatter.write_str("directory department repeats an id"),
            Self::IdentityConflict => {
                formatter.write_str("directory member attributes conflict for one UIN")
            }
        }
    }
}

impl std::error::Error for DirectoryError {}

/// Magic prefix of the evidenced BQQZIP container.
pub const BQQZIP_MAGIC: &[u8] = b"BQQZIP";

/// Hard bounds for one BQQZIP decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BqqzipLimits {
    /// Largest accepted container size in bytes.
    pub max_container_bytes: usize,
    /// Largest compressed block length one block header may declare.
    pub max_block_bytes: usize,
    /// Largest accepted block count.
    pub max_blocks: usize,
    /// Largest inflated output accepted across all blocks.
    pub max_output_bytes: usize,
}

impl Default for BqqzipLimits {
    fn default() -> Self {
        Self {
            max_container_bytes: MAX_BQQZIP_CONTAINER_BYTES,
            max_block_bytes: MAX_BQQZIP_BLOCK_BYTES,
            max_blocks: MAX_BQQZIP_BLOCKS,
            max_output_bytes: MAX_BQQZIP_OUTPUT_BYTES,
        }
    }
}

/// Why a BQQZIP stream was rejected.
///
/// Variants carry only structural facts (sizes, counts, block ordinals), never
/// payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BqqzipError {
    /// The container is larger than the configured bound.
    ContainerTooLarge {
        /// Configured bound.
        max: usize,
        /// Observed length.
        actual: usize,
    },
    /// The bytes do not start with the `BQQZIP` magic.
    MissingMagic,
    /// A block header is incomplete: fewer than four length bytes remain.
    TruncatedBlockHeader {
        /// Bytes left in the container.
        remaining: usize,
    },
    /// A block header declares a zero-length compressed block.
    EmptyBlock,
    /// A block declares a compressed length above the configured bound.
    BlockTooLarge {
        /// Configured bound.
        max: usize,
        /// Declared compressed length.
        actual: usize,
    },
    /// Fewer bytes remain than the block header declares.
    TruncatedBlock {
        /// Declared compressed length.
        declared: usize,
        /// Bytes actually remaining.
        available: usize,
    },
    /// The container holds more blocks than the configured bound.
    TooManyBlocks {
        /// Configured bound.
        max: usize,
    },
    /// Inflating the blocks would exceed the configured output bound.
    OutputTooLarge {
        /// Configured bound.
        max: usize,
    },
    /// One zlib block failed to inflate.
    InflateFailed {
        /// One-based block ordinal.
        block: usize,
    },
}

impl fmt::Display for BqqzipError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContainerTooLarge { max, actual } => {
                write!(formatter, "BQQZIP stream is {actual} bytes, maximum {max}")
            }
            Self::MissingMagic => formatter.write_str("BQQZIP stream lacks its magic"),
            Self::TruncatedBlockHeader { remaining } => {
                write!(
                    formatter,
                    "BQQZIP block header has {remaining} trailing bytes"
                )
            }
            Self::EmptyBlock => formatter.write_str("BQQZIP block declares no compressed data"),
            Self::BlockTooLarge { max, actual } => write!(
                formatter,
                "BQQZIP block declares {actual} bytes, maximum {max}"
            ),
            Self::TruncatedBlock {
                declared,
                available,
            } => write!(
                formatter,
                "BQQZIP block declares {declared} bytes with {available} available"
            ),
            Self::TooManyBlocks { max } => write!(formatter, "BQQZIP stream exceeds {max} blocks"),
            Self::OutputTooLarge { max } => {
                write!(formatter, "BQQZIP output exceeds {max} bytes")
            }
            Self::InflateFailed { block } => {
                write!(formatter, "BQQZIP block {block} does not inflate")
            }
        }
    }
}

impl std::error::Error for BqqzipError {}

/// Why a downloaded `UserList` payload was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryPayloadError {
    /// The payload is a BQQZIP stream that failed container validation.
    Bqqzip(BqqzipError),
    /// The payload carries a PKZIP signature, which no evidence supports.
    PkzipUnsupported,
    /// The decoded XML document failed validation.
    Document(DirectoryError),
}

impl fmt::Display for DirectoryPayloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bqqzip(error) => write!(formatter, "directory payload: {error}"),
            Self::PkzipUnsupported => {
                formatter.write_str("directory payload is a PKZIP archive, which is unsupported")
            }
            Self::Document(error) => write!(formatter, "directory payload document: {error}"),
        }
    }
}

impl std::error::Error for DirectoryPayloadError {}

impl From<BqqzipError> for DirectoryPayloadError {
    fn from(error: BqqzipError) -> Self {
        Self::Bqqzip(error)
    }
}

impl From<DirectoryError> for DirectoryPayloadError {
    fn from(error: DirectoryError) -> Self {
        Self::Document(error)
    }
}

/// One department record from the snapshot.
#[derive(Clone, PartialEq, Eq)]
pub struct DirectoryDepartment {
    /// Department id as written in the document.
    pub id: String,
    /// Department version as written in the document.
    pub version: String,
}

impl fmt::Debug for DirectoryDepartment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectoryDepartment")
            .field("id", &self.id)
            .field("version", &self.version)
            .finish()
    }
}

/// One member of the snapshot.
///
/// A member appears once per UIN even when it belongs to several departments;
/// [`DirectoryMember::departments`] lists every department id it was observed
/// in, in document order.
#[derive(Clone, PartialEq, Eq)]
pub struct DirectoryMember {
    /// Stable account number.
    pub uin: u32,
    /// The addressable account name, original casing preserved.
    pub nick: String,
    /// The display name, original casing preserved.
    pub name: String,
    /// The observed gender attribute; no value vocabulary is assigned here.
    pub gender: String,
    /// Department ids this member was listed under.
    pub departments: Vec<String>,
}

impl fmt::Debug for DirectoryMember {
    /// Reports the stable account and the membership count only: the display
    /// name and gender are directory data and must not reach a log by accident.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectoryMember")
            .field("uin", &self.uin)
            .field("departments", &self.departments.len())
            .finish_non_exhaustive()
    }
}

/// A complete, bounded organisation snapshot.
#[derive(Clone, PartialEq, Eq)]
pub struct DirectorySnapshot {
    /// Root `ProVer` attribute, kept as an opaque version token.
    pub pro_version: String,
    /// Root `DeptVer` attribute, kept as an opaque version token.
    pub dept_version: String,
    /// Departments in document order.
    pub departments: Vec<DirectoryDepartment>,
    /// Members in first-appearance order.
    pub members: Vec<DirectoryMember>,
}

impl fmt::Debug for DirectorySnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectorySnapshot")
            .field("pro_version", &self.pro_version)
            .field("dept_version", &self.dept_version)
            .field("departments", &self.departments.len())
            .field("members", &self.members.len())
            .finish()
    }
}

/// Parses one `UserList` XML document with the default limits.
///
/// An empty root (`<UserList ProVer="…" DeptVer="…"/>`) is a valid empty
/// snapshot and is distinct from an empty document, which is malformed.
pub fn parse_user_list(bytes: &[u8]) -> Result<DirectorySnapshot, DirectoryError> {
    parse_user_list_with_limits(bytes, &DirectoryLimits::default())
}

/// Parses one `UserList` XML document with explicit limits.
pub fn parse_user_list_with_limits(
    bytes: &[u8],
    limits: &DirectoryLimits,
) -> Result<DirectorySnapshot, DirectoryError> {
    let (text, encoding) = decode_document(bytes, limits.max_document_bytes)?;
    let mut reader = Reader::from_str(&text);
    reader.config_mut().check_end_names = true;
    reader.config_mut().trim_text_start = false;
    reader.config_mut().trim_text_end = false;
    reader.config_mut().check_comments = false;

    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<(String, String)> = None;
    let mut departments: Vec<DirectoryDepartment> = Vec::new();
    let mut members: Vec<PendingMember> = Vec::new();
    let mut member_index: std::collections::BTreeMap<u32, usize> =
        std::collections::BTreeMap::new();
    let mut department_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut events = 0_usize;

    loop {
        events = events.checked_add(1).ok_or(DirectoryError::TooManyEvents {
            max: limits.max_events,
        })?;
        if events > limits.max_events {
            return Err(DirectoryError::TooManyEvents {
                max: limits.max_events,
            });
        }
        let event = reader
            .read_event()
            .map_err(|_| DirectoryError::MalformedXml)?;
        match event {
            Event::Decl(decl) => {
                if let Some(declared) = decl.encoding() {
                    let declared = declared.map_err(|_| DirectoryError::UnsupportedEncoding)?;
                    check_declared_encoding(declared.as_ref(), encoding)?;
                }
            }
            Event::DocType(_) => return Err(DirectoryError::DtdForbidden),
            Event::Start(start) => {
                handle_start(
                    &start,
                    false,
                    &mut stack,
                    &mut root,
                    &mut departments,
                    &mut members,
                    &mut member_index,
                    &mut department_ids,
                    limits,
                )?;
            }
            Event::Empty(start) => {
                handle_start(
                    &start,
                    true,
                    &mut stack,
                    &mut root,
                    &mut departments,
                    &mut members,
                    &mut member_index,
                    &mut department_ids,
                    limits,
                )?;
            }
            Event::End(_) => {
                if stack.pop().is_none() {
                    return Err(DirectoryError::MalformedXml);
                }
            }
            Event::Text(text) => {
                if !text.as_ref().trim().is_empty() {
                    return Err(DirectoryError::UnexpectedElement);
                }
            }
            Event::GeneralRef(reference) => {
                let raw = crate::xml_reference::reference_raw(reference.as_ref());
                let value =
                    crate::xml_reference::decode(&raw).ok_or(DirectoryError::MalformedXml)?;
                if !value.trim().is_empty() {
                    return Err(DirectoryError::UnexpectedElement);
                }
            }
            Event::CData(data) => {
                if !data.as_ref().trim().is_empty() {
                    return Err(DirectoryError::UnexpectedElement);
                }
            }
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof => {
                if !stack.is_empty() {
                    return Err(DirectoryError::MalformedXml);
                }
                break;
            }
        }
    }

    let (pro_version, dept_version) = root.ok_or(DirectoryError::UnexpectedRoot)?;
    let members = members
        .into_iter()
        .map(|member| DirectoryMember {
            uin: member.uin,
            nick: member.nick,
            name: member.name,
            gender: member.gender,
            departments: member.departments,
        })
        .collect();
    Ok(DirectorySnapshot {
        pro_version,
        dept_version,
        departments,
        members,
    })
}

/// Decodes one BQQZIP container with the default limits.
///
/// The container layout is the magic `BQQZIP`, then a
/// repeated `[u32 LE compressed length | zlib block]`. Every declared length is
/// the **compressed** size of its block, and each block is inflated separately;
/// this is not one continuous zlib stream.
pub fn decode_bqqzip(bytes: &[u8]) -> Result<Vec<u8>, BqqzipError> {
    decode_bqqzip_with_limits(bytes, &BqqzipLimits::default())
}

/// Decodes one BQQZIP container with explicit limits.
pub fn decode_bqqzip_with_limits(
    bytes: &[u8],
    limits: &BqqzipLimits,
) -> Result<Vec<u8>, BqqzipError> {
    if bytes.len() > limits.max_container_bytes {
        return Err(BqqzipError::ContainerTooLarge {
            max: limits.max_container_bytes,
            actual: bytes.len(),
        });
    }
    let mut rest = bytes
        .strip_prefix(BQQZIP_MAGIC)
        .ok_or(BqqzipError::MissingMagic)?;
    let mut blocks = 0_usize;
    let mut output: Vec<u8> = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(BqqzipError::TruncatedBlockHeader {
                remaining: rest.len(),
            });
        }
        let declared = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        rest = &rest[4..];
        if declared == 0 {
            return Err(BqqzipError::EmptyBlock);
        }
        if declared > limits.max_block_bytes {
            return Err(BqqzipError::BlockTooLarge {
                max: limits.max_block_bytes,
                actual: declared,
            });
        }
        if declared > rest.len() {
            return Err(BqqzipError::TruncatedBlock {
                declared,
                available: rest.len(),
            });
        }
        if blocks >= limits.max_blocks {
            return Err(BqqzipError::TooManyBlocks {
                max: limits.max_blocks,
            });
        }
        let (block, tail) = rest.split_at(declared);
        rest = tail;
        blocks += 1;

        let budget = limits.max_output_bytes - output.len();
        let inflated = match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(block, budget)
        {
            Ok(inflated) => inflated,
            Err(error) if error.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                return Err(BqqzipError::OutputTooLarge {
                    max: limits.max_output_bytes,
                });
            }
            Err(_) => return Err(BqqzipError::InflateFailed { block: blocks }),
        };
        output.extend_from_slice(&inflated);
    }
    Ok(output)
}

/// Parses the downloaded `UserList` payload with the default limits.
///
/// A payload starting with the `BQQZIP` magic is decoded first; anything else
/// is parsed as raw XML. A PKZIP signature is refused explicitly: no evidence
/// shows the user-list download uses a ZIP archive, so guessing at one would
/// add an unproven container format.
pub fn parse_user_list_payload(bytes: &[u8]) -> Result<DirectorySnapshot, DirectoryPayloadError> {
    parse_user_list_payload_with_limits(
        bytes,
        &BqqzipLimits::default(),
        &DirectoryLimits::default(),
    )
}

/// Parses the downloaded `UserList` payload with explicit limits.
pub fn parse_user_list_payload_with_limits(
    bytes: &[u8],
    container: &BqqzipLimits,
    document: &DirectoryLimits,
) -> Result<DirectorySnapshot, DirectoryPayloadError> {
    if is_pkzip(bytes) {
        return Err(DirectoryPayloadError::PkzipUnsupported);
    }
    let xml = if bytes.starts_with(BQQZIP_MAGIC) {
        decode_bqqzip_with_limits(bytes, container)?
    } else {
        bytes.to_vec()
    };
    Ok(parse_user_list_with_limits(&xml, document)?)
}

fn is_pkzip(bytes: &[u8]) -> bool {
    bytes.starts_with(&[b'P', b'K', 0x03, 0x04])
        || bytes.starts_with(&[b'P', b'K', 0x05, 0x06])
        || bytes.starts_with(&[b'P', b'K', 0x07, 0x08])
}

#[derive(Clone, Copy)]
enum Element {
    Root,
    Department,
    Member,
}

#[derive(Clone, Copy)]
enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

struct PendingMember {
    uin: u32,
    nick: String,
    name: String,
    gender: String,
    departments: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn handle_start(
    start: &BytesStart<'_>,
    empty: bool,
    stack: &mut Vec<Element>,
    root: &mut Option<(String, String)>,
    departments: &mut Vec<DirectoryDepartment>,
    members: &mut Vec<PendingMember>,
    member_index: &mut std::collections::BTreeMap<u32, usize>,
    department_ids: &mut std::collections::BTreeSet<String>,
    limits: &DirectoryLimits,
) -> Result<(), DirectoryError> {
    let name = start.name();
    let name = name.as_ref();
    let depth = stack.len() + 1;
    if depth > limits.max_depth {
        return Err(DirectoryError::DepthExceeded {
            max: limits.max_depth,
        });
    }
    let attributes = read_attributes(start, limits)?;

    match stack.last() {
        None => {
            if name != "UserList" {
                return Err(DirectoryError::UnexpectedRoot);
            }
            if root.is_some() {
                return Err(DirectoryError::MalformedXml);
            }
            let pro_version = version_attribute(&attributes, "UserList", "ProVer", limits)?;
            let dept_version = version_attribute(&attributes, "UserList", "DeptVer", limits)?;
            *root = Some((pro_version, dept_version));
            if !empty {
                stack.push(Element::Root);
            }
        }
        Some(Element::Root) => {
            if name != "Dept" {
                return Err(DirectoryError::UnexpectedElement);
            }
            if departments.len() >= limits.max_departments {
                return Err(DirectoryError::TooManyDepartments {
                    max: limits.max_departments,
                });
            }
            let id = required_attribute(&attributes, "Dept", "id")?;
            let id = bounded_text(id, "Dept.id", limits.max_text_units)?;
            if id.is_empty() || id.chars().any(char::is_control) {
                return Err(DirectoryError::InvalidDisplayText);
            }
            let version = version_attribute(&attributes, "Dept", "Ver", limits)?;
            if !department_ids.insert(id.clone()) {
                return Err(DirectoryError::DuplicateDepartment);
            }
            departments.push(DirectoryDepartment { id, version });
            if !empty {
                stack.push(Element::Department);
            }
        }
        Some(Element::Department) => {
            if name == "Dept" || name == "UserList" {
                return Err(DirectoryError::UnexpectedElement);
            }
            let department = departments
                .last()
                .map(|department| department.id.as_str())
                .ok_or(DirectoryError::MalformedXml)?;
            let uin = required_attribute(&attributes, "member", "UIN")?;
            let uin = parse_uin(uin)?;
            let nick = required_attribute(&attributes, "member", "NICK")?;
            let nick = bounded_text(nick, "member.NICK", limits.max_account_units)?;
            validate_nick(&nick)?;
            let name = required_attribute(&attributes, "member", "NAME")?;
            let name = bounded_text(name, "member.NAME", limits.max_text_units)?;
            validate_display_text(&name)?;
            let gender = required_attribute(&attributes, "member", "GENDER")?;
            let gender = bounded_text(gender, "member.GENDER", limits.max_text_units)?;
            validate_display_text(&gender)?;

            if let Some(existing) = member_index.get(&uin).copied() {
                let member = members
                    .get_mut(existing)
                    .ok_or(DirectoryError::MalformedXml)?;
                if member.nick != nick || member.name != name || member.gender != gender {
                    return Err(DirectoryError::IdentityConflict);
                }
                if !member.departments.iter().any(|id| id == department) {
                    member.departments.push(department.to_string());
                }
            } else {
                if members.len() >= limits.max_members {
                    return Err(DirectoryError::TooManyMembers {
                        max: limits.max_members,
                    });
                }
                member_index.insert(uin, members.len());
                members.push(PendingMember {
                    uin,
                    nick,
                    name,
                    gender,
                    departments: vec![department.to_string()],
                });
            }
            if !empty {
                stack.push(Element::Member);
            }
        }
        Some(Element::Member) => {
            return Err(DirectoryError::DepthExceeded {
                max: limits.max_depth,
            });
        }
    }
    Ok(())
}

fn read_attributes(
    start: &BytesStart<'_>,
    limits: &DirectoryLimits,
) -> Result<Vec<(String, String)>, DirectoryError> {
    let mut attributes: Vec<(String, String)> = Vec::new();
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|_| DirectoryError::MalformedXml)?;
        if attributes.len() >= limits.max_attributes {
            return Err(DirectoryError::TooManyAttributes {
                max: limits.max_attributes,
            });
        }
        let name = attribute.key.as_ref();
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(DirectoryError::MalformedXml);
        }
        if attributes.iter().any(|(seen, _)| seen == name) {
            return Err(DirectoryError::DuplicateAttribute {
                name: known_attribute_name(name),
            });
        }
        let value = crate::xml_reference::decode(attribute.value.as_ref())
            .ok_or(DirectoryError::MalformedXml)?;
        if value.encode_utf16().count() > limits.max_text_units {
            return Err(DirectoryError::TextTooLong {
                field: "attribute",
                max: limits.max_text_units,
                actual: value.encode_utf16().count(),
            });
        }
        attributes.push((name.to_string(), value));
    }
    Ok(attributes)
}

fn known_attribute_name(name: &str) -> &'static str {
    match name {
        "ProVer" => "ProVer",
        "DeptVer" => "DeptVer",
        "id" => "id",
        "Ver" => "Ver",
        "UIN" => "UIN",
        "NICK" => "NICK",
        "NAME" => "NAME",
        "GENDER" => "GENDER",
        _ => "attribute",
    }
}

fn required_attribute<'a>(
    attributes: &'a [(String, String)],
    element: &'static str,
    name: &'static str,
) -> Result<&'a str, DirectoryError> {
    attributes
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .ok_or(DirectoryError::MissingAttribute { element, name })
}

fn version_attribute(
    attributes: &[(String, String)],
    element: &'static str,
    name: &'static str,
    limits: &DirectoryLimits,
) -> Result<String, DirectoryError> {
    let value = required_attribute(attributes, element, name)?;
    let units = value.encode_utf16().count();
    if units == 0 || units > limits.max_version_units || value.chars().any(char::is_control) {
        return Err(DirectoryError::InvalidVersion);
    }
    Ok(value.to_string())
}

fn bounded_text(value: &str, field: &'static str, max: usize) -> Result<String, DirectoryError> {
    let units = value.encode_utf16().count();
    if units > max {
        return Err(DirectoryError::TextTooLong {
            field,
            max,
            actual: units,
        });
    }
    Ok(value.to_string())
}

fn validate_display_text(value: &str) -> Result<(), DirectoryError> {
    if value.chars().any(char::is_control) {
        return Err(DirectoryError::InvalidDisplayText);
    }
    Ok(())
}

/// Validates that a `NICK` is safe to use as an address.
///
/// The value is later compared with, and may be used to address, a login
/// identity, so it must be a single non-empty token: no control characters, no
/// whitespace and none of the separators/quoting characters that could inject
/// another account into a list or a path. Unicode letters (including CJK) stay
/// valid; the original casing is preserved.
fn validate_nick(value: &str) -> Result<(), DirectoryError> {
    if value.is_empty() {
        return Err(DirectoryError::InvalidNick);
    }
    for character in value.chars() {
        if character.is_control() || character.is_whitespace() {
            return Err(DirectoryError::InvalidNick);
        }
        if matches!(
            character,
            ';' | '/' | '\\' | ':' | '"' | '\'' | '<' | '>' | '&' | '=' | '?' | '#' | '%' | ','
        ) {
            return Err(DirectoryError::InvalidNick);
        }
    }
    Ok(())
}

fn parse_uin(value: &str) -> Result<u32, DirectoryError> {
    if value.is_empty()
        || value.len() > 10
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(DirectoryError::InvalidUin);
    }
    let uin: u32 = value.parse().map_err(|_| DirectoryError::InvalidUin)?;
    if uin == 0 {
        return Err(DirectoryError::InvalidUin);
    }
    Ok(uin)
}

fn decode_document(
    bytes: &[u8],
    max_document_bytes: usize,
) -> Result<(String, Encoding), DirectoryError> {
    if bytes.is_empty() {
        return Err(DirectoryError::MalformedXml);
    }
    if bytes.len() > max_document_bytes {
        return Err(DirectoryError::DocumentTooLarge {
            max: max_document_bytes,
            actual: bytes.len(),
        });
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Ok((decode_utf8(rest)?, Encoding::Utf8));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return Ok((decode_utf16(rest, true)?, Encoding::Utf16Le));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return Ok((decode_utf16(rest, false)?, Encoding::Utf16Be));
    }
    Ok((decode_utf8(bytes)?, Encoding::Utf8))
}

fn decode_utf8(bytes: &[u8]) -> Result<String, DirectoryError> {
    let text = std::str::from_utf8(bytes).map_err(|_| DirectoryError::InvalidText)?;
    if !text.chars().all(is_xml_char) {
        return Err(DirectoryError::InvalidText);
    }
    Ok(text.to_string())
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Result<String, DirectoryError> {
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(DirectoryError::InvalidText);
    }
    let units: Vec<u16> = pairs
        .iter()
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes(*pair)
            } else {
                u16::from_be_bytes(*pair)
            }
        })
        .collect();
    crate::xml_text::validate(&units).map_err(|_| DirectoryError::InvalidText)?;
    String::from_utf16(&units).map_err(|_| DirectoryError::InvalidText)
}

fn is_xml_char(character: char) -> bool {
    matches!(
        character as u32,
        0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

fn check_declared_encoding(declared: &str, encoding: Encoding) -> Result<(), DirectoryError> {
    let declared = declared.to_ascii_lowercase();
    let decoded_utf16 = matches!(encoding, Encoding::Utf16Le | Encoding::Utf16Be);
    match declared.as_str() {
        "utf-8" | "utf8" if !decoded_utf16 => Ok(()),
        "utf-16" | "utf-16le" if decoded_utf16 => Ok(()),
        "utf-16be" if matches!(encoding, Encoding::Utf16Be) => Ok(()),
        _ => Err(DirectoryError::UnsupportedEncoding),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<UserList ProVer="1" DeptVer="7">
  <Dept id="root" Ver="7">
    <Employee NICK="Alice" UIN="1001" GENDER="1" NAME="Alice Chen"/>
    <Employee UIN="1002" NAME="Bob Li" NICK="bob" GENDER="2"/>
  </Dept>
  <Dept Ver="3" id="ops">
    <Anything UIN="1001" NICK="Alice" NAME="Alice Chen" GENDER="1" extra="ignored"/>
  </Dept>
</UserList>"#;

    fn member_names(snapshot: &DirectorySnapshot) -> Vec<(u32, &str, &str, usize)> {
        snapshot
            .members
            .iter()
            .map(|member| {
                (
                    member.uin,
                    member.nick.as_str(),
                    member.name.as_str(),
                    member.departments.len(),
                )
            })
            .collect()
    }

    #[test]
    fn parses_departments_memberships_and_keeps_casing() {
        let snapshot = parse_user_list(SAMPLE.as_bytes()).expect("valid document");
        assert_eq!(snapshot.pro_version, "1");
        assert_eq!(snapshot.dept_version, "7");
        assert_eq!(snapshot.departments.len(), 2);
        assert_eq!(snapshot.departments[0].id, "root");
        assert_eq!(snapshot.departments[0].version, "7");
        assert_eq!(snapshot.departments[1].id, "ops");
        assert_eq!(
            member_names(&snapshot),
            vec![(1001, "Alice", "Alice Chen", 2), (1002, "bob", "Bob Li", 1)]
        );
        assert_eq!(
            snapshot.members[0].departments,
            vec!["root".to_string(), "ops".to_string()]
        );
        assert_eq!(snapshot.members[1].gender, "2");
    }

    #[test]
    fn treats_an_empty_root_as_a_valid_empty_snapshot() {
        let snapshot = parse_user_list(br#"<UserList ProVer="1" DeptVer="1"/>"#).unwrap();
        assert!(snapshot.departments.is_empty());
        assert!(snapshot.members.is_empty());
    }

    #[test]
    fn rejects_an_empty_document_and_unknown_roots() {
        assert_eq!(parse_user_list(b""), Err(DirectoryError::MalformedXml));
        assert_eq!(
            parse_user_list(br#"<Users ProVer="1" DeptVer="1"/>"#),
            Err(DirectoryError::UnexpectedRoot)
        );
    }

    #[test]
    fn rejects_missing_required_attributes_and_duplicate_departments() {
        assert!(matches!(
            parse_user_list(br#"<UserList ProVer="1"><Dept id="a" Ver="1"/></UserList>"#),
            Err(DirectoryError::MissingAttribute {
                name: "DeptVer",
                ..
            })
        ));
        assert!(matches!(
            parse_user_list(br#"<UserList ProVer="1" DeptVer="1"><Dept id="a"/></UserList>"#),
            Err(DirectoryError::MissingAttribute { name: "Ver", .. })
        ));
        assert!(matches!(
            parse_user_list(
                br#"<UserList ProVer="1" DeptVer="1"><Dept id="a" Ver="1"><X UIN="1" NICK="n" NAME="N"/></Dept></UserList>"#
            ),
            Err(DirectoryError::MissingAttribute { name: "GENDER", .. })
        ));
        assert_eq!(
            parse_user_list(
                br#"<UserList ProVer="1" DeptVer="1"><Dept id="a" Ver="1"/><Dept id="a" Ver="2"/></UserList>"#
            ),
            Err(DirectoryError::DuplicateDepartment)
        );
    }

    #[test]
    fn rejects_conflicting_duplicate_identities_but_merges_identical_ones() {
        let merged = parse_user_list(
            br#"<UserList ProVer="1" DeptVer="1"><Dept id="a" Ver="1"><M UIN="7" NICK="n" NAME="N" GENDER="1"/></Dept><Dept id="b" Ver="1"><M UIN="7" NICK="n" NAME="N" GENDER="1"/></Dept></UserList>"#,
        )
        .expect("identical duplicates merge");
        assert_eq!(merged.members.len(), 1);
        assert_eq!(merged.members[0].departments.len(), 2);

        assert_eq!(
            parse_user_list(
                br#"<UserList ProVer="1" DeptVer="1"><Dept id="a" Ver="1"><M UIN="7" NICK="n" NAME="N" GENDER="1"/></Dept><Dept id="b" Ver="1"><M UIN="7" NICK="n" NAME="Other" GENDER="1"/></Dept></UserList>"#
            ),
            Err(DirectoryError::IdentityConflict)
        );
    }

    #[test]
    fn rejects_unsafe_account_names_and_non_canonical_uins() {
        for nick in ["a;b", "a b", "a\\b", "a/b", "a:b", "\u{7f}name", "a\u{85}b"] {
            let document = format!(
                r#"<UserList ProVer="1" DeptVer="1"><Dept id="a" Ver="1"><M UIN="1" NICK="{nick}" NAME="N" GENDER="1"/></Dept></UserList>"#
            );
            assert_eq!(
                parse_user_list(document.as_bytes()),
                Err(DirectoryError::InvalidNick),
                "nick {nick:?}"
            );
        }
        for uin in ["", "0", "007", "-1", "1 ", "4294967296", "x1"] {
            let document = format!(
                r#"<UserList ProVer="1" DeptVer="1"><Dept id="a" Ver="1"><M UIN="{uin}" NICK="n" NAME="N" GENDER="1"/></Dept></UserList>"#
            );
            assert_eq!(
                parse_user_list(document.as_bytes()),
                Err(DirectoryError::InvalidUin),
                "uin {uin:?}"
            );
        }
        let control_entity = br#"<UserList ProVer="1" DeptVer="1"><Dept id="a" Ver="1"><M UIN="1" NICK="n" NAME="N&#8;" GENDER="1"/></Dept></UserList>"#;
        assert_eq!(
            parse_user_list(control_entity),
            Err(DirectoryError::InvalidDisplayText)
        );
    }

    #[test]
    fn rejects_dtds_and_unknown_entities() {
        assert_eq!(
            parse_user_list(
                br#"<!DOCTYPE UserList [<!ENTITY x "y">]><UserList ProVer="1" DeptVer="1"/>"#
            ),
            Err(DirectoryError::DtdForbidden)
        );
        assert_eq!(
            parse_user_list(br#"<UserList ProVer="1" DeptVer="&unknown;"/>"#),
            Err(DirectoryError::MalformedXml)
        );
    }

    #[test]
    fn decodes_utf16_with_a_bom_and_refuses_other_encodings() {
        let xml = r#"<?xml version="1.0" encoding="utf-16"?><UserList ProVer="1" DeptVer="2"><Dept id="a" Ver="1"><M UIN="9" NICK="n" NAME="名" GENDER="1"/></Dept></UserList>"#;
        // The sample is ASCII apart from one character, so widening the UTF-8
        // bytes into UTF-16 units is exactly the declared document.
        let mut little = vec![0xFF, 0xFE];
        for unit in xml.encode_utf16() {
            little.extend_from_slice(&unit.to_le_bytes());
        }
        let snapshot = parse_user_list(&little).expect("utf-16le document");
        assert_eq!(snapshot.members[0].name, "名");

        let mut big = vec![0xFE, 0xFF];
        for unit in xml.encode_utf16() {
            big.extend_from_slice(&unit.to_be_bytes());
        }
        assert_eq!(parse_user_list(&big).unwrap().dept_version, "2");

        assert_eq!(
            parse_user_list(
                br#"<?xml version="1.0" encoding="GB2312"?><UserList ProVer="1" DeptVer="1"/>"#
            ),
            Err(DirectoryError::UnsupportedEncoding)
        );
        assert_eq!(
            parse_user_list(
                br#"<?xml version="1.0" encoding="utf-16"?><UserList ProVer="1" DeptVer="1"/>"#
            ),
            Err(DirectoryError::UnsupportedEncoding)
        );
        assert_eq!(
            parse_user_list(&[b'<', 0xFF, b'>']),
            Err(DirectoryError::InvalidText)
        );
    }

    #[test]
    fn enforces_structural_bounds() {
        let limits = DirectoryLimits {
            max_document_bytes: 10,
            ..DirectoryLimits::default()
        };
        assert!(matches!(
            parse_user_list_with_limits(SAMPLE.as_bytes(), &limits),
            Err(DirectoryError::DocumentTooLarge { .. })
        ));

        let limits = DirectoryLimits {
            max_members: 1,
            ..DirectoryLimits::default()
        };
        assert_eq!(
            parse_user_list_with_limits(SAMPLE.as_bytes(), &limits),
            Err(DirectoryError::TooManyMembers { max: 1 })
        );

        let limits = DirectoryLimits {
            max_depth: 2,
            ..DirectoryLimits::default()
        };
        assert_eq!(
            parse_user_list_with_limits(SAMPLE.as_bytes(), &limits),
            Err(DirectoryError::DepthExceeded { max: 2 })
        );

        let limits = DirectoryLimits {
            max_events: 3,
            ..DirectoryLimits::default()
        };
        assert_eq!(
            parse_user_list_with_limits(SAMPLE.as_bytes(), &limits),
            Err(DirectoryError::TooManyEvents { max: 3 })
        );
    }

    fn container_limits() -> BqqzipLimits {
        BqqzipLimits {
            max_container_bytes: 64 * 1024,
            max_block_bytes: 8 * 1024,
            max_blocks: 8,
            max_output_bytes: 64 * 1024,
        }
    }

    fn bqqzip(blocks: &[&[u8]]) -> Vec<u8> {
        let mut container = BQQZIP_MAGIC.to_vec();
        for block in blocks {
            let compressed = miniz_oxide::deflate::compress_to_vec_zlib(block, 6);
            container.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            container.extend_from_slice(&compressed);
        }
        container
    }

    #[test]
    fn decodes_a_bqqzip_container_and_parses_its_document() {
        let container = bqqzip(&[SAMPLE.as_bytes()]);
        let decoded = decode_bqqzip(&container).expect("container decodes");
        assert_eq!(decoded, SAMPLE.as_bytes());

        let snapshot = parse_user_list_payload(&container).expect("payload parses");
        assert_eq!(snapshot.members.len(), 2);
        assert_eq!(snapshot.departments.len(), 2);
    }

    #[test]
    fn decodes_each_block_separately_in_one_container() {
        let (first, second) = SAMPLE.split_at(96);
        let container = bqqzip(&[first.as_bytes(), second.as_bytes()]);
        assert_eq!(decode_bqqzip(&container).unwrap(), SAMPLE.as_bytes());
        let snapshot = parse_user_list_payload_with_limits(
            &container,
            &container_limits(),
            &DirectoryLimits::default(),
        )
        .unwrap();
        assert_eq!(snapshot.members.len(), 2);
    }

    #[test]
    fn parses_raw_xml_and_refuses_pkzip() {
        let snapshot = parse_user_list_payload(SAMPLE.as_bytes()).expect("raw XML payload");
        assert_eq!(snapshot.members.len(), 2);
        assert_eq!(
            parse_user_list_payload(b"PK\x03\x04rest"),
            Err(DirectoryPayloadError::PkzipUnsupported)
        );
        assert_eq!(
            parse_user_list_payload(b"PK\x05\x06"),
            Err(DirectoryPayloadError::PkzipUnsupported)
        );
        assert_eq!(
            parse_user_list_payload(b"<Users/>"),
            Err(DirectoryPayloadError::Document(
                DirectoryError::UnexpectedRoot
            ))
        );
    }

    #[test]
    fn rejects_missing_magic_and_malformed_block_headers() {
        assert_eq!(decode_bqqzip(b"BQQZI"), Err(BqqzipError::MissingMagic));
        let mut trailing = bqqzip(&[b"abc"]);
        trailing.extend_from_slice(&[1, 2]);
        assert_eq!(
            decode_bqqzip(&trailing),
            Err(BqqzipError::TruncatedBlockHeader { remaining: 2 })
        );

        let mut empty_block = BQQZIP_MAGIC.to_vec();
        empty_block.extend_from_slice(&0_u32.to_le_bytes());
        assert_eq!(decode_bqqzip(&empty_block), Err(BqqzipError::EmptyBlock));

        let mut truncated = BQQZIP_MAGIC.to_vec();
        truncated.extend_from_slice(&16_u32.to_le_bytes());
        truncated.extend_from_slice(&[0x78, 0x9c]);
        assert_eq!(
            decode_bqqzip(&truncated),
            Err(BqqzipError::TruncatedBlock {
                declared: 16,
                available: 2
            })
        );

        let mut corrupt = BQQZIP_MAGIC.to_vec();
        corrupt.extend_from_slice(&4_u32.to_le_bytes());
        corrupt.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            decode_bqqzip(&corrupt),
            Err(BqqzipError::InflateFailed { block: 1 })
        );
    }

    #[test]
    fn enforces_container_bounds() {
        let container = bqqzip(&[SAMPLE.as_bytes()]);

        let limits = BqqzipLimits {
            max_container_bytes: 4,
            ..container_limits()
        };
        assert_eq!(
            decode_bqqzip_with_limits(&container, &limits),
            Err(BqqzipError::ContainerTooLarge {
                max: 4,
                actual: container.len()
            })
        );

        let limits = BqqzipLimits {
            max_block_bytes: 4,
            ..container_limits()
        };
        let declared =
            u32::from_le_bytes([container[6], container[7], container[8], container[9]]) as usize;
        assert_eq!(
            decode_bqqzip_with_limits(&container, &limits),
            Err(BqqzipError::BlockTooLarge {
                max: 4,
                actual: declared
            })
        );

        let two_blocks = bqqzip(&[b"one", b"two"]);
        let limits = BqqzipLimits {
            max_blocks: 1,
            ..container_limits()
        };
        assert_eq!(
            decode_bqqzip_with_limits(&two_blocks, &limits),
            Err(BqqzipError::TooManyBlocks { max: 1 })
        );

        let limits = BqqzipLimits {
            max_output_bytes: 4,
            ..container_limits()
        };
        assert_eq!(
            decode_bqqzip_with_limits(&container, &limits),
            Err(BqqzipError::OutputTooLarge { max: 4 })
        );
    }
}
