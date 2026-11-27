//! Bounded parser for the 8015 `OffMsgIndex` XML.
//!
//! `REPORT-8015.md` §8/§12 prove that the downloaded `OffMsgIndex` file is an
//! `OffMsgIndexData` document with one `OffMsgRec` per queued message:
//!
//! ```text
//! <OffMsgRec CreateTime="…" Addr="0" Len="645" Title="…" MsgID="{C7870F55-…}"/>
//! ```
//!
//! `Addr`/`Len` are byte offsets into the separately downloaded `OffMsgFile`;
//! each slice is an independent zlib stream.
//!
//! # `MsgID` is not unique
//!
//! `REPORT-8015-offmsg-identity.md` §2/§3 shows that `MsgID` is an
//! **offline-session** id: the observed documents carry 6 records with 4
//! distinct ids and 3 records with 1 distinct id. A parser that rejected a
//! repeated id would therefore discard a real document whole, and a lookup by
//! id alone would return the wrong body. This parser keeps **every** record
//! and exposes the per-message discriminators that do exist:
//!
//! | field | attribute | meaning |
//! |---|---|---|
//! | `create_time` | `CreateTime` | the message's creation time |
//! | `title` | `Title` | the message text or its image/file placeholder |
//! | `sender` | `Sender` | the account that sent it |
//! | `receivers` | `Recievers` | the receiver list |
//! | `record_type` | `Type` | the record type |
//!
//! The join itself lives in [`crate::offline_correlation`], which only accepts
//! a match that the available fields make unique.
//!
//! This is a deliberate subset parser: it scans tags, ignores every attribute
//! it does not need, and rejects malformed records instead of guessing. It
//! decodes the five standard XML entities and numeric references in the
//! values it keeps; an unknown entity is left verbatim rather than guessed.

use core::fmt;

/// Largest accepted index document.
pub const MAX_OFFLINE_INDEX_BYTES: usize = 1024 * 1024;

/// Largest accepted index record count.
pub const MAX_OFFLINE_INDEX_ENTRIES: usize = 4096;

/// Largest accepted attribute value.
pub const MAX_OFFLINE_INDEX_ATTRIBUTE_BYTES: usize = 256;

/// One `OffMsgRec` range and the fields that identify its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineIndexEntry {
    /// `MsgID`, the **session** id shared by every message of one thread.
    ///
    /// It is kept verbatim, including its case: the server wrote one observed
    /// id in lower case. Comparisons against it are case-insensitive.
    pub msg_id: String,
    /// `Addr`, the byte offset into `OffMsgFile`.
    pub addr: u64,
    /// `Len`, the byte length of the slice.
    pub len: u64,
    /// `CreateTime`, the message's creation time.
    pub create_time: Option<u64>,
    /// `Title`, the message text or its image/file placeholder.
    pub title: Option<String>,
    /// `Sender`, the account that sent the message.
    pub sender: Option<String>,
    /// `Recievers`, the receiver list as the server spelled it.
    pub receivers: Option<String>,
    /// `Type`, the record's type.
    pub record_type: Option<String>,
}

impl OfflineIndexEntry {
    /// The slice end, checked for overflow.
    pub fn end(&self) -> Result<u64, OfflineIndexError> {
        self.addr
            .checked_add(self.len)
            .ok_or(OfflineIndexError::RangeOverflow)
    }
}

/// Failure while parsing the index document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineIndexError {
    /// The document exceeds [`MAX_OFFLINE_INDEX_BYTES`].
    TooLarge {
        /// Supplied length.
        len: usize,
    },
    /// More than [`MAX_OFFLINE_INDEX_ENTRIES`] records were present.
    TooManyEntries {
        /// Accepted maximum.
        max: usize,
    },
    /// A tag or attribute is not well formed.
    Malformed {
        /// Byte offset of the failure.
        offset: usize,
    },
    /// An attribute value exceeds its local bound.
    AttributeTooLong {
        /// Attribute name.
        name: &'static str,
        /// Supplied byte length.
        len: usize,
    },
    /// A record is missing one of the required attributes.
    MissingAttribute {
        /// Attribute name.
        name: &'static str,
    },
    /// `Addr`, `Len` or `CreateTime` is not a decimal integer.
    InvalidNumber {
        /// Attribute name.
        name: &'static str,
    },
    /// `Addr + Len` overflows `u64`.
    RangeOverflow,
}

impl fmt::Display for OfflineIndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len } => write!(f, "offline index is {len} bytes"),
            Self::TooManyEntries { max } => write!(f, "offline index has more than {max} records"),
            Self::Malformed { offset } => write!(f, "offline index is malformed at {offset}"),
            Self::AttributeTooLong { name, len } => {
                write!(f, "offline index attribute {name} is {len} bytes")
            }
            Self::MissingAttribute { name } => {
                write!(f, "offline index record has no {name}")
            }
            Self::InvalidNumber { name } => {
                write!(f, "offline index attribute {name} is not decimal")
            }
            Self::RangeOverflow => f.write_str("offline index range overflows"),
        }
    }
}

impl std::error::Error for OfflineIndexError {}

/// Parses every `OffMsgRec` of one index document.
///
/// Order is document order, which the observed documents also order by
/// ascending `CreateTime` and by ascending contiguous `Addr`. Repeated
/// `MsgID` values are **kept**: they are thread ids, and dropping the
/// duplicates would drop real messages.
pub fn parse_offline_index(bytes: &[u8]) -> Result<Vec<OfflineIndexEntry>, OfflineIndexError> {
    if bytes.len() > MAX_OFFLINE_INDEX_BYTES {
        return Err(OfflineIndexError::TooLarge { len: bytes.len() });
    }
    let mut entries = Vec::new();
    let mut offset = 0_usize;
    while let Some(found) = find(bytes, offset, b"<OffMsgRec") {
        let start = found + b"<OffMsgRec".len();
        let end = find_tag_end(bytes, start)?;
        let mut msg_id: Option<String> = None;
        let mut addr: Option<u64> = None;
        let mut len: Option<u64> = None;
        let mut create_time: Option<u64> = None;
        let mut title: Option<String> = None;
        let mut sender: Option<String> = None;
        let mut receivers: Option<String> = None;
        let mut record_type: Option<String> = None;
        parse_attributes(bytes, start, end, |name, value, value_offset| {
            match name {
                b"MsgID" => {
                    if value.is_empty() || value.len() > MAX_OFFLINE_INDEX_ATTRIBUTE_BYTES {
                        return Err(OfflineIndexError::AttributeTooLong {
                            name: "MsgID",
                            len: value.len(),
                        });
                    }
                    msg_id = Some(String::from_utf8(value.to_vec()).map_err(|_| {
                        OfflineIndexError::Malformed {
                            offset: value_offset,
                        }
                    })?);
                }
                b"Addr" => {
                    addr = Some(parse_decimal(value, value_offset, "Addr")?);
                }
                b"Len" => {
                    len = Some(parse_decimal(value, value_offset, "Len")?);
                }
                b"CreateTime" => {
                    create_time = Some(parse_decimal(value, value_offset, "CreateTime")?);
                }
                b"Title" => {
                    title = Some(decode_text(value, value_offset)?);
                }
                b"Sender" => {
                    sender = Some(decode_text(value, value_offset)?);
                }
                b"Recievers" => {
                    receivers = Some(decode_text(value, value_offset)?);
                }
                b"Type" => {
                    record_type = Some(decode_text(value, value_offset)?);
                }
                _ => {}
            }
            Ok(())
        })?;
        let msg_id = msg_id.ok_or(OfflineIndexError::MissingAttribute { name: "MsgID" })?;
        let addr = addr.ok_or(OfflineIndexError::MissingAttribute { name: "Addr" })?;
        let len = len.ok_or(OfflineIndexError::MissingAttribute { name: "Len" })?;
        if entries.len() == MAX_OFFLINE_INDEX_ENTRIES {
            return Err(OfflineIndexError::TooManyEntries {
                max: MAX_OFFLINE_INDEX_ENTRIES,
            });
        }
        let entry = OfflineIndexEntry {
            msg_id,
            addr,
            len,
            create_time,
            title,
            sender,
            receivers,
            record_type,
        };
        entry.end()?;
        entries.push(entry);
        offset = end + 1;
    }
    Ok(entries)
}

fn find(bytes: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| from + position)
}

/// Returns the index of the `>` that closes the tag starting at `from`.
fn find_tag_end(bytes: &[u8], from: usize) -> Result<usize, OfflineIndexError> {
    let mut quote = None;
    for (index, byte) in bytes.iter().enumerate().skip(from) {
        match quote {
            Some(open) => {
                if *byte == open {
                    quote = None;
                }
            }
            None => match byte {
                b'"' | b'\'' => quote = Some(*byte),
                b'>' => return Ok(index),
                _ => {}
            },
        }
    }
    Err(OfflineIndexError::Malformed { offset: from })
}

fn parse_attributes(
    bytes: &[u8],
    mut offset: usize,
    end: usize,
    mut visit: impl FnMut(&[u8], &[u8], usize) -> Result<(), OfflineIndexError>,
) -> Result<(), OfflineIndexError> {
    while offset < end {
        while offset < end && bytes[offset].is_ascii_whitespace() {
            offset += 1;
        }
        if offset >= end || bytes[offset] == b'/' {
            break;
        }
        let name_start = offset;
        while offset < end
            && !bytes[offset].is_ascii_whitespace()
            && bytes[offset] != b'='
            && bytes[offset] != b'/'
        {
            offset += 1;
        }
        let name = &bytes[name_start..offset];
        while offset < end && bytes[offset].is_ascii_whitespace() {
            offset += 1;
        }
        if offset >= end || bytes[offset] != b'=' {
            return Err(OfflineIndexError::Malformed { offset });
        }
        offset += 1;
        while offset < end && bytes[offset].is_ascii_whitespace() {
            offset += 1;
        }
        let quote = *bytes
            .get(offset)
            .ok_or(OfflineIndexError::Malformed { offset })?;
        if quote != b'"' && quote != b'\'' {
            return Err(OfflineIndexError::Malformed { offset });
        }
        offset += 1;
        let value_start = offset;
        while offset < end && bytes[offset] != quote {
            if bytes[offset] == b'<' {
                return Err(OfflineIndexError::Malformed { offset });
            }
            offset += 1;
        }
        if offset >= end {
            return Err(OfflineIndexError::Malformed { offset });
        }
        visit(name, &bytes[value_start..offset], value_start)?;
        offset += 1;
    }
    Ok(())
}

fn parse_decimal(
    value: &[u8],
    offset: usize,
    name: &'static str,
) -> Result<u64, OfflineIndexError> {
    if value.is_empty() || value.len() > 20 || !value.iter().all(u8::is_ascii_digit) {
        return Err(OfflineIndexError::InvalidNumber { name });
    }
    let text = core::str::from_utf8(value).map_err(|_| OfflineIndexError::Malformed { offset })?;
    text.parse::<u64>()
        .map_err(|_| OfflineIndexError::InvalidNumber { name })
}

/// Decodes one attribute value as UTF-8 text with the standard XML entities
/// resolved.
///
/// An unknown entity is kept verbatim: the value is used to *narrow* a
/// correlation, never to decide one, so a text that cannot be decoded exactly
/// must not make the whole document unusable.
fn decode_text(value: &[u8], offset: usize) -> Result<String, OfflineIndexError> {
    let text = core::str::from_utf8(value).map_err(|_| OfflineIndexError::Malformed { offset })?;
    if !text.contains('&') {
        return Ok(text.to_string());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let tail = &rest[index + 1..];
        let Some(end) = tail.find(';') else {
            out.push('&');
            out.push_str(tail);
            return Ok(out);
        };
        let entity = &tail[..end];
        match decode_entity(entity) {
            Some(decoded) => out.push_str(&decoded),
            None => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn decode_entity(entity: &str) -> Option<String> {
    match entity {
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "amp" => Some("&".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        _ => {
            let digits = entity.strip_prefix('#')?;
            let (radix, digits) = match digits.strip_prefix(['x', 'X']) {
                Some(hex) => (16, hex),
                None => (10, digits),
            };
            let value = u32::from_str_radix(digits, radix).ok()?;
            char::from_u32(value).map(|character| character.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> Vec<u8> {
        br#"<?xml version="1.0"?>
<OffMsgIndexData Count="3">
<OffMsgRec CreateTime="1793349269" Addr="0" Len="645" Title="&lt;pic&gt;" MsgID="{AAAA}"/>
<OffMsgRec CreateTime="1793349271" Addr="645" Len="409" Title="hello" MsgID="{AAAA}"/>
<OffMsgRec CreateTime="1793349976" Addr="1054" Len="420" Title="&lt;pic&gt;" MsgID="{BBBB}"/>
</OffMsgIndexData>"#
            .to_vec()
    }

    #[test]
    fn the_capture_ranges_are_recovered() {
        let entries = parse_offline_index(&document()).expect("index");
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0],
            OfflineIndexEntry {
                msg_id: "{AAAA}".to_string(),
                addr: 0,
                len: 645,
                create_time: Some(1793349269),
                title: Some("<pic>".to_string()),
                sender: None,
                receivers: None,
                record_type: None,
            }
        );
        assert_eq!(entries[2].addr + entries[2].len, 1474);
    }

    #[test]
    fn a_repeated_id_keeps_every_record() {
        let entries = parse_offline_index(&document()).expect("index");
        let repeated: Vec<&OfflineIndexEntry> = entries
            .iter()
            .filter(|entry| entry.msg_id == "{AAAA}")
            .collect();
        assert_eq!(
            repeated.len(),
            2,
            "a repeated MsgID is a thread, not a duplicate record"
        );
        assert_eq!(repeated[0].create_time, Some(1793349269));
        assert_eq!(repeated[1].create_time, Some(1793349271));
    }

    #[test]
    fn a_missing_range_is_rejected() {
        let doc = br#"<OffMsgIndexData><OffMsgRec MsgID="{A}"/></OffMsgIndexData>"#;
        assert_eq!(
            parse_offline_index(doc),
            Err(OfflineIndexError::MissingAttribute { name: "Addr" })
        );
    }

    #[test]
    fn a_non_decimal_range_is_rejected() {
        let doc =
            br#"<OffMsgIndexData><OffMsgRec Addr="0x10" Len="1" MsgID="{A}"/></OffMsgIndexData>"#;
        assert_eq!(
            parse_offline_index(doc),
            Err(OfflineIndexError::InvalidNumber { name: "Addr" })
        );
    }

    #[test]
    fn a_title_entity_is_decoded() {
        let doc = br#"<OffMsgRec Title="&lt;pic: a.png&gt;" Addr="5" Len="7" MsgID="{A}"/>"#;
        let entries = parse_offline_index(doc).expect("index");
        assert_eq!(entries[0].addr, 5);
        assert_eq!(entries[0].len, 7);
        assert_eq!(entries[0].title.as_deref(), Some("<pic: a.png>"));
    }

    #[test]
    fn an_unknown_entity_is_kept_verbatim() {
        let doc = br#"<OffMsgRec Title="a &unknown; b" Addr="5" Len="7" MsgID="{A}"/>"#;
        let entries = parse_offline_index(doc).expect("index");
        assert_eq!(entries[0].title.as_deref(), Some("a &unknown; b"));
    }

    #[test]
    fn the_sender_and_receiver_list_are_kept() {
        let doc = br#"<OffMsgRec Sender="peer" Recievers="peer;owner" Type="1" Addr="0" Len="1" MsgID="{A}"/>"#;
        let entries = parse_offline_index(doc).expect("index");
        assert_eq!(entries[0].sender.as_deref(), Some("peer"));
        assert_eq!(entries[0].receivers.as_deref(), Some("peer;owner"));
        assert_eq!(entries[0].record_type.as_deref(), Some("1"));
    }

    #[test]
    fn an_unterminated_tag_is_rejected() {
        let doc = br#"<OffMsgRec Addr="0" Len="1" MsgID="{A}""#;
        assert!(matches!(
            parse_offline_index(doc),
            Err(OfflineIndexError::Malformed { .. })
        ));
    }
}
