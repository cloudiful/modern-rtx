//! Offline strictly bounded `RTXCData` String-item XML serializer.
//!
//! This module builds an explicit outer `RTXCData` document from a caller
//! ordered list of UTF-16 key/value pairs. The output is a sequence of UTF-16
//! code units without a terminator, declaration, byte-order mark or formatting
//! whitespace: `<RTXCData>` followed by one `<Item Key="KEY"
//! Type="String">VALUE</Item>` element per input item in caller order, followed
//! by `</RTXCData>`.
//!
//! The profile promises structure and character fidelity only. It performs no
//! native MSXML serialization, inbound XML parsing, nested `RTXMsg` generation
//! or validation, ACP/UTF-8/BSTR conversion, sorting, normalization or default
//! content/metadata/recipient synthesis. Whether a legacy peer accepts the
//! bytes is unverified; the independent profile does not claim legacy peer
//! acceptance or byte parity with a DOM serializer.
//!
//! Escaping is fixed: `&`/`<`/`>` in keys and values become `&amp;`/`&lt;`/
//! `&gt;`; `"` in keys becomes `&quot;` while `'` in keys and both quotes in
//! values are preserved; carriage return in values becomes `&#13;` while line
//! feed and tab are preserved; tab/line feed/carriage return in keys become
//! `&#9;`/`&#10;`/`&#13;`. All other legal code units are preserved verbatim,
//! including valid surrogate pairs. Nested XML, CDATA, DTD and entity literals
//! are treated as ordinary text and receive only the same escaping; only the
//! predefined entities and the three decimal character references above are
//! ever generated. A literal `&amp;` input therefore encodes as `&amp;amp;`
//! because no preparsing occurs.
//!
//! Validation is strict UTF-16 plus XML 1.0 fifth-edition `Char`: NUL is
//! rejected, a high surrogate must be followed by a low surrogate, lone
//! surrogates are rejected at their raw `u16` index, and controls outside
//! `#x9`/`#xA`/`#xD`/`#x20..#xD7FF`/`#xE000..#xFFFD`/`#x10000..#x10FFFF` are
//! rejected, including the remaining C0 controls and `FFFE`/`FFFF`. A valid
//! supplementary pair is always accepted, including supplementary code points
//! ending in `FFFE`/`FFFF`; no broader Unicode noncharacter ban is invented.
//! `FEFF` is preserved as an ordinary value/attribute character. Keys may be
//! empty, values may be empty, and duplicate keys are rejected by exact
//! code-unit equality without case folding or normalization. Caller order is
//! preserved; native map iteration order is unknown and is not reproduced.
//!
//! Output length excludes the terminator. A later codec adds its own counted
//! string NUL; this serializer never pre-adds one. The local limits
//! [`MAX_PROPERTY_XML_ITEMS`] and [`MAX_PROPERTY_XML_UNITS`] are profile
//! bounds, not universal RTX limits. A serializer success does not guarantee
//! that the existing `0x0c00` body/cipher caps will accept the bytes.

use core::fmt;

use crate::xml_text::{XmlContext, XmlTextError, escaped_len, push_escaped, validate};

/// Maximum accepted items in the local `RTXCData` String-item profile.
///
/// This is a local serializer bound, not a universal RTX limit.
pub const MAX_PROPERTY_XML_ITEMS: usize = 256;

/// Maximum accepted serialized output code units, excluding any terminator.
///
/// This is a local serializer bound, not a universal RTX limit. It is
/// independent of the existing `0x0c00` body/cipher caps.
pub const MAX_PROPERTY_XML_UNITS: usize = 32_766;

/// One borrowed UTF-16 key/value pair for [`build_property_xml`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StringProperty<'a> {
    /// Key code units without a terminator; may be empty.
    pub key: &'a [u16],
    /// Value code units without a terminator; may be empty.
    pub value: &'a [u16],
}

/// Explicit caller limits for [`build_property_xml`].
///
/// There is no default; every caller supplies both bounds explicitly. Values
/// above [`MAX_PROPERTY_XML_ITEMS`] or [`MAX_PROPERTY_XML_UNITS`] are rejected
/// with [`PropertyXmlError::InvalidLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertyXmlLimits {
    /// Maximum accepted item count, in `0..=256`.
    pub max_items: usize,
    /// Maximum accepted serialized output units, in `0..=32766`.
    pub max_output_units: usize,
}

/// A field inside one [`StringProperty`], used in validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyXmlField {
    /// The key field.
    Key,
    /// The value field.
    Value,
}

impl fmt::Display for PropertyXmlField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key => f.write_str("key"),
            Self::Value => f.write_str("value"),
        }
    }
}

/// Failure while validating or serializing an `RTXCData` String-item document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyXmlError {
    /// Limits exceed the local profile bounds.
    InvalidLimits,
    /// Item count exceeds the caller limit.
    TooManyItems {
        /// Supplied item count.
        count: usize,
        /// Caller maximum.
        max: usize,
    },
    /// A field contains an embedded NUL code unit.
    EmbeddedNul {
        /// Item index containing the NUL.
        item: usize,
        /// Field containing the NUL.
        field: PropertyXmlField,
        /// Raw `u16` index of the NUL within the field.
        index: usize,
    },
    /// A field contains a lone or truncated surrogate at the raw index.
    InvalidUtf16 {
        /// Item index containing the malformed unit.
        item: usize,
        /// Field containing the malformed unit.
        field: PropertyXmlField,
        /// Raw `u16` index of the offending unit within the field.
        index: usize,
    },
    /// A field contains a code unit or pair outside the XML `Char` profile.
    InvalidXmlChar {
        /// Item index containing the rejected character.
        item: usize,
        /// Field containing the rejected character.
        field: PropertyXmlField,
        /// Raw `u16` index of the offending unit within the field.
        index: usize,
    },
    /// Two items carry exactly equal key code units.
    DuplicateKey {
        /// Smaller item index with the repeated key.
        first: usize,
        /// Larger item index repeating the key.
        second: usize,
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

impl fmt::Display for PropertyXmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("invalid limits"),
            Self::TooManyItems { count, max } => {
                write!(f, "too many items: {count} exceeds maximum {max}")
            }
            Self::EmbeddedNul { item, field, index } => {
                write!(
                    f,
                    "item {item} {field} contains an embedded NUL at code unit {index}"
                )
            }
            Self::InvalidUtf16 { item, field, index } => {
                write!(
                    f,
                    "item {item} {field} contains malformed UTF-16 at code unit {index}"
                )
            }
            Self::InvalidXmlChar { item, field, index } => {
                write!(
                    f,
                    "item {item} {field} contains a rejected XML character at code unit {index}"
                )
            }
            Self::DuplicateKey { first, second } => {
                write!(f, "duplicate key: item {first} and item {second} match")
            }
            Self::TooLong { units, max } => {
                write!(f, "output has {units} code units, maximum {max}")
            }
            Self::LengthOverflow => f.write_str("output length calculation overflowed"),
        }
    }
}

impl std::error::Error for PropertyXmlError {}

const ROOT_OPEN: &[u16] = &[
    0x003C, 0x0052, 0x0054, 0x0058, 0x0043, 0x0044, 0x0061, 0x0074, 0x0061, 0x003E,
];
const ROOT_CLOSE: &[u16] = &[
    0x003C, 0x002F, 0x0052, 0x0054, 0x0058, 0x0043, 0x0044, 0x0061, 0x0074, 0x0061, 0x003E,
];
const ITEM_OPEN_PREFIX: &[u16] = &[
    0x003C, 0x0049, 0x0074, 0x0065, 0x006D, 0x0020, 0x004B, 0x0065, 0x0079, 0x003D, 0x0022,
];
const ITEM_MIDDLE: &[u16] = &[
    0x0022, 0x0020, 0x0054, 0x0079, 0x0070, 0x0065, 0x003D, 0x0022, 0x0053, 0x0074, 0x0072, 0x0069,
    0x006E, 0x0067, 0x0022, 0x003E,
];
const ITEM_CLOSE: &[u16] = &[0x003C, 0x002F, 0x0049, 0x0074, 0x0065, 0x006D, 0x003E];

fn validate_field(
    item: usize,
    field: PropertyXmlField,
    units: &[u16],
) -> Result<(), PropertyXmlError> {
    validate(units).map_err(|error| match error {
        XmlTextError::EmbeddedNul { index } => PropertyXmlError::EmbeddedNul { item, field, index },
        XmlTextError::InvalidUtf16 { index } => {
            PropertyXmlError::InvalidUtf16 { item, field, index }
        }
        XmlTextError::InvalidXmlChar { index } => {
            PropertyXmlError::InvalidXmlChar { item, field, index }
        }
        XmlTextError::LengthOverflow => PropertyXmlError::LengthOverflow,
    })
}

fn escaped_key_len(units: &[u16]) -> Result<usize, PropertyXmlError> {
    escaped_len(units, XmlContext::Attribute).map_err(|_| PropertyXmlError::LengthOverflow)
}

fn escaped_value_len(units: &[u16]) -> Result<usize, PropertyXmlError> {
    escaped_len(units, XmlContext::Text).map_err(|_| PropertyXmlError::LengthOverflow)
}

fn push_escaped_key(out: &mut Vec<u16>, units: &[u16]) {
    push_escaped(out, units, XmlContext::Attribute);
}

fn push_escaped_value(out: &mut Vec<u16>, units: &[u16]) {
    push_escaped(out, units, XmlContext::Text);
}

/// Builds a strictly bounded outer `RTXCData` String-item document.
///
/// The items are serialized in caller order with the fixed escaping profile;
/// no sorting, normalization, declaration, byte-order mark, formatting
/// whitespace or terminator is added. Validation order is limits, item count,
/// per-item key-then-value scan from left to right (NUL before malformed
/// UTF-16 before rejected XML character), duplicate keys by ascending second
/// index, then the fully escaped output length against the caller cap. No
/// partial output is returned and the inputs are never modified.
///
/// The returned units exclude any terminator. A later `0x0c00` codec adds its
/// own counted NUL. Success here does not guarantee that the existing body or
/// cipher caps will accept the bytes.
pub fn build_property_xml(
    items: &[StringProperty<'_>],
    limits: &PropertyXmlLimits,
) -> Result<Vec<u16>, PropertyXmlError> {
    if limits.max_items > MAX_PROPERTY_XML_ITEMS || limits.max_output_units > MAX_PROPERTY_XML_UNITS
    {
        return Err(PropertyXmlError::InvalidLimits);
    }
    if items.len() > limits.max_items {
        return Err(PropertyXmlError::TooManyItems {
            count: items.len(),
            max: limits.max_items,
        });
    }
    for (item, property) in items.iter().enumerate() {
        validate_field(item, PropertyXmlField::Key, property.key)?;
        validate_field(item, PropertyXmlField::Value, property.value)?;
    }
    for second in 1..items.len() {
        for first in 0..second {
            if items[first].key == items[second].key {
                return Err(PropertyXmlError::DuplicateKey { first, second });
            }
        }
    }
    let mut total = ROOT_OPEN
        .len()
        .checked_add(ROOT_CLOSE.len())
        .ok_or(PropertyXmlError::LengthOverflow)?;
    for property in items {
        total = total
            .checked_add(ITEM_OPEN_PREFIX.len())
            .ok_or(PropertyXmlError::LengthOverflow)?;
        total = total
            .checked_add(escaped_key_len(property.key)?)
            .ok_or(PropertyXmlError::LengthOverflow)?;
        total = total
            .checked_add(ITEM_MIDDLE.len())
            .ok_or(PropertyXmlError::LengthOverflow)?;
        total = total
            .checked_add(escaped_value_len(property.value)?)
            .ok_or(PropertyXmlError::LengthOverflow)?;
        total = total
            .checked_add(ITEM_CLOSE.len())
            .ok_or(PropertyXmlError::LengthOverflow)?;
    }
    if total > limits.max_output_units {
        return Err(PropertyXmlError::TooLong {
            units: total,
            max: limits.max_output_units,
        });
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(ROOT_OPEN);
    for property in items {
        out.extend_from_slice(ITEM_OPEN_PREFIX);
        push_escaped_key(&mut out, property.key);
        out.extend_from_slice(ITEM_MIDDLE);
        push_escaped_value(&mut out, property.value);
        out.extend_from_slice(ITEM_CLOSE);
    }
    out.extend_from_slice(ROOT_CLOSE);
    debug_assert_eq!(out.len(), total);
    Ok(out)
}
