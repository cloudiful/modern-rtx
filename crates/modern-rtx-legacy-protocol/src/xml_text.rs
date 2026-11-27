//! Private shared UTF-16 and XML character handling for the offline XML serializers.
//!
//! This module carries only the strict validation, checked escaped-length and
//! escaped-push logic required by both the outer `RTXCData` serializer and the
//! inner `RTXMsg` serializer. It exposes no public API beyond the crate.

use core::fmt;

/// Escaping context for shared text handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XmlContext {
    /// Element-text context (`&`, `<`, `>` and carriage return escaped).
    Text,
    /// Attribute-value context (additionally `"` and tab/line feed escaped).
    Attribute,
}

/// Private validation failure carrying only the raw `u16` index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XmlTextError {
    /// Embedded NUL at the raw index.
    EmbeddedNul {
        /// Raw `u16` index within the scanned slice.
        index: usize,
    },
    /// Lone or truncated surrogate at the raw index.
    InvalidUtf16 {
        /// Raw `u16` index within the scanned slice.
        index: usize,
    },
    /// Code unit outside the XML `Char` profile at the raw index.
    InvalidXmlChar {
        /// Raw `u16` index within the scanned slice.
        index: usize,
    },
    /// Checked length calculation overflowed.
    LengthOverflow,
}

impl fmt::Display for XmlTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmbeddedNul { index } => {
                write!(f, "embedded NUL at code unit {index}")
            }
            Self::InvalidUtf16 { index } => {
                write!(f, "malformed UTF-16 at code unit {index}")
            }
            Self::InvalidXmlChar { index } => {
                write!(f, "rejected XML character at code unit {index}")
            }
            Self::LengthOverflow => f.write_str("length calculation overflowed"),
        }
    }
}

impl std::error::Error for XmlTextError {}

const ESC_AMP: &[u16] = &[0x0026, 0x0061, 0x006D, 0x0070, 0x003B];
const ESC_LT: &[u16] = &[0x0026, 0x006C, 0x0074, 0x003B];
const ESC_GT: &[u16] = &[0x0026, 0x0067, 0x0074, 0x003B];
const ESC_QUOT: &[u16] = &[0x0026, 0x0071, 0x0075, 0x006F, 0x0074, 0x003B];
const ESC_TAB: &[u16] = &[0x0026, 0x0023, 0x0039, 0x003B];
const ESC_LF: &[u16] = &[0x0026, 0x0023, 0x0031, 0x0030, 0x003B];
const ESC_CR: &[u16] = &[0x0026, 0x0023, 0x0031, 0x0033, 0x003B];

fn is_high(unit: u16) -> bool {
    (0xD800..=0xDBFF).contains(&unit)
}

fn is_low(unit: u16) -> bool {
    (0xDC00..=0xDFFF).contains(&unit)
}

fn is_xml_bmp(unit: u16) -> bool {
    unit == 0x0009
        || unit == 0x000A
        || unit == 0x000D
        || (0x0020..=0xD7FF).contains(&unit)
        || (0xE000..=0xFFFD).contains(&unit)
}

/// Validates strict well-formed UTF-16 plus XML 1.0 fifth-edition `Char`.
pub(crate) fn validate(units: &[u16]) -> Result<(), XmlTextError> {
    let mut index = 0_usize;
    while index < units.len() {
        let unit = units[index];
        if unit == 0 {
            return Err(XmlTextError::EmbeddedNul { index });
        }
        if is_high(unit) {
            let followed = index
                .checked_add(1)
                .and_then(|next| units.get(next).copied())
                .is_some_and(is_low);
            if !followed {
                return Err(XmlTextError::InvalidUtf16 { index });
            }
            index = index.checked_add(2).ok_or(XmlTextError::LengthOverflow)?;
            continue;
        }
        if is_low(unit) {
            return Err(XmlTextError::InvalidUtf16 { index });
        }
        if !is_xml_bmp(unit) {
            return Err(XmlTextError::InvalidXmlChar { index });
        }
        index = index.checked_add(1).ok_or(XmlTextError::LengthOverflow)?;
    }
    Ok(())
}

/// Computes the checked escaped output length for the given context.
pub(crate) fn escaped_len(units: &[u16], context: XmlContext) -> Result<usize, XmlTextError> {
    let mut total = 0_usize;
    let mut index = 0_usize;
    while index < units.len() {
        let unit = units[index];
        let step: usize;
        let add: usize;
        if is_high(unit) {
            step = 2;
            add = 2;
        } else {
            step = 1;
            add = match (context, unit) {
                (_, 0x0026) => ESC_AMP.len(),
                (_, 0x003C) => ESC_LT.len(),
                (_, 0x003E) => ESC_GT.len(),
                (XmlContext::Attribute, 0x0022) => ESC_QUOT.len(),
                (XmlContext::Attribute, 0x0009) => ESC_TAB.len(),
                (XmlContext::Attribute, 0x000A) => ESC_LF.len(),
                (_, 0x000D) => ESC_CR.len(),
                _ => 1,
            };
        }
        total = total.checked_add(add).ok_or(XmlTextError::LengthOverflow)?;
        index = index
            .checked_add(step)
            .ok_or(XmlTextError::LengthOverflow)?;
    }
    Ok(total)
}

/// Pushes the context-escaped form of already-validated units.
pub(crate) fn push_escaped(out: &mut Vec<u16>, units: &[u16], context: XmlContext) {
    let mut index = 0_usize;
    while index < units.len() {
        let unit = units[index];
        if is_high(unit) {
            out.push(unit);
            out.push(units[index + 1]);
            index += 2;
            continue;
        }
        match (context, unit) {
            (_, 0x0026) => out.extend_from_slice(ESC_AMP),
            (_, 0x003C) => out.extend_from_slice(ESC_LT),
            (_, 0x003E) => out.extend_from_slice(ESC_GT),
            (XmlContext::Attribute, 0x0022) => out.extend_from_slice(ESC_QUOT),
            (XmlContext::Attribute, 0x0009) => out.extend_from_slice(ESC_TAB),
            (XmlContext::Attribute, 0x000A) => out.extend_from_slice(ESC_LF),
            (_, 0x000D) => out.extend_from_slice(ESC_CR),
            _ => out.push(unit),
        }
        index += 1;
    }
}
