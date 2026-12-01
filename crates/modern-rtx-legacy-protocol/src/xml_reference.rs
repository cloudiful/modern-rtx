//! Private shared entity handling for the offline XML parsers.
//!
//! The XML reader reports an entity or character reference as its own event
//! and leaves the reference name between `&` and `;`. An attribute value
//! keeps its reference text. This module resolves both forms back to the
//! text they stand for, refusing anything the XML specification does not
//! define. It exposes no public API beyond the crate.

/// Resolves the references in one raw text or attribute value.
///
/// The raw text keeps its reference text, as the XML reader stores it. The
/// five predefined entities and numeric character references are resolved;
/// every other name is refused.
pub(crate) fn decode(raw: &str) -> Option<String> {
    quick_xml::escape::unescape(raw)
        .ok()
        .map(|value| value.into_owned())
}

/// Builds the raw text of one entity or character reference.
///
/// The name is the text between `&` and `;`, for example `amp`, `lt` or
/// `#65`.
pub(crate) fn reference_raw(name: &str) -> String {
    format!("&{name};")
}
