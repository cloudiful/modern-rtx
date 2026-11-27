//! Shared inline-attachment primitives for chat messages.
//!
//! One message carries at most one inline object, rendered from a marker span in
//! `Txt`: `U+0018 <label><name> U+0019 <caption>`. The
//! label is the localized UI string (`图片: ` for images, `附件: ` for ordinary
//! files), and the object element is `<Img>` or `<File>` (`§32.5`).
//!
//! The type here names the two kinds and the text form shared by the composer
//! and the receiver. It performs no I/O and does not decide how the bytes move:
//! both kinds use the same port-8003 data plane.
//!
//! # Ordinary-file names
//!
//! [`validate_file_name`] bounds a display name before it is echoed by the API,
//! used in `Content-Disposition`, or written to the wire: no NUL or other
//! control code unit, no path separator, no `.`/`..`, no drive colon, and a
//! UTF-16 length bound. [`basename`] applies the receiver's rule (trim at the
//! last separator) so a peer that sends a path is still displayable as a name.

use core::fmt;

/// First code unit of an inline-object marker in `Txt`.
pub const ATTACHMENT_OPEN: u16 = 0x0018;

/// The code unit that closes an inline object's text span.
pub const ATTACHMENT_CLOSE: u16 = 0x0019;

/// The image label from the shipped `zh-cn` UI table (`C_ID_S_74`).
pub const IMAGE_LABEL: &str = "图片: ";

/// The ordinary-file label from the shipped `zh-cn` UI table (`C_ID_S_75`).
pub const FILE_LABEL: &str = "附件: ";

/// Maximum accepted UTF-16 code units of a received ordinary-file display name.
///
/// This is the receiver-side and store-side bound: the wire carries the name in
/// a bounded XML attribute, and this local policy also keeps a
/// `Content-Disposition` header well inside common header limits. It does **not**
/// apply to names this implementation sends: the port-8003 upload codec is
/// stricter (see [`MAX_OUTBOUND_FILE_NAME_UNITS`]).
pub const MAX_FILE_NAME_UNITS: usize = 255;

/// Maximum accepted UTF-16 code units of an ordinary-file name we send.
///
/// The upload codec carries the basename in a one-byte length field and rejects
/// anything above 127 code units (`image_upload::MAX_UPLOAD_STRING_UNITS`). A
/// name accepted here is therefore always encodable by both the upload and the
/// chat descriptor, so it cannot be persisted and then refused later.
pub const MAX_OUTBOUND_FILE_NAME_UNITS: usize = 127;

/// Largest ordinary file this implementation accepts or sends, in bytes.
///
/// A conservative local policy, deliberately below the image-side inline bound:
/// the bytes travel through the authenticated JSON request before reaching the
/// legacy file service. The image limit is unchanged.
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

/// The two inline object kinds one chat message can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttachmentKind {
    /// An inline image (`<Img>`, 12 attributes including `Hash`).
    Image,
    /// An ordinary file (`<File>`, 11 attributes, no `Hash`).
    File,
}

impl AttachmentKind {
    /// The element name on the wire.
    pub const fn element(self) -> &'static str {
        match self {
            Self::Image => "Img",
            Self::File => "File",
        }
    }

    /// The localized label the composer writes ahead of the name in `Txt`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Image => IMAGE_LABEL,
            Self::File => FILE_LABEL,
        }
    }

    /// Whether this is the image kind.
    pub const fn is_image(self) -> bool {
        matches!(self, Self::Image)
    }

    /// Whether this is the ordinary-file kind.
    pub const fn is_file(self) -> bool {
        matches!(self, Self::File)
    }
}

/// Why an ordinary-file display name was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileNameError {
    /// The name has no code units.
    Empty,
    /// The name exceeds the bound that applies to this direction.
    TooLong {
        /// Supplied code units.
        units: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// The name contains a NUL code unit.
    Nul {
        /// Raw `u16` index of the NUL.
        index: usize,
    },
    /// The name contains a control code unit.
    Control {
        /// Raw `u16` index of the control unit.
        index: usize,
    },
    /// The name contains a path separator or a drive colon.
    Separator {
        /// Raw `u16` index of the offending unit.
        index: usize,
    },
    /// The name is `.` or `..`.
    Reserved,
}

impl fmt::Display for FileNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("file name is empty"),
            Self::TooLong { units, max } => {
                write!(formatter, "file name has {units} code units, maximum {max}")
            }
            Self::Nul { index } => write!(formatter, "file name has a NUL at code unit {index}"),
            Self::Control { index } => {
                write!(
                    formatter,
                    "file name has a control unit at code unit {index}"
                )
            }
            Self::Separator { index } => {
                write!(
                    formatter,
                    "file name has a path separator at code unit {index}"
                )
            }
            Self::Reserved => formatter.write_str("file name is a reserved directory name"),
        }
    }
}

impl std::error::Error for FileNameError {}

fn is_control(unit: u16) -> bool {
    unit < 0x0020 || (0x007f..=0x009f).contains(&unit)
}

/// `/` and `\`.
fn is_path_separator(unit: u16) -> bool {
    unit == u16::from(b'/') || unit == u16::from(b'\\')
}

/// `/`, `\` and the drive colon.
fn is_separator(unit: u16) -> bool {
    is_path_separator(unit) || unit == u16::from(b':')
}

/// Validates an ordinary-file display name.
///
/// The rules are intentionally narrow: a caller-controlled name is later
/// echoed in JSON and in a response header, and a stored name is never used as
/// a filesystem path. Surrogate pairs are ordinary code units here; their
/// UTF-16 well-formedness is checked where the name becomes text.
pub fn validate_file_name(units: &[u16]) -> Result<(), FileNameError> {
    if units.is_empty() {
        return Err(FileNameError::Empty);
    }
    if units.len() > MAX_FILE_NAME_UNITS {
        return Err(FileNameError::TooLong {
            units: units.len(),
            max: MAX_FILE_NAME_UNITS,
        });
    }
    if units == [0x002e] || units == [0x002e, 0x002e] {
        return Err(FileNameError::Reserved);
    }
    for (index, &unit) in units.iter().enumerate() {
        if unit == 0 {
            return Err(FileNameError::Nul { index });
        }
        if is_separator(unit) {
            return Err(FileNameError::Separator { index });
        }
        if is_control(unit) {
            return Err(FileNameError::Control { index });
        }
    }
    Ok(())
}

/// The receiver's display name: the text after the last `/` or `\`.
///
/// A name without a separator is returned unchanged. An empty trailing segment
/// (a path ending in a separator) keeps the whole input, so the caller can
/// still validate it and fail closed instead of displaying nothing.
pub fn basename(units: &[u16]) -> &[u16] {
    let Some(position) = units.iter().rposition(|&unit| is_path_separator(unit)) else {
        return units;
    };
    let tail = &units[position + 1..];
    if tail.is_empty() { units } else { tail }
}

/// Validates the receiver's basename of a wire `FileName`.
pub fn validate_basename(units: &[u16]) -> Result<&[u16], FileNameError> {
    let name = basename(units);
    validate_file_name(name)?;
    Ok(name)
}

/// Validates the basename of a name this implementation is about to send.
///
/// The rules are [`validate_basename`]'s, plus the upload codec's
/// [`MAX_OUTBOUND_FILE_NAME_UNITS`] bound. The caller-controlled name is reduced
/// to a basename first, exactly as the stored display name will be, so the
/// length that is checked is the length that is persisted and uploaded.
pub fn validate_outbound_basename(units: &[u16]) -> Result<&[u16], FileNameError> {
    let name = validate_basename(units)?;
    if name.len() > MAX_OUTBOUND_FILE_NAME_UNITS {
        return Err(FileNameError::TooLong {
            units: name.len(),
            max: MAX_OUTBOUND_FILE_NAME_UNITS,
        });
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn kind_carries_the_element_and_label() {
        assert_eq!(AttachmentKind::Image.element(), "Img");
        assert_eq!(AttachmentKind::File.element(), "File");
        assert_eq!(AttachmentKind::Image.label(), "图片: ");
        assert_eq!(AttachmentKind::File.label(), "附件: ");
        assert!(AttachmentKind::File.is_file());
        assert!(!AttachmentKind::File.is_image());
    }

    #[test]
    fn a_plain_name_is_accepted_and_kept() {
        let name = units("季度报告 2026.pdf");
        assert_eq!(validate_file_name(&name), Ok(()));
        assert_eq!(basename(&name), &name[..]);
    }

    #[test]
    fn the_receiver_trims_a_sent_path_to_its_basename() {
        for path in [
            "C:\\docs\\report.pdf",
            "/home/alice/report.pdf",
            "a/b\\c.txt",
        ] {
            let name = units(path);
            let trimmed = validate_basename(&name).expect("safe basename");
            assert_eq!(
                String::from_utf16(trimmed).expect("text"),
                path.rsplit(['/', '\\']).next().expect("segment")
            );
        }
    }

    #[test]
    fn separators_traversal_and_controls_are_refused() {
        for (text, expected) in [
            ("a/b", FileNameError::Separator { index: 1 }),
            ("a\\b", FileNameError::Separator { index: 1 }),
            ("C:file", FileNameError::Separator { index: 1 }),
        ] {
            assert_eq!(validate_file_name(&units(text)), Err(expected));
        }
        assert_eq!(validate_file_name(&[]), Err(FileNameError::Empty));
        assert_eq!(
            validate_file_name(&units(".")),
            Err(FileNameError::Reserved)
        );
        assert_eq!(
            validate_file_name(&units("..")),
            Err(FileNameError::Reserved)
        );
        assert_eq!(
            validate_file_name(&units("a\u{0}b")),
            Err(FileNameError::Nul { index: 1 })
        );
        assert_eq!(
            validate_file_name(&units("a\u{7}b")),
            Err(FileNameError::Control { index: 1 })
        );
    }

    #[test]
    fn an_over_long_name_is_refused() {
        let name = vec![b'a' as u16; MAX_FILE_NAME_UNITS + 1];
        assert_eq!(
            validate_file_name(&name),
            Err(FileNameError::TooLong {
                units: MAX_FILE_NAME_UNITS + 1,
                max: MAX_FILE_NAME_UNITS,
            })
        );
    }

    #[test]
    fn an_inbound_name_may_be_wider_than_a_sent_one() {
        let inbound = vec![b'a' as u16; MAX_FILE_NAME_UNITS];
        assert_eq!(validate_basename(&inbound), Ok(&inbound[..]));
        assert_eq!(
            validate_outbound_basename(&inbound),
            Err(FileNameError::TooLong {
                units: MAX_FILE_NAME_UNITS,
                max: MAX_OUTBOUND_FILE_NAME_UNITS,
            })
        );
    }

    #[test]
    fn the_outbound_bound_is_127_code_units() {
        let exact = vec![b'a' as u16; MAX_OUTBOUND_FILE_NAME_UNITS];
        assert_eq!(validate_outbound_basename(&exact), Ok(&exact[..]));

        let mut over = exact.clone();
        over.push(b'b' as u16);
        assert_eq!(
            validate_outbound_basename(&over),
            Err(FileNameError::TooLong {
                units: MAX_OUTBOUND_FILE_NAME_UNITS + 1,
                max: MAX_OUTBOUND_FILE_NAME_UNITS,
            })
        );
    }

    #[test]
    fn an_outbound_name_is_measured_in_utf16_units_including_surrogate_pairs() {
        // Each emoji is two code units. 61 of them plus "x.txt" is exactly 127
        // units, while 62 emoji plus ".txt" is 128 and must be refused.
        let mut fits = "\u{1f600}".repeat(61).encode_utf16().collect::<Vec<_>>();
        fits.extend("x.txt".encode_utf16());
        assert_eq!(fits.len(), MAX_OUTBOUND_FILE_NAME_UNITS);
        assert_eq!(validate_outbound_basename(&fits), Ok(&fits[..]));

        let mut over = "\u{1f600}".repeat(62).encode_utf16().collect::<Vec<_>>();
        over.extend(".txt".encode_utf16());
        assert_eq!(
            validate_outbound_basename(&over),
            Err(FileNameError::TooLong {
                units: MAX_OUTBOUND_FILE_NAME_UNITS + 1,
                max: MAX_OUTBOUND_FILE_NAME_UNITS,
            })
        );
    }

    #[test]
    fn an_outbound_name_is_trimmed_before_its_length_is_checked() {
        // A path is reduced to its basename first, so a long directory prefix
        // cannot make a short, sendable file name look too long.
        let path = "/".to_owned() + &"d".repeat(400) + "/季度报告 2026年.pdf";
        let units: Vec<u16> = path.encode_utf16().collect();
        let name = validate_outbound_basename(&units).expect("the basename fits");
        assert_eq!(
            String::from_utf16(name).expect("text"),
            "季度报告 2026年.pdf"
        );

        // The same prefix over a basename that is itself too long is refused
        // for its length, and the bound reported is the outbound one.
        let long = "报告".repeat(70) + ".pdf";
        let path = "/".to_owned() + &"d".repeat(400) + "/" + &long;
        let units: Vec<u16> = path.encode_utf16().collect();
        assert_eq!(
            validate_outbound_basename(&units),
            Err(FileNameError::TooLong {
                units: long.encode_utf16().count(),
                max: MAX_OUTBOUND_FILE_NAME_UNITS,
            })
        );
    }
}
