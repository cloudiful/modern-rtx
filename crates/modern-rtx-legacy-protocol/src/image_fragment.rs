//! Strict parsing and reassembly of the port-8003 `0x0005` image fragments.
//!
//! The capture and the `FileCom.dll` handler agree on one positional body:
//!
//! ```text
//! BE16 name_byte_len | UTF-16LE name (NUL included) |
//! BE32 total | BE32 index | BE32 reserved | BE16 payload_len | payload
//! ```
//!
//! The name is the transfer identifier (`FID`), **not** the chat `FileName`.
//! `total` is the fragment count, `index` is this fragment's zero-based
//! position, `reserved` was `0` in every captured fragment and has no proven
//! meaning, and the `BE16` payload length is authoritative. The fragments are
//! sent in the clear on the 8003 connection; they are not protected bodies.
//!
//! # What is proven, and what is not
//!
//! The layout and the end-of-stream rule (`index == total - 1`) are proven by
//! code and capture. The `reserved` field is preserved only; this module does
//! not assign it a meaning. Ordering is by `index`, not arrival order. A small
//! image may arrive as one fragment, but that was not observed, so nothing
//! here assumes it beyond accepting `total == 1`.
//!
//! # Limits
//!
//! Every field is bounded before it is read: the name must fit the body and
//! the caller's code-unit limit, `total` must be nonzero and at most
//! [`ImageFragmentLimits::max_fragments`], `index` must be below `total`, the
//! payload must be nonzero and fit both the body and
//! [`ImageFragmentLimits::max_payload_bytes`], and the record must end exactly
//! at the end of the body. The assembler keeps at most
//! [`ImageFragmentLimits::max_image_bytes`] and rejects duplicate indices,
//! inconsistent name/total/reserved values and a declared size above the
//! limit. No length is trusted for allocation before it is checked.
//!
//! This module performs no network I/O, derives no key and never sees the
//! chat `KEY` attribute.

use core::fmt;
use std::collections::BTreeMap;

use crate::frame::{FrameError, decode};

/// Command word of one image fragment on the file service port.
pub const IMAGE_FRAGMENT_COMMAND: u16 = 0x0005;

/// Fixed part of the body around the name and payload, in bytes.
pub const IMAGE_FRAGMENT_HEADER_LEN: usize = 2 + 4 + 4 + 4 + 2;

/// Absolute ceiling on the fragment count this crate accepts.
///
/// The field is a `BE32`; the capture used 126. The ceiling is a resource
/// policy, not a wire fact.
pub const MAX_IMAGE_FRAGMENTS: u32 = 1_048_576;

/// Absolute ceiling on one fragment's payload; the capture used 1024 bytes.
pub const MAX_IMAGE_PAYLOAD_BYTES: usize = 65_535;

/// Absolute ceiling on one fragment's name, in UTF-16 code units.
pub const MAX_IMAGE_NAME_UNITS: usize = 4096;

/// Absolute ceiling on one reassembled image, a local resource policy.
pub const MAX_IMAGE_FILE_BYTES: usize = 512 * 1024 * 1024;

/// Caller limits for one fragment and one reassembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageFragmentLimits {
    /// Maximum accepted complete frame length, in `14..=8192`.
    pub max_frame_total: u16,
    /// Maximum accepted name length in UTF-16 code units, `1..=4096`.
    pub max_name_units: usize,
    /// Maximum accepted payload length of one fragment, `1..=65535`.
    pub max_payload_bytes: usize,
    /// Maximum accepted fragment count, `1..=1_048_576`.
    pub max_fragments: u32,
    /// Maximum accepted total bytes of one reassembled image, `1..=512 MiB`.
    pub max_image_bytes: usize,
}

impl ImageFragmentLimits {
    /// The limits suggested by the capture and the crate's resource policy.
    pub const DEFAULT: Self = Self {
        max_frame_total: 8192,
        max_name_units: 256,
        max_payload_bytes: 2048,
        max_fragments: 65_536,
        max_image_bytes: 64 * 1024 * 1024,
    };

    fn check(self) -> Result<(), ImageFragmentError> {
        if self.max_frame_total < crate::frame::LENGTH_BASE
            || self.max_frame_total > 8192
            || self.max_name_units == 0
            || self.max_name_units > MAX_IMAGE_NAME_UNITS
            || self.max_payload_bytes == 0
            || self.max_payload_bytes > MAX_IMAGE_PAYLOAD_BYTES
            || self.max_fragments == 0
            || self.max_fragments > MAX_IMAGE_FRAGMENTS
            || self.max_image_bytes == 0
            || self.max_image_bytes > MAX_IMAGE_FILE_BYTES
        {
            return Err(ImageFragmentError::InvalidLimits);
        }
        Ok(())
    }
}

impl Default for ImageFragmentLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// One parsed `0x0005` body.
///
/// The payload borrows the supplied body. The container deliberately has no
/// `Debug` implementation, so an incidental log cannot dump image bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ImageFragment<'a> {
    /// The transfer identifier (`FID`) without its terminating NUL.
    pub name: Vec<u16>,
    /// Declared fragment count.
    pub total: u32,
    /// This fragment's zero-based index.
    pub index: u32,
    /// The invariant `BE32` at body offset 84; meaning unproven.
    pub reserved: u32,
    /// This fragment's bytes, borrowed from the body.
    pub payload: &'a [u8],
}

/// Failure while parsing or reassembling image fragments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFragmentError {
    /// The supplied limits are outside the accepted ranges.
    InvalidLimits,
    /// The complete frame was invalid.
    Frame(FrameError),
    /// The frame command is not [`IMAGE_FRAGMENT_COMMAND`].
    UnexpectedCommand {
        /// Observed command word.
        command: u16,
    },
    /// The body ends before a fixed field or the name.
    TooShort {
        /// Supplied body length.
        len: usize,
        /// Required length at that step.
        min: usize,
    },
    /// The declared name byte length exceeds the body.
    NameTruncated {
        /// Declared byte length.
        len: usize,
        /// Bytes available after the length field.
        available: usize,
    },
    /// The declared name byte length is not a whole number of code units.
    OddNameLength {
        /// Declared byte length.
        len: usize,
    },
    /// The name has no code units before its terminator.
    EmptyName,
    /// The name does not end with a NUL code unit.
    UnterminatedName,
    /// A NUL code unit appears before the final one.
    InteriorNul {
        /// Index of the offending code unit.
        index: usize,
    },
    /// The name exceeds the caller's code-unit limit.
    NameTooLong {
        /// Supplied code units.
        units: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// The declared fragment count is zero.
    ZeroTotal,
    /// The declared fragment count exceeds the caller's limit.
    TotalTooLarge {
        /// Declared count.
        total: u32,
        /// Accepted maximum.
        max: u32,
    },
    /// The fragment index is not below the declared total.
    IndexOutOfRange {
        /// Declared index.
        index: u32,
        /// Declared total.
        total: u32,
    },
    /// The payload length is zero.
    ZeroPayload,
    /// The payload length exceeds the caller's per-fragment limit.
    PayloadTooLong {
        /// Declared length.
        len: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// The declared payload does not fit the body.
    PayloadTruncated {
        /// Declared length.
        len: usize,
        /// Bytes available after the length field.
        available: usize,
    },
    /// Bytes remain after the declared payload.
    TrailingBytes {
        /// Body offset just past the payload.
        used: usize,
        /// Supplied body length.
        len: usize,
    },
    /// A later fragment declares a different name.
    NameChanged,
    /// A later fragment declares a different total.
    TotalChanged {
        /// Total the assembly started with.
        expected: u32,
        /// Total this fragment declares.
        observed: u32,
    },
    /// A later fragment carries a different reserved value.
    ReservedChanged {
        /// Reserved value the assembly started with.
        expected: u32,
        /// Reserved value this fragment carries.
        observed: u32,
    },
    /// The same index arrived twice.
    DuplicateFragment {
        /// The duplicated index.
        index: u32,
    },
    /// Adding this fragment would exceed the image byte limit.
    ImageTooLarge {
        /// Required bytes.
        required: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// The assembly is not complete yet.
    Incomplete {
        /// Fragments received so far.
        received: u32,
        /// Fragments the stream declares.
        total: u32,
    },
}

impl fmt::Display for ImageFragmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => {
                f.write_str("image fragment limits are outside the accepted ranges")
            }
            Self::Frame(error) => write!(f, "image fragment frame: {error}"),
            Self::UnexpectedCommand { command } => {
                write!(f, "image fragment command {command:#06x} is not 0x0005")
            }
            Self::TooShort { len, min } => {
                write!(f, "image fragment body length {len} is below {min}")
            }
            Self::NameTruncated { len, available } => {
                write!(
                    f,
                    "image fragment name length {len} exceeds {available} available"
                )
            }
            Self::OddNameLength { len } => {
                write!(f, "image fragment name byte length {len} is not even")
            }
            Self::EmptyName => f.write_str("image fragment name is empty"),
            Self::UnterminatedName => f.write_str("image fragment name has no NUL terminator"),
            Self::InteriorNul { index } => {
                write!(f, "image fragment name has a NUL at code unit {index}")
            }
            Self::NameTooLong { units, max } => {
                write!(
                    f,
                    "image fragment name has {units} code units, maximum {max}"
                )
            }
            Self::ZeroTotal => f.write_str("image fragment total is zero"),
            Self::TotalTooLarge { total, max } => {
                write!(f, "image fragment total {total} exceeds {max}")
            }
            Self::IndexOutOfRange { index, total } => {
                write!(f, "image fragment index {index} is not below total {total}")
            }
            Self::ZeroPayload => f.write_str("image fragment payload is empty"),
            Self::PayloadTooLong { len, max } => {
                write!(f, "image fragment payload {len} exceeds {max}")
            }
            Self::PayloadTruncated { len, available } => {
                write!(
                    f,
                    "image fragment payload {len} exceeds {available} available"
                )
            }
            Self::TrailingBytes { used, len } => {
                write!(
                    f,
                    "image fragment ends at {used} but {len} bytes were supplied"
                )
            }
            Self::NameChanged => f.write_str("image fragment name changed within one stream"),
            Self::TotalChanged { expected, observed } => {
                write!(
                    f,
                    "image fragment total changed from {expected} to {observed}"
                )
            }
            Self::ReservedChanged { expected, observed } => {
                write!(
                    f,
                    "image fragment reserved field changed from {expected} to {observed}"
                )
            }
            Self::DuplicateFragment { index } => {
                write!(f, "image fragment index {index} arrived twice")
            }
            Self::ImageTooLarge { required, max } => {
                write!(
                    f,
                    "image fragment stream needs {required} bytes, maximum {max}"
                )
            }
            Self::Incomplete { received, total } => {
                write!(
                    f,
                    "image fragment stream has {received} of {total} fragments"
                )
            }
        }
    }
}

impl std::error::Error for ImageFragmentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

impl From<FrameError> for ImageFragmentError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

fn read_u16(body: &[u8], offset: usize) -> Option<u16> {
    let bytes = body.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(body: &[u8], offset: usize) -> Option<u32> {
    let bytes = body.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Decodes one complete `0x0005` frame and parses its plaintext body.
///
/// The frame body is sent in the clear on the file service connection, so no
/// key is involved.
pub fn parse_image_fragment_frame<'a>(
    frame_bytes: &'a [u8],
    limits: &ImageFragmentLimits,
) -> Result<ImageFragment<'a>, ImageFragmentError> {
    limits.check()?;
    let frame = decode(frame_bytes, limits.max_frame_total)?;
    if frame.header.type_word != IMAGE_FRAGMENT_COMMAND {
        return Err(ImageFragmentError::UnexpectedCommand {
            command: frame.header.type_word,
        });
    }
    parse_image_fragment_body(frame.body, limits)
}

/// Parses one plaintext `0x0005` body.
///
/// The returned payload borrows `body`. `name` excludes the terminating NUL;
/// an empty name, an odd byte length, a missing terminator, an interior NUL and
/// any name or payload above the limits are rejected. The final payload byte
/// must be the final body byte.
pub fn parse_image_fragment_body<'a>(
    body: &'a [u8],
    limits: &ImageFragmentLimits,
) -> Result<ImageFragment<'a>, ImageFragmentError> {
    limits.check()?;
    let name_len = read_u16(body, 0)
        .map(usize::from)
        .ok_or(ImageFragmentError::TooShort {
            len: body.len(),
            min: IMAGE_FRAGMENT_HEADER_LEN,
        })?;
    let name_start: usize = 2;
    if name_len == 0 {
        return Err(ImageFragmentError::EmptyName);
    }
    if !name_len.is_multiple_of(2) {
        return Err(ImageFragmentError::OddNameLength { len: name_len });
    }
    let units = name_len / 2;
    if units > limits.max_name_units {
        return Err(ImageFragmentError::NameTooLong {
            units,
            max: limits.max_name_units,
        });
    }
    let name_end = name_start
        .checked_add(name_len)
        .ok_or(ImageFragmentError::TooShort {
            len: body.len(),
            min: IMAGE_FRAGMENT_HEADER_LEN,
        })?;
    if name_end > body.len() {
        return Err(ImageFragmentError::NameTruncated {
            len: name_len,
            available: body.len().saturating_sub(name_start),
        });
    }
    let mut name = Vec::with_capacity(units);
    for chunk in body[name_start..name_end].as_chunks::<2>().0 {
        name.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let Some(last) = name.last() else {
        return Err(ImageFragmentError::EmptyName);
    };
    if *last != 0 {
        return Err(ImageFragmentError::UnterminatedName);
    }
    name.pop();
    if name.is_empty() {
        return Err(ImageFragmentError::EmptyName);
    }
    if let Some(index) = name.iter().position(|&unit| unit == 0) {
        return Err(ImageFragmentError::InteriorNul { index });
    }

    let total = read_u32(body, name_end).ok_or(ImageFragmentError::TooShort {
        len: body.len(),
        min: name_end.saturating_add(4),
    })?;
    let index = read_u32(body, name_end + 4).ok_or(ImageFragmentError::TooShort {
        len: body.len(),
        min: name_end.saturating_add(8),
    })?;
    let reserved = read_u32(body, name_end + 8).ok_or(ImageFragmentError::TooShort {
        len: body.len(),
        min: name_end.saturating_add(12),
    })?;
    let payload_len =
        read_u16(body, name_end + 12)
            .map(usize::from)
            .ok_or(ImageFragmentError::TooShort {
                len: body.len(),
                min: name_end.saturating_add(14),
            })?;

    if total == 0 {
        return Err(ImageFragmentError::ZeroTotal);
    }
    if total > limits.max_fragments {
        return Err(ImageFragmentError::TotalTooLarge {
            total,
            max: limits.max_fragments,
        });
    }
    if index >= total {
        return Err(ImageFragmentError::IndexOutOfRange { index, total });
    }
    if payload_len == 0 {
        return Err(ImageFragmentError::ZeroPayload);
    }
    if payload_len > limits.max_payload_bytes {
        return Err(ImageFragmentError::PayloadTooLong {
            len: payload_len,
            max: limits.max_payload_bytes,
        });
    }
    let payload_start = name_end + 14;
    let payload_end =
        payload_start
            .checked_add(payload_len)
            .ok_or(ImageFragmentError::PayloadTruncated {
                len: payload_len,
                available: body.len().saturating_sub(payload_start),
            })?;
    if payload_end > body.len() {
        return Err(ImageFragmentError::PayloadTruncated {
            len: payload_len,
            available: body.len().saturating_sub(payload_start),
        });
    }
    if payload_end != body.len() {
        return Err(ImageFragmentError::TrailingBytes {
            used: payload_end,
            len: body.len(),
        });
    }

    Ok(ImageFragment {
        name,
        total,
        index,
        reserved,
        payload: &body[payload_start..payload_end],
    })
}

/// Counts and byte totals of one reassembly after a fragment was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageFragmentProgress {
    /// Fragments accepted so far.
    pub received: u32,
    /// Fragments the stream declares.
    pub total: u32,
    /// Bytes accepted so far.
    pub assembled_bytes: usize,
    /// Whether every index has arrived.
    pub complete: bool,
}

/// A complete reassembled image.
///
/// The container deliberately has no `Debug` implementation, so an incidental
/// log cannot dump the image bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct AssembledImage {
    /// Transfer identifier (`FID`) of the stream.
    pub name: Vec<u16>,
    /// The invariant reserved field of the stream.
    pub reserved: u32,
    /// The payloads concatenated in index order.
    pub bytes: Vec<u8>,
}

impl AssembledImage {
    /// Whether the transfer identifier equals the given units.
    ///
    /// The chat `FileName` is a different value and must not be compared here.
    pub fn matches_fid(&self, fid: &[u16]) -> bool {
        self.name == fid
    }
}

/// Reassembles one `0x0005` stream by index.
///
/// Fragments may arrive out of order; they are stored by index and emitted in
/// index order. Duplicates, a changed name/total/reserved value, an index
/// outside the stream and any size above the limits are rejected. The assembler
/// does not allocate from `total`: only accepted payloads consume memory.
pub struct ImageFragmentAssembler {
    limits: ImageFragmentLimits,
    name: Vec<u16>,
    total: u32,
    reserved: u32,
    fragments: BTreeMap<u32, Vec<u8>>,
    assembled_bytes: usize,
}

impl ImageFragmentAssembler {
    /// Builds an empty assembler with explicit limits.
    pub fn new(limits: ImageFragmentLimits) -> Result<Self, ImageFragmentError> {
        limits.check()?;
        Ok(Self {
            limits,
            name: Vec::new(),
            total: 0,
            reserved: 0,
            fragments: BTreeMap::new(),
            assembled_bytes: 0,
        })
    }

    /// Whether no fragment has been accepted yet.
    pub fn is_empty(&self) -> bool {
        self.fragments.is_empty()
    }

    /// Fragments accepted so far.
    pub fn received(&self) -> u32 {
        u32::try_from(self.fragments.len()).unwrap_or(u32::MAX)
    }

    /// The declared fragment count once the first fragment arrived.
    pub fn expected_total(&self) -> u32 {
        self.total
    }

    /// Bytes accepted so far.
    pub fn assembled_bytes(&self) -> usize {
        self.assembled_bytes
    }

    /// Whether every declared index has arrived.
    pub fn is_complete(&self) -> bool {
        self.total != 0 && self.fragments.len() == self.total as usize
    }

    /// Accepts one parsed fragment.
    ///
    /// The first fragment fixes the name, total and reserved value. Later
    /// fragments must agree with all three.
    pub fn push(
        &mut self,
        fragment: &ImageFragment<'_>,
    ) -> Result<ImageFragmentProgress, ImageFragmentError> {
        if fragment.total == 0 {
            return Err(ImageFragmentError::ZeroTotal);
        }
        if fragment.total > self.limits.max_fragments {
            return Err(ImageFragmentError::TotalTooLarge {
                total: fragment.total,
                max: self.limits.max_fragments,
            });
        }
        if fragment.name.is_empty() {
            return Err(ImageFragmentError::EmptyName);
        }
        if fragment.name.len() > self.limits.max_name_units {
            return Err(ImageFragmentError::NameTooLong {
                units: fragment.name.len(),
                max: self.limits.max_name_units,
            });
        }
        if fragment.index >= fragment.total {
            return Err(ImageFragmentError::IndexOutOfRange {
                index: fragment.index,
                total: fragment.total,
            });
        }
        if fragment.payload.is_empty() {
            return Err(ImageFragmentError::ZeroPayload);
        }
        if fragment.payload.len() > self.limits.max_payload_bytes {
            return Err(ImageFragmentError::PayloadTooLong {
                len: fragment.payload.len(),
                max: self.limits.max_payload_bytes,
            });
        }
        if self.fragments.is_empty() {
            self.name = fragment.name.clone();
            self.total = fragment.total;
            self.reserved = fragment.reserved;
        } else {
            if fragment.name != self.name {
                return Err(ImageFragmentError::NameChanged);
            }
            if fragment.total != self.total {
                return Err(ImageFragmentError::TotalChanged {
                    expected: self.total,
                    observed: fragment.total,
                });
            }
            if fragment.reserved != self.reserved {
                return Err(ImageFragmentError::ReservedChanged {
                    expected: self.reserved,
                    observed: fragment.reserved,
                });
            }
        }
        if self.fragments.contains_key(&fragment.index) {
            return Err(ImageFragmentError::DuplicateFragment {
                index: fragment.index,
            });
        }
        let required = self
            .assembled_bytes
            .checked_add(fragment.payload.len())
            .ok_or(ImageFragmentError::ImageTooLarge {
                required: usize::MAX,
                max: self.limits.max_image_bytes,
            })?;
        if required > self.limits.max_image_bytes {
            return Err(ImageFragmentError::ImageTooLarge {
                required,
                max: self.limits.max_image_bytes,
            });
        }

        self.assembled_bytes = required;
        self.fragments
            .insert(fragment.index, fragment.payload.to_vec());
        Ok(ImageFragmentProgress {
            received: self.received(),
            total: self.total,
            assembled_bytes: self.assembled_bytes,
            complete: self.is_complete(),
        })
    }

    /// Emits the image once every index has arrived.
    pub fn finish(self) -> Result<AssembledImage, ImageFragmentError> {
        if !self.is_complete() {
            return Err(ImageFragmentError::Incomplete {
                received: self.received(),
                total: self.total,
            });
        }
        let mut bytes = Vec::with_capacity(self.assembled_bytes);
        for payload in self.fragments.into_values() {
            bytes.extend_from_slice(&payload);
        }
        Ok(AssembledImage {
            name: self.name,
            reserved: self.reserved,
            bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{FrameHeader, encode};

    const LIMITS: ImageFragmentLimits = ImageFragmentLimits::DEFAULT;

    fn fid_units() -> Vec<u16> {
        "8475D2DF-BE81-4D84-9652-4A74DDF5ABB1"
            .encode_utf16()
            .collect()
    }

    fn fragment_body(index: u32, total: u32, payload: &[u8]) -> Vec<u8> {
        let mut name_bytes = Vec::new();
        for unit in fid_units() {
            name_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        name_bytes.extend_from_slice(&0_u16.to_le_bytes());

        let mut body = Vec::new();
        body.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(&name_bytes);
        body.extend_from_slice(&total.to_be_bytes());
        body.extend_from_slice(&index.to_be_bytes());
        body.extend_from_slice(&0_u32.to_be_bytes());
        body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        body.extend_from_slice(payload);
        body
    }

    fn fragment(index: u32, total: u32, payload: &[u8]) -> Vec<u8> {
        fragment_body(index, total, payload)
    }

    #[test]
    fn the_captured_shape_round_trips() {
        let body = fragment(1, 126, &[0x5a; 1024]);
        let parsed = parse_image_fragment_body(&body, &LIMITS).expect("fragment");
        assert_eq!(parsed.name, fid_units());
        assert_eq!(parsed.total, 126);
        assert_eq!(parsed.index, 1);
        assert_eq!(parsed.reserved, 0);
        assert_eq!(parsed.payload.len(), 1024);
        assert_eq!(body.len(), 76 + 14 + 1024);
    }

    #[test]
    fn a_complete_frame_is_decoded_and_parsed() {
        let body = fragment(0, 1, &[1, 2, 3, 4]);
        let frame = encode(
            &FrameHeader {
                byte0: 0x02,
                byte3: 0x01,
                byte4: 0x01,
                type_word: IMAGE_FRAGMENT_COMMAND,
                sequence: 4,
                opaque: 0,
            },
            &body,
        )
        .expect("frame");
        let parsed = parse_image_fragment_frame(&frame, &LIMITS).expect("fragment");
        assert_eq!(parsed.index, 0);
        assert_eq!(parsed.payload, &[1, 2, 3, 4]);
    }

    #[test]
    fn a_wrong_command_is_rejected() {
        let body = fragment(0, 1, &[1]);
        let frame = encode(
            &FrameHeader {
                byte0: 0x02,
                byte3: 0x01,
                byte4: 0x01,
                type_word: 0x0004,
                sequence: 1,
                opaque: 0,
            },
            &body,
        )
        .expect("frame");
        assert_eq!(
            parse_image_fragment_frame(&frame, &LIMITS).err(),
            Some(ImageFragmentError::UnexpectedCommand { command: 0x0004 })
        );
    }

    #[test]
    fn a_name_beyond_the_body_is_rejected() {
        let mut body = fragment(0, 1, &[1]);
        body[0..2].copy_from_slice(&100_u16.to_be_bytes());
        assert_eq!(
            parse_image_fragment_body(&body, &LIMITS).err(),
            Some(ImageFragmentError::NameTruncated {
                len: 100,
                available: body.len() - 2,
            })
        );
    }

    #[test]
    fn an_odd_name_length_is_rejected() {
        let mut body = fragment(0, 1, &[1]);
        body[0..2].copy_from_slice(&3_u16.to_be_bytes());
        assert_eq!(
            parse_image_fragment_body(&body, &LIMITS).err(),
            Some(ImageFragmentError::OddNameLength { len: 3 })
        );
    }

    #[test]
    fn an_empty_or_unterminated_name_is_rejected() {
        let body = fragment_body(0, 1, &[1]);
        let mut empty = body.clone();
        empty[0..2].copy_from_slice(&0_u16.to_be_bytes());
        assert_eq!(
            parse_image_fragment_body(&empty, &LIMITS).err(),
            Some(ImageFragmentError::EmptyName)
        );

        let mut unterminated = body;
        let name_end = 2 + 74;
        unterminated[name_end - 2..name_end].copy_from_slice(&0x0041_u16.to_le_bytes());
        assert_eq!(
            parse_image_fragment_body(&unterminated, &LIMITS).err(),
            Some(ImageFragmentError::UnterminatedName)
        );
    }

    #[test]
    fn an_interior_nul_is_rejected() {
        let mut body = fragment_body(0, 1, &[1]);
        body[2..4].copy_from_slice(&0_u16.to_le_bytes());
        assert_eq!(
            parse_image_fragment_body(&body, &LIMITS).err(),
            Some(ImageFragmentError::InteriorNul { index: 0 })
        );
    }

    #[test]
    fn a_name_over_the_limit_is_rejected() {
        let mut body = fragment_body(0, 1, &[1]);
        body[0..2].copy_from_slice(&(300_u16 * 2).to_be_bytes());
        assert_eq!(
            parse_image_fragment_body(&body, &LIMITS).err(),
            Some(ImageFragmentError::NameTooLong {
                units: 300,
                max: LIMITS.max_name_units,
            })
        );
    }

    #[test]
    fn zero_total_and_an_out_of_range_index_are_rejected() {
        let body = fragment(0, 1, &[1]);
        let mut zero = body.clone();
        zero[76..80].copy_from_slice(&0_u32.to_be_bytes());
        assert_eq!(
            parse_image_fragment_body(&zero, &LIMITS).err(),
            Some(ImageFragmentError::ZeroTotal)
        );

        let mut out_of_range = body;
        out_of_range[80..84].copy_from_slice(&1_u32.to_be_bytes());
        assert_eq!(
            parse_image_fragment_body(&out_of_range, &LIMITS).err(),
            Some(ImageFragmentError::IndexOutOfRange { index: 1, total: 1 })
        );
    }

    #[test]
    fn a_total_over_the_limit_is_rejected() {
        let body = fragment(0, 1, &[1]);
        let mut too_large = body;
        too_large[76..80].copy_from_slice(&(LIMITS.max_fragments + 1).to_be_bytes());
        assert_eq!(
            parse_image_fragment_body(&too_large, &LIMITS).err(),
            Some(ImageFragmentError::TotalTooLarge {
                total: LIMITS.max_fragments + 1,
                max: LIMITS.max_fragments,
            })
        );
    }

    #[test]
    fn zero_payload_is_rejected() {
        let body = fragment(0, 1, &[1]);
        let mut empty = body;
        empty[88..90].copy_from_slice(&0_u16.to_be_bytes());
        empty.truncate(90);
        assert_eq!(
            parse_image_fragment_body(&empty, &LIMITS).err(),
            Some(ImageFragmentError::ZeroPayload)
        );
    }

    #[test]
    fn malicious_payload_lengths_are_rejected() {
        let body = fragment(0, 1, &[1, 2]);
        let mut truncated = body.clone();
        truncated[88..90].copy_from_slice(&0xffff_u16.to_be_bytes());
        assert_eq!(
            parse_image_fragment_body(&truncated, &LIMITS).err(),
            Some(ImageFragmentError::PayloadTooLong {
                len: 0xffff,
                max: LIMITS.max_payload_bytes,
            })
        );

        let mut over_limit = fragment(0, 1, &[1; 2049]);
        over_limit[88..90].copy_from_slice(&2049_u16.to_be_bytes());
        assert_eq!(
            parse_image_fragment_body(&over_limit, &LIMITS).err(),
            Some(ImageFragmentError::PayloadTooLong {
                len: 2049,
                max: LIMITS.max_payload_bytes,
            })
        );

        let mut with_trailing = body;
        with_trailing.push(0);
        assert_eq!(
            parse_image_fragment_body(&with_trailing, &LIMITS).err(),
            Some(ImageFragmentError::TrailingBytes {
                used: with_trailing.len() - 1,
                len: with_trailing.len(),
            })
        );
    }

    #[test]
    fn the_assembler_accepts_out_of_order_fragments() {
        let mut assembler = ImageFragmentAssembler::new(LIMITS).expect("assembler");
        let bodies = [
            fragment(2, 3, b"cc"),
            fragment(0, 3, b"aa"),
            fragment(1, 3, b"bb"),
        ];
        let mut progress = None;
        for body in &bodies {
            let parsed = parse_image_fragment_body(body, &LIMITS).expect("fragment");
            progress = Some(assembler.push(&parsed).expect("push"));
        }
        let progress = progress.expect("progress");
        assert!(progress.complete);
        assert_eq!(progress.assembled_bytes, 6);
        let image = assembler.finish().expect("image");
        assert_eq!(image.bytes, b"aabbcc");
        assert_eq!(image.name, fid_units());
        assert!(image.matches_fid(&fid_units()));
        assert!(!image.matches_fid(&"other".encode_utf16().collect::<Vec<_>>()));
    }

    #[test]
    fn the_assembler_rejects_duplicates_and_inconsistencies() {
        let first_body = fragment(0, 2, b"aa");
        let first = parse_image_fragment_body(&first_body, &LIMITS).expect("first");
        let mut assembler = ImageFragmentAssembler::new(LIMITS).expect("assembler");
        assembler.push(&first).expect("first push");
        assert_eq!(
            assembler.push(&first).err(),
            Some(ImageFragmentError::DuplicateFragment { index: 0 })
        );

        let other_body = {
            let mut name_bytes = Vec::new();
            for unit in "other".encode_utf16() {
                name_bytes.extend_from_slice(&unit.to_le_bytes());
            }
            name_bytes.extend_from_slice(&0_u16.to_le_bytes());
            let mut body = Vec::new();
            body.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            body.extend_from_slice(&name_bytes);
            body.extend_from_slice(&2_u32.to_be_bytes());
            body.extend_from_slice(&1_u32.to_be_bytes());
            body.extend_from_slice(&0_u32.to_be_bytes());
            body.extend_from_slice(&2_u16.to_be_bytes());
            body.extend_from_slice(b"bb");
            body
        };
        let other = parse_image_fragment_body(&other_body, &LIMITS).expect("other fragment");
        assert_eq!(
            assembler.push(&other).err(),
            Some(ImageFragmentError::NameChanged)
        );

        let changed_total_body = fragment(1, 3, b"bb");
        let changed_total =
            parse_image_fragment_body(&changed_total_body, &LIMITS).expect("changed total");
        assert_eq!(
            assembler.push(&changed_total).err(),
            Some(ImageFragmentError::TotalChanged {
                expected: 2,
                observed: 3,
            })
        );

        let changed_reserved_body = fragment(1, 2, b"bb");
        let mut changed_reserved =
            parse_image_fragment_body(&changed_reserved_body, &LIMITS).expect("reserved");
        changed_reserved.reserved = 1;
        assert_eq!(
            assembler.push(&changed_reserved).err(),
            Some(ImageFragmentError::ReservedChanged {
                expected: 0,
                observed: 1,
            })
        );
    }

    #[test]
    fn the_assembler_bounds_the_image_size_and_requires_completion() {
        let limits = ImageFragmentLimits {
            max_image_bytes: 3,
            ..LIMITS
        };
        let mut assembler = ImageFragmentAssembler::new(limits).expect("assembler");
        let first_body = fragment(0, 2, b"aa");
        let first = parse_image_fragment_body(&first_body, &limits).expect("first");
        assembler.push(&first).expect("first");
        let second_body = fragment(1, 2, b"bb");
        let second = parse_image_fragment_body(&second_body, &limits).expect("second");
        assert_eq!(
            assembler.push(&second).err(),
            Some(ImageFragmentError::ImageTooLarge {
                required: 4,
                max: 3,
            })
        );

        let mut incomplete = ImageFragmentAssembler::new(LIMITS).expect("assembler");
        let incomplete_body = fragment(0, 2, b"aa");
        let first = parse_image_fragment_body(&incomplete_body, &LIMITS).expect("first");
        incomplete.push(&first).expect("first");
        assert_eq!(
            incomplete.finish().err(),
            Some(ImageFragmentError::Incomplete {
                received: 1,
                total: 2,
            })
        );
    }

    #[test]
    fn invalid_limits_are_rejected() {
        let limits = ImageFragmentLimits {
            max_payload_bytes: 0,
            ..LIMITS
        };
        assert_eq!(
            parse_image_fragment_body(&fragment(0, 1, b"a"), &limits).err(),
            Some(ImageFragmentError::InvalidLimits)
        );
        assert_eq!(
            ImageFragmentAssembler::new(limits).err(),
            Some(ImageFragmentError::InvalidLimits)
        );
    }
}
