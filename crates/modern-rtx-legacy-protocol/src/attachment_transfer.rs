//! Safe extraction of the inline-attachment metadata carried by `<Img>` and
//! `<File>`.
//!
//! The inbound chat parser already reads every attachment attribute into
//! [`ChatAttachment`], including the per-transfer `KEY`. This module narrows
//! that record to the facts a receive path needs to reach the file service:
//! the attachment kind, the transfer identifier (`FID`), the display name
//! (`FileName`), the declared size and transfer counters, and the file-server
//! address.
//!
//! Both kinds use the same descriptor and the same port-8003 data plane;
//! the kind only decides the element name, the
//! `Txt` label and whether the received bytes are treated as an image. An
//! ordinary file has no `Hash` attribute, so [`AttachmentTransferMetadata::hash`]
//! is empty for that kind.
//!
//! # `FileName` is not the transfer id
//!
//! The capture proves the two GUIDs are different values: `FileName` is a
//! message-local display name, while the `0x0005` fragment name and the local
//! file are keyed by `FID`. [`AttachmentTransferMetadata::fid_matches`] compares
//! the fragment name against `FID`; nothing compares it against `FileName`.
//!
//! # The `KEY` attribute
//!
//! `KEY` is the per-transfer secret that authorises a download. It is
//! deliberately absent from [`AttachmentTransferMetadata`]: this type cannot
//! expose, log or persist it. It is still present in [`ChatAttachment`] for the
//! request builder, and the caller holds it only for the length of one fetch.
//!
//! Nothing here performs network I/O, opens a file or claims that a transfer
//! can complete.

use core::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use crate::attachment::{AttachmentKind, MAX_FILE_BYTES};
use crate::receive_chat::{ChatAttachment, InnerMessage, MAX_INBOUND_ATTACHMENTS};

/// Maximum accepted code units in one retained text attribute.
pub const MAX_ATTACHMENT_TRANSFER_UNITS: usize = 1024;

/// Maximum accepted declared image size, a local resource policy.
pub const MAX_IMAGE_TRANSFER_BYTES: u32 = 512 * 1024 * 1024;

/// One validated `<Img>`/`<File>` transfer descriptor without its `KEY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentTransferMetadata {
    /// Whether this is an image or an ordinary file.
    pub kind: AttachmentKind,
    /// Decimal `Index`.
    pub index: u32,
    /// Decimal `Pos`.
    pub pos: u32,
    /// Text `Hash`, empty when the sender supplied none or the kind has no hash.
    pub hash: Vec<u16>,
    /// Text `FileName`, the message-local display name.
    ///
    /// It is **not** the transfer identifier and is never matched against a
    /// `0x0005` fragment name.
    pub file_name: Vec<u16>,
    /// Decimal `FileSize`, in bytes.
    pub file_size: u32,
    /// Decimal `TransType`.
    pub trans_type: u32,
    /// Decimal `FSeq`.
    pub fseq: u32,
    /// Text `FID`, the transfer identifier the file service repeats in every
    /// `0x0005` fragment.
    pub fid: Vec<u16>,
    /// The `FSIP` address, decoded as the little-endian image of the value.
    pub file_server_ip: Ipv4Addr,
    /// The `FSP` port.
    pub file_server_port: u16,
    /// Text `FSDomain`.
    pub fs_domain: Vec<u16>,
}

impl AttachmentTransferMetadata {
    /// The file-server socket address.
    pub fn file_server(&self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            self.file_server_ip,
            self.file_server_port,
        ))
    }

    /// Whether a `0x0005` fragment name is this transfer's `FID`.
    ///
    /// The comparison is exact over UTF-16 code units. A `FileName` value must
    /// not be passed here; it is a different identifier.
    pub fn fid_matches(&self, fragment_name: &[u16]) -> bool {
        self.fid == fragment_name
    }
}

/// The attachment field a validation error refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentTransferField {
    /// `FID`.
    FileId,
    /// `FileName`.
    FileName,
    /// `Hash`.
    Hash,
    /// `FSDomain`.
    Domain,
}

impl fmt::Display for AttachmentTransferField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileId => f.write_str("FID"),
            Self::FileName => f.write_str("FileName"),
            Self::Hash => f.write_str("Hash"),
            Self::Domain => f.write_str("FSDomain"),
        }
    }
}

/// Failure while narrowing one attachment descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentTransferError {
    /// More than [`MAX_INBOUND_ATTACHMENTS`] descriptors were supplied.
    TooManyAttachments {
        /// Supplied count.
        count: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// A required text attribute has no code units.
    EmptyField {
        /// Offending field.
        field: AttachmentTransferField,
    },
    /// A text attribute exceeds [`MAX_ATTACHMENT_TRANSFER_UNITS`].
    FieldTooLong {
        /// Offending field.
        field: AttachmentTransferField,
        /// Supplied code units.
        units: usize,
        /// Accepted maximum.
        max: usize,
    },
    /// A text attribute contains a NUL code unit.
    NulInField {
        /// Offending field.
        field: AttachmentTransferField,
        /// Index of the offending code unit.
        index: usize,
    },
    /// `FSP` is not a usable TCP port.
    InvalidPort {
        /// The value read from the attribute.
        port: u32,
    },
    /// `FileSize` exceeds the kind's accepted maximum.
    FileSizeTooLarge {
        /// Declared size.
        size: u32,
        /// Accepted maximum.
        max: u32,
    },
}

impl fmt::Display for AttachmentTransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyAttachments { count, max } => {
                write!(f, "{count} attachments, maximum {max}")
            }
            Self::EmptyField { field } => write!(f, "attachment {field} is empty"),
            Self::FieldTooLong { field, units, max } => {
                write!(
                    f,
                    "attachment {field} has {units} code units, maximum {max}"
                )
            }
            Self::NulInField { field, index } => {
                write!(f, "attachment {field} has a NUL at code unit {index}")
            }
            Self::InvalidPort { port } => {
                write!(f, "attachment FSP {port} is not a TCP port")
            }
            Self::FileSizeTooLarge { size, max } => {
                write!(f, "attachment FileSize {size} exceeds {max}")
            }
        }
    }
}

impl std::error::Error for AttachmentTransferError {}

fn check_text(
    field: AttachmentTransferField,
    units: &[u16],
    required: bool,
) -> Result<(), AttachmentTransferError> {
    if units.is_empty() {
        if required {
            return Err(AttachmentTransferError::EmptyField { field });
        }
        return Ok(());
    }
    if units.len() > MAX_ATTACHMENT_TRANSFER_UNITS {
        return Err(AttachmentTransferError::FieldTooLong {
            field,
            units: units.len(),
            max: MAX_ATTACHMENT_TRANSFER_UNITS,
        });
    }
    if let Some(index) = units.iter().position(|&unit| unit == 0) {
        return Err(AttachmentTransferError::NulInField { field, index });
    }
    Ok(())
}

impl TryFrom<&ChatAttachment> for AttachmentTransferMetadata {
    type Error = AttachmentTransferError;

    /// Narrows one parsed attachment.
    ///
    /// `KEY` is ignored; it is never copied into the result.
    fn try_from(attachment: &ChatAttachment) -> Result<Self, Self::Error> {
        check_text(AttachmentTransferField::FileId, &attachment.fid, true)?;
        check_text(
            AttachmentTransferField::FileName,
            &attachment.file_name,
            false,
        )?;
        check_text(AttachmentTransferField::Hash, &attachment.hash, false)?;
        check_text(
            AttachmentTransferField::Domain,
            &attachment.fs_domain,
            false,
        )?;

        let file_server_port = u16::try_from(attachment.fsp)
            .ok()
            .filter(|&port| port != 0)
            .ok_or(AttachmentTransferError::InvalidPort {
                port: attachment.fsp,
            })?;
        let max_bytes = match attachment.kind {
            AttachmentKind::Image => MAX_IMAGE_TRANSFER_BYTES,
            AttachmentKind::File => {
                u32::try_from(MAX_FILE_BYTES).unwrap_or(MAX_IMAGE_TRANSFER_BYTES)
            }
        };
        if attachment.file_size > max_bytes {
            return Err(AttachmentTransferError::FileSizeTooLarge {
                size: attachment.file_size,
                max: max_bytes,
            });
        }

        Ok(Self {
            kind: attachment.kind,
            index: attachment.index,
            pos: attachment.pos,
            hash: attachment.hash.clone(),
            file_name: attachment.file_name.clone(),
            file_size: attachment.file_size,
            trans_type: attachment.trans_type,
            fseq: attachment.fseq,
            fid: attachment.fid.clone(),
            file_server_ip: attachment.fsip,
            file_server_port,
            fs_domain: attachment.fs_domain.clone(),
        })
    }
}

/// Narrows every attachment descriptor of one parsed inner message.
///
/// The order is the document order. The `KEY` of each descriptor is dropped.
pub fn extract_attachments(
    inner: &InnerMessage,
) -> Result<Vec<AttachmentTransferMetadata>, AttachmentTransferError> {
    if inner.attachments.len() > MAX_INBOUND_ATTACHMENTS {
        return Err(AttachmentTransferError::TooManyAttachments {
            count: inner.attachments.len(),
            max: MAX_INBOUND_ATTACHMENTS,
        });
    }
    inner
        .attachments
        .iter()
        .map(AttachmentTransferMetadata::try_from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attachment(kind: AttachmentKind) -> ChatAttachment {
        ChatAttachment {
            kind,
            index: 0,
            pos: 0,
            hash: Vec::new(),
            file_name: "{D64B3F45-EBDB-4226-884A-D2D375AB4B05}.png"
                .encode_utf16()
                .collect(),
            file_size: 128_716,
            trans_type: 1,
            fseq: 3,
            fid: "8475D2DF-BE81-4D84-9652-4A74DDF5ABB1"
                .encode_utf16()
                .collect(),
            key: "synthetic-file-key".encode_utf16().collect(),
            fsip: Ipv4Addr::new(203, 0, 113, 2),
            fsip_raw: 33_583_563,
            fsp: 17183,
            fs_domain: "203.0.113.2".encode_utf16().collect(),
        }
    }

    fn inner(attachments: Vec<ChatAttachment>) -> InnerMessage {
        InnerMessage {
            text: Vec::new(),
            font_element: Vec::new(),
            font_name: None,
            attachments,
        }
    }

    #[test]
    fn the_captured_descriptor_is_narrowed_without_the_key() {
        let attachment = attachment(AttachmentKind::Image);
        let key_text = String::from_utf16(&attachment.key).expect("key");
        let metadata = AttachmentTransferMetadata::try_from(&attachment).expect("metadata");
        assert_eq!(metadata.kind, AttachmentKind::Image);
        assert_eq!(metadata.index, 0);
        assert_eq!(metadata.file_size, 128_716);
        assert_eq!(metadata.trans_type, 1);
        assert_eq!(metadata.fseq, 3);
        assert_eq!(metadata.file_server_port, 17183);
        assert_eq!(metadata.file_server().to_string(), "203.0.113.2:17183");
        assert_eq!(
            String::from_utf16(&metadata.fid).expect("fid"),
            "8475D2DF-BE81-4D84-9652-4A74DDF5ABB1"
        );
        assert!(!format!("{metadata:?}").contains(&key_text));
    }

    #[test]
    fn an_ordinary_file_keeps_its_kind_and_has_no_hash_attribute() {
        let metadata =
            AttachmentTransferMetadata::try_from(&attachment(AttachmentKind::File)).expect("meta");
        assert!(metadata.kind.is_file());
        assert!(metadata.hash.is_empty());
        assert_eq!(metadata.file_size, 128_716);
    }

    #[test]
    fn a_file_over_the_local_limit_is_refused_but_an_image_is_not() {
        let mut huge = attachment(AttachmentKind::File);
        huge.file_size = u32::try_from(MAX_FILE_BYTES).expect("bound") + 1;
        assert!(matches!(
            AttachmentTransferMetadata::try_from(&huge),
            Err(AttachmentTransferError::FileSizeTooLarge { .. })
        ));

        let mut image = attachment(AttachmentKind::Image);
        image.file_size = u32::try_from(MAX_FILE_BYTES).expect("bound") + 1;
        assert!(AttachmentTransferMetadata::try_from(&image).is_ok());
    }

    #[test]
    fn the_fid_matches_a_fragment_name_but_the_file_name_does_not() {
        let metadata =
            AttachmentTransferMetadata::try_from(&attachment(AttachmentKind::File)).expect("meta");
        assert!(metadata.fid_matches(&metadata.fid));
        assert!(!metadata.fid_matches(&metadata.file_name));
    }

    #[test]
    fn an_empty_or_nul_fid_is_rejected() {
        let mut empty = attachment(AttachmentKind::Image);
        empty.fid.clear();
        assert_eq!(
            AttachmentTransferMetadata::try_from(&empty).err(),
            Some(AttachmentTransferError::EmptyField {
                field: AttachmentTransferField::FileId,
            })
        );

        let mut nul = attachment(AttachmentKind::Image);
        nul.fid.insert(3, 0);
        assert_eq!(
            AttachmentTransferMetadata::try_from(&nul).err(),
            Some(AttachmentTransferError::NulInField {
                field: AttachmentTransferField::FileId,
                index: 3,
            })
        );
    }

    #[test]
    fn over_long_text_fields_are_rejected() {
        let mut long_name = attachment(AttachmentKind::Image);
        long_name.file_name = vec![b'a' as u16; MAX_ATTACHMENT_TRANSFER_UNITS + 1];
        assert_eq!(
            AttachmentTransferMetadata::try_from(&long_name).err(),
            Some(AttachmentTransferError::FieldTooLong {
                field: AttachmentTransferField::FileName,
                units: MAX_ATTACHMENT_TRANSFER_UNITS + 1,
                max: MAX_ATTACHMENT_TRANSFER_UNITS,
            })
        );
    }

    #[test]
    fn an_unusable_port_or_oversized_image_is_rejected() {
        for port in [0_u32, 65_536] {
            let mut invalid = attachment(AttachmentKind::Image);
            invalid.fsp = port;
            assert_eq!(
                AttachmentTransferMetadata::try_from(&invalid).err(),
                Some(AttachmentTransferError::InvalidPort { port })
            );
        }

        let mut huge = attachment(AttachmentKind::Image);
        huge.file_size = MAX_IMAGE_TRANSFER_BYTES + 1;
        assert_eq!(
            AttachmentTransferMetadata::try_from(&huge).err(),
            Some(AttachmentTransferError::FileSizeTooLarge {
                size: MAX_IMAGE_TRANSFER_BYTES + 1,
                max: MAX_IMAGE_TRANSFER_BYTES,
            })
        );
    }

    #[test]
    fn extraction_keeps_document_order_and_bounds_the_count() {
        let mut second = attachment(AttachmentKind::File);
        second.index = 1;
        second.fid = "00000000-0000-0000-0000-000000000000"
            .encode_utf16()
            .collect();
        let metadata = extract_attachments(&inner(vec![attachment(AttachmentKind::Image), second]))
            .expect("all");
        assert_eq!(metadata.len(), 2);
        assert_eq!(metadata[0].kind, AttachmentKind::Image);
        assert_eq!(metadata[1].kind, AttachmentKind::File);
        assert_eq!(metadata[1].index, 1);

        let too_many = vec![attachment(AttachmentKind::Image); MAX_INBOUND_ATTACHMENTS + 1];
        assert_eq!(
            extract_attachments(&inner(too_many)).err(),
            Some(AttachmentTransferError::TooManyAttachments {
                count: MAX_INBOUND_ATTACHMENTS + 1,
                max: MAX_INBOUND_ATTACHMENTS,
            })
        );
    }
}
