use time::OffsetDateTime;

use super::StoreError;

/// Where an address-book entry came from.
///
/// The two kinds have different rights: a `Rtx` peer is derived from real
/// traffic and is read-only here, while a `Manual` peer was added by the user
/// and supports a local remark and deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactSource {
    /// Written by traffic into (or out of) the legacy gateway.
    Rtx,
    /// Added explicitly by the user.
    Manual,
}

impl ContactSource {
    /// The value stored in `legacy_peers.source`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rtx => "rtx",
            Self::Manual => "manual",
        }
    }

    /// Decodes a stored value, rejecting anything this build did not write.
    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "rtx" => Ok(Self::Rtx),
            "manual" => Ok(Self::Manual),
            other => Err(StoreError::Backend(format!(
                "legacy_peers.source holds an unknown value: {other}"
            ))),
        }
    }
}

/// One explicit contact-list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRecord {
    /// The contact's account id (the RTX account name).
    pub peer_id: String,
    /// Optional local alias written by traffic.
    pub alias: Option<String>,
    /// The user's local remark, only meaningful for a manual contact.
    pub remark: Option<String>,
    /// Whether traffic or the user wrote this entry.
    pub source: ContactSource,
    /// When the entry was last written.
    pub updated_at: OffsetDateTime,
}
