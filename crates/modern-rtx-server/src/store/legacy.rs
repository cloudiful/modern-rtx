use core::fmt;

#[cfg(doc)]
use super::Store;
use super::StoreError;

/// Length in bytes of one legacy credential digest.
pub const CREDENTIAL_BYTES: usize = 16;

/// Per-account legacy RTX binding: two compatibility digests and the opaque
/// dword echoed in legacy response frames.
///
/// The primary digest is required; the secondary one and the dword are nullable
/// because a binding can be created from a partial enrollment. There is no
/// `Debug` implementation that prints the digests: [`fmt::Debug`] reports their
/// presence and the dword only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LegacyBinding {
    primary: [u8; CREDENTIAL_BYTES],
    secondary: Option<[u8; CREDENTIAL_BYTES]>,
    opaque_dword: Option<u32>,
}

impl LegacyBinding {
    /// Builds a binding from already-validated parts.
    pub fn new(
        primary: [u8; CREDENTIAL_BYTES],
        secondary: Option<[u8; CREDENTIAL_BYTES]>,
        opaque_dword: Option<u32>,
    ) -> Self {
        Self {
            primary,
            secondary,
            opaque_dword,
        }
    }

    /// Decodes a binding from raw column values.
    ///
    /// This is the only path a malformed blob can arrive by, so it is where the
    /// fixed 16-byte rule is enforced. The SQLite backend reads
    /// `credential_primary` and `credential_secondary` through this function
    /// instead of trusting the file.
    ///
    /// # Errors
    ///
    /// A digest that is not exactly [`CREDENTIAL_BYTES`] long is
    /// [`StoreError::CredentialLength`]; an opaque dword outside `0..=u32::MAX`
    /// is [`StoreError::OpaqueDwordRange`].
    pub fn from_blobs(
        primary: &[u8],
        secondary: Option<&[u8]>,
        opaque_dword: Option<i64>,
    ) -> Result<Self, StoreError> {
        let primary = digest_blob("credential_primary", primary)?;
        let secondary = match secondary {
            Some(blob) => Some(digest_blob("credential_secondary", blob)?),
            None => None,
        };
        let opaque_dword = match opaque_dword {
            Some(value) => {
                Some(u32::try_from(value).map_err(|_| StoreError::OpaqueDwordRange { value })?)
            }
            None => None,
        };
        Ok(Self {
            primary,
            secondary,
            opaque_dword,
        })
    }

    /// Borrows the primary (`A+0x24`) digest.
    pub fn primary(&self) -> &[u8; CREDENTIAL_BYTES] {
        &self.primary
    }

    /// Borrows the secondary (`A+0xee`) digest, when one was stored.
    pub fn secondary(&self) -> Option<&[u8; CREDENTIAL_BYTES]> {
        self.secondary.as_ref()
    }

    /// Returns the opaque dword, when one was stored.
    pub fn opaque_dword(&self) -> Option<u32> {
        self.opaque_dword
    }
}

impl fmt::Debug for LegacyBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LegacyBinding")
            .field("primary", &"<redacted>")
            .field(
                "secondary",
                &if self.secondary.is_some() {
                    "Some(<redacted>)"
                } else {
                    "None"
                },
            )
            .field("opaque_dword", &self.opaque_dword)
            .finish()
    }
}

/// Per-account legacy RTX configuration: which server to reach and which RTX
/// identity to drive there.
///
/// This is connection configuration, not credential material: it holds no
/// password and no digest. [`Store::set_legacy_config`] and
/// [`Store::bind_legacy`] validate the values instead of trusting the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyConfig {
    /// RTX server host: a bare hostname or IP literal.
    pub rtx_host: String,
    /// RTX server TCP port, 1..=65535.
    pub rtx_port: u16,
    /// The account's RTX (legacy) account name.
    pub rtx_account: String,
}

impl LegacyConfig {
    /// Validates one legacy configuration.
    ///
    /// The host must be non-empty and must not be a URL: a scheme separator,
    /// a path or query separator means the caller pasted an address the legacy
    /// client would never have accepted, so it is rejected rather than silently
    /// trimmed. The port must be inside 1..=65535 (a `u16` of 0 is a real
    /// possibility and is rejected). The RTX account must fit the prelogin
    /// wide-field limit the handshake enforces anyway.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidLegacyConfig`] for every rejected shape.
    pub fn validate(rtx_host: &str, rtx_port: u16, rtx_account: &str) -> Result<(), StoreError> {
        let host = rtx_host.trim();
        if host.is_empty() {
            return Err(StoreError::InvalidLegacyConfig(
                "server host must not be empty".to_string(),
            ));
        }
        if host != rtx_host {
            return Err(StoreError::InvalidLegacyConfig(
                "server host must not have leading or trailing whitespace".to_string(),
            ));
        }
        if rtx_host.contains("://")
            || rtx_host.contains('/')
            || rtx_host.contains('?')
            || rtx_host.contains('#')
            || rtx_host.contains('@')
            || rtx_host.contains('\\')
        {
            return Err(StoreError::InvalidLegacyConfig(
                "server host must be a bare hostname or IP literal, not a URL".to_string(),
            ));
        }
        if rtx_port == 0 {
            return Err(StoreError::InvalidLegacyConfig(
                "server port must be 1..=65535".to_string(),
            ));
        }
        if rtx_account.is_empty() {
            return Err(StoreError::InvalidLegacyConfig(
                "RTX account must not be empty".to_string(),
            ));
        }
        if rtx_account.len() > MAX_ACCOUNT_NAME_BYTES {
            return Err(StoreError::InvalidLegacyConfig(format!(
                "RTX account is {} bytes, maximum {MAX_ACCOUNT_NAME_BYTES}",
                rtx_account.len()
            )));
        }
        if rtx_account.encode_utf16().count() > MAX_ACCOUNT_UNITS {
            return Err(StoreError::InvalidLegacyConfig(format!(
                "RTX account is {} code units, maximum {MAX_ACCOUNT_UNITS}",
                rtx_account.encode_utf16().count()
            )));
        }
        Ok(())
    }
}

/// Maximum RTX account name length in UTF-8 bytes, mirroring the legacy
/// server's own enrollment limit.
pub(crate) const MAX_ACCOUNT_NAME_BYTES: usize = 147;

/// Maximum RTX account name length in UTF-16 code units, mirroring the legacy
/// prelogin wide-field limit.
pub(crate) const MAX_ACCOUNT_UNITS: usize = 49;

fn digest_blob(field: &'static str, blob: &[u8]) -> Result<[u8; CREDENTIAL_BYTES], StoreError> {
    let bytes: [u8; CREDENTIAL_BYTES] =
        blob.try_into().map_err(|_| StoreError::CredentialLength {
            field,
            expected: CREDENTIAL_BYTES,
            actual: blob.len(),
        })?;
    Ok(bytes)
}
