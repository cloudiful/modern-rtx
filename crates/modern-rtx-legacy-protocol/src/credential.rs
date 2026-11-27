//! Caller-narrowed login inputs and the legacy selector-1 digest split.
//!
//! The native selector-1 branch converts its wide password argument with
//! `WideCharToMultiByte(CP_ACP, ...)` (`RTXNetClient.dll` `0x1000d632` ..
//! `0x1000d65a`), copies the narrow result into a 16-byte stack buffer with
//! `strncpy(..., 0x10)` (`0x1000d66a`) and then takes two MD5 digests:
//! `Md5HashBuffer(&local_58, 0x10)` (`0x1000d6c3`) and
//! `Md5HashBuffer(&local_58, wcslen(wide))` (`0x1000d6b7`).
//!
//! This module performs no `CP_ACP`, UTF-8 or other charset conversion and
//! depends on no platform. The caller supplies already-narrowed bytes and the
//! original wide character count, exactly like [`ConvertedLoginInput`]. The
//! digests are legacy compatibility material, not a password, session key or
//! authentication result, and [`Digest16`] deliberately has no `Debug` or
//! `Display`.
//!
//! For a DBCS codepage the wide character count and the narrow byte count
//! differ. The native code applies `wcslen(wide)` — a character count — as the
//! byte length of the narrowed buffer, and this crate applies `wide_count` in
//! exactly the same way, so DBCS inputs reproduce that native
//! character-count-as-byte-length behaviour rather than a corrected one. Two
//! inputs are rejected rather than modelled: a count above 16 (native would
//! index past its 16-byte stack buffer) and a count above the supplied narrow
//! byte length (contradictory input).

use core::fmt;

use md5::{Digest, Md5};

/// Maximum original wide character count accepted by the digest split.
///
/// The native code indexes a 16-byte buffer with `wcslen(wide)`, so a larger
/// count over-reads the stack. The crate rejects it instead of reproducing a
/// buffer over-read.
pub const MAX_CREDENTIAL_WIDE_COUNT: usize = 16;

/// Fixed narrow window of the shared `strncpy` digest buffer.
pub const NARROW_PASSWORD_LEN: usize = 16;

/// A 16-byte MD5 compatibility value.
///
/// This is legacy derived material. It deliberately has no `Debug` or
/// `Display` and is not authentication state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digest16([u8; 16]);

impl Digest16 {
    /// Wraps exactly 16 digest bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrows the digest bytes for an adapter that must mirror them.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Explicit already-converted bytes and their source wide character count.
///
/// `bytes` excludes the C NUL. The caller must have performed and validated
/// the platform conversion; this crate performs no `CP_ACP`, locale or UTF-8
/// conversion and does not infer `wide_count` from the byte length.
#[derive(Clone, Copy)]
pub struct ConvertedLoginInput<'a> {
    /// Converted bytes up to but excluding the terminating C NUL.
    pub bytes: &'a [u8],
    /// Original wide character count of the source string.
    pub wide_count: usize,
}

/// Caller-narrowed password bytes and the original wide character count.
///
/// The native branch narrows its wide password argument and keeps that wide
/// count separately. `bytes` may contain `0x00`; the shared digest buffer is
/// filled with `strncpy` semantics, so the copy stops at the first zero instead
/// of rejecting it.
#[derive(Clone, Copy)]
pub struct NarrowedPassword<'a> {
    /// Narrow password bytes, excluding the C NUL.
    pub bytes: &'a [u8],
    /// Original wide character count of the password string.
    pub wide_count: usize,
}

/// The two digests the selector-1 branch derives from its password.
///
/// `primary` is the value written to `A+0x24` and used as the first inner-blob
/// key; `secondary` is the value written to `A+0xee` and used as the second.
/// No `Debug` or `Display` implementation exists, so an incidental log cannot
/// print the material.
#[derive(Clone, Copy)]
pub struct CredentialDigests {
    primary: Digest16,
    secondary: Digest16,
}

impl CredentialDigests {
    /// Builds the pair from two already-derived digests.
    ///
    /// This is the import path for an external directory that holds the legacy
    /// `A+0x24` / `A+0xee` values already; it derives nothing and asserts no
    /// provenance. Callers that hold a password use
    /// [`derive_credential_digests`] instead.
    pub const fn from_digests(primary: Digest16, secondary: Digest16) -> Self {
        Self { primary, secondary }
    }

    /// Borrows the primary (`A+0x24`) digest.
    pub const fn primary(&self) -> &[u8; 16] {
        self.primary.as_bytes()
    }

    /// Borrows the secondary (`A+0xee`) digest.
    pub const fn secondary(&self) -> &[u8; 16] {
        self.secondary.as_bytes()
    }
}

/// Failure while deriving the selector-1 credential digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    /// The wide character count exceeds the 16-byte digest window.
    WideCountTooLong {
        /// Supplied wide character count.
        count: usize,
        /// Maximum accepted count.
        max: usize,
    },
    /// The wide character count exceeds the supplied narrow byte length.
    WideCountExceedsBytes {
        /// Supplied wide character count.
        wide_count: usize,
        /// Supplied narrow byte length.
        bytes: usize,
    },
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WideCountTooLong { count, max } => {
                write!(f, "wide count {count} exceeds digest window {max}")
            }
            Self::WideCountExceedsBytes { wide_count, bytes } => write!(
                f,
                "wide count {wide_count} exceeds narrow byte length {bytes}"
            ),
        }
    }
}

impl std::error::Error for CredentialError {}

fn md5_bytes(bytes: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// Derives the two selector-1 compatibility digests from a narrowed password.
///
/// Both native calls hash the same `[ebp-0x58]` buffer: the 16-byte zero-filled
/// destination of `strncpy`, where bytes are copied up to the first `0x00`, at
/// most 16 are copied, and the remainder stays zero. The primary digest covers
/// the whole buffer (`0x1000d6c3`, length `0x10`); the secondary digest covers
/// `buffer[0..wide_count]` (`0x1000d6b7`, length `wcslen`). Neither digest reads
/// the caller's original bytes past the copy.
///
/// Empty input (`wide_count == 0` and no bytes) yields `MD5("")` for both
/// digests, matching the native empty-password path at `0x1000d68e` and
/// `0x1000d69a`; it is not `MD5` of 16 zero bytes. The early return is needed
/// only for the primary digest: the secondary one already collapses to
/// `MD5("")` through `buffer[..0]`.
///
/// # Errors
///
/// `wide_count > 16` is [`CredentialError::WideCountTooLong`] because the
/// native length indexes past its 16-byte stack buffer. `wide_count >
/// bytes.len()` is [`CredentialError::WideCountExceedsBytes`]: the count cannot
/// exceed the narrowed bytes it describes, so this is a contradictory input
/// rather than a modelled native read.
pub fn derive_credential_digests(
    input: &NarrowedPassword<'_>,
) -> Result<CredentialDigests, CredentialError> {
    if input.wide_count > MAX_CREDENTIAL_WIDE_COUNT {
        return Err(CredentialError::WideCountTooLong {
            count: input.wide_count,
            max: MAX_CREDENTIAL_WIDE_COUNT,
        });
    }
    if input.wide_count > input.bytes.len() {
        return Err(CredentialError::WideCountExceedsBytes {
            wide_count: input.wide_count,
            bytes: input.bytes.len(),
        });
    }

    if input.wide_count == 0 && input.bytes.is_empty() {
        // The native empty-conversion branch hashes length 0 twice. Only the
        // primary needs this: `buffer[..0]` already yields `MD5("")` below.
        let empty = md5_bytes(&[]);
        return Ok(CredentialDigests {
            primary: Digest16(empty),
            secondary: Digest16(empty),
        });
    }

    let mut buffer = [0_u8; NARROW_PASSWORD_LEN];
    let copy_len = input
        .bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(input.bytes.len())
        .min(NARROW_PASSWORD_LEN);
    buffer[..copy_len].copy_from_slice(&input.bytes[..copy_len]);

    Ok(CredentialDigests {
        primary: Digest16(md5_bytes(&buffer)),
        secondary: Digest16(md5_bytes(&buffer[..input.wide_count])),
    })
}
