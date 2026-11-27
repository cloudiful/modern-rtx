//! Bounded in-memory account directory holding derived credentials only.
//!
//! A record is exactly two values: the two selector-1 compatibility digests and
//! the account's opaque dword. There is no field, parameter or setter anywhere
//! in this module that can hold a password, and [`EnrollmentStore::enroll`]
//! borrows the caller's [`NarrowedPassword`] only long enough to derive the
//! digests. A password therefore cannot be stored through this API, not because
//! a comment says so, but because no reachable type can carry it.
//!
//! The directory is in-memory and bounded. Lookups are exposed through
//! [`AccountDirectory`] so a later phase can plug persistence or an external
//! directory without changing the session code.

use std::collections::BTreeMap;

use modern_rtx_legacy_protocol::credential::{
    CredentialDigests, CredentialError, NarrowedPassword, derive_credential_digests,
};
use modern_rtx_legacy_protocol::prelogin::MAX_WIDE_CODE_UNITS;

/// Maximum number of enrolled accounts.
pub const MAX_ACCOUNTS: usize = 64;

/// Maximum account content length in UTF-16 code units.
///
/// This is the prelogin builder's own observed limit, reused rather than
/// restated, so an enrolled account always fits the `0x0400` request field.
pub const MAX_ACCOUNT_UNITS: usize = MAX_WIDE_CODE_UNITS;

/// Maximum account name length in UTF-8 bytes.
///
/// Derived from [`MAX_ACCOUNT_UNITS`] so the code-unit limit stays the binding
/// rule: three bytes per UTF-16 code unit is the widest a BMP code point can be
/// in UTF-8, so any name within the unit limit also fits this byte limit. This
/// check is defensive only; it never rejects a name the unit check accepts.
pub const MAX_ACCOUNT_NAME_BYTES: usize = MAX_ACCOUNT_UNITS * 3;

/// One enrolled account.
///
/// The type deliberately has no `Debug` or `Display` implementation: its
/// digests are legacy key material and must not reach an incidental log.
#[derive(Clone, Copy)]
pub struct EnrollmentRecord {
    credential: CredentialDigests,
    opaque_dword: u32,
}

impl EnrollmentRecord {
    /// Borrows the two derived selector-1 digests.
    pub const fn credential(&self) -> &CredentialDigests {
        &self.credential
    }

    /// Returns the account's opaque dword, echoed in response frames and bodies.
    pub const fn opaque_dword(&self) -> u32 {
        self.opaque_dword
    }
}

/// Read-only account lookup used by the session state machine.
///
/// The trait is `Send + Sync` so a session can be driven from any runtime task;
/// implementations back one directory shared by all connections.
pub trait AccountDirectory: Send + Sync {
    /// Returns the enrolled record for `account`, if any.
    fn lookup(&self, account: &str) -> Option<&EnrollmentRecord>;
}

/// Failure while enrolling, registering or sizing the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentError {
    /// The account name was empty.
    AccountEmpty,
    /// The account name exceeds [`MAX_ACCOUNT_NAME_BYTES`].
    AccountTooLong {
        /// Supplied UTF-8 byte length.
        bytes: usize,
        /// Maximum accepted byte length.
        max: usize,
    },
    /// The account name exceeds [`MAX_ACCOUNT_UNITS`] UTF-16 code units.
    AccountTooManyUnits {
        /// Supplied code units.
        units: usize,
        /// Maximum accepted units.
        max: usize,
    },
    /// The account is already enrolled.
    AccountExists,
    /// The store already holds [`MAX_ACCOUNTS`] (or its configured) records.
    StoreFull {
        /// Configured capacity.
        max: usize,
    },
    /// The credential derivation rejected the supplied password input.
    Credential(CredentialError),
    /// No unused nonzero opaque dword remained in the allocation window.
    OpaqueDwordExhausted,
    /// The configured capacity is zero or above [`MAX_ACCOUNTS`].
    InvalidCapacity {
        /// Rejected capacity.
        capacity: usize,
    },
}

impl core::fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AccountEmpty => f.write_str("account name is empty"),
            Self::AccountTooLong { bytes, max } => {
                write!(f, "account name is {bytes} bytes, maximum {max}")
            }
            Self::AccountTooManyUnits { units, max } => {
                write!(f, "account name is {units} code units, maximum {max}")
            }
            Self::AccountExists => f.write_str("account is already enrolled"),
            Self::StoreFull { max } => write!(f, "enrollment store is full ({max} accounts)"),
            Self::Credential(error) => write!(f, "credential: {error}"),
            Self::OpaqueDwordExhausted => f.write_str("no unused opaque dword remained"),
            Self::InvalidCapacity { capacity } => {
                write!(f, "invalid enrollment capacity {capacity}")
            }
        }
    }
}

impl std::error::Error for EnrollmentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Credential(error) => Some(error),
            _ => None,
        }
    }
}

fn validate_account(account: &str) -> Result<(), EnrollmentError> {
    if account.is_empty() {
        return Err(EnrollmentError::AccountEmpty);
    }
    let units = account.encode_utf16().count();
    if units > MAX_ACCOUNT_UNITS {
        return Err(EnrollmentError::AccountTooManyUnits {
            units,
            max: MAX_ACCOUNT_UNITS,
        });
    }
    if account.len() > MAX_ACCOUNT_NAME_BYTES {
        return Err(EnrollmentError::AccountTooLong {
            bytes: account.len(),
            max: MAX_ACCOUNT_NAME_BYTES,
        });
    }
    Ok(())
}

/// Bounded in-memory account directory.
pub struct EnrollmentStore {
    records: BTreeMap<String, EnrollmentRecord>,
    capacity: usize,
    next_opaque_dword: u32,
}

impl EnrollmentStore {
    /// Creates an empty store with [`MAX_ACCOUNTS`] slots.
    pub fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            capacity: MAX_ACCOUNTS,
            next_opaque_dword: 1,
        }
    }

    /// Creates an empty store with an explicit capacity.
    ///
    /// # Errors
    ///
    /// A capacity of zero or above [`MAX_ACCOUNTS`] is
    /// [`EnrollmentError::InvalidCapacity`].
    pub fn with_capacity(capacity: usize) -> Result<Self, EnrollmentError> {
        if capacity == 0 || capacity > MAX_ACCOUNTS {
            return Err(EnrollmentError::InvalidCapacity { capacity });
        }
        Ok(Self {
            records: BTreeMap::new(),
            capacity,
            next_opaque_dword: 1,
        })
    }

    /// Number of enrolled accounts.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` when no account is enrolled.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Enrolls `account` and allocates a fresh opaque dword.
    ///
    /// The password borrow is used only to derive the two compatibility digests;
    /// the stored record is `{ digests, opaque_dword }` and nothing else.
    ///
    /// # Errors
    ///
    /// Every rejection is typed: invalid name, duplicate account, full store or
    /// a credential derivation failure.
    pub fn enroll(
        &mut self,
        account: &str,
        password: &NarrowedPassword<'_>,
    ) -> Result<EnrollmentRecord, EnrollmentError> {
        self.prepare(account)?;
        let opaque_dword = self.allocate_opaque_dword()?;
        self.insert(account, password, opaque_dword)
    }

    /// Enrolls `account` with a caller-supplied opaque dword.
    ///
    /// Used when the caller needs a stable value from an external source. The
    /// value is stored verbatim; this crate asserts nothing about its meaning.
    pub fn enroll_with_opaque_dword(
        &mut self,
        account: &str,
        password: &NarrowedPassword<'_>,
        opaque_dword: u32,
    ) -> Result<EnrollmentRecord, EnrollmentError> {
        self.prepare(account)?;
        self.insert(account, password, opaque_dword)
    }

    /// Registers an already-derived record, for an external directory import.
    ///
    /// No password enters this path at all: the caller supplies the digests.
    pub fn register(
        &mut self,
        account: &str,
        credential: CredentialDigests,
        opaque_dword: u32,
    ) -> Result<EnrollmentRecord, EnrollmentError> {
        validate_account(account)?;
        if self.records.contains_key(account) {
            return Err(EnrollmentError::AccountExists);
        }
        if self.records.len() >= self.capacity {
            return Err(EnrollmentError::StoreFull { max: self.capacity });
        }
        let record = EnrollmentRecord {
            credential,
            opaque_dword,
        };
        self.records.insert(account.to_owned(), record);
        Ok(record)
    }

    fn prepare(&self, account: &str) -> Result<(), EnrollmentError> {
        validate_account(account)?;
        if self.records.contains_key(account) {
            return Err(EnrollmentError::AccountExists);
        }
        if self.records.len() >= self.capacity {
            return Err(EnrollmentError::StoreFull { max: self.capacity });
        }
        Ok(())
    }

    fn insert(
        &mut self,
        account: &str,
        password: &NarrowedPassword<'_>,
        opaque_dword: u32,
    ) -> Result<EnrollmentRecord, EnrollmentError> {
        let credential =
            derive_credential_digests(password).map_err(EnrollmentError::Credential)?;
        let record = EnrollmentRecord {
            credential,
            opaque_dword,
        };
        self.records.insert(account.to_owned(), record);
        Ok(record)
    }

    /// Allocates the next unused nonzero opaque dword.
    ///
    /// The sequence is deterministic per store instance so enrollment is
    /// reproducible in tests. It is not cryptographic and carries no meaning.
    fn allocate_opaque_dword(&mut self) -> Result<u32, EnrollmentError> {
        for _ in 0..=MAX_ACCOUNTS {
            let candidate = self.next_opaque_dword;
            self.next_opaque_dword = self.next_opaque_dword.wrapping_add(1);
            if candidate == 0 {
                continue;
            }
            if self
                .records
                .values()
                .all(|record| record.opaque_dword() != candidate)
            {
                return Ok(candidate);
            }
        }
        Err(EnrollmentError::OpaqueDwordExhausted)
    }
}

impl Default for EnrollmentStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AccountDirectory for EnrollmentStore {
    fn lookup(&self, account: &str) -> Option<&EnrollmentRecord> {
        self.records.get(account)
    }
}
