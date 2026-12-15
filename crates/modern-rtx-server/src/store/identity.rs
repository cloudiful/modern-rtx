use modern_rtx_protocol::Realm;
use time::OffsetDateTime;

/// A stored account, as the store needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRecord {
    /// Stable identity; the `accounts.id` column.
    pub user_id: String,
    /// Human-facing name; display names are never keys.
    pub display_name: String,
    /// Which realm the account belongs to.
    pub realm: Realm,
    /// Whether the account is activated in the native system.
    pub native_enrolled: bool,
}

/// A live session resolved from a token digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// Account the session belongs to.
    pub user_id: String,
    /// When the session was issued.
    ///
    /// An account-wide logout only revokes sessions that existed when the
    /// request arrived, so a sign-in that completed after it survives.
    pub created_at: OffsetDateTime,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
    /// Whether the session was issued but never used.
    ///
    /// A provisional session authenticates nothing: its first use activates it
    /// and durably lifts an account-wide logout in one transaction. That keeps
    /// an unconsumed sign-in token from keeping a signed-out account signed in.
    pub provisional: bool,
}

/// What an account-wide logout changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountLogout {
    /// Sessions revoked by this request, live or expired.
    pub revoked_sessions: usize,
    /// Whether the account is now suppressed.
    ///
    /// `false` means a newer live session survived the cutoff, so a sign-in
    /// that completed after the logout request was not defeated by it.
    pub suppressed: bool,
}
