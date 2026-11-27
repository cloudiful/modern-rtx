//! Account identity shared by the sign-in path.
//!
//! There is one way to sign in — a real RTX account and password — so the
//! module keeps only the account record the session issuer needs.

use modern_rtx_protocol::Realm;

/// An account record. `user_id` is the stable identity; display names are
/// never used as keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub user_id: String,
    pub display_name: String,
    pub realm: Realm,
}
