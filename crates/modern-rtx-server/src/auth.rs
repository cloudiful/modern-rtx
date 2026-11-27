//! Bearer-token authentication extractor.

use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;

use crate::error::ApiError;
use crate::state::{AppState, Session};

/// Authenticated caller derived from the `Authorization: Bearer <token>` header.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub session: Session,
}

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(ApiError::Unauthorized)?;
        let token = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .ok_or(ApiError::Unauthorized)?
            .trim();
        if token.is_empty() {
            return Err(ApiError::Unauthorized);
        }
        let session = state.authenticate(token).await?;
        Ok(AuthUser {
            user_id: session.user_id.clone(),
            session,
        })
    }
}

/// The optional probe token that authenticates the analysis route.
///
/// The token exists so a local experiment can drive the module-probe endpoint
/// without copying a session token out of a browser. It authenticates **that
/// one route only**: no other route accepts it, and it never mints a session.
///
/// The `Debug` implementation is written by hand and never prints the token.
#[derive(Clone, PartialEq, Eq)]
pub struct ProbeToken(String);

impl ProbeToken {
    /// Wraps a token, rejecting an empty one.
    ///
    /// An empty value means "no probe token" and is not a credential.
    pub fn new(token: String) -> Option<Self> {
        if token.is_empty() {
            return None;
        }
        Some(Self(token))
    }

    /// The token bytes, borrowed.
    ///
    /// The bytes are never formatted, logged or echoed.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Whether the given credential is this token.
    ///
    /// The comparison is constant time over the bytes, so a caller cannot
    /// learn the token by timing the answer.
    pub fn matches(&self, candidate: &str) -> bool {
        constant_time_eq(self.as_bytes(), candidate.as_bytes())
    }
}

impl core::fmt::Debug for ProbeToken {
    /// Prints the token as a fixed marker.
    ///
    /// The token is never rendered, not even in part, and not even its length.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ProbeToken(<redacted>)")
    }
}

/// Compares two byte strings without leaking their content through timing.
///
/// The lengths are compared first — the length of a bearer token is not the
/// secret — and the bytes are then folded into a single accumulator. The loop
/// runs the same number of iterations for every pair of equal length and no
/// early exit depends on a byte value, so the running time carries no
/// information about *which* byte differs.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

/// The caller of the module-probe route.
///
/// The route accepts two credentials: the caller's normal session token, and —
/// only while the probe is enabled — the probe token. The probe token names no
/// account, so the server resolves the caller from the accounts that hold a
/// live legacy session; it never guesses and never mints a session.
#[derive(Debug, Clone)]
pub struct ProbeCaller {
    /// The account the probe runs for.
    pub user_id: String,
}

impl FromRequestParts<Arc<AppState>> for ProbeCaller {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(ApiError::Unauthorized)?;
        let token = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .ok_or(ApiError::Unauthorized)?
            .trim();
        if token.is_empty() {
            return Err(ApiError::Unauthorized);
        }

        // The probe token is accepted by this route only, and only while the
        // probe is enabled. It is compared in constant time and is never
        // echoed, logged or put into an error message.
        if state.module_probe_enabled()
            && let Some(probe_token) = state.config.probe_token.as_ref()
            && probe_token.matches(token)
        {
            return Ok(ProbeCaller {
                user_id: state.probe_account().await?,
            });
        }

        let session = state.authenticate(token).await?;
        Ok(ProbeCaller {
            user_id: session.user_id,
        })
    }
}
