use super::ApiSecretJson;
use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::Shared;
use axum::Json;
use axum::extract::State;
use modern_rtx_protocol::{
    CreateSessionRequest, CreateSessionResponse, ErrorResponse, LogoutResponse, SessionResponse,
};

/// `POST /v1/sessions` — sign in with a real RTX account and password.
///
/// The RTX account name and the password are both required; the RTX server
/// address is this server's own runtime configuration and is never accepted
/// from a client. The LOGIN attempt is the password verification and the
/// resulting session is the legacy session.
///
/// This is the only sign-in. A request missing any required field is a `400`
/// that names the missing fields.
#[utoipa::path(
    post,
    path = "/v1/sessions",
    tag = "auth",
    request_body = CreateSessionRequest,
    responses(
        (status = 200, body = CreateSessionResponse),
        (status = 400, body = ErrorResponse),
        (status = 401, body = ErrorResponse),
        (status = 404, body = ErrorResponse),
        (status = 409, body = ErrorResponse),
        (status = 503, body = ErrorResponse),
        (status = 507, body = ErrorResponse),
    )
)]
pub async fn create_session(
    State(state): State<Shared>,
    ApiSecretJson(request): ApiSecretJson<CreateSessionRequest>,
) -> Result<Json<CreateSessionResponse>, ApiError> {
    let missing: Vec<&str> = [
        (request.user_id.is_none(), "user_id"),
        (request.password.is_none(), "password"),
    ]
    .into_iter()
    .filter_map(|(absent, name)| absent.then_some(name))
    .collect();
    if !missing.is_empty() {
        return Err(ApiError::InvalidRequest(format!(
            "missing required field(s): {}",
            missing.join(", ")
        )));
    }

    let CreateSessionRequest { user_id, password } = request;
    if let (Some(user_id), Some(password)) = (user_id, password) {
        // In the development-only mock, sign-in is a fixed synthetic account
        // plus the fixed sentinel password. This branch never derives a
        // credential, writes a binding or opens a connection, so it needs no
        // RTX upstream at all. A production build has no such branch.
        #[cfg(feature = "dev-mock")]
        if state.is_dev_mock() {
            return Ok(Json(state.dev_sign_in(&user_id, &password).await?));
        }
        Ok(Json(state.create_rtx_session(&user_id, &password).await?))
    } else {
        // The check above already returned; this arm keeps the route panic-free.
        Err(ApiError::InvalidRequest(
            "missing required sign-in field(s)".to_string(),
        ))
    }
}

/// `GET /v1/session` — revalidate the caller's bearer token.
///
/// The response carries the identity and expiry only. It never carries the
/// token, a password or any derived credential material, so a client that
/// persisted a token can confirm it is still valid without replaying anything
/// else.
#[utoipa::path(
    get,
    path = "/v1/session",
    tag = "auth",
    responses(
        (status = 200, body = SessionResponse),
        (status = 401, body = ErrorResponse),
    )
)]
pub async fn get_session(
    State(state): State<Shared>,
    auth: AuthUser,
) -> Result<Json<SessionResponse>, ApiError> {
    Ok(Json(state.session_response(&auth.session).await?))
}

/// `POST /v1/logout` — sign the caller's account out everywhere.
///
/// The account-wide logout revokes every web session that existed when this
/// request arrived, records a durable suppression and closes the live RTX
/// session, so no queued send or background reconnect can sign the account
/// back in. It preserves the account row, the stored gateway configuration and
/// binding, the message history and the images; only a new successful
/// credential sign-in (`POST /v1/sessions`) clears the suppression.
///
/// The request has no body: the account is derived from the bearer token. A
/// sign-in that completed after this request arrived survives, and the response
/// then reports `signed_out: false` instead of pretending it revoked it.
#[utoipa::path(
    post,
    path = "/v1/logout",
    tag = "auth",
    responses(
        (status = 200, body = LogoutResponse),
        (status = 401, body = ErrorResponse),
        (status = 500, body = ErrorResponse),
        (status = 507, body = ErrorResponse),
    )
)]
pub async fn logout(
    State(state): State<Shared>,
    auth: AuthUser,
) -> Result<Json<LogoutResponse>, ApiError> {
    // The cutoff is captured before the mutation takes the account lock: only
    // sessions that already existed can be revoked, so a sign-in that finished
    // after this request was received is not defeated by a stale logout.
    let cutoff = time::OffsetDateTime::now_utc();
    let outcome = state.logout_account(&auth.user_id, cutoff).await?;
    Ok(Json(LogoutResponse {
        revoked_sessions: outcome.revoked_sessions,
        signed_out: outcome.suppressed,
    }))
}
