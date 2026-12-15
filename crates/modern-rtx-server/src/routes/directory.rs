use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::Shared;
use axum::Json;
use axum::extract::{Query, State};
use modern_rtx_protocol::{DirectoryRefreshResponse, DirectoryResponse, ErrorResponse};
use serde::Deserialize;
use utoipa::IntoParams;

/// Query of `GET /v1/directory`.
///
/// `q` searches both the account and the display name; an absent or blank query
/// browses the whole book. `limit` is bounded server-side to 100 rows.
#[derive(Debug, Deserialize, IntoParams)]
pub struct DirectoryQuery {
    /// Rows to skip, ordered by account.
    #[serde(default)]
    pub offset: Option<usize>,
    /// Rows to return, at most 100.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Case-insensitive substring over account and display name.
    #[serde(default)]
    pub q: Option<String>,
}

/// `GET /v1/directory` — one bounded page of the caller's RTX directory.
///
/// The directory is a read-only, flat address book: the account and its display
/// name. It is account-isolated, never merged into the contacts endpoints, and
/// its rows carry no department name or tree because the source has none.
#[utoipa::path(
    get,
    path = "/v1/directory",
    tag = "directory",
    params(DirectoryQuery),
    responses(
        (status = 200, body = DirectoryResponse),
        (status = 400, body = ErrorResponse),
        (status = 401, body = ErrorResponse),
    )
)]
pub async fn get_directory(
    State(state): State<Shared>,
    auth: AuthUser,
    Query(query): Query<DirectoryQuery>,
) -> Result<Json<DirectoryResponse>, ApiError> {
    Ok(Json(
        state
            .directory_page(
                &auth.user_id,
                query.offset.unwrap_or(0),
                query.limit.unwrap_or(50),
                query.q.as_deref(),
            )
            .await?,
    ))
}

/// `POST /v1/directory/refresh` — start a sync and report the current status.
///
/// One sync per account runs at a time and repeat requests inside the cooldown
/// are coalesced, so the endpoint cannot be turned into a retry storm. It
/// returns the status, never the download.
#[utoipa::path(
    post,
    path = "/v1/directory/refresh",
    tag = "directory",
    responses(
        (status = 200, body = DirectoryRefreshResponse),
        (status = 401, body = ErrorResponse),
    )
)]
pub async fn refresh_directory(
    State(state): State<Shared>,
    auth: AuthUser,
) -> Result<Json<DirectoryRefreshResponse>, ApiError> {
    Ok(Json(DirectoryRefreshResponse {
        status: state.refresh_directory(&auth.user_id).await?,
    }))
}
