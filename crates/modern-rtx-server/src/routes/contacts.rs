use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::Shared;
use axum::Json;
use axum::extract::{Path, State};
use modern_rtx_protocol::{
    AddContactRequest, ContactsResponse, DeleteContactResponse, ErrorResponse,
    UpdateContactRequest, UpdateContactResponse,
};

/// `GET /v1/contacts` — the caller's traffic-derived and manual contacts.
#[utoipa::path(
    get,
    path = "/v1/contacts",
    tag = "contacts",
    responses(
        (status = 200, body = ContactsResponse),
        (status = 401, body = ErrorResponse),
    )
)]
pub async fn list_contacts(
    State(state): State<Shared>,
    auth: AuthUser,
) -> Result<Json<ContactsResponse>, ApiError> {
    Ok(Json(ContactsResponse {
        contacts: state.contacts(&auth.user_id).await?,
    }))
}

/// `POST /v1/contacts` — add a manual contact.
///
/// A name that traffic already recorded answers `409`: the traffic-derived row
/// is read-only and promoting it would make a protocol-owned entry editable.
#[utoipa::path(
    post,
    path = "/v1/contacts",
    tag = "contacts",
    responses(
        (status = 200, body = UpdateContactResponse),
        (status = 400, body = ErrorResponse),
        (status = 401, body = ErrorResponse),
        (status = 409, body = ErrorResponse),
    )
)]
pub async fn add_contact(
    State(state): State<Shared>,
    auth: AuthUser,
    Json(request): Json<AddContactRequest>,
) -> Result<Json<UpdateContactResponse>, ApiError> {
    Ok(Json(UpdateContactResponse {
        contact: state
            .add_contact(&auth.user_id, &request.peer_id, request.remark.as_deref())
            .await?,
    }))
}

/// `PATCH /v1/contacts/{peer}` — set or clear a manual contact's remark.
///
/// Only a `manual` contact can be edited; an RTX-derived peer answers `409`.
#[utoipa::path(
    patch,
    path = "/v1/contacts/{peer}",
    tag = "contacts",
    params(("peer" = String, Path, description = "The peer's RTX account name")),
    responses(
        (status = 200, body = UpdateContactResponse),
        (status = 400, body = ErrorResponse),
        (status = 401, body = ErrorResponse),
        (status = 404, body = ErrorResponse),
        (status = 409, body = ErrorResponse),
    )
)]
pub async fn update_contact(
    State(state): State<Shared>,
    auth: AuthUser,
    Path(peer): Path<String>,
    Json(request): Json<UpdateContactRequest>,
) -> Result<Json<UpdateContactResponse>, ApiError> {
    Ok(Json(UpdateContactResponse {
        contact: state
            .set_contact_remark(&auth.user_id, &peer, request.remark.as_deref())
            .await?,
    }))
}

/// `DELETE /v1/contacts/{peer}` — remove a manual contact.
///
/// The contact entry is deleted; its messages are **not**, so the history stays
/// readable. An RTX-derived peer answers `409`.
#[utoipa::path(
    delete,
    path = "/v1/contacts/{peer}",
    tag = "contacts",
    params(("peer" = String, Path, description = "The peer's RTX account name")),
    responses(
        (status = 200, body = DeleteContactResponse),
        (status = 401, body = ErrorResponse),
        (status = 404, body = ErrorResponse),
        (status = 409, body = ErrorResponse),
    )
)]
pub async fn delete_contact(
    State(state): State<Shared>,
    auth: AuthUser,
    Path(peer): Path<String>,
) -> Result<Json<DeleteContactResponse>, ApiError> {
    Ok(Json(DeleteContactResponse {
        removed: state.delete_contact(&auth.user_id, &peer).await?,
    }))
}
