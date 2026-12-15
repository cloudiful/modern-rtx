use super::ApiJson;
use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::Shared;
use axum::Json;
use axum::extract::{Query, State};
use modern_rtx_protocol::{ErrorResponse, MessagesResponse, SendMessageRequest};
use serde::Deserialize;
use utoipa::IntoParams;

/// Query parameters of `GET /v1/messages`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MessagesQuery {
    /// The other participant of the conversation.
    pub peer: String,
}

/// `GET /v1/messages?peer=...` — conversation history with one peer.
#[utoipa::path(
    get,
    path = "/v1/messages",
    tag = "messages",
    params(MessagesQuery),
    responses(
        (status = 200, body = MessagesResponse),
        (status = 400, body = ErrorResponse),
        (status = 401, body = ErrorResponse),
    )
)]
pub async fn list_messages(
    State(state): State<Shared>,
    auth: AuthUser,
    Query(query): Query<MessagesQuery>,
) -> Result<Json<MessagesResponse>, ApiError> {
    Ok(Json(MessagesResponse {
        messages: state.conversation(&auth.user_id, &query.peer).await?,
    }))
}

/// `POST /v1/messages` — accept a message; sender is derived from the token.
#[utoipa::path(
    post,
    path = "/v1/messages",
    tag = "messages",
    request_body = SendMessageRequest,
    responses(
        (status = 200, body = modern_rtx_protocol::Message),
        (status = 400, body = ErrorResponse),
        (status = 401, body = ErrorResponse),
        (status = 409, body = ErrorResponse),
        (status = 413, body = ErrorResponse),
        (status = 507, body = ErrorResponse),
    )
)]
pub async fn send_message(
    State(state): State<Shared>,
    auth: AuthUser,
    ApiJson(request): ApiJson<SendMessageRequest>,
) -> Result<Json<modern_rtx_protocol::Message>, ApiError> {
    Ok(Json(state.accept_message(&auth.session, request).await?))
}
