use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::Shared;
use axum::Json;
use axum::extract::{Path, State};
use modern_rtx_protocol::{
    ConversationsResponse, DeleteConversationResponse, ErrorResponse, PeersResponse,
};

/// `GET /v1/conversations` — the caller's conversations, newest first.
#[utoipa::path(
    get,
    path = "/v1/conversations",
    tag = "conversations",
    responses(
        (status = 200, body = ConversationsResponse),
        (status = 401, body = ErrorResponse),
    )
)]
pub async fn list_conversations(
    State(state): State<Shared>,
    auth: AuthUser,
) -> Result<Json<ConversationsResponse>, ApiError> {
    Ok(Json(ConversationsResponse {
        conversations: state
            .recent_conversations(&auth.user_id, crate::store::MAX_RECENT_CONVERSATIONS)
            .await?,
    }))
}

/// `GET /v1/peers` — peers the caller has addressed or heard from.
#[utoipa::path(
    get,
    path = "/v1/peers",
    tag = "peers",
    responses(
        (status = 200, body = PeersResponse),
        (status = 401, body = ErrorResponse),
    )
)]
pub async fn list_peers(
    State(state): State<Shared>,
    auth: AuthUser,
) -> Result<Json<PeersResponse>, ApiError> {
    Ok(Json(PeersResponse {
        peers: state.peers(&auth.user_id).await?,
    }))
}

/// `DELETE /v1/conversations/{peer}` — delete the caller's messages with one
/// peer.
///
/// Only the caller's own copy is removed, in either direction. Another
/// participant's rows and the address-book entry are untouched.
#[utoipa::path(
    delete,
    path = "/v1/conversations/{peer}",
    tag = "conversations",
    params(("peer" = String, Path, description = "The peer's RTX account name")),
    responses(
        (status = 200, body = DeleteConversationResponse),
        (status = 400, body = ErrorResponse),
        (status = 401, body = ErrorResponse),
    )
)]
pub async fn delete_conversation(
    State(state): State<Shared>,
    auth: AuthUser,
    Path(peer): Path<String>,
) -> Result<Json<DeleteConversationResponse>, ApiError> {
    Ok(Json(DeleteConversationResponse {
        removed: state.delete_conversation(&auth.user_id, &peer).await?,
    }))
}
