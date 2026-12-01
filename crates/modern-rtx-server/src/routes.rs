//! HTTP route handlers.

use axum::body::Body;
use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::header::{self, ORIGIN};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tower_http::cors::{AllowOrigin, CorsLayer};
use utoipa::IntoParams;

use modern_rtx_legacy_server::module_rpc::{
    MAX_MODULE_REQUEST_ITEMS, validate_module_command, validate_module_item_key,
    validate_module_item_value, validate_receiver_token,
};
use modern_rtx_protocol::{
    AddContactRequest, ContactsResponse, ConversationsResponse, CreateSessionRequest,
    CreateSessionResponse, DeleteContactResponse, DeleteConversationResponse,
    DirectoryRefreshResponse, DirectoryResponse, ErrorResponse, HealthResponse, LogoutResponse,
    MessagesResponse, ModuleProbeRequest, ModuleProbeResponse, PROTOCOL_VERSION, PeersResponse,
    SendMessageRequest, SessionResponse, UpdateContactRequest, UpdateContactResponse,
};

use crate::auth::{AuthUser, ProbeCaller};
use crate::error::ApiError;
use crate::gateway::{
    DEFAULT_MODULE_PROBE_TIMEOUT_MS, MAX_MODULE_PROBE_TIMEOUT_MS, MIN_MODULE_PROBE_TIMEOUT_MS,
    ModuleProbeError,
};
use crate::state::{OriginCheck, Shared, check_origin};

/// Maximum accepted module class name length in UTF-8 bytes.
const MAX_MODULE_NAME_BYTES: usize = 64;

/// Query parameters of `GET /v1/messages`.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MessagesQuery {
    /// The other participant of the conversation.
    pub peer: String,
}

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

/// JSON body extractor that maps malformed or unknown-field bodies to a 400
/// `invalid_request` error instead of axum's default rejection status.
pub struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(request, state).await.map_err(
            |rejection: axum::extract::rejection::JsonRejection| {
                if rejection.status() == axum::http::StatusCode::PAYLOAD_TOO_LARGE {
                    return ApiError::PayloadTooLarge(
                        "request body exceeds the accepted size".to_string(),
                    );
                }
                ApiError::InvalidRequest(rejection.body_text())
            },
        )?;
        Ok(ApiJson(value))
    }
}

/// JSON body extractor for a route whose body carries a secret.
///
/// The rejection message is **fixed**. The default `body_text()` of a JSON
/// rejection quotes the offending value, which on the legacy-binding route
/// could be the password itself; a malformed body therefore reflects nothing
/// back to the client.
pub struct ApiSecretJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiSecretJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(request, state).await.map_err(
            |_rejection: axum::extract::rejection::JsonRejection| {
                ApiError::InvalidRequest(
                    "request body must be a JSON object with the expected fields".to_string(),
                )
            },
        )?;
        Ok(ApiSecretJson(value))
    }
}

/// `GET /health` — protocol version, no authentication required.
#[utoipa::path(
    get,
    path = "/health",
    tag = "system",
    responses((status = 200, body = HealthResponse))
)]
pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        protocol_version: PROTOCOL_VERSION,
    })
}

/// `POST /v1/sessions` — sign in with a real RTX account and password.
///
/// The RTX account name, the server address and the password are all required;
/// the LOGIN attempt is the password verification and the resulting session is
/// the legacy session.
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
        (request.server_host.is_none(), "server_host"),
        (request.server_port.is_none(), "server_port"),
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

    let CreateSessionRequest {
        user_id,
        server_host,
        server_port,
        password,
    } = request;
    if let (Some(user_id), Some(server_host), Some(server_port), Some(password)) =
        (user_id, server_host, server_port, password)
    {
        // In the development-only mock, sign-in is a fixed synthetic account
        // plus the fixed sentinel password. The RTX host and port in the body
        // are ignored: this branch never derives a credential, writes a
        // binding or opens a connection. A production build has no such branch.
        #[cfg(feature = "dev-mock")]
        if state.is_dev_mock() {
            return Ok(Json(state.dev_sign_in(&user_id, &password).await?));
        }
        Ok(Json(
            state
                .create_rtx_session(&server_host, server_port, &user_id, &password)
                .await?,
        ))
    } else {
        // The check above already returned; this arm keeps the route panic-free.
        Err(ApiError::InvalidRequest(
            "missing required sign-in field(s)".to_string(),
        ))
    }
}

/// Response of the dev-mock detection route.
///
/// It exists only in the `dev-mock` build while the process is the mock, and it
/// deliberately appears in no OpenAPI document. It carries no secret: the
/// sentinel password is a documented constant, and the accounts are fixed.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Serialize)]
pub struct DevInfoResponse {
    pub mode: &'static str,
    pub sentinel_password: &'static str,
    pub accounts: Vec<DevAccount>,
}

/// One fixed synthetic dev account.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Serialize)]
pub struct DevAccount {
    pub user_id: String,
    pub display_name: String,
}

/// `GET /v1/dev/info` — detects the dev mock and lists its fixed accounts.
///
/// Unauthenticated because it must answer before sign-in; it exposes only the
/// synthetic account directory and the documented sentinel password.
#[cfg(feature = "dev-mock")]
pub async fn dev_info(State(state): State<Shared>) -> Result<Json<DevInfoResponse>, ApiError> {
    if !state.is_dev_mock() {
        return Err(ApiError::NotFound("not found".to_string()));
    }
    Ok(Json(DevInfoResponse {
        mode: "dev-mock",
        sentinel_password: crate::dev_mock::DEV_SENTINEL_PASSWORD,
        accounts: state
            .dev_accounts()
            .into_iter()
            .map(|(user_id, display_name)| DevAccount {
                user_id,
                display_name,
            })
            .collect(),
    }))
}

/// Body of `POST /v1/dev/incoming`.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevIncomingRequest {
    /// The synthetic account the message is simulated to come from.
    pub peer: String,
    pub text: String,
    /// Attach the fixed synthetic PNG after storing the text.
    #[serde(default)]
    pub with_image: bool,
    /// Attach the fixed synthetic ordinary file after storing the text.
    ///
    /// It is a constant generated in this process, not a real RTX transfer.
    #[serde(default)]
    pub with_file: bool,
}

/// `POST /v1/dev/incoming` — inject a simulated incoming message for the caller.
#[cfg(feature = "dev-mock")]
pub async fn dev_incoming(
    State(state): State<Shared>,
    auth: AuthUser,
    ApiJson(request): ApiJson<DevIncomingRequest>,
) -> Result<Json<modern_rtx_protocol::Message>, ApiError> {
    if !state.is_dev_mock() {
        return Err(ApiError::NotFound("not found".to_string()));
    }
    Ok(Json(
        state
            .dev_inject_incoming(
                &auth.user_id,
                &request.peer,
                &request.text,
                request.with_image,
                request.with_file,
            )
            .await?,
    ))
}

/// Body of `POST /v1/dev/connection`.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevConnectionRequest {
    pub connected: bool,
}

/// Response of `POST /v1/dev/connection`.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Serialize)]
pub struct DevConnectionResponse {
    pub connected: bool,
}

/// `POST /v1/dev/connection` — set the caller's simulated RTX connection flag.
#[cfg(feature = "dev-mock")]
pub async fn dev_connection(
    State(state): State<Shared>,
    auth: AuthUser,
    ApiJson(request): ApiJson<DevConnectionRequest>,
) -> Result<Json<DevConnectionResponse>, ApiError> {
    if !state.is_dev_mock() {
        return Err(ApiError::NotFound("not found".to_string()));
    }
    let connected = state
        .dev_set_connected(&auth.user_id, request.connected)
        .await?;
    Ok(Json(DevConnectionResponse { connected }))
}

/// Body of `POST /v1/dev/fault`.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevFaultRequest {
    /// `refused_receipt`, `reply_timeout`, `forced_close`, or `none`.
    pub fault: String,
}

/// Response of `POST /v1/dev/fault`.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Serialize)]
pub struct DevFaultResponse {
    pub fault: Option<String>,
}

/// `POST /v1/dev/fault` — queue one simulated legacy send failure for the
/// caller's next directory-peer send.
#[cfg(feature = "dev-mock")]
pub async fn dev_fault(
    State(state): State<Shared>,
    auth: AuthUser,
    ApiJson(request): ApiJson<DevFaultRequest>,
) -> Result<Json<DevFaultResponse>, ApiError> {
    if !state.is_dev_mock() {
        return Err(ApiError::NotFound("not found".to_string()));
    }
    let fault = if request.fault == "none" {
        None
    } else {
        Some(
            crate::dev_text::DevTextFault::parse(&request.fault)
                .ok_or_else(|| ApiError::InvalidRequest("unknown dev-mock fault".to_string()))?,
        )
    };
    let applied = state.dev_set_fault(&auth.user_id, fault)?;
    Ok(Json(DevFaultResponse {
        fault: applied.map(|fault| fault.as_str().to_string()),
    }))
}

/// Body of `POST /v1/dev/attachment-fault`.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevAttachmentFaultRequest {
    /// One of the file-service fault names, or `none`.
    pub fault: String,
}

/// Response of `POST /v1/dev/attachment-fault`.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Serialize)]
pub struct DevAttachmentFaultResponse {
    pub fault: Option<String>,
}

/// `POST /v1/dev/attachment-fault` — queue one simulated port-8003 failure for
/// the caller's next relevant upload or download.
#[cfg(feature = "dev-mock")]
pub async fn dev_attachment_fault(
    State(state): State<Shared>,
    auth: AuthUser,
    ApiJson(request): ApiJson<DevAttachmentFaultRequest>,
) -> Result<Json<DevAttachmentFaultResponse>, ApiError> {
    if !state.is_dev_mock() {
        return Err(ApiError::NotFound("not found".to_string()));
    }
    let fault = if request.fault == "none" {
        None
    } else {
        Some(
            crate::dev_files::DevAttachmentFault::parse(&request.fault).ok_or_else(|| {
                ApiError::InvalidRequest("unknown dev-mock attachment fault".to_string())
            })?,
        )
    };
    let applied = state.dev_set_attachment_fault(&auth.user_id, fault)?;
    Ok(Json(DevAttachmentFaultResponse {
        fault: applied.map(|fault| fault.as_str().to_string()),
    }))
}

#[cfg(feature = "dev-mock")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevDirectoryRequest {
    /// `seeded`, `empty`, `refused`, `truncated` or `delayed`.
    pub scenario: String,
    /// Optional synthetic member count for the fixture.
    #[serde(default)]
    pub members: Option<usize>,
    /// Optional synthetic department count for the fixture.
    #[serde(default)]
    pub departments: Option<usize>,
}

/// Response of `POST /v1/dev/directory`.
#[cfg(feature = "dev-mock")]
#[derive(Debug, Serialize)]
pub struct DevDirectoryResponse {
    pub scenario: String,
    pub members: usize,
    pub departments: usize,
    pub status: modern_rtx_protocol::DirectoryStatus,
}

/// `POST /v1/dev/directory` — select the synthetic directory fixture/scenario
/// and start one real sync through the coordinator.
#[cfg(feature = "dev-mock")]
pub async fn dev_directory(
    State(state): State<Shared>,
    auth: AuthUser,
    ApiJson(request): ApiJson<DevDirectoryRequest>,
) -> Result<Json<DevDirectoryResponse>, ApiError> {
    if !state.is_dev_mock() {
        return Err(ApiError::NotFound("not found".to_string()));
    }
    let (scenario, config, status) = state
        .dev_configure_directory(
            &auth.user_id,
            &request.scenario,
            request.members,
            request.departments,
        )
        .await?;
    Ok(Json(DevDirectoryResponse {
        scenario: scenario.as_str().to_string(),
        members: config.members,
        departments: config.departments,
        status,
    }))
}

/// The development-only routes. Registered only when `state.is_dev_mock()` is
/// true, so a production build (which does not compile this module's dev
/// handlers at all) and a `dev-mock` build started without the flag both answer
/// these paths as unknown.
#[cfg(feature = "dev-mock")]
pub fn dev_routes() -> Router<Shared> {
    Router::new()
        .route("/v1/dev/info", get(dev_info))
        .route("/v1/dev/incoming", post(dev_incoming))
        .route("/v1/dev/connection", post(dev_connection))
        .route("/v1/dev/fault", post(dev_fault))
        .route("/v1/dev/attachment-fault", post(dev_attachment_fault))
        .route("/v1/dev/directory", post(dev_directory))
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

/// `GET /v1/messages/{message_id}/image` — the stored image bytes.
///
/// The caller must be a participant of the message. The bytes are served with
/// `private, no-store` caching and `nosniff`, and the message JSON carries only
/// the bounded [`modern_rtx_protocol::MessageImageInfo`], never the bytes or the
/// legacy transfer key.
#[utoipa::path(
    get,
    path = "/v1/messages/{message_id}/image",
    tag = "messages",
    params(("message_id" = String, Path, description = "Stored message id")),
    responses(
        (status = 200, description = "Image bytes", content_type = "image/png"),
        (status = 401, body = ErrorResponse),
        (status = 404, body = ErrorResponse),
    )
)]
pub async fn message_image(
    State(state): State<Shared>,
    auth: AuthUser,
    Path(message_id): Path<String>,
) -> Result<Response, ApiError> {
    let Some(image) = state.message_image(&auth.user_id, &message_id).await? else {
        return Err(ApiError::NotFound("message image not found".to_string()));
    };
    let content_type = HeaderValue::from_str(&image.content_type)
        .map_err(|_| ApiError::NotFound("message image not found".to_string()))?;
    let mut response = Response::new(Body::from(image.bytes));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

/// `GET /v1/messages/{message_id}/file` — the stored ordinary-file bytes.
///
/// The caller must be a participant of the message. The bytes are served
/// `attachment`-only as `application/octet-stream` with `private, no-store` and
/// `nosniff`, so a browser never renders a received file inline; the message
/// JSON carries only the bounded [`modern_rtx_protocol::MessageFileInfo`], never
/// the bytes or the legacy transfer key.
#[utoipa::path(
    get,
    path = "/v1/messages/{message_id}/file",
    tag = "messages",
    params(("message_id" = String, Path, description = "Stored message id")),
    responses(
        (status = 200, description = "File bytes", content_type = "application/octet-stream"),
        (status = 401, body = ErrorResponse),
        (status = 404, body = ErrorResponse),
    )
)]
pub async fn message_file(
    State(state): State<Shared>,
    auth: AuthUser,
    Path(message_id): Path<String>,
) -> Result<Response, ApiError> {
    let Some(file) = state.message_file(&auth.user_id, &message_id).await? else {
        return Err(ApiError::NotFound("message file not found".to_string()));
    };
    let disposition = HeaderValue::from_str(&content_disposition(&file.file_name))
        .map_err(|_| ApiError::NotFound("message file not found".to_string()))?;
    let mut response = Response::new(Body::from(file.bytes));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

/// Builds an `attachment` `Content-Disposition` for a stored display name.
///
/// The name was validated as a basename when it was stored, but a header is a
/// second context with its own rules: the quoted `filename` carries an ASCII
/// fallback (unsafe bytes replaced by `_`), and `filename*` carries the exact
/// name as RFC 5987 `UTF-8''` percent-encoding. A header value can therefore
/// never contain a quote, a CR/LF or a non-ASCII byte.
fn content_disposition(file_name: &str) -> String {
    let fallback: String = file_name
        .chars()
        .map(|character| {
            if character.is_ascii_graphic() && character != '"' && character != '\\' {
                character
            } else {
                '_'
            }
        })
        .collect();
    let mut encoded = String::new();
    for byte in file_name.as_bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
        {
            encoded.push(*byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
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

/// `POST /v1/analysis/module` — run one module-RPC probe on the caller's live
/// legacy session.
///
/// The endpoint exists to reverse-engineer the legacy server's module RPCs.
/// It is only routed when the server was started with the module-probe
/// variable enabled; otherwise the path does not exist at all and the request
/// falls through like any unknown path.
///
/// The probe writes one module request frame on the account's existing session
/// and returns whatever the server answered while the window was open. It
/// records no message, touches no peer and never deletes anything: a command
/// whose name starts with `DEL_` is refused.
#[utoipa::path(
    post,
    path = "/v1/analysis/module",
    tag = "analysis",
    request_body = ModuleProbeRequest,
    responses(
        (status = 200, body = ModuleProbeResponse),
        (status = 400, body = ErrorResponse),
        (status = 401, body = ErrorResponse),
        (status = 409, body = ErrorResponse),
        (status = 500, body = ErrorResponse),
    )
)]
pub async fn probe_module(
    State(state): State<Shared>,
    caller: ProbeCaller,
    ApiJson(request): ApiJson<ModuleProbeRequest>,
) -> Result<Json<ModuleProbeResponse>, ApiError> {
    if request.module.is_empty() {
        return Err(ApiError::InvalidRequest(
            "the module name is empty".to_string(),
        ));
    }
    if request.module.len() > MAX_MODULE_NAME_BYTES {
        return Err(ApiError::InvalidRequest(format!(
            "the module name is longer than {MAX_MODULE_NAME_BYTES} bytes"
        )));
    }
    if request.module.contains('\0') {
        return Err(ApiError::InvalidRequest(
            "the module name contains a NUL".to_string(),
        ));
    }
    validate_module_command(&request.command)
        .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
    if let Some(receiver) = request.receiver.as_deref() {
        validate_receiver_token(receiver)
            .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
    }
    if let Some(args) = request.args.as_ref() {
        let total = args.items.len().saturating_add(1);
        if total > MAX_MODULE_REQUEST_ITEMS {
            return Err(ApiError::InvalidRequest(format!(
                "the request would carry {total} items, maximum {MAX_MODULE_REQUEST_ITEMS}"
            )));
        }
        for item in &args.items {
            validate_module_item_key(&item.key)
                .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
            validate_module_item_value(&item.value)
                .map_err(|error| ApiError::InvalidRequest(error.to_string()))?;
        }
    }
    let response = state
        .probe_module(&caller.user_id, request)
        .await
        .map_err(probe_error)?;
    Ok(Json(response))
}

/// Maps a probe failure onto the API error surface.
///
/// The `409` answers are the honest ones: the account has no live session, or
/// another probe is already running.
fn probe_error(error: ModuleProbeError) -> ApiError {
    match error {
        ModuleProbeError::NoSession => ApiError::Conflict(error.to_string()),
        ModuleProbeError::Busy => ApiError::Conflict(error.to_string()),
        ModuleProbeError::Command(_)
        | ModuleProbeError::Receiver(_)
        | ModuleProbeError::Item(_) => ApiError::InvalidRequest(error.to_string()),
        ModuleProbeError::NotEncodable => ApiError::Internal,
    }
}

/// Request body of `POST /v1/analysis/auth-record`.
///
/// Without `word` the request plaintext is empty, matching the observed
/// outbound capture. `word` is an explicit experiment: it sends one big-endian
/// dword whose meaning is unproven.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthRecordProbeRequest {
    /// The four-byte experiment word; omitting it sends the observed empty body.
    #[serde(default)]
    pub word: Option<u32>,
    /// How long to wait for the reply, in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

/// Response of `POST /v1/analysis/auth-record`.
///
/// It reports lengths and a parse verdict only. The token and `TokenKcs` bytes
/// are never part of the answer.
#[derive(Debug, Serialize)]
pub struct AuthRecordProbeResponse {
    /// Sequence written into the request frame.
    pub sequence: u16,
    /// The experiment word that was sent, or `None` for the observed empty body.
    pub word: Option<u32>,
    /// Plaintext length of the request that was sent.
    pub plaintext_bytes: usize,
    /// Complete reply frame length, when a reply arrived.
    pub reply_bytes: Option<usize>,
    /// Whether the reply decrypted and parsed as a record.
    pub parsed: bool,
    /// Length of the parsed token, when one was stored.
    pub token_bytes: Option<usize>,
}

/// `POST /v1/analysis/auth-record` — re-send the `0x0803` auth-record request.
///
/// Like the module probe, the route only exists while the analysis surface is
/// enabled. It re-sends the request with the caller's word on the account's
/// live session and reports whether the reply arrived and parsed; it never
/// logs in, never changes the stored record and never returns its bytes.
///
/// The login path issues its own request as soon as the session becomes
/// readable, so a probe that runs inside that first window answers `409`; the
/// window is one reply timeout.
pub async fn probe_auth_record(
    State(state): State<Shared>,
    caller: ProbeCaller,
    ApiJson(request): ApiJson<AuthRecordProbeRequest>,
) -> Result<Json<AuthRecordProbeResponse>, ApiError> {
    let timeout = Duration::from_millis(u64::from(
        request
            .timeout_ms
            .unwrap_or(DEFAULT_MODULE_PROBE_TIMEOUT_MS)
            .clamp(MIN_MODULE_PROBE_TIMEOUT_MS, MAX_MODULE_PROBE_TIMEOUT_MS),
    ));
    let fetch = state
        .probe_auth_record(&caller.user_id, request.word, timeout)
        .await
        .map_err(probe_error)?;
    Ok(Json(AuthRecordProbeResponse {
        sequence: fetch.sequence,
        word: fetch.word,
        plaintext_bytes: fetch.plaintext_bytes,
        reply_bytes: fetch.reply_bytes,
        parsed: fetch.parsed,
        token_bytes: fetch.token_bytes,
    }))
}

/// Reject requests whose provided `Origin` is not on the allowlist.
///
/// A missing origin (native or test client) is allowed; authentication is
/// enforced separately and always applies.
pub async fn origin_guard(
    State(state): State<Shared>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let origin = request
        .headers()
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string());
    match check_origin(origin.as_deref(), &state.config.allowed_origins) {
        OriginCheck::Rejected => Err(ApiError::ForbiddenOrigin),
        OriginCheck::Allowed | OriginCheck::Missing => Ok(next.run(request).await),
    }
}

/// Build the CORS layer for the configured origin allowlist.
///
/// The allowlist is the single source for both this layer and the
/// [`origin_guard`]: a browser origin that is not on it is refused outright
/// by the guard, so the layer only has to describe the allowed ones.
///
/// The origins are exact, never a wildcard, and the client authenticates with
/// a bearer token rather than a cookie, so credentialed CORS is not enabled.
/// The allowed methods are the ones the API actually uses, and the allowed
/// headers are the ones the client actually sends.
pub fn cors_layer(allowed: &[String]) -> CorsLayer {
    let origins: Vec<HeaderValue> = allowed
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::DELETE])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
        .allow_credentials(false)
}

/// Build the HTTP routes (without the WebSocket upgrade, added by the caller).
///
/// The module-probe route is registered only when `module_probe` is enabled:
/// when it is off the path is not routed at all, so a request to it behaves
/// like a request to any unknown path.
pub fn http_routes(module_probe: bool) -> Router<Shared> {
    // Base64 expands the larger attachment bound by 4/3; the rest covers the
    // JSON envelope, the file name and the text body.
    const SEND_BODY_LIMIT: usize = (modern_rtx_legacy_protocol::MAX_FILE_BYTES / 3) * 4 + 64 * 1024;
    let router = Router::new()
        .route("/health", get(health))
        .route("/v1/sessions", post(create_session))
        .route("/v1/session", get(get_session))
        .route("/v1/contacts", get(list_contacts).post(add_contact))
        .route("/v1/directory", get(get_directory))
        .route("/v1/directory/refresh", post(refresh_directory))
        .route(
            "/v1/contacts/{peer}",
            patch(update_contact).delete(delete_contact),
        )
        .route("/v1/conversations", get(list_conversations))
        .route("/v1/conversations/{peer}", delete(delete_conversation))
        .route("/v1/peers", get(list_peers))
        .route(
            "/v1/messages",
            get(list_messages)
                .post(send_message)
                .layer(axum::extract::DefaultBodyLimit::max(SEND_BODY_LIMIT)),
        )
        .route("/v1/messages/{message_id}/image", get(message_image))
        .route("/v1/messages/{message_id}/file", get(message_file))
        .route("/v1/logout", post(logout));
    if module_probe {
        return router
            .route("/v1/analysis/module", post(probe_module))
            .route("/v1/analysis/auth-record", post(probe_auth_record));
    }
    router
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use crate::state::{AppState, Config};

    /// A browser origin the default configuration trusts.
    const TRUSTED: &str = "http://127.0.0.1:1420";
    /// A browser origin the default configuration does not trust.
    const FOREIGN: &str = "http://evil.example";

    /// Serve the application router on a loopback port for one test.
    async fn serve_test_router() -> SocketAddr {
        let state = Arc::new(AppState::new(Config::default()));
        let router = crate::build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the test listener");
        let address = listener.local_addr().expect("the test listener address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        address
    }

    /// Send one raw HTTP/1.1 request and return the response head.
    ///
    /// The probe speaks HTTP directly so the checked behaviour is the wire
    /// behaviour: the status line and the headers the browser reads.
    async fn raw_head(address: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(address).await.expect("connect");
        stream.write_all(request.as_bytes()).await.expect("write");
        stream.flush().await.expect("flush");
        let mut head = Vec::new();
        let mut buffer = [0_u8; 1024];
        loop {
            let read = stream.read(&mut buffer).await.expect("read");
            if read == 0 {
                break;
            }
            head.extend_from_slice(&buffer[..read]);
            if head.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    /// The status code of a raw response head.
    fn status_of(head: &str) -> String {
        head.split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_string()
    }

    /// One preflight for the session route from `origin`.
    fn preflight(origin: &str) -> String {
        format!(
            "OPTIONS /v1/sessions HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\n\
             Access-Control-Request-Method: POST\r\n\
             Access-Control-Request-Headers: authorization,content-type\r\n\
             Connection: close\r\n\r\n"
        )
    }

    #[tokio::test]
    async fn a_preflight_from_a_trusted_origin_is_answered() {
        let address = serve_test_router().await;
        let head = raw_head(address, &preflight(TRUSTED)).await;

        assert!(
            status_of(&head).starts_with('2'),
            "the preflight is answered: {head}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("access-control-allow-origin: {TRUSTED}")),
            "the trusted origin is echoed: {head}"
        );
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains("access-control-allow-methods") && lower.contains("post"),
            "the allowed methods name the API method: {head}"
        );
        assert!(
            lower.contains("access-control-allow-headers")
                && lower.contains("authorization")
                && lower.contains("content-type"),
            "the allowed headers name the client's headers: {head}"
        );
    }

    #[tokio::test]
    async fn a_preflight_from_a_foreign_origin_is_refused() {
        let address = serve_test_router().await;
        let head = raw_head(address, &preflight(FOREIGN)).await;

        assert_eq!(
            status_of(&head),
            "403",
            "a foreign origin is refused: {head}"
        );
        assert!(
            !head
                .to_ascii_lowercase()
                .contains("access-control-allow-origin"),
            "a refused origin is not allowed: {head}"
        );
    }

    #[tokio::test]
    async fn an_actual_request_from_a_trusted_origin_carries_the_cors_header() {
        let address = serve_test_router().await;
        let head = raw_head(
            address,
            &format!(
                "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {TRUSTED}\r\n\
                 Connection: close\r\n\r\n"
            ),
        )
        .await;

        assert!(
            status_of(&head).starts_with('2'),
            "the request succeeds: {head}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("access-control-allow-origin: {TRUSTED}")),
            "the trusted origin is echoed: {head}"
        );
    }

    #[tokio::test]
    async fn an_actual_request_from_a_foreign_origin_is_refused() {
        let address = serve_test_router().await;
        let head = raw_head(
            address,
            &format!(
                "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {FOREIGN}\r\n\
                 Connection: close\r\n\r\n"
            ),
        )
        .await;

        assert_eq!(
            status_of(&head),
            "403",
            "a foreign origin is refused: {head}"
        );
    }

    #[tokio::test]
    async fn a_websocket_upgrade_from_a_foreign_origin_is_refused() {
        let address = serve_test_router().await;
        let head = raw_head(
            address,
            &format!(
                "GET /v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {FOREIGN}\r\n\
                 Upgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
                 Connection: close\r\n\r\n"
            ),
        )
        .await;

        assert_eq!(
            status_of(&head),
            "403",
            "the event stream refuses a foreign origin: {head}"
        );
    }

    #[tokio::test]
    async fn a_websocket_upgrade_from_a_trusted_origin_is_not_refused() {
        let address = serve_test_router().await;
        let head = raw_head(
            address,
            &format!(
                "GET /v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {TRUSTED}\r\n\
                 Upgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
                 Connection: close\r\n\r\n"
            ),
        )
        .await;

        assert_ne!(
            status_of(&head),
            "403",
            "the trusted origin reaches the event stream: {head}"
        );
    }
}
