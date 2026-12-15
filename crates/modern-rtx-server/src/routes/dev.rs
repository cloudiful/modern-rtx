use super::ApiJson;
use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::Shared;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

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
