use super::ApiJson;
use crate::auth::ProbeCaller;
use crate::error::ApiError;
use crate::gateway::{
    DEFAULT_MODULE_PROBE_TIMEOUT_MS, MAX_MODULE_PROBE_TIMEOUT_MS, MIN_MODULE_PROBE_TIMEOUT_MS,
    ModuleProbeError,
};
use crate::state::Shared;
use axum::Json;
use axum::extract::State;
use modern_rtx_legacy_server::module_rpc::{
    MAX_MODULE_REQUEST_ITEMS, validate_module_command, validate_module_item_key,
    validate_module_item_value, validate_receiver_token,
};
use modern_rtx_protocol::{ErrorResponse, ModuleProbeRequest, ModuleProbeResponse};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Maximum accepted module class name length in UTF-8 bytes.
const MAX_MODULE_NAME_BYTES: usize = 64;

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
