use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::Shared;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{self};
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use modern_rtx_protocol::ErrorResponse;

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
