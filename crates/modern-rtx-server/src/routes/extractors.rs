use crate::error::ApiError;
use axum::Json;
use axum::extract::{FromRequest, Request};
use serde::de::DeserializeOwned;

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
