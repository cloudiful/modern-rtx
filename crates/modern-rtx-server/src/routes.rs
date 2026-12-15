//! HTTP route handlers.

use crate::error::ApiError;
use crate::state::{OriginCheck, Shared, check_origin};
use axum::extract::{Request, State};
use axum::http::header::{self, ORIGIN};
use axum::http::{HeaderValue, Method};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use modern_rtx_protocol::{HealthResponse, PROTOCOL_VERSION};
use tower_http::cors::{AllowOrigin, CorsLayer};

mod attachments;
mod contacts;
mod conversations;
#[cfg(feature = "dev-mock")]
mod dev;
mod directory;
mod extractors;
mod messages;
mod probes;
mod session;

pub use attachments::*;
pub use contacts::*;
pub use conversations::*;
#[cfg(feature = "dev-mock")]
pub use dev::*;
pub use directory::*;
pub use extractors::*;
pub use messages::*;
pub use probes::*;
pub use session::*;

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
