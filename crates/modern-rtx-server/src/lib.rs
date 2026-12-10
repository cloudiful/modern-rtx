//! Central native server for the modern-rtx local demo.

pub mod attachment_fetch;
pub mod attachment_send;
pub mod auth;
#[cfg(feature = "dev-mock")]
pub mod dev_directory;
#[cfg(feature = "dev-mock")]
pub mod dev_files;
#[cfg(feature = "dev-mock")]
pub mod dev_mock;
#[cfg(feature = "dev-mock")]
pub mod dev_text;
pub mod error;
pub mod gateway;
pub mod offline_fetch;
pub mod openapi;
pub mod provider;
pub mod routes;
pub mod rtx_endpoint;
pub mod state;
pub mod store;
pub mod ws;

pub use error::ApiError;
pub use state::{AppState, Config, Shared};

use axum::Router;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{any, get};
use tower_http::services::ServeDir;

/// Build the full application router (HTTP routes + WebSocket upgrade).
pub fn build_router(state: Shared) -> Router {
    let module_probe = state.module_probe_enabled();
    let router: Router<Shared> =
        routes::http_routes(module_probe).route("/v1/events", get(ws::events));
    // The dev routes exist only in a `dev-mock` build *and* only while the
    // process was started as the mock. A production build has neither the
    // feature nor the routes, and a `dev-mock` build with the flag off behaves
    // like production.
    #[cfg(feature = "dev-mock")]
    let router = if state.is_dev_mock() {
        router.merge(routes::dev_routes())
    } else {
        router
    };
    let router = if let Some(web_root) = state.config.web_root.as_ref() {
        router
            .route("/v1", any(|| async { StatusCode::NOT_FOUND }))
            .route("/v1/", any(|| async { StatusCode::NOT_FOUND }))
            .route("/v1/{*rest}", any(|| async { StatusCode::NOT_FOUND }))
            .fallback_service(ServeDir::new(web_root.as_path()))
    } else {
        router
    };
    router
        .layer(routes::cors_layer(&state.config.allowed_origins))
        // The origin guard is the outer layer: it refuses a foreign origin
        // before any handler runs, so the CORS layer only ever describes the
        // origins that survived it.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            routes::origin_guard,
        ))
        .with_state(state)
}

/// Serve the application on an already-bound listener.
pub async fn serve(listener: tokio::net::TcpListener, state: Shared) -> std::io::Result<()> {
    axum::serve(listener, build_router(state)).await
}
