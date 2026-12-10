use std::path::PathBuf;
use std::time::Duration;

use url::Url;

use crate::auth::ProbeToken;
use crate::rtx_endpoint::RtxEndpoint;

/// Default loopback bind address.
pub const DEFAULT_BIND: &str = "127.0.0.1:8787";
/// Default session lifetime (twelve hours).
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(43_200);
/// Default maximum number of live sessions.
pub const DEFAULT_SESSION_CAPACITY: usize = 64;
/// Default maximum number of stored messages (globally).
pub const DEFAULT_MESSAGE_CAPACITY: usize = 1000;
/// Default WebSocket first-frame authentication timeout.
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// Default maximum WebSocket frame size.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024;
/// Maximum accepted length, in characters, of a local contact remark.
pub const MAX_REMARK_CHARS: usize = 64;

/// Maximum accepted message body size in UTF-8 bytes.
pub const MAX_BODY_BYTES: usize = 4096;
/// Broadcast channel capacity; a lagging subscriber is closed to force catch-up.
pub const BROADCAST_CAPACITY: usize = 128;

/// Origins allowed by the local HTTP and WebSocket surfaces.
///
/// The extra `11420` origin is the isolated UI port used by the project's own
/// test harness; it is not a LAN or production origin.
pub const ALLOWED_ORIGINS: &[&str] = &[
    "http://127.0.0.1:1420",
    "http://localhost:1420",
    "http://127.0.0.1:11420",
    "tauri://localhost",
    "http://tauri.localhost",
];

/// Runtime configuration. Defaults implement the documented local limits;
/// tests may build a smaller configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub session_ttl: Duration,
    pub session_capacity: usize,
    pub message_capacity: usize,
    pub auth_timeout: Duration,
    pub max_frame_bytes: usize,
    pub allowed_origins: Vec<String>,
    pub web_root: Option<PathBuf>,
    /// The optional probe token that authenticates the analysis route.
    ///
    /// It is `None` unless the server was started with the probe token
    /// variable, and it is ignored entirely while the probe itself is off.
    pub probe_token: Option<ProbeToken>,
    /// The one authoritative RTX upstream of this process.
    ///
    /// A normal server always has one: it was validated from the runtime
    /// environment before anything else started. It is `None` only for the
    /// development-only mock, which has no RTX connection at all, and for a
    /// test that deliberately builds a state without an upstream.
    pub rtx_endpoint: Option<RtxEndpoint>,
    /// Whether this process is the development-only mock.
    ///
    /// Only the `dev-mock` feature compiles this flag and the routes that read
    /// it. A production build has neither.
    #[cfg(feature = "dev-mock")]
    pub dev_mock: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            session_ttl: DEFAULT_SESSION_TTL,
            session_capacity: DEFAULT_SESSION_CAPACITY,
            message_capacity: DEFAULT_MESSAGE_CAPACITY,
            auth_timeout: DEFAULT_AUTH_TIMEOUT,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            allowed_origins: ALLOWED_ORIGINS.iter().map(|s| (*s).to_string()).collect(),
            web_root: None,
            probe_token: None,
            rtx_endpoint: None,
            #[cfg(feature = "dev-mock")]
            dev_mock: false,
        }
    }
}

/// Result of checking a request `Origin` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginCheck {
    /// The provided origin is on the allowlist.
    Allowed,
    /// No origin was provided (native or test client); still requires auth.
    Missing,
    /// The provided origin is not on the allowlist.
    Rejected,
}

/// Check an optional `Origin` header value against the allowlist.
pub fn check_origin(origin: Option<&str>, allowed: &[String]) -> OriginCheck {
    match origin {
        None => OriginCheck::Missing,
        Some(value) => {
            let trimmed = value.trim();
            if allowed.iter().any(|candidate| candidate == trimmed) {
                OriginCheck::Allowed
            } else {
                OriginCheck::Rejected
            }
        }
    }
}

/// Validate and normalize one explicit origin supplied through `--allow-origin`.
///
/// Uses the URL standard host parser, so a bracketed address must be a real
/// IPv6 literal. Only an exact serialized `http`/`https` origin is accepted: a
/// scheme, a valid host and an optional port, with no userinfo, path, query,
/// fragment, wildcard or the opaque `null` origin. The returned value is the
/// canonical lowercase origin that `check_origin` compares exactly, so a
/// configured origin only ever matches itself.
pub fn parse_allowed_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("origin must not be empty".to_string());
    }
    if trimmed.eq_ignore_ascii_case("null") {
        return Err("the opaque `null` origin is not allowed".to_string());
    }
    if trimmed.contains('*') {
        return Err(format!("origin must not contain a wildcard: `{trimmed}`"));
    }
    let url = Url::parse(trimmed).map_err(|_| format!("invalid origin: `{trimmed}`"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(format!("origin scheme must be http or https: `{trimmed}`"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("origin must not contain userinfo: `{trimmed}`"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "origin must not contain a query or fragment: `{trimmed}`"
        ));
    }
    if url.path() != "/" {
        return Err(format!("origin must not contain a path: `{trimmed}`"));
    }
    let canonical = url.origin().ascii_serialization();
    if !canonical.starts_with("http://") && !canonical.starts_with("https://") {
        return Err(format!("origin must be a tuple origin: `{trimmed}`"));
    }
    if canonical != trimmed.to_ascii_lowercase() {
        return Err(format!(
            "origin must be serialized exactly as scheme://host[:port]: `{trimmed}`"
        ));
    }
    Ok(canonical)
}
