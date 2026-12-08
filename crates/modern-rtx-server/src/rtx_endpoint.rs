//! The one authoritative RTX upstream of a running server process.
//!
//! A normal server reads exactly two environment variables once, during
//! startup: [`ENV_RTX_HOST`] is required and must be a bare hostname or IP
//! literal, [`ENV_RTX_PORT`] is optional and defaults to [`DEFAULT_RTX_PORT`].
//! The parsed endpoint is what credential sign-in binds, what the live gateway
//! resolves and what a session is matched against, so no request, client
//! payload or persisted row can select another upstream.

use std::net::{IpAddr, Ipv6Addr};

/// Environment variable that names the RTX server host.
pub const ENV_RTX_HOST: &str = "MODERN_RTX_HOST";
/// Environment variable that names the RTX server TCP port.
pub const ENV_RTX_PORT: &str = "MODERN_RTX_PORT";
/// Port used when [`ENV_RTX_PORT`] is absent.
pub const DEFAULT_RTX_PORT: u16 = 8000;

/// Why a runtime endpoint was refused.
///
/// No variant carries the rejected value: an operator who pasted a URL into the
/// host variable must not see that string printed back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RtxEndpointError {
    /// The host variable is absent.
    #[error(
        "{} is required: set it to a bare RTX hostname or IP literal",
        ENV_RTX_HOST
    )]
    MissingHost,
    /// The host variable is empty, or is not a bare hostname or IP literal.
    #[error(
        "{} must be a bare hostname or IP literal: no whitespace, no control characters, no URL, userinfo, path, query or fragment",
        ENV_RTX_HOST
    )]
    InvalidHost,
    /// The port variable is set to something other than a whole port number.
    #[error(
        "{} must be a whole number in 1..=65535, or be absent to use {}",
        ENV_RTX_PORT,
        DEFAULT_RTX_PORT
    )]
    InvalidPort,
}

/// The validated RTX upstream one server process talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtxEndpoint {
    host: String,
    port: u16,
}

impl RtxEndpoint {
    /// Parses one endpoint from the raw variable values.
    ///
    /// `host` is the value of [`ENV_RTX_HOST`] and must be a bare hostname or
    /// IP literal: whitespace, control characters and the URI, userinfo, path,
    /// query and fragment delimiters are refused, while a hostname, an IPv4
    /// literal, a bare IPv6 literal and a bracketed IPv6 literal stay
    /// supported. `port` is the value of [`ENV_RTX_PORT`]: `None` means the
    /// variable is absent and selects [`DEFAULT_RTX_PORT`], while a supplied
    /// value must be a whole number in `1..=65535`.
    ///
    /// # Errors
    ///
    /// [`RtxEndpointError::MissingHost`] when the host is absent,
    /// [`RtxEndpointError::InvalidHost`] for any other unusable host and
    /// [`RtxEndpointError::InvalidPort`] for a supplied port that is empty,
    /// not a whole number or out of range.
    pub fn parse(host: Option<&str>, port: Option<&str>) -> Result<Self, RtxEndpointError> {
        let host = validate_host(host.ok_or(RtxEndpointError::MissingHost)?)?;
        let port = match port {
            None => DEFAULT_RTX_PORT,
            Some(raw) => validate_port(raw)?,
        };
        Ok(Self { host, port })
    }

    /// Reads and validates the two variables of the current process.
    ///
    /// A variable that is present but is not valid UTF-8 is treated as an empty
    /// value, so it is refused like any other unusable value.
    ///
    /// # Errors
    ///
    /// The same errors as [`Self::parse`].
    pub fn from_env() -> Result<Self, RtxEndpointError> {
        Self::parse(read(ENV_RTX_HOST).as_deref(), read(ENV_RTX_PORT).as_deref())
    }

    /// The bare RTX hostname or IP literal this process talks to.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The RTX TCP port this process talks to.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Reads one variable, mapping a non-UTF-8 value to the empty string.
fn read(name: &str) -> Option<String> {
    std::env::var_os(name).map(|value| value.into_string().unwrap_or_default())
}

/// Validates one bare hostname or IP literal.
fn validate_host(raw: &str) -> Result<String, RtxEndpointError> {
    if raw.is_empty() {
        return Err(RtxEndpointError::InvalidHost);
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RtxEndpointError::InvalidHost);
    }
    if raw.contains("://")
        || raw.contains('/')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('@')
        || raw.contains('\\')
    {
        return Err(RtxEndpointError::InvalidHost);
    }
    // A colon is only meaningful inside an IPv6 literal. Anything else that
    // carries one is an authority (`host:port`) or a URL, not a bare host.
    let bracketed = raw.starts_with('[') && raw.ends_with(']');
    let candidate = if bracketed {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };
    let literal = candidate.parse::<IpAddr>().is_ok();
    // The bracket form is IPv6 syntax only: a bracketed IPv4 literal is not a
    // supported shape.
    let bracketed_literal = candidate.parse::<Ipv6Addr>().is_ok();
    if (raw.contains('[') || raw.contains(']')) && (!bracketed || !bracketed_literal) {
        return Err(RtxEndpointError::InvalidHost);
    }
    if candidate.contains(':') && !literal {
        return Err(RtxEndpointError::InvalidHost);
    }
    if !literal {
        // The remaining branch is a DNS hostname: it must be a syntactically
        // valid name before it can be called configured. Whether it resolves
        // is deliberately not this check's business.
        validate_hostname(raw)?;
    }
    Ok(raw.to_string())
}

/// Maximum length of one DNS label, in bytes.
const MAX_HOSTNAME_LABEL_BYTES: usize = 63;
/// Maximum length of a DNS name in presentation form, without its optional
/// trailing dot, in bytes.
const MAX_HOSTNAME_BYTES: usize = 253;

/// Validates the DNS hostname syntax of one non-IP host.
///
/// The name is the ASCII DNS label form — letters, digits and hyphens — with
/// no label starting or ending in a hyphen, one optional trailing dot, every
/// label `1..=63` bytes and the name at most 253 bytes without that dot. A
/// non-ASCII (internationalized) name has to be supplied in its punycode form.
/// A final label that is all digits is refused: it is not a legal top-level
/// label, and refusing it keeps an invalid dotted-numeric address such as
/// `256.0.0.1` from silently becoming a hostname.
fn validate_hostname(raw: &str) -> Result<(), RtxEndpointError> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > MAX_HOSTNAME_BYTES {
        return Err(RtxEndpointError::InvalidHost);
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > MAX_HOSTNAME_LABEL_BYTES {
            return Err(RtxEndpointError::InvalidHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(RtxEndpointError::InvalidHost);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(RtxEndpointError::InvalidHost);
        }
    }
    if name
        .rsplit('.')
        .next()
        .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(RtxEndpointError::InvalidHost);
    }
    Ok(())
}

/// Validates one supplied port value.
fn validate_port(raw: &str) -> Result<u16, RtxEndpointError> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RtxEndpointError::InvalidPort);
    }
    let port: u16 = raw.parse().map_err(|_| RtxEndpointError::InvalidPort)?;
    if port == 0 {
        return Err(RtxEndpointError::InvalidPort);
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_host_and_an_absent_port_are_accepted() {
        let endpoint = RtxEndpoint::parse(Some("rtx.example"), None).expect("hostname");
        assert_eq!(endpoint.host(), "rtx.example");
        assert_eq!(endpoint.port(), DEFAULT_RTX_PORT);
    }

    #[test]
    fn supported_hostname_and_ip_shapes_are_preserved() {
        for (host, port) in [
            ("rtx.example", "8000"),
            ("rtx-1.internal.example", "1"),
            ("localhost", "8000"),
            ("rtx.example.", "8000"),
            ("xn--bcher-kva.example", "8000"),
            ("1.2.3.example", "8000"),
            ("127.0.0.1", "65535"),
            ("::1", "8000"),
            ("[::1]", "8000"),
            ("fe80::1", "9000"),
        ] {
            let endpoint = RtxEndpoint::parse(Some(host), Some(port))
                .unwrap_or_else(|error| panic!("`{host}` must be accepted: {error}"));
            assert_eq!(endpoint.host(), host);
            assert_eq!(endpoint.port(), port.parse::<u16>().expect("test port"));
        }
    }

    #[test]
    fn an_absent_host_is_refused() {
        assert_eq!(
            RtxEndpoint::parse(None, None),
            Err(RtxEndpointError::MissingHost)
        );
        assert_eq!(
            RtxEndpoint::parse(None, Some("8000")),
            Err(RtxEndpointError::MissingHost)
        );
    }

    #[test]
    fn an_unusable_host_is_refused() {
        for host in [
            "",
            " ",
            " rtx.example",
            "rtx.example ",
            "rtx.example\t",
            "rtx\n.example",
            "rtx\u{0}.example",
            "rtx://rtx.example",
            "http://rtx.example",
            "user@rtx.example",
            "rtx.example/path",
            "rtx.example?x=1",
            "rtx.example#fragment",
            "rtx.example\\share",
            "rtx.example:8000",
            "[::1]:8000",
            "[garbage]",
            "[::1",
            "[]",
            "[127.0.0.1]",
            // Malformed hostname syntax: the shapes an operator typo produces.
            "!!!",
            ".",
            "..",
            "rtx..example",
            ".rtx.example",
            "rtx.example..",
            "-rtx.example",
            "rtx-.example",
            "rtx.-example",
            "rtx.example-",
            "rtx_example",
            "rtx.exam!ple",
            "rtx.exämple",
            // Dotted-numeric addresses that are not IP literals must not fall
            // back to being hostnames.
            "256.0.0.1",
            "127.0.0.999",
            "1.2.3.4.5",
            "12345",
        ] {
            assert_eq!(
                RtxEndpoint::parse(Some(host), None),
                Err(RtxEndpointError::InvalidHost),
                "`{host}` must be refused"
            );
        }
    }

    #[test]
    fn hostname_label_and_name_size_limits_are_enforced() {
        let longest_label = "a".repeat(MAX_HOSTNAME_LABEL_BYTES);
        let too_long_label = "a".repeat(MAX_HOSTNAME_LABEL_BYTES + 1);
        // Three 63-byte labels, one 61-byte label and three dots: exactly 253.
        let longest_name = format!("{l}.{l}.{l}.{}", "b".repeat(61), l = longest_label);
        assert_eq!(longest_name.len(), MAX_HOSTNAME_BYTES);
        let too_long_name = format!("{longest_name}a");

        for host in [longest_label.as_str(), longest_name.as_str()] {
            assert!(
                RtxEndpoint::parse(Some(host), None).is_ok(),
                "`{host}` is inside the DNS size limits"
            );
        }
        for host in [too_long_label.as_str(), too_long_name.as_str()] {
            assert_eq!(
                RtxEndpoint::parse(Some(host), None),
                Err(RtxEndpointError::InvalidHost),
                "`{host}` is past the DNS size limits"
            );
        }
    }

    #[test]
    fn a_supplied_port_must_be_a_whole_port_number() {
        for port in [
            "",
            " ",
            "0",
            "abc",
            "8000 ",
            " 8000",
            "8000.0",
            "+8000",
            "-8000",
            "65536",
            "99999999999999999999",
        ] {
            assert_eq!(
                RtxEndpoint::parse(Some("rtx.example"), Some(port)),
                Err(RtxEndpointError::InvalidPort),
                "`{port}` must be refused"
            );
        }
        assert_eq!(
            RtxEndpoint::parse(Some("rtx.example"), Some("8000"))
                .expect("port")
                .port(),
            8000
        );
    }

    #[test]
    fn a_refusal_never_echoes_the_rejected_value() {
        let rendered = RtxEndpointError::InvalidHost.to_string();
        assert!(!rendered.contains("secret"), "{rendered}");
        let rendered = RtxEndpointError::InvalidPort.to_string();
        assert!(rendered.contains(ENV_RTX_PORT), "{rendered}");
    }
}
