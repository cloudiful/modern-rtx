//! Legacy LOGIN handshake: enrollment directory, server and client state
//! machines, and a bounded loopback accept helper.
//!
//! The crate is transport-free where it matters. [`session::Session`] is the
//! server half and [`client::Client`] the client half; each consumes one
//! complete wire frame at a time and needs no socket, clock or OS entropy.
//! [`enrollment`] holds derived credential digests only. The accept helper in
//! this module is a thin wrapper that reassembles complete frames with the
//! existing [`FrameStream`] and enforces a per-connection deadline.
//!
//! # Limits
//!
//! Completing the handshake proves this implementation is self-consistent and
//! accepts the frames it believes the legacy client sends. It is not evidence
//! that the real RTX client or a real RTX server interoperates, and it delivers
//! no messages.
//!
//! # Logging
//!
//! Nothing in this crate logs. A caller that logs state transitions may name the
//! account and the [`session::SessionState`] or [`client::ClientState`], but
//! must never log frame keys, credential digests, nonces or message keys: the
//! types holding them deliberately have no `Debug` implementation.

#![deny(missing_docs)]

pub mod client;
pub mod enrollment;
pub mod module_rpc;
pub mod session;

pub use client::{Client, ClientError, ClientOutcome, ClientState};
pub use enrollment::{
    AccountDirectory, EnrollmentError, EnrollmentRecord, EnrollmentStore, MAX_ACCOUNT_NAME_BYTES,
    MAX_ACCOUNT_UNITS, MAX_ACCOUNTS,
};
pub use module_rpc::{
    BuiltModuleRequest, COMMAND_ITEM_KEY, MODULE_OPAQUE_RECIPIENT, MODULE_REQUEST_A7,
    ModuleRequestError, ModuleRequestFields, ReceiverTokenError, RecipByteError,
    build_module_request_body, build_module_request_frame, build_property_command_document,
    observed_recip_byte, parse_recip_byte, validate_receiver_token,
};
pub use session::{
    ByteSource, ByteSourceError, CounterByteSource, FixedByteSource, InnerBlob, MessageKey,
    Session, SessionConfig, SessionError, SessionOutcome, SessionState,
};

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use modern_rtx_legacy_protocol::frame::{LENGTH_BASE, RTXLOGIN_PROFILE_MAX_TOTAL};
use modern_rtx_legacy_protocol::{FrameStream, StreamError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, timeout_at};

/// Fixed read scratch buffer for one connection.
const READ_SCRATCH_LEN: usize = 4096;

/// Which server-side operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerStage {
    /// Binding or accepting a connection.
    Accept,
    /// Waiting for more peer bytes.
    Read,
    /// Writing a reply frame.
    Write,
}

impl core::fmt::Display for ServerStage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Accept => "accept",
            Self::Read => "read",
            Self::Write => "write",
        })
    }
}

/// Safe, payload-free failures of the accept helper.
///
/// No variant carries a frame key, credential digest, nonce or message key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerError {
    /// The connection limit configuration is outside the accepted range.
    InvalidConfig,
    /// An operating-system I/O failure, reduced to its stage and kind.
    Io {
        /// The operation that failed.
        stage: ServerStage,
        /// The stable error category without the original message.
        kind: io::ErrorKind,
    },
    /// The per-connection deadline expired.
    Timeout,
    /// The cumulative per-connection byte budget is exhausted.
    BytesLimit,
    /// The stream assembler rejected bytes or observed an incomplete EOF.
    Stream(StreamError),
    /// The handshake state machine returned a typed failure.
    Session(SessionError),
    /// The peer closed before the handshake reached a terminal state.
    Closed,
}

impl core::fmt::Display for ServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidConfig => f.write_str("invalid server configuration"),
            Self::Io { stage, kind } => write!(f, "{stage} I/O failed: {kind:?}"),
            Self::Timeout => f.write_str("connection deadline expired"),
            Self::BytesLimit => f.write_str("connection byte budget exhausted"),
            Self::Stream(error) => write!(f, "stream rejected: {error}"),
            Self::Session(error) => write!(f, "session rejected: {error}"),
            Self::Closed => f.write_str("peer closed before the handshake completed"),
        }
    }
}

impl std::error::Error for ServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Stream(error) => Some(error),
            Self::Session(error) => Some(error),
            _ => None,
        }
    }
}

/// Per-connection limits for the accept helper.
///
/// The default binds no address of its own: [`bind_listener`] receives the bind
/// address explicitly, and `None` means loopback with an ephemeral port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerConfig {
    /// Handshake observations the caller may override.
    pub session: SessionConfig,
    /// Maximum accepted complete-frame total, from 14 through the `RTXLogin`
    /// receive profile limit `0x1000`.
    pub max_frame_total: u16,
    /// Absolute deadline for one connection, from accept to final reply.
    pub connection_timeout: Duration,
    /// Maximum total bytes read from one peer, including partial frames.
    pub max_connection_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            session: SessionConfig::default(),
            max_frame_total: RTXLOGIN_PROFILE_MAX_TOTAL,
            connection_timeout: Duration::from_secs(30),
            max_connection_bytes: 64 * 1024,
        }
    }
}

impl ServerConfig {
    fn validate(&self) -> Result<(), ServerError> {
        if !(LENGTH_BASE..=RTXLOGIN_PROFILE_MAX_TOTAL).contains(&self.max_frame_total)
            || self.max_connection_bytes == 0
            || self.connection_timeout.is_zero()
            || Instant::now()
                .checked_add(self.connection_timeout)
                .is_none()
        {
            return Err(ServerError::InvalidConfig);
        }
        Ok(())
    }
}

/// What one served connection reached.
///
/// The negotiated message key is deliberately absent: this summary is safe to
/// log, and a caller that needs the key drives [`Session`] directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedHandshake {
    /// Terminal handshake state.
    pub state: SessionState,
    /// Account the peer named, once the prelogin request was accepted.
    pub account: Option<String>,
    /// The enrolled opaque dword, once the account was resolved.
    pub opaque_dword: Option<u32>,
}

/// The loopback bind address used when the caller passes no explicit address.
pub fn loopback_address() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
}

/// Binds a listening socket.
///
/// `bind` is the caller's explicit address. `None` binds `127.0.0.1:0`
/// (loopback, ephemeral port); no other interface is ever chosen implicitly.
pub async fn bind_listener(bind: Option<SocketAddr>) -> Result<TcpListener, ServerError> {
    let address = bind.unwrap_or_else(loopback_address);
    TcpListener::bind(address)
        .await
        .map_err(|error| ServerError::Io {
            stage: ServerStage::Accept,
            kind: error.kind(),
        })
}

/// Accepts one connection and drives its handshake to a terminal state.
///
/// The connection is closed when this returns. `source` supplies this
/// connection's nonce and message-key bytes; a production caller injects a
/// CSPRNG, tests inject a deterministic source.
pub async fn accept_handshake<D, S>(
    listener: &TcpListener,
    directory: &D,
    config: &ServerConfig,
    source: S,
) -> Result<ServedHandshake, ServerError>
where
    D: AccountDirectory,
    S: ByteSource,
{
    config.validate()?;
    let (stream, _peer) = listener.accept().await.map_err(|error| ServerError::Io {
        stage: ServerStage::Accept,
        kind: error.kind(),
    })?;
    serve_connection(stream, directory, config, source).await
}

/// Drives one accepted connection's handshake to a terminal state.
///
/// Reads are bounded by `config.max_connection_bytes` and a single
/// `config.connection_timeout` deadline covers the whole handshake. Every error
/// is terminal for the connection: no reply is sent after a failure.
pub async fn serve_connection<D, S>(
    stream: TcpStream,
    directory: &D,
    config: &ServerConfig,
    source: S,
) -> Result<ServedHandshake, ServerError>
where
    D: AccountDirectory,
    S: ByteSource,
{
    config.validate()?;
    let deadline = Instant::now()
        .checked_add(config.connection_timeout)
        .ok_or(ServerError::InvalidConfig)?;
    let mut stream = stream;
    let mut session = Session::new(directory, config.session, source);
    let mut frames = FrameStream::new(config.max_frame_total).map_err(ServerError::Stream)?;
    let mut scratch = [0_u8; READ_SCRATCH_LEN];
    let mut received = 0_usize;

    loop {
        let remaining = config
            .max_connection_bytes
            .checked_sub(received)
            .ok_or(ServerError::BytesLimit)?;
        if remaining == 0 {
            return Err(ServerError::BytesLimit);
        }
        let want = remaining.min(scratch.len());
        let read = timeout_at(deadline, stream.read(&mut scratch[..want]))
            .await
            .map_err(|_| ServerError::Timeout)?
            .map_err(|error| ServerError::Io {
                stage: ServerStage::Read,
                kind: error.kind(),
            })?;

        if read == 0 {
            frames.finish().map_err(ServerError::Stream)?;
            return Err(ServerError::Closed);
        }
        received = received.checked_add(read).ok_or(ServerError::BytesLimit)?;

        let complete = frames.push(&scratch[..read]).map_err(ServerError::Stream)?;
        for frame in complete {
            match session.step(&frame) {
                SessionOutcome::Send(reply) => {
                    timeout_at(deadline, stream.write_all(&reply))
                        .await
                        .map_err(|_| ServerError::Timeout)?
                        .map_err(|error| ServerError::Io {
                            stage: ServerStage::Write,
                            kind: error.kind(),
                        })?;
                    if session.is_authenticated() {
                        return Ok(summary(&session));
                    }
                }
                SessionOutcome::Failed(error) => return Err(ServerError::Session(error)),
                SessionOutcome::NoReply => return Err(ServerError::Closed),
            }
        }
    }
}

fn summary<S: ByteSource>(session: &Session<'_, S>) -> ServedHandshake {
    ServedHandshake {
        state: session.state(),
        account: session.account().map(str::to_owned),
        opaque_dword: session.opaque_dword(),
    }
}
