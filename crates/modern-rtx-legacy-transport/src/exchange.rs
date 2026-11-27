//! Explicit single-step prelogin and primary LOGIN exchanges.
//!
//! Each function consumes one [`FramedTcp`] connection, sends one
//! caller-supplied complete request frame, receives exactly the next complete
//! response frame, and returns the same connection with an untrusted structural
//! candidate. The request frame must already be encoded by an existing offline
//! builder; this module performs no codepage conversion, no sequence
//! generation, and no credential handling. Sequence and opaque header values
//! are preserved as observed and never compared, so a returned candidate is
//! not a request correlation proof. A parsed status or twenty decrypted bytes
//! are structural facts only, never authentication, acceptance, or delivery.

use core::fmt;

use modern_rtx_legacy_protocol::{
    Decrypt0412Error, Decrypted0400, Decrypted0412, FrameError, Key16, PreloginStatus0,
    PreloginStatus0Error, PreloginStatus1, PreloginStatus1Error, Primary0412Material,
    Primary0412MaterialError, Receive0400Context, Receive0400Error,
    frame::{MAX_ENCODE_TOTAL, decode},
    prelogin_response::parse_prelogin_status0_exact,
    prelogin_status1::parse_prelogin_status1_exact,
    receive0400::{MAX_0400_PLAINTEXT, decrypt_0400},
    receive0412::{MAX_0412_PLAINTEXT, decrypt_0412_zero_prefixed, parse_primary_0412_material},
};

use crate::{FramedTcp, TransportError};

const PRELOGIN_COMMAND: u16 = 0x0400;
const PRIMARY_LOGIN_COMMAND: u16 = 0x0412;

/// A returned prelogin connection with its untrusted response candidate.
pub struct PreloginExchange {
    /// The same connection after one successful send and receive.
    pub connection: FramedTcp,
    /// Structural response bytes, plaintext, and parsed fields.
    pub candidate: UntrustedPreloginCandidate,
}

/// Untrusted structural data from one `0x0400` response frame.
pub struct UntrustedPreloginCandidate {
    /// Exact received wire bytes.
    pub wire_frame: Vec<u8>,
    /// Structural decrypt result with preserved header and owned plaintext.
    pub decrypted: Decrypted0400,
    /// Strictly parsed status fields, without any success judgement.
    pub parsed: PreloginCandidateFields,
}

/// Strictly parsed prelogin fields, either status 0 or status 1.
pub enum PreloginCandidateFields {
    /// Strict status-0 body parsed with the caller selector state.
    Status0(PreloginStatus0),
    /// Strict nine-byte status-1 endpoint fields.
    Status1(PreloginStatus1),
}

/// A returned primary LOGIN connection with its untrusted material candidate.
pub struct PrimaryLoginExchange {
    /// The same connection after one successful send and receive.
    pub connection: FramedTcp,
    /// Structural response bytes, plaintext, and twenty-byte material.
    pub candidate: UntrustedPrimaryLoginCandidate,
}

/// Untrusted structural data from one `0x0412` response frame.
pub struct UntrustedPrimaryLoginCandidate {
    /// Exact received wire bytes.
    pub wire_frame: Vec<u8>,
    /// Structural decrypt result with retained prefix and owned plaintext.
    pub decrypted: Decrypted0412,
    /// Exact twenty-byte structural material, not an activated key.
    pub material: Primary0412Material,
}

/// Payload-free failure for one explicit exchange step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeError {
    /// The caller request frame failed strict decoding.
    RequestFrame(FrameError),
    /// The caller request frame has the wrong command word.
    RequestCommand {
        /// Required command for this step.
        expected: u16,
        /// Observed caller request command.
        actual: u16,
    },
    /// The underlying transport send or receive failed.
    Transport(TransportError),
    /// The peer closed the connection before one complete frame arrived.
    PeerEof,
    /// Strict `0x0400` decoding or decryption rejected the response.
    Receive0400(Receive0400Error),
    /// Strict status-0 parsing rejected the response plaintext.
    PreloginStatus0(PreloginStatus0Error),
    /// Strict status-1 parsing rejected the response plaintext.
    PreloginStatus1(PreloginStatus1Error),
    /// The response plaintext is empty and has no status byte.
    EmptyPreloginPlaintext,
    /// The response plaintext has an unrecognized status byte.
    PreloginStatus {
        /// Observed first plaintext byte.
        observed: u8,
    },
    /// Strict zero-prefixed `0x0412` decoding or decryption failed.
    Decrypt0412(Decrypt0412Error),
    /// Exact twenty-byte material parsing failed.
    Primary0412Material(Primary0412MaterialError),
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestFrame(error) => write!(f, "request frame: {error}"),
            Self::RequestCommand { expected, actual } => write!(
                f,
                "request command mismatch: expected {expected:#06x}, actual {actual:#06x}"
            ),
            Self::Transport(error) => write!(f, "transport: {error}"),
            Self::PeerEof => f.write_str("peer closed connection before one frame"),
            Self::Receive0400(error) => write!(f, "prelogin receive: {error}"),
            Self::PreloginStatus0(error) => write!(f, "prelogin status-0: {error}"),
            Self::PreloginStatus1(error) => write!(f, "prelogin status-1: {error}"),
            Self::EmptyPreloginPlaintext => f.write_str("prelogin plaintext is empty"),
            Self::PreloginStatus { observed } => {
                write!(f, "unsupported prelogin status {observed:#04x}")
            }
            Self::Decrypt0412(error) => write!(f, "primary login decrypt: {error}"),
            Self::Primary0412Material(error) => write!(f, "primary login material: {error}"),
        }
    }
}

impl std::error::Error for ExchangeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RequestFrame(error) => Some(error),
            Self::Transport(error) => Some(error),
            Self::Receive0400(error) => Some(error),
            Self::PreloginStatus0(error) => Some(error),
            Self::PreloginStatus1(error) => Some(error),
            Self::Decrypt0412(error) => Some(error),
            Self::Primary0412Material(error) => Some(error),
            Self::RequestCommand { .. }
            | Self::PeerEof
            | Self::EmptyPreloginPlaintext
            | Self::PreloginStatus { .. } => None,
        }
    }
}

fn check_request_command(request_frame: &[u8], expected: u16) -> Result<(), ExchangeError> {
    let decoded = decode(request_frame, MAX_ENCODE_TOTAL).map_err(ExchangeError::RequestFrame)?;
    if decoded.header.type_word != expected {
        return Err(ExchangeError::RequestCommand {
            expected,
            actual: decoded.header.type_word,
        });
    }
    Ok(())
}

/// Sends one pre-encoded `0x0400` frame and parses the next response frame.
///
/// The caller first encodes the request with an existing offline builder and
/// supplies the matching [`Receive0400Context`]. The response must be command
/// `0x0400`; any other next frame is a typed receive error without skipping or
/// retrying. Success returns the same connection and an untrusted candidate
/// only; status 0 is not login success and status 1 selects no route.
pub async fn exchange_prelogin(
    connection: FramedTcp,
    request_frame: &[u8],
    context: &Receive0400Context<'_>,
) -> Result<PreloginExchange, ExchangeError> {
    check_request_command(request_frame, PRELOGIN_COMMAND)?;
    if context.max_plaintext_len > MAX_0400_PLAINTEXT {
        return Err(ExchangeError::Receive0400(
            Receive0400Error::InvalidOutputLimit {
                limit: context.max_plaintext_len,
                max: MAX_0400_PLAINTEXT,
            },
        ));
    }
    if context.caller_flag == 0 && context.caller_key_a14.is_none() {
        return Err(ExchangeError::Receive0400(
            Receive0400Error::MissingCallerKey,
        ));
    }

    let mut connection = connection;
    connection
        .send_frame(request_frame)
        .await
        .map_err(ExchangeError::Transport)?;
    let wire_frame = connection
        .recv_frame()
        .await
        .map_err(ExchangeError::Transport)?
        .ok_or(ExchangeError::PeerEof)?;

    let decrypted = decrypt_0400(&wire_frame, context).map_err(ExchangeError::Receive0400)?;
    let first = decrypted
        .plaintext
        .first()
        .copied()
        .ok_or(ExchangeError::EmptyPreloginPlaintext)?;
    let parsed = match first {
        0 => PreloginCandidateFields::Status0(
            parse_prelogin_status0_exact(&decrypted.plaintext, context.selector_state)
                .map_err(ExchangeError::PreloginStatus0)?,
        ),
        1 => PreloginCandidateFields::Status1(
            parse_prelogin_status1_exact(&decrypted.plaintext)
                .map_err(ExchangeError::PreloginStatus1)?,
        ),
        observed => return Err(ExchangeError::PreloginStatus { observed }),
    };

    Ok(PreloginExchange {
        connection,
        candidate: UntrustedPreloginCandidate {
            wire_frame,
            decrypted,
            parsed,
        },
    })
}

/// Sends one pre-encoded `0x0412` frame and extracts the next material candidate.
///
/// The caller first encodes the request with an existing offline builder and
/// supplies the explicitly selected key and output limit. The response must be
/// command `0x0412`; any other next frame is a typed decrypt error without
/// skipping or retrying. Success returns the same connection and an untrusted
/// twenty-byte candidate only; decryption and parsing are not authentication.
pub async fn exchange_primary_login(
    connection: FramedTcp,
    request_frame: &[u8],
    key: &Key16,
    max_plaintext_len: usize,
) -> Result<PrimaryLoginExchange, ExchangeError> {
    check_request_command(request_frame, PRIMARY_LOGIN_COMMAND)?;
    if max_plaintext_len > MAX_0412_PLAINTEXT {
        return Err(ExchangeError::Decrypt0412(
            Decrypt0412Error::InvalidOutputLimit {
                limit: max_plaintext_len,
                max: MAX_0412_PLAINTEXT,
            },
        ));
    }

    let mut connection = connection;
    connection
        .send_frame(request_frame)
        .await
        .map_err(ExchangeError::Transport)?;
    let wire_frame = connection
        .recv_frame()
        .await
        .map_err(ExchangeError::Transport)?
        .ok_or(ExchangeError::PeerEof)?;

    let decrypted = decrypt_0412_zero_prefixed(&wire_frame, key, max_plaintext_len)
        .map_err(ExchangeError::Decrypt0412)?;
    let material = parse_primary_0412_material(&decrypted.plaintext)
        .map_err(ExchangeError::Primary0412Material)?;

    Ok(PrimaryLoginExchange {
        connection,
        candidate: UntrustedPrimaryLoginCandidate {
            wire_frame,
            decrypted,
            material,
        },
    })
}
