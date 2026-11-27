//! Offline request builders for the observed continuation commands `0x080b`,
//! `0x0800`, `0x0801` and `0x0820`.
//!
//! The builders compose explicit caller inputs with the existing frame and
//! protection codecs. They do not perform transport, generate sequence values,
//! derive keys or entropy, mutate client state, parse replies or report
//! authentication success. The business meanings of the commands and plaintext
//! body values are unknown.

use core::fmt;

use crate::frame::{FrameError, FrameHeader, encode};
use crate::protection::{ProtectError, ProtectionLevel, protect_level};
use crate::tea::Key16;

/// The command whose one-byte plaintext input uses level-2 protection.
pub const CONTINUATION_080B_COMMAND: u16 = 0x080b;

/// The continuation request command with a level-2 protected body.
pub const CONTINUATION_0800_COMMAND: u16 = 0x0800;

/// The command whose empty plaintext uses level-2 protection.
pub const CONTINUATION_0801_COMMAND: u16 = 0x0801;

/// The command whose empty plaintext uses level-2 protection.
pub const CONTINUATION_0820_COMMAND: u16 = 0x0820;

/// Fixed wire header byte `+3` for the continuation request builders.
pub const CONTINUATION_BYTE3: u8 = 1;

/// Fixed wire header byte `+4` for the continuation request builders.
pub const CONTINUATION_BYTE4: u8 = 1;

/// Explicit header and one-byte plaintext input for command `0x080b`.
///
/// The names are mechanical aliases for observed packet fields. The business
/// meaning of `mode` and the correlation semantics of `sequence` are unknown.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Continuation080bParams {
    /// Raw frame header byte `+0`, supplied by the caller.
    pub byte0: u8,
    /// Raw big-endian frame header word at `+7..+9`, supplied by the caller.
    pub sequence: u16,
    /// Raw big-endian frame header dword at `+9..+13`, supplied by the caller.
    pub client_dword_5ebc: u32,
    /// The single body byte. Zero is rejected; all nonzero byte values are kept.
    pub mode: u8,
}

/// Explicit header, address-octet and port inputs for command `0x0800`.
///
/// `host` and `local` are canonical IPv4 octet arrays, not integer DWORDs. The
/// observed x86 builder reverses each four-byte array independently before
/// storing it. The `port` is an explicit host-order word serialized as BE16.
/// No endpoint lookup or address validation is performed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Continuation0800Params {
    /// Raw frame header byte `+0`, supplied by the caller.
    pub byte0: u8,
    /// Raw big-endian frame header word at `+7..+9`, supplied by the caller.
    pub sequence: u16,
    /// Raw big-endian frame header dword at `+9..+13`, supplied by the caller.
    pub client_dword_5ebc: u32,
    /// Canonical IPv4 host address octets.
    pub host: [u8; 4],
    /// Canonical IPv4 local address octets.
    pub local: [u8; 4],
    /// Port word in host byte order; emitted once as big-endian bytes.
    pub port: u16,
}

/// Explicit header values shared by the protected empty requests
/// `0x0801` and `0x0820`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ContinuationEmptyParams {
    /// Raw frame header byte `+0`, supplied by the caller.
    pub byte0: u8,
    /// Raw big-endian frame header word at `+7..+9`, supplied by the caller.
    pub sequence: u16,
    /// Raw big-endian frame header dword at `+9..+13`, supplied by the caller.
    pub client_dword_5ebc: u32,
}

/// Failure while building a continuation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuationError {
    /// The observed `0x080b` builder rejects a zero mode byte.
    ZeroMode,
    /// The existing frame encoder rejected a composed frame.
    Frame(FrameError),
    /// The existing protection wrapper rejected a body or entropy.
    Protect(ProtectError),
}

impl fmt::Display for ContinuationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMode => f.write_str("continuation mode must be nonzero"),
            Self::Frame(error) => write!(f, "frame: {error}"),
            Self::Protect(error) => write!(f, "protection: {error}"),
        }
    }
}

impl std::error::Error for ContinuationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::Protect(error) => Some(error),
            Self::ZeroMode => None,
        }
    }
}

/// Builds the one-byte pre-protection body for command `0x080b`.
///
/// The body contains exactly `[mode]` and never includes the protection
/// envelope or `0x03` frame terminator. Zero is rejected by the observed
/// builder guard; all nonzero `u8` values are preserved without assigning them
/// a business label.
pub fn build_continue_080b_body(mode: u8) -> Result<[u8; 1], ContinuationError> {
    if mode == 0 {
        return Err(ContinuationError::ZeroMode);
    }
    Ok([mode])
}

fn frame_header_080b(params: &Continuation080bParams) -> FrameHeader {
    FrameHeader {
        byte0: params.byte0,
        byte3: CONTINUATION_BYTE3,
        byte4: CONTINUATION_BYTE4,
        type_word: CONTINUATION_080B_COMMAND,
        sequence: params.sequence,
        opaque: params.client_dword_5ebc,
    }
}

/// Builds a level-2 protected command `0x080b` frame for offline use.
///
/// The one-byte body is encrypted with the explicit caller key and entropy.
/// Header bytes `+3` and `+4` are fixed at `1`; byte `+0`, the sequence word,
/// and `client_dword_5ebc` remain explicit inputs. The protection body contains
/// ciphertext only. For this body, entropy must contain exactly eight bytes and
/// the ciphertext is 16 bytes; the existing frame encoder appends one `0x03`
/// terminator, giving a 30-byte frame. This function does not send the frame or
/// interpret the request as authentication.
pub fn build_continue_080b_frame(
    params: &Continuation080bParams,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ContinuationError> {
    let body = build_continue_080b_body(params.mode)?;
    let protected = protect_level(ProtectionLevel::Level2, &body, key, entropy)
        .map_err(ContinuationError::Protect)?;
    encode(&frame_header_080b(params), &protected).map_err(ContinuationError::Frame)
}

/// Builds the ten pre-protection value bytes for command `0x0800`.
///
/// The layout is `reverse(host octets) || reverse(local octets) || BE16(port)`.
/// The arrays are explicit canonical IPv4 octets; zero and all-ones bytes are
/// preserved as input data. The body excludes the protection envelope and the
/// frame terminator. No address or port policy is applied.
pub fn build_continue_0800_body(host: [u8; 4], local: [u8; 4], port: u16) -> [u8; 10] {
    let mut body = [0_u8; 10];
    for (index, octet) in host.iter().rev().enumerate() {
        body[index] = *octet;
    }
    for (index, octet) in local.iter().rev().enumerate() {
        body[index + 4] = *octet;
    }
    body[8..].copy_from_slice(&port.to_be_bytes());
    body
}

fn frame_header_0800(params: &Continuation0800Params) -> FrameHeader {
    FrameHeader {
        byte0: params.byte0,
        byte3: CONTINUATION_BYTE3,
        byte4: CONTINUATION_BYTE4,
        type_word: CONTINUATION_0800_COMMAND,
        sequence: params.sequence,
        opaque: params.client_dword_5ebc,
    }
}

/// Builds the level-2 protected command `0x0800` frame for offline use.
///
/// The ten-byte body is protected with the explicit caller key and entropy,
/// then encoded with fixed header bytes `+3 = +4 = 1` and one terminal `0x03`.
/// For this body, entropy must contain exactly seven bytes. The existing frame
/// encoder appends the terminator after the protected body. No key is derived,
/// loaded from client state or returned in the frame header by this function.
pub fn build_continue_0800_frame(
    params: &Continuation0800Params,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ContinuationError> {
    let body = build_continue_0800_body(params.host, params.local, params.port);
    let protected = protect_level(ProtectionLevel::Level2, &body, key, entropy)
        .map_err(ContinuationError::Protect)?;
    encode(&frame_header_0800(params), &protected).map_err(ContinuationError::Frame)
}

fn frame_header_empty(params: &ContinuationEmptyParams, command: u16) -> FrameHeader {
    FrameHeader {
        byte0: params.byte0,
        byte3: CONTINUATION_BYTE3,
        byte4: CONTINUATION_BYTE4,
        type_word: command,
        sequence: params.sequence,
        opaque: params.client_dword_5ebc,
    }
}

fn build_continue_empty_frame(
    params: &ContinuationEmptyParams,
    command: u16,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ContinuationError> {
    let protected = protect_level(ProtectionLevel::Level2, &[], key, entropy)
        .map_err(ContinuationError::Protect)?;
    encode(&frame_header_empty(params, command), &protected).map_err(ContinuationError::Frame)
}

/// Builds a level-2 protected empty-plaintext command `0x0801` frame.
///
/// Header byte `+0`, sequence and `client_dword_5ebc` are explicit; bytes `+3`
/// and `+4` are fixed at `1`. The ciphertext-only body is 16 bytes, entropy must
/// contain exactly nine bytes, and the existing frame encoder appends the single
/// `0x03` terminator for a 30-byte frame. No key is derived or loaded from client
/// state, and the frame is not sent or interpreted as authentication.
pub fn build_continue_0801_frame(
    params: &ContinuationEmptyParams,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ContinuationError> {
    build_continue_empty_frame(params, CONTINUATION_0801_COMMAND, key, entropy)
}

/// Builds a level-2 protected empty-plaintext command `0x0820` frame.
///
/// Header byte `+0`, sequence and `client_dword_5ebc` are explicit; bytes `+3`
/// and `+4` are fixed at `1`. The ciphertext-only body is 16 bytes, entropy must
/// contain exactly nine bytes, and the existing frame encoder appends the single
/// `0x03` terminator for a 30-byte frame. No key is derived or loaded from client
/// state, and the frame is not sent or interpreted as authentication.
pub fn build_continue_0820_frame(
    params: &ContinuationEmptyParams,
    key: &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ContinuationError> {
    build_continue_empty_frame(params, CONTINUATION_0820_COMMAND, key, entropy)
}
