//! One port-8015 offline-message download.
//!
//! The caller supplies the configured RTX server's addresses; the offline
//! index never supplies a host. Each download opens its own connection and
//! follows the proven sequence (`REPORT-8015.md` §9):
//!
//! ```text
//! cmd 0 handshake -> cmd 3 (category, identifier) -> cmd 4 block 0..N
//! ```
//!
//! `cmd 4` replies are plaintext; `cmd 0`/`cmd 3` replies are protected with
//! `TokenKcs` / the negotiated session key. A file is at most
//! [`OfflineFetchLimits::max_file_bytes`], every block must be the expected
//! size, and the declared size must match the bytes received.
//!
//! The zlib slice inflater is bounded by [`MAX_OFFLINE_INFLATED_BYTES`], so a
//! decompression bomb cannot allocate beyond that from one record.
//!
//! # Challenge dword
//!
//! `x` is the first `BE32` of the session's `0x0400` status-0 prelogin reply
//! (the client's UIN): the native client stores that value
//! as its UIN and FileCom's `IRTXCRoot::UIN()` `+0x44` getter feeds the very same
//! `BE32(0) | BE32(x) | 8 × 00` challenge. It is therefore an explicit parameter
//! and must come from the **same login session** that produced `Token` and
//! `TokenKcs`; it is never derived from the `0x0412` echoed field. No live
//! server has been contacted by this crate.

use std::net::{Ipv4Addr, SocketAddr};

use miniz_oxide::inflate::decompress_to_vec_zlib_with_limit;
use modern_rtx_legacy_protocol::frame::{FrameError, decode};
use modern_rtx_legacy_protocol::info_server::symmetry::encrypt2;
use modern_rtx_legacy_protocol::info_server::{
    HandshakeError, HandshakeReply, parse_handshake_reply,
};
use modern_rtx_legacy_protocol::offline_service::{
    BlockReply, DownloadReply, OFFLINE_BLOCK_COMMAND, OFFLINE_BLOCK_SIZE, OFFLINE_DOWNLOAD_COMMAND,
    OFFLINE_HANDSHAKE_COMMAND, OfflineServiceError, build_block_frame, build_download_frame,
    build_handshake_frame, build_offline_challenge, parse_block_reply, parse_download_reply,
};
use modern_rtx_legacy_protocol::receive_chat::{
    ChatAttachment, parse_chat_items, parse_inner_message,
};
use modern_rtx_legacy_protocol::tea::Key16;
use modern_rtx_legacy_transport::{FramedTcp, TransportConfig, TransportError};

/// The info-service port of the configured RTX server.
pub const OFFLINE_SERVER_PORT: u16 = 8015;

/// The RTX info-server host the directory sync uses.
///
/// The VISITINFO reply names `InfoSvrIP`, but the captured value is a loopback
/// address that is unusable here, so the directory path uses this fixed RTX
/// host instead of trusting remote metadata. It is not configurable.
pub const DIRECTORY_INFO_HOST: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 2);

/// The only info-service port the directory sync dials.
///
/// The reply carries `InfoSvrPort` and the native module falls back to 8010;
/// this build accepts only the evidenced port, so remote metadata can never
/// redirect the transfer to an arbitrary service.
pub const DIRECTORY_INFO_PORT: u16 = 8010;

/// Largest accepted offline file this server will download.
pub const MAX_OFFLINE_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Largest inflated record this server will accept.
pub const MAX_OFFLINE_INFLATED_BYTES: usize = 2 * 1024 * 1024;

/// Largest accepted block count derived from [`MAX_OFFLINE_FILE_BYTES`].
pub const MAX_OFFLINE_BLOCKS: u32 = MAX_OFFLINE_FILE_BYTES.div_ceil(OFFLINE_BLOCK_SIZE) as u32;

/// Explicit transfer limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineFetchLimits {
    /// Largest accepted declared file size.
    pub max_file_bytes: usize,
    /// Largest accepted block count.
    pub max_blocks: u32,
}

impl Default for OfflineFetchLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_OFFLINE_FILE_BYTES,
            max_blocks: MAX_OFFLINE_BLOCKS,
        }
    }
}

/// The sequence numbers a transfer writes.
///
/// The offline download uses its captured incrementing sequence (handshake 1,
/// download 2, blocks 3..). The directory download was captured with `0` in
/// every frame, so it writes `0` and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoFetchSequence {
    /// Handshake 1, download 2, block index + 3.
    Sequential,
    /// `0` in every frame.
    Zero,
}

impl InfoFetchSequence {
    /// Sequences of the handshake and the download request.
    const fn prelude(self) -> (u16, u16) {
        match self {
            Self::Sequential => (1, 2),
            Self::Zero => (0, 0),
        }
    }

    /// The sequence the first block request carries.
    const fn first_block(self) -> u16 {
        match self {
            Self::Sequential => 3,
            Self::Zero => 0,
        }
    }

    /// The sequence the next block request carries.
    fn next_block(self, sequence: u16) -> u16 {
        match self {
            Self::Sequential => sequence.wrapping_add(1),
            Self::Zero => 0,
        }
    }
}

/// Everything one info-service download needs.
///
/// No `Debug`/`Display`: it holds the handshake token, `TokenKcs` and the
/// encryption prefixes.
pub struct InfoFileParams {
    /// Addresses of the info server to try, in order.
    pub addresses: Vec<SocketAddr>,
    /// `Token` from the session auth record.
    pub token: Vec<u8>,
    /// `TokenKcs` from the session auth record.
    pub token_kcs: [u8; 16],
    /// Handshake challenge `x`: the session's prelogin `first_u32` (UIN).
    pub challenge_x: u32,
    /// `enc2` prefix for the challenge ciphertext.
    pub challenge_prefix: [u8; 8],
    /// `enc2` prefix for every `cmd 3`/`cmd 4` request.
    pub request_prefix: [u8; 8],
    /// Frame/byte/timeout budgets for the connection.
    pub transport: TransportConfig,
    /// File and block limits.
    pub limits: OfflineFetchLimits,
    /// Which sequence numbers the frames carry.
    pub sequence: InfoFetchSequence,
}

/// Everything one 8015 offline-message download needs.
///
/// No `Debug`/`Display`: it holds the handshake token, `TokenKcs` and the
/// encryption prefixes.
pub struct OfflineFetchParams {
    /// Addresses of the configured RTX server to try, in order.
    pub addresses: Vec<SocketAddr>,
    /// `Token` from the session auth record.
    pub token: Vec<u8>,
    /// `TokenKcs` from the session auth record.
    pub token_kcs: [u8; 16],
    /// Handshake challenge `x`: the session's prelogin `first_u32` (UIN).
    pub challenge_x: u32,
    /// `enc2` prefix for the challenge ciphertext.
    pub challenge_prefix: [u8; 8],
    /// `enc2` prefix for every `cmd 3`/`cmd 4` request.
    pub request_prefix: [u8; 8],
    /// Frame/byte/timeout budgets for the 8015 connection.
    pub transport: TransportConfig,
    /// File and block limits.
    pub limits: OfflineFetchLimits,
}

/// Failure of one 8015 download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineFetchError {
    /// No address could be tried.
    NoAddress,
    /// The transport rejected a step.
    Transport(TransportError),
    /// A frame was structurally invalid.
    Frame(FrameError),
    /// A frame carried an unexpected command.
    UnexpectedCommand {
        /// Expected command.
        expected: u16,
        /// Observed command.
        observed: u16,
    },
    /// The handshake reply could not be opened.
    Handshake(HandshakeError),
    /// The server rejected the handshake.
    HandshakeStatus {
        /// Signed status word; negative is a rejection.
        status: i32,
    },
    /// The request or reply codec rejected the exchange.
    Service(OfflineServiceError),
    /// The `cmd 3` request was refused.
    Refused {
        /// Signed status from the reply.
        status: i32,
    },
    /// The connection closed before the download completed.
    Closed,
    /// The declared file exceeds the configured limit.
    FileTooLarge {
        /// Declared bytes.
        size: u32,
    },
    /// The block count exceeds the configured limit.
    TooManyBlocks {
        /// Derived blocks.
        blocks: u32,
    },
    /// The reply echoed the wrong block index.
    BlockIndex {
        /// Requested index.
        expected: u32,
        /// Received index.
        observed: u32,
    },
    /// A block carried a different chunk length than its position requires.
    BlockLength {
        /// Block index.
        index: u32,
        /// Expected chunk length.
        expected: usize,
        /// Received chunk length.
        actual: usize,
    },
    /// The received bytes do not match the declared file size.
    SizeMismatch {
        /// Declared size.
        expected: u32,
        /// Received size.
        actual: usize,
    },
    /// A `cmd 4` block failed.
    BlockStatus {
        /// Block index.
        index: u32,
        /// Signed status.
        status: i32,
    },
    /// The zlib slice could not be inflated within its bound.
    Inflate,
    /// The inflated body is not an even-length UTF-16 document.
    Utf16,
    /// The inflated body's `RTXCData` document is malformed.
    Document,
}

impl core::fmt::Display for OfflineFetchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoAddress => f.write_str("no offline-server address"),
            Self::Transport(error) => write!(f, "offline transport: {error}"),
            Self::Frame(error) => write!(f, "offline frame: {error}"),
            Self::UnexpectedCommand { expected, observed } => {
                write!(
                    f,
                    "offline command {observed:#06x}, expected {expected:#06x}"
                )
            }
            Self::Handshake(error) => write!(f, "offline handshake: {error}"),
            Self::HandshakeStatus { status } => write!(f, "offline handshake status {status}"),
            Self::Service(error) => write!(f, "offline service: {error}"),
            Self::Refused { status } => write!(f, "offline download refused with status {status}"),
            Self::Closed => f.write_str("offline connection closed before completion"),
            Self::FileTooLarge { size } => write!(f, "offline file is {size} bytes"),
            Self::TooManyBlocks { blocks } => write!(f, "offline file has {blocks} blocks"),
            Self::BlockIndex { expected, observed } => {
                write!(f, "offline block {observed}, expected {expected}")
            }
            Self::BlockLength {
                index,
                expected,
                actual,
            } => write!(
                f,
                "offline block {index} is {actual} bytes, expected {expected}"
            ),
            Self::SizeMismatch { expected, actual } => {
                write!(f, "offline size {actual}, declared {expected}")
            }
            Self::BlockStatus { index, status } => {
                write!(f, "offline block {index} failed with status {status}")
            }
            Self::Inflate => f.write_str("offline slice does not inflate"),
            Self::Utf16 => f.write_str("offline slice is not UTF-16"),
            Self::Document => f.write_str("offline slice is not a usable RTXCData document"),
        }
    }
}

impl std::error::Error for OfflineFetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::Service(error) => Some(error),
            _ => None,
        }
    }
}

impl From<TransportError> for OfflineFetchError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

impl From<FrameError> for OfflineFetchError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

impl From<HandshakeError> for OfflineFetchError {
    fn from(value: HandshakeError) -> Self {
        Self::Handshake(value)
    }
}

impl From<OfflineServiceError> for OfflineFetchError {
    fn from(value: OfflineServiceError) -> Self {
        Self::Service(value)
    }
}

fn decode_frame<'a>(
    bytes: &'a [u8],
    expected: u16,
    max_frame_total: u16,
) -> Result<modern_rtx_legacy_protocol::frame::Frame<'a>, OfflineFetchError> {
    let frame = decode(bytes, max_frame_total)?;
    if frame.header.type_word != expected {
        return Err(OfflineFetchError::UnexpectedCommand {
            expected,
            observed: frame.header.type_word,
        });
    }
    Ok(frame)
}

/// Downloads one indexed file, returning exactly the declared bytes.
pub async fn fetch_offline_file_bytes(
    params: &OfflineFetchParams,
    category: &str,
    identifier: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, OfflineFetchError> {
    let params = InfoFileParams {
        addresses: params.addresses.clone(),
        token: params.token.clone(),
        token_kcs: params.token_kcs,
        challenge_x: params.challenge_x,
        challenge_prefix: params.challenge_prefix,
        request_prefix: params.request_prefix,
        transport: TransportConfig {
            max_frame_total: params.transport.max_frame_total,
            max_received_bytes: params.transport.max_received_bytes,
            max_sent_bytes: params.transport.max_sent_bytes,
            max_received_frames: params.transport.max_received_frames,
            max_sent_frames: params.transport.max_sent_frames,
            connect_timeout: params.transport.connect_timeout,
            read_timeout: params.transport.read_timeout,
            write_timeout: params.transport.write_timeout,
            overall_timeout: params.transport.overall_timeout,
        },
        limits: params.limits,
        sequence: InfoFetchSequence::Sequential,
    };
    fetch_info_file_bytes(&params, category, identifier, max_bytes).await
}

/// Downloads one info-service file with explicit parameters.
///
/// This is the port-agnostic transfer both the offline index (`8015`) and the
/// directory (`8010`) use: only the address list, the category/identifier pair
/// and the sequence policy differ.
pub async fn fetch_info_file_bytes(
    params: &InfoFileParams,
    category: &str,
    identifier: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, OfflineFetchError> {
    if params.addresses.is_empty() {
        return Err(OfflineFetchError::NoAddress);
    }
    let max_bytes = max_bytes.min(params.limits.max_file_bytes);
    let category: Vec<u16> = category.encode_utf16().collect();
    let identifier: Vec<u16> = identifier.encode_utf16().collect();
    let token_kcs = Key16::from_bytes(params.token_kcs);
    let mut last_error = OfflineFetchError::NoAddress;
    for address in &params.addresses {
        match fetch_from_address(
            *address,
            params,
            &category,
            &identifier,
            &token_kcs,
            max_bytes,
        )
        .await
        {
            Ok(bytes) => return Ok(bytes),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

#[allow(clippy::too_many_arguments)]
async fn fetch_from_address(
    address: SocketAddr,
    params: &InfoFileParams,
    category: &[u16],
    identifier: &[u16],
    token_kcs: &Key16,
    max_bytes: usize,
) -> Result<Vec<u8>, OfflineFetchError> {
    let (handshake_sequence, download_sequence) = params.sequence.prelude();
    let max_frame_total = u16::try_from(params.transport.max_frame_total)
        .map_err(|_| OfflineFetchError::Transport(TransportError::InvalidConfig))?;
    let mut transport = FramedTcp::connect(
        address,
        TransportConfig {
            max_frame_total: params.transport.max_frame_total,
            max_received_bytes: params.transport.max_received_bytes,
            max_sent_bytes: params.transport.max_sent_bytes,
            max_received_frames: params.transport.max_received_frames,
            max_sent_frames: params.transport.max_sent_frames,
            connect_timeout: params.transport.connect_timeout,
            read_timeout: params.transport.read_timeout,
            write_timeout: params.transport.write_timeout,
            overall_timeout: params.transport.overall_timeout,
        },
    )
    .await?;

    let challenge = encrypt2(
        &build_offline_challenge(params.challenge_x),
        token_kcs.as_bytes(),
        params.challenge_prefix,
    );
    let handshake = build_handshake_frame(&params.token, &challenge, handshake_sequence)?;
    transport.send_frame(&handshake).await?;
    let reply = transport
        .recv_frame()
        .await?
        .ok_or(OfflineFetchError::Closed)?;
    let reply = decode_frame(&reply, OFFLINE_HANDSHAKE_COMMAND, max_frame_total)?;
    let session_key = match parse_handshake_reply(reply.body, token_kcs.as_bytes())? {
        HandshakeReply::Accepted { session_key, .. } => Key16::from_bytes(session_key),
        HandshakeReply::Status { status } => {
            return Err(OfflineFetchError::HandshakeStatus { status });
        }
    };

    let download = build_download_frame(
        category,
        identifier,
        &session_key,
        params.request_prefix,
        download_sequence,
    )?;
    transport.send_frame(&download).await?;
    let reply = transport
        .recv_frame()
        .await?
        .ok_or(OfflineFetchError::Closed)?;
    let reply = decode_frame(&reply, OFFLINE_DOWNLOAD_COMMAND, max_frame_total)?;
    let download: DownloadReply = parse_download_reply(reply.body, &session_key)?;
    if !download.is_ok() {
        return Err(OfflineFetchError::Refused {
            status: download.status,
        });
    }
    if download.file_size as usize > max_bytes {
        return Err(OfflineFetchError::FileTooLarge {
            size: download.file_size,
        });
    }
    let blocks = download.file_size.div_ceil(OFFLINE_BLOCK_SIZE as u32);
    let max_blocks = params
        .limits
        .max_blocks
        .min(max_bytes.div_ceil(OFFLINE_BLOCK_SIZE) as u32);
    if blocks > max_blocks {
        return Err(OfflineFetchError::TooManyBlocks { blocks });
    }

    let mut bytes = Vec::with_capacity(download.file_size as usize);
    // The directory download was captured with `0` in every frame, so `Zero`
    // writes `0` for each block; only the 8015 sequence advances per block.
    let mut sequence = params.sequence.first_block();
    for index in 0..blocks {
        let frame = build_block_frame(index, &session_key, params.request_prefix, sequence)?;
        sequence = params.sequence.next_block(sequence);
        transport.send_frame(&frame).await?;
        let reply = transport
            .recv_frame()
            .await?
            .ok_or(OfflineFetchError::Closed)?;
        let reply = decode_frame(&reply, OFFLINE_BLOCK_COMMAND, max_frame_total)?;
        let block: BlockReply<'_> = parse_block_reply(reply.body)?;
        if block.block_index != index {
            return Err(OfflineFetchError::BlockIndex {
                expected: index,
                observed: block.block_index,
            });
        }
        if !block.is_ok() {
            return Err(OfflineFetchError::BlockStatus {
                index,
                status: block.status,
            });
        }
        let remaining = download.file_size as usize - bytes.len();
        let expected = remaining.min(OFFLINE_BLOCK_SIZE);
        if block.chunk.len() != expected {
            return Err(OfflineFetchError::BlockLength {
                index,
                expected,
                actual: block.chunk.len(),
            });
        }
        bytes.extend_from_slice(block.chunk);
    }

    if bytes.len() != download.file_size as usize {
        return Err(OfflineFetchError::SizeMismatch {
            expected: download.file_size,
            actual: bytes.len(),
        });
    }
    Ok(bytes)
}

/// Inflates one `(Addr, Len)` slice as a zlib stream.
pub fn inflate_offline_slice(
    compressed: &[u8],
    max_output: usize,
) -> Result<Vec<u8>, OfflineFetchError> {
    decompress_to_vec_zlib_with_limit(compressed, max_output)
        .map_err(|_| OfflineFetchError::Inflate)
}

/// Decodes an inflated `RTXCData` document and extracts its `<Img>` elements.
///
/// The inflated slice is the same escaped `RTXCData` envelope as an inbound
/// chat message: `Content` holds the inner `<RTXMsg>` document. It is parsed
/// with the same bounded codecs as the live receive path, so a malformed or
/// over-deep document is rejected rather than partially used.
pub fn offline_attachments(inflated: &[u8]) -> Result<Vec<ChatAttachment>, OfflineFetchError> {
    if !inflated.len().is_multiple_of(2) || inflated.len() > MAX_OFFLINE_INFLATED_BYTES {
        return Err(OfflineFetchError::Utf16);
    }
    let mut units = Vec::with_capacity(inflated.len() / 2);
    for pair in inflated.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes(*pair));
    }
    while units.last() == Some(&0) {
        units.pop();
    }
    let items = parse_chat_items(&units).map_err(|_| OfflineFetchError::Document)?;
    let inner = parse_inner_message(&items.content).map_err(|_| OfflineFetchError::Document)?;
    Ok(inner.attachments)
}

#[cfg(test)]
mod tests {
    use super::InfoFetchSequence;

    /// The directory transfer was captured with `0` in every frame, so the
    /// policy must never start incrementing as the block count grows.
    #[test]
    fn a_directory_transfer_writes_zero_sequence_in_every_frame() {
        let sequence = InfoFetchSequence::Zero;
        assert_eq!(sequence.prelude(), (0, 0));
        assert_eq!(sequence.first_block(), 0);

        let mut written = Vec::new();
        let mut next = sequence.first_block();
        for _ in 0..3 {
            written.push(next);
            next = sequence.next_block(next);
        }
        assert_eq!(written, vec![0, 0, 0]);
    }

    /// The 8015 offline download keeps its captured handshake 1, download 2 and
    /// blocks from 3 upwards.
    #[test]
    fn an_offline_transfer_still_advances_from_three() {
        let sequence = InfoFetchSequence::Sequential;
        assert_eq!(sequence.prelude(), (1, 2));
        assert_eq!(sequence.first_block(), 3);

        let mut written = Vec::new();
        let mut next = sequence.first_block();
        for _ in 0..3 {
            written.push(next);
            next = sequence.next_block(next);
        }
        assert_eq!(written, vec![3, 4, 5]);
    }
}
