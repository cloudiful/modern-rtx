//! One port-8003 download, from handshake to size-checked bytes.
//!
//! Both inline kinds use this transfer: the chat `<Img>` and `<File>` elements
//! carry the same descriptor and the same data plane. The only difference is
//! what the caller does with the bytes: an
//! image result is sniffed into a media type, an ordinary file is stored as-is.
//!
//! The caller supplies the addresses to try. They must be the configured RTX
//! server's addresses; the chat descriptor's `FSIP`/`FSP` is never used, so a
//! malicious descriptor cannot redirect the server to another host.
//!
//! The flow is the one proven by `FileCom.dll` and the capture:
//!
//! 1. the ordinary 84-byte handshake under `TokenKcs`;
//! 2. `0x0004` with `BE16 FID | BE16 KEY | BE32 0`, protected with the
//!    handshake's session key;
//! 3. a `0x0004` reply of three dwords, protected with the session key;
//! 4. a stream of plaintext `0x0005` fragments, reassembled by index and
//!    accepted only when the assembled length equals the descriptor's
//!    `FileSize`.
//!
//! Both request frames carry `sequence = 0`: FileCom zero-fills the packet
//! buffer and the observed header has bytes 7–12 zero.
//!
//! The `0x0001` reply has two shapes: an `enc2` body
//! that opens to `BE32(status) | 16-byte session key`, or a body the cipher
//! cannot accept, which is the server's **plaintext** signed status and carries
//! no key. The latter is surfaced as [`AttachmentFetchError::HandshakeStatus`] with
//! the exact signed value rather than being mistaken for a truncated success.
//!
//! The challenge `x` ([`build_image_challenge`]) is the first `BE32` of the
//! session's `0x0400` status-0 prelogin reply — the client's UIN — not a fresh
//! nonce (the native client promotes that dword to its UIN and
//! FileCom reads it back through `IRTXCRoot::UIN()` for this challenge). It must
//! therefore come from the same login session as `Token`/`TokenKcs`, and never
//! from the `0x0412` echoed field. The command/field layout is evidence-backed,
//! but a live server has not been contacted by this crate's tests.

use std::net::SocketAddr;

use modern_rtx_legacy_protocol::frame::{FrameError, decode};
use modern_rtx_legacy_protocol::image_fragment::{
    ImageFragmentAssembler, ImageFragmentError, ImageFragmentLimits, parse_image_fragment_body,
};
use modern_rtx_legacy_protocol::image_service::{
    IMAGE_FRAGMENT_REPLY_COMMAND, IMAGE_HANDSHAKE_COMMAND, IMAGE_REQUEST_COMMAND, ImageReply,
    ImageRequest, ImageServiceError, build_image_challenge, build_image_frame, parse_image_reply,
};
use modern_rtx_legacy_protocol::info_server::symmetry::encrypt2;
use modern_rtx_legacy_protocol::info_server::{
    HandshakeError, HandshakeReply, build_handshake_body, parse_handshake_reply,
};
use modern_rtx_legacy_protocol::tea::Key16;
use modern_rtx_legacy_transport::{FramedTcp, TransportConfig, TransportError};

/// Everything one transfer attempt needs.
///
/// The container has no `Debug` or `Display` implementation: it holds the
/// handshake `Token`, `TokenKcs`, the per-transfer `KEY` and the negotiation
/// prefixes.
pub struct AttachmentFetchParams {
    /// Addresses of the configured RTX server to try, in order.
    pub addresses: Vec<SocketAddr>,
    /// 8003 handshake token.
    pub token: Vec<u8>,
    /// 8003 handshake key-check value.
    pub token_kcs: [u8; 16],
    /// Transfer identifier repeated by every fragment.
    pub fid: Vec<u16>,
    /// Per-transfer secret that authorises the download.
    pub file_key: Vec<u16>,
    /// Declared `FileSize` from the chat descriptor.
    pub expected_size: u32,
    /// Handshake challenge `x`: the session's prelogin `first_u32` (UIN).
    pub challenge_x: u32,
    /// `enc2` prefix for the challenge ciphertext.
    pub challenge_prefix: [u8; 8],
    /// `enc2` prefix for the `0x0004` body.
    pub request_prefix: [u8; 8],
    /// Frame/byte/timeout budgets for the 8003 connection.
    pub transport: TransportConfig,
    /// Fragment and reassembly limits.
    pub fragment_limits: ImageFragmentLimits,
}

/// Newly received attachment bytes.
///
/// No `Debug` implementation: the bytes are not for incidental logs.
pub struct FetchedAttachment {
    /// Attachment bytes, already checked against the declared size.
    pub bytes: Vec<u8>,
}

/// Newly received image bytes and their sniffed type.
///
/// No `Debug` implementation: the bytes are not for incidental logs.
pub struct FetchedImage {
    /// Image bytes, already checked against the declared size.
    pub bytes: Vec<u8>,
    /// One of the supported content types.
    pub content_type: &'static str,
}

/// Failure of one attachment transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentFetchError {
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
        /// Signed status word from the reply; negative is a rejection.
        status: i32,
    },
    /// The request or reply codec rejected the exchange.
    Service(ImageServiceError),
    /// The reply status is negative.
    Refused {
        /// Signed status from the `0x0004` reply.
        status: i32,
    },
    /// The connection closed before the stream completed.
    Closed,
    /// A fragment carried a different transfer id.
    FidMismatch,
    /// Fragment parsing or reassembly failed.
    Fragment(ImageFragmentError),
    /// The assembled bytes do not match the descriptor's `FileSize`.
    SizeMismatch {
        /// Declared size.
        expected: u32,
        /// Received size.
        actual: usize,
    },
    /// The bytes are not a supported image type.
    UnsupportedImage,
}

impl AttachmentFetchError {
    /// Coarse stage of the failed transfer, for shape-only diagnostics.
    ///
    /// It names where the transfer stopped without carrying any byte of the
    /// token, key, request or image.
    pub fn stage(self) -> &'static str {
        match self {
            Self::NoAddress => "address",
            Self::Transport(_) => "transport",
            Self::Frame(_) => "frame",
            Self::UnexpectedCommand { .. } => "command",
            Self::Handshake(_) | Self::HandshakeStatus { .. } => "handshake",
            Self::Service(_) | Self::Refused { .. } => "request",
            Self::Closed => "closed",
            Self::FidMismatch | Self::Fragment(_) => "fragment",
            Self::SizeMismatch { .. } | Self::UnsupportedImage => "content",
        }
    }
}

impl core::fmt::Display for AttachmentFetchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoAddress => f.write_str("no image-server address"),
            Self::Transport(error) => write!(f, "image transport: {error}"),
            Self::Frame(error) => write!(f, "image frame: {error}"),
            Self::UnexpectedCommand { expected, observed } => {
                write!(f, "image command {observed:#06x}, expected {expected:#06x}")
            }
            Self::Handshake(error) => write!(f, "image handshake: {error}"),
            Self::HandshakeStatus { status } => {
                write!(f, "image handshake status {status}")
            }
            Self::Service(error) => write!(f, "image service: {error}"),
            Self::Refused { status } => write!(f, "image request refused with status {status}"),
            Self::Closed => f.write_str("image connection closed before completion"),
            Self::FidMismatch => f.write_str("image fragment transfer id differs from the request"),
            Self::Fragment(error) => write!(f, "image fragment: {error}"),
            Self::SizeMismatch { expected, actual } => {
                write!(f, "image size {actual} differs from declared {expected}")
            }
            Self::UnsupportedImage => f.write_str("received bytes are not a supported image"),
        }
    }
}

impl std::error::Error for AttachmentFetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::Service(error) => Some(error),
            Self::Fragment(error) => Some(error),
            _ => None,
        }
    }
}

impl From<TransportError> for AttachmentFetchError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

impl From<FrameError> for AttachmentFetchError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

impl From<HandshakeError> for AttachmentFetchError {
    fn from(value: HandshakeError) -> Self {
        Self::Handshake(value)
    }
}

impl From<ImageServiceError> for AttachmentFetchError {
    fn from(value: ImageServiceError) -> Self {
        Self::Service(value)
    }
}

impl From<ImageFragmentError> for AttachmentFetchError {
    fn from(value: ImageFragmentError) -> Self {
        Self::Fragment(value)
    }
}

fn decode_frame<'a>(
    bytes: &'a [u8],
    expected: u16,
    max_frame_total: u16,
) -> Result<modern_rtx_legacy_protocol::frame::Frame<'a>, AttachmentFetchError> {
    let frame = decode(bytes, max_frame_total)?;
    if frame.header.type_word != expected {
        return Err(AttachmentFetchError::UnexpectedCommand {
            expected,
            observed: frame.header.type_word,
        });
    }
    Ok(frame)
}

fn sniff_image(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

/// Runs one complete 8003 transfer and returns the raw bytes.
pub async fn fetch_attachment(
    params: AttachmentFetchParams,
) -> Result<FetchedAttachment, AttachmentFetchError> {
    if params.addresses.is_empty() {
        return Err(AttachmentFetchError::NoAddress);
    }
    let token_kcs = Key16::from_bytes(params.token_kcs);
    let mut last_error = AttachmentFetchError::NoAddress;
    for address in &params.addresses {
        match fetch_from_address(*address, &params, &token_kcs).await {
            Ok(attachment) => return Ok(attachment),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Runs one complete 8003 transfer and sniffs the bytes as an image.
///
/// A transfer that completes but whose bytes are not one of the supported image
/// types is [`AttachmentFetchError::UnsupportedImage`]: it is never stored under
/// an `image/*` label on the strength of the sender's word.
pub async fn fetch_image(
    params: AttachmentFetchParams,
) -> Result<FetchedImage, AttachmentFetchError> {
    let fetched = fetch_attachment(params).await?;
    let content_type = sniff_image(&fetched.bytes).ok_or(AttachmentFetchError::UnsupportedImage)?;
    Ok(FetchedImage {
        bytes: fetched.bytes,
        content_type,
    })
}

async fn fetch_from_address(
    address: SocketAddr,
    params: &AttachmentFetchParams,
    token_kcs: &Key16,
) -> Result<FetchedAttachment, AttachmentFetchError> {
    let max_frame_total = u16::try_from(params.transport.max_frame_total)
        .map_err(|_| AttachmentFetchError::Transport(TransportError::InvalidConfig))?;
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

    let challenge_plain = build_image_challenge(params.challenge_x);
    let challenge = encrypt2(
        &challenge_plain,
        token_kcs.as_bytes(),
        params.challenge_prefix,
    );
    let handshake_body = build_handshake_body(&params.token, &challenge)?;
    // FileCom zero-fills the packet buffer, so the handshake and `cmd 4`
    // sequences are both zero. A non-zero sequence is a
    // gratuitous divergence from the native client and the observed traffic.
    let handshake = build_image_frame(IMAGE_HANDSHAKE_COMMAND, &handshake_body, 0)?;
    transport.send_frame(&handshake).await?;

    let reply_frame = transport
        .recv_frame()
        .await?
        .ok_or(AttachmentFetchError::Closed)?;
    let reply = decode_frame(&reply_frame, IMAGE_HANDSHAKE_COMMAND, max_frame_total)?;
    let session_key = match parse_handshake_reply(reply.body, token_kcs.as_bytes())? {
        HandshakeReply::Accepted { session_key, .. } => Key16::from_bytes(session_key),
        // A plaintext status reply carries no key; using a stale one would
        // encrypt `cmd 4` under the wrong key.
        HandshakeReply::Status { status } => {
            return Err(AttachmentFetchError::HandshakeStatus { status });
        }
    };

    let request = ImageRequest::new(&params.fid, &params.file_key, &session_key)?;
    let body = request.body(params.request_prefix)?;
    let frame = build_image_frame(IMAGE_REQUEST_COMMAND, &body, 0)?;
    transport.send_frame(&frame).await?;

    let reply_frame = transport
        .recv_frame()
        .await?
        .ok_or(AttachmentFetchError::Closed)?;
    let reply = decode_frame(&reply_frame, IMAGE_REQUEST_COMMAND, max_frame_total)?;
    let reply: ImageReply = parse_image_reply(reply.body, &session_key)?;
    if !reply.is_non_negative() {
        return Err(AttachmentFetchError::Refused {
            status: reply.status,
        });
    }

    let mut assembler = ImageFragmentAssembler::new(params.fragment_limits)?;
    let mut frames = 0_usize;
    loop {
        let bytes = transport
            .recv_frame()
            .await?
            .ok_or(AttachmentFetchError::Closed)?;
        frames = frames.saturating_add(1);
        if frames > params.fragment_limits.max_fragments as usize + 2 {
            return Err(AttachmentFetchError::Fragment(
                ImageFragmentError::InvalidLimits,
            ));
        }
        let frame = decode_frame(&bytes, IMAGE_FRAGMENT_REPLY_COMMAND, max_frame_total)?;
        let fragment = parse_image_fragment_body(frame.body, &params.fragment_limits)?;
        if fragment.name != params.fid {
            return Err(AttachmentFetchError::FidMismatch);
        }
        let progress = assembler.push(&fragment)?;
        if progress.complete {
            break;
        }
    }

    let assembled = assembler.finish()?;
    if assembled.bytes.len() != params.expected_size as usize {
        return Err(AttachmentFetchError::SizeMismatch {
            expected: params.expected_size,
            actual: assembled.bytes.len(),
        });
    }
    Ok(FetchedAttachment {
        bytes: assembled.bytes,
    })
}
