//! One outbound port-8003 transfer, from handshake to server-assigned FID.
//!
//! The sequence follows `FileCom.dll` and the observed transfer:
//!
//! 1. the ordinary 84-byte handshake under `TokenKcs`;
//! 2. `cmd 2` (apply) protected with the handshake's session key:
//!    receiver count twice, file size, literal `0`, basename, owner string and
//!    receiver string (§26.3, §27.3, §28.3/§28.4);
//! 3. the `cmd 2` reply opens to server-assigned `FID` and `KEY` (§26.4,
//!    §28.7) — the client never generates them;
//! 4. `cmd 3`×N plaintext chunks, 1024 bytes each, every one repeating the full
//!    FID, the same total and an incrementing index (§26.5, §27.6);
//! 5. `cmd 8` (finish) protected with the session key, body = the FID only
//!    (§26.6).
//!
//! The caller may only publish the chat `<Img>`/`<File>` descriptor after this
//! function returns: the capture proves the outbound message follows the `cmd 8`
//! success by ~34 µs (§27.8/§31.5).
//!
//! The destination is always the caller's configured RTX server addresses on
//! the fixed file-service port. No address from a chat descriptor, upload
//! request or peer is ever contacted, so neither a malicious descriptor nor a
//! request can redirect the upload.
//!
//! # Evidence limits
//!
//! The `cmd 2` owner string (`desc+0x210`) has no established runtime value
//! (§27.2, §28.4 item 33), so it is an explicit caller input. The receiver
//! string (`desc+0x292`) is proven to become the descriptor's `FSDomain`
//! (§28.7), and the captured descriptor carried the file server's address
//! there (§9), so this module derives it from the address actually used. No
//! live RTX server is contacted by this crate's tests; the loopback test proves
//! the wire shape only.

use std::net::SocketAddr;

use modern_rtx_legacy_protocol::frame::{FrameError, LENGTH_BASE, decode};
use modern_rtx_legacy_protocol::image_service::{
    IMAGE_HANDSHAKE_COMMAND, ImageServiceError, build_image_challenge, build_image_frame,
};
use modern_rtx_legacy_protocol::image_upload::{
    IMAGE_UPLOAD_APPLY_COMMAND, IMAGE_UPLOAD_CHUNK_BYTES, IMAGE_UPLOAD_CHUNK_COMMAND,
    IMAGE_UPLOAD_FINISH_COMMAND, ImageUploadError, MAX_UPLOAD_STRING_UNITS, UploadApply,
    build_upload_chunk_body, build_upload_finish_body, build_upload_frame,
    parse_upload_apply_reply, parse_upload_finish_reply, upload_apply_plaintext_len,
    upload_chunk_body_len, upload_chunk_count, upload_finish_plaintext_len,
};
use modern_rtx_legacy_protocol::info_server::symmetry::{ciphertext_len, encrypt2};
use modern_rtx_legacy_protocol::info_server::{
    HandshakeError, HandshakeReply, build_handshake_body, parse_handshake_reply,
};
use modern_rtx_legacy_protocol::tea::Key16;
use modern_rtx_legacy_transport::{FramedTcp, TransportConfig, TransportError};

/// Everything one outbound transfer needs.
///
/// No `Debug`/`Display`: it carries the handshake `Token`, `TokenKcs`, and the
/// attachment bytes.
pub struct AttachmentSendParams {
    /// Addresses of the configured RTX server to try, in order.
    pub addresses: Vec<SocketAddr>,
    /// 8003 handshake token.
    pub token: Vec<u8>,
    /// 8003 handshake key-check value.
    pub token_kcs: [u8; 16],
    /// Handshake challenge `x`: the session's prelogin `first_u32` (UIN).
    pub challenge_x: u32,
    /// `enc2` prefix for the challenge ciphertext.
    pub challenge_prefix: [u8; 8],
    /// `enc2` prefix for the `cmd 2` body.
    pub apply_prefix: [u8; 8],
    /// `enc2` prefix for the `cmd 8` body.
    pub finish_prefix: [u8; 8],
    /// `Trans2Svr`'s receiver count (one peer for a single-recipient chat).
    pub receiver_count: u16,
    /// Basename plus extension, already reduced by the caller.
    pub file_name: Vec<u16>,
    /// Native owner string (`desc+0x210`); semantics unproven.
    ///
    /// The report establishes only that this field is copied from a getter; no
    /// runtime value is proven, so the caller supplies it and this module never
    /// invents one.
    pub owner_text: Vec<u16>,
    /// Bytes; the declared file size is this length.
    pub bytes: Vec<u8>,
    /// Frame/byte/timeout budgets for the 8003 connection.
    pub transport: TransportConfig,
}

/// Plaintext bytes of the handshake challenge (`challenge[4..8]` is the UIN).
const HANDSHAKE_CHALLENGE_PLAINTEXT_BYTES: usize = 16;

/// Longest dotted-decimal IPv4 text (`255.255.255.255`), in UTF-16 units.
///
/// The `cmd 2` receiver string is the address actually dialled, and only IPv4
/// addresses are uploaded to, so this bounds that field without guessing.
pub const MAX_IPV4_ADDRESS_TEXT_UNITS: usize = 15;

/// Upper bound on the bytes one upload writes, for the given inputs.
///
/// The transfer sends exactly four kinds of frame: the plaintext handshake, the
/// protected `cmd 2` apply, one plaintext `cmd 3` per 1024-byte chunk (each
/// repeating the whole server-assigned FID), and the protected `cmd 8` finish.
/// The variable parts are taken at their largest permitted size: the FID at
/// [`MAX_UPLOAD_STRING_UNITS`] code units and the receiver text at
/// [`MAX_IPV4_ADDRESS_TEXT_UNITS`]. The file name and the token use their actual
/// lengths, so the result is a tight budget rather than a fixed slack allowance.
/// Every text field is measured by the codec's own length helpers, which count
/// the field's length prefix and its two-byte NUL terminator; the protected
/// bodies use [`ciphertext_len`] so the padding is included.
///
/// Returns `None` on arithmetic overflow or a file size that does not fit the
/// wire counters; a caller must then refuse the transfer instead of sending it
/// with an unbounded budget.
pub fn max_upload_sent_bytes(
    token_len: usize,
    file_size: usize,
    file_name_units: usize,
    owner_units: usize,
    receiver_units: usize,
) -> Option<usize> {
    let fid_units = MAX_UPLOAD_STRING_UNITS;

    let challenge_len = ciphertext_len(HANDSHAKE_CHALLENGE_PLAINTEXT_BYTES)?;
    let handshake_body = 4_usize.checked_add(token_len)?.checked_add(challenge_len)?;
    let handshake = frame_len(handshake_body)?;

    let apply_plaintext = upload_apply_plaintext_len(file_name_units, owner_units, receiver_units)?;
    let apply = frame_len(ciphertext_len(apply_plaintext)?)?;

    let chunk_header = frame_len(upload_chunk_body_len(fid_units, 0)?)?;
    let chunks = usize::try_from(upload_chunk_count(u32::try_from(file_size).ok()?)).ok()?;
    let chunk_frames = chunks.checked_mul(chunk_header)?.checked_add(file_size)?;

    let finish = frame_len(ciphertext_len(upload_finish_plaintext_len(fid_units)?)?)?;

    handshake
        .checked_add(apply)?
        .checked_add(chunk_frames)?
        .checked_add(finish)
}

/// Upper bound on the frames one upload sends: handshake, apply, chunks, finish.
pub fn max_upload_sent_frames(file_size: usize) -> Option<usize> {
    let chunks = usize::try_from(upload_chunk_count(u32::try_from(file_size).ok()?)).ok()?;
    chunks.checked_add(3)
}

/// Total wire length of one frame with a body of `body_len` bytes.
fn frame_len(body_len: usize) -> Option<usize> {
    usize::from(LENGTH_BASE).checked_add(body_len)
}

/// The server-assigned identity of a completed upload.
///
/// No `Debug`/`Display`: `file_key` is a per-transfer secret.
pub struct SentAttachment {
    /// Transfer id repeated by the chunks and echoed in the IM descriptor.
    pub fid: Vec<u16>,
    /// Server-assigned per-transfer `KEY`, echoed in the IM descriptor.
    pub file_key: Vec<u16>,
    /// Number of bytes the server accepted (the local length).
    pub byte_len: u32,
    /// The address the upload completed on.
    ///
    /// The descriptor's `FSIP`/`FSP`/`FSDomain` describe this server, never an
    /// address supplied by a request or a chat descriptor.
    pub server: SocketAddr,
}

/// Failure of one outbound transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentSendError {
    /// No address could be tried.
    NoAddress,
    /// The session holds no `0x0803` auth record (Token/TokenKcs) yet.
    NoAuthRecord,
    /// The bytes are empty or too large for the wire counters.
    InvalidSize,
    /// The transport rejected a step.
    Transport(TransportError),
    /// A frame was structurally invalid.
    Frame(FrameError),
    /// A reply carried an unexpected command.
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
        /// Signed status word from the reply.
        status: i32,
    },
    /// Building or opening an upload command failed.
    Service(ImageUploadError),
    /// Building the handshake frame failed.
    ImageService(ImageServiceError),
    /// The connection closed before the transfer completed.
    Closed,
}

impl AttachmentSendError {
    /// Coarse stage of the failed transfer, for shape-only diagnostics.
    ///
    /// It never carries the token, the session key, the server `KEY` or any
    /// byte.
    pub fn stage(self) -> &'static str {
        match self {
            Self::NoAddress => "address",
            Self::NoAuthRecord => "auth",
            Self::InvalidSize => "size",
            Self::Transport(_) => "transport",
            Self::Frame(_) | Self::UnexpectedCommand { .. } => "frame",
            Self::Handshake(_) | Self::HandshakeStatus { .. } => "handshake",
            Self::Service(_) => "upload",
            Self::ImageService(_) => "frame",
            Self::Closed => "closed",
        }
    }
}

impl core::fmt::Display for AttachmentSendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoAddress => f.write_str("no file-server address"),
            Self::NoAuthRecord => f.write_str("no 0x0803 auth record for the upload"),
            Self::InvalidSize => f.write_str("attachment size is outside the upload limits"),
            Self::Transport(error) => write!(f, "attachment upload transport: {error}"),
            Self::Frame(error) => write!(f, "attachment upload frame: {error}"),
            Self::UnexpectedCommand { expected, observed } => {
                write!(
                    f,
                    "attachment upload command {observed:#06x}, expected {expected:#06x}"
                )
            }
            Self::Handshake(error) => write!(f, "attachment upload handshake: {error}"),
            Self::HandshakeStatus { status } => {
                write!(f, "attachment upload handshake status {status}")
            }
            Self::Service(error) => write!(f, "attachment upload service: {error}"),
            Self::ImageService(error) => write!(f, "attachment upload service frame: {error}"),
            Self::Closed => f.write_str("attachment upload connection closed before completion"),
        }
    }
}

impl std::error::Error for AttachmentSendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::Service(error) => Some(error),
            Self::ImageService(error) => Some(error),
            _ => None,
        }
    }
}

impl From<TransportError> for AttachmentSendError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

impl From<FrameError> for AttachmentSendError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

impl From<HandshakeError> for AttachmentSendError {
    fn from(value: HandshakeError) -> Self {
        Self::Handshake(value)
    }
}

impl From<ImageUploadError> for AttachmentSendError {
    fn from(value: ImageUploadError) -> Self {
        Self::Service(value)
    }
}

impl From<ImageServiceError> for AttachmentSendError {
    fn from(value: ImageServiceError) -> Self {
        Self::ImageService(value)
    }
}

fn decode_frame<'a>(
    bytes: &'a [u8],
    expected: u16,
    max_frame_total: u16,
) -> Result<modern_rtx_legacy_protocol::frame::Frame<'a>, AttachmentSendError> {
    let frame = decode(bytes, max_frame_total)?;
    if frame.header.type_word != expected {
        return Err(AttachmentSendError::UnexpectedCommand {
            expected,
            observed: frame.header.type_word,
        });
    }
    Ok(frame)
}

/// Runs one complete outbound transfer against the first usable address.
///
/// Only IPv4 peers are tried: the `<Img>` descriptor carries `FSIP` as a
/// 32-bit big-endian address image, which has no IPv6 form.
pub async fn send_attachment(
    params: AttachmentSendParams,
) -> Result<SentAttachment, AttachmentSendError> {
    if params.addresses.is_empty() {
        return Err(AttachmentSendError::NoAddress);
    }
    if params.bytes.is_empty() || u32::try_from(params.bytes.len()).is_err() {
        return Err(AttachmentSendError::InvalidSize);
    }
    let token_kcs = Key16::from_bytes(params.token_kcs);
    let mut last_error = AttachmentSendError::NoAddress;
    let mut tried = false;
    for address in params.addresses.iter().filter(|address| address.is_ipv4()) {
        tried = true;
        match send_to_address(*address, &params, &token_kcs).await {
            Ok(image) => return Ok(image),
            Err(error) => last_error = error,
        }
    }
    if tried {
        Err(last_error)
    } else {
        Err(AttachmentSendError::NoAddress)
    }
}

async fn send_to_address(
    address: SocketAddr,
    params: &AttachmentSendParams,
    token_kcs: &Key16,
) -> Result<SentAttachment, AttachmentSendError> {
    let max_frame_total = u16::try_from(params.transport.max_frame_total)
        .map_err(|_| AttachmentSendError::Transport(TransportError::InvalidConfig))?;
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
    let handshake = build_image_frame(IMAGE_HANDSHAKE_COMMAND, &handshake_body, 0)?;
    transport.send_frame(&handshake).await?;

    let reply_frame = transport
        .recv_frame()
        .await?
        .ok_or(AttachmentSendError::Closed)?;
    let reply = decode_frame(&reply_frame, IMAGE_HANDSHAKE_COMMAND, max_frame_total)?;
    let session_key = match parse_handshake_reply(reply.body, token_kcs.as_bytes())? {
        HandshakeReply::Accepted { session_key, .. } => Key16::from_bytes(session_key),
        HandshakeReply::Status { status } => {
            return Err(AttachmentSendError::HandshakeStatus { status });
        }
    };

    let file_size =
        u32::try_from(params.bytes.len()).map_err(|_| AttachmentSendError::InvalidSize)?;
    // `szReceiver` (`desc+0x292`) becomes the
    // descriptor's `FSDomain`, and the observed descriptor carried the file
    // server's address there. The apply field is therefore the address this
    // transfer is actually uploading to, never a request-supplied string.
    let receiver_text: Vec<u16> = address.ip().to_string().encode_utf16().collect();
    let apply = UploadApply {
        receiver_count: params.receiver_count,
        file_size,
        file_name: &params.file_name,
        owner_text: &params.owner_text,
        receiver_text: &receiver_text,
    };
    let apply_body = apply.body(&session_key, params.apply_prefix)?;
    let apply_frame = build_upload_frame(IMAGE_UPLOAD_APPLY_COMMAND, &apply_body, 0)?;
    transport.send_frame(&apply_frame).await?;

    let reply_frame = transport
        .recv_frame()
        .await?
        .ok_or(AttachmentSendError::Closed)?;
    let reply = decode_frame(&reply_frame, IMAGE_UPLOAD_APPLY_COMMAND, max_frame_total)?;
    let grant = parse_upload_apply_reply(reply.body, &session_key)?;

    let total_chunks = upload_chunk_count(file_size);
    for (index, chunk) in params.bytes.chunks(IMAGE_UPLOAD_CHUNK_BYTES).enumerate() {
        let index = u32::try_from(index).map_err(|_| AttachmentSendError::InvalidSize)?;
        let body = build_upload_chunk_body(grant.fid(), total_chunks, index, chunk)?;
        let frame = build_upload_frame(IMAGE_UPLOAD_CHUNK_COMMAND, &body, 0)?;
        transport.send_frame(&frame).await?;
    }

    let finish_body = build_upload_finish_body(grant.fid(), &session_key, params.finish_prefix)?;
    let finish_frame = build_upload_frame(IMAGE_UPLOAD_FINISH_COMMAND, &finish_body, 0)?;
    transport.send_frame(&finish_frame).await?;

    let reply_frame = transport
        .recv_frame()
        .await?
        .ok_or(AttachmentSendError::Closed)?;
    let reply = decode_frame(&reply_frame, IMAGE_UPLOAD_FINISH_COMMAND, max_frame_total)?;
    parse_upload_finish_reply(reply.body, &session_key)?;

    Ok(SentAttachment {
        fid: grant.fid().to_vec(),
        file_key: grant.file_key().to_vec(),
        byte_len: file_size,
        server: address,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use modern_rtx_legacy_protocol::MAX_FILE_BYTES;

    const TOKEN_LEN: usize = 48;
    const FILE_SIZE: usize = MAX_FILE_BYTES;

    #[test]
    fn the_budget_covers_a_max_fid_upload_of_16_mib() {
        let bound = max_upload_sent_bytes(
            TOKEN_LEN,
            FILE_SIZE,
            MAX_UPLOAD_STRING_UNITS,
            0,
            MAX_IPV4_ADDRESS_TEXT_UNITS,
        )
        .expect("the transfer is representable");

        // Every chunk frame repeats the whole 127-unit FID, so the old
        // "payload + 1 MiB" allowance was several MiB short.
        let chunk_frames = upload_chunk_count(FILE_SIZE as u32) as usize
            * (LENGTH_BASE as usize
                + upload_chunk_body_len(MAX_UPLOAD_STRING_UNITS, 0).expect("chunk length"));
        assert!(
            bound >= FILE_SIZE + chunk_frames,
            "the budget must cover every chunk frame"
        );
        assert!(
            bound > FILE_SIZE + 1024 * 1024,
            "a payload-plus-1-MiB budget would abort this transfer"
        );
        // It stays a real bound rather than a huge allowance: framing at the
        // maximum FID size is a few percent of a 16 MiB payload.
        assert!(bound - FILE_SIZE < 5 * 1024 * 1024);
    }

    #[test]
    fn the_budget_equals_the_bytes_the_builders_write_for_a_full_16_mib_upload() {
        // Stream the exact frames of a maximum-shape transfer: 16 MiB of
        // payload, a 127-unit FID, a 127-unit name and the longest IPv4
        // receiver text. Accumulating over all 16384 chunk frames is what
        // catches a per-chunk undercount.
        let token = vec![0x11_u8; TOKEN_LEN];
        let file_name = vec![b'a' as u16; MAX_UPLOAD_STRING_UNITS];
        let fid = vec![b'f' as u16; MAX_UPLOAD_STRING_UNITS];
        let receiver: Vec<u16> = "255.255.255.255".encode_utf16().collect();
        let bytes: Vec<u8> = (0..FILE_SIZE).map(|value| value as u8).collect();
        let session_key = Key16::from_bytes([0x22_u8; 16]);
        let token_kcs = Key16::from_bytes([0x33_u8; 16]);

        // The production handshake protects the 16-byte challenge with
        // `TokenKcs`, so the body carries the 32-byte ciphertext, not the raw
        // challenge.
        let challenge = encrypt2(
            &build_image_challenge(0),
            token_kcs.as_bytes(),
            [0x44_u8; 8],
        );
        let handshake_body = build_handshake_body(&token, &challenge).expect("handshake body");
        let handshake =
            build_image_frame(IMAGE_HANDSHAKE_COMMAND, &handshake_body, 0).expect("handshake");
        let apply = UploadApply {
            receiver_count: 1,
            file_size: bytes.len() as u32,
            file_name: &file_name,
            owner_text: &[],
            receiver_text: &receiver,
        };
        let apply_frame = build_upload_frame(
            IMAGE_UPLOAD_APPLY_COMMAND,
            &apply.body(&session_key, [0x55_u8; 8]).expect("apply body"),
            0,
        )
        .expect("apply frame");

        let total_chunks = upload_chunk_count(bytes.len() as u32);
        let mut actual = handshake.len() + apply_frame.len();
        for (index, chunk) in bytes.chunks(IMAGE_UPLOAD_CHUNK_BYTES).enumerate() {
            let body = build_upload_chunk_body(&fid, total_chunks, index as u32, chunk)
                .expect("chunk body");
            actual += build_upload_frame(IMAGE_UPLOAD_CHUNK_COMMAND, &body, 0)
                .expect("chunk frame")
                .len();
        }
        let finish = build_upload_finish_body(&fid, &session_key, [0x66_u8; 8]).expect("finish");
        actual += build_upload_frame(IMAGE_UPLOAD_FINISH_COMMAND, &finish, 0)
            .expect("finish frame")
            .len();

        let bound =
            max_upload_sent_bytes(token.len(), bytes.len(), file_name.len(), 0, receiver.len())
                .expect("representable");
        // Both sides use the maximum permitted shape, so the bound is exact.
        assert_eq!(bound, actual, "budget must equal the streamed wire bytes");
    }

    #[test]
    fn the_frame_budget_is_the_three_fixed_frames_plus_one_per_chunk() {
        assert_eq!(max_upload_sent_frames(0), Some(3));
        assert_eq!(max_upload_sent_frames(1), Some(4));
        assert_eq!(max_upload_sent_frames(IMAGE_UPLOAD_CHUNK_BYTES), Some(4));
        assert_eq!(
            max_upload_sent_frames(IMAGE_UPLOAD_CHUNK_BYTES + 1),
            Some(5)
        );
        assert_eq!(
            max_upload_sent_frames(FILE_SIZE),
            Some(upload_chunk_count(FILE_SIZE as u32) as usize + 3)
        );
    }
}
