use super::super::{
    InboundSink, LiveSession, MAX_FILE_BYTES, MAX_INLINE_IMAGE_BYTES, prefix8, resolve_host,
};
use super::ImageCoordinator;
use super::announcement::announce_attachment_with_retry;
use crate::attachment_fetch::{
    AttachmentFetchError, AttachmentFetchParams, fetch_attachment, fetch_image,
};
use modern_rtx_legacy_protocol::attachment::{AttachmentKind, validate_basename};
use modern_rtx_legacy_protocol::attachment_transfer::AttachmentTransferMetadata;
use modern_rtx_legacy_protocol::image_fragment::ImageFragmentLimits;
use modern_rtx_legacy_transport::TransportConfig;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use time::OffsetDateTime;

/// Fetched bytes plus what the store needs to record them.
///
/// Exactly one of `content_type` (an image) and `file_name` (a file) is set.
struct FetchedAttachmentStored {
    bytes: Vec<u8>,
    content_type: Option<String>,
    file_name: Option<String>,
}

/// Largest per-fragment payload a 0x0005 body may carry.
const MAX_IMAGE_FRAGMENT_PAYLOAD: usize = 4096;

impl ImageCoordinator {
    /// Resolves, fetches and stores one message's live attachment.
    ///
    /// Both kinds run on the same 8003 transfer; only the size bound and the
    /// store call differ. Returns `true` only when the bytes were fetched **and**
    /// the store accepted them; an offline batch uses that to decide whether its
    /// body is complete.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::gateway) async fn fetch_live(
        &self,
        account: String,
        message_id: String,
        sink: Arc<dyn InboundSink>,
        transfers: Vec<(Vec<u16>, AttachmentTransferMetadata)>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
        stored: Option<&AtomicUsize>,
        session: &LiveSession,
    ) -> bool {
        // One attachment per message: the first transfer that completes wins.
        for (key, transfer) in transfers {
            let max_bytes = match transfer.kind {
                AttachmentKind::Image => MAX_INLINE_IMAGE_BYTES,
                AttachmentKind::File => MAX_FILE_BYTES,
            };
            if transfer.file_size as usize > max_bytes {
                tracing::debug!(
                    file_size = transfer.file_size,
                    "legacy attachment fetch skipped: declared size exceeds the local limit"
                );
                continue;
            }
            let addresses = match resolve_host(host, self.server_port, self.connect_timeout).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    tracing::debug!(
                        error = %error,
                        "legacy attachment fetch could not resolve the configured server"
                    );
                    continue;
                }
            };
            let addresses_count = addresses.len();
            let key_units = key.len();
            let params = AttachmentFetchParams {
                addresses,
                token: token.clone(),
                token_kcs,
                fid: transfer.fid.clone(),
                file_key: key,
                expected_size: transfer.file_size,
                challenge_x: session.opaque_dword,
                challenge_prefix: prefix8(),
                request_prefix: prefix8(),
                transport: TransportConfig {
                    max_frame_total: 8192,
                    max_received_bytes: max_bytes.saturating_add(1024 * 1024),
                    max_sent_bytes: 1024 * 1024,
                    max_received_frames: 65536,
                    max_sent_frames: 8192,
                    connect_timeout: Duration::from_secs(5),
                    read_timeout: Duration::from_secs(30),
                    write_timeout: Duration::from_secs(5),
                    overall_timeout: Duration::from_secs(120),
                },
                fragment_limits: ImageFragmentLimits {
                    max_frame_total: 8192,
                    max_name_units: 1024,
                    max_payload_bytes: MAX_IMAGE_FRAGMENT_PAYLOAD,
                    max_fragments: 65536,
                    max_image_bytes: max_bytes,
                },
            };
            // An image's media type comes from its magic bytes, so a descriptor
            // cannot label arbitrary bytes `image/*`. A file keeps the sender's
            // display name, reduced to a safe basename.
            let stored_bytes = match transfer.kind {
                AttachmentKind::Image => match fetch_image(params).await {
                    Ok(image) => FetchedAttachmentStored {
                        bytes: image.bytes,
                        content_type: Some(image.content_type.to_string()),
                        file_name: None,
                    },
                    Err(error) => {
                        self.log_attachment_fetch_failure(
                            &account,
                            &message_id,
                            &transfer,
                            &error,
                            addresses_count,
                            key_units,
                            &token,
                            token_kcs,
                            session,
                        );
                        continue;
                    }
                },
                AttachmentKind::File => {
                    let name = match validate_basename(&transfer.file_name)
                        .ok()
                        .and_then(|name| String::from_utf16(name).ok())
                    {
                        Some(name) => name,
                        None => {
                            tracing::warn!(
                                message_id = %message_id,
                                file_name_units = transfer.file_name.len(),
                                "legacy inbound file has an unusable display name; bytes not stored"
                            );
                            continue;
                        }
                    };
                    match fetch_attachment(params).await {
                        Ok(file) => FetchedAttachmentStored {
                            bytes: file.bytes,
                            content_type: None,
                            file_name: Some(name),
                        },
                        Err(error) => {
                            self.log_attachment_fetch_failure(
                                &account,
                                &message_id,
                                &transfer,
                                &error,
                                addresses_count,
                                key_units,
                                &token,
                                token_kcs,
                                session,
                            );
                            continue;
                        }
                    }
                }
            };
            let byte_len = stored_bytes.bytes.len();
            let stored_result = match (&stored_bytes.content_type, &stored_bytes.file_name) {
                (Some(content_type), _) => {
                    self.store
                        .save_message_image(
                            &message_id,
                            content_type,
                            &stored_bytes.bytes,
                            OffsetDateTime::now_utc(),
                        )
                        .await
                }
                (None, Some(file_name)) => {
                    self.store
                        .save_message_file(
                            &message_id,
                            file_name,
                            &stored_bytes.bytes,
                            OffsetDateTime::now_utc(),
                        )
                        .await
                }
                (None, None) => Ok(()),
            };
            match stored_result {
                Ok(()) => {
                    // Count the store at the moment it happened, so a later
                    // cancellation of this future cannot hide the progress it
                    // already made from the pull.
                    if let Some(stored) = stored {
                        stored.fetch_add(1, Ordering::AcqRel);
                    }
                    tracing::debug!(
                        byte_len,
                        kind = transfer.kind.element(),
                        "legacy attachment stored for an inbound message"
                    );
                    let delivered =
                        announce_attachment_with_retry(session, &sink, &account, &message_id).await;
                    // A store whose announcement did not reach a client is not a
                    // completed body: the batch retries it, and the retry finds
                    // the stored row and re-announces it without fetching the
                    // bytes again.
                    return delivered;
                }
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        kind = transfer.kind.element(),
                        "legacy attachment bytes could not be stored"
                    );
                    return false;
                }
            }
        }
        false
    }

    /// Logs a failed 8003 fetch with shape-only fields.
    ///
    /// Nothing here carries the token, the transfer key, a nonce, a frame body
    /// or any received byte.
    #[allow(clippy::too_many_arguments)]
    fn log_attachment_fetch_failure(
        &self,
        account: &str,
        message_id: &str,
        transfer: &AttachmentTransferMetadata,
        error: &AttachmentFetchError,
        addresses_count: usize,
        key_units: usize,
        token: &[u8],
        token_kcs: [u8; 16],
        session: &LiveSession,
    ) {
        // Shape-only diagnostics, at the default level: the next live test must
        // be able to tell a handshake failure from a request or fragment failure
        // without a debug build.
        tracing::info!(
            account = %account,
            message_id = %message_id,
            kind = transfer.kind.element(),
            stage = error.stage(),
            error = %error,
            addresses = addresses_count,
            token_bytes = token.len(),
            token_kcs_bytes = token_kcs.len(),
            fid_units = transfer.fid.len(),
            key_units = key_units,
            expected_size = transfer.file_size,
            challenge_x_zero = session.opaque_dword == 0,
            "legacy attachment fetch did not complete"
        );
    }
}
