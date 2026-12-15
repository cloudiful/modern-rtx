use super::super::{Inner, LiveSession, auth_snapshot, prefix8, resolve_host};
use crate::attachment_send::{
    AttachmentSendError, AttachmentSendParams, MAX_IPV4_ADDRESS_TEXT_UNITS, SentAttachment,
    max_upload_sent_bytes, max_upload_sent_frames, send_attachment,
};
use modern_rtx_legacy_transport::TransportConfig;
use std::time::Duration;

impl Inner {
    /// Uploads one inline attachment to the configured RTX server over port
    /// 8003.
    ///
    /// Both kinds use the same upload; `max_bytes` is the kind's local bound.
    /// The destination is always `session.host` on the fixed file-service port;
    /// nothing from the request or a chat descriptor is dialled. The receiver
    /// count is `1`, because this gateway only accepts a single recipient per
    /// message.
    pub(in crate::gateway) async fn upload_attachment(
        &self,
        session: &LiveSession,
        file_name_text: &str,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<SentAttachment, AttachmentSendError> {
        let Some((token, token_kcs)) = auth_snapshot(session) else {
            return Err(AttachmentSendError::NoAuthRecord);
        };
        if bytes.is_empty() || bytes.len() > max_bytes {
            return Err(AttachmentSendError::InvalidSize);
        }
        let file_name: Vec<u16> = file_name_text.encode_utf16().collect();
        if file_name.is_empty() || file_name.contains(&0) {
            return Err(AttachmentSendError::InvalidSize);
        }
        // The budget is the transfer's own size, computed from the framing that
        // the upload actually writes: every chunk repeats the whole FID, so a
        // payload-only bound would abort a large transfer mid-way. `None` means
        // the counters cannot represent this transfer, so it is refused here.
        let Some(max_sent_bytes) = max_upload_sent_bytes(
            token.len(),
            bytes.len(),
            file_name.len(),
            0,
            MAX_IPV4_ADDRESS_TEXT_UNITS,
        ) else {
            return Err(AttachmentSendError::InvalidSize);
        };
        let Some(max_sent_frames) = max_upload_sent_frames(bytes.len()) else {
            return Err(AttachmentSendError::InvalidSize);
        };
        let addresses = resolve_host(
            &session.host,
            self.limits.image_port,
            self.limits.connect_timeout,
        )
        .await
        .map_err(|_| AttachmentSendError::NoAddress)?;
        let params = AttachmentSendParams {
            addresses,
            token,
            token_kcs,
            challenge_x: session.opaque_dword,
            challenge_prefix: prefix8(),
            apply_prefix: prefix8(),
            finish_prefix: prefix8(),
            receiver_count: 1,
            file_name,
            owner_text: Vec::new(),
            bytes: bytes.to_vec(),
            transport: TransportConfig {
                max_frame_total: 8192,
                max_received_bytes: 1024 * 1024,
                max_sent_bytes,
                max_received_frames: 64,
                max_sent_frames,
                connect_timeout: Duration::from_secs(5),
                read_timeout: Duration::from_secs(30),
                write_timeout: Duration::from_secs(5),
                overall_timeout: Duration::from_secs(120),
            },
        };
        send_attachment(params).await
    }
}
