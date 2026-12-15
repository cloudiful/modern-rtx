use super::{
    Arc, C01DecryptLimits, DIRECTORY_METADATA_TIMEOUT, DIRECTORY_TRANSFER_TIMEOUT,
    DirectoryDownload, DirectoryReplyMatch, DirectorySyncError, Duration, Inner, IpAddr,
    LiveSession, MAX_C01_FRAME_TOTAL, MAX_C01_PLAINTEXT_BYTES, MESSAGE_C01_COMMAND,
    MODULE_PROBE_CHANNEL_CAPACITY, MessageC00Header, ModuleRequestFields, ModuleRequestItem,
    OUTBOUND_BYTE0, OUTBOUND_BYTE3, OUTBOUND_BYTE4, OffsetDateTime, Ordering, ProbeCollector,
    ProbeSlotGuard, SocketAddr, TransportConfig, VisitInfoWaitTally, auth_snapshot,
    build_module_request_body, build_module_request_frame, classify_directory_reply, decode,
    decrypt_message_c01, map_directory_fetch_error, map_directory_payload_error,
    module_probe_entropy, observed_recip_byte, prefix8, warn, write_frame,
};

impl Inner {
    /// Runs one module-RPC probe on the account's live session and, on success,
    /// starts the information the directory needs.
    ///
    /// The download uses the account's own live session and auth record. It
    /// contacts only [`crate::offline_fetch::DIRECTORY_INFO_HOST`] on the one
    /// evidenced port, so a reply can never redirect it to another service.
    pub(super) async fn directory_download(
        self: &Arc<Self>,
        user_id: &str,
    ) -> Result<DirectoryDownload, DirectorySyncError> {
        let session = self
            .live_session(user_id)
            .await
            .ok_or(DirectorySyncError::NoSession)?;
        let (token, token_kcs) = self
            .directory_auth(&session)
            .await
            .ok_or(DirectorySyncError::NoSession)?;
        let metadata = self.request_visit_info(&session).await?;
        if metadata.info_svr_port != crate::offline_fetch::DIRECTORY_INFO_PORT {
            return Err(DirectorySyncError::Protocol);
        }
        if !session.is_alive() {
            return Err(DirectorySyncError::NoSession);
        }
        let addresses = vec![SocketAddr::new(
            IpAddr::V4(crate::offline_fetch::DIRECTORY_INFO_HOST),
            crate::offline_fetch::DIRECTORY_INFO_PORT,
        )];
        let blocks = u32::try_from(
            modern_rtx_legacy_protocol::MAX_BQQZIP_CONTAINER_BYTES
                .div_ceil(modern_rtx_legacy_protocol::offline_service::OFFLINE_BLOCK_SIZE),
        )
        .unwrap_or(u32::MAX);
        let params = crate::offline_fetch::InfoFileParams {
            addresses,
            token,
            token_kcs,
            challenge_x: session.opaque_dword,
            challenge_prefix: prefix8(),
            request_prefix: prefix8(),
            transport: TransportConfig {
                max_frame_total: 8192,
                max_received_bytes: modern_rtx_legacy_protocol::MAX_BQQZIP_CONTAINER_BYTES
                    .saturating_add(1024 * 1024),
                max_sent_bytes: 1024 * 1024,
                max_received_frames: usize::try_from(blocks)
                    .unwrap_or(usize::MAX)
                    .saturating_add(32),
                max_sent_frames: usize::try_from(blocks)
                    .unwrap_or(usize::MAX)
                    .saturating_add(32),
                connect_timeout: Duration::from_secs(5),
                read_timeout: Duration::from_secs(10),
                write_timeout: Duration::from_secs(5),
                overall_timeout: DIRECTORY_TRANSFER_TIMEOUT,
            },
            limits: crate::offline_fetch::OfflineFetchLimits {
                max_file_bytes: modern_rtx_legacy_protocol::MAX_BQQZIP_CONTAINER_BYTES,
                max_blocks: blocks,
            },
            sequence: crate::offline_fetch::InfoFetchSequence::Zero,
        };
        let (category, identifier) = metadata.user_list_target();
        let container = crate::offline_fetch::fetch_info_file_bytes(
            &params,
            category,
            identifier,
            modern_rtx_legacy_protocol::MAX_BQQZIP_CONTAINER_BYTES,
        )
        .await
        .map_err(map_directory_fetch_error)?;
        let snapshot = modern_rtx_legacy_protocol::parse_user_list_payload(&container)
            .map_err(map_directory_payload_error)?;
        Ok(DirectoryDownload { metadata, snapshot })
    }

    /// Returns the session's auth record, requesting it when it has not arrived.
    ///
    /// The request is the existing `0x0803` flow: no credential is asked for and
    /// a missing reply surfaces as `None`.
    async fn directory_auth(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
    ) -> Option<(Vec<u8>, [u8; 16])> {
        if let Some(snapshot) = auth_snapshot(session) {
            return Some(snapshot);
        }
        let timeout = self.limits.reply_timeout;
        let _ = self.request_auth_record(session, None, timeout).await;
        auth_snapshot(session)
    }

    /// Sends the `VISITINFO` request and waits for its correlated reply.
    ///
    /// The probe slot is shared with the analysis probe, so two module windows
    /// never overlap on one server. A reply is accepted only when the whole body
    /// names `Tencent.RTX.OrgStruct` with the constant GUID, the document echoes
    /// the command and `Result` is `0`.
    async fn request_visit_info(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
    ) -> Result<modern_rtx_legacy_protocol::VisitInfo, DirectorySyncError> {
        let (frames_tx, mut frames_rx) =
            tokio::sync::mpsc::channel::<Vec<u8>>(MODULE_PROBE_CHANNEL_CAPACITY);
        {
            let mut slot = self
                .probe
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if slot.is_some() {
                return Err(DirectorySyncError::Protocol);
            }
            *slot = Some(ProbeCollector {
                account: session.account.clone(),
                frames: frames_tx,
            });
        }
        let _guard = ProbeSlotGuard {
            inner: Arc::clone(self),
        };

        let extra_items = [ModuleRequestItem {
            key: modern_rtx_legacy_protocol::VISIT_INFO_USER_NAME_KEY,
            value: &session.account,
        }];
        let fields = ModuleRequestFields {
            module: modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
            account: &session.account,
            receivers: modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID,
            command: modern_rtx_legacy_protocol::VISIT_INFO_COMMAND,
            unix_seconds: u32::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0),
            opaque_recipient_byte: observed_recip_byte(
                modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
            ),
            extra_items: &extra_items,
        };
        let (plaintext, _property) =
            build_module_request_body(&fields).map_err(|_| DirectorySyncError::Protocol)?;
        let entropy = module_probe_entropy(plaintext.len()).ok_or(DirectorySyncError::Protocol)?;
        // Taken before the write so a reply whose `a6` is compared against this
        // window can never be judged stale by the time the request reached the
        // socket.
        let request_started = OffsetDateTime::now_utc().unix_timestamp();
        let mut writer = session.writer.lock().await;
        if !session.is_alive() {
            return Err(DirectorySyncError::NoSession);
        }
        let sequence = session.next_sequence.fetch_add(1, Ordering::SeqCst);
        let header = MessageC00Header {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            sequence,
            client_dword_5ebc: session.opaque_dword,
        };
        let built = build_module_request_frame(&fields, &header, &session.message_key, &entropy)
            .map_err(|_| DirectorySyncError::Protocol)?;
        if let Err(error) = write_frame(session, &mut writer, &built.frame, None).await {
            warn!(error = %error, "legacy gateway lost the session while requesting directory metadata");
            return Err(DirectorySyncError::NoSession);
        }
        drop(writer);

        let max_frame_total =
            u16::try_from(self.limits.max_frame_total).map_err(|_| DirectorySyncError::Protocol)?;
        let limits = C01DecryptLimits {
            max_frame_total: MAX_C01_FRAME_TOTAL,
            max_plaintext_len: MAX_C01_PLAINTEXT_BYTES,
        };
        // The reply's `a6` is the server's wall clock, so a
        // reply is only accepted when it is not older than the request window
        // plus clock tolerance. There is no unique echo to match: `a7` is `0/1`,
        // the leading `u16` is unverified and no GUID is echoed, so a reply the
        // same account produced for an earlier attempt inside the tolerance
        // cannot be told apart. The single-waiter slot and the sync cooldown
        // keep that from happening in practice; it is a documented limit.
        let started = tokio::time::Instant::now();
        let deadline = started + DIRECTORY_METADATA_TIMEOUT;
        let mut tally = VisitInfoWaitTally::default();
        let outcome = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break Err(DirectorySyncError::Timeout);
            }
            match tokio::time::timeout(remaining, frames_rx.recv()).await {
                Ok(Some(bytes)) => {
                    tally.record_frame(bytes.len());
                    if !session.is_alive() {
                        break Err(DirectorySyncError::NoSession);
                    }
                    let Ok(decoded) = decode(&bytes, max_frame_total) else {
                        tally.decode_failed += 1;
                        continue;
                    };
                    if decoded.header.type_word != MESSAGE_C01_COMMAND {
                        tally.not_c01 += 1;
                        continue;
                    }
                    let Ok(decrypted) = decrypt_message_c01(&bytes, &session.message_key, &limits)
                    else {
                        tally.decrypt_failed += 1;
                        continue;
                    };
                    let reply = match modern_rtx_legacy_protocol::parse_visit_info_reply(
                        &decrypted.plaintext,
                    ) {
                        Ok(reply) => reply,
                        Err(error) => {
                            tally.record_parse_failure(error);
                            continue;
                        }
                    };
                    tally.record_skew(reply.a6, request_started);
                    match classify_directory_reply(&reply, &session.account, request_started) {
                        DirectoryReplyMatch::Matched => {
                            tally.matched += 1;
                            break Ok(reply.info);
                        }
                        DirectoryReplyMatch::WrongAccount => tally.wrong_account += 1,
                        DirectoryReplyMatch::StaleA6 => tally.stale_a6 += 1,
                    }
                }
                Ok(None) | Err(_) => break Err(DirectorySyncError::Timeout),
            }
        };
        tally.log(started.elapsed());
        outcome
    }
}
