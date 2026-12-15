use super::{
    Arc, C00ReplyBody, C00ReplyLimits, CHAT_VALUE_A7, ChatMessageError, ChatMessageInput,
    FONT_NAME, FrameRole, GatewayOutcome, Inner, LegacyDelivery, LiveSession, LoginModeQueryInput,
    MAX_FILE_BYTES, MAX_OUTBOUND_IMAGE_BYTES, MAX_REPLY_FRAME_TOTAL, MAX_REPLY_PLAINTEXT_BYTES,
    MessageC00Header, OUTBOUND_BYTE0, OUTBOUND_BYTE3, OUTBOUND_BYTE4, OffsetDateTime, Ordering,
    OutboundFile, OutboundImage, PendingReply, ReplyOutcome, SendPlan, SessionGate,
    SessionUpdateInput, Uuid, build_chat_message_body, build_chat_message_frame,
    build_login_mode_query_body, build_login_mode_query_frame, build_session_update_body,
    build_session_update_frame, descriptor_fsip, descriptor_fsp, entropy_for, format_create_date,
    next_fseq, oneshot, parse_c00_reply_status, route_reply_to_pending, warn, write_frame,
};

impl Inner {
    /// Hands a `0x0c00` reply to the frame it answers.
    ///
    /// The server answers **every** frame of a message individually, so a
    /// reply is matched by the exact sequence of the frame it answers. A reply
    /// that matches no pending frame is dropped: it may be the late answer of
    /// a send that already timed out, and handing it to another send would
    /// report an outcome for a frame the server never judged.
    pub(super) async fn route_reply(&self, session: &Arc<LiveSession>, bytes: &[u8]) {
        let mut pending = session.pending_replies.lock().await;
        let Some(entry) =
            route_reply_to_pending(&mut pending, bytes, self.limits.max_frame_total as u16)
        else {
            // The reply answers a frame nobody is waiting for: a late answer
            // of a send that already gave up. It is dropped, never guessed.
            return;
        };
        tracing::debug!(
            sequence = entry.sequence,
            role = ?entry.role,
            "legacy reply routed to its frame"
        );
        let _ = entry.sender.send(bytes.to_vec());
    }

    /// Writes the observed three-frame sequence and waits for the replies.
    ///
    /// The frames are built before the first one is written, so a body that
    /// cannot be encoded never reaches the wire at all.
    ///
    /// Every frame gets its own pending slot: the server answers each of the
    /// three frames individually, so only the reply whose sequence equals the
    /// chat frame's sequence may decide the message's outcome. A reply for a
    /// prelude frame never decides the chat frame's outcome; a **refusal** of
    /// a prelude frame does, because the chat frame is written after the
    /// preludes and is meaningless without them.
    ///
    /// The wait is bounded by [`LiveGatewayLimits::reply_timeout`].
    pub(super) async fn send_message(
        &self,
        session: &Arc<LiveSession>,
        own_account: &str,
        delivery: &LegacyDelivery<'_>,
        gate: &SessionGate,
    ) -> GatewayOutcome {
        let own: Vec<u16> = own_account.encode_utf16().collect();
        let peer: Vec<u16> = delivery.recipient.encode_utf16().collect();
        let text: Vec<u16> = delivery.body.encode_utf16().collect();
        let now = OffsetDateTime::now_utc();
        let unix_seconds = u32::try_from(now.unix_timestamp()).unwrap_or(0);
        let create_date: Vec<u16> = format_create_date(now).encode_utf16().collect();
        let opaque = [self.limits.recipient_opaque_byte];
        let message_id = Uuid::new_v4();
        let message_id_bytes = message_id.as_bytes();

        if !gate.is_current() {
            return GatewayOutcome::Unavailable;
        }
        // `FSeq` is allocated when the message is prepared, which is before the
        // upload completes.
        let fseq = next_fseq();
        // The upload must complete before the chat frame: the descriptor carries
        // the server-assigned FID/KEY and the observed flow sends the IM after
        // `cmd 8` succeeds.
        let (uploaded, file_name_text) = if let Some(image) = delivery.image {
            let sent = match self
                .upload_attachment(
                    session,
                    image.file_name,
                    image.bytes,
                    MAX_OUTBOUND_IMAGE_BYTES,
                )
                .await
            {
                Ok(sent) => sent,
                Err(error) => {
                    tracing::warn!(
                        stage = error.stage(),
                        error = %error,
                        "legacy image upload did not complete"
                    );
                    return GatewayOutcome::ImageUploadFailed;
                }
            };
            (Some(sent), image.file_name)
        } else if let Some(file) = delivery.file {
            let sent = match self
                .upload_attachment(session, file.file_name, file.bytes, MAX_FILE_BYTES)
                .await
            {
                Ok(sent) => sent,
                Err(error) => {
                    tracing::warn!(
                        stage = error.stage(),
                        error = %error,
                        "legacy file upload did not complete"
                    );
                    return GatewayOutcome::FileUploadFailed;
                }
            };
            (Some(sent), file.file_name)
        } else {
            (None, "")
        };
        if !gate.is_current() || !session.is_alive() {
            return GatewayOutcome::Unavailable;
        }

        let file_name_units: Vec<u16> = file_name_text.encode_utf16().collect();
        let mut fid_units: Vec<u16> = Vec::new();
        let mut key_units: Vec<u16> = Vec::new();
        let mut domain_units: Vec<u16> = Vec::new();
        let mut fsip = 0_u32;
        let mut fsp = 0_u16;
        if let Some(sent) = &uploaded {
            fid_units = sent.fid.clone();
            key_units = sent.file_key.clone();
            domain_units = sent.server.ip().to_string().encode_utf16().collect();
            fsip = descriptor_fsip(sent.server).unwrap_or(0);
            fsp = descriptor_fsp(sent.server.port());
        }
        let file_size = uploaded.as_ref().map_or(0, |sent| sent.byte_len);
        let image_descriptor = delivery
            .image
            .and(uploaded.as_ref())
            .map(|_| OutboundImage {
                hash: &[],
                file_name: &file_name_units,
                file_size,
                trans_type: 1,
                fseq,
                fid: &fid_units,
                key: &key_units,
                fsip,
                fsp,
                fs_domain: &domain_units,
            });
        let file_descriptor = delivery.file.and(uploaded.as_ref()).map(|_| OutboundFile {
            file_name: &file_name_units,
            file_size,
            trans_type: 1,
            fseq,
            fid: &fid_units,
            key: &key_units,
            fsip,
            fsp,
            fs_domain: &domain_units,
        });

        let mut writer = session.writer.lock().await;
        // Authorization is carried through writer acquisition: a quiesce or
        // rebind that ran while this send waited for the writer must not write
        // a single frame.
        if !gate.is_current() {
            return GatewayOutcome::Unavailable;
        }
        // The three frames take consecutive sequence numbers, allocated under
        // the write lock so a concurrent send cannot interleave them.
        let base_sequence = session.next_sequence.fetch_add(3, Ordering::SeqCst);
        let plan = SendPlan {
            own: &own,
            peer: &peer,
            text: &text,
            create_date: &create_date,
            unix_seconds,
            opaque: &opaque,
            message_id: message_id_bytes,
            image: image_descriptor,
            file: file_descriptor,
        };
        let frames = match self.build_send_frames(session, &plan, base_sequence) {
            Ok(frames) => frames,
            Err(error) => {
                warn!(
                    error = %error,
                    "legacy gateway could not encode the message body"
                );
                return GatewayOutcome::NotEncodable;
            }
        };

        // One pending slot per frame: the server answers the three frames
        // individually, so each answer has its own waiter.
        let send_id = self.next_send_id.fetch_add(1, Ordering::Relaxed);
        let (session_tx, session_rx) = oneshot::channel();
        let (login_tx, login_rx) = oneshot::channel();
        let (chat_tx, chat_rx) = oneshot::channel();
        {
            let mut pending = session.pending_replies.lock().await;
            pending.push(PendingReply {
                sequence: base_sequence,
                role: FrameRole::SessionUpdate,
                send_id,
                sender: session_tx,
            });
            pending.push(PendingReply {
                sequence: base_sequence.wrapping_add(1),
                role: FrameRole::LoginQuery,
                send_id,
                sender: login_tx,
            });
            pending.push(PendingReply {
                sequence: base_sequence.wrapping_add(2),
                role: FrameRole::Chat,
                send_id,
                sender: chat_tx,
            });
        }

        // The three frames form one message, so a cancellation between them is
        // just as damaging as a partial frame: the peer would see a message it
        // can never complete. Each frame also re-checks the session *and* the
        // authorization, so no frame is written after either stopped being
        // valid.
        for (index, frame) in frames.iter().enumerate() {
            if !gate.is_current() {
                self.drop_pending(session, send_id).await;
                if index > 0 {
                    // A prelude already reached the wire: poison the transport
                    // so the half-message can never be resumed or misread.
                    session.mark_dead();
                    writer.close();
                }
                drop(writer);
                return GatewayOutcome::Unavailable;
            }
            if let Err(error) = write_frame(session, &mut writer, frame, Some(gate)).await {
                warn!(error = %error, "legacy gateway lost the session while sending");
                self.drop_pending(session, send_id).await;
                // A frame write stopped either because the session died or
                // because the authorization was withdrawn; report the honest
                // cause instead of blaming the transport for a withdrawn send.
                return if gate.is_current() {
                    GatewayOutcome::ConnectionLost
                } else {
                    GatewayOutcome::Unavailable
                };
            }
        }
        drop(writer);

        let deadline = tokio::time::Instant::now() + self.limits.reply_timeout;
        let (chat_reply, session_reply, login_reply) = tokio::join!(
            tokio::time::timeout_at(deadline, chat_rx),
            tokio::time::timeout_at(deadline, session_rx),
            tokio::time::timeout_at(deadline, login_rx),
        );
        // Whatever is left of this send's slots is dropped: a late reply finds
        // no waiter and is discarded by the router.
        self.drop_pending(session, send_id).await;

        let chat = self.classify_reply(session, chat_reply);
        let session_prelude = self.classify_reply(session, session_reply);
        let login_prelude = self.classify_reply(session, login_reply);

        // A refused prelude makes the chat frame meaningless: the message
        // failed, and the outcome names the prelude rather than the chat
        // frame. Only an explicit refusal counts; a missing or unreadable
        // prelude reply leaves the chat frame's own reply in charge.
        if matches!(
            session_prelude,
            ReplyOutcome::Answered(C00ReplyBody::Refused)
        ) || matches!(login_prelude, ReplyOutcome::Answered(C00ReplyBody::Refused))
        {
            return GatewayOutcome::PreludeRefused;
        }

        match chat {
            ReplyOutcome::Answered(C00ReplyBody::Accepted) => GatewayOutcome::Accepted,
            ReplyOutcome::Answered(C00ReplyBody::Refused) => GatewayOutcome::Refused,
            ReplyOutcome::Answered(C00ReplyBody::Empty)
            | ReplyOutcome::Answered(C00ReplyBody::UnrecognisedStatus { .. })
            | ReplyOutcome::Unreadable => GatewayOutcome::UnrecognisedReply,
            ReplyOutcome::Lost => GatewayOutcome::ConnectionLost,
            ReplyOutcome::Missing => GatewayOutcome::ReplyTimeout,
        }
    }

    /// Reads the status of one pending reply.
    fn classify_reply(
        &self,
        session: &LiveSession,
        reply: Result<
            Result<Vec<u8>, tokio::sync::oneshot::error::RecvError>,
            tokio::time::error::Elapsed,
        >,
    ) -> ReplyOutcome {
        match reply {
            Ok(Ok(bytes)) => {
                let limits = C00ReplyLimits {
                    max_frame_total: u16::try_from(self.limits.max_frame_total)
                        .unwrap_or(MAX_REPLY_FRAME_TOTAL),
                    max_plaintext_len: MAX_REPLY_PLAINTEXT_BYTES,
                };
                match parse_c00_reply_status(&bytes, &session.message_key, &limits) {
                    Ok(body) => ReplyOutcome::Answered(body),
                    Err(_) => ReplyOutcome::Unreadable,
                }
            }
            Ok(Err(_closed)) => ReplyOutcome::Lost,
            Err(_elapsed) => ReplyOutcome::Missing,
        }
    }

    /// Removes every pending slot of one send.
    async fn drop_pending(&self, session: &LiveSession, send_id: u64) {
        session
            .pending_replies
            .lock()
            .await
            .retain(|entry| entry.send_id != send_id);
    }

    /// Builds the session-update, login-mode-query and chat frames.
    ///
    /// All three carry the same header shape (`0x02`, `0x01`, `0x01`), the
    /// LOGIN-issued opaque dword and consecutive sequence numbers, exactly as
    /// the captured burst did.
    fn build_send_frames(
        &self,
        session: &LiveSession,
        plan: &SendPlan<'_>,
        base_sequence: u16,
    ) -> Result<Vec<Vec<u8>>, ChatMessageError> {
        let font: Vec<u16> = FONT_NAME.encode_utf16().collect();
        let session_guid = session.session_guid.as_slice();

        let session_input = SessionUpdateInput {
            own_account: plan.own,
            peer_account: plan.peer,
            session_guid,
            create_date: plan.create_date,
            unix_seconds: plan.unix_seconds,
            opaque_recipient_bytes: plan.opaque,
        };
        let login_input = LoginModeQueryInput {
            own_account: plan.own,
            peer_account: plan.peer,
            session_guid,
            unix_seconds: plan.unix_seconds,
            opaque_recipient_bytes: plan.opaque,
        };
        let chat_input = ChatMessageInput {
            own_account: plan.own,
            peer_account: plan.peer,
            text: plan.text,
            title: plan.text,
            session_guid,
            font_name: &font,
            im_message_id: plan.message_id,
            opaque_recipient_bytes: plan.opaque,
            unix_seconds: plan.unix_seconds,
            value_a7: CHAT_VALUE_A7,
            image: plan.image,
            file: plan.file,
        };

        let session_body = build_session_update_body(&session_input)?;
        let login_body = build_login_mode_query_body(&login_input)?;
        let chat_body = build_chat_message_body(&chat_input)?;

        let header = |sequence: u16| MessageC00Header {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            sequence,
            client_dword_5ebc: session.opaque_dword,
        };

        let session_frame = build_session_update_frame(
            &header(base_sequence),
            &session_input,
            &session.message_key,
            &entropy_for(session_body.len())?,
        )?;
        let login_frame = build_login_mode_query_frame(
            &header(base_sequence.wrapping_add(1)),
            &login_input,
            &session.message_key,
            &entropy_for(login_body.len())?,
        )?;
        let chat_frame = build_chat_message_frame(
            &header(base_sequence.wrapping_add(2)),
            &chat_input,
            &session.message_key,
            &entropy_for(chat_body.len())?,
        )?;

        Ok(vec![session_frame, login_frame, chat_frame])
    }
}
