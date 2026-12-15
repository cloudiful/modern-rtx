use super::{
    AUTH_RECORD_COMMAND, AdmitOutcome, Arc, AttachmentTransferMetadata, BodyParseFailure,
    C01DecryptLimits, CHAT_VALUE_A7, HEARTBEAT_COMMAND, INBOUND_CHAT_COMMAND, InboundBodyTrace,
    InboundChatLimits, InboundDeliveryJob, InboundMessage, InboundMessageId, Inner, LiveSession,
    MAX_C01_FRAME_TOTAL, MAX_C01_PLAINTEXT_BYTES, MAX_INBOUND_PLAINTEXT_BYTES, MESSAGE_C00_COMMAND,
    Ordering, ReadAdmission, ReadOutcome, SkipCounters, decode, decrypt_message_c01,
    extract_attachments, is_chat_class, parse_chat_items, parse_inbound_chat_body,
    parse_inbound_chat_frame, parse_inner_message, sniff_module_class, warn, watch,
};

impl Inner {
    /// Decrypts one inbound `0x0c01` frame the tee captured.
    pub(super) fn decrypt_c01_plaintext(
        &self,
        session: &LiveSession,
        bytes: &[u8],
    ) -> Option<Vec<u8>> {
        let limits = C01DecryptLimits {
            max_frame_total: MAX_C01_FRAME_TOTAL,
            max_plaintext_len: MAX_C01_PLAINTEXT_BYTES,
        };
        decrypt_message_c01(bytes, &session.message_key, &limits)
            .ok()
            .map(|decrypted| decrypted.plaintext)
    }

    /// Classifies a failed body and records it in the skip tally.
    ///
    /// A `Tencent.RTX.*` class other than the chat class makes the frame a
    /// module RPC reply; everything else stays a chat-class failure and keeps
    /// the `warn` at the call site.
    pub(super) fn classify_body_failure(&self, plaintext: &[u8]) -> BodyParseFailure {
        match sniff_module_class(plaintext) {
            Some(class) => {
                self.skips.record_module_frame(&class);
                BodyParseFailure::ModuleFrame { class }
            }
            None => {
                SkipCounters::bump(&self.skips.unparsable_bodies);
                BodyParseFailure::ChatClass
            }
        }
    }

    /// Logs the cumulative skip counters once per heartbeat tick.
    ///
    /// It stays silent while nothing has been skipped, so a healthy session
    /// adds no line. Once a frame has been skipped the tally repeats at the
    /// heartbeat cadence, which is how the skip rate is read without the
    /// opt-in per-frame trace. Module frames are grouped by protocol class
    /// (bounded to [`MAX_MODULE_CLASSES_IN_SUMMARY`] names) and kept apart from
    /// chat-class bodies that failed to parse.
    pub(super) fn log_skip_summary(&self) {
        let skips = &self.skips;
        let total = skips.total();
        if total == 0 {
            return;
        }
        tracing::info!(
            skipped_malformed_frames = skips.malformed_frames.load(Ordering::Relaxed),
            skipped_unparsable_frames = skips.unparsable_frames.load(Ordering::Relaxed),
            skipped_module_frames = skips.module_frames.load(Ordering::Relaxed),
            skipped_module_classes = %skips.module_class_summary(),
            skipped_unparsable_bodies = skips.unparsable_bodies.load(Ordering::Relaxed),
            skipped_unparsable_properties = skips.unparsable_properties.load(Ordering::Relaxed),
            skipped_unparsable_inner_documents =
                skips.unparsable_inner_documents.load(Ordering::Relaxed),
            skipped_invalid_senders = skips.invalid_senders.load(Ordering::Relaxed),
            skipped_invalid_texts = skips.invalid_texts.load(Ordering::Relaxed),
            skipped_total = total,
            trace_inbound = self.limits.trace_inbound,
            "legacy receive loop skip tally"
        );
    }

    /// Reads the frames of one session until the connection ends.
    ///
    /// Frames are read first, so a control frame ahead of a full delivery queue
    /// is handled immediately. A chat frame is admitted with bounded
    /// backpressure: when the queue is full the reader waits for room instead
    /// of dropping it. That stops reading further frames (control included)
    /// until room frees, which is the deliberate trade-off: progress is bounded
    /// by the sink, not unlimited.
    ///
    /// A parsed chat that could not be admitted by the time the session dies is
    /// returned in `carry` (together with any frames the transport already
    /// parsed from a coalesced read). The supervisor hands `carry` to the next
    /// session, which admits it before reading anything new, so no accepted
    /// chat is lost and the carry stays bounded by the transport's frame buffer.
    ///
    /// A coordinated rebind that adopts this connection into a newer generation
    /// restarts the loop on that generation's actor; the previous generation's
    /// carry is abandoned rather than delivered into the new binding.
    pub(super) async fn read_loop(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        cancel: &mut watch::Receiver<bool>,
        mut carry: Vec<InboundDeliveryJob>,
    ) -> ReadOutcome {
        let Some(mut reader) = session.take_reader().await else {
            return ReadOutcome {
                cancelled: false,
                carry,
            };
        };
        // Subscribe before the first death check so a death that happens now
        // cannot be missed.
        let mut death = session.death_watch();

        // A coordinated rebind can adopt this connection into a newer
        // generation. The loop is re-entered then: the old generation's actor
        // is retired, its carry is abandoned (never leaked into the new
        // binding), and the reader continues on the new actor.
        'generation: loop {
            let mut generation = session.binding_generation();
            let mut admission = loop {
                match self.read_admission(session, account, generation).await {
                    ReadAdmission::Ready(admission) => break admission,
                    // The same connection was adopted while the request ran:
                    // retry on its new generation instead of treating this as
                    // retirement.
                    ReadAdmission::Relabeled => {
                        generation = session.binding_generation();
                    }
                    // This connection's generation was truly retired while it
                    // was paused; it must not obtain or write into a newer
                    // actor.
                    ReadAdmission::Retired => {
                        return ReadOutcome {
                            cancelled: false,
                            carry,
                        };
                    }
                }
            };

            // A supervisor that was replaced while its queue was full left the
            // frames it had read in this generation's handoff slot. Deliver them
            // before reading (or admitting) anything newer: a replacement must not
            // reorder the carry behind the new session's frames, and it must not
            // read without bound while that carry waits.
            loop {
                if admission.carry_is_empty() || admission.is_retired() {
                    break;
                }
                tokio::select! {
                    biased;
                    changed = cancel.changed() => {
                        if changed.is_err() || *cancel.borrow() {
                            self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                                .await;
                            return ReadOutcome {
                                cancelled: true,
                                carry,
                            };
                        }
                    }
                    changed = death.changed() => {
                        if changed.is_err() || *death.borrow() || !session.is_alive() {
                            self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                                .await;
                            return ReadOutcome {
                                cancelled: false,
                                carry,
                            };
                        }
                    }
                    _ = session.relabeled() => {
                        if session.binding_generation() != generation {
                            carry.clear();
                            continue 'generation;
                        }
                    }
                    _ = admission.wait_carry_drained() => {}
                }
            }
            if admission.is_retired() {
                // The old generation's handoff must not cross into an adopted one.
                if session.binding_generation() != generation {
                    carry.clear();
                    continue 'generation;
                }
                return ReadOutcome {
                    cancelled: false,
                    carry: Vec::new(),
                };
            }

            // Admit work carried from a previous session before reading new frames.
            while !carry.is_empty() {
                if *death.borrow() || !session.is_alive() {
                    return ReadOutcome {
                        cancelled: false,
                        carry,
                    };
                }
                let job = carry.remove(0);
                match Self::admit_delivery(&admission, job, cancel, &mut death, session).await {
                    AdmitOutcome::Admitted => {}
                    AdmitOutcome::Cancelled(job) => {
                        carry.insert(0, *job);
                        self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                            .await;
                        return ReadOutcome {
                            cancelled: true,
                            carry,
                        };
                    }
                    AdmitOutcome::Dead(job) => {
                        carry.insert(0, *job);
                        self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                            .await;
                        return ReadOutcome {
                            cancelled: false,
                            carry,
                        };
                    }
                    AdmitOutcome::Retired(_job) | AdmitOutcome::Relabeled(_job) => {
                        // The old generation's carry must not leak into an adopted
                        // one. If this connection was adopted, restart on the new
                        // actor; otherwise stop and drop the retired carry.
                        if session.binding_generation() != generation {
                            carry.clear();
                            continue 'generation;
                        }
                        return ReadOutcome {
                            cancelled: false,
                            carry: Vec::new(),
                        };
                    }
                }
            }

            loop {
                if *death.borrow() || !session.is_alive() {
                    self.drain_buffered(&mut reader, session, account, generation, &mut carry)
                        .await;
                    return ReadOutcome {
                        cancelled: false,
                        carry,
                    };
                }
                // An adoption that landed between frames is applied before the
                // next read. The socket read itself is never cancelled to
                // observe it: a cancelled read poisons the transport half.
                if session.binding_generation() != generation {
                    carry.clear();
                    continue 'generation;
                }
                let frame = tokio::select! {
                    biased;
                    // The cancellation signal wins over a pending read: the
                    // session is being torn down, so losing the read is fine.
                    changed = cancel.changed() => {
                        if changed.is_err() || *cancel.borrow() {
                            // A replacement cancels this reader while the queue is
                            // full; frames the transport already parsed from the
                            // same coalesced read must travel in the carry too.
                            self.drain_buffered(
                                &mut reader,
                                session,
                                account,
                                generation,
                                &mut carry,
                            )
                            .await;
                            return ReadOutcome {
                                cancelled: true,
                                carry,
                            };
                        }
                        continue;
                    }
                    // A session poisoned by a cancelled write must stop the loop
                    // now, not at the transport's read deadline. Frames the
                    // transport already parsed are drained into the carry first.
                    changed = death.changed() => {
                        if changed.is_err() || *death.borrow() {
                            self.drain_buffered(
                                &mut reader,
                                session,
                                account,
                                generation,
                                &mut carry,
                            )
                            .await;
                            return ReadOutcome {
                                cancelled: false,
                                carry,
                            };
                        }
                        continue;
                    }
                    // The transport buffers coalesced frames and returns them one
                    // at a time, so this loop still processes a burst in order.
                    result = reader.recv_frame() => result,
                };
                let bytes = match frame {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => {
                        return ReadOutcome {
                            cancelled: false,
                            carry,
                        };
                    }
                    Err(error) => {
                        warn!(error = %error, "legacy receive loop ended on a transport failure");
                        return ReadOutcome {
                            cancelled: false,
                            carry,
                        };
                    }
                };
                // The frame may have been read while a rebind adopted this
                // connection. Attribute it to the generation the connection now
                // serves, acquiring that generation's actor before parsing.
                if session.binding_generation() != generation {
                    carry.clear();
                    generation = session.binding_generation();
                    admission = loop {
                        match self.read_admission(session, account, generation).await {
                            ReadAdmission::Ready(admission) => break admission,
                            ReadAdmission::Relabeled => {
                                generation = session.binding_generation();
                            }
                            ReadAdmission::Retired => {
                                return ReadOutcome {
                                    cancelled: false,
                                    carry,
                                };
                            }
                        }
                    };
                }
                let command = match decode(&bytes, self.limits.max_frame_total as u16) {
                    Ok(frame) => frame.header.type_word,
                    Err(error) => {
                        SkipCounters::bump(&self.skips.malformed_frames);
                        warn!(error = %error, "legacy receive loop skipped a malformed frame");
                        continue;
                    }
                };
                // A running probe or offline pull of this account sees a copy of
                // the frame. The copies are best effort and the frame itself
                // continues through the normal path unchanged.
                self.tee_to_probe(account, &bytes);
                self.tee_to_offline(account, &bytes);
                if command == INBOUND_CHAT_COMMAND {
                    let Some(job) = self.parse_inbound_chat(session, account, generation, &bytes)
                    else {
                        continue;
                    };
                    match Self::admit_delivery(&admission, job, cancel, &mut death, session).await {
                        AdmitOutcome::Admitted => {}
                        AdmitOutcome::Cancelled(job) => {
                            // The blocked frame itself is older than any frame the
                            // transport buffered from the same read, so it stays in
                            // front of the drained remainder.
                            carry.push(*job);
                            self.drain_buffered(
                                &mut reader,
                                session,
                                account,
                                generation,
                                &mut carry,
                            )
                            .await;
                            return ReadOutcome {
                                cancelled: true,
                                carry,
                            };
                        }
                        AdmitOutcome::Dead(job) => {
                            carry.push(*job);
                            self.drain_buffered(
                                &mut reader,
                                session,
                                account,
                                generation,
                                &mut carry,
                            )
                            .await;
                            return ReadOutcome {
                                cancelled: false,
                                carry,
                            };
                        }
                        AdmitOutcome::Retired(job) | AdmitOutcome::Relabeled(job) => {
                            let next = session.binding_generation();
                            if next != generation {
                                // This frame was read on the connection the rebind
                                // adopted; move it to the new generation's actor
                                // instead of dropping it.
                                let mut job = *job;
                                job.generation = next;
                                carry.clear();
                                carry.insert(0, job);
                                continue 'generation;
                            }
                            // The generation is retired: drop the frame with its
                            // transfer keys, never handing it to a newer actor.
                            return ReadOutcome {
                                cancelled: false,
                                carry,
                            };
                        }
                    }
                } else {
                    self.handle_control(session, &bytes, command).await;
                }
            }
        }
    }

    /// Handles one already-decoded non-chat frame.
    pub(super) async fn handle_control(
        &self,
        session: &Arc<LiveSession>,
        bytes: &[u8],
        command: u16,
    ) {
        match command {
            MESSAGE_C00_COMMAND => self.route_reply(session, bytes).await,
            HEARTBEAT_COMMAND => {
                // The answer to our own `0x0805`: a protected empty body with
                // the same sequence. It is evidence the session is accepted, so
                // it is counted, and it is **not** a chat frame, not a module
                // query, and never a pending send's reply.
                session.heartbeat_acks.fetch_add(1, Ordering::Relaxed);
            }
            AUTH_RECORD_COMMAND => self.handle_auth_record(session, bytes),
            _ => {
                // Every other command is a server-side signal this build does
                // not implement: it is ignored, never stored, never announced.
            }
        }
    }

    /// Parses one inbound `0x0c01` frame into a delivery job.
    ///
    /// Returns `None` for anything that is not a valid chat message. The job is
    /// **not** admitted here: the reader applies bounded backpressure when the
    /// delivery queue is full, so a parsed chat frame is never dropped.
    pub(super) fn parse_inbound_chat(
        &self,
        session: &Arc<LiveSession>,
        account: &str,
        generation: u64,
        bytes: &[u8],
    ) -> Option<InboundDeliveryJob> {
        let limits = InboundChatLimits {
            max_frame_total: self.limits.max_frame_total as u16,
            max_plaintext_len: MAX_INBOUND_PLAINTEXT_BYTES,
        };
        let frame = match parse_inbound_chat_frame(bytes, &session.message_key, &limits) {
            Ok(frame) => frame,
            Err(error) => {
                SkipCounters::bump(&self.skips.unparsable_frames);
                warn!(error = %error, "legacy receive loop skipped an unparsable chat frame");
                return None;
            }
        };
        let body = match parse_inbound_chat_body(&frame.plaintext) {
            Ok(body) => body,
            Err(error) => {
                match self.classify_body_failure(&frame.plaintext) {
                    BodyParseFailure::ModuleFrame { class } => {
                        // An expected module RPC reply, not chat. Only the
                        // protocol class name is logged: no payload bytes,
                        // message text, key or digest.
                        tracing::debug!(
                            class = %class,
                            error = %error,
                            "legacy receive loop skipped an inbound module frame"
                        );
                    }
                    BodyParseFailure::ChatClass => {
                        // A chat-class body we cannot parse is a real drop and
                        // stays loud.
                        if self.limits.trace_inbound {
                            let trace = InboundBodyTrace::new(&frame.plaintext, &error);
                            warn!(
                                error = %error,
                                plaintext_len = trace.plaintext_len,
                                head_hex = %trace.head_hex,
                                field = ?trace.field,
                                "legacy receive loop skipped an unparsable chat body"
                            );
                        } else {
                            warn!(error = %error, "legacy receive loop skipped an unparsable chat body");
                        }
                    }
                }
                return None;
            }
        };
        // A module query and a chat message share the command word; only the
        // chat profile carries `a7 = 0` and the IM class.
        if body.a7 != CHAT_VALUE_A7 || !is_chat_class(&body.class) {
            return None;
        }
        let items = match parse_chat_items(&body.property) {
            Ok(items) => items,
            Err(error) => {
                SkipCounters::bump(&self.skips.unparsable_properties);
                warn!(error = %error, "legacy receive loop skipped an unparsable property document");
                return None;
            }
        };
        let inner = match parse_inner_message(&items.content) {
            Ok(inner) => inner,
            Err(error) => {
                SkipCounters::bump(&self.skips.unparsable_inner_documents);
                warn!(error = %error, "legacy receive loop skipped an unparsable inner document");
                return None;
            }
        };
        let mut pending_attachments: Vec<(Vec<u16>, AttachmentTransferMetadata)> = Vec::new();
        if !inner.attachments.is_empty() {
            // The image bytes travel over a separate protocol on port 8003.
            // Only the transfer's shape is logged: never the FID, the display
            // name or the per-transfer KEY.
            match extract_attachments(&inner) {
                Ok(transfers) => {
                    for (attachment, transfer) in inner.attachments.iter().zip(transfers) {
                        tracing::debug!(
                            index = transfer.index,
                            file_size = transfer.file_size,
                            trans_type = transfer.trans_type,
                            fseq = transfer.fseq,
                            file_name_units = transfer.file_name.len(),
                            fid_units = transfer.fid.len(),
                            "legacy receive loop read an image transfer descriptor"
                        );
                        if !attachment.key.is_empty() {
                            pending_attachments.push((attachment.key.clone(), transfer));
                        }
                    }
                }
                Err(error) => {
                    warn!(
                        error = %error,
                        "legacy receive loop received an image message with an unusable transfer descriptor"
                    );
                }
            }
        }
        let peer = match String::from_utf16(&body.sender) {
            Ok(peer) => peer,
            Err(_) => {
                SkipCounters::bump(&self.skips.invalid_senders);
                warn!("legacy receive loop skipped a chat frame with an invalid sender");
                return None;
            }
        };
        let text = match String::from_utf16(&inner.text) {
            Ok(text) => text,
            Err(_) => {
                SkipCounters::bump(&self.skips.invalid_texts);
                warn!("legacy receive loop skipped a chat frame with invalid text");
                return None;
            }
        };

        let stash = self.sink.get().map(Arc::clone);
        let Some(sink) = stash else {
            warn!("legacy receive loop has no sink; the inbound message is dropped");
            return None;
        };
        Some(InboundDeliveryJob::new(
            account.to_string(),
            generation,
            session.host.clone(),
            InboundMessage {
                account_id: account.to_string(),
                peer,
                text,
                message_id: InboundMessageId::Chat(items.im_message_id),
                prefix: Some(body.prefix),
            },
            pending_attachments,
            sink,
            Arc::clone(&self.inbound_delivery_pending),
        ))
    }
}
