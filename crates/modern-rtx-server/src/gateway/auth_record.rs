use super::{
    AUTH_RECORD_COMMAND, Arc, AuthRecordFetch, AuthReply, Duration, FrameHeader, Inner,
    LiveSession, ModuleProbeError, OUTBOUND_BYTE0, OUTBOUND_BYTE3, OUTBOUND_BYTE4, Ordering,
    build_auth_record_request_frame_from_plaintext, decode, decrypt_auth_record, entropy_for,
    oneshot, warn, write_frame,
};

impl LiveSession {
    /// Length of the stored token, if an auth record was already parsed.
    fn auth_record_token_len(&self) -> Option<usize> {
        self.auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|record| record.token.len())
    }

    /// Clears the in-flight auth-record waiter.
    fn clear_auth_waiter(&self) {
        *self
            .auth_waiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

impl Inner {
    /// Opens one received `0x0803` body and stores the record it carries.
    ///
    /// Only the shapes are logged — the reply length, the token length and the
    /// presence of `TokenKcs` — never the bytes. A body that does not open or
    /// parse is a debug line, not a session failure.
    pub(super) fn handle_auth_record(&self, session: &Arc<LiveSession>, bytes: &[u8]) {
        let parsed = self.parse_auth_record_frame(session, bytes);
        if parsed.is_some() {
            // A transfer that arrived before this reply was queued, not
            // dropped; it starts now that the handshake can be authorised.
            self.image_coord.start_ready(session);
        }
        let reply = AuthReply {
            bytes: bytes.len(),
            parsed: parsed.is_some(),
        };
        if let Some(sender) = session
            .auth_waiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let _ = sender.send(reply);
        }
    }

    /// Decrypts and parses one auth-record frame and stores its token.
    ///
    /// Returns the token length on success. The decrypt key is the session's
    /// `0x0412` key, exactly the slot the native receiver uses for `0x0803`.
    fn parse_auth_record_frame(&self, session: &Arc<LiveSession>, bytes: &[u8]) -> Option<usize> {
        let frame = decode(bytes, self.limits.max_frame_total as u16).ok()?;
        let record = match decrypt_auth_record(frame.body, &session.message_key) {
            Ok(record) => record,
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    reply_bytes = bytes.len(),
                    "legacy gateway could not open an auth-record reply"
                );
                return None;
            }
        };
        let token_bytes = record.token.len();
        *session
            .auth_record
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(record);
        tracing::debug!(
            reply_bytes = bytes.len(),
            token_bytes,
            token_kcs = "present",
            "legacy gateway stored the auth record"
        );
        Some(token_bytes)
    }

    /// Sends one `0x0803` request and waits for the reply the read loop routes.
    ///
    /// The request plaintext is empty, matching the observed client body; an
    /// explicit `word` builds the four-byte experiment instead. It is protected
    /// with the session key. The reply is matched by command in
    /// [`Self::dispatch`], decrypted and parsed there; this function only waits
    /// for its facts. A missing reply is reported as
    /// `reply_bytes: None`, never as an error on the session.
    pub(super) async fn request_auth_record(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        word: Option<u32>,
        timeout: Duration,
    ) -> Result<AuthRecordFetch, ModuleProbeError> {
        if !session.is_alive() {
            return Err(ModuleProbeError::NoSession);
        }
        let (sender, receiver) = oneshot::channel();
        {
            let mut waiter = session
                .auth_waiter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if waiter.is_some() {
                return Err(ModuleProbeError::Busy);
            }
            *waiter = Some(sender);
        }

        let plaintext = word.map(u32::to_be_bytes);
        let plaintext: &[u8] = plaintext.as_ref().map_or(&[], |bytes| bytes);
        let entropy = match entropy_for(plaintext.len()) {
            Ok(entropy) => entropy,
            Err(_) => {
                session.clear_auth_waiter();
                return Err(ModuleProbeError::NotEncodable);
            }
        };
        let sequence = session.next_sequence.fetch_add(1, Ordering::SeqCst);
        let header = FrameHeader {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            type_word: AUTH_RECORD_COMMAND,
            sequence,
            opaque: session.opaque_dword,
        };
        let frame = match build_auth_record_request_frame_from_plaintext(
            &header,
            plaintext,
            &session.message_key,
            &entropy,
        ) {
            Ok(frame) => frame,
            Err(error) => {
                session.clear_auth_waiter();
                tracing::debug!(error = %error, "legacy gateway could not encode an auth-record request");
                return Err(ModuleProbeError::NotEncodable);
            }
        };

        {
            let mut writer = session.writer.lock().await;
            if !session.is_alive() {
                session.clear_auth_waiter();
                return Err(ModuleProbeError::NoSession);
            }
            if let Err(error) = write_frame(session, &mut writer, &frame, None).await {
                warn!(error = %error, "legacy gateway lost the session while requesting an auth record");
                session.clear_auth_waiter();
                return Err(ModuleProbeError::NoSession);
            }
        }

        let reply = match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(reply)) => Some(reply),
            Ok(Err(_)) | Err(_) => None,
        };
        // A timeout leaves the sender in the slot; clearing it keeps the next
        // request from answering a waiter that is already gone.
        session.clear_auth_waiter();

        let token_bytes = if reply.is_some_and(|reply| reply.parsed) {
            session.auth_record_token_len()
        } else {
            None
        };
        Ok(AuthRecordFetch {
            sequence,
            word,
            plaintext_bytes: plaintext.len(),
            reply_bytes: reply.map(|reply| reply.bytes),
            parsed: reply.is_some_and(|reply| reply.parsed),
            token_bytes,
        })
    }

    /// Issues one `0x0803` request for a freshly readable session.
    ///
    /// The outcome is a debug line only: an absent or unparsable reply must
    /// never fail a login, and the request plaintext is empty exactly as in the
    /// observed outbound capture, not a guessed word.
    pub(super) fn spawn_auth_record_fetch(self: &Arc<Self>, session: Arc<LiveSession>) {
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            let timeout = inner.limits.reply_timeout;
            match inner.request_auth_record(&session, None, timeout).await {
                Ok(fetch) if fetch.parsed => tracing::debug!(
                    sequence = fetch.sequence,
                    word = ?fetch.word,
                    plaintext_bytes = fetch.plaintext_bytes,
                    reply_bytes = ?fetch.reply_bytes,
                    token_bytes = fetch.token_bytes.unwrap_or(0),
                    token_kcs = "present",
                    "legacy auth-record reply parsed"
                ),
                Ok(fetch) => tracing::debug!(
                    sequence = fetch.sequence,
                    word = ?fetch.word,
                    plaintext_bytes = fetch.plaintext_bytes,
                    reply_bytes = ?fetch.reply_bytes,
                    parsed = false,
                    "legacy auth-record reply absent or unparsable"
                ),
                Err(error) => tracing::debug!(
                    error = %error,
                    "legacy auth-record request did not run"
                ),
            }
        });
    }
}
