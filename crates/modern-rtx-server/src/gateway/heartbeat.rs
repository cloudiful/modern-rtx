use super::{
    Arc, Duration, FrameError, FrameHeader, HEARTBEAT_COMMAND, Inner, LiveSession, OUTBOUND_BYTE0,
    OUTBOUND_BYTE3, OUTBOUND_BYTE4, Ordering, ProtectError, ProtectionLevel, RunnerHandle, encode,
    entropy_for, protect_level, warn, watch, write_frame,
};

impl Inner {
    /// Starts the heartbeat task of one session.
    ///
    /// There is exactly one heartbeat task per session. It is stopped by
    /// [`RunnerHandle::stop`] as soon as the session's read loop ends, so a
    /// replacement session never inherits the previous cadence and no task
    /// outlives its connection.
    pub(super) fn spawn_heartbeat(self: &Arc<Self>, session: Arc<LiveSession>) -> RunnerHandle {
        let (cancel, cancel_rx) = watch::channel(false);
        let inner = Arc::clone(self);
        let handle = tokio::spawn(async move {
            inner.heartbeat_loop(session, cancel_rx).await;
        });
        RunnerHandle { cancel, handle }
    }

    /// Writes a heartbeat every [`LiveGatewayLimits::heartbeat_interval`].
    ///
    /// The first tick of a Tokio interval is immediate, so it is consumed
    /// before the loop: the first heartbeat is written one full interval after
    /// the session is established, matching the observed cadence rather than
    /// firing at connect time.
    async fn heartbeat_loop(
        self: Arc<Self>,
        session: Arc<LiveSession>,
        mut cancel: watch::Receiver<bool>,
    ) {
        let interval = self.limits.heartbeat_interval.max(Duration::from_millis(1));
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return;
                    }
                }
                _ = ticker.tick() => {
                    if !session.is_alive() {
                        return;
                    }
                    self.send_heartbeat(&session).await;
                    self.log_skip_summary();
                }
            }
        }
    }

    /// Writes one `0x0805` heartbeat on the session.
    ///
    /// The writer lock and the sequence allocator are the same ones a send
    /// uses, so a heartbeat cannot be written between the three frames of a
    /// message, and no sequence is reused. A heartbeat registers **no** pending
    /// reply: the server's answer is counted by the read loop and dropped, not
    /// handed to a chat waiter.
    async fn send_heartbeat(&self, session: &Arc<LiveSession>) {
        let mut writer = session.writer.lock().await;
        if !session.is_alive() {
            return;
        }
        let sequence = session.next_sequence.fetch_add(1, Ordering::SeqCst);
        let frame = match build_heartbeat_frame(session, sequence) {
            Ok(frame) => frame,
            Err(error) => {
                warn!(error = %error, "legacy gateway could not encode a heartbeat");
                return;
            }
        };
        if let Err(error) = write_frame(session, &mut writer, &frame, None).await {
            warn!(error = %error, "legacy gateway lost the session while sending a heartbeat");
        }
    }
}

/// Builds one `0x0805` heartbeat frame.
///
/// The header is the ordinary outbound shape with a fresh sequence and the
/// LOGIN-issued opaque dword; the body is a level-2 protection of an **empty**
/// plaintext, exactly as the capture showed. The reply is not correlated here:
/// the gateway never registers a pending slot for a heartbeat.
fn build_heartbeat_frame(session: &LiveSession, sequence: u16) -> Result<Vec<u8>, HeartbeatError> {
    let entropy = entropy_for(0).map_err(|_| HeartbeatError::Entropy)?;
    let body = protect_level(ProtectionLevel::Level2, &[], &session.message_key, &entropy)
        .map_err(HeartbeatError::Protect)?;
    encode(
        &FrameHeader {
            byte0: OUTBOUND_BYTE0,
            byte3: OUTBOUND_BYTE3,
            byte4: OUTBOUND_BYTE4,
            type_word: HEARTBEAT_COMMAND,
            sequence,
            opaque: session.opaque_dword,
        },
        &body,
    )
    .map_err(HeartbeatError::Frame)
}

/// Failure while building one heartbeat frame.
///
/// It carries no key or plaintext: the protection and frame errors are typed
/// and payload-free.
#[derive(Debug)]
enum HeartbeatError {
    /// The empty preamble could not be protected.
    Protect(ProtectError),
    /// The frame could not be encoded.
    Frame(FrameError),
    /// The entropy for an empty plaintext could not be built.
    Entropy,
}

impl core::fmt::Display for HeartbeatError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Protect(error) => write!(f, "heartbeat protection: {error}"),
            Self::Frame(error) => write!(f, "heartbeat frame: {error}"),
            Self::Entropy => f.write_str("heartbeat entropy could not be built"),
        }
    }
}

impl std::error::Error for HeartbeatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protect(error) => Some(error),
            Self::Frame(error) => Some(error),
            Self::Entropy => None,
        }
    }
}
