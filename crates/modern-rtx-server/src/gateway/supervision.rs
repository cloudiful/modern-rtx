use super::{
    Arc, Duration, InboundDeliveryJob, Inner, LiveSession, Ordering, RunnerHandle, SessionFailure,
    SlotState, warn, watch,
};

impl Inner {
    /// Starts the receive supervisor of a session.
    ///
    /// The supervisor owns the read half of the connection: no other task ever
    /// reads this session, so a frame can never be read twice or half-read.
    /// It also keeps the session alive — when the connection ends it
    /// re-establishes one, with a bounded backoff and a bounded number of
    /// attempts.
    pub(super) fn spawn_supervisor(
        self: &Arc<Self>,
        user_id: &str,
        session: Arc<LiveSession>,
    ) -> RunnerHandle {
        let (cancel, cancel_rx) = watch::channel(false);
        let inner = Arc::clone(self);
        let account = user_id.to_string();
        let handle = tokio::spawn(async move {
            inner.supervise(session, account, cancel_rx).await;
        });
        RunnerHandle { cancel, handle }
    }

    /// Ensures the session installed in the slot has a live supervisor.
    ///
    /// The caller must hold the slot state lock. A finished handle is treated
    /// as absent, so a supervisor that exited without clearing the slot cannot
    /// leave an adopted connection unread.
    pub(super) fn ensure_supervisor(
        self: &Arc<Self>,
        account: &str,
        state: &mut SlotState,
        session: &Arc<LiveSession>,
    ) {
        if !state
            .session
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            return;
        }
        if state.runner.as_ref().is_some_and(RunnerHandle::is_running) {
            return;
        }
        state.runner = Some(self.spawn_supervisor(account, Arc::clone(session)));
    }

    /// Keeps one account's legacy session alive.
    ///
    /// Every session runs its own heartbeat task and its own read loop. When a
    /// session ends, the heartbeat task is stopped before anything else, so it
    /// can never write on a replacement connection with the old cadence.
    ///
    /// The reconnect budget is **per outage**: it is reset when the session
    /// that just ended had received at least one heartbeat acknowledgement,
    /// which is the protocol's own evidence that the server accepts and
    /// maintains connections. A server that accepts and immediately drops
    /// connections never acknowledges one, so the budget still bounds that
    /// loop, and when it is spent the account honestly reports disconnected.
    pub(super) async fn supervise(
        self: Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
        mut cancel: watch::Receiver<bool>,
    ) {
        let slot = self.slot(&account).await;
        let mut current = session;
        let mut attempt = 0_usize;
        // Parsed chats the last session could not admit; handed to the next one.
        let mut carry: Vec<InboundDeliveryJob> = Vec::new();
        let mut cancelled: bool;
        loop {
            let heartbeat = self.spawn_heartbeat(current.clone());
            // One offline pull per ready session, and therefore one per
            // reconnect too: the queue is drained against the same 8000
            // session that carries live chat frames.
            let pull = self.spawn_offline_pull(current.clone(), account.clone());
            // The auth-record request rides the readable session and is a
            // debug-only, best-effort step: its reply is never required for
            // the session to stay usable.
            self.spawn_auth_record_fetch(current.clone());
            // The delivery actor is keyed by the connection's own generation,
            // never by a fresh read of the mutable slot. The read loop follows
            // the connection when a rebind adopts it into a newer generation,
            // and a disconnect or rebind that does not adopt it leaves the
            // generation behind the slot's, so its admissions fail.
            let outcome = self
                .read_loop(&current, &account, &mut cancel, std::mem::take(&mut carry))
                .await;
            carry = outcome.carry;
            cancelled = outcome.cancelled;
            // A same-binding replacement stops this task under a deadline and
            // may abort it. Preserve the recovered frames in the generation's
            // actor *now*, before heartbeat/pull shutdown, the writer lock or
            // any other cleanup can block past that deadline. The check inside
            // `stash_carry` drops them instead when the generation was retired.
            let recovered = std::mem::take(&mut carry);
            self.stash_carry(&account, current.binding_generation(), recovered)
                .await;
            heartbeat.stop(Duration::from_secs(2)).await;
            pull.stop(Duration::from_secs(2)).await;
            current.mark_dead();
            // Close the damaged connection before reconnecting instead of
            // waiting for the last owner of the session to drop it. A write
            // cancelled midway left a partial frame on the wire; shutting the
            // write direction down makes the peer discard the connection
            // before the replacement. Every writer observes the death signal
            // and drops its write future, so this wait cannot outlive a
            // blocked network write or leave the old socket alive.
            current.writer.lock().await.close();
            // Every pending send is woken: its reply will never arrive.
            let pending = std::mem::take(&mut *current.pending_replies.lock().await);
            for entry in pending {
                // Dropping the sender closes the channel: the sender reads it
                // as a lost connection.
                drop(entry.sender);
            }
            {
                // The slot must not keep pointing at the dead session.
                let mut state = slot.state.lock().await;
                if state
                    .session
                    .as_ref()
                    .is_some_and(|session| Arc::ptr_eq(session, &current))
                {
                    state.session = None;
                }
            }
            if cancelled {
                break;
            }
            // A session that completed at least one heartbeat exchange proved
            // the server maintains connections; the outage that ended it was
            // not a tight accept-and-drop loop, so the budget starts over.
            if current.heartbeat_acks.load(Ordering::Relaxed) > 0 {
                attempt = 0;
            }
            attempt += 1;
            if attempt > self.limits.max_reconnect_attempts {
                warn!(
                    account = %account,
                    attempts = attempt,
                    "legacy receive loop stopped: the reconnect budget is spent"
                );
                break;
            }
            let backoff = self
                .limits
                .reconnect_backoff
                .saturating_mul(u32::try_from(attempt).unwrap_or(u32::MAX));
            if Self::wait_for(&mut cancel, backoff).await {
                break;
            }
            // The connect slot is taken cancellation-aware: a replacement
            // session stops this supervisor while it holds that slot, so
            // waiting for it uninterruptibly would make the stop time out and
            // end in an abort.
            let _connect = tokio::select! {
                biased;
                _ = cancel.changed() => break,
                guard = slot.connect.lock() => guard,
            };
            match self.session_for(&account, &slot, false, None).await {
                Ok(session) => current = session,
                Err(SessionFailure::Unavailable) => {
                    warn!(
                        account = %account,
                        "legacy receive loop stopped: the account is no longer bound"
                    );
                    break;
                }
                Err(outcome) => {
                    warn!(
                        account = %account,
                        outcome = ?outcome,
                        "legacy receive loop could not re-establish the session"
                    );
                }
            }
        }
    }

    /// Waits for the given duration.
    ///
    /// Returns `true` when the wait was cut short by the cancellation signal.
    async fn wait_for(cancel: &mut watch::Receiver<bool>, duration: Duration) -> bool {
        tokio::select! {
            biased;
            changed = cancel.changed() => changed.is_err() || *cancel.borrow(),
            _ = tokio::time::sleep(duration) => false,
        }
    }
}
