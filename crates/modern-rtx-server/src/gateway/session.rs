use super::{
    AccountSlot, Arc, ConnectFailure, Duration, FramedReader, GatewayOutcome, Inner, LegacyBinding,
    LegacyConfig, LiveSession, Mutex, Ordering, ReceiveGate, SessionFailure, SessionGate,
    SlotState, warn, watch,
};

impl LiveSession {
    /// Whether the session is still usable.
    ///
    /// A session is dead once its receive loop ended or a write failed; the
    /// next send establishes a new one.
    pub(super) fn is_alive(&self) -> bool {
        !self.dead.load(Ordering::Acquire)
    }

    /// Marks the session as unusable.
    ///
    /// The death signal is published before the image cancellation so the
    /// receive loop stops waiting on the socket immediately, even when the
    /// death came from a write task rather than from a failed read.
    pub(super) fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
        self.death.send_replace(true);
        self.cancel_attachments();
    }

    /// Subscribes to the session's death signal.
    pub(super) fn death_watch(&self) -> watch::Receiver<bool> {
        self.death.subscribe()
    }

    /// Abandons every queued or running image transfer of this session.
    ///
    /// The queue's per-transfer keys are dropped with their entries.
    fn cancel_attachments(&self) {
        // `send_replace` updates the value even when no task subscribed yet.
        self.image_cancel.send_replace(true);
        let mut queue = self
            .attachment_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        queue.clear();
        // Disarm any watchdog under the same lock enqueue/arm use.
        self.image_expiry.store(0, Ordering::Release);
    }

    /// Whether this session's image transfers were cancelled.
    pub(super) fn attachments_cancelled(&self) -> bool {
        *self.image_cancel.borrow()
    }

    /// Whether this session was opened for the given binding.
    ///
    /// A binding can be replaced while a session is alive; the old connection
    /// then points at the old server and must not carry a message. The
    /// comparison is against the **binding**, not against the values the
    /// session was built from, so it can actually fail.
    pub(super) fn matches(&self, config: &LegacyConfig) -> bool {
        self.host == config.rtx_host
            && self.port == config.rtx_port
            && self.account == config.rtx_account
    }

    /// The binding generation this connection currently serves.
    pub(super) fn binding_generation(&self) -> u64 {
        self.binding_generation.load(Ordering::Acquire)
    }

    /// Advances this connection to a newer generation after a rebind adopted
    /// it.
    ///
    /// Only a rebind that verified this session already serves the stored
    /// binding may call this. The store is release-ordered before the notify so
    /// the receiver observes the new generation when it wakes.
    pub(super) fn adopt_generation(&self, generation: u64) {
        self.binding_generation.store(generation, Ordering::Release);
        // Wake a receiver already parked on the frame read, and leave a permit
        // for one that is between select iterations.
        self.relabel.notify_waiters();
        self.relabel.notify_one();
    }

    /// Waits until this connection is adopted into a newer generation.
    pub(super) async fn relabeled(&self) {
        self.relabel.notified().await;
    }

    /// Whether this session was established for exactly this binding.
    ///
    /// The comparison includes the credential digests, so a credential-only
    /// rebind on the same host, port and account is not mistaken for the same
    /// binding.
    pub(super) fn serves(&self, config: &LegacyConfig, binding: &LegacyBinding) -> bool {
        self.matches(config) && self.binding == *binding
    }

    /// Hands the read half to the receive loop.
    pub(super) async fn take_reader(&self) -> Option<FramedReader> {
        self.reader.lock().await.take()
    }
}

impl Inner {
    /// The stored configuration with this process's runtime endpoint applied.
    ///
    /// The RTX account stays what the store holds; the address always comes
    /// from the runtime endpoint. A stale row, a row written by an older server
    /// or a row any client influenced can therefore never move a connection,
    /// a reconnect or a session match to another server.
    pub(super) fn effective_config(&self, stored: LegacyConfig) -> LegacyConfig {
        LegacyConfig {
            rtx_host: self.endpoint.host().to_string(),
            rtx_port: self.endpoint.port(),
            rtx_account: stored.rtx_account,
        }
    }

    /// Returns the account's slot, creating it if this is the first use.
    pub(super) async fn slot(&self, user_id: &str) -> Arc<AccountSlot> {
        let mut slots = self.slots.lock().await;
        slots
            .entry(user_id.to_string())
            .or_insert_with(|| {
                Arc::new(AccountSlot {
                    connect: Mutex::new(()),
                    state: Mutex::new(SlotState {
                        session: None,
                        runner: None,
                        generation: 0,
                    }),
                })
            })
            .clone()
    }

    /// Returns the accounts that currently hold a live legacy session.
    ///
    /// The slots are collected under the slots lock and the lock is released
    /// before any slot's state lock is taken: the supervisor takes a state lock
    /// and then the slots lock, so the reverse order here could deadlock.
    pub(super) async fn live_session_accounts(&self) -> Vec<String> {
        let slots: Vec<(String, Arc<AccountSlot>)> = {
            let guard = self.slots.lock().await;
            guard
                .iter()
                .map(|(user_id, slot)| (user_id.clone(), slot.clone()))
                .collect()
        };
        let mut accounts = Vec::new();
        for (user_id, slot) in slots {
            let alive = slot
                .state
                .lock()
                .await
                .session
                .as_ref()
                .is_some_and(|session| session.is_alive());
            if alive {
                accounts.push(user_id);
            }
        }
        accounts
    }

    /// Returns the account's live session, if it holds one.    ///
    /// The session must be alive and must serve the account's **current**
    /// binding: a session of a replaced binding is never used. No session is
    /// created here — the probe rides an existing session, it never logs in.
    pub(super) async fn live_session(&self, user_id: &str) -> Option<Arc<LiveSession>> {
        let slot = self.slot(user_id).await;
        let session = slot.state.lock().await.session.clone()?;
        if !session.is_alive() {
            return None;
        }
        let config = match self.store.legacy_config(user_id).await {
            Ok(Some(config)) => self.effective_config(config),
            _ => return None,
        };
        session.matches(&config).then_some(session)
    }

    /// Ensures a live session and a running receive loop exist for `user_id`.
    ///
    /// The connection attempt is serialised by the slot's `connect` lock, so
    /// two concurrent callers open one socket between them. The `state` lock
    /// is **not** held across the network work: a status read or a teardown
    /// never waits for a handshake.
    ///
    /// A session that is dead, or that belongs to a replaced binding, is
    /// replaced. Restricted to a receive-start the coordinator may have
    /// invalidated in the meantime.
    pub(super) async fn ensure_session_gated(
        self: &Arc<Self>,
        user_id: &str,
        gate: &ReceiveGate,
    ) -> Result<Arc<LiveSession>, GatewayOutcome> {
        let slot = self.slot(user_id).await;
        let _connect = slot.connect.lock().await;
        self.session_for(user_id, &slot, true, Some(gate.session()))
            .await
            .map_err(SessionFailure::outcome)
    }

    /// Like [`Self::ensure_session_gated`], restricted to a send authorization
    /// the coordinator may have invalidated in the meantime.
    pub(super) async fn ensure_session_for_send(
        self: &Arc<Self>,
        user_id: &str,
        gate: &SessionGate,
    ) -> Result<Arc<LiveSession>, GatewayOutcome> {
        let slot = self.slot(user_id).await;
        let _connect = slot.connect.lock().await;
        self.session_for(user_id, &slot, true, Some(gate))
            .await
            .map_err(SessionFailure::outcome)
    }

    /// Returns the account's live session, establishing one if needed.
    ///
    /// `install_supervisor` is false when the supervisor itself asks for a
    /// session: it must not replace the supervisor task that is calling it.
    /// The caller must hold the slot's `connect` lock.
    pub(super) async fn session_for(
        self: &Arc<Self>,
        user_id: &str,
        slot: &Arc<AccountSlot>,
        install_supervisor: bool,
        gate: Option<&SessionGate>,
    ) -> Result<Arc<LiveSession>, SessionFailure> {
        // A superseded authorization must not reuse or install a session.
        if gate.is_some_and(|gate| !gate.is_current()) {
            return Err(SessionFailure::Unreachable);
        }
        // One consistent snapshot: a config from one bind must never be paired
        // with a credential binding from another. The address comes from the
        // runtime endpoint, never from the stored row.
        let (config, binding) = match self.store.legacy_binding_and_config(user_id).await {
            Ok(Some((config, Some(binding)))) => (self.effective_config(config), binding),
            Ok(_) => return Err(SessionFailure::Unavailable),
            Err(error) => {
                warn!(%error, "legacy gateway could not read the account binding");
                return Err(SessionFailure::Unavailable);
            }
        };

        // A live session for the **current** binding is reused. The check is
        // against the binding, so a replaced binding never reuses the old
        // connection.
        {
            let state = slot.state.lock().await;
            if let Some(session) = state.session.as_ref()
                && session.is_alive()
                && session.serves(&config, &binding)
                && session.binding_generation() == state.generation
            {
                return Ok(session.clone());
            }
        }

        let generation = slot.state.lock().await.generation;
        let addresses = match self.resolve(&config.rtx_host, config.rtx_port).await {
            Ok(addresses) => addresses,
            Err(failure) => {
                warn!(
                    account = %user_id,
                    failure = %failure,
                    "legacy gateway could not resolve the configured server"
                );
                return Err(SessionFailure::Unreachable);
            }
        };

        let session = match tokio::time::timeout(
            self.limits.handshake_timeout,
            self.establish(&addresses, &config, &binding, generation),
        )
        .await
        {
            Ok(Ok(session)) => Arc::new(session),
            Ok(Err(failure)) => {
                warn!(
                    account = %user_id,
                    failure = %failure,
                    "legacy gateway session is unreachable"
                );
                return Err(match failure {
                    ConnectFailure::LoginRefused => SessionFailure::Rejected,
                    ConnectFailure::Transport(_)
                    | ConnectFailure::Closed
                    | ConnectFailure::Handshake(_)
                    | ConnectFailure::NoAddress => SessionFailure::Unreachable,
                });
            }
            Err(_elapsed) => {
                warn!(
                    account = %user_id,
                    "legacy gateway handshake deadline expired"
                );
                return Err(SessionFailure::Unreachable);
            }
        };

        // The binding may have been replaced while the handshake ran: the
        // session then points at the old server and is discarded.
        let (current_config, current_binding) =
            match self.store.legacy_binding_and_config(user_id).await {
                Ok(Some((config, Some(binding)))) => (self.effective_config(config), binding),
                _ => return Err(SessionFailure::Unavailable),
            };
        if !session.serves(&current_config, &current_binding) {
            warn!(
                account = %user_id,
                "legacy gateway discarded a session whose binding was replaced"
            );
            return Err(SessionFailure::Unreachable);
        }

        let mut state = slot.state.lock().await;
        // A quiesce or unbind invalidates the gate before it takes this lock.
        // Checking here, under the same lock as the install, means the session
        // is either torn down by that teardown or never installed at all.
        if gate.is_some_and(|gate| !gate.is_current()) {
            return Err(SessionFailure::Unreachable);
        }
        if state.generation != generation {
            // The account was unbound or rebound while the handshake ran.
            return Err(SessionFailure::Unreachable);
        }
        // A replacement session gets a supervisor of its own. The old runner
        // is taken out here, not merely tested: it may still be alive and
        // reading the socket of the **old** session, and leaving it in place
        // would leave the new connection with nobody reading it.
        let stale_runner = if install_supervisor {
            state.runner.take()
        } else {
            None
        };
        let replaced = state.session.replace(session.clone());
        drop(state);

        if let Some(old) = replaced
            && !Arc::ptr_eq(&old, &session)
        {
            // A replaced session must not keep an image transfer alive with
            // its old token, connection or transfer keys.
            old.mark_dead();
        }

        // The stop happens outside the state lock: the loop takes that lock
        // on its way out, so stopping it under the lock could deadlock.
        if let Some(runner) = stale_runner {
            runner.stop(Duration::from_secs(2)).await;
        }

        if install_supervisor {
            let mut state = slot.state.lock().await;
            let installed = state
                .session
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &session));
            if state.generation != generation {
                // A rebind ran while the old runner was stopping. If it
                // adopted this very session, the connection serves the stored
                // binding: keep it and make sure it has a supervisor. Any other
                // outcome was an unbind or a non-serving rebind, so discard.
                if installed {
                    self.ensure_supervisor(user_id, &mut state, &session);
                    return Ok(session);
                }
                return Err(SessionFailure::Unreachable);
            }
            // `connect` is held, so no other connect replaced this session; a
            // teardown would have bumped the generation above.
            if installed {
                self.ensure_supervisor(user_id, &mut state, &session);
            }
        }
        Ok(session)
    }

    /// Applies a completed binding write to the account's live state.
    ///
    /// The replaced binding generation is retired even when no session exists:
    /// otherwise a stale actor (with its queued frames and transfer keys) would
    /// be reused by the next binding. A connection that already serves the
    /// stored binding — same host, port, account **and credentials** — is
    /// adopted into the new generation instead of being torn down, so the
    /// concurrent send that established it keeps its reader.
    pub(super) async fn rebind_binding(self: &Arc<Self>, account: &str) {
        // One consistent snapshot of the stored identity, never a config from
        // one bind paired with a binding from another. The address is this
        // process's runtime endpoint, never the stored row.
        let stored = self
            .store
            .legacy_binding_and_config(account)
            .await
            .ok()
            .flatten()
            .map(|(config, binding)| (self.effective_config(config), binding));
        let slot = self.slot(account).await;
        let (runner, closing, retiring) = {
            // The generation bump, the adoption decision and re-labelling all
            // happen under the slot lock, so a concurrent installation sees
            // either the old or the new generation, never a mix.
            let mut state = slot.state.lock().await;
            let retiring = state.generation;
            let new_generation = retiring.wrapping_add(1);
            let serves = match (&stored, state.session.as_ref()) {
                (Some((config, Some(binding))), Some(session)) => {
                    session.is_alive() && session.serves(config, binding)
                }
                _ => false,
            };
            state.generation = new_generation;
            if serves {
                let session = state.session.clone();
                if let Some(session) = session {
                    session.adopt_generation(new_generation);
                    // A concurrent installer may have taken the old runner and
                    // be stopping it; the adopted connection must still have a
                    // supervisor of its own.
                    self.ensure_supervisor(account, &mut state, &session);
                }
                (None, None, retiring)
            } else {
                (state.runner.take(), state.session.take(), retiring)
            }
        };
        if let Some(session) = closing {
            session.mark_dead();
        }
        // Stop the old runner outside the slot lock: its cleanup takes the lock
        // on the way out.
        if let Some(runner) = runner {
            runner.stop(Duration::from_secs(2)).await;
        }
        // Retire the replaced generation's actor and deferred images whether or
        // not a session existed.
        self.remove_inbound_delivery(account, retiring).await;
    }
}
