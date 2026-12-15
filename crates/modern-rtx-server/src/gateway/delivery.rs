use super::{
    AccountDeliveryActor, AdmissionPush, AdmitOutcome, Arc, AtomicBool, DeliveryAdmission,
    Duration, FramedReader, INBOUND_CHAT_COMMAND, InboundDeliveryJob, Inner, LiveAttachmentBacklog,
    LiveSession, MAX_PENDING_INBOUND_DELIVERIES, Ordering, ReadAdmission, VecDeque, decode,
    stop_live_attachment_pump, watch,
};

impl Inner {
    /// Preserves parsed-but-unadmitted chats for a same-binding replacement.
    ///
    /// The handoff is generation-scoped: it only lives in the current actor's
    /// queue, so it is cancelled and joined with that actor and can never be
    /// delivered into a newer binding. Retirement is decided by the slot
    /// generation, not by why the supervisor stopped: an unbind or rebind has
    /// already bumped it, so the frames are dropped with their keys instead of
    /// being handed to an actor that is about to be retired.
    pub(super) async fn stash_carry(
        &self,
        account: &str,
        generation: u64,
        carry: Vec<InboundDeliveryJob>,
    ) {
        if carry.is_empty() {
            return;
        }
        let slot = self.slot(account).await;
        let current = slot.state.lock().await.generation;
        let admission = if current == generation {
            self.inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(account)
                .filter(|actor| actor.admission.generation == generation)
                .map(|actor| actor.admission.clone())
        } else {
            None
        };
        match admission {
            Some(admission) => admission.stash_carry(carry),
            None => {
                tracing::warn!(
                    account = %account,
                    frames = carry.len(),
                    "legacy receive carry retired with its binding generation"
                );
            }
        }
    }

    /// Admits one parsed chat frame, waiting for queue room instead of dropping.
    pub(super) async fn admit_delivery(
        admission: &DeliveryAdmission,
        job: InboundDeliveryJob,
        cancel: &mut watch::Receiver<bool>,
        death: &mut watch::Receiver<bool>,
        session: &LiveSession,
    ) -> AdmitOutcome {
        let generation = job.generation;
        let mut job = job;
        loop {
            match admission.try_push(job) {
                AdmissionPush::Pushed => return AdmitOutcome::Admitted,
                AdmissionPush::Rejected(job) => return AdmitOutcome::Retired(job),
                AdmissionPush::Full(returned) => job = *returned,
            }
            if *cancel.borrow() {
                return AdmitOutcome::Cancelled(Box::new(job));
            }
            if *death.borrow() {
                return AdmitOutcome::Dead(Box::new(job));
            }
            tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return AdmitOutcome::Cancelled(Box::new(job));
                    }
                }
                changed = death.changed() => {
                    if changed.is_err() || *death.borrow() {
                        return AdmitOutcome::Dead(Box::new(job));
                    }
                }
                _ = session.relabeled() => {
                    if session.binding_generation() != generation {
                        return AdmitOutcome::Relabeled(Box::new(job));
                    }
                }
                _ = admission.wait_for_room() => {}
            }
        }
    }

    /// Drains frames the transport already parsed from a coalesced read.
    ///
    /// Called when the session stops reading early. Parsed chat frames are
    /// appended to `carry` in read order; control frames are still handled.
    pub(super) async fn drain_buffered(
        &self,
        reader: &mut FramedReader,
        session: &Arc<LiveSession>,
        account: &str,
        generation: u64,
        carry: &mut Vec<InboundDeliveryJob>,
    ) {
        while let Some(bytes) = reader.try_recv_frame() {
            let Ok(frame) = decode(&bytes, self.limits.max_frame_total as u16) else {
                continue;
            };
            let command = frame.header.type_word;
            self.tee_to_probe(account, &bytes);
            self.tee_to_offline(account, &bytes);
            if command == INBOUND_CHAT_COMMAND {
                if let Some(job) = self.parse_inbound_chat(session, account, generation, &bytes) {
                    carry.push(job);
                }
            } else {
                self.handle_control(session, &bytes, command).await;
            }
        }
    }

    /// Returns the account's delivery admission for one binding generation.
    ///
    /// A reconnect of the same binding reuses the actor, so its queued
    /// deliveries are kept. A disconnect or rebind bumps the generation: the old
    /// actor is stopped and joined, dropping any queued frame (and its transfer
    /// keys) before a new one is created.
    pub(super) async fn delivery_admission(
        self: &Arc<Self>,
        account: &str,
        generation: u64,
    ) -> Option<DeliveryAdmission> {
        // Lock order, used everywhere and never reversed:
        //   slot.state -> inbound_deliveries -> admission queue/carry.
        //
        // The slot lock is held across the generation check *and* the actor
        // insertion, so retirement (which takes the same slot lock first in
        // `remove_inbound_delivery`) cannot slip between them. Without that, a
        // disconnect that bumped the generation and removed the actor could
        // finish before a paused reader installed its now-retired actor again.
        let slot = self.slot(account).await;
        let state = slot.state.lock().await;
        if generation < state.generation {
            // The caller's generation was retired; it must fail, not obtain or
            // create an actor. This also covers the window where the old actor
            // was removed and no newer one exists yet.
            return None;
        }
        {
            let map = self
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match map.get(account) {
                // The same generation reuses the actor, keeping its queue.
                Some(actor) if actor.admission.generation == generation => {
                    return Some(actor.admission.clone());
                }
                // A newer actor already won the race: never hand it out.
                Some(actor) if actor.admission.generation > generation => return None,
                _ => {}
            }
        }

        let queue = Arc::new(std::sync::Mutex::new(VecDeque::<InboundDeliveryJob>::new()));
        let admission = DeliveryAdmission {
            account: account.to_string(),
            generation,
            retired: Arc::new(AtomicBool::new(false)),
            queue,
            carry: Arc::new(std::sync::Mutex::new(VecDeque::<InboundDeliveryJob>::new())),
            work: Arc::new(tokio::sync::Notify::new()),
            room: Arc::new(tokio::sync::Notify::new()),
            carry_drained: Arc::new(tokio::sync::Notify::new()),
        };
        let (cancel, cancel_rx) = watch::channel(false);
        let gateway = Arc::downgrade(self);
        let join = tokio::spawn(run_delivery_actor(gateway, admission.clone(), cancel_rx));
        let actor = AccountDeliveryActor {
            admission: admission.clone(),
            cancel,
            join,
        };

        // Still under the slot lock: no retirement and no concurrent admission
        // for this account can interleave here. Any occupant is an older
        // generation and is replaced; its actor is stopped after the locks are
        // dropped.
        let replaced = {
            let mut map = self
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match map.get(account) {
                Some(existing) if existing.admission.generation == generation => {
                    // Defensive: a same-generation actor appeared. Keep it.
                    let existing = existing.admission.clone();
                    drop(map);
                    let _ = actor.cancel.send(true);
                    return Some(existing);
                }
                Some(existing) if existing.admission.generation > generation => {
                    // Defensive: refuse to clobber a newer actor.
                    drop(map);
                    let _ = actor.cancel.send(true);
                    return None;
                }
                _ => map.insert(account.to_string(), actor),
            }
        };
        drop(state);
        // Stop the replaced actor outside the slot and map locks: its worker
        // takes neither, but joining can wait for a bounded sink call.
        if let Some(old) = replaced {
            old.stop(Duration::from_secs(2)).await;
        }
        Some(admission)
    }

    /// Resolves one read loop's admission, distinguishing adoption from
    /// retirement.
    ///
    /// The connection's generation is read before the actor request. If the
    /// request fails because a coordinated rebind adopted this same connection
    /// in the meantime, the loop must restart on the new generation; only an
    /// unchanged generation means true retirement.
    pub(super) async fn read_admission(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        generation: u64,
    ) -> ReadAdmission {
        match self.delivery_admission(account, generation).await {
            Some(admission) => ReadAdmission::Ready(admission),
            None if session.binding_generation() != generation => ReadAdmission::Relabeled,
            None => ReadAdmission::Retired,
        }
    }

    /// Test convenience: an admission for a generation the slot still serves.
    #[cfg(test)]
    pub(super) async fn test_delivery_admission(
        self: &Arc<Self>,
        account: &str,
        generation: u64,
    ) -> DeliveryAdmission {
        self.delivery_admission(account, generation)
            .await
            .expect("test delivery admission")
    }

    /// Retires only the actor and deferred images of one generation.
    ///
    /// An unbind or rebind bumps the slot generation; a late cleanup of the
    /// retiring generation must not touch an actor or backlog that a newer
    /// generation already installed. Only a matching actor is stopped, and only
    /// items tagged with that generation are dropped.
    pub(super) async fn remove_inbound_delivery(&self, account: &str, generation: u64) {
        let slot = self.slot(account).await;
        let actor = {
            // Lock order: slot.state -> inbound_deliveries. Taking the slot
            // lock here pairs with `delivery_admission`: a paused reader either
            // observes the bumped generation before installing anything, or its
            // actor is installed before this removal and is removed here.
            let _state = slot.state.lock().await;
            let mut map = self
                .inbound_deliveries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if map
                .get(account)
                .is_some_and(|actor| actor.admission.generation == generation)
            {
                map.remove(account)
            } else {
                None
            }
        };
        let backlog = {
            let mut map = self
                .live_attachments
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match map.get_mut(account) {
                Some(backlog) => {
                    let before = backlog.items.len();
                    backlog.items.retain(|item| item.generation != generation);
                    if backlog.items.len() != before {
                        backlog.bytes = backlog
                            .items
                            .iter()
                            .map(|item| item.declared_bytes)
                            .fold(0_usize, usize::saturating_add);
                    }
                    if backlog.items.is_empty() {
                        map.remove(account)
                    } else {
                        None
                    }
                }
                None => None,
            }
        };
        self.finish_removal(actor, backlog).await;
    }

    async fn finish_removal(
        &self,
        actor: Option<AccountDeliveryActor>,
        backlog: Option<LiveAttachmentBacklog>,
    ) {
        if let Some(actor) = actor {
            actor.stop(Duration::from_secs(2)).await;
        }
        if let Some(backlog) = backlog {
            stop_live_attachment_pump(backlog).await;
        }
    }
}

impl AccountDeliveryActor {
    /// Signals the worker to stop and waits for it, aborting on timeout.
    ///
    /// A stalled sink is exactly the case this must handle: the worker may be
    /// parked in `deliver_inbound` with a transfer key in hand, so the wait is
    /// bounded and the task is aborted rather than detached.
    pub(super) async fn stop(self, timeout: Duration) {
        let admission = self.admission.clone();
        // Wake a reader parked on this generation before waiting for the
        // worker to exit, so it can move to an adopted generation promptly.
        admission.retire();
        let _ = self.cancel.send(true);
        let mut join = self.join;
        if tokio::time::timeout(timeout, &mut join).await.is_err() {
            join.abort();
            let _ = join.await;
        }
        // The worker is gone; drop any frame it did not take and any handed-off
        // frame. This releases the pending counter and, with it, the transfer
        // keys of every frame that was accepted but never delivered, so a
        // retired generation cannot leak them into a newer binding.
        admission
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        admission
            .carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        admission.retire();
    }
}

impl DeliveryAdmission {
    /// Whether this actor may ever hold `job`.
    pub(super) fn accepts(&self, job: &InboundDeliveryJob) -> bool {
        job.account == self.account && job.generation == self.generation
    }

    /// Marks this generation retired and wakes any blocked reader.
    pub(super) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        // Wake a reader parked on a full queue and one waiting for the carry.
        self.room.notify_one();
        self.carry_drained.notify_one();
    }

    pub(super) fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    /// Pushes a job when the queue has room, otherwise returns it unchanged.
    ///
    /// The queue/job invariant is enforced here as well as at the worker and
    /// handoff boundaries: a stale reader can never place its frame in a newer
    /// generation's queue, and a retired generation accepts nothing.
    pub(super) fn try_push(&self, job: InboundDeliveryJob) -> AdmissionPush {
        if self.is_retired() {
            return AdmissionPush::Rejected(Box::new(job));
        }
        if !self.accepts(&job) {
            return AdmissionPush::Rejected(Box::new(job));
        }
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if queue.len() >= MAX_PENDING_INBOUND_DELIVERIES {
            return AdmissionPush::Full(Box::new(job));
        }
        queue.push_back(job);
        drop(queue);
        self.work.notify_one();
        AdmissionPush::Pushed
    }

    /// Waits until the queue may have room.
    ///
    /// `Notify` stores one permit, so a room release that races the wait is not
    /// lost: the caller always re-tries `try_push` after this resolves.
    async fn wait_for_room(&self) {
        self.room.notified().await;
    }

    /// Signals one freed queue slot to a blocked reader.
    fn release_room(&self) {
        self.room.notify_one();
    }

    /// Preserves frames read by a supervisor that is stopping.
    ///
    /// The worker delivers them after the queue, and the next reader of this
    /// generation waits for them to drain before reading, so nothing read is
    /// dropped and order is kept. The bound is structural: one supervisor can
    /// only hand off the frames it read but did not admit (at most the
    /// transport's buffered burst plus the one being admitted).
    pub(super) fn stash_carry(&self, carry: Vec<InboundDeliveryJob>) {
        if carry.is_empty() {
            return;
        }
        let mut kept = Vec::with_capacity(carry.len());
        let mut rejected = 0_usize;
        for job in carry {
            if self.accepts(&job) {
                kept.push(job);
            } else {
                rejected += 1;
            }
        }
        if rejected > 0 {
            tracing::warn!(
                account = %self.account,
                generation = self.generation,
                frames = rejected,
                "legacy receive carry rejected at the actor boundary: another generation"
            );
        }
        if kept.is_empty() {
            return;
        }
        self.carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend(kept);
        self.work.notify_one();
    }

    /// Takes the oldest handed-off frame.
    ///
    /// The worker calls this only while the bounded queue is empty, so a
    /// queued frame always precedes a handed-off one.
    fn take_handoff(&self) -> Option<InboundDeliveryJob> {
        let mut carry = self
            .carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let job = carry.pop_front();
        let drained = carry.is_empty();
        drop(carry);
        if drained && job.is_some() {
            self.carry_drained.notify_one();
        }
        job
    }

    pub(super) async fn wait_carry_drained(&self) {
        self.carry_drained.notified().await;
    }

    pub(super) fn carry_is_empty(&self) -> bool {
        self.carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
    }

    #[cfg(test)]
    pub(super) fn depth(&self) -> usize {
        self.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    #[cfg(test)]
    pub(super) fn carry_len(&self) -> usize {
        self.carry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Test convenience: pushes when there is room and the job matches.
    #[cfg(test)]
    pub(super) fn accept(&self, job: InboundDeliveryJob) -> bool {
        matches!(self.try_push(job), AdmissionPush::Pushed)
    }
}

/// Delivers one account's queued frames until it is cancelled.
///
/// The worker holds only a weak gateway reference while it waits on the sink, so
/// a stalled sink cannot keep the gateway (or shutdown) alive. Its queue is the
/// same one the receiver admits into; on cancellation the remaining jobs (and
/// their transfer keys) are dropped.
///
/// The sink call is raced against the cancel signal: when the actor is stopped
/// (unbind, rebind, gateway drop) a stalled delivery is cancelled instead of
/// being left to finish after the account is gone. A *session* death is not an
/// actor cancellation, so a delivery that a dying session already started still
/// finishes and is announced on the surviving worker.
async fn run_delivery_actor(
    gateway: std::sync::Weak<Inner>,
    admission: DeliveryAdmission,
    mut cancel: watch::Receiver<bool>,
) {
    loop {
        if *cancel.borrow() {
            break;
        }
        let queued = admission
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front();
        // Queue frames were read before any handed-off carry, so they are
        // delivered first. The carry only moves while the queue is empty, and
        // a reader never adds a queue frame while the carry is non-empty.
        let (job, from_queue) = match queued {
            Some(job) => (Some(job), true),
            None => (admission.take_handoff(), false),
        };
        let Some(job) = (match job {
            Some(job) => Some(job),
            None => tokio::select! {
                biased;
                changed = cancel.changed() => {
                    let _ = changed;
                    None
                }
                _ = admission.work.notified() => continue,
            },
        }) else {
            break;
        };
        if from_queue {
            // A slot just freed: wake a reader that is applying backpressure.
            admission.release_room();
        }
        // Worker-boundary invariant: even if a stale frame reached a queue or
        // the handoff slot through a bug, it is never delivered by an actor of
        // another generation (and its transfer keys are dropped here).
        if !admission.accepts(&job) {
            tracing::warn!(
                account = %admission.account,
                generation = admission.generation,
                job_generation = job.generation,
                "legacy delivery dropped at the worker boundary: another generation"
            );
            continue;
        }
        let sink = Arc::clone(&job.sink);
        let pending_attachments = job.pending_attachments;
        let generation = job.generation;
        let host = job.host;
        let job_account = job.account;
        let stored = tokio::select! {
            biased;
            changed = cancel.changed() => {
                let _ = changed;
                None
            }
            stored = job.sink.deliver_inbound(job.message) => Some(stored),
        };
        let Some(stored) = stored else {
            break;
        };
        if let Some(message_id) = stored
            && !pending_attachments.is_empty()
        {
            let Some(gateway) = gateway.upgrade() else {
                break;
            };
            gateway.defer_live_attachments(
                &job_account,
                generation,
                &host,
                &message_id,
                pending_attachments,
                sink,
            );
        }
    }
}
