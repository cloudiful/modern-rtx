use super::super::{
    BodyOutcome, InboundSink, LiveSession, MAX_INLINE_IMAGE_BYTES, MAX_OFFLINE_BATCH_ATTEMPTS,
    OFFLINE_BATCH_RETRY_BACKOFF, OFFLINE_BODY_RETRY_BACKOFF, OfflineAttempt, OfflineBatch,
    OfflineBatchReport, OfflineBodyTask, OfflineExpectation, join_offline_batch, prefix8,
    resolve_host,
};
use super::announcement::announce_attachment_ready;
use super::{ImageCoordinator, MAX_ATTACHMENT_TASKS_PER_SESSION};
use modern_rtx_legacy_protocol::attachment_transfer::AttachmentTransferMetadata;
use modern_rtx_legacy_transport::TransportConfig;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{oneshot, watch};

/// Waits one retry backoff, returning `true` when the batch was cancelled.
///
/// A pull that gave up must not be delayed by a batch that is about to retry,
/// and the retry must not start after cancellation.
async fn backoff_or_cancel(cancel: &mut watch::Receiver<bool>, backoff: Duration) -> bool {
    if *cancel.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        _ = cancel.changed() => true,
        _ = tokio::time::sleep(backoff) => false,
    }
}

impl ImageCoordinator {
    /// Retrieves the 8015 index and file, joins each record to its index entry
    /// by `(MsgID, CreateTime)` (never by `MsgID` alone), then fetches every
    /// matched image over 8003 and waits for each body to reach the store.
    ///
    /// The bodies run inside this task, never as detached tasks, so cancelling
    /// the batch (or this future being dropped) closes their sockets and
    /// releases their slots instead of leaving a late store behind.
    ///
    /// # Bounded retry policy
    ///
    /// One batch is attempted at most [`MAX_OFFLINE_BATCH_ATTEMPTS`] times.
    /// A download failure retries the whole download after
    /// [`OFFLINE_BATCH_RETRY_BACKOFF`]; a body that did not persist retries only
    /// **its own** expectation after [`OFFLINE_BODY_RETRY_BACKOFF`], so a
    /// success is never fetched twice and a timed-out body is dropped (and its
    /// socket closed) before the retry starts. An ambiguous or absent index entry
    /// is a permanent refusal: it is counted, never retried, and never guessed.
    /// Exhausting the attempts reports [`OfflineBatchReport::Failed`] and
    /// increments the session's failure counter, so a pull never mistakes
    /// admission for success.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fetch_offline(
        self: &Arc<Self>,
        session: Arc<LiveSession>,
        account: String,
        sink: Arc<dyn InboundSink>,
        expectations: Vec<OfflineExpectation>,
        host: &str,
        token: Vec<u8>,
        token_kcs: [u8; 16],
        completion: Option<oneshot::Sender<OfflineBatchReport>>,
        batch: Arc<OfflineBatch>,
    ) {
        let mut cancel = batch.receiver();
        let mut attempt = 0_u32;
        let mut pending = expectations;
        let mut refused = 0_usize;
        let report = loop {
            let stored = batch.stored.load(Ordering::Acquire);
            if *cancel.borrow() || session.attachments_cancelled() {
                break OfflineBatchReport::Failed { stored };
            }
            let mut once_cancel = cancel.clone();
            let outcome = tokio::select! {
                biased;
                _ = cancel.changed() => None,
                outcome = self.fetch_offline_once(
                    &session,
                    &account,
                    &sink,
                    &pending,
                    host,
                    &token,
                    token_kcs,
                    &mut once_cancel,
                    &batch.stored,
                ) => Some(outcome),
            };
            let Some(outcome) = outcome else {
                break OfflineBatchReport::Failed {
                    stored: batch.stored.load(Ordering::Acquire),
                };
            };
            match outcome {
                OfflineAttempt::Done {
                    refused: refused_now,
                    failed,
                } => {
                    refused += refused_now;
                    let stored = batch.stored.load(Ordering::Acquire);
                    if failed.is_empty() {
                        break OfflineBatchReport::Done { refused, stored };
                    }
                    if attempt + 1 >= MAX_OFFLINE_BATCH_ATTEMPTS {
                        session.offline_failures.fetch_add(1, Ordering::AcqRel);
                        tracing::warn!(
                            attempts = attempt + 1,
                            failed = failed.len(),
                            "legacy offline bodies were not persisted after the bounded retries"
                        );
                        break OfflineBatchReport::Failed { stored };
                    }
                    attempt += 1;
                    tracing::debug!(
                        attempt,
                        failed = failed.len(),
                        "legacy offline bodies did not persist; only those are retried"
                    );
                    if backoff_or_cancel(&mut cancel, OFFLINE_BODY_RETRY_BACKOFF).await {
                        break OfflineBatchReport::Failed {
                            stored: batch.stored.load(Ordering::Acquire),
                        };
                    }
                    pending = failed;
                }
                OfflineAttempt::Aborted => {
                    break OfflineBatchReport::Failed {
                        stored: batch.stored.load(Ordering::Acquire),
                    };
                }
                OfflineAttempt::Transient if attempt + 1 < MAX_OFFLINE_BATCH_ATTEMPTS => {
                    attempt += 1;
                    tracing::debug!(
                        attempt,
                        "legacy offline batch hit a transient failure; it is retried"
                    );
                    if backoff_or_cancel(&mut cancel, OFFLINE_BATCH_RETRY_BACKOFF).await {
                        break OfflineBatchReport::Failed {
                            stored: batch.stored.load(Ordering::Acquire),
                        };
                    }
                }
                OfflineAttempt::Transient => {
                    session.offline_failures.fetch_add(1, Ordering::AcqRel);
                    tracing::warn!(
                        attempts = attempt + 1,
                        "legacy offline batch failed after its bounded retries"
                    );
                    break OfflineBatchReport::Failed {
                        stored: batch.stored.load(Ordering::Acquire),
                    };
                }
            }
        };
        if let Some(completion) = completion {
            let _ = completion.send(report);
        }
    }

    /// Runs one matched body over 8003 inside the batch task.
    ///
    /// The transfer slot is released by [`ImageSlotGuard`] even when the future
    /// is dropped at a timeout, so a cancelled body cannot leak a slot. A body
    /// cancelled while fetching drops the transfer future, which closes its
    /// socket before any store or announcement can happen.
    #[allow(clippy::too_many_arguments)]
    async fn run_offline_body(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        task: &OfflineBodyTask,
        sink: &Arc<dyn InboundSink>,
        host: &str,
        token: &[u8],
        token_kcs: [u8; 16],
        mut cancel: watch::Receiver<bool>,
        stored: &AtomicUsize,
    ) -> BodyOutcome {
        let declared = task
            .transfers
            .iter()
            .map(|(_, transfer)| transfer.file_size as usize)
            .max()
            .unwrap_or(0)
            .min(MAX_INLINE_IMAGE_BYTES);
        let Some(_slot) = self
            .acquire_attachment_slot(session, declared, &mut cancel)
            .await
        else {
            return BodyOutcome::Failed;
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return BodyOutcome::Failed;
        }
        let fetch = self.fetch_live(
            account.to_string(),
            task.expectation.stored_message_id.clone(),
            Arc::clone(sink),
            task.transfers.clone(),
            host,
            token.to_vec(),
            token_kcs,
            Some(stored),
            session,
        );
        tokio::select! {
            biased;
            _ = cancel.changed() => BodyOutcome::Failed,
            stored = fetch => {
                if stored { BodyOutcome::Stored } else { BodyOutcome::Failed }
            }
        }
    }

    /// One attempt of [`Self::fetch_offline`].
    ///
    /// A download failure is `Transient` and fetches nothing, so a retry is safe.
    /// Per-slice problems are permanent refusals. Images already in the store are
    /// skipped, so a partial earlier pull keeps its progress. Bodies run here, at
    /// most [`MAX_ATTACHMENT_TASKS_PER_SESSION`] at a time, each with its **own**
    /// [`ImageCoordinator::body_timeout`] budget, so a slow chunk cannot starve a
    /// later image. The ones that did not persist are returned for a bounded
    /// retry; a timed-out body is dropped in place (closing its socket and
    /// releasing its slot and bytes) **before** the retry, so one message never
    /// has two transfers in flight.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_offline_once(
        self: &Arc<Self>,
        session: &Arc<LiveSession>,
        account: &str,
        sink: &Arc<dyn InboundSink>,
        expectations: &[OfflineExpectation],
        host: &str,
        token: &[u8],
        token_kcs: [u8; 16],
        cancel: &mut watch::Receiver<bool>,
        stored: &AtomicUsize,
    ) -> OfflineAttempt {
        let addresses = match resolve_host(host, self.offline_port, self.connect_timeout).await {
            Ok(addresses) => addresses,
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    "legacy offline image fetch could not resolve the configured server"
                );
                return OfflineAttempt::Transient;
            }
        };
        let transport = TransportConfig {
            max_frame_total: 8192,
            max_received_bytes: crate::offline_fetch::MAX_OFFLINE_FILE_BYTES + 1024 * 1024,
            max_sent_bytes: 1024 * 1024,
            max_received_frames: usize::try_from(crate::offline_fetch::MAX_OFFLINE_BLOCKS)
                .unwrap_or(usize::MAX)
                .saturating_add(16),
            max_sent_frames: usize::try_from(crate::offline_fetch::MAX_OFFLINE_BLOCKS)
                .unwrap_or(usize::MAX)
                .saturating_add(16),
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(5),
            overall_timeout: Duration::from_secs(120),
        };
        let params = crate::offline_fetch::OfflineFetchParams {
            addresses,
            token: token.to_vec(),
            token_kcs,
            challenge_x: session.opaque_dword,
            challenge_prefix: prefix8(),
            request_prefix: prefix8(),
            transport,
            limits: crate::offline_fetch::OfflineFetchLimits::default(),
        };
        let index_name = format!(
            "{account}{}",
            modern_rtx_legacy_protocol::offline_service::OFFLINE_INDEX_SUFFIX
        );
        let index = match crate::offline_fetch::fetch_offline_file_bytes(
            &params,
            modern_rtx_legacy_protocol::offline_service::OFFLINE_CATEGORY_INDEX,
            &index_name,
            modern_rtx_legacy_protocol::offline_index::MAX_OFFLINE_INDEX_BYTES,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::debug!(error = %error, "legacy offline index fetch did not complete");
                return OfflineAttempt::Transient;
            }
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return OfflineAttempt::Aborted;
        }
        let entries = match modern_rtx_legacy_protocol::offline_index::parse_offline_index(&index) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::debug!(error = %error, "legacy offline index could not be parsed");
                return OfflineAttempt::Transient;
            }
        };

        // A body that is already stored is not fetched again: a previous pull
        // may have persisted it before its report budget ran out. Skipping it
        // preserves that progress across reconnects instead of restarting the
        // whole batch, and it is bounded by the pull's record budget.
        //
        // The store write precedes the announcement, so a batch cancelled while
        // announcing leaves a persisted image whose event never reached a
        // client. Re-announcing a stored image the session has not announced yet
        // recovers that case without transferring the bytes again.
        let mut active: Vec<OfflineExpectation> = Vec::with_capacity(expectations.len());
        let mut skipped = 0_usize;
        for expectation in expectations {
            match self
                .store
                .message_image(&expectation.stored_message_id)
                .await
            {
                Ok(Some(_)) => {
                    skipped += 1;
                    if !announce_attachment_ready(
                        session,
                        sink,
                        account,
                        &expectation.stored_message_id,
                    )
                    .await
                    {
                        tracing::debug!(
                            "a stored offline image could not be re-announced; the batch retries"
                        );
                        return OfflineAttempt::Transient;
                    }
                }
                _ => active.push(expectation.clone()),
            }
        }
        if skipped > 0 {
            tracing::debug!(
                skipped,
                "legacy offline images already stored; they are skipped"
            );
        }
        if active.is_empty() {
            return OfflineAttempt::Done {
                refused: 0,
                failed: Vec::new(),
            };
        }

        // Join each port-8000 record to one index entry. The join key is the
        // thread id plus the record's own `CreateTime`; the title and the
        // receiver fields only narrow a set that is still ambiguous. A record
        // that stays ambiguous is refused: choosing would be a guess.
        let (matched, mut refused) = join_offline_batch(&entries, &active);
        if refused > 0 {
            tracing::debug!(
                refused,
                "legacy offline records could not be matched unambiguously; they are refused"
            );
        }
        if matched.is_empty() {
            tracing::debug!(
                records = entries.len(),
                "legacy offline index has no matching message id"
            );
            return OfflineAttempt::Done {
                refused,
                failed: Vec::new(),
            };
        }

        let file_name = format!(
            "{account}{}",
            modern_rtx_legacy_protocol::offline_service::OFFLINE_FILE_SUFFIX
        );
        let file = match crate::offline_fetch::fetch_offline_file_bytes(
            &params,
            modern_rtx_legacy_protocol::offline_service::OFFLINE_CATEGORY_FILE,
            &file_name,
            crate::offline_fetch::MAX_OFFLINE_FILE_BYTES,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::debug!(error = %error, "legacy offline file fetch did not complete");
                return OfflineAttempt::Transient;
            }
        };
        if *cancel.borrow() || session.attachments_cancelled() {
            return OfflineAttempt::Aborted;
        }

        let mut tasks: Vec<OfflineBodyTask> = Vec::new();
        for (expectation, entry) in matched {
            let Some(end) = entry.end().ok().and_then(|end| usize::try_from(end).ok()) else {
                tracing::debug!("legacy offline index range overflows this host");
                refused += 1;
                continue;
            };
            let start = match usize::try_from(entry.addr) {
                Ok(start) => start,
                Err(_) => {
                    refused += 1;
                    continue;
                }
            };
            let Some(slice) = file.get(start..end) else {
                tracing::debug!("legacy offline index range is outside the file");
                refused += 1;
                continue;
            };
            let inflated = match crate::offline_fetch::inflate_offline_slice(
                slice,
                crate::offline_fetch::MAX_OFFLINE_INFLATED_BYTES,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::debug!(error = %error, "legacy offline slice did not inflate");
                    refused += 1;
                    continue;
                }
            };
            let attachments = match crate::offline_fetch::offline_attachments(&inflated) {
                Ok(attachments) => attachments,
                Err(error) => {
                    tracing::debug!(error = %error, "legacy offline slice has no image element");
                    refused += 1;
                    continue;
                }
            };
            let mut transfers = Vec::new();
            for attachment in &attachments {
                if attachment.key.is_empty() {
                    continue;
                }
                match AttachmentTransferMetadata::try_from(attachment) {
                    Ok(transfer) => transfers.push((attachment.key.clone(), transfer)),
                    Err(error) => {
                        tracing::debug!(error = %error, "legacy offline image descriptor is unusable");
                    }
                }
            }
            if transfers.is_empty() {
                refused += 1;
                continue;
            }
            tasks.push(OfflineBodyTask {
                expectation: expectation.clone(),
                transfers,
            });
        }

        // Fetch the bodies at most `MAX_ATTACHMENT_TASKS_PER_SESSION` at a time.
        // Each body gets its **own** `body_timeout` budget, measured when its
        // chunk starts: a slow transfer in one chunk can never consume the budget
        // of a later image, so a batch larger than the concurrency limit still
        // makes progress. Dropping a timed-out future closes its socket and
        // releases its slot before the next chunk (or the retry) starts.
        let mut failed = Vec::new();
        let mut cursor = 0_usize;
        while cursor < tasks.len() {
            if *cancel.borrow() || session.attachments_cancelled() {
                return OfflineAttempt::Aborted;
            }
            let end = (cursor + MAX_ATTACHMENT_TASKS_PER_SESSION).min(tasks.len());
            let chunk = &tasks[cursor..end];
            let mut outcomes = Vec::with_capacity(chunk.len());
            if chunk.len() == 1 {
                let outcome = tokio::time::timeout(
                    self.body_timeout,
                    self.run_offline_body(
                        session,
                        account,
                        &chunk[0],
                        sink,
                        host,
                        token,
                        token_kcs,
                        cancel.clone(),
                        stored,
                    ),
                )
                .await
                .unwrap_or(BodyOutcome::Failed);
                outcomes.push(outcome);
            } else {
                let first = tokio::time::timeout(
                    self.body_timeout,
                    self.run_offline_body(
                        session,
                        account,
                        &chunk[0],
                        sink,
                        host,
                        token,
                        token_kcs,
                        cancel.clone(),
                        stored,
                    ),
                );
                let second = tokio::time::timeout(
                    self.body_timeout,
                    self.run_offline_body(
                        session,
                        account,
                        &chunk[1],
                        sink,
                        host,
                        token,
                        token_kcs,
                        cancel.clone(),
                        stored,
                    ),
                );
                let (first, second) = tokio::join!(first, second);
                outcomes.push(first.unwrap_or(BodyOutcome::Failed));
                outcomes.push(second.unwrap_or(BodyOutcome::Failed));
            }
            for (task, outcome) in chunk.iter().zip(outcomes) {
                if outcome != BodyOutcome::Stored {
                    failed.push(task.expectation.clone());
                }
            }
            cursor = end;
        }
        OfflineAttempt::Done { refused, failed }
    }
}
