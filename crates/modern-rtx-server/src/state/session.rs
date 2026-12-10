use std::sync::Arc;
use std::time::Duration;

use modern_rtx_legacy_protocol::credential::{
    CredentialDigests, MAX_CREDENTIAL_WIDE_COUNT, NarrowedPassword, derive_credential_digests,
};
use modern_rtx_protocol::{CreateSessionResponse, Realm, SessionResponse, User};
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::error::ApiError;
use crate::gateway::{LoginOutcome, validate_recipient_name};
use crate::provider::Account;
use crate::store::{AccountLogout, Store, StoreError, TokenDigest};

use super::binding::{AccountBinding, BindingCoordinator, MUTATION_WAIT};
use super::directory::format_time;
use super::{AppState, ServerEvent};

/// A live web session.
#[derive(Clone)]
pub struct Session {
    pub user_id: String,
    pub expires_at: OffsetDateTime,
    /// Digest of the bearer token that authenticated this session.
    ///
    /// It is kept so a handler can revalidate **this** session inside a later
    /// critical section instead of trusting the identity captured earlier. It
    /// is a one-way digest, never the token, and is not printed by `Debug`.
    pub(crate) digest: TokenDigest,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// The request's answer to a successful LOGIN handoff.
pub(super) enum SignInDecision {
    /// The web session was issued; finalize the binding. The digest names the
    /// token the owner must compensate if the caller never consumes it.
    Accept { digest: TokenDigest },
    /// Session issuance failed or the request withdrew; roll back.
    Reject,
}

/// What the owner hands the request when the LOGIN succeeds and a web session
/// may be issued.
pub(super) struct SignInReady {
    /// Whether the account was already active before this attempt. A cancelled
    /// or failed hand-off restores exactly this state instead of blindly
    /// clearing an enrollment that predates the attempt.
    pub(super) prior_enrolled: bool,
    /// The exact per-account entry this attempt used, kept alive by the guard so
    /// a reclaimed map entry cannot split the lifecycle serialization.
    pub(super) binding: Arc<AccountBinding>,
}

/// Owns the cancellation-independent issuance task and compensates it.
///
/// The session writes run in a detached task, so dropping the request cannot
/// cancel them midway. This guard keeps that task's handle: on drop it awaits
/// the handle first (**waiting for an uncertain commit to settle**), then
/// acquires the account lock and deletes the digest. It clears enrollment only
/// when no live session remains, so a later successful sign-in keeps its
/// activation.
///
/// It is disarmed once the request has accepted the handoff: from then on the
/// owner knows the digest and compensates an unconsumed token itself, under the
/// same lifecycle lock that a queued logout would have to take.
struct SessionCompensation {
    coordinator: Arc<BindingCoordinator>,
    binding: Arc<AccountBinding>,
    account: String,
    digest: TokenDigest,
    prior_enrolled: bool,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    issuance: Option<tokio::task::JoinHandle<()>>,
    armed: bool,
}

impl SessionCompensation {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SessionCompensation {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let handle = self.issuance.take();
        let permit = self.permit.take();
        let coordinator = Arc::clone(&self.coordinator);
        let binding = Arc::clone(&self.binding);
        let account = self.account.clone();
        let digest = self.digest;
        let prior_enrolled = self.prior_enrolled;
        tokio::spawn(async move {
            // Retain the reserved slot until this compensation is fully done.
            let _permit = permit;
            // The issuance task may still be inside a delayed-visible write.
            // Its completion is the barrier before any compensating delete.
            if let Some(handle) = handle {
                let _ = handle.await;
            }
            coordinator
                .compensate_session(&binding, &account, digest, prior_enrolled)
                .await;
        });
    }
}

/// Maps a LOGIN outcome to the error a failed sign-in reports.
pub(super) fn login_failure(outcome: LoginOutcome) -> Option<ApiError> {
    match outcome {
        LoginOutcome::Connected => None,
        LoginOutcome::Rejected => Some(ApiError::RtxLoginRejected(
            "the RTX server rejected this RTX account name or password".to_string(),
        )),
        LoginOutcome::Unreachable => Some(ApiError::RtxServerUnreachable(
            "the RTX server could not be reached, or did not answer the login handshake"
                .to_string(),
        )),
        LoginOutcome::Unavailable => Some(ApiError::ProviderUnavailable(
            "this server has no live legacy gateway, so an RTX password cannot be verified"
                .to_string(),
        )),
    }
}

/// Sets a cancellation flag when the awaiting request future is dropped.
///
/// The sign-in owner reads the flag after the temporary write settles and after
/// the LOGIN, so a dropped caller makes it restore the prior state rather than
/// leave a temporary binding or an orphan session.
struct CancelOnDrop(Arc<std::sync::atomic::AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Decrements a teardown counter when the detached teardown finishes, including
/// on a panic or abort.
pub(super) struct TeardownCompletion {
    pub(super) pending: Arc<std::sync::atomic::AtomicUsize>,
    pub(super) done: Arc<tokio::sync::Notify>,
}

impl Drop for TeardownCompletion {
    fn drop(&mut self) {
        if self
            .pending
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.done.notify_waiters();
        }
    }
}

/// Test-only handoff pause: `reached` fires after the owner committed and
/// `release` resumes the request before it consumes the result.
#[cfg(test)]
pub(super) struct HandoffPause {
    pub(super) reached: tokio::sync::Notify,
    pub(super) release: tokio::sync::Notify,
}

/// The session-writing half of a sign-in, detached from the request future.
///
/// It owns only cloned handles, so it can run in a spawned task while the
/// request is cancelled; the request observes the outcome through a oneshot and
/// the compensation guard waits for this task before deleting anything.
struct SessionIssuer {
    store: Arc<dyn Store>,
    events: broadcast::Sender<ServerEvent>,
    session_ttl: Duration,
    session_capacity: usize,
}

impl SessionIssuer {
    fn from_state(state: &AppState) -> Self {
        Self {
            store: Arc::clone(&state.store),
            events: state.events.clone(),
            session_ttl: state.config.session_ttl,
            session_capacity: state.config.session_capacity,
        }
    }

    async fn issue(
        &self,
        account: &Account,
        session_connected: bool,
        token: &str,
        provisional: bool,
    ) -> Result<CreateSessionResponse, ApiError> {
        let now = OffsetDateTime::now_utc();
        let expires_at = now + time::Duration::seconds(self.session_ttl.as_secs() as i64);

        self.store
            .upsert_account(&account.user_id, &account.display_name, account.realm, now)
            .await?;
        self.store
            .create_session(
                TokenDigest::of(token),
                &account.user_id,
                now,
                expires_at,
                self.session_capacity,
                provisional,
            )
            .await
            .map_err(|error| match error {
                StoreError::SessionCapacity { .. } => ApiError::CapacityExceeded(
                    "session capacity reached; retry after sessions expire".to_string(),
                ),
                other => ApiError::from(other),
            })?;
        self.store.set_enrolled(&account.user_id, now).await?;

        let native_enrolled = self.store.is_enrolled(&account.user_id).await?;
        let user = User {
            user_id: account.user_id.clone(),
            display_name: account.display_name.clone(),
            realm: account.realm,
            native_enrolled,
        };
        // Directory change is announced after the writes are complete.
        let _ = self.events.send(ServerEvent::ContactsChanged);
        Ok(CreateSessionResponse {
            token: token.to_string(),
            user,
            expires_at: format_time(expires_at),
            protocol_version: modern_rtx_protocol::PROTOCOL_VERSION,
            session_connected,
        })
    }
}

impl AppState {
    /// Whether an account is activated in the native system.
    ///
    /// # Errors
    ///
    /// [`ApiError::Internal`] if the backend cannot be read.
    pub async fn is_enrolled(&self, user_id: &str) -> Result<bool, ApiError> {
        Ok(self.store.is_enrolled(user_id).await?)
    }

    /// Look up an account as a wire `User`.
    ///
    /// Every account is a stored row written by a sign-in or by traffic.
    ///
    /// `Ok(None)` means the store does not know the name; a backend failure is
    /// an error rather than a silent `None`, so a WebSocket caller can tell
    /// "unknown user" from "database unavailable".
    pub async fn user(&self, user_id: &str) -> Result<Option<User>, ApiError> {
        Ok(self.store.account(user_id).await?.map(|record| User {
            user_id: record.user_id,
            display_name: record.display_name,
            realm: record.realm,
            native_enrolled: record.native_enrolled,
        }))
    }

    /// Drop expired sessions; returns the number removed. Enrollment is not
    /// affected by session expiry.
    pub async fn purge_expired(&self, now: OffsetDateTime) -> Result<usize, ApiError> {
        Ok(self.store.purge_expired(now).await?)
    }

    /// Issues a web session for an already-verified account and activates it.
    ///
    /// The caller must have verified the identity first. The session row
    /// references the account, so the identity columns are written first;
    /// enrollment is a separate write *after* the insert, so a capacity
    /// rejection leaves an inert account row, never an activated one.
    ///
    /// The sign-in path calls [`SessionIssuer`] directly, so this remains for
    /// the unit tests and the mock sign-in.
    #[cfg(any(test, feature = "dev-mock"))]
    pub(crate) async fn issue_session(
        &self,
        account: &Account,
        session_connected: bool,
    ) -> Result<CreateSessionResponse, ApiError> {
        let token = uuid::Uuid::new_v4().to_string();
        self.issue_session_with_token(account, session_connected, &token)
            .await
    }

    /// [`AppState::issue_session`] with a caller-chosen token.
    ///
    /// The sign-in path chooses the token first so it can register a
    /// cancellation-safe compensation guard *before* the first write: if the
    /// request disappears after the session row exists, the guard still knows
    /// the digest to delete.
    #[cfg(any(test, feature = "dev-mock"))]
    async fn issue_session_with_token(
        &self,
        account: &Account,
        session_connected: bool,
        token: &str,
    ) -> Result<CreateSessionResponse, ApiError> {
        let response = SessionIssuer::from_state(self)
            .issue(account, session_connected, token, false)
            .await?;
        // A mock or fixture sign-in is still an explicit sign-in: it lifts an
        // account-wide logout exactly like a real credential LOGIN does.
        self.store
            .clear_session_suppressed(&account.user_id, OffsetDateTime::now_utc())
            .await?;
        Ok(response)
    }

    /// Signs a web user in with their RTX account and password.
    ///
    /// This is the only sign-in path. The password is verified the only way the
    /// legacy protocol allows: by attempting a real LOGIN. The derivation, the
    /// persisted binding and the LOGIN all happen inside this call; the
    /// password is borrowed from the request and is not retained anywhere.
    ///
    /// The RTX server address is never an input: it is this process's runtime
    /// endpoint, shared with the live gateway.
    ///
    /// # Ordering
    ///
    /// 1. Validate the account and password shape; nothing is written for an
    ///    invalid request.
    /// 2. Persist the legacy configuration and the credential binding through
    ///    the ordinary bind path, so the one-RTX-account-per-web-account rule
    ///    and the atomic replace still hold.
    /// 3. Attempt the LOGIN and keep the resulting live session.
    /// 4. **Only on success** issue the web session and activate the account.
    ///
    /// A failed LOGIN therefore never leaves a usable web session, because the
    /// session row is written after the handshake. The binding it replaced is
    /// restored (or removed when there was none) before the error is returned,
    /// so a failed attempt leaves no half-finished binding either.
    ///
    /// # Errors
    ///
    /// [`ApiError::ProviderUnavailable`] when this process has no runtime RTX
    /// endpoint; [`ApiError::InvalidRequest`] for an invalid account or
    /// password; [`ApiError::Conflict`] when another web account already holds
    /// the RTX account; [`ApiError::RtxLoginRejected`] when the server declined
    /// the credentials; [`ApiError::RtxServerUnreachable`] when the server
    /// could not be reached; [`ApiError::Internal`] when the binding could not
    /// be rolled back.
    pub async fn create_rtx_session(
        &self,
        rtx_account: &str,
        password: &str,
    ) -> Result<CreateSessionResponse, ApiError> {
        let Some(endpoint) = self.config.rtx_endpoint.as_ref() else {
            return Err(ApiError::ProviderUnavailable(
                "this server has no configured RTX upstream".to_string(),
            ));
        };
        validate_rtx_sign_in(rtx_account, password)?;
        let narrowed = NarrowedPassword {
            bytes: password.as_bytes(),
            wide_count: password.len(),
        };
        let digests = derive_password_digests(&narrowed)?;

        // A burst cannot create unbounded entries/tasks: reserve before
        // spawning; the detached owner holds the permit. Issuance and its
        // compensation each reserve a slot too, retained until they finish.
        let permit = self.binding.try_reserve()?;
        let issuer_permit = self.binding.try_reserve()?;
        let compensation_permit = self.binding.try_reserve()?;

        // Explicit cancellation signal, set by this guard if the request future
        // is dropped before the owner finishes.
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _guard = CancelOnDrop(Arc::clone(&cancel));

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
        let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
        let (consumed_tx, consumed_rx) = tokio::sync::oneshot::channel();

        let coordinator = Arc::clone(&self.binding);
        let account = rtx_account.to_string();
        let host = endpoint.host().to_string();
        let server_port = endpoint.port();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            coordinator
                .run_sign_in(
                    account,
                    host,
                    server_port,
                    digests,
                    cancel,
                    ready_tx,
                    decision_rx,
                    commit_tx,
                    consumed_rx,
                )
                .await
        });

        // Phase 1: wait for the owner to accept the LOGIN or report a failure.
        // The join handle is polled at most once on every path.
        let ready = match tokio::time::timeout(MUTATION_WAIT, ready_rx).await {
            Ok(Ok(Ok(ready))) => Ok(ready),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => {
                // The owner ended before publishing. Join it once and surface its
                // own error; `return` keeps the handle from being awaited twice.
                return match handle.await {
                    Ok(Err(error)) => Err(error),
                    _ => Err(ApiError::Internal),
                };
            }
            Err(_) => {
                // Stalled: withdraw and let the owner roll back.
                drop(decision_tx);
                drop(handle);
                return Err(ApiError::Internal);
            }
        };

        match ready {
            Ok(ready) => {
                // Phase 2: the owner still holds the account lock, so issuing the
                // web session here cannot be overtaken by a concurrent binding
                // mutation. Only then do we accept the handoff.
                let account = Account {
                    user_id: rtx_account.to_string(),
                    display_name: rtx_account.to_string(),
                    realm: Realm::Rtx,
                };
                let token = uuid::Uuid::new_v4().to_string();
                // The session writes are owned by a detached task: dropping this
                // request cannot cancel a commit midway, and the guard waits for
                // it before any compensating delete.
                let (issued_tx, issued_rx) = tokio::sync::oneshot::channel();
                let issuer = SessionIssuer::from_state(self);
                let issuance_account = account.clone();
                let issuance_token = token.clone();
                let issuance = tokio::spawn(async move {
                    // Retain the reserved slot for the whole issuance lifetime.
                    let _issuer_permit = issuer_permit;
                    let result = issuer
                        .issue(&issuance_account, true, &issuance_token, true)
                        .await;
                    let _ = issued_tx.send(result);
                });
                let mut compensation = SessionCompensation {
                    coordinator: Arc::clone(&self.binding),
                    binding: Arc::clone(&ready.binding),
                    account: account.user_id.clone(),
                    digest: TokenDigest::of(&token),
                    prior_enrolled: ready.prior_enrolled,
                    permit: Some(compensation_permit),
                    issuance: Some(issuance),
                    armed: true,
                };
                let issued = match issued_rx.await {
                    Ok(result) => result,
                    Err(_) => Err(ApiError::Internal),
                };
                let response = match issued {
                    Ok(response) => response,
                    Err(error) => {
                        let _ = decision_tx.send(SignInDecision::Reject);
                        let _ = handle.await;
                        // `compensation` drops here and removes any partial row.
                        return Err(error);
                    }
                };
                // The owner takes over compensation from this point: it knows
                // the digest and holds the lifecycle lock, so a token the
                // request never delivers cannot outlive the attempt behind a
                // queued logout.
                match decision_tx.send(SignInDecision::Accept {
                    digest: TokenDigest::of(&token),
                }) {
                    Ok(()) => compensation.disarm(),
                    Err(_) => {
                        let _ = handle.await;
                        return Err(ApiError::Internal);
                    }
                }
                // The owner commits under the lifecycle lock and reports the
                // outcome. Until it does, no logout or newer sign-in can pass.
                match commit_rx.await {
                    Ok(Ok(())) => {
                        // Consumption is the last synchronous step: no await
                        // can cancel the request between this signal and the
                        // successful return, so the owner never compensates a
                        // session the client actually received.
                        let _ = consumed_tx.send(());
                        Ok(response)
                    }
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(ApiError::Internal),
                }
            }
            Err(error) => {
                let _ = handle.await;
                Err(error)
            }
        }
    }

    /// Resolve a bearer token to a non-expired session.
    ///
    /// Only the digest of the token reaches the store; the raw token stays in
    /// the response and the caller's memory.
    pub async fn authenticate(&self, token: &str) -> Result<Session, ApiError> {
        let now = OffsetDateTime::now_utc();
        self.store.purge_expired(now).await?;
        let digest = TokenDigest::of(token);
        match self.store.session(&digest).await? {
            Some(session) if session.expires_at > now => {
                // A first use is not only the provisional flag: a request
                // cancelled (or whose reconcile failed) after the store commit
                // leaves an active row whose in-memory state and receive path
                // were never applied. That pending work is account-level, so any
                // authorized request of this account resumes it.
                if session.provisional || self.binding.reconcile_required(&session.user_id) {
                    self.binding
                        .activate_session(&session.user_id, &digest, now)
                        .await?;
                }
                Ok(Session {
                    user_id: session.user_id,
                    expires_at: session.expires_at,
                    digest,
                })
            }
            _ => Err(ApiError::Unauthorized),
        }
    }

    /// Whether the exact presented token still names a live session.
    ///
    /// The event stream uses it when an account-wide logout is announced: only
    /// a socket whose own token is gone is revoked, so a newer sign-in that
    /// survived a stale logout keeps its socket. Unlike [`Self::authenticate`]
    /// it does not purge expired rows and it takes the account so a reissued
    /// token for another account can never satisfy a stale socket.
    pub async fn token_is_live(&self, token: &str, user_id: &str) -> Result<bool, ApiError> {
        let now = OffsetDateTime::now_utc();
        Ok(match self.store.session(&TokenDigest::of(token)).await? {
            Some(session) => {
                session.user_id == user_id && !session.provisional && session.expires_at > now
            }
            None => false,
        })
    }

    /// Removes one session by the presented token; returns whether it existed.
    pub async fn delete_session(&self, token: &str) -> Result<bool, ApiError> {
        Ok(self.store.delete_session(&TokenDigest::of(token)).await?)
    }

    /// The identity and expiry behind an already-authenticated session.
    ///
    /// Used by `GET /v1/session` so a client can revalidate a persisted token
    /// without re-sending any credential. The response never carries the token
    /// or any derived material.
    pub async fn session_response(&self, session: &Session) -> Result<SessionResponse, ApiError> {
        let user = self
            .user(&session.user_id)
            .await?
            .ok_or(ApiError::Unauthorized)?;
        let session_connected = self.gateway.is_connected(&user.user_id).await;
        Ok(SessionResponse {
            user,
            expires_at: format_time(session.expires_at),
            protocol_version: modern_rtx_protocol::PROTOCOL_VERSION,
            session_connected,
        })
    }

    /// Signs the account out everywhere.
    ///
    /// It revokes every session that existed when the request arrived, records
    /// a durable suppression and closes the live legacy session, so no queued
    /// send or background reconnect can sign the account back in. The stored
    /// binding, account row, messages and images are preserved, and only a new
    /// successful credential sign-in clears the suppression.
    ///
    /// The mutation runs in a detached task so a dropped request cannot leave a
    /// partially signed-out account; a newer sign-in that completed after
    /// `cutoff` survives and is reported by `suppressed == false`.
    pub async fn logout_account(
        &self,
        user_id: &str,
        cutoff: OffsetDateTime,
    ) -> Result<AccountLogout, ApiError> {
        let permit = self.binding.try_reserve()?;
        let coordinator = Arc::clone(&self.binding);
        let account = user_id.to_string();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            coordinator.run_logout(account, cutoff).await
        });
        Self::await_mutation(handle).await
    }

    /// Whether the session's own token is still live and activated for its
    /// account.
    ///
    /// Called while a send holds the lifecycle gate for reading, so it must not
    /// activate a provisional row: activation takes that same gate for writing
    /// and would deadlock against it. Authentication already activated the
    /// token before the handler ran, so a provisional row here means the token
    /// was revoked or replaced, and the send fails closed.
    pub(super) async fn ensure_session_live(&self, session: &Session) -> Result<(), ApiError> {
        let now = OffsetDateTime::now_utc();
        match self.store.session(&session.digest).await? {
            Some(stored)
                if stored.user_id == session.user_id
                    && !stored.provisional
                    && stored.expires_at > now =>
            {
                Ok(())
            }
            _ => Err(ApiError::Unauthorized),
        }
    }
}

/// Derives the legacy credential digests from a narrowed password.
///
/// The password must be ASCII, where the narrow byte length and the wide
/// (UTF-16) code-unit count agree exactly; a non-ASCII password is rejected
/// rather than silently deriving digests a real client would never send. This
/// runs in the request before the detached task exists, so no cleartext
/// password ever enters a spawned task.
pub(super) fn derive_password_digests(
    password: &NarrowedPassword<'_>,
) -> Result<CredentialDigests, ApiError> {
    if !password.bytes.iter().all(|byte| byte.is_ascii()) {
        return Err(ApiError::InvalidRequest(
            "password must be ASCII: this build cannot narrow a non-ASCII password to the legacy code page, and a wrong narrowing would derive credential digests the legacy server rejects"
                .to_string(),
        ));
    }
    if password.wide_count != password.bytes.len() {
        return Err(ApiError::InvalidRequest(
            "the password's wide code-unit count does not match its narrowed byte length"
                .to_string(),
        ));
    }
    derive_credential_digests(password).map_err(|error| {
        // The credential error carries counts only, never password bytes.
        ApiError::InvalidRequest(format!("password is not usable: {error}"))
    })
}

/// Validates the inputs of a credential sign-in before anything is derived or
/// written.
///
/// The RTX server address is this process's runtime endpoint and is not an
/// input. The account must be addressable as a recipient (no NUL, no `;`). The
/// password is ASCII-only and at most 16 characters for the same reason as a
/// bind: this build has no code-page converter, and the legacy digest split
/// indexes a 16-byte window.
fn validate_rtx_sign_in(rtx_account: &str, password: &str) -> Result<(), ApiError> {
    validate_recipient_name(rtx_account)
        .map_err(|error| ApiError::InvalidRequest(format!("invalid RTX account: {error}")))?;
    if password.is_empty() {
        return Err(ApiError::InvalidRequest(
            "password must not be empty".to_string(),
        ));
    }
    if !password.bytes().all(|byte| byte.is_ascii()) {
        return Err(ApiError::InvalidRequest(
            "password must be ASCII: this build cannot narrow a non-ASCII password to the legacy code page"
                .to_string(),
        ));
    }
    if password.len() > MAX_CREDENTIAL_WIDE_COUNT {
        return Err(ApiError::InvalidRequest(format!(
            "password must be at most {MAX_CREDENTIAL_WIDE_COUNT} characters"
        )));
    }
    Ok(())
}

/// Allocates a nonzero opaque dword from derived material.
///
/// The dword is an opaque legacy value echoed in response frames; the legacy
/// server's own allocation is likewise meaning-free. The digest bytes give a
/// stable value per identity without introducing a counter that a restart
/// would reset.
pub(super) fn allocate_opaque_dword(digests: &CredentialDigests) -> u32 {
    let bytes = digests.primary();
    let candidate = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if candidate == 0 {
        u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7] ^ 0x01])
    } else {
        candidate
    }
}
