use super::{
    AnnouncedAttachments, AtomicBool, AtomicU16, AtomicU64, AtomicUsize, AttachmentQueue, Client,
    ClientError, ClientOutcome, ClientState, ConnectFailure, CounterByteSource, CredentialDigests,
    Digest16, FramedTcp, Inner, Key16, LOGIN_SEQUENCE, LegacyBinding, LegacyConfig, LiveSession,
    Mutex, Ordering, ResolveFailure, SocketAddr, frame_key_from_seed, next_session_id,
    resolve_host, session_guid_units, watch,
};

impl Inner {
    /// Resolves the configured host and port into socket addresses.
    ///
    /// A numeric literal is used as it is; an IPv6 literal may be written
    /// bare (`::1`) or in brackets (`[::1]`). A hostname is resolved with the
    /// system resolver under the connect deadline.
    ///
    /// # The target is the operator's runtime endpoint
    ///
    /// The host and port come from this process's validated runtime
    /// configuration, never from a client or from a stored binding row, so no
    /// account can point the server at another address. The address is never
    /// fetched from a URL and the port is never taken from the host, so the
    /// reachable surface is exactly one TCP connect.
    pub(super) async fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, ResolveFailure> {
        resolve_host(host, port, self.limits.connect_timeout).await
    }

    /// Establishes the account's legacy session: connect, then run the
    /// two-step LOGIN handshake with the stored digests.
    ///
    /// Every failure is typed and every partial connection is dropped with the
    /// local `transport` binding, so a failed attempt never lingers as a
    /// half-open session. The handshake is bounded by the caller's
    /// [`LiveGatewayLimits::handshake_timeout`].
    ///
    /// A hostname may resolve to several addresses; each candidate is tried
    /// in turn, so a host that answers on IPv6 is reached even when IPv4 is
    /// listed first.
    pub(super) async fn establish(
        &self,
        addresses: &[SocketAddr],
        config: &LegacyConfig,
        binding: &LegacyBinding,
        generation: u64,
    ) -> Result<LiveSession, ConnectFailure> {
        let mut failure = ConnectFailure::NoAddress;
        for address in addresses {
            match self
                .establish_one(*address, config, binding, generation)
                .await
            {
                Ok(session) => return Ok(session),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    /// Establishes the session on one resolved address.
    async fn establish_one(
        &self,
        address: SocketAddr,
        config: &LegacyConfig,
        binding: &LegacyBinding,
        generation: u64,
    ) -> Result<LiveSession, ConnectFailure> {
        let transport = FramedTcp::connect(address, self.limits.transport_config())
            .await
            .map_err(ConnectFailure::Transport)?;
        let (mut reader, mut writer) = transport.split().map_err(ConnectFailure::Transport)?;

        // The connection-local level-1 frame key is echoed in clear in every
        // request, so it is not a shared secret; a per-attempt deterministic
        // seed keeps runs reproducible without pretending it is cryptography.
        let seed = self.next_key_seed.fetch_add(1, Ordering::Relaxed);
        let k14 = Key16::from_bytes(frame_key_from_seed(seed));
        let credential = CredentialDigests::from_digests(
            Digest16::from_bytes(*binding.primary()),
            Digest16::from_bytes(match binding.secondary() {
                Some(secondary) => *secondary,
                None => *binding.primary(),
            }),
        );
        let mut client: Client<CounterByteSource> = Client::from_digests(
            &config.rtx_account,
            credential,
            k14,
            CounterByteSource::new(1),
        )
        .map_err(ConnectFailure::Handshake)?;

        // Three bounded passes cover the whole handshake: the prelogin
        // request out, the login request out after the prelogin reply, and
        // the terminal `Done` after the login reply.
        for _ in 0..3 {
            match client.advance(None) {
                ClientOutcome::Send(frame) => {
                    writer
                        .send_frame(&frame)
                        .await
                        .map_err(ConnectFailure::Transport)?;
                }
                ClientOutcome::AwaitFrame => {
                    let state_before = client.state();
                    let frame = reader
                        .recv_frame()
                        .await
                        .map_err(ConnectFailure::Transport)?
                        .ok_or({
                            // A server that refuses a legacy login does not
                            // send an error frame; it ends the connection after
                            // the prelogin exchange. That is the only
                            // observable form of a refused sign-in.
                            if state_before == ClientState::AwaitLoginReply {
                                ConnectFailure::LoginRefused
                            } else {
                                ConnectFailure::Closed
                            }
                        })?;
                    match client.step(&frame) {
                        ClientOutcome::Send(frame) => {
                            writer
                                .send_frame(&frame)
                                .await
                                .map_err(ConnectFailure::Transport)?;
                        }
                        ClientOutcome::Done {
                            message_key,
                            opaque_dword,
                        } => {
                            return Ok(LiveSession {
                                writer: Mutex::new(writer),
                                reader: Mutex::new(Some(reader)),
                                pending_replies: Mutex::new(Vec::new()),
                                dead: AtomicBool::new(false),
                                death: watch::channel(false).0,
                                message_key,
                                opaque_dword,
                                // The handshake wrote sequences 1 and 2; the
                                // first `0x0c00` frame continues the same
                                // counter.
                                next_sequence: AtomicU16::new(LOGIN_SEQUENCE + 1),
                                session_guid: session_guid_units(),
                                host: config.rtx_host.clone(),
                                port: config.rtx_port,
                                account: config.rtx_account.clone(),
                                id: next_session_id(),
                                binding_generation: AtomicU64::new(generation),
                                binding: *binding,
                                relabel: tokio::sync::Notify::new(),
                                heartbeat_acks: AtomicU64::new(0),
                                auth_record: std::sync::Mutex::new(None),
                                auth_waiter: std::sync::Mutex::new(None),
                                image_cancel: watch::channel(false).0,
                                attachment_queue: std::sync::Mutex::new(AttachmentQueue::new()),
                                attachment_active: AtomicUsize::new(0),
                                image_expiry: AtomicU64::new(0),
                                image_expiry_seq: AtomicU64::new(0),
                                offline_failures: AtomicUsize::new(0),
                                announced_attachments: std::sync::Mutex::new(
                                    AnnouncedAttachments::default(),
                                ),
                            });
                        }
                        ClientOutcome::Failed(error) => {
                            // A login-step failure is the credential decision;
                            // a prelogin-step failure is not.
                            return Err(if state_before == ClientState::AwaitLoginReply {
                                ConnectFailure::LoginRefused
                            } else {
                                ConnectFailure::Handshake(error)
                            });
                        }
                        ClientOutcome::AwaitFrame => {
                            return Err(ConnectFailure::Handshake(ClientError::UnexpectedState {
                                state: client.state(),
                            }));
                        }
                    }
                }
                ClientOutcome::Done {
                    message_key,
                    opaque_dword,
                } => {
                    return Ok(LiveSession {
                        writer: Mutex::new(writer),
                        reader: Mutex::new(Some(reader)),
                        pending_replies: Mutex::new(Vec::new()),
                        dead: AtomicBool::new(false),
                        death: watch::channel(false).0,
                        message_key,
                        opaque_dword,
                        next_sequence: AtomicU16::new(LOGIN_SEQUENCE + 1),
                        session_guid: session_guid_units(),
                        host: config.rtx_host.clone(),
                        port: config.rtx_port,
                        account: config.rtx_account.clone(),
                        id: next_session_id(),
                        binding_generation: AtomicU64::new(generation),
                        binding: *binding,
                        relabel: tokio::sync::Notify::new(),
                        heartbeat_acks: AtomicU64::new(0),
                        auth_record: std::sync::Mutex::new(None),
                        auth_waiter: std::sync::Mutex::new(None),
                        image_cancel: watch::channel(false).0,
                        attachment_queue: std::sync::Mutex::new(AttachmentQueue::new()),
                        attachment_active: AtomicUsize::new(0),
                        image_expiry: AtomicU64::new(0),
                        image_expiry_seq: AtomicU64::new(0),
                        offline_failures: AtomicUsize::new(0),
                        announced_attachments: std::sync::Mutex::new(
                            AnnouncedAttachments::default(),
                        ),
                    });
                }
                ClientOutcome::Failed(error) => return Err(ConnectFailure::Handshake(error)),
            }
        }
        Err(ConnectFailure::Handshake(ClientError::UnexpectedState {
            state: client.state(),
        }))
    }
}
