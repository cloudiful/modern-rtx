//! Dev-only loopback port-8003 file service.
//!
//! This module exists only under the `dev-mock` feature. It is the server half
//! of the real client drivers in [`crate::attachment_send`] and
//! [`crate::attachment_fetch`]: the same handshake, `cmd 2`/`cmd 3`/`cmd 8`
//! upload and `cmd 4`/`cmd 5` download layouts the captured client uses.
//!
//! A listener is owned by one synthetic account session. Its token, `TokenKcs`
//! and challenge come from that session's real LOGIN/`0x0803` exchange, and the
//! session key, FID and KEY are fresh CSPRNG values held in memory only. The
//! uploaded bytes are synthetic content this process received over the wire and
//! are bounded by count and total size; they are never a credential store.
//!
//! Nothing here emulates a real RTX file server: both halves are this process,
//! so a successful transfer is evidence that the codecs agree with each other,
//! never that a real RTX server interoperates.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{AbortHandle, JoinSet};

use modern_rtx_legacy_protocol::attachment::MAX_FILE_BYTES;
use modern_rtx_legacy_protocol::frame::{FrameError, FrameHeader, decode, encode};
use modern_rtx_legacy_protocol::image_service::{
    IMAGE_FRAGMENT_REPLY_COMMAND, IMAGE_HANDSHAKE_COMMAND, IMAGE_REQUEST_COMMAND,
    build_image_challenge,
};
use modern_rtx_legacy_protocol::image_upload::{
    IMAGE_UPLOAD_APPLY_COMMAND, IMAGE_UPLOAD_CHUNK_BYTES, IMAGE_UPLOAD_CHUNK_COMMAND,
    IMAGE_UPLOAD_FINISH_COMMAND, MAX_UPLOAD_STRING_UNITS, upload_chunk_count,
};
use modern_rtx_legacy_protocol::info_server::symmetry::{decrypt2, encrypt2};
use modern_rtx_legacy_protocol::tea::Key16;
use modern_rtx_legacy_protocol::{FrameStream, StreamError};

/// Complete frame cap accepted on the loopback file connection.
const MAX_FRAME_TOTAL: usize = 8192;

/// Bytes read from the client in one syscall.
const READ_SCRATCH: usize = 4096;

/// Deadline for one frame read or write.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Lifetime ceiling of one file connection (one operation).
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Concurrent file connections one account service accepts.
const MAX_CONNECTIONS: usize = 4;

/// Completed uploads retained for a later download.
const MAX_STORED_TRANSFERS: usize = 8;
/// Total bytes of all retained uploads.
const MAX_STORED_BYTES: usize = 2 * MAX_FILE_BYTES;

/// Payload of one `0x0005` fragment this service sends.
///
/// It is below the client's 4096-byte fetch limit and leaves room for the
/// deliberate one-byte overrun of the size-mismatch fault.
const DEV_FRAGMENT_BYTES: usize = 2048;

/// How long the delayed-download fault holds the request reply.
const DOWNLOAD_DELAY: Duration = Duration::from_secs(3);

/// One account-scoped, one-shot simulated file-service failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevAttachmentFault {
    /// The upload apply is answered with a negative status.
    UploadRefused,
    /// The connection closes after the apply body is read, before the grant.
    UploadDrop,
    /// The download request is answered with a negative status.
    DownloadRefused,
    /// The fragment stream stops before the last fragment.
    DownloadTruncate,
    /// Every fragment arrives but the assembled length is one byte too long.
    DownloadSizeMismatch,
    /// The request reply is delayed so a sign-out can land mid-transfer.
    DownloadDelay,
}

impl DevAttachmentFault {
    /// Parses the fault name used by the dev control route.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "upload_refused" => Some(Self::UploadRefused),
            "upload_drop" => Some(Self::UploadDrop),
            "download_refused" => Some(Self::DownloadRefused),
            "download_truncate" => Some(Self::DownloadTruncate),
            "download_size_mismatch" => Some(Self::DownloadSizeMismatch),
            "download_delay" => Some(Self::DownloadDelay),
            _ => None,
        }
    }

    /// The name the dev control route echoes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UploadRefused => "upload_refused",
            Self::UploadDrop => "upload_drop",
            Self::DownloadRefused => "download_refused",
            Self::DownloadTruncate => "download_truncate",
            Self::DownloadSizeMismatch => "download_size_mismatch",
            Self::DownloadDelay => "download_delay",
        }
    }

    fn is_upload(self) -> bool {
        matches!(self, Self::UploadRefused | Self::UploadDrop)
    }

    fn is_download(self) -> bool {
        !self.is_upload()
    }
}

/// The one-shot file faults queued per synthetic account.
#[derive(Default)]
pub struct AttachmentFaultQueue {
    faults: Mutex<HashMap<String, DevAttachmentFault>>,
}

impl AttachmentFaultQueue {
    /// Queues `fault` for `account`, or clears it with `None`.
    pub fn set(&self, account: &str, fault: Option<DevAttachmentFault>) {
        let mut faults = self
            .faults
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match fault {
            Some(fault) => {
                faults.insert(account.to_string(), fault);
            }
            None => {
                faults.remove(account);
            }
        }
    }

    /// The fault currently queued for `account`.
    pub fn get(&self, account: &str) -> Option<DevAttachmentFault> {
        self.faults
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account)
            .copied()
    }

    fn take_upload(&self, account: &str) -> Option<DevAttachmentFault> {
        self.take_matching(account, DevAttachmentFault::is_upload)
    }

    fn take_download(&self, account: &str) -> Option<DevAttachmentFault> {
        self.take_matching(account, DevAttachmentFault::is_download)
    }

    fn take_matching(
        &self,
        account: &str,
        matches: impl Fn(DevAttachmentFault) -> bool,
    ) -> Option<DevAttachmentFault> {
        let mut faults = self
            .faults
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fault = faults.get(account).copied()?;
        if !matches(fault) {
            return None;
        }
        faults.remove(account);
        Some(fault)
    }
}

/// Safe counters describing what the synthetic file service actually did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DevFileSnapshot {
    /// Connections admitted to the service.
    pub connections: u64,
    /// Connections refused because the concurrency bound was reached.
    pub rejected: u64,
    /// Uploads that completed `cmd 8` with the declared byte count.
    pub uploads: u64,
    /// Bytes of completed uploads.
    pub upload_bytes: u64,
    /// Downloads that sent every fragment.
    pub downloads: u64,
    /// Bytes of completed downloads.
    pub download_bytes: u64,
}

#[derive(Default)]
struct Counters {
    connections: AtomicU64,
    rejected: AtomicU64,
    uploads: AtomicU64,
    upload_bytes: AtomicU64,
    downloads: AtomicU64,
    download_bytes: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> DevFileSnapshot {
        DevFileSnapshot {
            connections: self.connections.load(Ordering::Acquire),
            rejected: self.rejected.load(Ordering::Acquire),
            uploads: self.uploads.load(Ordering::Acquire),
            upload_bytes: self.upload_bytes.load(Ordering::Acquire),
            downloads: self.downloads.load(Ordering::Acquire),
            download_bytes: self.download_bytes.load(Ordering::Acquire),
        }
    }
}

struct StoredTransfer {
    account: String,
    key: Vec<u16>,
    size: u32,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct FileStore {
    transfers: HashMap<Vec<u16>, StoredTransfer>,
    bytes: usize,
}

impl FileStore {
    fn insert(&mut self, fid: Vec<u16>, transfer: StoredTransfer) -> Result<(), ()> {
        if self.transfers.contains_key(&fid) || self.transfers.len() >= MAX_STORED_TRANSFERS {
            return Err(());
        }
        let bytes = transfer.bytes.len();
        let total = self.bytes.checked_add(bytes).ok_or(())?;
        if total > MAX_STORED_BYTES {
            return Err(());
        }
        self.bytes = total;
        self.transfers.insert(fid, transfer);
        Ok(())
    }

    fn grants(&self, account: &str, fid: &[u16], key: &[u16], size: u32) -> bool {
        self.transfers.get(fid).is_some_and(|transfer| {
            transfer.account == account && transfer.key == key && transfer.size == size
        })
    }

    fn lookup(&self, account: &str, fid: &[u16], key: &[u16]) -> bool {
        self.transfers
            .get(fid)
            .is_some_and(|transfer| transfer.account == account && transfer.key == key)
    }

    fn take(&mut self, account: &str, fid: &[u16], key: &[u16]) -> Option<StoredTransfer> {
        let matches = self.lookup(account, fid, key);
        let transfer = matches.then(|| self.transfers.remove(fid)).flatten()?;
        self.bytes = self.bytes.saturating_sub(transfer.bytes.len());
        Some(transfer)
    }

    fn discard(&mut self, account: &str, fid: &[u16]) -> bool {
        let matches = self
            .transfers
            .get(fid)
            .is_some_and(|transfer| transfer.account == account);
        if !matches {
            return false;
        }
        let Some(transfer) = self.transfers.remove(fid) else {
            return false;
        };
        self.bytes = self.bytes.saturating_sub(transfer.bytes.len());
        true
    }

    fn discard_download(&mut self, account: &str, fid: &[u16], key: &[u16]) -> bool {
        let matches = self
            .transfers
            .get(fid)
            .is_some_and(|transfer| transfer.account == account && transfer.key == key);
        if !matches {
            return false;
        }
        let Some(transfer) = self.transfers.remove(fid) else {
            return false;
        };
        self.bytes = self.bytes.saturating_sub(transfer.bytes.len());
        true
    }
}

pub(crate) struct Shared {
    account: String,
    token: Vec<u8>,
    token_kcs: [u8; 16],
    challenge: u32,
    faults: Arc<AttachmentFaultQueue>,
    store: Mutex<FileStore>,
    counters: Counters,
    active: AtomicUsize,
}

impl Shared {
    /// Whether a completed upload of exactly this shape is held for `account`.
    pub(crate) fn grant(&self, account: &str, fid: &[u16], key: &[u16], size: u32) -> bool {
        if account != self.account {
            return false;
        }
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .grants(account, fid, key, size)
    }

    /// Removes a completed upload that no chat accepted.
    ///
    /// The account comparison makes this a no-op for another account's grant,
    /// so a stale descriptor can never release foreign bytes.
    pub(crate) fn discard_upload(&self, fid: &[u16]) -> bool {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .discard(&self.account, fid)
    }

    /// Removes an inbound download's grant once no fetch can succeed.
    ///
    /// Both the account and the descriptor KEY must match, so a descriptor from
    /// another account or with a stale key can never release foreign bytes.
    pub(crate) fn discard_download(&self, fid: &[u16], key: &[u16]) -> bool {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .discard_download(&self.account, fid, key)
    }
}

/// Ownership of one completed upload until a chat frame is accepted.
///
/// Dropping an unretained guard removes the grant, which covers every failure
/// after `cmd 8`: encoding errors, a refused receipt, a timeout, a closed
/// connection and cancellation of the send future. An accepted chat retains the
/// grant because the peer echoes the descriptor and downloads those bytes.
pub(crate) struct UploadGrant {
    shared: Arc<Shared>,
    fid: Vec<u16>,
    retained: bool,
}

impl UploadGrant {
    fn new(shared: Arc<Shared>, fid: Vec<u16>) -> Self {
        Self {
            shared,
            fid,
            retained: false,
        }
    }

    /// Keeps the upload for a later inbound download.
    pub(crate) fn retain(&mut self) {
        self.retained = true;
    }
}

impl Drop for UploadGrant {
    fn drop(&mut self) {
        if !self.retained {
            self.shared.discard_upload(&self.fid);
        }
    }
}

/// Terminal ownership of one inbound download.
///
/// The fetch driver holds this for the whole attempt. A successful download has
/// already consumed the transfer; every other exit, including a refused,
/// truncated, size-mismatched or timed-out transfer and a cancelled future,
/// drops the grant so the bounded upload slots cannot leak.
pub(crate) struct DownloadLease {
    shared: Arc<Shared>,
    fid: Vec<u16>,
    key: Vec<u16>,
}

impl DownloadLease {
    fn new(shared: Arc<Shared>, fid: &[u16], key: &[u16]) -> Self {
        Self {
            shared,
            fid: fid.to_vec(),
            key: key.to_vec(),
        }
    }
}

impl Drop for DownloadLease {
    fn drop(&mut self) {
        self.shared.discard_download(&self.fid, &self.key);
    }
}

#[cfg(test)]
impl Shared {
    pub(crate) fn for_test(account: &str) -> Arc<Self> {
        Arc::new(Self {
            account: account.to_string(),
            token: vec![0x11; 48],
            token_kcs: [0x33; 16],
            challenge: 0x0102_0304,
            faults: Arc::new(AttachmentFaultQueue::default()),
            store: Mutex::new(FileStore::default()),
            counters: Counters::default(),
            active: AtomicUsize::new(0),
        })
    }

    /// Records a completed upload so `grant` returns true for its exact shape.
    pub(crate) fn grant_for_test(&self, account: &str, fid: &[u16], key: &[u16], size: u32) {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                fid.to_vec(),
                StoredTransfer {
                    account: account.to_string(),
                    key: key.to_vec(),
                    size,
                    bytes: vec![0; usize::try_from(size).unwrap_or(0)],
                },
            )
            .expect("test grant");
    }
}

/// One loopback file service owned by a synthetic account session.
pub struct DevFileService {
    address: SocketAddr,
    shared: Arc<Shared>,
    /// Holds the accept loop's abort handle so dropping the service stops it.
    _task: AbortOnDrop,
}

impl DevFileService {
    /// Binds the ephemeral listener and starts serving it.
    ///
    /// The caller supplies the same token, `TokenKcs` and prelogin `first_u32`
    /// its real `0x0803`/LOGIN exchange produced.
    pub async fn start(
        account: String,
        token: Vec<u8>,
        token_kcs: [u8; 16],
        challenge: u32,
        faults: Arc<AttachmentFaultQueue>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let shared = Arc::new(Shared {
            account,
            token,
            token_kcs,
            challenge,
            faults,
            store: Mutex::new(FileStore::default()),
            counters: Counters::default(),
            active: AtomicUsize::new(0),
        });
        let task = tokio::spawn(accept_loop(listener, Arc::clone(&shared)));
        Ok(Self {
            address,
            shared,
            _task: AbortOnDrop(task.abort_handle()),
        })
    }

    /// The loopback address an upload or download is dialled on.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The safe counters of this service.
    pub fn snapshot(&self) -> DevFileSnapshot {
        self.shared.counters.snapshot()
    }

    /// The text peer's read-only view for descriptor grants.
    pub(crate) fn shared(&self) -> Arc<Shared> {
        Arc::clone(&self.shared)
    }

    /// Tracks a completed upload until its chat frame is accepted.
    pub(crate) fn hold_upload(&self, fid: &[u16]) -> UploadGrant {
        UploadGrant::new(Arc::clone(&self.shared), fid.to_vec())
    }

    /// Releases this download's grant when the fetch reaches a terminal state.
    pub(crate) fn hold_download(&self, fid: &[u16], key: &[u16]) -> DownloadLease {
        DownloadLease::new(Arc::clone(&self.shared), fid, key)
    }
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    let mut joins = JoinSet::new();
    loop {
        tokio::select! {
            _ = joins.join_next(), if !joins.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else { break };
                let previous = shared.active.fetch_add(1, Ordering::AcqRel);
                if previous >= MAX_CONNECTIONS {
                    shared.active.fetch_sub(1, Ordering::AcqRel);
                    shared.counters.rejected.fetch_add(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                shared.counters.connections.fetch_add(1, Ordering::AcqRel);
                let shared = Arc::clone(&shared);
                joins.spawn(async move {
                    let _ = tokio::time::timeout(
                        CONNECTION_TIMEOUT,
                        serve_connection(stream, Arc::clone(&shared)),
                    )
                    .await;
                    shared.active.fetch_sub(1, Ordering::AcqRel);
                });
            }
        }
    }
    joins.abort_all();
}

async fn serve_connection(mut stream: TcpStream, shared: Arc<Shared>) -> io::Result<()> {
    let local_ip = match stream.local_addr()?.ip() {
        std::net::IpAddr::V4(ip) => ip,
        std::net::IpAddr::V6(_) => return Ok(()),
    };
    let mut frames = FrameStream::new(MAX_FRAME_TOTAL as u16).map_err(stream_error)?;
    let mut queued = VecDeque::new();

    let Some(bytes) = read_frame(&mut stream, &mut frames, &mut queued).await? else {
        return Ok(());
    };
    let frame = decode(&bytes, MAX_FRAME_TOTAL as u16).map_err(frame_error)?;
    if frame.header.type_word != IMAGE_HANDSHAKE_COMMAND {
        return Ok(());
    }
    let Some((token, challenge)) = parse_handshake_body(frame.body) else {
        return Ok(());
    };
    if token != shared.token.as_slice() || !challenge_matches(challenge, &shared) {
        write_raw_status(&mut stream, IMAGE_HANDSHAKE_COMMAND, -1).await?;
        return Ok(());
    }

    let session_key = Key16::from_bytes(random_16());
    let reply = build_handshake_reply(&session_key, &shared.token_kcs);
    write_frame(&mut stream, IMAGE_HANDSHAKE_COMMAND, &reply).await?;

    let Some(bytes) = read_frame(&mut stream, &mut frames, &mut queued).await? else {
        return Ok(());
    };
    let frame = decode(&bytes, MAX_FRAME_TOTAL as u16).map_err(frame_error)?;
    match frame.header.type_word {
        IMAGE_UPLOAD_APPLY_COMMAND => {
            serve_upload(
                &mut stream,
                &mut frames,
                &mut queued,
                &frame,
                &session_key,
                &shared,
                local_ip,
            )
            .await
        }
        IMAGE_REQUEST_COMMAND => {
            serve_download(
                &mut stream,
                &mut frames,
                &mut queued,
                &frame,
                &session_key,
                &shared,
            )
            .await
        }
        _ => Ok(()),
    }
}

async fn serve_upload(
    stream: &mut TcpStream,
    frames: &mut FrameStream,
    queued: &mut VecDeque<Vec<u8>>,
    frame: &modern_rtx_legacy_protocol::frame::Frame<'_>,
    session_key: &Key16,
    shared: &Shared,
    local_ip: Ipv4Addr,
) -> io::Result<()> {
    let plaintext = match decrypt2(frame.body, session_key.as_bytes()) {
        Ok(plaintext) => plaintext,
        Err(_) => return write_upload_refusal(stream, session_key, -1).await,
    };
    let Some(apply) = parse_apply(&plaintext) else {
        return write_upload_refusal(stream, session_key, -1).await;
    };
    if !apply.is_valid(local_ip) {
        return write_upload_refusal(stream, session_key, -2).await;
    }

    match shared.faults.take_upload(&shared.account) {
        Some(DevAttachmentFault::UploadDrop) => return Ok(()),
        Some(DevAttachmentFault::UploadRefused) => {
            return write_upload_refusal(stream, session_key, -3).await;
        }
        _ => {}
    }

    let fid = random_fid();
    let file_key = random_key();
    let total_chunks = upload_chunk_count(apply.file_size);
    let reply = build_apply_reply(session_key, &fid, &file_key);
    write_frame(stream, IMAGE_UPLOAD_APPLY_COMMAND, &reply).await?;

    let mut received: Vec<u8> = Vec::with_capacity(apply.file_size as usize);
    let mut next_index = 0_u32;
    loop {
        let Some(bytes) = read_frame(stream, frames, queued).await? else {
            return Ok(());
        };
        let frame = decode(&bytes, MAX_FRAME_TOTAL as u16).map_err(frame_error)?;
        match frame.header.type_word {
            IMAGE_UPLOAD_CHUNK_COMMAND => {
                let Some(chunk) = parse_chunk(frame.body) else {
                    return Ok(());
                };
                if chunk.fid != fid
                    || chunk.total != total_chunks
                    || chunk.index != next_index
                    || chunk.reserved != 0
                    || chunk.data.len() != expected_chunk_len(apply.file_size, next_index)
                {
                    return Ok(());
                }
                received.extend_from_slice(chunk.data);
                next_index = next_index.saturating_add(1);
            }
            IMAGE_UPLOAD_FINISH_COMMAND => {
                let plaintext = match decrypt2(frame.body, session_key.as_bytes()) {
                    Ok(plaintext) => plaintext,
                    Err(_) => return write_finish_refusal(stream, session_key, -1).await,
                };
                if parse_finish(&plaintext).as_deref() != Some(fid.as_slice())
                    || next_index != total_chunks
                    || received.len() != apply.file_size as usize
                {
                    return write_finish_refusal(stream, session_key, -2).await;
                }
                let transfer = StoredTransfer {
                    account: shared.account.clone(),
                    key: file_key,
                    size: apply.file_size,
                    bytes: received,
                };
                if shared
                    .store
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(fid, transfer)
                    .is_err()
                {
                    return write_finish_refusal(stream, session_key, -3).await;
                }
                shared.counters.uploads.fetch_add(1, Ordering::AcqRel);
                shared
                    .counters
                    .upload_bytes
                    .fetch_add(u64::from(apply.file_size), Ordering::AcqRel);
                let reply = build_finish_reply(session_key);
                return write_frame(stream, IMAGE_UPLOAD_FINISH_COMMAND, &reply).await;
            }
            _ => return Ok(()),
        }
    }
}

async fn serve_download(
    stream: &mut TcpStream,
    frames: &mut FrameStream,
    queued: &mut VecDeque<Vec<u8>>,
    frame: &modern_rtx_legacy_protocol::frame::Frame<'_>,
    session_key: &Key16,
    shared: &Shared,
) -> io::Result<()> {
    let plaintext = match decrypt2(frame.body, session_key.as_bytes()) {
        Ok(plaintext) => plaintext,
        Err(_) => return write_download_reply(stream, session_key, -1).await,
    };
    let Some(request) = parse_request(&plaintext) else {
        return write_download_reply(stream, session_key, -1).await;
    };
    let exists = shared
        .store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .lookup(&shared.account, &request.fid, &request.file_key);
    if !exists {
        return write_download_reply(stream, session_key, -1).await;
    }

    let fault = shared.faults.take_download(&shared.account);
    if fault == Some(DevAttachmentFault::DownloadRefused) {
        return write_download_reply(stream, session_key, -2).await;
    }
    if fault == Some(DevAttachmentFault::DownloadDelay) {
        tokio::time::sleep(DOWNLOAD_DELAY).await;
    }
    let Some(transfer) = shared
        .store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take(&shared.account, &request.fid, &request.file_key)
    else {
        return write_download_reply(stream, session_key, -1).await;
    };

    // Let any queued frame arrive before the reply only after the store lookup:
    // a frame cannot be lost while the request is answered.
    let _ = queued;
    let _ = frames;
    write_download_reply(stream, session_key, 0).await?;

    let byte_len = transfer.bytes.len();
    let result = match fault {
        Some(DevAttachmentFault::DownloadTruncate) => {
            send_fragments(stream, &request.fid, &transfer.bytes, false, true).await
        }
        Some(DevAttachmentFault::DownloadSizeMismatch) => {
            send_fragments(stream, &request.fid, &transfer.bytes, true, false).await
        }
        _ => send_fragments(stream, &request.fid, &transfer.bytes, false, false).await,
    };
    if result.is_ok() && fault.is_none() {
        shared.counters.downloads.fetch_add(1, Ordering::AcqRel);
        shared
            .counters
            .download_bytes
            .fetch_add(byte_len as u64, Ordering::AcqRel);
    }
    result
}

async fn send_fragments(
    stream: &mut TcpStream,
    fid: &[u16],
    bytes: &[u8],
    mismatch_size: bool,
    truncate: bool,
) -> io::Result<()> {
    let total = bytes.len().div_ceil(DEV_FRAGMENT_BYTES) as u32;
    let send_total = if truncate {
        total.saturating_sub(1)
    } else {
        total
    };
    for index in 0..send_total {
        let start = index as usize * DEV_FRAGMENT_BYTES;
        let end = (start + DEV_FRAGMENT_BYTES).min(bytes.len());
        let mut payload = bytes[start..end].to_vec();
        if mismatch_size && index + 1 == total {
            payload.push(0x5a);
        }
        let body = build_fragment_body(fid, total, index, &payload);
        write_frame(stream, IMAGE_FRAGMENT_REPLY_COMMAND, &body).await?;
    }
    Ok(())
}

async fn read_frame(
    stream: &mut TcpStream,
    frames: &mut FrameStream,
    queued: &mut VecDeque<Vec<u8>>,
) -> io::Result<Option<Vec<u8>>> {
    loop {
        if let Some(frame) = queued.pop_front() {
            return Ok(Some(frame));
        }
        let mut scratch = [0_u8; READ_SCRATCH];
        let read = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut scratch))
            .await
            .map_err(|_| timed_out())??;
        if read == 0 {
            return Ok(None);
        }
        for frame in frames.push(&scratch[..read]).map_err(stream_error)? {
            queued.push_back(frame);
        }
    }
}

async fn write_frame(stream: &mut TcpStream, command: u16, body: &[u8]) -> io::Result<()> {
    let frame = encode(
        &FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: command,
            sequence: 0,
            opaque: 0,
        },
        body,
    )
    .map_err(frame_error)?;
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&frame))
        .await
        .map_err(|_| timed_out())??;
    Ok(())
}

async fn write_raw_status(stream: &mut TcpStream, command: u16, status: i32) -> io::Result<()> {
    write_frame(stream, command, &status.to_be_bytes()).await
}

async fn write_upload_refusal(
    stream: &mut TcpStream,
    session_key: &Key16,
    status: i32,
) -> io::Result<()> {
    let body = encrypt2(
        &status.to_be_bytes(),
        session_key.as_bytes(),
        random_prefix(),
    );
    write_frame(stream, IMAGE_UPLOAD_APPLY_COMMAND, &body).await
}

async fn write_finish_refusal(
    stream: &mut TcpStream,
    session_key: &Key16,
    status: i32,
) -> io::Result<()> {
    let mut plaintext = status.to_be_bytes().to_vec();
    plaintext.extend_from_slice(&0_u16.to_be_bytes());
    let body = encrypt2(&plaintext, session_key.as_bytes(), random_prefix());
    write_frame(stream, IMAGE_UPLOAD_FINISH_COMMAND, &body).await
}

async fn write_download_reply(
    stream: &mut TcpStream,
    session_key: &Key16,
    status: i32,
) -> io::Result<()> {
    let mut plaintext = status.to_be_bytes().to_vec();
    plaintext.extend_from_slice(&0_u32.to_be_bytes());
    plaintext.extend_from_slice(&0_u32.to_be_bytes());
    let body = encrypt2(&plaintext, session_key.as_bytes(), random_prefix());
    write_frame(stream, IMAGE_REQUEST_COMMAND, &body).await
}

fn build_handshake_reply(session_key: &Key16, token_kcs: &[u8; 16]) -> Vec<u8> {
    let mut plaintext = 0_i32.to_be_bytes().to_vec();
    plaintext.extend_from_slice(session_key.as_bytes());
    encrypt2(&plaintext, token_kcs, random_prefix())
}

fn build_apply_reply(session_key: &Key16, fid: &[u16], file_key: &[u16]) -> Vec<u8> {
    let mut plaintext = 0_i32.to_be_bytes().to_vec();
    push_text16(&mut plaintext, fid);
    push_text16(&mut plaintext, file_key);
    plaintext.extend_from_slice(&0_u32.to_be_bytes());
    encrypt2(&plaintext, session_key.as_bytes(), random_prefix())
}

fn build_finish_reply(session_key: &Key16) -> Vec<u8> {
    let mut plaintext = 0_i32.to_be_bytes().to_vec();
    plaintext.extend_from_slice(&0_u16.to_be_bytes());
    encrypt2(&plaintext, session_key.as_bytes(), random_prefix())
}

fn build_fragment_body(fid: &[u16], total: u32, index: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 + 2 * fid.len() + 2 + 12 + 2 + payload.len());
    push_text16(&mut body, fid);
    body.extend_from_slice(&total.to_be_bytes());
    body.extend_from_slice(&index.to_be_bytes());
    body.extend_from_slice(&0_u32.to_be_bytes());
    body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    body.extend_from_slice(payload);
    body
}

fn push_text16(out: &mut Vec<u8>, units: &[u16]) {
    let byte_len = (units.len() * 2 + 2) as u16;
    out.extend_from_slice(&byte_len.to_be_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0_u16.to_le_bytes());
}

fn expected_chunk_len(file_size: u32, index: u32) -> usize {
    let offset = usize::try_from(index)
        .ok()
        .and_then(|index| index.checked_mul(IMAGE_UPLOAD_CHUNK_BYTES))
        .unwrap_or(usize::MAX);
    (file_size as usize)
        .saturating_sub(offset)
        .min(IMAGE_UPLOAD_CHUNK_BYTES)
}

struct Apply {
    receiver_count: u16,
    file_size: u32,
    file_name: Vec<u16>,
    owner_text: Vec<u16>,
    receiver_text: Vec<u16>,
}

impl Apply {
    fn is_valid(&self, local_ip: Ipv4Addr) -> bool {
        if self.receiver_count != 1
            || self.file_size == 0
            || self.file_size as usize > MAX_FILE_BYTES
        {
            return false;
        }
        if self.file_name.is_empty()
            || self.file_name.len() > MAX_UPLOAD_STRING_UNITS
            || self.owner_text.len() > MAX_UPLOAD_STRING_UNITS
        {
            return false;
        }
        let Ok(receiver) = String::from_utf16(&self.receiver_text) else {
            return false;
        };
        receiver.parse::<Ipv4Addr>().is_ok_and(|ip| ip == local_ip)
    }
}

fn parse_handshake_body(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut cursor = Cursor::new(body);
    let token = cursor.counted_bytes()?;
    let challenge = cursor.counted_bytes()?;
    cursor.is_empty().then_some((token, challenge))
}

fn challenge_matches(challenge: &[u8], shared: &Shared) -> bool {
    let Ok(plaintext) = decrypt2(challenge, &shared.token_kcs) else {
        return false;
    };
    plaintext == build_image_challenge(shared.challenge)
}

fn parse_apply(plaintext: &[u8]) -> Option<Apply> {
    let mut cursor = Cursor::new(plaintext);
    let receiver_count = cursor.u16()?;
    let _second_count = cursor.u16()?;
    let file_size = cursor.u32()?;
    let _zero = cursor.u16()?;
    let file_name = cursor.text16()?;
    let owner_text = cursor.text8()?;
    let receiver_text = cursor.text16()?;
    cursor.is_empty().then_some(Apply {
        receiver_count,
        file_size,
        file_name,
        owner_text,
        receiver_text,
    })
}

struct Chunk<'a> {
    fid: Vec<u16>,
    total: u32,
    index: u32,
    reserved: u32,
    data: &'a [u8],
}

fn parse_chunk(body: &[u8]) -> Option<Chunk<'_>> {
    let mut cursor = Cursor::new(body);
    let fid = cursor.text16()?;
    let total = cursor.u32()?;
    let index = cursor.u32()?;
    let reserved = cursor.u32()?;
    let len = usize::from(cursor.u16()?);
    let data = cursor.take(len)?;
    if !cursor.is_empty() || data.len() != len || len > IMAGE_UPLOAD_CHUNK_BYTES {
        return None;
    }
    Some(Chunk {
        fid,
        total,
        index,
        reserved,
        data,
    })
}

fn parse_finish(plaintext: &[u8]) -> Option<Vec<u16>> {
    let mut cursor = Cursor::new(plaintext);
    let fid = cursor.text16()?;
    cursor.is_empty().then_some(fid)
}

struct Request {
    fid: Vec<u16>,
    file_key: Vec<u16>,
}

fn parse_request(plaintext: &[u8]) -> Option<Request> {
    let mut cursor = Cursor::new(plaintext);
    let fid = cursor.text16()?;
    let file_key = cursor.text16()?;
    let reserved = cursor.u32()?;
    (reserved == 0 && cursor.is_empty()).then_some(Request { fid, file_key })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn is_empty(&self) -> bool {
        self.at == self.bytes.len()
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        let slice = &self.bytes[self.at..end];
        self.at = end;
        Some(slice)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn counted_bytes(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    fn text16(&mut self) -> Option<Vec<u16>> {
        let byte_len = usize::from(self.u16()?);
        let raw = self.take(byte_len)?;
        decode_terminated_text(raw)
    }

    fn text8(&mut self) -> Option<Vec<u16>> {
        let byte_len = usize::from(self.take(1)?[0]);
        let raw = self.take(byte_len)?;
        decode_terminated_text(raw)
    }
}

fn decode_terminated_text(raw: &[u8]) -> Option<Vec<u16>> {
    if raw.len() < 2 || !raw.len().is_multiple_of(2) || raw[raw.len() - 2..] != [0, 0] {
        return None;
    }
    let units: Vec<u16> = raw[..raw.len() - 2]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    (!units.contains(&0)).then_some(units)
}

fn random_16() -> [u8; 16] {
    uuid::Uuid::new_v4().into_bytes()
}

fn random_prefix() -> [u8; 8] {
    let mut prefix = [0_u8; 8];
    prefix.copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..8]);
    prefix
}

fn random_fid() -> Vec<u16> {
    uuid::Uuid::new_v4().to_string().encode_utf16().collect()
}

fn random_key() -> Vec<u16> {
    use std::fmt::Write;
    let mut key = String::with_capacity(32);
    for byte in uuid::Uuid::new_v4().into_bytes() {
        let _ = write!(key, "{byte:02x}");
    }
    key.encode_utf16().collect()
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "loopback file service timed out")
}

fn frame_error(error: FrameError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn stream_error(error: StreamError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use modern_rtx_legacy_protocol::image_fragment::{
        ImageFragmentLimits, parse_image_fragment_body,
    };
    use modern_rtx_legacy_protocol::image_service::ImageRequest;
    use modern_rtx_legacy_protocol::image_upload::{
        UploadApply, build_upload_chunk_body, build_upload_finish_body, upload_apply_plaintext_len,
    };

    const SESSION_KEY: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const TOKEN_KCS: [u8; 16] = [0x33; 16];
    const PREFIX: [u8; 8] = [0x5a, 0xa5, 0x0f, 0xf0, 0x3c, 0xc3, 0x69, 0x96];

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn apply_plaintext(file_size: u32, receiver: &str) -> Vec<u8> {
        let file_name = units("dev-mock.bin");
        let owner: Vec<u16> = Vec::new();
        let receiver = units(receiver);
        UploadApply {
            receiver_count: 1,
            file_size,
            file_name: &file_name,
            owner_text: &owner,
            receiver_text: &receiver,
        }
        .plaintext()
        .expect("apply plaintext")
    }

    fn shared() -> Shared {
        Shared {
            account: "dev-alice".to_string(),
            token: vec![0x11; 48],
            token_kcs: TOKEN_KCS,
            challenge: 0x0102_0304,
            faults: Arc::new(AttachmentFaultQueue::default()),
            store: Mutex::new(FileStore::default()),
            counters: Counters::default(),
            active: AtomicUsize::new(0),
        }
    }

    #[test]
    fn the_handshake_body_round_trips_the_production_builder() {
        let challenge_plain = build_image_challenge(0x0102_0304);
        let challenge = encrypt2(&challenge_plain, &TOKEN_KCS, PREFIX);
        let body =
            modern_rtx_legacy_protocol::info_server::build_handshake_body(&[0x11; 48], &challenge)
                .expect("handshake body");
        let (token, parsed_challenge) = parse_handshake_body(&body).expect("parse");
        assert_eq!(token, &[0x11; 48]);
        assert_eq!(parsed_challenge, &challenge[..]);
        assert!(parse_handshake_body(&body[..body.len() - 1]).is_none());
    }

    #[test]
    fn the_challenge_must_open_to_the_session_first_u32() {
        let shared = shared();
        let challenge = encrypt2(&build_image_challenge(0x0102_0304), &TOKEN_KCS, PREFIX);
        assert!(challenge_matches(&challenge, &shared));

        let other = encrypt2(&build_image_challenge(0x0102_0305), &TOKEN_KCS, PREFIX);
        assert!(!challenge_matches(&other, &shared));
        let wrong_key = encrypt2(&build_image_challenge(0x0102_0304), &[0x44; 16], PREFIX);
        assert!(!challenge_matches(&wrong_key, &shared));
    }

    #[test]
    fn the_apply_parser_matches_the_production_builder_and_bounds() {
        let plaintext = apply_plaintext(4096, "127.0.0.1");
        assert_eq!(
            plaintext.len(),
            upload_apply_plaintext_len(12, 0, 9).expect("length")
        );
        let apply = parse_apply(&plaintext).expect("apply");
        assert_eq!(apply.receiver_count, 1);
        assert_eq!(apply.file_size, 4096);
        assert_eq!(apply.file_name, units("dev-mock.bin"));
        assert!(apply.receiver_text == units("127.0.0.1"));
        assert!(apply.is_valid(Ipv4Addr::LOCALHOST));
        assert!(!apply.is_valid(Ipv4Addr::new(10, 0, 0, 1)));

        // A different receiver is data, not the dialled address.
        assert!(
            !parse_apply(&apply_plaintext(1, "10.0.0.1"))
                .expect("apply")
                .is_valid(Ipv4Addr::LOCALHOST)
        );
        // Zero or oversized files never reach a grant.
        assert!(
            !parse_apply(&apply_plaintext(0, "127.0.0.1"))
                .expect("apply")
                .is_valid(Ipv4Addr::LOCALHOST)
        );
    }

    #[test]
    fn a_truncated_apply_is_rejected() {
        let plaintext = apply_plaintext(4096, "127.0.0.1");
        assert!(parse_apply(&plaintext[..plaintext.len() - 1]).is_none());
        assert!(parse_apply(&[]).is_none());
    }

    #[test]
    fn the_chunk_parser_matches_the_production_builder() {
        let fid = units("FID-1");
        let body = build_upload_chunk_body(&fid, 3, 1, &[1, 2, 3, 4]).expect("chunk");
        let chunk = parse_chunk(&body).expect("parse");
        assert_eq!(chunk.fid, fid);
        assert_eq!(chunk.total, 3);
        assert_eq!(chunk.index, 1);
        assert_eq!(chunk.reserved, 0);
        assert_eq!(chunk.data, &[1, 2, 3, 4]);

        let too_large = build_upload_chunk_body(&fid, 1, 0, &[0_u8; 1025]);
        assert!(too_large.is_err());
        assert!(parse_chunk(&body[..body.len() - 1]).is_none());
    }

    #[test]
    fn the_finish_parser_matches_the_production_builder() {
        let fid = units("00000000-1111-4222-8333-444444444444");
        let body = build_upload_finish_body(&fid, &Key16::from_bytes(SESSION_KEY), PREFIX)
            .expect("finish");
        let plaintext = decrypt2(&body, &SESSION_KEY).expect("open");
        assert_eq!(parse_finish(&plaintext).as_deref(), Some(fid.as_slice()));
        assert!(parse_finish(&plaintext[..plaintext.len() - 1]).is_none());
    }

    #[test]
    fn the_request_parser_matches_the_production_builder() {
        let fid = units("FID-1");
        let key = units("synthetic-key");
        let request = ImageRequest::new(&fid, &key, &Key16::from_bytes(SESSION_KEY)).expect("new");
        let body = request.body(PREFIX).expect("body");
        let plaintext = decrypt2(&body, &SESSION_KEY).expect("open");
        let parsed = parse_request(&plaintext).expect("parse");
        assert_eq!(parsed.fid, fid);
        assert_eq!(parsed.file_key, key);
        assert!(parse_request(&plaintext[..plaintext.len() - 1]).is_none());
    }

    #[test]
    fn a_sent_fragment_parses_with_the_production_fragment_parser() {
        let fid = units("FID-1");
        let body = build_fragment_body(&fid, 2, 0, &[9, 8, 7]);
        let limits = ImageFragmentLimits {
            max_frame_total: 8192,
            max_name_units: 256,
            max_payload_bytes: DEV_FRAGMENT_BYTES,
            max_fragments: 1024,
            max_image_bytes: MAX_FILE_BYTES,
        };
        let fragment = parse_image_fragment_body(&body, &limits).expect("parse");
        assert_eq!(fragment.name, fid);
        assert_eq!(fragment.total, 2);
        assert_eq!(fragment.index, 0);
        assert_eq!(fragment.payload, &[9, 8, 7]);
    }

    #[test]
    fn the_store_bounds_count_bytes_and_identity() {
        let mut store = FileStore::default();
        let fid = units("FID-1");
        let key = units("KEY-1");
        let transfer = StoredTransfer {
            account: "dev-alice".to_string(),
            key: key.clone(),
            size: 3,
            bytes: vec![1, 2, 3],
        };
        store.insert(fid.clone(), transfer).expect("insert");
        assert!(store.grants("dev-alice", &fid, &key, 3));
        assert!(!store.grants("dev-bob", &fid, &key, 3));
        assert!(!store.grants("dev-alice", &fid, &units("KEY-2"), 3));
        assert!(!store.grants("dev-alice", &fid, &key, 4));
        assert!(store.take("dev-bob", &fid, &key).is_none());
        assert!(store.take("dev-alice", &fid, &key).is_some());
        assert!(!store.grants("dev-alice", &fid, &key, 3));

        for index in 0..MAX_STORED_TRANSFERS {
            store
                .insert(
                    units(&format!("FID-{index}")),
                    StoredTransfer {
                        account: "dev-alice".to_string(),
                        key: key.clone(),
                        size: 1,
                        bytes: vec![0],
                    },
                )
                .expect("insert");
        }
        assert!(
            store
                .insert(
                    units("FID-overflow"),
                    StoredTransfer {
                        account: "dev-alice".to_string(),
                        key: key.clone(),
                        size: 1,
                        bytes: vec![0],
                    },
                )
                .is_err()
        );
    }

    #[test]
    fn an_abandoned_grant_is_released_only_for_its_owning_account() {
        let shared = Shared::for_test("dev-alice");
        let fid = units("FID-1");
        let key = units("KEY-1");
        shared.grant_for_test("dev-alice", &fid, &key, 3);
        {
            let _guard = UploadGrant::new(Arc::clone(&shared), fid.clone());
        }
        assert!(!shared.grant("dev-alice", &fid, &key, 3));

        shared.grant_for_test("dev-alice", &fid, &key, 3);
        {
            let mut guard = UploadGrant::new(Arc::clone(&shared), fid.clone());
            guard.retain();
        }
        assert!(shared.grant("dev-alice", &fid, &key, 3));

        let foreign_fid = units("FID-2");
        shared.grant_for_test("dev-bob", &foreign_fid, &key, 3);
        {
            let _guard = UploadGrant::new(Arc::clone(&shared), fid.clone());
        }
        assert!(
            shared
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .grants("dev-bob", &foreign_fid, &key, 3),
            "another account's grant must survive"
        );
    }

    #[test]
    fn a_download_lease_releases_only_its_own_grant() {
        let shared = Shared::for_test("dev-alice");
        let fid = units("FID-1");
        let key = units("KEY-1");
        shared.grant_for_test("dev-alice", &fid, &key, 3);
        {
            let _lease = DownloadLease::new(Arc::clone(&shared), &fid, &key);
        }
        assert!(!shared.grant("dev-alice", &fid, &key, 3));

        shared.grant_for_test("dev-alice", &fid, &key, 3);
        {
            let _lease = DownloadLease::new(Arc::clone(&shared), &fid, &units("KEY-2"));
        }
        assert!(
            shared.grant("dev-alice", &fid, &key, 3),
            "a stale descriptor KEY must not release the grant"
        );

        let foreign_fid = units("FID-2");
        shared.grant_for_test("dev-bob", &foreign_fid, &key, 3);
        {
            let _lease = DownloadLease::new(Arc::clone(&shared), &foreign_fid, &key);
        }
        assert!(
            shared
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .grants("dev-bob", &foreign_fid, &key, 3),
            "another account's grant must survive"
        );
    }

    #[test]
    fn faults_are_direction_scoped_and_consumed_once() {
        let queue = AttachmentFaultQueue::default();
        queue.set("dev-alice", Some(DevAttachmentFault::DownloadRefused));
        assert!(queue.take_upload("dev-alice").is_none());
        assert_eq!(
            queue.take_download("dev-alice"),
            Some(DevAttachmentFault::DownloadRefused)
        );
        assert_eq!(queue.take_download("dev-alice"), None);

        queue.set("dev-alice", Some(DevAttachmentFault::UploadDrop));
        assert!(queue.take_download("dev-alice").is_none());
        assert_eq!(
            queue.take_upload("dev-alice"),
            Some(DevAttachmentFault::UploadDrop)
        );
        assert_eq!(queue.get("dev-alice"), None);
    }

    #[test]
    fn fault_names_round_trip() {
        for fault in [
            DevAttachmentFault::UploadRefused,
            DevAttachmentFault::UploadDrop,
            DevAttachmentFault::DownloadRefused,
            DevAttachmentFault::DownloadTruncate,
            DevAttachmentFault::DownloadSizeMismatch,
            DevAttachmentFault::DownloadDelay,
        ] {
            assert_eq!(DevAttachmentFault::parse(fault.as_str()), Some(fault));
        }
        assert_eq!(DevAttachmentFault::parse("other"), None);
    }

    #[test]
    fn the_chunk_length_schedule_matches_the_upload_count() {
        for size in [1_u32, 1024, 1025, 4096, 4097] {
            let total = upload_chunk_count(size);
            let sum: usize = (0..total)
                .map(|index| expected_chunk_len(size, index))
                .sum();
            assert_eq!(sum, size as usize);
        }
    }
}
