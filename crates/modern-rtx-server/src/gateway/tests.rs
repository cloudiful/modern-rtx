use super::*;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

mod attachments;
mod collector;
mod deferred;
mod delivery;
mod directory;
mod generation;
mod live_images;
mod offline_body;
mod offline_pull;
mod offline_queue;
mod tracing;
mod transport;

/// A sink that only records how often an image was re-announced.
#[derive(Default)]
struct RecordingSink {
    ready: AtomicUsize,
}

#[async_trait::async_trait]
impl InboundSink for RecordingSink {
    async fn deliver_inbound(&self, _message: InboundMessage) -> Option<String> {
        None
    }

    async fn attachment_ready(
        &self,
        _account_id: &str,
        _message_id: &str,
    ) -> AttachmentAnnouncement {
        self.ready.fetch_add(1, Ordering::AcqRel);
        AttachmentAnnouncement::Published
    }
}

fn test_transport() -> TransportConfig {
    TransportConfig {
        max_frame_total: 8192,
        max_received_bytes: 1024 * 1024,
        max_sent_bytes: 1024 * 1024,
        max_received_frames: 64,
        max_sent_frames: 64,
        connect_timeout: Duration::from_secs(1),
        read_timeout: Duration::from_secs(1),
        write_timeout: Duration::from_secs(1),
        overall_timeout: Duration::from_secs(5),
    }
}

/// A session backed by a real loopback socket pair, with no peer traffic.
async fn live_session_fixture(host: &str) -> Arc<LiveSession> {
    live_session_fixture_opaque(host, 0).await
}

/// Like [`live_session_fixture`], with an explicit `0x0400` first `BE32`.
async fn live_session_fixture_opaque(host: &str, opaque_dword: u32) -> Arc<LiveSession> {
    live_session_fixture_full(
        host,
        8000,
        "fixture-account",
        LegacyBinding::new([0_u8; 16], Some([0_u8; 16]), None),
        0,
        test_transport(),
        false,
        None,
        opaque_dword,
    )
    .await
    .0
}

fn queued_attachment(declared_bytes: usize) -> QueuedAttachment {
    QueuedAttachment {
        account: "fixture-account".to_string(),
        message_id: "fixture-message".to_string(),
        sink: Arc::new(RecordingSink::default()),
        declared_bytes,
        queued_at: tokio::time::Instant::now(),
        completion: None,
        batch: None,
        queue_attempts: 0,
        kind: QueuedKind::Live(Vec::new()),
    }
}

/// A transfer that really reaches the 8003 codec and can stall on a peer.
fn queued_transfer(port: u16, message_id: &str) -> QueuedAttachment {
    let transfer = AttachmentTransferMetadata {
        kind: AttachmentKind::Image,
        index: 0,
        pos: 0,
        hash: Vec::new(),
        file_name: "fixture.png".encode_utf16().collect(),
        file_size: 128,
        trans_type: 1,
        fseq: 1,
        fid: "fixture-fid".encode_utf16().collect(),
        file_server_ip: std::net::Ipv4Addr::LOCALHOST,
        file_server_port: port,
        fs_domain: Vec::new(),
    };
    QueuedAttachment {
        account: "fixture-account".to_string(),
        message_id: message_id.to_string(),
        sink: Arc::new(RecordingSink::default()),
        declared_bytes: 128,
        queued_at: tokio::time::Instant::now(),
        completion: None,
        batch: None,
        queue_attempts: 0,
        kind: QueuedKind::Live(vec![("fixture-key".encode_utf16().collect(), transfer)]),
    }
}

async fn read_peer_frame(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut head = [0_u8; 3];
    stream.read_exact(&mut head).await.expect("read frame head");
    let total = u16::from_be_bytes([head[1], head[2]]) as usize;
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(&head);
    frame.resize(total, 0);
    stream
        .read_exact(&mut frame[3..])
        .await
        .expect("read frame body");
    frame
}

fn queued_len(session: &LiveSession) -> usize {
    session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .items
        .len()
}

async fn wait_idle(session: &LiveSession) -> bool {
    for _ in 0..200 {
        if session.attachment_active.load(Ordering::Acquire) == 0 && queued_len(session) == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

fn offline_expectation(
    msg_id: &str,
    create_time: Option<u32>,
    title: &str,
    stored_message_id: &str,
) -> OfflineExpectation {
    OfflineExpectation {
        offline_msg_id: msg_id.to_string(),
        create_time,
        title: title.to_string(),
        sender: "peer".to_string(),
        receivers: "peer;acct".to_string(),
        stored_message_id: stored_message_id.to_string(),
    }
}

fn offline_queued(session: &LiveSession) -> usize {
    session
        .attachment_queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .items
        .iter()
        .filter(|item| matches!(item.kind, QueuedKind::Offline { .. }))
        .count()
}

fn index_entry(
    msg_id: &str,
    create_time: Option<u64>,
    title: &str,
    addr: u64,
) -> modern_rtx_legacy_protocol::offline_index::OfflineIndexEntry {
    modern_rtx_legacy_protocol::offline_index::OfflineIndexEntry {
        msg_id: msg_id.to_string(),
        addr,
        len: 1,
        create_time,
        title: Some(title.to_string()),
        sender: Some("peer".to_string()),
        receivers: Some("peer;acct".to_string()),
        record_type: None,
    }
}

/// Builds the shared state the resolver test needs.
fn resolver_inner() -> Inner {
    resolver_inner_with(IMAGE_QUEUE_TIMEOUT, IMAGE_SERVER_PORT)
}

/// Writes one account's legacy config and binding into the test store.
async fn store_legacy_binding(
    inner: &Inner,
    account: &str,
    config: LegacyConfig,
    binding: LegacyBinding,
) {
    let now = time::OffsetDateTime::now_utc();
    inner
        .store
        .upsert_account(account, account, modern_rtx_protocol::Realm::Rtx, now)
        .await
        .expect("upsert the test account");
    inner
        .store
        .bind_legacy(account, binding, config, now)
        .await
        .expect("write the test legacy binding");
}

fn fixture_config() -> LegacyConfig {
    LegacyConfig {
        rtx_host: "127.0.0.1".to_string(),
        rtx_port: 8000,
        rtx_account: "fixture-account".to_string(),
    }
}

fn fixture_binding(byte: u8) -> LegacyBinding {
    LegacyBinding::new([byte; 16], Some([byte; 16]), Some(7))
}

fn resolver_inner_with(queue_timeout: Duration, server_port: u16) -> Inner {
    resolver_inner_with_ports(
        queue_timeout,
        server_port,
        crate::offline_fetch::OFFLINE_SERVER_PORT,
    )
}

fn resolver_inner_with_ports(
    queue_timeout: Duration,
    server_port: u16,
    offline_port: u16,
) -> Inner {
    resolver_inner_with_body_timeout(
        queue_timeout,
        server_port,
        offline_port,
        OFFLINE_BODY_TIMEOUT,
    )
}

fn resolver_inner_with_body_timeout(
    queue_timeout: Duration,
    server_port: u16,
    offline_port: u16,
    body_timeout: Duration,
) -> Inner {
    resolver_inner_with_tuning(
        queue_timeout,
        server_port,
        offline_port,
        body_timeout,
        OfflinePullTuning::default(),
    )
}

fn resolver_inner_with_tuning(
    queue_timeout: Duration,
    server_port: u16,
    offline_port: u16,
    body_timeout: Duration,
    offline_pull: OfflinePullTuning,
) -> Inner {
    Inner {
        store: Arc::new(crate::store::MemoryStore::new()),
        limits: LiveGatewayLimits::default(),
        endpoint: RtxEndpoint::parse(Some("127.0.0.1"), Some("8000")).expect("test endpoint"),
        slots: Mutex::new(HashMap::new()),
        next_key_seed: AtomicU32::new(0),
        next_send_id: AtomicU64::new(1),
        sink: std::sync::OnceLock::new(),
        skips: SkipCounters::default(),
        probe: std::sync::Mutex::new(None),
        offline: std::sync::Mutex::new(None),
        offline_admission: Arc::new(OfflineAdmission::new()),
        image_coord: Arc::new(ImageCoordinator {
            store: Arc::new(crate::store::MemoryStore::new()),
            connect_timeout: Duration::from_secs(5),
            server_port,
            offline_port,
            queue_timeout,
            body_timeout,
        }),
        offline_pull,
        inbound_deliveries: std::sync::Mutex::new(HashMap::new()),
        inbound_delivery_pending: Arc::new(AtomicUsize::new(0)),
        live_attachments: std::sync::Mutex::new(HashMap::new()),
    }
}

const LOOPBACK_TOKEN: &[u8] = b"fixture-offline-body-token";
const LOOPBACK_TOKEN_KCS: [u8; 16] = [
    0x20, 0x42, 0x64, 0x86, 0xa8, 0xca, 0xec, 0x0e, 0x13, 0x35, 0x57, 0x79, 0x9b, 0xbd, 0xdf, 0xf1,
];
const OFFLINE_BODY_SESSION_KEY: [u8; 16] = [
    0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa,
];
const IMAGE_BODY_SESSION_KEY: [u8; 16] = [
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];
const LOOPBACK_FID: &str = "{aaaaaaaa-0000-1111-2222-333333333333}";
const LOOPBACK_KEY: &str = "fixture-offline-key";
const LOOPBACK_IMAGE: &[u8] = b"\x89PNG\r\n\x1a\nfixture-offline-image-payload";
const STORED_ROW: &str = "stored-offline-body";

async fn read_packet(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut head = [0_u8; 3];
    stream.read_exact(&mut head).await.ok()?;
    let total = usize::from(u16::from_be_bytes([head[1], head[2]]));
    let mut frame = vec![0_u8; total];
    frame[..3].copy_from_slice(&head);
    stream.read_exact(&mut frame[3..]).await.ok()?;
    Some(frame)
}

async fn write_packet(stream: &mut tokio::net::TcpStream, command: u16, body: &[u8]) -> Option<()> {
    use tokio::io::AsyncWriteExt;
    let frame = modern_rtx_legacy_protocol::info_server::packet::encode(command, body).ok()?;
    stream.write_all(&frame).await.ok()
}

fn wide_z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(core::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn take_wide_string(body: &[u8], offset: &mut usize) -> String {
    let len = usize::from(u16::from_be_bytes([body[*offset], body[*offset + 1]]));
    *offset += 2;
    let end = *offset + len;
    let units: Vec<u16> = body[*offset..end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    *offset = end;
    String::from_utf16_lossy(&units)
}

fn escape_xml(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(character),
        }
    }
    out
}

/// The zlib-compressed RTXCData body an offline image slice carries.
fn offline_image_slice(size: u32) -> Vec<u8> {
    let inner = format!(
        "<RTXMsg Ver=\"1.0\">\r\n<Content>\r\n<Txt>picture</Txt>\r\n\
<Font Name=\"Arial\" CharSet=\"134\" PAF=\"49\" Size=\"9\" YOffset=\"0\" Effects=\"0\" Color=\"0\"/>\r\n\
<Obj><Img Index=\"0\" Pos=\"0\" Hash=\"\" FileName=\"shot.png\" FileSize=\"{size}\" \
TransType=\"1\" FSeq=\"20\" FID=\"{LOOPBACK_FID}\" KEY=\"{LOOPBACK_KEY}\" FSIP=\"16909060\" \
FSP=\"4242\" FSDomain=\"192.0.2.1\"/></Obj>\r\n\
</Content>\r\n</RTXMsg>"
    );
    let mut raw = 16_u32.to_le_bytes().to_vec();
    raw.extend(0xc0_u8..=0xcf);
    let document = format!(
        "<RTXCData>\
<Item Key=\"Mode\" Type=\"Long\">0</Item>\
<Item Key=\"Content\" Type=\"String\">{}</Item>\
<Item Key=\"Initiator\" Type=\"String\">peer</Item>\
<Item Key=\"Key\" Type=\"String\">{{aaaaaaaa-0000-1111-2222-333333333333}}</Item>\
<Item Key=\"Title\" Type=\"String\">picture</Item>\
<Item Key=\"im_message_id\" Type=\"Buffer\">{}</Item>\
</RTXCData>",
        escape_xml(&inner),
        base64(&raw)
    );
    miniz_oxide::deflate::compress_to_vec_zlib(&wide_z(&document), 6)
}

fn base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn offline_index_document(len: u64) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\"?><OffMsgIndexData Count=\"1\">\
<OffMsgRec CreateTime=\"10\" Addr=\"0\" Len=\"{len}\" \
Title=\"&lt;图片: a.png&gt;\" MsgID=\"{{THREAD}}\"/>\
</OffMsgIndexData>"
    )
    .into_bytes()
}

/// Builds an index for several records of one offline thread.
///
/// Each record gets its own `CreateTime`, so `(MsgID, CreateTime)` matches
/// exactly one of them.
fn offline_index_document_for(slices: &[Vec<u8>], times: &[u32]) -> Vec<u8> {
    let mut records = String::new();
    let mut addr = 0_u64;
    for (slice, time) in slices.iter().zip(times) {
        records.push_str(&format!(
            "<OffMsgRec CreateTime=\"{time}\" Addr=\"{addr}\" Len=\"{}\" \
Title=\"&lt;图片: a.png&gt;\" MsgID=\"{{THREAD}}\"/>",
            slice.len()
        ));
        addr += slice.len() as u64;
    }
    format!(
        "<?xml version=\"1.0\"?><OffMsgIndexData Count=\"{}\">{records}</OffMsgIndexData>",
        slices.len()
    )
    .into_bytes()
}

/// A loopback 8003 peer that delays each served transfer and records how
/// many connections it accepted and how many ran at once.
struct SlowImagePeer {
    port: u16,
    connections: Arc<AtomicUsize>,
    /// Transfers that actually completed a fragment reply.
    served: Arc<AtomicUsize>,
    max_active: Arc<AtomicUsize>,
}

async fn spawn_slow_image_loopback(bytes: Vec<u8>, delay: Duration) -> SlowImagePeer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow 8003 loopback");
    let port = listener.local_addr().expect("8003 address").port();
    let connections = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    {
        let connections = Arc::clone(&connections);
        let served = Arc::clone(&served);
        let active = Arc::clone(&active);
        let max_active = Arc::clone(&max_active);
        tokio::spawn(async move {
            while let Ok((mut stream, _peer)) = listener.accept().await {
                connections.fetch_add(1, Ordering::AcqRel);
                let bytes = bytes.clone();
                let served = Arc::clone(&served);
                let active = Arc::clone(&active);
                let max_active = Arc::clone(&max_active);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    // Count only the window in which the peer is actually
                    // serving; connections the client already cancelled drop
                    // out of the handshake immediately and do not inflate
                    // the concurrency bound.
                    let now = active.fetch_add(1, Ordering::AcqRel) + 1;
                    max_active.fetch_max(now, Ordering::AcqRel);
                    if serve_image_connection(&mut stream, bytes).await.is_some() {
                        served.fetch_add(1, Ordering::AcqRel);
                    }
                    active.fetch_sub(1, Ordering::AcqRel);
                });
            }
        });
    }
    SlowImagePeer {
        port,
        connections,
        served,
        max_active,
    }
}

// ---------------------------------------------------------------------
// Synthetic port-8000 offline replies for the pull continuation test.
// ---------------------------------------------------------------------

const PULL_ACCOUNT: &str = "acct";
const PULL_PEER: &str = "peer";
const PULL_MSG_ID: &str = "{THREAD}";
const PULL_GUID: &str = "{4d36e96e-e325-11ce-bfc1-08002be10318}";

fn push_u8_wide(out: &mut Vec<u8>, text: &str) {
    let bytes: Vec<u8> = text
        .encode_utf16()
        .chain(core::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    out.push(u8::try_from(bytes.len()).expect("field fits the u8 count"));
    out.extend_from_slice(&bytes);
}

fn push_u16_wide(out: &mut Vec<u8>, text: &str) {
    let bytes: Vec<u8> = text
        .encode_utf16()
        .chain(core::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    out.extend_from_slice(
        &u16::try_from(bytes.len())
            .expect("field fits the u16 count")
            .to_be_bytes(),
    );
    out.extend_from_slice(&bytes);
}

fn offline_envelope(account: &str) -> (Vec<u8>, usize) {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x22, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    body.extend_from_slice(&1_700_000_000_u32.to_be_bytes());
    push_u8_wide(&mut body, OFFMSG_MODULE_CLASS);
    push_u16_wide(&mut body, OFFMSG_MODULE_CLASS);
    push_u8_wide(&mut body, PULL_GUID);
    push_u16_wide(&mut body, account);
    body.push(1);
    body.push(0x01);
    let length_at = body.len();
    body.extend_from_slice(&[0, 0]);
    (body, length_at)
}

fn finish_envelope(mut body: Vec<u8>, length_at: usize) -> Vec<u8> {
    let declared = u16::try_from(body.len() - (length_at + 2)).expect("record fits a u16");
    body[length_at..length_at + 2].copy_from_slice(&declared.to_be_bytes());
    body
}

fn offline_count_body(account: &str, count: u32) -> Vec<u8> {
    let (mut body, length_at) = offline_envelope(account);
    push_u8_wide(&mut body, OFFMSG_COUNT_COMMAND);
    body.push(0);
    let document = format!(
        "<RTXCData><Item Key=\"Command\" Type=\"String\">{OFFMSG_COUNT_COMMAND}</Item>\0\0\
         <Item Key=\"Count\" Type=\"Long\">{count}</Item>\0\0</RTXCData>"
    );
    body.extend(document.encode_utf16().flat_map(u16::to_le_bytes));
    finish_envelope(body, length_at)
}

/// Builds one image-placeholder record with an explicit `CreateTime`.
fn offline_record_body_at(account: &str, create_time: u32, title: &str) -> Vec<u8> {
    let (mut body, length_at) = offline_envelope(account);
    push_u8_wide(&mut body, OFFMSG_INDEX_COMMAND);
    body.push(0);
    push_u8_wide(&mut body, PULL_MSG_ID);
    push_u8_wide(&mut body, "Tencent.RTX.IM");
    push_u16_wide(&mut body, &format!("{PULL_PEER};{account}"));
    let title_payload: Vec<u8> = title
        .encode_utf16()
        .chain(core::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    body.push(u8::try_from(title_payload.len()).expect("title fits the u8 count"));
    body.extend_from_slice(&title_payload);
    // Trailing block: marker, message kind (2: placeholder), CreateTime.
    body.push(0x02);
    body.extend_from_slice(&2_u32.to_be_bytes());
    body.extend_from_slice(&create_time.to_be_bytes());
    finish_envelope(body, length_at)
}

/// Wraps a `0x0c01` plaintext in the level-2 protection this client reads.
fn protected_c01(key: &Key16, plaintext: &[u8], sequence: u16, opaque: u32) -> Vec<u8> {
    let total = envelope_len(plaintext.len()).expect("bounded plaintext length");
    let padding = total - plaintext.len() - 10;
    let entropy = vec![0_u8; padding + 3];
    let protected =
        protect_level(ProtectionLevel::Level2, plaintext, key, &entropy).expect("protect body");
    encode(
        &FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: MESSAGE_C01_COMMAND,
            sequence,
            opaque,
        },
        &protected,
    )
    .expect("encode frame")
}

/// A sink that stores offline records and counts image announcements.
struct StoringSink {
    store: Arc<dyn Store>,
    ids: std::sync::Mutex<Vec<String>>,
    ready: AtomicUsize,
}

impl StoringSink {
    fn new(store: Arc<dyn Store>) -> Self {
        Self {
            store,
            ids: std::sync::Mutex::new(Vec::new()),
            ready: AtomicUsize::new(0),
        }
    }

    fn ids(&self) -> Vec<String> {
        self.ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

#[async_trait::async_trait]
impl InboundSink for StoringSink {
    async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
        let key = message.message_id.key_text();
        let client_message_id = format!("offline:{key}");
        let stored = self
            .store
            .insert_message(
                crate::store::NewMessage {
                    message_id: &key,
                    sender_id: &message.peer,
                    recipient_id: &message.account_id,
                    client_message_id: &client_message_id,
                    body: &message.text,
                    route: modern_rtx_protocol::Route::LegacyInbound,
                    gateway_outcome: modern_rtx_protocol::GatewayOutcome::Received,
                    created_at: OffsetDateTime::now_utc(),
                },
                100,
            )
            .await
            .ok()?;
        let mut ids = self
            .ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !ids.iter().any(|id| id == &stored.message_id) {
            ids.push(stored.message_id.clone());
        }
        Some(stored.message_id)
    }

    async fn attachment_ready(
        &self,
        _account_id: &str,
        _message_id: &str,
    ) -> AttachmentAnnouncement {
        self.ready.fetch_add(1, Ordering::AcqRel);
        AttachmentAnnouncement::Published
    }
}

/// A sink whose image announcements wait for the test to open a gate.
///
/// It lets a test hold the batch inside `attachment_ready`, after the store write
/// has already succeeded, and cancel it there.
struct PausedSink {
    inner: StoringSink,
    entered: AtomicUsize,
    announced: AtomicUsize,
    gate: watch::Sender<bool>,
}

impl PausedSink {
    fn new(store: Arc<dyn Store>) -> Self {
        Self {
            inner: StoringSink::new(store),
            entered: AtomicUsize::new(0),
            announced: AtomicUsize::new(0),
            gate: watch::channel(false).0,
        }
    }

    fn open(&self) {
        self.gate.send_replace(true);
    }

    fn entered(&self) -> usize {
        self.entered.load(Ordering::Acquire)
    }

    fn announced(&self) -> usize {
        self.announced.load(Ordering::Acquire)
    }

    fn ids(&self) -> Vec<String> {
        self.inner.ids()
    }
}

#[async_trait::async_trait]
impl InboundSink for PausedSink {
    async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
        self.inner.deliver_inbound(message).await
    }

    async fn attachment_ready(&self, account_id: &str, message_id: &str) -> AttachmentAnnouncement {
        self.entered.fetch_add(1, Ordering::AcqRel);
        let mut gate = self.gate.subscribe();
        while !*gate.borrow() {
            if gate.changed().await.is_err() {
                return AttachmentAnnouncement::Failed;
            }
        }
        let delivered = self.inner.attachment_ready(account_id, message_id).await;
        if delivered == AttachmentAnnouncement::Published {
            self.announced.fetch_add(1, Ordering::AcqRel);
        }
        delivered
    }
}

/// A sink whose first few refreshed-row announcements fail, then succeed.
///
/// Models a transient store read failure: the image is already persisted,
/// but the announcement could not be delivered until a later attempt.
struct FlakyReadySink {
    inner: StoringSink,
    failures_remaining: AtomicUsize,
    attempts: AtomicUsize,
    delivered: AtomicUsize,
}

impl FlakyReadySink {
    fn new(store: Arc<dyn Store>, failures: usize) -> Self {
        Self {
            inner: StoringSink::new(store),
            failures_remaining: AtomicUsize::new(failures),
            attempts: AtomicUsize::new(0),
            delivered: AtomicUsize::new(0),
        }
    }

    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::Acquire)
    }

    fn delivered(&self) -> usize {
        self.delivered.load(Ordering::Acquire)
    }

    fn ids(&self) -> Vec<String> {
        self.inner.ids()
    }
}

#[async_trait::async_trait]
impl InboundSink for FlakyReadySink {
    async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
        self.inner.deliver_inbound(message).await
    }

    async fn attachment_ready(&self, account_id: &str, message_id: &str) -> AttachmentAnnouncement {
        self.attempts.fetch_add(1, Ordering::AcqRel);
        let remaining = self.failures_remaining.load(Ordering::Acquire);
        if remaining > 0 {
            self.failures_remaining
                .store(remaining - 1, Ordering::Release);
            return AttachmentAnnouncement::Failed;
        }
        let outcome = self.inner.attachment_ready(account_id, message_id).await;
        if outcome == AttachmentAnnouncement::Published {
            self.delivered.fetch_add(1, Ordering::AcqRel);
        }
        outcome
    }
}

/// A sink that stalls record delivery for one account, then delegates.
///
/// Used to prove the record phase as a whole is bounded: the stalled pull
/// must release the collector so the next queued account proceeds.
struct StallingAccountSink {
    inner: StoringSink,
    stalled_account: &'static str,
    entered: AtomicUsize,
    gate: watch::Sender<bool>,
}

impl StallingAccountSink {
    fn new(store: Arc<dyn Store>, stalled_account: &'static str) -> Self {
        Self {
            inner: StoringSink::new(store),
            stalled_account,
            entered: AtomicUsize::new(0),
            gate: watch::channel(false).0,
        }
    }

    fn entered(&self) -> usize {
        self.entered.load(Ordering::Acquire)
    }

    fn open(&self) {
        self.gate.send_replace(true);
    }

    fn ids(&self) -> Vec<String> {
        self.inner.ids()
    }
}

#[async_trait::async_trait]
impl InboundSink for StallingAccountSink {
    async fn deliver_inbound(&self, message: InboundMessage) -> Option<String> {
        let first = self.entered.fetch_add(1, Ordering::AcqRel) == 0;
        if message.account_id == self.stalled_account && first {
            let mut gate = self.gate.subscribe();
            while !*gate.borrow() {
                if gate.changed().await.is_err() {
                    return None;
                }
            }
        }
        self.inner.deliver_inbound(message).await
    }

    async fn attachment_ready(&self, account_id: &str, message_id: &str) -> AttachmentAnnouncement {
        self.inner.attachment_ready(account_id, message_id).await
    }
}

/// A sink whose delivery parks until the future is dropped or gated open.
///
/// It records whether the parked future was cancelled, which is how an
/// actor drop (unbind or gateway drop) is observed.
struct CancelSink {
    entered: AtomicUsize,
    cancelled: Arc<AtomicBool>,
    gate: watch::Sender<bool>,
}

impl Default for CancelSink {
    fn default() -> Self {
        Self {
            entered: AtomicUsize::new(0),
            cancelled: Arc::new(AtomicBool::new(false)),
            gate: watch::channel(false).0,
        }
    }
}

impl CancelSink {
    fn entered(&self) -> usize {
        self.entered.load(Ordering::Acquire)
    }

    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[async_trait::async_trait]
impl InboundSink for CancelSink {
    async fn deliver_inbound(&self, _message: InboundMessage) -> Option<String> {
        self.entered.fetch_add(1, Ordering::AcqRel);
        let _guard = CancelOnDrop(Arc::clone(&self.cancelled));
        if *self.gate.borrow() {
            return None;
        }
        let mut gate = self.gate.subscribe();
        while !*gate.borrow() {
            if gate.changed().await.is_err() {
                return None;
            }
        }
        None
    }
}

/// Like [`live_session_fixture`], but keeps the peer side of the socket open
/// so a pull can write its module requests without an immediate reset.
async fn live_session_fixture_with_peer(host: &str) -> (Arc<LiveSession>, tokio::net::TcpStream) {
    live_session_fixture_with(host, test_transport(), false, None).await
}

/// Builds a live session over a real loopback socket, with explicit control
/// over the transport budgets, whether the receive half stays in the
/// session, and the peer's receive buffer.
async fn live_session_fixture_with(
    host: &str,
    transport: TransportConfig,
    keep_reader: bool,
    peer_receive_buffer: Option<u32>,
) -> (Arc<LiveSession>, tokio::net::TcpStream) {
    live_session_fixture_full(
        host,
        8000,
        "fixture-account",
        LegacyBinding::new([0_u8; 16], Some([0_u8; 16]), None),
        0,
        transport,
        keep_reader,
        peer_receive_buffer,
        0,
    )
    .await
}

/// Builds a session with a chosen identity/binding/generation over a real
/// loopback socket.
#[allow(clippy::too_many_arguments)]
async fn live_session_fixture_full(
    host: &str,
    port: u16,
    account: &str,
    binding: LegacyBinding,
    generation: u64,
    transport: TransportConfig,
    keep_reader: bool,
    peer_receive_buffer: Option<u32>,
    opaque_dword: u32,
) -> (Arc<LiveSession>, tokio::net::TcpStream) {
    let socket = tokio::net::TcpSocket::new_v4().expect("create fixture socket");
    if let Some(size) = peer_receive_buffer {
        socket
            .set_recv_buffer_size(size)
            .expect("set the fixture receive buffer");
    }
    socket
        .bind("127.0.0.1:0".parse().expect("fixture address"))
        .expect("bind fixture listener");
    let listener = socket.listen(16).expect("listen on the fixture socket");
    let address = listener.local_addr().expect("fixture address");
    let (accepted, connect) =
        tokio::join!(listener.accept(), FramedTcp::connect(address, transport));
    let (peer, _peer_address) = accepted.expect("accept fixture peer");
    let (reader, writer) = connect.expect("connect fixture").split().expect("split");
    let reader = if keep_reader {
        Some(reader)
    } else {
        drop(reader);
        None
    };
    let session = Arc::new(LiveSession {
        writer: Mutex::new(writer),
        reader: Mutex::new(reader),
        pending_replies: Mutex::new(Vec::new()),
        dead: AtomicBool::new(false),
        death: watch::channel(false).0,
        message_key: Key16::from_bytes([0_u8; 16]),
        opaque_dword,
        next_sequence: AtomicU16::new(1),
        session_guid: Vec::new(),
        host: host.to_string(),
        port,
        account: account.to_string(),
        id: next_session_id(),
        binding_generation: AtomicU64::new(generation),
        binding,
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
        announced_attachments: std::sync::Mutex::new(AnnouncedAttachments::default()),
    });
    (session, peer)
}

fn offline_download_reply(name: &str, size: u32) -> Vec<u8> {
    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&0_i32.to_be_bytes());
    plaintext.extend_from_slice(&size.to_be_bytes());
    let units: Vec<u16> = name.encode_utf16().collect();
    plaintext.extend_from_slice(&((units.len() * 2) as u16).to_be_bytes());
    for unit in &units {
        plaintext.extend_from_slice(&unit.to_le_bytes());
    }
    modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
        &plaintext,
        &OFFLINE_BODY_SESSION_KEY,
        prefix8(),
    )
}

/// Serves the 8015 index and file of one offline image message.
///
/// Every connection is independent, so the batch's bounded retries can
/// download the same pair again.
async fn spawn_offline_loopback(index: Vec<u8>, file: Vec<u8>) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 8015 loopback");
    let port = listener.local_addr().expect("8015 address").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                break;
            };
            let index = index.clone();
            let file = file.clone();
            tokio::spawn(async move {
                let _ = serve_offline_connection(&mut stream, index, file).await;
            });
        }
    });
    port
}

async fn serve_offline_connection(
    stream: &mut tokio::net::TcpStream,
    index: Vec<u8>,
    file: Vec<u8>,
) -> Option<()> {
    let handshake = read_packet(stream).await?;
    assert_eq!(
        u16::from_be_bytes([handshake[5], handshake[6]]),
        modern_rtx_legacy_protocol::offline_service::OFFLINE_HANDSHAKE_COMMAND
    );
    let mut plaintext = vec![0_u8; 20];
    plaintext[4..20].copy_from_slice(&OFFLINE_BODY_SESSION_KEY);
    let reply = modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
        &plaintext,
        &LOOPBACK_TOKEN_KCS,
        prefix8(),
    );
    write_packet(
        stream,
        modern_rtx_legacy_protocol::offline_service::OFFLINE_HANDSHAKE_COMMAND,
        &reply,
    )
    .await?;

    let mut current = Vec::new();
    while let Some(request) = read_packet(stream).await {
        let command = u16::from_be_bytes([request[5], request[6]]);
        let body = &request[13..request.len() - 1];
        match command {
            modern_rtx_legacy_protocol::offline_service::OFFLINE_DOWNLOAD_COMMAND => {
                let opened = modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
                    body,
                    &OFFLINE_BODY_SESSION_KEY,
                )
                .ok()?;
                let mut offset = 0;
                let category = take_wide_string(&opened, &mut offset);
                let _name = take_wide_string(&opened, &mut offset);
                let data = if category == "OffMsgIndex" {
                    &index
                } else {
                    &file
                };
                current = data.clone();
                let reply = offline_download_reply("acct.xml", data.len() as u32);
                write_packet(
                    stream,
                    modern_rtx_legacy_protocol::offline_service::OFFLINE_DOWNLOAD_COMMAND,
                    &reply,
                )
                .await?;
            }
            modern_rtx_legacy_protocol::offline_service::OFFLINE_BLOCK_COMMAND => {
                let opened = modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
                    body,
                    &OFFLINE_BODY_SESSION_KEY,
                )
                .ok()?;
                let index_no = u32::from_be_bytes([opened[0], opened[1], opened[2], opened[3]]);
                let block = modern_rtx_legacy_protocol::offline_service::OFFLINE_BLOCK_SIZE;
                let start = index_no as usize * block;
                let end = (start + block).min(current.len());
                let chunk = current.get(start..end).unwrap_or(&[]);
                let mut reply = Vec::new();
                reply.extend_from_slice(&index_no.to_be_bytes());
                reply.extend_from_slice(&0_i32.to_be_bytes());
                reply.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                reply.extend_from_slice(chunk);
                write_packet(
                    stream,
                    modern_rtx_legacy_protocol::offline_service::OFFLINE_BLOCK_COMMAND,
                    &reply,
                )
                .await?;
            }
            _ => return None,
        }
    }
    Some(())
}

/// Serves one complete 8003 image transfer.
async fn spawn_image_loopback(bytes: Vec<u8>) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 8003 loopback");
    let port = listener.local_addr().expect("8003 address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            let bytes = bytes.clone();
            tokio::spawn(async move {
                let _ = serve_image_connection(&mut stream, bytes).await;
            });
        }
    });
    port
}

async fn serve_image_connection(stream: &mut tokio::net::TcpStream, bytes: Vec<u8>) -> Option<()> {
    use modern_rtx_legacy_protocol::image_service::{
        IMAGE_FRAGMENT_REPLY_COMMAND, IMAGE_HANDSHAKE_COMMAND, IMAGE_REPLY_PLAINTEXT_LEN,
        IMAGE_REQUEST_COMMAND,
    };

    let handshake = read_packet(stream).await?;
    assert_eq!(
        u16::from_be_bytes([handshake[5], handshake[6]]),
        IMAGE_HANDSHAKE_COMMAND
    );
    let mut plaintext = vec![0_u8; 20];
    plaintext[4..20].copy_from_slice(&IMAGE_BODY_SESSION_KEY);
    let reply = modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
        &plaintext,
        &LOOPBACK_TOKEN_KCS,
        prefix8(),
    );
    write_packet(stream, IMAGE_HANDSHAKE_COMMAND, &reply).await?;

    let request = read_packet(stream).await?;
    assert_eq!(
        u16::from_be_bytes([request[5], request[6]]),
        IMAGE_REQUEST_COMMAND
    );
    let _ = modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
        &request[13..request.len() - 1],
        &IMAGE_BODY_SESSION_KEY,
    )
    .ok()?;
    let reply = modern_rtx_legacy_protocol::info_server::symmetry::encrypt2(
        &[0_u8; IMAGE_REPLY_PLAINTEXT_LEN],
        &IMAGE_BODY_SESSION_KEY,
        prefix8(),
    );
    write_packet(stream, IMAGE_REQUEST_COMMAND, &reply).await?;

    let name: Vec<u16> = LOOPBACK_FID.encode_utf16().collect();
    let mut fragment = Vec::new();
    fragment.extend_from_slice(&((name.len() * 2 + 2) as u16).to_be_bytes());
    for unit in &name {
        fragment.extend_from_slice(&unit.to_le_bytes());
    }
    fragment.extend_from_slice(&0_u16.to_le_bytes());
    fragment.extend_from_slice(&1_u32.to_be_bytes());
    fragment.extend_from_slice(&0_u32.to_be_bytes());
    fragment.extend_from_slice(&0_u32.to_be_bytes());
    fragment.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    fragment.extend_from_slice(&bytes);
    write_packet(stream, IMAGE_FRAGMENT_REPLY_COMMAND, &fragment).await?;
    Some(())
}

async fn insert_stored_row(inner: &Inner) {
    insert_stored_row_named(inner, STORED_ROW).await;
}

async fn insert_stored_row_named(inner: &Inner, message_id: &str) {
    let client_message_id = format!("im:acct:{message_id}");
    inner
        .image_coord
        .store
        .insert_message(
            crate::store::NewMessage {
                message_id,
                sender_id: "peer",
                recipient_id: "acct",
                client_message_id: &client_message_id,
                body: "<图片: a.png>",
                route: modern_rtx_protocol::Route::LegacyInbound,
                gateway_outcome: modern_rtx_protocol::GatewayOutcome::Received,
                created_at: OffsetDateTime::now_utc(),
            },
            100,
        )
        .await
        .expect("insert the row the image attaches to");
}

fn offline_body_expectation() -> OfflineExpectation {
    offline_expectation("{THREAD}", Some(10), "<图片: a.png>", STORED_ROW)
}

fn delivery_job(
    inner: &Arc<Inner>,
    account: &str,
    generation: u64,
    host: &str,
    index: usize,
    sink: Arc<dyn InboundSink>,
) -> InboundDeliveryJob {
    InboundDeliveryJob::new(
        account.to_string(),
        generation,
        host.to_string(),
        InboundMessage {
            account_id: account.to_string(),
            peer: "peer".to_string(),
            text: format!("{account}-{index}"),
            message_id: InboundMessageId::Chat(
                [u8::try_from(index % 251).expect("small index"); 16],
            ),
            prefix: None,
        },
        Vec::new(),
        sink,
        Arc::clone(&inner.inbound_delivery_pending),
    )
}

fn heartbeat_frame(sequence: u16, opaque: u32) -> Vec<u8> {
    encode(
        &FrameHeader {
            byte0: 0x02,
            byte3: 0x01,
            byte4: 0x01,
            type_word: HEARTBEAT_COMMAND,
            sequence,
            opaque,
        },
        &[],
    )
    .expect("encode heartbeat frame")
}

fn synthetic_chat_frame(
    key: &Key16,
    opaque: u32,
    sequence: u16,
    text: &str,
    message_id: [u8; 16],
) -> Vec<u8> {
    use modern_rtx_legacy_protocol::chat_message::{ChatMessageInput, build_chat_message_body};
    let sender: Vec<u16> = "peer".encode_utf16().collect();
    let receiver: Vec<u16> = "acct".encode_utf16().collect();
    let text_units: Vec<u16> = text.encode_utf16().collect();
    let guid: Vec<u16> = "{11111111-2222-3333-4444-555555555555}"
        .encode_utf16()
        .collect();
    let font: Vec<u16> = "Tahoma".encode_utf16().collect();
    let input = ChatMessageInput {
        own_account: &sender,
        peer_account: &receiver,
        text: &text_units,
        title: &text_units,
        session_guid: &guid,
        font_name: &font,
        im_message_id: &message_id,
        opaque_recipient_bytes: &[0x01],
        unix_seconds: 1_700_000_000,
        value_a7: 0,
        image: None,
        file: None,
    };
    let body = build_chat_message_body(&input).expect("chat body");
    let mut plaintext = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    plaintext.extend_from_slice(&body);
    protected_c01(key, &plaintext, sequence, opaque)
}
