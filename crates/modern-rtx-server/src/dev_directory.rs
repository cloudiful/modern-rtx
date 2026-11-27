//! Dev-only synthetic directory fixture and loopback info-protocol peer.
//!
//! This module exists only under the `dev-mock` feature. It builds a synthetic
//! `UserList` document, wraps it in the evidenced `BQQZIP` container, and serves
//! it from an ephemeral `127.0.0.1:0` listener that speaks the bounded
//! handshake / `cmd 3` / `cmd 4` exchange. The client side is the real
//! [`crate::offline_fetch`] transfer, so the production framing, protection and
//! container decode paths actually execute.
//!
//! Nothing here is a capture. The account names, numbers and department ids are
//! generated deterministically from the requested sizes; the handshake token,
//! `TokenKcs`, session key and encryption prefixes are fresh CSPRNG bytes per
//! transfer and live only in this process's memory. No secret is logged,
//! serialized or written to disk.
//!
//! The peer never emulates a real RTX server: it is loopback-only, it serves one
//! connection and then closes, and it deliberately rejects or truncates the
//! exchange for the `refused` / `truncated` scenarios so the client-side failure
//! path is reachable.

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use miniz_oxide::deflate::compress_to_vec_zlib;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use modern_rtx_legacy_protocol::directory::{
    BQQZIP_MAGIC, MAX_BQQZIP_CONTAINER_BYTES, MAX_DIRECTORY_DEPARTMENTS, MAX_DIRECTORY_MEMBERS,
};
use modern_rtx_legacy_protocol::frame::{FrameHeader, decode, encode};
use modern_rtx_legacy_protocol::info_server::symmetry::encrypt2;
use modern_rtx_legacy_protocol::offline_service::{
    OFFLINE_BLOCK_COMMAND, OFFLINE_BLOCK_SIZE, OFFLINE_DOWNLOAD_COMMAND, OFFLINE_HANDSHAKE_COMMAND,
};
use modern_rtx_legacy_transport::TransportConfig;

use crate::offline_fetch::{
    InfoFetchSequence, InfoFileParams, OfflineFetchLimits, fetch_info_file_bytes,
};

/// The category and identifier the synthetic download is requested under.
///
/// These are synthetic values, not evidence of the real VISITINFO reply: the
/// mock never performs the port-8000 module exchange, so it also owns the
/// `(category, identifier)` pair the peer is asked for.
pub const DEV_DIRECTORY_CATEGORY: &str = "UserList";
/// The synthetic user-list file name.
pub const DEV_DIRECTORY_IDENTIFIER: &str = "UserList_0.zip";

/// Default synthetic member count (small enough to page quickly, large enough
/// to exercise multi-block transport and paging).
pub const DEFAULT_DIRECTORY_MEMBERS: usize = 300;
/// Default synthetic department count.
pub const DEFAULT_DIRECTORY_DEPARTMENTS: usize = 40;

/// Sizes of the synthetic directory fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntheticDirectoryConfig {
    /// Total members, including the fixed sign-in accounts.
    pub members: usize,
    /// Departments the members are distributed across.
    pub departments: usize,
}

impl Default for SyntheticDirectoryConfig {
    fn default() -> Self {
        Self {
            members: DEFAULT_DIRECTORY_MEMBERS,
            departments: DEFAULT_DIRECTORY_DEPARTMENTS,
        }
    }
}

impl SyntheticDirectoryConfig {
    /// Rejects sizes the real parser or store would reject.
    ///
    /// The sign-in accounts are always part of the fixture, so the smallest
    /// accepted member count is their number.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.members < crate::dev_mock::DEV_ACCOUNTS.len() {
            return Err("成员数少于固定合成账号数");
        }
        if self.members > MAX_DIRECTORY_MEMBERS {
            return Err("成员数超出解析上限");
        }
        if self.departments == 0 || self.departments > MAX_DIRECTORY_DEPARTMENTS {
            return Err("部门数超出解析范围");
        }
        Ok(())
    }
}

/// How the synthetic peer behaves for one transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryScenario {
    /// A complete, parseable synthetic roster.
    Seeded,
    /// A complete but empty `UserList` document.
    Empty,
    /// The handshake is answered with a negative status.
    Refused,
    /// The connection is closed when the user-list download is requested.
    Truncated,
    /// The handshake reply is delayed before the successful exchange.
    Delayed,
}

impl DirectoryScenario {
    /// Parses the scenario name used by the dev control route.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "seeded" => Some(Self::Seeded),
            "empty" => Some(Self::Empty),
            "refused" => Some(Self::Refused),
            "truncated" => Some(Self::Truncated),
            "delayed" => Some(Self::Delayed),
            _ => None,
        }
    }

    /// The name the dev control route echoes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Seeded => "seeded",
            Self::Empty => "empty",
            Self::Refused => "refused",
            Self::Truncated => "truncated",
            Self::Delayed => "delayed",
        }
    }
}

/// Builds one synthetic `UserList` document.
///
/// The fixed sign-in accounts are the first members; the rest are directory-only
/// synthetic peers (`acct-…`). UINs and names are derived from the index, and
/// members are distributed round-robin across the departments, so the same
/// configuration always produces the same document.
pub fn synthetic_user_list_xml(config: SyntheticDirectoryConfig, empty: bool) -> String {
    let mut out = String::with_capacity(64 + config.members * 64);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<UserList ProVer=\"1\" DeptVer=\"7\">\n");
    if !empty {
        for department in 0..config.departments {
            out.push_str(&format!("<Dept id=\"d{}\" Ver=\"1\">", department + 1));
            let mut index = department;
            while index < config.members {
                let (nick, name, gender) = synthetic_member(index);
                out.push_str(&format!(
                    "<M UIN=\"{}\" NICK=\"{}\" NAME=\"{}\" GENDER=\"{}\"/>",
                    9000 + index,
                    nick,
                    name,
                    gender
                ));
                index += config.departments;
            }
            out.push_str("</Dept>\n");
        }
    }
    out.push_str("</UserList>\n");
    out
}

/// Whether `name` is one of the directory-only synthetic peers the fixture for
/// `members` produces.
///
/// The fixed sign-in accounts are members too, but they are native accounts and
/// are deliberately not accepted by this predicate: only an `acct-NNNN` peer
/// that the current fixture actually contains qualifies.
pub fn synthetic_peer_exists(members: usize, name: &str) -> bool {
    let Some(rest) = name.strip_prefix("acct-") else {
        return false;
    };
    if rest.len() != 4 || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(number) = rest.parse::<usize>() else {
        return false;
    };
    let Some(index) = number.checked_sub(1) else {
        return false;
    };
    index >= crate::dev_mock::DEV_ACCOUNTS.len() && index < members
}

fn synthetic_member(index: usize) -> (String, String, u8) {
    if let Some((id, display)) = crate::dev_mock::DEV_ACCOUNTS.get(index) {
        return ((*id).to_string(), (*display).to_string(), 1);
    }
    (
        format!("acct-{:04}", index + 1),
        format!("合成成员 {:03}", index + 1),
        u8::from(index.is_multiple_of(2)) + 1,
    )
}

/// Wraps the document in the evidenced `BQQZIP` container.
///
/// The container is `BQQZIP` followed by independent `[u32 LE compressed
/// length | zlib block]` records, one per megabyte of input. The default
/// fixture compresses to more than one `cmd 4` transport block.
pub fn encode_bqqzip(xml: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(xml.len() / 2 + 64);
    out.extend_from_slice(BQQZIP_MAGIC);
    for chunk in xml.chunks(1024 * 1024) {
        let compressed = compress_to_vec_zlib(chunk, 1);
        let declared = u32::try_from(compressed.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(&compressed);
    }
    out
}

/// Fresh per-transfer credentials for the synthetic peer.
///
/// No `Debug`/`Display`: the token, `TokenKcs`, session key and prefixes never
/// reach a log. Every byte comes from `uuid` v4, which is backed by the OS
/// CSPRNG.
struct PeerAuth {
    token: Vec<u8>,
    token_kcs: [u8; 16],
    session_key: [u8; 16],
    challenge_x: u32,
    challenge_prefix: [u8; 8],
    request_prefix: [u8; 8],
}

impl PeerAuth {
    fn generate() -> Self {
        let a = uuid::Uuid::new_v4();
        let b = uuid::Uuid::new_v4();
        let c = uuid::Uuid::new_v4();
        let mut token = Vec::with_capacity(48);
        token.extend_from_slice(a.as_bytes());
        token.extend_from_slice(b.as_bytes());
        token.extend_from_slice(c.as_bytes());
        let d = uuid::Uuid::new_v4();
        let e = uuid::Uuid::new_v4();
        let mut token_kcs = [0_u8; 16];
        token_kcs.copy_from_slice(d.as_bytes());
        let mut session_key = [0_u8; 16];
        session_key.copy_from_slice(e.as_bytes());
        let f = uuid::Uuid::new_v4();
        let mut challenge_prefix = [0_u8; 8];
        challenge_prefix.copy_from_slice(&f.as_bytes()[..8]);
        let g = uuid::Uuid::new_v4();
        let mut request_prefix = [0_u8; 8];
        request_prefix.copy_from_slice(&g.as_bytes()[..8]);
        Self {
            token,
            token_kcs,
            session_key,
            challenge_x: 9000,
            challenge_prefix,
            request_prefix,
        }
    }
}

fn random_prefix() -> [u8; 8] {
    let mut prefix = [0_u8; 8];
    prefix.copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..8]);
    prefix
}

/// Runs one complete synthetic directory transfer and returns the downloaded
/// bytes exactly as the real client would see them.
///
/// The listener is ephemeral loopback and is closed with the task; the caller
/// owns the future, so cancelling or dropping it aborts the peer.
pub async fn run_directory_transfer(
    scenario: DirectoryScenario,
    config: SyntheticDirectoryConfig,
) -> Result<Vec<u8>, crate::offline_fetch::OfflineFetchError> {
    let xml = synthetic_user_list_xml(config, scenario == DirectoryScenario::Empty);
    let payload = encode_bqqzip(xml.as_bytes());
    let payload_len = payload.len();
    let blocks = payload_len.div_ceil(OFFLINE_BLOCK_SIZE);
    let max_blocks = u32::try_from(blocks).unwrap_or(u32::MAX);

    let auth = PeerAuth::generate();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| crate::offline_fetch::OfflineFetchError::NoAddress)?;
    let address = listener
        .local_addr()
        .map_err(|_| crate::offline_fetch::OfflineFetchError::NoAddress)?;

    let params = InfoFileParams {
        addresses: vec![address],
        token: auth.token.clone(),
        token_kcs: auth.token_kcs,
        challenge_x: auth.challenge_x,
        challenge_prefix: auth.challenge_prefix,
        request_prefix: auth.request_prefix,
        transport: TransportConfig {
            max_frame_total: 8192,
            max_received_bytes: payload_len.saturating_add(1024 * 1024),
            max_sent_bytes: 1024 * 1024,
            max_received_frames: blocks.saturating_add(32),
            max_sent_frames: blocks.saturating_add(32),
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(5),
            overall_timeout: Duration::from_secs(60),
        },
        limits: OfflineFetchLimits {
            max_file_bytes: MAX_BQQZIP_CONTAINER_BYTES,
            max_blocks: max_blocks.max(1),
        },
        sequence: InfoFetchSequence::Zero,
    };

    let category = DEV_DIRECTORY_CATEGORY.to_string();
    let identifier = DEV_DIRECTORY_IDENTIFIER.to_string();
    let peer = tokio::spawn(serve_peer(
        listener, auth, scenario, payload, category, identifier,
    ));
    let _guard = AbortOnDrop(peer.abort_handle());
    fetch_info_file_bytes(
        &params,
        DEV_DIRECTORY_CATEGORY,
        DEV_DIRECTORY_IDENTIFIER,
        MAX_BQQZIP_CONTAINER_BYTES,
    )
    .await
}

/// Aborts the owned peer task when the transfer future leaves scope, including
/// on cancellation.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn serve_peer(
    listener: TcpListener,
    auth: PeerAuth,
    scenario: DirectoryScenario,
    payload: Vec<u8>,
    category: String,
    identifier: String,
) {
    let accepted = tokio::time::timeout(Duration::from_secs(10), listener.accept()).await;
    let Ok(Ok((stream, _peer))) = accepted else {
        return;
    };
    // The listener is dropped here: exactly one connection is served.
    drop(listener);
    let _ = tokio::time::timeout(
        Duration::from_secs(45),
        serve_connection(stream, &auth, scenario, &payload, &category, &identifier),
    )
    .await;
}

async fn serve_connection(
    mut stream: TcpStream,
    auth: &PeerAuth,
    scenario: DirectoryScenario,
    payload: &[u8],
    category: &str,
    identifier: &str,
) -> io::Result<()> {
    let Some(handshake) = read_frame(&mut stream).await? else {
        return Ok(());
    };
    let handshake = decode(&handshake, 8192).map_err(invalid_frame)?;
    if handshake.header.type_word != OFFLINE_HANDSHAKE_COMMAND {
        return Ok(());
    }
    let Some((token, _challenge)) = parse_handshake_request(handshake.body) else {
        return Ok(());
    };
    if token != auth.token.as_slice() {
        write_handshake_status(&mut stream, -1).await?;
        return Ok(());
    }
    if scenario == DirectoryScenario::Refused {
        write_handshake_status(&mut stream, -1).await?;
        return Ok(());
    }
    if scenario == DirectoryScenario::Delayed {
        tokio::time::sleep(Duration::from_millis(1200)).await;
    }
    write_handshake_accept(&mut stream, auth).await?;

    let Some(download) = read_frame(&mut stream).await? else {
        return Ok(());
    };
    let download = decode(&download, 8192).map_err(invalid_frame)?;
    if download.header.type_word != OFFLINE_DOWNLOAD_COMMAND {
        return Ok(());
    }
    if scenario == DirectoryScenario::Truncated {
        // Closing before answering surfaces the transport failure the real
        // client maps to `DirectorySyncError::Transport`.
        return Ok(());
    }
    let plaintext = match modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
        download.body,
        &auth.session_key,
    ) {
        Ok(plaintext) => plaintext,
        Err(_) => return Ok(()),
    };
    let Some((requested_category, requested_identifier)) = parse_download_request(&plaintext)
    else {
        return Ok(());
    };
    if requested_category != category || requested_identifier != identifier {
        write_download_status(&mut stream, auth, -1).await?;
        return Ok(());
    }
    write_download_reply(&mut stream, auth, payload.len(), identifier).await?;

    let max_requests = payload.len().div_ceil(OFFLINE_BLOCK_SIZE) + 8;
    for _ in 0..max_requests {
        let Some(block) = read_frame(&mut stream).await? else {
            return Ok(());
        };
        let block = decode(&block, 8192).map_err(invalid_frame)?;
        if block.header.type_word != OFFLINE_BLOCK_COMMAND {
            return Ok(());
        }
        let plaintext = match modern_rtx_legacy_protocol::info_server::symmetry::decrypt2(
            block.body,
            &auth.session_key,
        ) {
            Ok(plaintext) => plaintext,
            Err(_) => return Ok(()),
        };
        if plaintext.len() != 4 {
            return Ok(());
        }
        let index = u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
        let Ok(index_usize) = usize::try_from(index) else {
            return Ok(());
        };
        let start = index_usize.saturating_mul(OFFLINE_BLOCK_SIZE);
        if start >= payload.len() {
            write_block_reply(&mut stream, index, -1, &[]).await?;
            return Ok(());
        }
        let end = (start + OFFLINE_BLOCK_SIZE).min(payload.len());
        write_block_reply(&mut stream, index, 0, &payload[start..end]).await?;
    }
    Ok(())
}

fn invalid_frame(error: modern_rtx_legacy_protocol::frame::FrameError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn parse_handshake_request(body: &[u8]) -> Option<(&[u8], &[u8])> {
    if body.len() < 4 {
        return None;
    }
    let token_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let challenge_start = 2 + token_len;
    if body.len() < challenge_start + 2 {
        return None;
    }
    let token = &body[2..challenge_start];
    let challenge_len = usize::from(u16::from_be_bytes([
        body[challenge_start],
        body[challenge_start + 1],
    ]));
    let challenge_start = challenge_start + 2;
    if body.len() < challenge_start + challenge_len {
        return None;
    }
    Some((
        token,
        &body[challenge_start..challenge_start + challenge_len],
    ))
}

fn parse_download_request(body: &[u8]) -> Option<(String, String)> {
    let (category, rest) = parse_wide_string(body)?;
    let (identifier, _) = parse_wide_string(rest)?;
    Some((category, identifier))
}

fn parse_wide_string(body: &[u8]) -> Option<(String, &[u8])> {
    if body.len() < 2 {
        return None;
    }
    let declared = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if declared < 2 || !declared.is_multiple_of(2) || body.len() < 2 + declared {
        return None;
    }
    let units = &body[2..2 + declared - 2];
    let (pairs, remainder) = units.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let decoded: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    let text = String::from_utf16(&decoded).ok()?;
    Some((text, &body[2 + declared..]))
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
    .map_err(invalid_frame)?;
    stream.write_all(&frame).await
}

async fn write_handshake_status(stream: &mut TcpStream, status: i32) -> io::Result<()> {
    // Four bytes is below the cipher's minimum, so the client reads it as the
    // native plaintext-status fallback.
    write_frame(stream, OFFLINE_HANDSHAKE_COMMAND, &status.to_be_bytes()).await
}

async fn write_handshake_accept(stream: &mut TcpStream, auth: &PeerAuth) -> io::Result<()> {
    let mut plaintext = Vec::with_capacity(20);
    plaintext.extend_from_slice(&0_i32.to_be_bytes());
    plaintext.extend_from_slice(&auth.session_key);
    let body = encrypt2(&plaintext, &auth.token_kcs, random_prefix());
    write_frame(stream, OFFLINE_HANDSHAKE_COMMAND, &body).await
}

async fn write_download_status(
    stream: &mut TcpStream,
    auth: &PeerAuth,
    status: i32,
) -> io::Result<()> {
    let body = encrypt2(&status.to_be_bytes(), &auth.session_key, random_prefix());
    write_frame(stream, OFFLINE_DOWNLOAD_COMMAND, &body).await
}

async fn write_download_reply(
    stream: &mut TcpStream,
    auth: &PeerAuth,
    size: usize,
    identifier: &str,
) -> io::Result<()> {
    let name: Vec<u16> = identifier.encode_utf16().collect();
    let mut plaintext = Vec::with_capacity(10 + name.len() * 2);
    plaintext.extend_from_slice(&0_i32.to_be_bytes());
    plaintext.extend_from_slice(&u32::try_from(size).unwrap_or(u32::MAX).to_be_bytes());
    plaintext.extend_from_slice(&u16::try_from(name.len() * 2).unwrap_or(0).to_be_bytes());
    for unit in &name {
        plaintext.extend_from_slice(&unit.to_le_bytes());
    }
    let body = encrypt2(&plaintext, &auth.session_key, random_prefix());
    write_frame(stream, OFFLINE_DOWNLOAD_COMMAND, &body).await
}

async fn write_block_reply(
    stream: &mut TcpStream,
    index: u32,
    status: i32,
    chunk: &[u8],
) -> io::Result<()> {
    let mut body = Vec::with_capacity(10 + chunk.len());
    body.extend_from_slice(&index.to_be_bytes());
    body.extend_from_slice(&status.to_be_bytes());
    body.extend_from_slice(&u16::try_from(chunk.len()).unwrap_or(0).to_be_bytes());
    body.extend_from_slice(chunk);
    write_frame(stream, OFFLINE_BLOCK_COMMAND, &body).await
}

async fn read_frame(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0_u8; 13];
    match stream.read_exact(&mut header).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let total = usize::from(u16::from_be_bytes([header[1], header[2]]));
    if !(14..=8192).contains(&total) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "synthetic peer frame length",
        ));
    }
    let mut rest = vec![0_u8; total - 13];
    match stream.read_exact(&mut rest).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&rest);
    Ok(Some(frame))
}

#[cfg(test)]
mod tests {
    use super::*;
    use modern_rtx_legacy_protocol::{DirectoryPayloadError, parse_user_list_payload};

    fn small() -> SyntheticDirectoryConfig {
        SyntheticDirectoryConfig {
            members: 8,
            departments: 3,
        }
    }

    #[test]
    fn the_default_fixture_spans_more_than_one_transport_block() {
        let config = SyntheticDirectoryConfig::default();
        let xml = synthetic_user_list_xml(config, false);
        let container = encode_bqqzip(xml.as_bytes());
        assert!(
            container.len() > OFFLINE_BLOCK_SIZE,
            "the container is {} bytes",
            container.len()
        );
        let snapshot = parse_user_list_payload(&container).expect("the real parser accepts it");
        assert_eq!(snapshot.members.len(), DEFAULT_DIRECTORY_MEMBERS);
        assert_eq!(snapshot.departments.len(), DEFAULT_DIRECTORY_DEPARTMENTS);
        assert!(
            snapshot
                .members
                .iter()
                .any(|member| member.nick == "dev-alice")
        );
        let mut uins: Vec<u32> = snapshot.members.iter().map(|member| member.uin).collect();
        uins.sort_unstable();
        uins.dedup();
        assert_eq!(uins.len(), DEFAULT_DIRECTORY_MEMBERS);
    }

    #[test]
    fn the_same_configuration_is_deterministic() {
        let config = small();
        assert_eq!(
            synthetic_user_list_xml(config, false),
            synthetic_user_list_xml(config, false)
        );
    }

    #[test]
    fn an_empty_fixture_is_a_valid_empty_snapshot() {
        let xml = synthetic_user_list_xml(small(), true);
        let snapshot = parse_user_list_payload(&encode_bqqzip(xml.as_bytes()))
            .expect("an empty UserList is valid");
        assert!(snapshot.members.is_empty());
        assert!(snapshot.departments.is_empty());
    }

    #[test]
    fn fixture_bounds_are_enforced() {
        assert!(
            SyntheticDirectoryConfig {
                members: 0,
                departments: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            SyntheticDirectoryConfig {
                members: MAX_DIRECTORY_MEMBERS + 1,
                departments: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            SyntheticDirectoryConfig {
                members: 4,
                departments: 0
            }
            .validate()
            .is_err()
        );
        assert!(small().validate().is_ok());
    }

    #[test]
    fn the_container_magic_and_block_length_are_real() {
        let container = encode_bqqzip(b"<UserList ProVer=\"1\" DeptVer=\"1\"/>");
        assert!(container.starts_with(BQQZIP_MAGIC));
        let declared = u32::from_le_bytes([container[6], container[7], container[8], container[9]]);
        assert_eq!(declared as usize, container.len() - 10);
        let snapshot = parse_user_list_payload(&container).expect("decodes");
        assert!(snapshot.members.is_empty());
    }

    #[test]
    fn a_malformed_payload_is_a_document_error() {
        assert!(matches!(
            parse_user_list_payload(b"<UserList>"),
            Err(DirectoryPayloadError::Document(_))
        ));
    }
}
