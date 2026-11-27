//! Client-side module-RPC probe for the legacy RTX `0x0c00` path.
//!
//! The real server answers offline-message commands over the portable info
//! server on 8010/8015, whose client-to-server direction this project cannot yet
//! produce. The same client DLL also drives a module RPC over the normal 8000
//! session, so this probe logs in there and sends those command names one by one
//! to learn whether the server still answers them here. If it does, offline
//! messages need no 8010 client.
//!
//! One captured outbound module request carried `a7 = 1`, `a6` = Unix seconds,
//! `class` and `type` both `Tencent.RTX.OffMsgModule`, the sender account, a
//! fresh braced GUID in the receiver field, a one-byte zero `recip` segment and
//! an `<RTXCData><Item Key="Command" Type="String">NAME</Item></RTXCData>`
//! property document. The request builder fills exactly that shape; the
//! receiver field carries the account name by default and a fresh braced GUID
//! with `--receivers guid`.
//!
//! The reply is whatever the server sends: every inbound frame in the wait
//! window is printed, whether it is a `0x0c00` status byte or a `0x0c01`
//! module payload, and no reply is filtered by its GUID.
//!
//! # Receiver and recip
//!
//! The opaque `recip` byte is per module, not per command: a real capture shows
//! `0xf8` for `Tencent.RTX.OrgStruct`, `0x5c` for `Tencent.RTX.RTXCPro` and
//! `0x00` for `Tencent.RTX.OffMsgModule`. These are observed values, not
//! derived ones, so `--recip` overrides the per-module default. The receiver
//! list holds one token: the account name, a fresh braced GUID, or the exact
//! string given with `--receiver`.
//!
//! # Password handling
//!
//! A password is never accepted as a command-line argument. It comes from
//! `--password-stdin` (one line) or an interactive no-echo prompt, is never
//! echoed, logged or written anywhere, and is zeroed after the two digests are
//! derived. No key, digest, nonce or session token is printed.
//!
//! # Safety
//!
//! The probe only logs in and sends `0x0c00` module queries. A command whose
//! name starts with `DEL_` is refused while the arguments are parsed, so it
//! never reaches the wire. The probe writes no file and touches no durable
//! store. A successful login can displace another client session for the
//! account.

use std::env;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::process;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[path = "probe_support/mod.rs"]
mod probe_support;

use modern_rtx_legacy_protocol::c00_reply::{
    C00ReplyLimits, MAX_REPLY_FRAME_TOTAL, MAX_REPLY_PLAINTEXT_BYTES, REPLY_C00_COMMAND,
    parse_c00_reply_status,
};
use modern_rtx_legacy_protocol::frame::decode;
use modern_rtx_legacy_protocol::message_c00::MessageC00Header;
use modern_rtx_legacy_protocol::protection::{ProtectionLevel, envelope_len, unprotect_level};
use modern_rtx_legacy_protocol::receive_c01::{
    C01DecryptLimits, MAX_C01_FRAME_TOTAL, MAX_C01_PLAINTEXT_BYTES, MESSAGE_C01_COMMAND,
    decrypt_message_c01,
};
use modern_rtx_legacy_protocol::session_key::frame_key_from_seed;
use modern_rtx_legacy_protocol::tea::Key16;
use modern_rtx_legacy_server::client::{Client, ClientError, LOGIN_SEQUENCE};
use modern_rtx_legacy_server::module_rpc::{
    MODULE_REPLY_PREVIEW_BYTES, ModuleRequestFields, ReceiverTokenError, RecipByteError,
    build_module_request_body, build_module_request_frame, hex_bytes, is_delete_command,
    observed_recip_byte, parse_recip_byte, printable_wide_text, summarize_module_reply,
    validate_module_command, validate_receiver_token,
};
use modern_rtx_legacy_server::session::{CounterByteSource, MessageKey};
use modern_rtx_legacy_transport::{FramedTcp, TransportConfig, TransportError};

const USAGE: &str = "\
usage: module_probe --server <host:port> --account <name> [options]

Logs in over the legacy 8000 session and sends module-RPC commands on 0x0c00,
printing every inbound frame for the wait window after each one. It never sends
a DEL_* command, writes no file and stores nothing.

required:
  --server <host:port>   server socket address (numeric IPv4/IPv6, no DNS lookup)
  --account <name>       account name to log in with

password (exactly one source is used, in this order):
  --password-stdin       read one line from standard input
  (no flag)              prompt on the console with echo disabled

options:
  --command <NAME>       command to send; repeatable
                         (default: the offline-message command sequence)
  --module <NAME>        module class and type
                         (default: Tencent.RTX.OffMsgModule)
  --receivers <mode>     receiver token: account or guid (default: account)
                         account sends the account name in the receiver field;
                         guid reproduces the captured per-request braced GUID
  --receiver <literal>   exact receiver-list token, a braced GUID or an
                         account name; wins over --receivers
  --recip <hex>          the module's opaque recipient byte: f8, 0xf8, 5c, 00
                         (default: the value observed for --module, see below)
  --wait <secs>          how long to keep reading after each request, 1-600
                         (default: 5)
  --k14-seed <u32>       explicit K14 seed for a reproducible frame key
                         (default: derived from the current time)
  --timeout <secs>       per-connection deadline, 1-300 (default: 15)
  --help, -h             print this text and exit

The per-module recip defaults are observed values read out of real captures,
not derived: Tencent.RTX.OrgStruct is f8, Tencent.RTX.RTXCPro is 5c and every
other module, Tencent.RTX.OffMsgModule included, is 00.

Output: a header per command, the outbound body hex, then every inbound frame
(class, echoed GUID, Command item, bounded hex and printable UTF-16 text),
then a summary. Exit 0 unless every command failed.
";

const DEFAULT_MODULE: &str = "Tencent.RTX.OffMsgModule";

const DEFAULT_COMMANDS: &[&str] = &[
    "GET_OFFMSG_SERVERCONFIG",
    "GET_OFFMSG_SUM",
    "GET_OFFMSG_SUM_3",
    "GET_OFFMSG_INDEX_3",
    "GET_OFFMSG_TXT_EX",
    "GET_OFFMSG_TXT_EX2",
    "GET_OFFMSG_TXT_EX3",
    "GET_DISGROUP_OFFMSG_SUM",
    "GET_DISGROUP_OFFMSG_INDEX",
];

/// Post-login outbound header shape observed on the real client's `0x0c00`
/// burst: `0x02`, `0x01`, `0x01`, the login-issued opaque dword.
const OUTBOUND_BYTE0: u8 = 0x02;
const OUTBOUND_BYTE3: u8 = 0x01;
const OUTBOUND_BYTE4: u8 = 0x01;

const DEFAULT_TIMEOUT_SECS: u64 = 15;
const MAX_TIMEOUT_SECS: u64 = 300;
const DEFAULT_WAIT_SECS: u64 = 5;
const MAX_WAIT_SECS: u64 = 600;

const HEX_PREVIEW_BYTES: usize = 512;
const MAX_FRAME_TOTAL: u16 = MAX_C01_FRAME_TOTAL;

/// Where the receiver-list token comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReceiverSource {
    /// The account name in the receiver field.
    Account,
    /// Fresh braced GUID per request, as in the capture.
    Guid,
    /// One literal token, used verbatim.
    Literal(String),
}

impl fmt::Display for ReceiverSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Account => f.write_str("account"),
            Self::Guid => f.write_str("guid"),
            Self::Literal(literal) => write!(f, "literal({literal})"),
        }
    }
}

struct Args {
    server: SocketAddr,
    account: String,
    password_stdin: bool,
    seed: u32,
    timeout: Duration,
    wait: Duration,
    module: String,
    commands: Vec<String>,
    /// Commands refused because their name starts with `DEL_`.
    refused: usize,
    /// Where the receiver-list token comes from.
    receiver: ReceiverSource,
    /// The module's opaque `recip` byte.
    recip: u8,
}

enum Parsed {
    Help,
    Run(Args),
}

/// Short, secret-free failure used for the final `RESULT FAIL <reason>` line.
enum ProbeError {
    Usage(&'static str),
    Runtime(io::Error),
    Client(ClientError),
    Transport(TransportError),
    ServerClosed,
    Protocol(&'static str),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(reason) => write!(f, "usage: {reason}"),
            Self::Runtime(error) => write!(f, "runtime: {error}"),
            Self::Client(error) => write!(f, "client: {error}"),
            Self::Transport(error) => write!(f, "transport: {error}"),
            Self::ServerClosed => f.write_str("server closed the connection"),
            Self::Protocol(reason) => f.write_str(reason),
        }
    }
}

fn parse_args() -> Result<Parsed, ProbeError> {
    let mut server: Option<SocketAddr> = None;
    let mut account: Option<String> = None;
    let mut password_stdin = false;
    let mut seed: Option<u32> = None;
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut wait_secs = DEFAULT_WAIT_SECS;
    let mut module = String::from(DEFAULT_MODULE);
    let mut commands: Vec<String> = Vec::new();
    let mut refused = 0_usize;
    let mut receivers = ReceiverSource::Account;
    let mut receiver_literal: Option<String> = None;
    let mut recip: Option<u8> = None;

    let mut items = env::args().skip(1);
    while let Some(flag) = items.next() {
        match flag.as_str() {
            "--help" | "-h" => return Ok(Parsed::Help),
            "--password-stdin" => password_stdin = true,
            "--server" | "--account" | "--k14-seed" | "--timeout" | "--wait" | "--module"
            | "--command" | "--receivers" | "--receiver" | "--recip" => {
                let value = items.next().ok_or(ProbeError::Usage("missing value"))?;
                match flag.as_str() {
                    "--server" => {
                        let address = value.parse::<SocketAddr>().map_err(|_| {
                            ProbeError::Usage("--server needs a numeric host:port address")
                        })?;
                        server = Some(address);
                    }
                    "--account" => {
                        if value.is_empty() {
                            return Err(ProbeError::Usage("--account is empty"));
                        }
                        account = Some(value);
                    }
                    "--k14-seed" => {
                        seed = Some(
                            value
                                .parse::<u32>()
                                .map_err(|_| ProbeError::Usage("--k14-seed needs a u32"))?,
                        );
                    }
                    "--timeout" => {
                        timeout_secs = value
                            .parse::<u64>()
                            .map_err(|_| ProbeError::Usage("--timeout needs seconds"))?;
                    }
                    "--wait" => {
                        wait_secs = value
                            .parse::<u64>()
                            .map_err(|_| ProbeError::Usage("--wait needs seconds"))?;
                    }
                    "--module" => {
                        if value.is_empty() {
                            return Err(ProbeError::Usage("--module is empty"));
                        }
                        module = value;
                    }
                    "--command" => {
                        if value.is_empty() {
                            return Err(ProbeError::Usage("--command is empty"));
                        }
                        if is_delete_command(&value) {
                            refused += 1;
                            eprintln!("warning: refusing to send the command {value}");
                            continue;
                        }
                        validate_module_command(&value).map_err(|_| {
                            ProbeError::Usage("--command is not a valid module command name")
                        })?;
                        commands.push(value);
                    }
                    "--receivers" => {
                        receivers = match value.as_str() {
                            "account" => ReceiverSource::Account,
                            "guid" => ReceiverSource::Guid,
                            _ => {
                                return Err(ProbeError::Usage(
                                    "--receivers must be account or guid",
                                ));
                            }
                        };
                    }
                    "--receiver" => {
                        validate_receiver_token(&value).map_err(|error| {
                            ProbeError::Usage(match error {
                                ReceiverTokenError::Empty => "--receiver is empty",
                                ReceiverTokenError::TooLong { .. } => {
                                    "--receiver is longer than the receiver field allows"
                                }
                                ReceiverTokenError::EmbeddedNul { .. } => {
                                    "--receiver contains a NUL"
                                }
                                ReceiverTokenError::ContainsSeparator => {
                                    "--receiver contains the ';' token separator"
                                }
                            })
                        })?;
                        receiver_literal = Some(value);
                    }
                    "--recip" => {
                        recip = Some(parse_recip_byte(&value).map_err(|error| {
                            ProbeError::Usage(match error {
                                RecipByteError::Empty => "--recip is empty",
                                RecipByteError::NotOneByte => {
                                    "--recip must be one hexadecimal byte, for example f8 or 0xf8"
                                }
                            })
                        })?);
                    }
                    _ => return Err(ProbeError::Usage("unknown option")),
                }
            }
            other => {
                if other.starts_with("--password") {
                    return Err(ProbeError::Usage(
                        "passwords are not accepted on the command line; use --password-stdin",
                    ));
                }
                return Err(ProbeError::Usage("unknown option"));
            }
        }
    }

    if !(1..=MAX_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(ProbeError::Usage("--timeout must be 1-300 seconds"));
    }
    if !(1..=MAX_WAIT_SECS).contains(&wait_secs) {
        return Err(ProbeError::Usage("--wait must be 1-600 seconds"));
    }
    let server = server.ok_or(ProbeError::Usage("--server is required"))?;
    let account = account.ok_or(ProbeError::Usage("--account is required"))?;
    let seed = seed.unwrap_or_else(probe_support::default_seed);
    if let Some(literal) = receiver_literal {
        receivers = ReceiverSource::Literal(literal);
    }
    let recip = recip.unwrap_or_else(|| observed_recip_byte(&module));
    if commands.is_empty() {
        if refused > 0 {
            return Err(ProbeError::Usage("every requested command was refused"));
        }
        commands = DEFAULT_COMMANDS
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
    }

    Ok(Parsed::Run(Args {
        server,
        account,
        password_stdin,
        seed,
        timeout: Duration::from_secs(timeout_secs),
        wait: Duration::from_secs(wait_secs),
        module,
        commands,
        refused,
        receiver: receivers,
        recip,
    }))
}

/// Transport budgets. The reader half blocks on a read for the whole run, so its
/// idle deadline covers every wait window; per-command waits are driven by a
/// channel timeout instead of a transport timeout, which would be terminal.
fn transport_config(timeout: Duration, wait: Duration, commands: usize) -> TransportConfig {
    let overall_secs = (timeout.as_secs() + wait.as_secs())
        .saturating_mul(commands as u64 + 2)
        .saturating_add(60)
        .max(60);
    let overall = Duration::from_secs(overall_secs);
    TransportConfig {
        max_frame_total: MAX_FRAME_TOTAL as usize,
        max_received_bytes: 16 * 1024 * 1024,
        max_sent_bytes: 1024 * 1024,
        max_received_frames: 8192,
        max_sent_frames: 128,
        connect_timeout: timeout,
        read_timeout: overall,
        write_timeout: timeout,
        overall_timeout: overall,
    }
}

/// Inbound events forwarded by the reader task.
enum Inbound {
    Frame(Vec<u8>),
    Closed,
    Transport(TransportError),
}

#[derive(Default)]
struct Summary {
    total: usize,
    answered: usize,
    echoed: usize,
    failed: usize,
    skipped: usize,
}

/// Pseudo-random bytes for per-request GUIDs and protection entropy.
///
/// SplitMix64 seeded from the clock and the `K14` seed. This is an analysis
/// probe, not a security boundary: the GUID is a request identifier and the
/// entropy bytes are ignored by receivers except for the count byte's low bits.
struct RandomState {
    state: u64,
}

impl RandomState {
    fn new(seed: u32) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or(0);
        Self {
            state: nanos ^ (u64::from(seed) << 32) ^ 0x5DEE_CE66_D5B3_91A7,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_guid(&mut self) -> String {
        let first = self.next_u64();
        let second = self.next_u64();
        let mut bytes = [0_u8; 16];
        bytes[..8].copy_from_slice(&first.to_be_bytes());
        bytes[8..].copy_from_slice(&second.to_be_bytes());
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        guid_text(&bytes)
    }

    fn fill(&mut self, out: &mut [u8]) {
        let mut filled = 0;
        while filled < out.len() {
            let word = self.next_u64().to_be_bytes();
            let take = (out.len() - filled).min(word.len());
            out[filled..filled + take].copy_from_slice(&word[..take]);
            filled += take;
        }
    }
}

fn guid_text(bytes: &[u8; 16]) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:04X}-{:04X}{:08X}}}",
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_be_bytes([bytes[4], bytes[5]]),
        u16::from_be_bytes([bytes[6], bytes[7]]),
        u16::from_be_bytes([bytes[8], bytes[9]]),
        u16::from_be_bytes([bytes[10], bytes[11]]),
        u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
    )
}

fn entropy_for(plaintext_len: usize, random: &mut RandomState) -> Result<Vec<u8>, ProbeError> {
    let total = envelope_len(plaintext_len).ok_or(ProbeError::Protocol(
        "request plaintext length is not representable",
    ))?;
    let padding = total
        .checked_sub(plaintext_len)
        .and_then(|value| value.checked_sub(10))
        .ok_or(ProbeError::Protocol("request padding is not representable"))?;
    let len = padding
        .checked_add(3)
        .ok_or(ProbeError::Protocol("request entropy length overflows"))?;
    let mut entropy = vec![0_u8; len];
    random.fill(&mut entropy);
    Ok(entropy)
}

fn unix_seconds() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs().min(u64::from(u32::MAX)) as u32)
        .unwrap_or(0)
}

/// Maps a shared handshake failure onto this probe's error type.
fn map_login_error(error: probe_support::LoginError) -> ProbeError {
    match error {
        probe_support::LoginError::Client(error) => ProbeError::Client(error),
        probe_support::LoginError::Transport(error) => ProbeError::Transport(error),
        probe_support::LoginError::ServerClosed => ProbeError::ServerClosed,
        probe_support::LoginError::Protocol(reason) => ProbeError::Protocol(reason),
    }
}

fn run_probe(args: Args, password: &mut [u8]) -> Result<Summary, ProbeError> {
    let k14 = Key16::from_bytes(frame_key_from_seed(args.seed));
    let guid_source = CounterByteSource::new((args.seed % 256) as u8);
    let client = {
        let narrowed = modern_rtx_legacy_protocol::credential::NarrowedPassword {
            bytes: password,
            wide_count: password.len(),
        };
        Client::new(&args.account, &narrowed, k14, guid_source).map_err(ProbeError::Client)
    };
    password.fill(0);
    let mut client = client?;

    println!("MODE legacy-module-probe");
    println!("server={}", args.server);
    println!("account={}", args.account);
    println!("module={}", args.module);
    println!("receivers={}", args.receiver);
    println!("recip=0x{:02x}", args.recip);
    println!("wait={:?}", args.wait);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ProbeError::Runtime)?;
    runtime.block_on(async move {
        let mut transport = FramedTcp::connect(
            args.server,
            transport_config(args.timeout, args.wait, args.commands.len()),
        )
        .await
        .map_err(ProbeError::Transport)?;

        let login = probe_support::login(&mut transport, &mut client)
            .await
            .map_err(map_login_error)?;
        let message_key: MessageKey = login.message_key;
        let opaque_dword: u32 = login.opaque_dword;
        for (index, step) in login.steps.iter().enumerate() {
            println!(
                "login step={} direction={} command={:#06x} bytes={} state={}",
                index + 1,
                step.direction,
                step.command,
                step.bytes,
                step.state
            );
        }
        println!("login=ok frames={}", login.steps.len());

        let (mut reader, mut writer) = transport.split().map_err(ProbeError::Transport)?;
        let (frames_tx, mut frames_rx) = tokio::sync::mpsc::channel::<Inbound>(256);
        let reader_task = tokio::spawn(async move {
            loop {
                match reader.recv_frame().await {
                    Ok(Some(frame)) => {
                        if frames_tx.send(Inbound::Frame(frame)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = frames_tx.send(Inbound::Closed).await;
                        break;
                    }
                    Err(error) => {
                        let _ = frames_tx.send(Inbound::Transport(error)).await;
                        break;
                    }
                }
            }
        });

        let mut summary = Summary {
            total: args.commands.len(),
            skipped: args.refused,
            ..Summary::default()
        };
        let mut random = RandomState::new(args.seed);
        let mut sequence = LOGIN_SEQUENCE.wrapping_add(1);
        let mut connection_dead = false;

        for (index, command) in args.commands.iter().enumerate() {
            println!();
            println!(
                "===== command {}/{}: {command} =====",
                index + 1,
                args.commands.len()
            );

            if is_delete_command(command) {
                println!("skipped: DEL_ commands are never sent");
                summary.skipped += 1;
                continue;
            }
            if connection_dead {
                println!("failed: the connection is already closed");
                summary.failed += 1;
                continue;
            }

            let receivers = match &args.receiver {
                ReceiverSource::Guid => random.next_guid(),
                ReceiverSource::Account => args.account.clone(),
                ReceiverSource::Literal(literal) => literal.clone(),
            };
            let fields = ModuleRequestFields {
                module: &args.module,
                account: &args.account,
                receivers: &receivers,
                command,
                unix_seconds: unix_seconds(),
                opaque_recipient_byte: args.recip,
                extra_items: &[],
            };
            let (built, plaintext) = match build_module_request_body(&fields) {
                Ok((plaintext, _property)) => {
                    let entropy = match entropy_for(plaintext.len(), &mut random) {
                        Ok(entropy) => entropy,
                        Err(error) => {
                            println!("failed: {error}");
                            summary.failed += 1;
                            continue;
                        }
                    };
                    let header = MessageC00Header {
                        byte0: OUTBOUND_BYTE0,
                        byte3: OUTBOUND_BYTE3,
                        byte4: OUTBOUND_BYTE4,
                        sequence,
                        client_dword_5ebc: opaque_dword,
                    };
                    match build_module_request_frame(&fields, &header, &message_key, &entropy) {
                        Ok(built) => (built, plaintext),
                        Err(error) => {
                            println!("failed: {error}");
                            summary.failed += 1;
                            continue;
                        }
                    }
                }
                Err(error) => {
                    println!("failed: {error}");
                    summary.failed += 1;
                    continue;
                }
            };
            println!(
                "request command=0x0c00 sequence={sequence} bytes={} receivers={receivers} recip=0x{:02x}",
                built.frame.len(),
                args.recip
            );
            print_hex_preview("request body", &plaintext);
            sequence = sequence.wrapping_add(1);

            if let Err(error) = writer.send_frame(&built.frame).await {
                println!("failed: send: {error}");
                summary.failed += 1;
                connection_dead = true;
                continue;
            }

            let deadline = tokio::time::Instant::now() + args.wait;
            let mut received = 0_usize;
            let mut echoed_command = false;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, frames_rx.recv()).await {
                    Err(_elapsed) => break,
                    Ok(None) => {
                        println!("connection ended");
                        connection_dead = true;
                        break;
                    }
                    Ok(Some(Inbound::Frame(frame))) => {
                        received += 1;
                        println!("reply {received}:");
                        if render_frame(&frame, &message_key, command) {
                            echoed_command = true;
                        }
                    }
                    Ok(Some(Inbound::Closed)) => {
                        println!("connection closed by the server");
                        connection_dead = true;
                        break;
                    }
                    Ok(Some(Inbound::Transport(error))) => {
                        println!("connection error: {error}");
                        connection_dead = true;
                        break;
                    }
                }
            }

            if received == 0 {
                if !connection_dead {
                    println!("result: no inbound frame within {:?}", args.wait);
                }
                summary.failed += 1;
            } else {
                summary.answered += 1;
                if echoed_command {
                    summary.echoed += 1;
                }
            }
        }

        reader_task.abort();
        println!();
        println!(
            "SUMMARY commands={} with-inbound={} command-echoed={} failed={} skipped={}",
            summary.total, summary.answered, summary.echoed, summary.failed, summary.skipped
        );
        Ok(summary)
    })
}

/// Prints one inbound frame and reports whether a `0x0c01` payload names the
/// command that provoked it. This is attribution only; every frame is printed.
fn render_frame(frame: &[u8], key: &Key16, command: &str) -> bool {
    let decoded = match decode(frame, MAX_FRAME_TOTAL) {
        Ok(decoded) => decoded,
        Err(error) => {
            println!("  inbound frame rejected: {error} bytes={}", frame.len());
            return false;
        }
    };
    println!(
        "  inbound command={:#06x} sequence={} opaque=<4 bytes> frame-bytes={} body-bytes={}",
        decoded.header.type_word,
        decoded.header.sequence,
        frame.len(),
        decoded.body.len()
    );

    match decoded.header.type_word {
        MESSAGE_C01_COMMAND => render_c01(frame, decoded.body, key, command),
        REPLY_C00_COMMAND => {
            let limits = C00ReplyLimits {
                max_frame_total: MAX_REPLY_FRAME_TOTAL,
                max_plaintext_len: MAX_REPLY_PLAINTEXT_BYTES,
            };
            match parse_c00_reply_status(frame, key, &limits) {
                Ok(body) => println!("  status: {body}"),
                Err(error) => {
                    println!("  status reply unreadable: {error}");
                    print_hex_preview("raw body", decoded.body);
                }
            }
            false
        }
        _ => {
            match unprotect_level(
                ProtectionLevel::Level2,
                decoded.body,
                Some(key),
                MAX_C01_PLAINTEXT_BYTES,
            ) {
                Ok(plaintext) => print_payload(&plaintext),
                Err(error) => {
                    println!("  body did not open under the session key: {error}");
                    print_hex_preview("raw body", decoded.body);
                }
            }
            false
        }
    }
}

fn render_c01(frame: &[u8], body: &[u8], key: &Key16, command: &str) -> bool {
    let limits = C01DecryptLimits {
        max_frame_total: MAX_C01_FRAME_TOTAL,
        max_plaintext_len: MAX_C01_PLAINTEXT_BYTES,
    };
    let decrypted = match decrypt_message_c01(frame, key, &limits) {
        Ok(decrypted) => decrypted,
        Err(error) => {
            println!("  0x0c01 decrypt failed: {error}");
            print_hex_preview("raw body", body);
            return false;
        }
    };
    let payload = &decrypted.plaintext;
    let summary = summarize_module_reply(payload, MODULE_REPLY_PREVIEW_BYTES);
    if let Some(class) = summary.class.as_deref() {
        println!("  class: {class}");
    }
    if let Some(guid) = summary.guid.as_deref() {
        println!("  guid: {guid}");
    }
    match summary.command_item.as_deref() {
        Some(value) => println!("  command-item: {value}"),
        None if summary.plaintext_text.contains("<RTXCData") => {
            println!("  command-item: <document without a Command item>");
        }
        None => {}
    }
    let mentions = summary.command_item.as_deref() == Some(command)
        || summary.plaintext_text.contains(command);
    if mentions {
        println!("  command-echo: yes");
    }
    print_payload(payload);
    mentions
}

fn print_payload(payload: &[u8]) {
    let shown = payload.len().min(HEX_PREVIEW_BYTES);
    let bounded = &payload[..shown];
    if shown < payload.len() {
        println!(
            "  plaintext-bytes={} (hex and text show the first {shown})",
            payload.len()
        );
    } else {
        println!("  plaintext-bytes={}", payload.len());
    }
    print_hex_preview("hex", bounded);
    println!("  text: {}", printable_wide_text(bounded));
}

fn print_hex_preview(label: &str, bytes: &[u8]) {
    let shown = bytes.len().min(HEX_PREVIEW_BYTES);
    let suffix = if shown < bytes.len() {
        format!(" (first {shown} of {})", bytes.len())
    } else {
        String::new()
    };
    println!("  {label}{suffix}: {}", hex_bytes(&bytes[..shown]));
}

fn main() {
    let parsed = match parse_args() {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("{error}");
            eprintln!("RESULT FAIL {error}");
            process::exit(2);
        }
    };
    let args = match parsed {
        Parsed::Help => {
            print!("{USAGE}");
            return;
        }
        Parsed::Run(args) => args,
    };

    eprintln!(
        "warning: this performs a REAL legacy LOGIN against {}",
        args.server
    );
    eprintln!("warning: a successful login can displace another client session for this account");
    eprintln!("warning: this probe never sends a DEL_* command");

    let mut password = match probe_support::read_password(args.password_stdin) {
        Ok(password) => password,
        Err(error) => {
            eprintln!("RESULT FAIL password: {error}");
            process::exit(1);
        }
    };
    if let Err(error) = probe_support::validate_legacy_password(&password) {
        password.fill(0);
        eprintln!("RESULT FAIL password: {error}");
        process::exit(1);
    }

    match run_probe(args, &mut password) {
        Ok(summary) => {
            if summary.total > 0 && summary.failed == summary.total {
                eprintln!(
                    "RESULT FAIL every command failed ({}/{})",
                    summary.failed, summary.total
                );
                process::exit(1);
            }
            println!(
                "RESULT PASS {}/{} commands answered",
                summary.answered, summary.total
            );
        }
        Err(error) => {
            eprintln!("RESULT FAIL {error}");
            process::exit(1);
        }
    }
}
