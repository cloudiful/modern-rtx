//! Legacy LOGIN handshake conformance simulator.
//!
//! This is a **protocol conformance simulator**: it plays the client half of the
//! two login steps against this workspace's server and checks that each reply
//! decrypts to the structure we expect. It is **not** the legacy RTX client and
//! proves **nothing** about interoperability with the real client or a real
//! server.
//!
//! By default it enrolls a demo account locally, binds a loopback listener and
//! drives one connection in-process. `--connect <addr>` sends the same frames to
//! an already running server instead; the opaque-dword equality check is then
//! skipped because the simulator cannot know the remote enrollment.
//!
//! The `K14` frame key comes from [`session_key::frame_key_from_seed`] with an
//! explicit seed so a run is reproducible. No key, nonce or digest is printed.

use std::env;
use std::fmt;
use std::net::SocketAddr;
use std::process;
use std::time::Duration;

use modern_rtx_legacy_protocol::credential::{
    CredentialDigests, NarrowedPassword, derive_credential_digests,
};
use modern_rtx_legacy_protocol::frame::{FrameError, FrameHeader, decode, encode};
use modern_rtx_legacy_protocol::prelogin::{
    PRELOGIN_COMMAND, PreloginField, PreloginHeader, build_protected_prelogin_frame,
};
use modern_rtx_legacy_protocol::prelogin_response::{
    PreloginStatus0, parse_prelogin_status0_exact,
};
use modern_rtx_legacy_protocol::protection::{
    ProtectionLevel, envelope_len, protect_level, unprotect_level,
};
use modern_rtx_legacy_protocol::selector1::{
    LOGIN_SELECTOR1_COMMAND, Selector1Params, build_selector1_body,
};
use modern_rtx_legacy_protocol::session_key::frame_key_from_seed;
use modern_rtx_legacy_protocol::tea::Key16;
use modern_rtx_legacy_protocol::{FrameStream, StreamError};
use modern_rtx_legacy_server::enrollment::EnrollmentStore;
use modern_rtx_legacy_server::session::{CounterByteSource, HANDSHAKE_MAX_TOTAL, SessionState};
use modern_rtx_legacy_server::{ServerConfig, accept_handshake, bind_listener};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DEFAULT_ACCOUNT: &str = "demo";
const DEFAULT_PASSWORD: &str = "demo-pass";
const DEFAULT_SEED: u32 = 1;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Short, payload-free failure label printed after `RESULT FAIL`.
struct Failure(&'static str);

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

struct Args {
    account: String,
    password: Vec<u8>,
    seed: u32,
    connect: Option<SocketAddr>,
}

fn parse_args() -> Result<Args, Failure> {
    let mut account = DEFAULT_ACCOUNT.to_owned();
    let mut password = DEFAULT_PASSWORD.as_bytes().to_vec();
    let mut seed = DEFAULT_SEED;
    let mut connect = None;

    let mut items = env::args().skip(1);
    while let Some(flag) = items.next() {
        let value = items.next().ok_or(Failure("usage"))?;
        match flag.as_str() {
            "--account" => account = value,
            "--password" => password = value.into_bytes(),
            "--seed" => seed = value.parse().map_err(|_| Failure("usage"))?,
            "--connect" => connect = Some(value.parse().map_err(|_| Failure("usage"))?),
            _ => return Err(Failure("usage")),
        }
    }

    Ok(Args {
        account,
        password,
        seed,
        connect,
    })
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn entropy_for(plaintext_len: usize) -> Vec<u8> {
    match envelope_len(plaintext_len) {
        Some(padded) if padded >= plaintext_len + 10 => vec![0_u8; padded - plaintext_len - 10 + 3],
        _ => Vec::new(),
    }
}

fn prelogin_frame(account_units: &[u16], key: &Key16) -> Result<Vec<u8>, Failure> {
    let header = PreloginHeader {
        byte0: 0x02,
        byte3: 0x00,
        byte4: 0x00,
        sequence: 1,
        client_dword: 0,
    };
    let body_len = 2 + 2 * (account_units.len() + 1);
    build_protected_prelogin_frame(
        &header,
        PreloginField::Wide(account_units),
        key,
        &entropy_for(body_len),
    )
    .map_err(|_| Failure("prelogin-build"))
}

fn login_frame(
    account_units: &[u16],
    credential: &CredentialDigests,
    opaque_dword: u32,
    nonce: u32,
    key: &Key16,
) -> Result<Vec<u8>, Failure> {
    let params = Selector1Params {
        byte0: 0x02,
        sequence: 2,
        client_dword_5ebc: opaque_dword,
        client_field_utf16: account_units,
        client_dword_5f40: nonce,
        guid: Some([0_u8; 16]),
        flag: 0,
    };
    let body = build_selector1_body(&params, credential)
        .map_err(|_| Failure("login-build"))?
        .body;
    let protected = protect_level(
        ProtectionLevel::Level1,
        &body,
        key,
        &entropy_for(body.len()),
    )
    .map_err(|_| Failure("login-protect"))?;
    encode(
        &FrameHeader {
            byte0: 0x02,
            byte3: 1,
            byte4: 1,
            type_word: LOGIN_SELECTOR1_COMMAND,
            sequence: 2,
            opaque: opaque_dword,
        },
        &protected,
    )
    .map_err(|_| Failure("login-frame"))
}

async fn write_frame(stream: &mut TcpStream, frame: &[u8]) -> Result<(), Failure> {
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(frame))
        .await
        .map_err(|_| Failure("write-timeout"))?
        .map_err(|_| Failure("write"))
}

async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>, Failure> {
    let mut assembler = FrameStream::new(HANDSHAKE_MAX_TOTAL).map_err(|_| Failure("stream"))?;
    let mut scratch = [0_u8; 4096];
    loop {
        let read = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut scratch))
            .await
            .map_err(|_| Failure("read-timeout"))?
            .map_err(|_| Failure("read"))?;
        if read == 0 {
            return match assembler.finish() {
                Ok(()) => Err(Failure("closed")),
                Err(StreamError::UnexpectedEof { .. }) => Err(Failure("truncated-reply")),
                Err(_) => Err(Failure("stream")),
            };
        }
        let frames = assembler
            .push(&scratch[..read])
            .map_err(|_| Failure("stream"))?;
        if let Some(frame) = frames.into_iter().next() {
            return Ok(frame);
        }
    }
}

fn parse_status0(reply: &[u8], key: &Key16) -> Result<(PreloginStatus0, u32), Failure> {
    let frame =
        decode(reply, HANDSHAKE_MAX_TOTAL).map_err(|_: FrameError| Failure("status0-frame"))?;
    if frame.header.type_word != PRELOGIN_COMMAND {
        return Err(Failure("status0-command"));
    }
    let plaintext = unprotect_level(ProtectionLevel::Level2, frame.body, Some(key), 4096)
        .map_err(|_| Failure("status0-protection"))?;
    let status0 =
        parse_prelogin_status0_exact(&plaintext, 0).map_err(|_| Failure("status0-body"))?;
    Ok((status0, frame.header.opaque))
}

fn parse_login_reply(
    reply: &[u8],
    credential: &CredentialDigests,
) -> Result<(u32, [u8; 16]), Failure> {
    let frame =
        decode(reply, HANDSHAKE_MAX_TOTAL).map_err(|_: FrameError| Failure("login-reply-frame"))?;
    if frame.header.type_word != LOGIN_SELECTOR1_COMMAND {
        return Err(Failure("login-reply-command"));
    }
    if frame.body.first() != Some(&0x00) {
        return Err(Failure("login-reply-prefix"));
    }
    let key = Key16::from_bytes(*credential.primary());
    let plaintext = unprotect_level(ProtectionLevel::Level2, &frame.body[1..], Some(&key), 20)
        .map_err(|_| Failure("login-reply-protection"))?;
    if plaintext.len() != 20 {
        return Err(Failure("login-reply-length"));
    }
    let mut message_key = [0_u8; 16];
    message_key.copy_from_slice(&plaintext[4..]);
    Ok((
        u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]),
        message_key,
    ))
}

#[tokio::main]
async fn main() {
    match run().await {
        Ok(()) => println!("RESULT PASS"),
        Err(Failure(stage)) => {
            eprintln!("RESULT FAIL {stage}");
            process::exit(1);
        }
    }
}

async fn run() -> Result<(), Failure> {
    let args = parse_args()?;
    let account_units = units(&args.account);
    let key = Key16::from_bytes(frame_key_from_seed(args.seed));

    let password = NarrowedPassword {
        bytes: &args.password,
        wide_count: args.password.len(),
    };
    let credential = derive_credential_digests(&password).map_err(|_| Failure("credential"))?;

    println!("MODE protocol-conformance-simulator");
    println!("account={}", args.account);
    println!("k14-seed={}", args.seed);
    println!("note=simulator-not-legacy-client");

    let (address, expected_opaque, server) = match args.connect {
        Some(address) => {
            println!("server=external-address");
            println!("connect={address}");
            (address, None, None)
        }
        None => {
            let mut store = EnrollmentStore::new();
            let record = store
                .enroll(&args.account, &password)
                .map_err(|_| Failure("enroll"))?;
            let expected = record.opaque_dword();
            let listener = bind_listener(None).await.map_err(|_| Failure("bind"))?;
            let address = listener
                .local_addr()
                .map_err(|_| Failure("local-address"))?;
            let config = ServerConfig::default();

            println!("server=in-process-legacy-server");
            println!("bind=loopback-ephemeral");
            println!("connect={address}");

            let source = CounterByteSource::new((args.seed % 256) as u8);
            let task =
                tokio::spawn(
                    async move { accept_handshake(&listener, &store, &config, source).await },
                );
            (address, Some(expected), Some(task))
        }
    };

    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_| Failure("connect-timeout"))?
        .map_err(|_| Failure("connect"))?;

    write_frame(&mut stream, &prelogin_frame(&account_units, &key)?).await?;
    let (status0, status0_header_opaque) = parse_status0(&read_frame(&mut stream).await?, &key)?;
    if status0.wide_units() != account_units.as_slice() {
        return Err(Failure("status0-account"));
    }
    if status0.selector_byte != Some(0x00) {
        return Err(Failure("status0-selector"));
    }
    if let Some(expected) = expected_opaque {
        if status0.first_u32 != expected || status0_header_opaque != expected {
            return Err(Failure("status0-opaque"));
        }
        println!("status0-opaque=verified");
        println!("status0-header-opaque=verified");
    } else {
        println!("status0-opaque=unverified-external");
    }
    println!("status0=verified");
    println!("status0-selector=0x00");
    println!("status0-nonce=received-not-printed");

    let login = login_frame(
        &account_units,
        &credential,
        status0.first_u32,
        status0.second_u32,
        &key,
    )?;
    write_frame(&mut stream, &login).await?;
    let (reply_opaque, message_key) =
        parse_login_reply(&read_frame(&mut stream).await?, &credential)?;
    if reply_opaque != status0.first_u32 {
        return Err(Failure("login-reply-opaque"));
    }
    if message_key == [0_u8; 16] {
        return Err(Failure("login-reply-key"));
    }
    println!("login-reply=verified");
    println!("message-key=received-not-printed");

    match server {
        Some(task) => {
            let served = task.await.map_err(|_| Failure("server-task"))?;
            let served = served.map_err(|_| Failure("server-handshake"))?;
            if served.state != SessionState::Authenticated {
                return Err(Failure("server-state"));
            }
            if served.account.as_deref() != Some(args.account.as_str()) {
                return Err(Failure("server-account"));
            }
            if served.opaque_dword != Some(status0.first_u32) {
                return Err(Failure("server-opaque"));
            }
            println!("server-state=authenticated");
        }
        None => println!("server-state=not-observed-external"),
    }

    Ok(())
}
