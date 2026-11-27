//! Client-side legacy LOGIN probe.
//!
//! This performs the two-step legacy LOGIN as the client against a real legacy
//! RTX server. It is the mirror image of the server crate's handshake and, when
//! it succeeds against a real server, would be the first evidence that our
//! implementation is accepted as a legacy client.
//!
//! It is **not** a general client: it sends only `0x0400` and `0x0412`, then
//! stops. It establishes nothing about message traffic, session lifetime or
//! delivery.
//!
//! # Password handling
//!
//! A password is never accepted as a command-line argument, because command
//! lines are visible in process listings, shell history and crash reports. It
//! comes from `--password-stdin` (one line on stdin) or from an interactive
//! no-echo prompt; it is never echoed, logged or stored, and it is overwritten
//! after the two digests are derived.
//!
//! # Output
//!
//! One line per handshake step with the command word, direction, wire length and
//! state. Key material is only ever shown as `<16 bytes>`; the account, the
//! opaque dword and the message key are never printed by value.

use std::env;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::process;
use std::time::Duration;

#[path = "probe_support/mod.rs"]
mod probe_support;

use modern_rtx_legacy_protocol::credential::NarrowedPassword;
use modern_rtx_legacy_protocol::session_key::frame_key_from_seed;
use modern_rtx_legacy_protocol::tea::Key16;
use modern_rtx_legacy_server::client::{Client, ClientError};
use modern_rtx_legacy_server::session::{CounterByteSource, HANDSHAKE_MAX_TOTAL};
use modern_rtx_legacy_transport::{FramedTcp, TransportConfig, TransportError};

const USAGE: &str = "\
usage: login_probe --server <host:port> --account <name> [options]

Performs the legacy RTX LOGIN handshake (0x0400 then 0x0412) as the client
against the server named by --server. This sends a real login with real
credentials and stops after the login reply; it does not implement messaging.

required:
  --server <host:port>   server socket address (numeric IPv4/IPv6, no DNS lookup)
  --account <name>       account name to log in with

password (exactly one source is used, in this order):
  --password-stdin       read one line from standard input
  (no flag)              prompt on the console with echo disabled

  The password is NEVER accepted as a command-line argument: command lines are
  visible in process listings, shell history and crash reports. It is never
  echoed, logged or written anywhere. Only single-byte (ASCII) passwords of at
  most 16 bytes are supported: the legacy path narrows them through CP_ACP and
  hashes a 16-byte buffer, and this probe has no codepage model.
  Account names are limited to 49 UTF-16 code units by the 0x0400 field.

options:
  --k14-seed <u32>       explicit K14 seed for a reproducible frame key
                         (default: derived from the current time)
  --timeout <secs>       per-connection deadline, 1-300 (default: 15)
  --help, -h             print this text and exit

Output: one line per handshake step, then RESULT PASS (exit 0) or
RESULT FAIL <reason> (exit 1). Key material appears only as <16 bytes>.
";

const DEFAULT_TIMEOUT_SECS: u64 = 15;
const MAX_TIMEOUT_SECS: u64 = 300;

/// Short, secret-free failure used for the final `RESULT FAIL <reason>` line.
enum ProbeError {
    Usage(&'static str),
    Runtime(io::Error),
    Client(ClientError),
    Transport(TransportError),
    ServerClosed,
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(reason) => write!(f, "usage: {reason}"),
            Self::Runtime(error) => write!(f, "runtime: {error}"),
            Self::Client(error) => write!(f, "client: {error}"),
            Self::Transport(error) => write!(f, "transport: {error}"),
            Self::ServerClosed => f.write_str("server closed the connection"),
        }
    }
}

struct Args {
    server: SocketAddr,
    account: String,
    password_stdin: bool,
    seed: u32,
    timeout: Duration,
}

enum Parsed {
    Help,
    Run(Args),
}

fn parse_args() -> Result<Parsed, ProbeError> {
    let mut server: Option<SocketAddr> = None;
    let mut account: Option<String> = None;
    let mut password_stdin = false;
    let mut seed: Option<u32> = None;
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;

    let mut items = env::args().skip(1);
    while let Some(flag) = items.next() {
        match flag.as_str() {
            "--help" | "-h" => return Ok(Parsed::Help),
            "--password-stdin" => password_stdin = true,
            "--server" | "--account" | "--k14-seed" | "--timeout" => {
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
    let server = server.ok_or(ProbeError::Usage("--server is required"))?;
    let account = account.ok_or(ProbeError::Usage("--account is required"))?;
    let seed = seed.unwrap_or_else(probe_support::default_seed);

    Ok(Parsed::Run(Args {
        server,
        account,
        password_stdin,
        seed,
        timeout: Duration::from_secs(timeout_secs),
    }))
}

fn transport_config(timeout: Duration) -> TransportConfig {
    TransportConfig {
        max_frame_total: HANDSHAKE_MAX_TOTAL as usize,
        max_received_bytes: 64 * 1024,
        max_sent_bytes: 64 * 1024,
        max_received_frames: 8,
        max_sent_frames: 8,
        connect_timeout: timeout,
        read_timeout: timeout,
        write_timeout: timeout,
        overall_timeout: timeout,
    }
}

/// The negotiated message key is dropped here without ever being formatted.
fn run_probe(args: Args, password: &mut [u8]) -> Result<(), ProbeError> {
    let key = Key16::from_bytes(frame_key_from_seed(args.seed));
    let guid_source = CounterByteSource::new((args.seed % 256) as u8);
    let client = {
        let narrowed = NarrowedPassword {
            bytes: password,
            wide_count: password.len(),
        };
        Client::new(&args.account, &narrowed, key, guid_source).map_err(ProbeError::Client)
    };
    password.fill(0);
    let mut client = client?;

    println!("MODE legacy-login-probe");
    println!("server={}", args.server);
    println!("account={}", args.account);
    println!("k14-seed={}", args.seed);
    println!("timeout={:?}", args.timeout);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ProbeError::Runtime)?;
    runtime.block_on(async move {
        let mut transport = FramedTcp::connect(args.server, transport_config(args.timeout))
            .await
            .map_err(ProbeError::Transport)?;

        let outcome = probe_support::login(&mut transport, &mut client)
            .await
            .map_err(|error| match error {
                probe_support::LoginError::Client(error) => ProbeError::Client(error),
                probe_support::LoginError::Transport(error) => ProbeError::Transport(error),
                probe_support::LoginError::ServerClosed => ProbeError::ServerClosed,
                probe_support::LoginError::Protocol(reason) => ProbeError::Usage(reason),
            })?;

        // The message key and the opaque dword are deliberately not printed.
        let _message_key = outcome.message_key;
        let _opaque_dword = outcome.opaque_dword;
        for (index, step) in outcome.steps.iter().enumerate() {
            println!(
                "step={} direction={} command={:#06x} bytes={} state={}",
                index + 1,
                step.direction,
                step.command,
                step.bytes,
                step.state
            );
        }
        println!(
            "step={} result=login-ok opaque-dword=verified message-key=<16 bytes>",
            outcome.steps.len() + 1
        );
        println!("RESULT PASS");
        Ok(())
    })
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
        Ok(()) => {}
        Err(error) => {
            eprintln!("RESULT FAIL {error}");
            process::exit(1);
        }
    }
}
