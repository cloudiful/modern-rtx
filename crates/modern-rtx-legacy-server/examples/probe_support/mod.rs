//! Shared console, password and login helpers for the legacy-server examples.
//!
//! Examples are separate crates, so helpers they must both use live here rather
//! than being copied. Nothing here accepts a password from a command line,
//! echoes it, logs it or stores it: the account's password is read from stdin
//! (one line) or from a no-echo console prompt and returned as bytes.
//!
//! The LOGIN handshake is shared for the same reason: both probes drive the
//! crate's own [`Client`] state machine over the same transport, so the frames
//! they put on the wire cannot drift apart.

use std::fmt;
use std::io::{self, BufRead, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use modern_rtx_legacy_protocol::frame::decode;
use modern_rtx_legacy_protocol::prelogin::PRELOGIN_COMMAND;
use modern_rtx_legacy_protocol::selector1::LOGIN_SELECTOR1_COMMAND;
use modern_rtx_legacy_server::client::{Client, ClientError, ClientOutcome, ClientState};
use modern_rtx_legacy_server::session::{ByteSource, MessageKey};
use modern_rtx_legacy_transport::{FramedTcp, TransportError};

/// Password input length bound, so a pasted blob cannot grow without limit.
pub const MAX_PASSWORD_BYTES: usize = 256;

/// Why a password could not be read.
#[derive(Debug)]
pub enum PasswordError {
    /// The console or stdin read failed.
    Read(io::Error),
    /// No no-echo prompt exists on this platform or stdin.
    Unavailable(&'static str),
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => write!(f, "read: {error}"),
            Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for PasswordError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(error) => Some(error),
            Self::Unavailable(_) => None,
        }
    }
}

/// Why a password cannot be used on the legacy path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordPolicyError {
    /// Only single-byte (ASCII) passwords are supported by the narrowed hash.
    NonAscii,
    /// The input exceeds [`MAX_PASSWORD_BYTES`].
    TooLong,
}

impl fmt::Display for PasswordPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonAscii => f.write_str("only single-byte (ASCII) passwords are supported"),
            Self::TooLong => write!(f, "longer than {MAX_PASSWORD_BYTES} bytes"),
        }
    }
}

impl std::error::Error for PasswordPolicyError {}

/// Reads the password from stdin or a no-echo console prompt.
///
/// The returned bytes have the line terminator removed but are otherwise
/// untouched. Callers must zero them once the digests are derived.
pub fn read_password(from_stdin: bool) -> Result<Vec<u8>, PasswordError> {
    let line = if from_stdin {
        read_line()?
    } else {
        if !interactive_prompt_supported() {
            return Err(PasswordError::Unavailable(
                "no-echo prompt is unavailable here; use --password-stdin",
            ));
        }
        eprint!("password: ");
        io::stderr().flush().map_err(PasswordError::Read)?;
        read_line_no_echo()?
    };
    let trimmed = line.strip_suffix('\n').unwrap_or(&line);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    Ok(trimmed.as_bytes().to_vec())
}

/// Checks the legacy password constraints before any digest work.
pub fn validate_legacy_password(password: &[u8]) -> Result<(), PasswordPolicyError> {
    if !password.is_ascii() {
        return Err(PasswordPolicyError::NonAscii);
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordPolicyError::TooLong);
    }
    Ok(())
}

/// Derives a default `K14` seed from the wall clock so runs differ.
pub fn default_seed() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as u32)
        .unwrap_or(0)
}

fn read_line() -> Result<String, PasswordError> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(PasswordError::Read)?;
    Ok(line)
}

/// Disables console echo around one read on Windows.
///
/// When stdin is not a console (a pipe or file), nothing echoes, so the plain
/// read is safe. Other platforms have no dependency-free no-echo primitive in
/// this workspace and report that `--password-stdin` must be used.
#[cfg(windows)]
fn interactive_prompt_supported() -> bool {
    true
}

#[cfg(not(windows))]
fn interactive_prompt_supported() -> bool {
    false
}

#[cfg(windows)]
fn read_line_no_echo() -> Result<String, PasswordError> {
    use std::os::windows::io::AsRawHandle;

    type Handle = *mut core::ffi::c_void;

    #[allow(non_snake_case)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: Handle, mode: u32) -> i32;
    }

    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    let stdin = io::stdin();
    let handle = stdin.as_raw_handle() as Handle;
    let mut mode = 0_u32;
    // SAFETY: `handle` belongs to the live stdin handle and `mode` is a valid
    // out-pointer; a zero return only means stdin is not a console.
    let is_console = unsafe { GetConsoleMode(handle, &mut mode) } != 0;
    if !is_console {
        return read_line();
    }

    // SAFETY: the handle is a console; clearing the documented echo bit is a
    // plain mode update and the failure is reported instead of ignored.
    if unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) } == 0 {
        return Err(PasswordError::Read(io::Error::last_os_error()));
    }
    let result = read_line();
    // SAFETY: restore exactly the mode read above, on success and on failure.
    unsafe { SetConsoleMode(handle, mode) };
    eprintln!();
    result
}

#[cfg(not(windows))]
fn read_line_no_echo() -> Result<String, PasswordError> {
    Err(PasswordError::Unavailable(
        "no-echo prompt is unavailable here; use --password-stdin",
    ))
}

/// Why a shared LOGIN handshake did not finish.
///
/// No variant carries a password, digest, frame key, nonce or message key.
#[derive(Debug)]
pub enum LoginError {
    /// The client state machine rejected a frame or a request.
    Client(ClientError),
    /// The transport failed.
    Transport(TransportError),
    /// The server closed the connection mid-handshake.
    ServerClosed,
    /// The handshake produced no frame where one was required.
    Protocol(&'static str),
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(error) => write!(f, "client: {error}"),
            Self::Transport(error) => write!(f, "transport: {error}"),
            Self::ServerClosed => f.write_str("server closed the connection"),
            Self::Protocol(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for LoginError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Client(error) => Some(error),
            Self::Transport(error) => Some(error),
            Self::ServerClosed | Self::Protocol(_) => None,
        }
    }
}

/// One frame observed during the LOGIN handshake.
pub struct LoginStep {
    /// `client->server` or `server->client`.
    pub direction: &'static str,
    /// The frame's command word.
    pub command: u16,
    /// The frame length on the wire.
    pub bytes: usize,
    /// The client state after the frame was handled.
    pub state: ClientState,
}

/// What a completed LOGIN handshake yielded.
pub struct LoginOutcome {
    /// The negotiated level-2 message key.
    pub message_key: MessageKey,
    /// The opaque dword the server echoed in both replies.
    pub opaque_dword: u32,
    /// The frames seen, in order.
    pub steps: Vec<LoginStep>,
}

/// Drives the two-step legacy LOGIN over an open transport.
///
/// The handshake is the crate's own [`Client`] state machine: this helper only
/// moves frames and records what it saw. It never prints or returns the
/// message key or the opaque dword by value.
pub async fn login<S: ByteSource>(
    transport: &mut FramedTcp,
    client: &mut Client<S>,
) -> Result<LoginOutcome, LoginError> {
    let mut steps = Vec::new();

    let prelogin = match client.start() {
        ClientOutcome::Send(frame) => frame,
        ClientOutcome::Failed(error) => return Err(LoginError::Client(error)),
        ClientOutcome::AwaitFrame | ClientOutcome::Done { .. } => {
            return Err(LoginError::Protocol("client did not start"));
        }
    };
    steps.push(LoginStep {
        direction: "client->server",
        command: PRELOGIN_COMMAND,
        bytes: prelogin.len(),
        state: client.state(),
    });
    transport
        .send_frame(&prelogin)
        .await
        .map_err(LoginError::Transport)?;

    let prelogin_reply = transport
        .recv_frame()
        .await
        .map_err(LoginError::Transport)?
        .ok_or(LoginError::ServerClosed)?;
    steps.push(LoginStep {
        direction: "server->client",
        command: reply_command(&prelogin_reply),
        bytes: prelogin_reply.len(),
        state: client.state(),
    });

    let login = match client.step(&prelogin_reply) {
        ClientOutcome::Send(frame) => frame,
        ClientOutcome::Failed(error) => return Err(LoginError::Client(error)),
        ClientOutcome::AwaitFrame | ClientOutcome::Done { .. } => {
            return Err(LoginError::Protocol("client did not continue"));
        }
    };
    steps.push(LoginStep {
        direction: "client->server",
        command: LOGIN_SELECTOR1_COMMAND,
        bytes: login.len(),
        state: client.state(),
    });
    transport
        .send_frame(&login)
        .await
        .map_err(LoginError::Transport)?;

    let login_reply = transport
        .recv_frame()
        .await
        .map_err(LoginError::Transport)?
        .ok_or(LoginError::ServerClosed)?;
    steps.push(LoginStep {
        direction: "server->client",
        command: reply_command(&login_reply),
        bytes: login_reply.len(),
        state: client.state(),
    });

    match client.step(&login_reply) {
        ClientOutcome::Done {
            message_key,
            opaque_dword,
        } => Ok(LoginOutcome {
            message_key,
            opaque_dword,
            steps,
        }),
        ClientOutcome::Failed(error) => Err(LoginError::Client(error)),
        ClientOutcome::AwaitFrame | ClientOutcome::Send(_) => {
            Err(LoginError::Protocol("client did not finish"))
        }
    }
}

/// Reads the reply's command word for a step line only.
fn reply_command(frame: &[u8]) -> u16 {
    decode(
        frame,
        modern_rtx_legacy_server::session::HANDSHAKE_MAX_TOTAL,
    )
    .map(|decoded| decoded.header.type_word)
    .unwrap_or(0)
}
