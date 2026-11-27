use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use modern_rtx_legacy_protocol::frame::FrameError;
use modern_rtx_legacy_protocol::{FrameStream, StreamError};

use crate::offline_conversation::{VerifyError, fixture_wire_frames, verify_fixture_text};

const MAX_FRAME_TOTAL: u16 = 0x1000;
const MAX_FRAMES: usize = 4;
const MAX_ACCEPTED_BYTES: usize = 16 * 1024;
const READ_BUFFER: usize = 4096;
const PER_CASE_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_TIMEOUT: Duration = Duration::from_millis(200);
const NO_CLIENT_TIMEOUT: Duration = Duration::from_millis(200);
const OVERALL_TIMEOUT: Duration = Duration::from_secs(20);
const PARTIAL_LEN: usize = 7;
const FRAGMENT_PATTERN: &[usize] = &[1, 3, 5, 2, 7, 4];
const IDLE_HOLD: Duration = Duration::from_millis(400);
const ACCEPT_RETRY: Duration = Duration::from_millis(5);

#[derive(Debug)]
pub enum LoopbackError {
    Fixture(VerifyError),
    FixtureContract,
    Bind {
        kind: io::ErrorKind,
    },
    InvalidBindAddress,
    Connect {
        kind: io::ErrorKind,
    },
    Io {
        stage: &'static str,
        kind: io::ErrorKind,
    },
    Timeout {
        stage: &'static str,
    },
    OverallTimeout,
    FrameStream {
        stage: &'static str,
        error: StreamError,
    },
    CompleteThenEof {
        frames: usize,
        error: StreamError,
    },
    FrameCountLimit {
        stage: &'static str,
        count: usize,
        max: usize,
    },
    AcceptedByteLimit {
        stage: &'static str,
        total: usize,
        max: usize,
    },
    PeerEof {
        stage: &'static str,
        expected: usize,
        received: usize,
    },
    UnexpectedFrame {
        stage: &'static str,
        index: usize,
    },
    PoisonedNotHeld {
        stage: &'static str,
    },
    ThreadPanic {
        stage: &'static str,
    },
    CaseMismatch {
        case: &'static str,
    },
}

impl LoopbackError {
    #[allow(dead_code)]
    pub fn stage(&self) -> &'static str {
        match self {
            Self::Fixture(error) => error.stage(),
            Self::FixtureContract => "fixture-contract",
            Self::Bind { .. } => "bind",
            Self::InvalidBindAddress => "bind-address",
            Self::Connect { .. } => "connect",
            Self::Io { stage, .. }
            | Self::Timeout { stage }
            | Self::FrameStream { stage, .. }
            | Self::FrameCountLimit { stage, .. }
            | Self::AcceptedByteLimit { stage, .. }
            | Self::PeerEof { stage, .. }
            | Self::UnexpectedFrame { stage, .. }
            | Self::PoisonedNotHeld { stage }
            | Self::ThreadPanic { stage } => stage,
            Self::OverallTimeout => "overall-timeout",
            Self::CompleteThenEof { .. } => "complete-plus-partial",
            Self::CaseMismatch { .. } => "case-mismatch",
        }
    }
}

impl fmt::Display for LoopbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fixture(error) => write!(f, "fixture: {error}"),
            Self::FixtureContract => f.write_str("fixture does not contain four wire frames"),
            Self::Bind { kind } => write!(f, "bind: {kind}"),
            Self::InvalidBindAddress => f.write_str("bind address is not 127.0.0.1:ephemeral"),
            Self::Connect { kind } => write!(f, "connect: {kind}"),
            Self::Io { stage, kind } => write!(f, "{stage}: {kind}"),
            Self::Timeout { stage } => write!(f, "{stage}: timeout"),
            Self::OverallTimeout => f.write_str("overall deadline exceeded"),
            Self::FrameStream { stage, error } => write!(f, "{stage}: {error}"),
            Self::CompleteThenEof { frames, error } => {
                write!(
                    f,
                    "complete-plus-partial: {frames} complete frames, {error}"
                )
            }
            Self::FrameCountLimit { stage, count, max } => {
                write!(f, "{stage}: frame count {count} exceeds {max}")
            }
            Self::AcceptedByteLimit { stage, total, max } => {
                write!(f, "{stage}: byte total {total} exceeds {max}")
            }
            Self::PeerEof {
                stage,
                expected,
                received,
            } => write!(f, "{stage}: EOF with {received} of {expected} frames"),
            Self::UnexpectedFrame { stage, index } => {
                write!(f, "{stage}: frame {index} did not match the fixture")
            }
            Self::PoisonedNotHeld { stage } => {
                write!(f, "{stage}: stream did not remain poisoned")
            }
            Self::ThreadPanic { stage } => write!(f, "{stage}: thread panicked"),
            Self::CaseMismatch { case } => write!(f, "case {case} produced an unexpected outcome"),
        }
    }
}

impl std::error::Error for LoopbackError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackCase {
    Fragmented,
    Coalesced,
    PartialEof,
    OverLimit,
    CompletePlusPartial,
    BadTerminator,
    IdleTimeout,
    FifthFrame,
    #[allow(dead_code)]
    ClientAbort,
    NoClient,
}

impl LoopbackCase {
    #[allow(dead_code)]
    fn name(self) -> &'static str {
        match self {
            Self::Fragmented => "fragmented",
            Self::Coalesced => "coalesced",
            Self::PartialEof => "partial-eof",
            Self::OverLimit => "over-limit",
            Self::CompletePlusPartial => "complete-plus-partial",
            Self::BadTerminator => "bad-terminator",
            Self::IdleTimeout => "idle-timeout",
            Self::FifthFrame => "fifth-frame",
            Self::ClientAbort => "client-abort",
            Self::NoClient => "no-client",
        }
    }

    fn timeout(self) -> Duration {
        match self {
            Self::IdleTimeout => IDLE_TIMEOUT,
            Self::NoClient => NO_CLIENT_TIMEOUT,
            _ => PER_CASE_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopbackReport {
    pub frames: usize,
    pub fragmented: bool,
    pub coalesced: bool,
    pub timeouts: bool,
    pub negative_cases: usize,
}

#[derive(Clone, Copy)]
struct Deadline {
    case_end: Instant,
    overall_end: Instant,
}

impl Deadline {
    fn new(case_limit: Duration, overall_end: Instant) -> Result<Self, LoopbackError> {
        let now = Instant::now();
        let case_end = now
            .checked_add(case_limit)
            .ok_or(LoopbackError::OverallTimeout)?;
        Ok(Self {
            case_end: case_end.min(overall_end),
            overall_end,
        })
    }

    fn remaining(&self, stage: &'static str) -> Result<Duration, LoopbackError> {
        let now = Instant::now();
        if now >= self.overall_end {
            return Err(LoopbackError::OverallTimeout);
        }
        if now >= self.case_end {
            return Err(LoopbackError::Timeout { stage });
        }
        Ok(self.case_end.min(self.overall_end) - now)
    }
}

fn overall_deadline() -> Result<Instant, LoopbackError> {
    Instant::now()
        .checked_add(OVERALL_TIMEOUT)
        .ok_or(LoopbackError::OverallTimeout)
}

fn bind_loopback() -> Result<(TcpListener, SocketAddr), LoopbackError> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .map_err(|error| LoopbackError::Bind { kind: error.kind() })?;
    let address = listener.local_addr().map_err(|error| LoopbackError::Io {
        stage: "bind-address",
        kind: error.kind(),
    })?;
    if !address.is_ipv4() || !address.ip().is_loopback() || address.port() == 0 {
        return Err(LoopbackError::InvalidBindAddress);
    }
    listener
        .set_nonblocking(true)
        .map_err(|error| LoopbackError::Io {
            stage: "listener-nonblocking",
            kind: error.kind(),
        })?;
    Ok((listener, address))
}

fn connect_loopback(address: SocketAddr, deadline: Deadline) -> Result<TcpStream, LoopbackError> {
    let remaining = deadline.remaining("connect")?;
    let stream = TcpStream::connect_timeout(&address, remaining)
        .map_err(|error| LoopbackError::Connect { kind: error.kind() })?;
    stream
        .set_nonblocking(false)
        .map_err(|error| LoopbackError::Io {
            stage: "client-blocking",
            kind: error.kind(),
        })?;
    Ok(stream)
}

fn accept_loop(listener: &TcpListener, deadline: Deadline) -> Result<TcpStream, LoopbackError> {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .map_err(|error| LoopbackError::Io {
                        stage: "accept-blocking",
                        kind: error.kind(),
                    })?;
                return Ok(stream);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let remaining = deadline.remaining("accept")?;
                thread::sleep(remaining.min(ACCEPT_RETRY));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                return Err(LoopbackError::Io {
                    stage: "accept",
                    kind: error.kind(),
                });
            }
        }
    }
}

fn read_some(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    deadline: Deadline,
    stage: &'static str,
) -> Result<usize, LoopbackError> {
    loop {
        let remaining = deadline.remaining(stage)?;
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|error| LoopbackError::Io {
                stage,
                kind: error.kind(),
            })?;
        match stream.read(buffer) {
            Ok(read) => return Ok(read),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(LoopbackError::Timeout { stage });
            }
            Err(error) => {
                return Err(LoopbackError::Io {
                    stage,
                    kind: error.kind(),
                });
            }
        }
    }
}

fn write_all_bounded(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: Deadline,
    stage: &'static str,
) -> Result<(), LoopbackError> {
    let mut offset = 0;
    while offset < bytes.len() {
        let remaining = deadline.remaining(stage)?;
        stream
            .set_write_timeout(Some(remaining))
            .map_err(|error| LoopbackError::Io {
                stage,
                kind: error.kind(),
            })?;
        match stream.write(&bytes[offset..]) {
            Ok(0) => {
                return Err(LoopbackError::Io {
                    stage,
                    kind: io::ErrorKind::WriteZero,
                });
            }
            Ok(written) => offset += written,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                return Err(LoopbackError::Timeout { stage });
            }
            Err(error) => {
                return Err(LoopbackError::Io {
                    stage,
                    kind: error.kind(),
                });
            }
        }
    }
    Ok(())
}

fn write_pieces(
    stream: &mut TcpStream,
    bytes: &[u8],
    pattern: &[usize],
    deadline: Deadline,
    stage: &'static str,
) -> Result<(), LoopbackError> {
    let mut offset = 0;
    let mut index = 0;
    while offset < bytes.len() {
        let take = pattern[index % pattern.len()].min(bytes.len() - offset);
        write_all_bounded(stream, &bytes[offset..offset + take], deadline, stage)?;
        offset += take;
        index += 1;
    }
    Ok(())
}

struct BoundedReceiver {
    stream: FrameStream,
    frames: Vec<Vec<u8>>,
    accepted: usize,
    max_frames: usize,
    max_bytes: usize,
}

impl BoundedReceiver {
    fn new() -> Result<Self, LoopbackError> {
        Self::with_limits(MAX_FRAMES, MAX_ACCEPTED_BYTES)
    }

    fn with_limits(max_frames: usize, max_bytes: usize) -> Result<Self, LoopbackError> {
        let stream =
            FrameStream::new(MAX_FRAME_TOTAL).map_err(|error| LoopbackError::FrameStream {
                stage: "receiver-init",
                error,
            })?;
        Ok(Self {
            stream,
            frames: Vec::new(),
            accepted: 0,
            max_frames,
            max_bytes,
        })
    }

    fn push(&mut self, bytes: &[u8], stage: &'static str) -> Result<(), LoopbackError> {
        let total =
            self.accepted
                .checked_add(bytes.len())
                .ok_or(LoopbackError::AcceptedByteLimit {
                    stage,
                    total: usize::MAX,
                    max: self.max_bytes,
                })?;
        if total > self.max_bytes {
            return Err(LoopbackError::AcceptedByteLimit {
                stage,
                total,
                max: self.max_bytes,
            });
        }
        let produced = self
            .stream
            .push(bytes)
            .map_err(|error| LoopbackError::FrameStream { stage, error })?;
        let count = self.frames.len().checked_add(produced.len()).ok_or(
            LoopbackError::FrameCountLimit {
                stage,
                count: usize::MAX,
                max: self.max_frames,
            },
        )?;
        if count > self.max_frames {
            return Err(LoopbackError::FrameCountLimit {
                stage,
                count,
                max: self.max_frames,
            });
        }
        self.accepted = total;
        self.frames.extend(produced);
        Ok(())
    }

    fn finish_stream(&mut self) -> Result<(), StreamError> {
        self.stream.finish()
    }

    fn finish(&mut self, stage: &'static str) -> Result<(), LoopbackError> {
        self.finish_stream()
            .map_err(|error| LoopbackError::FrameStream { stage, error })
    }

    fn frames(&self) -> &[Vec<u8>] {
        &self.frames
    }
}

fn compare_frame(
    receiver: &BoundedReceiver,
    index: usize,
    expected: &[u8],
    stage: &'static str,
) -> Result<(), LoopbackError> {
    let Some(actual) = receiver.frames().get(index) else {
        return Err(LoopbackError::UnexpectedFrame { stage, index });
    };
    if actual != expected {
        return Err(LoopbackError::UnexpectedFrame { stage, index });
    }
    Ok(())
}

fn receive_until(
    stream: &mut TcpStream,
    receiver: &mut BoundedReceiver,
    expected: usize,
    deadline: Deadline,
    stage: &'static str,
) -> Result<(), LoopbackError> {
    let mut buffer = [0_u8; READ_BUFFER];
    while receiver.frames().len() < expected {
        let read = read_some(stream, &mut buffer, deadline, stage)?;
        if read == 0 {
            return Err(LoopbackError::PeerEof {
                stage,
                expected,
                received: receiver.frames().len(),
            });
        }
        receiver.push(&buffer[..read], stage)?;
    }
    Ok(())
}

fn read_until_eof(
    stream: &mut TcpStream,
    receiver: &mut BoundedReceiver,
    deadline: Deadline,
    stage: &'static str,
) -> Result<(), LoopbackError> {
    let mut buffer = [0_u8; READ_BUFFER];
    loop {
        let read = read_some(stream, &mut buffer, deadline, stage)?;
        if read == 0 {
            return Ok(());
        }
        receiver.push(&buffer[..read], stage)?;
    }
}

fn serve_fragmented(
    stream: &mut TcpStream,
    frames: &[Vec<u8>],
    deadline: Deadline,
) -> Result<(), LoopbackError> {
    let mut receiver = BoundedReceiver::new()?;
    receive_until(stream, &mut receiver, 1, deadline, "server-prelogin")?;
    compare_frame(&receiver, 0, &frames[0], "server-prelogin")?;
    write_pieces(
        stream,
        &frames[1],
        FRAGMENT_PATTERN,
        deadline,
        "server-0400",
    )?;
    receive_until(stream, &mut receiver, 2, deadline, "server-selector1")?;
    compare_frame(&receiver, 1, &frames[2], "server-selector1")?;
    write_all_bounded(stream, &frames[3], deadline, "server-0412")?;
    receiver.finish("server-finish")
}

fn client_fragmented(
    stream: &mut TcpStream,
    frames: &[Vec<u8>],
    deadline: Deadline,
) -> Result<(), LoopbackError> {
    write_pieces(
        stream,
        &frames[0],
        FRAGMENT_PATTERN,
        deadline,
        "client-prelogin",
    )?;
    let mut receiver = BoundedReceiver::new()?;
    receive_until(stream, &mut receiver, 1, deadline, "client-0400")?;
    compare_frame(&receiver, 0, &frames[1], "client-0400")?;
    write_all_bounded(stream, &frames[2], deadline, "client-selector1")?;
    receive_until(stream, &mut receiver, 2, deadline, "client-0412")?;
    compare_frame(&receiver, 1, &frames[3], "client-0412")?;
    receiver.finish("client-finish")
}

fn serve_coalesced(
    stream: &mut TcpStream,
    frames: &[Vec<u8>],
    deadline: Deadline,
) -> Result<(), LoopbackError> {
    let mut receiver = BoundedReceiver::new()?;
    receive_until(
        stream,
        &mut receiver,
        frames.len(),
        deadline,
        "server-coalesced",
    )?;
    for (index, frame) in frames.iter().enumerate() {
        compare_frame(&receiver, index, frame, "server-coalesced")?;
    }
    receiver.finish("server-coalesced")
}

fn client_coalesced(
    stream: &mut TcpStream,
    frames: &[Vec<u8>],
    deadline: Deadline,
) -> Result<(), LoopbackError> {
    let mut all = Vec::new();
    for frame in frames {
        all.extend_from_slice(frame);
    }
    write_all_bounded(stream, &all, deadline, "client-coalesced")?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn serve_partial_eof(stream: &mut TcpStream, deadline: Deadline) -> Result<(), LoopbackError> {
    let mut receiver = BoundedReceiver::new()?;
    read_until_eof(stream, &mut receiver, deadline, "partial-eof")?;
    match receiver.finish_stream() {
        Err(error @ StreamError::UnexpectedEof { .. }) => Err(LoopbackError::FrameStream {
            stage: "partial-eof",
            error,
        }),
        Ok(()) => Err(LoopbackError::CaseMismatch {
            case: "partial-eof",
        }),
        Err(error) => Err(LoopbackError::FrameStream {
            stage: "partial-eof",
            error,
        }),
    }
}

fn serve_over_limit(stream: &mut TcpStream, deadline: Deadline) -> Result<(), LoopbackError> {
    let mut receiver = BoundedReceiver::new()?;
    let mut buffer = [0_u8; READ_BUFFER];
    loop {
        let read = read_some(stream, &mut buffer, deadline, "over-limit")?;
        if read == 0 {
            return Err(LoopbackError::PeerEof {
                stage: "over-limit",
                expected: 1,
                received: 0,
            });
        }
        receiver.push(&buffer[..read], "over-limit")?;
    }
}

fn serve_complete_plus_partial(
    stream: &mut TcpStream,
    frames: &[Vec<u8>],
    deadline: Deadline,
) -> Result<(), LoopbackError> {
    let mut receiver = BoundedReceiver::new()?;
    read_until_eof(stream, &mut receiver, deadline, "complete-plus-partial")?;
    if receiver.frames().len() != 1 {
        return Err(LoopbackError::UnexpectedFrame {
            stage: "complete-plus-partial",
            index: 0,
        });
    }
    compare_frame(&receiver, 0, &frames[0], "complete-plus-partial")?;
    match receiver.finish_stream() {
        Err(error @ StreamError::UnexpectedEof { .. }) => {
            Err(LoopbackError::CompleteThenEof { frames: 1, error })
        }
        Ok(()) => Err(LoopbackError::CaseMismatch {
            case: "complete-plus-partial",
        }),
        Err(error) => Err(LoopbackError::FrameStream {
            stage: "complete-plus-partial",
            error,
        }),
    }
}

fn serve_bad_terminator(stream: &mut TcpStream, deadline: Deadline) -> Result<(), LoopbackError> {
    let mut receiver = BoundedReceiver::new()?;
    let mut buffer = [0_u8; READ_BUFFER];
    loop {
        let read = read_some(stream, &mut buffer, deadline, "bad-terminator")?;
        if read == 0 {
            return Err(LoopbackError::PeerEof {
                stage: "bad-terminator",
                expected: 1,
                received: 0,
            });
        }
        if let Err(error) = receiver.push(&buffer[..read], "bad-terminator") {
            return match receiver.finish_stream() {
                Err(StreamError::Poisoned) => Err(error),
                _ => Err(LoopbackError::PoisonedNotHeld {
                    stage: "bad-terminator",
                }),
            };
        }
    }
}

fn serve_idle(stream: &mut TcpStream, deadline: Deadline) -> Result<(), LoopbackError> {
    let mut buffer = [0_u8; READ_BUFFER];
    let read = read_some(stream, &mut buffer, deadline, "idle-peer")?;
    if read == 0 {
        return Err(LoopbackError::PeerEof {
            stage: "idle-peer",
            expected: 1,
            received: 0,
        });
    }
    Err(LoopbackError::CaseMismatch {
        case: "idle-timeout",
    })
}

fn serve_fifth_frame(stream: &mut TcpStream, deadline: Deadline) -> Result<(), LoopbackError> {
    let mut receiver = BoundedReceiver::new()?;
    let mut buffer = [0_u8; READ_BUFFER];
    loop {
        let read = read_some(stream, &mut buffer, deadline, "fifth-frame")?;
        if read == 0 {
            return Err(LoopbackError::PeerEof {
                stage: "fifth-frame",
                expected: MAX_FRAMES + 1,
                received: receiver.frames().len(),
            });
        }
        receiver.push(&buffer[..read], "fifth-frame")?;
    }
}

fn serve_client_abort(stream: &mut TcpStream, deadline: Deadline) -> Result<(), LoopbackError> {
    let mut buffer = [0_u8; READ_BUFFER];
    let read = read_some(stream, &mut buffer, deadline, "client-abort")?;
    if read == 0 {
        Err(LoopbackError::PeerEof {
            stage: "client-abort",
            expected: 1,
            received: 0,
        })
    } else {
        Err(LoopbackError::CaseMismatch {
            case: "client-abort",
        })
    }
}

fn serve_case(
    listener: &TcpListener,
    frames: &[Vec<u8>],
    case: LoopbackCase,
    deadline: Deadline,
) -> Result<(), LoopbackError> {
    let mut stream = accept_loop(listener, deadline)?;
    let result = match case {
        LoopbackCase::Fragmented => serve_fragmented(&mut stream, frames, deadline),
        LoopbackCase::Coalesced => serve_coalesced(&mut stream, frames, deadline),
        LoopbackCase::PartialEof => serve_partial_eof(&mut stream, deadline),
        LoopbackCase::OverLimit => serve_over_limit(&mut stream, deadline),
        LoopbackCase::CompletePlusPartial => {
            serve_complete_plus_partial(&mut stream, frames, deadline)
        }
        LoopbackCase::BadTerminator => serve_bad_terminator(&mut stream, deadline),
        LoopbackCase::IdleTimeout => serve_idle(&mut stream, deadline),
        LoopbackCase::FifthFrame => serve_fifth_frame(&mut stream, deadline),
        LoopbackCase::ClientAbort => serve_client_abort(&mut stream, deadline),
        LoopbackCase::NoClient => Err(LoopbackError::CaseMismatch { case: "no-client" }),
    };
    let _ = stream.shutdown(Shutdown::Both);
    result
}

fn write_and_half_close(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: Deadline,
    stage: &'static str,
) -> Result<(), LoopbackError> {
    write_all_bounded(stream, bytes, deadline, stage)?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn client_case(
    address: SocketAddr,
    frames: &[Vec<u8>],
    case: LoopbackCase,
    deadline: Deadline,
) -> Result<(), LoopbackError> {
    if case == LoopbackCase::NoClient {
        return Ok(());
    }
    let mut stream = connect_loopback(address, deadline)?;
    let result = match case {
        LoopbackCase::Fragmented => client_fragmented(&mut stream, frames, deadline),
        LoopbackCase::Coalesced => client_coalesced(&mut stream, frames, deadline),
        LoopbackCase::PartialEof => write_and_half_close(
            &mut stream,
            &frames[0][..frames[0].len() - 1],
            deadline,
            "partial-eof",
        ),
        LoopbackCase::OverLimit => {
            write_and_half_close(&mut stream, &[0x7e, 0x10, 0x01], deadline, "over-limit")
        }
        LoopbackCase::CompletePlusPartial => {
            let mut bytes = frames[0].clone();
            bytes.extend_from_slice(&frames[1][..PARTIAL_LEN]);
            write_and_half_close(&mut stream, &bytes, deadline, "complete-plus-partial")
        }
        LoopbackCase::BadTerminator => {
            let mut bytes = frames[1].clone();
            let last = bytes.len() - 1;
            bytes[last] = 0;
            write_and_half_close(&mut stream, &bytes, deadline, "bad-terminator")
        }
        LoopbackCase::IdleTimeout => {
            thread::sleep(IDLE_HOLD);
            Ok(())
        }
        LoopbackCase::FifthFrame => {
            let mut bytes = Vec::new();
            for _ in 0..=MAX_FRAMES {
                bytes.extend_from_slice(&frames[0]);
            }
            write_and_half_close(&mut stream, &bytes, deadline, "fifth-frame")
        }
        LoopbackCase::ClientAbort => Ok(()),
        LoopbackCase::NoClient => Ok(()),
    };
    let _ = stream.shutdown(Shutdown::Both);
    result
}

fn run_case_with_deadline(
    frames: &[Vec<u8>],
    case: LoopbackCase,
    overall_end: Instant,
) -> Result<(), LoopbackError> {
    let (listener, address) = bind_loopback()?;
    let deadline = Deadline::new(case.timeout(), overall_end)?;
    thread::scope(|scope| {
        let server = scope.spawn(move || serve_case(&listener, frames, case, deadline));
        let client = client_case(address, frames, case, deadline);
        let server = server.join().map_err(|_| LoopbackError::ThreadPanic {
            stage: "server-thread",
        })?;
        match (client, server) {
            (_, Err(error)) => Err(error),
            (Err(error), Ok(())) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    })
}

#[allow(dead_code)]
pub fn run_fixture_case(fixture: &str, case: LoopbackCase) -> Result<(), LoopbackError> {
    let frames = fixture_wire_frames(fixture).map_err(LoopbackError::Fixture)?;
    let overall_end = overall_deadline()?;
    run_case_with_deadline(&frames, case, overall_end)
}

pub fn verify_receiver_caps(frames: &[Vec<u8>]) -> Result<(), LoopbackError> {
    let frame = frames.first().ok_or(LoopbackError::FixtureContract)?;
    let mut frame_cap = BoundedReceiver::new()?;
    let five = frame.repeat(MAX_FRAMES + 1);
    match frame_cap.push(&five, "frame-cap") {
        Err(LoopbackError::FrameCountLimit {
            count: 5,
            max: MAX_FRAMES,
            ..
        }) => {}
        _ => {
            return Err(LoopbackError::CaseMismatch { case: "frame-cap" });
        }
    }

    let byte_limit = frame.len().saturating_mul(2).saturating_sub(1);
    let mut byte_cap = BoundedReceiver::with_limits(MAX_FRAMES, byte_limit)?;
    let two = frame.repeat(2);
    match byte_cap.push(&two, "byte-cap") {
        Err(LoopbackError::AcceptedByteLimit { total, max, .. })
            if total == frame.len() * 2 && max == byte_limit => {}
        _ => {
            return Err(LoopbackError::CaseMismatch { case: "byte-cap" });
        }
    }
    Ok(())
}

pub fn run_fixture_peer(fixture: &str) -> Result<LoopbackReport, LoopbackError> {
    let overall_end = overall_deadline()?;
    let offline = verify_fixture_text(fixture).map_err(LoopbackError::Fixture)?;
    let frames = fixture_wire_frames(fixture).map_err(LoopbackError::Fixture)?;
    if offline.frames != 4 || frames.len() != 4 {
        return Err(LoopbackError::FixtureContract);
    }

    run_case_with_deadline(&frames, LoopbackCase::Fragmented, overall_end)?;
    run_case_with_deadline(&frames, LoopbackCase::Coalesced, overall_end)?;
    verify_receiver_caps(&frames)?;

    let mut negative_cases = 0;
    let expected_partial_buffered = frames[0].len() - 1;
    let expected_partial_declared = Some(frame_total(&frames[0]));
    let expected_complete_declared = Some(frame_total(&frames[1]));

    match run_case_with_deadline(&frames, LoopbackCase::PartialEof, overall_end) {
        Err(LoopbackError::FrameStream {
            stage: "partial-eof",
            error: StreamError::UnexpectedEof { buffered, declared },
        }) if buffered == expected_partial_buffered && declared == expected_partial_declared => {
            negative_cases += 1;
        }
        _ => {
            return Err(LoopbackError::CaseMismatch {
                case: "partial-eof",
            });
        }
    }

    match run_case_with_deadline(&frames, LoopbackCase::OverLimit, overall_end) {
        Err(LoopbackError::FrameStream {
            stage: "over-limit",
            error:
                StreamError::Frame(FrameError::OverLimit {
                    total: 4097,
                    max_total: 4096,
                }),
        }) => {
            negative_cases += 1;
        }
        _ => return Err(LoopbackError::CaseMismatch { case: "over-limit" }),
    }

    match run_case_with_deadline(&frames, LoopbackCase::CompletePlusPartial, overall_end) {
        Err(LoopbackError::CompleteThenEof {
            frames: 1,
            error:
                StreamError::UnexpectedEof {
                    buffered: PARTIAL_LEN,
                    declared,
                },
        }) if declared == expected_complete_declared => {
            negative_cases += 1;
        }
        _ => {
            return Err(LoopbackError::CaseMismatch {
                case: "complete-plus-partial",
            });
        }
    }

    match run_case_with_deadline(&frames, LoopbackCase::BadTerminator, overall_end) {
        Err(LoopbackError::FrameStream {
            stage: "bad-terminator",
            error: StreamError::Frame(FrameError::MissingTerminator { index, observed: 0 }),
        }) if index == frames[1].len() - 1 => {
            negative_cases += 1;
        }
        _ => {
            return Err(LoopbackError::CaseMismatch {
                case: "bad-terminator",
            });
        }
    }

    let timeouts = match run_case_with_deadline(&frames, LoopbackCase::IdleTimeout, overall_end) {
        Err(LoopbackError::Timeout { stage: "idle-peer" }) => {
            negative_cases += 1;
            true
        }
        _ => {
            return Err(LoopbackError::CaseMismatch {
                case: "idle-timeout",
            });
        }
    };

    match run_case_with_deadline(&frames, LoopbackCase::FifthFrame, overall_end) {
        Err(LoopbackError::FrameCountLimit {
            stage: "fifth-frame",
            count: 5,
            max: MAX_FRAMES,
        }) => {
            negative_cases += 1;
        }
        _ => {
            return Err(LoopbackError::CaseMismatch {
                case: "fifth-frame",
            });
        }
    }

    if Instant::now() >= overall_end {
        return Err(LoopbackError::OverallTimeout);
    }

    Ok(LoopbackReport {
        frames: frames.len(),
        fragmented: true,
        coalesced: true,
        timeouts,
        negative_cases,
    })
}

fn frame_total(frame: &[u8]) -> u16 {
    u16::from_be_bytes([frame[1], frame[2]])
}
