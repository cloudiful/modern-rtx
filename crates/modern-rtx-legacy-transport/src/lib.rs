//! Bounded asynchronous TCP framing for the offline legacy RTX codecs.
//!
//! This crate connects only to an explicitly supplied socket address. It sends
//! and receives exact complete frame bytes using the existing strict frame
//! decoder and stream assembler. It does not implement authentication, a
//! session, message meaning, retries, or a runtime provider.

#![deny(missing_docs)]

pub mod exchange;

pub use exchange::{
    ExchangeError, PreloginCandidateFields, PreloginExchange, PrimaryLoginExchange,
    UntrustedPreloginCandidate, UntrustedPrimaryLoginCandidate, exchange_prelogin,
    exchange_primary_login,
};

use std::{
    collections::VecDeque, error::Error, fmt, future::Future, io, net::SocketAddr, time::Duration,
};

use modern_rtx_legacy_protocol::{
    FrameError, FrameStream, StreamError,
    frame::{MAX_ENCODE_TOTAL, decode},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, tcp::OwnedReadHalf, tcp::OwnedWriteHalf},
    time::{Instant, timeout_at},
};

const READ_SCRATCH_LEN: usize = 4096;

/// Timeout source for one transport operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportStage {
    /// Opening the TCP connection exceeded its configured deadline.
    Connect,
    /// Waiting for the next bytes exceeded the idle read deadline.
    Read,
    /// Writing a complete frame exceeded the write deadline.
    Write,
    /// The connection-wide deadline was reached.
    Overall,
}

impl fmt::Display for TransportStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect => "connect",
            Self::Read => "read",
            Self::Write => "write",
            Self::Overall => "overall",
        })
    }
}

/// Safe, payload-free failures from configuration, framing, budgets, and I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// A frame cap, byte/frame budget, or timeout is outside the allowed range.
    InvalidConfig,
    /// The connection has ended, failed, or an earlier operation was cancelled.
    Closed,
    /// A configured deadline expired.
    Timeout {
        /// The deadline that expired first.
        stage: TransportStage,
    },
    /// An operating-system I/O failure, reduced to its stage and kind.
    Io {
        /// The operation that failed.
        stage: TransportStage,
        /// The stable error category without the original message.
        kind: io::ErrorKind,
    },
    /// A complete frame failed strict validation.
    Frame(FrameError),
    /// The stream assembler rejected bytes or observed an incomplete EOF.
    Stream(StreamError),
    /// The cumulative receive-byte budget is exhausted.
    ReceiveBytesLimit,
    /// The cumulative send-byte budget is exhausted.
    SendBytesLimit,
    /// The cumulative receive-frame budget is exhausted.
    ReceiveFramesLimit,
    /// The cumulative send-frame budget is exhausted.
    SendFramesLimit,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => f.write_str("invalid transport configuration"),
            Self::Closed => f.write_str("transport is closed"),
            Self::Timeout { stage } => write!(f, "{stage} deadline expired"),
            Self::Io { stage, kind } => write!(f, "{stage} I/O failed: {kind:?}"),
            Self::Frame(error) => write!(f, "frame rejected: {error}"),
            Self::Stream(error) => write!(f, "stream rejected: {error}"),
            Self::ReceiveBytesLimit => f.write_str("receive byte budget exhausted"),
            Self::SendBytesLimit => f.write_str("send byte budget exhausted"),
            Self::ReceiveFramesLimit => f.write_str("receive frame budget exhausted"),
            Self::SendFramesLimit => f.write_str("send frame budget exhausted"),
        }
    }
}

impl Error for TransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::Stream(error) => Some(error),
            _ => None,
        }
    }
}

/// Explicit per-connection frame, byte, and time limits.
///
/// There is intentionally no default. All budgets are cumulative for the
/// connection lifetime and never replenish. A duration must be nonzero and
/// representable as a monotonic deadline.
pub struct TransportConfig {
    /// Maximum accepted complete wire-frame size, from 14 through 8192 bytes.
    pub max_frame_total: usize,
    /// Maximum total bytes read from the peer, including partial frames.
    pub max_received_bytes: usize,
    /// Maximum total bytes successfully written to the peer.
    pub max_sent_bytes: usize,
    /// Maximum complete frames accepted from the peer, including queued frames.
    pub max_received_frames: usize,
    /// Maximum complete frames successfully written to the peer.
    pub max_sent_frames: usize,
    /// Maximum time spent opening the connection.
    pub connect_timeout: Duration,
    /// Maximum idle time for each individual read operation.
    pub read_timeout: Duration,
    /// Maximum time for one complete frame write.
    pub write_timeout: Duration,
    /// Absolute deadline for the entire connection lifetime.
    pub overall_timeout: Duration,
}

impl TransportConfig {
    fn validate(&self) -> Result<u16, TransportError> {
        if !(14..=usize::from(MAX_ENCODE_TOTAL)).contains(&self.max_frame_total)
            || self.max_received_bytes == 0
            || self.max_sent_bytes == 0
            || self.max_received_frames == 0
            || self.max_sent_frames == 0
        {
            return Err(TransportError::InvalidConfig);
        }

        let now = Instant::now();
        for duration in [
            self.connect_timeout,
            self.read_timeout,
            self.write_timeout,
            self.overall_timeout,
        ] {
            if duration.is_zero() || now.checked_add(duration).is_none() {
                return Err(TransportError::InvalidConfig);
            }
        }

        u16::try_from(self.max_frame_total).map_err(|_| TransportError::InvalidConfig)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Ready,
    InFlight,
    Closed,
}

/// A single-owner asynchronous TCP connection that exchanges strict frames.
///
/// The connection has no background tasks or shared handles. Each failed or
/// cancelled send/receive is terminal; after cancellation the next operation
/// returns [`TransportError::Closed`]. Dropping this value closes its socket.
pub struct FramedTcp {
    stream: Option<TcpStream>,
    config: TransportConfig,
    max_frame_total: u16,
    overall_deadline: Instant,
    frame_stream: FrameStream,
    queued_frames: VecDeque<Vec<u8>>,
    received_bytes: usize,
    sent_bytes: usize,
    received_frames: usize,
    sent_frames: usize,
    state: State,
}

impl FramedTcp {
    /// Opens a TCP connection to the explicitly supplied address.
    ///
    /// Invalid configuration is rejected before a socket is opened. The
    /// connection-wide deadline begins before connect; the earlier of the
    /// connect and overall deadlines applies. No DNS lookup or address default
    /// is performed.
    pub async fn connect(
        address: SocketAddr,
        config: TransportConfig,
    ) -> Result<Self, TransportError> {
        let max_frame_total = config.validate()?;
        let overall_deadline = Instant::now()
            .checked_add(config.overall_timeout)
            .ok_or(TransportError::InvalidConfig)?;
        let stream = run_io(
            TcpStream::connect(address),
            config.connect_timeout,
            TransportStage::Connect,
            overall_deadline,
        )
        .await?;
        let frame_stream = FrameStream::new(max_frame_total).map_err(TransportError::Stream)?;

        Ok(Self {
            stream: Some(stream),
            config,
            max_frame_total,
            overall_deadline,
            frame_stream,
            queued_frames: VecDeque::new(),
            received_bytes: 0,
            sent_bytes: 0,
            received_frames: 0,
            sent_frames: 0,
            state: State::Ready,
        })
    }

    /// Returns `true` once this connection has ended, failed or been closed.
    ///
    /// A `true` result is permanent: every later operation returns
    /// [`TransportError::Closed`]. This observes only failures this connection
    /// itself has seen; a silent peer drop that no operation has touched yet is
    /// not visible here.
    pub fn is_closed(&self) -> bool {
        self.state != State::Ready || self.stream.is_none()
    }

    /// Receives the next exact complete wire frame, or `None` on clean EOF.
    ///
    /// Reads use a fixed 4096-byte scratch buffer and are capped by the
    /// remaining receive-byte budget. Complete frames from one read are
    /// published atomically only if all framing and frame-budget checks pass.
    /// Clean EOF closes the whole connection; EOF inside a frame is an error.
    /// The overall deadline is checked even when a frame is already queued.
    pub async fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        self.start_operation()?;

        match self.recv_frame_inner().await {
            Ok(Some(frame)) => {
                self.state = State::Ready;
                Ok(Some(frame))
            }
            Ok(None) => {
                self.close();
                Ok(None)
            }
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }

    /// Strictly validates and writes one complete frame.
    ///
    /// Trailing bytes, invalid frame structure, and exhausted cumulative
    /// budgets fail before writing. The full `write_all` shares one write
    /// deadline; a partial write followed by failure or cancellation is
    /// terminal and is never retried. Success means only that the local TCP
    /// write completed, not that a peer accepted or delivered a message.
    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        self.start_operation()?;

        let result = self.send_frame_inner(frame).await;
        match result {
            Ok(()) => {
                self.state = State::Ready;
                Ok(())
            }
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }

    fn start_operation(&mut self) -> Result<(), TransportError> {
        if self.state != State::Ready || self.stream.is_none() {
            self.close();
            return Err(TransportError::Closed);
        }

        self.state = State::InFlight;
        if let Err(error) = self.check_overall_deadline() {
            self.close();
            return Err(error);
        }
        Ok(())
    }

    fn check_overall_deadline(&self) -> Result<(), TransportError> {
        if Instant::now() >= self.overall_deadline {
            Err(TransportError::Timeout {
                stage: TransportStage::Overall,
            })
        } else {
            Ok(())
        }
    }

    async fn recv_frame_inner(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        if let Some(frame) = self.queued_frames.pop_front() {
            self.check_overall_deadline()?;
            return Ok(Some(frame));
        }

        loop {
            if self.received_frames >= self.config.max_received_frames {
                return Err(TransportError::ReceiveFramesLimit);
            }

            let remaining_bytes = self
                .config
                .max_received_bytes
                .checked_sub(self.received_bytes)
                .ok_or(TransportError::ReceiveBytesLimit)?;
            if remaining_bytes == 0 {
                return Err(TransportError::ReceiveBytesLimit);
            }

            let mut scratch = [0_u8; READ_SCRATCH_LEN];
            let read_len = remaining_bytes.min(scratch.len());
            let read_timeout = self.config.read_timeout;
            let overall_deadline = self.overall_deadline;
            let read = {
                let stream = self.stream.as_mut().ok_or(TransportError::Closed)?;
                read_with_deadline(
                    stream,
                    &mut scratch[..read_len],
                    read_timeout,
                    overall_deadline,
                )
                .await?
            };

            if read == 0 {
                return match self.frame_stream.finish() {
                    Ok(()) => Ok(None),
                    Err(error) => Err(TransportError::Stream(error)),
                };
            }

            self.received_bytes = self
                .received_bytes
                .checked_add(read)
                .ok_or(TransportError::ReceiveBytesLimit)?;
            queue_received_frames(
                &mut self.frame_stream,
                &mut self.queued_frames,
                &mut self.received_frames,
                self.config.max_received_frames,
                &scratch[..read],
            )?;

            if let Some(frame) = self.queued_frames.pop_front() {
                self.check_overall_deadline()?;
                return Ok(Some(frame));
            }
        }
    }

    async fn send_frame_inner(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        decode(frame, self.max_frame_total).map_err(TransportError::Frame)?;

        if self.sent_frames >= self.config.max_sent_frames {
            return Err(TransportError::SendFramesLimit);
        }
        let remaining_bytes = self
            .config
            .max_sent_bytes
            .checked_sub(self.sent_bytes)
            .ok_or(TransportError::SendBytesLimit)?;
        if frame.len() > remaining_bytes {
            return Err(TransportError::SendBytesLimit);
        }

        let stream = self.stream.as_mut().ok_or(TransportError::Closed)?;
        write_all_with_deadline(
            stream,
            frame,
            self.config.write_timeout,
            self.overall_deadline,
        )
        .await?;

        self.sent_bytes = self
            .sent_bytes
            .checked_add(frame.len())
            .ok_or(TransportError::SendBytesLimit)?;
        self.sent_frames = self
            .sent_frames
            .checked_add(1)
            .ok_or(TransportError::SendFramesLimit)?;
        Ok(())
    }

    fn close(&mut self) {
        self.state = State::Closed;
        self.stream.take();
        self.queued_frames.clear();
    }

    /// Splits this connection into an independent reader and writer half.
    ///
    /// The two halves share one socket but own disjoint directions, so a
    /// reader can wait for inbound frames while a writer writes outbound
    /// frames, without either blocking the other and without the two ever
    /// touching the same assembler or budget.
    ///
    /// The split keeps every bound of the original connection: the frame cap,
    /// the cumulative byte and frame budgets, the per-operation deadlines and
    /// the connection-wide deadline. The receive budgets move to the reader and
    /// the send budgets to the writer, which is the same per-direction split
    /// the single-owner connection already enforced.
    ///
    /// The connection-wide deadline is copied into both halves, so the two
    /// expire together.
    ///
    /// # Errors
    ///
    /// [`TransportError::Closed`] when the connection has already ended: there
    /// is no socket left to split.
    pub fn split(mut self) -> Result<(FramedReader, FramedWriter), TransportError> {
        let Some(stream) = self.stream.take() else {
            return Err(TransportError::Closed);
        };
        let (reader_stream, writer_stream) = stream.into_split();
        Ok((
            FramedReader {
                stream: reader_stream,
                overall_deadline: self.overall_deadline,
                read_timeout: self.config.read_timeout,
                max_received_bytes: self.config.max_received_bytes,
                max_received_frames: self.config.max_received_frames,
                frame_stream: self.frame_stream,
                queued_frames: self.queued_frames,
                received_bytes: self.received_bytes,
                received_frames: self.received_frames,
                state: self.state,
            },
            FramedWriter {
                stream: Some(writer_stream),
                max_frame_total: self.max_frame_total,
                overall_deadline: self.overall_deadline,
                write_timeout: self.config.write_timeout,
                max_sent_bytes: self.config.max_sent_bytes,
                max_sent_frames: self.config.max_sent_frames,
                sent_bytes: self.sent_bytes,
                sent_frames: self.sent_frames,
                state: self.state,
            },
        ))
    }
}

/// The read half of a split connection.
///
/// It owns the frame assembler and the receive budgets of the connection it
/// came from. A reader may wait for inbound frames for as long as its idle
/// deadline allows while a writer writes on the same socket: the two halves
/// never share mutable state.
pub struct FramedReader {
    stream: OwnedReadHalf,
    overall_deadline: Instant,
    read_timeout: Duration,
    max_received_bytes: usize,
    max_received_frames: usize,
    frame_stream: FrameStream,
    queued_frames: VecDeque<Vec<u8>>,
    received_bytes: usize,
    received_frames: usize,
    state: State,
}

impl FramedReader {
    /// Returns `true` once this half has ended, failed or been closed.
    ///
    /// A `true` result is permanent: every later operation returns
    /// [`TransportError::Closed`].
    pub fn is_closed(&self) -> bool {
        self.state != State::Ready
    }

    /// Receives the next exact complete wire frame, or `None` on clean EOF.
    ///
    /// The semantics match [`FramedTcp::recv_frame`]: bounded reads, an
    /// atomic publication of complete frames, and a terminal state after any
    /// failure or cancellation.
    pub async fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        self.start_operation()?;

        match self.recv_frame_inner().await {
            Ok(Some(frame)) => {
                self.state = State::Ready;
                Ok(Some(frame))
            }
            Ok(None) => {
                self.close();
                Ok(None)
            }
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }

    /// Pops one frame that a previous read already parsed, without any I/O.
    ///
    /// A single socket read may publish several complete frames atomically.
    /// When the owner stops reading early (for example because the session
    /// ended), those already-parsed frames are still valid and this lets the
    /// caller hand them on instead of dropping them with the reader.
    pub fn try_recv_frame(&mut self) -> Option<Vec<u8>> {
        self.queued_frames.pop_front()
    }

    fn start_operation(&mut self) -> Result<(), TransportError> {
        if self.state != State::Ready {
            self.close();
            return Err(TransportError::Closed);
        }

        self.state = State::InFlight;
        if let Err(error) = self.check_overall_deadline() {
            self.close();
            return Err(error);
        }
        Ok(())
    }

    fn check_overall_deadline(&self) -> Result<(), TransportError> {
        if Instant::now() >= self.overall_deadline {
            Err(TransportError::Timeout {
                stage: TransportStage::Overall,
            })
        } else {
            Ok(())
        }
    }

    async fn recv_frame_inner(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        if let Some(frame) = self.queued_frames.pop_front() {
            self.check_overall_deadline()?;
            return Ok(Some(frame));
        }

        loop {
            if self.received_frames >= self.max_received_frames {
                return Err(TransportError::ReceiveFramesLimit);
            }

            let remaining_bytes = self
                .max_received_bytes
                .checked_sub(self.received_bytes)
                .ok_or(TransportError::ReceiveBytesLimit)?;
            if remaining_bytes == 0 {
                return Err(TransportError::ReceiveBytesLimit);
            }

            let mut scratch = [0_u8; READ_SCRATCH_LEN];
            let read_len = remaining_bytes.min(scratch.len());
            let read_timeout = self.read_timeout;
            let overall_deadline = self.overall_deadline;
            let read = {
                let stream = &mut self.stream;
                read_with_deadline(
                    stream,
                    &mut scratch[..read_len],
                    read_timeout,
                    overall_deadline,
                )
                .await?
            };

            if read == 0 {
                return match self.frame_stream.finish() {
                    Ok(()) => Ok(None),
                    Err(error) => Err(TransportError::Stream(error)),
                };
            }

            self.received_bytes = self
                .received_bytes
                .checked_add(read)
                .ok_or(TransportError::ReceiveBytesLimit)?;
            queue_received_frames(
                &mut self.frame_stream,
                &mut self.queued_frames,
                &mut self.received_frames,
                self.max_received_frames,
                &scratch[..read],
            )?;

            if let Some(frame) = self.queued_frames.pop_front() {
                self.check_overall_deadline()?;
                return Ok(Some(frame));
            }
        }
    }

    fn close(&mut self) {
        self.state = State::Closed;
        self.queued_frames.clear();
    }
}

/// The write half of a split connection.
///
/// It owns the send budgets of the connection it came from. Writes are
/// strictly framed and never block on the reader of the same connection.
pub struct FramedWriter {
    stream: Option<OwnedWriteHalf>,
    max_frame_total: u16,
    overall_deadline: Instant,
    write_timeout: Duration,
    max_sent_bytes: usize,
    max_sent_frames: usize,
    sent_bytes: usize,
    sent_frames: usize,
    state: State,
}

impl FramedWriter {
    /// Returns `true` once this half has ended, failed or been closed.
    ///
    /// A `true` result is permanent: every later operation returns
    /// [`TransportError::Closed`].
    pub fn is_closed(&self) -> bool {
        self.state != State::Ready
    }

    /// Strictly validates and writes one complete frame.
    ///
    /// The semantics match [`FramedTcp::send_frame`]: the frame is validated
    /// before it is written, the cumulative budgets are enforced, and a failed
    /// or cancelled write is terminal.
    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        self.start_operation()?;

        let result = self.send_frame_inner(frame).await;
        match result {
            Ok(()) => {
                self.state = State::Ready;
                Ok(())
            }
            Err(error) => {
                self.close();
                Err(error)
            }
        }
    }

    fn start_operation(&mut self) -> Result<(), TransportError> {
        if self.state != State::Ready {
            self.close();
            return Err(TransportError::Closed);
        }

        self.state = State::InFlight;
        if Instant::now() >= self.overall_deadline {
            self.close();
            return Err(TransportError::Timeout {
                stage: TransportStage::Overall,
            });
        }
        Ok(())
    }

    async fn send_frame_inner(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        decode(frame, self.max_frame_total).map_err(TransportError::Frame)?;

        if self.sent_frames >= self.max_sent_frames {
            return Err(TransportError::SendFramesLimit);
        }
        let remaining_bytes = self
            .max_sent_bytes
            .checked_sub(self.sent_bytes)
            .ok_or(TransportError::SendBytesLimit)?;
        if frame.len() > remaining_bytes {
            return Err(TransportError::SendBytesLimit);
        }

        let stream = self.stream.as_mut().ok_or(TransportError::Closed)?;
        write_all_with_deadline(stream, frame, self.write_timeout, self.overall_deadline).await?;

        self.sent_bytes = self
            .sent_bytes
            .checked_add(frame.len())
            .ok_or(TransportError::SendBytesLimit)?;
        self.sent_frames = self
            .sent_frames
            .checked_add(1)
            .ok_or(TransportError::SendFramesLimit)?;
        Ok(())
    }

    /// Ends this half permanently and shuts the socket's write direction down.
    ///
    /// The write half is dropped here, not merely flagged: a caller that
    /// abandons a frame midway can close the damaged connection immediately
    /// instead of waiting for the owner to drop it. Every later write returns
    /// [`TransportError::Closed`].
    pub fn close(&mut self) {
        self.state = State::Closed;
        self.stream.take();
    }
}

fn queue_received_frames(
    frame_stream: &mut FrameStream,
    queue: &mut VecDeque<Vec<u8>>,
    received_frames: &mut usize,
    max_received_frames: usize,
    chunk: &[u8],
) -> Result<(), TransportError> {
    let frames = frame_stream.push(chunk).map_err(TransportError::Stream)?;
    let new_count = received_frames
        .checked_add(frames.len())
        .ok_or(TransportError::ReceiveFramesLimit)?;
    if new_count > max_received_frames {
        return Err(TransportError::ReceiveFramesLimit);
    }

    queue.extend(frames);
    *received_frames = new_count;
    Ok(())
}

async fn read_with_deadline<R>(
    reader: &mut R,
    buffer: &mut [u8],
    read_timeout: Duration,
    overall_deadline: Instant,
) -> Result<usize, TransportError>
where
    R: AsyncRead + Unpin,
{
    run_io(
        reader.read(buffer),
        read_timeout,
        TransportStage::Read,
        overall_deadline,
    )
    .await
}

async fn write_all_with_deadline<W>(
    writer: &mut W,
    bytes: &[u8],
    write_timeout: Duration,
    overall_deadline: Instant,
) -> Result<(), TransportError>
where
    W: AsyncWrite + Unpin,
{
    run_io(
        writer.write_all(bytes),
        write_timeout,
        TransportStage::Write,
        overall_deadline,
    )
    .await
}

fn deadline_for_operation(
    now: Instant,
    operation_timeout: Duration,
    operation_stage: TransportStage,
    overall_deadline: Instant,
) -> (Instant, TransportStage) {
    match now.checked_add(operation_timeout) {
        Some(operation_deadline) if operation_deadline < overall_deadline => {
            (operation_deadline, operation_stage)
        }
        _ => (overall_deadline, TransportStage::Overall),
    }
}

async fn run_io<T, F>(
    future: F,
    operation_timeout: Duration,
    operation_stage: TransportStage,
    overall_deadline: Instant,
) -> Result<T, TransportError>
where
    F: Future<Output = io::Result<T>>,
{
    let now = Instant::now();
    if now >= overall_deadline {
        return Err(TransportError::Timeout {
            stage: TransportStage::Overall,
        });
    }

    let (deadline, timeout_stage) =
        deadline_for_operation(now, operation_timeout, operation_stage, overall_deadline);

    let result = timeout_at(deadline, future).await;
    if Instant::now() >= deadline {
        return Err(TransportError::Timeout {
            stage: timeout_stage,
        });
    }

    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(TransportError::Io {
            stage: operation_stage,
            kind: error.kind(),
        }),
        Err(_) => Err(TransportError::Timeout {
            stage: timeout_stage,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        net::{Ipv4Addr, SocketAddrV4},
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::{
        io::{AsyncWrite, AsyncWriteExt, duplex},
        sync::oneshot,
    };

    use modern_rtx_legacy_protocol::{FrameHeader, frame::encode};

    struct PendingWriter;

    impl AsyncWrite for PendingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct PartialThenError {
        wrote_prefix: bool,
    }

    impl AsyncWrite for PartialThenError {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.wrote_prefix {
                return Poll::Ready(Err(io::Error::other("private payload must not escape")));
            }
            self.wrote_prefix = true;
            Poll::Ready(Ok(bytes.len().min(2)))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct DelayedProgressWriter {
        writes: usize,
        delay: Duration,
        timer: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl AsyncWrite for DelayedProgressWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.as_mut().get_mut();
            if this.writes > 0 {
                if this.timer.is_none() {
                    this.timer = Some(Box::pin(tokio::time::sleep(this.delay)));
                }
                let timer = this.timer.as_mut().expect("timer initialized");
                if timer.as_mut().poll(context).is_pending() {
                    return Poll::Pending;
                }
                this.timer = None;
            }
            this.writes += 1;
            Poll::Ready(Ok(bytes.len().min(1)))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct ProgressThenPendingWriter {
        progress: Option<oneshot::Sender<()>>,
        writes: usize,
        polls: usize,
    }

    impl AsyncWrite for ProgressThenPendingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.as_mut().get_mut();
            this.polls += 1;
            if this.writes == 0 {
                this.writes = 1;
                if let Some(progress) = this.progress.take() {
                    let _ = progress.send(());
                }
                return Poll::Ready(Ok(bytes.len().min(1)));
            }
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn frame() -> Vec<u8> {
        encode(
            &FrameHeader {
                byte0: 0,
                byte3: 0,
                byte4: 0,
                type_word: 0x0400,
                sequence: 1,
                opaque: 0,
            },
            &[],
        )
        .expect("fixed empty frame is valid")
    }

    #[test]
    fn one_read_exceeding_frame_budget_publishes_no_frames() {
        let mut assembler = FrameStream::new(64).expect("valid cap");
        let mut queue = VecDeque::new();
        let mut received_frames = 0;
        let first = frame();
        let second = frame();
        let mut chunk = first;
        chunk.extend(second);

        let result =
            queue_received_frames(&mut assembler, &mut queue, &mut received_frames, 1, &chunk);

        assert_eq!(result, Err(TransportError::ReceiveFramesLimit));
        assert!(queue.is_empty());
        assert_eq!(received_frames, 0);
    }

    #[test]
    fn overall_deadline_wins_ties_and_unrepresentable_operation_deadlines() {
        let now = Instant::now();
        let overall = now + Duration::from_secs(1);
        assert_eq!(
            deadline_for_operation(now, Duration::from_secs(1), TransportStage::Write, overall,),
            (overall, TransportStage::Overall)
        );
        assert_eq!(
            deadline_for_operation(now, Duration::MAX, TransportStage::Read, overall,),
            (overall, TransportStage::Overall)
        );
    }

    #[tokio::test]
    async fn connect_operation_timeout_uses_connect_stage() {
        let result = run_io(
            std::future::pending::<io::Result<()>>(),
            Duration::from_millis(20),
            TransportStage::Connect,
            Instant::now() + Duration::from_secs(1),
        )
        .await;

        assert_eq!(
            result,
            Err(TransportError::Timeout {
                stage: TransportStage::Connect
            })
        );
    }

    #[test]
    fn one_read_with_a_later_malformed_frame_publishes_nothing() {
        let mut assembler = FrameStream::new(64).expect("valid cap");
        let mut queue = VecDeque::new();
        let mut received_frames = 0;
        let first = frame();
        let mut malformed = frame();
        let last = malformed.len() - 1;
        malformed[last] = 0;
        let mut chunk = first;
        chunk.extend(malformed);

        let result =
            queue_received_frames(&mut assembler, &mut queue, &mut received_frames, 2, &chunk);

        assert!(matches!(
            result,
            Err(TransportError::Stream(StreamError::Frame(
                FrameError::MissingTerminator { .. }
            )))
        ));
        assert!(queue.is_empty());
        assert_eq!(received_frames, 0);
    }

    #[tokio::test]
    async fn write_deadline_covers_the_entire_write_all() {
        let mut writer = PendingWriter;
        let overall = Instant::now() + Duration::from_secs(1);
        let result =
            write_all_with_deadline(&mut writer, &[1, 2, 3], Duration::from_millis(20), overall)
                .await;

        assert_eq!(
            result,
            Err(TransportError::Timeout {
                stage: TransportStage::Write
            })
        );
    }

    #[tokio::test]
    async fn whole_write_deadline_expires_despite_repeated_partial_progress() {
        let bytes = [0x5a; 8];
        let mut writer = DelayedProgressWriter {
            writes: 0,
            delay: Duration::from_millis(80),
            timer: None,
        };
        let result = write_all_with_deadline(
            &mut writer,
            &bytes,
            Duration::from_millis(350),
            Instant::now() + Duration::from_secs(2),
        )
        .await;

        assert_eq!(
            result,
            Err(TransportError::Timeout {
                stage: TransportStage::Write
            })
        );
        assert!(writer.writes >= 3, "writer made repeated partial progress");
        assert!(
            writer.writes < bytes.len(),
            "deadline stopped the full write"
        );
    }

    #[tokio::test]
    async fn overall_deadline_wins_when_it_expires_before_write_deadline() {
        let mut writer = PendingWriter;
        let overall = Instant::now() + Duration::from_millis(20);
        let result =
            write_all_with_deadline(&mut writer, &[1, 2, 3], Duration::from_secs(1), overall).await;

        assert_eq!(
            result,
            Err(TransportError::Timeout {
                stage: TransportStage::Overall
            })
        );
    }

    #[tokio::test]
    async fn partial_write_failure_exposes_only_io_kind() {
        let mut writer = PartialThenError {
            wrote_prefix: false,
        };
        let result = write_all_with_deadline(
            &mut writer,
            b"private frame bytes",
            Duration::from_secs(1),
            Instant::now() + Duration::from_secs(2),
        )
        .await;

        assert_eq!(
            result,
            Err(TransportError::Io {
                stage: TransportStage::Write,
                kind: io::ErrorKind::Other,
            })
        );
        assert!(
            !result
                .expect_err("writer fails after partial progress")
                .to_string()
                .contains("private")
        );
    }

    #[tokio::test]
    async fn cancelling_partially_progressed_send_is_terminal() {
        let listener = tokio::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind task-owned ephemeral loopback listener");
        let address = listener.local_addr().expect("read ephemeral address");
        let accept = tokio::spawn(async move { listener.accept().await });
        let config = TransportConfig {
            max_frame_total: 64,
            max_received_bytes: 128,
            max_sent_bytes: 128,
            max_received_frames: 2,
            max_sent_frames: 2,
            connect_timeout: Duration::from_secs(1),
            read_timeout: Duration::from_secs(1),
            write_timeout: Duration::from_secs(5),
            overall_timeout: Duration::from_secs(6),
        };
        let mut client = FramedTcp::connect(address, config)
            .await
            .expect("connect to local listener");
        let (mut peer, _) = accept
            .await
            .expect("accept task joins")
            .expect("accept client");
        client
            .start_operation()
            .expect("send begins in-flight before its first await");

        let bytes = frame();
        let (progress_tx, progress_rx) = oneshot::channel();
        let mut writer = ProgressThenPendingWriter {
            progress: Some(progress_tx),
            writes: 0,
            polls: 0,
        };
        {
            let write = write_all_with_deadline(
                &mut writer,
                &bytes,
                Duration::from_secs(5),
                client.overall_deadline,
            );
            tokio::pin!(write);
            tokio::select! {
                result = &mut write => panic!("controlled write unexpectedly completed: {result:?}"),
                result = progress_rx => result.expect("observe one byte of write progress"),
            }
        }

        assert_eq!(writer.writes, 1);
        assert!(writer.polls >= 2);
        tokio::task::yield_now().await;
        assert_eq!(
            writer.writes, 1,
            "cancelled helper has no hidden continuation"
        );
        assert_eq!(client.send_frame(&bytes).await, Err(TransportError::Closed));
        let mut byte = [0_u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut byte))
                .await
                .expect("peer EOF is bounded")
                .expect("read peer EOF"),
            0
        );
    }

    #[tokio::test]
    async fn a_split_connection_reads_while_it_writes() {
        let listener = tokio::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind task-owned ephemeral loopback listener");
        let address = listener.local_addr().expect("read ephemeral address");
        let accept = tokio::spawn(async move { listener.accept().await });
        let config = TransportConfig {
            max_frame_total: 64,
            max_received_bytes: 128,
            max_sent_bytes: 128,
            max_received_frames: 2,
            max_sent_frames: 2,
            connect_timeout: Duration::from_secs(1),
            read_timeout: Duration::from_secs(2),
            write_timeout: Duration::from_secs(2),
            overall_timeout: Duration::from_secs(6),
        };
        let client = FramedTcp::connect(address, config)
            .await
            .expect("connect to local listener");
        let (mut peer, _) = accept
            .await
            .expect("accept task joins")
            .expect("accept client");

        // The peer echoes the first frame it reads.
        let echo = tokio::spawn(async move {
            let mut assembler = FrameStream::new(64).expect("valid assembler");
            let mut scratch = [0_u8; 256];
            let read = peer.read(&mut scratch).await.expect("peer read");
            let frames = assembler
                .push(&scratch[..read])
                .expect("assemble the echoed frame");
            let frame = frames.first().expect("one complete frame").clone();
            peer.write_all(&frame).await.expect("peer write");
        });

        let (mut reader, mut writer) = client.split().expect("split the connection");
        // The reader waits for the echo while the writer writes: the two
        // halves must not block each other.
        let outbound = frame();
        let (send, receive) = tokio::join!(writer.send_frame(&outbound), reader.recv_frame());
        send.expect("write the frame");
        assert_eq!(
            receive.expect("read the echo").expect("a frame arrived"),
            frame(),
            "the peer echoed the frame"
        );
        echo.await.expect("echo task joins");
        assert!(!reader.is_closed(), "the reader is still usable");
        assert!(!writer.is_closed(), "the writer is still usable");
    }

    #[tokio::test]
    async fn each_successful_read_restarts_the_idle_deadline() {
        let (mut writer, mut reader) = duplex(8);
        let peer = tokio::spawn(async move {
            for byte in [1_u8, 2, 3] {
                writer.write_all(&[byte]).await.expect("write delayed byte");
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        });
        let overall = Instant::now() + Duration::from_secs(2);
        let mut actual = [0_u8; 3];
        for byte in &mut actual {
            let mut one = [0_u8; 1];
            let count =
                read_with_deadline(&mut reader, &mut one, Duration::from_millis(120), overall)
                    .await
                    .expect("each read completes inside its idle deadline");
            assert_eq!(count, 1);
            *byte = one[0];
        }
        assert_eq!(actual, [1, 2, 3]);
        peer.await.expect("delayed writer joins");
    }

    #[tokio::test]
    async fn overall_deadline_is_checked_before_a_queued_frame_is_returned() {
        let listener = tokio::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind task-owned ephemeral loopback listener");
        let address = listener.local_addr().expect("read ephemeral address");
        let accept = tokio::spawn(async move { listener.accept().await });
        let config = TransportConfig {
            max_frame_total: 64,
            max_received_bytes: 128,
            max_sent_bytes: 128,
            max_received_frames: 2,
            max_sent_frames: 2,
            connect_timeout: Duration::from_secs(1),
            read_timeout: Duration::from_secs(1),
            write_timeout: Duration::from_secs(1),
            overall_timeout: Duration::from_secs(2),
        };
        let mut client = FramedTcp::connect(address, config)
            .await
            .expect("connect to local listener");
        let (peer, _) = accept
            .await
            .expect("accept task joins")
            .expect("accept client");
        client.queued_frames.push_back(frame());
        client.overall_deadline = Instant::now() - Duration::from_millis(1);

        assert_eq!(
            client.recv_frame().await,
            Err(TransportError::Timeout {
                stage: TransportStage::Overall
            })
        );
        assert_eq!(client.recv_frame().await, Err(TransportError::Closed));
        drop(peer);
    }
}
