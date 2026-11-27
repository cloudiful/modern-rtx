//! Wire framing for the info-server ports (8010, 8015, 8003).
//!
//! `REPORT.md` §1 (`0x1000a9a0`) and §5 give the exact frame:
//!
//! ```text
//! 02 | BE16(14 + body.len()) | 01 01 | BE16(command) | 00 00 00 00 00 00 | body | 03
//! ```
//!
//! The length field counts the whole frame, including the leading `0x02` and
//! the trailing `0x03`; the body may contain any bytes, including `0x03`, and
//! is never inspected. Header bytes 3 and 4 hold the observed constants
//! `0x01 0x01`; the decoder steps over them without validating them, because
//! the report does not show them varying and this crate does not assume they
//! are the only accepted values. This is a byte codec only: no transport, no
//! resynchronization and no decryption.
//!
//! [`FrameDecoder`] is incremental because TCP splits and coalesces frames
//! arbitrarily. It buffers at most one incomplete frame, reports "need more
//! data" as [`Option::None`], and latches the first structural error until
//! [`FrameDecoder::reset`] is called.

use core::fmt;

/// First wire byte of every frame.
pub const START: u8 = 0x02;

/// Trailing wire byte of every frame.
pub const TERMINATOR: u8 = 0x03;

/// Length of the fixed header, excluding body and terminator.
pub const HEADER_LEN: usize = 13;

/// Total wire length of an empty frame: `14 + body.len()`.
pub const LENGTH_BASE: u16 = 0x0e;

/// Largest body whose frame still fits the 16-bit length field.
pub const MAX_BODY_LEN: usize = u16::MAX as usize - LENGTH_BASE as usize;

/// A decoded request or reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Big-endian command word from header bytes `5..7`.
    pub command: u16,
    /// Body bytes, copied verbatim.
    pub body: Vec<u8>,
}

/// Rejection reasons for encoding or decoding one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// A decoder limit below [`LENGTH_BASE`] was requested.
    InvalidLimit {
        /// The rejected limit.
        max_total: u16,
    },
    /// The first byte is not [`START`].
    StartByte {
        /// The byte observed at offset zero.
        observed: u8,
    },
    /// The declared total length is below [`LENGTH_BASE`].
    InvalidTotal {
        /// The rejected total.
        total: u16,
    },
    /// The declared total length exceeds the decoder limit.
    OverLimit {
        /// The rejected total.
        total: usize,
        /// The limit in force.
        max: usize,
    },
    /// The byte at `total - 1` is not [`TERMINATOR`].
    MissingTerminator {
        /// Index of the expected terminator.
        index: usize,
        /// The byte observed there.
        observed: u8,
    },
    /// The body is too long for the 16-bit length field.
    BodyTooLong {
        /// Supplied body length.
        len: usize,
        /// Largest accepted body length.
        max: usize,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit { max_total } => {
                write!(
                    f,
                    "invalid decoder limit {max_total}, need at least {LENGTH_BASE}"
                )
            }
            Self::StartByte { observed } => {
                write!(f, "start byte {observed:#04x}, expected {START:#04x}")
            }
            Self::InvalidTotal { total } => {
                write!(f, "invalid total {total}, need at least {LENGTH_BASE}")
            }
            Self::OverLimit { total, max } => {
                write!(f, "total {total} exceeds limit {max}")
            }
            Self::MissingTerminator { index, observed } => {
                write!(
                    f,
                    "terminator at {index} is {observed:#04x}, expected {TERMINATOR:#04x}"
                )
            }
            Self::BodyTooLong { len, max } => {
                write!(f, "body length {len} exceeds {max}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// Encodes one complete frame from a command and an opaque body.
///
/// The length field is derived from the body, so it can never disagree with the
/// bytes written. A body longer than [`MAX_BODY_LEN`] is a typed error rather
/// than a truncation.
pub fn encode(command: u16, body: &[u8]) -> Result<Vec<u8>, FrameError> {
    if body.len() > MAX_BODY_LEN {
        return Err(FrameError::BodyTooLong {
            len: body.len(),
            max: MAX_BODY_LEN,
        });
    }
    let total = LENGTH_BASE as usize + body.len();
    let total_field = total as u16;

    let mut bytes = Vec::with_capacity(total);
    bytes.push(START);
    bytes.extend_from_slice(&total_field.to_be_bytes());
    bytes.extend_from_slice(&[0x01, 0x01]);
    bytes.extend_from_slice(&command.to_be_bytes());
    bytes.extend_from_slice(&[0_u8; 6]);
    bytes.extend_from_slice(body);
    bytes.push(TERMINATOR);
    Ok(bytes)
}

/// Incremental frame decoder for one connection's byte stream.
///
/// Feed arbitrary chunks with [`push`](Self::push) and drain complete frames
/// with [`next_frame`](Self::next_frame). A structural failure is latched and
/// returned by every later `next_frame` call until [`reset`](Self::reset);
/// bytes pushed while latched are ignored.
pub struct FrameDecoder {
    pending: Vec<u8>,
    max_total: u16,
    error: Option<FrameError>,
}

impl FrameDecoder {
    /// Creates a decoder accepting totals up to `max_total`.
    ///
    /// `max_total` must be at least [`LENGTH_BASE`]. There is no hidden default
    /// cap, so a caller modelling a bounded receiver supplies its own limit.
    pub fn new(max_total: u16) -> Result<Self, FrameError> {
        if max_total < LENGTH_BASE {
            return Err(FrameError::InvalidLimit { max_total });
        }
        Ok(Self {
            pending: Vec::new(),
            max_total,
            error: None,
        })
    }

    /// Appends bytes to the buffer.
    ///
    /// Pushes after a latched error are ignored; call [`reset`](Self::reset)
    /// first.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.error.is_none() {
            self.pending.extend_from_slice(bytes);
        }
    }

    /// Number of buffered bytes belonging to the current incomplete frame.
    pub fn buffered_len(&self) -> usize {
        self.pending.len()
    }

    /// Discards buffered bytes and any latched error.
    pub fn reset(&mut self) {
        self.pending.clear();
        self.error = None;
    }

    /// Returns the next complete frame, or `None` when more bytes are needed.
    ///
    /// A latched error is returned again on every call until `reset`; it never
    /// turns into `None` and never panics.
    pub fn next_frame(&mut self) -> Option<Result<Frame, FrameError>> {
        if let Some(error) = self.error {
            return Some(Err(error));
        }

        if self.pending.is_empty() {
            return None;
        }
        if self.pending[0] != START {
            return Some(Err(self.fail(FrameError::StartByte {
                observed: self.pending[0],
            })));
        }
        if self.pending.len() < 3 {
            return None;
        }

        let total = u16::from_be_bytes([self.pending[1], self.pending[2]]);
        if total < LENGTH_BASE {
            return Some(Err(self.fail(FrameError::InvalidTotal { total })));
        }
        if total > self.max_total {
            return Some(Err(self.fail(FrameError::OverLimit {
                total: total as usize,
                max: self.max_total as usize,
            })));
        }

        let total_len = total as usize;
        if self.pending.len() < total_len {
            return None;
        }

        let terminator_index = total_len - 1;
        if self.pending[terminator_index] != TERMINATOR {
            let observed = self.pending[terminator_index];
            return Some(Err(self.fail(FrameError::MissingTerminator {
                index: terminator_index,
                observed,
            })));
        }

        let command = u16::from_be_bytes([self.pending[5], self.pending[6]]);
        let body = self.pending[HEADER_LEN..terminator_index].to_vec();
        self.pending.drain(..total_len);
        Some(Ok(Frame { command, body }))
    }

    fn fail(&mut self, error: FrameError) -> FrameError {
        self.pending.clear();
        self.error = Some(error);
        error
    }
}
