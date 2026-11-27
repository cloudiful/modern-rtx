//! Bounded assembly of complete legacy wire frames from byte chunks.
//!
//! This is offline stream assembly, not a transport. The caller feeds arbitrary
//! fragmented or coalesced bytes; successfully assembled frames are returned as
//! owned exact wire bytes and can be passed directly to the existing complete
//! frame decoders and receive APIs.
//!
//! The stream buffers at most one incomplete frame and never resynchronizes.
//! Header totals below `LENGTH_BASE` or above the explicit `max_total`, a bad
//! complete frame, and a non-empty `finish` are terminal. A terminal stream is
//! poisoned: later calls return [`StreamError::Poisoned`]. A clean `finish`
//! marks the stream finished; later pushes return [`StreamError::Finished`].

use core::fmt;

use crate::frame::{FrameError, LENGTH_BASE, decode};

const TOTAL_FIELD_END: usize = 3;

/// Failure while constructing or feeding a [`FrameStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// The explicit frame limit or a decoded frame was structurally invalid.
    Frame(FrameError),
    /// `finish` found an incomplete frame.
    UnexpectedEof {
        /// Bytes still pending when `finish` was called.
        buffered: usize,
        /// Header-declared total when at least three header bytes were present.
        declared: Option<u16>,
    },
    /// A terminal failure occurred earlier.
    Poisoned,
    /// The stream was cleanly finished; no further push is accepted.
    Finished,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => write!(f, "frame: {error}"),
            Self::UnexpectedEof {
                buffered,
                declared: Some(declared),
            } => write!(
                f,
                "unexpected EOF: {buffered} buffered bytes, declared total {declared}"
            ),
            Self::UnexpectedEof {
                buffered,
                declared: None,
            } => write!(
                f,
                "unexpected EOF: {buffered} buffered bytes, no complete header"
            ),
            Self::Poisoned => f.write_str("stream is poisoned"),
            Self::Finished => f.write_str("stream is finished"),
        }
    }
}

impl std::error::Error for StreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            _ => None,
        }
    }
}

impl From<FrameError> for StreamError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

#[derive(Clone, Copy)]
enum State {
    Open,
    Finished,
    Poisoned,
}

/// A bounded assembler for complete legacy wire frames.
///
/// The container intentionally has no `Debug` implementation so pending bytes
/// are not exposed by incidental logging.
pub struct FrameStream {
    max_total: u16,
    pending: Vec<u8>,
    state: State,
}

impl FrameStream {
    /// Creates a stream with an explicit maximum complete-frame total.
    ///
    /// `max_total` must be at least [`LENGTH_BASE`] (14); there is no hidden
    /// default and no serializer cap is applied. Values up to `u16::MAX` are
    /// accepted.
    pub fn new(max_total: u16) -> Result<Self, StreamError> {
        if max_total < LENGTH_BASE {
            return Err(StreamError::Frame(FrameError::InvalidLimit { max_total }));
        }
        Ok(Self {
            max_total,
            pending: Vec::new(),
            state: State::Open,
        })
    }

    /// Number of bytes currently buffered for one incomplete frame.
    pub fn buffered_len(&self) -> usize {
        self.pending.len()
    }

    /// Feeds arbitrary bytes and returns complete validated wire frames in order.
    ///
    /// Only bytes needed for the current frame are copied. Complete frames are
    /// validated through the existing complete-frame decoder and returned as
    /// exact owned wire bytes. A trailing partial frame remains buffered.
    ///
    /// If this call encounters a terminal error after assembling some frames,
    /// the whole call returns `Err` and publishes none of those frames. Frames
    /// returned by earlier successful calls remain valid. An empty chunk on an
    /// open stream is accepted and publishes no frames.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, StreamError> {
        match self.state {
            State::Open => {}
            State::Finished => return Err(StreamError::Finished),
            State::Poisoned => return Err(StreamError::Poisoned),
        }

        let mut frames = Vec::new();
        let mut offset = 0;

        while offset < chunk.len() {
            if self.pending.len() < TOTAL_FIELD_END {
                let take = (TOTAL_FIELD_END - self.pending.len()).min(chunk.len() - offset);
                self.extend_pending(&chunk[offset..offset + take]);
                offset += take;

                if self.pending.len() < TOTAL_FIELD_END {
                    continue;
                }

                let total = self.header_total();
                if let Err(error) = self.validate_total(total) {
                    self.fail();
                    return Err(StreamError::Frame(error));
                }
                continue;
            }

            let total = self.header_total();
            let total_len = total as usize;
            let take = (total_len - self.pending.len()).min(chunk.len() - offset);
            self.extend_pending(&chunk[offset..offset + take]);
            offset += take;

            if self.pending.len() == total_len {
                let wire = self.pending[..total_len].to_vec();
                if let Err(error) = decode(&wire, self.max_total) {
                    self.fail();
                    return Err(StreamError::Frame(error));
                }
                self.pending.clear();
                frames.push(wire);
            }
        }

        Ok(frames)
    }

    /// Completes the stream, requiring an empty pending buffer.
    ///
    /// A clean finish is idempotent. A non-empty buffer returns
    /// [`StreamError::UnexpectedEof`] and poisons the stream.
    pub fn finish(&mut self) -> Result<(), StreamError> {
        match self.state {
            State::Finished => Ok(()),
            State::Poisoned => Err(StreamError::Poisoned),
            State::Open => {
                if self.pending.is_empty() {
                    self.state = State::Finished;
                    return Ok(());
                }

                let error = StreamError::UnexpectedEof {
                    buffered: self.pending.len(),
                    declared: self.declared_total(),
                };
                self.fail();
                Err(error)
            }
        }
    }

    fn extend_pending(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let needed = self.pending.len() + bytes.len();
        if needed > self.pending.capacity() {
            self.pending.reserve_exact(needed - self.pending.len());
        }
        self.pending.extend_from_slice(bytes);
    }

    fn header_total(&self) -> u16 {
        u16::from_be_bytes([self.pending[1], self.pending[2]])
    }

    fn declared_total(&self) -> Option<u16> {
        (self.pending.len() >= TOTAL_FIELD_END).then(|| self.header_total())
    }

    fn validate_total(&self, total: u16) -> Result<(), FrameError> {
        if total < LENGTH_BASE {
            return Err(FrameError::InvalidTotal { total });
        }
        if total > self.max_total {
            return Err(FrameError::OverLimit {
                total: total as usize,
                max_total: self.max_total as usize,
            });
        }
        Ok(())
    }

    fn fail(&mut self) {
        self.pending.clear();
        self.state = State::Poisoned;
    }
}
