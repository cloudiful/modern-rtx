//! Strict endpoint fields from an explicit caller-known-plaintext `0x0400` status-1 body.
//!
//! No decryption, endpoint selection, address conversion, I/O or authentication is performed.

use core::fmt;

/// Stage being read from the status-1 body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreloginStatus1Stage {
    /// Status byte at offset zero.
    Status,
    /// Big-endian host at offsets 1 through 4.
    Host,
    /// Big-endian TCP-path port at offsets 5 through 6.
    TcpPort,
    /// Big-endian UDP-path port at offsets 7 through 8.
    UdpPort,
}

impl fmt::Display for PreloginStatus1Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Status => "status",
            Self::Host => "host",
            Self::TcpPort => "TCP port",
            Self::UdpPort => "UDP port",
        })
    }
}

/// Structural failure while parsing a status-1 body; no field values are logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreloginStatus1Error {
    /// A required field is incomplete.
    Truncated {
        /// Field being read.
        stage: PreloginStatus1Stage,
        /// Required body length.
        need: usize,
        /// Supplied body length.
        have: usize,
    },
    /// The present status byte is not one.
    UnsupportedStatus(u8),
    /// Bytes remain after the nine-byte layout.
    TrailingBytes {
        /// Exact expected body length.
        consumed: usize,
        /// Supplied body length.
        len: usize,
    },
}

impl fmt::Display for PreloginStatus1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { stage, need, have } => {
                write!(f, "truncated {stage}: need {need} bytes, have {have}")
            }
            Self::UnsupportedStatus(status) => {
                write!(f, "unsupported prelogin status {status:#04x}")
            }
            Self::TrailingBytes { consumed, len } => {
                write!(f, "trailing bytes: consumed {consumed} of {len}")
            }
        }
    }
}

impl std::error::Error for PreloginStatus1Error {}

/// Completely present status-1 session endpoint fields, without a route decision.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PreloginStatus1 {
    /// Raw big-endian host value; no `IpAddr` or storage-order policy is applied.
    pub host: u32,
    /// Raw TCP-path port, including zero if explicitly present.
    pub tcp_port: u16,
    /// Raw UDP-path port, including zero if explicitly present.
    pub udp_port: u16,
}

/// Parses exactly `[01] || BE32(host) || BE16(tcp_port) || BE16(udp_port)`.
///
/// Input must already be known plaintext from command `0x0400`. Unlike the old
/// consumer's zero-filled locals, absent fields are errors, not zero defaults.
/// Present zero/maximal values are preserved without endpoint validation. The
/// caller chooses a port explicitly; this function creates no session or I/O.
pub fn parse_prelogin_status1_exact(body: &[u8]) -> Result<PreloginStatus1, PreloginStatus1Error> {
    for (stage, need) in [
        (PreloginStatus1Stage::Status, 1),
        (PreloginStatus1Stage::Host, 5),
        (PreloginStatus1Stage::TcpPort, 7),
        (PreloginStatus1Stage::UdpPort, 9),
    ] {
        if body.len() < need {
            return Err(PreloginStatus1Error::Truncated {
                stage,
                need,
                have: body.len(),
            });
        }
        if stage == PreloginStatus1Stage::Status && body[0] != 1 {
            return Err(PreloginStatus1Error::UnsupportedStatus(body[0]));
        }
    }
    if body.len() != 9 {
        return Err(PreloginStatus1Error::TrailingBytes {
            consumed: 9,
            len: body.len(),
        });
    }
    Ok(PreloginStatus1 {
        host: u32::from_be_bytes([body[1], body[2], body[3], body[4]]),
        tcp_port: u16::from_be_bytes([body[5], body[6]]),
        udp_port: u16::from_be_bytes([body[7], body[8]]),
    })
}
