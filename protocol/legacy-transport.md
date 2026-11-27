# Legacy framed TCP transport

`modern-rtx-legacy-transport` provides a single-owner asynchronous TCP client for complete legacy wire frames. It composes the existing strict `frame::decode` and `FrameStream` APIs; it does not interpret commands or bodies, authenticate, create a session, retry, or claim peer acceptance or delivery. No server, provider, or session code currently calls this library.

## Explicit connection and limits

The only connection entry point is:

```rust
FramedTcp::connect(address: SocketAddr, config: TransportConfig).await
```

The caller supplies a concrete `SocketAddr`; there is no DNS lookup, default endpoint, raw-stream constructor, clone, split, or socket extraction API. `TransportConfig` has no default and requires explicit values for:

- `max_frame_total`, from 14 through the codec cap of 8192 bytes;
- cumulative `max_received_bytes` and `max_sent_bytes`;
- cumulative `max_received_frames` and `max_sent_frames`;
- nonzero `connect_timeout`, `read_timeout`, `write_timeout`, and `overall_timeout`, each representable as a monotonic deadline.

All byte and frame budgets must be nonzero and are connection-lifetime totals; none replenishes. Received bytes include partial frames. Received-frame accounting includes frames already returned and complete frames waiting in the internal queue. The read buffer is fixed at 4096 bytes and each read is additionally capped by the remaining byte budget. If that budget is exhausted before a complete frame is available, receive fails without another read or an EOF probe. A read that assembles more frames than the remaining frame budget fails atomically and publishes none of that read's frames.

The overall deadline begins before connect and is never refreshed. Connect is bounded by the earlier of its operation deadline and the overall deadline. Each read has a fresh idle deadline, reset after each successful read; one `write_all` of a complete frame has a single write deadline. The earlier deadline wins, with the overall stage winning ties. A queued frame is still subject to the overall deadline.

## Frame operations and lifecycle

- `recv_frame` returns the exact owned bytes for one complete validated frame. It accepts fragmentation and multiple frames in one read without relying on TCP write boundaries.
- A clean EOF finishes the assembler and returns `None`, closing the entire connection; half-close is not supported. EOF with partial frame bytes is a typed stream error.
- `send_frame` strictly validates one entire frame against the configured cap, rejecting malformed or trailing bytes before writing. It applies cumulative budgets before a single `write_all`; partial write failure is terminal and is never retried.
- Any I/O, format, budget, or timeout error is terminal. A cancelled connect drops its in-progress future. A cancelled send or receive leaves that connection unusable; its next operation returns `Closed`. Dropping `FramedTcp` drops the socket. There are no background reader/writer tasks or hidden retries.
- Errors expose only a stage, an `io::ErrorKind`, typed codec errors, or a budget category. They do not include the address, wire payload, credentials, or keys.

Successful local writes establish only that the local TCP write completed. Successful reads establish only that bytes formed a strict frame. Neither means authentication, acknowledgement, remote acceptance, message delivery, or interoperability.

## Example

```rust,no_run
use std::{net::SocketAddr, time::Duration};
use modern_rtx_legacy_transport::{FramedTcp, TransportConfig};

async fn connect(address: SocketAddr) -> Result<FramedTcp, Box<dyn std::error::Error>> {
    let transport = FramedTcp::connect(
        address,
        TransportConfig {
            max_frame_total: 4096,
            max_received_bytes: 64 * 1024,
            max_sent_bytes: 64 * 1024,
            max_received_frames: 16,
            max_sent_frames: 16,
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(2),
            overall_timeout: Duration::from_secs(60),
        },
    )
    .await?;
    Ok(transport)
}
```

This is an API illustration, not a default profile or a legacy server endpoint. The crate is currently exercised only by tests using task-owned `127.0.0.1:0` sockets and synthetic frames. Those tests make no external DNS or network requests, use no credentials, and do not bind the retained demo ports.
