# Legacy prelogin / primary LOGIN exchange

`modern-rtx-legacy-transport::exchange` provides two explicit single-step
compositions over the existing [`FramedTcp`](./legacy-transport.md) client and
the existing offline codecs. Each step consumes one connection, sends one
caller-encoded request frame, receives exactly the next response frame, and
returns the same connection with an untrusted structural candidate. No server,
provider, session, authentication, or interoperability caller exists yet; tests
are the only callers.

## Caller responsibility

The caller first encodes the request with an existing offline builder and
supplies the matching receive parameters. The exchange layer never collects
credentials, converts character encodings, generates sequences, derives keys,
activates key slots, follows redirects, retries, or compares sequence and
opaque header values. The response header is preserved as observed; a different
sequence or opaque value from the request is still only a candidate, never a
correlation proof.

- `exchange_prelogin(connection, request_frame, context)` requires request
  command `0x0400`. The borrowed [`Receive0400Context`](../crates/modern-rtx-legacy-protocol/src/receive0400.rs)
  selects mode 1 with a nonzero flag or mode 2 with a zero flag plus an
  explicit caller key. The output limit and the mode-2 key requirement are
  checked before any byte is sent.
- `exchange_primary_login(connection, request_frame, key, max_plaintext_len)`
  requires request command `0x0412`. The borrowed sixteen-byte key is used only
  for this response decrypt and is never copied into the transport.

Request bytes and borrowed keys or contexts are never mutated. A malformed
request, a wrong request command, an invalid output limit, or a missing mode-2
caller key fails before sending; the owned connection is then dropped and the
peer observes EOF.

## Response handling

Only the next complete frame is taken. Clean EOF is `PeerEof`. A partial EOF,
bad terminator, oversized declaration, exhausted byte or frame budget, or idle
and overall deadline surfaces as the wrapped transport error. A wrong response
command surfaces as the existing typed `UnsupportedCommand` from the
corresponding codec, without skipping to a later frame.

- Prelogin decrypt uses `decrypt_0400` with its independent 4096-byte response
  cap. Empty plaintext is `EmptyPreloginPlaintext`. A first byte of `0x00`
  parses with `parse_prelogin_status0_exact` and the caller selector state,
  `0x01` parses with `parse_prelogin_status1_exact`, and any other first byte
  is `PreloginStatus { observed }`. Status 0 is not login success and status 1
  selects no route or address.
- Primary LOGIN decrypt uses `decrypt_0412_zero_prefixed` and then requires
  exactly twenty plaintext bytes through `parse_primary_0412_material`. Empty
  wire bodies, nonzero prefixes, and zero-length decrypted values remain
  distinct typed failures. The returned material keeps the codec neutral names
  and is not an authenticated or activated key.

Any transport, decrypt, or parse failure drops the owned connection; it cannot
be returned or reused. Cancelling the outer exchange future drops the same
owned connection, so the peer observes EOF with no hidden continuation. A
successful step returns the same `FramedTcp` without refreshing its cumulative
budgets or overall deadline, and without draining frames the transport may
already have buffered.

## Example

```rust,no_run
use modern_rtx_legacy_protocol::{Key16, Receive0400Context, receive0400::MAX_0400_PLAINTEXT};
use modern_rtx_legacy_transport::{FramedTcp, exchange::exchange_prelogin};

async fn prelogin(
    connection: FramedTcp,
    request_frame: &[u8],
    key: &Key16,
) -> Result<FramedTcp, Box<dyn std::error::Error>> {
    let context = Receive0400Context {
        caller_flag: 0,
        selector_state: 0,
        caller_key_a14: Some(key),
        max_plaintext_len: MAX_0400_PLAINTEXT,
    };
    let output = exchange_prelogin(connection, request_frame, &context).await?;
    let _candidate = output.candidate;
    Ok(output.connection)
}
```

Request encoding, sequence selection, charset handling, association, and any
authentication meaning remain caller-side unknowns. A successful candidate
proves only that one structural decrypt and parse passed over loopback test
bytes; it is not server acceptance, credential verification, session state, or
delivery.
