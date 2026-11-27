# Legacy encrypted 0x0400 receive composition

Offline composition of the exact P27 frame, the P28 unprotect layers and the
strict P31 status-0 parser. The caller supplies a complete frame, an explicit
caller flag, an explicit API-side selector state and an optional caller key.

It is not a real RTX connector, does not decrypt arbitrary traffic and does not
produce an authentication or session result. A structurally successful
unprotect is not authenticity, and a complete status-0 parse is not login
acceptance.

For known-plaintext status 1, use the separate
[exact host/two-port parser](./legacy-prelogin-status1.md) after `decrypt_0400`.
`receive_prelogin_status0` remains status-0 only and rejects status 1; no
automatic router or TCP default is introduced.

The selector-2 `0x0412` request material is a separate offline builder; see
[legacy login selector 2](./legacy-login-selector2.md). This receive
composition does not dispatch selector 2 or add a handshake.

## Evidence basis

The contract follows the retained CAPI/NetClient receive behaviour. The
observed `FUN_1001b290` selection uses only the command word
and the explicit caller flag; header bytes `+0`, `+3`, `+4`, `+0x10`, the
embedded key-prefix bytes and the called network direction are not mode
selectors.

| Command | Caller flag | Mode | Key | Cipher |
|---|---|---|---|---|
| `0x0400` | non-zero | 1 | first 16 body bytes | body `17..` |
| `0x0400` | zero | 2 | explicit caller `A+0x14` key | whole body |
| other | any | not implemented | — | — |

The flag's business meaning remains unknown. The retained `A+0x14` key slot is
filled locally at construction/reset by a `time(NULL)`-seeded CRT `rand`
sequence;
this is not a server challenge, cryptographic RNG or universal epoch rule. This
API still requires the caller to supply the mode-2 key explicitly.

## Frame and context

The full frame is decoded by the P27 decoder with `max_total = 0x1000`, derived
from the observed effective-body guard (`0xff2` after `total - 14`). This is not
a claim that every receiver uses that limit. Frame length, terminal and trailing
checks are the P27 `FrameError` checks.

`Receive0400Context` requires:

- `caller_flag: i32` — non-zero selects mode 1, zero selects mode 2; any bit
  pattern is honoured and it is not a header byte;
- `selector_state: u8` — used only by the combined P31 parse;
- `caller_key_a14: Option<&Key16>` — required by mode 2, ignored by mode 1;
- `max_plaintext_len: usize` — explicit output limit in `0..=0x1200`.

The command is checked before any decryption. A non-`0x0400` command returns
`UnsupportedCommand`; no key is consulted. An empty effective body returns
`EmptyNoPlaintext` before mode or key handling. The original consumer's early
success return did not decrypt anything and is not represented as empty
plaintext.

## Mode 1

- The body must contain the 16-byte embedded key, one declared length byte and
  the ciphertext.
- Body lengths `1..16` return `ShortEmbeddedEnvelope`; the original 32-bit
  length underflow is not reproduced.
- The actual ciphertext is `body[17..]`. The declared length byte is
  informational and is not trusted for sizing.
- The in-frame key is used; a supplied caller key is ignored and there is no
  fallback.
- The outgoing level-1 `L + 17 <= 255` cap is **not** applied to the incoming
  body. A raw-protected cipher longer than 255 bytes can therefore open here,
  even though the outgoing builder correctly rejects it.

## Mode 2

- The whole body is ciphertext; it is not reduced by another 14 bytes.
- The explicit caller key is required. Missing key returns `MissingCallerKey`.
- There is no embedded-key guess, fallback or retry.

Both modes enforce the effective body cap `0xff2` and the P28 structural rules:
minimum ciphertext, 8-byte alignment, seven zero trailer bytes and the caller
output limit. The output limit above `0x1200` is rejected before allocation.

## Typed local callback events

`Receive0400CallbackEvent` is an additive adapter over the raw flag:

| Event | `u32` | Caller flag | Mode |
|---|---:|---:|---|
| `PacketArrival` | 3 | 0 | 2, explicit caller key |
| `QueueDelivery` | 5 | 1 | 1, in-frame key |

`TryFrom<u32>` accepts only 3 and 5. Every other value returns
`UnsupportedReceive0400CallbackEvent { event }`, retaining the raw value;
`Display` names only that number. These are local callback identifiers, never
wire values or server commands. Other callback events remain valid in the old
dispatcher but are unsupported by this strict adapter.

`Receive0400Context::from_callback_event` copies `selector_state`,
`caller_key_a14` and `max_plaintext_len` exactly and maps only the flag. It does
not validate the key or limit; `decrypt_0400` keeps the existing error
precedence. The raw `caller_flag` fields and the literal-1 caller `0x1001a919`
remain supported.

The engine `+0x8c` list
-> node vtable slot 0 `0x10018270` -> handler `+0xc` `0x1000c430`; event 3 is
emitted at `0x100026a4`/`0x100026a8` on the `OnPackCome` path, event 5 at
`0x10002c14`/`0x10002c1a` from the queue drain. The handler computes
`EBX = (event == 5)` at `0x1000c50f`..`0x1000c516`. Corrected jump table: event 0
alone calls `FUN_1000c620`; events 1/2/4/6 return; 3/5 receive; 7 formats.

Callback eligibility has a separate 16-byte node-key comparison at
`0x10018275`..`0x1001828a`; its semantics and the callback-list owner are not
modeled. Event 5's queue origin is not proven received versus locally queued.
The `A+0x14` nonzero producer is now located: `FUN_1001b000` zeroes the key
range and then unconditionally calls `FUN_1001b250`, which writes eight CRT
`rand` low words seeded by `time(NULL)` (P42). The zero fill is not a default
key; actual key values, cross-path epoch and server acceptance remain unproven. Callback packet references are borrowed
for synchronous invocation; no DLL addref or transport ownership is claimed.

## Queued local request versus response

The object delivered to event 5 is a local queued copy of the submitted builder
packet, not a fresh wire response. The auth builders protect before submit
(`0x1000d4e7` -> `0x1000d4f0` for `0x0400`, `0x1000ddcd` -> `0x1000dddf` for
`0x0412`); the queue copies the `0x1314`-byte packet object (not a wire frame
length) and stores the copy at `node+0x1c`. The observed `+0xa0` subobject slots
are AddRef'd, but deep cloning of every pointee and erase release are not
proven. Event 5 reuses the same decrypt/dispatch path.

The queue node key begins at `node+0x0c`; only its first `u16` is proven for
ordering and the full key length is unknown. `node+0x10` begins the inline value
(`+0x18` one-byte flag, `+0x1c` packet pointer), and `node+0x12`/`+0x14`/`+0x16`
are observed 16-bit counters, not commands or keys. The 16-byte value copy at
`0x10003267`..`0x1000327a` includes the packet pointer.

Event 5 occurs on the straight drain (`0x1000396b`/`0x100039a1`) and on the
primary/secondary timeout paths (`0x100030d4`/`0x1000316b`). The retry branch
(`0x10003396`) writes `0xa` to counter `node+0x12` and calls no event 5; it does
not modify packet header `packet+0xa`. Erase does not prove packet release:
only the emitter release after the callback (`0x10002c2b`) is established, so a
callback must not retain the pointer.

A queued request can therefore decrypt successfully under `QueueDelivery` while
the strict status-0 parser rejects it. Its first request-body byte is the type tag `1` or `2`,
producing `UnsupportedStatus`; this is not a remote response, server acceptance
or authentication evidence. The queue direction (normal versus teardown) and
the business names of the counters remain unknown.

## Lower and combined layers

`decrypt_0400` returns an owned plaintext plus the effective mode and an
unmodified header. `receive_prelogin_status0` then calls the strict P31 parser
with the explicit selector state and returns the parsed status-0 data.

A structurally valid 16-byte cipher that decrypts to empty plaintext is a valid
lower-layer result but the combined parser rejects it because the status byte is
missing. This is distinct from the original empty-effective-body early return,
which never decrypted.

No input frame or header is mutated. The returned plaintext is owned by the
caller.

## Rejected cases

- Empty body, body `1..16` in mode 1, mode-1 body 17 with empty cipher.
- Body over `0xff2` and frame total over `0x1000`.
- Forged total length, truncated/extra bytes and a bad terminal.
- Commands `0x0401`, `0x0412`, `0xc00` and any other non-`0x0400` command.
- Mode-2 missing key and a chosen wrong-key negative.
- Cross-mode selection without fallback.
- Output limits above `0x1200`, and caller limits below the actual plaintext.

The protection trailer is a structural check, not authentication. Mode 1 is
self-keyed: an attacker-chosen key and ciphertext can be structurally valid.
Mode 2 uses caller-supplied key material. The retained A+`0x14` slot's initial
source is the local time-seeded PRNG described above, but this API does not
derive, generate or default that key, and no server acceptance is implied.

## Scalar consumers

The P31 status-0 integers remain raw. The `+0x2c0` consumer at `0x100463d0`
loads the value into a local and passes the local's address to an unmapped
interface slot; the `0x10046e7b`/`0x10046e8c` site copies the value, not an
address, to `+0x298`. The `+0x27c` field is written as `second_u32 - time()` but
no reader was found; `+0x278` is a distinct field. No clock, challenge or
scalar-to-`0x0412` field API is implemented.

## Reference model

`tools/reference.py` extends the independent protection model with strict
synthetic receiver vectors. The fixtures cover both modes with the same header
and different flags, AB status-0 plaintext, a large mode-1 inbound cipher beyond
the outgoing cap, large mode-2/mode-1 lower results and empty plaintext.
All vectors are synthetic; no capture, KAT or server-compatibility claim exists.

## Unknowns

- Business role of the caller flag, `+0x2c0`, `+0x27c` and the retained
  A+`0x14` key material across reconnects/retries/concurrent paths.
- The callback-list owner, the event-5 queue/network origin and the node-key
  eligibility semantics; the A+`0x14` initial producer is located, while actual
  key values, secure policy and server acceptance remain unproven.
- The interface slot and downstream target that consume `+0x2c0`.
- Whether a real server emits these statuses or selectors.
- Any transport, session or authentication predicate; the real provider remains
  unavailable and fail-closed.
