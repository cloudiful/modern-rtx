# Legacy continuation request builders

Offline request and frame builders for the observed `0x080b`, `0x0800`,
`0x0801` and `0x0820` commands in `crates/modern-rtx-legacy-protocol`. The APIs
return bytes only; they do not send requests, maintain session state, parse
replies or determine whether a server accepted credentials.

## Evidence basis and shared frame

The bounded source chain and byte-order evidence come from the observed
builders; inline `0x080b` protection is confirmed, and the empty-request
builders and local attempt order are bounded. The address
transformation below follows the raw `ntohl` and little-endian store sequence.

All four requests use the existing 13-byte header and frame encoder:

| Wire field | Builder behavior |
|---|---|
| `+0` | Explicit caller `byte0` |
| `+1..+3` | Derived total length, big-endian |
| `+3`, `+4` | Fixed bytes `1`, `1` |
| `+5..+7` | Fixed command word, big-endian |
| `+7..+9` | Explicit caller sequence, big-endian |
| `+9..+13` | Explicit caller `client_dword_5ebc`, big-endian |
| `+13..total-1` | Body |
| `+total-1` | Exactly one `0x03` terminator from `encode` |

The legacy builders obtain their sequence from `0x10018b60`; the offline API
requires it from the caller and performs no sequence generation. The common
header field names do not assign business meaning to `byte0`, sequence or
`client_dword_5ebc`.

## Command `0x080b`

The observed `FUN_1000b2b0` builder writes the low byte of the `W+0x278` input
as its one-byte pre-protection value. Zero is rejected; every nonzero byte value
is preserved. Its business meaning is unknown. The builder protects that byte
inline: `0x1000b3ed` takes the client `A+0x34` key address, and
`0x1000b41e` calls IAT `0x1002100c`, resolved by public import metadata to
`Crypt.dll!oi_symmetry_encrypt2`. The resulting ciphertext is copied back into
the packet payload at `0x1000b446`/`0x1000b44d` before submission. The absence
of the `FUN_10018430` wrapper therefore does not mean the request is
unprotected. The operation corresponds to level 2: ciphertext only, without a
key echo. For one plaintext byte, entropy is exactly eight bytes, ciphertext is
16 bytes and the complete frame is 30 bytes.

```rust
build_continue_080b_body(mode: u8) -> Result<[u8; 1], ContinuationError>
build_continue_080b_frame(
    &Continuation080bParams,
    &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ContinuationError>
```

`Continuation080bParams` keeps `byte0`, sequence, `client_dword_5ebc` and mode
explicit. The frame builder uses the existing level-2 codec with explicit caller
key and entropy; no key is derived or read from client state.
`ContinuationError::ZeroMode` represents the observed zero guard, `Protect`
carries protection/entropy errors, and `Frame` carries errors from the shared
encoder. The API does not label `mode` as a login, authentication or presence
flag and has no unprotected-frame variant.

## Command `0x0800`

The observed `0x1000cfa0` builder writes ten value bytes before protection:

```text
reverse(host IPv4 octets) || reverse(local IPv4 octets) || BE16(port)
```

Each address argument is a canonical four-octet array. The reversal follows the
source operations: the builder calls WSOCK32 ordinal 14 (`ntohl`) on each
x86 little-endian DWORD and stores the result as a little-endian DWORD. For
example, host octets `c0 00 02 01` (`192.0.2.1`) become `01 02 00 c0`; local
octets `c6 33 64 02` (`198.51.100.2`) become `02 64 33 c6`. The port argument is
a host-order `u16`; WSOCK32 ordinal 9 (`htons`) followed by a little-endian
16-bit store emits its big-endian bytes once. Port 8080 (`0x1f90`) is `1f 90`.
This is not a copy of the HelperU DWORD bytes or a double-`htons` operation.

`build_continue_0800_body` returns exactly those ten bytes. Zero and all-ones
address octets and port values are retained as explicit input data; the builder
performs no resolver, routing or endpoint validation.

```rust
build_continue_0800_body(host: [u8; 4], local: [u8; 4], port: u16) -> [u8; 10]
build_continue_0800_frame(
    &Continuation0800Params,
    &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ContinuationError>
```

The frame builder always protects the ten-byte body with the existing
`ProtectionLevel::Level2` codec and the explicit caller key and entropy. For
this body, the protected body is 24 bytes and entropy must be exactly seven
bytes. The protected body has no leading key echo and neither it nor the
pre-protection body includes the frame terminator. The shared encoder appends
one `0x03`, giving a 38-byte frame. There is no unprotected `0x0800` frame API.

`Continuation0800Params` makes `byte0`, sequence, client dword, host octets,
local octets and port explicit. Neither the builder nor the parameter type
collects credentials, reads a key slot, derives key material or changes client
state. `ContinuationError::Protect` carries protection/entropy failures and
`ContinuationError::Frame` carries frame-encoding failures.

## Commands `0x0801` and `0x0820`

Both requests use empty plaintext, not a one-byte zero body. In the selected
call paths, initializer `0x10007640` is observed to set packet length `0x0e`
and the body pointer to null, and the selected builder bodies append no
plaintext byte before protection. Both then invoke IAT `0x1002100c`, identified
by public import metadata as `Crypt.dll!oi_symmetry_encrypt2`, with the explicit
client `A+0x34` key address and zero input length. These initializer findings
are bounded to the selected stores; a complete initializer/interface binding
is not established. The returned ciphertext is
copied back to the packet before the single frame terminal is written. For
`0x0801`, the key/call/copyback anchors are `0x1000fb64`, `0x1000fb95` and
`0x1000fbb1..0x1000fbc4`; for `0x0820`, the key `lea`, call and ciphertext
copyback anchors are `0x10017b7b`, `0x10017bac` and `0x10017bd4`/`0x10017bdb`;
the terminal and packet-length writes are `0x10017be8..0x10017bf3`. The
absence of `FUN_10018430` does not mean these requests are unprotected.

The APIs compose this as level-2 ciphertext-only protection with the shared
frame encoder:

```rust
pub struct ContinuationEmptyParams {
    pub byte0: u8,
    pub sequence: u16,
    pub client_dword_5ebc: u32,
}

build_continue_0801_frame(
    &ContinuationEmptyParams,
    &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ContinuationError>

build_continue_0820_frame(
    &ContinuationEmptyParams,
    &Key16,
    entropy: &[u8],
) -> Result<Vec<u8>, ContinuationError>
```

For empty plaintext, the existing level-2 model predicts a 16-byte ciphertext,
nine entropy bytes and a 30-byte frame. This is model-derived output sizing, not
an observed `out_len` from `Crypt.dll`; the selected inline calls do not expose
entropy as an argument. The offline APIs therefore take explicit entropy for
deterministic composition. Zero `byte0`, sequence and client dword values are
preserved as explicit header inputs. The builders apply no mode guard, do not
read or derive a key, and make no request/reply or authentication claim.

## Local startup attempt order

The `0x080b` gate is required: CAPI calls `FUN_1004f6e0` at `0x100471ba` and
checks its result at `0x100471bf`. Zero throws `Error` inside the outer
`FUN_10046d20` state-0 try region; if a selected catch handler returns normally,
the catch continuation skips the later `FUN_1004fd10` call and local OK event.
On a nonzero result, CAPI writes `W+0x290=1` at `0x100471e1` and calls
`FUN_1004fd10`.

Within `FUN_1004fd10`, the observed local call-site order is slot `+0x74` getter,
`0x0800`, `0x0801`, conditional slot `+0x12c`, then `0x0820`:

- A negative slot `+0x74` getter result branches to `0x1004fe53`, skipping the
  `0x0800` attempt and reaching the `0x0801` call site.
- State 0 is written at `0x1004fd8c` before the `0x0800` builder at
  `0x1004fd9c`; the try region covers that call and registration at
  `0x1004fdb6`, then state resets to -1 at `0x1004fe4c`. A negative build result
  at `0x1004fda1` reaches `_CxxThrowException` at `0x1004fde6`; registration
  failure at `0x1004fdb9` reaches it at `0x1004fdd1`. Both throw through
  `0x10094dba` while state 0 is active. The versioned FuncInfo and
  catch-continuation evidence below shows that, if a listed catch handler is
  selected and returns normally, its EH-funclet return resumes at
  `0x1004fe49`/`0x1004fe53`, reaching the `0x0801` call site. Exact handler
  selection and exceptions raised during catch handling remain unresolved; this
  is not a claim that every such exception is caught or cannot escape.
- Normal negative `0x0801` and `0x0820` builder-result returns branch locally to
  `0x1004fe9b` and `0x1004fefd`, respectively, and the function continues. These
  calls are outside the inner state-0 try region, so those local return branches
  are distinct from C++ exceptions thrown inside either call. Such exceptions
  are not handled by the five inner handlers; `FUN_1004fd10` is called after
  `FUN_10046d20` resets its outer state to -1, so they are not caught by outer
  handler `0x1009aad0` either. They propagate past `FUN_10046d20` to its caller's
  unparsed EH frame.
- Slot `+0x12c` is called only when `W+0x3cc == 1`; no packet or command is
  observed at this call, and its return value is not tested.

The selected CAPI FuncInfo at `0x100b3498` uses VC6 magic `0x19930520`: its
versioned layout has seven DWORD fields—magic/BBT bits, unwind count/table,
try-block count/table, and IP-map count/pointer—with 20 unwind entries at
`0x100b34b8`, one try block at `0x100b3558`, and `nIPMapEntries=0`,
`pIPtoStateMap=0`; the active state is the local `[ebp-4]`. The dword
`0x100b34b4` is outside the VC6 descriptor, and `0xffffffff` at
`0x100b34b8` is the first unwind entry's `prev`, not VC8 `EHFlags`; VC7+
`expect_list` and VC8 `flags` are absent from this VC6 layout.
The try block is `{ start=0, end=0, catch_level=18 }` and names five handlers
at `0x1004fdeb`, `0x1004fdf1`, `0x1004fe37`, `0x1004fe3d` and `0x1004fe43`.
Each returns `0x1004fe49` in EAX. The named PE import `_CxxThrowException`
is at `0x100a2418` behind `0x10094dba`; the selected body installs handler
thunk `0x1009b548`, which loads this FuncInfo and reaches the named
`__CxxFrameHandler` import at `0x100a243c` through `0x10094b78`. Wine's pinned
MSVC x86 EH structure
([`cppexcept.h`](https://github.com/wine-mirror/wine/blob/430ec2e759c3920d49bb457bb932936fc0430520/dlls/msvcrt/cppexcept.h))
and transfer implementation
([`except_i386.c`](https://github.com/wine-mirror/wine/blob/b4186d57640545b84d1a89033ee102559a05f292/dlls/msvcrt/except_i386.c),
`call_catch_block`, `call_handler`, `continue_after_catch`) show that a catch
funclet's EAX is the continuation address: `continue_after_catch` jumps to it.
Here `0x1004fe49` restores ESI, sets the local state to -1 at `0x1004fe4c`, then
reaches `0x1004fe53` and the
`0x0801` setup. This `ret` is an EH-funclet return, not the normal function
return at `0x1005002f`. The exact matching handler is unproven; the continuation
is conditional on a selected handler completing normally.

On an ordinary return from `FUN_1004fd10`, CAPI does not test its integer return
value before publishing local `OnLoginResult(0)`. Exceptions from the later
`0x0801`/`0x0820` calls pass the inactive outer try in `FUN_10046d20` and reach
that function's unparsed caller EH frame; no public event is asserted for an
exceptional escape. CAPI does not wait for
replies. The observed sequence is local call order, not guaranteed wire order:
queueing and transport are asynchronous. The selected CAPI dispatcher window
contains no `0x0801`/`0x0820` response cases; this is a bounded finding, not a
whole-program absence claim. Command business meanings, server responses and
acceptance remain unknown.

## Outer CAPI gate catch boundary

`FUN_10046d20` installs handler thunk `0x1009aad0`, which loads FuncInfo
`0x100b1568` and reaches the named `__CxxFrameHandler` import at `0x100a243c`
through `0x10094b78`. The VC6 FuncInfo has `magic=0x19930520`; its seven-DWORD
versioned layout has `unwind_count=0x12`/table `0x100b1588`,
`tryblock_count=1`/table `0x100b1618`, and `ipmap_count=0`/`ipmap=0`; the VC7
`expect_list` and VC8 `flags` fields are not present. The 18 unwind entries
have null handlers. The try block is
`{ start=0, end=0, catch_level=17, catchblock_count=5 }` with entries at
`0x100b1630`. This uses the same VC6 layout and pinned x86 EH continuation
convention cited above; the exact matching catch entry remains unknown.

State 0 is written at `0x10046ea3`; state -1 is written at `0x100471da`,
immediately before the `FUN_1004fd10` call at `0x100471e7`; catch states are
written at `0x10047224`, `0x1004726a`, `0x10047287`, `0x1004729c` and
`0x100472b1`. Thus the outer try region covers the `0x080b` gate call at
`0x100471ba` and its zero-result `Error` throw at `0x100471d3` through helper
`0x10094dba` to the named `_CxxThrowException` import at `0x100a2418`, but not
`FUN_1004fd10`. The gate error is inside this try region. The five catch funclets overwrite EAX with the same
continuation address after their `0x1004fa10` call:

| Catch funclet | EAX overwrite | Funclet return |
|---|---:|---:|
| `0x10047221` | `0x10047230` → `0x100472cc` | `0x10047235` |
| `0x10047236` | `0x1004727e` → `0x100472cc` | `0x10047283` |
| `0x10047284` | `0x10047293` → `0x100472cc` | `0x10047298` |
| `0x10047299` | `0x100472a8` → `0x100472cc` | `0x100472ad` |
| `0x100472ae` | `0x100472bd` → `0x100472cc` | `0x100472c2` |

If a catch funclet is selected and returns normally, the versioned EH convention
uses that EAX as the continuation address. `0x100472cc` is the outer function's
normal epilogue (`0x100472cc..0x100472dc`, ending in `ret $4`), after the
`0x100471ff` `FUN_10057c50(W, 0)` call site; the catch path therefore skips the local OK
event. The adjacent `0x100472c3`/`0x100472c5` path publishes `-2` on a normal
error branch and is not the catch continuation. No `OnLoginResult` error
notification is established by these catch funclets.

The call-site return from `0x1004fa10` is not
preserved in EAX. Every catch funclet overwrites EAX with `0x100472cc` before
its `ret`; the epilogue has no EAX write. The helper's return is therefore not
shown to be the outer function's ordinary result, and the exact native MSVCRT
register value at the epilogue is unproven. Do not label it an HRESULT, success,
failure or authentication result. Exact catch selection and nested exceptions
remain unresolved; the event-skip statement is conditional on normal completion
of the selected catch.

Because `FUN_1004fd10` is called after the outer state reset to -1, its
exceptions are outside the outer try region too. Exceptions from the later
`0x0801`/`0x0820` calls pass `FUN_10046d20` to its unparsed caller EH frame. No
public OK event is asserted for an exceptional escape.

## Scope and limits

The CAPI path calls the `0x080b` builder from the local continuation gate,
registers the submitted sequence through the existing callback interface, then
calls the local `+0x70` table operation. `FUN_10009110` uses the sequence as its
key and stores the mode value; no broader map-read or response-correlation
semantics are asserted. The later `FUN_1004fd10` path obtains local socket
address/port inputs and calls the `0x0800` builder. Its state-0 catch handlers
conditionally resume at the `0x0801` setup if a selected handler returns
normally; later-call exceptions pass `FUN_10046d20` to its unparsed caller EH
frame. On an ordinary return from `FUN_1004fd10`, CAPI does not test its integer return before
publishing the local OK event. These are static request/submission facts, not
proof of transmission, server response or acceptance; the native TCP Send path
follows the same serialized `buf/len` handoff described in
[legacy framing](legacy-framing.md).

Existing response handlers are not composed into a new parser API. The
`0x080b` consumer may treat a missing status-0 payload byte as success and
writes an opaque matched-pending value to `W+0x290`; the `0x0800` consumer only
advances the packet cursor when a byte is available. Neither behavior proves
server acceptance or authentication. The response handling is specified by the
receive paths in [legacy prelogin receive](legacy-prelogin-receive.md) and
[legacy login receive](legacy-login-receive.md).

Fixtures are deterministic synthetic specification vectors, not packet
captures, known-answer vectors or interoperability evidence. No target was
executed, no network endpoint was contacted, and no reply or authentication
result was tested.
