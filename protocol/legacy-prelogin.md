# Legacy 0x0400 prelogin request builder

Offline description of the observed `0x0400` prelogin body and frame builder in
`crates/modern-rtx-legacy-protocol`. It is a protocol-composition primitive, not
a login attempt: it carries opaque inputs, claims no authentication or session
state, and is not wired to a server or transport.

## Evidence basis

The contract follows the retained builder
`FUN_1000d200` (`0x1000d200..0x1000d56e`) and the constructor report
`NC-p14b-builder-fields.txt` for `FUN_10007640`. The builder writes the header,
selects one of two body layouts, and calls the level-1 protection wrapper before
submit. No network or credential access is involved.

## Header

`PreloginHeader` requires explicit `byte0`, `byte3`, `byte4`, `sequence` and
`client_dword`; the command word is set internally to `0x0400`.

| Wire offset | Value | Evidence |
|---|---|---|
| `+0` | caller `byte0` | constructor byte `0x02` in retained evidence |
| `+1..+3` | total length | derived by the frame encoder |
| `+3` | caller `byte3` | constructor zero |
| `+4` | caller `byte4` | constructor zero |
| `+5..+7` | `0x0400` | constant written by the builder |
| `+7..+9` | caller `sequence` | legacy module RNG; not reproduced here |
| `+9..+13` | caller `client_dword` | value observed from `client+0x5ebc`; role unknown |
| body | selected layout | see below |
| last byte | `0x03` | frame encoder's single terminal |

The test fixtures use `byte0 = 0x02`, `byte3 = 0x00`, `byte4 = 0x00` with the
retained constructor provenance. These are explicit caller values, not a
hardcoded runtime policy: the constructor itself was not raw-verified in this
round, and the builder does not generate a sequence or key.

## Body layouts

Both inputs are opaque protocol values. The API deliberately names them
`Dword` and `Wide`; no API field is called account, password, host or IP. The
bounded mapping from the retained public Login arguments to these layouts is
described below without changing the generic API.

### Dword

`PreloginField::Dword(u32)` serializes exactly:

```text
01 || be32(value)
```

Five body bytes. The legacy builder consumed a host-order dword and wrote the
network-order result, so the API takes the host-order value and emits
big-endian bytes.

### Wide

`PreloginField::Wide(&[u16])` carries content code units without a terminator
and serializes exactly:

```text
02 || u8(2 * (units + 1)) || UTF-16LE units || 00 00
```

- at most 49 content code units plus the terminating `0x0000` (100 bytes total);
- a surrogate pair counts as two code units;
- no embedded `0x0000`; this is a strict local API boundary, not a claim that
  the old client rejected such input (its `wcslen` would stop at the first NUL);
- unpaired surrogates and arbitrary code units are preserved verbatim, with no
  Unicode conversion or replacement;
- empty input is valid: `02 02 00 00` (four body bytes).

## Input selection

`select_prelogin_field(dword, wide)`:

- both absent → `NoInput`;
- a present dword wins and the wide input is ignored completely, including any
  over-limit or embedded-NUL value;
- wide only → the wide branch.

The selected `PreloginField` enum keeps the two layouts mutually exclusive.

## Mapping from the public legacy `Login` method

The retained `IRTXCRoot::Login` method supplies Server and Port as initial
connection-target inputs, while Account selects one of the two `0x0400` body
layouts. These are source-to-format
correspondences, not a Login adapter: this offline builder remains opaque and is
not connected to a transport.

| Public input | Legacy path | Matching body/API shape |
|---|---|---|
| `Server` BSTR | Stored as a wrapper at complete-object `W+0x280`. The common connector path clears the original Server argument slot at `0x1004612d`, then calls IAT `0x100a2054` (`HelperU.dll`, `?DomainNameToDWORD@@YAHPBGAAK@Z`) with the wrapper's wide value and that slot as output storage; a nonzero return is required at `0x1004618d`. The output DWORD is passed through NetClient slot `+0x10` to `0x1000c690`, stored at `W+0x284`, and written to `client+0x5f48/+0x9ff8`; the helper body is not inspected. | Connection-target DWORD, not the original BSTR pointer and not a `0x0400` body field. Its interpretation is not inferred. |
| `Port` I4 | `W+0x3cc` controls the bounded branch: when not `1`, `0x10046176` loads the full public Port; when `1`, the alternate path leaves `EDI=0`, calls `0x100582a0` and slot `+0xa0`, then assigns the wrapper at `W+0x280` through `0x1009463a` (callee not inspected). `W+0x288` and `client+0x5f4c` store the current value's low 16 bits; `0x1000c690` forwards the current dword to the selected engine. Native TCP `Connect` uses `port & 0xffff`. | Connection target, not a `0x0400` body field. This records legacy truncation and branch behavior, not a modern API policy for invalid ports. |
| `Account` BSTR | Copied into `W+0x2bc` with mode `W+0x2b8=0`; cmd-0 handler passes the wide value to `FUN_1000d200`. | `PreloginField::Wide`: `02 || u8(2*(units+1)) || UTF-16LE units || 00 00`; up to 49 content code units plus NUL (100 bytes total). |
| `Account` `VT_I1`, `VT_I2` or `VT_I4` | The handler reads the raw 32-bit dword at `VARIANT+0x08` into `W+0x2c0`, with mode `W+0x2b8=1`, and passes its address to `FUN_1000d200`. The legacy path does not mask or sign-extend `VT_I1`/`VT_I2`. | `PreloginField::Dword(u32)`: `01 || be32(raw_dword)`. For narrow VARIANT types, upper union bytes are caller-dependent and are not normalized here. |
| Other Account VARTYPEs | Not mapped in this bounded path description. | No default body layout or rejection behavior is inferred. |

The public Server/Port values must come from central-server operator configuration;
do not infer them from samples, private configuration or legacy client UI parameters.
The `HelperU.dll` import establishes a wide-input-to-DWORD output boundary before
NetClient slot `+0x10`; its implementation and output semantics are not inspected.
The covered constructor supports the TCP branch but does not prove every runtime
or deployment uses it. Existing backend evidence identifies `inet_addr`/
`gethostbyname` host-resolution calls, a separate `htons` call, and native TCP
`Connect` with `port & 0xffff`; the relation of the helper DWORD to those calls or
to the engine's `+0x80` input is not established. No Linux conversion policy is
inferred.

The Account BSTR at `W+0x2bc` is a prelogin value; the response handler later
uses that object offset for a response string. This temporal reuse does not make
Account a response field or Password. Account body bytes are UTF-16LE; they do
not use the selector-1 Password path's `CP_ACP` conversion. The Password BSTR is
stored separately at `W+0x2c4` and feeds the selector-1 LOGIN builder only when
its holder decodes.

The native builder's observed `0x03` markers are not extra body terminators and
are not counted in the Account body length; the frame encoder appends the single
wire `0x03` terminal.

## Composition

- `build_prelogin_body` returns the unprotected body only.
- `build_unprotected_prelogin_frame` is a plain intermediate for offline
  inspection. It is not an on-wire authentication packet.
- `build_protected_prelogin_frame` composes the body with P28
  `protect_level(Level1, body, key, entropy)` and then the P27 frame encoder,
  which appends exactly one wire `0x03`. The protected body never carries a
  second terminal.
- `key: &Key16` and `entropy: &[u8]` are explicit machine-caller inputs, not
  user configuration. Entropy must be exactly `P + 3` bytes for the selected
  body. No key derivation, implicit key source or sequence generation exists.
  The API exposes no named Login/credential parameter. The retained client fills
  its A+`0x14` slot locally
  with a `time(NULL)`-seeded CRT `rand` sequence; this builder
  still requires an explicit caller key and implements no RNG or default.
- The separate `0x0412` selector-1 LOGIN builder composes the same protection
  and frame layers; see [legacy login selector 1](./legacy-login-selector1.md).
- The offline `0x0400` status-0 response parser and independent selector-1 input
  boundary are described in
  [legacy prelogin response](./legacy-prelogin-response.md).

## Fixed lengths

| Body | Body length | Aligned `L` | Frame total |
|---|---|---|---|
| dword | 5 | 16 | 47 |
| wide `AB` | 8 | 24 | 55 |
| empty wide | 4 | 16 | 47 |

`L` is the P28 level-1 ciphertext length; `frame total = L + 31` and
`body length = L + 17`. These follow the accepted P27/P28 contracts.

## Evidence and unknowns

Observed in the retained builder:

- `0x0400` command word and the header field order;
- dword `01 || be32`, wide `02 || length || UTF-16LE || NUL`;
- the 100-byte wide body guard and the dword-first branch;
- level-1 protection with the in-frame key slot and one submit call.

Not established and deliberately not inferred:

- the business identity of the public Account value, caller-supplied upper union
  bytes for `VT_I1`/`VT_I2`, or behavior for other Account VARTYPEs;
- roles of `client_dword` and the submit index;
- the provenance and lifecycle of the A+`0x14` slot: its initial producer is
  the local `time(NULL)`/CRT `rand` sequence at construction/reset (P42), while
  actual key values, cross-path epoch and server acceptance remain unproven;
  this builder still takes an explicit caller key;
- the legacy sequence RNG algorithm and any correlation promise;
- the constructor's raw `0x02/0x00/0x00` bytes beyond retained decompile
  evidence;
- actual endpoint selection, server acceptance, response status meaning,
  session establishment or login success.

No `0x0412` LOGIN builder, transport, socket, credential collection or real
provider integration is implemented here.

## Synthetic vectors

`tools/reference.py` constructs the body, header and frame independently and
also composes the level-1 protected frame. It never calls the Rust crate or an
original binary. Fixed synthetic frames include:

- the literal dword frame `02 00 13 00 00 04 00 12 34 89 ab cd ef 01 01 02 03 04 03`;
- wide `AB` and empty-wide bodies/frames;
- non-ASCII, surrogate-pair and unpaired-surrogate bodies;
- the 49-code-unit boundary body;
- protected dword/wide/empty frames with synthetic key and entropy.

These are specification-derived synthetic vectors, not captured frames, KATs or
interoperability evidence. They contain no real credentials.
