# Legacy 0x0400 status-0 response parser

Strict offline parser for one known-plaintext `0x0400` status-0 response body.
It does not decrypt, validate authenticity, synthesize missing fields or produce
an authentication result. A complete parse means only that the body matches the
observed wire layout.

## Evidence basis

The strict parser contract follows the retained `RTXCAPI.dll` status-0 handler
`FUN_100465f0`. The Rust response parser is
separate from the selector-1 input seam and does not depend on runtime client
state. No network, credential or process interaction is involved.

The parser input is explicit caller-known plaintext at `packet+0x28`; it is not
a wire `Frame` and there is no automatic frame-to-plaintext method. The
encrypted frame-to-plaintext composition is described in
[legacy prelogin receive](./legacy-prelogin-receive.md). The caller-supplied
`selector_state` is the one-byte consumer state (`this+0x25c`); no default `0`
or fresh-client assumption is made.

## Exact layout

Offsets are into the plaintext body.

| Offset | Width | Meaning |
|---|---|---|
| `0` | 1 | status, must be `0x00` |
| `1..5` | 4 | first big-endian `u32`; role unknown |
| `5` | 1 | UTF-16 field byte length `n` |
| `6..6+n` | `n` | canonical UTF-16LE field including the `00 00` terminator |
| `6+n..10+n` | 4 | second big-endian `u32`; raw value, role unknown |
| `10+n` | 1 | optional raw selector byte when state is not `3` |

Strict rules:

- `n` is a byte count, not a character count: `n >= 2`, even, `n <= 254`
  (126 content units).
- The last two field bytes are exactly `00 00`, and no earlier content unit is
  `00 00`.
- Content units are returned raw; unpaired surrogates and non-ASCII units are
  preserved. There is no Unicode replacement or conversion.
- Both integers are read from exact big-endian slices, never by an unaligned
  Rust cast.
- The parser is exact: `body.len()` must equal `10 + n`, plus one when the
  selector state is not `3`. Trailing bytes are rejected.

No parsed field defaults to zero. The old consumer's missing-selector fallback
to `1` is reported as an error instead.

## Selector state

`selector_state` is an explicit one-byte input:

- `state == 3`: no selector byte is consumed; the effective selector is `3`
  and `selector_byte` is `None`.
- otherwise: `body[10+n]` is required; the effective selector is
  `raw.wrapping_add(1)` in an 8-bit value. `0x00 -> 1`, `0xfe -> 255`,
  `0xff -> 0`. The old `INC r/m8` wraps in memory; there is no `256`
  intermediate, and the pushed dword's high address residue is not selector
  material.

The optional `parse_prelogin_status0_selector1_exact` wrapper further requires
the effective selector to be `1` and returns `SelectorMismatch` otherwise. It
is not an authentication-success API.

## Errors and strict differences

Typed stages and failures include status, first `u32`, length byte, string and
second `u32` truncation; unsupported status; non-canonical string (too short,
odd, too long, missing terminator, earlier zero); missing selector byte;
trailing bytes and selector mismatch.

These are deliberate strict local boundaries, not claims about old-server
capability:

- the old consumer ignored trailing bytes; this parser rejects them;
- the old C-string constructor scanned independently and could overrun a
  malformed field; this parser requires a canonical terminated field;
- the old consumer synthesized selector `1` when its state byte was missing;
  this parser rejects the missing byte;
- the old consumer stored the second integer as a `time()` delta; this parser
  returns the raw `u32` and has no clock dependency;
- no field is named challenge, password, account or time.

The old `0x401`/`0x412` short-response zero behaviour remains untouched and must
not be used as decoder policy.

## Selector-1 input boundary

The status-0 parser returns response-side fields only. `wide_units()` exposes
the parsed response string; it does not supply the selector-1 digest count.
Selector 1 takes the independent caller-owned
`ConvertedLoginInput { bytes, wide_count }`. Its `wide_count <= 16`, embedded
NUL, capacity and empty-conversion checks remain in the selector-1 layer.
`parse_prelogin_status0_selector1_exact` validates only the parsed effective
selector and does not construct converted input.

The retained native paths also keep these sources distinct. In CAPI, complete
object `+0x2bc` receives the status-0 response string, while `+0x2c4` is a
separate caller-supplied wide-field holder. The status-0 handler uses the
response length byte as a bound, then constructs its response string from the
body pointer; the `+0x2c4` holder is read separately. On the NetClient
`FUN_1001b400` zero-cursor path (`packet+0x30 == 0` at entry; the function does
not reset it), the response's `L` bytes are copied to `client+0x5ec0` only when
`L <= 0x80`, and the cursor advances only on that copy path. For larger `L`, it
skips both the copy and cursor advance before reading the following `u32`. These
legacy behaviors do not define a safe Rust string length or digest count; this
crate preserves its stricter canonical parser and does not emulate conditional
cursor advancement or stale buffer tail behavior. The interface
target receiving CAPI's `+0x2c4` wide argument and the business roles of both
strings remain unknown.

The two parsed integers are not mapped to `client+0x5f40`, the header dword, a
key or any authentication field. The GUID comes from the caller, not the
response; the observed slot call passes flag `0`, but this crate only accepts
explicit caller fields and generates no default GUID, keys or dwords.

## Synthetic fixtures

Literal synthetic fixtures include:

- AB status 0: `00 01 02 03 04 06 41 00 42 00 00 00 05 06 07 08 00`;
- empty wide field: `00 00 00 00 00 02 00 00 01 02 03 04 00`;
- state-3 AB without the trailing selector byte.

All fixtures are specification-derived synthetic bytes, not captures, KATs or
server-compatibility evidence. Complete parsing does not prove plaintext
authenticity or login acceptance.

## Unknowns

- Business roles of the first integer, second integer, wide string and selector.
- Writer and initial value of `this+0x25c`; only explicit caller state is used.
- Whether a real server emits the trailing selector byte.
- Consumers of `this+0x2c0` and `this+0x27c`; the integer-to-`0x0412` field link
  remains outside this boundary.
- Outer key provenance and every real transport, session or authentication
  predicate.
