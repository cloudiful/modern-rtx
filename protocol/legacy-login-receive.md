# Legacy zero-prefixed `0x0412` LOGIN response decryption

Offline description of the strict single-key `0x0412` response branch in
`crates/modern-rtx-legacy-protocol`. The caller supplies a complete frame, one
explicit 16-byte key and an output limit; the module validates the frame,
requires `0x0412`, checks the structural zero prefix and opens the remaining
level-2 ciphertext. A separate strict parser extracts the fixed primary
20-byte material layout from already-decrypted plaintext. These are protocol
primitives, not a login attempt, server status parser or authentication result.

## Evidence basis

The contract follows the NetClient `FUN_1001b290` inline caller-flag-0 branch,
the `FUN_1001c970` mode-3 branch and the `FUN_10046d20` CAPI handler window.
The frame/protection layers are the accepted framing and protection contracts
and are reused, not reimplemented.

The strict API models the primary branch's explicit key choice without its old
automatic `A+0x24 -> A+0xee -> A+0x44` fallback. Those field names are provenance
labels only. They are reply-side key slots, distinct from the request's
`A+0x14` outer key, which is initialized locally from a `time(NULL)`/CRT
`rand` sequence and does not supply the reply-side slots used here.

`A+0x24` and `A+0xee` are written by the selector-1 branch with two MD5
digests of its narrowed **password** argument on local submit success
(`0x1000d6c3` -> `[ebp-0x28]` -> `A+0x24`,
`0x1000d6b7` -> `[ebp-0x38]` -> `A+0xee`). This receiver takes one explicit
key and models no slot lookup; see
[legacy login selector 1](./legacy-login-selector1.md).

## Frame and wire body

The input is one complete P27 frame: 13-byte header, body and exactly one final
`0x03` terminator, where `total = 14 + body.len()`. The decoder limit is
`0x1000`, derived from the observed effective-body guard `0xff2`.

The command word must be `0x0412` before any prefix or ciphertext work. The wire
body is:

```text
00 (one retained prefix octet) || ciphertext
```

`ciphertext = body[1..]`. The body bound is `body.len() <= 0xff2`; a longer body
produces a frame error before protection. The cipher is opened with P28
level-2 `unprotect_level(Level2, body[1..], Some(key), max_plaintext_len)`; no
TEA or envelope logic is duplicated here.

Empty wire bodies and nonzero first body octets are **processed-without-decrypt**
outcomes, not successful empty plaintext and not status observations:

| wire body | strict outcome |
|---|---|
| empty | `EmptyNoPlaintext` |
| any `observed != 0` first octet | `NonzeroPrefixNoPlaintext { observed }` |
| only `00` (zero ciphertext bytes) | P28 `Unprotect(CiphertextTooShort)` |
| valid ciphertext for empty plaintext | success with empty owned plaintext |

The prefix is a packet-format byte. It is not a CAPI status, server acceptance
or remote-authentication proof.

## Retained prefix versus plaintext

On the same packet, the CAPI consumer reads payload offset `0`, which is the
retained zero prefix. The decrypted plaintext starts at payload offset `1`. The
result exposes these separately:

- `retained_prefix_octet` — always `0` on success, one byte at payload offset
  `0`;
- `plaintext` — owned bytes starting at payload offset `1`; `plaintext[0]` has
  no status alias and need not exist.

The old branch would set a packet body length of `plaintext.len() + 1` and write
a `0x03` terminator after the plaintext. This module performs neither operation:
the input frame is immutable and no packet pointer, length or terminator is
rewritten.

### Callback packet identity in the primary branch

The positive callback route for the primary `0x0412` caller-flag-0 decrypt is
closed by the observed call path. The packet view after decrypt is:

| item | base | length / offset | source |
|---|---|---|---|
| retained prefix | `[packet+0x28] + 0` | 1 byte, required `0x00` | `0x1001b363`/`0x1001b37c` base |
| plaintext | `[packet+0x28] + 1` | `decrypted_len` bytes | `0x1001b363`/`0x1001b36c` |
| terminator `0x03` | `[packet+0x28] + 1 + decrypted_len` | 1 byte | `0x1001b37c` |
| packet body length | `[packet+6] - 0xe` | `decrypted_len + 1` | `0x1001b385` |
| descriptor packet pointer | `descriptor+0x08` | same `packet` pointer, no copy | `0x1001a9bc` |
| descriptor operation status | `descriptor+0x04` | dword `0` only on flag 0 | `0x1001aab3`, `ECX=0` |

The actual `0x0412` descriptor fields are:

| offset | value | source |
|---|---|---|
| `+0x00` word | word from `packet+0xc`; business role unknown | `0x1001a480` -> `0x1001a99b`/`0x1001a9a5` |
| `+0x02` word | command `0x0412` from `packet+0xa` | `0x1001a48b` -> `0x1001a9b8` |
| `+0x04` dword | operation status `0` on the flag-0 route | `0x1001a96f`/`0x1001aab3` |
| `+0x08` dword | same packet `EDI` | `0x1001a9bc` |
| `+0x0c` dword | `0` | `0x1001a9bf` |
| `+0x10` dword | zero-initialized; may be conditionally supplied from the `A+0x104` lookup result `+0x10` via local `[ESP+0x30]`; value/role unresolved | init `0x1001a48f`; conditional `0x1001a66b..0x1001a6e9` (`0x1001a6a7` writes `[ESP+0x38]` after two pushes, i.e. caller-local `[ESP+0x30]`); load `0x1001a9a8`, store `0x1001a9ac` |

The field is not unconditionally zero: it is initialized to zero, but the
`A+0x104` lookup result-differs-from-sentinel path can supply `node+0x10` into
that local before `0x1001a9ac`
stores it. The evidence
does not establish that the lookup misses for `0x0412` or that a matching value
is always zero. This does not change the accepted `+0x00`/`+0x02`/`+0x04`/
`+0x08`/`+0x0c` fields, packet identity, WPARAM forwarding or prefix/plaintext
domains.

The selected route is:

1. `FUN_1000c430` continues after decrypt and calls `FUN_1001a430` with the same
   `EDI` packet pointer (`0x1000c52c`/`0x1000c54e`). The intervening
   `0x1000e2a0` stub is `mov eax,1; ret 8`, so it returns 1 and writes no
   packet field.
2. In `FUN_1001a430`, the mapped-command comparisons do not match `0x0412`;
   `ESI` remains 0 from `0x1001a50f`, and the `0x1001a775` test takes
   `0x1001a777 je 0x1001a8e1`. The descriptor at `0x1001a77d..0x1001a7cf`
   belongs to the mapped-command branch and is not this path. The actual
   descriptor is allocated at `0x1001a968`.
3. `FUN_1001b400` may advance the packet cursor `packet+0x30` and writes
   `this+0x5c`; in the selected window it stores neither `packet+0x28` nor
   `packet+6`, so it does not shift the payload base or body length.
4. The actual descriptor stores the unchanged packet at `+0x08`
   (`0x1001a9bc`) and flag-0 operation status `0` at `+0x04`
   (`0x1001aab3`). It is posted at `0x1001ab11` as
   `PostMessageW(hwnd, message, WPARAM=descriptor, LPARAM=0)`; LPARAM is not the
   payload and the descriptor is not passed as both arguments.
5. `NetWnd` `0x10002930`/thunk `0x10002994` and adapter `0x100029e0` forward the
   WPARAM descriptor to handler `0x10002830`, which passes that WPARAM to
   interface slot `+0x10` `0x10045750`; the dispatcher calls `FUN_10046d20`
   (`0x1004586e`/`0x10045871`).
6. `FUN_10046d20` loads `packet = *(descriptor+8)`, resets `packet+0x30`, and
   reads `[packet+0x28][0]` without adding 1 or subtracting a prefix byte. Cursor
   movement is not a base shift.

For this primary `0x0412` route the descriptor does not normalize the payload
base: the CAPI-observed byte is the retained prefix at offset `0`, not
`plaintext[0]`. The descriptor `+0x04` operation-status dword is separate from
the payload byte and only selects the read/no-read branch; zero there is not a
server status or authentication result. This is a scoped static-evidence result,
not an executed callback or a claim about other commands, other registration
paths, descriptor `+0x00` business role and `+0x10` value/role, packet
ownership/release, or unrelated callback consumers.

## Native primary material field copies

The field layout exposed by the strict parser is bounded to the selected
`FUN_1001b400` event-3, flag-0 path for commands `0x0401`/`0x0412`, with
`packet+0x30 == 0` at entry and a zero retained payload prefix. `FUN_1001b400`
does not reset that cursor, so cursor zero is a precondition for these fixed
payload offsets, not a global runtime invariant.

For the covered primary `0x0412` case, `FUN_1001b400` converts payload offsets
`1..5` (half-open) with `ntohl` and stores the result at
`A+0x5c = client+0x5ebc` (`0x1001b4a3..0x1001b4b0`). It then calls
`FUN_1001cc90(frame, A+0x34, 16, 16)` (`0x1001b4b8..0x1001b4c6`), where
`A+0x34 = client+0x5e94`. With cursor zero, that bounded copy takes payload
offsets `5..21` (half-open), corresponding to plaintext offsets `4..20`.

`FUN_1001cc90` checks that the current cursor plus 16 bytes fits within the
effective body length; only on success does it copy the raw bytes and advance
the cursor. On a bound failure it returns zero without copying or advancing
(`0x1001cc90..0x1001cd04`). The earlier dword store is not rolled back if this
later copy fails, so the native pair of writes is not transactional. The strict
Rust parser is a separate immutable boundary: it returns both fields only for
an exact 20-byte plaintext and never writes either native slot.

The copy establishes that this bounded response path writes raw payload bytes
to `A+0x34`. That slot is later consumed as a level-2 key for other commands,
but the copy alone does not establish the bytes' authenticity, validity as a
key, runtime activation, or whether every primary reply has this layout. The
source window and its guard limits are described above.

## Explicit key selection

`decrypt_0412_zero_prefixed(frame_bytes, key, max_plaintext_len)` takes one
borrowed `Key16`. The caller chooses this branch and exactly one key; it is not
a general LOGIN dispatcher. There is no key enum, slot state, default, retry,
fallback or key derivation. A wrong explicit key is a typed unprotect failure
for that attempt only; it is not universal wrong-key detection and proves no
authenticity.

The decrypt function does not implement the `0x0400` caller-flag/callback-event
API, `0x0401` modes, a `0x0412` status parser or any login-success boolean. The
separate `parse_primary_0412_material` API below only extracts the fixed
structural fields from already-decrypted plaintext.

## Primary 20-byte material extraction

`parse_primary_0412_material(plaintext)` requires exactly
`PRIMARY_0412_MATERIAL_LEN = 20` bytes from an already-decrypted plaintext
slice. It parses bytes `0..4` as a big-endian `client_dword_5ebc` and copies
bytes `4..20` verbatim into a `Key16`:

| plaintext range | value | conversion |
|---|---|---|
| `0..4` | `client_dword_5ebc` | big-endian `u32` |
| `4..20` | key material | raw `Key16` bytes |

Pass `Decrypted0412::plaintext`, not the wire body: the retained prefix is a
separate field and is not included in these 20 bytes. Any other length returns
`Primary0412MaterialError::WrongLength { len }`; no bytes are defaulted,
truncated, partially returned or treated as trailing data. Zero dword and
all-zero or all-ones keys remain explicit inputs. `Primary0412Material` exposes
only `client_dword_5ebc()` and `key()` accessors and has no `Debug` or `Display`;
the error contains only the actual length.

The result is untrusted structural material. Parsing proves only the required
length and byte positions—not key authenticity, server acceptance, a status, or
login success. The caller may pass the accessors to an existing continuation
builder with its explicit header and entropy, but no request, key slot or
session state is automatically created or activated.

## Wire versus workspace limits

The output limit may be `0..=0x1200` and is checked before frame decoding. The
wire bound is tighter than that decrypt workspace:

| item | limit |
|---|---|
| frame total | `<= 0x1000` |
| wire body | `<= 0xff2` = 4082 |
| ciphertext at maximum aligned body | 4080, with body 4081 |
| maximum raw plaintext under the wire bound | 4070 |
| decrypt output workspace | `0x1200` = 4608 |

A body of 4082 carries 4081 ciphertext bytes, which fails the P28 alignment
check; a body of 4083 gives frame total 4097 and fails the frame limit. The
4608-byte workspace is therefore not an attainable wire plaintext. With the
maximum aligned ciphertext, the plaintext output cap is 4070: cap 4070 succeeds,
cap 4069 is a typed output-limit error.

## Result and errors

The successful non-`Debug` result contains the copied `FrameHeader`,
`retained_prefix_octet` and owned `plaintext`. Failure is one of `Frame`,
`UnsupportedCommand { command }`, `EmptyNoPlaintext`,
`NonzeroPrefixNoPlaintext { observed }`, `InvalidOutputLimit { limit, max }` or
`Unprotect(UnprotectError)`. Errors carry structural causes and lengths only;
they contain no key or plaintext material.

No session, key slot, A-field, callback or packet state is mutated. No status
type, success flag, credentials, transport, provider integration or live RTX
interaction exists in this branch.

## Reference model

`tools/reference.py` uses the independent Python protection model plus explicit
`00` prefix and frame packing to generate `receive0412_vectors.txt` and
`primary0412_material_vectors.txt`. The latter has ordinary, minimum and maximum
20-byte material cases, including plaintext first bytes `00`, `01` and `ff`; each
inbound opaque header dword differs from the plaintext dword. Regenerate with:

```text
uv run --no-project --python python3 crates/modern-rtx-legacy-protocol/tools/reference.py --generate
```

The conceptual post-decrypt body is `prefix || plaintext` (length
`plaintext.len()+1`, no wire terminator): the prefix stays at offset `0`, a
nonzero plaintext first byte at offset `1`, and empty plaintext leaves one
conceptual prefix byte. This is a representation model only; it does not execute
the DLL callback/CAPI path or assert descriptor operation status.

All vectors are synthetic. None is a capture, known-answer test,
interoperability proof or authentication claim.

## Unknowns

- Runtime provenance and policy for the reply-side `A+0x24`, `A+0xee` and
  `A+0x44` key sources. Selector-1 request construction is now known to write
  the password-derived primary/secondary MD5 digests into `A+0x24`/`A+0xee`
  (see [legacy login selector 1](./legacy-login-selector1.md)); selector-2 and
  selector-3 branch values and every consume-time policy stay unproven. The
  request-side `A+0x14` outer key is a separate slot; its initial local producer
  is located (P42), while its actual values, scoped epoch relationship and
  server acceptance remain unproven.
- Callback/descriptor behaviour outside the primary `0x0412` caller-flag-0
  chain, including other commands, other registration paths, descriptor
  `+0x00` business role and `+0x10` value/role, descriptor lifetime/ownership
  and unrelated consumers. Packet identity is callback-scoped, not a DLL
  ownership guarantee.
- Whether every primary `0x0412` reply uses the parsed 20-byte material layout,
  any further success-body fields or status mapping, server acceptance predicate,
  session effect or transport behaviour. The descriptor operation-status zero
  and local status-0 branch are not authentication.
- Real-provider interoperability, credentials and service integration.
