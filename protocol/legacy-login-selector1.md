# Legacy 0x0412 LOGIN selector-1 material and request composition

Offline description of the selector-1 branch of the legacy LOGIN builder in
`crates/modern-rtx-legacy-protocol`. It takes the two credential digests derived
from the caller's already-narrowed password, builds two 16-byte inner blobs and
the common body, and optionally composes the level-1 outer frame. It is a
protocol primitive, not a login attempt or authentication claim.

## Evidence basis

The contract follows the retained builder
`FUN_1000d570` (`0x1000d570..0x1000de7b`) and the retained constructor report.
The branch is selector `1` only; selector `2` and the safe decoded selector `3`
subset have distinct builders documented in
[legacy login selector 2](./legacy-login-selector2.md) and
[legacy login selector 3](./legacy-login-selector3.md). The outer protection and
frame layers are the accepted P28/P27 contracts, and the prelogin builder is the
accepted P29 contract.

## The two inputs are different fields

The native builder receives `(selector, wide_string, guid, flag, out)`. The
`wide_string` argument is the **password**, not the account:

- `RTXCAPI.dll` decodes the complete-object `+0x2c4` holder (typelib
  `Login.Password`) into a temporary wide buffer, wipes and frees it, and passes
  that value through the NetClient wrapper `0x10008a10` into `FUN_1000d570`.
- The `0x0400` status-0 response fills `client+0x5ec0` separately; that
  response-side field supplies the common-body account string
  (`0x1000d8d8`–`0x1000d8eb`, `0x1000d997`) and never feeds the digests.

`client_field_utf16` in this crate is that account field. The password never
enters the common body and the account never enters the digests.

## Credential digests

The crate performs no `CP_ACP` or other platform conversion. The caller supplies
already-narrowed password bytes and the original wide character count as
`NarrowedPassword { bytes, wide_count }`; `selector1` never derives digests
itself. The derivation lives once in `credential::derive_credential_digests`.

Native steps and addresses:

```text
0x1000d632  lstrlenW(wide)                       ; wide password length
0x1000d643  WideCharToMultiByte(CP_ACP, 0, wide, -1, buf, 2*wcslen+2, 0, 0)
0x1000d66a  strncpy(local_58, buf, 0x10)         ; 16-byte narrow window
0x1000d6c3  Md5HashBuffer(&local_58, 0x10)       -> [ebp-0x28] -> A+0x24
0x1000d6b7  Md5HashBuffer(&local_58, wcslen)     -> [ebp-0x38] -> A+0xee
0x1000d68e / 0x1000d69a                          ; empty path: both over length 0
```

So the two digests cover different spans of the same 16-byte buffer:

```text
primary   = MD5(buffer[0..16])          ; written to A+0x24
secondary = MD5(buffer[0..wide_count])  ; written to A+0xee
```

`buffer` is the `strncpy` destination, not the caller's bytes. `strncpy`
semantics are reproduced literally: copy stops at the first `0x00`, at most 16
bytes are copied, and the rest of the buffer stays zero. Embedded NULs are
therefore **not** rejected, and bytes after an early NUL never reach either
digest.

Guards: `wide_count > 16` is rejected because native code indexes a 16-byte
buffer with `wcslen` and would over-read its stack; the crate does not reproduce
a buffer over-read. `wide_count > bytes.len()` is rejected as a contradictory
input: the count cannot exceed the narrowed bytes it describes.

Empty input (`wide_count == 0` and no bytes) yields `MD5("")` for both digests,
matching the native empty path at `0x1000d68e`/`0x1000d69a`; it is not
`MD5(16 zero bytes)`.

MD5 here is legacy compatibility material, not new authentication security. The
crate uses the maintained RustCrypto `md-5` crate as its only external
dependency; it does not implement MD5 itself.

## Inner blobs

Selector 1 has **no per-blob entropy argument**. Both native calls are the
five-argument `oi_symmetry_encrypt2(in, len, key16, out, out_len)`:

```text
0x1000d6c8  mov eax,[ebx+0x5f40]
0x1000d6cf  htonl
0x1000d6f2  oi_symmetry_encrypt2(&local_10, 4, &[ebp-0x28], local_e0, ...)
0x1000d709  oi_symmetry_encrypt2(&local_10, 4, &[ebp-0x38], local_160, ...)
```

Both encrypt the same four big-endian bytes. Blob 1 uses the primary
(`A+0x24`) digest, blob 2 the secondary (`A+0xee`) digest:

```text
raw    = be32(client_dword_5f40)
blob1  = encrypt2(raw, key = primary)     // 16 bytes
blob2  = encrypt2(raw, key = secondary)   // 16 bytes
```

The wrapper's count/padding/salt prefix is filled internally by `Crypt.dll`; the
decryptor ignores those bytes for length arithmetic. This crate does not model
that internal generator, so `protection::protect_without_entropy` emits the same
length and structure with a zero prefix and only the padding value in the count
byte's low bits. The result round-trips through `unprotect`, but is not
byte-identical to a native envelope.

The 5-byte layout belongs to selector 2 only: `0x1000d7c2`–`0x1000d7f2` build
`[u8(len+1)][narrow string][NUL][BE32]` and `0x1000d81a` calls
`oi_symmetry_encrypt2` with `strlen+5`.

## Common body

`client_field_utf16` is the content of the `client+0x5ec0` field without its
terminator. It is preserved as raw UTF-16LE code units, including unpaired
surrogates. At most 126 content units are accepted, no zero unit is allowed,
and the prefix count is `n = 2 * (units + 1)`, so `n <= 254`. The old low-byte
wrap is rejected rather than reproduced.

```text
n || client UTF-16LE || 00 00 || 01
  || 10 || blob1
  || 10 || blob2
  || [16 raw GUID bytes, only when present]
  || flag
```

The selector byte is fixed to `1`; there is no selector parameter. Selector `2`
is a separate branch with one variable blob and a zero second-blob length; see
[legacy login selector 2](./legacy-login-selector2.md). The selector `3` safe
decoded subset is a separate raw 32-byte field documented in
[legacy login selector 3](./legacy-login-selector3.md); the full Base64 decoder
branch is not implemented. The optional GUID is copied verbatim with no endian
rewrite and no length prefix. The flag is one raw byte with all bits retained.

Body length is `n + 37 + (guid ? 16 : 0)`.

## Frame and outer protection

The explicit header uses command `0x0412`, fixed bytes `+3 = 1`, `+4 = 1`,
caller-supplied `byte0`, `sequence` and `client_dword_5ebc` as the opaque
`+9..+13` value. `byte0` has no hidden default; fixtures use `0x02` from
retained constructor evidence.

`build_selector1_unprotected_frame` is a plain intermediate for offline
inspection only. `build_selector1_protected_frame` protects the **whole**
unprotected body with P28 `protect_level(Level1, body, outer_key,
outer_entropy)` and then uses the P27 frame encoder (`0x1000ddc2`
`lea ecx,[esi+0x5e74]`, `0x1000ddcd` `call 0x10018430`, `0x1000dddf` submit).
The outer `L` is therefore derived from the whole body, not from an inner blob
length; the frame total is `L + 31`, and exactly one wire `0x03` is appended.

`outer_key: &Key16` and `outer_entropy` are explicit machine-caller inputs.
Entropy must be exactly the P28 `P + 3` length for the selected body. The
retained selector-1 path reads the current A+`0x14` and level 1 embeds it; that
slot's local `time(NULL)`/CRT `rand` producer (`FUN_1001b250`) is modelled by
`session_key::frame_key_from_seed` as a seeded function only; the crate still
implements no global RNG, reads no clock and has
no default key.

## Strict boundaries

- Credential input: `wide_count` 16 accepted, 17 rejected; `wide_count` greater
  than the narrow byte length rejected; embedded `0x00` accepted with `strncpy`
  truncation.
- Client field: 126 units accepted; 127 rejected; embedded zero rejected.
- Outer level 1: 91 client units without GUID produce body 221, `L = 232`,
  frame 263; 92 units produce body 223, `L = 240`, and are rejected by the
  level-1 limit. With the optional 16-byte field, 83 units succeed and 84 are
  rejected by the same limit. The unprotected builder can still represent 126
  units; outer protection rejects that body earlier.
- Outer entropy not exactly `P + 3` is a typed error.

## Returned material

`Selector1Body`/`Selector1Frame` carry the caller's `CredentialDigests` back
unchanged as `credential`; `primary()` is the `A+0x24` value and `secondary()`
the `A+0xee` value. Both have no `Debug` or `Display` and are not authentication
state. `0x1000dde4` gates the native writes to `A+0x24`/`A+0xee` on local
submit success (`FUN_1000c830` returning 1), which is still not server
acceptance. The crate writes neither slot and models no session transition.

## Adapter and user inputs

The adapter obtains the narrowed password bytes and wide count, the account
field, both client dwords, the sequence, optional GUID, flag, outer key/entropy,
and the submit index. The user supplies the password and account strings only.

The `0x0400` status-0 response parser exposes separate response-side units and
does not provide the password count. Its effective-selector predicate is
independent of this builder; see
[legacy prelogin response](./legacy-prelogin-response.md). The encrypted frame
receive composition is in
[legacy prelogin receive](./legacy-prelogin-receive.md). The caller still
performs any `CP_ACP` conversion.

## Unknowns

- Actual A+`0x14` key values, cross-path resets and server acceptance remain
  unproven; the seeded model is deterministic and not cryptographic.
- Business roles of the account field, GUID, flag, submit index and both client
  dwords.
- Production `CP_ACP` conversion correctness. A DBCS character count is applied
  as the byte length of the narrowed buffer, exactly as native applies
  `wcslen` to that buffer, so DBCS inputs reproduce the native
  character-count-as-byte-length behaviour; a count above 16 is rejected
  instead of reproducing a native stack over-read, while a count above the
  supplied byte length is rejected as a contradictory input.
- Server acceptance of `0x0412`, response status semantics, and later use of
  the mirrored digests.
- Any real transport, session establishment or login success.

## Synthetic vectors

`tools/reference.py` models the credential split with Python `hashlib.md5`, the
inner blobs with its own no-entropy envelope, and the common body and protected
frame without calling the Rust crate. `examples/fixtures/offline_conversation_vectors.txt`
carries the resulting synthetic body and frame for the offline-conversation
example. No digest value, key byte, nonce or real password is stored in any
tracked file; the example derives its digests from a synthetic fixture password.

All vectors are specification-derived synthetic material, not captures, KATs or
interoperability evidence.

## Out of scope

No selector 3 Base64/decoder path, `CP_ACP` conversion, password UI or credential
collection, real RTX network or server, key lifecycle, session mutation, socket,
DLL execution, login-success result or production authentication. Selector 2
and the safe decoded selector 3 subset are offline composition only and are
described separately; neither is a login attempt. Unverified authentication
remains fail-closed in the real provider.
