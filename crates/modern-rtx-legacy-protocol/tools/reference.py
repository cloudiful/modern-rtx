#!/usr/bin/env python3
"""Independent specification model for the offline legacy protection wrapper.

This model is transcribed from the retained static-analysis algebra. It does
not import, call or compare against the Rust crate, a library or an original
binary. Fixtures produced here are specification-derived synthetic vectors, not
captured frames, known-answer vectors or interoperability evidence.

Usage:
    uv run --no-project --python python3 tools/reference.py --check
    uv run --no-project --python python3 tools/reference.py --generate
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import struct

MASK = 0xFFFF_FFFF
DELTA = 0x9E37_79B9
ROUNDS = 16
KEY = bytes(range(16))
ZERO_KEY = bytes(16)
MAX_RAW_CIPHERTEXT = 8192
MAX_PROTECTED_INPUT = 0xFF2

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def _be_words(data: bytes) -> list[int]:
    return [int.from_bytes(data[i : i + 4], "big") for i in range(0, len(data), 4)]


def _mix(x: int, add: int, other: int, total: int) -> int:
    return (((x >> 5) + other) & MASK) ^ (((x << 4) + add) & MASK) ^ ((total + x) & MASK)


def tea_encrypt_block(block: bytes, key: bytes) -> bytes:
    k = _be_words(key)
    v0 = int.from_bytes(block[:4], "big")
    v1 = int.from_bytes(block[4:], "big")
    total = 0
    for _ in range(ROUNDS):
        total = (total + DELTA) & MASK
        v0 = (v0 + _mix(v1, k[0], k[1], total)) & MASK
        v1 = (v1 + _mix(v0, k[2], k[3], total)) & MASK
    return v0.to_bytes(4, "big") + v1.to_bytes(4, "big")


def tea_decrypt_block(block: bytes, key: bytes) -> bytes:
    k = _be_words(key)
    v0 = int.from_bytes(block[:4], "big")
    v1 = int.from_bytes(block[4:], "big")
    total = (DELTA * ROUNDS) & MASK
    for _ in range(ROUNDS):
        v1 = (v1 - _mix(v0, k[2], k[3], total)) & MASK
        v0 = (v0 - _mix(v1, k[0], k[1], total)) & MASK
        total = (total - DELTA) & MASK
    return v0.to_bytes(4, "big") + v1.to_bytes(4, "big")


def first_round(block: bytes, key: bytes) -> tuple[int, int]:
    k = _be_words(key)
    v0 = int.from_bytes(block[:4], "big")
    v1 = int.from_bytes(block[4:], "big")
    total = DELTA
    v0 = (v0 + _mix(v1, k[0], k[1], total)) & MASK
    v1 = (v1 + _mix(v0, k[2], k[3], total)) & MASK
    return v0, v1


def padding(plaintext_len: int) -> int:
    return (8 - ((plaintext_len + 10) % 8)) % 8


def envelope_len(plaintext_len: int) -> int:
    return plaintext_len + 10 + padding(plaintext_len)


def _encrypt_stream(stream: bytes, key: bytes) -> bytes:
    output = bytearray()
    previous_cipher = bytes(8)
    previous_intermediate = bytes(8)
    for offset in range(0, len(stream), 8):
        plain_block = stream[offset : offset + 8]
        intermediate = bytes(a ^ b for a, b in zip(plain_block, previous_cipher))
        encrypted = tea_encrypt_block(intermediate, key)
        cipher = bytes(a ^ b for a, b in zip(encrypted, previous_intermediate))
        output.extend(cipher)
        previous_intermediate = intermediate
        previous_cipher = cipher
    return bytes(output)


def _decrypt_stream(ciphertext: bytes, key: bytes) -> bytes:
    output = bytearray()
    previous_cipher = bytes(8)
    previous_intermediate = bytes(8)
    for offset in range(0, len(ciphertext), 8):
        cipher = ciphertext[offset : offset + 8]
        staged = bytes(a ^ b for a, b in zip(cipher, previous_intermediate))
        intermediate = tea_decrypt_block(staged, key)
        plain = bytes(a ^ b for a, b in zip(intermediate, previous_cipher))
        output.extend(plain)
        previous_cipher = cipher
        previous_intermediate = intermediate
    return bytes(output)


def build_stream(plaintext: bytes, entropy: bytes) -> bytes:
    pad = padding(len(plaintext))
    if len(entropy) != pad + 3:
        raise ValueError(f"entropy length {len(entropy)} != {pad + 3}")
    return (
        bytes([(entropy[0] & 0xF8) | pad])
        + entropy[1 : 1 + pad]
        + entropy[1 + pad : 1 + pad + 2]
        + plaintext
        + bytes(7)
    )


def protect(plaintext: bytes, key: bytes, entropy: bytes) -> bytes:
    total = envelope_len(len(plaintext))
    if total > MAX_RAW_CIPHERTEXT:
        raise ValueError("ciphertext cap")
    return _encrypt_stream(build_stream(plaintext, entropy), key)


def unprotect(ciphertext: bytes, key: bytes, max_plaintext: int | None = None) -> bytes:
    if len(ciphertext) < 16:
        raise ValueError("ciphertext too short")
    if len(ciphertext) % 8:
        raise ValueError("ciphertext not aligned")
    if len(ciphertext) > MAX_RAW_CIPHERTEXT:
        raise ValueError("ciphertext cap")
    stream = _decrypt_stream(ciphertext, key)
    pad = stream[0] & 0x07
    plain_len = len(ciphertext) - pad - 10
    if plain_len < 0:
        raise ValueError("negative plaintext length")
    if max_plaintext is not None and plain_len > max_plaintext:
        raise ValueError("output limit")
    if any(stream[-7:]):
        raise ValueError("nonzero trailer")
    start = pad + 3
    return stream[start : start + plain_len]


def protect_level(level: int, plaintext: bytes, key: bytes, entropy: bytes) -> bytes:
    if len(plaintext) > MAX_PROTECTED_INPUT:
        raise ValueError("input cap")
    aligned = envelope_len(len(plaintext))
    if level == 1 and aligned > 255 - 17:
        raise ValueError("level 1 limit")
    if level == 2 and aligned > MAX_PROTECTED_INPUT:
        raise ValueError("level 2 limit")
    cipher = protect(plaintext, key, entropy)
    if level == 1:
        return key + bytes([len(cipher)]) + cipher
    return cipher


def unprotect_level(
    level: int, body: bytes, key: bytes | None = None, max_plaintext: int | None = None
) -> bytes:
    if level == 1:
        if len(body) < 17:
            raise ValueError("level 1 body too short")
        return unprotect(body[17:], body[:16], max_plaintext)
    if key is None:
        raise ValueError("level 2 missing key")
    return unprotect(body, key, max_plaintext)


def plaintext_pattern(length: int, seed: int) -> bytes:
    return bytes((seed + 7 * i) & 0xFF for i in range(length))


def entropy_pattern(seed: int, pad: int) -> bytes:
    return bytes((seed + 17 * i) & 0xFF for i in range(pad + 3))


PRELOGIN_COMMAND = 0x0400
MAX_WIDE_CODE_UNITS = 49


def prelogin_dword_body(value: int) -> bytes:
    return bytes([0x01]) + value.to_bytes(4, "big")


def prelogin_wide_body(units: list[int]) -> bytes:
    if len(units) > MAX_WIDE_CODE_UNITS:
        raise ValueError("wide code-unit limit")
    if any(unit == 0 for unit in units):
        raise ValueError("embedded NUL")
    byte_len = 2 * (len(units) + 1)
    return (
        bytes([0x02, byte_len])
        + b"".join(unit.to_bytes(2, "little") for unit in units)
        + b"\x00\x00"
    )


def prelogin_frame(
    byte0: int, byte3: int, byte4: int, sequence: int, client: int, body: bytes
) -> bytes:
    total = 14 + len(body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([byte3, byte4])
        + PRELOGIN_COMMAND.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + client.to_bytes(4, "big")
        + body
        + b"\x03"
    )


def prelogin_protected_frame(
    byte0: int,
    byte3: int,
    byte4: int,
    sequence: int,
    client: int,
    body: bytes,
    key: bytes,
    entropy: bytes,
) -> bytes:
    protected = protect_level(1, body, key, entropy)
    return prelogin_frame(byte0, byte3, byte4, sequence, client, protected)


LOGIN_SELECTOR1_COMMAND = 0x0412
MAX_CREDENTIAL_WIDE_COUNT = 16
MAX_CLIENT_WIDE_UNITS = 126


def selector1_digests(password: bytes, wide_count: int) -> tuple[bytes, bytes]:
    """Model the selector-1 credential digests: strncpy-16 primary, wcslen secondary."""
    if wide_count > MAX_CREDENTIAL_WIDE_COUNT:
        raise ValueError("unsafe digest length")
    if wide_count > len(password):
        raise ValueError("wide count beyond narrow bytes")
    if wide_count == 0 and not password:
        empty = hashlib.md5(b"").digest()
        return empty, empty
    truncated = password.split(b"\x00", 1)[0][:16]
    buffer = truncated.ljust(16, b"\x00")
    return hashlib.md5(buffer).digest(), hashlib.md5(buffer[:wide_count]).digest()


def protect_no_entropy(plaintext: bytes, key: bytes) -> bytes:
    """Native five-argument encrypt2 shape: the wrapper supplies the prefix bytes."""
    return protect(plaintext, key, bytes(padding(len(plaintext)) + 3))


def selector1_inner_blob(raw: bytes, key: bytes) -> bytes:
    return protect_no_entropy(raw, key)


def selector1_body(
    byte0: int,
    sequence: int,
    client_dword_5f40: int,
    client_dword_5ebc: int,
    client_units: list[int],
    guid: bytes | None,
    flag: int,
    password: bytes,
    wide_count: int,
) -> tuple[bytes, tuple[bytes, bytes]]:
    if len(client_units) > MAX_CLIENT_WIDE_UNITS:
        raise ValueError("client wide limit")
    if any(unit == 0 for unit in client_units):
        raise ValueError("embedded client NUL")
    primary, secondary = selector1_digests(password, wide_count)
    raw = client_dword_5f40.to_bytes(4, "big")
    blob1 = selector1_inner_blob(raw, primary)
    blob2 = selector1_inner_blob(raw, secondary)
    n = 2 * (len(client_units) + 1)
    body = (
        bytes([n])
        + b"".join(unit.to_bytes(2, "little") for unit in client_units)
        + b"\x00\x00"
        + bytes([1, 0x10])
        + blob1
        + bytes([0x10])
        + blob2
        + (guid or b"")
        + bytes([flag])
    )
    return body, (primary, secondary)


def selector1_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    body: bytes,
) -> bytes:
    total = 14 + len(body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([1, 1])
        + LOGIN_SELECTOR1_COMMAND.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + client_dword_5ebc.to_bytes(4, "big")
        + body
        + b"\x03"
    )


def selector1_protected_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    body: bytes,
    outer_key: bytes,
    outer_entropy: bytes,
) -> bytes:
    protected = protect_level(1, body, outer_key, outer_entropy)
    return selector1_frame(byte0, sequence, client_dword_5ebc, protected)


LOGIN_SELECTOR2_COMMAND = 0x0412
MAX_SELECTOR2_CONVERTED = 112
MAX_SELECTOR2_CLIENT_UNITS = 126
MAX_SELECTOR2_INNER_CIPHER = 128


def selector2_client_digest(client_units: list[int]) -> bytes:
    if len(client_units) > MAX_SELECTOR2_CLIENT_UNITS:
        raise ValueError("client wide limit")
    if any(unit == 0 for unit in client_units):
        raise ValueError("embedded client NUL")
    return hashlib.md5(
        b"".join(unit.to_bytes(2, "little") for unit in client_units)
    ).digest()


def selector2_inner_plaintext(converted: bytes, client_dword_5f40: int) -> bytes:
    if len(converted) > MAX_SELECTOR2_CONVERTED:
        raise ValueError("converted length")
    if b"\x00" in converted:
        raise ValueError("embedded converted NUL")
    return (
        bytes([len(converted) + 1])
        + converted
        + b"\x00"
        + client_dword_5f40.to_bytes(4, "big")
    )


def selector2_inner_blob(
    converted: bytes,
    client_units: list[int],
    client_dword_5f40: int,
    entropy: bytes,
) -> tuple[bytes, bytes, bytes]:
    digest = selector2_client_digest(client_units)
    plaintext = selector2_inner_plaintext(converted, client_dword_5f40)
    cipher = protect(plaintext, digest, entropy)
    if len(cipher) > MAX_SELECTOR2_INNER_CIPHER:
        raise ValueError("inner cipher too long")
    return digest, plaintext, cipher


def selector2_body(
    byte0: int,
    sequence: int,
    client_dword_5f40: int,
    client_dword_5ebc: int,
    client_units: list[int],
    guid: bytes | None,
    flag: int,
    converted: bytes,
    wide_count: int,
    inner_entropy: bytes,
) -> tuple[bytes, bytes, bytes]:
    if len(client_units) > MAX_SELECTOR2_CLIENT_UNITS:
        raise ValueError("client wide limit")
    if any(unit == 0 for unit in client_units):
        raise ValueError("embedded client NUL")
    if len(converted) > MAX_SELECTOR2_CONVERTED:
        raise ValueError("converted length")
    if b"\x00" in converted:
        raise ValueError("embedded converted NUL")
    if wide_count == 0 and converted:
        raise ValueError("contradictory conversion")
    if len(converted) + 1 > 2 * wide_count + 2:
        raise ValueError("converted capacity")
    digest, _, cipher = selector2_inner_blob(
        converted, client_units, client_dword_5f40, inner_entropy
    )
    n = 2 * (len(client_units) + 1)
    body = (
        bytes([n])
        + b"".join(unit.to_bytes(2, "little") for unit in client_units)
        + b"\x00\x00"
        + bytes([2, len(cipher)])
        + cipher
        + b"\x00"
        + (guid or b"")
        + bytes([flag])
    )
    return body, digest, cipher


def selector2_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    body: bytes,
) -> bytes:
    total = 14 + len(body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([1, 1])
        + LOGIN_SELECTOR2_COMMAND.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + client_dword_5ebc.to_bytes(4, "big")
        + body
        + b"\x03"
    )


def selector2_protected_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    body: bytes,
    outer_key: bytes,
    outer_entropy: bytes,
) -> bytes:
    protected = protect_level(1, body, outer_key, outer_entropy)
    return selector2_frame(byte0, sequence, client_dword_5ebc, protected)


LOGIN_SELECTOR3_COMMAND = 0x0412
MAX_SELECTOR3_DECODED = 32
MAX_SELECTOR3_CLIENT_UNITS = 126
SELECTOR3_BLOB_LEN = 32


def selector3_digest(decoded: bytes) -> bytes:
    if len(decoded) > MAX_SELECTOR3_DECODED:
        raise ValueError("decoded length")
    return hashlib.md5(decoded).digest()


def selector3_blob(decoded: bytes) -> bytes:
    if len(decoded) > SELECTOR3_BLOB_LEN:
        raise ValueError("decoded length")
    return decoded + b"\x00" * (SELECTOR3_BLOB_LEN - len(decoded))


def selector3_body(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    client_units: list[int],
    guid: bytes | None,
    flag: int,
    decoded: bytes,
) -> tuple[bytes, bytes, bytes]:
    if len(client_units) > MAX_SELECTOR3_CLIENT_UNITS:
        raise ValueError("client wide limit")
    if any(unit == 0 for unit in client_units):
        raise ValueError("embedded client NUL")
    if len(decoded) > MAX_SELECTOR3_DECODED:
        raise ValueError("decoded length")
    digest = selector3_digest(decoded)
    blob = selector3_blob(decoded)
    n = 2 * (len(client_units) + 1)
    body = (
        bytes([n])
        + b"".join(unit.to_bytes(2, "little") for unit in client_units)
        + b"\x00\x00"
        + bytes([3, SELECTOR3_BLOB_LEN])
        + blob
        + b"\x00"
        + (guid or b"")
        + bytes([flag])
    )
    return body, digest, blob


def selector3_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    body: bytes,
) -> bytes:
    total = 14 + len(body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([1, 1])
        + LOGIN_SELECTOR3_COMMAND.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + client_dword_5ebc.to_bytes(4, "big")
        + body
        + b"\x03"
    )


def selector3_protected_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    body: bytes,
    outer_key: bytes,
    outer_entropy: bytes,
) -> bytes:
    protected = protect_level(1, body, outer_key, outer_entropy)
    return selector3_frame(byte0, sequence, client_dword_5ebc, protected)


CONTINUATION_080B_COMMAND = 0x080B
CONTINUATION_0800_COMMAND = 0x0800
CONTINUATION_0801_COMMAND = 0x0801
CONTINUATION_0820_COMMAND = 0x0820
CONTINUATION_BYTE3 = 1
CONTINUATION_BYTE4 = 1
MESSAGE_C00_COMMAND = 0x0C00
MESSAGE_0701_COMMAND = 0x0701
MESSAGE_0701_BYTE3 = 1
MESSAGE_0701_BYTE4 = 1


def message_c00_body(
    value_a7: int,
    value_a6: int,
    class_units: list[int],
    message_type_units: list[int],
    sender_units: list[int],
    receiver_units: list[int],
    property_xml_units: list[int],
    opaque_recipient_bytes: bytes,
) -> bytes:
    def counted(units: list[int], prefix_bytes: int) -> bytes:
        raw = b"".join(unit.to_bytes(2, "little") for unit in units) + b"\x00\x00"
        count = len(raw)
        return count.to_bytes(prefix_bytes, "big") + raw

    receiver_tokens = []
    token = []
    for unit in receiver_units:
        if unit == 0x003B:
            receiver_tokens.append(token)
            token = []
        else:
            token.append(unit)
    receiver_tokens.append(token)
    recipient_count = sum(
        1 for item in receiver_tokens if item and item != [0x0060]
    )
    if not 1 <= recipient_count <= 2040:
        raise ValueError("receiver count outside model profile")
    recipient_length = (recipient_count + 7) // 8
    if len(opaque_recipient_bytes) != recipient_length:
        raise ValueError("opaque recipient byte length")

    class_bytes = counted(class_units, 1)
    type_bytes = counted(message_type_units, 2)
    sender_bytes = counted(sender_units, 1)
    receivers_bytes = counted(receiver_units, 2)
    property_bytes = counted(property_xml_units, 2)
    return (
        value_a7.to_bytes(4, "big")
        + value_a6.to_bytes(4, "big")
        + class_bytes
        + type_bytes
        + sender_bytes
        + receivers_bytes
        + bytes([recipient_length])
        + opaque_recipient_bytes
        + property_bytes
    )


def message_c00_frame(
    byte0: int,
    byte3: int,
    byte4: int,
    sequence: int,
    client_dword_5ebc: int,
    protected_body: bytes,
) -> bytes:
    total = 14 + len(protected_body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([byte3, byte4])
        + MESSAGE_C00_COMMAND.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + client_dword_5ebc.to_bytes(4, "big")
        + protected_body
        + b"\x03"
    )


def message_0701_body(
    value_a7: int,
    value_a6: int,
    class_units: list[int],
    message_type_units: list[int],
    sender_units: list[int],
    value_a4: int,
    property_xml_units: list[int],
) -> bytes:
    def counted(units: list[int], prefix_bytes: int) -> bytes:
        raw = b"".join(unit.to_bytes(2, "little") for unit in units) + b"\x00\x00"
        return len(raw).to_bytes(prefix_bytes, "big") + raw

    return (
        value_a7.to_bytes(4, "big")
        + value_a6.to_bytes(4, "big")
        + counted(class_units, 1)
        + counted(message_type_units, 2)
        + counted(sender_units, 1)
        + value_a4.to_bytes(4, "big")
        + counted(property_xml_units, 2)
    )


def message_0701_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    protected_body: bytes,
) -> bytes:
    total = 14 + len(protected_body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([MESSAGE_0701_BYTE3, MESSAGE_0701_BYTE4])
        + MESSAGE_0701_COMMAND.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + client_dword_5ebc.to_bytes(4, "big")
        + protected_body
        + b"\x03"
    )


MAX_C01_FRAME_TOTAL = 8192
MAX_OFFMSG_FIELD_BYTES = 8192
C01_COMMAND = 0x0C01
OFFMSG_MODULE_ASCII = b"Tencent.RTX.OffMsgModule"
OFFMSG_COMMAND_ASCII = b"GET_OFFMSG_TXT_EX3"


def _wide_ascii(value: bytes) -> bytes:
    return b"".join(bytes([byte, 0]) for byte in value)


def _ascii_fold(unit: int) -> int:
    return unit + 0x20 if 0x41 <= unit <= 0x5A else unit


def _selector_units(value: bytes) -> list[int] | None:
    if len(value) % 2:
        return None
    return [value[index] | (value[index + 1] << 8) for index in range(0, len(value), 2)]


def _selector_matches(value: bytes, literal: bytes) -> bool:
    units = _selector_units(value)
    if units is None:
        return False
    expected = list(literal)
    if len(units) not in (len(expected), len(expected) + 1):
        return False
    for got, want in zip(units, expected):
        if got >= 0x80 or _ascii_fold(got) != _ascii_fold(want):
            return False
    return len(units) == len(expected) or units[-1] == 0


OFFMSG_MODULE = _wide_ascii(OFFMSG_MODULE_ASCII)
OFFMSG_COMMAND = _wide_ascii(OFFMSG_COMMAND_ASCII)
OFFMSG_MODULE_UPPER = _wide_ascii(OFFMSG_MODULE_ASCII.upper())
OFFMSG_MODULE_LOWER = _wide_ascii(OFFMSG_MODULE_ASCII.lower())
OFFMSG_MODULE_MIXED = _wide_ascii(b"tEnCeNt.rTx.oFfMsGmOdUlE")
OFFMSG_COMMAND_UPPER = _wide_ascii(OFFMSG_COMMAND_ASCII.upper())
OFFMSG_COMMAND_LOWER = _wide_ascii(OFFMSG_COMMAND_ASCII.lower())
OFFMSG_COMMAND_MIXED = _wide_ascii(b"gEt_OfFmSg_tXt_Ex3")


def offmsg_txt_body(
    f1: int,
    f2: int,
    f3: int,
    f4: int,
    f5: int,
    module: bytes,
    f9: bytes,
    f11: bytes,
    f13: bytes,
    f15: bytes,
    f16: int,
    command: bytes,
    control: int,
    msg_type: bytes,
    receiver: bytes,
    msg_txt: bytes,
    f26: int,
) -> bytes:
    if len(module) > 0xFF or len(f11) > 0xFF or len(f15) > 0xFF:
        raise ValueError("u8 field length")
    if len(f9) > 0xFFFF or len(f13) > 0xFFFF:
        raise ValueError("u16 field length")
    if len(command) > 0xFF or len(msg_type) > 0xFF:
        raise ValueError("u8 field length")
    if len(receiver) > 0xFFFF or len(msg_txt) > 0xFFFF:
        raise ValueError("u16 field length")
    return (
        f1.to_bytes(2, "big")
        + f2.to_bytes(4, "big")
        + f3.to_bytes(2, "big")
        + f4.to_bytes(4, "big")
        + f5.to_bytes(4, "big")
        + bytes([len(module)])
        + module
        + len(f9).to_bytes(2, "big")
        + f9
        + bytes([len(f11)])
        + f11
        + len(f13).to_bytes(2, "big")
        + f13
        + bytes([len(f15)])
        + f15
        + f16.to_bytes(2, "big")
        + bytes([len(command)])
        + command
        + bytes([control])
        + bytes([len(msg_type)])
        + msg_type
        + len(receiver).to_bytes(2, "big")
        + receiver
        + len(msg_txt).to_bytes(2, "big")
        + msg_txt
        + f26.to_bytes(4, "big")
    )


def message_c01_frame(
    byte0: int,
    byte3: int,
    byte4: int,
    sequence: int,
    client_dword_5ebc: int,
    protected_body: bytes,
) -> bytes:
    total = 14 + len(protected_body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([byte3, byte4])
        + C01_COMMAND.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + client_dword_5ebc.to_bytes(4, "big")
        + protected_body
        + b"\x03"
    )


MAX_PROPERTY_XML_ITEMS = 256
MAX_PROPERTY_XML_UNITS = 32766

_PROPERTY_ROOT_OPEN = [ord(c) for c in "<RTXCData>"]
_PROPERTY_ROOT_CLOSE = [ord(c) for c in "</RTXCData>"]
_PROPERTY_ITEM_PREFIX = [ord(c) for c in '<Item Key="']
_PROPERTY_ITEM_MIDDLE = [ord(c) for c in '" Type="String">']
_PROPERTY_ITEM_CLOSE = [ord(c) for c in "</Item>"]
_PROPERTY_ESC_AMP = [ord(c) for c in "&amp;"]
_PROPERTY_ESC_LT = [ord(c) for c in "&lt;"]
_PROPERTY_ESC_GT = [ord(c) for c in "&gt;"]
_PROPERTY_ESC_QUOT = [ord(c) for c in "&quot;"]
_PROPERTY_ESC_TAB = [ord(c) for c in "&#9;"]
_PROPERTY_ESC_LF = [ord(c) for c in "&#10;"]
_PROPERTY_ESC_CR = [ord(c) for c in "&#13;"]


def _property_is_high(unit: int) -> bool:
    return 0xD800 <= unit <= 0xDBFF


def _property_is_low(unit: int) -> bool:
    return 0xDC00 <= unit <= 0xDFFF


def _property_is_xml_bmp(unit: int) -> bool:
    return (
        unit == 0x09
        or unit == 0x0A
        or unit == 0x0D
        or 0x20 <= unit <= 0xD7FF
        or 0xE000 <= unit <= 0xFFFD
    )


def _property_validate_field(units: list[int], item: int, field: str) -> None:
    index = 0
    while index < len(units):
        unit = units[index]
        if unit == 0:
            raise ValueError(f"embedded nul item {item} field {field} index {index}")
        if _property_is_high(unit):
            nxt = units[index + 1] if index + 1 < len(units) else None
            if nxt is None or not _property_is_low(nxt):
                raise ValueError(
                    f"invalid utf16 item {item} field {field} index {index}"
                )
            index += 2
            continue
        if _property_is_low(unit):
            raise ValueError(f"invalid utf16 item {item} field {field} index {index}")
        if not _property_is_xml_bmp(unit):
            raise ValueError(f"invalid xml char item {item} field {field} index {index}")
        index += 1


def _property_escape_key(units: list[int]) -> list[int]:
    out: list[int] = []
    index = 0
    while index < len(units):
        unit = units[index]
        if _property_is_high(unit):
            out.append(unit)
            out.append(units[index + 1])
            index += 2
            continue
        if unit == 0x26:
            out.extend(_PROPERTY_ESC_AMP)
        elif unit == 0x3C:
            out.extend(_PROPERTY_ESC_LT)
        elif unit == 0x3E:
            out.extend(_PROPERTY_ESC_GT)
        elif unit == 0x22:
            out.extend(_PROPERTY_ESC_QUOT)
        elif unit == 0x09:
            out.extend(_PROPERTY_ESC_TAB)
        elif unit == 0x0A:
            out.extend(_PROPERTY_ESC_LF)
        elif unit == 0x0D:
            out.extend(_PROPERTY_ESC_CR)
        else:
            out.append(unit)
        index += 1
    return out


def _property_escape_value(units: list[int]) -> list[int]:
    out: list[int] = []
    index = 0
    while index < len(units):
        unit = units[index]
        if _property_is_high(unit):
            out.append(unit)
            out.append(units[index + 1])
            index += 2
            continue
        if unit == 0x26:
            out.extend(_PROPERTY_ESC_AMP)
        elif unit == 0x3C:
            out.extend(_PROPERTY_ESC_LT)
        elif unit == 0x3E:
            out.extend(_PROPERTY_ESC_GT)
        elif unit == 0x0D:
            out.extend(_PROPERTY_ESC_CR)
        else:
            out.append(unit)
        index += 1
    return out


def build_property_xml(
    items: list[tuple[list[int], list[int]]],
    max_items: int,
    max_output_units: int,
) -> list[int]:
    if max_items > MAX_PROPERTY_XML_ITEMS or max_output_units > MAX_PROPERTY_XML_UNITS:
        raise ValueError("invalid limits")
    if len(items) > max_items:
        raise ValueError("too many items")
    for item_index, (key_units, value_units) in enumerate(items):
        _property_validate_field(key_units, item_index, "key")
        _property_validate_field(value_units, item_index, "value")
    for second in range(1, len(items)):
        for first in range(second):
            if items[first][0] == items[second][0]:
                raise ValueError(f"duplicate key {first} {second}")
    total = len(_PROPERTY_ROOT_OPEN) + len(_PROPERTY_ROOT_CLOSE)
    escaped: list[tuple[list[int], list[int]]] = []
    for key_units, value_units in items:
        ek = _property_escape_key(key_units)
        ev = _property_escape_value(value_units)
        escaped.append((ek, ev))
        total += len(_PROPERTY_ITEM_PREFIX) + len(ek) + len(_PROPERTY_ITEM_MIDDLE) + len(ev) + len(
            _PROPERTY_ITEM_CLOSE
        )
    if total > max_output_units:
        raise ValueError("too long")
    out: list[int] = []
    out.extend(_PROPERTY_ROOT_OPEN)
    for ek, ev in escaped:
        out.extend(_PROPERTY_ITEM_PREFIX)
        out.extend(ek)
        out.extend(_PROPERTY_ITEM_MIDDLE)
        out.extend(ev)
        out.extend(_PROPERTY_ITEM_CLOSE)
    out.extend(_PROPERTY_ROOT_CLOSE)
    assert len(out) == total
    return out


MAX_RTXMSG_XML_UNITS = 32766

_RTXMSG_OPEN_PREFIX = [ord(c) for c in '<RTXMsg Ver="']
_RTXMSG_MIDDLE = [ord(c) for c in '"><Content><Txt>']
_RTXMSG_CLOSE = [ord(c) for c in "</Txt></Content></RTXMsg>"]
_RTXMSG_EXPECTED_VERSION = [0x0031, 0x002E, 0x0030]


def build_rtxmsg_xml(
    version_units: list[int],
    text_units: list[int],
    max_output_units: int,
) -> list[int]:
    if max_output_units > MAX_RTXMSG_XML_UNITS:
        raise ValueError("invalid limits")
    _property_validate_field(version_units, 0, "version")
    if version_units != _RTXMSG_EXPECTED_VERSION:
        raise ValueError("unsupported version")
    _property_validate_field(text_units, 0, "text")
    escaped = _property_escape_value(text_units)
    total = (
        len(_RTXMSG_OPEN_PREFIX)
        + len(version_units)
        + len(_RTXMSG_MIDDLE)
        + len(escaped)
        + len(_RTXMSG_CLOSE)
    )
    if total > max_output_units:
        raise ValueError("too long")
    out: list[int] = []
    out.extend(_RTXMSG_OPEN_PREFIX)
    out.extend(version_units)
    out.extend(_RTXMSG_MIDDLE)
    out.extend(escaped)
    out.extend(_RTXMSG_CLOSE)
    assert len(out) == total
    return out


def continuation_frame(
    byte0: int, sequence: int, client_dword_5ebc: int, command: int, body: bytes
) -> bytes:
    total = 14 + len(body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([CONTINUATION_BYTE3, CONTINUATION_BYTE4])
        + command.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + client_dword_5ebc.to_bytes(4, "big")
        + body
        + b"\x03"
    )


def continuation_080b_body(mode: int) -> bytes:
    if mode == 0:
        raise ValueError("zero mode")
    return bytes([mode])


def continuation_080b_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    mode: int,
    key: bytes,
    entropy: bytes,
) -> bytes:
    protected = protect_level(2, continuation_080b_body(mode), key, entropy)
    return continuation_frame(
        byte0,
        sequence,
        client_dword_5ebc,
        CONTINUATION_080B_COMMAND,
        protected,
    )


def _ntohl_little_endian_store(address: bytes) -> bytes:
    """Model the observed x86 ntohl result followed by a little-endian dword store."""
    raw_dword = struct.unpack("<I", address)[0]
    ntohl_result = int.from_bytes(struct.pack("<I", raw_dword), "big")
    return struct.pack("<I", ntohl_result)


def _htons_little_endian_store(port: int) -> bytes:
    """Model the observed x86 htons result followed by a little-endian word store."""
    host_port = struct.unpack("<H", struct.pack("<H", port))[0]
    htons_result = int.from_bytes(struct.pack("<H", host_port), "big")
    return struct.pack("<H", htons_result)


def continuation_0800_body(host: bytes, local: bytes, port: int) -> bytes:
    return (
        _ntohl_little_endian_store(host)
        + _ntohl_little_endian_store(local)
        + _htons_little_endian_store(port)
    )


def continuation_0800_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    host: bytes,
    local: bytes,
    port: int,
    key: bytes,
    entropy: bytes,
) -> bytes:
    body = continuation_0800_body(host, local, port)
    protected = protect_level(2, body, key, entropy)
    return continuation_frame(
        byte0,
        sequence,
        client_dword_5ebc,
        CONTINUATION_0800_COMMAND,
        protected,
    )


def _continuation_empty_frame(
    byte0: int,
    sequence: int,
    client_dword_5ebc: int,
    command: int,
    key: bytes,
    entropy: bytes,
) -> bytes:
    protected = protect_level(2, b"", key, entropy)
    return continuation_frame(
        byte0, sequence, client_dword_5ebc, command, protected
    )


def _continuation_empty_cases() -> list[tuple]:
    return [
        (
            0x02,
            0x1234,
            0x89AB_CDEF,
            KEY,
            bytes.fromhex("a0a1a2a3a4a5a6a7a8"),
        ),
        (
            0x00,
            0x0000,
            0x0000_0000,
            bytes(range(0x10, 0x20)),
            bytes.fromhex("b0b1b2b3b4b5b6b7b8"),
        ),
        (
            0xFF,
            0xFFFF,
            0xFFFF_FFFF,
            bytes([0xFF]) * 16,
            bytes.fromhex("c0c1c2c3c4c5c6c7c8"),
        ),
    ]


def _continuation_empty_vectors(command: int) -> str:
    lines = [
        "# byte0 sequence client_dword_5ebc key entropy ciphertext frame; synthetic only"
    ]
    for byte0, sequence, client, key, entropy in _continuation_empty_cases():
        frame = _continuation_empty_frame(
            byte0, sequence, client, command, key, entropy
        )
        lines.append(
            f"{byte0:02x} {sequence:04x} {client:08x} {key.hex()} "
            f"{entropy.hex()} {frame[13:-1].hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _continuation_080b_cases() -> list[tuple]:
    return [
        (
            0x02,
            0x1234,
            0x89AB_CDEF,
            0x01,
            KEY,
            bytes.fromhex("a0a1a2a3a4a5a6a7"),
        ),
        (
            0x00,
            0x0000,
            0x0000_0000,
            0x01,
            bytes(range(0x10, 0x20)),
            bytes.fromhex("b0b1b2b3b4b5b6b7"),
        ),
        (
            0xFF,
            0xFFFF,
            0xFFFF_FFFF,
            0xFF,
            bytes([0xFF]) * 16,
            bytes.fromhex("c0c1c2c3c4c5c6c7"),
        ),
    ]


def _continuation_080b_vectors() -> str:
    lines = [
        "# byte0 sequence client_dword_5ebc mode key entropy body protected_frame; synthetic only"
    ]
    for byte0, sequence, client, mode, key, entropy in _continuation_080b_cases():
        body = continuation_080b_body(mode)
        frame = continuation_080b_frame(
            byte0, sequence, client, mode, key, entropy
        )
        lines.append(
            f"{byte0:02x} {sequence:04x} {client:08x} {mode:02x} "
            f"{key.hex()} {entropy.hex()} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _continuation_0800_cases() -> list[tuple]:
    return [
        (
            0x02,
            0x1234,
            0x89AB_CDEF,
            bytes.fromhex("c0000201"),
            bytes.fromhex("c6336402"),
            8080,
            KEY,
            bytes.fromhex("a0a1a2a3a4a5a6"),
        ),
        (
            0x00,
            0x0000,
            0x0000_0000,
            bytes(4),
            bytes(4),
            0,
            bytes(range(0x10, 0x20)),
            bytes.fromhex("b0b1b2b3b4b5b6"),
        ),
        (
            0xFF,
            0xFFFF,
            0xFFFF_FFFF,
            bytes([0xFF]) * 4,
            bytes([0xFF]) * 4,
            0xFFFF,
            bytes([0xFF]) * 16,
            bytes.fromhex("c0c1c2c3c4c5c6"),
        ),
    ]


def _continuation_0800_vectors() -> str:
    lines = [
        "# byte0 sequence client_dword_5ebc host local port key entropy body protected_frame; synthetic only"
    ]
    for (
        byte0,
        sequence,
        client,
        host,
        local,
        port,
        key,
        entropy,
    ) in _continuation_0800_cases():
        body = continuation_0800_body(host, local, port)
        frame = continuation_0800_frame(
            byte0, sequence, client, host, local, port, key, entropy
        )
        lines.append(
            f"{byte0:02x} {sequence:04x} {client:08x} {host.hex()} {local.hex()} "
            f"{port:04x} {key.hex()} {entropy.hex()} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


RECEIVE_0400_COMMAND = 0x0400


def receive0400_frame(
    byte0: int,
    byte3: int,
    byte4: int,
    sequence: int,
    opaque: int,
    body: bytes,
) -> bytes:
    total = 14 + len(body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([byte3, byte4])
        + RECEIVE_0400_COMMAND.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + opaque.to_bytes(4, "big")
        + body
        + b"\x03"
    )


def receive0400_body(mode: int, key: bytes, plaintext: bytes, entropy: bytes) -> bytes:
    cipher = protect(plaintext, key, entropy)
    if mode == 1:
        return key + bytes([len(cipher) & 0xFF]) + cipher
    if mode == 2:
        return cipher
    raise ValueError(f"unknown receive mode {mode}")


def receive0400_case(
    mode: int,
    byte0: int,
    byte3: int,
    byte4: int,
    sequence: int,
    opaque: int,
    key: bytes,
    plaintext: bytes,
    entropy: bytes,
) -> tuple[bytes, bytes]:
    body = receive0400_body(mode, key, plaintext, entropy)
    frame = receive0400_frame(byte0, byte3, byte4, sequence, opaque, body)
    return body, frame


RECEIVE_0412_COMMAND = 0x0412
MAX_0412_BODY = 0xFF2
MAX_0412_TOTAL = 0x1000
MAX_0412_PLAINTEXT = 0x1200
PRIMARY_0412_MATERIAL_LEN = 20


def receive0412_frame(
    byte0: int,
    byte3: int,
    byte4: int,
    sequence: int,
    opaque: int,
    body: bytes,
) -> bytes:
    total = 14 + len(body)
    return (
        bytes([byte0])
        + total.to_bytes(2, "big")
        + bytes([byte3, byte4])
        + RECEIVE_0412_COMMAND.to_bytes(2, "big")
        + sequence.to_bytes(2, "big")
        + opaque.to_bytes(4, "big")
        + body
        + b"\x03"
    )


def receive0412_body(plaintext: bytes, key: bytes, entropy: bytes) -> bytes:
    return b"\x00" + protect_level(2, plaintext, key, entropy)


def receive0412_case(
    byte0: int,
    byte3: int,
    byte4: int,
    sequence: int,
    opaque: int,
    key: bytes,
    plaintext: bytes,
    entropy: bytes,
) -> tuple[bytes, bytes]:
    body = receive0412_body(plaintext, key, entropy)
    frame = receive0412_frame(byte0, byte3, byte4, sequence, opaque, body)
    return body, frame


def receive0412_decrypt(frame: bytes, key: bytes, max_plaintext: int) -> bytes:
    if max_plaintext > MAX_0412_PLAINTEXT:
        raise ValueError("output limit")
    if len(frame) < 14:
        raise ValueError("short frame")
    total = int.from_bytes(frame[1:3], "big")
    if total < 14 or total != len(frame):
        raise ValueError("bad total")
    if total > MAX_0412_TOTAL:
        raise ValueError("frame over limit")
    if frame[total - 1] != 3:
        raise ValueError("bad terminator")
    if frame[5:7] != RECEIVE_0412_COMMAND.to_bytes(2, "big"):
        raise ValueError("unsupported command")
    body = frame[13 : total - 1]
    if len(body) > MAX_0412_BODY:
        raise ValueError("body over limit")
    if not body:
        raise ValueError("empty body")
    if body[0] != 0:
        raise ValueError("nonzero prefix")
    return unprotect_level(2, body[1:], key, max_plaintext)


def p31_status0_plaintext(units: list[int], first: int, second: int, selector: int) -> bytes:
    n = 2 * (len(units) + 1)
    return (
        bytes([0])
        + first.to_bytes(4, "big")
        + bytes([n])
        + b"".join(unit.to_bytes(2, "little") for unit in units)
        + b"\x00\x00"
        + second.to_bytes(4, "big")
        + bytes([selector])
    )


def _tea_lines() -> list[str]:
    cases = [
        (ZERO_KEY, bytes(8), "zero key and zero block"),
        (KEY, bytes.fromhex("0123456789abcdef"), "nonzero big-endian key and block"),
        (bytes([0xFF]) * 16, bytes([0xFF]) * 8, "all-ones overflow block"),
        (bytes.fromhex("00112233445566778899aabbccddeeff"), bytes.fromhex("8000000000000001"), "high-bit words"),
    ]
    lines = ["# synthetic specification-derived TEA16 vectors; not captures or KAT"]
    for key, block, label in cases:
        cipher = tea_encrypt_block(block, key)
        assert tea_decrypt_block(cipher, key) == block, label
        lines.append(f"{key.hex()} {block.hex()} {cipher.hex()}  # {label}")
    return lines


def _envelope_lines() -> list[str]:
    lengths = [0, 1, 6, 7, 8, 15, 16, 17, 40]
    lines = ["# key entropy plain cipher; '-' is an empty plaintext; synthetic only"]
    for index, length in enumerate(lengths):
        pad = padding(length)
        entropy = entropy_pattern(0x20 + index, pad)
        plaintext = plaintext_pattern(length, 0x40 + index)
        cipher = protect(plaintext, KEY, entropy)
        assert len(cipher) == envelope_len(length)
        assert unprotect(cipher, KEY) == plaintext
        lines.append(
            f"{KEY.hex()} {entropy.hex()} {plaintext.hex() or '-'} {cipher.hex()}"
        )
    return lines


def _level_lines(level: int, lengths: list[int]) -> list[str]:
    lines = [f"# key entropy plain body; synthetic level {level} vectors"]
    for index, length in enumerate(lengths):
        pad = padding(length)
        entropy = entropy_pattern(0x60 + index + level * 0x10, pad)
        plaintext = plaintext_pattern(length, 0x30 + index)
        body = protect_level(level, plaintext, KEY, entropy)
        assert unprotect_level(level, body, KEY) == plaintext
        lines.append(f"{KEY.hex()} {entropy.hex()} {plaintext.hex() or '-'} {body.hex()}")
    return lines


def _prelogin_records() -> list[tuple[str, str, bytes, bytes]]:
    byte0, byte3, byte4, sequence, client = 0x02, 0x00, 0x00, 0x1234, 0x89AB_CDEF
    cases = [
        ("dword", "01020304", prelogin_dword_body(0x01020304)),
        ("wide", "00410042", prelogin_wide_body([0x0041, 0x0042])),
        ("wide", "-", prelogin_wide_body([])),
        ("wide", "4f60597d", prelogin_wide_body([0x4F60, 0x597D])),
        ("wide", "d83dde00", prelogin_wide_body([0xD83D, 0xDE00])),
        ("wide", "d800", prelogin_wide_body([0xD800])),
        ("wide", "".join(f"{unit:04x}" for unit in range(1, 50)), prelogin_wide_body(list(range(1, 50)))),
    ]
    records = []
    for kind, value, body in cases:
        frame = prelogin_frame(byte0, byte3, byte4, sequence, client, body)
        records.append((kind, value, body, frame))
    return records


def _prelogin_vectors() -> str:
    lines = [
        "# kind value byte0 byte3 byte4 sequence client body frame; synthetic only"
    ]
    for kind, value, body, frame in _prelogin_records():
        lines.append(
            f"{kind} {value} 02 00 00 1234 89abcdef {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _prelogin_protected_vectors() -> str:
    byte0, byte3, byte4, sequence, client = 0x02, 0x00, 0x00, 0x1234, 0x89AB_CDEF
    cases = [
        ("dword", "01020304", prelogin_dword_body(0x01020304), 0xC0),
        ("wide", "00410042", prelogin_wide_body([0x0041, 0x0042]), 0xC1),
        ("wide", "-", prelogin_wide_body([]), 0xC2),
    ]
    lines = [
        "# kind value byte0 byte3 byte4 sequence client key entropy body protected-frame; synthetic only"
    ]
    for kind, value, body, seed in cases:
        entropy = entropy_pattern(seed, padding(len(body)))
        frame = prelogin_protected_frame(
            byte0, byte3, byte4, sequence, client, body, KEY, entropy
        )
        lines.append(
            f"{kind} {value} 02 00 00 1234 89abcdef {KEY.hex()} {entropy.hex()} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _receive0400_vectors() -> str:
    ab = bytes.fromhex("0001020304064100420000000506070800")
    large_p31 = p31_status0_plaintext(list(range(1, 127)), 0x0102_0304, 0x0506_0708, 0)
    cases = [
        (1, 0x10, ab),
        (2, 0x20, ab),
        (1, 0x30, large_p31),
        (2, 0x40, plaintext_pattern(4070, 0x40)),
        (1, 0x50, plaintext_pattern(4054, 0x50)),
        (1, 0x60, b""),
        (2, 0x70, b""),
    ]
    lines = [
        "# mode byte0 byte3 byte4 sequence opaque key entropy flag plaintext body frame; synthetic only"
    ]
    for mode, seed, plaintext in cases:
        entropy = entropy_pattern(seed, padding(len(plaintext)))
        body, frame = receive0400_case(
            mode,
            0x7E,
            0x11,
            0x22,
            0x1234,
            0x89AB_CDEF,
            KEY,
            plaintext,
            entropy,
        )
        flag = 1 if mode == 1 else 0
        lines.append(
            f"{mode} 7e 11 22 1234 89abcdef {KEY.hex()} {entropy.hex()} {flag} "
            f"{plaintext.hex() or '-'} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _prelogin_status1_vectors() -> str:
    lines = ["# host tcp_port udp_port key entropy plaintext body frame; synthetic only"]
    for seed, (host, tcp, udp) in enumerate([
        (0xc0000201, 8080, 8081), (0, 0, 0), (0xffffffff, 0xffff, 0xffff)
    ], 0x81):
        plaintext = b"\x01" + host.to_bytes(4, "big") + tcp.to_bytes(2, "big") + udp.to_bytes(2, "big")
        entropy = entropy_pattern(seed, padding(len(plaintext)))
        body, frame = receive0400_case(
            2, 0x7e, 0x11, 0x22, 0x1234, 0x89abcdef, KEY, plaintext, entropy
        )
        lines.append(
            f"{host:08x} {tcp:04x} {udp:04x} {KEY.hex()} {entropy.hex()} "
            f"{plaintext.hex()} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _receive0412_vectors() -> str:
    cases = [
        bytes.fromhex("00414243"),
        bytes.fromhex("014142"),
        bytes.fromhex("ff0003"),
        b"",
        plaintext_pattern(4070, 0x50),
    ]
    lines = [
        "# byte0 byte3 byte4 sequence opaque key entropy prefix plaintext body frame; synthetic only"
    ]
    for index, plaintext in enumerate(cases):
        entropy = entropy_pattern(0x80 + index, padding(len(plaintext)))
        body, frame = receive0412_case(
            0x7E,
            0x11,
            0x22,
            0x1234,
            0x89AB_CDEF,
            KEY,
            plaintext,
            entropy,
        )
        assert body[0] == 0
        lines.append(
            f"7e 11 22 1234 89abcdef {KEY.hex()} {entropy.hex()} 00 "
            f"{plaintext.hex() or '-'} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _primary_0412_material_cases() -> list[tuple]:
    return [
        (
            "ordinary",
            0x7E,
            0x11,
            0x22,
            0x2345,
            0x89AB_CDEF,
            KEY,
            bytes.fromhex("00112233000102030405060708090a0b0c0d0e0f"),
        ),
        (
            "first_one",
            0x7E,
            0x11,
            0x22,
            0x3456,
            0x7654_3210,
            bytes(range(0x10, 0x20)),
            bytes.fromhex("01020304101112131415161718191a1b1c1d1e1f"),
        ),
        (
            "minimum",
            0x7E,
            0x11,
            0x22,
            0x4567,
            0xDEAD_BEEF,
            bytes(range(0x20, 0x30)),
            bytes(PRIMARY_0412_MATERIAL_LEN),
        ),
        (
            "maximum",
            0x7E,
            0x11,
            0x22,
            0x5678,
            0x0102_0304,
            bytes(range(0x30, 0x40)),
            bytes([0xFF]) * PRIMARY_0412_MATERIAL_LEN,
        ),
    ]


def _primary_0412_material_vectors() -> str:
    lines = [
        "# label byte0 byte3 byte4 sequence inbound_opaque decrypt_key entropy prefix plaintext body frame; synthetic only"
    ]
    for index, (
        label,
        byte0,
        byte3,
        byte4,
        sequence,
        opaque,
        decrypt_key,
        plaintext,
    ) in enumerate(_primary_0412_material_cases()):
        entropy = entropy_pattern(0xA0 + index, padding(len(plaintext)))
        body, frame = receive0412_case(
            byte0,
            byte3,
            byte4,
            sequence,
            opaque,
            decrypt_key,
            plaintext,
            entropy,
        )
        assert body[0] == 0
        assert len(plaintext) == PRIMARY_0412_MATERIAL_LEN
        assert opaque != int.from_bytes(plaintext[:4], "big")
        lines.append(
            f"{label} {byte0:02x} {byte3:02x} {byte4:02x} {sequence:04x} "
            f"{opaque:08x} {decrypt_key.hex()} {entropy.hex()} 00 "
            f"{plaintext.hex()} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


OFFLINE_CONVERSATION_KEY = KEY
OFFLINE_CONVERSATION_REPLY_KEY = bytes(range(0x10, 0x20))
OFFLINE_CONVERSATION_WRONG_KEY = bytes([0xA5]) * 16


def _offline_conversation_vectors() -> str:
    prelogin_body = prelogin_dword_body(0x0102_0304)
    prelogin_entropy = entropy_pattern(0x30, padding(len(prelogin_body)))
    prelogin_frame_bytes = prelogin_protected_frame(
        0x7E,
        0x11,
        0x22,
        0x1234,
        0x89AB_CDEF,
        prelogin_body,
        OFFLINE_CONVERSATION_KEY,
        prelogin_entropy,
    )

    status0 = p31_status0_plaintext(
        [0x0041, 0x0042], 0x0102_0304, 0x0506_0708, 0
    )
    receive0400_entropy = entropy_pattern(0x40, padding(len(status0)))
    _, receive0400_frame = receive0400_case(
        2,
        0x7E,
        0x11,
        0x22,
        0x1234,
        0x89AB_CDEF,
        OFFLINE_CONVERSATION_KEY,
        status0,
        receive0400_entropy,
    )

    client_units = [0x0043, 0x0044]
    guid = bytes.fromhex("00112233445566778899aabbccddeeff")
    password = b"AB"
    password_wide_count = 2
    selector_body, _ = selector1_body(
        0x7E,
        0x2345,
        0x1122_3344,
        0x5566_7788,
        client_units,
        guid,
        0xA5,
        password,
        password_wide_count,
    )
    selector_outer_entropy = entropy_pattern(0x60, padding(len(selector_body)))
    selector_frame = selector1_protected_frame(
        0x7E,
        0x2345,
        0x5566_7788,
        selector_body,
        OFFLINE_CONVERSATION_KEY,
        selector_outer_entropy,
    )

    reply_plaintext = bytes.fromhex("014142")
    reply_entropy = entropy_pattern(0x70, padding(len(reply_plaintext)))
    _, reply_frame = receive0412_case(
        0x7E,
        0x11,
        0x22,
        0x1234,
        0x89AB_CDEF,
        OFFLINE_CONVERSATION_REPLY_KEY,
        reply_plaintext,
        reply_entropy,
    )
    empty_reply_entropy = entropy_pattern(0x72, padding(0))
    _, empty_reply_frame = receive0412_case(
        0x7E,
        0x11,
        0x22,
        0x1234,
        0x89AB_CDEF,
        OFFLINE_CONVERSATION_REPLY_KEY,
        b"",
        empty_reply_entropy,
    )

    lines = [
        "[meta]",
        "version=1",
        "schema=offline-conversation-v1",
        "",
        "[prelogin]",
        "byte0=7e",
        "byte3=11",
        "byte4=22",
        "sequence=1234",
        "client_dword=89abcdef",
        "field_kind=dword",
        "field_value=01020304",
        f"key={OFFLINE_CONVERSATION_KEY.hex()}",
        f"entropy={prelogin_entropy.hex()}",
        f"expected_body={prelogin_body.hex()}",
        f"expected_frame={prelogin_frame_bytes.hex()}",
        "",
        "[receive0400]",
        "mode=2",
        "caller_flag=0",
        "selector_state=00",
        "byte0=7e",
        "byte3=11",
        "byte4=22",
        "sequence=1234",
        "opaque=89abcdef",
        f"key={OFFLINE_CONVERSATION_KEY.hex()}",
        f"entropy={receive0400_entropy.hex()}",
        "max_plaintext=1200",
        f"plaintext={status0.hex()}",
        "first_u32=01020304",
        "second_u32=05060708",
        "selector_byte=00",
        "effective_selector=01",
        "wide_byte_len=06",
        "wide_units=00410042",
        f"expected_frame={receive0400_frame.hex()}",
        "",
        "[selector1]",
        "byte0=7e",
        "sequence=2345",
        "client_dword_5f40=11223344",
        "client_dword_5ebc=55667788",
        "client_units=00430044",
        f"guid={guid.hex()}",
        "flag=a5",
        f"password={password.hex()}",
        f"password_wide_count={password_wide_count:02x}",
        f"outer_key={OFFLINE_CONVERSATION_KEY.hex()}",
        f"outer_entropy={selector_outer_entropy.hex()}",
        f"expected_body={selector_body.hex()}",
        f"expected_frame={selector_frame.hex()}",
        "",
        "[receive0412]",
        "byte0=7e",
        "byte3=11",
        "byte4=22",
        "sequence=1234",
        "opaque=89abcdef",
        f"key={OFFLINE_CONVERSATION_REPLY_KEY.hex()}",
        f"entropy={reply_entropy.hex()}",
        "max_plaintext=1200",
        "prefix=00",
        f"plaintext={reply_plaintext.hex()}",
        f"expected_frame={reply_frame.hex()}",
        f"empty_plaintext_entropy={empty_reply_entropy.hex()}",
        f"empty_plaintext_expected_frame={empty_reply_frame.hex()}",
        f"wrong_key={OFFLINE_CONVERSATION_WRONG_KEY.hex()}",
        "",
    ]
    return "\n".join(lines)


def _selector1_units(value: str) -> list[int]:
    if value == "-":
        return []
    return [int(value[i : i + 4], 16) for i in range(0, len(value), 4)]


def _selector1_guid(value: str) -> bytes | None:
    return None if value == "-" else bytes.fromhex(value)


def _selector2_units(value: str) -> list[int]:
    if value == "-":
        return []
    return [int(value[i : i + 4], 16) for i in range(0, len(value), 4)]


def _selector2_guid(value: str) -> bytes | None:
    return None if value == "-" else bytes.fromhex(value)


def _selector2_cases() -> list[tuple]:
    guid = bytes.fromhex("00112233445566778899aabbccddeeff")
    return [
        (0x02, 0x1234, 0x0102_0304, 0x89AB_CDEF, [0x0043, 0x0044], None, 0xA5, b"AB", 2, 0x10),
        (0x02, 0x1234, 0x0102_0304, 0x89AB_CDEF, [0x0043, 0x0044], guid, 0x00, b"AB", 2, 0x20),
        (0x02, 0x4321, 0xDEAD_BEEF, 0x0102_0304, [], None, 0xFF, b"", 0, 0x30),
        (0x02, 0x0001, 0x0000_0000, 0x0000_0000, [0x4F60, 0x597D], None, 0x5A, bytes.fromhex("82a0"), 1, 0x40),
        (0x02, 0x2222, 0x1122_3344, 0x5566_7788, [0xD83D, 0xDE00], guid, 0x7E, b"ABCDEFGH", 8, 0x50),
        (0x02, 0x3333, 0x0102_0304, 0x89AB_CDEF, [0x0043, 0x0044], None, 0x11, bytes(range(1, 113)), 112, 0x60),
    ]


def _selector2_digest_vectors() -> str:
    lines = ["# client_units digest; synthetic only"]
    for units in [
        [],
        [0x0043, 0x0044],
        [0x4F60, 0x597D],
        [0xD83D, 0xDE00],
        [0xD800],
        list(range(1, 127)),
    ]:
        digest = selector2_client_digest(units)
        units_hex = "".join(f"{unit:04x}" for unit in units) or "-"
        lines.append(f"{units_hex} {digest.hex()}")
    return "\n".join(lines) + "\n"


def _selector2_body_vectors() -> str:
    lines = [
        "# byte0 seq c5f40 c5ebc client_units guid flag converted wide_count innerEntropy digest body frame; synthetic only"
    ]
    for (
        byte0,
        sequence,
        client_dword_5f40,
        client_dword_5ebc,
        client_units,
        guid,
        flag,
        converted,
        wide_count,
        inner_seed,
    ) in _selector2_cases():
        inner_plain = selector2_inner_plaintext(converted, client_dword_5f40)
        inner_entropy = entropy_pattern(inner_seed, padding(len(inner_plain)))
        body, digest, _ = selector2_body(
            byte0,
            sequence,
            client_dword_5f40,
            client_dword_5ebc,
            client_units,
            guid,
            flag,
            converted,
            wide_count,
            inner_entropy,
        )
        frame = selector2_frame(byte0, sequence, client_dword_5ebc, body)
        units_hex = "".join(f"{unit:04x}" for unit in client_units) or "-"
        guid_hex = guid.hex() if guid else "-"
        lines.append(
            f"{byte0:02x} {sequence:04x} {client_dword_5f40:08x} {client_dword_5ebc:08x} "
            f"{units_hex} {guid_hex} {flag:02x} {converted.hex() or '-'} {wide_count} "
            f"{inner_entropy.hex()} {digest.hex()} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _selector2_protected_vectors() -> str:
    lines = [
        "# byte0 seq c5f40 c5ebc client_units guid flag converted wide_count innerEntropy outerKey outerEntropy digest body protectedFrame; synthetic only"
    ]
    for index, (
        byte0,
        sequence,
        client_dword_5f40,
        client_dword_5ebc,
        client_units,
        guid,
        flag,
        converted,
        wide_count,
        inner_seed,
    ) in enumerate(_selector2_cases()):
        inner_plain = selector2_inner_plaintext(converted, client_dword_5f40)
        inner_entropy = entropy_pattern(inner_seed, padding(len(inner_plain)))
        body, digest, _ = selector2_body(
            byte0,
            sequence,
            client_dword_5f40,
            client_dword_5ebc,
            client_units,
            guid,
            flag,
            converted,
            wide_count,
            inner_entropy,
        )
        outer_entropy = entropy_pattern(0xE0 + index, padding(len(body)))
        frame = selector2_protected_frame(
            byte0, sequence, client_dword_5ebc, body, KEY, outer_entropy
        )
        units_hex = "".join(f"{unit:04x}" for unit in client_units) or "-"
        guid_hex = guid.hex() if guid else "-"
        lines.append(
            f"{byte0:02x} {sequence:04x} {client_dword_5f40:08x} {client_dword_5ebc:08x} "
            f"{units_hex} {guid_hex} {flag:02x} {converted.hex() or '-'} {wide_count} "
            f"{inner_entropy.hex()} {KEY.hex()} {outer_entropy.hex()} {digest.hex()} "
            f"{body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _selector3_units(value: str) -> list[int]:
    if value == "-":
        return []
    return [int(value[i : i + 4], 16) for i in range(0, len(value), 4)]


def _selector3_guid(value: str) -> bytes | None:
    return None if value == "-" else bytes.fromhex(value)


def _selector3_cases() -> list[tuple]:
    guid = bytes.fromhex("00112233445566778899aabbccddeeff")
    return [
        (0x02, 0x1234, 0x89AB_CDEF, [], None, 0x00, b""),
        (0x02, 0x1234, 0x89AB_CDEF, [0x0043, 0x0044], None, 0x00, bytes.fromhex("010203")),
        (0x02, 0x4321, 0x0102_0304, [0x0043, 0x0044], guid, 0xA5, bytes.fromhex("010203")),
        (0x02, 0x0001, 0x0000_0000, [0x4F60, 0x597D], None, 0xFF, bytes(range(32))),
        (0x02, 0x2222, 0x1122_3344, [0xD800], guid, 0x7E, bytes.fromhex("ff0080")),
    ]


def _selector3_digest_vectors() -> str:
    lines = ["# decoded digest; '-' is empty; synthetic only"]
    for decoded in [
        b"",
        bytes.fromhex("010203"),
        bytes(range(32)),
        bytes(32),
        bytes.fromhex("ff0080"),
    ]:
        lines.append(f"{decoded.hex() or '-'} {selector3_digest(decoded).hex()}")
    return "\n".join(lines) + "\n"


def _selector3_body_vectors() -> str:
    lines = [
        "# byte0 seq c5ebc client_units guid flag decoded digest body frame; synthetic only"
    ]
    for byte0, sequence, client_5ebc, client_units, guid, flag, decoded in _selector3_cases():
        body, digest, _ = selector3_body(
            byte0, sequence, client_5ebc, client_units, guid, flag, decoded
        )
        frame = selector3_frame(byte0, sequence, client_5ebc, body)
        units_hex = "".join(f"{unit:04x}" for unit in client_units) or "-"
        guid_hex = guid.hex() if guid else "-"
        lines.append(
            f"{byte0:02x} {sequence:04x} {client_5ebc:08x} {units_hex} {guid_hex} "
            f"{flag:02x} {decoded.hex() or '-'} {digest.hex()} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _selector3_protected_vectors() -> str:
    lines = [
        "# byte0 seq c5ebc client_units guid flag decoded outerKey outerEntropy digest body protectedFrame; synthetic only"
    ]
    for index, (
        byte0,
        sequence,
        client_5ebc,
        client_units,
        guid,
        flag,
        decoded,
    ) in enumerate(_selector3_cases()):
        body, digest, _ = selector3_body(
            byte0, sequence, client_5ebc, client_units, guid, flag, decoded
        )
        outer_entropy = entropy_pattern(0xF0 + index, padding(len(body)))
        frame = selector3_protected_frame(
            byte0, sequence, client_5ebc, body, KEY, outer_entropy
        )
        units_hex = "".join(f"{unit:04x}" for unit in client_units) or "-"
        guid_hex = guid.hex() if guid else "-"
        lines.append(
            f"{byte0:02x} {sequence:04x} {client_5ebc:08x} {units_hex} {guid_hex} "
            f"{flag:02x} {decoded.hex() or '-'} {KEY.hex()} {outer_entropy.hex()} "
            f"{digest.hex()} {body.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _prelogin_body(kind: str, value: str) -> bytes:
    if kind == "dword":
        return prelogin_dword_body(int(value, 16))
    if kind == "wide":
        units = [] if value == "-" else [
            int(value[i : i + 4], 16) for i in range(0, len(value), 4)
        ]
        return prelogin_wide_body(units)
    raise ValueError(f"unknown prelogin kind {kind}")


def _c00_units(value: str) -> list[int]:
    return [ord(char) for char in value]


def _c00_units_hex(units: list[int]) -> str:
    return "".join(f"{unit:04x}" for unit in units) or "-"


def _parse_c00_units(value: str) -> list[int]:
    if value == "-":
        return []
    return [int(value[index : index + 4], 16) for index in range(0, len(value), 4)]


def _c00_receiver_units(tokens: list[str]) -> list[int]:
    units = []
    for index, token in enumerate(tokens):
        if index:
            units.append(0x003B)
        units.extend(_c00_units(token))
    return units


def _message_c00_cases() -> list[tuple]:
    canonical_xml = _c00_units(
        '<RTXCData><Item Key="Content" Type="String">hello</Item></RTXCData>'
    )
    return [
        (
            "minimal",
            0x02,
            0x7A,
            0x80,
            0x1234,
            0x89AB_CDEF,
            0x1122_3344,
            0x5566_7788,
            [],
            [],
            [],
            [0x0061],
            [],
            bytes.fromhex("01"),
        ),
        (
            "canonical_looking_xml",
            0x00,
            0x01,
            0xFE,
            0x0001,
            0x0102_0304,
            0xA1B2_C3D4,
            0x1020_3040,
            _c00_units("Tencent.RTX.Session"),
            _c00_units("RTX__MSG_TYPE_SESSION"),
            _c00_units("sender"),
            _c00_receiver_units(["alice", "bob"]),
            canonical_xml,
            bytes.fromhex("a5"),
        ),
        (
            "receivers_8",
            0x02,
            0x11,
            0x22,
            0x2222,
            0x3344_5566,
            0x0000_0000,
            0xFFFF_FFFF,
            _c00_units("class"),
            _c00_units("type"),
            _c00_units("owner"),
            _c00_receiver_units([f"r{i}" for i in range(8)]),
            _c00_units("<Item>eight</Item>"),
            bytes.fromhex("00"),
        ),
        (
            "receivers_9",
            0xFF,
            0xFE,
            0xFD,
            0xABCD,
            0xFEDC_BA98,
            0x0000_0001,
            0x8000_0000,
            _c00_units("Tencent.RTX.MDSession"),
            _c00_units("RTX__MSG_TYPE_MDS"),
            _c00_units("owner-id"),
            _c00_receiver_units([f"u{i}" for i in range(9)]),
            _c00_units("<Item>nine</Item>"),
            bytes.fromhex("a55a"),
        ),
        (
            "utf16_code_unit_edges",
            0x7E,
            0x03,
            0x00,
            0x4567,
            0x7654_3210,
            0xDEAD_BEEF,
            0x0123_4567,
            [0x00E9, 0xD800],
            [0xDFFF, 0x0003],
            [0x4E2D],
            [0x0061, 0x003B, 0x0060, 0x003B, 0x4E2D],
            [0x0003, 0x4E2D, 0xD800],
            bytes.fromhex("fe"),
        ),
        (
            "numeric_extremes",
            0xFF,
            0x00,
            0xFF,
            0xFFFF,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            0x0000_0000,
            [0xFFFF],
            [0x7FFF],
            [],
            _c00_receiver_units(["max", "min", "edge"]),
            [0x003C, 0x0003, 0x003E],
            bytes.fromhex("ff"),
        ),
    ]


def _message_c00_vectors() -> str:
    lines = [
        "# name byte0 byte3 byte4 sequence client_dword_5ebc value_a7 value_a6 class message_type sender receivers property_xml opaque key entropy plaintext cipher frame; synthetic only"
    ]
    for index, case in enumerate(_message_c00_cases()):
        (
            name,
            byte0,
            byte3,
            byte4,
            sequence,
            client,
            value_a7,
            value_a6,
            class_units,
            message_type_units,
            sender_units,
            receiver_units,
            property_xml_units,
            opaque,
        ) = case
        plaintext = message_c00_body(
            value_a7,
            value_a6,
            class_units,
            message_type_units,
            sender_units,
            receiver_units,
            property_xml_units,
            opaque,
        )
        entropy = entropy_pattern(0x70 + index, padding(len(plaintext)))
        cipher = protect_level(2, plaintext, KEY, entropy)
        frame = message_c00_frame(byte0, byte3, byte4, sequence, client, cipher)
        lines.append(
            f"{name} {byte0:02x} {byte3:02x} {byte4:02x} {sequence:04x} {client:08x} "
            f"{value_a7:08x} {value_a6:08x} {_c00_units_hex(class_units)} "
            f"{_c00_units_hex(message_type_units)} {_c00_units_hex(sender_units)} "
            f"{_c00_units_hex(receiver_units)} {_c00_units_hex(property_xml_units)} "
            f"{opaque.hex()} {KEY.hex()} {entropy.hex()} {plaintext.hex()} {cipher.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _message_0701_cases() -> list[tuple]:
    canonical_xml = _c00_units(
        '<RTXCData><Item Key="Content" Type="String">hello</Item></RTXCData>'
    )
    return [
        (
            "minimal",
            0x02,
            0x1234,
            0x89AB_CDEF,
            0x1122_3344,
            0x5566_7788,
            [],
            [],
            [],
            0x0000_0001,
            [],
        ),
        (
            "caller_xml_like",
            0x00,
            0x0001,
            0x0102_0304,
            0x0000_0000,
            0xFFFF_FFFF,
            _c00_units("class"),
            _c00_units("type"),
            _c00_units("sender"),
            0x1234_5678,
            canonical_xml,
        ),
        (
            "utf16_code_unit_edges",
            0xFF,
            0xFFFF,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            0x0000_0000,
            [0x00E9, 0xD800],
            [0xDFFF, 0x0003],
            [0x4E2D],
            0xFFFF_FFFF,
            [0x0003, 0x003C, 0x003E],
        ),
        (
            "u8_fields_126",
            0x7E,
            0x2222,
            0x1234_5678,
            0xDEAD_BEEF,
            0x1020_3040,
            list(range(1, 127)),
            [],
            list(range(0x0101, 0x017F)),
            0xAABB_CCDD,
            [],
        ),
    ]


def _message_0701_vectors() -> str:
    lines = [
        "# name byte0 sequence client_dword_5ebc value_a7 value_a6 class message_type sender value_a4 property_xml key entropy plaintext cipher frame; synthetic only"
    ]
    for index, case in enumerate(_message_0701_cases()):
        (
            name,
            byte0,
            sequence,
            client,
            value_a7,
            value_a6,
            class_units,
            message_type_units,
            sender_units,
            value_a4,
            property_xml_units,
        ) = case
        plaintext = message_0701_body(
            value_a7,
            value_a6,
            class_units,
            message_type_units,
            sender_units,
            value_a4,
            property_xml_units,
        )
        entropy = entropy_pattern(0x50 + index, padding(len(plaintext)))
        cipher = protect_level(2, plaintext, KEY, entropy)
        frame = message_0701_frame(byte0, sequence, client, cipher)
        lines.append(
            f"{name} {byte0:02x} {sequence:04x} {client:08x} {value_a7:08x} {value_a6:08x} "
            f"{_c00_units_hex(class_units)} {_c00_units_hex(message_type_units)} "
            f"{_c00_units_hex(sender_units)} {value_a4:08x} {_c00_units_hex(property_xml_units)} "
            f"{KEY.hex()} {entropy.hex()} {plaintext.hex()} {cipher.hex()} {frame.hex()}"
        )
    return "\n".join(lines) + "\n"


def _property_xml_cases_raw() -> list[tuple]:
    return [
        ("empty", 256, 32766, []),
        (
            "empty_key_and_value",
            256,
            32766,
            [([], [])],
        ),
        (
            "content_hello",
            256,
            32766,
            [(_c00_units("Content"), _c00_units("hello"))],
        ),
        (
            "nested_rtxmsg_literal",
            256,
            32766,
            [
                (
                    _c00_units("Content"),
                    _c00_units('<RTXMsg Key="Content">nested & text</RTXMsg>'),
                )
            ],
        ),
        (
            "multi_order",
            256,
            32766,
            [
                (_c00_units("B"), _c00_units("2")),
                (_c00_units("A"), _c00_units("1")),
                (_c00_units("C"), _c00_units("3")),
            ],
        ),
        (
            "key_specials",
            256,
            32766,
            [
                (
                    [0x0041, 0x0026, 0x003C, 0x003E, 0x0022, 0x0027, 0x0042],
                    [0x0056, 0x0022, 0x0027, 0x0026, 0x003C, 0x003E],
                )
            ],
        ),
        (
            "literal_entity_cdata_dtd",
            256,
            32766,
            [
                (
                    _c00_units("Content"),
                    _c00_units("&amp; <![CDATA[x]]> <!DOCTYPE foo> ]]> done"),
                )
            ],
        ),
        (
            "whitespace_refs",
            256,
            32766,
            [
                (
                    [0x004B, 0x0009, 0x000A, 0x000D, 0x004B],
                    [0x0056, 0x000D, 0x000A, 0x0009, 0x0057],
                )
            ],
        ),
        (
            "nonascii_supplementary",
            256,
            32766,
            [
                (
                    [0x00E9, 0x4E2D, 0xD83D, 0xDE00],
                    [0x00E9, 0x4E2D, 0xD840, 0xDC00],
                )
            ],
        ),
        (
            "feff_c1_supplementary_nonchar",
            256,
            32766,
            [
                (
                    [0x004B, 0xFEFF, 0x0080],
                    [0xFEFF, 0x0080, 0x009F, 0xDBFF, 0xDFFE, 0xDBFF, 0xDFFF],
                )
            ],
        ),
    ]


def _property_xml_vectors() -> str:
    lines = [
        "# name max_items max_output_units item_count key value ... output c00_body; synthetic only"
    ]
    for name, max_items, max_output, items in _property_xml_cases_raw():
        output = build_property_xml(items, max_items, max_output)
        tokens = [name, str(max_items), str(max_output), str(len(items))]
        for key_units, value_units in items:
            tokens.append(_c00_units_hex(key_units))
            tokens.append(_c00_units_hex(value_units))
        tokens.append(_c00_units_hex(output))
        if name == "content_hello":
            c00_body = message_c00_body(
                0x1122_3344,
                0x5566_7788,
                [],
                [],
                [],
                [0x0061],
                output,
                bytes.fromhex("01"),
            )
            tokens.append(c00_body.hex())
        else:
            tokens.append("-")
        lines.append(" ".join(tokens))
    return "\n".join(lines) + "\n"


def _check_property_xml_vectors() -> None:
    fixture = FIXTURES / "property_xml_vectors.txt"
    assert fixture.read_text() == _property_xml_vectors(), "property xml fixture mismatch"
    for record in _records(fixture):
        name = record[0]
        max_items = int(record[1])
        max_output = int(record[2])
        item_count = int(record[3])
        assert len(record) == 4 + 2 * item_count + 2, f"field count {name}"
        items: list[tuple[list[int], list[int]]] = []
        for index in range(item_count):
            key_hex = record[4 + 2 * index]
            value_hex = record[4 + 2 * index + 1]
            items.append((_parse_c00_units(key_hex), _parse_c00_units(value_hex)))
        output_hex = record[4 + 2 * item_count]
        c00_hex = record[4 + 2 * item_count + 1]
        output = build_property_xml(items, max_items, max_output)
        assert _c00_units_hex(output) == output_hex, f"output mismatch {name}"
        raw_le = b"".join(unit.to_bytes(2, "little") for unit in output)
        assert raw_le.decode("utf-16-le", errors="strict") is not None
        assert 0 not in output
        assert output[: len(_PROPERTY_ROOT_OPEN)] == _PROPERTY_ROOT_OPEN
        assert output[-len(_PROPERTY_ROOT_CLOSE) :] == _PROPERTY_ROOT_CLOSE
        assert len(output) <= max_output
        if c00_hex != "-":
            expected = message_c00_body(
                0x1122_3344,
                0x5566_7788,
                [],
                [],
                [],
                [0x0061],
                output,
                bytes.fromhex("01"),
            )
            assert expected.hex() == c00_hex, f"c00 oracle mismatch {name}"
            assert name == "content_hello"


def _rtxmsg_xml_cases_raw() -> list[tuple]:
    version = [0x0031, 0x002E, 0x0030]
    return [
        ("empty_text", 32766, version, []),
        ("ascii_hello", 32766, version, _c00_units("hello")),
        ("chinese_text", 32766, version, _c00_units("你好世界")),
        (
            "supplementary_feff",
            32766,
            version,
            [0xD83D, 0xDE00, 0xFEFF, 0x4E2D, 0xD840, 0xDC00],
        ),
        (
            "xml_special_quotes",
            32766,
            version,
            [0x0041, 0x0026, 0x003C, 0x003E, 0x0022, 0x0027, 0x0042],
        ),
        (
            "crlf_tab",
            32766,
            version,
            [0x0041, 0x000D, 0x000A, 0x0009, 0x0042],
        ),
        (
            "literal_entity_cdata_dtd_nested",
            32766,
            version,
            _c00_units("&amp; <![CDATA[y]]> <!DOCTYPE bar> <Txt>hi</Txt>"),
        ),
        ("bracket_close", 32766, version, _c00_units("end ]]> done")),
    ]


def _rtxmsg_xml_vectors() -> str:
    lines = [
        "# name max_output version text inner outer c00_body; synthetic only"
    ]
    for name, max_output, version_units, text_units in _rtxmsg_xml_cases_raw():
        inner = build_rtxmsg_xml(version_units, text_units, max_output)
        tokens = [
            name,
            str(max_output),
            _c00_units_hex(version_units),
            _c00_units_hex(text_units),
            _c00_units_hex(inner),
        ]
        if name in ("ascii_hello", "xml_special_quotes"):
            outer = build_property_xml(
                [(_c00_units("Content"), inner)], 256, MAX_PROPERTY_XML_UNITS
            )
            c00_body = message_c00_body(
                0x1122_3344,
                0x5566_7788,
                [],
                [],
                [],
                [0x0061],
                outer,
                bytes.fromhex("01"),
            )
            tokens.append(_c00_units_hex(outer))
            tokens.append(c00_body.hex())
        else:
            tokens.append("-")
            tokens.append("-")
        lines.append(" ".join(tokens))
    return "\n".join(lines) + "\n"


def _check_rtxmsg_xml_vectors() -> None:
    import xml.etree.ElementTree as ET

    fixture = FIXTURES / "rtxmsg_xml_vectors.txt"
    assert fixture.read_text() == _rtxmsg_xml_vectors(), "rtxmsg xml fixture mismatch"
    for record in _records(fixture):
        name, max_output, version_hex, text_hex, inner_hex, outer_hex, c00_hex = record
        max_output_units = int(max_output)
        version_units = _parse_c00_units(version_hex)
        text_units = _parse_c00_units(text_hex)
        inner = build_rtxmsg_xml(version_units, text_units, max_output_units)
        assert _c00_units_hex(inner) == inner_hex, f"inner mismatch {name}"
        raw_le = b"".join(unit.to_bytes(2, "little") for unit in inner)
        inner_text = raw_le.decode("utf-16-le", errors="strict")
        assert 0 not in inner
        assert inner[: len(_RTXMSG_OPEN_PREFIX)] == _RTXMSG_OPEN_PREFIX
        assert inner[-len(_RTXMSG_CLOSE) :] == _RTXMSG_CLOSE
        assert len(inner) <= max_output_units
        expected_text = b"".join(
            unit.to_bytes(2, "little") for unit in text_units
        ).decode("utf-16-le", errors="strict")
        parsed_inner = ET.fromstring(inner_text)
        assert parsed_inner.tag == "RTXMsg"
        assert parsed_inner.get("Ver") == "1.0"
        assert len(list(parsed_inner)) == 1
        content = parsed_inner.find("Content")
        assert content is not None and len(list(content)) == 1
        txt = content.find("Txt")
        assert txt is not None and len(list(txt)) == 0
        assert (txt.text or "") == expected_text
        if outer_hex != "-":
            assert c00_hex != "-"
            outer = build_property_xml(
                [(_c00_units("Content"), inner)], 256, MAX_PROPERTY_XML_UNITS
            )
            assert _c00_units_hex(outer) == outer_hex, f"outer mismatch {name}"
            outer_text = b"".join(
                unit.to_bytes(2, "little") for unit in outer
            ).decode("utf-16-le", errors="strict")
            parsed_outer = ET.fromstring(outer_text)
            assert parsed_outer.tag == "RTXCData"
            items = list(parsed_outer)
            assert len(items) == 1
            item = items[0]
            assert item.tag == "Item"
            assert item.get("Key") == "Content"
            assert item.get("Type") == "String"
            assert len(list(item)) == 0
            assert (item.text or "") == inner_text
            reparsed = ET.fromstring(item.text or "")
            retxt = reparsed.find("Content/Txt")
            assert retxt is not None
            assert (retxt.text or "") == expected_text
            expected_c00 = message_c00_body(
                0x1122_3344,
                0x5566_7788,
                [],
                [],
                [],
                [0x0061],
                outer,
                bytes.fromhex("01"),
            )
            assert expected_c00.hex() == c00_hex, f"c00 oracle mismatch {name}"
            assert name in ("ascii_hello", "xml_special_quotes")
        else:
            assert c00_hex == "-"


def _receive_c01_cases() -> list[tuple]:
    terminated = lambda value: value + b"\x00\x00"
    utf16 = lambda text: text.encode("utf-16-le")
    return [
        (
            "minimal_empty",
            0x02,
            0x7A,
            0x80,
            0x1234,
            0x89AB_CDEF,
            0,
            0,
            0,
            0,
            0,
            OFFMSG_MODULE,
            b"",
            b"",
            b"",
            b"",
            0,
            OFFMSG_COMMAND,
            0,
            b"",
            b"",
            b"",
            0,
        ),
        (
            "utf16le_msg_txt_terminator",
            0x00,
            0x01,
            0x02,
            0x0001,
            0x0102_0304,
            0x1111,
            0x2222_3333,
            0x4444,
            0x5555_6666,
            0x7777_8888,
            terminated(OFFMSG_MODULE_UPPER),
            b"\x41\x00",
            b"\x01\x02\x00",
            b"\x0a\x00",
            b"\x00",
            0xABCD,
            terminated(OFFMSG_COMMAND_LOWER),
            0,
            b"\x54\x00",
            b"\x72\x00\x00\x00",
            utf16("hi") + b"\x00\x00",
            0xDEAD_BEEF,
        ),
        (
            "single_terminated_high_numerics",
            0x7E,
            0x03,
            0xFE,
            0xFFFF,
            0xFFFF_FFFF,
            0xFFFF,
            0xFFFF_FFFF,
            0x0001,
            0x8000_0000,
            0x7FFF_FFFF,
            terminated(OFFMSG_MODULE_MIXED),
            b"\x00\x00",
            b"\xff\x00\xff",
            b"\x10\x20\x30\x00",
            b"\x00\x01\x00",
            0xFFFE,
            terminated(OFFMSG_COMMAND_MIXED),
            0,
            b"\x00",
            b"\x61\x00\x3b\x00",
            utf16("ok"),
            0x0000_0001,
        ),
        (
            "odd_binary_msg_txt",
            0x11,
            0x22,
            0x33,
            0x4444,
            0x5555_6666,
            0x0000,
            0x0000_0000,
            0x0000,
            0x0000_0000,
            0x0000_0000,
            OFFMSG_MODULE_MIXED,
            b"\xde\xad",
            b"\xbe\xef",
            b"\xca\xfe",
            b"\x00",
            0x0000,
            OFFMSG_COMMAND_LOWER,
            0,
            b"\x01",
            b"\x02",
            b"\x00\x01\x02",
            0x1234_5678,
        ),
        (
            "binary_spans_control_zero",
            0xFE,
            0xDC,
            0xBA,
            0x9876,
            0x1234_5678,
            0x0000,
            0xFFFF_FFFF,
            0x8000,
            0x0000_0001,
            0xFFFF_FFFE,
            terminated(OFFMSG_MODULE_LOWER),
            b"\x00\xff\x00",
            b"\x09\x00",
            b"\x00\x00\x00",
            b"\xff\x00\x80\x00",
            0x0001,
            OFFMSG_COMMAND_UPPER,
            0,
            b"\x41\x00\x42",
            b"\x00",
            b"\xff\x00\x7f",
            0x0000_0000,
        ),
    ]


def _receive_c01_vectors() -> str:
    lines = [
        "# name byte0 byte3 byte4 sequence client key entropy plaintext cipher frame f1 f2 f3 f4 f5 module f9 f11 f13 f15 f16 command control msg_type receiver msg_txt f26; synthetic only"
    ]
    for index, case in enumerate(_receive_c01_cases()):
        (
            name,
            byte0,
            byte3,
            byte4,
            sequence,
            client,
            f1,
            f2,
            f3,
            f4,
            f5,
            module,
            f9,
            f11,
            f13,
            f15,
            f16,
            command,
            control,
            msg_type,
            receiver,
            msg_txt,
            f26,
        ) = case
        plaintext = offmsg_txt_body(
            f1,
            f2,
            f3,
            f4,
            f5,
            module,
            f9,
            f11,
            f13,
            f15,
            f16,
            command,
            control,
            msg_type,
            receiver,
            msg_txt,
            f26,
        )
        entropy = entropy_pattern(0xA0 + index, padding(len(plaintext)))
        cipher = protect_level(2, plaintext, KEY, entropy)
        frame = message_c01_frame(byte0, byte3, byte4, sequence, client, cipher)
        slices = [module, f9, f11, f13, f15, command, msg_type, receiver, msg_txt]
        hexed = [value.hex() if value else "-" for value in slices]
        lines.append(
            " ".join(
                [
                    name,
                    f"{byte0:02x}",
                    f"{byte3:02x}",
                    f"{byte4:02x}",
                    f"{sequence:04x}",
                    f"{client:08x}",
                    KEY.hex(),
                    entropy.hex(),
                    plaintext.hex(),
                    cipher.hex(),
                    frame.hex(),
                    f"{f1:04x}",
                    f"{f2:08x}",
                    f"{f3:04x}",
                    f"{f4:08x}",
                    f"{f5:08x}",
                    hexed[0],
                    hexed[1],
                    hexed[2],
                    hexed[3],
                    hexed[4],
                    f"{f16:04x}",
                    hexed[5],
                    f"{control:02x}",
                    hexed[6],
                    hexed[7],
                    hexed[8],
                    f"{f26:08x}",
                ]
            )
        )
    return "\n".join(lines) + "\n"


def _check_selector_case_tables() -> None:
    for literal, variants in (
        (
            OFFMSG_MODULE_ASCII,
            (OFFMSG_MODULE_UPPER, OFFMSG_MODULE_LOWER, OFFMSG_MODULE_MIXED),
        ),
        (
            OFFMSG_COMMAND_ASCII,
            (OFFMSG_COMMAND_UPPER, OFFMSG_COMMAND_LOWER, OFFMSG_COMMAND_MIXED),
        ),
    ):
        for variant in variants:
            wide = variant
            assert _selector_matches(wide, literal), f"positive selector {variant!r}"
            assert _selector_matches(wide + b"\x00\x00", literal), (
                f"terminated selector {variant!r}"
            )
        exact = _wide_ascii(literal)
        assert not _selector_matches(literal, literal), "single-byte ASCII"
        assert not _selector_matches(exact + b"\x00", literal), "odd length"
        assert not _selector_matches(exact + b"\x00\x00\x00\x00", literal), "extra unit"
        assert not _selector_matches(b"\x00\x01" + exact[2:], literal), "non-ASCII"
        assert not _selector_matches(
            exact[: 2 * (len(literal) // 2)] + b"\x00\x00" + exact[2 * (len(literal) // 2) + 2 :],
            literal,
        ), "embedded NUL"


def _check_receive_c01_vectors() -> None:
    fixture = FIXTURES / "receive_c01_vectors.txt"
    assert fixture.read_text() == _receive_c01_vectors(), "0x0c01 fixture mismatch"
    _check_selector_case_tables()
    mixed_case = False
    for record in _records(fixture):
        (
            name,
            byte0,
            byte3,
            byte4,
            sequence,
            client,
            key_hex,
            entropy_hex,
            plaintext_hex,
            cipher_hex,
            frame_hex,
            f1,
            f2,
            f3,
            f4,
            f5,
            module_hex,
            f9_hex,
            f11_hex,
            f13_hex,
            f15_hex,
            f16,
            command_hex,
            control,
            msg_type_hex,
            receiver_hex,
            msg_txt_hex,
            f26,
        ) = record
        spans = [
            _decode(value)
            for value in (module_hex, f9_hex, f11_hex, f13_hex, f15_hex)
        ]
        tail = [
            _decode(value)
            for value in (command_hex, msg_type_hex, receiver_hex, msg_txt_hex)
        ]
        assert _selector_matches(spans[0], OFFMSG_MODULE_ASCII), (
            f"module encoding {name}"
        )
        assert _selector_matches(tail[0], OFFMSG_COMMAND_ASCII), (
            f"command encoding {name}"
        )
        if spans[0] not in (OFFMSG_MODULE, OFFMSG_MODULE + b"\x00\x00"):
            mixed_case = True
        if tail[0] not in (OFFMSG_COMMAND, OFFMSG_COMMAND + b"\x00\x00"):
            mixed_case = True
        plaintext = offmsg_txt_body(
            int(f1, 16),
            int(f2, 16),
            int(f3, 16),
            int(f4, 16),
            int(f5, 16),
            spans[0],
            spans[1],
            spans[2],
            spans[3],
            spans[4],
            int(f16, 16),
            tail[0],
            int(control, 16),
            tail[1],
            tail[2],
            tail[3],
            int(f26, 16),
        )
        assert plaintext.hex() == plaintext_hex, f"plaintext mismatch {name}"
        key = bytes.fromhex(key_hex)
        entropy = bytes.fromhex(entropy_hex)
        cipher = protect_level(2, plaintext, key, entropy)
        assert cipher.hex() == cipher_hex, f"cipher mismatch {name}"
        frame = message_c01_frame(
            int(byte0, 16),
            int(byte3, 16),
            int(byte4, 16),
            int(sequence, 16),
            int(client, 16),
            cipher,
        )
        assert frame.hex() == frame_hex, f"frame mismatch {name}"
        assert frame[5:7] == C01_COMMAND.to_bytes(2, "big")
        assert int.from_bytes(frame[1:3], "big") == len(frame)
        assert frame[-1] == 0x03
        assert unprotect_level(2, frame[13:-1], key, len(plaintext)) == plaintext
        assert unprotect_level(2, cipher, key) == plaintext
    assert mixed_case, "fixture needs at least one non-exact-case selector"


def _bad_trailer() -> str:
    plaintext = b"trailer"
    pad = padding(len(plaintext))
    entropy = entropy_pattern(0x90, pad)
    stream = bytearray(build_stream(plaintext, entropy))
    stream[-1] = 0x01
    assert any(stream[-7:])
    cipher = _encrypt_stream(bytes(stream), KEY)
    try:
        unprotect(cipher, KEY)
    except ValueError as error:
        assert str(error) == "nonzero trailer"
    else:
        raise AssertionError("bad trailer was accepted")
    return f"{KEY.hex()} {cipher.hex()}  # synthetic intentionally nonzero trailer\n"


def generate() -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "tea_vectors.txt").write_text("\n".join(_tea_lines()) + "\n")
    (FIXTURES / "envelope_vectors.txt").write_text("\n".join(_envelope_lines()) + "\n")
    (FIXTURES / "level1_vectors.txt").write_text("\n".join(_level_lines(1, [6, 222])) + "\n")
    (FIXTURES / "level2_vectors.txt").write_text("\n".join(_level_lines(2, [6, 4070])) + "\n")
    (FIXTURES / "envelope_bad_trailer.txt").write_text(_bad_trailer())
    (FIXTURES / "prelogin_vectors.txt").write_text(_prelogin_vectors())
    (FIXTURES / "prelogin_protected_vectors.txt").write_text(
        _prelogin_protected_vectors()
    )
    (FIXTURES / "selector2_digest_vectors.txt").write_text(
        _selector2_digest_vectors()
    )
    (FIXTURES / "selector2_body_vectors.txt").write_text(
        _selector2_body_vectors()
    )
    (FIXTURES / "selector2_protected_vectors.txt").write_text(
        _selector2_protected_vectors()
    )
    (FIXTURES / "selector3_digest_vectors.txt").write_text(
        _selector3_digest_vectors()
    )
    (FIXTURES / "selector3_body_vectors.txt").write_text(
        _selector3_body_vectors()
    )
    (FIXTURES / "selector3_protected_vectors.txt").write_text(
        _selector3_protected_vectors()
    )
    (FIXTURES / "receive0400_vectors.txt").write_text(_receive0400_vectors())
    (FIXTURES / "prelogin_status1_vectors.txt").write_text(_prelogin_status1_vectors())
    (FIXTURES / "receive0412_vectors.txt").write_text(_receive0412_vectors())
    (FIXTURES / "primary0412_material_vectors.txt").write_text(
        _primary_0412_material_vectors()
    )
    (FIXTURES / "continuation_080b_vectors.txt").write_text(
        _continuation_080b_vectors()
    )
    (FIXTURES / "continuation_0800_vectors.txt").write_text(
        _continuation_0800_vectors()
    )
    (FIXTURES / "continuation_0801_vectors.txt").write_text(
        _continuation_empty_vectors(CONTINUATION_0801_COMMAND)
    )
    (FIXTURES / "continuation_0820_vectors.txt").write_text(
        _continuation_empty_vectors(CONTINUATION_0820_COMMAND)
    )
    (FIXTURES / "message_c00_vectors.txt").write_text(_message_c00_vectors())
    (FIXTURES / "message_0701_vectors.txt").write_text(_message_0701_vectors())
    (FIXTURES / "property_xml_vectors.txt").write_text(_property_xml_vectors())
    (FIXTURES / "rtxmsg_xml_vectors.txt").write_text(_rtxmsg_xml_vectors())
    (FIXTURES / "receive_c01_vectors.txt").write_text(_receive_c01_vectors())
    (FIXTURES / "offline_conversation_vectors.txt").write_text(
        _offline_conversation_vectors()
    )

    key, block = KEY, bytes.fromhex("0123456789abcdef")
    v0, v1 = first_round(block, key)
    (FIXTURES / "tea_first_round.txt").write_text(
        f"{key.hex()} {block.hex()} {v0:08x} {v1:08x}  # synthetic first round\n"
    )


def _records(path: pathlib.Path) -> list[list[str]]:
    records = []
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            records.append(line.split())
    return records


def _decode(value: str) -> bytes:
    return b"" if value == "-" else bytes.fromhex(value)


def _check_message_c00_vectors() -> None:
    fixture = FIXTURES / "message_c00_vectors.txt"
    assert fixture.read_text() == _message_c00_vectors(), "0x0c00 fixture mismatch"
    for record in _records(fixture):
        (
            _name,
            byte0,
            byte3,
            byte4,
            sequence,
            client,
            value_a7,
            value_a6,
            class_hex,
            type_hex,
            sender_hex,
            receivers_hex,
            property_hex,
            opaque_hex,
            key_hex,
            entropy_hex,
            plaintext_hex,
            cipher_hex,
            frame_hex,
        ) = record
        plaintext = message_c00_body(
            int(value_a7, 16),
            int(value_a6, 16),
            _parse_c00_units(class_hex),
            _parse_c00_units(type_hex),
            _parse_c00_units(sender_hex),
            _parse_c00_units(receivers_hex),
            _parse_c00_units(property_hex),
            bytes.fromhex(opaque_hex),
        )
        key = bytes.fromhex(key_hex)
        entropy = bytes.fromhex(entropy_hex)
        cipher = protect_level(2, plaintext, key, entropy)
        frame = message_c00_frame(
            int(byte0, 16),
            int(byte3, 16),
            int(byte4, 16),
            int(sequence, 16),
            int(client, 16),
            cipher,
        )
        assert plaintext.hex() == plaintext_hex
        assert cipher.hex() == cipher_hex
        assert frame.hex() == frame_hex
        assert frame[5:7] == MESSAGE_C00_COMMAND.to_bytes(2, "big")
        assert int.from_bytes(frame[1:3], "big") == len(frame)
        assert frame[-1] == 0x03
        assert frame[13:-1] == cipher
        assert unprotect_level(2, cipher, key, len(plaintext)) == plaintext


def _check_message_0701_vectors() -> None:
    fixture = FIXTURES / "message_0701_vectors.txt"
    assert fixture.read_text() == _message_0701_vectors(), "0x0701 fixture mismatch"
    for record in _records(fixture):
        (
            _name,
            byte0,
            sequence,
            client,
            value_a7,
            value_a6,
            class_hex,
            type_hex,
            sender_hex,
            value_a4,
            property_hex,
            key_hex,
            entropy_hex,
            plaintext_hex,
            cipher_hex,
            frame_hex,
        ) = record
        plaintext = message_0701_body(
            int(value_a7, 16),
            int(value_a6, 16),
            _parse_c00_units(class_hex),
            _parse_c00_units(type_hex),
            _parse_c00_units(sender_hex),
            int(value_a4, 16),
            _parse_c00_units(property_hex),
        )
        key = bytes.fromhex(key_hex)
        entropy = bytes.fromhex(entropy_hex)
        cipher = protect_level(2, plaintext, key, entropy)
        frame = message_0701_frame(
            int(byte0, 16), int(sequence, 16), int(client, 16), cipher
        )
        assert plaintext.hex() == plaintext_hex
        assert cipher.hex() == cipher_hex
        assert frame.hex() == frame_hex
        assert frame[3:5] == bytes([MESSAGE_0701_BYTE3, MESSAGE_0701_BYTE4])
        assert frame[5:7] == MESSAGE_0701_COMMAND.to_bytes(2, "big")
        assert int.from_bytes(frame[1:3], "big") == len(frame)
        assert frame[-1] == 0x03
        assert frame[13:-1] == cipher
        assert unprotect_level(2, cipher, key, len(plaintext)) == plaintext


def check() -> None:
    for key, block, cipher in _records(FIXTURES / "tea_vectors.txt"):
        key, block, cipher = bytes.fromhex(key), bytes.fromhex(block), bytes.fromhex(cipher)
        assert tea_encrypt_block(block, key) == cipher
        assert tea_decrypt_block(cipher, key) == block

    for key, block, v0, v1 in _records(FIXTURES / "tea_first_round.txt"):
        key, block = bytes.fromhex(key), bytes.fromhex(block)
        expected = first_round(block, key)
        assert expected == (int(v0, 16), int(v1, 16))

    for key, entropy, plain, cipher in _records(FIXTURES / "envelope_vectors.txt"):
        key, entropy, plain, cipher = (
            bytes.fromhex(key),
            bytes.fromhex(entropy),
            _decode(plain),
            bytes.fromhex(cipher),
        )
        assert protect(plain, key, entropy) == cipher
        assert unprotect(cipher, key) == plain

    for level, name in ((1, "level1_vectors.txt"), (2, "level2_vectors.txt")):
        for key, entropy, plain, body in _records(FIXTURES / name):
            key, entropy, plain, body = (
                bytes.fromhex(key),
                bytes.fromhex(entropy),
                _decode(plain),
                bytes.fromhex(body),
            )
            assert protect_level(level, plain, key, entropy) == body
            assert unprotect_level(level, body, key) == plain
            cipher_len = envelope_len(len(plain))
            assert len(body) == (cipher_len + 17 if level == 1 else cipher_len)

    for key, cipher in _records(FIXTURES / "envelope_bad_trailer.txt"):
        key, cipher = bytes.fromhex(key), bytes.fromhex(cipher)
        stream = _decrypt_stream(cipher, key)
        assert any(stream[-7:])
        try:
            unprotect(cipher, key)
        except ValueError:
            pass
        else:
            raise AssertionError("bad trailer accepted")

    for record in _records(FIXTURES / "prelogin_vectors.txt"):
        kind, value, byte0, byte3, byte4, sequence, client, body_hex, frame_hex = record
        body = _prelogin_body(kind, value)
        frame = prelogin_frame(
            int(byte0, 16),
            int(byte3, 16),
            int(byte4, 16),
            int(sequence, 16),
            int(client, 16),
            body,
        )
        assert body.hex() == body_hex
        assert frame.hex() == frame_hex
        assert frame[5:7] == PRELOGIN_COMMAND.to_bytes(2, "big")
        assert int.from_bytes(frame[1:3], "big") == len(frame)
        assert len(frame) == len(body) + 14

    for record in _records(FIXTURES / "prelogin_protected_vectors.txt"):
        (
            kind,
            value,
            byte0,
            byte3,
            byte4,
            sequence,
            client,
            key_hex,
            entropy_hex,
            body_hex,
            frame_hex,
        ) = record
        body = _prelogin_body(kind, value)
        key, entropy = bytes.fromhex(key_hex), bytes.fromhex(entropy_hex)
        frame = prelogin_protected_frame(
            int(byte0, 16),
            int(byte3, 16),
            int(byte4, 16),
            int(sequence, 16),
            int(client, 16),
            body,
            key,
            entropy,
        )
        assert body.hex() == body_hex
        assert frame.hex() == frame_hex
        assert frame[5:7] == PRELOGIN_COMMAND.to_bytes(2, "big")
        assert int.from_bytes(frame[1:3], "big") == len(frame)
        protected_body = frame[13:-1]
        aligned = envelope_len(len(body))
        assert len(protected_body) == aligned + 17
        assert protected_body[16] == aligned
        assert len(frame) == aligned + 31
        assert unprotect_level(1, protected_body) == body

    assert len(prelogin_wide_body(list(range(1, 50)))) == 102
    try:
        prelogin_wide_body(list(range(1, 51)))
    except ValueError:
        pass
    else:
        raise AssertionError("wide 50-unit boundary accepted")
    try:
        prelogin_wide_body([0x41, 0x0000, 0x42])
    except ValueError:
        pass
    else:
        raise AssertionError("embedded NUL accepted")

    empty_md5 = hashlib.md5(b"").digest()
    assert selector1_digests(b"", 0) == (empty_md5, empty_md5)
    assert selector1_digests(b"testpass", 8)[0] == hashlib.md5(
        b"testpass".ljust(16, b"\x00")
    ).digest()
    assert selector1_digests(b"testpass", 8)[1] == hashlib.md5(b"testpass").digest()
    assert (
        selector1_digests(b"0123456789abcdef-extra", 16)[0]
        == selector1_digests(b"0123456789abcdef", 16)[0]
    )
    assert selector1_digests(b"abcdef\x00ignored", 6) == selector1_digests(b"abcdef", 6)
    assert selector1_digests(b"ab\x00cd", 5) == selector1_digests(
        b"ab\x00\x00\x00", 5
    )

    body, _ = selector1_body(
        0x02,
        0x1234,
        0x0102_0304,
        0x89AB_CDEF,
        [0x0041, 0x0042],
        None,
        0xA5,
        b"testpass",
        8,
    )
    primary, secondary = selector1_digests(b"testpass", 8)
    n = body[0]
    assert body[1 : 1 + n] == b"\x41\x00\x42\x00\x00\x00"
    assert body[1 + n] == 1
    assert body[2 + n] == 0x10
    blob1 = body[3 + n : 19 + n]
    assert body[19 + n] == 0x10
    blob2 = body[20 + n : 36 + n]
    assert body[36 + n] == 0xA5
    assert len(body) == 37 + n
    raw = (0x0102_0304).to_bytes(4, "big")
    assert unprotect(blob1, primary) == raw
    assert unprotect(blob2, secondary) == raw
    assert blob1 != blob2
    frame = selector1_frame(0x02, 0x1234, 0x89AB_CDEF, body)
    assert frame[3] == 1 and frame[4] == 1
    assert frame[5:7] == LOGIN_SELECTOR1_COMMAND.to_bytes(2, "big")
    assert int.from_bytes(frame[1:3], "big") == len(frame)
    assert len(frame) == len(body) + 14

    for units_hex, digest_hex in _records(FIXTURES / "selector2_digest_vectors.txt"):
        units = _selector2_units(units_hex)
        assert selector2_client_digest(units).hex() == digest_hex

    for record in _records(FIXTURES / "selector2_body_vectors.txt"):
        (
            byte0,
            sequence,
            client_5f40,
            client_5ebc,
            units_hex,
            guid_hex,
            flag,
            converted_hex,
            wide_count,
            inner_entropy,
            digest_hex,
            body_hex,
            frame_hex,
        ) = record
        units = _selector2_units(units_hex)
        guid = _selector2_guid(guid_hex)
        converted = _decode(converted_hex)
        inner_entropy = bytes.fromhex(inner_entropy)
        body, digest, cipher = selector2_body(
            int(byte0, 16),
            int(sequence, 16),
            int(client_5f40, 16),
            int(client_5ebc, 16),
            units,
            guid,
            int(flag, 16),
            converted,
            int(wide_count),
            inner_entropy,
        )
        frame = selector2_frame(
            int(byte0, 16), int(sequence, 16), int(client_5ebc, 16), body
        )
        assert digest.hex() == digest_hex
        assert digest == selector2_client_digest(units)
        assert body.hex() == body_hex
        assert frame.hex() == frame_hex
        assert len(body) == 2 * (len(units) + 1) + len(cipher) + 5 + (
            16 if guid else 0
        )
        assert len(cipher) <= MAX_SELECTOR2_INNER_CIPHER
        inner_plain = selector2_inner_plaintext(converted, int(client_5f40, 16))
        assert unprotect(cipher, digest) == inner_plain
        assert frame[5:7] == LOGIN_SELECTOR2_COMMAND.to_bytes(2, "big")

    for record in _records(FIXTURES / "selector2_protected_vectors.txt"):
        (
            byte0,
            sequence,
            client_5f40,
            client_5ebc,
            units_hex,
            guid_hex,
            flag,
            converted_hex,
            wide_count,
            inner_entropy,
            outer_key,
            outer_entropy,
            digest_hex,
            body_hex,
            frame_hex,
        ) = record
        units = _selector2_units(units_hex)
        guid = _selector2_guid(guid_hex)
        converted = _decode(converted_hex)
        inner_entropy = bytes.fromhex(inner_entropy)
        outer_key = bytes.fromhex(outer_key)
        outer_entropy = bytes.fromhex(outer_entropy)
        body, digest, _ = selector2_body(
            int(byte0, 16),
            int(sequence, 16),
            int(client_5f40, 16),
            int(client_5ebc, 16),
            units,
            guid,
            int(flag, 16),
            converted,
            int(wide_count),
            inner_entropy,
        )
        frame = selector2_protected_frame(
            int(byte0, 16),
            int(sequence, 16),
            int(client_5ebc, 16),
            body,
            outer_key,
            outer_entropy,
        )
        assert digest.hex() == digest_hex
        assert body.hex() == body_hex
        assert frame.hex() == frame_hex
        assert frame[5:7] == LOGIN_SELECTOR2_COMMAND.to_bytes(2, "big")
        aligned = envelope_len(len(body))
        assert len(frame) == aligned + 31
        protected_body = frame[13:-1]
        assert len(protected_body) == aligned + 17
        assert protected_body[16] == aligned
        assert unprotect_level(1, protected_body) == body

    assert selector2_client_digest([]).hex() == "d41d8cd98f00b204e9800998ecf8427e"
    assert selector2_client_digest([0x0043, 0x0044]) == hashlib.md5(
        bytes.fromhex("43004400")
    ).digest()
    assert selector2_client_digest([0x0043, 0x0044]) != hashlib.md5(b"AB").digest()
    n112 = selector2_inner_plaintext(bytes(range(1, 113)), 0x0102_0304)
    _, _, n112_cipher = selector2_inner_blob(
        bytes(range(1, 113)),
        [0x0043, 0x0044],
        0x0102_0304,
        entropy_pattern(0x60, padding(len(n112))),
    )
    assert len(n112_cipher) == 128
    try:
        selector2_body(
            2,
            0x1234,
            0x0102_0304,
            0x89AB_CDEF,
            [0x0043, 0x0044],
            None,
            0xA5,
            bytes(range(1, 114)),
            113,
            entropy_pattern(0x70, 0),
        )
    except ValueError:
        pass
    else:
        raise AssertionError("selector2 n=113 must be rejected")

    for decoded_hex, digest_hex in _records(FIXTURES / "selector3_digest_vectors.txt"):
        decoded = _decode(decoded_hex)
        assert selector3_digest(decoded).hex() == digest_hex

    for record in _records(FIXTURES / "selector3_body_vectors.txt"):
        (
            byte0,
            sequence,
            client_5ebc,
            units_hex,
            guid_hex,
            flag,
            decoded_hex,
            digest_hex,
            body_hex,
            frame_hex,
        ) = record
        units = _selector3_units(units_hex)
        guid = _selector3_guid(guid_hex)
        decoded = _decode(decoded_hex)
        body, digest, blob = selector3_body(
            int(byte0, 16),
            int(sequence, 16),
            int(client_5ebc, 16),
            units,
            guid,
            int(flag, 16),
            decoded,
        )
        frame = selector3_frame(
            int(byte0, 16), int(sequence, 16), int(client_5ebc, 16), body
        )
        assert digest.hex() == digest_hex
        assert body.hex() == body_hex
        assert frame.hex() == frame_hex
        assert len(blob) == SELECTOR3_BLOB_LEN
        assert blob == decoded + b"\x00" * (SELECTOR3_BLOB_LEN - len(decoded))
        assert len(body) == 2 * (len(units) + 1) + 37 + (16 if guid else 0)
        client_width = 2 * (len(units) + 1)
        selector_index = 1 + client_width
        assert body[selector_index] == 3
        assert body[selector_index + 1] == SELECTOR3_BLOB_LEN
        assert body[selector_index + 2 : selector_index + 34] == blob
        assert body[selector_index + 34] == 0
        assert frame[5:7] == LOGIN_SELECTOR3_COMMAND.to_bytes(2, "big")

    for record in _records(FIXTURES / "selector3_protected_vectors.txt"):
        (
            byte0,
            sequence,
            client_5ebc,
            units_hex,
            guid_hex,
            flag,
            decoded_hex,
            outer_key,
            outer_entropy,
            digest_hex,
            body_hex,
            frame_hex,
        ) = record
        units = _selector3_units(units_hex)
        guid = _selector3_guid(guid_hex)
        decoded = _decode(decoded_hex)
        outer_key = bytes.fromhex(outer_key)
        outer_entropy = bytes.fromhex(outer_entropy)
        body, digest, _ = selector3_body(
            int(byte0, 16),
            int(sequence, 16),
            int(client_5ebc, 16),
            units,
            guid,
            int(flag, 16),
            decoded,
        )
        frame = selector3_protected_frame(
            int(byte0, 16),
            int(sequence, 16),
            int(client_5ebc, 16),
            body,
            outer_key,
            outer_entropy,
        )
        assert digest.hex() == digest_hex
        assert body.hex() == body_hex
        assert frame.hex() == frame_hex
        assert frame[5:7] == LOGIN_SELECTOR3_COMMAND.to_bytes(2, "big")
        aligned = envelope_len(len(body))
        assert len(frame) == aligned + 31
        protected_body = frame[13:-1]
        assert len(protected_body) == aligned + 17
        assert protected_body[16] == aligned
        assert unprotect_level(1, protected_body) == body

    assert selector3_digest(b"").hex() == "d41d8cd98f00b204e9800998ecf8427e"
    assert selector3_digest(bytes.fromhex("010203")).hex() == (
        "5289df737df57326fcdd22597afb1fac"
    )
    assert selector3_digest(bytes.fromhex("010203")) != selector3_digest(
        bytes.fromhex("010203") + bytes(29)
    )
    try:
        selector3_digest(bytes(33))
    except ValueError:
        pass
    else:
        raise AssertionError("selector3 decoded length 33 must be rejected")

    for record in _records(FIXTURES / "receive0412_vectors.txt"):
        (
            byte0,
            byte3,
            byte4,
            sequence,
            opaque,
            key,
            entropy,
            prefix,
            plaintext_hex,
            body_hex,
            frame_hex,
        ) = record
        key = bytes.fromhex(key)
        entropy = bytes.fromhex(entropy)
        plaintext = _decode(plaintext_hex)
        expected_body, expected_frame = receive0412_case(
            int(byte0, 16),
            int(byte3, 16),
            int(byte4, 16),
            int(sequence, 16),
            int(opaque, 16),
            key,
            plaintext,
            entropy,
        )
        assert int(prefix, 16) == 0
        assert expected_body.hex() == body_hex
        assert expected_frame.hex() == frame_hex
        assert expected_body[0] == 0
        assert receive0412_decrypt(expected_frame, key, len(plaintext)) == plaintext
        assert (
            receive0412_decrypt(expected_frame, key, MAX_0412_PLAINTEXT) == plaintext
        )
        assert expected_frame[5:7] == RECEIVE_0412_COMMAND.to_bytes(2, "big")
        assert int.from_bytes(expected_frame[1:3], "big") == len(expected_frame)
        if len(plaintext) == 4070:
            try:
                receive0412_decrypt(expected_frame, key, 4069)
            except ValueError:
                pass
            else:
                raise AssertionError("receive0412 accepted cap 4069 for 4070 bytes")

    primary_material_path = FIXTURES / "primary0412_material_vectors.txt"
    assert primary_material_path.read_text() == _primary_0412_material_vectors(), (
        "primary 0412 material fixture mismatch"
    )
    primary_material_records = _records(primary_material_path)
    assert [record[0] for record in primary_material_records] == [
        "ordinary",
        "first_one",
        "minimum",
        "maximum",
    ]
    for index, record in enumerate(primary_material_records):
        (
            label,
            byte0,
            byte3,
            byte4,
            sequence,
            opaque,
            decrypt_key,
            entropy,
            prefix,
            plaintext_hex,
            body_hex,
            frame_hex,
        ) = record
        plaintext = bytes.fromhex(plaintext_hex)
        decrypt_key = bytes.fromhex(decrypt_key)
        entropy = bytes.fromhex(entropy)
        body, frame = receive0412_case(
            int(byte0, 16),
            int(byte3, 16),
            int(byte4, 16),
            int(sequence, 16),
            int(opaque, 16),
            decrypt_key,
            plaintext,
            entropy,
        )
        assert len(plaintext) == PRIMARY_0412_MATERIAL_LEN
        assert int(prefix, 16) == 0
        assert body[0] == 0
        assert body.hex() == body_hex
        assert frame.hex() == frame_hex
        assert frame[5:7] == RECEIVE_0412_COMMAND.to_bytes(2, "big")
        assert int.from_bytes(frame[9:13], "big") == int(opaque, 16)
        assert int.from_bytes(frame[1:3], "big") == len(frame)
        assert frame[-1] == 0x03
        assert receive0412_decrypt(frame, decrypt_key, PRIMARY_0412_MATERIAL_LEN) == plaintext
        dword = int.from_bytes(plaintext[:4], "big")
        raw_key = plaintext[4:20]
        assert len(raw_key) == 16
        assert int(opaque, 16) != dword
        assert plaintext[0] == [0x00, 0x01, 0x00, 0xFF][index]
        assert label in {"ordinary", "first_one", "minimum", "maximum"}

    maximum_material = next(
        record for record in primary_material_records if record[0] == "maximum"
    )
    maximum_plaintext = bytes.fromhex(maximum_material[9])
    handoff = next(
        record
        for record in _records(FIXTURES / "continuation_080b_vectors.txt")
        if record[0] == "ff" and record[1] == "ffff" and record[2] == "ffffffff"
    )
    handoff_key = bytes.fromhex(handoff[4])
    handoff_entropy = bytes.fromhex(handoff[5])
    assert int.from_bytes(maximum_plaintext[:4], "big") == int(handoff[2], 16)
    assert maximum_plaintext[4:20] == handoff_key
    expected_handoff = bytes.fromhex(handoff[7])
    assert continuation_080b_frame(
        int(handoff[0], 16),
        int(handoff[1], 16),
        int(handoff[2], 16),
        int(handoff[3], 16),
        handoff_key,
        handoff_entropy,
    ) == expected_handoff

    first_frame = bytes.fromhex(_records(FIXTURES / "receive0412_vectors.txt")[0][10])
    first_key = bytes.fromhex(_records(FIXTURES / "receive0412_vectors.txt")[0][5])
    mutations = []
    mutated = bytearray(first_frame)
    mutated[13] = 1
    mutations.append(bytes(mutated))
    mutated = bytearray(first_frame)
    mutated[-1] = 4
    mutations.append(bytes(mutated))
    mutated = bytearray(first_frame)
    mutated[5:7] = (0x0400).to_bytes(2, "big")
    mutations.append(bytes(mutated))
    mutated = bytearray(first_frame)
    mutated[1:3] = (len(first_frame) - 1).to_bytes(2, "big")
    mutations.append(bytes(mutated))
    mutated = bytearray(first_frame)
    mutated[14] ^= 0xFF
    mutations.append(bytes(mutated))
    for mutated in mutations:
        try:
            receive0412_decrypt(mutated, first_key, MAX_0412_PLAINTEXT)
        except ValueError:
            pass
        else:
            raise AssertionError("receive0412 accepted a mutated fixture")

    empty_frame = receive0412_frame(0x7E, 0x11, 0x22, 0x1234, 0x89AB_CDEF, b"")
    try:
        receive0412_decrypt(empty_frame, KEY, MAX_0412_PLAINTEXT)
    except ValueError:
        pass
    else:
        raise AssertionError("receive0412 accepted an empty body")

    only_prefix = receive0412_frame(0x7E, 0x11, 0x22, 0x1234, 0x89AB_CDEF, b"\x00")
    try:
        receive0412_decrypt(only_prefix, KEY, MAX_0412_PLAINTEXT)
    except ValueError:
        pass
    else:
        raise AssertionError("receive0412 accepted only the prefix")

    assert envelope_len(4070) == 4080
    assert len(receive0412_body(bytes(4070), KEY, entropy_pattern(0x90, padding(4070)))) == 4081
    aligned_body = b"\x00" + bytes(4081)
    aligned_frame = receive0412_frame(
        0x7E, 0x11, 0x22, 0x1234, 0x89AB_CDEF, aligned_body
    )
    assert len(aligned_frame) == 4096
    try:
        receive0412_decrypt(aligned_frame, KEY, MAX_0412_PLAINTEXT)
    except ValueError:
        pass
    else:
        raise AssertionError("receive0412 accepted unaligned ciphertext")

    too_large_frame = receive0412_frame(
        0x7E, 0x11, 0x22, 0x1234, 0x89AB_CDEF, b"\x00" + bytes(4082)
    )
    assert len(too_large_frame) == 4097
    try:
        receive0412_decrypt(too_large_frame, KEY, MAX_0412_PLAINTEXT)
    except ValueError:
        pass
    else:
        raise AssertionError("receive0412 accepted an oversized frame")

    for record in _records(FIXTURES / "receive0400_vectors.txt"):
        (
            mode,
            byte0,
            byte3,
            byte4,
            sequence,
            opaque,
            key,
            entropy,
            flag,
            plaintext_hex,
            body_hex,
            frame_hex,
        ) = record
        mode = int(mode)
        key = bytes.fromhex(key)
        entropy = bytes.fromhex(entropy)
        plaintext = _decode(plaintext_hex)
        cipher = protect(plaintext, key, entropy)
        expected_body = (
            key + bytes([len(cipher) & 0xFF]) + cipher if mode == 1 else cipher
        )
        expected_frame = receive0400_frame(
            int(byte0, 16),
            int(byte3, 16),
            int(byte4, 16),
            int(sequence, 16),
            int(opaque, 16),
            expected_body,
        )
        assert expected_body.hex() == body_hex
        assert expected_frame.hex() == frame_hex
        assert expected_frame[3] == int(byte3, 16)
        assert expected_frame[4] == int(byte4, 16)
        assert expected_frame[5:7] == RECEIVE_0400_COMMAND.to_bytes(2, "big")
        assert int.from_bytes(expected_frame[1:3], "big") == len(expected_frame)
        if mode == 1:
            assert expected_body[16] == len(cipher) & 0xFF
            assert unprotect_level(1, expected_body, None, len(plaintext)) == plaintext
        else:
            assert unprotect_level(2, expected_body, key, len(plaintext)) == plaintext
        assert int(flag) == (1 if mode == 1 else 0)

    empty_md5 = "d41d8cd98f00b204e9800998ecf8427e"
    assert selector1_digests(b"", 0) == (bytes.fromhex(empty_md5), bytes.fromhex(empty_md5))
    try:
        selector1_digests(b"", 17)
    except ValueError:
        pass
    else:
        raise AssertionError("wide count 17 accepted")
    try:
        selector1_digests(b"x", 4)
    except ValueError:
        pass
    else:
        raise AssertionError("wide count beyond narrow bytes accepted")
    assert selector1_digests(b"\x00", 1) == (
        hashlib.md5(bytes(16)).digest(),
        hashlib.md5(b"\x00").digest(),
    )

    boundary_body, _ = selector1_body(
        2,
        0x1234,
        1,
        2,
        list(range(1, 127)),
        None,
        0xA5,
        b"testpass",
        8,
    )
    assert boundary_body[0] == 254
    try:
        selector1_body(
            2,
            0x1234,
            1,
            2,
            list(range(1, 128)),
            None,
            0xA5,
            b"testpass",
            8,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("client 127 accepted")

    for units, guid, expect_ok in [
        (91, None, True),
        (92, None, False),
        (83, bytes(16), True),
        (84, bytes(16), False),
    ]:
        body, _ = selector1_body(
            2,
            0x1234,
            1,
            2,
            [0x41] * units,
            guid,
            0xA5,
            b"testpass",
            8,
        )
        outer_entropy = entropy_pattern(0xE0 + units, padding(len(body)))
        try:
            frame = selector1_protected_frame(
                2, 0x1234, 2, body, KEY, outer_entropy
            )
        except ValueError:
            assert not expect_ok
        else:
            assert expect_ok
            assert len(frame) == envelope_len(len(body)) + 31

    for length in range(0, 18):
        pad = padding(length)
        entropy = entropy_pattern(0xA0 + length, pad)
        plaintext = plaintext_pattern(length, length)
        cipher = protect(plaintext, KEY, entropy)
        assert len(cipher) == envelope_len(length)
        assert len(cipher) % 8 == 0 and len(cipher) >= 16
        assert unprotect(cipher, KEY) == plaintext

    assert len(protect_level(1, bytes(222), KEY, entropy_pattern(0xB0, padding(222)))) == 249
    assert envelope_len(222) == 232
    try:
        protect_level(1, bytes(223), KEY, entropy_pattern(0xB1, padding(223)))
    except ValueError:
        pass
    else:
        raise AssertionError("level 1 accepted 223 plaintext bytes")

    assert envelope_len(4070) == 4080
    assert len(protect_level(2, bytes(4070), KEY, entropy_pattern(0xB2, padding(4070)))) == 4080
    try:
        protect_level(2, bytes(4071), KEY, entropy_pattern(0xB3, padding(4071)))
    except ValueError:
        pass
    else:
        raise AssertionError("level 2 accepted 4071 plaintext bytes")

    try:
        protect_level(2, bytes(4083), KEY, entropy_pattern(0xB4, padding(4083)))
    except ValueError:
        pass
    else:
        raise AssertionError("common input cap accepted 4083 plaintext bytes")

    offline = FIXTURES / "offline_conversation_vectors.txt"
    assert offline.read_text() == _offline_conversation_vectors(), (
        "offline conversation fixture mismatch"
    )

    assert (FIXTURES / "prelogin_status1_vectors.txt").read_text() == _prelogin_status1_vectors(), (
        "prelogin status1 fixture mismatch"
    )

    assert (FIXTURES / "continuation_080b_vectors.txt").read_text() == (
        _continuation_080b_vectors()
    ), "continuation 080b fixture mismatch"
    assert (FIXTURES / "continuation_0800_vectors.txt").read_text() == (
        _continuation_0800_vectors()
    ), "continuation 0800 fixture mismatch"
    assert (FIXTURES / "continuation_0801_vectors.txt").read_text() == (
        _continuation_empty_vectors(CONTINUATION_0801_COMMAND)
    ), "continuation 0801 fixture mismatch"
    assert (FIXTURES / "continuation_0820_vectors.txt").read_text() == (
        _continuation_empty_vectors(CONTINUATION_0820_COMMAND)
    ), "continuation 0820 fixture mismatch"
    assert envelope_len(0) == 16
    assert padding(0) == 6
    assert continuation_0800_body(
        bytes.fromhex("c0000201"), bytes.fromhex("c6336402"), 8080
    ) == bytes.fromhex("010200c0026433c61f90")
    for mode in range(1, 0x100):
        assert continuation_080b_body(mode) == bytes([mode])
    try:
        continuation_080b_body(0)
    except ValueError as error:
        assert str(error) == "zero mode"
    else:
        raise AssertionError("continuation 080b accepted zero mode")

    for byte0, sequence, client, mode, key, entropy in _continuation_080b_cases():
        body = continuation_080b_body(mode)
        frame = continuation_080b_frame(
            byte0, sequence, client, mode, key, entropy
        )
        assert len(body) == 1
        assert len(entropy) == 8
        assert frame[3:5] == bytes([1, 1])
        assert frame[5:7] == CONTINUATION_080B_COMMAND.to_bytes(2, "big")
        assert len(frame) == 30
        assert frame[-1] == 0x03
        assert unprotect_level(2, frame[13:-1], key, len(body)) == body

    for (
        byte0,
        sequence,
        client,
        host,
        local,
        port,
        key,
        entropy,
    ) in _continuation_0800_cases():
        body = continuation_0800_body(host, local, port)
        frame = continuation_0800_frame(
            byte0, sequence, client, host, local, port, key, entropy
        )
        assert len(body) == 10
        assert frame[3:5] == bytes([1, 1])
        assert frame[5:7] == CONTINUATION_0800_COMMAND.to_bytes(2, "big")
        assert len(frame) == 38
        assert frame[-1] == 0x03
        assert unprotect_level(2, frame[13:-1], key, len(body)) == body

    for byte0, sequence, client, key, entropy in _continuation_empty_cases():
        frame_0801 = _continuation_empty_frame(
            byte0, sequence, client, CONTINUATION_0801_COMMAND, key, entropy
        )
        frame_0820 = _continuation_empty_frame(
            byte0, sequence, client, CONTINUATION_0820_COMMAND, key, entropy
        )
        assert len(entropy) == 9
        assert len(frame_0801) == 30
        assert len(frame_0820) == 30
        assert frame_0801[3:5] == bytes([1, 1])
        assert frame_0820[3:5] == bytes([1, 1])
        assert frame_0801[5:7] == CONTINUATION_0801_COMMAND.to_bytes(2, "big")
        assert frame_0820[5:7] == CONTINUATION_0820_COMMAND.to_bytes(2, "big")
        assert frame_0801[13:-1] == frame_0820[13:-1]
        assert frame_0801[:5] == frame_0820[:5]
        assert frame_0801[7:] == frame_0820[7:]
        assert [i for i, pair in enumerate(zip(frame_0801, frame_0820)) if pair[0] != pair[1]] == [6]
        assert frame_0801[-1] == frame_0820[-1] == 0x03
        assert unprotect_level(2, frame_0801[13:-1], key, 0) == b""
        assert unprotect_level(2, frame_0820[13:-1], key, 0) == b""

    _check_message_c00_vectors()
    _check_message_0701_vectors()
    _check_property_xml_vectors()
    _check_rtxmsg_xml_vectors()
    _check_receive_c01_vectors()
    print("reference check: ok")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    if args.generate:
        generate()
        print("reference fixtures generated")
    if args.check:
        check()
    if not args.generate and not args.check:
        parser.error("choose --check or --generate")


if __name__ == "__main__":
    main()
