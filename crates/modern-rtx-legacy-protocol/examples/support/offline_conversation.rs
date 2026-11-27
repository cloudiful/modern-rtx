use std::collections::{BTreeMap, HashMap};
use std::fmt;

use modern_rtx_legacy_protocol::credential::{NarrowedPassword, derive_credential_digests};
use modern_rtx_legacy_protocol::frame::{FrameError, FrameHeader, decode, encode};
use modern_rtx_legacy_protocol::prelogin::{
    PRELOGIN_COMMAND, PreloginField, PreloginHeader, build_prelogin_body,
    build_protected_prelogin_frame,
};
use modern_rtx_legacy_protocol::prelogin_response::{
    PreloginStatus0Error, PreloginStatus0Stage, parse_prelogin_status0_selector1_exact,
};
use modern_rtx_legacy_protocol::protection::{ProtectionLevel, UnprotectError, protect_level};
use modern_rtx_legacy_protocol::receive0400::{
    Receive0400Context, Receive0400Error, Receive0400Mode, receive_prelogin_status0,
};
use modern_rtx_legacy_protocol::receive0412::{Decrypt0412Error, decrypt_0412_zero_prefixed};
use modern_rtx_legacy_protocol::selector1::{
    Selector1Params, build_selector1_body, build_selector1_protected_frame,
};
use modern_rtx_legacy_protocol::{FrameStream, Key16, StreamError};

const STREAM_MAX: u16 = 0x1000;
const IRREGULAR_CHUNKS: &[usize] = &[1, 2, 5, 3, 7, 4, 1, 9, 6];
const ALLOWED_SECTIONS: &[&str] = &[
    "meta",
    "prelogin",
    "receive0400",
    "selector1",
    "receive0412",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub frames: usize,
    pub fragmented: bool,
    pub coalesced: bool,
    pub prelogin: bool,
    pub selector1_handoff: bool,
    pub request: bool,
    pub login_reply_decrypted_not_authenticated: bool,
    pub negative_cases: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyError {
    stage: &'static str,
    detail: String,
}

impl VerifyError {
    fn new(stage: &'static str, detail: impl Into<String>) -> Self {
        Self {
            stage,
            detail: detail.into(),
        }
    }

    #[allow(dead_code)]
    pub fn stage(&self) -> &'static str {
        self.stage
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.stage, self.detail)
    }
}

impl std::error::Error for VerifyError {}

struct Document {
    sections: HashMap<String, BTreeMap<String, String>>,
}

impl Document {
    fn parse(text: &str) -> Result<Self, VerifyError> {
        let mut sections = HashMap::new();
        let mut current: Option<String> = None;

        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                if !line.ends_with(']') {
                    return Err(fixture_error(index, "unterminated section header"));
                }
                let name = &line[1..line.len() - 1];
                if name.is_empty() || !ALLOWED_SECTIONS.contains(&name) {
                    return Err(fixture_error(index, "unknown section"));
                }
                if sections.contains_key(name) {
                    return Err(fixture_error(index, "duplicate section"));
                }
                sections.insert(name.to_string(), BTreeMap::new());
                current = Some(name.to_string());
                continue;
            }

            let section = current
                .as_ref()
                .ok_or_else(|| fixture_error(index, "entry before section"))?;
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| fixture_error(index, "expected key=value"))?;
            let key = key.trim();
            let value = value.trim();
            if key.is_empty()
                || !key
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            {
                return Err(fixture_error(index, "invalid key"));
            }
            if value.is_empty() {
                return Err(fixture_error(index, "empty value"));
            }
            let entries = sections.get_mut(section).expect("known section");
            if entries.insert(key.to_string(), value.to_string()).is_some() {
                return Err(fixture_error(index, "duplicate key"));
            }
        }

        if sections.is_empty() {
            return Err(VerifyError::new("fixture", "empty fixture"));
        }
        Ok(Self { sections })
    }

    fn take_section(&mut self, name: &'static str) -> Result<Reader, VerifyError> {
        let entries = self
            .sections
            .remove(name)
            .ok_or_else(|| VerifyError::new("fixture", format!("missing section [{name}]")))?;
        Ok(Reader { name, entries })
    }

    fn finish(self) -> Result<(), VerifyError> {
        if let Some(name) = self.sections.keys().next() {
            return Err(VerifyError::new(
                "fixture",
                format!("unconsumed section [{name}]"),
            ));
        }
        Ok(())
    }
}

fn fixture_error(line: usize, detail: &str) -> VerifyError {
    VerifyError::new("fixture", format!("line {}: {detail}", line + 1))
}

struct Reader {
    name: &'static str,
    entries: BTreeMap<String, String>,
}

impl Reader {
    fn take(&mut self, key: &str) -> Result<String, VerifyError> {
        self.entries.remove(key).ok_or_else(|| {
            VerifyError::new(
                "fixture",
                format!("section [{}] missing key {key}", self.name),
            )
        })
    }

    fn finish(self) -> Result<(), VerifyError> {
        if let Some(key) = self.entries.keys().next() {
            return Err(VerifyError::new(
                "fixture",
                format!("section [{}] unknown key {key}", self.name),
            ));
        }
        Ok(())
    }

    fn u8(&mut self, key: &str) -> Result<u8, VerifyError> {
        let value = self.uint(key)?;
        u8::try_from(value).map_err(|_| {
            VerifyError::new(
                "fixture",
                format!("section [{}] key {key} does not fit u8", self.name),
            )
        })
    }

    fn u16(&mut self, key: &str) -> Result<u16, VerifyError> {
        let value = self.uint(key)?;
        u16::try_from(value).map_err(|_| {
            VerifyError::new(
                "fixture",
                format!("section [{}] key {key} does not fit u16", self.name),
            )
        })
    }

    fn u32(&mut self, key: &str) -> Result<u32, VerifyError> {
        let value = self.uint(key)?;
        u32::try_from(value).map_err(|_| {
            VerifyError::new(
                "fixture",
                format!("section [{}] key {key} does not fit u32", self.name),
            )
        })
    }

    fn usize(&mut self, key: &str) -> Result<usize, VerifyError> {
        let value = self.uint(key)?;
        usize::try_from(value).map_err(|_| {
            VerifyError::new(
                "fixture",
                format!("section [{}] key {key} does not fit usize", self.name),
            )
        })
    }

    fn uint(&mut self, key: &str) -> Result<u64, VerifyError> {
        let value = self.take(key)?;
        if value.len() > 16 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(VerifyError::new(
                "fixture",
                format!("section [{}] key {key} is not hex", self.name),
            ));
        }
        u64::from_str_radix(&value, 16).map_err(|_| {
            VerifyError::new(
                "fixture",
                format!("section [{}] key {key} is not hex", self.name),
            )
        })
    }

    fn hex(&mut self, key: &str) -> Result<Vec<u8>, VerifyError> {
        let value = self.take(key)?;
        decode_hex(&value).map_err(|detail| {
            VerifyError::new(
                "fixture",
                format!("section [{}] key {key}: {detail}", self.name),
            )
        })
    }

    fn hex_len(&mut self, key: &str, len: usize) -> Result<Vec<u8>, VerifyError> {
        let bytes = self.hex(key)?;
        if bytes.len() != len {
            return Err(VerifyError::new(
                "fixture",
                format!(
                    "section [{}] key {key} has {} bytes, expected {len}",
                    self.name,
                    bytes.len()
                ),
            ));
        }
        Ok(bytes)
    }

    fn key16(&mut self, key: &str) -> Result<Key16, VerifyError> {
        let bytes = self.hex_len(key, 16)?;
        let mut value = [0_u8; 16];
        value.copy_from_slice(&bytes);
        Ok(Key16::from_bytes(value))
    }

    fn guid(&mut self, key: &str) -> Result<Option<[u8; 16]>, VerifyError> {
        let value = self.take(key)?;
        if value == "-" {
            return Ok(None);
        }
        let bytes = decode_hex(&value).map_err(|detail| {
            VerifyError::new(
                "fixture",
                format!("section [{}] key {key}: {detail}", self.name),
            )
        })?;
        if bytes.len() != 16 {
            return Err(VerifyError::new(
                "fixture",
                format!(
                    "section [{}] key {key} has {} bytes, expected 16",
                    self.name,
                    bytes.len()
                ),
            ));
        }
        let mut guid = [0_u8; 16];
        guid.copy_from_slice(&bytes);
        Ok(Some(guid))
    }

    fn units(&mut self, key: &str) -> Result<Vec<u16>, VerifyError> {
        let value = self.take(key)?;
        if value == "-" {
            return Ok(Vec::new());
        }
        if !value.len().is_multiple_of(4) || !value.is_ascii() {
            return Err(VerifyError::new(
                "fixture",
                format!("section [{}] key {key} is not a unit list", self.name),
            ));
        }
        let mut units = Vec::new();
        for index in (0..value.len()).step_by(4) {
            let unit = u16::from_str_radix(&value[index..index + 4], 16).map_err(|_| {
                VerifyError::new(
                    "fixture",
                    format!("section [{}] key {key} has a bad unit", self.name),
                )
            })?;
            units.push(unit);
        }
        Ok(units)
    }
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("non-hex digit".to_string());
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for index in (0..value.len()).step_by(2) {
        let byte = u8::from_str_radix(&value[index..index + 2], 16)
            .map_err(|_| "bad hex byte".to_string())?;
        bytes.push(byte);
    }
    Ok(bytes)
}

struct PreloginFixture {
    header: PreloginHeader,
    field_value: u32,
    key: Key16,
    entropy: Vec<u8>,
    expected_body: Vec<u8>,
    expected_frame: Vec<u8>,
}

struct Receive0400Fixture {
    caller_flag: i32,
    selector_state: u8,
    header: FrameHeader,
    key: Key16,
    max_plaintext: usize,
    plaintext: Vec<u8>,
    first_u32: u32,
    second_u32: u32,
    selector_byte: u8,
    effective_selector: u8,
    wide_byte_len: u8,
    wide_units: Vec<u16>,
    expected_frame: Vec<u8>,
}

struct Selector1Fixture {
    params: Selector1ParamsOwned,
    password: Vec<u8>,
    password_wide_count: usize,
    outer_key: Key16,
    outer_entropy: Vec<u8>,
    expected_body: Vec<u8>,
    expected_frame: Vec<u8>,
}

struct Selector1ParamsOwned {
    byte0: u8,
    sequence: u16,
    client_dword_5f40: u32,
    client_dword_5ebc: u32,
    client_units: Vec<u16>,
    guid: Option<[u8; 16]>,
    flag: u8,
}

impl Selector1ParamsOwned {
    fn borrowed(&self) -> Selector1Params<'_> {
        Selector1Params {
            byte0: self.byte0,
            sequence: self.sequence,
            client_dword_5f40: self.client_dword_5f40,
            client_dword_5ebc: self.client_dword_5ebc,
            client_field_utf16: &self.client_units,
            guid: self.guid,
            flag: self.flag,
        }
    }

    fn header(&self) -> FrameHeader {
        FrameHeader {
            byte0: self.byte0,
            byte3: 1,
            byte4: 1,
            type_word: 0x0412,
            sequence: self.sequence,
            opaque: self.client_dword_5ebc,
        }
    }
}

struct Receive0412Fixture {
    header: FrameHeader,
    key: Key16,
    max_plaintext: usize,
    prefix: u8,
    plaintext: Vec<u8>,
    expected_frame: Vec<u8>,
    empty_plaintext_expected_frame: Vec<u8>,
    wrong_key: Key16,
}

fn parse_meta(mut reader: Reader) -> Result<(), VerifyError> {
    if reader.take("version")? != "1" {
        return Err(VerifyError::new("fixture", "unsupported fixture version"));
    }
    if reader.take("schema")? != "offline-conversation-v1" {
        return Err(VerifyError::new("fixture", "unsupported fixture schema"));
    }
    reader.finish()
}

fn parse_prelogin(mut reader: Reader) -> Result<PreloginFixture, VerifyError> {
    let header = PreloginHeader {
        byte0: reader.u8("byte0")?,
        byte3: reader.u8("byte3")?,
        byte4: reader.u8("byte4")?,
        sequence: reader.u16("sequence")?,
        client_dword: reader.u32("client_dword")?,
    };
    if reader.take("field_kind")? != "dword" {
        return Err(VerifyError::new(
            "fixture",
            "prelogin field_kind must be dword",
        ));
    }
    let field_value = reader.u32("field_value")?;
    let key = reader.key16("key")?;
    let entropy = reader.hex("entropy")?;
    let expected_body = reader.hex("expected_body")?;
    let expected_frame = reader.hex("expected_frame")?;
    reader.finish()?;
    check_entropy_len(
        "fixture",
        "prelogin entropy",
        entropy.len(),
        expected_body.len(),
    )?;
    check_frame_len("fixture", "prelogin expected_frame", &expected_frame)?;
    Ok(PreloginFixture {
        header,
        field_value,
        key,
        entropy,
        expected_body,
        expected_frame,
    })
}

fn parse_receive0400(mut reader: Reader) -> Result<Receive0400Fixture, VerifyError> {
    let mode = reader.u8("mode")?;
    if mode != 2 {
        return Err(VerifyError::new("fixture", "receive0400 mode must be 2"));
    }
    let caller_flag = i32::from(reader.u8("caller_flag")?);
    if caller_flag != 0 {
        return Err(VerifyError::new(
            "fixture",
            "receive0400 caller_flag must be 0",
        ));
    }
    let selector_state = reader.u8("selector_state")?;
    if selector_state != 0 {
        return Err(VerifyError::new(
            "fixture",
            "receive0400 selector_state must be 0",
        ));
    }
    let header = FrameHeader {
        byte0: reader.u8("byte0")?,
        byte3: reader.u8("byte3")?,
        byte4: reader.u8("byte4")?,
        type_word: 0x0400,
        sequence: reader.u16("sequence")?,
        opaque: reader.u32("opaque")?,
    };
    let key = reader.key16("key")?;
    let entropy = reader.hex("entropy")?;
    let max_plaintext = reader.usize("max_plaintext")?;
    let plaintext = reader.hex("plaintext")?;
    let first_u32 = reader.u32("first_u32")?;
    let second_u32 = reader.u32("second_u32")?;
    let selector_byte = reader.u8("selector_byte")?;
    let effective_selector = reader.u8("effective_selector")?;
    let wide_byte_len = reader.u8("wide_byte_len")?;
    let wide_units = reader.units("wide_units")?;
    let expected_frame = reader.hex("expected_frame")?;
    reader.finish()?;
    check_entropy_len(
        "fixture",
        "receive0400 entropy",
        entropy.len(),
        plaintext.len(),
    )?;
    check_frame_len("fixture", "receive0400 expected_frame", &expected_frame)?;
    Ok(Receive0400Fixture {
        caller_flag,
        selector_state,
        header,
        key,
        max_plaintext,
        plaintext,
        first_u32,
        second_u32,
        selector_byte,
        effective_selector,
        wide_byte_len,
        wide_units,
        expected_frame,
    })
}

fn parse_selector1(mut reader: Reader) -> Result<Selector1Fixture, VerifyError> {
    let params = Selector1ParamsOwned {
        byte0: reader.u8("byte0")?,
        sequence: reader.u16("sequence")?,
        client_dword_5f40: reader.u32("client_dword_5f40")?,
        client_dword_5ebc: reader.u32("client_dword_5ebc")?,
        client_units: reader.units("client_units")?,
        guid: reader.guid("guid")?,
        flag: reader.u8("flag")?,
    };
    let password = reader.hex("password")?;
    let password_wide_count = reader.usize("password_wide_count")?;
    let outer_key = reader.key16("outer_key")?;
    let outer_entropy = reader.hex("outer_entropy")?;
    let expected_body = reader.hex("expected_body")?;
    let expected_frame = reader.hex("expected_frame")?;
    reader.finish()?;
    check_entropy_len(
        "fixture",
        "selector1 outer_entropy",
        outer_entropy.len(),
        expected_body.len(),
    )?;
    check_frame_len("fixture", "selector1 expected_frame", &expected_frame)?;
    Ok(Selector1Fixture {
        params,
        password,
        password_wide_count,
        outer_key,
        outer_entropy,
        expected_body,
        expected_frame,
    })
}

fn parse_receive0412(mut reader: Reader) -> Result<Receive0412Fixture, VerifyError> {
    let header = FrameHeader {
        byte0: reader.u8("byte0")?,
        byte3: reader.u8("byte3")?,
        byte4: reader.u8("byte4")?,
        type_word: 0x0412,
        sequence: reader.u16("sequence")?,
        opaque: reader.u32("opaque")?,
    };
    let key = reader.key16("key")?;
    let entropy = reader.hex("entropy")?;
    let max_plaintext = reader.usize("max_plaintext")?;
    let prefix = reader.u8("prefix")?;
    if prefix != 0 {
        return Err(VerifyError::new(
            "fixture",
            "receive0412 prefix must be zero",
        ));
    }
    let plaintext = reader.hex("plaintext")?;
    if plaintext.first() == Some(&0) {
        return Err(VerifyError::new(
            "fixture",
            "receive0412 plaintext must start nonzero",
        ));
    }
    let expected_frame = reader.hex("expected_frame")?;
    let empty_plaintext_entropy = reader.hex("empty_plaintext_entropy")?;
    let empty_plaintext_expected_frame = reader.hex("empty_plaintext_expected_frame")?;
    let wrong_key = reader.key16("wrong_key")?;
    reader.finish()?;
    check_entropy_len(
        "fixture",
        "receive0412 entropy",
        entropy.len(),
        plaintext.len(),
    )?;
    check_entropy_len(
        "fixture",
        "receive0412 empty entropy",
        empty_plaintext_entropy.len(),
        0,
    )?;
    check_frame_len("fixture", "receive0412 expected_frame", &expected_frame)?;
    check_frame_len(
        "fixture",
        "receive0412 empty expected_frame",
        &empty_plaintext_expected_frame,
    )?;
    Ok(Receive0412Fixture {
        header,
        key,
        max_plaintext,
        prefix,
        plaintext,
        expected_frame,
        empty_plaintext_expected_frame,
        wrong_key,
    })
}

fn check_frame_len(
    stage: &'static str,
    label: &'static str,
    frame: &[u8],
) -> Result<(), VerifyError> {
    if frame.len() < 14 {
        return Err(VerifyError::new(stage, format!("{label} is too short")));
    }
    Ok(())
}

fn check_entropy_len(
    stage: &'static str,
    label: &'static str,
    actual: usize,
    plaintext_len: usize,
) -> Result<(), VerifyError> {
    let expected = envelope_entropy_len(plaintext_len);
    if actual != expected {
        return Err(VerifyError::new(
            stage,
            format!("{label} length {actual}, expected {expected}"),
        ));
    }
    Ok(())
}

fn envelope_entropy_len(plaintext_len: usize) -> usize {
    let padding = (8 - ((plaintext_len + 10) % 8)) % 8;
    padding + 3
}

fn compare(
    stage: &'static str,
    label: &'static str,
    actual: &[u8],
    expected: &[u8],
) -> Result<(), VerifyError> {
    if actual != expected {
        return Err(VerifyError::new(
            stage,
            format!(
                "{label} mismatch: {} bytes vs {} expected",
                actual.len(),
                expected.len()
            ),
        ));
    }
    Ok(())
}

fn compare_frames(
    stage: &'static str,
    label: &'static str,
    actual: &[Vec<u8>],
    expected: &[Vec<u8>],
) -> Result<(), VerifyError> {
    if actual.len() != expected.len() {
        return Err(VerifyError::new(
            stage,
            format!(
                "{label} frame count mismatch: {} vs {}",
                actual.len(),
                expected.len()
            ),
        ));
    }
    for (index, (actual, expected)) in actual.iter().zip(expected).enumerate() {
        if actual != expected {
            return Err(VerifyError::new(
                stage,
                format!("{label} frame {index} mismatch"),
            ));
        }
    }
    Ok(())
}

fn verify_header(
    stage: &'static str,
    frame: &[u8],
    expected: FrameHeader,
) -> Result<(), VerifyError> {
    let decoded = decode(frame, STREAM_MAX)
        .map_err(|error| VerifyError::new(stage, format!("header decode: {error}")))?;
    if decoded.header != expected {
        return Err(VerifyError::new(stage, "header mismatch"));
    }
    Ok(())
}

fn stream_fragments(
    label: &'static str,
    input: &[u8],
    pattern: &[usize],
) -> Result<Vec<Vec<u8>>, VerifyError> {
    let mut stream = FrameStream::new(STREAM_MAX)
        .map_err(|error| VerifyError::new("stream", format!("{label}: {error}")))?;
    let mut frames = Vec::new();
    let mut offset = 0;
    let mut chunk_index = 0;
    while offset < input.len() {
        let take = pattern[chunk_index % pattern.len()].min(input.len() - offset);
        frames.extend(
            stream
                .push(&input[offset..offset + take])
                .map_err(|error| VerifyError::new("stream", format!("{label}: {error}")))?,
        );
        if stream.buffered_len() > usize::from(STREAM_MAX) {
            return Err(VerifyError::new(
                "stream",
                format!("{label}: pending buffer exceeded max_total"),
            ));
        }
        offset += take;
        chunk_index += 1;
    }
    if stream.buffered_len() != 0 {
        return Err(VerifyError::new(
            "stream",
            format!("{label}: {} bytes remained pending", stream.buffered_len()),
        ));
    }
    stream
        .finish()
        .map_err(|error| VerifyError::new("stream", format!("{label}: {error}")))?;
    Ok(frames)
}

fn stream_coalesced(label: &'static str, input: &[u8]) -> Result<Vec<Vec<u8>>, VerifyError> {
    let mut stream = FrameStream::new(STREAM_MAX)
        .map_err(|error| VerifyError::new("stream", format!("{label}: {error}")))?;
    let frames = stream
        .push(input)
        .map_err(|error| VerifyError::new("stream", format!("{label}: {error}")))?;
    if stream.buffered_len() != 0 {
        return Err(VerifyError::new(
            "stream",
            format!("{label}: {} bytes remained pending", stream.buffered_len()),
        ));
    }
    stream
        .finish()
        .map_err(|error| VerifyError::new("stream", format!("{label}: {error}")))?;
    Ok(frames)
}

fn corrupt_terminator(frame: &[u8]) -> Vec<u8> {
    let mut bytes = frame.to_vec();
    let last = bytes.len() - 1;
    bytes[last] = 0;
    bytes
}

fn negative_0400_frame(
    fixture: &Receive0400Fixture,
    plaintext: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    let entropy = negative_entropy(plaintext.len());
    let body = protect_level(ProtectionLevel::Level2, plaintext, &fixture.key, &entropy)
        .map_err(|error| VerifyError::new("negative:parse", format!("protect: {error}")))?;
    encode(&fixture.header, &body)
        .map_err(|error| VerifyError::new("negative:parse", format!("frame: {error}")))
}

fn negative_entropy(plaintext_len: usize) -> Vec<u8> {
    (0..envelope_entropy_len(plaintext_len))
        .map(|index| (index as u8).wrapping_mul(17).wrapping_add(0x33))
        .collect()
}

struct ParsedFixture {
    prelogin: PreloginFixture,
    receive0400: Receive0400Fixture,
    selector1: Selector1Fixture,
    receive0412: Receive0412Fixture,
}

impl ParsedFixture {
    #[allow(dead_code)]
    fn wire_frames(&self) -> Vec<Vec<u8>> {
        vec![
            self.prelogin.expected_frame.clone(),
            self.receive0400.expected_frame.clone(),
            self.selector1.expected_frame.clone(),
            self.receive0412.expected_frame.clone(),
        ]
    }
}

fn parse_fixture(text: &str) -> Result<ParsedFixture, VerifyError> {
    let mut document = Document::parse(text)?;
    parse_meta(document.take_section("meta")?)?;
    let prelogin = parse_prelogin(document.take_section("prelogin")?)?;
    let receive0400 = parse_receive0400(document.take_section("receive0400")?)?;
    let selector1 = parse_selector1(document.take_section("selector1")?)?;
    let receive0412 = parse_receive0412(document.take_section("receive0412")?)?;
    document.finish()?;
    Ok(ParsedFixture {
        prelogin,
        receive0400,
        selector1,
        receive0412,
    })
}

#[allow(dead_code)]
pub fn fixture_wire_frames(text: &str) -> Result<Vec<Vec<u8>>, VerifyError> {
    Ok(parse_fixture(text)?.wire_frames())
}

pub fn verify_fixture_text(text: &str) -> Result<Report, VerifyError> {
    let fixture = parse_fixture(text)?;
    let prelogin = fixture.prelogin;
    let receive0400 = fixture.receive0400;
    let selector1 = fixture.selector1;
    let receive0412 = fixture.receive0412;

    let prelogin_body = build_prelogin_body(PreloginField::Dword(prelogin.field_value))
        .map_err(|error| VerifyError::new("prelogin", format!("body: {error}")))?;
    compare(
        "prelogin",
        "expected body",
        &prelogin_body,
        &prelogin.expected_body,
    )?;
    let prelogin_frame = build_protected_prelogin_frame(
        &prelogin.header,
        PreloginField::Dword(prelogin.field_value),
        &prelogin.key,
        &prelogin.entropy,
    )
    .map_err(|error| VerifyError::new("prelogin", format!("frame: {error}")))?;
    compare(
        "prelogin",
        "expected frame",
        &prelogin_frame,
        &prelogin.expected_frame,
    )?;
    verify_header(
        "prelogin",
        &prelogin.expected_frame,
        FrameHeader {
            byte0: prelogin.header.byte0,
            byte3: prelogin.header.byte3,
            byte4: prelogin.header.byte4,
            type_word: PRELOGIN_COMMAND,
            sequence: prelogin.header.sequence,
            opaque: prelogin.header.client_dword,
        },
    )?;

    let expected_frames = vec![
        prelogin.expected_frame.clone(),
        receive0400.expected_frame.clone(),
        selector1.expected_frame.clone(),
        receive0412.expected_frame.clone(),
    ];
    verify_header(
        "receive0400",
        &receive0400.expected_frame,
        receive0400.header,
    )?;
    verify_header(
        "selector1",
        &selector1.expected_frame,
        selector1.params.header(),
    )?;
    verify_header(
        "receive0412",
        &receive0412.expected_frame,
        receive0412.header,
    )?;
    verify_header(
        "receive0412",
        &receive0412.empty_plaintext_expected_frame,
        receive0412.header,
    )?;

    let transcript = expected_frames.concat();
    let one_byte = stream_fragments("one-byte", &transcript, &[1])?;
    let irregular = stream_fragments("irregular", &transcript, IRREGULAR_CHUNKS)?;
    let coalesced = stream_coalesced("coalesced", &transcript)?;
    compare_frames("stream", "one-byte", &one_byte, &expected_frames)?;
    compare_frames("stream", "irregular", &irregular, &expected_frames)?;
    compare_frames("stream", "coalesced", &coalesced, &expected_frames)?;

    let receive_context = Receive0400Context {
        caller_flag: receive0400.caller_flag,
        selector_state: receive0400.selector_state,
        caller_key_a14: Some(&receive0400.key),
        max_plaintext_len: receive0400.max_plaintext,
    };
    let received = receive_prelogin_status0(&coalesced[1], &receive_context)
        .map_err(|error| VerifyError::new("receive0400", format!("{error}")))?;
    if received.mode != Receive0400Mode::Mode2CallerKey {
        return Err(VerifyError::new(
            "receive0400",
            "expected explicit-key mode 2",
        ));
    }
    if received.header != receive0400.header {
        return Err(VerifyError::new("receive0400", "header mismatch"));
    }
    compare(
        "receive0400",
        "plaintext",
        &received.plaintext,
        &receive0400.plaintext,
    )?;
    if received.parsed.first_u32 != receive0400.first_u32
        || received.parsed.second_u32 != receive0400.second_u32
        || received.parsed.selector_byte != Some(receive0400.selector_byte)
        || received.parsed.selector != receive0400.effective_selector
        || received.parsed.string_byte_len != receive0400.wide_byte_len
        || received.parsed.string_units != receive0400.wide_units
    {
        return Err(VerifyError::new("receive0400", "parsed material mismatch"));
    }

    let selector1_response =
        parse_prelogin_status0_selector1_exact(&received.plaintext, receive0400.selector_state)
            .map_err(|error| VerifyError::new("handoff", format!("{error}")))?;
    if selector1_response != received.parsed {
        return Err(VerifyError::new("handoff", "selector parse mismatch"));
    }
    let credential = derive_credential_digests(&NarrowedPassword {
        bytes: &selector1.password,
        wide_count: selector1.password_wide_count,
    })
    .map_err(|error| VerifyError::new("handoff", format!("credential: {error}")))?;
    if credential.primary() == credential.secondary() {
        return Err(VerifyError::new("handoff", "credential digests collapsed"));
    }

    let params = selector1.params.borrowed();
    let body = build_selector1_body(&params, &credential)
        .map_err(|error| VerifyError::new("selector1", format!("body: {error}")))?;
    compare(
        "selector1",
        "expected body",
        &body.body,
        &selector1.expected_body,
    )?;
    let request = build_selector1_protected_frame(
        &params,
        &credential,
        &selector1.outer_key,
        &selector1.outer_entropy,
    )
    .map_err(|error| VerifyError::new("selector1", format!("frame: {error}")))?;
    compare(
        "selector1",
        "expected frame",
        &request.frame,
        &selector1.expected_frame,
    )?;
    if request.credential.primary() != credential.primary()
        || request.credential.secondary() != credential.secondary()
    {
        return Err(VerifyError::new("selector1", "credential mirror mismatch"));
    }
    verify_header("selector1", &request.frame, selector1.params.header())?;

    let reply =
        decrypt_0412_zero_prefixed(&one_byte[3], &receive0412.key, receive0412.max_plaintext)
            .map_err(|error| VerifyError::new("receive0412", format!("{error}")))?;
    if reply.header != receive0412.header {
        return Err(VerifyError::new("receive0412", "header mismatch"));
    }
    if reply.retained_prefix_octet != receive0412.prefix {
        return Err(VerifyError::new("receive0412", "retained prefix mismatch"));
    }
    compare(
        "receive0412",
        "plaintext",
        &reply.plaintext,
        &receive0412.plaintext,
    )?;

    let negative_cases = verify_negative_cases(
        &expected_frames,
        &receive0400,
        &receive0412,
        &receive_context,
    )?;

    Ok(Report {
        frames: expected_frames.len(),
        fragmented: true,
        coalesced: true,
        prelogin: true,
        selector1_handoff: true,
        request: true,
        login_reply_decrypted_not_authenticated: true,
        negative_cases,
    })
}

fn verify_negative_cases(
    frames: &[Vec<u8>],
    receive0400: &Receive0400Fixture,
    receive0412: &Receive0412Fixture,
    receive_context: &Receive0400Context<'_>,
) -> Result<usize, VerifyError> {
    let mut count = 0;

    let truncated = &frames[0][..frames[0].len() - 1];
    match decode(truncated, STREAM_MAX) {
        Err(FrameError::Truncated {
            declared,
            available,
        }) if declared == frames[0].len() && available == truncated.len() => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:eof",
                "unexpected decode outcome",
            ));
        }
    }

    let partial_len = 7;
    let mut partial_input = frames[0].clone();
    partial_input.extend_from_slice(&frames[1][..partial_len]);
    let mut partial_stream = FrameStream::new(STREAM_MAX)
        .map_err(|error| VerifyError::new("negative:partial", format!("{error}")))?;
    let prior = partial_stream
        .push(&partial_input)
        .map_err(|error| VerifyError::new("negative:partial", format!("{error}")))?;
    if prior != vec![frames[0].clone()] {
        return Err(VerifyError::new(
            "negative:partial",
            "prior complete frame was not returned",
        ));
    }
    let declared = u16::from_be_bytes([frames[1][1], frames[1][2]]);
    match partial_stream.finish() {
        Err(StreamError::UnexpectedEof {
            buffered,
            declared: Some(observed),
        }) if buffered == partial_len && observed == declared => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:partial",
                "unexpected finish outcome",
            ));
        }
    }

    let bad = corrupt_terminator(&frames[1]);
    let mut bad_stream = FrameStream::new(STREAM_MAX)
        .map_err(|error| VerifyError::new("negative:poison", format!("{error}")))?;
    match bad_stream.push(&bad) {
        Err(StreamError::Frame(FrameError::MissingTerminator { index, observed }))
            if index == bad.len() - 1 && observed == 0 =>
        {
            count += 1
        }
        _other => {
            return Err(VerifyError::new(
                "negative:poison",
                "unexpected bad-frame outcome",
            ));
        }
    }
    if !matches!(bad_stream.push(&frames[0]), Err(StreamError::Poisoned))
        || !matches!(bad_stream.finish(), Err(StreamError::Poisoned))
    {
        return Err(VerifyError::new(
            "negative:poison",
            "poisoned stream recovered or finished",
        ));
    }

    let mut over = FrameStream::new(4096)
        .map_err(|error| VerifyError::new("negative:over-limit", format!("{error}")))?;
    match over.push(&[0x7e, 0x10, 0x01]) {
        Err(StreamError::Frame(FrameError::OverLimit {
            total: 4097,
            max_total: 4096,
        })) => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:over-limit",
                "unexpected over-limit outcome",
            ));
        }
    }
    if over.buffered_len() != 0 || !matches!(over.finish(), Err(StreamError::Poisoned)) {
        return Err(VerifyError::new(
            "negative:over-limit",
            "over-limit stream did not poison cleanly",
        ));
    }

    let mut same_call = FrameStream::new(STREAM_MAX)
        .map_err(|error| VerifyError::new("negative:same-call", format!("{error}")))?;
    let mut mixed = frames[0].clone();
    mixed.extend_from_slice(&bad);
    match same_call.push(&mixed) {
        Err(StreamError::Frame(FrameError::MissingTerminator { .. })) => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:same-call",
                "unexpected mixed outcome",
            ));
        }
    }
    if same_call.buffered_len() != 0 || !matches!(same_call.finish(), Err(StreamError::Poisoned)) {
        return Err(VerifyError::new(
            "negative:same-call",
            "mixed call was not poisoned",
        ));
    }

    let mut unsupported_0400 = frames[1].clone();
    unsupported_0400[5..7].copy_from_slice(&0x0401_u16.to_be_bytes());
    match receive_prelogin_status0(&unsupported_0400, receive_context) {
        Err(Receive0400Error::UnsupportedCommand { command: 0x0401 }) => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:0400-command",
                "unexpected 0400 command outcome",
            ));
        }
    }

    let mut unsupported_0412 = frames[3].clone();
    unsupported_0412[5..7].copy_from_slice(&0x0413_u16.to_be_bytes());
    match decrypt_0412_zero_prefixed(
        &unsupported_0412,
        &receive0412.key,
        receive0412.max_plaintext,
    ) {
        Err(Decrypt0412Error::UnsupportedCommand { command: 0x0413 }) => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:0412-command",
                "unexpected 0412 command outcome",
            ));
        }
    }

    let missing_key_context = Receive0400Context {
        caller_flag: receive0400.caller_flag,
        selector_state: receive0400.selector_state,
        caller_key_a14: None,
        max_plaintext_len: receive0400.max_plaintext,
    };
    match receive_prelogin_status0(&frames[1], &missing_key_context) {
        Err(Receive0400Error::MissingCallerKey) => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:missing-key",
                "unexpected missing-key outcome",
            ));
        }
    }

    match decrypt_0412_zero_prefixed(
        &frames[3],
        &receive0412.wrong_key,
        receive0412.max_plaintext,
    ) {
        Err(Decrypt0412Error::Unprotect(UnprotectError::TrailerNotZero { .. })) => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:wrong-key",
                "unexpected wrong-key outcome",
            ));
        }
    }

    let mut nonzero_prefix = frames[3].clone();
    nonzero_prefix[13] = 1;
    match decrypt_0412_zero_prefixed(&nonzero_prefix, &receive0412.key, receive0412.max_plaintext) {
        Err(Decrypt0412Error::NonzeroPrefixNoPlaintext { observed: 1 }) => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:0412-prefix",
                "unexpected nonzero-prefix outcome",
            ));
        }
    }

    match decrypt_0412_zero_prefixed(
        &receive0412.empty_plaintext_expected_frame,
        &receive0412.key,
        receive0412.max_plaintext,
    ) {
        Ok(empty)
            if empty.plaintext.is_empty()
                && empty.retained_prefix_octet == 0
                && empty.header == receive0412.header =>
        {
            count += 1;
        }
        _other => {
            return Err(VerifyError::new(
                "negative:0412-empty",
                "unexpected empty-plaintext outcome",
            ));
        }
    }

    let missing_selector = &receive0400.plaintext[..receive0400.plaintext.len() - 1];
    let missing_selector_frame = negative_0400_frame(receive0400, missing_selector)?;
    match receive_prelogin_status0(&missing_selector_frame, receive_context) {
        Err(Receive0400Error::Parse(PreloginStatus0Error::MissingSelectorByte {
            state: 0,
            need,
            have,
        })) if need == missing_selector.len() + 1 && have == missing_selector.len() => count += 1,
        _other => {
            return Err(VerifyError::new(
                "negative:0400-selector",
                "unexpected missing-selector outcome",
            ));
        }
    }

    let truncated_parse = &receive0400.plaintext[..receive0400.plaintext.len() - 4];
    let truncated_frame = negative_0400_frame(receive0400, truncated_parse)?;
    match receive_prelogin_status0(&truncated_frame, receive_context) {
        Err(Receive0400Error::Parse(PreloginStatus0Error::Truncated {
            stage: PreloginStatus0Stage::SecondU32,
            need,
            have,
        })) if need == receive0400.plaintext.len() - 1 && have == truncated_parse.len() => {
            count += 1;
        }
        _other => {
            return Err(VerifyError::new(
                "negative:parse-truncated",
                "unexpected parse-truncated outcome",
            ));
        }
    }

    let mut wrapped = receive0400.plaintext.clone();
    let last = wrapped.len() - 1;
    wrapped[last] = 0xff;
    if !matches!(
        parse_prelogin_status0_selector1_exact(&wrapped, 0),
        Err(PreloginStatus0Error::SelectorMismatch { selector: 0 })
    ) {
        return Err(VerifyError::new(
            "negative:handoff",
            "wrapped selector was not rejected",
        ));
    }
    count += 1;

    Ok(count)
}
