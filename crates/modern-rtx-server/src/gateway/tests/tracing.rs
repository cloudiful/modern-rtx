use super::*;

#[test]
fn the_inbound_trace_is_off_by_default() {
    assert!(
        !LiveGatewayLimits::default().trace_inbound,
        "an unset flag keeps the default behaviour"
    );
    assert!(
        !trace_inbound_enabled(None),
        "an unset environment variable leaves the trace off"
    );
}

#[test]
fn only_the_exact_value_one_enables_the_inbound_trace() {
    let one = std::ffi::OsStr::new("1");
    assert!(trace_inbound_enabled(Some(one)));
    for other in ["0", "true", "yes", "", " 1"] {
        assert!(
            !trace_inbound_enabled(Some(std::ffi::OsStr::new(other))),
            "`{other}` must not enable the trace"
        );
    }
}

#[test]
fn a_failing_body_trace_records_only_the_structural_head() {
    let mut body: Vec<u8> = (0_u8..24).collect();
    body.extend_from_slice(b"SECRET CONTENT");
    let error = ReceiveChatError::StringOddLength {
        field: ChatBodyField::Class,
        bytes: 53,
    };

    let trace = InboundBodyTrace::new(&body, &error);

    assert_eq!(trace.plaintext_len, body.len());
    assert_eq!(
        trace.head_hex, "000102030405060708090a0b0c0d0e0f1011121314151617",
        "exactly the first 24 bytes, lowercase hex"
    );
    assert_eq!(
        trace.head_hex.len(),
        INBOUND_TRACE_HEAD_BYTES * 2,
        "the head does not grow with the body"
    );
    assert_eq!(trace.field, Some(ChatBodyField::Class));
    assert!(
        !trace.head_hex.contains("53454352"),
        "no byte past the structural head reaches the trace"
    );
}

#[test]
fn a_short_failing_body_trace_is_bounded_by_the_body() {
    let body = [0xde, 0xad, 0xbe, 0xef];
    let error = ReceiveChatError::StringMissingNul {
        field: ChatBodyField::MessageType,
    };

    let trace = InboundBodyTrace::new(&body, &error);

    assert_eq!(trace.plaintext_len, 4);
    assert_eq!(trace.head_hex, "deadbeef");
    assert_eq!(trace.field, Some(ChatBodyField::MessageType));
}

#[test]
fn a_trace_of_a_non_field_failure_names_no_field() {
    let body = [0_u8; 8];
    let trace = InboundBodyTrace::new(
        &body,
        &ReceiveChatError::TruncatedBody {
            offset: 8,
            needed: 4,
        },
    );

    assert_eq!(trace.plaintext_len, 8);
    assert_eq!(trace.head_hex, "0000000000000000");
    assert_eq!(trace.field, None);
}

/// Builds a module-layout body: a 12-byte prefix, `a6`, the class byte
/// count and the class bytes without a terminator.
fn module_body(class: &str) -> Vec<u8> {
    let units: Vec<u16> = class.encode_utf16().collect();
    let mut body = vec![0_u8; CLASS_COUNT_OFFSET];
    body[0..4].copy_from_slice(&0x0102_0304_u32.to_be_bytes());
    body[12..16].copy_from_slice(&1_700_000_000_u32.to_be_bytes());
    let count = u8::try_from(units.len() * 2).expect("the class fits a one-byte count");
    body.push(count);
    for unit in units {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    body
}

/// Builds a chat-layout body through the class field, terminator included.
fn chat_class_body(class: &str) -> Vec<u8> {
    let units: Vec<u16> = class.encode_utf16().collect();
    let mut body = vec![0_u8; CLASS_COUNT_OFFSET];
    let count = u8::try_from((units.len() + 1) * 2).expect("the class fits a one-byte count");
    body.push(count);
    for unit in units {
        body.extend_from_slice(&unit.to_le_bytes());
    }
    body.extend_from_slice(&0_u16.to_le_bytes());
    body
}

#[test]
fn a_module_frame_is_classified_and_tallied_without_a_chat_warning() {
    let inner = resolver_inner();
    let body = module_body("Tencent.RTX.RTXCPro");

    assert_eq!(
        sniff_module_class(&body),
        Some(String::from("Tencent.RTX.RTXCPro")),
        "the class is read from the module layout"
    );
    assert_eq!(
        inner.classify_body_failure(&body),
        BodyParseFailure::ModuleFrame {
            class: String::from("Tencent.RTX.RTXCPro"),
        },
        "a module class takes the debug path, not the chat warning"
    );
    assert_eq!(inner.skips.module_frames.load(Ordering::Relaxed), 1);
    assert_eq!(
        inner.skips.unparsable_bodies.load(Ordering::Relaxed),
        0,
        "a module frame is not a chat-class failure"
    );
    assert_eq!(
        inner.skips.module_class_summary(),
        "Tencent.RTX.RTXCPro=1",
        "the tally groups module frames by class"
    );

    // A second module frame of another class is grouped separately.
    inner.classify_body_failure(&module_body("Tencent.RTX.OrgStruct"));
    assert_eq!(inner.skips.module_frames.load(Ordering::Relaxed), 2);
    assert_eq!(
        inner.skips.module_class_summary(),
        "Tencent.RTX.OrgStruct=1, Tencent.RTX.RTXCPro=1"
    );
}

#[test]
fn a_chat_class_body_keeps_the_warning_path() {
    let inner = resolver_inner();
    let body = chat_class_body(CHAT_CLASS);

    assert!(
        parse_inbound_chat_body(&body).is_err(),
        "the synthetic body is genuinely unparsable as chat"
    );
    assert_eq!(
        sniff_module_class(&body),
        None,
        "the chat class is never treated as a module"
    );
    assert_eq!(
        inner.classify_body_failure(&body),
        BodyParseFailure::ChatClass
    );
    assert_eq!(
        inner.skips.unparsable_bodies.load(Ordering::Relaxed),
        1,
        "a chat-class failure stays counted as a chat failure"
    );
    assert_eq!(inner.skips.module_frames.load(Ordering::Relaxed), 0);
}

#[test]
fn an_unreadable_class_keeps_the_warning_path() {
    let inner = resolver_inner();

    let too_short = vec![0_u8; CLASS_COUNT_OFFSET];
    assert_eq!(sniff_module_class(&too_short), None);

    let mut odd_count = vec![0_u8; CLASS_COUNT_OFFSET];
    odd_count.push(3);
    odd_count.extend_from_slice(&[0x41, 0x00, 0x42]);
    assert_eq!(
        sniff_module_class(&odd_count),
        None,
        "an odd count is not a class"
    );

    let mut unpaired_surrogate = vec![0_u8; CLASS_COUNT_OFFSET];
    unpaired_surrogate.push(2);
    unpaired_surrogate.extend_from_slice(&[0x00, 0xd8]);
    assert_eq!(
        sniff_module_class(&unpaired_surrogate),
        None,
        "an invalid UTF-16 class is not a module class"
    );

    let mut oversized = vec![0_u8; CLASS_COUNT_OFFSET];
    let mut units: Vec<u16> = MODULE_CLASS_PREFIX.encode_utf16().collect();
    units.resize(SNIFF_CLASS_MAX_BYTES / 2 + 1, u16::from(b'A'));
    let count = u8::try_from(units.len() * 2).expect("fits a byte");
    oversized.push(count);
    for unit in units {
        oversized.extend_from_slice(&unit.to_le_bytes());
    }
    assert_eq!(
        sniff_module_class(&oversized),
        None,
        "the class cap is enforced"
    );

    let foreign = module_body("Other.Protocol");
    assert_eq!(
        sniff_module_class(&foreign),
        None,
        "only Tencent.RTX.* classes are module frames"
    );

    for body in [
        &too_short,
        &odd_count,
        &unpaired_surrogate,
        &oversized,
        &foreign,
    ] {
        assert_eq!(
            inner.classify_body_failure(body),
            BodyParseFailure::ChatClass,
            "an unreadable class keeps the warning path"
        );
    }
    assert_eq!(inner.skips.unparsable_bodies.load(Ordering::Relaxed), 5);
    assert_eq!(inner.skips.module_frames.load(Ordering::Relaxed), 0);
}

#[test]
fn the_module_tally_is_bounded_to_eight_classes() {
    let skips = SkipCounters::default();
    for index in 0..10 {
        skips.record_module_frame(&format!("Tencent.RTX.Mod{index}"));
    }

    let summary = skips.module_class_summary();

    assert_eq!(
        summary.matches("Tencent.RTX.Mod").count(),
        MAX_MODULE_CLASSES_IN_SUMMARY,
        "at most eight classes are named"
    );
    assert!(
        summary.ends_with("(+2 more)"),
        "the rest collapse into a suffix: {summary}"
    );
    assert_eq!(skips.module_frames.load(Ordering::Relaxed), 10);
}

// ---------------------------------------------------------------------
// Offline body loopback: 8015 index/file plus one 8003 transfer.
// ---------------------------------------------------------------------
