use super::*;

fn synthetic_visit_reply(account: &str, a6: u32) -> modern_rtx_legacy_protocol::VisitInfoReply {
    use modern_rtx_legacy_protocol::visit_info::VisitInfo;
    modern_rtx_legacy_protocol::VisitInfoReply {
        module: modern_rtx_legacy_protocol::VISIT_INFO_MODULE.to_string(),
        guid: modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID.to_string(),
        account: account.to_string(),
        a7: 1,
        a6,
        info: VisitInfo {
            proto_version: String::new(),
            org_version: "0000000000000001".to_string(),
            info_svr_ip: std::net::Ipv4Addr::new(192, 0, 2, 10),
            info_svr_port: 8010,
            org_file_dir: "OrgFiles".to_string(),
            org_file_name: "Orgstruct_1.zip".to_string(),
            user_list_file_dir: "OrgFiles".to_string(),
            user_list_file_name: "UserList_1.zip".to_string(),
            user_list_version: "1".to_string(),
            root_user_version: "1".to_string(),
        },
    }
}

#[test]
fn a_directory_reply_must_name_the_requesting_account() {
    let started = 1_700_000_000_i64;
    let ours = synthetic_visit_reply("alice", 1_700_000_001);
    assert_eq!(
        classify_directory_reply(&ours, "alice", started),
        DirectoryReplyMatch::Matched
    );

    let other_account = synthetic_visit_reply("bob", 1_700_000_001);
    assert_eq!(
        classify_directory_reply(&other_account, "alice", started),
        DirectoryReplyMatch::WrongAccount,
        "a reply that names another account never answers ours"
    );
}

#[test]
fn a_directory_reply_older_than_the_window_is_stale() {
    let started = 1_700_000_000_i64;
    let current = synthetic_visit_reply(
        "alice",
        u32::try_from(started + 1).expect("fits in u32 seconds"),
    );
    assert_eq!(
        classify_directory_reply(&current, "alice", started),
        DirectoryReplyMatch::Matched
    );

    let tolerated = synthetic_visit_reply(
        "alice",
        u32::try_from(started - DIRECTORY_REPLY_MAX_AGE_SKEW_SECONDS).expect("skew boundary"),
    );
    assert_eq!(
        classify_directory_reply(&tolerated, "alice", started),
        DirectoryReplyMatch::Matched
    );

    let stale = synthetic_visit_reply(
        "alice",
        u32::try_from(started - DIRECTORY_REPLY_MAX_AGE_SKEW_SECONDS - 1)
            .expect("just past the skew"),
    );
    assert_eq!(
        classify_directory_reply(&stale, "alice", started),
        DirectoryReplyMatch::StaleA6,
        "a reply from an earlier attempt is refused"
    );
}

#[test]
fn a_reply_for_another_module_is_not_a_visit_info_reply() {
    use modern_rtx_legacy_protocol::visit_info::VisitInfoReply;
    fn units(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    fn push_u8_counted(body: &mut Vec<u8>, text: &str) {
        let bytes = units(text);
        body.push(u8::try_from(bytes.len() + 2).expect("fits"));
        body.extend_from_slice(&bytes);
        body.extend_from_slice(&[0, 0]);
    }
    fn push_u16_counted(body: &mut Vec<u8>, text: &str) {
        let bytes = units(text);
        let count = u16::try_from(bytes.len() + 2).expect("fits");
        body.extend_from_slice(&count.to_be_bytes());
        body.extend_from_slice(&bytes);
        body.extend_from_slice(&[0, 0]);
    }
    let body = |module: &str, guid: &str, command: &str| -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1_u16.to_be_bytes());
        body.extend_from_slice(&[0; 4]);
        body.extend_from_slice(&[0; 2]);
        body.extend_from_slice(&1_u32.to_be_bytes());
        body.extend_from_slice(&1_700_000_000_u32.to_be_bytes());
        push_u8_counted(&mut body, module);
        push_u16_counted(&mut body, module);
        push_u8_counted(&mut body, guid);
        push_u16_counted(&mut body, "alice");
        body.extend_from_slice(&[0x01, 0x01]);
        let document = format!(
            "<RTXCData>\
             <Item Key=\"Command\" Type=\"String\">{command}</Item>\
             <Item Key=\"Result\" Type=\"Long\">0</Item>\
             <Item Key=\"OrgVersion\" Type=\"String\">0000000000000001</Item>\
             <Item Key=\"InfoSvrIP\" Type=\"String\">192.0.2.10</Item>\
             <Item Key=\"InfoSvrPort\" Type=\"Long\">8010</Item>\
             <Item Key=\"OrgFileDir\" Type=\"String\">a</Item>\
             <Item Key=\"OrgFileName\" Type=\"String\">b</Item>\
             <Item Key=\"UserListFileDir\" Type=\"String\">c</Item>\
             <Item Key=\"UserListFileName\" Type=\"String\">d</Item>\
             <Item Key=\"UserListVersion\" Type=\"String\">1</Item>\
             <Item Key=\"RootUserVersion\" Type=\"String\">1</Item>\
             </RTXCData>"
        );
        let bytes = units(&document);
        let count = u16::try_from(bytes.len() + 2).expect("fits");
        body.extend_from_slice(&count.to_be_bytes());
        body.extend_from_slice(&bytes);
        body.extend_from_slice(&[0, 0]);
        body
    };
    let check = |bytes: &[u8]| -> Result<VisitInfoReply, _> {
        modern_rtx_legacy_protocol::parse_visit_info_reply(bytes)
    };

    assert!(
        check(&body(
            modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
            modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID,
            modern_rtx_legacy_protocol::VISIT_INFO_COMMAND,
        ))
        .is_ok()
    );
    assert!(
        check(&body(
            "Tencent.RTX.OtherModule",
            modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID,
            modern_rtx_legacy_protocol::VISIT_INFO_COMMAND,
        ))
        .is_err()
    );
    assert!(
        check(&body(
            modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
            "{00000000-0000-0000-0000-000000000000}",
            modern_rtx_legacy_protocol::VISIT_INFO_COMMAND,
        ))
        .is_err()
    );
    assert!(
        check(&body(
            modern_rtx_legacy_protocol::VISIT_INFO_MODULE,
            modern_rtx_legacy_protocol::ORG_STRUCT_MODULE_GUID,
            "GET_DEPT_VER",
        ))
        .is_err()
    );
}

#[test]
fn the_wait_tally_keeps_parse_failures_distinguishable() {
    let mut tally = VisitInfoWaitTally::default();
    tally.record_frame(100);
    tally.record_parse_failure(VisitInfoError::WrongModule);
    tally.record_parse_failure(VisitInfoError::WrongModuleGuid);
    tally.record_parse_failure(VisitInfoError::Refused);
    tally.record_parse_failure(VisitInfoError::WrongCommand);
    tally.record_parse_failure(VisitInfoError::Missing("InfoSvrPort"));
    tally.record_parse_failure(VisitInfoError::Malformed);
    tally.record_parse_failure(VisitInfoError::Encoding);
    assert_eq!(tally.frames, 1);
    assert_eq!(tally.bytes, 100);
    assert_eq!(tally.parse_wrong_module, 1);
    assert_eq!(tally.parse_wrong_guid, 1);
    assert_eq!(tally.parse_wrong_command, 1);
    assert_eq!(tally.parse_refused, 1);
    assert_eq!(tally.parse_document, 1);
    assert_eq!(tally.parse_malformed, 2);
    tally.record_skew(1_700_000_500, 1_700_000_000);
    assert_eq!(tally.skew_seconds, Some(500));
    tally.record_skew(1, 1_700_000_000);
    assert_eq!(tally.skew_seconds, Some(-86_400));
}
