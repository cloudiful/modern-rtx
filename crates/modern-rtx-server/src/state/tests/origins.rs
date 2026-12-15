use super::*;

#[test]
fn origin_check_is_bounded() {
    let allowed: Vec<String> = ALLOWED_ORIGINS.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(check_origin(None, &allowed), OriginCheck::Missing);
    assert_eq!(
        check_origin(Some("http://localhost:1420"), &allowed),
        OriginCheck::Allowed
    );
    assert_eq!(
        check_origin(Some("http://evil.example"), &allowed),
        OriginCheck::Rejected
    );
    // Exact match only: no prefix, suffix or case-insensitive matching.
    assert_eq!(
        check_origin(Some("http://localhost:1420.evil.example"), &allowed),
        OriginCheck::Rejected
    );
    assert_eq!(
        check_origin(Some("HTTP://LOCALHOST:1420"), &allowed),
        OriginCheck::Rejected
    );
}

#[test]
fn explicit_origins_are_validated_and_normalized() {
    assert_eq!(
        parse_allowed_origin("http://203.0.113.13:1420").unwrap(),
        "http://203.0.113.13:1420"
    );
    assert_eq!(
        parse_allowed_origin("https://example.com").unwrap(),
        "https://example.com"
    );
    assert_eq!(
        parse_allowed_origin("http://[::1]:1420").unwrap(),
        "http://[::1]:1420"
    );
    assert_eq!(
        parse_allowed_origin(" http://203.0.113.13:1420 ").unwrap(),
        "http://203.0.113.13:1420"
    );

    for bad in [
        "",
        "   ",
        "null",
        "*",
        "http://*",
        "http://203.0.113.13:1420/",
        "http://203.0.113.13:1420/path",
        "http://203.0.113.13:1420?x=1",
        "http://203.0.113.13:1420#f",
        "http://user@203.0.113.13:1420",
        "http://203.0.113.13:notaport",
        "http://203.0.113.13:99999",
        "http://203.0.113.13:",
        "ws://203.0.113.13:1420",
        "ftp://203.0.113.13:1420",
        "203.0.113.13:1420",
        "http://:1420",
        "http://[garbage]",
        "http://[garbage]:1420",
        "http://[::1",
        "http://[]",
        "http://[::1]extra",
        "http://[gggg::1]:1420",
    ] {
        assert!(
            parse_allowed_origin(bad).is_err(),
            "`{bad}` must be rejected"
        );
    }
}

#[test]
fn configured_origin_only_matches_itself() {
    let mut allowed: Vec<String> = ALLOWED_ORIGINS.iter().map(|s| (*s).to_string()).collect();
    allowed.push(parse_allowed_origin("http://203.0.113.13:1420").unwrap());
    assert_eq!(
        check_origin(Some("http://203.0.113.13:1420"), &allowed),
        OriginCheck::Allowed
    );
    assert_eq!(
        check_origin(Some("http://203.0.113.13:1421"), &allowed),
        OriginCheck::Rejected
    );
    assert_eq!(
        check_origin(Some("http://203.0.113.13:1420/"), &allowed),
        OriginCheck::Rejected
    );
}
