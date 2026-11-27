#[path = "support/offline_conversation.rs"]
mod offline_conversation;

use offline_conversation::verify_fixture_text;

const FIXTURE: &str = include_str!("fixtures/offline_conversation_vectors.txt");

fn verified(value: bool) -> &'static str {
    if value { "verified" } else { "failed" }
}

fn main() {
    if std::env::args().nth(1).is_some() {
        eprintln!("usage: offline_conversation");
        eprintln!("RESULT FAIL usage");
        std::process::exit(2);
    }

    println!("MODE synthetic-offline");
    match verify_fixture_text(FIXTURE) {
        Ok(report)
            if report.fragmented
                && report.coalesced
                && report.prelogin
                && report.selector1_handoff
                && report.request
                && report.login_reply_decrypted_not_authenticated =>
        {
            println!("frames={}", report.frames);
            println!("fragmented={}", verified(report.fragmented));
            println!("coalesced={}", verified(report.coalesced));
            println!("prelogin={}", verified(report.prelogin));
            println!("selector1-handoff={}", verified(report.selector1_handoff));
            println!("request={}", verified(report.request));
            println!(
                "login-reply={}",
                if report.login_reply_decrypted_not_authenticated {
                    "decrypted-not-authenticated"
                } else {
                    "failed"
                }
            );
            println!("negative-cases={}", report.negative_cases);
            println!("RESULT PASS");
        }
        Ok(_) => {
            eprintln!("RESULT FAIL report");
            std::process::exit(1);
        }
        Err(error) => {
            eprintln!("RESULT FAIL {}", error.stage());
            std::process::exit(1);
        }
    }
}
