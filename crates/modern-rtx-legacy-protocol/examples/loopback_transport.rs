#[path = "support/loopback_transport.rs"]
mod loopback_transport;
#[path = "support/offline_conversation.rs"]
mod offline_conversation;

use loopback_transport::run_fixture_peer;

const FIXTURE: &str = include_str!("fixtures/offline_conversation_vectors.txt");

fn verified(value: bool) -> &'static str {
    if value { "verified" } else { "failed" }
}

fn main() {
    if std::env::args().nth(1).is_some() {
        eprintln!("usage: loopback_transport");
        eprintln!("RESULT FAIL usage");
        std::process::exit(2);
    }

    println!("MODE synthetic-loopback-fixture-peer");
    match run_fixture_peer(FIXTURE) {
        Ok(report)
            if report.frames == 4
                && report.fragmented
                && report.coalesced
                && report.timeouts
                && report.negative_cases == 6 =>
        {
            println!("bind=loopback-ephemeral");
            println!("transport=tcp-test-conduit");
            println!("server=fixture-peer-not-old-rtx");
            println!("frames={}", report.frames);
            println!("fragmented={}", verified(report.fragmented));
            println!("coalesced={}", verified(report.coalesced));
            println!("timeouts={}", verified(report.timeouts));
            println!("negative-cases={}", report.negative_cases);
            println!("auth=not-evaluated");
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
