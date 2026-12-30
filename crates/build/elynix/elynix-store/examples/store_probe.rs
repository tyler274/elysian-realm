//! CLI probe binary exposing `elynix-store` checks for `elynix-store-diff`.

use std::collections::BTreeSet;
use std::env;
use std::process::ExitCode;

use elynix_compat::{StorePath, encode_hex};
use elynix_store::{
    DaemonRequest, GcAction, StoreDaemon, StoreDb, ValidPathInfo, WireReader, WireWriter,
    collect_garbage, decode_snapshot, encode_snapshot,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("validate-path") if args.len() == 2 => match StorePath::parse(&args[1]) {
            Ok(sp) => {
                println!(
                    "{{\"valid\":true,\"hash\":\"{}\",\"name\":\"{}\"}}",
                    sp.hash_part(),
                    sp.name()
                );
                ExitCode::SUCCESS
            }
            Err(_) => {
                println!("{{\"valid\":false}}");
                ExitCode::SUCCESS
            }
        },
        Some("wire-roundtrip") if args.len() == 2 => {
            let mut w = WireWriter::new();
            w.write_str(&args[1]);
            let bytes = w.into_bytes();
            let hex = encode_hex(&bytes);
            let mut r = WireReader::new(&bytes);
            match r.read_str() {
                Ok(decoded) if decoded == args[1] && r.remaining() == 0 => {
                    println!(
                        "{{\"ok\":true,\"hex\":\"{hex}\",\"byte_len\":{}}}",
                        bytes.len()
                    );
                    ExitCode::SUCCESS
                }
                _ => {
                    eprintln!("wire roundtrip mismatch");
                    ExitCode::FAILURE
                }
            }
        }
        Some("gc-cycle-check") => {
            let mut db = StoreDb::default();
            let a = "/nix/store/00000000000000000000000000000000-a".to_string();
            let b = "/nix/store/11111111111111111111111111111111-b".to_string();
            let c = "/nix/store/22222222222222222222222222222222-c".to_string();
            let info = |path: &str, refs: &[&str], size: u64| ValidPathInfo {
                path: path.to_string(),
                deriver: None,
                nar_hash: [0x11; 32],
                nar_size: size,
                registration_time: 1,
                references: refs.iter().map(|s| (*s).to_string()).collect(),
                ultimate: false,
                sigs: Vec::new(),
                ca: None,
            };
            if db.register_valid_path(info(&a, &[&b], 100)).is_err()
                || db.register_valid_path(info(&b, &[&a], 200)).is_err()
                || db.register_valid_path(info(&c, &[&c], 400)).is_err()
            {
                return ExitCode::FAILURE;
            }
            let snap = encode_snapshot(&db);
            let Ok(mut restored) = decode_snapshot(&snap) else {
                return ExitCode::FAILURE;
            };
            let mut roots = BTreeSet::new();
            roots.insert(a.clone());
            let Ok(report) = collect_garbage(&mut restored, &roots, GcAction::DeleteDead) else {
                return ExitCode::FAILURE;
            };
            let mut daemon = StoreDaemon::new(restored);
            let mut out = WireWriter::new();
            let _ = daemon.handle_request(DaemonRequest::IsValidPath { path: a }, &mut out);
            println!(
                "{{\"live_count\":{},\"dead_count\":{},\"freed_bytes\":{}}}",
                report.live_paths.len(),
                report.dead_paths.len(),
                report.freed_bytes
            );
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "usage: store_probe <validate-path PATH | wire-roundtrip STR | gc-cycle-check>"
            );
            ExitCode::FAILURE
        }
    }
}
