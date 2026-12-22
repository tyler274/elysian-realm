//! Black-box differential probe CLI invoked by `nix/packages/elynix-diff-oracle`.

use std::env;
use std::fs;
use std::path::Path;

use elynix_compat::{
    DEFAULT_STORE_DIR, Sha256, StorePath, encode_hex, encode_nix_base32, text_store_path,
};
use elynix_drv::{parse_drv, to_aterm};
use elynix_nar::{decode_nar, dump_path_stats, encode_nar};
use elynix_narinfo::{parse_narinfo, parse_trusted_key};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: diff_probe <nar-stats|nar-roundtrip|drv-roundtrip|text-path|verify-narinfo> ..."
        );
        std::process::exit(2);
    }
    match args[1].as_str() {
        "nar-stats" => {
            let stats = dump_path_stats(Path::new(&args[2])).expect("dump_path_stats");
            println!(
                "{} {} {}",
                stats.byte_len,
                encode_hex(&stats.sha256),
                encode_nix_base32(&stats.sha256)
            );
        }
        "nar-roundtrip" => {
            let raw = fs::read(&args[2]).expect("read nar");
            let node = decode_nar(&raw).expect("decode_nar");
            let reencoded = encode_nar(&node).expect("encode_nar");
            if raw != reencoded {
                eprintln!(
                    "NAR roundtrip mismatch ({} != {})",
                    raw.len(),
                    reencoded.len()
                );
                std::process::exit(1);
            }
            println!(
                "{} {}",
                reencoded.len(),
                encode_nix_base32(&Sha256::digest(&reencoded))
            );
        }
        "drv-roundtrip" => {
            let raw = fs::read_to_string(&args[2]).expect("read drv");
            let parsed = parse_drv(&raw).expect("parse_drv");
            let re = to_aterm(&parsed);
            if raw != re {
                eprintln!("DRV roundtrip mismatch");
                std::process::exit(1);
            }
            println!(
                "OK outputs={} input_drvs={}",
                parsed.outputs.len(),
                parsed.input_drvs.len()
            );
        }
        "text-path" => {
            let name = &args[2];
            let content = fs::read(&args[3]).expect("read content");
            let sp =
                text_store_path(DEFAULT_STORE_DIR, name, &content, &[]).expect("text_store_path");
            println!("{}", sp.to_full_path());
        }
        "verify-narinfo" => {
            let text = fs::read_to_string(&args[2]).expect("read narinfo");
            let key = parse_trusted_key(&args[3]).expect("parse_trusted_key");
            let ni = parse_narinfo(&text).expect("parse_narinfo");
            let _ = StorePath::parse(&ni.store_path.to_full_path()).expect("store path");
            ni.verify_signature(&[key]).expect("verify_signature");
            println!("VERIFIED");
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
