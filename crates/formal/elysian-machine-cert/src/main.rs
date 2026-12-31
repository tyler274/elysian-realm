//! CLI entrypoint for `elysian-machine-cert`.

#![forbid(unsafe_code)]

use elysian_machine_cert::{
    build_reference_input, escape_json_str, hex_encode_32, issue_certificate, verify_certificate,
    verify_machine_cert_summary,
};
use std::env;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "usage: elysian-machine-cert <command>\n\
         commands:\n\
           emit [--json]\n\
           verify [--json]\n\
           self-test [--json]"
    );
}

fn emit(json: bool) -> ExitCode {
    let cert = match build_reference_input().and_then(|input| issue_certificate(&input)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("elysian-machine-cert error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        match cert.to_deterministic_json() {
            Ok(out) => println!("{out}"),
            Err(e) => {
                eprintln!("elysian-machine-cert error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!(
            "CERT schema={} epoch={} domains={} root={}",
            cert.schema_version,
            cert.epoch,
            cert.entries.len(),
            hex_encode_32(&cert.root_digest)
        );
        for entry in &cert.entries {
            println!(
                "  {:12} v{} checks={:<4} {} ({})",
                entry.domain.as_str(),
                entry.schema_version,
                entry.check_count,
                hex_encode_32(&entry.digest),
                entry.label
            );
        }
    }
    ExitCode::SUCCESS
}

fn verify(json: bool) -> ExitCode {
    let outcome = build_reference_input().and_then(|input| {
        let cert = issue_certificate(&input)?;
        verify_certificate(&cert)?;
        Ok((cert.entries.len(), hex_encode_32(&cert.root_digest)))
    });
    match outcome {
        Ok((domains, root)) => {
            if json {
                println!("{{\"passed\":true,\"domains\":{domains},\"root_digest\":\"{root}\"}}");
            } else {
                println!("PASS domains={domains} root={root}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if json {
                println!(
                    "{{\"passed\":false,\"error\":\"{}\"}}",
                    escape_json_str(&e.to_string())
                );
            } else {
                eprintln!("FAIL {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn self_test(json: bool) -> ExitCode {
    match verify_machine_cert_summary() {
        Ok((domains, root)) => {
            if json {
                println!("{{\"passed\":true,\"domains\":{domains},\"root_digest\":\"{root}\"}}");
            } else {
                println!("PASS self-test domains={domains} root={root}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FAIL self-test: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["-h" | "--help" | "help"] => {
            usage();
            ExitCode::SUCCESS
        }
        ["emit"] => emit(false),
        ["emit", "--json"] => emit(true),
        ["verify"] => verify(false),
        ["verify", "--json"] => verify(true),
        ["self-test"] => self_test(false),
        ["self-test", "--json"] => self_test(true),
        _ => {
            usage();
            ExitCode::FAILURE
        }
    }
}
