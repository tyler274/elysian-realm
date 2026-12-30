//! Pure-safe CLI entrypoint for `elysian-fpga-broker` (`DAB-3500`, M27).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_fpga_broker::{BROKER_HARDWARE_GATES, MAX_ACTIVE_LEASES, MAX_BROKER_SLOTS};

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--help" | "-h") => {
            println!("Usage: elysian-fpga-broker [--info | --version | --help]");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("elysian-fpga-broker {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--info") | None => {
            println!(
                "elysian-fpga-broker ok max_slots={MAX_BROKER_SLOTS} max_active_leases={MAX_ACTIVE_LEASES} hardware_gates={}",
                BROKER_HARDWARE_GATES.len()
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("elysian-fpga-broker: unknown argument: {other}");
            ExitCode::from(2)
        }
    }
}
