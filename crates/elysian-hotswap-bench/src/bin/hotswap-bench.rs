//! Release-mode Zen 5 benchmark CLI for hot-swap quiesce simulation and GNU vs
//! `uutils` coreutils differential baselines (`DAB-1431`).

use std::hint::black_box;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Instant;

use elysian_hotswap_bench::{is_within_sub_ms_budget_ns, summarize_samples_ns};

fn bench_uevent_quiesce_frame(rounds: usize) -> (u64, u64, u64, u64) {
    let mut samples = Vec::with_capacity(rounds);
    // Warmup
    for seq in 1..=64u64 {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(
            b"ACTION=quiesce\0DEVPATH=/devices/pci0000:00/0000:00:01.0\0SUBSYSTEM=pci\0SEQNUM=",
        );
        buf.extend_from_slice(seq.to_string().as_bytes());
        buf.extend_from_slice(b"\0QUIESCE_US=42\0");
        black_box(buf);
    }
    for seq in 1..=(rounds as u64) {
        let start = Instant::now();
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(
            b"ACTION=quiesce\0DEVPATH=/devices/pci0000:00/0000:00:01.0\0SUBSYSTEM=pci\0SEQNUM=",
        );
        buf.extend_from_slice(seq.to_string().as_bytes());
        buf.extend_from_slice(b"\0QUIESCE_US=42\0");
        black_box(&buf);
        let ns = start.elapsed().as_nanos() as u64;
        samples.push(ns);
    }
    let stats = summarize_samples_ns(&samples).unwrap();
    (stats.p50_ns, stats.p95_ns, stats.p99_ns, stats.max_ns)
}

fn bench_cmd_stdin(
    bin: &str,
    args: &[&str],
    payload: &[u8],
    rounds: usize,
) -> Option<(u64, u64, u64)> {
    // Verify binary exists and succeeds once before timing.
    let probe = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    probe.stdin.as_ref()?.write_all(payload).ok()?;
    let status = probe.wait_with_output().ok()?;
    if !status.status.success() {
        return None;
    }

    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        let mut child = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(payload).ok()?;
        }
        let out = child.wait_with_output().ok()?;
        black_box(out.status.code());
        samples.push(start.elapsed().as_nanos() as u64);
    }
    let stats = summarize_samples_ns(&samples)?;
    Some((stats.p50_ns, stats.p95_ns, stats.p99_ns))
}

fn main() {
    let rounds_ctrl = 10_000usize;
    let (p50, p95, p99, max) = bench_uevent_quiesce_frame(rounds_ctrl);
    let sub_ms = is_within_sub_ms_budget_ns(p99);

    let payload = b"alpha\ndelta\ncharlie\nbravo\necho\n".repeat(256);
    let rounds_cli = 31usize;

    let gnu_sha = bench_cmd_stdin("sha256sum", &[], &payload, rounds_cli);
    let gnu_sort = bench_cmd_stdin("sort", &[], &payload, rounds_cli);
    let gnu_wc = bench_cmd_stdin("wc", &["-l"], &payload, rounds_cli);

    let has_uutils = Command::new("uutils")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    println!("{{");
    println!(
        "  \"hotswap_uevent_frame_10k\": {{\"p50_ns\": {p50}, \"p95_ns\": {p95}, \"p99_ns\": {p99}, \"max_ns\": {max}, \"within_sub_ms_p99\": {sub_ms}}},"
    );
    for (name, res) in [
        ("gnu_sha256sum_7k9b", gnu_sha),
        ("gnu_sort_1280l", gnu_sort),
        ("gnu_wc_l_1280l", gnu_wc),
    ] {
        if let Some((a, b, c)) = res {
            println!("  \"{name}\": {{\"p50_ns\": {a}, \"p95_ns\": {b}, \"p99_ns\": {c}}},");
        } else {
            println!("  \"{name}\": null,");
        }
    }
    println!(
        "  \"uutils_status\": \"{}\"",
        if has_uutils {
            "available"
        } else {
            "env_blocked"
        }
    );
    println!("}}");
}
