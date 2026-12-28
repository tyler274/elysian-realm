//! Zen 5 `--release` microbenchmark driver for Milestone M47 pure-Rust
//! systemd components (`DAB-2007`).

use std::fs;
use std::hint::black_box;
use std::time::Instant;

use elysian_journald::{JournalRing, Priority};
use elysian_systemd_cli::{CliTool, SystemState, dispatch};
use elysian_systemd_core::dag::{JobMode, TransactionSolver};
use elysian_systemd_core::parser::UnitFile;
use elysian_systemd_oracle::{diff_symbols, parse_version_script};
use elysian_udevd::{RuleSet, SysfsDevice, Uevent, UeventAction};

const ITERS: usize = 2_000;

fn read_vm_hwm_kib() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn bench<F: FnMut()>(name: &str, mut f: F) {
    let t0 = Instant::now();
    f();
    let cold_us = t0.elapsed().as_secs_f64() * 1_000_000.0;

    let t1 = Instant::now();
    for _ in 0..ITERS {
        f();
    }
    let warm_us = (t1.elapsed().as_secs_f64() * 1_000_000.0) / (ITERS as f64);
    let ops_per_s = if warm_us > 0.0 {
        1_000_000.0 / warm_us
    } else {
        0.0
    };
    println!(
        "{name}: cold_us={cold_us:.2} warm_us={warm_us:.2} ops_per_s={ops_per_s:.0} vm_hwm_kib={}",
        read_vm_hwm_kib()
    );
}

fn main() {
    let unit_a = "[Unit]\nDescription=Service A\nRequires=b.service\nAfter=b.service\n[Service]\nExecStart=/bin/true\n";
    let unit_b = "[Unit]\nDescription=Service B\n[Service]\nExecStart=/bin/true\n";
    bench("unit_parse_dag_solve", || {
        let a = UnitFile::parse("a.service", black_box(unit_a)).expect("unit a");
        let b = UnitFile::parse("b.service", black_box(unit_b)).expect("unit b");
        let mut solver = TransactionSolver::new();
        solver.insert_unit(&a).expect("insert a");
        solver.insert_unit(&b).expect("insert b");
        let plan = solver.solve("a.service", JobMode::Start).expect("plan");
        black_box(plan.order.len());
    });

    let mut ring = JournalRing::new(512, 512 * 1024, 4).expect("ring");
    let mut seq = 0u64;
    bench("journal_append_query", || {
        seq = seq.wrapping_add(1);
        let _ = ring.append(
            seq,
            Priority::Info,
            "bench.service",
            "pure-rust systemd benchmark entry",
            &[("CODE", "OK")],
        );
        let res = ring.query(Priority::Warning, Some("bench.service"));
        black_box(res.len());
    });

    let rules_text = "ACTION==\"add\", SUBSYSTEM==\"block\", KERNEL==\"nvme*\", MODE=\"0660\", TAG+=\"elysia\"\n";
    let mut dev = SysfsDevice::new("/devices/pci0000:00/nvme0n1", "block").expect("valid device");
    dev.devtype = Some("disk".to_string());
    dev.devnode = Some("nvme0n1".to_string());
    let uev = Uevent {
        action: UeventAction::Add,
        devpath: "/devices/pci0000:00/nvme0n1".to_string(),
        seqnum: 1,
        subsystem: "block".to_string(),
        devtype: Some("disk".to_string()),
        properties: Default::default(),
        tags: Vec::new(),
    };
    bench("udevd_rule_parse_eval", || {
        let rs = RuleSet::parse(black_box(rules_text)).expect("rules");
        let out = rs.evaluate(&dev, &uev).expect("eval");
        black_box(out.tags.len());
    });

    let mut cli_state = SystemState::new("elysia");
    cli_state
        .register_unit("sshd.service", "OpenSSH")
        .expect("register unit");
    let _ = cli_state
        .journal
        .append(1, Priority::Info, "sshd.service", "started", &[]);
    bench("cli_systemctl_is_active", || {
        let out = dispatch(
            CliTool::Systemctl,
            &["is-active", "sshd.service"],
            &mut cli_state,
        );
        black_box(out.exit_code);
    });
    bench("cli_journalctl_json", || {
        let out = dispatch(
            CliTool::Journalctl,
            &["-u", "sshd.service", "-o", "json", "-n", "10"],
            &mut cli_state,
        );
        black_box(out.stdout.len());
    });

    let ver_script =
        "LIBUDEV_183 {\nglobal:\n  udev_new;\n  udev_unref;\n  udev_ref;\nlocal:\n  *;\n};\n";
    let stock = parse_version_script(ver_script).expect("stock");
    bench("oracle_parse_and_diff", || {
        let ours = parse_version_script(black_box(ver_script)).expect("ours");
        let rep = diff_symbols(&stock, &ours);
        black_box(rep.ver_exact.len());
    });
}
