//! Zen 5 `--release` differential microbenchmark driver for Milestone `M49`
//! (`DAB-3412`, `M49.5`).

use std::hint::black_box;
use std::time::Instant;

use elysian_app_corpus_oracle::parse_elf64;
use elysian_libsystemd_abi::ffi::sd_listen_fds;
use elysian_libudev_abi::ffi::{udev_new, udev_unref};
use elysian_pam_systemd_abi::pam_sm_acct_mgmt;
use elysian_sys::arch::{host_getpid, host_gettid};

fn make_minimal_elf64() -> Vec<u8> {
    let mut b = vec![0u8; 120];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1; // EV_CURRENT
    b[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    // PT_LOAD RX (PF_R | PF_X = 5)
    b[64..68].copy_from_slice(&1u32.to_le_bytes());
    b[68..72].copy_from_slice(&5u32.to_le_bytes());
    b
}

fn read_vm_hwm_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmHWM:"))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|n| n.parse().ok())
        })
        .unwrap_or(0)
}

fn bench_ns<F: FnMut()>(iters: u64, mut f: F) -> (f64, f64) {
    let t_cold = Instant::now();
    f();
    let cold_ns = t_cold.elapsed().as_nanos() as f64;
    let t_warm = Instant::now();
    for _ in 0..iters {
        f();
    }
    let warm_ns = (t_warm.elapsed().as_nanos() as f64) / (iters as f64);
    (cold_ns, warm_ns)
}

fn main() {
    let iters: u64 = 100_000;
    let elf = make_minimal_elf64();

    let (pid_c, pid_w) = bench_ns(iters, || {
        let _ = black_box(host_getpid());
    });
    let (std_pid_c, std_pid_w) = bench_ns(iters, || {
        let _ = black_box(std::process::id());
    });
    let (tid_c, tid_w) = bench_ns(iters, || {
        let _ = black_box(host_gettid());
    });
    let (sd_c, sd_w) = bench_ns(iters, || {
        let _ = black_box(sd_listen_fds(0));
    });
    let (udev_c, udev_w) = bench_ns(iters, || {
        let u = udev_new();
        let _ = black_box(udev_unref(u));
    });
    let (pam_c, pam_w) = bench_ns(iters, || {
        let _ = black_box(pam_sm_acct_mgmt(
            core::ptr::null_mut(),
            0,
            0,
            core::ptr::null(),
        ));
    });
    let (elf_c, elf_w) = bench_ns(iters, || {
        let _ = black_box(parse_elf64(&elf));
    });

    println!("iters={iters}");
    println!("host_getpid: cold_ns={pid_c:.2} warm_ns={pid_w:.2}");
    println!("std_process_id: cold_ns={std_pid_c:.2} warm_ns={std_pid_w:.2}");
    println!("host_gettid: cold_ns={tid_c:.2} warm_ns={tid_w:.2}");
    println!("sd_listen_fds: cold_ns={sd_c:.2} warm_ns={sd_w:.2}");
    println!("udev_new_unref: cold_ns={udev_c:.2} warm_ns={udev_w:.2}");
    println!("pam_sm_acct_mgmt: cold_ns={pam_c:.2} warm_ns={pam_w:.2}");
    println!("parse_elf64_120b: cold_ns={elf_c:.2} warm_ns={elf_w:.2}");
    println!("vm_hwm_kib={}", read_vm_hwm_kib());
}
