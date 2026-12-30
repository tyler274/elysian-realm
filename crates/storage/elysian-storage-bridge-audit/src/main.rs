//! Offline CLI for `elysian-storage-bridge-audit`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::process::ExitCode;

use elysian_storage_bridge_audit::l1_provision_audit::REQUIRED_SENTINEL;
use elysian_storage_bridge_audit::{
    AtomicAuditLedger, HOST_DENY_PID_A, HOST_DENY_VID, L1_TARGET_PID, L1_TARGET_VID,
    L1ProvisionTarget, NFS_NOBODY_UID, RDMA_PERM_READ, RDMA_PERM_REMOTE_READ,
    RDMA_PERM_REMOTE_WRITE, RdmaMr, RdmaRequest, ZfsAccessRequest, effective_uid, is_stateid_valid,
    scan_nix_content, validate_export_path, validate_l1_provision_target, validate_rdma_access,
    validate_zfs_access,
};

fn run_self_test() -> Result<(), String> {
    let ledger = AtomicAuditLedger::new();

    // 1. ZFS delegation checks
    let zfs_ok = validate_zfs_access(ZfsAccessRequest {
        target: "agents/elysian/src/w82",
        read_write: true,
        symlink_escapes_root: false,
    })
    .is_ok();
    let zfs_deny = validate_zfs_access(ZfsAccessRequest {
        target: "agents/elysian/src/.zfs/../rpool",
        read_write: false,
        symlink_escapes_root: false,
    })
    .is_err();
    ledger.record(zfs_ok);
    ledger.record(!zfs_deny);
    if !zfs_ok || !zfs_deny {
        return Err("ZFS delegation self-test failed".to_string());
    }

    // 2. Flake leak scanner
    let leaks = scan_nix_content("k = \"/var/lib/sbctl\";\n");
    if leaks.len() != 1 {
        return Err("flake leak scanner self-test failed".to_string());
    }
    ledger.record(false);

    // 3. L1 0bda:9210 wrong-device checks
    let l1_ok = validate_l1_provision_target(L1ProvisionTarget {
        vid: L1_TARGET_VID,
        pid: L1_TARGET_PID,
        path: "/dev/disk/by-path/virtual-l1",
        sentinel: REQUIRED_SENTINEL,
        is_virtual_image: false,
        is_mounted_or_rpool: false,
        ashift: 12,
    })
    .is_ok();
    let l1_deny = validate_l1_provision_target(L1ProvisionTarget {
        vid: HOST_DENY_VID,
        pid: HOST_DENY_PID_A,
        path: "/dev/nvme0n1",
        sentinel: REQUIRED_SENTINEL,
        is_virtual_image: false,
        is_mounted_or_rpool: false,
        ashift: 12,
    })
    .is_err();
    ledger.record(l1_ok);
    ledger.record(!l1_deny);
    if !l1_ok || !l1_deny {
        return Err("L1 provisioning self-test failed".to_string());
    }

    // 4. NFSv4.2 export / root_squash / stateid checks
    let nfs_ok = effective_uid(0, true, false) == NFS_NOBODY_UID
        && validate_export_path("/agents/elysian/ci", "/agents/elysian/ci/slot1").is_ok()
        && validate_export_path("/agents/elysian/ci", "/agents/elysian/ci/../rpool").is_err()
        && is_stateid_valid(1, 1, 5, 6, 42, 42)
        && !is_stateid_valid(1, 2, 5, 6, 42, 42);
    ledger.record(nfs_ok);
    if !nfs_ok {
        return Err("NFSv4.2 self-test failed".to_string());
    }

    // 5. RDMA MR/rkey checks
    let mr = RdmaMr {
        pd_id: 1,
        rkey: 77,
        base_addr: 0x2000,
        len: 4096,
        perm_mask: RDMA_PERM_READ | RDMA_PERM_REMOTE_READ,
        generation: 9,
        active: true,
    };
    let rdma_ok = validate_rdma_access(
        &mr,
        &RdmaRequest {
            qp_pd: 1,
            rkey: 77,
            generation: 9,
            addr: 0x2100,
            len: 128,
            perm_mask: RDMA_PERM_REMOTE_READ,
        },
    )
    .is_ok();
    let rdma_deny = validate_rdma_access(
        &mr,
        &RdmaRequest {
            qp_pd: 1,
            rkey: 77,
            generation: 9,
            addr: 0x2100,
            len: 128,
            perm_mask: RDMA_PERM_REMOTE_WRITE,
        },
    )
    .is_err();
    ledger.record(rdma_ok);
    ledger.record(!rdma_deny);
    if !rdma_ok || !rdma_deny {
        return Err("RDMA MR/rkey self-test failed".to_string());
    }

    let snap = ledger.snapshot();
    println!(
        "self-test OK: checks={} allowed={} denied={}",
        snap.checks_total, snap.allowed_total, snap.denied_total
    );
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("self-test") => run_self_test(),
        Some("scan-flake") if args.len() == 3 => {
            let text = fs::read_to_string(&args[2]).map_err(|e| format!("read error: {e}"))?;
            let findings = scan_nix_content(&text);
            if findings.is_empty() {
                println!("scan-flake OK: 0 findings");
                Ok(())
            } else {
                for f in &findings {
                    eprintln!("finding line={} rule={}", f.line, f.rule.as_str());
                }
                Err(format!("{} leak finding(s) detected", findings.len()))
            }
        }
        _ => Err("usage: elysian-storage-bridge-audit self-test | scan-flake <path>".to_string()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
