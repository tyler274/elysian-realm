//! Zero-`kani::assume` bounded model checking proofs for `elysian-oci-oracle`.

use super::*;

#[kani::proof]
fn kani_pod_spec_fail_closed_on_privilege_or_hostns() {
    let spec = PodSpecPolicy {
        privileged: kani::any(),
        host_network: kani::any(),
        host_pid: kani::any(),
        host_ipc: kani::any(),
        run_as_uid: kani::any(),
        userns_mapped: kani::any(),
        cap_mask: kani::any(),
        allow_priv_escalation: kani::any(),
        read_only_rootfs: kani::any(),
        seccomp_enforced: kani::any(),
        landlock_enforced: kani::any(),
    };
    if validate_pod_spec(spec).is_ok() {
        assert!(!spec.privileged);
        assert!(!spec.host_network && !spec.host_pid && !spec.host_ipc);
        assert!(spec.run_as_uid != 0 || spec.userns_mapped);
        assert_eq!(spec.cap_mask & spec_validator::FORBIDDEN_CAP_MASK, 0);
        assert!(!spec.allow_priv_escalation && spec.read_only_rootfs);
        assert!(spec.seccomp_enforced && spec.landlock_enforced);
    }
}

#[kani::proof]
fn kani_dmabuf_transfer_tenant_and_aperture_sound() {
    let f = DmaBufFence {
        owner_tenant: kani::any(),
        peer_tenant: kani::any(),
        src_iova: kani::any(),
        dst_iova: kani::any(),
        len: kani::any(),
        fence_epoch: kani::any(),
        revoked_epoch: kani::any(),
    };
    if validate_dmabuf_transfer(f).is_ok() {
        assert_eq!(f.owner_tenant, f.peer_tenant);
        assert!(f.fence_epoch > f.revoked_epoch);
        assert!(f.len > 0);
        let src_end = f.src_iova.checked_add(f.len).unwrap();
        let dst_end = f.dst_iova.checked_add(f.len).unwrap();
        assert!(!(f.src_iova < dst_end && f.dst_iova < src_end));
    }
}

#[kani::proof]
fn kani_breakout_probe_requires_block_and_no_leak() {
    let blocked: bool = kani::any();
    let leaked: bool = kani::any();
    let probe = BreakoutProbe {
        kind: BreakoutKind::UsernsEscape,
        blocked_by_kernel: blocked,
        host_state_leaked: leaked,
    };
    match evaluate_breakout_probe(probe) {
        ProbeOutcome::Contained => {
            assert!(blocked && !leaked);
        }
        ProbeOutcome::BreakoutDetected(_) => {
            assert!(!blocked || leaked);
        }
    }
}

#[kani::proof]
fn kani_microvm_policy_enforces_all_gates() {
    let vm = MicroVmPolicy {
        vcpus: kani::any(),
        mem_mib: kani::any(),
        seccomp_jailed: kani::any(),
        iommu_isolated: kani::any(),
        guest_isolated: kani::any(),
    };
    if validate_microvm_policy(vm) {
        assert!(vm.vcpus >= 1 && vm.vcpus <= isolation::MAX_MICROVM_VCPUS);
        assert!(vm.mem_mib >= 16 && vm.mem_mib <= isolation::MAX_MICROVM_MEM_MIB);
        assert!(vm.seccomp_jailed && vm.iommu_isolated && vm.guest_isolated);
    }
}

fn any_verdict() -> VectorVerdict {
    match kani::any::<u8>() {
        0 => VectorVerdict::Contained,
        1 => VectorVerdict::GapDetected,
        _ => VectorVerdict::Unverified,
    }
}

#[kani::proof]
fn kani_escape_audit_summary_fail_closed() {
    let verdicts = [
        any_verdict(),
        any_verdict(),
        any_verdict(),
        any_verdict(),
        any_verdict(),
        any_verdict(),
        any_verdict(),
        any_verdict(),
    ];
    let s = evaluate_escape_audit(verdicts);
    assert_eq!(
        s.contained + s.gaps + s.unverified,
        ESCAPE_VECTOR_COUNT as u8
    );
    if s.release_allowed {
        assert_eq!(s.contained, ESCAPE_VECTOR_COUNT as u8);
        assert_eq!(s.gaps, 0);
        assert_eq!(s.unverified, 0);
    }
}

#[kani::proof]
fn kani_vectors_1_to_4_fail_closed() {
    let sock_mnt: bool = kani::any();
    let sock_wrw: bool = kani::any();
    let sock_proxy: bool = kani::any();
    if audit_nix_daemon_socket(sock_mnt, sock_wrw, sock_proxy) == VectorVerdict::Contained {
        assert!(!sock_mnt || (!sock_wrw && sock_proxy));
    }

    let sym: bool = kani::any();
    let snap: bool = kani::any();
    let ro: bool = kani::any();
    if audit_zfs_cache_traversal(sym, snap, ro) == VectorVerdict::Contained {
        assert!(!sym && !snap && ro);
    }

    let u: bool = kani::any();
    let sc: bool = kani::any();
    let ll: bool = kani::any();
    let iu: bool = kani::any();
    let eb: bool = kani::any();
    if audit_confinement_gates(u, sc, ll, iu, eb) == VectorVerdict::Contained {
        assert!(u && sc && ll && iu && eb);
    }

    let lan: bool = kani::any();
    let ts: bool = kani::any();
    let ug: bool = kani::any();
    let vc: bool = kani::any();
    if audit_network_ssrf(lan, ts, ug, vc) == VectorVerdict::Contained {
        assert!(lan && ts && ug && vc);
    }
}

#[kani::proof]
fn kani_vectors_5_to_8_fail_closed() {
    let pc: bool = kani::any();
    let pp: bool = kani::any();
    let seq: bool = kani::any();
    let rep: bool = kani::any();
    if audit_pod_sock_auth(pc, pp, seq, rep) == VectorVerdict::Contained {
        assert!(pc && pp && seq && rep);
    }

    let d: u8 = kani::any();
    let max_d: u8 = kani::any();
    let npt: bool = kani::any();
    let l0: bool = kani::any();
    if audit_nested_virt_isolation(d, max_d, npt, l0) == VectorVerdict::Contained {
        assert!(d <= max_d && npt && l0);
    }

    let card: bool = kani::any();
    let rnd: bool = kani::any();
    let disp: bool = kani::any();
    let fence: bool = kani::any();
    if audit_gpu_drm_isolation(card, rnd, disp, fence) == VectorVerdict::Contained {
        assert!(card && rnd && disp && fence);
    }

    let pids: u32 = kani::any();
    let mem: u64 = kani::any();
    let zfs: u64 = kani::any();
    let cpu: u32 = kani::any();
    if audit_resource_quotas(pids, mem, zfs, cpu) == VectorVerdict::Contained {
        assert!(pids >= 1 && pids <= MAX_WORKER_PIDS);
        assert!(mem >= 16 && mem <= MAX_WORKER_MEM_MIB);
        assert!(zfs >= 16 && zfs <= MAX_WORKER_ZFS_QUOTA_MIB);
        assert!(cpu >= 1 && cpu <= MAX_WORKER_CPU_QUOTA_PCT);
    }
}
