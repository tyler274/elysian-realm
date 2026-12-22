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
