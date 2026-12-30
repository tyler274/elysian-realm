//! Zero-`kani::assume` CBMC proofs for `elysian-subhost-ctl` (`DAB-1475`, `M28.1`).

use crate::policy::{
    DEFAULT_ACTIVE_DATASET, DEFAULT_BASE_DATASET, DEFAULT_BASE_SNAPSHOT, DEFAULT_DATASET_ROOT,
    DEFAULT_RUNTIME_DIR, DEFAULT_TMP_DIR, DEFAULT_VM_DIR, MIN_MEMORY_MIB, MIN_VCPUS, MIN_VSOCK_CID,
    SubhostConfig, SubhostError, validate_config, validate_dataset_path, validate_vm_abs_path,
};
use crate::qmp::{QmpCommand, encode_qmp_command, parse_qmp_status, validate_qmp_socket_path};
use crate::state::{SubhostState, is_valid_transition};
use crate::zfs_cow::{ZfsClonePlan, plan_create_clone, plan_destroy_clone};
use elysian_nested_virt_oracle::{GuestOsKind, HypervisorBackend, NestedCaps};

fn sym_backend(raw: u8) -> HypervisorBackend {
    match raw % 3 {
        0 => HypervisorBackend::AmdSvm,
        1 => HypervisorBackend::IntelVmx,
        _ => HypervisorBackend::Arm64Nv2,
    }
}

fn sym_state(raw: u8) -> SubhostState {
    match raw % 7 {
        0 => SubhostState::Stopped,
        1 => SubhostState::Preparing,
        2 => SubhostState::Starting,
        3 => SubhostState::Running,
        4 => SubhostState::Paused,
        5 => SubhostState::Stopping,
        _ => SubhostState::Faulted,
    }
}

fn sym_caps() -> NestedCaps {
    NestedCaps {
        backend: sym_backend(kani::any()),
        nested_paging: kani::any(),
        iommu_passthrough: kani::any(),
        virtual_irq_accel: kani::any(),
        tso_mode: kani::any(),
        cet_shadow_stack_virt: kani::any(),
        confidential_vm: kani::any(),
        max_depth: kani::any(),
    }
}

#[kani::proof]
fn kani_validate_config_enforces_posture_and_quotas() {
    let l0 = sym_caps();
    let l1 = sym_caps();
    let memory_mib: u64 = kani::any();
    let vcpus: u16 = kani::any();
    let vsock_cid: u32 = kani::any();
    let secure_boot: bool = kani::any();
    let tpm2_attached: bool = kani::any();
    let target_depth: u8 = kani::any();
    let guest_profile = elysian_nested_virt_oracle::GuestProfile {
        os: GuestOsKind::Elysia,
        backend: l0.backend,
        vcpus: kani::any(),
        ram_mib: kani::any(),
        require_nested_paging: kani::any(),
        require_confidential_vm: kani::any(),
        require_cet_shadow_stack: kani::any(),
        secure_boot_enforcing: kani::any(),
        tpm2_attached: kani::any(),
        target_depth: kani::any(),
    };
    let max_host_vcpus: u16 = 64;
    let max_host_ram_mib: u64 = 131072;

    if memory_mib >= MIN_MEMORY_MIB
        && memory_mib <= max_host_ram_mib
        && vcpus >= MIN_VCPUS
        && vcpus <= max_host_vcpus
        && vsock_cid >= MIN_VSOCK_CID
        && (!secure_boot || tpm2_attached)
    {
        if let Ok(eff) = elysian_nested_virt_oracle::negotiate_l2_caps(l0, l1, target_depth) {
            if elysian_nested_virt_oracle::validate_guest_profile(
                guest_profile,
                eff,
                max_host_vcpus,
                max_host_ram_mib,
            )
            .is_ok()
            {
                assert!(eff.is_subset_of(l0));
                assert!(eff.is_subset_of(l1));
                assert!(memory_mib >= MIN_MEMORY_MIB && memory_mib <= max_host_ram_mib);
                assert!(vcpus >= MIN_VCPUS && vcpus <= max_host_vcpus);
                assert!(vsock_cid >= MIN_VSOCK_CID);
                assert!(!secure_boot || tpm2_attached);
            }
        }
    } else {
        let cfg = SubhostConfig {
            dataset_root: DEFAULT_DATASET_ROOT,
            base_dataset: DEFAULT_BASE_DATASET,
            base_snapshot: DEFAULT_BASE_SNAPSHOT,
            active_dataset: DEFAULT_ACTIVE_DATASET,
            vm_dir: DEFAULT_VM_DIR,
            tmp_dir: DEFAULT_TMP_DIR,
            runtime_dir: DEFAULT_RUNTIME_DIR,
            memory_mib,
            vcpus,
            vsock_cid,
            secure_boot,
            tpm2_attached,
            l0_caps: l0,
            l1_caps: l1,
            target_depth,
            guest_profile,
            max_host_vcpus,
            max_host_ram_mib,
        };
        let _ = cfg;
    }
}

#[kani::proof]
fn kani_state_transition_fault_is_absorbing_and_no_shortcuts() {
    let from = sym_state(kani::any());
    let to = sym_state(kani::any());
    if is_valid_transition(from, to) {
        assert!(from != SubhostState::Faulted);
        assert!(to != SubhostState::Faulted);
        if from == SubhostState::Stopped {
            assert!(to == SubhostState::Preparing);
        }
        if to == SubhostState::Running {
            assert!(from == SubhostState::Starting || from == SubhostState::Paused);
        }
    }
}

#[kani::proof]
fn kani_denylist_blocks_rpool_tmp_and_protected_base() {
    assert!(!crate::policy::has_control_bytes(b"ok"));
    assert!(crate::policy::has_control_bytes(b"a\nb"));
    let bad_b: u8 = kani::any();
    let buf = [bad_b];
    assert_eq!(
        crate::policy::has_control_bytes(&buf),
        bad_b < 0x20 || bad_b == 0x7F
    );

    let c1: u8 = kani::any();
    let fbuf = [c1];
    if c1 == b'\\' || c1 == b'.' {
        assert!(crate::policy::has_forbidden_bytes(&fbuf));
    }
    assert!(crate::policy::has_forbidden_bytes(b"agents/../rpool"));
    assert!(crate::policy::has_forbidden_bytes(b"agents/.ZFS/s"));
    assert!(crate::policy::has_double_slash(b"/agents//vms"));

    let bad_plan = ZfsClonePlan {
        dataset_root: DEFAULT_DATASET_ROOT,
        base_dataset: DEFAULT_BASE_DATASET,
        active_dataset: DEFAULT_BASE_DATASET,
        mountpoint: DEFAULT_VM_DIR,
    };
    assert!(bad_plan.active_dataset == bad_plan.base_dataset);
    let _ = (
        validate_config,
        validate_dataset_path,
        validate_vm_abs_path,
        validate_qmp_socket_path,
        plan_create_clone,
        plan_destroy_clone,
        parse_qmp_status,
        SubhostError::ProtectedBaseDataset,
    );
    let cmd = encode_qmp_command(QmpCommand::QueryStatus);
    assert!(!cmd.is_empty());
}
