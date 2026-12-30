//! Integration tests for `elysian-l1-ci-runner`.

use elysian_l1_ci_runner::{
    AtomicJobLatch, CI_DATASET_PREFIX, CiPolicyError, DENYLIST_PCI_NVME_PRIMARY,
    DENYLIST_PCI_NVME_SECONDARY, MAX_CONCURRENT_JOBS, MAX_JOB_TIMEOUT_SECS, MountMode, MountSpec,
    plan_job_clone, validate_ci_dataset, validate_job_env_key, validate_mount_spec,
    validate_pci_passthrough, validate_runner_limits, validate_sandbox_path,
};

#[test]
fn dataset_and_job_clone_planning() {
    assert!(validate_ci_dataset("agents/elysian/ci/jobs/job-42").is_ok());
    assert_eq!(
        validate_ci_dataset("rpool/data"),
        Err(CiPolicyError::DatasetOutOfScope)
    );
    assert_eq!(
        validate_ci_dataset("agents/elysian/ci/../escape"),
        Err(CiPolicyError::DatasetOutOfScope)
    );

    let mounts = [
        MountSpec {
            source: String::from("/agents/elysian/cache-ro"),
            target: String::from("/agents/elysian/cache-ro"),
            mode: MountMode::ReadOnlyHardened,
        },
        MountSpec {
            source: String::from("/nix/store"),
            target: String::from("/nix/store"),
            mode: MountMode::ReadOnlyHardened,
        },
    ];
    let plan = plan_job_clone("pr-346", "snap-1", &mounts, 2, 600).unwrap();
    assert_eq!(
        plan.clone_dataset,
        format!("{CI_DATASET_PREFIX}/jobs/pr-346")
    );
    assert_eq!(
        plan.base_snapshot,
        format!("{CI_DATASET_PREFIX}/base@snap-1")
    );
    assert_eq!(plan.mounts.len(), 2);
}

#[test]
fn reject_host_storage_secrets_and_writable_cache() {
    for bad in [
        "/boot/efi",
        "/var/lib/sbctl",
        "/etc/nixos/flake.nix",
        "/dev/nvme0n1",
        "/dev/sda",
        "/rpool/root",
        "/tmp/x",
    ] {
        assert_eq!(
            validate_sandbox_path(bad),
            Err(CiPolicyError::ForbiddenHostPath),
            "expected rejection for {bad}"
        );
    }

    assert_eq!(
        validate_pci_passthrough(DENYLIST_PCI_NVME_PRIMARY),
        Err(CiPolicyError::DenylistedPciDevice)
    );
    assert_eq!(
        validate_pci_passthrough(DENYLIST_PCI_NVME_SECONDARY),
        Err(CiPolicyError::DenylistedPciDevice)
    );
    assert!(validate_pci_passthrough("10de:2684").is_ok());

    assert_eq!(
        validate_job_env_key("CARGO_REGISTRY_TOKEN"),
        Err(CiPolicyError::ForbiddenSecretEnv)
    );
    assert!(validate_job_env_key("CARGO_TERM_COLOR").is_ok());

    let bad_mount = MountSpec {
        source: String::from("/agents/elysian/cache-ro"),
        target: String::from("/agents/elysian/cache-ro"),
        mode: MountMode::JobScratchRw,
    };
    assert_eq!(
        validate_mount_spec(&bad_mount),
        Err(CiPolicyError::WritableCacheDenied)
    );

    assert_eq!(
        validate_runner_limits(MAX_CONCURRENT_JOBS + 1, 60),
        Err(CiPolicyError::InvalidConcurrency)
    );
    assert_eq!(
        validate_runner_limits(1, MAX_JOB_TIMEOUT_SECS + 1),
        Err(CiPolicyError::InvalidTimeout)
    );
}

#[test]
fn job_latch_absorbing_revocation() {
    let latch = AtomicJobLatch::new();
    assert_eq!(latch.start().unwrap(), 1);
    assert_eq!(latch.revoke(), 2);
    assert!(latch.is_revoked());
    assert_eq!(latch.start(), Err(CiPolicyError::JobRevoked));
}
