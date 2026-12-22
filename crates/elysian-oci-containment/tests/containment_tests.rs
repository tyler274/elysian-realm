//! Host and Miri integration tests for `elysian-oci-containment`.

use std::sync::Arc;
use std::thread;

use elysian_oci_containment::{
    AdoptedCrate, CAP_FS_EXEC, CAP_FS_READ, CAP_FS_WRITE, CAP_HOST_ROOT, CAP_NET_BIND,
    CAP_NET_CLIENT, CapabilityMask, ContainmentTier, DEFAULT_EDERA_MANIFEST, DatasetPool,
    DatasetState, IdRange, LicenseClass, MechanismProfile, TIER1_CEILING, TIER2_CEILING,
    TIER3_CEILING, effective_capabilities, validate_dataset_name, validate_manifest,
    validate_policy, validate_subid_ranges,
};

#[test]
fn test_subid_validation_disjoint_and_fail_closed() {
    let valid = [
        IdRange {
            container_start: 0,
            host_start: 100_000,
            count: 65_536,
        },
        IdRange {
            container_start: 65_536,
            host_start: 200_000,
            count: 65_536,
        },
    ];
    assert!(validate_subid_ranges(&valid, 999_999).is_ok());

    // Host root mapping rejected.
    assert!(
        validate_subid_ranges(
            &[IdRange {
                container_start: 0,
                host_start: 0,
                count: 1,
            }],
            999_999
        )
        .is_err()
    );

    // Host overlap rejected.
    assert!(
        validate_subid_ranges(
            &[
                IdRange {
                    container_start: 0,
                    host_start: 100_000,
                    count: 100,
                },
                IdRange {
                    container_start: 100,
                    host_start: 100_050,
                    count: 100,
                },
            ],
            999_999
        )
        .is_err()
    );

    // Overflow rejected.
    assert!(
        validate_subid_ranges(
            &[IdRange {
                container_start: 0,
                host_start: u32::MAX - 1,
                count: 10,
            }],
            u32::MAX
        )
        .is_err()
    );
}

#[test]
fn test_three_tier_capability_intersection() {
    // Ceilings tighten monotonically.
    assert!(CapabilityMask(TIER3_CEILING).is_subset_of(CapabilityMask(TIER2_CEILING)));
    assert!(CapabilityMask(TIER2_CEILING).is_subset_of(CapabilityMask(TIER1_CEILING)));

    // Tier 2 without explicit network opt-in fails closed.
    let mut profile = MechanismProfile {
        tier: ContainmentTier::Tier2LandlockSeccomp,
        requested: CapabilityMask(CAP_FS_READ | CAP_FS_EXEC | CAP_NET_CLIENT),
        seccomp: CapabilityMask(TIER1_CEILING),
        landlock: CapabilityMask(TIER1_CEILING),
        capsicum: CapabilityMask(TIER1_CEILING),
        allow_tier2_network: false,
    };
    assert!(validate_policy(&profile).is_err());

    profile.allow_tier2_network = true;
    assert_eq!(
        validate_policy(&profile).expect("allowed"),
        CapabilityMask(CAP_FS_READ | CAP_FS_EXEC | CAP_NET_CLIENT)
    );

    // Tier 3 strips network and bind automatically.
    profile.tier = ContainmentTier::Tier3MicroVmZfs;
    profile.requested = CapabilityMask(CAP_FS_READ | CAP_FS_WRITE | CAP_NET_CLIENT | CAP_NET_BIND);
    assert_eq!(
        effective_capabilities(&profile),
        CapabilityMask(CAP_FS_READ | CAP_FS_WRITE)
    );

    // Forbidden host root privilege fails closed.
    profile.requested = CapabilityMask(CAP_FS_READ | CAP_HOST_ROOT);
    assert!(validate_policy(&profile).is_err());
}

#[test]
fn test_dataset_name_and_raii_auto_reap() {
    assert!(validate_dataset_name("rpool/elysia-oci/c0").is_ok());
    assert!(validate_dataset_name("rpool/oci/zone-1.2:ephem").is_ok());
    assert!(validate_dataset_name("").is_err());
    assert!(validate_dataset_name("rpool").is_err());
    assert!(validate_dataset_name("/rpool/a").is_err());
    assert!(validate_dataset_name("rpool/a/").is_err());
    assert!(validate_dataset_name("rpool/../etc").is_err());
    assert!(validate_dataset_name("rpool//a").is_err());

    let pool: DatasetPool<2> = DatasetPool::new();
    {
        let guard = pool.acquire_guarded(0).expect("slot 0");
        assert!(guard.mark_mounted());
        assert_eq!(pool.state(0), Some(DatasetState::Mounted));
        // Auto-reaps and recycles on drop.
    }
    let s = pool.summary();
    assert_eq!((s.free, s.active(), s.total_reaped), (2, 0, 1));

    // Multithreaded concurrent spawn/reap race.
    let shared = Arc::new(DatasetPool::<2>::new());
    let s1 = Arc::clone(&shared);
    let s2 = Arc::clone(&shared);
    let t1 = thread::spawn(move || {
        for idx in 0..2 {
            if let Some(g) = s1.acquire_guarded(idx) {
                let _ = g.mark_mounted();
            }
        }
    });
    let t2 = thread::spawn(move || {
        for idx in 0..2 {
            if let Some(g) = s2.acquire_guarded(idx) {
                let _ = g.mark_mounted();
            }
        }
    });
    t1.join().expect("t1");
    t2.join().expect("t2");
    assert_eq!(shared.summary().free, 2);
    assert_eq!(shared.summary().active(), 0);
}

#[test]
fn test_edera_manifest_validation() {
    assert!(validate_manifest(DEFAULT_EDERA_MANIFEST).is_ok());
    assert!(validate_manifest(&[]).is_err());
    assert!(
        validate_manifest(&[AdoptedCrate {
            name: "bad-crate",
            version: "0.1",
            license: LicenseClass::CopyleftGpl,
            role: "excluded",
        }])
        .is_err()
    );
    assert!(
        validate_manifest(&[
            AdoptedCrate {
                name: "dup",
                version: "0.1",
                license: LicenseClass::Mit,
                role: "a",
            },
            AdoptedCrate {
                name: "dup",
                version: "0.2",
                license: LicenseClass::Apache2,
                role: "b",
            },
        ])
        .is_err()
    );
}
