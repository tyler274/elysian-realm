//! Bounded, zero-`kani::assume` CBMC proofs for `elynix-store`.

use crate::daemon::{PROTOCOL_VERSION_1_35, PROTOCOL_VERSION_1_37, negotiate_protocol_version};
use crate::gc::GcGraphModel;
use crate::zfs::RefcountCell;

#[kani::proof]
#[kani::unwind(6)]
fn kani_gc_preserves_roots_and_reachable_with_cycles() {
    let mut adj = [0u16; 4];
    adj[0] = kani::any::<u16>() & 0x0f;
    adj[1] = kani::any::<u16>() & 0x0f;
    adj[2] = kani::any::<u16>() & 0x0f;
    adj[3] = kani::any::<u16>() & 0x0f;
    let roots = kani::any::<u16>() & 0x0f;

    let model = GcGraphModel::<4> { adj };
    let live = model.mark(roots);
    let dead = model.sweep_mask(roots);

    // Every GC root MUST remain live and NEVER appear in dead.
    assert_eq!(live & roots, roots);
    assert_eq!(dead & roots, 0);

    // Live and dead partition the node universe cleanly.
    assert_eq!(live & dead, 0);
    assert_eq!(live | dead, 0x0f);

    // Closure soundness: any edge from a live node MUST land on a live node.
    for u in 0..4usize {
        if (live & (1u16 << u)) != 0 {
            let targets = adj[u] & 0x0f;
            assert_eq!(targets & !live, 0);
        }
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_gc_sweeps_unreachable_paths() {
    // Non-vacuous witness: 0 -> 1 <-> 2 (cycle), node 3 is isolated garbage.
    let model = GcGraphModel::<4> {
        adj: [0b0010, 0b0100, 0b0010, 0b0000],
    };
    let live = model.mark(0b0001);
    let dead = model.sweep_mask(0b0001);
    assert_eq!(live, 0b0111);
    assert_eq!(dead, 0b1000);
}

#[kani::proof]
fn kani_daemon_version_negotiation_bounded() {
    let client_ver: u64 = kani::any();
    match negotiate_protocol_version(client_ver) {
        Some(v) => {
            assert!(v == PROTOCOL_VERSION_1_35 || v == PROTOCOL_VERSION_1_37);
            assert!(client_ver >= PROTOCOL_VERSION_1_35);
            assert!(v <= client_ver);
        }
        None => {
            assert!(client_ver < PROTOCOL_VERSION_1_35);
        }
    }
}

#[kani::proof]
fn kani_zfs_refcount_clone_and_destroy_no_underflow() {
    let mut rc = RefcountCell::new();
    assert_eq!(rc.get(), 1);
    assert!(rc.retain());
    assert_eq!(rc.get(), 2);
    assert_eq!(rc.release(), Some(1));
    assert_eq!(rc.release(), Some(0));
    // Releasing past zero MUST fail closed with None without underflow.
    assert_eq!(rc.release(), None);
    assert_eq!(rc.get(), 0);
}
