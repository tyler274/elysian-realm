//! Exhaustive Loom concurrency tests for `elynix-store`.
//!
//! Run with:
//! `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --manifest-path crates/build/elynix/Cargo.toml --release -p elynix-store --lib loom_tests`

use std::collections::BTreeSet;

use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::sync::{Arc, Mutex};
use loom::thread;

use crate::daemon::{DaemonRequest, DaemonResponse, StoreDaemon, WireWriter};
use crate::db::{StoreDb, ValidPathInfo};
use crate::gc::{GcAction, collect_garbage};
use crate::zfs::{MemoryZfsBackend, ZfsStoreBackend};

const PATH_ROOT: &str = "/nix/store/00000000000000000000000000000000-root";
const PATH_DEP: &str = "/nix/store/11111111111111111111111111111111-dep";
const PATH_GARBAGE: &str = "/nix/store/22222222222222222222222222222222-garbage";
const PATH_NEW_TX: &str = "/nix/store/33333333333333333333333333333333-new-tx";
const PATH_CLONE_A: &str = "/nix/store/44444444444444444444444444444444-clone-a";
const PATH_CLONE_B: &str = "/nix/store/55555555555555555555555555555555-clone-b";

fn mk_info(path: &str, refs: &[&str], size: u64) -> ValidPathInfo {
    ValidPathInfo {
        path: path.to_string(),
        deriver: None,
        nar_hash: [0x42; 32],
        nar_size: size,
        registration_time: 1_700_000_000,
        references: refs.iter().map(|s| (*s).to_string()).collect(),
        ultimate: true,
        sigs: Vec::new(),
        ca: None,
    }
}

#[test]
fn loom_concurrent_tx_commit_vs_gc_preserves_live_closure() {
    loom::model(|| {
        let mut db = StoreDb::default();
        db.register_valid_path(mk_info(PATH_ROOT, &[PATH_DEP], 100))
            .unwrap();
        db.register_valid_path(mk_info(PATH_DEP, &[PATH_ROOT], 200))
            .unwrap();
        db.register_valid_path(mk_info(PATH_GARBAGE, &[], 500))
            .unwrap();

        let shared = Arc::new(Mutex::new(StoreDaemon::new(db)));
        shared.lock().unwrap().add_gc_root(PATH_ROOT);

        let tx_committed = Arc::new(AtomicUsize::new(0));
        let tx_conflict = Arc::new(AtomicUsize::new(0));

        // Thread 1 registers a temp GC root (matching Nix's daemon temp-root
        // protocol) and stages an optimistic ACID transaction adding PATH_NEW_TX.
        let s1 = Arc::clone(&shared);
        let c1 = Arc::clone(&tx_committed);
        let f1 = Arc::clone(&tx_conflict);
        let t1 = thread::spawn(move || {
            let mut tx = {
                let mut guard = s1.lock().unwrap();
                guard.add_gc_root(PATH_NEW_TX);
                guard.db.begin_tx()
            };
            tx.register_valid_path(mk_info(PATH_NEW_TX, &[PATH_ROOT], 300))
                .unwrap();
            let mut guard = s1.lock().unwrap();
            match tx.commit(&mut guard.db) {
                Ok(_) => {
                    c1.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => {
                    f1.fetch_add(1, Ordering::SeqCst);
                }
            }
        });

        // Thread 2 runs cycle-safe mark-and-sweep GC concurrently.
        let s2 = Arc::clone(&shared);
        let t2 = thread::spawn(move || {
            let mut guard = s2.lock().unwrap();
            let mut out = WireWriter::new();
            let resp = guard
                .handle_request(
                    DaemonRequest::CollectGarbage {
                        action: GcAction::DeleteDead,
                    },
                    &mut out,
                )
                .unwrap();
            assert!(matches!(resp, DaemonResponse::GarbageCollected { .. }));
        });

        t1.join().unwrap();
        t2.join().unwrap();

        // Across EVERY interleaving: live cycle (PATH_ROOT <-> PATH_DEP) MUST survive,
        // PATH_GARBAGE MUST be swept, and tx either cleanly committed OR cleanly conflicted.
        let guard = shared.lock().unwrap();
        assert!(guard.db.is_valid_path(PATH_ROOT));
        assert!(guard.db.is_valid_path(PATH_DEP));
        assert!(!guard.db.is_valid_path(PATH_GARBAGE));
        let committed = tx_committed.load(Ordering::SeqCst);
        let conflicted = tx_conflict.load(Ordering::SeqCst);
        assert_eq!(committed + conflicted, 1);
        if committed == 1 {
            assert!(guard.db.is_valid_path(PATH_NEW_TX));
        } else {
            assert!(!guard.db.is_valid_path(PATH_NEW_TX));
        }
    });
}

#[test]
fn loom_concurrent_gc_and_daemon_query_never_loses_root() {
    loom::model(|| {
        let mut db = StoreDb::default();
        db.register_valid_path(mk_info(PATH_ROOT, &[PATH_DEP], 64))
            .unwrap();
        db.register_valid_path(mk_info(PATH_DEP, &[], 64)).unwrap();
        db.register_valid_path(mk_info(PATH_GARBAGE, &[], 128))
            .unwrap();

        let roots: BTreeSet<String> = [PATH_ROOT.to_string()].into_iter().collect();
        let shared = Arc::new(Mutex::new(db));

        let s1 = Arc::clone(&shared);
        let r1 = roots.clone();
        let t1 = thread::spawn(move || {
            let mut guard = s1.lock().unwrap();
            let report = collect_garbage(&mut guard, &r1, GcAction::DeleteDead).unwrap();
            assert!(report.live_paths.contains(&PATH_ROOT.to_string()));
            assert!(report.live_paths.contains(&PATH_DEP.to_string()));
        });

        let s2 = Arc::clone(&shared);
        let t2 = thread::spawn(move || {
            let guard = s2.lock().unwrap();
            assert!(guard.is_valid_path(PATH_ROOT));
            assert!(guard.is_valid_path(PATH_DEP));
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let guard = shared.lock().unwrap();
        assert!(guard.is_valid_path(PATH_ROOT));
        assert!(guard.is_valid_path(PATH_DEP));
        assert!(!guard.is_valid_path(PATH_GARBAGE));
    });
}

#[test]
fn loom_zfs_cow_clone_and_destroy_refcounts_balance() {
    loom::model(|| {
        let mut zfs = MemoryZfsBackend::new();
        zfs.create_object(PATH_ROOT, [0x77; 32], 4096).unwrap();
        let shared = Arc::new(Mutex::new(zfs));

        // Thread 1 clones PATH_ROOT -> PATH_CLONE_A and destroys its clone.
        let s1 = Arc::clone(&shared);
        let t1 = thread::spawn(move || {
            {
                let mut z = s1.lock().unwrap();
                z.clone_object(PATH_ROOT, PATH_CLONE_A).unwrap();
            }
            {
                let mut z = s1.lock().unwrap();
                z.destroy_object(PATH_CLONE_A).unwrap();
            }
        });

        // Thread 2 clones PATH_ROOT -> PATH_CLONE_B and destroys its clone.
        let s2 = Arc::clone(&shared);
        let t2 = thread::spawn(move || {
            {
                let mut z = s2.lock().unwrap();
                z.clone_object(PATH_ROOT, PATH_CLONE_B).unwrap();
            }
            {
                let mut z = s2.lock().unwrap();
                z.destroy_object(PATH_CLONE_B).unwrap();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        // After both clones complete and are destroyed, base object remains intact
        // with exact deduplicated byte counts and zero active clones.
        let mut z = shared.lock().unwrap();
        assert!(z.exists(PATH_ROOT));
        assert!(!z.exists(PATH_CLONE_A));
        assert!(!z.exists(PATH_CLONE_B));
        let st = z.stats();
        assert_eq!(st.active_clones, 0);
        assert_eq!(st.logical_bytes, 4096);
        assert_eq!(st.physical_bytes, 4096);
        z.destroy_object(PATH_ROOT).unwrap();
        assert_eq!(z.stats().physical_bytes, 0);
    });
}
