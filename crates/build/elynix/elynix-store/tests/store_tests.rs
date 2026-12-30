//! Integration tests for `elynix-store` DB, ZFS backend, daemon codec, and GC.

use std::collections::BTreeSet;

use elynix_compat::Sha256;
use elynix_store::{
    CaRealization, CaRealizationKey, DaemonError, DaemonRequest, DaemonResponse, GcAction,
    MemoryZfsBackend, PROTOCOL_VERSION_1_35, PROTOCOL_VERSION_1_37, STDERR_LAST, STDERR_NEXT,
    StoreDaemon, StoreDb, StoreError, ValidPathInfo, WORKER_MAGIC_1, WORKER_MAGIC_2, WireReader,
    WireWriter, ZfsStoreBackend, collect_garbage, decode_snapshot, encode_snapshot,
};

const P_A: &str = "/nix/store/00000000000000000000000000000000-alpha";
const P_B: &str = "/nix/store/11111111111111111111111111111111-beta";
const P_C: &str = "/nix/store/22222222222222222222222222222222-gamma";
const P_DRV: &str = "/nix/store/33333333333333333333333333333333-alpha.drv";

fn mk_info(path: &str, refs: &[&str], size: u64) -> ValidPathInfo {
    ValidPathInfo {
        path: path.to_string(),
        deriver: Some(P_DRV.to_string()),
        nar_hash: Sha256::digest(path.as_bytes()),
        nar_size: size,
        registration_time: 1_700_000_000,
        references: refs.iter().map(|s| (*s).to_string()).collect(),
        ultimate: true,
        sigs: vec!["cache.local:AAAA".to_string()],
        ca: Some("fixed:r:sha256:0000".to_string()),
    }
}

#[test]
fn acid_tx_commit_rollback_and_snapshot_tamper_detection() {
    let mut db = StoreDb::default();
    let mut tx = db.begin_tx();
    tx.register_valid_path(mk_info(P_A, &[], 128)).unwrap();
    let _ = tx.rollback();
    assert!(!db.is_valid_path(P_A));

    let mut tx2 = db.begin_tx();
    tx2.register_valid_path(mk_info(P_A, &[], 128)).unwrap();
    tx2.register_valid_path(mk_info(P_B, &[P_A], 256)).unwrap();
    let key = CaRealizationKey {
        drv_path: P_DRV.to_string(),
        output_name: "out".to_string(),
    };
    tx2.register_realization(CaRealization {
        key: key.clone(),
        out_path: P_A.to_string(),
        signatures: vec!["sig1".to_string()],
    })
    .unwrap();
    let _ = tx2.commit(&mut db).unwrap();
    assert_eq!(db.len(), 2);
    assert!(db.query_referrers(P_A).contains(P_B));
    assert_eq!(db.query_realization(&key).unwrap().out_path, P_A);

    let mut snap = encode_snapshot(&db);
    let restored = decode_snapshot(&snap).unwrap();
    assert_eq!(restored, db);

    // Flipping a single payload byte MUST fail SHA-256 verification.
    let last = snap.len() - 1;
    snap[last] ^= 0x01;
    assert!(matches!(
        decode_snapshot(&snap),
        Err(StoreError::CorruptSnapshot(_))
    ));
}

#[test]
fn zfs_cow_clone_and_dedup_accounting() {
    let mut zfs = MemoryZfsBackend::new();
    let h = Sha256::digest(b"shared-content");
    zfs.create_object(P_A, h, 4096).unwrap();
    zfs.clone_object(P_A, P_B).unwrap();
    let stats = zfs.stats();
    assert_eq!(stats.logical_bytes, 8192);
    assert_eq!(stats.physical_bytes, 4096);
    assert_eq!(stats.active_clones, 1);

    zfs.destroy_object(P_A).unwrap();
    assert!(!zfs.exists(P_A));
    assert!(zfs.exists(P_B));
    assert_eq!(zfs.stats().physical_bytes, 4096);

    zfs.destroy_object(P_B).unwrap();
    assert_eq!(zfs.stats().physical_bytes, 0);
    assert_eq!(zfs.stats().active_clones, 0);
}

#[test]
fn daemon_handshake_and_all_five_opcodes() {
    let mut hw = WireWriter::new();
    assert_eq!(
        hw.write_server_handshake(WORKER_MAGIC_1, PROTOCOL_VERSION_1_37)
            .unwrap(),
        PROTOCOL_VERSION_1_37
    );
    let hbytes = hw.into_bytes();
    let mut hr = WireReader::new(&hbytes);
    assert_eq!(hr.read_u64().unwrap(), WORKER_MAGIC_2);
    assert_eq!(hr.read_u64().unwrap(), PROTOCOL_VERSION_1_37);

    let mut bad = WireWriter::new();
    assert_eq!(
        bad.write_server_handshake(0x1234, PROTOCOL_VERSION_1_35),
        Err(DaemonError::BadMagic(0x1234))
    );
    assert_eq!(
        bad.write_server_handshake(WORKER_MAGIC_1, 0x0110),
        Err(DaemonError::UnsupportedVersion(0x0110))
    );

    let mut daemon = StoreDaemon::new(StoreDb::default());

    // 1. AddToStoreNar
    let add_req = DaemonRequest::AddToStoreNar {
        info: mk_info(P_A, &[], 512),
    };
    let mut rq = WireWriter::new();
    add_req.encode(&mut rq);
    let decoded = DaemonRequest::decode(&mut WireReader::new(&rq.into_bytes())).unwrap();
    let mut resp = WireWriter::new();
    assert_eq!(
        daemon.handle_request(decoded, &mut resp).unwrap(),
        DaemonResponse::Added
    );
    let rbytes = resp.into_bytes();
    let mut rr = WireReader::new(&rbytes);
    assert_eq!(rr.read_u64().unwrap(), STDERR_NEXT);
    let _ = rr.read_str().unwrap();
    assert_eq!(rr.read_u64().unwrap(), STDERR_LAST);

    // 2. IsValidPath
    let mut resp2 = WireWriter::new();
    assert_eq!(
        daemon
            .handle_request(
                DaemonRequest::IsValidPath {
                    path: P_A.to_string()
                },
                &mut resp2
            )
            .unwrap(),
        DaemonResponse::IsValid(true)
    );

    // 3. QueryPathInfo
    let mut resp3 = WireWriter::new();
    let qi = daemon
        .handle_request(
            DaemonRequest::QueryPathInfo {
                path: P_A.to_string(),
            },
            &mut resp3,
        )
        .unwrap();
    assert!(matches!(qi, DaemonResponse::PathInfo(Some(_))));

    // 4. BuildDerivation (deferred stub reports structured status)
    let mut resp4 = WireWriter::new();
    let bd = daemon
        .handle_request(
            DaemonRequest::BuildDerivation {
                drv_path: P_DRV.to_string(),
            },
            &mut resp4,
        )
        .unwrap();
    assert!(matches!(
        bd,
        DaemonResponse::BuildStatus { success: false, .. }
    ));

    // 5. CollectGarbage preserves root and deletes unrooted path
    daemon
        .db
        .register_valid_path(mk_info(P_B, &[], 1024))
        .unwrap();
    daemon.add_gc_root(P_A);
    let mut resp5 = WireWriter::new();
    assert_eq!(
        daemon
            .handle_request(
                DaemonRequest::CollectGarbage {
                    action: GcAction::DeleteDead
                },
                &mut resp5
            )
            .unwrap(),
        DaemonResponse::GarbageCollected {
            paths_deleted: 1,
            bytes_freed: 1024,
        }
    );
    assert!(daemon.db.is_valid_path(P_A));
    assert!(!daemon.db.is_valid_path(P_B));
}

#[test]
fn gc_is_cycle_safe_and_preserves_transitive_closure() {
    let mut db = StoreDb::default();
    // P_A <-> P_B (live cycle rooted at P_A); P_C -> P_C (dead self-cycle).
    db.register_valid_path(mk_info(P_A, &[P_B], 100)).unwrap();
    db.register_valid_path(mk_info(P_B, &[P_A], 200)).unwrap();
    db.register_valid_path(mk_info(P_C, &[P_C], 900)).unwrap();

    let mut roots = BTreeSet::new();
    roots.insert(P_A.to_string());

    let report = collect_garbage(&mut db, &roots, GcAction::DeleteDead).unwrap();
    assert_eq!(report.live_paths, vec![P_A.to_string(), P_B.to_string()]);
    assert_eq!(report.dead_paths, vec![P_C.to_string()]);
    assert_eq!(report.freed_bytes, 900);
    assert!(db.is_valid_path(P_A));
    assert!(db.is_valid_path(P_B));
    assert!(!db.is_valid_path(P_C));
}
