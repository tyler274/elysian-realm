//! Loom DPOR concurrency tests for `ElevationBroker` (`DAB-526`).

use loom::sync::Arc;
use loom::thread;

use crate::elevation::{ElevationBroker, ElevationError, ElevationRequest, ElevationScope};

#[test]
fn loom_single_use_nonce_at_most_one_consumer_wins() {
    loom::model(|| {
        let broker = Arc::new(ElevationBroker::new());
        broker.arm_hitl().expect("fresh broker must arm HITL");
        let token = broker
            .mint_token(&ElevationRequest {
                caller_uid: 1000,
                ambient_root_requested: false,
                scope: ElevationScope::InstallCreateZfsPool,
                target: "elysia-scratch",
                ttl_secs: 60,
                issued_at_secs: 100,
                hitl_confirmed: true,
            })
            .expect("mint must succeed");

        let b1 = Arc::clone(&broker);
        let b2 = Arc::clone(&broker);
        let t1 = thread::spawn(move || {
            b1.consume_token(
                &token,
                1000,
                ElevationScope::InstallCreateZfsPool,
                "elysia-scratch",
                120,
            )
        });
        let t2 = thread::spawn(move || {
            b2.consume_token(
                &token,
                1000,
                ElevationScope::InstallCreateZfsPool,
                "elysia-scratch",
                120,
            )
        });

        let r1 = t1.join().expect("thread 1 panicked");
        let r2 = t2.join().expect("thread 2 panicked");
        match (r1, r2) {
            (Ok(()), Err(ElevationError::NonceReplay))
            | (Err(ElevationError::NonceReplay), Ok(())) => {}
            other => panic!("expected strictly one consumer win, got {other:?}"),
        }
    });
}

#[test]
fn loom_single_hitl_latch_at_most_one_token_minted() {
    loom::model(|| {
        let broker = Arc::new(ElevationBroker::new());
        broker.arm_hitl().expect("fresh broker must arm HITL");

        let b1 = Arc::clone(&broker);
        let b2 = Arc::clone(&broker);
        let t1 = thread::spawn(move || {
            b1.mint_token(&ElevationRequest {
                caller_uid: 1000,
                ambient_root_requested: false,
                scope: ElevationScope::RecoveryRepairAction,
                target: "scratch",
                ttl_secs: 30,
                issued_at_secs: 10,
                hitl_confirmed: true,
            })
        });
        let t2 = thread::spawn(move || {
            b2.mint_token(&ElevationRequest {
                caller_uid: 1000,
                ambient_root_requested: false,
                scope: ElevationScope::RecoveryRepairAction,
                target: "scratch",
                ttl_secs: 30,
                issued_at_secs: 10,
                hitl_confirmed: true,
            })
        });

        let r1 = t1.join().expect("thread 1 panicked");
        let r2 = t2.join().expect("thread 2 panicked");
        match (r1, r2) {
            (Ok(_), Err(ElevationError::HitlNotConfirmed))
            | (Err(ElevationError::HitlNotConfirmed), Ok(_)) => {}
            other => panic!("expected strictly one mint per HITL arm, got {other:?}"),
        }
    });
}

#[test]
fn loom_revoke_all_blocks_concurrent_and_subsequent_consume() {
    loom::model(|| {
        let broker = Arc::new(ElevationBroker::new());
        broker.arm_hitl().expect("fresh broker must arm HITL");
        let token = broker
            .mint_token(&ElevationRequest {
                caller_uid: 1000,
                ambient_root_requested: false,
                scope: ElevationScope::InstallPartitionDisk,
                target: "/dev/nvme-scratch0",
                ttl_secs: 60,
                issued_at_secs: 50,
                hitl_confirmed: true,
            })
            .expect("mint must succeed");

        let revoker = {
            let b = Arc::clone(&broker);
            thread::spawn(move || b.revoke_all())
        };
        let consumer = {
            let b = Arc::clone(&broker);
            thread::spawn(move || {
                b.consume_token(
                    &token,
                    1000,
                    ElevationScope::InstallPartitionDisk,
                    "/dev/nvme-scratch0",
                    60,
                )
            })
        };

        revoker.join().expect("revoker panicked");
        let res = consumer.join().expect("consumer panicked");
        assert!(matches!(
            res,
            Ok(()) | Err(ElevationError::Revoked) | Err(ElevationError::NonceReplay)
        ));
        assert!(broker.is_revoked());
        assert_eq!(
            broker.consume_token(
                &token,
                1000,
                ElevationScope::InstallPartitionDisk,
                "/dev/nvme-scratch0",
                60,
            ),
            Err(ElevationError::Revoked)
        );
    });
}
