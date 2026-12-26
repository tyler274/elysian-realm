//! Loom DPOR concurrency proofs for `AtomicFaultCampaign`.

use loom::sync::Arc;
use loom::thread;

use crate::blkdebug::FaultLabError;
use crate::budget::{AtomicFaultCampaign, CampaignPhase};

#[test]
fn loom_fault_budget_never_exceeds_limit() {
    loom::model(|| {
        let camp = Arc::new(AtomicFaultCampaign::new(1));
        let ep = camp.arm().unwrap();
        camp.start(ep).unwrap();

        let c1 = Arc::clone(&camp);
        let c2 = Arc::clone(&camp);
        let t1 = thread::spawn(move || c1.consume_fault(ep));
        let t2 = thread::spawn(move || c2.consume_fault(ep));
        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(ok_count, 1);
        assert_eq!(camp.snapshot(), (CampaignPhase::Running, ep, 1));
    });
}

#[test]
fn loom_campaign_abort_is_absorbing_against_start() {
    loom::model(|| {
        let camp = Arc::new(AtomicFaultCampaign::new(2));
        let ep = camp.arm().unwrap();

        let c1 = Arc::clone(&camp);
        let c2 = Arc::clone(&camp);
        let t_start = thread::spawn(move || c1.start(ep));
        let t_abort = thread::spawn(move || c2.abort());
        let res = t_start.join().unwrap();
        t_abort.join().unwrap();

        assert_eq!(camp.snapshot().0, CampaignPhase::Aborted);
        assert!(matches!(
            res,
            Ok(()) | Err(FaultLabError::InvalidTransition)
        ));
        assert_eq!(camp.arm(), Err(FaultLabError::InvalidTransition));
    });
}
