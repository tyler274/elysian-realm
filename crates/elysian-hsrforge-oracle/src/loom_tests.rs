//! Exhaustive Loom DPOR concurrency models for [`PipelineLatch`].

use loom::sync::Arc;
use loom::thread;

use crate::pipeline::{PipelineLatch, PipelineStage};

#[test]
fn loom_single_winner_per_stage_transition() {
    loom::model(|| {
        let latch = Arc::new(PipelineLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || l1.transition(PipelineStage::Ingested));
        let t2 = thread::spawn(move || l2.transition(PipelineStage::Ingested));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_eq!(usize::from(r1) + usize::from(r2), 1);
        assert_eq!(latch.stage(), PipelineStage::Ingested);
    });
}

#[test]
fn loom_fail_dominates_and_is_absorbing() {
    loom::model(|| {
        let latch = Arc::new(PipelineLatch::new());
        assert!(latch.transition(PipelineStage::Ingested));

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.fail());
        let t2 = thread::spawn(move || l2.transition(PipelineStage::CatalogOk));

        let failed = t1.join().unwrap();
        let _advanced = t2.join().unwrap();
        assert!(failed);
        assert_eq!(latch.stage(), PipelineStage::Failed);
        assert!(!latch.transition(PipelineStage::CuesOk));
        assert!(!latch.transition(PipelineStage::Passed));
    });
}

#[test]
fn loom_passed_never_regresses_to_failed() {
    loom::model(|| {
        let latch = Arc::new(PipelineLatch::new());
        assert!(latch.transition(PipelineStage::Ingested));
        assert!(latch.transition(PipelineStage::CatalogOk));
        assert!(latch.transition(PipelineStage::CuesOk));
        assert!(latch.transition(PipelineStage::FictionaryOk));
        assert!(latch.transition(PipelineStage::ForgeProfileOk));

        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);
        let t1 = thread::spawn(move || l1.transition(PipelineStage::Passed));
        let t2 = thread::spawn(move || l2.fail());

        let passed = t1.join().unwrap();
        let failed = t2.join().unwrap();
        assert_eq!(usize::from(passed) + usize::from(failed), 1);
        if passed {
            assert_eq!(latch.stage(), PipelineStage::Passed);
        } else {
            assert_eq!(latch.stage(), PipelineStage::Failed);
        }
    });
}
