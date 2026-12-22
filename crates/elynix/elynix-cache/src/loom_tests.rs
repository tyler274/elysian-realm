//! Exhaustive Loom concurrency tests for `DedupTable`.

use crate::dedup::DedupTable;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

#[test]
fn loom_dedup_table_single_winner_and_reader_visibility() {
    loom::model(|| {
        let table = Arc::new(DedupTable::<2>::new());
        let winners = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let tc = Arc::clone(&table);
            let wc = Arc::clone(&winners);
            handles.push(thread::spawn(move || {
                if tc.begin_upload(0) {
                    wc.fetch_add(1, Ordering::Relaxed);
                    assert!(tc.publish(0));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(winners.load(Ordering::Relaxed), 1);
        assert!(table.is_published(0));
        assert!(!table.is_published(1));
    });
}
