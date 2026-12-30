//! Loom DPOR concurrency proofs for lock-free [`TlsOnceInit`].

use loom::sync::Arc;
use loom::thread;

use crate::tls_once::TlsOnceInit;

#[test]
fn loom_tls_once_single_winner_and_consistent_value() {
    loom::model(|| {
        let cell = Arc::new(TlsOnceInit::new());
        let c1 = Arc::clone(&cell);
        let c2 = Arc::clone(&cell);

        let t1 = thread::spawn(move || c1.try_init_or_get(0x1111));
        let t2 = thread::spawn(move || c2.try_init_or_get(0x2222));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        let winners =
            usize::from(matches!(r1, Some((_, true)))) + usize::from(matches!(r2, Some((_, true))));
        assert_eq!(winners, 1);

        let final_val = cell.get().expect("value must be published after join");
        if let Some((v, won)) = r1 {
            assert_eq!(v, final_val);
            if won {
                assert_eq!(v, 0x1111);
            }
        }
        if let Some((v, won)) = r2 {
            assert_eq!(v, final_val);
            if won {
                assert_eq!(v, 0x2222);
            }
        }
    });
}

#[test]
fn loom_tls_once_reader_never_observes_uninitialized_zero() {
    loom::model(|| {
        let cell = Arc::new(TlsOnceInit::new());
        let writer = Arc::clone(&cell);
        let reader = Arc::clone(&cell);

        let tw = thread::spawn(move || {
            let _ = writer.try_init_or_get(0xABCD_EF01);
        });
        let tr = thread::spawn(move || reader.get());

        tw.join().unwrap();
        if let Some(observed) = tr.join().unwrap() {
            assert_eq!(observed, 0xABCD_EF01);
        }
        assert_eq!(cell.get(), Some(0xABCD_EF01));
    });
}
