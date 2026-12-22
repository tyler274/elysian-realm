//! Host and Miri verification tests for `elysian-rt-exec`.

use core::task::Poll;

use elysian_rt_exec::{
    BridgeMessage, CBS_BANDWIDTH_SCALE, CbsError, CbsParams, CbsState, ExecError, MAX_TASKS,
    MAX_WAKES, PipAcquire, PipError, PipLockId, PipLockTable, RtContext, RtExecutor, RtFuture,
    StepOutcome, TaskConfig, TaskState, TokioRtBridge, WakerRing, admit_total_bandwidth,
};

#[derive(Clone, Copy)]
enum TestTask {
    Countdown { ticks: u8, tag: u8 },
    LockHolder { lock: PipLockId, step: u8 },
    LockWaiter { lock: PipLockId, acquired: bool },
    SelfWakeOnce { woke: bool },
}

impl RtFuture for TestTask {
    type Output = u8;

    fn poll(&mut self, cx: &mut RtContext<'_>) -> Poll<Self::Output> {
        match self {
            TestTask::Countdown { ticks, tag } => {
                if *ticks <= 1 {
                    Poll::Ready(*tag)
                } else {
                    *ticks -= 1;
                    let _ = cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
            TestTask::LockHolder { lock, step } => {
                if *step == 0 {
                    assert_eq!(cx.try_lock(*lock), Ok(PipAcquire::Acquired));
                    *step = 1;
                    Poll::Pending
                } else {
                    let _ = cx.unlock(*lock);
                    Poll::Ready(10)
                }
            }
            TestTask::LockWaiter { lock, acquired } => {
                if !*acquired {
                    if cx.holds_lock(*lock) {
                        *acquired = true;
                        let _ = cx.unlock(*lock);
                        return Poll::Ready(20);
                    }
                    match cx.try_lock(*lock) {
                        Ok(PipAcquire::Acquired) => {
                            *acquired = true;
                            let _ = cx.unlock(*lock);
                            Poll::Ready(20)
                        }
                        Ok(PipAcquire::Contended { holder }) => {
                            let _ = cx.waker().wake_slot(holder);
                            Poll::Pending
                        }
                        Err(_) => Poll::Ready(0),
                    }
                } else {
                    Poll::Ready(20)
                }
            }
            TestTask::SelfWakeOnce { woke } => {
                if !*woke {
                    *woke = true;
                    let _ = cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(99)
                }
            }
        }
    }
}

#[test]
fn edf_priority_order_and_slab_drain() {
    let cbs = CbsParams::new(1000, 2000).unwrap();
    let mut exec = RtExecutor::<TestTask, 4>::new(0);

    let lo = exec
        .spawn(
            TestTask::Countdown { ticks: 1, tag: 1 },
            TaskConfig {
                priority: 10,
                deadline_ns: 100,
                cbs,
            },
            0,
        )
        .unwrap();
    let hi_late = exec
        .spawn(
            TestTask::Countdown { ticks: 1, tag: 2 },
            TaskConfig {
                priority: 200,
                deadline_ns: 500,
                cbs,
            },
            0,
        )
        .unwrap();
    let hi_early = exec
        .spawn(
            TestTask::Countdown { ticks: 1, tag: 3 },
            TaskConfig {
                priority: 200,
                deadline_ns: 200,
                cbs,
            },
            0,
        )
        .unwrap();

    assert_eq!(exec.active_count(), 3);
    assert_eq!(
        exec.step(0, 100),
        StepOutcome::Completed {
            id: hi_early,
            output: 3,
            deadline_missed: false
        }
    );
    assert_eq!(
        exec.step(100, 100),
        StepOutcome::Completed {
            id: hi_late,
            output: 2,
            deadline_missed: false
        }
    );
    assert_eq!(
        exec.step(200, 100),
        StepOutcome::Completed {
            id: lo,
            output: 1,
            deadline_missed: true
        }
    );
    assert_eq!(exec.active_count(), 0);
    assert_eq!(exec.total_deadline_misses(), 1);
    assert_eq!(exec.step(300, 10), StepOutcome::Idle);
}

#[test]
fn cbs_admission_and_runaway_throttling() {
    let s1 = CbsParams::new(300_000, 1_000_000).unwrap();
    let s2 = CbsParams::new(600_000, 1_000_000).unwrap();
    let s3 = CbsParams::new(200_000, 1_000_000).unwrap();
    assert_eq!(
        admit_total_bandwidth(&[s1, s2], CBS_BANDWIDTH_SCALE),
        Ok(900_000)
    );
    assert_eq!(
        admit_total_bandwidth(&[s1, s2, s3], CBS_BANDWIDTH_SCALE),
        Err(CbsError::BandwidthExceeded)
    );
    assert_eq!(CbsParams::new(0, 100), Err(CbsError::ZeroRuntime));
    assert_eq!(
        CbsParams::new(200, 100),
        Err(CbsError::PeriodShorterThanRuntime)
    );

    // Runaway high-priority task exhausts its budget and yields to urgent sibling.
    let mut exec = RtExecutor::<TestTask, 4>::new(0);
    let _runaway = exec
        .spawn(
            TestTask::Countdown { ticks: 5, tag: 7 },
            TaskConfig {
                priority: 220,
                deadline_ns: 1000,
                cbs: CbsParams::new(100, 1000).unwrap(),
            },
            0,
        )
        .unwrap();
    let rt = exec
        .spawn(
            TestTask::Countdown { ticks: 1, tag: 42 },
            TaskConfig {
                priority: 150,
                deadline_ns: 1000,
                cbs: CbsParams::new(500, 1000).unwrap(),
            },
            0,
        )
        .unwrap();

    // First step polls runaway for 150ns (> 100ns budget), throttling it.
    assert!(matches!(
        exec.step(0, 150),
        StepOutcome::Pending {
            throttled: true,
            ..
        }
    ));
    assert_eq!(exec.total_throttles(), 1);
    // Next step MUST dispatch RT sibling instead of starved runaway loop.
    assert_eq!(
        exec.step(150, 50),
        StepOutcome::Completed {
            id: rt,
            output: 42,
            deadline_missed: false
        }
    );

    // Overflow-safe extreme timestamps.
    let mut extreme = CbsState::new(
        CbsParams::new(u64::MAX / 2, u64::MAX).unwrap(),
        u64::MAX - 5,
    );
    let out = extreme.charge(u64::MAX, u64::MAX);
    assert!(out.throttled);
}

#[test]
fn pip_transitive_boost_cancel_and_deadlock() {
    let base = [10u8, 80u8, 200u8, 150u8];
    let mut eff = base;
    let mut pip = PipLockTable::<3, 4>::new();
    let l1 = PipLockId(0);
    let l2 = PipLockId(1);
    let l3 = PipLockId(2);

    // Holder 0 holds l2 and l3 (nested locks).
    assert_eq!(
        pip.try_lock(l2, 0, &base, &mut eff),
        Ok(PipAcquire::Acquired)
    );
    assert_eq!(
        pip.try_lock(l3, 0, &base, &mut eff),
        Ok(PipAcquire::Acquired)
    );
    // Task 1 holds l1 and waits on l2 (held by 0).
    assert_eq!(
        pip.try_lock(l1, 1, &base, &mut eff),
        Ok(PipAcquire::Acquired)
    );
    assert_eq!(
        pip.try_lock(l2, 1, &base, &mut eff),
        Ok(PipAcquire::Contended { holder: 0 })
    );
    assert_eq!(eff[0], 80);

    // Deadlock rejection: task 0 tries l1.
    assert_eq!(
        pip.try_lock(l1, 0, &base, &mut eff),
        Err(PipError::Deadlock)
    );

    // Task 3 (prio 150) waits on l3 (held by 0).
    assert_eq!(
        pip.try_lock(l3, 3, &base, &mut eff),
        Ok(PipAcquire::Contended { holder: 0 })
    );
    assert_eq!(eff[0], 150);

    // Task 2 (prio 200) waits on l1 (held by 1 -> l2 -> 0).
    assert_eq!(
        pip.try_lock(l1, 2, &base, &mut eff),
        Ok(PipAcquire::Contended { holder: 1 })
    );
    assert_eq!(eff[1], 200);
    assert_eq!(eff[0], 200);

    // Cancel task 2: task 1 drops to 80, task 0 drops to 150 (NOT 10, due to l3!).
    assert_eq!(pip.cancel_waiter(l1, 2, &base, &mut eff), Ok(true));
    assert_eq!(eff[1], 80);
    assert_eq!(eff[0], 150);

    // Release l3: task 0 drops to 80 (due to task 1 waiting on l2).
    assert_eq!(pip.unlock(l3, 0, &base, &mut eff), Ok(Some(3)));
    assert_eq!(eff[0], 80);

    // Release l2: task 0 drops back to base priority 10.
    assert_eq!(pip.unlock(l2, 0, &base, &mut eff), Ok(Some(1)));
    assert_eq!(eff[0], 10);
    assert_eq!(eff[1], 80);
    assert_eq!(pip.unlock(l1, 1, &base, &mut eff), Ok(None));
    assert_eq!(pip.unlock(l2, 1, &base, &mut eff), Ok(None));
}

#[test]
fn pip_executor_boosts_holder_over_medium_task() {
    let cbs = CbsParams::new(5000, 10000).unwrap();
    let mut exec = RtExecutor::<TestTask, 4>::new(0);
    let lock = PipLockId(0);

    let lo = exec
        .spawn(
            TestTask::LockHolder { lock, step: 0 },
            TaskConfig {
                priority: 10,
                deadline_ns: 1000,
                cbs,
            },
            0,
        )
        .unwrap();
    // Lo runs first and acquires lock, then sleeps.
    assert!(matches!(exec.step(0, 10), StepOutcome::Pending { .. }));
    assert_eq!(exec.task_meta(lo).unwrap().effective_priority, 10);

    // High waiter and medium CPU task arrive.
    let _med = exec
        .spawn(
            TestTask::Countdown { ticks: 1, tag: 55 },
            TaskConfig {
                priority: 100,
                deadline_ns: 1000,
                cbs,
            },
            10,
        )
        .unwrap();
    let hi = exec
        .spawn(
            TestTask::LockWaiter {
                lock,
                acquired: false,
            },
            TaskConfig {
                priority: 220,
                deadline_ns: 500,
                cbs,
            },
            10,
        )
        .unwrap();

    // High runs, blocks on lock held by lo, boosts lo to 220 and wakes lo.
    assert!(matches!(exec.step(10, 10), StepOutcome::Pending { .. }));
    assert_eq!(exec.task_meta(lo).unwrap().effective_priority, 220);

    // Boosted lo MUST preempt medium (100), release lock, and wake hi.
    assert_eq!(
        exec.step(20, 10),
        StepOutcome::Completed {
            id: lo,
            output: 10,
            deadline_missed: false
        }
    );
    // Hi immediately runs and finishes before medium!
    assert_eq!(
        exec.step(30, 10),
        StepOutcome::Completed {
            id: hi,
            output: 20,
            deadline_missed: false
        }
    );
    // Medium runs last.
    assert!(matches!(
        exec.step(40, 10),
        StepOutcome::Completed { output: 55, .. }
    ));
    assert_eq!(exec.active_count(), 0);
}

#[test]
fn waker_ring_coalesces_and_preserves_wake_during_poll() {
    let ring = WakerRing::new();
    for s in 0..MAX_TASKS {
        assert!(ring.wake(s));
        // Duplicate wake coalesces.
        assert!(!ring.wake(s));
    }
    assert_eq!(ring.pending_mask(), u64::MAX);
    assert_eq!(ring.coalesced_wakes(), MAX_TASKS as u64);
    assert_eq!(ring.total_wakes(), (MAX_TASKS * 2) as u64);
    assert!(!ring.wake(MAX_TASKS));
    let mut popped = 0;
    while ring.pop_ring_event().is_some() {
        popped += 1;
    }
    assert!(popped <= MAX_WAKES);
    assert_eq!(ring.drain_mask(), u64::MAX);
    assert_eq!(ring.pending_mask(), 0);

    let cbs = CbsParams::new(500, 1000).unwrap();
    let mut exec = RtExecutor::<TestTask, 2>::new(0);
    let id = exec
        .spawn(
            TestTask::SelfWakeOnce { woke: false },
            TaskConfig {
                priority: 100,
                deadline_ns: 1000,
                cbs,
            },
            0,
        )
        .unwrap();
    assert!(matches!(
        exec.step(0, 10),
        StepOutcome::Pending {
            rewoken_during_poll: true,
            ..
        }
    ));
    assert_eq!(exec.task_meta(id).unwrap().state, TaskState::Ready);
    assert_eq!(
        exec.step(10, 10),
        StepOutcome::Completed {
            id,
            output: 99,
            deadline_missed: false
        }
    );
    assert_eq!(exec.active_count(), 0);
    assert_eq!(exec.wake(id), Err(ExecError::InvalidTask));
}

#[test]
fn slab_full_and_aba_generation_rejection() {
    let cbs = CbsParams::new(500, 1000).unwrap();
    let mut exec = RtExecutor::<TestTask, 1>::new(3);
    let cfg = TaskConfig {
        priority: 10,
        deadline_ns: 1000,
        cbs,
    };
    let id1 = exec
        .spawn(TestTask::Countdown { ticks: 1, tag: 1 }, cfg, 0)
        .unwrap();
    assert_eq!(
        exec.spawn(TestTask::Countdown { ticks: 1, tag: 2 }, cfg, 0),
        Err(ExecError::SlabFull)
    );
    assert_eq!(exec.cancel(id1), Ok(()));
    assert_eq!(exec.cancel(id1), Err(ExecError::InvalidTask));

    let id2 = exec
        .spawn(TestTask::Countdown { ticks: 1, tag: 3 }, cfg, 1)
        .unwrap();
    assert_eq!(id2.slot, id1.slot);
    assert_ne!(id2.generation, id1.generation);
    assert_eq!(exec.wake(id1), Err(ExecError::InvalidTask));
    assert_eq!(exec.core_id(), 3);
}

#[test]
fn tokio_rt_bridge_spsc_multithread() {
    let bridge = std::sync::Arc::new(TokioRtBridge::<16>::new());
    let prod = std::sync::Arc::clone(&bridge);
    let total = 200u32;

    let tx = std::thread::spawn(move || {
        let mut seq = 0u32;
        while seq < total {
            let msg = BridgeMessage::new(1, 0, seq, (seq as u64) * 1000);
            if prod.try_push(msg).is_ok() {
                seq += 1;
            } else {
                std::thread::yield_now();
            }
        }
    });

    let mut received = 0u32;
    while received < total {
        if let Some(msg) = bridge.try_pop() {
            assert_eq!(msg.kind, 1);
            assert_eq!(msg.seq, received);
            assert_eq!(msg.payload_ns, (received as u64) * 1000);
            received += 1;
        } else {
            std::thread::yield_now();
        }
    }

    tx.join().unwrap();
    assert!(bridge.is_empty());
}
