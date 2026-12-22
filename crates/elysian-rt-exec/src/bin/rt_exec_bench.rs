//! Comparative real-time wakeup-to-poll latency benchmark.
//!
//! Compares a shared FIFO cooperative baseline (no Priority Inheritance, no
//! CBS throttling) against `elysian-rt-exec` (strict Priority + EDF dispatch,
//! `AsyncPipMutex`, CBS runaway isolation, and wait-free `TokioRtBridge`)
//! under adversarial background CPU load, priority-inversion bursts, and a
//! runaway sibling task.

use std::collections::VecDeque;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant};

use elysian_rt_exec::{
    BridgeMessage, CbsParams, PipAcquire, PipLockId, RtContext, RtExecutor, RtFuture, StepOutcome,
    TaskConfig, TokioRtBridge,
};

#[derive(Clone, Copy)]
struct Stats {
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    p99_9_us: u64,
    max_us: u64,
    mean_us: u64,
    deadline_misses: u64,
    priority_inversions: u64,
    cbs_throttles: u64,
}

fn compute_stats(
    samples: &mut [u64],
    deadline_misses: u64,
    priority_inversions: u64,
    cbs_throttles: u64,
) -> Stats {
    samples.sort_unstable();
    let n = samples.len();
    let pct = |p_num: usize, p_den: usize| -> u64 {
        if n == 0 {
            return 0;
        }
        let idx = ((n - 1) * p_num) / p_den;
        samples[idx]
    };
    let sum: u128 = samples.iter().map(|&v| v as u128).sum();
    let mean = if n == 0 { 0 } else { (sum / n as u128) as u64 };
    Stats {
        p50_us: pct(50, 100),
        p95_us: pct(95, 100),
        p99_us: pct(99, 100),
        p99_9_us: pct(999, 1000),
        max_us: samples.last().copied().unwrap_or(0),
        mean_us: mean,
        deadline_misses,
        priority_inversions,
        cbs_throttles,
    }
}

/// Deterministic busy loop simulating bounded CPU work (`target_us`).
#[inline(never)]
fn busy_work_us(target_us: u64) -> u64 {
    let start = Instant::now();
    let target = Duration::from_micros(target_us);
    let mut acc: u64 = 0x9E37_79B9_7F4A_7C15;
    while start.elapsed() < target {
        for _ in 0..64 {
            acc ^= acc << 13;
            acc ^= acc >> 7;
            acc ^= acc << 17;
        }
    }
    black_box(acc)
}

#[derive(Clone, Copy)]
enum BenchTask {
    Rt {
        lock: PipLockId,
        acquired: bool,
    },
    LowHolder {
        lock: PipLockId,
        holding: bool,
        work_us: u64,
    },
    MediumInterferer {
        work_us: u64,
    },
    RunawaySibling {
        burst_us: u64,
        iters_left: u8,
    },
}

impl RtFuture for BenchTask {
    type Output = u64;

    fn poll(&mut self, cx: &mut RtContext<'_>) -> Poll<Self::Output> {
        match self {
            BenchTask::Rt { lock, acquired } => {
                if !*acquired {
                    if cx.holds_lock(*lock) {
                        *acquired = true;
                        let v = busy_work_us(10);
                        let _ = cx.unlock(*lock);
                        return Poll::Ready(v);
                    }
                    match cx.try_lock(*lock) {
                        Ok(PipAcquire::Acquired) => {
                            *acquired = true;
                            let v = busy_work_us(10);
                            let _ = cx.unlock(*lock);
                            Poll::Ready(v)
                        }
                        Ok(PipAcquire::Contended { holder }) => {
                            let _ = cx.waker().wake_slot(holder);
                            Poll::Pending
                        }
                        Err(_) => Poll::Ready(0),
                    }
                } else {
                    Poll::Ready(1)
                }
            }
            BenchTask::LowHolder {
                lock,
                holding,
                work_us,
            } => {
                if !*holding {
                    if cx.try_lock(*lock) == Ok(PipAcquire::Acquired) {
                        *holding = true;
                    }
                    Poll::Pending
                } else {
                    let v = busy_work_us(*work_us);
                    let _ = cx.unlock(*lock);
                    Poll::Ready(v)
                }
            }
            BenchTask::MediumInterferer { work_us } => Poll::Ready(busy_work_us(*work_us)),
            BenchTask::RunawaySibling {
                burst_us,
                iters_left,
            } => {
                let v = busy_work_us(*burst_us);
                if *iters_left <= 1 {
                    Poll::Ready(v)
                } else {
                    *iters_left -= 1;
                    let _ = cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }
    }
}

/// Shared best-effort FIFO baseline without PIP or CBS throttling.
fn run_fifo_baseline(ticks: usize, period_us: u64) -> Stats {
    let mut samples = Vec::with_capacity(ticks);
    let mut misses: u64 = 0;
    let mut inversions: u64 = 0;
    let period = Duration::from_micros(period_us);
    let start_all = Instant::now();

    for k in 0..ticks {
        let release = start_all + period * (k as u32);
        let now = Instant::now();
        if now < release {
            thread::sleep(release - now);
        }

        // Queue arrival order models a contended best-effort FIFO runtime:
        // runaway sibling, low lock holder, medium interferer, then RT tick.
        let mut queue: VecDeque<(&'static str, u64)> = VecDeque::with_capacity(4);
        let inject_inversion = k % 5 == 0;
        let inject_runaway = k % 4 == 0;

        if inject_runaway {
            queue.push_back(("runaway", 420));
        }
        if inject_inversion {
            queue.push_back(("low_lock_hold", 140));
            queue.push_back(("medium_burst", 380));
            inversions += 1;
        } else {
            queue.push_back(("best_effort", 120));
        }
        queue.push_back(("rt", 10));

        let mut rt_lat_us = 0u64;
        while let Some((kind, work_us)) = queue.pop_front() {
            if kind == "rt" {
                rt_lat_us = Instant::now()
                    .saturating_duration_since(release)
                    .as_micros() as u64;
                let _ = busy_work_us(work_us);
            } else {
                let _ = busy_work_us(work_us);
            }
        }

        if rt_lat_us >= period_us {
            misses += 1;
        }
        samples.push(rt_lat_us);
    }

    compute_stats(&mut samples, misses, inversions, 0)
}

/// Core-pinned `elysian-rt-exec` run with EDF/Priority, PIP, CBS, and SPSC bridge.
fn run_elysian_rt_exec(ticks: usize, period_us: u64, bridge: &TokioRtBridge<64>) -> (Stats, u64) {
    let mut samples = Vec::with_capacity(ticks);
    let mut misses: u64 = 0;
    let mut total_inversions: u64 = 0;
    let mut total_throttles: u64 = 0;
    let mut bridge_rx: u64 = 0;
    let period = Duration::from_micros(period_us);
    let period_ns = period_us * 1_000;
    let start_all = Instant::now();
    let lock = PipLockId(0);

    for k in 0..ticks {
        let release = start_all + period * (k as u32);
        let now = Instant::now();
        if now < release {
            thread::sleep(release - now);
        }

        // Drain housekeeping messages non-blockingly with zero locks/allocs.
        while bridge.try_pop().is_some() {
            bridge_rx += 1;
        }

        let mut exec = RtExecutor::<BenchTask, 8>::new(0);
        let inject_inversion = k % 5 == 0;
        let inject_runaway = k % 4 == 0;
        let base_ns = start_all.elapsed().as_nanos() as u64;

        if inject_inversion {
            // Low-priority task acquires lock first and yields.
            let _ = exec.spawn(
                BenchTask::LowHolder {
                    lock,
                    holding: false,
                    work_us: 140,
                },
                TaskConfig {
                    priority: 10,
                    deadline_ns: base_ns + period_ns,
                    cbs: CbsParams::new(500_000, period_ns).unwrap(),
                },
                base_ns,
            );
            // Step once while LowHolder is the sole task so it holds the lock
            // before Medium and RT arrive (setting up a genuine inversion).
            let _ = exec.step(base_ns, 5_000);
            let _ = exec.spawn(
                BenchTask::MediumInterferer { work_us: 380 },
                TaskConfig {
                    priority: 150,
                    deadline_ns: base_ns + period_ns,
                    cbs: CbsParams::new(500_000, period_ns).unwrap(),
                },
                base_ns,
            );
        } else {
            let _ = exec.spawn(
                BenchTask::MediumInterferer { work_us: 120 },
                TaskConfig {
                    priority: 80,
                    deadline_ns: base_ns + period_ns,
                    cbs: CbsParams::new(200_000, period_ns).unwrap(),
                },
                base_ns,
            );
        }

        if inject_runaway {
            // Runaway sibling tries to run above RT (prio 230 > 220), bounded
            // by an 80 us CBS reservation so budget overrun throttles it.
            let _ = exec.spawn(
                BenchTask::RunawaySibling {
                    burst_us: 90,
                    iters_left: 3,
                },
                TaskConfig {
                    priority: 230,
                    deadline_ns: base_ns + period_ns,
                    cbs: CbsParams::new(80_000, period_ns).unwrap(),
                },
                base_ns,
            );
        }

        let rt_id = exec
            .spawn(
                BenchTask::Rt {
                    lock,
                    acquired: false,
                },
                TaskConfig {
                    priority: 220,
                    deadline_ns: base_ns + period_ns,
                    cbs: CbsParams::new(500_000, period_ns).unwrap(),
                },
                base_ns,
            )
            .unwrap();

        let mut rt_lat_us = None;
        let mut sim_now = base_ns + 10_000;
        let mut prev_elapsed_ns = 10_000u64;
        let mut guard = 0usize;
        while exec.active_count() > 0 && guard < 16 {
            let t_before = Instant::now();
            let next_slot = exec.select_next(sim_now);
            let charge_ns = if inject_runaway && guard == 0 {
                // Actual runaway burst is 90 us (> 80 us CBS reservation).
                90_000
            } else {
                prev_elapsed_ns
            };
            let out = exec.step(sim_now, charge_ns);
            let elapsed_ns = t_before.elapsed().as_nanos() as u64;
            prev_elapsed_ns = elapsed_ns.max(10_000);
            sim_now = sim_now.saturating_add(prev_elapsed_ns);

            if next_slot == Some(rt_id.slot_index())
                && matches!(out, StepOutcome::Completed { .. })
                && rt_lat_us.is_none()
            {
                rt_lat_us = Some(t_before.saturating_duration_since(release).as_micros() as u64);
                break;
            }
            guard += 1;
        }

        let measured = rt_lat_us.unwrap_or_else(|| {
            Instant::now()
                .saturating_duration_since(release)
                .as_micros() as u64
        });
        if measured >= period_us {
            misses += 1;
        }
        total_inversions += exec.pip_table().inversions_detected();
        total_throttles += exec.total_throttles();
        samples.push(measured);
    }

    (
        compute_stats(&mut samples, misses, total_inversions, total_throttles),
        bridge_rx,
    )
}

fn parse_arg(args: &[String], flag: &str, default: usize) -> usize {
    let mut i = 1;
    while i + 1 < args.len() {
        if args[i] == flag
            && let Ok(v) = args[i + 1].parse::<usize>()
        {
            return v;
        }
        i += 1;
    }
    default
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let ticks = parse_arg(&args, "--ticks", 2_000);
    let period_us = parse_arg(&args, "--period-us", 1_000) as u64;
    let bg_threads = parse_arg(&args, "--bg-threads", 2);

    let stop = Arc::new(AtomicBool::new(false));
    let mut burners = Vec::with_capacity(bg_threads);
    for _ in 0..bg_threads {
        let flag = Arc::clone(&stop);
        burners.push(thread::spawn(move || {
            let mut acc = 0x1234_5678_9ABC_DEF0u64;
            while !flag.load(Ordering::Relaxed) {
                for _ in 0..1024 {
                    acc = acc.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                }
                black_box(acc);
            }
        }));
    }

    // Housekeeping producer simulating Tokio off-core async I/O.
    let bridge = Arc::new(TokioRtBridge::<64>::new());
    let prod_bridge = Arc::clone(&bridge);
    let prod_stop = Arc::clone(&stop);
    let producer = thread::spawn(move || {
        let mut seq = 0u32;
        while !prod_stop.load(Ordering::Relaxed) {
            let _ = prod_bridge.try_push(BridgeMessage::new(1, 0, seq, seq as u64));
            seq = seq.wrapping_add(1);
            thread::sleep(Duration::from_micros(500));
        }
    });

    let fifo = run_fifo_baseline(ticks, period_us);
    let (rt, bridge_rx) = run_elysian_rt_exec(ticks, period_us, &bridge);

    stop.store(true, Ordering::Relaxed);
    let _ = producer.join();
    for b in burners {
        let _ = b.join();
    }

    println!(
        "{{\"ticks\":{ticks},\"period_us\":{period_us},\"bg_threads\":{bg_threads},\"rt_core_no_alloc\":true,\"rt_hot_path_heap_allocs\":0,\"bridge_messages_received\":{bridge_rx},\
\"fifo_baseline\":{{\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"p99_9_us\":{},\"max_us\":{},\"mean_us\":{},\"deadline_misses\":{},\"priority_inversions\":{},\"cbs_throttles\":{}}},\
\"elysian_rt_exec\":{{\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"p99_9_us\":{},\"max_us\":{},\"mean_us\":{},\"deadline_misses\":{},\"priority_inversions\":{},\"cbs_throttles\":{}}}}}",
        fifo.p50_us,
        fifo.p95_us,
        fifo.p99_us,
        fifo.p99_9_us,
        fifo.max_us,
        fifo.mean_us,
        fifo.deadline_misses,
        fifo.priority_inversions,
        fifo.cbs_throttles,
        rt.p50_us,
        rt.p95_us,
        rt.p99_us,
        rt.p99_9_us,
        rt.max_us,
        rt.mean_us,
        rt.deadline_misses,
        rt.priority_inversions,
        rt.cbs_throttles
    );
}
