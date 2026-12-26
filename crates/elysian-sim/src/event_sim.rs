//! Delta-cycle event-driven timing simulator with SDF delay annotation.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use crate::cancel::SimCancelLatch;
use crate::error::{Result, SimError};
use crate::logic::Logic4;
use crate::netlist::{ClockEdge, Netlist, SignalId};
use crate::sdf::{SdfAnnotationMap, TimingCorner};
use crate::trace::TraceWriter;

/// Hard resource limits guarding `EventSim` against oscillation and OOM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventSimConfig {
    /// Maximum allowed simulation timestamp in picoseconds.
    pub max_time_ps: u64,
    /// Maximum allowed delta cycles at any single timestamp.
    pub max_deltas_per_time: u32,
    /// Maximum number of queued events in the priority heap.
    pub max_events: usize,
    /// Timing corner used when resolving SDF gate delays.
    pub corner: TimingCorner,
}

impl Default for EventSimConfig {
    fn default() -> Self {
        Self {
            max_time_ps: 1_000_000_000,
            max_deltas_per_time: 1_024,
            max_events: 131_072,
            corner: TimingCorner::Typ,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SimEvent {
    time_ps: u64,
    delta: u32,
    seq: u64,
    signal: SignalId,
    value: Logic4,
    inertial: bool,
}

/// Event-driven IEEE 4-state simulator supporting delta cycles and SDF delays.
pub struct EventSim<'a> {
    netlist: &'a Netlist,
    sdf: &'a SdfAnnotationMap,
    config: EventSimConfig,
    values: Vec<Logic4>,
    queue: BinaryHeap<Reverse<SimEvent>>,
    next_seq: u64,
    now_ps: u64,
    cur_delta: u32,
}

impl<'a> EventSim<'a> {
    /// Creates a new event-driven simulator initialized from `netlist` signal defaults.
    pub fn new(netlist: &'a Netlist, sdf: &'a SdfAnnotationMap, config: EventSimConfig) -> Self {
        let values = netlist.signals().iter().map(|s| s.initial).collect();
        Self {
            netlist,
            sdf,
            config,
            values,
            queue: BinaryHeap::new(),
            next_seq: 0,
            now_ps: 0,
            cur_delta: 0,
        }
    }

    /// Schedules a signal transition at `time_ps` (`inertial = true` drops earlier
    /// conflicting events pending for the same signal at later timestamps).
    pub fn schedule(
        &mut self,
        time_ps: u64,
        signal: SignalId,
        value: Logic4,
        inertial: bool,
    ) -> Result<()> {
        self.netlist.check_signal(signal)?;
        if time_ps > self.config.max_time_ps {
            return Err(SimError::TimeHorizonExceeded {
                time_ps,
                max_time_ps: self.config.max_time_ps,
            });
        }
        let delta = if time_ps == self.now_ps {
            self.cur_delta
                .checked_add(1)
                .ok_or(SimError::DeltaLimitExceeded {
                    time_ps,
                    limit: self.config.max_deltas_per_time,
                })?
        } else {
            0
        };
        if delta > self.config.max_deltas_per_time {
            return Err(SimError::DeltaLimitExceeded {
                time_ps,
                limit: self.config.max_deltas_per_time,
            });
        }
        if self.queue.len() >= self.config.max_events {
            return Err(SimError::EventQueueFull {
                limit: self.config.max_events,
            });
        }
        if inertial {
            self.queue.retain(|Reverse(ev)| {
                !(ev.signal == signal && ev.time_ps >= time_ps && ev.value != value)
            });
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.queue.push(Reverse(SimEvent {
            time_ps,
            delta,
            seq,
            signal,
            value,
            inertial,
        }));
        Ok(())
    }

    /// Evaluates initial combinational outputs at `t = 0` and advances the event queue
    /// until empty (or until `cancel` latches or a configured limit trips).
    pub fn run_until_idle(
        &mut self,
        mut trace: Option<&mut TraceWriter>,
        cancel: Option<&SimCancelLatch>,
    ) -> Result<u64> {
        for g_idx in 0..self.netlist.gates().len() {
            let g = &self.netlist.gates()[g_idx];
            let next = g.kind.eval(&self.values);
            if next != self.values[g.output.0 as usize] {
                let delay = self.sdf.delay_ps(&g.name, self.config.corner);
                let target_t = self.now_ps.saturating_add(delay);
                self.schedule(target_t, g.output, next, true)?;
            }
        }

        let mut processed = 0u64;
        while let Some(Reverse(ev)) = self.queue.pop() {
            if let Some(latch) = cancel
                && latch.record_tick().is_err()
            {
                return Err(SimError::Cancelled);
            }
            if ev.time_ps != self.now_ps {
                self.now_ps = ev.time_ps;
                self.cur_delta = ev.delta;
            } else {
                self.cur_delta = ev.delta;
            }
            if self.cur_delta > self.config.max_deltas_per_time {
                return Err(SimError::DeltaLimitExceeded {
                    time_ps: self.now_ps,
                    limit: self.config.max_deltas_per_time,
                });
            }

            let prev = self.values[ev.signal.0 as usize];
            if prev == ev.value {
                continue;
            }
            self.values[ev.signal.0 as usize] = ev.value;
            processed = processed.saturating_add(1);

            if let Some(tw) = trace.as_deref_mut() {
                tw.record(self.now_ps, ev.signal, ev.value)?;
            }

            // Trigger combinational fanout gates.
            let fanout: Vec<usize> = self.netlist.fanout_of(ev.signal).to_vec();
            for g_idx in fanout {
                let g = &self.netlist.gates()[g_idx];
                let next = g.kind.eval(&self.values);
                let delay = self.sdf.delay_ps(&g.name, self.config.corner);
                let target_t = self.now_ps.saturating_add(delay);
                if next != self.values[g.output.0 as usize] || ev.inertial {
                    self.schedule(target_t, g.output, next, true)?;
                }
            }

            // Trigger sequential flip-flops clocked by `ev.signal`.
            let triggered_dffs: Vec<(String, SignalId, Logic4)> = self
                .netlist
                .dffs()
                .iter()
                .filter(|dff| {
                    dff.clk == ev.signal
                        && matches!(
                            (dff.edge, prev, ev.value),
                            (ClockEdge::PosEdge, Logic4::Zero, Logic4::One)
                                | (ClockEdge::NegEdge, Logic4::One, Logic4::Zero)
                        )
                })
                .map(|dff| {
                    let next_q = match dff.rst {
                        Some(r) if self.values[r.0 as usize] == Logic4::One => dff.rst_value,
                        _ => self.values[dff.d.0 as usize],
                    };
                    (dff.name.clone(), dff.q, next_q)
                })
                .collect();

            for (name, q_sig, next_q) in triggered_dffs {
                let delay = self.sdf.delay_ps(&name, self.config.corner);
                let target_t = self.now_ps.saturating_add(delay);
                self.schedule(target_t, q_sig, next_q, false)?;
            }
        }
        Ok(processed)
    }

    /// Reads the current 4-state value of `sig`.
    pub fn get(&self, sig: SignalId) -> Result<Logic4> {
        self.netlist.check_signal(sig)?;
        Ok(self.values[sig.0 as usize])
    }

    /// Current simulation timestamp in picoseconds.
    pub fn now_ps(&self) -> u64 {
        self.now_ps
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlist::{GateKind, SignalKind};
    use crate::sdf::SdfDelay;

    #[test]
    fn oscillation_hits_delta_limit_and_fails_closed() {
        let mut nl = Netlist::new();
        let a = nl.add_signal("a", SignalKind::Wire, Logic4::Zero).unwrap();
        nl.add_gate("u_inv", GateKind::Not(a), a).unwrap();
        let sdf = SdfAnnotationMap::new();
        let mut sim = EventSim::new(
            &nl,
            &sdf,
            EventSimConfig {
                max_deltas_per_time: 16,
                ..Default::default()
            },
        );
        let err = sim.run_until_idle(None, None).unwrap_err();
        assert_eq!(
            err,
            SimError::DeltaLimitExceeded {
                time_ps: 0,
                limit: 16
            }
        );
    }

    #[test]
    fn sdf_corner_changes_propagation_time() {
        let mut nl = Netlist::new();
        let a = nl.add_signal("a", SignalKind::Input, Logic4::Zero).unwrap();
        let y = nl
            .add_signal("y", SignalKind::Output, Logic4::Zero)
            .unwrap();
        nl.add_gate("u_buf", GateKind::Buf(a), y).unwrap();
        let mut sdf = SdfAnnotationMap::new();
        sdf.insert("u_buf", SdfDelay::new(10, 25, 60).unwrap())
            .unwrap();

        let mut sim_min = EventSim::new(
            &nl,
            &sdf,
            EventSimConfig {
                corner: TimingCorner::Min,
                ..Default::default()
            },
        );
        sim_min.schedule(100, a, Logic4::One, true).unwrap();
        sim_min.run_until_idle(None, None).unwrap();
        assert_eq!(sim_min.now_ps(), 110);
        assert_eq!(sim_min.get(y).unwrap(), Logic4::One);

        let mut sim_max = EventSim::new(
            &nl,
            &sdf,
            EventSimConfig {
                corner: TimingCorner::Max,
                ..Default::default()
            },
        );
        sim_max.schedule(100, a, Logic4::One, true).unwrap();
        sim_max.run_until_idle(None, None).unwrap();
        assert_eq!(sim_max.now_ps(), 160);
    }
}
