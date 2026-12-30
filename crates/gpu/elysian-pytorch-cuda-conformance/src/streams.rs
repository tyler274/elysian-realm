//! Async stream/event dependency ordering, CUDA Graph capture/replay DAG
//! cycle rejection, and lock-free monotonic [`AtomicSuiteLatch`].

use std::collections::{BTreeMap, VecDeque};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::ConformanceError;

/// Maximum concurrent streams tracked by [`StreamEventModel`].
pub const MAX_STREAMS: usize = 16;
/// Maximum concurrent events tracked by [`StreamEventModel`].
pub const MAX_EVENTS: usize = 32;
/// Maximum nodes permitted inside one [`CaptureGraph`].
pub const MAX_GRAPH_NODES: usize = 64;

/// Bit width reserved for each pass/fail counter inside [`AtomicSuiteLatch`].
pub const LATCH_COUNTER_BITS: u32 = 31;
/// Maximum representable pass or fail count inside [`AtomicSuiteLatch`].
pub const LATCH_COUNTER_MAX: u64 = (1u64 << LATCH_COUNTER_BITS) - 1;
/// Bit position of the monotonic `finalized` latch bit.
pub const LATCH_FINALIZED_SHIFT: u32 = 62;
const LATCH_FINALIZED_BIT: u64 = 1u64 << LATCH_FINALIZED_SHIFT;
const LATCH_FAIL_SHIFT: u32 = LATCH_COUNTER_BITS;

/// Returns `true` iff an edge represents a self-loop (`src == dst`).
#[must_use]
pub const fn has_self_loop(src: u32, dst: u32) -> bool {
    src == dst
}

/// Recorded asynchronous operation on a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamOpKind {
    /// Kernel launch with monotonic stream sequence number.
    Kernel {
        /// Per-stream monotonic launch sequence.
        seq: u64,
    },
    /// Records an event at the current stream position.
    EventRecord {
        /// Event identifier.
        event_id: u32,
        /// Captured sequence number on the recording stream.
        seq: u64,
    },
    /// Inserts a happens-before dependency on a previously recorded event.
    EventWait {
        /// Event identifier awaited.
        event_id: u32,
        /// Stream on which the event was recorded.
        src_stream: u32,
        /// Sequence number captured when the event was recorded.
        src_seq: u64,
    },
}

/// Pure-safe async stream and event happens-before dependency tracker.
#[derive(Clone, Debug, Default)]
pub struct StreamEventModel {
    streams: BTreeMap<u32, Vec<StreamOpKind>>,
    next_seq: BTreeMap<u32, u64>,
    events: BTreeMap<u32, Option<(u32, u64)>>,
}

impl StreamEventModel {
    /// Creates an empty stream/event dependency model.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            streams: BTreeMap::new(),
            next_seq: BTreeMap::new(),
            events: BTreeMap::new(),
        }
    }

    /// Registers a stream identifier, failing closed above [`MAX_STREAMS`].
    pub fn create_stream(&mut self, stream_id: u32) -> Result<(), ConformanceError> {
        if self.streams.contains_key(&stream_id) {
            return Err(ConformanceError::InvalidHandle {
                reason: "stream already exists",
            });
        }
        if self.streams.len() >= MAX_STREAMS {
            return Err(ConformanceError::InvalidHandle {
                reason: "exceeded MAX_STREAMS",
            });
        }
        self.streams.insert(stream_id, Vec::new());
        self.next_seq.insert(stream_id, 0);
        Ok(())
    }

    /// Registers an event identifier, failing closed above [`MAX_EVENTS`].
    pub fn create_event(&mut self, event_id: u32) -> Result<(), ConformanceError> {
        if self.events.contains_key(&event_id) {
            return Err(ConformanceError::InvalidHandle {
                reason: "event already exists",
            });
        }
        if self.events.len() >= MAX_EVENTS {
            return Err(ConformanceError::InvalidHandle {
                reason: "exceeded MAX_EVENTS",
            });
        }
        self.events.insert(event_id, None);
        Ok(())
    }

    /// Enqueues a kernel op on `stream_id` and returns its monotonic sequence number.
    pub fn enqueue_kernel(&mut self, stream_id: u32) -> Result<u64, ConformanceError> {
        let seq = self.bump_seq(stream_id)?;
        let ops = self
            .streams
            .get_mut(&stream_id)
            .ok_or(ConformanceError::InvalidHandle {
                reason: "unknown stream",
            })?;
        ops.push(StreamOpKind::Kernel { seq });
        Ok(seq)
    }

    /// Records `event_id` at the tail of `stream_id`.
    pub fn record_event(&mut self, event_id: u32, stream_id: u32) -> Result<u64, ConformanceError> {
        if !self.events.contains_key(&event_id) {
            return Err(ConformanceError::InvalidHandle {
                reason: "unknown event",
            });
        }
        let seq = self.bump_seq(stream_id)?;
        let ops = self
            .streams
            .get_mut(&stream_id)
            .ok_or(ConformanceError::InvalidHandle {
                reason: "unknown stream",
            })?;
        ops.push(StreamOpKind::EventRecord { event_id, seq });
        self.events.insert(event_id, Some((stream_id, seq)));
        Ok(seq)
    }

    /// Orders `wait_stream` strictly after the most recent record of `event_id`.
    pub fn stream_wait_event(
        &mut self,
        wait_stream: u32,
        event_id: u32,
    ) -> Result<(u32, u64), ConformanceError> {
        let record =
            self.events
                .get(&event_id)
                .copied()
                .ok_or(ConformanceError::InvalidHandle {
                    reason: "unknown event",
                })?;
        let (src_stream, src_seq) = record.ok_or(ConformanceError::InvalidHandle {
            reason: "event has not been recorded yet",
        })?;
        let ops = self
            .streams
            .get_mut(&wait_stream)
            .ok_or(ConformanceError::InvalidHandle {
                reason: "unknown wait stream",
            })?;
        ops.push(StreamOpKind::EventWait {
            event_id,
            src_stream,
            src_seq,
        });
        Ok((src_stream, src_seq))
    }

    /// Returns the recorded operations for `stream_id`.
    #[must_use]
    pub fn stream_ops(&self, stream_id: u32) -> Option<&[StreamOpKind]> {
        self.streams.get(&stream_id).map(Vec::as_slice)
    }

    fn bump_seq(&mut self, stream_id: u32) -> Result<u64, ConformanceError> {
        let slot = self
            .next_seq
            .get_mut(&stream_id)
            .ok_or(ConformanceError::InvalidHandle {
                reason: "unknown stream",
            })?;
        let seq = *slot;
        *slot = seq.checked_add(1).ok_or(ConformanceError::InvalidHandle {
            reason: "stream sequence overflow",
        })?;
        Ok(seq)
    }
}

/// Kind of node captured inside a CUDA Graph DAG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphNodeKind {
    /// Compute kernel launch node.
    Kernel,
    /// Host/device or device/device memory copy node.
    Memcpy,
    /// Device memset node.
    Memset,
    /// Event record synchronization node.
    EventRecord,
    /// Event wait synchronization node.
    EventWait,
}

/// Single node inside a [`CaptureGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraphNode {
    /// Unique monotonic node ID within the graph.
    pub id: u32,
    /// Node operation category.
    pub kind: GraphNodeKind,
    /// Static human-readable label.
    pub label: &'static str,
}

/// Pure-safe CUDA Graph capture/replay DAG enforcing acyclicity via Kahn's
/// topological sort and failing closed on self-loops or cycles.
#[derive(Clone, Debug)]
pub struct CaptureGraph {
    stream_id: u32,
    capturing: bool,
    finalized: bool,
    nodes: Vec<GraphNode>,
    edges: Vec<(u32, u32)>,
}

impl CaptureGraph {
    /// Begins capturing a graph on `stream_id`.
    #[must_use]
    pub const fn begin_capture(stream_id: u32) -> Self {
        Self {
            stream_id,
            capturing: true,
            finalized: false,
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }

    /// Returns the originating stream identifier.
    #[must_use]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Appends a node during active capture and returns its node ID.
    pub fn add_node(
        &mut self,
        kind: GraphNodeKind,
        label: &'static str,
    ) -> Result<u32, ConformanceError> {
        if !self.capturing {
            return Err(ConformanceError::InvalidHandle {
                reason: "graph is not actively capturing",
            });
        }
        if self.nodes.len() >= MAX_GRAPH_NODES {
            return Err(ConformanceError::InvalidHandle {
                reason: "exceeded MAX_GRAPH_NODES",
            });
        }
        let id = self.nodes.len() as u32;
        self.nodes.push(GraphNode { id, kind, label });
        Ok(id)
    }

    /// Adds a directed dependency edge `src -> dst`, rejecting self-loops,
    /// unknown node IDs, and duplicate edges.
    pub fn add_edge(&mut self, src: u32, dst: u32) -> Result<(), ConformanceError> {
        if !self.capturing {
            return Err(ConformanceError::InvalidHandle {
                reason: "graph is not actively capturing",
            });
        }
        if has_self_loop(src, dst) {
            return Err(ConformanceError::GraphCycleDetected {
                reason: "self-loop edge rejected",
            });
        }
        let count = self.nodes.len() as u32;
        if src >= count || dst >= count {
            return Err(ConformanceError::InvalidHandle {
                reason: "edge references unknown node ID",
            });
        }
        if self.edges.contains(&(src, dst)) {
            return Err(ConformanceError::InvalidHandle {
                reason: "duplicate dependency edge",
            });
        }
        self.edges.push((src, dst));
        Ok(())
    }

    /// Ends capture and validates that the graph is strictly acyclic.
    pub fn end_capture(&mut self) -> Result<Vec<u32>, ConformanceError> {
        if !self.capturing {
            return Err(ConformanceError::InvalidHandle {
                reason: "graph capture already ended",
            });
        }
        self.capturing = false;
        let order = self.topological_sort()?;
        self.finalized = true;
        Ok(order)
    }

    /// Returns the deterministic replay order of a finalized acyclic graph.
    pub fn replay_order(&self) -> Result<Vec<u32>, ConformanceError> {
        if !self.finalized {
            return Err(ConformanceError::InvalidHandle {
                reason: "graph must pass end_capture before replay",
            });
        }
        self.topological_sort()
    }

    fn topological_sort(&self) -> Result<Vec<u32>, ConformanceError> {
        let n = self.nodes.len();
        let mut indegree = vec![0usize; n];
        let mut adj = vec![Vec::<u32>::new(); n];

        for &(src, dst) in &self.edges {
            if has_self_loop(src, dst) {
                return Err(ConformanceError::GraphCycleDetected {
                    reason: "self-loop encountered during sort",
                });
            }
            let s = src as usize;
            let d = dst as usize;
            if s >= n || d >= n {
                return Err(ConformanceError::InvalidHandle {
                    reason: "out-of-bounds edge node during sort",
                });
            }
            adj[s].push(dst);
            indegree[d] += 1;
        }

        let mut ready = VecDeque::new();
        for (idx, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                ready.push_back(idx as u32);
            }
        }

        let mut order = Vec::with_capacity(n);
        while let Some(u) = ready.pop_front() {
            order.push(u);
            for &v in &adj[u as usize] {
                let d = &mut indegree[v as usize];
                *d -= 1;
                if *d == 0 {
                    ready.push_back(v);
                }
            }
        }

        if order.len() != n {
            return Err(ConformanceError::GraphCycleDetected {
                reason: "dependency cycle detected in CUDA graph",
            });
        }
        Ok(order)
    }
}

/// Snapshot decoded from one atomic load of [`AtomicSuiteLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatchSnapshot {
    /// Count of recorded passing test cases.
    pub passed: u64,
    /// Count of recorded failing test cases.
    pub failed: u64,
    /// True once [`AtomicSuiteLatch::finalize`] has latched permanently.
    pub finalized: bool,
}

impl LatchSnapshot {
    /// Total recorded outcomes (`passed + failed`).
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.passed + self.failed
    }

    const fn decode(raw: u64) -> Self {
        Self {
            passed: raw & LATCH_COUNTER_MAX,
            failed: (raw >> LATCH_FAIL_SHIFT) & LATCH_COUNTER_MAX,
            finalized: (raw & LATCH_FINALIZED_BIT) != 0,
        }
    }
}

/// Lock-free single-word monotonic suite result latch.
///
/// Packs `passed` (bits `0..31`), `failed` (bits `31..62`), and `finalized`
/// (bit `62`) into a single `AtomicU64`. Once finalized, all subsequent record
/// operations are rejected deterministically.
pub struct AtomicSuiteLatch {
    packed: AtomicU64,
}

impl Default for AtomicSuiteLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicSuiteLatch {
    /// Creates an empty, unfinalized suite latch.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    /// Creates an empty, unfinalized suite latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    /// Records one passing case if not yet finalized and below counter capacity.
    #[must_use]
    pub fn record_pass(&self) -> bool {
        self.bump_field(0)
    }

    /// Records one failing case if not yet finalized and below counter capacity.
    #[must_use]
    pub fn record_fail(&self) -> bool {
        self.bump_field(LATCH_FAIL_SHIFT)
    }

    /// Permanently latches the `finalized` bit and returns the frozen snapshot.
    #[must_use]
    pub fn finalize(&self) -> LatchSnapshot {
        let prev = self.packed.fetch_or(LATCH_FINALIZED_BIT, Ordering::AcqRel);
        LatchSnapshot::decode(prev | LATCH_FINALIZED_BIT)
    }

    /// Loads a consistent snapshot of all counters and the `finalized` bit.
    #[must_use]
    pub fn snapshot(&self) -> LatchSnapshot {
        LatchSnapshot::decode(self.packed.load(Ordering::Acquire))
    }

    fn bump_field(&self, shift: u32) -> bool {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if (cur & LATCH_FINALIZED_BIT) != 0 {
                return false;
            }
            let val = (cur >> shift) & LATCH_COUNTER_MAX;
            if val >= LATCH_COUNTER_MAX {
                return false;
            }
            let next = cur + (1u64 << shift);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn stream_event_ordering_enforces_recorded_events() {
        let mut model = StreamEventModel::new();
        model.create_stream(1).unwrap();
        model.create_stream(2).unwrap();
        model.create_event(10).unwrap();

        assert!(model.stream_wait_event(2, 10).is_err());
        assert_eq!(model.enqueue_kernel(1).unwrap(), 0);
        assert_eq!(model.record_event(10, 1).unwrap(), 1);
        assert_eq!(model.stream_wait_event(2, 10).unwrap(), (1, 1));
        assert_eq!(model.enqueue_kernel(2).unwrap(), 0);
        assert_eq!(model.stream_ops(1).unwrap().len(), 2);
        assert_eq!(model.stream_ops(2).unwrap().len(), 2);
    }

    #[test]
    fn capture_graph_sorts_dag_and_rejects_cycles() {
        let mut g = CaptureGraph::begin_capture(0);
        let n0 = g.add_node(GraphNodeKind::Memcpy, "h2d").unwrap();
        let n1 = g.add_node(GraphNodeKind::Kernel, "gemm").unwrap();
        let n2 = g.add_node(GraphNodeKind::Kernel, "relu").unwrap();
        let n3 = g.add_node(GraphNodeKind::Memcpy, "d2h").unwrap();

        assert!(g.add_edge(n1, n1).is_err());
        g.add_edge(n0, n1).unwrap();
        g.add_edge(n1, n2).unwrap();
        g.add_edge(n2, n3).unwrap();

        let order = g.end_capture().unwrap();
        assert_eq!(order, vec![0, 1, 2, 3]);
        assert_eq!(g.replay_order().unwrap(), vec![0, 1, 2, 3]);

        // Cycle 0 -> 1 -> 2 -> 0 fails closed.
        let mut cyc = CaptureGraph::begin_capture(1);
        let a = cyc.add_node(GraphNodeKind::Kernel, "a").unwrap();
        let b = cyc.add_node(GraphNodeKind::Kernel, "b").unwrap();
        let c = cyc.add_node(GraphNodeKind::Kernel, "c").unwrap();
        cyc.add_edge(a, b).unwrap();
        cyc.add_edge(b, c).unwrap();
        cyc.add_edge(c, a).unwrap();
        assert!(matches!(
            cyc.end_capture(),
            Err(ConformanceError::GraphCycleDetected { .. })
        ));
        assert!(cyc.replay_order().is_err());
    }
}
