//! Cycle-rejecting topological DAG graph compiler, double-buffered lock-free
//! snapshot swap, and per-node atomic readiness activation.

use alloc::vec;
use alloc::vec::Vec;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use elysian_pipewire_proto::proxy::ProxyKind;
use elysian_rt_audio::MAX_CHANNELS;

use crate::GraphError;
use crate::dsp::is_supported_graph_rate;

/// Maximum nodes permitted in a compiled audio graph.
pub const MAX_GRAPH_NODES: usize = 128;
/// Maximum directed edges permitted in a compiled audio graph.
pub const MAX_GRAPH_EDGES: usize = 512;

/// Per-node activation word: permanent absorbing fault bit.
pub const NODE_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Per-node activation word: active/ready flag bit.
pub const NODE_ACTIVE_BIT: u64 = 0x4000_0000_0000_0000;
/// Per-node activation word: lower 32-bit epoch/generation mask.
pub const NODE_GEN_MASK: u64 = 0xFFFF_FFFF;

/// Packs `(faulted, active, gen)` into one `u64` activation word.
#[inline]
#[must_use]
pub const fn pack_node_activation(faulted: bool, active: bool, epoch: u32) -> u64 {
    (if faulted { NODE_FAULT_BIT } else { 0 })
        | (if active { NODE_ACTIVE_BIT } else { 0 })
        | (epoch as u64)
}

/// Unpacks `(faulted, active, gen)` from one `u64` activation word.
#[inline]
#[must_use]
pub const fn unpack_node_activation(word: u64) -> (bool, bool, u32) {
    (
        (word & NODE_FAULT_BIT) != 0,
        (word & NODE_ACTIVE_BIT) != 0,
        (word & NODE_GEN_MASK) as u32,
    )
}

/// Per-node lock-free readiness latch with permanent absorbing fault flag.
pub struct AtomicNodeActivation {
    state: AtomicU64,
}

impl AtomicNodeActivation {
    /// Creates an inactive clean node latch at generation `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, active, gen)` with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (bool, bool, u32) {
        unpack_node_activation(self.state.load(Ordering::Acquire))
    }

    /// Transitions the node active state while bumping generation and preserving any fault.
    pub fn set_active(&self, active: bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, _, epoch) = unpack_node_activation(cur);
            let effective_active = active && !faulted;
            let next = pack_node_activation(faulted, effective_active, epoch.saturating_add(1));
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently faults and deactivates the node.
    pub fn latch_fault(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (_, _, epoch) = unpack_node_activation(cur);
            let next = pack_node_activation(true, false, epoch.saturating_add(1));
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

impl Default for AtomicNodeActivation {
    fn default() -> Self {
        Self::new()
    }
}

/// Hardware or DSP role of an audio graph node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    /// PCIe High-Definition Audio output sink.
    HdaSink,
    /// PCIe High-Definition Audio capture source.
    HdaSource,
    /// USB Audio Class 2.0 output sink.
    Uac2Sink,
    /// USB Audio Class 2.0 capture source.
    Uac2Source,
    /// FPGA-accelerated DSP processing node.
    FpgaDsp,
    /// Software summing mixer node.
    Mixer,
    /// Sample-rate converter node.
    Resampler,
}

impl NodeKind {
    /// Maps every graph node role to the PipeWire protocol `ProxyKind::Node`.
    #[inline]
    #[must_use]
    pub const fn proxy_kind(self) -> ProxyKind {
        ProxyKind::Node
    }
}

/// Declarative descriptor for a node in the audio processing graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeDesc {
    /// Unique node identifier.
    pub id: u32,
    /// Hardware/DSP role.
    pub kind: NodeKind,
    /// Node sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Channel count (`1..=MAX_CHANNELS`).
    pub channels: u16,
    /// Intrinsic processing latency in frames.
    pub latency_frames: u32,
}

/// Directed audio dependency edge (`src -> dst`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdgeDesc {
    /// Producer node identifier.
    pub src: u32,
    /// Consumer node identifier.
    pub dst: u32,
}

/// Immutable topologically sorted graph snapshot ready for RT traversal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledGraph {
    /// Nodes ordered so every producer precedes all of its consumers.
    pub topo_order: Vec<NodeDesc>,
    /// Total number of validated directed edges.
    pub edge_count: usize,
}

/// Compiles a declarative node/edge set into a cycle-free topological order
/// off the RT thread using Kahn's algorithm.
pub fn compile_dag(nodes: &[NodeDesc], edges: &[EdgeDesc]) -> Result<CompiledGraph, GraphError> {
    if nodes.len() > MAX_GRAPH_NODES || edges.len() > MAX_GRAPH_EDGES {
        return Err(GraphError::CapacityExceeded);
    }

    let n = nodes.len();
    for i in 0..n {
        if nodes[i].channels == 0 || nodes[i].channels > MAX_CHANNELS {
            return Err(GraphError::InvalidNode);
        }
        if !is_supported_graph_rate(nodes[i].sample_rate_hz) {
            return Err(GraphError::UnsupportedSampleRate);
        }
        for j in (i + 1)..n {
            if nodes[i].id == nodes[j].id {
                return Err(GraphError::DuplicateNodeId);
            }
        }
    }

    let find_idx = |id: u32| -> Option<usize> { nodes.iter().position(|nd| nd.id == id) };
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indegree: Vec<usize> = vec![0; n];

    for e in edges {
        if e.src == e.dst {
            return Err(GraphError::CycleDetected);
        }
        let Some(u) = find_idx(e.src) else {
            return Err(GraphError::InvalidEdge);
        };
        let Some(v) = find_idx(e.dst) else {
            return Err(GraphError::InvalidEdge);
        };
        adj[u].push(v);
        indegree[v] += 1;
    }

    let mut queue = Vec::with_capacity(n);
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            queue.push(idx);
        }
    }

    let mut topo_order = Vec::with_capacity(n);
    let mut q_pos = 0usize;
    while q_pos < queue.len() {
        let u = queue[q_pos];
        q_pos += 1;
        topo_order.push(nodes[u]);
        for &v in &adj[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                queue.push(v);
            }
        }
    }

    if topo_order.len() != n {
        return Err(GraphError::CycleDetected);
    }

    Ok(CompiledGraph {
        topo_order,
        edge_count: edges.len(),
    })
}

/// Lock-free double-buffered graph snapshot slot swapper.
///
/// The inactive slot is updated off the RT thread and published via a single
/// `Release` index store; RT readers observe a consistent snapshot via `Acquire`.
pub struct DoubleBufferGraphSwap {
    active_slot: AtomicUsize,
}

impl DoubleBufferGraphSwap {
    /// Creates a swapper initialized to slot `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_slot: AtomicUsize::new(0),
        }
    }

    /// Returns the currently published active slot (`0` or `1`).
    #[inline]
    #[must_use]
    pub fn active_slot(&self) -> usize {
        self.active_slot.load(Ordering::Acquire) & 1
    }

    /// Returns the inactive staging slot (`0` or `1`) opposite the active slot.
    #[inline]
    #[must_use]
    pub fn staging_slot(&self) -> usize {
        self.active_slot() ^ 1
    }

    /// Atomically publishes the staging slot as the new active slot.
    #[inline]
    pub fn publish_staging(&self) -> usize {
        let next = self.staging_slot();
        self.active_slot.store(next, Ordering::Release);
        next
    }
}

impl Default for DoubleBufferGraphSwap {
    fn default() -> Self {
        Self::new()
    }
}
