//! Iterative DAG timing graph, Multi-Corner Multi-Mode (MCMM) Static Timing
//! Analysis engine, critical-path extractor, and fail-closed CPU verifier for
//! GPU-accelerated STA offload.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Maximum accepted timing graph nodes.
pub const MAX_STA_NODES: usize = 4_096;
/// Maximum accepted timing graph edges.
pub const MAX_STA_EDGES: usize = 16_384;
/// Maximum accepted PVT corners per MCMM run.
pub const MAX_STA_CORNERS: usize = 8;
/// Maximum accepted operating modes per MCMM run.
pub const MAX_STA_MODES: usize = 4;
/// Maximum extracted critical paths per corner/mode report.
pub const MAX_CRITICAL_PATHS: usize = 64;
/// Maximum derate factor in permille (`1000` = 1.000x, `4000` = 4.000x).
pub const MAX_DERATE_PERMILLE: i64 = 4_000;
/// Uninitialized arrival/required sentinel (bounded to avoid overflow).
const NEG_INF_PS: i64 = i64::MIN / 4;
const POS_INF_PS: i64 = i64::MAX / 4;

/// Typed errors emitted by the MCMM STA engine and GPU verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaError {
    /// Timing graph node count exceeds [`MAX_STA_NODES`].
    TooManyNodes,
    /// Timing graph edge count exceeds [`MAX_STA_EDGES`].
    TooManyEdges,
    /// Corner count exceeds [`MAX_STA_CORNERS`] or is zero.
    InvalidCornerCount,
    /// Mode count exceeds [`MAX_STA_MODES`] or is zero.
    InvalidModeCount,
    /// Edge references an out-of-bounds node index.
    InvalidNodeIndex,
    /// Graph contains a combinational cycle.
    CycleDetected,
    /// Edge has `min_delay > max_delay` or invalid multicycle factor.
    InvalidEdgeDelay,
    /// Derate permille is negative or exceeds [`MAX_DERATE_PERMILLE`].
    InvalidDerate,
    /// Clock period is non-positive or uncertainty is negative.
    InvalidModeTiming,
    /// Checked integer arithmetic overflowed.
    ArithmeticOverflow,
    /// GPU backend hardware is unavailable (`[hardware-blocked]`).
    HardwareBlocked,
    /// Fail-closed CPU verifier detected poisoned or mismatched GPU output.
    GpuResultMismatch,
}

impl fmt::Display for StaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::TooManyNodes => "timing graph exceeds MAX_STA_NODES",
            Self::TooManyEdges => "timing graph exceeds MAX_STA_EDGES",
            Self::InvalidCornerCount => "corner count must be in 1..=MAX_STA_CORNERS",
            Self::InvalidModeCount => "mode count must be in 1..=MAX_STA_MODES",
            Self::InvalidNodeIndex => "timing edge references invalid node index",
            Self::CycleDetected => "combinational cycle detected in timing graph",
            Self::InvalidEdgeDelay => "timing edge has invalid delay bounds or multicycle factor",
            Self::InvalidDerate => "corner derate permille is out of bounds",
            Self::InvalidModeTiming => "operating mode timing parameters are invalid",
            Self::ArithmeticOverflow => "checked integer arithmetic overflow in STA",
            Self::HardwareBlocked => "GPU STA backend is hardware-blocked",
            Self::GpuResultMismatch => "GPU STA result failed closed CPU verification",
        };
        f.write_str(msg)
    }
}

/// Logical role of a timing graph node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimingNodeKind {
    /// Primary input launch port.
    PrimaryInput,
    /// Primary output capture port.
    PrimaryOutput,
    /// Flip-flop / register launch pin (`Q`).
    RegisterQ,
    /// Flip-flop / register capture pin (`D`).
    RegisterD,
    /// Combinational logic cell pin.
    CombCell,
}

impl TimingNodeKind {
    /// Returns `true` if this node is a timing launchpoint.
    #[must_use]
    pub const fn is_launch(self) -> bool {
        matches!(self, Self::PrimaryInput | Self::RegisterQ)
    }

    /// Returns `true` if this node is a timing capture endpoint.
    #[must_use]
    pub const fn is_capture(self) -> bool {
        matches!(self, Self::PrimaryOutput | Self::RegisterD)
    }
}

/// Node in a static timing graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimingNode {
    /// Stable node identifier (`0..nodes.len()`).
    pub id: u32,
    /// Human-readable pin or port name.
    pub name: String,
    /// Structural node role.
    pub kind: TimingNodeKind,
    /// Pin capacitance load in femtofarads (`fF`).
    pub cap_ff: u32,
    /// Baseline static leakage power in nanowatts (`nW`).
    pub leakage_nw: u32,
    /// Internal switching energy per cycle in attojoules (`aJ`, `1e-18 J`).
    pub internal_aj: u32,
    /// Input arrival constraint (late) in picoseconds.
    pub input_delay_max_ps: i64,
    /// Input arrival constraint (early) in picoseconds.
    pub input_delay_min_ps: i64,
    /// Output external delay (late) in picoseconds.
    pub output_delay_max_ps: i64,
    /// Output external delay (early) in picoseconds.
    pub output_delay_min_ps: i64,
}

/// Directed timing arc between two nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimingEdge {
    /// Source node index.
    pub src: u32,
    /// Destination node index.
    pub dst: u32,
    /// Minimum (early/fast) cell delay in picoseconds.
    pub cell_delay_min_ps: i64,
    /// Maximum (late/slow) cell delay in picoseconds.
    pub cell_delay_max_ps: i64,
    /// Minimum (early/fast) interconnect delay in picoseconds.
    pub net_delay_min_ps: i64,
    /// Maximum (late/slow) interconnect delay in picoseconds.
    pub net_delay_max_ps: i64,
    /// When `true`, arc is excluded from setup/hold slack propagation.
    pub false_path: bool,
    /// Setup multicycle factor (`>= 1`).
    pub multicycle_setup: u32,
}

/// PVT analysis corner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Corner {
    /// Corner identifier.
    pub id: u16,
    /// Descriptive corner name (e.g. `ss_0p85v_125c`).
    pub name: String,
    /// Supply voltage in millivolts (`mV`).
    pub voltage_mv: u32,
    /// Junction temperature in degrees Celsius.
    pub temp_c: i16,
    /// Early (min) delay derating factor in permille (`1000` = 1.000x).
    pub early_derate_permille: i64,
    /// Late (max) delay derating factor in permille (`1000` = 1.000x).
    pub late_derate_permille: i64,
    /// Leakage multiplier in permille (`1000` = 1.000x).
    pub leakage_derate_permille: u32,
}

/// Operating mode definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mode {
    /// Mode identifier.
    pub id: u16,
    /// Descriptive mode name (e.g. `func_nominal`).
    pub name: String,
    /// Nominal clock period in picoseconds (`> 0`).
    pub clock_period_ps: i64,
    /// Setup clock uncertainty in picoseconds (`>= 0`).
    pub setup_uncertainty_ps: i64,
    /// Hold clock uncertainty in picoseconds (`>= 0`).
    pub hold_uncertainty_ps: i64,
    /// Switching activity factor in permille (`0..=1000`).
    pub activity_permille: u32,
}

/// Static timing graph container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimingGraph {
    /// Nodes indexed by `TimingNode::id`.
    pub nodes: Vec<TimingNode>,
    /// Directed timing arcs.
    pub edges: Vec<TimingEdge>,
}

/// Per-node arrival, required, and slack values computed for one corner/mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeTiming {
    /// Node index.
    pub node_id: u32,
    /// Early arrival time in picoseconds.
    pub arrival_min_ps: i64,
    /// Late arrival time in picoseconds.
    pub arrival_max_ps: i64,
    /// Hold required time in picoseconds.
    pub required_min_ps: i64,
    /// Setup required time in picoseconds.
    pub required_max_ps: i64,
    /// Setup slack (`required_max_ps - arrival_max_ps`).
    pub setup_slack_ps: i64,
    /// Hold slack (`arrival_min_ps - required_min_ps`).
    pub hold_slack_ps: i64,
}

/// Extracted critical path trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriticalPath {
    /// Ordered sequence of node indices from launchpoint to capture endpoint.
    pub nodes: Vec<u32>,
    /// Endpoint slack in picoseconds (setup or hold depending on report list).
    pub slack_ps: i64,
    /// Total accumulated path delay in picoseconds.
    pub path_delay_ps: i64,
}

/// Timing summary and full per-node vector for a single `(corner, mode)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CornerModeResult {
    /// Corner identifier.
    pub corner_id: u16,
    /// Mode identifier.
    pub mode_id: u16,
    /// Per-node timing results in node index order.
    pub node_timings: Vec<NodeTiming>,
    /// Worst Negative Slack (setup) in picoseconds (`<= 0`).
    pub wns_ps: i64,
    /// Total Negative Slack (setup) in picoseconds (`<= 0`).
    pub tns_ps: i64,
    /// Worst Hold Slack in picoseconds (`<= 0`).
    pub whs_ps: i64,
    /// Total Hold Slack in picoseconds (`<= 0`).
    pub ths_ps: i64,
    /// Smallest setup slack across all capture endpoints.
    pub min_setup_slack_ps: i64,
    /// Smallest hold slack across all capture endpoints.
    pub min_hold_slack_ps: i64,
    /// `true` iff `wns_ps == 0 && whs_ps == 0`.
    pub timing_met: bool,
    /// Worst setup paths ordered from tightest to loosest.
    pub critical_setup_paths: Vec<CriticalPath>,
    /// Worst hold paths ordered from tightest to loosest.
    pub critical_hold_paths: Vec<CriticalPath>,
}

/// Aggregated Multi-Corner Multi-Mode report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McmmReport {
    /// Name of the backend that produced raw results.
    pub backend_name: &'static str,
    /// `true` iff GPU hardware executed the analysis directly.
    pub used_gpu_hardware: bool,
    /// Individual corner/mode reports (each verified by CPU gate).
    pub results: Vec<CornerModeResult>,
    /// Global worst setup WNS across all corners and modes (`<= 0`).
    pub global_wns_ps: i64,
    /// Global sum of TNS across all corners and modes (`<= 0`).
    pub global_tns_ps: i64,
    /// Global worst hold WHS across all corners and modes (`<= 0`).
    pub global_whs_ps: i64,
    /// Global sum of THS across all corners and modes (`<= 0`).
    pub global_ths_ps: i64,
    /// `true` iff every corner and mode meets setup and hold timing.
    pub all_timing_met: bool,
}

/// Trait implemented by CPU reference and GPU-accelerated STA backends.
pub trait StaAcceleratorBackend {
    /// Static human-readable backend identifier.
    fn name(&self) -> &'static str;
    /// Returns `true` when real accelerator hardware is present and usable.
    fn hardware_available(&self) -> bool;
    /// Computes timing results for one `(corner, mode)` pair.
    fn compute_corner_mode(
        &self,
        graph: &TimingGraph,
        corner: &Corner,
        mode: &Mode,
    ) -> Result<CornerModeResult, StaError>;
}

/// Deterministic pure-CPU reference backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct CpuReferenceBackend;

impl StaAcceleratorBackend for CpuReferenceBackend {
    fn name(&self) -> &'static str {
        "cpu-reference"
    }

    fn hardware_available(&self) -> bool {
        true
    }

    fn compute_corner_mode(
        &self,
        graph: &TimingGraph,
        corner: &Corner,
        mode: &Mode,
    ) -> Result<CornerModeResult, StaError> {
        compute_corner_mode(graph, corner, mode)
    }
}

/// Placeholder GPU backend that honestly reports `[hardware-blocked]` until
/// compute shader dispatch is bound to a live Vulkan device.
#[derive(Debug, Default, Clone, Copy)]
pub struct GpuStubBackend;

impl StaAcceleratorBackend for GpuStubBackend {
    fn name(&self) -> &'static str {
        "gpu-stub-hardware-blocked"
    }

    fn hardware_available(&self) -> bool {
        false
    }

    fn compute_corner_mode(
        &self,
        _graph: &TimingGraph,
        _corner: &Corner,
        _mode: &Mode,
    ) -> Result<CornerModeResult, StaError> {
        Err(StaError::HardwareBlocked)
    }
}

/// Scales a delay in picoseconds by a permille derate factor using checked math.
pub fn derated_delay_ps(base_ps: i64, derate_permille: i64) -> Result<i64, StaError> {
    if !(0..=MAX_DERATE_PERMILLE).contains(&derate_permille) {
        return Err(StaError::InvalidDerate);
    }
    let num = i128::from(base_ps)
        .checked_mul(i128::from(derate_permille))
        .ok_or(StaError::ArithmeticOverflow)?;
    let scaled = num / 1000;
    i64::try_from(scaled).map_err(|_| StaError::ArithmeticOverflow)
}

/// Updates a Worst Negative Slack accumulator (`<= 0`).
#[must_use]
pub const fn update_wns(current_wns: i64, slack_ps: i64) -> i64 {
    let clamped_current = if current_wns < 0 { current_wns } else { 0 };
    if slack_ps < clamped_current {
        slack_ps
    } else {
        clamped_current
    }
}

/// Updates a Total Negative Slack accumulator (`<= 0`) using checked subtraction/addition.
pub fn update_tns(current_tns: i64, slack_ps: i64) -> Result<i64, StaError> {
    let base = if current_tns < 0 { current_tns } else { 0 };
    if slack_ps < 0 {
        base.checked_add(slack_ps)
            .ok_or(StaError::ArithmeticOverflow)
    } else {
        Ok(base)
    }
}

/// Computes setup slack (`required - arrival`) with overflow checking.
pub fn compute_setup_slack_ps(required_max_ps: i64, arrival_max_ps: i64) -> Result<i64, StaError> {
    required_max_ps
        .checked_sub(arrival_max_ps)
        .ok_or(StaError::ArithmeticOverflow)
}

/// Computes hold slack (`arrival - required`) with overflow checking.
pub fn compute_hold_slack_ps(arrival_min_ps: i64, required_min_ps: i64) -> Result<i64, StaError> {
    arrival_min_ps
        .checked_sub(required_min_ps)
        .ok_or(StaError::ArithmeticOverflow)
}

fn validate_inputs(graph: &TimingGraph, corner: &Corner, mode: &Mode) -> Result<(), StaError> {
    if graph.nodes.len() > MAX_STA_NODES {
        return Err(StaError::TooManyNodes);
    }
    if graph.edges.len() > MAX_STA_EDGES {
        return Err(StaError::TooManyEdges);
    }
    if !(0..=MAX_DERATE_PERMILLE).contains(&corner.early_derate_permille)
        || !(0..=MAX_DERATE_PERMILLE).contains(&corner.late_derate_permille)
    {
        return Err(StaError::InvalidDerate);
    }
    if mode.clock_period_ps <= 0 || mode.setup_uncertainty_ps < 0 || mode.hold_uncertainty_ps < 0 {
        return Err(StaError::InvalidModeTiming);
    }
    let node_count = graph.nodes.len();
    for edge in &graph.edges {
        if edge.src as usize >= node_count || edge.dst as usize >= node_count {
            return Err(StaError::InvalidNodeIndex);
        }
        if edge.cell_delay_min_ps < 0
            || edge.net_delay_min_ps < 0
            || edge.cell_delay_min_ps > edge.cell_delay_max_ps
            || edge.net_delay_min_ps > edge.net_delay_max_ps
            || edge.multicycle_setup == 0
        {
            return Err(StaError::InvalidEdgeDelay);
        }
    }
    Ok(())
}

/// Topological order and adjacency edge lists produced by Kahn's algorithm.
struct TopoGraph {
    order: Vec<usize>,
    incoming: Vec<Vec<usize>>,
    outgoing: Vec<Vec<usize>>,
}

/// Performs iterative Kahn topological sort on non-false-path edges.
fn topo_sort(node_count: usize, edges: &[TimingEdge]) -> Result<TopoGraph, StaError> {
    let mut incoming: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    let mut outgoing: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    let mut indegree: Vec<usize> = vec![0; node_count];

    for (edge_idx, edge) in edges.iter().enumerate() {
        if edge.false_path {
            continue;
        }
        let s = edge.src as usize;
        let d = edge.dst as usize;
        outgoing[s].push(edge_idx);
        incoming[d].push(edge_idx);
        indegree[d] = indegree[d]
            .checked_add(1)
            .ok_or(StaError::ArithmeticOverflow)?;
    }

    let mut queue = Vec::with_capacity(node_count);
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            queue.push(idx);
        }
    }

    let mut order = Vec::with_capacity(node_count);
    let mut head = 0usize;
    while head < queue.len() {
        let u = queue[head];
        head += 1;
        order.push(u);
        for &edge_idx in &outgoing[u] {
            let v = edges[edge_idx].dst as usize;
            indegree[v] -= 1;
            if indegree[v] == 0 {
                queue.push(v);
            }
        }
    }

    if order.len() != node_count {
        return Err(StaError::CycleDetected);
    }
    Ok(TopoGraph {
        order,
        incoming,
        outgoing,
    })
}

fn edge_delay_bounds(edge: &TimingEdge, corner: &Corner) -> Result<(i64, i64), StaError> {
    let min_sum = edge
        .cell_delay_min_ps
        .checked_add(edge.net_delay_min_ps)
        .ok_or(StaError::ArithmeticOverflow)?;
    let max_sum = edge
        .cell_delay_max_ps
        .checked_add(edge.net_delay_max_ps)
        .ok_or(StaError::ArithmeticOverflow)?;
    let early = derated_delay_ps(min_sum, corner.early_derate_permille)?;
    let late = derated_delay_ps(max_sum, corner.late_derate_permille)?;
    Ok((early, late))
}

fn extract_critical_paths(
    graph: &TimingGraph,
    endpoint_indices: &[usize],
    pred: &[Option<u32>],
    slacks: &[i64],
    arrivals: &[i64],
) -> Vec<CriticalPath> {
    let mut sorted: Vec<usize> = endpoint_indices.to_vec();
    sorted.sort_by_key(|&idx| (slacks[idx], idx));
    if sorted.len() > MAX_CRITICAL_PATHS {
        sorted.truncate(MAX_CRITICAL_PATHS);
    }

    let mut paths = Vec::with_capacity(sorted.len());
    for end_idx in sorted {
        let mut trace = Vec::new();
        let mut cur = Some(end_idx);
        let mut steps = 0usize;
        while let Some(u) = cur {
            trace.push(u as u32);
            steps += 1;
            if steps > graph.nodes.len() {
                break;
            }
            cur = pred[u].map(|p| p as usize);
        }
        trace.reverse();
        paths.push(CriticalPath {
            nodes: trace,
            slack_ps: slacks[end_idx],
            path_delay_ps: arrivals[end_idx],
        });
    }
    paths
}

/// Computes exact CPU reference STA results for a single `(corner, mode)` pair.
pub fn compute_corner_mode(
    graph: &TimingGraph,
    corner: &Corner,
    mode: &Mode,
) -> Result<CornerModeResult, StaError> {
    validate_inputs(graph, corner, mode)?;
    let n = graph.nodes.len();
    let TopoGraph {
        order,
        incoming,
        outgoing,
    } = topo_sort(n, &graph.edges)?;

    let mut edge_min = vec![0i64; graph.edges.len()];
    let mut edge_max = vec![0i64; graph.edges.len()];
    for (idx, edge) in graph.edges.iter().enumerate() {
        let (emin, emax) = edge_delay_bounds(edge, corner)?;
        edge_min[idx] = emin;
        edge_max[idx] = emax;
    }

    let mut arr_min = vec![POS_INF_PS; n];
    let mut arr_max = vec![NEG_INF_PS; n];
    let mut pred_min: Vec<Option<u32>> = vec![None; n];
    let mut pred_max: Vec<Option<u32>> = vec![None; n];

    // Forward propagation in topological order.
    for &u in &order {
        let node = &graph.nodes[u];
        if node.kind.is_launch() || incoming[u].is_empty() {
            arr_min[u] = node.input_delay_min_ps;
            arr_max[u] = node.input_delay_max_ps;
        }
        for &edge_idx in &incoming[u] {
            let edge = &graph.edges[edge_idx];
            let s = edge.src as usize;
            if arr_min[s] != POS_INF_PS {
                let cand = arr_min[s]
                    .checked_add(edge_min[edge_idx])
                    .ok_or(StaError::ArithmeticOverflow)?;
                if cand < arr_min[u] {
                    arr_min[u] = cand;
                    pred_min[u] = Some(edge.src);
                }
            }
            if arr_max[s] != NEG_INF_PS {
                let cand = arr_max[s]
                    .checked_add(edge_max[edge_idx])
                    .ok_or(StaError::ArithmeticOverflow)?;
                if cand > arr_max[u] {
                    arr_max[u] = cand;
                    pred_max[u] = Some(edge.src);
                }
            }
        }
        if arr_min[u] == POS_INF_PS {
            arr_min[u] = 0;
        }
        if arr_max[u] == NEG_INF_PS {
            arr_max[u] = 0;
        }
    }

    // Backward propagation for setup (required_max) and hold (required_min).
    let mut req_max = vec![POS_INF_PS; n];
    let mut req_min = vec![NEG_INF_PS; n];
    let mut capture_endpoints = Vec::new();

    for &u in order.iter().rev() {
        let node = &graph.nodes[u];
        if node.kind.is_capture() {
            // Maximum multicycle factor across incoming non-false-path arcs (default 1).
            let mut mc: i64 = 1;
            for &edge_idx in &incoming[u] {
                let m = i64::from(graph.edges[edge_idx].multicycle_setup);
                if m > mc {
                    mc = m;
                }
            }
            let budget = mode
                .clock_period_ps
                .checked_mul(mc)
                .ok_or(StaError::ArithmeticOverflow)?;
            let setup_req = budget
                .checked_sub(mode.setup_uncertainty_ps)
                .and_then(|v| v.checked_sub(node.output_delay_max_ps))
                .ok_or(StaError::ArithmeticOverflow)?;
            let hold_req = mode
                .hold_uncertainty_ps
                .checked_sub(node.output_delay_min_ps)
                .ok_or(StaError::ArithmeticOverflow)?;
            req_max[u] = setup_req;
            req_min[u] = hold_req;
            capture_endpoints.push(u);
        }
        for &edge_idx in &outgoing[u] {
            let edge = &graph.edges[edge_idx];
            let d = edge.dst as usize;
            if req_max[d] != POS_INF_PS {
                let cand = req_max[d]
                    .checked_sub(edge_max[edge_idx])
                    .ok_or(StaError::ArithmeticOverflow)?;
                if cand < req_max[u] {
                    req_max[u] = cand;
                }
            }
            if req_min[d] != NEG_INF_PS {
                let cand = req_min[d]
                    .checked_sub(edge_min[edge_idx])
                    .ok_or(StaError::ArithmeticOverflow)?;
                if cand > req_min[u] {
                    req_min[u] = cand;
                }
            }
        }
        if req_max[u] == POS_INF_PS {
            req_max[u] = mode
                .clock_period_ps
                .checked_sub(mode.setup_uncertainty_ps)
                .ok_or(StaError::ArithmeticOverflow)?;
        }
        if req_min[u] == NEG_INF_PS {
            req_min[u] = mode.hold_uncertainty_ps;
        }
    }

    let mut node_timings = Vec::with_capacity(n);
    let mut setup_slacks = Vec::with_capacity(n);
    let mut hold_slacks = Vec::with_capacity(n);

    for i in 0..n {
        let s_slack = compute_setup_slack_ps(req_max[i], arr_max[i])?;
        let h_slack = compute_hold_slack_ps(arr_min[i], req_min[i])?;
        setup_slacks.push(s_slack);
        hold_slacks.push(h_slack);
        node_timings.push(NodeTiming {
            node_id: i as u32,
            arrival_min_ps: arr_min[i],
            arrival_max_ps: arr_max[i],
            required_min_ps: req_min[i],
            required_max_ps: req_max[i],
            setup_slack_ps: s_slack,
            hold_slack_ps: h_slack,
        });
    }

    let mut wns_ps: i64 = 0;
    let mut tns_ps: i64 = 0;
    let mut whs_ps: i64 = 0;
    let mut ths_ps: i64 = 0;
    let mut min_setup_slack_ps = i64::MAX;
    let mut min_hold_slack_ps = i64::MAX;

    for &ep in &capture_endpoints {
        let s_slack = setup_slacks[ep];
        let h_slack = hold_slacks[ep];
        wns_ps = update_wns(wns_ps, s_slack);
        tns_ps = update_tns(tns_ps, s_slack)?;
        whs_ps = update_wns(whs_ps, h_slack);
        ths_ps = update_tns(ths_ps, h_slack)?;
        if s_slack < min_setup_slack_ps {
            min_setup_slack_ps = s_slack;
        }
        if h_slack < min_hold_slack_ps {
            min_hold_slack_ps = h_slack;
        }
    }
    if capture_endpoints.is_empty() {
        min_setup_slack_ps = 0;
        min_hold_slack_ps = 0;
    }

    let critical_setup_paths = extract_critical_paths(
        graph,
        &capture_endpoints,
        &pred_max,
        &setup_slacks,
        &arr_max,
    );
    let critical_hold_paths =
        extract_critical_paths(graph, &capture_endpoints, &pred_min, &hold_slacks, &arr_min);

    let timing_met = wns_ps == 0 && whs_ps == 0;

    Ok(CornerModeResult {
        corner_id: corner.id,
        mode_id: mode.id,
        node_timings,
        wns_ps,
        tns_ps,
        whs_ps,
        ths_ps,
        min_setup_slack_ps,
        min_hold_slack_ps,
        timing_met,
        critical_setup_paths,
        critical_hold_paths,
    })
}

/// Fail-closed CPU verifier for any GPU-accelerated or untrusted STA result.
///
/// Recomputes exact CPU reference timing and rejects ANY mismatch in corner/mode
/// identity, node count, per-node arrivals/required/slacks, `WNS`/`TNS`/`WHS`/`THS`,
/// `timing_met`, or critical paths.
pub fn verify_gpu_sta_result(
    graph: &TimingGraph,
    corner: &Corner,
    mode: &Mode,
    candidate: &CornerModeResult,
) -> Result<(), StaError> {
    let expected = compute_corner_mode(graph, corner, mode)?;
    if candidate.corner_id != expected.corner_id
        || candidate.mode_id != expected.mode_id
        || candidate.wns_ps != expected.wns_ps
        || candidate.tns_ps != expected.tns_ps
        || candidate.whs_ps != expected.whs_ps
        || candidate.ths_ps != expected.ths_ps
        || candidate.min_setup_slack_ps != expected.min_setup_slack_ps
        || candidate.min_hold_slack_ps != expected.min_hold_slack_ps
        || candidate.timing_met != expected.timing_met
        || candidate.node_timings != expected.node_timings
        || candidate.critical_setup_paths != expected.critical_setup_paths
        || candidate.critical_hold_paths != expected.critical_hold_paths
    {
        return Err(StaError::GpuResultMismatch);
    }
    Ok(())
}

/// Runs Multi-Corner Multi-Mode STA across all `(corner, mode)` pairs using the
/// given backend (falling back honestly to CPU reference if hardware is blocked)
/// and verifies every corner/mode result with [`verify_gpu_sta_result`].
pub fn compute_mcmm(
    graph: &TimingGraph,
    corners: &[Corner],
    modes: &[Mode],
    backend: &dyn StaAcceleratorBackend,
) -> Result<McmmReport, StaError> {
    if corners.is_empty() || corners.len() > MAX_STA_CORNERS {
        return Err(StaError::InvalidCornerCount);
    }
    if modes.is_empty() || modes.len() > MAX_STA_MODES {
        return Err(StaError::InvalidModeCount);
    }

    let used_gpu_hardware = backend.hardware_available() && backend.name() != "cpu-reference";
    let mut results = Vec::with_capacity(corners.len() * modes.len());
    let mut global_wns_ps: i64 = 0;
    let mut global_tns_ps: i64 = 0;
    let mut global_whs_ps: i64 = 0;
    let mut global_ths_ps: i64 = 0;
    let mut all_timing_met = true;

    for corner in corners {
        for mode in modes {
            let res = if backend.hardware_available() {
                let candidate = backend.compute_corner_mode(graph, corner, mode)?;
                verify_gpu_sta_result(graph, corner, mode, &candidate)?;
                candidate
            } else {
                compute_corner_mode(graph, corner, mode)?
            };
            global_wns_ps = update_wns(global_wns_ps, res.wns_ps);
            global_tns_ps = update_tns(global_tns_ps, res.tns_ps)?;
            global_whs_ps = update_wns(global_whs_ps, res.whs_ps);
            global_ths_ps = update_tns(global_ths_ps, res.ths_ps)?;
            if !res.timing_met {
                all_timing_met = false;
            }
            results.push(res);
        }
    }

    Ok(McmmReport {
        backend_name: if backend.hardware_available() {
            backend.name()
        } else {
            "cpu-reference-fallback"
        },
        used_gpu_hardware,
        results,
        global_wns_ps,
        global_tns_ps,
        global_whs_ps,
        global_ths_ps,
        all_timing_met,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_graph() -> TimingGraph {
        TimingGraph {
            nodes: vec![
                TimingNode {
                    id: 0,
                    name: String::from("reg_a_q"),
                    kind: TimingNodeKind::RegisterQ,
                    cap_ff: 10,
                    leakage_nw: 200,
                    internal_aj: 50,
                    input_delay_max_ps: 100,
                    input_delay_min_ps: 80,
                    output_delay_max_ps: 0,
                    output_delay_min_ps: 0,
                },
                TimingNode {
                    id: 1,
                    name: String::from("lut_0"),
                    kind: TimingNodeKind::CombCell,
                    cap_ff: 25,
                    leakage_nw: 150,
                    internal_aj: 30,
                    input_delay_max_ps: 0,
                    input_delay_min_ps: 0,
                    output_delay_max_ps: 0,
                    output_delay_min_ps: 0,
                },
                TimingNode {
                    id: 2,
                    name: String::from("reg_b_d"),
                    kind: TimingNodeKind::RegisterD,
                    cap_ff: 12,
                    leakage_nw: 180,
                    internal_aj: 40,
                    input_delay_max_ps: 0,
                    input_delay_min_ps: 0,
                    output_delay_max_ps: 0,
                    output_delay_min_ps: 0,
                },
            ],
            edges: vec![
                TimingEdge {
                    src: 0,
                    dst: 1,
                    cell_delay_min_ps: 200,
                    cell_delay_max_ps: 400,
                    net_delay_min_ps: 50,
                    net_delay_max_ps: 100,
                    false_path: false,
                    multicycle_setup: 1,
                },
                TimingEdge {
                    src: 1,
                    dst: 2,
                    cell_delay_min_ps: 150,
                    cell_delay_max_ps: 500,
                    net_delay_min_ps: 20,
                    net_delay_max_ps: 100,
                    false_path: false,
                    multicycle_setup: 1,
                },
            ],
        }
    }

    #[test]
    fn mcmm_detects_setup_violation_and_catches_poisoned_gpu_result() {
        let g = sample_graph();
        let slow = Corner {
            id: 0,
            name: String::from("ss_0p85v_125c"),
            voltage_mv: 850,
            temp_c: 125,
            early_derate_permille: 1000,
            late_derate_permille: 1200,
            leakage_derate_permille: 1500,
        };
        let mode = Mode {
            id: 0,
            name: String::from("func"),
            clock_period_ps: 1_200,
            setup_uncertainty_ps: 50,
            hold_uncertainty_ps: 40,
            activity_permille: 300,
        };
        // Path late arrival = 100 + 600 + 720 = 1420 ps; setup required = 1150 ps -> WNS = -270 ps.
        let res = compute_corner_mode(&g, &slow, &mode).expect("STA must succeed");
        assert_eq!(res.wns_ps, -270);
        assert_eq!(res.tns_ps, -270);
        assert!(!res.timing_met);
        assert_eq!(res.critical_setup_paths.len(), 1);
        assert_eq!(res.critical_setup_paths[0].nodes, vec![0, 1, 2]);

        // Adversarial poisoned GPU result hiding the setup violation must be rejected.
        let mut poisoned = res.clone();
        poisoned.wns_ps = 0;
        poisoned.timing_met = true;
        assert_eq!(
            verify_gpu_sta_result(&g, &slow, &mode, &poisoned),
            Err(StaError::GpuResultMismatch)
        );
    }

    #[test]
    fn rejects_combinational_cycles_and_honestly_falls_back_from_gpu_stub() {
        let mut g = sample_graph();
        g.edges.push(TimingEdge {
            src: 2,
            dst: 0,
            cell_delay_min_ps: 10,
            cell_delay_max_ps: 20,
            net_delay_min_ps: 0,
            net_delay_max_ps: 0,
            false_path: false,
            multicycle_setup: 1,
        });
        let corner = Corner {
            id: 0,
            name: String::from("tt"),
            voltage_mv: 1000,
            temp_c: 25,
            early_derate_permille: 1000,
            late_derate_permille: 1000,
            leakage_derate_permille: 1000,
        };
        let mode = Mode {
            id: 0,
            name: String::from("func"),
            clock_period_ps: 2_000,
            setup_uncertainty_ps: 0,
            hold_uncertainty_ps: 0,
            activity_permille: 200,
        };
        assert_eq!(
            compute_corner_mode(&g, &corner, &mode),
            Err(StaError::CycleDetected)
        );

        let clean = sample_graph();
        let report =
            compute_mcmm(&clean, &[corner], &[mode], &GpuStubBackend).expect("fallback must work");
        assert!(!report.used_gpu_hardware);
        assert_eq!(report.backend_name, "cpu-reference-fallback");
        assert!(report.all_timing_met);
    }
}
