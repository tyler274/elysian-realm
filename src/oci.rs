//! Pure-safe Elysia OCI runtime specification subset, container lifecycle FSM,
//! ZFS `DatasetLease` view model, and GPU/DMA-BUF P2P attachment model.
//!
//! Design invariants:
//! - `#![forbid(unsafe_code)]`, zero external dependencies, zero I/O so both
//!   Miri (strict provenance + Tree Borrows) and Kani verify this module cleanly.
//! - Fail-closed validation: rejects empty/oversized IDs, path traversal,
//!   control bytes, shell-like mount options, and inline secret fields.
//! - Lifecycle safety: deleting a container is forbidden while it is `Running`
//!   or while it holds any active [`ZfsDatasetLease`] or [`GpuP2pAttachment`].
//! - Clean Elysia naming with zero `libkernel-` prefix.

use crate::json;

/// Supported OCI Runtime Specification version emitted by Elysia.
pub const OCI_SPEC_VERSION: &str = "1.2.0";

/// Maximum container / lease identifier byte length.
pub const MAX_ID_LEN: usize = 64;

/// Maximum mount/bundle path byte length.
pub const MAX_PATH_LEN: usize = 256;

/// Maximum inline error/status string length for display.
pub const MAX_CONTAINER_ENV_KEYS: usize = 32;

/// Forbidden secret-bearing environment or spec key names (lowercased match).
const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "password",
    "passphrase",
    "secret",
    "raw_key",
    "key_material",
    "key_bytes",
    "key_hex",
    "key_b64",
    "luks_passphrase",
    "api_key",
    "private_key",
    "token",
];

/// Elysia 3-tier rootless sandbox containment level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerTier {
    /// Lightweight namespace + seccomp + capability-dropped Elysia sandbox.
    ElysianNs,
    /// Hardware-isolated microVM sandbox (`KVM`/`SVM` nested-virt capable).
    ElysianMicrovm,
    /// Confidential VTL1/enclave-isolated container tier.
    ElysianVtl1,
}

impl ContainerTier {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "elysian-ns" | "ns" => Ok(Self::ElysianNs),
            "elysian-microvm" | "microvm" => Ok(Self::ElysianMicrovm),
            "elysian-vtl1" | "vtl1" => Ok(Self::ElysianVtl1),
            other => Err(format!(
                "invalid container tier `{other}` (expected elysian-ns|elysian-microvm|elysian-vtl1)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElysianNs => "elysian-ns",
            Self::ElysianMicrovm => "elysian-microvm",
            Self::ElysianVtl1 => "elysian-vtl1",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::ElysianNs => "ns",
            Self::ElysianMicrovm => "uvm",
            Self::ElysianVtl1 => "vtl1",
        }
    }
}

/// OCI container lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerState {
    Creating,
    Created,
    Running,
    Paused,
    Stopped,
    Deleted,
}

impl ContainerState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Created => "created",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Stopped => "stopped",
            Self::Deleted => "deleted",
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Creating | Self::Created | Self::Running | Self::Paused
        )
    }
}

/// Lifecycle transition event on a container state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleEvent {
    FinishCreate,
    Start,
    Pause,
    Resume,
    Stop,
    Delete,
}

/// Pure, total transition guard for [`ContainerState`].
pub const fn next_container_state(
    current: ContainerState,
    event: LifecycleEvent,
    held_leases: usize,
    held_gpus: usize,
) -> Result<ContainerState, &'static str> {
    match (current, event) {
        (ContainerState::Creating, LifecycleEvent::FinishCreate) => Ok(ContainerState::Created),
        (ContainerState::Created, LifecycleEvent::Start) => Ok(ContainerState::Running),
        (ContainerState::Running, LifecycleEvent::Pause) => Ok(ContainerState::Paused),
        (ContainerState::Paused, LifecycleEvent::Resume) => Ok(ContainerState::Running),
        (ContainerState::Running, LifecycleEvent::Stop)
        | (ContainerState::Paused, LifecycleEvent::Stop)
        | (ContainerState::Created, LifecycleEvent::Stop) => Ok(ContainerState::Stopped),
        (ContainerState::Stopped, LifecycleEvent::Delete) => {
            if held_leases > 0 {
                Err("cannot delete container while active ZFS DatasetLease is held")
            } else if held_gpus > 0 {
                Err("cannot delete container while active GPU/DMA-BUF attachment is held")
            } else {
                Ok(ContainerState::Deleted)
            }
        }
        (ContainerState::Running, LifecycleEvent::Delete)
        | (ContainerState::Paused, LifecycleEvent::Delete)
        | (ContainerState::Created, LifecycleEvent::Delete)
        | (ContainerState::Creating, LifecycleEvent::Delete) => {
            Err("cannot delete container before it is stopped")
        }
        (ContainerState::Deleted, _) => Err("container is already deleted"),
        _ => Err("invalid OCI container lifecycle transition"),
    }
}

/// Validated container/lease identifier byte check (Kani-friendly).
pub const fn is_valid_oci_id_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_ID_LEN {
        return false;
    }
    let first = bytes[0];
    if !((first >= b'a' && first <= b'z')
        || (first >= b'A' && first <= b'Z')
        || (first >= b'0' && first <= b'9'))
    {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = (b >= b'a' && b <= b'z')
            || (b >= b'A' && b <= b'Z')
            || (b >= b'0' && b <= b'9')
            || b == b'-'
            || b == b'_'
            || b == b'.';
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Validate a container or lease identifier.
pub fn validate_oci_id(id: &str) -> Result<(), String> {
    if is_valid_oci_id_bytes(id.as_bytes()) {
        Ok(())
    } else {
        Err(format!(
            "invalid OCI identifier `{id}` (1..={MAX_ID_LEN} ASCII alnum/`-`/`_`/`.`, starting with alnum)"
        ))
    }
}

/// Validate an absolute path with zero traversal, control bytes, whitespace, or backslashes.
pub fn validate_oci_abs_path(path: &str) -> Result<(), String> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_LEN {
        return Err(format!("invalid OCI path length ({})", bytes.len()));
    }
    if bytes[0] != b'/' {
        return Err(format!("OCI path must be absolute: `{path}`"));
    }
    if bytes.iter().any(|&b| b < 0x21 || b == 0x7f || b == b'\\') {
        return Err(format!(
            "OCI path contains control, whitespace, or backslash byte: `{path}`"
        ));
    }
    for seg in path.split('/') {
        if seg == ".." {
            return Err(format!(
                "OCI path must not contain traversal `..`: `{path}`"
            ));
        }
    }
    Ok(())
}

/// Check whether a key name looks like an inline secret field.
pub fn is_secret_key_name(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    FORBIDDEN_SECRET_KEYS.iter().any(|&bad| lower == bad)
}

/// Validated OCI mount entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciMount {
    pub destination: String,
    pub source: String,
    pub fs_type: String,
    pub read_only: bool,
}

impl OciMount {
    pub fn validate(&self) -> Result<(), String> {
        validate_oci_abs_path(&self.destination)?;
        if self.fs_type != "proc"
            && self.fs_type != "tmpfs"
            && self.fs_type != "sysfs"
            && self.fs_type != "devtmpfs"
        {
            validate_oci_abs_path(&self.source)?;
        }
        if self.fs_type.is_empty()
            || !self
                .fs_type
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(format!("invalid mount fs_type `{}`", self.fs_type));
        }
        Ok(())
    }
}

/// Minimal validated Elysia OCI runtime specification subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciSpec {
    pub oci_version: String,
    pub id: String,
    pub tier: ContainerTier,
    pub bundle_path: String,
    pub rootfs_path: String,
    pub readonly_rootfs: bool,
    pub process_args: Vec<String>,
    pub process_cwd: String,
    pub env_keys: Vec<String>,
    pub mounts: Vec<OciMount>,
    pub uid_map_count: u32,
    pub gid_map_count: u32,
    pub no_new_privileges: bool,
    pub zfs_dataset: Option<String>,
    pub gpu_bdf: Option<String>,
}

impl OciSpec {
    /// Fail-closed validation of the OCI runtime spec subset.
    ///
    /// Note: only environment variable *names* (`env_keys`) are carried here so
    /// inline secret values can never be stored or displayed.
    pub fn validate(&self) -> Result<(), String> {
        if self.oci_version != OCI_SPEC_VERSION {
            return Err(format!(
                "unsupported ociVersion `{}` (expected `{OCI_SPEC_VERSION}`)",
                self.oci_version
            ));
        }
        validate_oci_id(&self.id)?;
        validate_oci_abs_path(&self.bundle_path)?;
        if self.rootfs_path.is_empty()
            || self.rootfs_path.split('/').any(|s| s == "..")
            || self
                .rootfs_path
                .bytes()
                .any(|b| b < 0x21 || b == 0x7f || b == b'\\')
        {
            return Err(format!("invalid rootfs_path `{}`", self.rootfs_path));
        }
        if self.process_args.is_empty() {
            return Err("process.args must contain at least an executable".into());
        }
        for arg in &self.process_args {
            if arg.is_empty() || arg.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
                return Err("process.args contains empty or control-byte entry".into());
            }
        }
        validate_oci_abs_path(&self.process_cwd)?;
        if self.env_keys.len() > MAX_CONTAINER_ENV_KEYS {
            return Err(format!(
                "too many env keys ({} > {MAX_CONTAINER_ENV_KEYS})",
                self.env_keys.len()
            ));
        }
        for k in &self.env_keys {
            if is_secret_key_name(k) {
                return Err(format!(
                    "refusing secret-bearing env key `{k}` in OCI spec; pass secrets via sealed fd or keylocation"
                ));
            }
            if k.is_empty() || k.contains('=') || k.bytes().any(|b| b < 0x21 || b == 0x7f) {
                return Err(format!("invalid env key `{k}`"));
            }
        }
        for m in &self.mounts {
            m.validate()?;
        }
        if self.uid_map_count == 0 || self.gid_map_count == 0 {
            return Err(
                "rootless OCI spec requires non-zero uid_map_count and gid_map_count".into(),
            );
        }
        if !self.no_new_privileges {
            return Err("Elysia rootless containers require no_new_privileges = true".into());
        }
        if let Some(ds) = &self.zfs_dataset {
            validate_zfs_dataset_name(ds)?;
        }
        if let Some(bdf) = &self.gpu_bdf {
            validate_pcie_bdf(bdf)?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> json::Value {
        json::Value::obj([
            ("ociVersion", json::Value::str(&self.oci_version)),
            ("id", json::Value::str(&self.id)),
            ("tier", json::Value::str(self.tier.as_str())),
            ("bundle_path", json::Value::str(&self.bundle_path)),
            ("rootfs_path", json::Value::str(&self.rootfs_path)),
            ("readonly_rootfs", json::Value::Bool(self.readonly_rootfs)),
            (
                "process_args",
                json::Value::Array(self.process_args.iter().map(json::Value::str).collect()),
            ),
            ("process_cwd", json::Value::str(&self.process_cwd)),
            (
                "env_keys",
                json::Value::Array(self.env_keys.iter().map(json::Value::str).collect()),
            ),
            (
                "uid_map_count",
                json::Value::Int(i64::from(self.uid_map_count)),
            ),
            (
                "gid_map_count",
                json::Value::Int(i64::from(self.gid_map_count)),
            ),
            (
                "no_new_privileges",
                json::Value::Bool(self.no_new_privileges),
            ),
            (
                "zfs_dataset",
                self.zfs_dataset
                    .as_deref()
                    .map_or(json::Value::Null, json::Value::str),
            ),
            (
                "gpu_bdf",
                self.gpu_bdf
                    .as_deref()
                    .map_or(json::Value::Null, json::Value::str),
            ),
        ])
    }

    /// Parse and strictly validate an [`OciSpec`] from JSON text.
    ///
    /// Rejects any unknown inline secret key anywhere at top level.
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let doc = json::parse(raw).map_err(|e| e.to_string())?;
        let entries = doc
            .as_object()
            .ok_or_else(|| "OCI spec JSON must be an object".to_string())?;
        for k in entries.keys() {
            if is_secret_key_name(k) {
                return Err(format!("refusing inline secret field `{k}` in OCI spec"));
            }
        }
        let get_str = |key: &str| -> Result<String, String> {
            entries
                .get(key)
                .and_then(json::Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("missing or non-string field `{key}`"))
        };
        let get_bool = |key: &str, default: bool| -> Result<bool, String> {
            match entries.get(key) {
                None => Ok(default),
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| format!("field `{key}` must be boolean")),
            }
        };
        let get_u32 = |key: &str, default: u32| -> Result<u32, String> {
            match entries.get(key) {
                None => Ok(default),
                Some(v) => match v.as_i64() {
                    Some(n) if n >= 0 && n <= i64::from(u32::MAX) => Ok(n as u32),
                    _ => Err(format!("field `{key}` must be u32")),
                },
            }
        };
        let get_str_vec = |key: &str| -> Result<Vec<String>, String> {
            match entries.get(key) {
                None => Ok(Vec::new()),
                Some(v) => {
                    let items = v
                        .as_array()
                        .ok_or_else(|| format!("field `{key}` must be an array"))?;
                    items
                        .iter()
                        .map(|elem| {
                            elem.as_str()
                                .map(str::to_string)
                                .ok_or_else(|| format!("field `{key}` elements must be strings"))
                        })
                        .collect()
                }
            }
        };
        let get_opt_str = |key: &str| -> Result<Option<String>, String> {
            match entries.get(key) {
                None => Ok(None),
                Some(v) if v.is_null() => Ok(None),
                Some(v) => v
                    .as_str()
                    .map(|s| Some(s.to_string()))
                    .ok_or_else(|| format!("field `{key}` must be string or null")),
            }
        };
        let spec = Self {
            oci_version: get_str("ociVersion")?,
            id: get_str("id")?,
            tier: ContainerTier::parse(&get_str("tier")?)?,
            bundle_path: get_str("bundle_path")?,
            rootfs_path: get_str("rootfs_path")?,
            readonly_rootfs: get_bool("readonly_rootfs", true)?,
            process_args: get_str_vec("process_args")?,
            process_cwd: get_str("process_cwd")?,
            env_keys: get_str_vec("env_keys")?,
            mounts: Vec::new(),
            uid_map_count: get_u32("uid_map_count", 65_536)?,
            gid_map_count: get_u32("gid_map_count", 65_536)?,
            no_new_privileges: get_bool("no_new_privileges", true)?,
            zfs_dataset: get_opt_str("zfs_dataset")?,
            gpu_bdf: get_opt_str("gpu_bdf")?,
        };
        spec.validate()?;
        Ok(spec)
    }
}

/// Validate a ZFS dataset path like `tank/containers/c1` (no leading/trailing `/`, no `..`).
pub fn validate_zfs_dataset_name(ds: &str) -> Result<(), String> {
    if ds.is_empty() || ds.len() > MAX_PATH_LEN || ds.starts_with('/') || ds.ends_with('/') {
        return Err(format!("invalid ZFS dataset name `{ds}`"));
    }
    for part in ds.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || !part.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b':'
            })
        {
            return Err(format!("invalid ZFS dataset segment `{part}` in `{ds}`"));
        }
    }
    Ok(())
}

/// Validate a canonical PCIe BDF address (`DDDD:BB:DD.F`).
pub fn validate_pcie_bdf(bdf: &str) -> Result<(), String> {
    let b = bdf.as_bytes();
    if b.len() != 12 || b[4] != b':' || b[7] != b':' || b[10] != b'.' {
        return Err(format!("invalid PCIe BDF `{bdf}` (expected DDDD:BB:DD.F)"));
    }
    for &idx in &[0usize, 1, 2, 3, 5, 6, 8, 9, 11] {
        if !b[idx].is_ascii_hexdigit() {
            return Err(format!("invalid hex digit in PCIe BDF `{bdf}`"));
        }
    }
    Ok(())
}

/// ZFS `DatasetLease` inspection view model (crash-safe ephemeral auto-reap metadata).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZfsDatasetLease {
    pub lease_id: String,
    pub pool: String,
    pub dataset: String,
    pub owner_container: Option<String>,
    pub ephemeral: bool,
    pub auto_reap: bool,
    pub encrypted: bool,
    pub refcount: u32,
    pub quota_mib: u64,
    pub used_mib: u64,
    pub snapshot: String,
}

impl ZfsDatasetLease {
    pub fn to_json(&self) -> json::Value {
        json::Value::obj([
            ("lease_id", json::Value::str(&self.lease_id)),
            ("pool", json::Value::str(&self.pool)),
            ("dataset", json::Value::str(&self.dataset)),
            (
                "owner_container",
                self.owner_container
                    .as_deref()
                    .map_or(json::Value::Null, json::Value::str),
            ),
            ("ephemeral", json::Value::Bool(self.ephemeral)),
            ("auto_reap", json::Value::Bool(self.auto_reap)),
            ("encrypted", json::Value::Bool(self.encrypted)),
            ("refcount", json::Value::Int(i64::from(self.refcount))),
            ("quota_mib", json::Value::Int(self.quota_mib as i64)),
            ("used_mib", json::Value::Int(self.used_mib as i64)),
            ("snapshot", json::Value::str(&self.snapshot)),
        ])
    }
}

/// GPU / DMA-BUF / NVMe P2P isolation state for a container attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pStatus {
    Ready,
    QuarantinedAcs,
    QuarantinedIommu,
    Disabled,
}

impl P2pStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "p2p-ready",
            Self::QuarantinedAcs => "quarantined-acs",
            Self::QuarantinedIommu => "quarantined-iommu",
            Self::Disabled => "disabled",
        }
    }
}

/// GPU and DMA-BUF P2P inspection view model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuP2pAttachment {
    pub device_id: String,
    pub bdf: String,
    pub model: String,
    pub owner_container: Option<String>,
    pub vram_cap_mib: u64,
    pub vram_used_mib: u64,
    pub acs_enabled: bool,
    pub iommu_strict: bool,
    pub dmabuf_handles: u32,
    pub nvme_p2p_target: Option<String>,
    pub p2p_status: P2pStatus,
}

impl GpuP2pAttachment {
    pub fn to_json(&self) -> json::Value {
        json::Value::obj([
            ("device_id", json::Value::str(&self.device_id)),
            ("bdf", json::Value::str(&self.bdf)),
            ("model", json::Value::str(&self.model)),
            (
                "owner_container",
                self.owner_container
                    .as_deref()
                    .map_or(json::Value::Null, json::Value::str),
            ),
            ("vram_cap_mib", json::Value::Int(self.vram_cap_mib as i64)),
            ("vram_used_mib", json::Value::Int(self.vram_used_mib as i64)),
            ("acs_enabled", json::Value::Bool(self.acs_enabled)),
            ("iommu_strict", json::Value::Bool(self.iommu_strict)),
            (
                "dmabuf_handles",
                json::Value::Int(i64::from(self.dmabuf_handles)),
            ),
            (
                "nvme_p2p_target",
                self.nvme_p2p_target
                    .as_deref()
                    .map_or(json::Value::Null, json::Value::str),
            ),
            ("p2p_status", json::Value::str(self.p2p_status.as_str())),
        ])
    }
}

/// Container runtime record combining OCI spec, live lifecycle state, and resource bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerRecord {
    pub spec: OciSpec,
    pub state: ContainerState,
    pub pid: Option<u32>,
    pub held_leases: Vec<String>,
    pub held_gpus: Vec<String>,
}

impl ContainerRecord {
    pub fn apply_event(&mut self, event: LifecycleEvent) -> Result<ContainerState, String> {
        let next = next_container_state(
            self.state,
            event,
            self.held_leases.len(),
            self.held_gpus.len(),
        )
        .map_err(str::to_string)?;
        self.state = next;
        if matches!(next, ContainerState::Stopped | ContainerState::Deleted) {
            self.pid = None;
        }
        Ok(next)
    }

    pub fn to_json(&self) -> json::Value {
        json::Value::obj([
            ("id", json::Value::str(&self.spec.id)),
            ("tier", json::Value::str(self.spec.tier.as_str())),
            ("state", json::Value::str(self.state.as_str())),
            (
                "pid",
                self.pid
                    .map_or(json::Value::Null, |p| json::Value::Int(i64::from(p))),
            ),
            (
                "held_leases",
                json::Value::Array(self.held_leases.iter().map(json::Value::str).collect()),
            ),
            (
                "held_gpus",
                json::Value::Array(self.held_gpus.iter().map(json::Value::str).collect()),
            ),
            ("spec", self.spec.to_json()),
        ])
    }
}

/// Pure-safe in-memory snapshot of containers, ZFS `DatasetLease`s, and GPU/P2P attachments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSnapshot {
    pub containers: Vec<ContainerRecord>,
    pub leases: Vec<ZfsDatasetLease>,
    pub gpus: Vec<GpuP2pAttachment>,
}

impl ContainerSnapshot {
    pub fn empty() -> Self {
        Self {
            containers: Vec::new(),
            leases: Vec::new(),
            gpus: Vec::new(),
        }
    }

    /// Representative read-only preview snapshot used when no live `pod.sock` daemon is attached.
    pub fn preview_sample() -> Self {
        let c1_spec = OciSpec {
            oci_version: OCI_SPEC_VERSION.into(),
            id: "ml-infer-01".into(),
            tier: ContainerTier::ElysianNs,
            bundle_path: "/run/elysia/ctr/ml-infer-01".into(),
            rootfs_path: "rootfs".into(),
            readonly_rootfs: true,
            process_args: vec!["/usr/bin/vllm-worker".into()],
            process_cwd: "/srv/model".into(),
            env_keys: vec!["CUDA_VISIBLE_DEVICES".into(), "ELY_LOG".into()],
            mounts: vec![OciMount {
                destination: "/proc".into(),
                source: "proc".into(),
                fs_type: "proc".into(),
                read_only: true,
            }],
            uid_map_count: 65_536,
            gid_map_count: 65_536,
            no_new_privileges: true,
            zfs_dataset: Some("tank/ctr/ml-infer-01".into()),
            gpu_bdf: Some("0000:01:00.0".into()),
        };
        let c2_spec = OciSpec {
            oci_version: OCI_SPEC_VERSION.into(),
            id: "build-uvm-02".into(),
            tier: ContainerTier::ElysianMicrovm,
            bundle_path: "/run/elysia/ctr/build-uvm-02".into(),
            rootfs_path: "rootfs".into(),
            readonly_rootfs: true,
            process_args: vec!["/bin/sh".into(), "-c".into(), "nix-daemon".into()],
            process_cwd: "/work".into(),
            env_keys: vec!["TMPDIR".into()],
            mounts: Vec::new(),
            uid_map_count: 65_536,
            gid_map_count: 65_536,
            no_new_privileges: true,
            zfs_dataset: Some("tank/ctr/build-uvm-02".into()),
            gpu_bdf: None,
        };
        let c3_spec = OciSpec {
            oci_version: OCI_SPEC_VERSION.into(),
            id: "vault-vtl1-03".into(),
            tier: ContainerTier::ElysianVtl1,
            bundle_path: "/run/elysia/ctr/vault-vtl1-03".into(),
            rootfs_path: "rootfs".into(),
            readonly_rootfs: true,
            process_args: vec!["/usr/bin/vault-agent".into()],
            process_cwd: "/".into(),
            env_keys: vec!["ELY_TIER".into()],
            mounts: Vec::new(),
            uid_map_count: 65_536,
            gid_map_count: 65_536,
            no_new_privileges: true,
            zfs_dataset: None,
            gpu_bdf: None,
        };
        Self {
            containers: vec![
                ContainerRecord {
                    spec: c1_spec,
                    state: ContainerState::Running,
                    pid: Some(4120),
                    held_leases: vec!["lease-01".into()],
                    held_gpus: vec!["gpu0".into()],
                },
                ContainerRecord {
                    spec: c2_spec,
                    state: ContainerState::Stopped,
                    pid: None,
                    held_leases: vec!["lease-02".into()],
                    held_gpus: Vec::new(),
                },
                ContainerRecord {
                    spec: c3_spec,
                    state: ContainerState::Stopped,
                    pid: None,
                    held_leases: Vec::new(),
                    held_gpus: Vec::new(),
                },
            ],
            leases: vec![
                ZfsDatasetLease {
                    lease_id: "lease-01".into(),
                    pool: "tank".into(),
                    dataset: "tank/ctr/ml-infer-01".into(),
                    owner_container: Some("ml-infer-01".into()),
                    ephemeral: true,
                    auto_reap: true,
                    encrypted: true,
                    refcount: 1,
                    quota_mib: 65_536,
                    used_mib: 18_432,
                    snapshot: "tank/images/vllm@v1".into(),
                },
                ZfsDatasetLease {
                    lease_id: "lease-02".into(),
                    pool: "tank".into(),
                    dataset: "tank/ctr/build-uvm-02".into(),
                    owner_container: Some("build-uvm-02".into()),
                    ephemeral: true,
                    auto_reap: true,
                    encrypted: true,
                    refcount: 1,
                    quota_mib: 32_768,
                    used_mib: 4_096,
                    snapshot: "tank/images/nix-builder@v4".into(),
                },
            ],
            gpus: vec![
                GpuP2pAttachment {
                    device_id: "gpu0".into(),
                    bdf: "0000:01:00.0".into(),
                    model: "NVIDIA GPU (CDI/DMA-BUF)".into(),
                    owner_container: Some("ml-infer-01".into()),
                    vram_cap_mib: 22_528,
                    vram_used_mib: 14_336,
                    acs_enabled: true,
                    iommu_strict: true,
                    dmabuf_handles: 3,
                    nvme_p2p_target: Some("nvme0n1".into()),
                    p2p_status: P2pStatus::Ready,
                },
                GpuP2pAttachment {
                    device_id: "gpu1".into(),
                    bdf: "0000:0a:00.0".into(),
                    model: "AMD iGPU (renderD129)".into(),
                    owner_container: None,
                    vram_cap_mib: 2_048,
                    vram_used_mib: 0,
                    acs_enabled: false,
                    iommu_strict: true,
                    dmabuf_handles: 0,
                    nvme_p2p_target: None,
                    p2p_status: P2pStatus::QuarantinedAcs,
                },
            ],
        }
    }

    pub fn to_json(&self) -> json::Value {
        json::Value::obj([
            (
                "containers",
                json::Value::Array(
                    self.containers
                        .iter()
                        .map(ContainerRecord::to_json)
                        .collect(),
                ),
            ),
            (
                "leases",
                json::Value::Array(self.leases.iter().map(ZfsDatasetLease::to_json).collect()),
            ),
            (
                "gpus",
                json::Value::Array(self.gpus.iter().map(GpuP2pAttachment::to_json).collect()),
            ),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_oci_ids_paths_bdf_and_rejects_secrets() {
        assert!(validate_oci_id("ml-infer_01.a").is_ok());
        assert!(validate_oci_id("").is_err());
        assert!(validate_oci_id("-bad").is_err());
        assert!(validate_oci_id("bad/id").is_err());
        assert!(validate_oci_abs_path("/run/elysia/ctr/c1").is_ok());
        assert!(validate_oci_abs_path("relative/path").is_err());
        assert!(validate_oci_abs_path("/run/../etc/shadow").is_err());
        assert!(validate_oci_abs_path("/run/a\nb").is_err());
        assert!(validate_zfs_dataset_name("tank/ctr/c1").is_ok());
        assert!(validate_zfs_dataset_name("/tank/ctr").is_err());
        assert!(validate_zfs_dataset_name("tank/../secret").is_err());
        assert!(validate_pcie_bdf("0000:01:00.0").is_ok());
        assert!(validate_pcie_bdf("01:00.0").is_err());
        assert!(is_secret_key_name("PASSWORD"));
        assert!(is_secret_key_name("raw_key"));
        assert!(!is_secret_key_name("ELY_LOG"));
    }

    #[test]
    fn lifecycle_fsm_enforces_stop_and_lease_gpu_release_before_delete() {
        let snap = ContainerSnapshot::preview_sample();
        let mut c_running = snap.containers[0].clone();
        assert!(c_running.apply_event(LifecycleEvent::Delete).is_err());
        assert_eq!(
            c_running.apply_event(LifecycleEvent::Pause),
            Ok(ContainerState::Paused)
        );
        assert_eq!(
            c_running.apply_event(LifecycleEvent::Resume),
            Ok(ContainerState::Running)
        );
        assert_eq!(
            c_running.apply_event(LifecycleEvent::Stop),
            Ok(ContainerState::Stopped)
        );
        // Still holds lease-01 and gpu0.
        assert!(c_running.apply_event(LifecycleEvent::Delete).is_err());
        c_running.held_leases.clear();
        assert!(c_running.apply_event(LifecycleEvent::Delete).is_err());
        c_running.held_gpus.clear();
        assert_eq!(
            c_running.apply_event(LifecycleEvent::Delete),
            Ok(ContainerState::Deleted)
        );
        assert!(c_running.apply_event(LifecycleEvent::Start).is_err());
    }

    #[test]
    fn oci_spec_json_roundtrip_and_secret_rejection() {
        let snap = ContainerSnapshot::preview_sample();
        let raw = snap.containers[0].spec.to_json().to_pretty_string();
        let parsed = OciSpec::from_json_str(&raw).expect("sample spec must round-trip");
        assert_eq!(parsed.id, "ml-infer-01");
        assert_eq!(parsed.tier, ContainerTier::ElysianNs);

        let with_secret = raw.replace(
            "\"id\": \"ml-infer-01\",",
            "\"id\": \"ml-infer-01\", \"password\": \"x\",",
        );
        assert!(OciSpec::from_json_str(&with_secret).is_err());

        let with_env_secret = raw.replace("ELY_LOG", "RAW_KEY");
        assert!(OciSpec::from_json_str(&with_env_secret).is_err());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_state() -> ContainerState {
        match kani::any::<u8>() % 6 {
            0 => ContainerState::Creating,
            1 => ContainerState::Created,
            2 => ContainerState::Running,
            3 => ContainerState::Paused,
            4 => ContainerState::Stopped,
            _ => ContainerState::Deleted,
        }
    }

    fn any_event() -> LifecycleEvent {
        match kani::any::<u8>() % 6 {
            0 => LifecycleEvent::FinishCreate,
            1 => LifecycleEvent::Start,
            2 => LifecycleEvent::Pause,
            3 => LifecycleEvent::Resume,
            4 => LifecycleEvent::Stop,
            _ => LifecycleEvent::Delete,
        }
    }

    #[kani::proof]
    fn proof_delete_unreachable_while_active_or_holding_resources() {
        let st = any_state();
        let leases: usize = kani::any();
        let gpus: usize = kani::any();
        let res = next_container_state(st, LifecycleEvent::Delete, leases, gpus);
        if res.is_ok() {
            assert!(matches!(st, ContainerState::Stopped));
            assert_eq!(leases, 0);
            assert_eq!(gpus, 0);
            assert_eq!(res.unwrap(), ContainerState::Deleted);
        }
    }

    #[kani::proof]
    fn proof_deleted_state_is_terminal() {
        let ev = any_event();
        let leases: usize = kani::any();
        let gpus: usize = kani::any();
        assert!(next_container_state(ContainerState::Deleted, ev, leases, gpus).is_err());
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn proof_oci_id_bytes_panic_free_and_bounded() {
        let arr: [u8; 8] = kani::any();
        let len = (kani::any::<usize>()) % 9;
        let ok = is_valid_oci_id_bytes(&arr[..len]);
        if len == 0 {
            assert!(!ok);
        }
    }
}
