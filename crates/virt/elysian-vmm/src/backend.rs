//! Backend selection, M28.6 storage/path denylist enforcement, and manifest generation.

use std::fmt::Write as _;

/// Minimum guest memory allocation in MiB.
pub const MIN_MEMORY_MIB: u64 = 4096;
/// Minimum vCPU count.
pub const MIN_VCPUS: u32 = 2;
/// Minimum `vhost-vsock` guest CID.
pub const MIN_VSOCK_CID: u32 = 3;
/// Minimum unprivileged TCP port allowed for loopback SSH forwarding.
pub const MIN_SSH_PORT: u16 = 1024;
/// Maximum UTF-8 byte length of a Unix domain socket path (`sun_path` safe limit).
pub const MAX_RPC_SOCKET_BYTES: usize = 108;

/// Unconditionally denied M28.6 host storage PCI `vendor:device` IDs.
pub const DENIED_PCI_IDS: &[&str] = &["144d:a80a", "144d:a80c"];

/// Host path prefixes forbidden for VMM state, token files, and disk paths.
pub const DENIED_PATH_PREFIXES: &[&str] = &[
    "/boot",
    "/etc/nixos",
    "/var/lib/sbctl",
    "/dev/sdd",
    "/tmp",
    "/var/tmp",
    "/nix/store",
];

/// Supported hypervisor backends for `services.elysianSubhostVm.backend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VmmBackend {
    /// Pure-Rust Cloud Hypervisor backend composing `elysian-vmm-*` device crates.
    #[default]
    ElysianVmm,
    /// Opt-in QEMU fallback backend.
    Qemu,
}

impl VmmBackend {
    /// Parses a backend string (`"elysian-vmm"` or `"qemu"`).
    pub fn parse(raw: &str) -> Result<Self, VmmConfigError> {
        match raw {
            "elysian-vmm" => Ok(Self::ElysianVmm),
            "qemu" => Ok(Self::Qemu),
            _ => Err(VmmConfigError::UnknownBackend),
        }
    }

    /// Canonical CLI/Nix identifier for this backend.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElysianVmm => "elysian-vmm",
            Self::Qemu => "qemu",
        }
    }
}

/// Errors returned when validating a [`VmmConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmmConfigError {
    /// Backend name was not `"elysian-vmm"` or `"qemu"`.
    UnknownBackend,
    /// Guest RAM was below [`MIN_MEMORY_MIB`].
    MemoryTooSmall,
    /// vCPU count was below [`MIN_VCPUS`].
    TooFewVcpus,
    /// `vsock_cid` was below [`MIN_VSOCK_CID`].
    InvalidVsockCid,
    /// Loopback SSH port was privileged (`< 1024`).
    InvalidSshPort,
    /// A path violated absolute/traversal/denylist rules.
    InvalidPath,
    /// RPC socket path escaped allowed runtime prefixes or exceeded 108 bytes.
    InvalidRpcSocketPath,
    /// A requested PCI ID was malformed or matched M28.6 denied storage IDs.
    DeniedPciId,
    /// NVMe backing disk sector count was zero.
    ZeroDiskSectors,
}

/// Validated configuration for an `elysian-vmm` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmmConfig {
    /// Selected hypervisor backend.
    pub backend: VmmBackend,
    /// Guest memory in MiB (`>= 4096`).
    pub memory_mib: u64,
    /// Number of vCPUs (`>= 2`).
    pub vcpus: u32,
    /// Guest `vsock` CID (`>= 3`).
    pub vsock_cid: u32,
    /// Optional loopback SSH forward port (`1024..=65535`).
    pub ssh_port: Option<u16>,
    /// Virtual NVMe disk capacity in 512-byte sectors.
    pub disk_sectors: u64,
    /// Authenticated Unix-socket RPC path under `/run/elysian-subhost/` or `/agents/elysian/vms/`.
    pub rpc_socket_path: String,
    /// Optional runtime path to a `0600` hex bearer token file.
    pub auth_token_file: Option<String>,
    /// Optional requested passthrough PCI `vendor:device` IDs checked against M28.6 denylist.
    pub pci_ids: Vec<String>,
    /// Optional file-backed block disk image path (validated via `is_safe_abs_path`).
    pub disk_path: Option<String>,
    /// Optional read-only UEFI `pflash` code image path.
    pub pflash_code_path: Option<String>,
    /// Optional writable UEFI `pflash` vars image path.
    pub pflash_vars_path: Option<String>,
    /// Optional append-only serial console log file path.
    pub serial_log_path: Option<String>,
    /// Optional `swtpm` Unix control socket path under allowed runtime prefixes.
    pub swtpm_socket_path: Option<String>,
    /// Whether `vhost-vsock` host transport is enabled for `vsock_cid`.
    pub vhost_vsock_enabled: bool,
    /// QEMU-compatible `isa-debug-exit` I/O port (default `0x00F4`).
    pub debug_exit_port: u16,
}

impl Default for VmmConfig {
    fn default() -> Self {
        Self {
            backend: VmmBackend::ElysianVmm,
            memory_mib: 4096,
            vcpus: 4,
            vsock_cid: 3,
            ssh_port: Some(2222),
            disk_sectors: 256,
            rpc_socket_path: "/run/elysian-subhost/vmm-rpc.sock".to_string(),
            auth_token_file: None,
            pci_ids: Vec::new(),
            disk_path: None,
            pflash_code_path: None,
            pflash_vars_path: None,
            serial_log_path: None,
            swtpm_socket_path: None,
            vhost_vsock_enabled: false,
            debug_exit_port: crate::devices::DEFAULT_DEBUG_EXIT_PORT,
        }
    }
}

impl VmmConfig {
    /// Validates all numeric bounds, socket/token paths, and M28.6 storage rules.
    pub fn validate(&self) -> Result<(), VmmConfigError> {
        if self.memory_mib < MIN_MEMORY_MIB {
            return Err(VmmConfigError::MemoryTooSmall);
        }
        if self.vcpus < MIN_VCPUS {
            return Err(VmmConfigError::TooFewVcpus);
        }
        if self.vsock_cid < MIN_VSOCK_CID {
            return Err(VmmConfigError::InvalidVsockCid);
        }
        if let Some(port) = self.ssh_port
            && port < MIN_SSH_PORT
        {
            return Err(VmmConfigError::InvalidSshPort);
        }
        if self.disk_sectors == 0 {
            return Err(VmmConfigError::ZeroDiskSectors);
        }
        if !is_safe_rpc_socket_path(&self.rpc_socket_path) {
            return Err(VmmConfigError::InvalidRpcSocketPath);
        }
        if let Some(ref token_file) = self.auth_token_file
            && !is_safe_abs_path(token_file)
        {
            return Err(VmmConfigError::InvalidPath);
        }
        for opt_path in [
            self.disk_path.as_deref(),
            self.pflash_code_path.as_deref(),
            self.pflash_vars_path.as_deref(),
            self.serial_log_path.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if !is_safe_abs_path(opt_path) {
                return Err(VmmConfigError::InvalidPath);
            }
        }
        if let Some(ref swtpm_sock) = self.swtpm_socket_path
            && !is_safe_rpc_socket_path(swtpm_sock)
        {
            return Err(VmmConfigError::InvalidRpcSocketPath);
        }
        if self.debug_exit_port == 0 {
            return Err(VmmConfigError::InvalidSshPort);
        }
        for pci in &self.pci_ids {
            if !is_allowed_pci_id(pci) {
                return Err(VmmConfigError::DeniedPciId);
            }
        }
        Ok(())
    }
}

fn has_denied_prefix(path: &str) -> bool {
    let pb = path.as_bytes();
    DENIED_PATH_PREFIXES.iter().any(|pfx| {
        let xb = pfx.as_bytes();
        pb.len() >= xb.len()
            && pb[..xb.len()].eq_ignore_ascii_case(xb)
            && (pb.len() == xb.len() || pb[xb.len()] == b'/')
    })
}

/// Validates an absolute host path free of traversal, control chars, `rpool`,
/// `.zfs`, and M28.6 denied prefixes.
#[must_use]
pub fn is_safe_abs_path(path: &str) -> bool {
    if path.is_empty() || !path.starts_with('/') {
        return false;
    }
    if path
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b == b'\\' || b == b',')
    {
        return false;
    }
    if path.as_bytes().windows(2).any(|w| w == b"//") {
        return false;
    }
    if has_denied_prefix(path) {
        return false;
    }
    let bytes = path.as_bytes();
    let mut start = 1usize;
    while start <= bytes.len() {
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'/' {
            end += 1;
        }
        let seg = &bytes[start..end];
        if seg.is_empty()
            || seg == b"."
            || seg == b".."
            || seg.eq_ignore_ascii_case(b"rpool")
            || seg.eq_ignore_ascii_case(b".zfs")
        {
            return false;
        }
        if end == bytes.len() {
            break;
        }
        start = end + 1;
    }
    true
}

/// Validates that an RPC Unix socket path lives under `/run/elysian-subhost/`
/// or `/agents/elysian/vms/` and fits inside `sun_path` (`<= 108` UTF-8 bytes).
#[must_use]
pub fn is_safe_rpc_socket_path(path: &str) -> bool {
    if path.len() > MAX_RPC_SOCKET_BYTES {
        return false;
    }
    if !is_safe_abs_path(path) {
        return false;
    }
    path.starts_with("/run/elysian-subhost/") || path.starts_with("/agents/elysian/vms/")
}

/// Validates a PCI `vendor:device` string and unconditionally denies M28.6
/// host storage controller IDs (`144d:a80a`, `144d:a80c`).
#[must_use]
pub fn is_allowed_pci_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 9 || bytes[4] != b':' {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if i == 4 {
            continue;
        }
        if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    !DENIED_PCI_IDS.iter().any(|d| raw.eq_ignore_ascii_case(d))
}

fn json_escape(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn write_opt_json_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push('"');
            json_escape(out, s);
            out.push('"');
        }
        None => out.push_str("null"),
    }
}

/// Renders a deterministic JSON manifest for a validated [`VmmConfig`].
pub fn render_manifest(cfg: &VmmConfig) -> Result<String, VmmConfigError> {
    cfg.validate()?;
    let mut out = String::with_capacity(512);
    out.push_str("{\"schema\":\"elysian-vmm/v1\",\"backend\":\"");
    out.push_str(cfg.backend.as_str());
    out.push_str("\",\"memory_mib\":");
    let _ = write!(out, "{}", cfg.memory_mib);
    out.push_str(",\"vcpus\":");
    let _ = write!(out, "{}", cfg.vcpus);
    out.push_str(",\"vsock_cid\":");
    let _ = write!(out, "{}", cfg.vsock_cid);
    out.push_str(",\"ssh_port\":");
    match cfg.ssh_port {
        Some(port) => {
            let _ = write!(out, "{port}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"disk_sectors\":");
    let _ = write!(out, "{}", cfg.disk_sectors);
    out.push_str(",\"devices\":[\"nvme\",\"faultblk\",\"pflash\",\"serial\",\"swtpm\",\"seedfat\",\"usernet\",\"vhost-vsock\",\"isa-debug-exit\"]");
    out.push_str(",\"rpc_socket_path\":\"");
    json_escape(&mut out, &cfg.rpc_socket_path);
    out.push_str("\",\"auth_token_configured\":");
    out.push_str(if cfg.auth_token_file.is_some() {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"disk_path\":");
    write_opt_json_str(&mut out, cfg.disk_path.as_deref());
    out.push_str(",\"pflash_code_path\":");
    write_opt_json_str(&mut out, cfg.pflash_code_path.as_deref());
    out.push_str(",\"pflash_vars_path\":");
    write_opt_json_str(&mut out, cfg.pflash_vars_path.as_deref());
    out.push_str(",\"serial_log_path\":");
    write_opt_json_str(&mut out, cfg.serial_log_path.as_deref());
    out.push_str(",\"swtpm_socket_path\":");
    write_opt_json_str(&mut out, cfg.swtpm_socket_path.as_deref());
    out.push_str(",\"vhost_vsock_enabled\":");
    out.push_str(if cfg.vhost_vsock_enabled {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"debug_exit_port\":");
    let _ = write!(out, "{}", cfg.debug_exit_port);
    out.push_str(",\"pci_ids\":[");
    for (idx, pci) in cfg.pci_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&pci.to_ascii_lowercase());
        out.push('"');
    }
    out.push_str("]}");
    Ok(out)
}
