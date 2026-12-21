//! `virtiofsd` and `nvidia-sandbox-device-plugin` CDI wiring (`Apache-2.0` pattern).
//!
//! Validates sandboxed virtio-fs daemon parameters (blocking host-root and
//! sensitive system directory exports) and CDI GPU/DRM/DMA-BUF injection plans
//! with strict device-path allowlists and PCIe ACS / IOMMU quarantine gates.
//!
//! Attribution: design modeled on Edera's `virtiofsd` integration and
//! `nvidia-sandbox-device-plugin` (Apache-2.0).

use crate::json;
use crate::oci::{validate_oci_abs_path, validate_pcie_bdf};

/// Maximum CDI devices attached to a single sandboxed container.
pub const MAX_CDI_DEVICES: usize = 16;

/// Sensitive host paths forbidden as `virtiofsd` shared directories.
const FORBIDDEN_SHARED_ROOTS: &[&str] = &["/", "/etc", "/proc", "/sys", "/dev", "/boot", "/root"];

/// `virtiofsd` isolation sandbox mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtiofsdSandbox {
    Namespace,
    Chroot,
}

impl VirtiofsdSandbox {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::Chroot => "chroot",
        }
    }
}

/// `virtiofsd` cache policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtiofsdCachePolicy {
    Auto,
    Always,
    Never,
}

impl VirtiofsdCachePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

/// Validated `virtiofsd` daemon configuration for rootless microVM containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtiofsdConfig {
    pub shared_dir: String,
    pub socket_path: String,
    pub sandbox: VirtiofsdSandbox,
    pub cache: VirtiofsdCachePolicy,
    pub xattr: bool,
    pub rlimit_nofile: u32,
    pub thread_pool_size: u16,
}

impl VirtiofsdConfig {
    pub fn validate(&self) -> Result<(), String> {
        validate_oci_abs_path(&self.shared_dir)?;
        validate_oci_abs_path(&self.socket_path)?;
        let trimmed = self.shared_dir.trim_end_matches('/');
        let norm = if trimmed.is_empty() { "/" } else { trimmed };
        for &bad in FORBIDDEN_SHARED_ROOTS {
            let matches_bad = if bad == "/" {
                norm == "/"
            } else {
                norm == bad || norm.starts_with(&format!("{bad}/"))
            };
            if matches_bad {
                return Err(format!(
                    "virtiofsd refuses to export sensitive host directory `{norm}`"
                ));
            }
        }
        if !(64..=1_048_576).contains(&self.rlimit_nofile) {
            return Err(format!(
                "virtiofsd rlimit_nofile {} out of range (64..=1048576)",
                self.rlimit_nofile
            ));
        }
        if !(1..=64).contains(&self.thread_pool_size) {
            return Err(format!(
                "virtiofsd thread_pool_size {} out of range (1..=64)",
                self.thread_pool_size
            ));
        }
        Ok(())
    }

    /// Build a clean, argv-only `virtiofsd` invocation.
    pub fn build_argv(&self, exe: &str) -> Result<Vec<String>, String> {
        validate_oci_abs_path(exe)?;
        self.validate()?;
        let mut argv = vec![
            exe.to_string(),
            format!("--socket-path={}", self.socket_path),
            format!("--shared-dir={}", self.shared_dir),
            format!("--sandbox={}", self.sandbox.as_str()),
            format!("--cache={}", self.cache.as_str()),
            format!("--rlimit-nofile={}", self.rlimit_nofile),
            format!("--thread-pool-size={}", self.thread_pool_size),
        ];
        if self.xattr {
            argv.push("--xattr".into());
        }
        Ok(argv)
    }
}

/// Allowlisted CDI device classes for sandboxed GPU/DMA-BUF access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdiDeviceKind {
    NvidiaGpu,
    DrmRenderNode,
    DmaBufHeap,
}

/// Strict allowlist for host device node paths exposed via CDI.
pub fn is_allowed_cdi_host_path(path: &str) -> bool {
    if matches!(
        path,
        "/dev/nvidiactl" | "/dev/nvidia-uvm" | "/dev/nvidia-uvm-tools" | "/dev/nvidia-modeset"
    ) {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/dev/nvidia") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = path.strip_prefix("/dev/dri/renderD") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = path.strip_prefix("/dev/dma_heap/") {
        return !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    }
    false
}

/// Pure quarantine gate shared with Kani proofs.
pub const fn check_cdi_p2p_quarantine(
    require_p2p: bool,
    acs_enabled: bool,
    iommu_strict: bool,
) -> Result<(), &'static str> {
    if require_p2p && !acs_enabled {
        return Err("CDI P2P injection blocked: PCIe ACS isolation disabled");
    }
    if require_p2p && !iommu_strict {
        return Err("CDI P2P injection blocked: strict IOMMU translation disabled");
    }
    Ok(())
}

/// Single CDI device node binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdiDeviceEntry {
    pub kind: CdiDeviceKind,
    pub host_path: String,
    pub container_path: String,
    pub read_only: bool,
}

impl CdiDeviceEntry {
    pub fn validate(&self) -> Result<(), String> {
        if !is_allowed_cdi_host_path(&self.host_path) {
            return Err(format!(
                "CDI host device path `{}` is outside the strict allowlist",
                self.host_path
            ));
        }
        validate_oci_abs_path(&self.container_path)?;
        if !self.container_path.starts_with("/dev/") {
            return Err(format!(
                "CDI container path `{}` must live under /dev/",
                self.container_path
            ));
        }
        Ok(())
    }

    pub fn to_json(&self) -> json::Value {
        json::Value::obj([
            ("path", json::Value::str(&self.container_path)),
            ("hostPath", json::Value::str(&self.host_path)),
            (
                "permissions",
                json::Value::str(if self.read_only { "r" } else { "rw" }),
            ),
        ])
    }
}

/// Container-scoped CDI v0.7 specification emitted for `nvidia-sandbox-device-plugin` wiring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdiContainerInjection {
    pub qualified_name: String,
    pub bdf: String,
    pub vram_cap_mib: u64,
    pub require_p2p: bool,
    pub acs_enabled: bool,
    pub iommu_strict: bool,
    pub devices: Vec<CdiDeviceEntry>,
}

impl CdiContainerInjection {
    pub fn validate(&self) -> Result<(), String> {
        if !self.qualified_name.starts_with("nvidia.com/gpu=")
            && !self.qualified_name.starts_with("elysia.dev/gpu=")
        {
            return Err(format!(
                "invalid CDI qualified name `{}` (expected nvidia.com/gpu=... or elysia.dev/gpu=...)",
                self.qualified_name
            ));
        }
        validate_pcie_bdf(&self.bdf)?;
        if self.vram_cap_mib == 0 {
            return Err("CDI VRAM cap must be non-zero".into());
        }
        check_cdi_p2p_quarantine(self.require_p2p, self.acs_enabled, self.iommu_strict)
            .map_err(str::to_string)?;
        if self.devices.is_empty() || self.devices.len() > MAX_CDI_DEVICES {
            return Err(format!(
                "CDI device count {} out of range (1..={MAX_CDI_DEVICES})",
                self.devices.len()
            ));
        }
        for dev in &self.devices {
            dev.validate()?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<json::Value, String> {
        self.validate()?;
        Ok(json::Value::obj([
            ("cdiVersion", json::Value::str("0.7.0")),
            ("qualifiedName", json::Value::str(&self.qualified_name)),
            ("bdf", json::Value::str(&self.bdf)),
            ("vram_cap_mib", json::Value::Int(self.vram_cap_mib as i64)),
            ("require_p2p", json::Value::Bool(self.require_p2p)),
            ("acs_enabled", json::Value::Bool(self.acs_enabled)),
            ("iommu_strict", json::Value::Bool(self.iommu_strict)),
            (
                "deviceNodes",
                json::Value::Array(self.devices.iter().map(CdiDeviceEntry::to_json).collect()),
            ),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtiofsd_rejects_subdirectories_of_sensitive_host_roots() {
        for bad in ["/etc", "/etc/ssh", "/boot/EFI", "/proc/1", "/sys/fs", "/"] {
            let cfg = VirtiofsdConfig {
                shared_dir: bad.to_string(),
                socket_path: "/run/elysian/vfs.sock".to_string(),
                sandbox: VirtiofsdSandbox::Namespace,
                cache: VirtiofsdCachePolicy::Auto,
                xattr: false,
                rlimit_nofile: 1024,
                thread_pool_size: 2,
            };
            assert!(cfg.validate().is_err(), "expected rejection for {bad}");
        }
        let ok = VirtiofsdConfig {
            shared_dir: "/var/lib/elysian/shared".to_string(),
            socket_path: "/run/elysian/vfs.sock".to_string(),
            sandbox: VirtiofsdSandbox::Namespace,
            cache: VirtiofsdCachePolicy::Auto,
            xattr: false,
            rlimit_nofile: 1024,
            thread_pool_size: 2,
        };
        assert!(ok.validate().is_ok());
    }
}
