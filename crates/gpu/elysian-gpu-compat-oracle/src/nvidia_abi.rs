// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `/dev/nvidia*`, `/dev/nvidia-uvm*`, and `/proc/driver/nvidia/*`
//! ABI probe suite.

/// Maximum character-device minor index for `/dev/nvidia<N>` GPU nodes.
pub const MAX_NVIDIA_GPU_MINORS: u32 = 127;
/// Minor number reserved for `/dev/nvidiactl`.
pub const MAX_NVIDIA_CTL_MINOR: u32 = 255;
/// Maximum minor index for `/dev/nvidia-uvm` and `/dev/nvidia-uvm-tools`.
pub const MAX_NVIDIA_UVM_MINORS: u32 = 1;
/// Maximum safe ioctl payload size in bytes (`1 MiB`).
pub const MAX_NVIDIA_IOCTL_SIZE: usize = 1024 * 1024;
/// Minimum supported open-gpu-kernel-modules major version for GSP-RM parity.
pub const MIN_NVIDIA_GSP_MAJOR: u16 = 550;

/// Probe class for NVIDIA userspace ABI endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvidiaProbeKind {
    GpuDevice,
    ControlDevice,
    UvmDevice,
    UvmToolsDevice,
    ProcVersion,
    ProcParams,
}

/// Validated descriptor of an NVIDIA ABI node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvidiaAbiNode {
    pub kind: NvidiaProbeKind,
    pub minor: u32,
}

/// Result of parsing/validating an NVIDIA ABI endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvidiaAbiProbe {
    pub node: NvidiaAbiNode,
    pub path_ok: bool,
    pub minor_ok: bool,
}

/// Validation failures returned by the NVIDIA ABI probe suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvidiaProbeError {
    InvalidPath,
    MinorOutOfRange,
    IoctlSizeZero,
    IoctlSizeTooLarge,
    InvalidVersionFormat,
    UnsupportedGspMajor,
}

const fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < b'0' || b > b'9' {
            return None;
        }
        let digit = (b - b'0') as u32;
        let Some(next) = val.checked_mul(10) else {
            return None;
        };
        let Some(next2) = next.checked_add(digit) else {
            return None;
        };
        val = next2;
        i += 1;
    }
    Some(val)
}

const fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn starts_with(hay: &[u8], prefix: &[u8]) -> bool {
    if hay.len() < prefix.len() {
        return false;
    }
    let mut i = 0usize;
    while i < prefix.len() {
        if hay[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates an NVIDIA device or procfs ABI path and enforces minor bounds.
pub const fn validate_nvidia_node(path: &[u8]) -> Result<NvidiaAbiProbe, NvidiaProbeError> {
    if eq_bytes(path, b"/dev/nvidiactl") {
        return Ok(NvidiaAbiProbe {
            node: NvidiaAbiNode {
                kind: NvidiaProbeKind::ControlDevice,
                minor: MAX_NVIDIA_CTL_MINOR,
            },
            path_ok: true,
            minor_ok: true,
        });
    }
    if eq_bytes(path, b"/dev/nvidia-uvm") {
        return Ok(NvidiaAbiProbe {
            node: NvidiaAbiNode {
                kind: NvidiaProbeKind::UvmDevice,
                minor: 0,
            },
            path_ok: true,
            minor_ok: true,
        });
    }
    if eq_bytes(path, b"/dev/nvidia-uvm-tools") {
        return Ok(NvidiaAbiProbe {
            node: NvidiaAbiNode {
                kind: NvidiaProbeKind::UvmToolsDevice,
                minor: 1,
            },
            path_ok: true,
            minor_ok: true,
        });
    }
    if eq_bytes(path, b"/proc/driver/nvidia/version") {
        return Ok(NvidiaAbiProbe {
            node: NvidiaAbiNode {
                kind: NvidiaProbeKind::ProcVersion,
                minor: 0,
            },
            path_ok: true,
            minor_ok: true,
        });
    }
    if eq_bytes(path, b"/proc/driver/nvidia/params") {
        return Ok(NvidiaAbiProbe {
            node: NvidiaAbiNode {
                kind: NvidiaProbeKind::ProcParams,
                minor: 0,
            },
            path_ok: true,
            minor_ok: true,
        });
    }
    let prefix = b"/dev/nvidia";
    if starts_with(path, prefix) {
        let (_, tail) = path.split_at(prefix.len());
        let Some(minor) = parse_ascii_u32(tail) else {
            return Err(NvidiaProbeError::InvalidPath);
        };
        if minor > MAX_NVIDIA_GPU_MINORS {
            return Err(NvidiaProbeError::MinorOutOfRange);
        }
        return Ok(NvidiaAbiProbe {
            node: NvidiaAbiNode {
                kind: NvidiaProbeKind::GpuDevice,
                minor,
            },
            path_ok: true,
            minor_ok: true,
        });
    }
    Err(NvidiaProbeError::InvalidPath)
}

/// Enforces non-zero, bounded ioctl argument payload size.
pub const fn validate_nvidia_ioctl_size(size: usize) -> Result<usize, NvidiaProbeError> {
    if size == 0 {
        return Err(NvidiaProbeError::IoctlSizeZero);
    }
    if size > MAX_NVIDIA_IOCTL_SIZE {
        return Err(NvidiaProbeError::IoctlSizeTooLarge);
    }
    Ok(size)
}

/// Parses an `<major>.<minor>` numeric prefix from `/proc/driver/nvidia/version`
/// and checks the minimum GSP-RM major version floor.
pub const fn validate_nvidia_proc_version(
    major: u16,
    minor: u16,
) -> Result<(u16, u16), NvidiaProbeError> {
    if major == 0 {
        return Err(NvidiaProbeError::InvalidVersionFormat);
    }
    if major < MIN_NVIDIA_GSP_MAJOR {
        return Err(NvidiaProbeError::UnsupportedGspMajor);
    }
    Ok((major, minor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_nvidia_nodes_and_rejects_bad_paths() {
        let gpu0 = validate_nvidia_node(b"/dev/nvidia0").unwrap();
        assert_eq!(gpu0.node.kind, NvidiaProbeKind::GpuDevice);
        assert_eq!(gpu0.node.minor, 0);

        assert_eq!(
            validate_nvidia_node(b"/dev/nvidiactl").unwrap().node.minor,
            MAX_NVIDIA_CTL_MINOR
        );
        assert_eq!(
            validate_nvidia_node(b"/dev/nvidia-uvm").unwrap().node.kind,
            NvidiaProbeKind::UvmDevice
        );
        assert_eq!(
            validate_nvidia_node(b"/dev/nvidia-uvm-tools")
                .unwrap()
                .node
                .kind,
            NvidiaProbeKind::UvmToolsDevice
        );
        assert_eq!(
            validate_nvidia_node(b"/proc/driver/nvidia/version")
                .unwrap()
                .node
                .kind,
            NvidiaProbeKind::ProcVersion
        );
        assert_eq!(
            validate_nvidia_node(b"/proc/driver/nvidia/params")
                .unwrap()
                .node
                .kind,
            NvidiaProbeKind::ProcParams
        );

        assert_eq!(
            validate_nvidia_node(b"/dev/nvidia128"),
            Err(NvidiaProbeError::MinorOutOfRange)
        );
        assert_eq!(
            validate_nvidia_node(b"/dev/nvidia../evil"),
            Err(NvidiaProbeError::InvalidPath)
        );
        assert_eq!(
            validate_nvidia_node(b"/dev/null"),
            Err(NvidiaProbeError::InvalidPath)
        );
    }

    #[test]
    fn validates_ioctl_sizes_and_gsp_version_floor() {
        assert_eq!(
            validate_nvidia_ioctl_size(0),
            Err(NvidiaProbeError::IoctlSizeZero)
        );
        assert_eq!(validate_nvidia_ioctl_size(64), Ok(64));
        assert_eq!(
            validate_nvidia_ioctl_size(MAX_NVIDIA_IOCTL_SIZE + 1),
            Err(NvidiaProbeError::IoctlSizeTooLarge)
        );
        assert_eq!(
            validate_nvidia_proc_version(0, 0),
            Err(NvidiaProbeError::InvalidVersionFormat)
        );
        assert_eq!(
            validate_nvidia_proc_version(535, 183),
            Err(NvidiaProbeError::UnsupportedGspMajor)
        );
        assert_eq!(validate_nvidia_proc_version(570, 86), Ok((570, 86)));
    }
}
