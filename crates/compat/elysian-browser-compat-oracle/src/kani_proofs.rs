//! Zero-`kani::assume` formal verification proofs for
//! `elysian-browser-compat-oracle` (`DAB-262`, `DAB-257`).

use crate::firefox_golden::{
    DogfoodProvenance, GOLDEN_PORTAL_REQUIRED_MASK, MAX_PASS_RATE_BPS, PortalCoverage,
    WasmJitCheck, pass_rate_bps,
};
use crate::ipc_gate::{MAX_GPU_IPC_BYTES, gpu_ipc_message_allowed};
use crate::macos_macho::{
    DarwinBrowserCapabilities, MAX_MACHO_NCMDS, MachoArch, arch_compatible,
    is_macos_browser_usable, macho_cmds_in_bounds,
};
use crate::sandbox_jit::{
    BrowserFamily, ProcessRole, SandboxError, SandboxJitPolicy, validate_sandbox_jit_policy,
};
use crate::wayland_cdp::{
    CdpSessionPolicy, DmabufFrameDescriptor, MMIO_POISON_64, WaylandCdpError, validate_cdp_session,
    validate_dmabuf_frame,
};
use crate::windows_pe::{WineDxvkCapabilities, is_windows_browser_usable, section_range_in_bounds};
use crate::zswap_pressure::{MAX_ZSWAP_RATIO_BPS, used_ratio_bps};

#[kani::proof]
fn proof_pe_section_range_no_overflow() {
    let offset: u64 = kani::any();
    let size: u64 = kani::any();
    let file_len: u64 = kani::any();
    let ok = section_range_in_bounds(offset, size, file_len);
    if ok {
        let end = offset.checked_add(size).expect("checked_add must succeed");
        assert!(end <= file_len);
    } else {
        assert!(offset.checked_add(size).is_none_or(|end| end > file_len));
    }
}

#[kani::proof]
fn proof_macho_load_cmds_bounded_no_overflow() {
    let ncmds: u32 = kani::any();
    let sizeofcmds: u32 = kani::any();
    let file_len: u64 = kani::any();
    let ok = macho_cmds_in_bounds(ncmds, sizeofcmds, file_len);
    if ok {
        assert!(ncmds > 0 && ncmds <= MAX_MACHO_NCMDS);
        assert!(32u64 + (sizeofcmds as u64) <= file_len);
    }
}

#[kani::proof]
fn proof_windows_and_macos_usability_fail_closed() {
    let win = WineDxvkCapabilities {
        wine_loader_ok: kani::any(),
        ntsync_ok: kani::any(),
        sud_ok: kani::any(),
        dxvk_ok: kani::any(),
        gpu_sandbox_ok: kani::any(),
    };
    if is_windows_browser_usable(win) {
        assert!(
            win.wine_loader_ok && win.ntsync_ok && win.sud_ok && win.dxvk_ok && win.gpu_sandbox_ok
        );
    }
    let mac = DarwinBrowserCapabilities {
        darwin_mach_ipc_ok: kani::any(),
        metal_vulkan_ok: kani::any(),
        arch_or_translation_ok: kani::any(),
        gpu_sandbox_ok: kani::any(),
    };
    if is_macos_browser_usable(mac) {
        assert!(
            mac.darwin_mach_ipc_ok
                && mac.metal_vulkan_ok
                && mac.arch_or_translation_ok
                && mac.gpu_sandbox_ok
        );
    }
}

#[kani::proof]
fn proof_cross_arch_requires_translation() {
    let host = if kani::any() {
        MachoArch::X86_64
    } else {
        MachoArch::Arm64
    };
    let target = if kani::any() {
        MachoArch::X86_64
    } else {
        MachoArch::Arm64
    };
    let has_xlate: bool = kani::any();
    let ok = arch_compatible(host, target, has_xlate);
    if host != target {
        assert_eq!(ok, has_xlate);
    } else {
        assert!(ok);
    }
}

#[kani::proof]
fn proof_gpu_ipc_message_gate_fail_closed() {
    let payload: u64 = kani::any();
    let sandbox: bool = kani::any();
    let revoked: bool = kani::any();
    let ok = gpu_ipc_message_allowed(payload, sandbox, revoked);
    if ok {
        assert!(sandbox);
        assert!(!revoked);
        assert!(payload > 0 && payload <= MAX_GPU_IPC_BYTES);
    } else {
        assert!(!sandbox || revoked || payload == 0 || payload > MAX_GPU_IPC_BYTES);
    }
}

#[kani::proof]
fn kani_sandbox_jit_wx_and_electron_fail_closed() {
    let family = match kani::any::<u8>() % 3 {
        0 => BrowserFamily::Chromium,
        1 => BrowserFamily::Firefox,
        _ => BrowserFamily::Electron,
    };
    let role = match kani::any::<u8>() % 5 {
        0 => ProcessRole::BrowserMain,
        1 => ProcessRole::Renderer,
        2 => ProcessRole::Gpu,
        3 => ProcessRole::Network,
        _ => ProcessRole::Utility,
    };
    let policy = SandboxJitPolicy {
        family,
        role,
        seccomp_enforced: kani::any(),
        capsicum_enforced: kani::any(),
        landlock_enforced: kani::any(),
        userns_isolated: kani::any(),
        strict_wx_jit: kani::any(),
        jit_rw_active: kani::any(),
        jit_rx_active: kani::any(),
        node_integration_enabled: kani::any(),
        context_isolation_enabled: kani::any(),
        sandbox_flag_enabled: kani::any(),
    };
    let res = validate_sandbox_jit_policy(policy);
    if !policy.strict_wx_jit || (policy.jit_rw_active && policy.jit_rx_active) {
        assert_eq!(res, Err(SandboxError::JitWxViolation));
    } else if res.is_ok() {
        if !matches!(policy.role, ProcessRole::BrowserMain) {
            assert!(
                policy.seccomp_enforced
                    && policy.capsicum_enforced
                    && policy.landlock_enforced
                    && policy.userns_isolated
            );
        }
        if matches!(policy.family, BrowserFamily::Electron)
            && matches!(policy.role, ProcessRole::Renderer)
        {
            assert!(!policy.node_integration_enabled);
            assert!(policy.context_isolation_enabled);
            assert!(policy.sandbox_flag_enabled);
        }
    }
}

#[kani::proof]
fn kani_dmabuf_poison_and_cdp_isolation_fail_closed() {
    let desc = DmabufFrameDescriptor {
        width: kani::any(),
        height: kani::any(),
        bytes_per_pixel: kani::any(),
        stride_bytes: kani::any(),
        total_bytes: kani::any(),
        fence_handle: kani::any(),
        target_fps: kani::any(),
        frame_delta_us: kani::any(),
    };
    let d_res = validate_dmabuf_frame(desc);
    if desc.fence_handle == 0 || desc.fence_handle == MMIO_POISON_64 {
        assert_eq!(d_res, Err(WaylandCdpError::FencePoison));
    }
    let cdp = CdpSessionPolicy {
        loopback_only: kani::any(),
        auth_token_present: kani::any(),
        wildcard_origin_allowed: kani::any(),
        hitl_input_granted: kani::any(),
        input_injection_requested: kani::any(),
        frame_origin_verified: kani::any(),
    };
    let c_res = validate_cdp_session(cdp);
    if c_res.is_ok() {
        assert!(cdp.loopback_only && cdp.auth_token_present && !cdp.wildcard_origin_allowed);
        if cdp.input_injection_requested {
            assert!(cdp.hitl_input_granted && cdp.frame_origin_verified);
        }
    }
}

#[kani::proof]
fn kani_zswap_used_ratio_bounded_no_overflow() {
    let used: u64 = kani::any();
    let total: u64 = kani::any();
    let bps = used_ratio_bps(used, total);
    assert!(bps <= MAX_ZSWAP_RATIO_BPS);
}

#[kani::proof]
fn kani_firefox_golden_pass_rate_bounded_no_overflow() {
    let passed: u64 = kani::any();
    let total: u64 = kani::any();
    let bps = pass_rate_bps(passed, total);
    assert!(bps <= MAX_PASS_RATE_BPS);
    if total == 0 {
        assert_eq!(bps, 0);
    }
}

#[kani::proof]
fn kani_firefox_golden_provenance_fail_closed() {
    let prov = DogfoodProvenance {
        elyld_linked: kani::any(),
        gnu_ld_fallback: kani::any(),
        elymalloc_mapped: kani::any(),
        elymalloc_probe_ok: kani::any(),
    };
    if prov.is_pass() {
        assert!(prov.elyld_linked);
        assert!(!prov.gnu_ld_fallback);
        assert!(prov.elymalloc_mapped);
        assert!(prov.elymalloc_probe_ok);
    }
}

#[kani::proof]
fn kani_firefox_golden_wx_and_portals_fail_closed() {
    let jit = WasmJitCheck {
        strict_wx_enforced: kani::any(),
        jit_rw_active: kani::any(),
        jit_rx_active: kani::any(),
        shared_array_buffer_ok: kani::any(),
        simd128_ok: kani::any(),
    };
    if jit.is_pass() {
        assert!(jit.strict_wx_enforced);
        assert!(!(jit.jit_rw_active && jit.jit_rx_active));
        assert!(jit.shared_array_buffer_ok && jit.simd128_ok);
    }
    let portals = PortalCoverage::from_bits(kani::any());
    assert_eq!(
        portals.is_complete(),
        (portals.bits() & GOLDEN_PORTAL_REQUIRED_MASK) == GOLDEN_PORTAL_REQUIRED_MASK
    );
}
