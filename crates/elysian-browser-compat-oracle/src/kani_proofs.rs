//! Zero-`kani::assume` formal verification proofs for
//! `elysian-browser-compat-oracle` (`DAB-262`, `DAB-257`).

use crate::ipc_gate::{MAX_GPU_IPC_BYTES, gpu_ipc_message_allowed};
use crate::macos_macho::{
    DarwinBrowserCapabilities, MAX_MACHO_NCMDS, MachoArch, arch_compatible,
    is_macos_browser_usable, macho_cmds_in_bounds,
};
use crate::windows_pe::{WineDxvkCapabilities, is_windows_browser_usable, section_range_in_bounds};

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
