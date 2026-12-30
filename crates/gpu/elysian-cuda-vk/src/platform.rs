//! Cross-platform dynamic Vulkan loader abstraction.
//!
//! Encapsulates OS-specific dynamic library loading (`dlopen`/`dlsym`/`dlclose`
//! on Linux, FreeBSD, Android, and macOS; `LoadLibraryA`/`GetProcAddress`/
//! `FreeLibrary` on Windows) and portability extension policy for MoltenVK on
//! macOS without pulling in external crates.

use core::ffi::{CStr, c_char, c_void};
use std::ffi::CString;

/// Supported target OS families for dynamic Vulkan loader selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetOs {
    Linux,
    FreeBsd,
    Android,
    MacOs,
    Windows,
    OtherUnix,
}

impl TargetOs {
    /// Returns the compile-time target OS family.
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "freebsd") {
            Self::FreeBsd
        } else if cfg!(target_os = "android") {
            Self::Android
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::OtherUnix
        }
    }
}

/// `VK_KHR_portability_enumeration` instance extension name.
pub const VK_KHR_PORTABILITY_ENUMERATION_EXT: &CStr = c"VK_KHR_portability_enumeration";
/// `VK_KHR_portability_subset` device extension name (required on MoltenVK).
pub const VK_KHR_PORTABILITY_SUBSET_EXT: &CStr = c"VK_KHR_portability_subset";
/// `VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR` instance creation flag.
pub const VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR: u32 = 0x0000_0001;

/// Returns ordered dynamic Vulkan loader candidate names for `os`.
pub const fn vulkan_library_candidates(os: TargetOs) -> &'static [&'static str] {
    match os {
        TargetOs::Linux | TargetOs::Android => &[
            "libvulkan.so.1",
            "libvulkan.so",
            "/run/opengl-driver/lib/libvulkan.so.1",
        ],
        TargetOs::FreeBsd => &[
            "libvulkan.so.1",
            "libvulkan.so",
            "/usr/local/lib/libvulkan.so.1",
        ],
        TargetOs::MacOs => &[
            "libvulkan.1.dylib",
            "libMoltenVK.dylib",
            "/opt/homebrew/lib/libvulkan.1.dylib",
            "/usr/local/lib/libvulkan.1.dylib",
        ],
        TargetOs::Windows => &["vulkan-1.dll"],
        TargetOs::OtherUnix => &["libvulkan.so.1", "libvulkan.so"],
    }
}

/// Returns POSIX `dlopen` flags (`RTLD_NOW | RTLD_LOCAL`) for `os`.
///
/// On Darwin (macOS), `RTLD_LOCAL` is `0x4` rather than `0x0`.
pub const fn dlopen_flags_for_os(os: TargetOs) -> i32 {
    match os {
        TargetOs::MacOs => 0x2 | 0x4, // RTLD_NOW | RTLD_LOCAL on Darwin
        TargetOs::Linux | TargetOs::FreeBsd | TargetOs::Android | TargetOs::OtherUnix => {
            0x2 // RTLD_NOW | RTLD_LOCAL (0) on ELF/POSIX targets
        }
        TargetOs::Windows => 0,
    }
}

/// Returns whether `os` requires `VK_KHR_portability_enumeration` /
/// `VK_KHR_portability_subset` negotiation (MoltenVK on macOS).
pub const fn requires_portability_extensions(os: TargetOs) -> bool {
    matches!(os, TargetOs::MacOs)
}

#[cfg(unix)]
unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> i32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryA(lp_lib_file_name: *const c_char) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
}

/// Owned handle to a dynamically loaded Vulkan loader / ICD library.
pub struct VulkanLibrary {
    handle: *mut c_void,
    loaded_name: &'static str,
}

// SAFETY: The underlying OS loader handle is only accessed under the runtime
// Mutex and freed once in `Drop`.
unsafe impl Send for VulkanLibrary {}

impl VulkanLibrary {
    /// Attempts to load the Vulkan loader using platform candidate names.
    pub fn load() -> Result<Self, String> {
        let os = TargetOs::current();
        let candidates = vulkan_library_candidates(os);
        for &candidate in candidates {
            let cname = CString::new(candidate).map_err(|_| "invalid library name")?;
            let handle = Self::open_raw(&cname, os);
            if !handle.is_null() {
                return Ok(Self {
                    handle,
                    loaded_name: candidate,
                });
            }
        }
        Err(format!(
            "Vulkan loader not found (tried: {})",
            candidates.join(", ")
        ))
    }

    #[cfg(unix)]
    fn open_raw(cname: &CStr, os: TargetOs) -> *mut c_void {
        let flags = dlopen_flags_for_os(os);
        // SAFETY: `cname` is a valid NUL-terminated ASCII path/soname.
        unsafe { dlopen(cname.as_ptr(), flags) }
    }

    #[cfg(windows)]
    fn open_raw(cname: &CStr, _os: TargetOs) -> *mut c_void {
        // SAFETY: `cname` is a valid NUL-terminated ASCII DLL name.
        unsafe { LoadLibraryA(cname.as_ptr()) }
    }

    /// Returns the candidate name that successfully loaded.
    pub const fn loaded_name(&self) -> &'static str {
        self.loaded_name
    }

    /// Looks up a raw symbol pointer inside the loaded Vulkan library.
    pub fn get_symbol(&self, symbol: &CStr) -> Option<*mut c_void> {
        #[cfg(unix)]
        let ptr = {
            // SAFETY: `self.handle` is a valid live dlopen handle and `symbol` is NUL-terminated.
            unsafe { dlsym(self.handle, symbol.as_ptr()) }
        };
        #[cfg(windows)]
        let ptr = {
            // SAFETY: `self.handle` is a valid live HMODULE and `symbol` is NUL-terminated.
            unsafe { GetProcAddress(self.handle, symbol.as_ptr()) }
        };
        if ptr.is_null() { None } else { Some(ptr) }
    }
}

impl Drop for VulkanLibrary {
    fn drop(&mut self) {
        if self.handle.is_null() {
            return;
        }
        #[cfg(unix)]
        // SAFETY: `self.handle` was returned by `dlopen` and is closed exactly once here.
        unsafe {
            dlclose(self.handle);
        }
        #[cfg(windows)]
        // SAFETY: `self.handle` was returned by `LoadLibraryA` and is freed exactly once here.
        unsafe {
            FreeLibrary(self.handle);
        }
        self.handle = core::ptr::null_mut();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_candidates_and_flags() {
        let c = vulkan_library_candidates(TargetOs::Linux);
        assert!(c.contains(&"libvulkan.so.1"));
        assert!(c.contains(&"libvulkan.so"));
        assert!(c.contains(&"/run/opengl-driver/lib/libvulkan.so.1"));
        assert_eq!(dlopen_flags_for_os(TargetOs::Linux), 2);
        assert!(!requires_portability_extensions(TargetOs::Linux));
    }

    #[test]
    fn freebsd_and_android_candidates() {
        let fbsd = vulkan_library_candidates(TargetOs::FreeBsd);
        assert!(fbsd.contains(&"libvulkan.so.1"));
        assert!(fbsd.contains(&"/usr/local/lib/libvulkan.so.1"));
        assert_eq!(dlopen_flags_for_os(TargetOs::FreeBsd), 2);
        assert!(!requires_portability_extensions(TargetOs::FreeBsd));

        let droid = vulkan_library_candidates(TargetOs::Android);
        assert!(droid.contains(&"libvulkan.so.1"));
        assert_eq!(dlopen_flags_for_os(TargetOs::Android), 2);
        assert!(!requires_portability_extensions(TargetOs::Android));
    }

    #[test]
    fn macos_moltenvk_candidates_flags_and_portability() {
        let mac = vulkan_library_candidates(TargetOs::MacOs);
        assert!(mac.contains(&"libvulkan.1.dylib"));
        assert!(mac.contains(&"libMoltenVK.dylib"));
        assert_eq!(dlopen_flags_for_os(TargetOs::MacOs), 0x2 | 0x4);
        assert!(requires_portability_extensions(TargetOs::MacOs));
        assert_eq!(
            VK_KHR_PORTABILITY_ENUMERATION_EXT.to_str().unwrap(),
            "VK_KHR_portability_enumeration"
        );
        assert_eq!(
            VK_KHR_PORTABILITY_SUBSET_EXT.to_str().unwrap(),
            "VK_KHR_portability_subset"
        );
        assert_eq!(VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR, 1);
    }

    #[test]
    fn windows_candidates_and_portability() {
        let win = vulkan_library_candidates(TargetOs::Windows);
        assert_eq!(win, &["vulkan-1.dll"]);
        assert!(!requires_portability_extensions(TargetOs::Windows));
    }
}
