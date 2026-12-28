//! Links `pam_systemd.map` and sets `SONAME: pam_systemd.so` on Linux ELF builds.

fn main() {
    println!("cargo:rerun-if-changed=pam_systemd.map");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let script = format!("{manifest_dir}/pam_systemd.map");
        println!("cargo:rustc-cdylib-link-arg=-Wl,--version-script={script}");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,pam_systemd.so");
    }
}
