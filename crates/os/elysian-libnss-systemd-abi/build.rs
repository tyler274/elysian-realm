//! Links `libnss_systemd.map` and sets `SONAME: libnss_systemd.so.2` on Linux ELF builds.

fn main() {
    println!("cargo:rerun-if-changed=libnss_systemd.map");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let script = format!("{manifest_dir}/libnss_systemd.map");
        println!("cargo:rustc-cdylib-link-arg=-Wl,--version-script={script}");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libnss_systemd.so.2");
    }
}
