# Parameterized rustc overlay: wire ElyMalloc as Rust's default `std::alloc`
# allocator without exporting C `malloc`/`free` symbols from `libstd`.
#
# Copy `elymalloc-core` into rustc's `library/` as an rlib dependency of `std`
# and point `library/std/src/alloc.rs::__default_lib_allocator` directly at
# `elymalloc_core::ElyMalloc` (no `DT_NEEDED`, no `compiler_builtins` or
# `rust_eh_personality` duplication).
#
# `--set=rust.jemalloc=false` prevents jemalloc-sys from also overriding malloc.
{ elymalloc }:
final: prev:
let
  inherit (prev) lib;
  # Apply only to native Linux rustc so cross/wasm targetPackages (such as
  # wasm32-wasip1) do not trigger recursive toolchain rebuilds.
  nativeLinux =
    (prev.stdenv.buildPlatform.system or "") == (prev.stdenv.hostPlatform.system or "")
    && (prev.stdenv.hostPlatform.system or "") == (prev.stdenv.targetPlatform.system or "")
    && (prev.stdenv.hostPlatform.isLinux or false);
in
if !nativeLinux then
  { }
else
  let
    elymallocCore = "${elymalloc}/rust/crates/elymalloc-core";
    patchRustcUnwrapped =
      drv:
      drv.overrideAttrs (old: {
        configureFlags = (old.configureFlags or [ ]) ++ [ "--set=rust.jemalloc=false" ];
        postPatch =
          (old.postPatch or "")
          + ''
            cp -a ${lib.escapeShellArg elymallocCore} library/elymalloc-core
            chmod -R u+w library/elymalloc-core
            rm -rf library/elymalloc-core/tests
            python3 - <<'PY'
            import re
            import textwrap
            from pathlib import Path

            cargo = Path("library/std/Cargo.toml")
            text = cargo.read_text()
            m_libc = re.search(r'libc\s*=\s*\{\s*version\s*=\s*"([^"]+)"', text)
            if not m_libc:
                raise SystemExit("std Cargo.toml: missing libc version")
            libc_ver = m_libc.group(1)

            Path("library/elymalloc-core/Cargo.toml").write_text(textwrap.dedent(f"""\
                [package]
                name = "elymalloc-core"
                version = "0.0.0"
                edition = "2021"
                license = "MIT"
                publish = false

                [features]
                debug-fill = []

                [lib]
                name = "elymalloc_core"
                test = false
                bench = false
                doctest = false

                [dependencies]
                core = {{ path = "../rustc-std-workspace-core", package = "rustc-std-workspace-core" }}

                [target.'cfg(unix)'.dependencies]
                libc = {{ version = "{libc_ver}", default-features = false, features = ["rustc-dep-of-std"] }}

                [lints.rust]
                unexpected_cfgs = {{ level = "warn", check-cfg = ['cfg(kani)'] }}
            """))

            extra = textwrap.dedent("""
                [target.'cfg(unix)'.dependencies.elymalloc-core]
                path = "../elymalloc-core"
            """)
            if "elymalloc-core" not in text:
                cargo.write_text(text + extra)

            lock_path = Path("library/Cargo.lock")
            if lock_path.exists():
                lock_text = lock_path.read_text()
                if 'name = "elymalloc-core"' not in lock_text:
                    std_pat = 'name = "std"\nversion = "0.0.0"\ndependencies = [\n'
                    if std_pat not in lock_text:
                        raise SystemExit("library/Cargo.lock: missing std package entry")
                    idx = lock_text.index(std_pat) + len(std_pat)
                    end = lock_text.index("]\n", idx)
                    deps = lock_text[idx:end].splitlines(keepends=True)
                    if ' "elymalloc-core",\n' not in deps:
                        deps.append(' "elymalloc-core",\n')
                        deps.sort()
                    lock_text = lock_text[:idx] + "".join(deps) + lock_text[end:]
                    pkg_block = textwrap.dedent("""\
                        [[package]]
                        name = "elymalloc-core"
                        version = "0.0.0"
                        dependencies = [
                         "libc",
                         "rustc-std-workspace-core",
                        ]
                    """)
                    insert_pos = len(lock_text)
                    for m_pkg in re.finditer(r'^\[\[package\]\]\nname = "([^"]+)"', lock_text, re.M):
                        if m_pkg.group(1) > "elymalloc-core":
                            insert_pos = m_pkg.start()
                            break
                    if insert_pos == len(lock_text):
                        lock_path.write_text(lock_text.rstrip() + "\n\n" + pkg_block)
                    else:
                        lock_path.write_text(lock_text[:insert_pos] + pkg_block + "\n" + lock_text[insert_pos:])

            alloc = Path("library/std/src/alloc.rs")
            a = alloc.read_text()
            marker = "pub mod __default_lib_allocator"
            idx = a.find(marker)
            if idx < 0:
                raise SystemExit("std alloc.rs: missing __default_lib_allocator")
            head, tail = a[:idx], a[idx:]
            old_use = "    use super::{GlobalAlloc, Layout, System};"
            new_imp_line = "    use crate::sys::alloc as imp;"
            if old_use in tail:
                new_use = textwrap.indent(textwrap.dedent("""\
                    use super::{GlobalAlloc, Layout, System};
                    #[cfg(unix)]
                    use elymalloc_core::ElyMalloc as DefaultAlloc;
                    #[cfg(not(unix))]
                    use super::System as DefaultAlloc;"""), "    ")
                tail = tail.replace(old_use, new_use, 1)
                tail = tail.replace("System.alloc(", "DefaultAlloc.alloc(")
                tail = tail.replace("System.dealloc(", "DefaultAlloc.dealloc(")
                tail = tail.replace("System.realloc(", "DefaultAlloc.realloc(")
                tail = tail.replace("System.alloc_zeroed(", "DefaultAlloc.alloc_zeroed(")
            elif new_imp_line in tail:
                new_imp = textwrap.indent(textwrap.dedent("""\
                    #[cfg(unix)]
                    mod imp {
                        use super::Layout;
                        use core::alloc::GlobalAlloc;
                        use elymalloc_core::ElyMalloc;

                        #[inline]
                        pub unsafe fn alloc(layout: Layout) -> *mut u8 {
                            unsafe { ElyMalloc.alloc(layout) }
                        }
                        #[inline]
                        pub unsafe fn dealloc(ptr: *mut u8, layout: Layout) {
                            unsafe { ElyMalloc.dealloc(ptr, layout) }
                        }
                        #[inline]
                        pub unsafe fn realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
                            unsafe { ElyMalloc.realloc(ptr, layout, new_size) }
                        }
                        #[inline]
                        pub unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
                            unsafe { ElyMalloc.alloc_zeroed(layout) }
                        }
                    }
                    #[cfg(not(unix))]
                    use crate::sys::alloc as imp;"""), "    ")
                tail = tail.replace(new_imp_line, new_imp, 1)
            else:
                raise SystemExit("std alloc.rs: missing __default_lib_allocator use/imp")
            alloc.write_text(head + tail)
            PY
          '';
      });

    # Patch `rustc-unwrapped` inside `packages.stable` so `rustc`, `clippy`,
    # `rustfmt`, `cargo`, and `rustPlatform` share one ABI-consistent toolchain.
    patchRust =
      rustSet:
      rustSet
      // {
        packages = rustSet.packages // {
          stable = rustSet.packages.stable.overrideScope (
            _rfinal: rprev: {
              rustc-unwrapped = patchRustcUnwrapped rprev.rustc-unwrapped;
            }
          );
        };
      };
  in
  lib.optionalAttrs (prev ? rust_1_99) {
    rust_1_99 = patchRust prev.rust_1_99;
  }
  // lib.optionalAttrs (prev ? rust_1_100) {
    rust_1_100 = patchRust prev.rust_1_100;
  }
  // lib.optionalAttrs (!(prev ? rust_1_99) && !(prev ? rust_1_100)) {
    rust = patchRust prev.rust;
    rustPackages = final.rust.packages.stable;
  }
