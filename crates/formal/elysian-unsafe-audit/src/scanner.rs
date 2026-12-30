//! Production `unsafe` scanner, category classifier, and `// SAFETY:` verifier.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::lexer::{Token, TokenKind, cfg_test_mask, has_forbid_unsafe_code, tokenize_rust};

/// Directories skipped unconditionally during repository traversal.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "3rd_party",
    "external_test_suites",
    "formal",
    "fakes",
    "fakes-debug",
    "contrib",
    "doc",
    "docs",
    "test",
    "tests",
    "benches",
    "examples",
];

/// Security/systems domain categories for each audited `unsafe` item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnsafeCategory {
    /// Inline assembly (`asm!`, `global_asm!`, `naked_asm!`).
    InlineAsm,
    /// Volatile MMIO, port I/O, or MSR/register accesses.
    MmioRegister,
    /// DMA buffers, physical addresses, page tables, or IOMMU operations.
    DmaPhysFrame,
    /// FFI/ABI boundaries, `extern` blocks/fns, syscalls, C strings, or UEFI/GPU ABIs.
    FfiAbi,
    /// Raw allocators (`GlobalAlloc`, `Layout`, arena/slab/freelist).
    RawAllocator,
    /// Manual `unsafe impl Send` or `unsafe impl Sync`.
    SendSync,
    /// Pointer/slice casts, `transmute`, `assume_init`, unchecked indexing, or raw offsets.
    PtrSliceCast,
    /// Uncategorized `unsafe` construct.
    Other,
}

impl UnsafeCategory {
    /// Returns the canonical snake_case key used in JSON reports and ratchets.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InlineAsm => "inline_asm",
            Self::MmioRegister => "mmio_register",
            Self::DmaPhysFrame => "dma_phys_frame",
            Self::FfiAbi => "ffi_abi",
            Self::RawAllocator => "raw_allocator",
            Self::SendSync => "send_sync",
            Self::PtrSliceCast => "ptr_slice_cast",
            Self::Other => "other",
        }
    }
}

/// Aggregated unsafe-code metrics for a single Rust crate directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrateStats {
    /// True if `src/lib.rs` (when present) has `#![forbid(unsafe_code)]`.
    pub lib_forbid: bool,
    /// True if `src/main.rs` (when present) has `#![forbid(unsafe_code)]`.
    pub main_forbid: bool,
    /// True if at least one crate root was found and every present root (`lib.rs`, `main.rs`)
    /// carries `#![forbid(unsafe_code)]`.
    pub all_targets_forbid: bool,
    /// Number of production `.rs` files scanned in this crate.
    pub files: u64,
    /// Approximate non-test production source lines.
    pub prod_loc: u64,
    /// Count of `unsafe { ... }` blocks.
    pub unsafe_blocks: u64,
    /// Count of `unsafe fn` definitions/declarations (excludes function-pointer types).
    pub unsafe_fns: u64,
    /// Count of `unsafe impl` blocks.
    pub unsafe_impls: u64,
    /// Count of `unsafe trait` definitions.
    pub unsafe_traits: u64,
    /// Count of `unsafe extern` blocks.
    pub unsafe_externs: u64,
    /// Count of distinct production lines covered by `unsafe` blocks/fns/impls/traits/externs.
    pub unsafe_lines: u64,
    /// Count of audited `unsafe` sites lacking a preceding `// SAFETY:` or `# Safety` note.
    pub missing_safety: u64,
    /// Per-category hit counts across audited `unsafe` sites.
    pub categories: BTreeMap<String, u64>,
}

impl CrateStats {
    /// Returns the total count of `unsafe` items (blocks, fns, impls, traits, externs).
    pub fn total_items(&self) -> u64 {
        self.unsafe_blocks
            .saturating_add(self.unsafe_fns)
            .saturating_add(self.unsafe_impls)
            .saturating_add(self.unsafe_traits)
            .saturating_add(self.unsafe_externs)
    }

    fn merge(&mut self, other: &Self) {
        self.files = self.files.saturating_add(other.files);
        self.prod_loc = self.prod_loc.saturating_add(other.prod_loc);
        self.unsafe_blocks = self.unsafe_blocks.saturating_add(other.unsafe_blocks);
        self.unsafe_fns = self.unsafe_fns.saturating_add(other.unsafe_fns);
        self.unsafe_impls = self.unsafe_impls.saturating_add(other.unsafe_impls);
        self.unsafe_traits = self.unsafe_traits.saturating_add(other.unsafe_traits);
        self.unsafe_externs = self.unsafe_externs.saturating_add(other.unsafe_externs);
        self.unsafe_lines = self.unsafe_lines.saturating_add(other.unsafe_lines);
        self.missing_safety = self.missing_safety.saturating_add(other.missing_safety);
        for (k, v) in &other.categories {
            *self.categories.entry(k.clone()).or_insert(0) += *v;
        }
    }
}

/// Complete scan report for a single repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoReport {
    /// Repository display name.
    pub repo: String,
    /// Number of crates with all present targets forbidding `unsafe_code`.
    pub forbid_crates: u64,
    /// Aggregated totals across all crates in the repository.
    pub totals: CrateStats,
    /// Per-crate metrics keyed by repo-relative crate path (`"."` for root crate).
    pub crates: BTreeMap<String, CrateStats>,
}

/// Checks whether the contiguous comment/attribute block immediately preceding an `unsafe`
/// site (without crossing another item boundary, `;`, or `}`) contains `SAFETY:` or `# Safety`.
pub fn has_safety_comment(lines: &[&str], one_based_line: usize) -> bool {
    if one_based_line == 0 || lines.is_empty() {
        return false;
    }
    let idx = (one_based_line - 1).min(lines.len() - 1);
    let self_lower = lines[idx].to_ascii_lowercase();
    if self_lower.contains("safety:") || self_lower.contains("# safety") {
        return true;
    }
    let mut non_header_seen = 0usize;
    let mut i = idx;
    let mut steps = 0usize;
    while i > 0 && steps < 12 {
        i -= 1;
        steps += 1;
        let trimmed = lines[i].trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("safety:") || lower.contains("# safety") {
            return true;
        }
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with("#[")
        {
            continue;
        }
        if trimmed.contains("unsafe") || trimmed.ends_with('}') || trimmed.ends_with(';') {
            break;
        }
        non_header_seen += 1;
        // Allow crossing the enclosing fn/if/let/match header line(s), but not unrelated code.
        if non_header_seen > 2 {
            break;
        }
    }
    false
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.contains(n))
}

fn contains_any_ci(text_lower: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text_lower.contains(n))
}

/// Classifies an `unsafe` item source snippet into one or more domain categories.
pub fn classify_snippet(snippet: &str) -> Vec<UnsafeCategory> {
    let mut cats = Vec::new();
    let lower = snippet.to_ascii_lowercase();

    if contains_any(
        snippet,
        &[
            "asm!",
            "global_asm!",
            "naked_asm!",
            "core::arch::asm",
            "std::arch::asm",
        ],
    ) {
        cats.push(UnsafeCategory::InlineAsm);
    }

    if contains_any_ci(
        &lower,
        &[
            "read_volatile",
            "write_volatile",
            "mmio",
            "bar_ptr",
            "port_in",
            "port_out",
            "inb(",
            "outb(",
            "inw(",
            "outw(",
            "inl(",
            "outl(",
            "rdmsr",
            "wrmsr",
            "lapic",
            "ioapic",
            "apic_read",
            "apic_write",
            "nvme_read",
            "nvme_write",
        ],
    ) {
        cats.push(UnsafeCategory::MmioRegister);
    }

    if contains_any_ci(
        &lower,
        &[
            "dma",
            "phys_to_virt",
            "virt_to_phys",
            "physaddr",
            "physframe",
            "direct_map",
            "hhdm",
            "iommu",
            "sg_table",
            "bounce_buf",
            "page_table",
            "pml4",
            "pdpt",
            "cr3",
            "satp",
        ],
    ) {
        cats.push(UnsafeCategory::DmaPhysFrame);
    }

    if contains_any(
        snippet,
        &[
            "extern \"",
            "extern fn",
            "efiapi",
            "sysv64",
            "uefi_raw",
            "EFI_",
            "SystemTable",
            "BootServices",
            "RuntimeServices",
            "Protocol",
            "libc::",
            "ioctl",
            "mmap",
            "munmap",
            "mprotect",
            "syscall",
            "CStr",
            "CString",
            "no_mangle",
            "export_name",
            "dlsym",
            "dlopen",
            "__cxa",
            "wild_llvm",
            "cuInit",
            "vkCreate",
            "vkDestroy",
            "vkCmd",
        ],
    ) {
        cats.push(UnsafeCategory::FfiAbi);
    }

    if contains_any(
        snippet,
        &[
            "GlobalAlloc",
            "Allocator",
            "alloc_zeroed",
            "dealloc",
            "realloc",
            "mi_malloc",
            "mi_free",
            "mi_zalloc",
            "mi_realloc",
            "Layout::",
            "heap_",
            "freelist",
        ],
    ) {
        cats.push(UnsafeCategory::RawAllocator);
    }

    if (snippet.contains("Send") || snippet.contains("Sync")) && snippet.contains("impl") {
        cats.push(UnsafeCategory::SendSync);
    }

    if contains_any(
        snippet,
        &[
            "from_raw_parts",
            "from_raw_parts_mut",
            "as *const",
            "as *mut",
            ".cast::<",
            ".add(",
            ".sub(",
            ".offset(",
            ".offset_from(",
            ".byte_add(",
            ".read(",
            ".write(",
            ".copy_nonoverlapping",
            ".copy_from(",
            ".copy(",
            "transmute",
            "assume_init",
            "MaybeUninit",
            "NonNull::new_unchecked",
            "get_unchecked",
            "from_utf8_unchecked",
            "with_exposed_provenance",
        ],
    ) {
        cats.push(UnsafeCategory::PtrSliceCast);
    }

    if cats.is_empty() {
        cats.push(UnsafeCategory::Other);
    }

    cats
}

/// Returns true when the token immediately preceding `unsafe` indicates a function-pointer
/// type annotation rather than an `unsafe fn` definition or extern declaration.
fn is_fn_pointer_type_context(tokens: &[Token<'_>], unsafe_idx: usize) -> bool {
    if unsafe_idx == 0 {
        return false;
    }
    let prev = tokens[unsafe_idx - 1].text;
    // `: unsafe fn(...)`, `-> unsafe fn(...)`, `= unsafe fn(...)`, `(unsafe fn(...))`,
    // `, unsafe fn(...)`, `<unsafe fn(...)>`, `[unsafe fn(...)]`, `Option<unsafe fn(...)>`.
    matches!(prev, ":" | "=" | "(" | "," | "<" | "[" | ">")
        && (prev != ">" || (unsafe_idx >= 2 && tokens[unsafe_idx - 2].text == "-"))
}

fn find_matching_brace(tokens: &[Token<'_>], open_idx: usize) -> (usize, usize) {
    let start_line = tokens[open_idx].line;
    let mut end_line = start_line;
    let mut depth = 1usize;
    let mut m = open_idx + 1;
    while m < tokens.len() && depth > 0 {
        if tokens[m].text == "{" {
            depth += 1;
        } else if tokens[m].text == "}" {
            depth -= 1;
        }
        end_line = tokens[m].line;
        m += 1;
    }
    (start_line, end_line)
}

fn snippet_for_lines(lines: &[&str], start_line: usize, end_line: usize) -> String {
    let s = start_line.saturating_sub(1).min(lines.len());
    let e = end_line.min(lines.len());
    if s >= e {
        String::new()
    } else {
        lines[s..e].join("\n")
    }
}

fn insert_code_lines(
    lines: &[&str],
    set: &mut BTreeSet<usize>,
    start_line: usize,
    end_line: usize,
) {
    for l in start_line..=end_line {
        if let Some(text) = lines.get(l.saturating_sub(1)) {
            let trimmed = text.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("//") {
                set.insert(l);
            }
        }
    }
}

/// Scans a single Rust source string and returns `(has_forbid, stats)`.
pub fn scan_source(src: &str) -> (bool, CrateStats) {
    let lines: Vec<&str> = src.lines().collect();
    let tokens = tokenize_rust(src);
    let has_forbid = has_forbid_unsafe_code(&tokens);
    let test_mask = cfg_test_mask(&tokens);

    let mut test_lines = BTreeSet::new();
    for (idx, &is_test) in test_mask.iter().enumerate() {
        if is_test {
            test_lines.insert(tokens[idx].line);
        }
    }

    let mut stats = CrateStats {
        files: 1,
        prod_loc: lines.len().saturating_sub(test_lines.len()) as u64,
        ..CrateStats::default()
    };
    let mut unsafe_line_set = BTreeSet::new();

    let mut i = 0usize;
    while i < tokens.len() {
        if test_mask[i] {
            i += 1;
            continue;
        }
        let tok = &tokens[i];
        if tok.kind == TokenKind::Ident && tok.text == "unsafe" {
            let nxt = tokens.get(i + 1).map(|t| t.text).unwrap_or("");
            if nxt == "{" {
                stats.unsafe_blocks += 1;
                let (s_ln, e_ln) = find_matching_brace(&tokens, i + 1);
                insert_code_lines(&lines, &mut unsafe_line_set, s_ln, e_ln);
                let snip = snippet_for_lines(&lines, s_ln, e_ln);
                for c in classify_snippet(&snip) {
                    *stats.categories.entry(c.as_str().to_string()).or_insert(0) += 1;
                }
                if !has_safety_comment(&lines, tok.line) {
                    stats.missing_safety += 1;
                }
            } else if nxt == "fn" || matches!(nxt, "extern" | "const" | "async") {
                // Distinguish `unsafe fn foo(...)` from fn-ptr types like `field: unsafe extern "C" fn(...)`.
                if is_fn_pointer_type_context(&tokens, i) {
                    i += 1;
                    continue;
                }
                let mut is_fn = nxt == "fn";
                let mut has_extern_block = false;
                if !is_fn {
                    let mut la = i + 1;
                    let limit = (i + 5).min(tokens.len());
                    while la < limit {
                        if tokens[la].text == "fn" {
                            is_fn = true;
                            break;
                        }
                        if tokens[la].text == "{" {
                            if nxt == "extern" {
                                has_extern_block = true;
                            }
                            break;
                        }
                        la += 1;
                    }
                }
                if is_fn {
                    stats.unsafe_fns += 1;
                    let mut k = i + 1;
                    while k < tokens.len() && tokens[k].text != "{" && tokens[k].text != ";" {
                        k += 1;
                    }
                    let snip = if k < tokens.len() && tokens[k].text == "{" {
                        let (_, e_ln) = find_matching_brace(&tokens, k);
                        insert_code_lines(&lines, &mut unsafe_line_set, tok.line, e_ln);
                        snippet_for_lines(&lines, tok.line, e_ln)
                    } else {
                        insert_code_lines(&lines, &mut unsafe_line_set, tok.line, tok.line);
                        snippet_for_lines(&lines, tok.line, tok.line)
                    };
                    for c in classify_snippet(&snip) {
                        *stats.categories.entry(c.as_str().to_string()).or_insert(0) += 1;
                    }
                    if !has_safety_comment(&lines, tok.line) {
                        stats.missing_safety += 1;
                    }
                } else if has_extern_block || nxt == "extern" {
                    stats.unsafe_externs += 1;
                    let mut k = i + 1;
                    while k < tokens.len() && tokens[k].text != "{" && tokens[k].text != ";" {
                        k += 1;
                    }
                    if k < tokens.len() && tokens[k].text == "{" {
                        let (_, e_ln) = find_matching_brace(&tokens, k);
                        insert_code_lines(&lines, &mut unsafe_line_set, tok.line, e_ln);
                    } else {
                        insert_code_lines(&lines, &mut unsafe_line_set, tok.line, tok.line);
                    }
                    *stats
                        .categories
                        .entry(UnsafeCategory::FfiAbi.as_str().to_string())
                        .or_insert(0) += 1;
                    if !has_safety_comment(&lines, tok.line) {
                        stats.missing_safety += 1;
                    }
                }
            } else if nxt == "impl" {
                stats.unsafe_impls += 1;
                let mut k = i + 1;
                while k < tokens.len() && tokens[k].text != "{" && tokens[k].text != ";" {
                    k += 1;
                }
                let snip = if k < tokens.len() && tokens[k].text == "{" {
                    let (_, e_ln) = find_matching_brace(&tokens, k);
                    insert_code_lines(&lines, &mut unsafe_line_set, tok.line, e_ln);
                    snippet_for_lines(&lines, tok.line, e_ln)
                } else {
                    insert_code_lines(&lines, &mut unsafe_line_set, tok.line, tok.line);
                    snippet_for_lines(&lines, tok.line, tok.line)
                };
                for c in classify_snippet(&snip) {
                    *stats.categories.entry(c.as_str().to_string()).or_insert(0) += 1;
                }
                if !has_safety_comment(&lines, tok.line) {
                    stats.missing_safety += 1;
                }
            } else if nxt == "trait" {
                stats.unsafe_traits += 1;
                unsafe_line_set.insert(tok.line);
                *stats
                    .categories
                    .entry(UnsafeCategory::Other.as_str().to_string())
                    .or_insert(0) += 1;
            }
        }
        i += 1;
    }

    stats.unsafe_lines = unsafe_line_set.len() as u64;
    (has_forbid, stats)
}

fn find_crate_root(repo_root: &Path, file_path: &Path) -> String {
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if !dir.starts_with(repo_root) {
            break;
        }
        if dir.join("Cargo.toml").is_file() {
            let rel = dir.strip_prefix(repo_root).unwrap_or(dir);
            let s = rel.to_string_lossy().replace('\\', "/");
            return if s.is_empty() { ".".to_string() } else { s };
        }
        if dir == repo_root {
            break;
        }
        cur = dir.parent();
    }
    ".".to_string()
}

fn collect_rs_files(dir: &Path, in_src: bool, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name.as_ref()) {
                continue;
            }
            // Only skip crate-root `proofs/` directories outside `src/` so a
            // production `src/proofs/` module can never evade the ratchet.
            if name == "proofs" && !in_src && dir.join("Cargo.toml").is_file() {
                continue;
            }
            collect_rs_files(&path, in_src || name == "src", out)?;
        } else if ft.is_file() && name.ends_with(".rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[derive(Default)]
struct RootFlags {
    has_lib: bool,
    lib_forbid: bool,
    has_main: bool,
    main_forbid: bool,
}

/// Scans every production Rust file under `repo_root` and builds a [`RepoReport`].
pub fn scan_repo(repo_root: &Path, repo_name: &str) -> std::io::Result<RepoReport> {
    let mut files = Vec::new();
    collect_rs_files(repo_root, false, &mut files)?;
    files.sort();

    let mut crates: BTreeMap<String, CrateStats> = BTreeMap::new();
    let mut roots: BTreeMap<String, RootFlags> = BTreeMap::new();

    for file in files {
        let src = fs::read_to_string(&file)?;
        let crate_key = find_crate_root(repo_root, &file);
        let rel = file
            .strip_prefix(repo_root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");

        let (has_forbid, file_stats) = scan_source(&src);
        let entry = crates.entry(crate_key.clone()).or_default();
        entry.merge(&file_stats);

        let rf = roots.entry(crate_key).or_default();
        if rel.ends_with("src/lib.rs") {
            rf.has_lib = true;
            if has_forbid {
                rf.lib_forbid = true;
                entry.lib_forbid = true;
            }
        } else if rel.ends_with("src/main.rs") {
            rf.has_main = true;
            if has_forbid {
                rf.main_forbid = true;
                entry.main_forbid = true;
            }
        }
    }

    let mut totals = CrateStats::default();
    let mut forbid_crates = 0u64;
    for (crate_key, stats) in &mut crates {
        if let Some(rf) = roots.get(crate_key) {
            let any_root = rf.has_lib || rf.has_main;
            let all_forbid =
                any_root && (!rf.has_lib || rf.lib_forbid) && (!rf.has_main || rf.main_forbid);
            stats.all_targets_forbid = all_forbid;
            if all_forbid {
                forbid_crates += 1;
            }
        }
        totals.merge(stats);
    }

    Ok(RepoReport {
        repo: repo_name.to_string(),
        forbid_crates,
        totals,
        crates,
    })
}
