//! Firefox Golden Oracle invariants, XDG Desktop Portal coverage matrix,
//! mandatory `ElyLD` + `ElyMalloc` dogfood provenance checks, and monotonic
//! upstream test-suite ratchet (`DAB-3679`, Milestone `M68.5`).

/// Maximum basis points (`100.00%`).
pub const MAX_PASS_RATE_BPS: u32 = 10_000;

/// Portal bit: `org.freedesktop.portal.FileChooser`.
pub const PORTAL_FILE_CHOOSER: u8 = 1 << 0;
/// Portal bit: `org.freedesktop.portal.ScreenCast`.
pub const PORTAL_SCREEN_CAST: u8 = 1 << 1;
/// Portal bit: `org.freedesktop.portal.OpenURI`.
pub const PORTAL_OPEN_URI: u8 = 1 << 2;
/// Portal bit: `org.freedesktop.portal.Notification`.
pub const PORTAL_NOTIFICATION: u8 = 1 << 3;
/// Portal bit: `org.freedesktop.portal.Settings`.
pub const PORTAL_SETTINGS: u8 = 1 << 4;
/// Portal bit: `org.freedesktop.portal.Inhibit`.
pub const PORTAL_INHIBIT: u8 = 1 << 5;
/// Portal bit: `org.freedesktop.portal.Secret`.
pub const PORTAL_SECRET: u8 = 1 << 6;

/// Bitmask requiring all 7 Firefox-critical XDG Desktop Portals.
pub const GOLDEN_PORTAL_REQUIRED_MASK: u8 = PORTAL_FILE_CHOOSER
    | PORTAL_SCREEN_CAST
    | PORTAL_OPEN_URI
    | PORTAL_NOTIFICATION
    | PORTAL_SETTINGS
    | PORTAL_INHIBIT
    | PORTAL_SECRET;

/// Invariant 1: Wayland + Vulkan WebRender initialization and present health.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WebRenderCheck {
    /// Connected to a Wayland compositor socket cleanly.
    pub wayland_connected: bool,
    /// Vulkan WebRender pipeline initialized without software fallback.
    pub vulkan_webrender_ok: bool,
    /// DMA-BUF swapchain presentation succeeded with zero GPU resets.
    pub dmabuf_present_ok: bool,
    /// Number of observed GPU resets or hangs during the scenario (`0` required).
    pub gpu_resets: u32,
}

impl WebRenderCheck {
    /// Return `true` only when Wayland, Vulkan WebRender, and DMA-BUF present
    /// all succeeded with zero GPU resets.
    #[must_use]
    pub const fn is_pass(self) -> bool {
        self.wayland_connected
            && self.vulkan_webrender_ok
            && self.dmabuf_present_ok
            && self.gpu_resets == 0
    }
}

/// Invariant 2: Media video + audio playback over PipeWire with `Inhibit`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MediaPlaybackCheck {
    /// Video frames decoded (H.264 / AV1).
    pub video_decoded_ok: bool,
    /// Audio frames decoded (Opus).
    pub audio_decoded_ok: bool,
    /// Active PipeWire audio output stream linked with non-zero frames played.
    pub pipewire_audio_ok: bool,
    /// Sleep/idle inhibitor acquired via XDG Inhibit / `elysian-logind`.
    pub inhibit_acquired: bool,
}

impl MediaPlaybackCheck {
    /// Return `true` only when video, audio, PipeWire output, and Inhibit pass.
    #[must_use]
    pub const fn is_pass(self) -> bool {
        self.video_decoded_ok
            && self.audio_decoded_ok
            && self.pipewire_audio_ok
            && self.inhibit_acquired
    }
}

/// Invariant 3: HTTPS download via `FileChooser` portal with SHA-256 integrity.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DownloadIntegrityCheck {
    /// HTTPS TLS verification succeeded using system/Rust trust store.
    pub https_tls_ok: bool,
    /// Destination selected through confined `FileChooser` portal.
    pub file_chooser_ok: bool,
    /// Computed SHA-256 matched expected reference digest byte-for-byte.
    pub sha256_matched: bool,
}

impl DownloadIntegrityCheck {
    /// Return `true` only when TLS, `FileChooser`, and SHA-256 match all pass.
    #[must_use]
    pub const fn is_pass(self) -> bool {
        self.https_tls_ok && self.file_chooser_ok && self.sha256_matched
    }
}

/// Invariant 4: WASM JIT strict `W^X`, `SharedArrayBuffer` atomics, and SIMD128.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WasmJitCheck {
    /// Strict `W^X` policy enforced across JIT code pages.
    pub strict_wx_enforced: bool,
    /// Whether any JIT mapping is currently writable.
    pub jit_rw_active: bool,
    /// Whether any JIT mapping is currently executable.
    pub jit_rx_active: bool,
    /// `SharedArrayBuffer` atomic wait/notify test succeeded.
    pub shared_array_buffer_ok: bool,
    /// WASM SIMD128 execution verification succeeded.
    pub simd128_ok: bool,
}

impl WasmJitCheck {
    /// Return `true` only when `W^X` is upheld and SAB/SIMD128 tests pass.
    #[must_use]
    pub const fn is_pass(self) -> bool {
        self.strict_wx_enforced
            && !(self.jit_rw_active && self.jit_rx_active)
            && self.shared_array_buffer_ok
            && self.simd128_ok
    }
}

/// Invariant 5: XDG Desktop Portal coverage bitmask for Firefox.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortalCoverage(u8);

impl PortalCoverage {
    /// Construct coverage from a raw portal bitmask.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Return raw coverage bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Return bits required by [`GOLDEN_PORTAL_REQUIRED_MASK`] that are missing.
    #[must_use]
    pub const fn missing_mask(self) -> u8 {
        GOLDEN_PORTAL_REQUIRED_MASK & !self.0
    }

    /// Return `true` when all 7 required portals are available.
    #[must_use]
    pub const fn is_complete(self) -> bool {
        self.missing_mask() == 0
    }
}

/// Invariant 6: Mandatory `ElyLD` + `ElyMalloc` dogfood runtime provenance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DogfoodProvenance {
    /// ELF `.comment` confirms linking with `ElyLD`.
    pub elyld_linked: bool,
    /// Must be `false`; any GNU `ld.bfd` / `ld.lld` fallback fails closed.
    pub gnu_ld_fallback: bool,
    /// `/proc/<pid>/maps` confirms `libelymalloc` is mapped in the browser process.
    pub elymalloc_mapped: bool,
    /// `elysia-elyld-probe --require-elymalloc` succeeded.
    pub elymalloc_probe_ok: bool,
}

impl DogfoodProvenance {
    /// Return `true` only when `ElyLD` and `ElyMalloc` provenance are verified
    /// with zero GNU linker fallback.
    #[must_use]
    pub const fn is_pass(self) -> bool {
        self.elyld_linked
            && !self.gnu_ld_fallback
            && self.elymalloc_mapped
            && self.elymalloc_probe_ok
    }
}

/// Upstream Firefox test suites tracked by the monotonic Golden Oracle ratchet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpstreamSuiteKind {
    /// `xpcshell` unit test suite.
    Xpcshell,
    /// `mochitest` browser/content integration suite.
    Mochitest,
    /// `reftest` rendering equivalence suite.
    Reftest,
    /// `wpt` Web Platform Tests suite.
    Wpt,
    /// `jit-test` SpiderMonkey / WASM JIT suite.
    JitTest,
}

/// Score and monotonic floor (in basis points) for one upstream test suite.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SuiteScore {
    /// Number of passed tests.
    pub passed: u64,
    /// Total executed tests (`> 0` required when evaluated).
    pub total: u64,
    /// Minimum required pass rate in basis points (`0..=10_000`).
    pub floor_bps: u32,
}

/// Complete snapshot of all 5 upstream Firefox test suites.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UpstreamRatchetSnapshot {
    /// `xpcshell` suite score.
    pub xpcshell: SuiteScore,
    /// `mochitest` suite score.
    pub mochitest: SuiteScore,
    /// `reftest` suite score.
    pub reftest: SuiteScore,
    /// `wpt` suite score.
    pub wpt: SuiteScore,
    /// `jit-test` suite score.
    pub jit_test: SuiteScore,
}

/// Combined input record for the Firefox Golden Oracle verdict engine.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FirefoxGoldenInput {
    /// Wayland + Vulkan WebRender check.
    pub webrender: WebRenderCheck,
    /// Media playback + PipeWire + Inhibit check.
    pub media: MediaPlaybackCheck,
    /// HTTPS download + `FileChooser` + SHA-256 check.
    pub download: DownloadIntegrityCheck,
    /// WASM JIT `W^X`, `SharedArrayBuffer`, and SIMD128 check.
    pub wasm_jit: WasmJitCheck,
    /// XDG Desktop Portal coverage matrix.
    pub portals: PortalCoverage,
    /// Mandatory `ElyLD` + `ElyMalloc` dogfood provenance.
    pub provenance: DogfoodProvenance,
    /// Upstream Firefox test-suite ratchet snapshot.
    pub suites: UpstreamRatchetSnapshot,
}

/// Fail-closed error emitted by the Firefox Golden Oracle verdict engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GoldenOracleError {
    /// Wayland/Vulkan WebRender or DMA-BUF present failed (or GPU reset occurred).
    WebRenderFailed,
    /// Video/audio decode, PipeWire link, or Inhibit acquisition failed.
    MediaPlaybackFailed,
    /// HTTPS TLS verification, `FileChooser`, or SHA-256 digest check failed.
    DownloadIntegrityFailed,
    /// WASM JIT `W^X`, `SharedArrayBuffer`, or SIMD128 check failed.
    WasmJitViolation,
    /// One or more required XDG Desktop Portals are missing (carries missing bitmask).
    MissingPortals(u8),
    /// `ElyLD` + `ElyMalloc` dogfood provenance failed or GNU linker fallback detected.
    InvalidDogfoodProvenance,
    /// Suite counts or floor exceeded valid bounds (`total == 0`, `passed > total`, or `floor_bps > 10_000`).
    InvalidSuiteCounts(UpstreamSuiteKind),
    /// Upstream suite pass rate fell below its monotonic ratchet floor.
    SuiteRatchetFailed {
        /// Failing suite identifier.
        suite: UpstreamSuiteKind,
        /// Observed pass rate in basis points.
        rate_bps: u32,
        /// Required monotonic floor in basis points.
        floor_bps: u32,
    },
}

/// Compute pass rate in basis points (`0..=10_000`) using overflow-safe `u128`.
///
/// Returns `0` when `total == 0` and clamps at [`MAX_PASS_RATE_BPS`] if `passed > total`.
#[must_use]
pub const fn pass_rate_bps(passed: u64, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    if passed >= total {
        return MAX_PASS_RATE_BPS;
    }
    let num = (passed as u128) * (MAX_PASS_RATE_BPS as u128);
    (num / (total as u128)) as u32
}

/// Validate a single upstream Firefox test-suite score against its monotonic floor.
pub const fn check_suite_ratchet(
    suite: UpstreamSuiteKind,
    score: SuiteScore,
) -> Result<u32, GoldenOracleError> {
    if score.total == 0 || score.passed > score.total || score.floor_bps > MAX_PASS_RATE_BPS {
        return Err(GoldenOracleError::InvalidSuiteCounts(suite));
    }
    let rate_bps = pass_rate_bps(score.passed, score.total);
    if rate_bps < score.floor_bps {
        return Err(GoldenOracleError::SuiteRatchetFailed {
            suite,
            rate_bps,
            floor_bps: score.floor_bps,
        });
    }
    Ok(rate_bps)
}

/// Evaluate all 6 Firefox Golden Oracle invariants and all 5 upstream test-suite
/// ratchets, failing closed on the first violation.
pub const fn evaluate_firefox_golden(input: FirefoxGoldenInput) -> Result<(), GoldenOracleError> {
    if !input.webrender.is_pass() {
        return Err(GoldenOracleError::WebRenderFailed);
    }
    if !input.media.is_pass() {
        return Err(GoldenOracleError::MediaPlaybackFailed);
    }
    if !input.download.is_pass() {
        return Err(GoldenOracleError::DownloadIntegrityFailed);
    }
    if !input.wasm_jit.is_pass() {
        return Err(GoldenOracleError::WasmJitViolation);
    }
    let missing = input.portals.missing_mask();
    if missing != 0 {
        return Err(GoldenOracleError::MissingPortals(missing));
    }
    if !input.provenance.is_pass() {
        return Err(GoldenOracleError::InvalidDogfoodProvenance);
    }
    if let Err(e) = check_suite_ratchet(UpstreamSuiteKind::Xpcshell, input.suites.xpcshell) {
        return Err(e);
    }
    if let Err(e) = check_suite_ratchet(UpstreamSuiteKind::Mochitest, input.suites.mochitest) {
        return Err(e);
    }
    if let Err(e) = check_suite_ratchet(UpstreamSuiteKind::Reftest, input.suites.reftest) {
        return Err(e);
    }
    if let Err(e) = check_suite_ratchet(UpstreamSuiteKind::Wpt, input.suites.wpt) {
        return Err(e);
    }
    if let Err(e) = check_suite_ratchet(UpstreamSuiteKind::JitTest, input.suites.jit_test) {
        return Err(e);
    }
    Ok(())
}

/// Collect every failing gate without short-circuiting so runners can report
/// full diagnostic summaries.
#[must_use]
pub const fn evaluate_all_failures(
    input: FirefoxGoldenInput,
) -> ([Option<GoldenOracleError>; 11], usize) {
    let mut out = [None; 11];
    let mut n = 0usize;
    if !input.webrender.is_pass() {
        out[n] = Some(GoldenOracleError::WebRenderFailed);
        n += 1;
    }
    if !input.media.is_pass() {
        out[n] = Some(GoldenOracleError::MediaPlaybackFailed);
        n += 1;
    }
    if !input.download.is_pass() {
        out[n] = Some(GoldenOracleError::DownloadIntegrityFailed);
        n += 1;
    }
    if !input.wasm_jit.is_pass() {
        out[n] = Some(GoldenOracleError::WasmJitViolation);
        n += 1;
    }
    let missing = input.portals.missing_mask();
    if missing != 0 {
        out[n] = Some(GoldenOracleError::MissingPortals(missing));
        n += 1;
    }
    if !input.provenance.is_pass() {
        out[n] = Some(GoldenOracleError::InvalidDogfoodProvenance);
        n += 1;
    }
    let suite_checks = [
        (UpstreamSuiteKind::Xpcshell, input.suites.xpcshell),
        (UpstreamSuiteKind::Mochitest, input.suites.mochitest),
        (UpstreamSuiteKind::Reftest, input.suites.reftest),
        (UpstreamSuiteKind::Wpt, input.suites.wpt),
        (UpstreamSuiteKind::JitTest, input.suites.jit_test),
    ];
    let mut idx = 0usize;
    while idx < 5 {
        let (kind, score) = suite_checks[idx];
        if let Err(err) = check_suite_ratchet(kind, score) {
            out[n] = Some(err);
            n += 1;
        }
        idx += 1;
    }
    (out, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_input() -> FirefoxGoldenInput {
        let ok_suite = SuiteScore {
            passed: 95,
            total: 100,
            floor_bps: 9000,
        };
        FirefoxGoldenInput {
            webrender: WebRenderCheck {
                wayland_connected: true,
                vulkan_webrender_ok: true,
                dmabuf_present_ok: true,
                gpu_resets: 0,
            },
            media: MediaPlaybackCheck {
                video_decoded_ok: true,
                audio_decoded_ok: true,
                pipewire_audio_ok: true,
                inhibit_acquired: true,
            },
            download: DownloadIntegrityCheck {
                https_tls_ok: true,
                file_chooser_ok: true,
                sha256_matched: true,
            },
            wasm_jit: WasmJitCheck {
                strict_wx_enforced: true,
                jit_rw_active: false,
                jit_rx_active: true,
                shared_array_buffer_ok: true,
                simd128_ok: true,
            },
            portals: PortalCoverage::from_bits(GOLDEN_PORTAL_REQUIRED_MASK),
            provenance: DogfoodProvenance {
                elyld_linked: true,
                gnu_ld_fallback: false,
                elymalloc_mapped: true,
                elymalloc_probe_ok: true,
            },
            suites: UpstreamRatchetSnapshot {
                xpcshell: ok_suite,
                mochitest: ok_suite,
                reftest: ok_suite,
                wpt: ok_suite,
                jit_test: ok_suite,
            },
        }
    }

    #[test]
    fn golden_oracle_passes_only_when_all_gates_succeed() {
        let ok = passing_input();
        assert_eq!(evaluate_firefox_golden(ok), Ok(()));
        assert_eq!(evaluate_all_failures(ok).1, 0);

        let mut bad = ok;
        bad.webrender.gpu_resets = 1;
        assert_eq!(
            evaluate_firefox_golden(bad),
            Err(GoldenOracleError::WebRenderFailed)
        );

        let mut bad = ok;
        bad.media.inhibit_acquired = false;
        assert_eq!(
            evaluate_firefox_golden(bad),
            Err(GoldenOracleError::MediaPlaybackFailed)
        );

        let mut bad = ok;
        bad.download.sha256_matched = false;
        assert_eq!(
            evaluate_firefox_golden(bad),
            Err(GoldenOracleError::DownloadIntegrityFailed)
        );

        let mut bad = ok;
        bad.wasm_jit.jit_rw_active = true;
        bad.wasm_jit.jit_rx_active = true;
        assert_eq!(
            evaluate_firefox_golden(bad),
            Err(GoldenOracleError::WasmJitViolation)
        );

        let mut bad = ok;
        bad.portals = PortalCoverage::from_bits(GOLDEN_PORTAL_REQUIRED_MASK & !PORTAL_SCREEN_CAST);
        assert_eq!(
            evaluate_firefox_golden(bad),
            Err(GoldenOracleError::MissingPortals(PORTAL_SCREEN_CAST))
        );

        let mut bad = ok;
        bad.provenance.gnu_ld_fallback = true;
        assert_eq!(
            evaluate_firefox_golden(bad),
            Err(GoldenOracleError::InvalidDogfoodProvenance)
        );

        let mut bad = ok;
        bad.suites.wpt.passed = 80;
        assert_eq!(
            evaluate_firefox_golden(bad),
            Err(GoldenOracleError::SuiteRatchetFailed {
                suite: UpstreamSuiteKind::Wpt,
                rate_bps: 8000,
                floor_bps: 9000,
            })
        );
    }

    #[test]
    fn pass_rate_and_invalid_suite_counts_are_overflow_safe() {
        assert_eq!(pass_rate_bps(0, 0), 0);
        assert_eq!(pass_rate_bps(u64::MAX, u64::MAX), MAX_PASS_RATE_BPS);
        assert_eq!(pass_rate_bps(500, 1000), 5000);
        assert_eq!(
            check_suite_ratchet(
                UpstreamSuiteKind::JitTest,
                SuiteScore {
                    passed: 101,
                    total: 100,
                    floor_bps: 5000,
                }
            ),
            Err(GoldenOracleError::InvalidSuiteCounts(
                UpstreamSuiteKind::JitTest
            ))
        );

        let mut multi = passing_input();
        multi.media.pipewire_audio_ok = false;
        multi.provenance.elymalloc_mapped = false;
        multi.suites.reftest.total = 0;
        let (_errs, count) = evaluate_all_failures(multi);
        assert_eq!(count, 3);
    }
}
