# elysian-companion-oracle

Pure-safe (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`) integration contract oracle (`DAB-1284`, `DAB-1033`, `DAB-1025`) covering the three Elysian Realm companion applications:

- **`calibre-voicebox`** (`voicebox`): Whispersync non-overlapping cue validation, OmniVoice/Qwen stem mixer gain/sample-rate checks, and M4B chapter monotonicity.
- **`elysian-studio`** (`studio`): Project schema & slug validation, headless-default GPU backend policy, and checked frame-count bounds.
- **`DabneyMoeWebsite`** (`website`): Static bundle CSP (`default-src 'self'`, zero `'unsafe-inline'`/`'unsafe-eval'`/`*`), SRI (`sha256-`/`sha384-`), zero-secret check, and proof telemetry feed gate (`0` Verus errors, `0` `kani::assume`, `0` Miri leaks).
