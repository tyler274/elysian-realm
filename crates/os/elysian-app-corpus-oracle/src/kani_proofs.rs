//! Zero-`assume` Kani bounded model-checking proofs for `elysian-app-corpus-oracle`.

use crate::compatibility::{
    CorpusVerdict, OsDomain, WindowsPrefixSpec, WorkloadKind, evaluate_windows_workload,
};
use crate::latch::{CORPUS_EPOCH_MASK, pack_corpus_latch, unpack_corpus_latch};
use crate::parsers::{BinaryFormat, ParsedBinary};
use crate::runner::{
    ExternalRunRequest, ExternalRunnerPolicy, RunnerOutcome, evaluate_external_run,
};

#[kani::proof]
fn kani_runner_skips_when_not_opted_in() {
    let requires_gpu: bool = kani::any();
    let attached: bool = kani::any();
    let arg_count: usize = kani::any();
    let policy = ExternalRunnerPolicy {
        opt_in: false,
        sandbox_root: String::new(),
        allow_network: false,
        max_runtime_ms: 1_000,
        max_mem_mib: 64,
        allowed_domains: vec![OsDomain::Linux],
    };
    let req = ExternalRunRequest {
        domain: OsDomain::Linux,
        workload: WorkloadKind::Git,
        binary_path: "/agents/elysian/host/work/bin/git",
        prefix_path: None,
        arg_count,
        requires_gpu_silicon: requires_gpu,
        gpu_silicon_attached: attached,
    };
    assert_eq!(
        evaluate_external_run(&policy, &req),
        RunnerOutcome::SkippedNotOptedIn
    );
}

#[kani::proof]
fn kani_aagl_requires_case_insensitive_fs() {
    let has_veh: bool = kani::any();
    let has_dx12: bool = kani::any();
    let ext_opt_in: bool = kani::any();
    let parsed = ParsedBinary {
        format: BinaryFormat::Pe64,
        is_x86_64: true,
        region_count: 2,
        has_dynamic_link: true,
    };
    let rep = evaluate_windows_workload(
        parsed,
        WindowsPrefixSpec {
            workload: WorkloadKind::AaglLauncherPrefix,
            case_insensitive_fs: false,
            has_fast_veh: has_veh,
            has_dx12_directstorage: has_dx12,
            external_opt_in: ext_opt_in,
        },
    );
    assert_eq!(rep.verdict, CorpusVerdict::Fail);
}

#[kani::proof]
fn kani_corpus_latch_roundtrip_and_absorbing_fault() {
    let epoch: u32 = kani::any();
    let count: u32 = kani::any();
    let faulted: bool = kani::any();
    let word = pack_corpus_latch(epoch, count, faulted);
    let (e2, c2, f2) = unpack_corpus_latch(word);
    assert_eq!(e2, epoch & CORPUS_EPOCH_MASK);
    assert_eq!(c2, count);
    assert_eq!(f2, faulted);
    let (_, _, f3) = unpack_corpus_latch(pack_corpus_latch(epoch, count, true));
    assert!(f3);
}
