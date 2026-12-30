//! Zero-assumption Kani formal verification harnesses for `elysian-unsafe-audit`.

#[cfg(kani)]
mod proofs {
    use std::collections::BTreeMap;

    use crate::lexer::has_forbid_unsafe_code;
    use crate::ratchet::CrateBaseline;
    use crate::scanner::CrateStats;

    fn make_crate_pair(
        require_forbid: bool,
        all_forbid: bool,
        b_blk: u64,
        a_blk: u64,
        b_ln: u64,
        a_ln: u64,
        b_ms: u64,
        a_ms: u64,
    ) -> (CrateBaseline, CrateStats) {
        let cb = CrateBaseline {
            require_forbid,
            max_unsafe_blocks: b_blk,
            max_unsafe_fns: 0,
            max_unsafe_impls: 0,
            max_unsafe_traits: 0,
            max_unsafe_externs: 0,
            max_unsafe_lines: b_ln,
            max_missing_safety: b_ms,
        };
        let st = CrateStats {
            lib_forbid: all_forbid,
            main_forbid: false,
            all_targets_forbid: all_forbid,
            files: 1,
            prod_loc: 10,
            unsafe_blocks: a_blk,
            unsafe_fns: 0,
            unsafe_impls: 0,
            unsafe_traits: 0,
            unsafe_externs: 0,
            unsafe_lines: a_ln,
            missing_safety: a_ms,
            categories: BTreeMap::new(),
        };
        (cb, st)
    }

    #[kani::proof]
    fn kani_ratchet_monotonic_blocks_and_lines() {
        let b_blk: u64 = kani::any();
        let a_blk: u64 = kani::any();
        let b_ln: u64 = kani::any();
        let a_ln: u64 = kani::any();
        let b_ms: u64 = kani::any();
        let a_ms: u64 = kani::any();

        let (limit, actual) = make_crate_pair(false, false, b_blk, a_blk, b_ln, a_ln, b_ms, a_ms);
        let regressed = a_blk > b_blk || a_ln > b_ln || a_ms > b_ms;
        assert_eq!(
            crate::ratchet::crate_violates_limit(&limit, &actual),
            regressed
        );
    }

    #[kani::proof]
    fn kani_ratchet_forbid_drop_fails_closed() {
        let actual_forbid: bool = kani::any();
        let actual_blocks: u64 = kani::any();
        let (limit, actual) = make_crate_pair(true, actual_forbid, 0, actual_blocks, 0, 0, 0, 0);
        let expect_fail = !actual_forbid || actual_blocks > 0;
        assert_eq!(
            crate::ratchet::crate_violates_limit(&limit, &actual),
            expect_fail
        );
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn kani_lexer_forbid_attr_exact_match() {
        use crate::lexer::{Token, TokenKind};
        const VOCAB: [&str; 8] = ["#", "!", "[", "forbid", "(", "unsafe_code", ")", "other"];
        let mut idxs = [0u8; 7];
        for slot in &mut idxs {
            *slot = kani::any::<u8>() & 7;
        }
        let tokens = [
            Token {
                kind: TokenKind::Punct,
                text: VOCAB[idxs[0] as usize],
                line: 1,
                start: 0,
                end: 0,
            },
            Token {
                kind: TokenKind::Punct,
                text: VOCAB[idxs[1] as usize],
                line: 1,
                start: 0,
                end: 0,
            },
            Token {
                kind: TokenKind::Punct,
                text: VOCAB[idxs[2] as usize],
                line: 1,
                start: 0,
                end: 0,
            },
            Token {
                kind: TokenKind::Ident,
                text: VOCAB[idxs[3] as usize],
                line: 1,
                start: 0,
                end: 0,
            },
            Token {
                kind: TokenKind::Punct,
                text: VOCAB[idxs[4] as usize],
                line: 1,
                start: 0,
                end: 0,
            },
            Token {
                kind: TokenKind::Ident,
                text: VOCAB[idxs[5] as usize],
                line: 1,
                start: 0,
                end: 0,
            },
            Token {
                kind: TokenKind::Punct,
                text: VOCAB[idxs[6] as usize],
                line: 1,
                start: 0,
                end: 0,
            },
        ];
        let exact = idxs == [0, 1, 2, 3, 4, 5, 6];
        assert_eq!(has_forbid_unsafe_code(&tokens), exact);
    }
}
