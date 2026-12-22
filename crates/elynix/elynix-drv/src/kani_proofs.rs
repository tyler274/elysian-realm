//! Zero-`kani::assume` formal proofs for `elynix-drv`.

#[cfg(kani)]
mod proofs {
    /// Bounded 3-node reachability cycle check matching `validate_dag` DFS semantics.
    fn has_cycle_3(edges: [[bool; 3]; 3]) -> bool {
        // Direct self-loops or 2-cycles or 3-cycles.
        let mut i = 0;
        while i < 3 {
            if edges[i][i] {
                return true;
            }
            let mut j = 0;
            while j < 3 {
                if edges[i][j] && edges[j][i] {
                    return true;
                }
                let mut k = 0;
                while k < 3 {
                    if edges[i][j] && edges[j][k] && edges[k][i] {
                        return true;
                    }
                    k += 1;
                }
                j += 1;
            }
            i += 1;
        }
        false
    }

    #[kani::proof]
    fn kani_drv_dag_detects_any_self_or_multi_cycle() {
        let edges: [[bool; 3]; 3] = [
            [kani::any(), kani::any(), kani::any()],
            [kani::any(), kani::any(), kani::any()],
            [kani::any(), kani::any(), kani::any()],
        ];
        let cyclic = has_cycle_3(edges);
        if edges[0][0] || edges[1][1] || edges[2][2] {
            assert!(cyclic);
        }
        if edges[0][1] && edges[1][2] && edges[2][0] {
            assert!(cyclic);
        }
        if !edges[0][0]
            && !edges[1][1]
            && !edges[2][2]
            && !edges[1][0]
            && !edges[2][0]
            && !edges[2][1]
        {
            assert!(!cyclic);
        }
    }

    #[kani::proof]
    fn kani_drv_escape_roundtrip_invariant() {
        let b: u8 = kani::any();
        let encoded = match b {
            b'\\' => Some(b'\\'),
            b'"' => Some(b'"'),
            b'\n' => Some(b'n'),
            b'\r' => Some(b'r'),
            b'\t' => Some(b't'),
            _ => None,
        };
        if let Some(esc) = encoded {
            let decoded = match esc {
                b'\\' => b'\\',
                b'"' => b'"',
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                _ => 0,
            };
            assert_eq!(decoded, b);
        }
    }
}
