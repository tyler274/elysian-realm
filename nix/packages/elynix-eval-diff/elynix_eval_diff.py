#!/usr/bin/env python3
"""Black-box differential oracle comparing host `nix eval --json` vs `elynix-eval`."""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
from typing import Any

# Each entry is (case_name, nix_expression).
# Covers language constructs (let/with/inherit/rec/dotted/dynamic/lambdas/
# patterns/indented strings/interpolation/if/assert/operators) and core builtins.
CASES: list[tuple[str, str]] = [
    ("int_arith_precedence", "1 + 2 * 3 - 4 / 2"),
    ("float_arith", "1.5 + 2.5 * 2"),
    ("unary_neg_and_not", "{ n = -(3 + 4); t = !false; f = !true; }"),
    ("bool_short_circuit", "[ (false && throw \"no\") (true || throw \"no\") (false -> throw \"no\") (true -> false) ]"),
    ("comparison_ops", "[ (1 < 2) (2 <= 2) (3 > 2) (2 >= 3) (1 == 1) (1 != 2) ]"),
    ("list_concat_assoc", "[ 1 2 ] ++ [ 3 ] ++ [ 4 5 ]"),
    ("attr_update_precedence", "{ a = 1; b = 2; } // { b = 20; c = 30; }"),
    ("let_mutual_recursion", "let a = b + 1; b = 41; in a"),
    ("with_shadowed_by_let", "let x = 10; env = { x = 1; y = 2; }; in with env; x + y"),
    ("inherit_and_inherit_from", "let x = 5; src = { y = 6; z = 7; }; in { inherit x; inherit (src) y z; }"),
    ("rec_dotted_and_dynamic", "let k = \"dyn\"; in rec { a.b = 1; a.c = a.b + 2; \"${k}\" = a.c * 3; }"),
    ("select_or_default", "let s = { a.b = 9; }; in [ (s.a.b or 0) (s.a.missing or 99) (s.nope.deep or 42) ]"),
    ("has_attr_op", "let s = { a.b = 1; }; in [ (s ? a) (s ? a.b) (s ? a.c) (s ? z.y) ]"),
    ("indented_string_dedent", "''\n    line1\n      line2 ''${escaped}\n    line3\n  ''"),
    ("nested_string_interp", "let n = \"world\"; in \"hello ${\"[${n}]\"}\""),
    ("lambda_pattern_defaults_at", "let f = { a, b ? a * 2, ... }@args: { sum = a + b; extra = args.c; }; in f { a = 5; c = 100; }"),
    ("lazy_list_head_tail", "let xs = [ 10 20 (throw \"boom\") ]; in { h = builtins.head xs; l = builtins.length xs; }"),
    ("builtin_tail_and_elem", "{ t = builtins.tail [ 1 2 3 ]; e1 = builtins.elem 2 [ 1 2 3 ]; e2 = builtins.elem 9 [ 1 2 3 ]; }"),
    ("builtin_map_filter", "builtins.map (x: x * 2) (builtins.filter (x: x > 2) [ 1 2 3 4 5 ])"),
    ("builtin_foldl_strict", "builtins.foldl' (acc: x: acc + x) 0 [ 1 2 3 4 5 6 ]"),
    ("builtin_attr_names_values", "let s = { b = 2; a = 1; c = 3; }; in { n = builtins.attrNames s; v = builtins.attrValues s; }"),
    ("builtin_get_has_attr", "let s = { foo = 42; }; in { g = builtins.getAttr \"foo\" s; h1 = builtins.hasAttr \"foo\" s; h2 = builtins.hasAttr \"bar\" s; }"),
    ("builtin_list_to_attrs", "builtins.listToAttrs [ { name = \"a\"; value = 1; } { name = \"b\"; value = 2; } { name = \"a\"; value = 99; } ]"),
    ("builtin_concat_strings_sep", "builtins.concatStringsSep \"-\" [ \"a\" \"b\" \"c\" ]"),
    ("builtin_substring_and_len", "{ s = builtins.substring 2 4 \"abcdefgh\"; l = builtins.stringLength \"hello\"; }"),
    ("builtin_typeof_and_isnull", "[ (builtins.typeOf null) (builtins.typeOf true) (builtins.typeOf 1) (builtins.typeOf 1.5) (builtins.typeOf \"x\") (builtins.typeOf []) (builtins.typeOf {}) (builtins.typeOf (x: x)) (builtins.isNull null) (builtins.isNull 0) ]"),
    ("builtin_json_roundtrip", "builtins.fromJSON (builtins.toJSON { arr = [ 1 true false null \"hi\" ]; obj = { x = 42; }; })"),
    ("builtin_genlist_and_sort", "builtins.sort (a: b: a < b) (builtins.genList (i: 5 - i) 6)"),
    ("builtin_tryeval_assert", "[ (builtins.tryEval (assert true; 7)) (builtins.tryEval (assert false; 7)) (builtins.tryEval (throw \"e\")) ]"),
    ("builtin_mapattrs_removeattrs", "let s = builtins.mapAttrs (k: v: v * 10) { a = 1; b = 2; c = 3; }; in builtins.removeAttrs s [ \"b\" ]"),
    ("builtin_concatlists_any_all", "{ c = builtins.concatLists [ [ 1 2 ] [] [ 3 ] ]; a1 = builtins.any (x: x == 2) [ 1 2 3 ]; a2 = builtins.all (x: x > 0) [ 1 2 3 ]; }"),
]


def json_strict_equal(a: Any, b: Any) -> bool:
    """Structural JSON equality that distinguishes bool from int."""
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        if math.isnan(a) or math.isnan(b):
            return False
        return a == b
    if isinstance(a, list):
        return len(a) == len(b) and all(json_strict_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        if set(a.keys()) != set(b.keys()):
            return False
        return all(json_strict_equal(a[k], b[k]) for k in a)
    return a == b


def run_nix(expr: str) -> Any:
    proc = subprocess.run(
        ["nix", "eval", "--offline", "--json", "--expr", expr],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"host nix eval failed ({proc.returncode}): {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def run_probe(probe: str, expr: str) -> Any:
    proc = subprocess.run(
        [probe, "--expr", expr],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"eval_probe failed ({proc.returncode}): {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def cmd_run(args: argparse.Namespace) -> int:
    passed = 0
    failed = 0
    for name, expr in CASES:
        try:
            want = run_nix(expr)
            got = run_probe(args.probe, expr)
            if json_strict_equal(want, got):
                passed += 1
                print(f"PASS {name}")
            else:
                failed += 1
                print(f"FAIL {name}\n  want: {json.dumps(want, sort_keys=True)}\n  got:  {json.dumps(got, sort_keys=True)}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"ERROR {name}: {exc}")
    print(f"\nSUMMARY: {passed}/{len(CASES)} passed, {failed} failed")
    return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    run_p = sub.add_parser("run", help="run differential evaluation checks")
    run_p.add_argument("--probe", required=True, help="path to eval_probe binary")
    args = parser.parse_args()
    if args.cmd == "run":
        return cmd_run(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
