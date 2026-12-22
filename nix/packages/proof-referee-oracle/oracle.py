#!/usr/bin/env python3
"""Oracle driver for elysian-proof-referee (lean4export NDJSON 3.1.0)."""

import argparse
import json
import os
import subprocess
import sys
import tempfile

META = '{"meta":{"format":{"version":"3.1.0"},"lean":{"version":"4.35.0"}}}\n'

CHALLENGE_NDJSON = (
    META
    + '{"in":1,"str":{"pre":0,"str":"boot_verified"}}\n'
    + '{"in":2,"str":{"pre":0,"str":"u"}}\n'
    + '{"in":3,"str":{"pre":0,"str":"P"}}\n'
    + '{"il":1,"param":2}\n'
    + '{"ie":1,"sort":1}\n'
    + '{"ie":2,"bvar":0}\n'
    + '{"ie":3,"forallE":{"name":3,"type":1,"body":2}}\n'
    + '{"thm":{"name":1,"levelParams":[2],"type":3}}\n'
)


def make_solution_ndjson(axiom_name: str = "propext") -> str:
    return (
        META
        + '{"in":1,"str":{"pre":0,"str":"boot_verified"}}\n'
        + '{"in":2,"str":{"pre":0,"str":"v"}}\n'
        + '{"in":3,"str":{"pre":0,"str":"Q"}}\n'
        + f'{{"in":4,"str":{{"pre":0,"str":"{axiom_name}"}}}}\n'
        + '{"in":5,"str":{"pre":0,"str":"helper_step"}}\n'
        + '{"il":1,"param":2}\n'
        + '{"ie":1,"sort":1}\n'
        + '{"ie":2,"bvar":0}\n'
        + '{"ie":3,"forallE":{"name":3,"type":1,"body":2}}\n'
        + '{"ie":4,"const":{"name":4,"us":[]}}\n'
        + '{"ie":5,"const":{"name":5,"us":[]}}\n'
        + '{"axiom":{"name":4,"levelParams":[],"type":1}}\n'
        + '{"thm":{"name":5,"levelParams":[],"type":1,"value":4}}\n'
        + '{"thm":{"name":1,"levelParams":[2],"type":3,"value":5}}\n'
    )


MUTATED_STATEMENT_NDJSON = (
    META
    + '{"in":1,"str":{"pre":0,"str":"boot_verified"}}\n'
    + '{"in":2,"str":{"pre":0,"str":"u"}}\n'
    + '{"ie":1,"sort":0}\n'
    + '{"thm":{"name":1,"levelParams":[2],"type":1,"value":1}}\n'
)

CYCLIC_DEP_NDJSON = (
    META
    + '{"in":1,"str":{"pre":0,"str":"boot_verified"}}\n'
    + '{"in":2,"str":{"pre":0,"str":"u"}}\n'
    + '{"in":3,"str":{"pre":0,"str":"P"}}\n'
    + '{"in":4,"str":{"pre":0,"str":"cycle_peer"}}\n'
    + '{"il":1,"param":2}\n'
    + '{"ie":1,"sort":1}\n'
    + '{"ie":2,"bvar":0}\n'
    + '{"ie":3,"forallE":{"name":3,"type":1,"body":2}}\n'
    + '{"ie":4,"const":{"name":4,"us":[]}}\n'
    + '{"ie":5,"const":{"name":1,"us":[]}}\n'
    + '{"thm":{"name":1,"levelParams":[2],"type":3,"value":4}}\n'
    + '{"thm":{"name":4,"levelParams":[],"type":1,"value":5}}\n'
)


def run_oracle(binary: str) -> dict:
    """Execute positive check, 4-way negative gates, atlas, and kernel probe."""
    with tempfile.TemporaryDirectory(prefix="proof-referee-oracle-") as tmp:
        ch_path = os.path.join(tmp, "challenge.ndjson")
        pos_path = os.path.join(tmp, "solution_ok.ndjson")
        mut_path = os.path.join(tmp, "solution_mutated.ndjson")
        cust_path = os.path.join(tmp, "solution_custom_ax.ndjson")
        sorry_path = os.path.join(tmp, "solution_sorry.ndjson")
        cyc_path = os.path.join(tmp, "solution_cycle.ndjson")

        for path, body in (
            (ch_path, CHALLENGE_NDJSON),
            (pos_path, make_solution_ndjson("propext")),
            (mut_path, MUTATED_STATEMENT_NDJSON),
            (cust_path, make_solution_ndjson("evilCustomAxiom")),
            (sorry_path, make_solution_ndjson("sorryAx")),
            (cyc_path, CYCLIC_DEP_NDJSON),
        ):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body)

        def invoke_check(sol_path: str) -> tuple[int, dict]:
            proc = subprocess.run(
                [binary, "check", "--challenge", ch_path, "--solution", sol_path, "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.returncode, json.loads(proc.stdout.strip())

        pos_rc, pos_out = invoke_check(pos_path)
        mut_rc, mut_out = invoke_check(mut_path)
        cust_rc, cust_out = invoke_check(cust_path)
        sorry_rc, sorry_out = invoke_check(sorry_path)
        cyc_rc, cyc_out = invoke_check(cyc_path)

        atlas_proc = subprocess.run(
            [binary, "atlas", "--input", pos_path, "--format", "json"],
            capture_output=True,
            text=True,
            check=True,
        )
        atlas = json.loads(atlas_proc.stdout.strip())

        self_test_proc = subprocess.run(
            [binary, "self-test"],
            capture_output=True,
            text=True,
            check=True,
        )
        self_test = json.loads(self_test_proc.stdout.strip())

        probe_proc = subprocess.run(
            [binary, "probe-kernels", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        kernels = json.loads(probe_proc.stdout.strip())

        checks = {
            "positive_accepted": pos_rc == 0 and pos_out.get("ok") is True,
            "mutated_statement_rejected": (
                mut_rc != 0
                and mut_out.get("ok") is False
                and "statement mismatch" in mut_out.get("error", "")
            ),
            "custom_axiom_rejected": (
                cust_rc != 0
                and cust_out.get("ok") is False
                and "evilCustomAxiom" in cust_out.get("error", "")
            ),
            "sorry_ax_rejected": (
                sorry_rc != 0
                and sorry_out.get("ok") is False
                and "sorryAx" in sorry_out.get("error", "")
            ),
            "cycle_rejected": (
                cyc_rc != 0
                and cyc_out.get("ok") is False
                and "cyclic declaration dependency" in cyc_out.get("error", "")
            ),
            "atlas_ok": (
                atlas.get("format_version") == "3.1.0"
                and len(atlas.get("theorems", [])) == 2
            ),
            "self_test_ok": self_test.get("all_ok") is True,
        }
        return {
            "all_ok": all(checks.values()),
            "checks": checks,
            "positive_axioms": pos_out.get("axioms_used", []),
            "kernels": kernels,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, help="Path to elysian-proof-referee binary")
    args = parser.parse_args()

    result = run_oracle(args.bin)
    print(json.dumps(result, indent=2))
    return 0 if result["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
