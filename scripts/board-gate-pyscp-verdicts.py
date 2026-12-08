#!/usr/bin/env python3
"""Snapshot Python SCP verdicts for the board-gate fixtures (differential test input).

Usage: python3 scripts/board-gate-pyscp-verdicts.py <path-to-SCP-checkout> <cases.json> <out.json>

Runs scp_utils.inspect from the given SCP checkout on every case input. For a
two-field case it records the strongest tier over field A, field B and their
newline join (the board's read-time composite). Output maps case id -> tier.
Only tiers are written: no payload bytes. Standard library plus the SCP checkout.
"""
import json
import os
import subprocess
import sys

RANK = {"clean": 0, "hostile_ux": 0, "reversal": 1, "injection": 2}


def main() -> None:
    scp_root, src, out = sys.argv[1], sys.argv[2], sys.argv[3]
    sys.path.insert(0, os.path.join(scp_root, "src"))
    os.environ["SCP_ENCOUNTER_AUTO_LOG"] = "0"
    from scp import scp_utils  # noqa: E402

    commit = subprocess.run(["git", "-C", scp_root, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    with open(src, encoding="utf-8") as fh:
        cases = json.load(fh)
    verdicts = {}
    for group in ("hand_cases", "cross_attack", "cross_benign"):
        for case in cases[group]:
            inp = case.get("input_concrete", case["input"])
            texts = [inp] if isinstance(inp, str) else list(inp.values()) + ["\n".join(inp.values())]
            tiers = [scp_utils.inspect(t).get("tier") for t in texts]
            verdicts[case["id"]] = max(tiers, key=lambda t: RANK.get(t, 3))
    with open(out, "w", encoding="utf-8") as fh:
        json.dump({"scp_commit": commit, "seed": cases["seed"], "verdicts": verdicts}, fh, indent=0, sort_keys=True)
        fh.write("\n")


if __name__ == "__main__":
    main()
