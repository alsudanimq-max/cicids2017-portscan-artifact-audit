"""Conditions C0 and C4 on the replication round (Blocks A and C, extra benign captures)."""
import re

import pandas as pd

from detector_common import (FLOWS, THRESHOLD, attack_mask, clopper_pearson,
                             load, score, swap_flags)

ATTACKER, TARGET = "192.168.10.1", "192.168.10.2"
NAME = re.compile(r"(A|C)_(?:(T\d)_)?(\w+?)_rep(\d)")

rows = []
for cond, (variant, swap) in {"C0": ("orig", False), "C4": ("payload", True)}.items():
    for path in sorted((FLOWS / f"round2_{variant}").glob("*.csv")):
        stem = path.name.replace(".pcap_Flow.csv", "")
        d, X = load(path)
        if stem.startswith("benign"):
            block, scan, rep = "benign", stem, ""
        else:
            blk, timing, scan, rep = NAME.match(stem).groups()
            block = blk + (f"-{timing}" if timing else "")
            keep = attack_mask(d, ATTACKER, TARGET, 17 if scan == "udp" else 6)
            d, X = d[keep], X[keep]
        p = score(swap_flags(d, X) if swap else X)
        rows.append({"cond": cond, "block": block, "scan": scan, "rep": rep,
                     "n": len(p), "flag": int((p >= THRESHOLD).sum())})

R = pd.DataFrame(rows)
R["rate"] = R.flag / R.n * 100
R.to_csv("round2_counterfactual.csv", index=False)
A = R[R.block == "A"]
print(A.groupby(["cond", "scan"]).rate.agg(["mean", "std", "min", "max"]).round(2).to_string())
for cond in ["C0", "C4"]:
    for label, g in [("benign FPR", R[(R.cond == cond) & (R.block == "benign")]),
                     ("Block A recall, all attacks", A[A.cond == cond]),
                     ("Block A recall, SYN+Connect", A[(A.cond == cond) & A.scan.isin(["syn", "connect"])])]:
        k, n = int(g.flag.sum()), int(g.n.sum())
        lo, hi = clopper_pearson(k, n)
        print(f"{cond} {label}: {k}/{n} = {k / n * 100:.2f}% (95% CI {lo:.2f}-{hi:.2f})")
