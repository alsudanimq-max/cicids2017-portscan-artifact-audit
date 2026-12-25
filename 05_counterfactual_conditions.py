"""Conditions C0-C4 on the initial external capture (locked model and threshold)."""
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from detector_common import (BENIGN, FLOWS, RULES, THRESHOLD, attack_mask,
                             clopper_pearson, load, score, swap_flags)

CONDITIONS = {  # name: (PCAP variant, SYN/PSH swap)
    "C0 current extractor (as published)": ("orig", False),
    "C1 + wire padding only (trailer)": ("wire", False),
    "C2 + padding counted as payload": ("payload", False),
    "C3 + SYN/PSH swap only": ("orig", True),
    "C4 + padding-as-payload + SYN/PSH swap": ("payload", True),
}


def run(variant, swap):
    folder = FLOWS / variant
    prep = swap_flags if swap else (lambda d, X: X)
    benign = np.concatenate([score(prep(*load(folder / f"{s}.pcap_Flow.csv"))) for s in BENIGN])
    attacks = {}
    for stem, (name, attacker, target, proto) in RULES.items():
        d, X = load(folder / f"{stem}.pcap_Flow.csv")
        keep = attack_mask(d, attacker, target, proto)
        attacks[name] = score(prep(d[keep], X[keep]))
    return benign, attacks


rows = []
for name, (variant, swap) in CONDITIONS.items():
    benign, attacks = run(variant, swap)
    att = np.concatenate(list(attacks.values()))
    fp, tp = int((benign >= THRESHOLD).sum()), int((att >= THRESHOLD).sum())
    truth = np.r_[np.zeros(len(benign)), np.ones(len(att))]
    row = {"condition": name, "benign_n": len(benign), "FP": fp, "FPR": fp / len(benign) * 100,
           "attack_n": len(att), "TP": tp, "recall_all": tp / len(att) * 100,
           "AUC": roc_auc_score(truth, np.r_[benign, att])}
    row.update({scan: (p >= THRESHOLD).mean() * 100 for scan, p in attacks.items()})
    row["recall_CI"] = "%.2f-%.2f" % clopper_pearson(tp, len(att))
    row["FPR_CI"] = "%.2f-%.2f" % clopper_pearson(fp, len(benign))
    rows.append(row)

result = pd.DataFrame(rows)
print(result.round(3).T.to_string())
result.to_csv("counterfactual_extraction_emulation.csv", index=False)
