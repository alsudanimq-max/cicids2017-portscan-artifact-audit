"""Attack-only check: force PSH Flag Count to 1 in original and padded flows."""
import pandas as pd

from detector_common import FLOWS, RULES, THRESHOLD, attack_mask, load, score

rows = []
for variant in ["orig", "payload"]:
    for psh in ["as extracted", "set to 1"]:
        for stem, (name, attacker, target, proto) in RULES.items():
            d, X = load(FLOWS / variant / f"{stem}.pcap_Flow.csv")
            X = X[attack_mask(d, attacker, target, proto)].copy()
            if psh == "set to 1":
                X["PSH Flag Count"] = 1
            p = score(X)
            rows.append({"padding": variant, "psh": psh, "scan": name, "n": len(p),
                         "recall": (p >= THRESHOLD).mean() * 100, "meanp": p.mean()})

result = pd.DataFrame(rows)
print(result.pivot_table(index="scan", columns=["padding", "psh"], values="recall").round(1).to_string())
result.to_csv("factorial_padding_psh.csv", index=False)
