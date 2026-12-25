"""Shared helpers: locked-model loading, flow-CSV loading and attack-flow selection.

Set the environment variable DATA_ROOT to the project folder; the layout is in the README.
"""
import os
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy.stats import beta

DATA_ROOT = Path(os.environ.get("DATA_ROOT", "."))
EXPERIMENTS = DATA_ROOT / "06_Experiments"
FLOWS = EXPERIMENTS / "Data" / "External" / "Flow_CSV_PaddingEmulation_20261108"
MODEL_PATH = EXPERIMENTS / "Models" / "locked_final_portscan_detector.joblib"

# Column names that differ between CIC-IDS2017 CSVs and the current CICFlowMeter build
ALIASES = {
    "Fwd Segment Size Avg": "Avg Fwd Segment Size",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets",
    "Packet Length Max": "Max Packet Length",
}

# Initial capture: file stem -> (scan type, attacker IP, target IP, IP protocol)
RULES = {
    "fin": ("FIN", "192.168.56.102", "192.168.56.101", 6),
    "null": ("NULL", "192.168.56.102", "192.168.56.101", 6),
    "syn": ("TCP SYN", "192.168.10.1", "192.168.10.2", 6),
    "tcp": ("TCP Connect", "192.168.56.1", "192.168.56.101", 6),
    "udp": ("UDP", "192.168.10.1", "192.168.10.2", 17),
    "xmas": ("XMAS", "192.168.56.102", "192.168.56.101", 6),
}
BENIGN = ["benign_session_01_idle_background", "benign_session_02_web_browsing"]

_bundle = joblib.load(MODEL_PATH)
MODEL = _bundle["model"]
FEATURES = list(_bundle["selected_features"])
THRESHOLD = float(_bundle["decision_threshold"])
_ATTACK = list(MODEL.classes_).index(1)


def clopper_pearson(k, n):
    """Exact 95% binomial interval, in percent."""
    lo = 0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1 if k == n else beta.ppf(0.975, k + 1, n - k)
    return lo * 100, hi * 100


def load(path):
    """Return (all columns, model features) for the rows with valid features."""
    d = pd.read_csv(path, low_memory=False)
    d.columns = d.columns.str.strip()
    d = d.rename(columns={a: b for a, b in ALIASES.items() if b not in d})
    X = d[FEATURES].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)
    ok = X.notna().all(axis=1)
    return d[ok], X[ok]


def attack_mask(d, attacker, target, protocol):
    """Flows between the scan endpoints, in either direction, for one protocol."""
    fwd = (d["Src IP"] == attacker) & (d["Dst IP"] == target)
    bwd = (d["Src IP"] == target) & (d["Dst IP"] == attacker)
    return (d["Protocol"] == protocol) & (fwd | bwd)


def swap_flags(d, X):
    """Emulate the CIC-IDS2017 SYN/PSH swap: PSH Flag Count := SYN Flag Count."""
    X = X.copy()
    X["PSH Flag Count"] = pd.to_numeric(d.loc[X.index, "SYN Flag Count"])
    return X


def score(X):
    return MODEL.predict_proba(X)[:, _ATTACK] if len(X) else np.array([])
