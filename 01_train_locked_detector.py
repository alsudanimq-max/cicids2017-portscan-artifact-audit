"""Train the locked 15-feature Random Forest PortScan detector on CIC-IDS2017.

Usage: python 01_train_locked_detector.py <Friday-...-PortScan.pcap_ISCX.csv> <out.joblib>

Records keep their original order and are cut into ten consecutive blocks:
1-6 training, 7-8 validation, 9-10 holdout. Features and threshold use blocks 1-8 only;
the constant-column check uses the whole cleaned table.
"""
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             fbeta_score, precision_score, recall_score)

SEED = 42


def forest():
    return RandomForestClassifier(n_estimators=100, class_weight="balanced_subsample",
                                  random_state=SEED, n_jobs=-1)


def main(csv_path, out_path):
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = df.columns.str.strip()
    raw = len(df)
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    df = df.drop_duplicates().reset_index(drop=True)
    print(f"rows: {raw} raw -> {len(df)} after removing invalid and duplicate rows")

    X = df.drop(columns=["Label"])
    y = df["Label"].map({"BENIGN": 0, "PortScan": 1})
    X = X.drop(columns=X.columns[X.nunique(dropna=False) <= 1])
    print("usable features:", X.shape[1])

    block = np.arange(len(df)) * 10 // len(df) + 1
    train, val = block <= 6, (block == 7) | (block == 8)
    dev, test = block <= 8, block >= 9
    print("train / validation / test:", train.sum(), val.sum(), test.sum())

    # Feature selection on the training blocks
    selector = forest().fit(X[train], y[train])
    imp = pd.DataFrame({"Feature": X.columns, "Importance": selector.feature_importances_})
    features = imp.sort_values("Importance", ascending=False).head(15)["Feature"].tolist()
    print("features:", features)

    # Threshold: maximum validation F2, ties resolved by proximity to 0.50
    p_val = forest().fit(X.loc[train, features], y[train]).predict_proba(X.loc[val, features])[:, 1]
    grid = np.round(np.arange(0.05, 0.951, 0.01), 2)
    f2 = np.array([fbeta_score(y[val], p_val >= t, beta=2, zero_division=0) for t in grid])
    best = grid[np.isclose(f2, f2.max())]
    threshold = float(min(best, key=lambda t: (abs(t - 0.5), t)))
    print("locked threshold:", threshold)

    # Refit on training + validation, then evaluate once on the ordered holdout
    model = forest().fit(X.loc[dev, features], y[dev])
    pred = (model.predict_proba(X.loc[test, features])[:, 1] >= threshold).astype(int)
    for name, fn in [("accuracy", accuracy_score), ("precision", precision_score),
                     ("recall", recall_score), ("F1", f1_score)]:
        print(f"{name}: {fn(y[test], pred) * 100:.3f}%")
    print("confusion matrix:\n", confusion_matrix(y[test], pred))

    joblib.dump({"model": model, "selected_features": features,
                 "decision_threshold": threshold,
                 "label_mapping": {"BENIGN": 0, "PortScan": 1}}, out_path)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
