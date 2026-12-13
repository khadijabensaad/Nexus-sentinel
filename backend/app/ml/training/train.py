"""Train + evaluate the Isolation Forest anomaly detector.

Semi-supervised protocol:
  1. split the labelled dataset 70/30 (stratified),
  2. fit the scaler and Isolation Forest on NORMAL rows of the training split,
  3. pick the decision threshold as the 99th percentile of training-normal scores
     (target ≈1 % false positives — no test labels are used to tune it),
  4. evaluate on the untouched 30 % test split.

Baseline calibration (optional, `observed=`): per-host windows observed on the
monitored network are treated as that network's normal baseline. 70 % join the
normal training set; the other 30 % are held out to measure the false-positive
rate on this network's own traffic (reported as metrics.observed_baseline).
This addresses domain shift: roles absent from the synthetic profiles (resolvers,
switches, monitoring hosts…) would otherwise be flagged constantly.

CLI:  python -m app.ml.training.train [--csv my_windows.csv] [--out DIR]
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split

from app.ml.datasets.generator import DATASET_CARD, generate
from app.ml.evaluation.evaluate import evaluate
from app.ml.preprocessing.features import FEATURE_NAMES, Scaler, extract


def build_matrix(df: pd.DataFrame) -> np.ndarray:
    return np.array([extract(r) for r in df.to_dict("records")], dtype=float)


def train(df: pd.DataFrame | None = None, out_dir: str | Path = "app/ml/models", n_estimators: int = 200,
          seed: int = 42, dataset_card: dict | None = None, observed: list[dict] | None = None,
          observed_source: str = "observed network windows") -> dict:
    df = df if df is not None else generate(seed=seed)
    card = dataset_card or {**DATASET_CARD, "rows": int(len(df)), "seed": seed}
    if "label" not in df.columns:
        raise ValueError("dataset needs a 'label' column (0 normal, 1 anomaly)")
    train_df, test_df = train_test_split(df, test_size=0.3, random_state=seed, stratify=df["label"])
    normal = train_df[train_df["label"] == 0]
    obs_hold = None
    if observed:
        obs = pd.DataFrame(observed)
        obs_train = obs.sample(frac=0.7, random_state=seed)
        obs_hold = obs.drop(obs_train.index)
        # weight the network's own baseline to ~35 % of the normal set (bootstrap resampling), otherwise a few
        # hundred observed windows are drowned by thousands of synthetic ones and stay "sparse" to the forest
        target = max(len(obs_train), int(0.35 / 0.65 * len(normal)))
        boot = obs_train.sample(n=target, replace=True, random_state=seed)
        normal = pd.concat([normal, boot.assign(label=0, profile="observed")], ignore_index=True)
        card = {**card, "calibration": {"source": observed_source, "windows": int(len(obs)),
                                        "train": int(len(obs_train)), "holdout": int(len(obs_hold))}}
    x_norm = build_matrix(normal)
    scaler = Scaler().fit(x_norm)
    model = IsolationForest(n_estimators=n_estimators, contamination="auto", random_state=seed)
    model.fit(scaler.apply(x_norm))

    train_scores = -model.score_samples(scaler.apply(x_norm))  # higher = more anomalous
    threshold = float(np.percentile(train_scores, 99))
    x_test = build_matrix(test_df)
    test_scores = -model.score_samples(scaler.apply(x_test))
    metrics = evaluate(test_df["label"].to_numpy(), test_scores, threshold,
                       test_df["profile"].tolist() if "profile" in test_df else None)

    if obs_hold is not None and len(obs_hold):
        hold_scores = -model.score_samples(scaler.apply(build_matrix(obs_hold)))
        metrics["observed_baseline"] = {"holdout_windows": int(len(obs_hold)),
                                        "false_positive_rate": round(float((hold_scores >= threshold).mean()), 4)}
    version = "iforest-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")[:-3]
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{version}.joblib"
    bundle = {
        "model": model, "scaler_mean": scaler.mean_, "scaler_std": scaler.std_, "threshold": threshold,
        "feature_names": FEATURE_NAMES, "baseline_median": np.median(x_norm, axis=0).tolist(),
        "score_p50": float(np.percentile(train_scores, 50)), "score_max": float(np.max(test_scores)),
        "version": version,
    }
    joblib.dump(bundle, path)
    return {"version": version, "path": str(path), "metrics": metrics, "dataset": card,
            "params": {"algorithm": "IsolationForest", "n_estimators": n_estimators, "seed": seed,
                       "threshold_rule": "99th percentile of training-normal anomaly scores",
                       "train_rows_normal": int(len(normal)), "test_rows": int(len(test_df))},
            "feature_names": FEATURE_NAMES}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--csv", help="labelled CSV with per-host window columns + label (+ optional profile)")
    ap.add_argument("--out", default="app/ml/models")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    df = pd.read_csv(args.csv) if args.csv else None
    card = {"name": Path(args.csv).name, "type": "user-supplied CSV"} if args.csv else None
    result = train(df, args.out, seed=args.seed, dataset_card=card)
    print(json.dumps({k: v for k, v in result.items() if k != "feature_names"}, indent=2, default=str))


if __name__ == "__main__":
    main()
