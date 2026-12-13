"""Model evaluation on a held-out labelled split."""
from __future__ import annotations

import numpy as np
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score)


def evaluate(y_true: np.ndarray, anomaly_score: np.ndarray, threshold: float, profiles: list[str] | None = None) -> dict:
    """anomaly_score: higher = more anomalous. Predicted anomaly when score >= threshold."""
    y_pred = (anomaly_score >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    out = {
        "n_test": int(len(y_true)), "n_anomalies": int(y_true.sum()),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, anomaly_score)), 4) if len(set(y_true)) > 1 else None,
        "pr_auc": round(float(average_precision_score(y_true, anomaly_score)), 4) if len(set(y_true)) > 1 else None,
        "false_positive_rate": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "threshold": round(float(threshold), 4),
    }
    if profiles is not None:
        per = {}
        prof = np.array(profiles)
        for p in sorted(set(profiles)):
            mask = prof == p
            per[p] = {"n": int(mask.sum()), "flagged_rate": round(float(y_pred[mask].mean()), 4)}
        out["per_profile"] = per
    return out
