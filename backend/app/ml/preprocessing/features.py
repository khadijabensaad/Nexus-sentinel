"""Feature extraction + normalization for per-host traffic windows.

Raw counts are heavy-tailed, so every feature is log1p-transformed before
standard scaling. The scaler is fitted on NORMAL training data only, which
also gives the per-feature baseline (mean/std) used for explanations.
"""
from __future__ import annotations

import numpy as np

FEATURE_NAMES = [
    "packets", "bytes", "connections", "syn_ack_ratio", "dns_queries",
    "unique_dsts", "unique_dst_ports", "avg_duration_s", "bytes_per_packet",
]

FEATURE_LABELS = {
    "packets": "Packet count", "bytes": "Traffic volume", "connections": "Connection frequency",
    "syn_ack_ratio": "SYN/ACK ratio", "dns_queries": "DNS request frequency",
    "unique_dsts": "Destination diversity", "unique_dst_ports": "Destination port diversity",
    "avg_duration_s": "Connection duration", "bytes_per_packet": "Bytes per packet",
}


def extract(row: dict) -> list[float]:
    packets = float(row.get("packets", 0))
    syn, ack = float(row.get("syn", 0)), float(row.get("ack", 0))
    return [
        packets,
        float(row.get("bytes", 0)),
        float(row.get("connections", 0)),
        syn / (ack + 1.0),
        float(row.get("dns_queries", 0)),
        float(row.get("unique_dsts", 0)),
        float(row.get("unique_dst_ports", 0)),
        float(row.get("avg_duration_s", 0)),
        float(row.get("bytes", 0)) / packets if packets else 0.0,
    ]


def transform(x: np.ndarray) -> np.ndarray:
    return np.log1p(np.clip(x, 0, None))


class Scaler:
    def __init__(self):
        self.mean_: np.ndarray | None = None
        self.std_: np.ndarray | None = None

    def fit(self, x: np.ndarray) -> "Scaler":
        t = transform(x)
        self.mean_ = t.mean(axis=0)
        self.std_ = t.std(axis=0) + 1e-6
        return self

    def apply(self, x: np.ndarray) -> np.ndarray:
        return (transform(x) - self.mean_) / self.std_


def explain(z_row: np.ndarray, raw_row: list[float], baseline_raw_median: list[float], top: int = 3) -> list[dict]:
    """Rank features by absolute deviation (z-score) from the normal baseline."""
    order = np.argsort(-np.abs(z_row))[:top]
    out = []
    for i in order:
        name = FEATURE_NAMES[i]
        out.append({
            "feature": name, "label": FEATURE_LABELS[name], "z": round(float(z_row[i]), 2),
            "value": round(float(raw_row[i]), 3), "baseline_median": round(float(baseline_raw_median[i]), 3),
            "direction": "above" if z_row[i] > 0 else "below",
        })
    return out
