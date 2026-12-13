"""AI threat detection service: model registry, scoring, explanations."""
from __future__ import annotations

import threading
from pathlib import Path

import joblib
import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.ml.preprocessing.features import explain, extract, transform
from app.ml.training.train import train
from app.models import AIPrediction, MLModel, TrafficEvent
from app.services.events import emit_alert
from app.websocket.manager import manager

_lock = threading.Lock()
_cache: dict = {}


def model_to_dict(m: MLModel) -> dict:
    return {"id": m.id, "version": m.version, "algorithm": m.algorithm, "created_at": m.created_at,
            "dataset": m.dataset, "params": m.params, "metrics": m.metrics, "feature_names": m.feature_names,
            "is_active": m.is_active}


def observed_windows(db: Session, origin: str, hours: int = 24, limit: int = 5000) -> list[dict]:
    """Recent per-host windows of a mode, excluding windows the current model already flagged."""
    from datetime import datetime, timedelta, timezone

    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    flagged = {p.traffic_event_id for p in db.scalars(select(AIPrediction).where(
        AIPrediction.origin == origin, AIPrediction.is_anomaly.is_(True), AIPrediction.ts >= since))}
    rows = []
    for e in db.scalars(select(TrafficEvent).where(TrafficEvent.origin == origin, TrafficEvent.ts >= since)
                        .order_by(TrafficEvent.ts.desc()).limit(limit)):
        if e.id in flagged:
            continue
        rows.append({c: getattr(e, c) for c in ("packets", "bytes", "connections", "syn", "ack", "dns_queries",
                                                 "unique_dsts", "unique_dst_ports", "avg_duration_s")})
    return rows


def train_and_register(db: Session, seed: int = 42, activate: bool = True, observed: list[dict] | None = None,
                       observed_source: str = "observed network windows") -> MLModel:
    result = train(out_dir=get_settings().model_dir, seed=seed, observed=observed, observed_source=observed_source)
    m = MLModel(version=result["version"], dataset=result["dataset"], params=result["params"],
                metrics=result["metrics"], feature_names=result["feature_names"], path=result["path"])
    db.add(m)
    db.commit()
    if activate:
        activate_model(db, m.id)
    manager.publish("system", "model_trained", model_to_dict(m))
    return m


def activate_model(db: Session, model_id: int) -> MLModel:
    for m in db.scalars(select(MLModel)):
        m.is_active = m.id == model_id
    db.commit()
    _cache.clear()
    return db.get(MLModel, model_id)


def active_bundle(db: Session) -> dict | None:
    with _lock:
        if "bundle" in _cache:
            return _cache["bundle"]
        m = db.scalar(select(MLModel).where(MLModel.is_active.is_(True)))
        if not m or not Path(m.path).exists():
            return None
        bundle = joblib.load(m.path)
        _cache["bundle"] = bundle
        return bundle


def _score(bundle: dict, rows: list[list[float]]) -> tuple[np.ndarray, np.ndarray]:
    x = np.array(rows, dtype=float)
    z = (transform(x) - bundle["scaler_mean"]) / bundle["scaler_std"]
    return -bundle["model"].score_samples(z), z


def normalized(bundle: dict, s: float) -> float:
    """Map raw score to 0..1 where threshold → 0.5 (for display)."""
    t, p50 = bundle["threshold"], bundle["score_p50"]
    if s <= t:
        return round(max(0.0, 0.5 * (s - p50) / max(t - p50, 1e-6)), 3)
    return round(min(1.0, 0.5 + 0.5 * (s - t) / max(bundle["score_max"] - t, 1e-6)), 3)


def score_rows(db: Session, rows: list[dict]) -> list[dict]:
    bundle = active_bundle(db)
    if bundle is None:
        raise RuntimeError("No active model. Train one from AI Threat Detection → Train model.")
    feats = [extract(r) for r in rows]
    scores, z = _score(bundle, feats)
    out = []
    for i, r in enumerate(rows):
        out.append({"score": float(scores[i]), "normalized": normalized(bundle, float(scores[i])),
                    "is_anomaly": bool(scores[i] >= bundle["threshold"]),
                    "features": dict(zip(bundle["feature_names"], [round(v, 3) for v in feats[i]])),
                    "explanation": explain(z[i], feats[i], bundle["baseline_median"]),
                    "model_version": bundle["version"]})
    return out


def score_traffic_events(db: Session, events: list[TrafficEvent]) -> list[AIPrediction]:
    if not events or active_bundle(db) is None:
        return []
    rows = [{c: getattr(e, c) for c in ("packets", "bytes", "connections", "syn", "ack", "dns_queries",
                                        "unique_dsts", "unique_dst_ports", "avg_duration_s")} for e in events]
    results = score_rows(db, rows)
    preds = []
    for ev, r in zip(events, results):
        p = AIPrediction(origin=ev.origin, ts=ev.ts, asset_id=ev.asset_id, host_ip=ev.host_ip, traffic_event_id=ev.id,
                         score=r["normalized"], is_anomaly=r["is_anomaly"], features=r["features"],
                         explanation=r["explanation"], model_version=r["model_version"])
        db.add(p)
        preds.append(p)
    db.commit()
    for p in preds:
        manager.publish("traffic", "prediction", {"host_ip": p.host_ip, "score": p.score, "is_anomaly": p.is_anomaly,
                                                  "ts": p.ts}, p.origin)
        if p.is_anomaly:
            top = ", ".join(f"{e['label']} {e['direction']} baseline (z={e['z']})" for e in p.explanation)
            emit_alert(db, origin=p.origin, module="ai", event_type="ai_anomaly",
                       severity="high" if p.score >= 0.8 else "medium",
                       title=f"Anomalous traffic behaviour from {p.host_ip}",
                       description=f"Isolation Forest score {p.score:.2f} (model {p.model_version}). Top factors: {top}.",
                       asset_id=p.asset_id, src_ip=p.host_ip, ts=p.ts,
                       data={"prediction_id": p.id, "explanation": p.explanation})
    return preds
