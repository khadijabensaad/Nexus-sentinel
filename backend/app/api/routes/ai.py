from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import select

from app.api.deps import DB, Admin, Mode, Operator, Reader, audit
from app.database.session import SessionLocal
from app.ml.datasets.generator import DATASET_CARD
from app.ml.preprocessing.features import FEATURE_LABELS
from app.models import AIPrediction, MLModel
from app.schemas import ScoreIn
from app.services import jobs
from app.services.ai_detection.service import activate_model, model_to_dict, observed_windows, score_rows, train_and_register

router = APIRouter(prefix="/ai", tags=["ai"])
_training = {"running": False, "error": None}


@router.get("/models")
def models(db: DB, _: Reader):
    return [model_to_dict(m) for m in db.scalars(select(MLModel).order_by(MLModel.created_at.desc()))]


def _train_job(seed: int, calibrate_origin: str | None):
    db = SessionLocal()
    try:
        _training.update(running=True, error=None)
        observed = observed_windows(db, calibrate_origin) if calibrate_origin else None
        if calibrate_origin and len(observed or []) < 30:
            raise RuntimeError(f"Only {len(observed or [])} traffic windows in the last 24 h for {calibrate_origin}; "
                               "at least 30 are needed to calibrate. Let traffic flow longer or train without calibration.")
        train_and_register(db, seed=seed, observed=observed, observed_source=f"{calibrate_origin} traffic, last 24 h")
    except Exception as exc:
        _training["error"] = str(exc)
        raise
    finally:
        _training["running"] = False
        db.close()


@router.post("/models/train", status_code=202)
def train(db: DB, mode: Mode, user: Operator, request: Request, seed: int = 42, calibrate: bool = True):
    if _training["running"]:
        raise HTTPException(409, "A training job is already running.")
    audit(db, user, "ai.train", "IsolationForest", {"seed": seed, "calibrate": calibrate}, request)
    _training["running"] = True
    jobs.submit("train", _train_job, seed, mode if calibrate else None)
    return {"status": "training", "dataset": DATASET_CARD}


@router.get("/models/training")
def training_status(_: Reader):
    return _training


@router.post("/models/{model_id}/activate")
def activate(model_id: int, db: DB, user: Admin, request: Request):
    if not db.get(MLModel, model_id):
        raise HTTPException(404, "Model not found.")
    m = activate_model(db, model_id)
    audit(db, user, "ai.activate", m.version, request=request)
    return model_to_dict(m)


@router.get("/predictions")
def predictions(db: DB, mode: Mode, _: Reader, anomalies_only: bool = False, host: str | None = None, limit: int = 200):
    stmt = select(AIPrediction).where(AIPrediction.origin == mode)
    if anomalies_only:
        stmt = stmt.where(AIPrediction.is_anomaly.is_(True))
    if host:
        stmt = stmt.where(AIPrediction.host_ip == host)
    return [{"id": p.id, "ts": p.ts, "host_ip": p.host_ip, "asset_id": p.asset_id, "score": p.score, "is_anomaly": p.is_anomaly,
             "features": p.features, "explanation": p.explanation, "model_version": p.model_version, "origin": p.origin}
            for p in db.scalars(stmt.order_by(AIPrediction.ts.desc()).limit(min(limit, 1000)))]


@router.get("/summary")
def summary(db: DB, mode: Mode, _: Reader):
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    preds = db.scalars(select(AIPrediction).where(AIPrediction.origin == mode, AIPrediction.ts >= since)).all()
    active = db.scalar(select(MLModel).where(MLModel.is_active.is_(True)))
    anomalies = [p for p in preds if p.is_anomaly]
    feat = Counter(p.explanation[0]["feature"] for p in anomalies if p.explanation)
    return {"windows_scored_24h": len(preds), "anomalies_24h": len(anomalies),
            "anomaly_rate": round(len(anomalies) / len(preds), 4) if preds else None,
            "top_features": [{"feature": f, "label": FEATURE_LABELS.get(f, f), "count": n} for f, n in feat.most_common(5)],
            "active_model": model_to_dict(active) if active else None, "training": _training}


@router.post("/score")
def score(body: ScoreIn, db: DB, _: Operator):
    try:
        return score_rows(db, body.rows)
    except RuntimeError as exc:
        raise HTTPException(412, str(exc))
