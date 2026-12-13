from app.ml.training.train import train
from app.services.demo.simulator import baseline_windows


def test_baseline_calibration_reports_observed_fpr(tmp_root):
    obs = baseline_windows(4)
    assert len(obs) > 40 and all(r["packets"] >= 3 for r in obs)
    res = train(out_dir=tmp_root / "cal", n_estimators=60, observed=obs, observed_source="test")
    ob = res["metrics"]["observed_baseline"]
    assert ob["holdout_windows"] > 0 and 0 <= ob["false_positive_rate"] <= 0.15
    assert res["dataset"]["calibration"]["windows"] == len(obs)
    assert res["metrics"]["per_profile"]["port_scan"]["flagged_rate"] > 0.9  # attacks still detected
