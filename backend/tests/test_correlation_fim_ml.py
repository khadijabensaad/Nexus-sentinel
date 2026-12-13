from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.models import Asset, FIMPath, Incident, SecurityAlert
from app.services.events import emit_alert
from app.services.file_integrity.service import FIMScopeError, check, create_baseline, validate_path


def _asset(db, ip):
    a = db.scalar(select(Asset).where(Asset.origin == "live", Asset.ip == ip))
    if not a:
        a = Asset(origin="live", ip=ip, device_type="computer", status="normal")
        db.add(a)
        db.commit()
    return a


def test_low_single_alert_does_not_open_incident(db):
    a = _asset(db, "10.99.0.1")
    alert, new = emit_alert(db, origin="live", module="dns", event_type="dns_suspicious", severity="low",
                            title="tld", src_ip=a.ip, indicator="x.xyz")
    assert new and alert.incident_id is None


def test_multi_signal_correlation_and_traceability(db):
    a = _asset(db, "10.99.0.2")
    t0 = datetime.now(timezone.utc) - timedelta(minutes=10)
    a1, _ = emit_alert(db, origin="live", module="discovery", event_type="new_device", severity="medium",
                       title="new", asset_id=a.id, src_ip=a.ip, ts=t0)
    assert a1.incident_id is None
    a2, _ = emit_alert(db, origin="live", module="traffic", event_type="port_scan_detected", severity="medium",
                       title="scan", src_ip=a.ip, ts=t0 + timedelta(minutes=2))
    db.refresh(a1)
    assert a2.incident_id is not None and a1.incident_id == a2.incident_id
    a3, _ = emit_alert(db, origin="live", module="ai", event_type="ai_anomaly", severity="high",
                       title="anomaly", src_ip=a.ip, ts=t0 + timedelta(minutes=4))
    inc = db.get(Incident, a2.incident_id)
    db.refresh(inc)
    assert a3.incident_id == inc.id
    assert len(inc.events) == 3 and all(e.reason for e in inc.events)
    assert {e.alert_id for e in inc.events} == {a1.id, a2.id, a3.id}
    assert inc.severity == "critical"  # 3 modules escalate high → critical
    assert inc.recommended_actions and "Multi-stage" in inc.title


def test_dedup_increments_count(db):
    a = _asset(db, "10.99.0.3")
    x, new1 = emit_alert(db, origin="live", module="arp", event_type="arp_spoofing", severity="high", title="t",
                         src_ip=a.ip, indicator="aa:bb")
    y, new2 = emit_alert(db, origin="live", module="arp", event_type="arp_spoofing", severity="high", title="t",
                         src_ip=a.ip, indicator="aa:bb")
    assert new1 and not new2 and x.id == y.id and y.count == 2
    assert db.scalar(select(SecurityAlert).where(SecurityAlert.id == x.id)).count == 2


def test_demo_and_live_never_mix(db):
    live_ips = {a.ip for a in db.scalars(select(Asset).where(Asset.origin == "live"))}
    demo_ips = {a.ip for a in db.scalars(select(Asset).where(Asset.origin == "demo"))}
    assert "10.10.3.40" in demo_ips and "10.10.3.40" not in live_ips
    for inc in db.scalars(select(Incident)):
        assert all(e.alert.origin == inc.origin for e in inc.events)


def test_fim_detects_modify_delete_create(db, tmp_root):
    root = tmp_root / "fim" / "site"
    root.mkdir(parents=True)
    (root / "a.txt").write_text("one")
    (root / "b.txt").write_text("two")
    mp = FIMPath(origin="live", path=str(root), recursive=True)
    db.add(mp)
    db.commit()
    assert create_baseline(db, mp) == 2
    assert check(db, mp)["modified"] == 0
    (root / "a.txt").write_text("changed")
    (root / "b.txt").unlink()
    (root / "c.txt").write_text("new")
    res = check(db, mp)
    assert (res["modified"], res["deleted"], res["created"]) == (1, 1, 1)
    alerts = db.scalars(select(SecurityAlert).where(SecurityAlert.module == "fim", SecurityAlert.origin == "live")).all()
    assert {a.event_type for a in alerts} >= {"fim_modified", "fim_deleted", "fim_created"}


def test_fim_refuses_paths_outside_roots():
    with pytest.raises(FIMScopeError):
        validate_path("/etc")


def test_ml_training_reports_real_metrics(tmp_root):
    from app.ml.training.train import train

    res = train(out_dir=tmp_root / "m", n_estimators=50)
    m = res["metrics"]
    assert 0 <= m["precision"] <= 1 and 0 <= m["recall"] <= 1 and m["roc_auc"] > 0.9
    assert m["confusion_matrix"]["tp"] + m["confusion_matrix"]["fn"] == m["n_anomalies"]
    assert m["per_profile"]["syn_flood"]["flagged_rate"] > 0.9
    assert m["false_positive_rate"] < 0.05


def test_scoring_explains_top_features(db):
    from app.services.ai_detection.service import score_rows

    normal = {"packets": 900, "bytes": 600000, "connections": 20, "syn": 20, "ack": 400, "dns_queries": 4,
              "unique_dsts": 10, "unique_dst_ports": 2, "avg_duration_s": 12}
    scan = {"packets": 1500, "bytes": 90000, "connections": 900, "syn": 900, "ack": 10, "dns_queries": 0,
            "unique_dsts": 5, "unique_dst_ports": 600, "avg_duration_s": 0.01}
    r_norm, r_scan = score_rows(db, [normal, scan])
    assert not r_norm["is_anomaly"] and r_scan["is_anomaly"]
    assert r_scan["normalized"] > r_norm["normalized"]
    assert {e["feature"] for e in r_scan["explanation"]} & {"unique_dst_ports", "syn_ack_ratio", "connections"}


def test_recurring_activity_joins_open_incident_of_same_asset(db):
    """A scan 3 h after an open incident on the same device joins it instead of opening a new one."""
    a = _asset(db, "10.99.0.9")
    t0 = datetime.now(timezone.utc) - timedelta(hours=3)
    first, _ = emit_alert(db, origin="live", module="honeypot", event_type="honeypot_interaction", severity="high",
                          title="hp", asset_id=a.id, src_ip=a.ip, ts=t0)
    assert first.incident_id is not None
    later, _ = emit_alert(db, origin="live", module="traffic", event_type="port_scan_detected", severity="medium",
                          title="scan", src_ip=a.ip, ts=datetime.now(timezone.utc))
    assert later.incident_id == first.incident_id
    inc = db.get(Incident, first.incident_id)
    db.refresh(inc)
    assert "open incident" in inc.events[-1].reason
