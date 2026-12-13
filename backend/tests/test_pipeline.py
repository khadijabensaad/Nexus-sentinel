import time

from sqlalchemy import select

from app.models import SecurityAlert
from app.services.ioc_extractor.service import internal_hosts_near
from app.services.traffic_monitor.pipeline import TrafficPipeline


def test_pipeline_dedups_random_subdomains_and_detects_flood(db):
    p = TrafficPipeline("live", sample_s=1, window_s=60)
    now = time.time()
    pk = [{"ts": now, "src": "192.168.77.22", "dst": "192.168.77.1", "proto": "UDP", "sport": 5000 + i, "dport": 53,
           "length": 120, "dns": {"query": f"{i:04x}abcdefghijklmnop.exfil-cdn.tk", "qtype": "TXT", "is_response": False}}
          for i in range(35)]
    pk += [{"ts": now, "src": f"203.0.113.{i % 200}", "dst": "192.168.77.10", "proto": "TCP", "sport": 10000 + i,
            "dport": 443, "flags": "S", "length": 60} for i in range(400)]
    p.ingest(pk)
    p.tick(now + 1.5)
    alerts = db.scalars(select(SecurityAlert).where(SecurityAlert.origin == "live",
                                                    SecurityAlert.indicator.in_(["exfil-cdn.tk", "192.168.77.10:443"]))).all()
    dns_suspicious = [a for a in alerts if a.event_type == "dns_suspicious"]
    assert len(dns_suspicious) == 1 and dns_suspicious[0].count >= 30
    assert any(a.event_type == "dns_tunneling" for a in alerts)
    assert any(a.event_type == "syn_flood" for a in alerts)
    assert p.latest["pps"] > 0 and p.latest["protocols"]["DNS"] == 35


def test_ioc_attributed_to_internal_host_on_same_line():
    lines = ["proxy GET http://c2.example/x from 10.10.3.40", "fw DENY 198.51.100.23 -> 192.168.1.5"]
    assert internal_hosts_near("c2.example", lines) == "10.10.3.40"
    assert internal_hosts_near("198.51.100.23", lines) == "192.168.1.5"
    assert internal_hosts_near("nothing.example", lines) is None
