import time

from app.services.arp_monitor.monitor import ARPMonitor
from app.services.dns_monitor.analyzer import DNSAnalyzer, shannon_entropy
from app.services.ioc_extractor.service import categorize, extract
from app.services.syn_detector.detector import SynFloodDetector


def _syn(src, dst, sport, dport, ts, flags="S"):
    return {"proto": "TCP", "src": src, "dst": dst, "sport": sport, "dport": dport, "flags": flags, "ts": ts}


def test_syn_flood_detected_when_handshakes_do_not_complete():
    d = SynFloodDetector(window_s=10, syn_threshold=100)
    now = time.time()
    for i in range(400):
        d.observe(_syn(f"185.1.1.{i % 200}", "10.0.0.5", 10000 + i, 443, now))
    v = d.evaluate(now)
    flood = [x for x in v if x.kind == "syn_flood"]
    assert flood and flood[0].target == "10.0.0.5:443" and flood[0].ratio < 0.25


def test_no_flood_for_completed_handshakes():
    d = SynFloodDetector(window_s=10, syn_threshold=100)
    now = time.time()
    for i in range(300):
        d.observe(_syn("10.0.0.9", "10.0.0.5", 20000 + i, 443, now))
        d.observe(_syn("10.0.0.9", "10.0.0.5", 20000 + i, 443, now, flags="A"))
    assert not [x for x in d.evaluate(now) if x.kind == "syn_flood"]


def test_port_scan_detected():
    d = SynFloodDetector(scan_port_threshold=25)
    now = time.time()
    for p in range(1, 120):
        d.observe(_syn("10.0.0.66", "10.0.0.5", 50000, p, now))
    assert any(x.kind == "port_scan" and x.target == "10.0.0.66" for x in d.evaluate(now))


def test_dns_heuristics():
    a = DNSAnalyzer(tunnel_unique_threshold=20)
    assert a.analyze("10.0.0.2", "github.com") == []
    assert a.analyze("10.0.0.2", "c2-update-service.top")[0][1] == "high"  # blocklisted
    hits = a.analyze("10.0.0.2", "q8zk2m1x0v9b7n3c5x6z8a1s2d4f.example.org")
    assert any("entropy" in r for _, _, r in hits)
    out = []
    for i in range(25):
        out += a.analyze("10.0.0.3", f"chunk{i:04d}x.tunnel.example")
    assert any(t == "dns_tunneling" for t, _, _ in out)
    assert shannon_entropy("aaaa") == 0


def test_arp_spoof_on_gateway_is_critical():
    m = ARPMonitor(gateway_ips={"10.0.0.1"})
    m.seed({"10.0.0.1": "00:11:22:33:44:55"})
    det = m.observe("reply", "10.0.0.1", "de:ad:be:ef:00:01")
    spoof = [d for d in det if d["type"] == "arp_spoofing"]
    assert spoof and spoof[0]["severity"] == "critical" and spoof[0]["previous_mac"] == "00:11:22:33:44:55"


def test_arp_solicited_reply_is_not_flagged():
    m = ARPMonitor()
    m.observe("request", "10.0.0.7", "aa:aa:aa:aa:aa:aa", target_ip="10.0.0.8")
    assert m.observe("reply", "10.0.0.8", "bb:bb:bb:bb:bb:bb") == []


def test_ioc_extraction_handles_defanged_and_types():
    text = ("conn to 203.0.113[.]66 from 10.0.0.5, url hxxp://evil[.]example/x.php, mail a@b.example "
            "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 md5 d41d8cd98f00b204e9800998ecf8427e "
            "file report.txt")
    got = {(i["type"], i["value"]) for i in extract(text)}
    assert ("ipv4", "203.0.113.66") in got and ("ipv4", "10.0.0.5") in got
    assert ("url", "http://evil.example/x.php") in got
    assert ("sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08") in got
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") in got
    assert not any(v == "report.txt" for _, v in got)
    assert categorize("10.0.0.5", "ipv4") == "internal" and categorize("203.0.113.66", "ipv4") == "documentation"
    assert categorize("8.8.8.8", "ipv4") == "external"
