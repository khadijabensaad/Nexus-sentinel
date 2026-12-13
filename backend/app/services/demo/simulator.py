"""Demo traffic simulator.

Generates SYNTHETIC packet summaries for the demo network and feeds them into
the demo TrafficPipeline — the same detectors used in Live Mode. Every few
minutes it plays one scenario (port scan, DNS tunneling, SYN flood, ARP
spoof) so detections appear in real time. All output is origin='demo'.
"""
from __future__ import annotations

import random
import threading
import time

from app.services.demo.seed import ATTACKER_MAC, NETWORK
from app.services.traffic_monitor.pipeline import pipelines

INTERNAL = [n[0] for n in NETWORK if n[0].startswith("10.")]
CLIENTS = [ip for ip in INTERNAL if ip.startswith("10.10.2.") and not ip.endswith(".1")]
SERVERS = {"10.10.1.10": [80, 443], "10.10.1.11": [5432], "10.10.1.13": [25, 993], "10.10.1.12": [445]}
EXTERNAL = ["52.18.44.10", "20.50.2.33", "140.82.112.3", "13.107.42.14", "151.101.1.69"]
DOMAINS = ["portal.corp.demo", "api.github.com", "outlook.office365.com", "registry.npmjs.org", "slack.com",
           "time.windows.com", "updates.vendor-cdn.example", "login.microsoftonline.com"]
SCENARIOS = ("port_scan", "dns_tunnel", "syn_flood", "arp_spoof")


class DemoSimulator:
    def __init__(self, rate_pps: int = 260, scenario_every_s: int = 210):
        self.rate = rate_pps
        self.every = scenario_every_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._next_scenario = time.time() + 45
        self._idx = 0
        self.last_scenario: dict | None = None
        p = pipelines["demo"]
        p.arp.seed({n[0]: n[4] for n in NETWORK if n[4] and n[0] != "10.10.3.40"})
        p.arp.gateways = {"10.10.0.1"}

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="demo-simulator", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # ---------------------------------------------------------------- normal traffic
    # Session-based model: each client opens a few TCP sessions per minute (3-way handshake),
    # exchanges data in both directions, then closes them (FIN), so connection counts,
    # SYN/ACK ratios and durations look like real hosts. DNS is a few queries per minute.
    def _open(self, now: float, src: str, dst: str, dport: int, life: tuple[float, float]) -> list[dict]:
        sport = random.randint(40000, 65000)
        self._sessions.append({"src": src, "dst": dst, "sport": sport, "dport": dport,
                               "end": now + random.uniform(*life)})
        base = {"src": src, "dst": dst, "sport": sport, "dport": dport, "proto": "TCP", "length": 60}
        return [{**base, "ts": now, "flags": "S"},
                {**base, "ts": now + 0.01, "src": dst, "dst": src, "sport": dport, "dport": sport, "flags": "SA"},
                {**base, "ts": now + 0.02, "flags": "A"}]

    def _normal(self, now: float, n: int) -> list[dict]:
        if not hasattr(self, "_sessions"):
            self._sessions: list[dict] = []
        out: list[dict] = []
        for c in CLIENTS:
            if random.random() < 0.45:  # ~27 new sessions / minute / workstation
                if random.random() < 0.6:
                    srv, ports = random.choice(list(SERVERS.items()))
                    out += self._open(now, c, srv, random.choice(ports), (2, 40))
                else:
                    out += self._open(now, c, random.choice(EXTERNAL), 443, (3, 60))
            if random.random() < 0.09:  # ~5 DNS queries / minute / workstation
                q = random.choice(DOMAINS)
                out.append({"ts": now + random.random(), "src": c, "dst": "10.10.0.1", "sport": random.randint(40000, 65000),
                            "dport": 53, "proto": "UDP", "length": random.randint(70, 110),
                            "dns": {"query": q, "qtype": "A", "is_response": False}})
                out.append({"ts": now + random.random(), "src": "10.10.0.1", "dst": c, "sport": 53, "dport": random.randint(40000, 65000),
                            "proto": "UDP", "length": random.randint(90, 300), "dns": {"query": q, "qtype": "A", "is_response": True}})
        for iot in ("10.10.3.30", "10.10.3.31", "10.10.3.32"):
            if random.random() < 0.04:
                out += self._open(now, iot, random.choice(EXTERNAL[:2]), 443, (1, 20))
        live = [x for x in self._sessions if x["end"] > now]
        for x in self._sessions:
            if x["end"] <= now:  # graceful close
                out.append({"ts": now, "src": x["src"], "dst": x["dst"], "sport": x["sport"], "dport": x["dport"],
                            "proto": "TCP", "flags": "FA", "length": 60})
        self._sessions = live
        for _ in range(max(0, n - len(out))):
            r = random.random()
            ts = now + random.random()
            if live and r < 0.93:
                x = random.choice(live)
                if random.random() < 0.55:  # server -> client data
                    out.append({"ts": ts, "src": x["dst"], "dst": x["src"], "sport": x["dport"], "dport": x["sport"], "proto": "TCP",
                                "flags": "PA", "length": random.randint(400, 1460)})
                else:
                    out.append({"ts": ts, "src": x["src"], "dst": x["dst"], "sport": x["sport"], "dport": x["dport"], "proto": "TCP",
                                "flags": random.choice(["A", "PA"]), "length": random.randint(60, 600)})
            elif r < 0.98:
                out.append({"ts": ts, "src": random.choice(INTERNAL), "dst": random.choice(["10.10.1.22", "10.10.0.1"]),
                            "sport": random.randint(1024, 65000), "dport": random.choice([123, 161, 514]),
                            "proto": "UDP", "length": random.randint(60, 300)})
            else:
                out.append({"ts": ts, "src": "10.10.1.22", "dst": random.choice(INTERNAL), "proto": "ICMP", "length": 84})
        return out

    def scenario(self, name: str, now: float) -> list[dict]:
        pk: list[dict] = []
        if name == "port_scan":
            for port in range(1, 320):
                pk.append({"ts": now + port / 400, "src": "10.10.3.40", "dst": "10.10.1.11", "sport": 51000 + port % 50,
                           "dport": port, "proto": "TCP", "flags": "S", "length": 60})
        elif name == "dns_tunnel":
            for i in range(45):
                label = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=40))
                pk.append({"ts": now + i / 50, "src": "10.10.2.22", "dst": "10.10.0.1", "sport": 53000 + i, "dport": 53,
                           "proto": "UDP", "length": 140, "dns": {"query": f"{label}.exfil-cdn.tk", "qtype": "TXT", "is_response": False}})
        elif name == "syn_flood":
            for i in range(900):
                pk.append({"ts": now + i / 1000, "src": f"185.199.{random.randint(100, 120)}.{random.randint(1, 254)}",
                           "dst": "10.10.1.10", "sport": random.randint(1024, 65000), "dport": 443, "proto": "TCP",
                           "flags": "S", "length": 60})
        elif name == "arp_spoof":
            pipelines["demo"].arp.table["10.10.0.1"] = "00:1e:13:aa:01:01"  # restore the true gateway MAC first
            pk.append({"ts": now, "src": "10.10.0.1", "dst": "10.10.2.20", "proto": "ARP", "length": 42,
                       "arp": {"op": "reply", "psrc": "10.10.0.1", "hwsrc": ATTACKER_MAC, "pdst": "10.10.2.20"}})
        self.last_scenario = {"name": name, "ts": now}
        return pk

    def trigger(self, name: str) -> dict:
        if name not in SCENARIOS:
            raise ValueError(f"scenario must be one of {SCENARIOS}")
        pipelines["demo"].ingest(self.scenario(name, time.time()))
        return {"triggered": name, "note": "Synthetic packets injected into the demo pipeline; detections follow within seconds."}

    def _run(self) -> None:
        while not self._stop.is_set():
            now = time.time()
            n = max(1, int(random.gauss(self.rate, self.rate * 0.12)))
            pkts = self._normal(now, n)
            if now >= self._next_scenario:
                pkts += self.scenario(SCENARIOS[self._idx % len(SCENARIOS)], now)
                self._idx += 1
                self._next_scenario = now + self.every
            pipelines["demo"].ingest(pkts)
            self._stop.wait(1.0)


def baseline_windows(n_windows: int = 10, rate: int = 260, seed: int = 7) -> list[dict]:
    """Run the normal-traffic model offline through a scratch pipeline and return per-host
    60 s feature windows. Used to calibrate the demo network's baseline (no DB writes)."""
    from app.services.traffic_monitor.pipeline import TrafficPipeline

    rnd_state = random.getstate()
    random.seed(seed)
    sim = DemoSimulator.__new__(DemoSimulator)
    sim.rate = rate
    p = TrafficPipeline("calibration")
    rows: list[dict] = []
    t0 = time.time() - n_windows * 60
    try:
        for w in range(n_windows):
            for sec in range(60):
                for pk in sim._normal(t0 + w * 60 + sec, max(1, int(random.gauss(rate, rate * 0.12)))):
                    p._ingest_one(pk)
            for hw in p._hosts.values():
                if hw.packets >= 3:
                    rows.append({"packets": hw.packets, "bytes": hw.bytes, "connections": hw.conns, "syn": hw.syn, "ack": hw.ack,
                                 "dns_queries": hw.dns, "unique_dsts": len(hw.dsts), "unique_dst_ports": len(hw.dports),
                                 "avg_duration_s": sum(hw.durations) / len(hw.durations) if hw.durations else 0.0})
            p._hosts.clear()
    finally:
        random.setstate(rnd_state)
    return rows


simulator = DemoSimulator()
