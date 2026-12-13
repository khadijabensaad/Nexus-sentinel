"""Synthetic labelled dataset: NEXUS-SYNTH-v1.

WHY SYNTHETIC: public IDS datasets (CIC-IDS2017, UNSW-NB15) are large
downloads with flow-level schemas that need a conversion step; this generator
lets the pipeline be trained and *honestly evaluated* offline, and the exact
generating process is documented below so the metrics can be interpreted.
Metrics reported on this dataset measure separation of the simulated
behaviours only — they are NOT a claim about real-network accuracy.
To use real data, export per-host 60 s windows with the same columns
(see FEATURE_COLUMNS) and pass the CSV to `python -m app.ml.training.train --csv`.

Each row = one host during a 60-second window.
Normal profiles:
  workstation  — browsing/email: moderate packets, ~1-5 DNS q/min, 3-25 destinations
  server       — many inbound sessions, completed handshakes, few destinations out
  iot          — low steady volume, 1-3 fixed destinations, periodic DNS
Attack profiles (label=1):
  port_scan    — one host SYN-probing hundreds of ports, almost no ACKs
  syn_flood    — very high SYN count, handshake completion near zero
  dns_tunnel   — 60-400 DNS queries/min, small packets
  exfiltration — very large outbound byte volume to few destinations, long sessions
  beaconing    — tiny, extremely regular short connections to one destination
"""
from __future__ import annotations

import numpy as np
import pandas as pd

FEATURE_COLUMNS = ["packets", "bytes", "connections", "syn", "ack", "dns_queries",
                   "unique_dsts", "unique_dst_ports", "avg_duration_s"]


def _rows(rng, n, profile):
    p = {
        "workstation": dict(packets=(300, 2500), bpp=(300, 1100), conns=(5, 60), dns=(1, 12), dsts=(3, 25), dports=(1, 4), dur=(2, 60)),
        "server": dict(packets=(1500, 9000), bpp=(400, 1300), conns=(40, 300), dns=(0, 4), dsts=(1, 6), dports=(1, 3), dur=(0.5, 20)),
        "iot": dict(packets=(20, 200), bpp=(80, 300), conns=(1, 6), dns=(0, 3), dsts=(1, 3), dports=(1, 2), dur=(1, 30)),
        "port_scan": dict(packets=(400, 3000), bpp=(54, 74), conns=(300, 2500), dns=(0, 2), dsts=(1, 30), dports=(150, 1000), dur=(0, 0.05)),
        "syn_flood": dict(packets=(8000, 60000), bpp=(54, 66), conns=(5000, 50000), dns=(0, 1), dsts=(1, 2), dports=(1, 2), dur=(0, 0.02)),
        "dns_tunnel": dict(packets=(150, 900), bpp=(90, 220), conns=(1, 10), dns=(60, 400), dsts=(1, 3), dports=(1, 2), dur=(0.1, 2)),
        "exfiltration": dict(packets=(20000, 90000), bpp=(1200, 1460), conns=(1, 8), dns=(0, 3), dsts=(1, 2), dports=(1, 2), dur=(120, 900)),
        "beaconing": dict(packets=(60, 240), bpp=(60, 120), conns=(55, 65), dns=(55, 65), dsts=(1, 1), dports=(1, 1), dur=(0.05, 0.3)),
    }[profile]
    u = lambda a, b: rng.uniform(a, b, n)  # noqa: E731
    packets = u(*p["packets"]).round()
    conns = u(*p["conns"]).round()
    if profile in ("port_scan", "syn_flood"):
        syn, ack = conns, (conns * rng.uniform(0.0, 0.08, n)).round()
    else:
        syn = conns
        ack = (packets * rng.uniform(0.35, 0.5, n)).round()
    return pd.DataFrame({
        "packets": packets, "bytes": (packets * u(*p["bpp"])).round(), "connections": conns,
        "syn": syn, "ack": ack, "dns_queries": u(*p["dns"]).round(), "unique_dsts": u(*p["dsts"]).round(),
        "unique_dst_ports": u(*p["dports"]).round(), "avg_duration_s": u(*p["dur"]).round(3),
        "profile": profile, "label": int(profile in ("port_scan", "syn_flood", "dns_tunnel", "exfiltration", "beaconing")),
    })


def generate(n_normal: int = 6000, n_attack_per_class: int = 120, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    parts = [_rows(rng, int(n_normal * w), prof) for prof, w in (("workstation", 0.55), ("server", 0.25), ("iot", 0.20))]
    parts += [_rows(rng, n_attack_per_class, prof)
              for prof in ("port_scan", "syn_flood", "dns_tunnel", "exfiltration", "beaconing")]
    df = pd.concat(parts, ignore_index=True)
    return df.sample(frac=1.0, random_state=seed).reset_index(drop=True)


DATASET_CARD = {
    "name": "NEXUS-SYNTH-v1",
    "type": "synthetic, labelled, per-host 60 s windows",
    "generator": "app/ml/datasets/generator.py (seeded, reproducible)",
    "normal_profiles": ["workstation", "server", "iot"],
    "attack_profiles": ["port_scan", "syn_flood", "dns_tunnel", "exfiltration", "beaconing"],
    "caveat": "Metrics measure separation of simulated behaviours; they are not real-world accuracy claims.",
}
