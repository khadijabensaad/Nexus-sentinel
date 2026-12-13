# NEXUS SENTINEL — Technical documentation

## 1. Architecture

```
                ┌───────────────────────── Browser (React + R3F) ─────────────────────────┐
                │ Overview · Network universe (3D/2D) · Assets · Audits · Traffic · AI ·   │
                │ Incidents · FIM · Honeypot · IoC · Secure channel · Reports · Settings   │
                └───────────────┬──────────────────────────────┬───────────────────────────┘
                         REST /api (JWT)                 WebSocket /ws (JWT)
                ┌───────────────┴──────────────────────────────┴───────────────────────────┐
                │ FastAPI — routes (thin) → services (business logic) → SQLAlchemy models   │
                │                                                                           │
  sensor agent ─┼─▶ secure_channel ─▶ TrafficPipeline[live] ─┬─▶ SYN detector              │
  (X25519/AES)  │   demo simulator ─▶ TrafficPipeline[demo] ─┤   DNS analyzer              │
                │   in-process capture (optional) ───────────┤   ARP monitor               │
                │                                             └─▶ 60 s windows ─▶ AI model  │
                │   discovery · port scanner · audits · FIM · honeypot · IoC · syslog      │
                │                       │  all findings                                     │
                │                       ▼                                                   │
                │        Event bus (normalize · dedupe) ─▶ Correlation engine ─▶ Incidents  │
                │                       │                         │                         │
                │                       └──── risk engine ◀───────┘ ─▶ reports · assistant  │
                └───────────────────────────────┬───────────────────────────────────────────┘
                                         PostgreSQL (Alembic)
```

Principles:
* **Routes are thin.** Every module exposes a service interface under `backend/app/services/<module>/`; routes only validate input, enforce RBAC/mode/scope and call services.
* **One shared intelligence layer.** Every module reports through `services/events.py::emit_alert`. Deduplication, correlation, WebSocket push and risk scoring happen once, for all modules.
* **Origin everywhere.** Every operational row has `origin ∈ {demo, live}`; every read filters on the active mode; every WS message carries its origin. Demo and live data never mix.
* **Honest states.** The UI shows loading / empty / error states from real API responses; no request failure is replaced by placeholder data.

## 2. The 15 PDF tools → platform modules

| # | Tool (PDF) | Module / code | How it was adapted |
|---|---|---|---|
| 1 | Multithreaded TCP/UDP port scanner + banners | `services/port_scanner` · Asset discovery | TCP connect scan (no privileges), UDP protocol probes with honest `open|filtered`, banner → product/version regexes. Allowlist, ≤1024 ports, concurrency cap, per-probe delay, 6 scans/min/user. |
| 2 | Ping sweep & ARP discovery | `services/network_discovery` · Asset discovery → topology | ICMP sweep + **TCP liveness** (finds hosts that drop ICMP) + ARP broadcast (Scapy, privileged) or OS ARP cache fallback. First sweep = baseline; later new devices raise `new_device`. |
| 3 | HTTP security headers checker | `security_audit/headers.py` | Weighted score (CSP 25, HSTS 20, …), partial credit for weak values, version-leak and cookie-flag checks, remediation per finding. |
| 4 | SSL/TLS certificate auditor | `security_audit/tls.py` | Chain validation, expiry (≤30 d → alert), self-signed, key size, signature hash, SANs, per-version protocol probing (TLS 1.0–1.3). |
| 5 | DNS sniffer | `dns_monitor` + traffic pipeline | Passive: blocklist, high-entropy/long labels (DGA/encoding), tunneling (≥30 unique sub-labels / base domain / client / 60 s), low-reputation TLDs. |
| 6 | ARP spoofing detector | `arp_monitor` | IP→MAC change (critical for the gateway), unsolicited replies, one MAC claiming ≥4 IPs. |
| 7 | SYN flood detector | `syn_detector` | Per destination: SYN rate + handshake completion ratio in a 10 s window. Also detects port scans. Never generates traffic. |
| 8 | Syslog server | `syslog/server.py` | asyncio UDP collector (default 5514), RFC 3164 PRI parsing, regex rules, auth-failure burst alerting. |
| 9 | Web directory brute-forcer | `security_audit/dir_enum.py` | **Safe mode**: curated ≤60 sensitive paths, soft-404 detection, ≤5 req/s, no recursion, allowlist only. |
| 10 | SSH password tester | `security_audit/password_policy.py` | **Offline simulation**: sshd_config audit + dictionary/leet/pattern/entropy evaluation, time-to-compromise with/without lockout. No connection is ever made; passwords are never stored. |
| 11 | Firewall rule mapper (ACK/FIN/XMAS) | `security_audit/firewall.py` | **Lab allowlist only.** Raw SYN/ACK/FIN/NULL/XMAS probes with privileges (stateful vs stateless inference), else TCP connect reachability matrix (closed vs filtered). |
| 12 | File integrity monitor | `file_integrity` | SHA-256 baselines, periodic checks, modified/deleted/new detection, accept-changes re-baseline, roots allowlist, no file contents stored. |
| 13 | End-to-end encrypted chat | `secure_channel` + `sensor/secure_chat.py` + analyst channel | Became the platform's encrypted transport: sensor ↔ backend (X25519 + HKDF + AES-GCM + replay counters + key pinning); standalone TCP chat with safety numbers; in-browser E2E analyst room (PBKDF2 + AES-GCM). |
| 14 | TCP honeypot | `honeypot` | SSH/HTTP/Telnet decoys, localhost by default, input logging (passwords stored as length only), alerts + correlation. |
| 15 | IoC extractor / IP reputation | `ioc_extractor` | Defang-aware extraction (IPv4/6, domains, URLs, e-mails, MD5/SHA-1/SHA-256), categorisation (internal / documentation / external …), local blocklist + optional AbuseIPDB / VirusTotal. **Verified only when a source returns a verdict.** Malicious indicators are attributed to the internal host on the same log line. |

## 3. Data model (PostgreSQL)

| Area | Tables |
|---|---|
| Identity | `users`, `roles`, `audit_logs`, `app_settings` |
| Inventory | `assets` (unique origin+ip), `network_interfaces`, `asset_links` (topology edges), `ports` (unique asset+port+proto), `services` (1:1 port), `asset_history`, `network_scans` |
| Audits | `security_audits` (findings JSON with severity + remediation) |
| Traffic | `traffic_samples` (5 s), `traffic_events` (per-host 60 s windows = AI input), `dns_events`, `arp_events`, `syslog_messages` |
| AI | `ml_models` (registry: dataset card, params, metrics), `ai_predictions` (score, features, explanation, model version) |
| Detection | `security_alerts` (fingerprint, count, incident_id), `incidents`, `incident_events` (alert ↔ incident + **reason**), `incident_assets`, `incident_notes` (note / status / evidence) |
| Ops | `fim_paths`, `file_integrity_records`, `fim_events`, `honeypot_sessions`, `iocs` (unique origin+value), `reports`, `sensor_sessions`, `channel_messages` (ciphertext only) |

Indexes: every `origin`, every timestamp used for windows (`ts`, `last_seen`, `last_event_at`), foreign keys, alert `fingerprint+origin`, asset `origin+status`. Migration: `backend/alembic/versions/*_initial_schema.py` (verified on PostgreSQL 16 and SQLite).

## 4. Event bus and correlation engine

**Deduplication** — `fingerprint = sha256(origin | module | event_type | entity | indicator)`. A repeat within 10 minutes increments `count`, refreshes `last_seen` and can only raise severity. DNS alerts use the *base domain* as indicator so random sub-labels cannot defeat deduplication (regression test `tests/test_pipeline.py`).

**Correlation** (`services/threat_correlation/engine.py`), evaluated per new alert:
1. *Same entity* — the alert's primary entity (asset or source IP) already has an **open** incident with activity in the last 24 h: the alert joins it (a recurring scan from one device stays one incident). An alert on an asset that is merely *involved* in an open incident joins it only within 30 min.
2. *Related entity* — the alert's src/dst/indicator appears in an open incident (attacker ↔ victim, shared MAC, shared C2 domain).
3. *New incident* — the alert is high/critical, **or** the entity has ≥2 uncorrelated alerts from ≥2 modules within 30 min (multi-signal). Lone low/info alerts stay uncorrelated.

Every `incident_events` row stores the human-readable reason. Incident severity = max alert severity, +1 level when ≥3 modules are involved. Risk = `15·severity + 8·modules + 3·min(events,10) + 10 if a server/firewall/router is involved` (cap 100). Recommended actions are derived from the event types; the kill-chain stages are listed in order.

## 5. AI detection pipeline

* **Features (9)**: packets, bytes, connections, SYN/ACK ratio, DNS queries, destination diversity, destination-port diversity, mean connection duration, bytes per packet — per host per 60 s window.
* **Normalization**: `log1p` then standardization fitted on *normal* training rows only (also the baseline used for explanations).
* **Model**: `IsolationForest(n_estimators=200)`, trained semi-supervised on normal rows.
* **Threshold**: 99th percentile of training-normal anomaly scores (target ≈1 % false positives). Test labels are never used for tuning.
* **Explanation**: top-3 features by |z-score| vs the normal baseline, with the observed value and baseline median.
* **Dataset**: NEXUS-SYNTH-v1 (`ml/datasets/generator.py`), seeded and documented: 6,000 normal windows (workstation / server / IoT) + 600 attack windows (port scan, SYN flood, DNS tunnel, exfiltration, beaconing); 70/30 stratified split.
* **Baseline calibration**: windows observed on the monitored network are added to the normal training set (bootstrap-weighted to ~35 %), 30 % of them held out to measure the false-positive rate *on that network*. In the UI: *AI detection → Calibrate on this network* (uses the last 24 h of the current mode, excluding windows already flagged). The demo model is calibrated on 12 minutes of simulated normal demo traffic.

**Why calibration exists — a measured problem.** The first version of the model, trained on synthetic profiles only, flagged **93.8 %** of the demo network's normal windows: roles absent from the synthetic data (DNS resolver, switches, monitoring VM, UDP-only hosts) all looked anomalous. Fixing the traffic simulator (real TCP sessions, realistic DNS rates) brought it to 48.8 %; baseline calibration brought it to **1.2 %** on an independent sample of normal traffic. The harness used for this is reproducible from `services/demo/simulator.py::baseline_windows`.

Measured for the shipped demo model (seed 42):

| Evaluation set | Precision | Recall | F1 | ROC AUC | PR AUC | False-positive rate |
|---|---|---|---|---|---|---|
| NEXUS-SYNTH-v1 held-out 30 % (1,980 windows, 180 attacks) | 0.863 | 0.806 | 0.833 | 0.995 | 0.949 | 1.3 % |
| Demo network baseline hold-out (72 windows, all normal) | — | — | — | — | — | 2.8 % |
| 4-minute live soak (60 windows incl. 1 injected port scan) | 1 true positive, 1 false positive (router) | | | | | 1.7 % |

Per synthetic profile (share flagged): port scan 100 %, SYN flood 100 %, beaconing 100 %, DNS tunnel 66 %, **exfiltration 29 %**; normal IoT 6.8 %, server 0 %, workstation 0 %.

**Limits, stated plainly**: these numbers measure separation of *simulated* behaviours and one simulated network; they are not a real-world accuracy claim. Exfiltration is mostly missed because its volume overlaps busy servers in log space — per-host baselines or a supervised model would be the next step. The DNS-tunnel gap is covered by the rule-based DNS analyzer, which is why both detectors feed the correlation engine. To evaluate on real data, export per-host windows with the same columns + `label` and run `python -m app.ml.training.train --csv your.csv`.

## 6. Security model

| Control | Implementation |
|---|---|
| Authentication | JWT (HS256, 8 h), PBKDF2-SHA256 (310k iterations) password hashes, login rate limit (10/min/IP) |
| Authorization | RBAC: viewer → read · analyst → +operate · admin → +configure, +manage_users. Enforced per route (`api/deps.py`) and hidden in the UI |
| Scope | `core/scope.py`: every active target is resolved and must sit inside `SCAN_ALLOWLIST`; CIDRs must be fully contained and ≤ `SCAN_MAX_HOSTS`; firewall mapping requires `LAB_ALLOWLIST`; refused attempts are audit-logged |
| Rate limits | scans/audits per user per minute, per-probe delay, HTTP audit req/s, port count cap |
| Demo/Live isolation | active operations return 409 in Demo Mode; all reads filter by origin |
| Audit trail | `audit_logs`: logins, scans, refusals, audits, mode changes, user changes, FIM, honeypot, capture, reports, notes |
| Input validation | Pydantic schemas with length/pattern limits on every body |
| Error handling | global handler returns a generic 500 and logs details server-side (structured JSON logs) |
| Secrets | environment variables only (`.env`, never committed — see `.gitignore`) |
| Sensitive data | no file contents (FIM), no submitted passwords (audit simulation, honeypot stores length), analyst messages stored as ciphertext |
| Transport | sensor channel: X25519 + HKDF + AES-256-GCM, strictly increasing counters, server key pinning |
| HTTP hardening | `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, CSP in nginx |
| Not implemented on purpose | unrestricted credential attacks, DoS generation, exploitation, scanning of arbitrary external networks |

## 7. Frontend

* React 18 + Vite + TypeScript (strict), Tailwind with CSS-variable tokens (both themes), Radix primitives in shadcn style (cva + tailwind-merge), Framer Motion for page/drawer transitions only, Recharts, Zustand stores (`auth`, `ui`, live WS state).
* `hooks/useApi.ts` refetches when the mode changes or when subscribed WS channels fire; errors are shown, never masked.
* **3D Network Universe** (`components/3d/NetworkScene.tsx`): React Three Fiber + Drei. Positions come from `utils/topologyLayout.ts`, a radial tree layout (root = router, angular sector ∝ leaf count, ring radius = depth, clouds elevated, orphans on an outer ring), unit-tested. Per-type procedural device models, status rings (green/orange/red/grey) pulsing for suspicious/critical, curved links with flowing particles, selection → details panel (IP, MAC, services, risk factors, alerts), connection highlighting, type and status filters, labels, 2D projection of the same layout, full screen, refresh from backend, colours read from the active theme, reduced-motion support. Three.js is lazy-loaded in its own chunk.

## 8. Tests

* Backend — `pytest` (39 tests): scope/allowlist, port scanner against a real local socket with banner, header/TLS/password scoring, SYN flood/port scan/DNS/ARP detectors, IoC extraction & attribution, deduplication, multi-signal correlation & traceability, demo/live isolation, FIM modify/delete/create & scope, ML training metrics & explanations, auth/RBAC, Demo 409 / scope 403, PDF/CSV reports, grounded assistant, encrypted sensor channel incl. replay & tampering, WebSocket auth, traffic pipeline end-to-end, baseline calibration.
* Frontend — `vitest` (topology layout), `tsc -b` strict typecheck, production build.


## Network universe (3D)

- **Views**: *3D topology* (device models on platforms, curved links with traffic particles), *Risk towers* (tower height = asset risk score 0–100, colour = status), *2D* (SVG, always available).
- **Rendering quality**: *Auto* starts high (bloom, vignette, auto-rotate) and drops to *low* if the frame rate falls (drei `PerformanceMonitor`); the choice is saved in `localStorage` (`nexus-3d-quality`).
- **Camera**: framed from the topology radius and the viewport aspect; it re-frames only when the data or view changes (not on resize), flies to a selected device, and *Recenter* restores the overview.
- **No WebGL**: detected before mounting the canvas; the page falls back to 2D with an explanation instead of a black screen. A render error inside the scene is caught by an error boundary with a *Switch to 2D* button.

## Tests

| Suite | Command | Count |
|---|---|---|
| Backend (pytest) | `cd backend && python -m pytest -q` | 40 |
| Frontend unit (vitest) | `cd frontend && npm test` | 14 |
| End-to-end (Playwright) | `cd frontend && npx playwright install chromium && npm run e2e` | 5 (both themes, 3D click/selection, risk towers, 2D, no-WebGL fallback) |

The e2e suite expects the backend on `:8000` and the frontend on `NEXUS_URL` (default `http://localhost:5173`), and logs in with `NEXUS_EMAIL` / `NEXUS_PASSWORD` (default admin account).
