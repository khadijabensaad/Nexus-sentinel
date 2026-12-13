# NEXUS SENTINEL

**See your network. Understand threats. Stay protected.**

NEXUS SENTINEL is a defensive network security operations platform. It combines discovery, auditing, passive traffic intelligence, anomaly detection, honeypots, file integrity and IoC intelligence in one product. All findings flow into one correlation engine and an interactive 3D map of the network.

![Overview](docs/screenshots/overview-dark.png)

## What it does

| Area | Capabilities |
|---|---|
| **Network universe** | Data-driven 3D (React Three Fiber) and 2D topology: device models per type, status colours, animated links, details panel, connection highlighting, type/status filters, refresh from backend |
| **Asset discovery** | Ping sweep, TCP liveness, ARP discovery, TCP/UDP port scanning with banner and service identification, inventory with history and CSV export |
| **Security audits** | HTTP security headers, SSL/TLS certificates and protocols, safe sensitive-path exposure, offline SSH password robustness simulation, lab firewall filtering. Each comes with a score, findings and remediation |
| **Live traffic** | Passive DNS, ARP spoofing detection, SYN-flood and port-scan detection, syslog collector, real-time statistics over WebSockets |
| **AI detection** | Isolation Forest on 9 engineered features with log scaling and standardization, documented dataset, measured precision/recall/F1/AUC, per-feature explanations, model registry |
| **Correlation and incidents** | Shared event bus with deduplication. Multi-module correlation records *why* each event joined an incident. Timeline, notes, evidence, status workflow |
| **File integrity** | SHA-256 baselines, modified/deleted/new detection, re-baseline, event history |
| **Honeypot lab** | SSH/HTTP/Telnet decoys on localhost by default, with transcripts and correlated alerts |
| **IoC intelligence** | Defang-aware extraction, categorisation, local blocklist plus optional AbuseIPDB/VirusTotal, verified vs unverified |
| **Secure channel** | X25519 + AES-256-GCM sensor transport with key pinning and replay protection, standalone E2E chat, in-browser E2E analyst room |
| **Reports** | Executive, asset, audit, threat, incident-timeline and risk PDFs with methodology and recommendations, plus CSV exports |
| **Assistant** | Answers grounded in platform data, with references and an uncertainty note. Read-only, with an optional LLM provider |

It works out of the box in **Demo Mode**, with a simulated network replayed through the real detectors, and switches to **Live Mode** for your authorized lab. Demo and live records are never mixed.

## Quick start

```bash
cp .env.example .env        # set secrets + SCAN_ALLOWLIST
docker compose up --build   # UI on http://localhost:8080
```

or, for development:

```bash
cd backend && pip install -r requirements.txt && alembic upgrade head && uvicorn app.main:app --reload
cd frontend && npm install && npm run dev      # http://localhost:5173
```

Sign in with `ADMIN_EMAIL` / `ADMIN_PASSWORD` from `.env` (default `admin@nexus.local` / `ChangeMe!2026`. Change it).
Full instructions, including Windows/Npcap and a VirtualBox lab, are in [docs/INSTALL.md](docs/INSTALL.md).

## Architecture

```
React + Vite + TS + Tailwind + shadcn-style UI + Framer Motion + R3F/Drei + Recharts + Zustand
        │ REST (JWT, RBAC)                         │ WebSocket (JWT)
FastAPI ─ routes → services ─ event bus → correlation engine → incidents → risk engine
        │ SQLAlchemy 2 + Alembic → PostgreSQL (SQLite for dev/tests)
native sensor agent ──(X25519 / AES-GCM)──▶ traffic pipeline → DNS · ARP · SYN · AI
```

```
backend/   app/{core, api/routes, models, schemas, database, services/*, ml/*, websocket}, alembic/, tests/
frontend/  src/{app, components/{layout,dashboard,3d,charts,tables,ui,assistant}, pages/*, services, hooks, stores, types, utils, styles}
sensor/    nexus_sensor.py (capture / pcap replay), secure_chat.py (PDF tool 13)
docs/      TECHNICAL.md · API.md · WEBSOCKET.md · INSTALL.md · USER_GUIDE.md
```

How each of the 15 proposed tools maps to a module: [docs/TECHNICAL.md §2](docs/TECHNICAL.md#2-the-15-pdf-tools--platform-modules).

## AI: measured, not claimed

Isolation Forest on the documented synthetic dataset NEXUS-SYNTH-v1, calibrated on the monitored network's own baseline:

| Evaluation | Precision | Recall | F1 | ROC AUC | False-positive rate |
|---|---|---|---|---|---|
| Synthetic held-out set (1,980 windows) | 0.863 | 0.806 | 0.833 | 0.995 | 1.3 % |
| Network baseline hold-out (72 normal windows) | — | — | — | — | 2.8 % |

Port scans, SYN floods and beaconing are detected 100 % of the time. DNS tunnelling is caught 66 % of the time, though the rule-based DNS analyzer covers the gap. Exfiltration is caught only 29 % of the time. Without baseline calibration, the model flagged 94 % of normal demo traffic. That measured failure is why calibration exists. These figures describe simulated behaviours, not real-network accuracy. See [docs/TECHNICAL.md §5](docs/TECHNICAL.md#5-ai-detection-pipeline).

## Security and ethics

NEXUS SENTINEL is **defensive** and meant for **authorized environments only**.

* Every active operation is restricted to `SCAN_ALLOWLIST` (`LAB_ALLOWLIST` for firewall probing). Out-of-scope targets are refused and logged.
* Rate limits and safe defaults apply. The tool does no credential brute-forcing (password robustness is an offline simulation), no DoS generation (the SYN module only detects), and no exploitation.
* JWT authentication, role-based access (admin / analyst / viewer), a full audit log, and secrets kept in environment variables.
* Honeypot is bound to localhost by default. FIM stores hashes only. Submitted passwords are never stored.

## Tests

```bash
cd backend && pytest -q                     # 39 tests: scanners, audits, detectors, correlation, ML, API, crypto
cd frontend && npm run typecheck && npm test && npm run build
```

## Documentation

* [Technical documentation](docs/TECHNICAL.md): architecture, tool mapping, data model, correlation, ML, security model
* [REST API](docs/API.md) (generated from OpenAPI) · [WebSocket](docs/WEBSOCKET.md)
* [Installation](docs/INSTALL.md) · [User guide](docs/USER_GUIDE.md)
* Design tokens in Figma (dark and light colours, radius/spacing, text styles, specimen): https://www.figma.com/design/Wp8e1jeeFaUSmn203yRHcQ
