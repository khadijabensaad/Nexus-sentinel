<div align="center">

# NEXUS SENTINEL

**See your network. Understand threats. Stay protected.**

A defensive security operations platform that turns a small or mid-sized network into something a team can actually watch: every device on one map, every signal correlated into a few incidents, and every AI verdict backed by measured numbers.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![Three.js](https://img.shields.io/badge/Three.js-3D%20map-000000?logo=threedotjs&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Isolation%20Forest-F7931E?logo=scikitlearn&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-compose-2496ED?logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/tests-40%20backend%20%C2%B7%2014%20unit%20%C2%B7%205%20e2e-2EA44F)

<img src="https://raw.githubusercontent.com/khadijabensaad/Nexus-sentinel/main/docs/demo/demo.gif" alt="NEXUS SENTINEL demo: overview, 3D network map, incidents, AI detection and assistant" width="100%">

[▶ Full-quality demo video (MP4, 85 s)](docs/demo/nexus-sentinel-demo.mp4)

</div>

---

## Contents

1. [The problem](#the-problem)
2. [What NEXUS SENTINEL brings](#what-nexus-sentinel-brings)
3. [Who it is for](#who-it-is-for)
4. [Product tour](#product-tour)
5. [Capabilities](#capabilities)
6. [AI: measured, not claimed](#ai-measured-not-claimed)
7. [Security and ethics](#security-and-ethics)
8. [Quick start](#quick-start)
9. [Architecture](#architecture)
10. [Quality and tests](#quality-and-tests)
11. [Documentation](#documentation)

---

## The problem

Small IT teams, SMEs, schools and security labs rarely have a SOC. Their security picture is spread across a port scanner, a few scripts, firewall logs and a spreadsheet of assets. The consequences are predictable:

- **Nobody knows what is on the network.** Unknown devices and forgotten services stay exposed for months.
- **Alerts pile up without context.** A port scan, a suspicious DNS query and a modified file are three separate notifications instead of one story.
- **"AI-powered" tools give no evidence.** A score without a dataset, a threshold or a false-positive rate cannot be trusted or defended.
- **Reporting is manual.** Management and auditors want a readable summary, not raw logs.

## What NEXUS SENTINEL brings

| Business need | How the platform answers it |
|---|---|
| **Know every asset** | Discovery (ping, TCP, ARP), port and service identification, a living inventory and an interactive 3D/2D map of the network |
| **Reduce alert fatigue** | One event bus and a correlation engine that groups signals from every module into incidents, and records *why* each event joined |
| **Detect what rules miss** | Isolation Forest anomaly detection on traffic windows, calibrated on the network's own baseline, with published precision, recall and false-positive rate |
| **Fix, not just find** | Every audit finding comes with a score, an explanation and a remediation step |
| **Respond in order** | Incident workflow (detection → analysis → containment → resolution), notes, evidence, assignees and an assistant that suggests the investigation order |
| **Report in minutes** | Executive, asset, audit, threat, incident-timeline and risk reports in PDF, plus CSV exports |
| **Train safely** | Demo mode replays a simulated network through the real detectors, so teams can learn and present without touching production |

## Who it is for

- **SMEs and IT teams without a SOC** who need one console for visibility, detection and response.
- **Security labs, schools and training centres** that want realistic incidents on a simulated network, then the same tools on an authorised lab.
- **Auditors and consultants** who need repeatable audits and clean reports on in-scope targets.

---

## Product tour

### Overview: the whole posture on one screen
Assets, active alerts, global risk score, live traffic, the network map and the latest security events.

![Overview](docs/screenshots/overview-dark.png)

Incident response phases come from real status changes. Threat level is the risk engine's criticality-weighted score. System health combines device availability and module readiness.

![Incident response, threat level and system health](docs/screenshots/overview-gauges.png)

### Network universe: see every device
A 3D map built from the asset inventory. Each device type has its own model, colours show status, and links carry animated traffic. Click a device and the camera flies to it, with risk, ports, alerts and incidents in one panel.

| 3D topology | Device investigation |
|---|---|
| ![3D topology](docs/screenshots/network-universe.png) | ![Device selected](docs/screenshots/network-selected.png) |

| Risk towers (height = risk score) | 2D map (works without WebGL) |
|---|---|
| ![Risk towers](docs/screenshots/network-risk-towers.png) | ![2D map](docs/screenshots/network-2d.png) |

### Incidents: one story instead of fifty alerts
Correlated timeline across modules, the reason each event was grouped, related assets, recommended actions, notes and a timeline PDF.

![Incident center](docs/screenshots/incidents.png)

### AI threat detection
Active model with its metrics, confusion matrix, per-behaviour detection rates, anomaly history and per-feature explanations.

![AI threat detection](docs/screenshots/ai.png)

### Discovery, audits and traffic

| Asset discovery | Security audits |
|---|---|
| ![Asset discovery](docs/screenshots/assets.png) | ![Security audits](docs/screenshots/audits.png) |

| Live traffic intelligence | IoC intelligence |
|---|---|
| ![Live traffic](docs/screenshots/traffic.png) | ![IoC intelligence](docs/screenshots/ioc.png) |

### Integrity, deception and secure transport

| File integrity monitor | Honeypot lab |
|---|---|
| ![File integrity](docs/screenshots/integrity.png) | ![Honeypot lab](docs/screenshots/honeypot.png) |

| Secure channel | Reports |
|---|---|
| ![Secure channel](docs/screenshots/channel.png) | ![Reports](docs/screenshots/reports.png) |

### Security assistant
Answers come only from platform data, with links to the incidents and assets they rely on. It cannot run scans or change anything.

![Security assistant](docs/screenshots/assistant.png)

### Light theme

| Overview | Network universe | Incidents |
|---|---|---|
| ![Overview light](docs/screenshots/overview-light.png) | ![Network light](docs/screenshots/network-light.png) | ![Incidents light](docs/screenshots/incidents-light.png) |

<details>
<summary>Sign-in and settings</summary>

| Sign in | Settings |
|---|---|
| ![Sign in](docs/screenshots/login.png) | ![Settings](docs/screenshots/settings.png) |

</details>

---

## Capabilities

| Module | What it does |
|---|---|
| **Network universe** | Data-driven 3D (React Three Fiber) and 2D topology, device models per type, risk-tower view, filters, connection highlighting, automatic quality and 2D fallback |
| **Asset discovery** | Ping sweep, TCP liveness, ARP discovery, TCP/UDP port scanning with banners and service identification, inventory history, CSV export |
| **Security audits** | HTTP security headers, SSL/TLS certificates and protocols, safe sensitive-path exposure, offline SSH password-robustness simulation, lab firewall filtering |
| **Live traffic** | Passive DNS analysis (blocklist, entropy, tunnelling), ARP-spoofing detection, SYN-flood and port-scan detection, syslog collector, real-time WebSocket stats |
| **AI detection** | Isolation Forest on 9 engineered features, documented dataset, baseline calibration, evaluation metrics, model registry |
| **Correlation and incidents** | Event deduplication, same-entity and related-entity correlation, multi-signal escalation, risk engine, status workflow |
| **File integrity** | SHA-256 baselines, modified/deleted/new detection, re-baseline, history (hashes only, never contents) |
| **Honeypot lab** | SSH/HTTP/Telnet decoys bound to localhost by default, transcripts, correlated alerts |
| **IoC intelligence** | Defang-aware extraction, categorisation, local blocklist plus optional AbuseIPDB/VirusTotal |
| **Secure channel** | X25519 + HKDF + AES-256-GCM sensor transport with key pinning and replay protection, standalone E2E chat, in-browser E2E analyst room |
| **Reports** | PDF reports with methodology and recommendations, CSV exports |
| **Platform** | JWT auth, RBAC (admin / analyst / viewer), audit log, demo/live modes that never mix records |

Each of the 15 tools from the original specification maps to one of these modules: see [docs/TECHNICAL.md §2](docs/TECHNICAL.md#2-the-15-pdf-tools--platform-modules).

## AI: measured, not claimed

Isolation Forest trained on the documented synthetic dataset NEXUS-SYNTH-v1, then calibrated on the monitored network's own baseline.

| Evaluation | Precision | Recall | F1 | ROC AUC | False-positive rate |
|---|---|---|---|---|---|
| Synthetic held-out set (1,980 windows) | 0.863 | 0.806 | 0.833 | 0.995 | 1.3 % |
| Network baseline hold-out (72 normal windows) | — | — | — | — | 2.8 % |

Port scans, SYN floods and beaconing are detected 100 % of the time. DNS tunnelling is caught 66 % of the time; the rule-based DNS analyzer covers the rest. Exfiltration is caught only 29 % of the time. Before baseline calibration the model flagged 94 % of normal demo traffic, and that measured failure is why calibration exists. These figures describe simulated behaviours, not real-network accuracy. Details: [docs/TECHNICAL.md §5](docs/TECHNICAL.md#5-ai-detection-pipeline).

## Security and ethics

NEXUS SENTINEL is **defensive** and meant for **authorized environments only**.

- Every active operation is restricted to `SCAN_ALLOWLIST` (`LAB_ALLOWLIST` for firewall probing). Out-of-scope targets are refused and logged.
- Rate limits and safe defaults. No credential brute-forcing (password robustness is an offline simulation), no DoS generation (the SYN module only detects), no exploitation.
- JWT authentication, role-based access, a full audit log, secrets in environment variables only.
- The honeypot binds to localhost by default. File integrity stores hashes only. Submitted passwords are never stored.
- Demo and live data carry their origin and are never mixed.

---

## Quick start

**Docker**
```bash
cp .env.example .env        # set JWT_SECRET, SENSOR_TOKEN, ADMIN_PASSWORD and SCAN_ALLOWLIST
docker compose up --build   # UI on http://localhost:8080
```

**Development** (Windows PowerShell shown; use `source .venv/bin/activate` on Linux/macOS)
```powershell
# backend
cd backend
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --port 8000 --no-access-log

# frontend (second terminal)
cd frontend
npm install
npm run dev                 # http://localhost:5173
```

Sign in with `ADMIN_EMAIL` / `ADMIN_PASSWORD` from `.env` (default `admin@nexus.local` / `ChangeMe!2026`; change it). Full instructions, including Windows/Npcap and a VirtualBox lab: [docs/INSTALL.md](docs/INSTALL.md).

## Architecture

```
React + Vite + TS + Tailwind + Framer Motion + React Three Fiber/Drei + Recharts + Zustand
        │ REST (JWT, RBAC)                         │ WebSocket (JWT)
FastAPI ─ routes → services ─ event bus → correlation engine → incidents → risk engine
        │ SQLAlchemy 2 + Alembic → PostgreSQL (SQLite for dev/tests)
native sensor agent ──(X25519 / AES-GCM)──▶ traffic pipeline → DNS · ARP · SYN · AI
```

```
backend/   app/{core, api/routes, models, schemas, database, services/*, ml/*}, alembic/, tests/
frontend/  src/{components/{layout,dashboard,3d,charts,ui,assistant}, pages/*, services, hooks, stores, utils}, e2e/
sensor/    nexus_sensor.py (capture / pcap replay), secure_chat.py
docs/      TECHNICAL.md · API.md · WEBSOCKET.md · INSTALL.md · USER_GUIDE.md · screenshots/ · demo/
```

## Quality and tests

| Suite | Command | Result |
|---|---|---|
| Backend: scanners, audits, detectors, correlation, ML, API, crypto | `cd backend && python -m pytest -q` | 40 passed |
| Frontend unit: topology layout, 3D helpers, incident phases | `cd frontend && npm test` | 14 passed |
| End-to-end: both themes, 3D device selection, risk towers, 2D, assistant, no-WebGL fallback | `cd frontend && npx playwright install chromium && npm run e2e` | 5 passed |
| Types and build | `cd frontend && npm run typecheck && npm run build` | clean |

## Documentation

- [Technical documentation](docs/TECHNICAL.md): architecture, tool mapping, data model, correlation, ML, 3D view, security model
- [REST API](docs/API.md) (generated from OpenAPI) · [WebSocket](docs/WEBSOCKET.md)
- [Installation](docs/INSTALL.md) · [User guide](docs/USER_GUIDE.md)
- Design tokens in Figma (dark and light colours, radius/spacing, text styles): https://www.figma.com/design/Wp8e1jeeFaUSmn203yRHcQ
