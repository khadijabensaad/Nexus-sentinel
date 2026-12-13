# Installation

Two ways to run NEXUS SENTINEL: **Docker Compose** (closest to production) or **local development** (fastest iteration, and the only way to do packet capture inside the backend). Live traffic from a real interface always comes from the **native sensor agent**, because containers on Docker Desktop cannot see host interfaces.

## Option A — Docker Compose

Requirements: Docker Desktop (Windows/macOS) or Docker Engine + Compose v2 (Linux).

```bash
cp .env.example .env
# edit .env: JWT_SECRET, SENSOR_TOKEN, POSTGRES_PASSWORD, ADMIN_PASSWORD, SCAN_ALLOWLIST
docker compose up --build
```

* UI: <http://localhost:8080>. Sign in with `ADMIN_EMAIL` / `ADMIN_PASSWORD`.
* API docs: <http://localhost:8000/api/docs>
* The backend runs `alembic upgrade head` before starting.
* Directories placed in `./fim_watch` can be monitored by the file integrity module.

## Option B — local development

Requirements: Python 3.11+ (tested 3.13), Node 20+ (tested 22), optional PostgreSQL 14+.

```bash
# backend
cd backend
python -m venv .venv
.venv\Scripts\activate            # Windows   (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt
copy ..\.env.example .env         # Linux/macOS: cp ../.env.example .env
# SQLite is used when DATABASE_URL is not set (development only). For PostgreSQL:
#   DATABASE_URL=postgresql+psycopg://nexus:password@localhost:5432/nexus
alembic upgrade head
uvicorn app.main:app --reload --port 8000

# frontend (second terminal)
cd frontend
npm install
npm run dev                        # http://localhost:5173 (proxies /api and /ws to :8000)
```

Run the tests:

```bash
cd backend && pytest -q
cd frontend && npm run typecheck && npm test && npm run build
```

## Live traffic: the sensor agent

```bash
cd sensor
pip install -r requirements.txt
python nexus_sensor.py --list-interfaces
python nexus_sensor.py --server http://127.0.0.1:8000 --token <SENSOR_TOKEN> --interface <name> \
       --server-fingerprint <fingerprint shown in Secure channel page>
```

| OS | Requirement for live capture |
|---|---|
| Windows 10/11 | Install **Npcap** (<https://npcap.com>, keep "WinPcap API-compatible mode" ticked). Run the terminal **as Administrator**. Interface names look like `\Device\NPF_{GUID}`; use `--list-interfaces`. |
| Linux | `sudo python3 nexus_sensor.py …`, or grant capabilities: `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))` |
| macOS | `sudo` (BPF devices) |
| Any | `--pcap file.pcap` replays a capture **without privileges**. This is good for lab exercises and demonstrations. |

Switch the UI to **Live** (admin only) to see sensor data. Demo data remains untouched.

## Building a safe lab (recommended)

1. In VirtualBox create a **Host-only network** (e.g. `192.168.56.0/24`).
2. Attach lab VMs (e.g. Metasploitable 2, a Debian web server with nginx + self-signed TLS, a pfSense/OPNsense VM) to it.
3. Set `SCAN_ALLOWLIST=127.0.0.1/32,localhost,192.168.56.0/24` and `LAB_ALLOWLIST=192.168.56.0/24`.
4. Run the sensor on the host-only adapter (`VirtualBox Host-Only Ethernet Adapter`).
5. Point lab syslog at the collector: `SYSLOG_ENABLED=true`, `SYSLOG_HOST=0.0.0.0` (only on the host-only interface!), `SYSLOG_PORT=5514`.
6. Honeypot: keep `HONEYPOT_HOST=127.0.0.1`, or bind it to the host-only adapter IP. Never to a production interface.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| "Target is outside the authorized scan allowlist" | Intended. Add the network to `SCAN_ALLOWLIST` only if you are authorized, then restart the backend. |
| Scans/audits return 409 | You are in Demo Mode. Switch to Live in the top bar (admin). |
| Discovery finds nothing with ARP | No raw-socket privileges: ARP falls back to the OS cache. Run the backend as Administrator/root or rely on ping + TCP liveness. |
| Live traffic stays empty | Start the sensor agent (or backend capture with privileges). Docker cannot capture host traffic. |
| `Handshake refused (401)` | `SENSOR_TOKEN` differs between sensor and backend `.env`. |
| `SERVER FINGERPRINT MISMATCH` | You pinned the wrong fingerprint, or something is intercepting traffic. Check the Secure channel page. |
| Users logged out after restart | Set a fixed `JWT_SECRET` in `.env` (a random one is generated otherwise). |


## Tests de bout en bout (Playwright)

```powershell
cd frontend
npm install
npx playwright install chromium
# backend lancé sur :8000 et frontend sur :5173 (npm run dev) dans deux autres terminaux
npm run e2e
```
