# NEXUS SENTINEL — REST API reference

Base URL: `/api`. Interactive docs: `/api/docs` (Swagger) and `/api/redoc`. Machine-readable schema: `/api/openapi.json`.

Authentication: `POST /api/auth/login` returns a JWT. Send it as `Authorization: Bearer <token>`.
Roles: **viewer** (read), **analyst** (read + operate: scans, audits, incidents, reports), **admin** (+ configure: mode, capture, honeypot, FIM paths; + manage users).

Mode rules: every read endpoint returns data of the *current mode* (`demo` or `live`) only. Endpoints that touch real systems (discovery, port scans, audits, FIM paths, honeypot, capture, IoC storage) return **409** in Demo Mode.
Scope rules: targets outside `SCAN_ALLOWLIST` (`LAB_ALLOWLIST` for the firewall mapper) return **403**; rate limits return **429**.

This file is generated from the OpenAPI schema by `docs/generate_api_md.py`.

## auth

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| POST | `/api/auth/login` | Login | `LoginIn` |  |
| POST | `/api/auth/token` | OAuth2 form login (Swagger 'Authorize') | `Body_token_api_auth_token_post` |  |
| GET | `/api/auth/me` | Me |  |  |
| GET | `/api/auth/users` | List Users |  |  |
| POST | `/api/auth/users` | Create User | `UserCreate` |  |
| PATCH | `/api/auth/users/{user_id}` | Update User | `UserUpdate` |  |

## system

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/system/status` | Status |  |  |
| POST | `/api/system/mode` | Change Mode | `ModeIn` |  |
| POST | `/api/system/demo/reseed` | Reseed |  |  |
| POST | `/api/system/demo/scenario/{name}` | Scenario |  |  |
| GET | `/api/system/audit-log` | Audit Log |  | limit |
| GET | `/api/search` | Search |  | q |
| GET | `/api/notifications` | Notifications |  | limit |
| POST | `/api/notifications/read-all` | Read All |  |  |

## dashboard

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/dashboard/overview` | Overview |  |  |
| GET | `/api/topology` | Topology |  |  |
| GET | `/api/topology/node/{asset_id}` | Topology Node |  |  |

## assets

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/assets` | List Assets |  | q, device_type, status, sort, order |
| GET | `/api/assets/export.csv` | Export Assets |  |  |
| GET | `/api/assets/{asset_id}` | Get Asset |  |  |
| PATCH | `/api/assets/{asset_id}` | Update Asset | `AssetUpdate` |  |
| GET | `/api/discovery/capabilities` | Discovery Caps |  |  |
| GET | `/api/discovery/scans` | List Scans |  | limit |
| POST | `/api/discovery/scans` | Start Discovery | `DiscoveryIn` |  |
| GET | `/api/discovery/scans/{scan_id}` | Get Scan |  |  |
| POST | `/api/discovery/portscan` | Start Portscan | `PortScanIn` |  |

## audits

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/audits` | List Audits |  | kind, limit |
| POST | `/api/audits` | Start Audit | `AuditIn` |  |
| GET | `/api/audits/{audit_id}` | Get Audit |  |  |

## traffic

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/traffic/stats` | Stats |  |  |
| GET | `/api/traffic/samples` | Samples |  | minutes |
| GET | `/api/traffic/dns` | Dns |  | suspicious, limit |
| GET | `/api/traffic/arp` | Arp |  | limit |
| GET | `/api/traffic/syslog` | Syslog |  | limit, rule |
| POST | `/api/traffic/syslog` | Ingest Syslog | `SyslogIn` |  |
| GET | `/api/traffic/capture` | Capture Status |  |  |
| POST | `/api/traffic/capture/start` | Capture Start |  | interface |
| POST | `/api/traffic/capture/stop` | Capture Stop |  |  |

## ai

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/ai/models` | Models |  |  |
| POST | `/api/ai/models/train` | Train |  | seed |
| GET | `/api/ai/models/training` | Training Status |  |  |
| POST | `/api/ai/models/{model_id}/activate` | Activate |  |  |
| GET | `/api/ai/predictions` | Predictions |  | anomalies_only, host, limit |
| GET | `/api/ai/summary` | Summary |  |  |
| POST | `/api/ai/score` | Score | `ScoreIn` |  |

## incidents

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/incidents` | List Incidents |  | severity, status, asset_id, date_from, date_to, q |
| GET | `/api/incidents/{incident_id}` | Get Incident |  |  |
| PATCH | `/api/incidents/{incident_id}` | Update Incident | `IncidentUpdate` |  |
| POST | `/api/incidents/{incident_id}/notes` | Add Note | `NoteIn` |  |
| GET | `/api/alerts` | List Alerts |  | severity, module, uncorrelated, limit |
| POST | `/api/alerts/{alert_id}/ack` | Ack Alert |  |  |

## fim

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/fim/roots` | Fim Roots |  |  |
| GET | `/api/fim/paths` | Fim Paths |  |  |
| POST | `/api/fim/paths` | Fim Add | `FIMPathIn` |  |
| DELETE | `/api/fim/paths/{path_id}` | Fim Delete |  |  |
| POST | `/api/fim/paths/{path_id}/baseline` | Fim Baseline |  |  |
| POST | `/api/fim/paths/{path_id}/check` | Fim Check |  |  |
| GET | `/api/fim/paths/{path_id}/records` | Fim Records |  |  |
| GET | `/api/fim/events` | Fim Events |  | limit |

## honeypot

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/honeypot/status` | Hp Status |  |  |
| POST | `/api/honeypot/start` | Hp Start |  |  |
| POST | `/api/honeypot/stop` | Hp Stop |  |  |
| GET | `/api/honeypot/sessions` | Hp Sessions |  | limit |
| GET | `/api/honeypot/stats` | Hp Stats |  |  |

## ioc

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/ioc` | List Iocs |  | type, verified, q |
| GET | `/api/ioc/providers` | Ioc Providers |  |  |
| POST | `/api/ioc/extract` | Ioc Extract | `IoCIn` |  |

## reports

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/reports` | List Reports |  |  |
| POST | `/api/reports` | Create Report | `ReportIn` |  |
| GET | `/api/reports/{report_id}/download` | Download Report |  |  |
| GET | `/api/exports/{kind}.csv` | Export Csv |  |  |

## assistant

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| POST | `/api/assistant/ask` | Assistant | `AskIn` |  |

## secure-channel

| Method | Path | Summary | Body | Query |
|---|---|---|---|---|
| GET | `/api/sensor/identity` | Sensor Identity |  |  |
| POST | `/api/sensor/handshake` | Sensor Handshake | `HandshakeIn` |  |
| POST | `/api/sensor/ingest` | Sensor Ingest | `SensorMessageIn` |  |
| GET | `/api/sensor/sessions` | Sensor Sessions |  |  |
| GET | `/api/channel/messages` | Channel Messages |  | room, hours |
| POST | `/api/channel/messages` | Channel Post | `ChannelMessageIn` |  |

## Request schemas

**AskIn**: `question`*

**AssetUpdate**: `label`, `notes`, `is_authorized`, `device_type`

**AuditIn**: `kind`*, `target`*, `params`

**ChannelMessageIn**: `room`, `nonce_b64`*, `ciphertext_b64`*, `key_id`*

**DiscoveryIn**: `target`*, `methods`

**FIMPathIn**: `path`*, `recursive`

**HandshakeIn**: `sensor_name`*, `sensor_pub`*, `token`*

**IncidentUpdate**: `status`, `assignee`

**IoCIn**: `text`*, `source`, `lookup`, `store`

**LoginIn**: `email`*, `password`*

**ModeIn**: `mode`*

**NoteIn**: `body`*, `kind`, `evidence_ref`

**PortScanIn**: `target`*, `ports`, `protocol`, `banners`

**ReportIn**: `kind`*, `format`, `incident_id`

**ScoreIn**: `rows`*

**SensorMessageIn**: `session_id`*, `counter`*, `nonce`*, `ciphertext`*

**SyslogIn**: `host`*, `message`*

**UserCreate**: `email`*, `full_name`, `password`*, `role`

**UserUpdate**: `full_name`, `role`, `is_active`, `password`
