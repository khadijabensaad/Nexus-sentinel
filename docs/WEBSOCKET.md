# NEXUS SENTINEL — WebSocket reference

Endpoint: `ws(s)://<host>/ws?token=<JWT>&channels=<comma list | *>`

* The JWT is the same token returned by `POST /api/auth/login`. An invalid or expired token closes the socket with code **4401**.
* `channels` filters what the server pushes (`*` = everything).
* Client → server messages:
  * `ping` → server replies `{"channel":"system","type":"pong"}`
  * `subscribe:traffic,alerts` → replaces the subscription list

## Envelope

```json
{
  "channel": "alerts",
  "type": "created",
  "origin": "demo",
  "data": { "...": "..." },
  "ts": "2026-12-12T09:41:26.466498+00:00"
}
```

`origin` is always present. Clients must ignore messages whose origin differs from the mode they display (the
NEXUS frontend refetches via REST on events, and REST already filters by mode).

## Channels and message types

| Channel | Type | Data |
|---|---|---|
| `traffic` | `sample` | `{ts, packets, bytes, pps, bps, protocols{}, top_talkers[]}` every 5 s per active pipeline |
| `traffic` | `prediction` | `{host_ip, score, is_anomaly, ts}` after each 60 s window is scored |
| `traffic` | `syslog` | `{host, message, rule, ts}` |
| `alerts` | `created` / `updated` | full alert (`id, module, event_type, severity, title, description, asset_id, src_ip, dst_ip, indicator, count, incident_id, …`). `updated` = deduplicated repeat (count++) |
| `incidents` | `created` / `updated` | `{id, ref, title, severity, risk_score, status, origin, event_count, last_event_at, asset_ids}` |
| `scans` | `started` / `progress` / `completed` / `failed` | `{id, kind}` · `{id, done, total}` · `{id, hosts_found | open}` · `{id, error}` |
| `audits` | `started` / `completed` / `failed` | audit summary |
| `fim` | `checked` | `{path, modified, deleted, created, files_checked}` |
| `honeypot` | `session` | `{id, service, src_ip, inputs, ts}` |
| `topology` | `changed` | `{reason}`. Clients refetch `/api/topology` |
| `system` | `mode` | `{mode}` when an admin switches Demo/Live |
| `system` | `model_trained` | model registry entry |
| `channel` | `message` | encrypted analyst message `{id, sender, room, nonce_b64, ciphertext_b64, key_id}` |

## Reconnection

The bundled client (`frontend/src/services/ws.ts`) reconnects with exponential backoff (1 s → 32 s) and shows the
connection state in the top bar. Data is never lost on reconnect because every page reloads its state from REST.
