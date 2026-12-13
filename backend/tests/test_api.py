import base64
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from app.services.secure_channel.service import b64d, derive_key, encrypt


def test_auth_required(client):
    assert client.get("/api/dashboard/overview").status_code == 401
    assert client.post("/api/auth/login", json={"email": "admin@nexus.local", "password": "wrong"}).status_code == 401


def test_rbac_viewer_cannot_operate(client, admin_headers):
    r = client.post("/api/auth/users", headers=admin_headers,
                    json={"email": "viewer@nexus.local", "password": "Viewer!2026x", "role": "viewer"})
    assert r.status_code in (201, 409)
    tok = client.post("/api/auth/login", json={"email": "viewer@nexus.local", "password": "Viewer!2026x"}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    assert client.get("/api/assets", headers=h).status_code == 200
    assert client.post("/api/reports", headers=h, json={"kind": "assets", "format": "csv"}).status_code == 403
    assert client.post("/api/system/mode", headers=h, json={"mode": "live"}).status_code == 403


def test_overview_and_topology_are_data_driven(client, admin_headers):
    o = client.get("/api/dashboard/overview", headers=admin_headers).json()
    assert o["origin"] == "demo" and o["assets"]["total"] == 22
    assert o["incidents"]["open"] >= 3 and o["risk"]["factors"]
    t = client.get("/api/topology", headers=admin_headers).json()
    ids = {n["id"] for n in t["nodes"]}
    assert len(t["nodes"]) == 22 and all(l["source"] in ids and l["target"] in ids for l in t["links"])
    assert any(n["status"] == "critical" for n in t["nodes"])


def test_incident_timeline_traceable(client, admin_headers):
    incs = client.get("/api/incidents", headers=admin_headers).json()
    big = max(incs, key=lambda i: i["event_count"])
    d = client.get(f"/api/incidents/{big['id']}", headers=admin_headers).json()
    assert len(d["timeline"]) == big["event_count"] >= 5
    assert all(e["reason"] and e["alert"]["id"] for e in d["timeline"])
    r = client.patch(f"/api/incidents/{big['id']}", headers=admin_headers, json={"status": "contained"})
    assert r.json()["status"] == "contained" and r.json()["notes"][-1]["kind"] == "status"


def test_active_actions_blocked_in_demo_mode(client, admin_headers):
    r = client.post("/api/discovery/scans", headers=admin_headers, json={"target": "127.0.0.1/32"})
    assert r.status_code == 409


def test_live_mode_scope_enforced(client, admin_headers):
    assert client.post("/api/system/mode", headers=admin_headers, json={"mode": "live"}).status_code == 200
    try:
        r = client.post("/api/audits", headers=admin_headers, json={"kind": "headers", "target": "https://example.com"})
        assert r.status_code == 403 and "allowlist" in r.json()["detail"]
        r = client.post("/api/discovery/portscan", headers=admin_headers, json={"target": "127.0.0.1", "ports": "1-65535"})
        assert r.status_code == 403
        assert client.get("/api/assets", headers=admin_headers).json() is not None
        r = client.post("/api/audits", headers=admin_headers, json={"kind": "password_policy", "target": "lab",
                                                                     "params": {"accounts": [{"username": "u", "password": "123456"}]}})
        assert r.status_code == 202
        stored = client.get(f"/api/audits/{r.json()['id']}", headers=admin_headers).json()
        assert "123456" not in json.dumps(stored["details"].get("params", {}))
    finally:
        client.post("/api/system/mode", headers=admin_headers, json={"mode": "demo"})


def test_reports_pdf_and_csv(client, admin_headers):
    r = client.post("/api/reports", headers=admin_headers, json={"kind": "executive", "format": "pdf"})
    assert r.status_code == 201
    pdf = client.get(f"/api/reports/{r.json()['id']}/download", headers=admin_headers)
    assert pdf.content[:4] == b"%PDF" and len(pdf.content) > 3000
    csv = client.get("/api/exports/incidents.csv", headers=admin_headers)
    assert csv.status_code == 200 and csv.text.startswith("ref,title")


def test_assistant_is_grounded(client, admin_headers):
    r = client.post("/api/assistant/ask", headers=admin_headers, json={"question": "Why is 10.10.3.40 suspicious?"}).json()
    assert r["intent"] == "why_suspicious" and "10.10.3.40" in r["answer"]
    assert any(ref["type"] == "asset" for ref in r["references"]) and r["uncertainty"]
    r = client.post("/api/assistant/ask", headers=admin_headers, json={"question": "Why is 10.250.250.250 suspicious?"}).json()
    assert "could not identify" in r["answer"]


def test_secure_sensor_channel_roundtrip_and_replay(client):
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    bad = client.post("/api/sensor/handshake", json={"sensor_name": "s1", "sensor_pub": base64.b64encode(pub).decode(),
                                                      "token": "wrong-token-xyz"})
    assert bad.status_code == 401
    hs = client.post("/api/sensor/handshake", json={"sensor_name": "s1", "sensor_pub": base64.b64encode(pub).decode(),
                                                     "token": "sensor-test-token-123"}).json()
    key = derive_key(priv, b64d(hs["server_pub"]), hs["session_id"])
    msg = encrypt(key, hs["session_id"], 1, {"packets": [{"src": "10.0.0.2", "dst": "10.0.0.3", "proto": "UDP", "length": 99}]})
    ok = client.post("/api/sensor/ingest", json=msg)
    assert ok.status_code == 200 and ok.json()["accepted"] == 1
    assert client.post("/api/sensor/ingest", json=msg).status_code == 401  # replay
    tampered = encrypt(key, hs["session_id"], 2, {"packets": []})
    tampered["ciphertext"] = base64.b64encode(b"x" * 40).decode()
    assert client.post("/api/sensor/ingest", json=tampered).status_code == 401


def test_websocket_requires_valid_token(client, admin_headers):
    import pytest
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws?token=bad") as ws:
            ws.receive_text()
    token = admin_headers["Authorization"].split()[1]
    with client.websocket_connect(f"/ws?token={token}&channels=system") as ws:
        ws.send_text("ping")
        assert "pong" in ws.receive_text()
