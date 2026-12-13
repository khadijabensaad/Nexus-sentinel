"""PDF tool 13 — Encrypted channel (X25519 key agreement + HKDF + AES-256-GCM).

Used as the transport between the native sensor agent and the backend:
  1. sensor -> POST /api/sensor/handshake {sensor_name, sensor_pub, token}
  2. both sides compute shared = X25519(priv, peer_pub)
     key = HKDF-SHA256(shared, salt=session_id, info="nexus-sensor-v1")
  3. sensor -> POST /api/sensor/ingest {session_id, counter, nonce, ciphertext}
     AAD = session_id || counter ; counters must strictly increase (replay protection)
The server's long-term public key fingerprint is shown in the UI so the sensor
operator can pin it (sensor --server-fingerprint) against MITM.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import AppSetting, SensorSession

INFO = b"nexus-sensor-v1"


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def derive_key(priv: X25519PrivateKey, peer_pub: bytes, session_id: str) -> bytes:
    shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=session_id.encode(), info=INFO).derive(shared)


def encrypt(key: bytes, session_id: str, counter: int, payload: dict) -> dict:
    nonce = secrets.token_bytes(12)
    aad = f"{session_id}|{counter}".encode()
    ct = AESGCM(key).encrypt(nonce, json.dumps(payload).encode(), aad)
    return {"session_id": session_id, "counter": counter, "nonce": b64e(nonce), "ciphertext": b64e(ct)}


def decrypt(key: bytes, session_id: str, counter: int, nonce_b64: str, ct_b64: str) -> dict:
    aad = f"{session_id}|{counter}".encode()
    return json.loads(AESGCM(key).decrypt(b64d(nonce_b64), b64d(ct_b64), aad))


def server_private_key(db: Session) -> X25519PrivateKey:
    row = db.get(AppSetting, "sensor_server_key")
    if row:
        return X25519PrivateKey.from_private_bytes(b64d(row.value))
    priv = X25519PrivateKey.generate()
    raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    db.add(AppSetting(key="sensor_server_key", value=b64e(raw)))
    db.commit()
    return priv


def public_bytes(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(pub: bytes) -> str:
    return hashlib.sha256(pub).hexdigest()[:32]


def server_identity(db: Session) -> dict:
    pub = public_bytes(server_private_key(db))
    return {"public_key": b64e(pub), "fingerprint": fingerprint(pub), "algorithm": "X25519 + HKDF-SHA256 + AES-256-GCM"}


class ChannelError(PermissionError):
    pass


def handshake(db: Session, sensor_name: str, sensor_pub_b64: str, token: str) -> dict:
    if not hmac.compare_digest(token, get_settings().sensor_token):
        raise ChannelError("Invalid sensor token.")
    peer = b64d(sensor_pub_b64)
    if len(peer) != 32:
        raise ChannelError("Invalid X25519 public key.")
    priv = server_private_key(db)
    sid = secrets.token_hex(16)
    key = derive_key(priv, peer, sid)
    db.add(SensorSession(session_id=sid, sensor_name=sensor_name[:120], peer_fingerprint=fingerprint(peer),
                         key_b64=b64e(key)))
    db.commit()
    pub = public_bytes(priv)
    return {"session_id": sid, "server_pub": b64e(pub), "server_fingerprint": fingerprint(pub)}


def open_message(db: Session, session_id: str, counter: int, nonce: str, ciphertext: str) -> dict:
    from sqlalchemy import select

    sess = db.scalar(select(SensorSession).where(SensorSession.session_id == session_id,
                                                 SensorSession.is_active.is_(True)))
    if not sess:
        raise ChannelError("Unknown or closed session.")
    if counter <= sess.last_counter:
        raise ChannelError("Replay detected: counter did not increase.")
    try:
        payload = decrypt(b64d(sess.key_b64), session_id, counter, nonce, ciphertext)
    except Exception as exc:
        raise ChannelError("Decryption/authentication failed.") from exc
    sess.last_counter = counter
    sess.messages += 1
    sess.last_seen = datetime.now(timezone.utc)
    db.commit()
    return payload


def session_to_dict(s: SensorSession) -> dict:
    return {"session_id": s.session_id, "sensor_name": s.sensor_name, "peer_fingerprint": s.peer_fingerprint,
            "established_at": s.established_at, "last_seen": s.last_seen, "messages": s.messages,
            "is_active": s.is_active, "meta": s.meta}
