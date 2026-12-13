#!/usr/bin/env python3
"""PDF tool 13 — End-to-end encrypted TCP chat (client/server), standalone.

Protocol
  1. each side sends its ephemeral X25519 public key (32 bytes)
  2. key = HKDF-SHA256(shared, salt = sorted(pubA || pubB), info="nexus-chat-v1") -> 2 directional keys
  3. frames: 4-byte length || 12-byte nonce || AES-256-GCM(ciphertext+tag); AAD = direction || counter
Both peers print a short safety number (hash of both public keys). Compare it out
of band to detect a man-in-the-middle — exactly like Signal's safety numbers.

  python secure_chat.py server --port 9009
  python secure_chat.py client --host 127.0.0.1 --port 9009
"""
from __future__ import annotations

import argparse
import hashlib
import secrets
import socket
import struct
import sys
import threading

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


class Channel:
    def __init__(self, sock: socket.socket, is_server: bool):
        self.sock = sock
        priv = X25519PrivateKey.generate()
        mine = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        sock.sendall(mine)
        theirs = recv_exact(sock, 32)
        shared = priv.exchange(X25519PublicKey.from_public_bytes(theirs))
        salt = b"".join(sorted([mine, theirs]))
        okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt, info=b"nexus-chat-v1").derive(shared)
        k_s2c, k_c2s = okm[:32], okm[32:]
        self.tx, self.rx = (AESGCM(k_s2c), AESGCM(k_c2s)) if is_server else (AESGCM(k_c2s), AESGCM(k_s2c))
        self.tx_dir, self.rx_dir = (b"S", b"C") if is_server else (b"C", b"S")
        self.tx_ctr = self.rx_ctr = 0
        self.safety = hashlib.sha256(salt).hexdigest()[:20]
        self.lock = threading.Lock()

    def send(self, text: str) -> None:
        with self.lock:
            self.tx_ctr += 1
            nonce = secrets.token_bytes(12)
            ct = self.tx.encrypt(nonce, text.encode(), self.tx_dir + struct.pack(">Q", self.tx_ctr))
            self.sock.sendall(struct.pack(">I", len(nonce) + len(ct)) + nonce + ct)

    def recv(self) -> str:
        (n,) = struct.unpack(">I", recv_exact(self.sock, 4))
        if n > 1 << 20:
            raise ConnectionError("frame too large")
        frame = recv_exact(self.sock, n)
        self.rx_ctr += 1
        # AES-GCM authentication fails on any tampering, reordering or replay (counter in AAD)
        return self.rx.decrypt(frame[:12], frame[12:], self.rx_dir + struct.pack(">Q", self.rx_ctr)).decode()


def chat(ch: Channel, label: str) -> None:
    print(f"[+] Secure channel up. Safety number: {ch.safety}  (compare with your peer)")
    print("    Type messages, Ctrl+C to quit.")

    def reader():
        try:
            while True:
                print(f"\r{label}: {ch.recv()}\n> ", end="", flush=True)
        except Exception as exc:
            print(f"\n[!] Channel closed: {exc}")
            sys.exit(0)

    threading.Thread(target=reader, daemon=True).start()
    try:
        while True:
            line = input("> ")
            if line:
                ch.send(line)
    except (KeyboardInterrupt, EOFError):
        print("\n[+] Bye.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("role", choices=["server", "client"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9009)
    a = ap.parse_args()
    if a.role == "server":
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((a.host, a.port))
        srv.listen(1)
        print(f"[+] Waiting on {a.host}:{a.port} …")
        conn, peer = srv.accept()
        print(f"[+] Peer {peer[0]} connected")
        chat(Channel(conn, True), "peer")
    else:
        s = socket.create_connection((a.host, a.port))
        chat(Channel(s, False), "peer")


if __name__ == "__main__":
    main()
