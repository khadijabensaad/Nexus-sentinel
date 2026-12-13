#!/usr/bin/env python3
"""NEXUS SENTINEL native sensor agent.

Captures packet *metadata* (no payloads) on a local interface, or replays a
pcap file, and streams batches to the backend over the encrypted channel
(X25519 + HKDF-SHA256 + AES-256-GCM, strictly increasing counters).

Why a native agent: Docker Desktop (Windows/macOS) containers cannot see the
host's network interfaces, and packet capture needs OS privileges.

Privileges
  Linux   : sudo python3 nexus_sensor.py ...  (or setcap cap_net_raw,cap_net_admin=eip on python)
  Windows : install Npcap (https://npcap.com), run the terminal as Administrator
  macOS   : sudo (BPF devices)
  --pcap  : replaying a capture file needs NO privileges

Examples
  python nexus_sensor.py --server http://127.0.0.1:8000 --token $SENSOR_TOKEN --interface eth0
  python nexus_sensor.py --server http://127.0.0.1:8000 --token $SENSOR_TOKEN --pcap lab.pcap
  python nexus_sensor.py --list-interfaces
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import queue
import secrets
import sys
import threading
import time

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"nexus-sensor-v1"


def summarize(pkt) -> dict | None:
    """Scapy packet -> metadata summary (same schema as the backend pipeline)."""
    from scapy.all import ARP, DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP  # type: ignore

    s: dict = {"ts": float(getattr(pkt, "time", time.time())), "length": len(pkt)}
    if pkt.haslayer(ARP):
        a = pkt[ARP]
        s.update(proto="ARP", src=a.psrc, dst=a.pdst,
                 arp={"op": "request" if a.op == 1 else "reply", "psrc": a.psrc, "hwsrc": a.hwsrc, "pdst": a.pdst})
        return s
    ip = pkt[IP] if pkt.haslayer(IP) else (pkt[IPv6] if pkt.haslayer(IPv6) else None)
    if ip is None:
        return None
    s.update(src=ip.src, dst=ip.dst)
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        s.update(proto="TCP", sport=int(t.sport), dport=int(t.dport), flags=str(t.flags))
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        s.update(proto="UDP", sport=int(u.sport), dport=int(u.dport))
    elif pkt.haslayer(ICMP):
        s.update(proto="ICMP")
    else:
        s.update(proto="OTHER")
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        s["dns"] = {"query": pkt[DNSQR].qname.decode(errors="replace").rstrip("."), "qtype": str(pkt[DNSQR].qtype),
                    "is_response": bool(pkt[DNS].qr)}
    return s


class SecureSession:
    def __init__(self, server: str, token: str, name: str, pinned: str | None):
        self.server = server.rstrip("/")
        self.priv = X25519PrivateKey.generate()
        pub = self.priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        r = httpx.post(f"{self.server}/api/sensor/handshake", timeout=10,
                       json={"sensor_name": name, "sensor_pub": base64.b64encode(pub).decode(), "token": token})
        if r.status_code != 200:
            raise SystemExit(f"Handshake refused ({r.status_code}): {r.text}")
        hs = r.json()
        server_pub = base64.b64decode(hs["server_pub"])
        fp = hashlib.sha256(server_pub).hexdigest()[:32]
        if pinned and fp != pinned:
            raise SystemExit(f"SERVER FINGERPRINT MISMATCH: expected {pinned}, got {fp}. Possible man-in-the-middle. Aborting.")
        if not pinned:
            print(f"[!] Server fingerprint {fp} not pinned. Pass --server-fingerprint {fp} to pin it.")
        self.sid = hs["session_id"]
        shared = self.priv.exchange(X25519PublicKey.from_public_bytes(server_pub))
        self.key = HKDF(algorithm=hashes.SHA256(), length=32, salt=self.sid.encode(), info=INFO).derive(shared)
        self.counter = 0
        print(f"[+] Encrypted session {self.sid[:8]}… established (server {fp}).")

    def send(self, payload: dict) -> int:
        self.counter += 1
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self.key).encrypt(nonce, json.dumps(payload).encode(), f"{self.sid}|{self.counter}".encode())
        r = httpx.post(f"{self.server}/api/sensor/ingest", timeout=15, json={
            "session_id": self.sid, "counter": self.counter, "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ct).decode()})
        r.raise_for_status()
        return r.json()["accepted"]


def main() -> None:
    ap = argparse.ArgumentParser(description="NEXUS SENTINEL sensor agent", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--server", default=os.environ.get("NEXUS_SERVER", "http://127.0.0.1:8000"))
    ap.add_argument("--token", default=os.environ.get("SENSOR_TOKEN"))
    ap.add_argument("--name", default=platform.node() or "sensor")
    ap.add_argument("--interface", help="interface to capture on (default: OS default)")
    ap.add_argument("--pcap", help="replay a pcap file instead of live capture (no privileges needed)")
    ap.add_argument("--bpf", default="arp or ip or ip6", help="BPF capture filter")
    ap.add_argument("--batch-seconds", type=float, default=2.0)
    ap.add_argument("--server-fingerprint", help="pin the server key fingerprint shown in the UI (Secure channel)")
    ap.add_argument("--list-interfaces", action="store_true")
    args = ap.parse_args()

    try:
        from scapy.all import AsyncSniffer, PcapReader, get_if_list  # type: ignore
    except ImportError:
        raise SystemExit("Scapy is required: pip install -r requirements.txt (and Npcap on Windows).")
    if args.list_interfaces:
        print("\n".join(get_if_list()))
        return
    if not args.token:
        raise SystemExit("Missing --token (or SENSOR_TOKEN env var). It must equal SENSOR_TOKEN in the backend .env.")

    sess = SecureSession(args.server, args.token, args.name, args.server_fingerprint)
    q: "queue.Queue[dict]" = queue.Queue(maxsize=200_000)

    def on_packet(pkt):
        s = summarize(pkt)
        if s:
            try:
                q.put_nowait(s)
            except queue.Full:
                pass  # backpressure: drop metadata rather than block capture

    done = threading.Event()
    if args.pcap:
        def replay():
            t_prev = None
            with PcapReader(args.pcap) as rd:
                for pkt in rd:
                    t = float(pkt.time)
                    if t_prev is not None and t - t_prev > 0:
                        time.sleep(min(t - t_prev, 1.0))
                    t_prev = t
                    pkt.time = time.time()  # re-time so detectors see live windows
                    on_packet(pkt)
            done.set()
        threading.Thread(target=replay, daemon=True).start()
        print(f"[+] Replaying {args.pcap}")
    else:
        sniffer = AsyncSniffer(iface=args.interface, filter=args.bpf, prn=on_packet, store=False)
        try:
            sniffer.start()
        except Exception as exc:  # usually missing privileges / Npcap
            raise SystemExit(f"Capture failed: {exc}\nRun as Administrator/root (Windows needs Npcap), or use --pcap.")
        print(f"[+] Capturing on {args.interface or 'default interface'} (filter: {args.bpf}). Ctrl+C to stop.")

    meta = {"platform": platform.system(), "interface": args.interface, "pcap": bool(args.pcap)}
    try:
        while True:
            time.sleep(args.batch_seconds)
            batch = []
            while not q.empty() and len(batch) < 20000:
                batch.append(q.get_nowait())
            if batch:
                n = sess.send({"packets": batch, "meta": meta})
                print(f"[>] sent {n} packet summaries")
            if done.is_set() and q.empty():
                print("[+] Replay finished.")
                break
    except KeyboardInterrupt:
        print("\n[+] Stopped.")
    except httpx.HTTPError as exc:
        sys.exit(f"Backend error: {exc}")


if __name__ == "__main__":
    main()
