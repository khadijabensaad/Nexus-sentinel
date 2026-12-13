"""PDF tool 4 — SSL/TLS certificate auditor."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from app.core.scope import ensure_in_scope
from app.services.security_audit.headers import grade_for

PROTOCOLS = [("TLSv1.0", "TLSv1"), ("TLSv1.1", "TLSv1_1"), ("TLSv1.2", "TLSv1_2"), ("TLSv1.3", "TLSv1_3")]


def _name(n: x509.Name) -> str:
    try:
        return n.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except IndexError:
        return n.rfc4514_string()


def _probe_protocol(host: str, port: int, attr: str, timeout: float) -> bool | None:
    version = getattr(ssl.TLSVersion, attr, None)
    if version is None:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
        if attr in ("TLSv1", "TLSv1_1"):
            ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None  # local OpenSSL cannot test this version
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError):
        return False


def analyze_certificate(der: bytes, host: str, verify_error: str | None) -> dict:
    cert = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc)
    not_after = cert.not_valid_after_utc
    days_left = (not_after - now).days
    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        key = f"RSA {pub.key_size}"
        weak_key = pub.key_size < 2048
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key = f"EC {pub.curve.name}"
        weak_key = pub.curve.key_size < 256
    else:
        key, weak_key = type(pub).__name__, False
    sig = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
    self_signed = cert.issuer == cert.subject
    return {
        "subject": _name(cert.subject), "issuer": _name(cert.issuer), "serial": format(cert.serial_number, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(), "not_after": not_after.isoformat(), "days_left": days_left,
        "sans": sans, "key": key, "weak_key": weak_key, "signature_hash": sig, "self_signed": self_signed,
        "verify_error": verify_error,
    }


def audit_tls(host: str, port: int = 443, timeout: float = 6.0) -> dict:
    ensure_in_scope(host)
    verify_error = None
    negotiated, cipher = None, None
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                negotiated, cipher = ss.version(), ss.cipher()[0]
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
        ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx2.check_hostname, ctx2.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx2.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                negotiated, cipher = ss.version(), ss.cipher()[0]

    info = analyze_certificate(der, host, verify_error)
    support = {label: _probe_protocol(host, port, attr, timeout) for label, attr in PROTOCOLS}
    return score_tls(info, support, negotiated, cipher)


def score_tls(info: dict, support: dict, negotiated: str | None, cipher: str | None) -> dict:
    verify_error = info.get("verify_error")
    findings, score = [], 100.0

    d = info["days_left"]
    if d < 0:
        findings.append({"title": "Certificate expired", "severity": "critical", "detail": f"Expired {-d} days ago.",
                         "remediation": "Renew the certificate immediately and automate renewal (e.g. ACME)."}); score -= 50
    elif d <= 14:
        findings.append({"title": f"Certificate expires in {d} days", "severity": "high", "detail": info["not_after"],
                         "remediation": "Renew now and set up automated renewal."}); score -= 25
    elif d <= 30:
        findings.append({"title": f"Certificate expires in {d} days", "severity": "medium", "detail": info["not_after"],
                         "remediation": "Schedule renewal; consider ACME automation."}); score -= 10
    if verify_error:
        findings.append({"title": "Certificate not trusted", "severity": "high", "detail": verify_error,
                         "remediation": "Use a certificate from a trusted CA that matches the hostname, with the full chain."}); score -= 30
    if info["self_signed"]:
        findings.append({"title": "Self-signed certificate", "severity": "medium", "detail": f"Issuer = subject ({info['issuer']}).",
                         "remediation": "Replace with a CA-issued certificate outside of lab environments."}); score -= 10
    if info["weak_key"]:
        findings.append({"title": f"Weak key ({info['key']})", "severity": "high", "detail": "Below 2048-bit RSA / 256-bit EC.",
                         "remediation": "Reissue with RSA 2048+ or ECDSA P-256+."}); score -= 20
    if info["signature_hash"] in ("sha1", "md5"):
        findings.append({"title": f"Weak signature hash ({info['signature_hash']})", "severity": "high", "detail": "Collision attacks are practical.",
                         "remediation": "Reissue with SHA-256 or better."}); score -= 20
    for legacy in ("TLSv1.0", "TLSv1.1"):
        if support.get(legacy):
            findings.append({"title": f"Legacy protocol {legacy} accepted", "severity": "medium", "detail": "Deprecated by RFC 8996.",
                             "remediation": "Disable TLS 1.0/1.1; keep TLS 1.2 and 1.3."}); score -= 10
    if support.get("TLSv1.3") is False:
        findings.append({"title": "TLS 1.3 not supported", "severity": "low", "detail": "TLS 1.3 removes legacy cipher suites and speeds up handshakes.",
                         "remediation": "Enable TLS 1.3 on the server."}); score -= 5
    score = max(0.0, score)
    return {"score": score, "grade": grade_for(score), "findings": findings,
            "details": {"certificate": info, "protocols": support, "negotiated": negotiated, "cipher": cipher,
                        "note": "None = this machine's OpenSSL cannot test that protocol version."}}
