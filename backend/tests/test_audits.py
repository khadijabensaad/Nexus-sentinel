from app.services.demo.seed import _self_signed
from app.services.security_audit.headers import analyze_headers
from app.services.security_audit.password_policy import audit_sshd_config, evaluate_password, simulate
from app.services.security_audit.tls import analyze_certificate, score_tls


def test_headers_scoring_good_vs_bad():
    good = analyze_headers("https://x.test", {
        "Content-Security-Policy": "default-src 'self'", "Strict-Transport-Security": "max-age=31536000",
        "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()", "Cross-Origin-Opener-Policy": "same-origin"}, [])
    bad = analyze_headers("https://x.test", {"Server": "Apache/2.4.1"}, ["SID=1; path=/"])
    assert good["score"] == 100 and good["grade"] == "A"
    assert bad["score"] < 20 and bad["grade"] == "F"
    titles = " ".join(f["title"] for f in bad["findings"])
    assert "content-security-policy" in titles and "Version disclosed" in titles and "Cookie 'SID'" in titles
    assert all(f["remediation"] for f in bad["findings"])


def test_csp_unsafe_inline_is_partial_credit():
    r = analyze_headers("https://x.test", {"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"}, [])
    assert any("unsafe-inline" in f["title"] for f in r["findings"])


def test_tls_self_signed_expiring_certificate():
    info = analyze_certificate(_self_signed(10), "portal.corp.demo", "self-signed certificate")
    assert info["self_signed"] and 8 <= info["days_left"] <= 10 and info["key"] == "RSA 2048"
    res = score_tls(info, {"TLSv1.0": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True}, "TLSv1.3", "x")
    sev = {f["title"]: f["severity"] for f in res["findings"]}
    assert any(t.startswith("Certificate expires") and s == "high" for t, s in sev.items())
    assert "Legacy protocol TLSv1.0 accepted" in sev
    assert res["score"] < 50


def test_password_simulation_is_offline_and_flags_weak():
    r = simulate([{"username": "bob", "password": "P@ssw0rd"}, {"username": "x", "password": "long-random-passphrase-8812!"}],
                 "PasswordAuthentication yes\nPermitRootLogin yes\n")
    accounts = {a["username"]: a for a in r["details"]["accounts"]}
    assert accounts["bob"]["verdict"] == "weak" and accounts["bob"]["in_dictionary"]
    assert accounts["x"]["verdict"] == "strong"
    dumped = str(r)
    assert "P@ssw0rd" not in dumped and "long-random-passphrase-8812!" not in dumped  # no plaintext kept
    assert "offline" in r["details"]["mode"]
    findings, _ = audit_sshd_config("PermitRootLogin yes\nMaxAuthTries 10")
    assert {f["severity"] for f in findings} >= {"critical", "medium"}


def test_leet_variants_detected():
    assert evaluate_password("Sunsh1ne")["verdict"] == "weak"
