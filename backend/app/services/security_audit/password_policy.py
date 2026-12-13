"""PDF tool 10 — SSH password robustness, as an OFFLINE simulation.

No login attempt is ever made against a live service. The module:
  1. audits an sshd_config text for brute-force exposure, and
  2. simulates a dictionary campaign against lab account passwords supplied
     by the operator, estimating how many guesses each would survive and the
     time-to-compromise with and without the configured defences.
Passwords are evaluated in memory and never stored — only verdicts are.
"""
from __future__ import annotations

import math
import re

from app.services.security_audit.headers import grade_for

COMMON_PASSWORDS = [
    "123456", "password", "123456789", "12345678", "12345", "qwerty", "abc123", "football", "1234567", "monkey",
    "111111", "letmein", "1234", "dragon", "trustno1", "baseball", "iloveyou", "master", "sunshine", "ashley",
    "bailey", "passw0rd", "shadow", "123123", "654321", "superman", "qazwsx", "michael", "password1", "admin",
    "root", "toor", "admin123", "welcome", "welcome1", "changeme", "default", "guest", "raspberry", "ubuntu",
    "P@ssw0rd", "Password1", "Password123", "Azerty123", "azerty", "test", "test123", "user", "oracle", "cisco",
    "Summer2024", "Winter2025", "Spring2026", "qwerty123", "1q2w3e4r", "zaq12wsx", "pass", "secret", "login", "server",
]
_LEET = str.maketrans({"@": "a", "0": "o", "1": "i", "3": "e", "$": "s", "5": "s", "!": "i", "7": "t"})


def _charset_size(pw: str) -> int:
    size = 0
    size += 26 if re.search(r"[a-z]", pw) else 0
    size += 26 if re.search(r"[A-Z]", pw) else 0
    size += 10 if re.search(r"\d", pw) else 0
    size += 33 if re.search(r"[^A-Za-z0-9]", pw) else 0
    return max(size, 1)


def evaluate_password(pw: str, username: str = "") -> dict:
    lower = pw.lower()
    normalized = lower.translate(_LEET)
    common = {p.lower() for p in COMMON_PASSWORDS}
    in_dict = lower in common or normalized in common
    base_word = re.sub(r"[\d!@#$%^&*()_+=\-.]+$", "", normalized)
    pattern_hit = base_word in common or bool(re.fullmatch(r"(spring|summer|autumn|fall|winter)\d{2,4}!?", normalized))
    contains_user = bool(username) and username.lower() in lower
    entropy = len(pw) * math.log2(_charset_size(pw))
    if in_dict:
        guesses = COMMON_PASSWORDS.index(next(p for p in COMMON_PASSWORDS if p.lower() in (lower, normalized))) + 1
    elif pattern_hit or contains_user:
        guesses = 10_000
    else:
        guesses = 2 ** entropy / 2
    issues = []
    if len(pw) < 12:
        issues.append("shorter than 12 characters")
    if in_dict:
        issues.append("found in the common-password dictionary")
    elif pattern_hit:
        issues.append("dictionary word with predictable suffix")
    if contains_user:
        issues.append("contains the username")
    if _charset_size(pw) < 36:
        issues.append("uses fewer than two character classes")
    verdict = "weak" if (in_dict or pattern_hit or contains_user or entropy < 40) else ("fair" if entropy < 60 else "strong")
    return {"length": len(pw), "entropy_bits": round(entropy, 1), "estimated_guesses": guesses,
            "in_dictionary": in_dict, "verdict": verdict, "issues": issues}


def _human_time(seconds: float) -> str:
    if seconds > 31_536_000 * 1e6:
        return "more than a million years"
    for unit, n in (("years", 31_536_000), ("days", 86_400), ("hours", 3_600), ("minutes", 60)):
        if seconds >= n:
            return f"{seconds / n:,.1f} {unit}"
    return f"{seconds:,.1f} seconds"


def audit_sshd_config(text: str) -> tuple[list[dict], dict]:
    cfg = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            parts = line.split(None, 1)
            if len(parts) == 2:
                cfg[parts[0].lower()] = parts[1].strip()
    f = []
    if cfg.get("passwordauthentication", "yes").lower() == "yes":
        f.append({"title": "Password authentication enabled", "severity": "high",
                  "detail": "Brute-force and credential-stuffing attacks are possible.",
                  "remediation": "Set PasswordAuthentication no and use key-based authentication."})
    if cfg.get("permitrootlogin", "prohibit-password").lower() == "yes":
        f.append({"title": "Root login permitted with password", "severity": "critical",
                  "detail": "The most targeted account accepts direct logins.", "remediation": "Set PermitRootLogin no."})
    tries = int(cfg.get("maxauthtries", "6"))
    if tries > 4:
        f.append({"title": f"MaxAuthTries is {tries}", "severity": "medium",
                  "detail": "Each connection allows many guesses.", "remediation": "Set MaxAuthTries 3."})
    if cfg.get("permitemptypasswords", "no").lower() == "yes":
        f.append({"title": "Empty passwords permitted", "severity": "critical", "detail": "Accounts without passwords can log in.",
                  "remediation": "Set PermitEmptyPasswords no."})
    grace = cfg.get("logingracetime", "120")
    if grace.rstrip("s").isdigit() and int(grace.rstrip("s")) > 60:
        f.append({"title": f"LoginGraceTime is {grace}", "severity": "low", "detail": "Long unauthenticated sessions ease DoS.",
                  "remediation": "Set LoginGraceTime 30."})
    return f, {"max_auth_tries": tries, "password_auth": cfg.get("passwordauthentication", "yes (default)")}


def simulate(accounts: list[dict], sshd_config: str | None = None, lockout_threshold: int | None = 5,
             attempts_per_second: float = 10.0) -> dict:
    findings, config_info = ([], {})
    if sshd_config:
        findings, config_info = audit_sshd_config(sshd_config)
    results = []
    for acc in accounts:
        ev = evaluate_password(acc.get("password", ""), acc.get("username", ""))
        t_unprotected = ev["estimated_guesses"] / attempts_per_second
        compromised_with_lockout = lockout_threshold is not None and ev["estimated_guesses"] <= lockout_threshold
        results.append({"username": acc.get("username", "?"), **{k: v for k, v in ev.items() if k != "estimated_guesses"},
                        "estimated_guesses": f"{ev['estimated_guesses']:.3g}",
                        "time_without_lockout": _human_time(t_unprotected),
                        "survives_lockout": not compromised_with_lockout if lockout_threshold else None})
        if ev["verdict"] == "weak":
            findings.append({"title": f"Weak password for account '{acc.get('username', '?')}'",
                             "severity": "high" if ev["in_dictionary"] else "medium",
                             "detail": "; ".join(ev["issues"]) or "Low entropy.",
                             "remediation": "Enforce a 12+ character passphrase policy, block common passwords, enable MFA/keys."})
    if lockout_threshold is None:
        findings.append({"title": "No account lockout configured in the simulation", "severity": "medium",
                         "detail": "Unlimited online guessing allowed.", "remediation": "Use fail2ban / sshguard and MaxAuthTries."})
    weights = {"critical": 30, "high": 18, "medium": 8, "low": 3, "info": 0}
    score = max(0.0, 100.0 - sum(weights[f["severity"]] for f in findings))
    return {"score": score, "grade": grade_for(score), "findings": findings,
            "details": {"mode": "offline simulation — no network connection was made", "accounts": results,
                        "assumed_rate_per_s": attempts_per_second, "lockout_threshold": lockout_threshold,
                        "sshd": config_info}}
