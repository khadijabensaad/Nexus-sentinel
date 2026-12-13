"""PDF tool 3 — HTTP security headers checker with an explainable maturity score."""
from __future__ import annotations

import re

import httpx

from app.core.scope import ensure_url_in_scope

CHECKS = [
    # (header, weight, severity_if_missing, why, remediation)
    ("content-security-policy", 25, "high",
     "Without CSP the browser runs any injected script, so XSS has full impact.",
     "Add a Content-Security-Policy, start with default-src 'self' and avoid 'unsafe-inline'/'unsafe-eval'."),
    ("strict-transport-security", 20, "high",
     "Without HSTS a network attacker can downgrade users to HTTP (SSL stripping).",
     "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses."),
    ("x-frame-options", 12, "medium",
     "Without frame protection the page can be embedded for clickjacking.",
     "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'."),
    ("x-content-type-options", 10, "medium",
     "Without nosniff, browsers may MIME-sniff uploads into executable content.",
     "Send X-Content-Type-Options: nosniff."),
    ("referrer-policy", 8, "low",
     "Full URLs (tokens, IDs) can leak to third parties through the Referer header.",
     "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."),
    ("permissions-policy", 8, "low",
     "Powerful browser features (camera, geolocation) are not restricted.",
     "Send a Permissions-Policy that disables unused features, e.g. camera=(), microphone=()."),
    ("cross-origin-opener-policy", 7, "low",
     "The page shares a browsing context group with cross-origin popups (XS-Leaks).",
     "Send Cross-Origin-Opener-Policy: same-origin."),
]

GRADES = [(90, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E"), (0, "F")]


def grade_for(score: float) -> str:
    return next(g for t, g in GRADES if score >= t)


def analyze_headers(url: str, headers: dict[str, str], cookies: list[str]) -> dict:
    h = {k.lower(): v for k, v in headers.items()}
    https = url.lower().startswith("https://")
    findings, earned, possible = [], 0.0, 0.0

    for name, weight, sev, why, fix in CHECKS:
        if name == "strict-transport-security" and not https:
            findings.append({"title": "HSTS not applicable over plain HTTP", "severity": "medium", "header": name,
                             "detail": "The site was audited over HTTP; all traffic is unencrypted.",
                             "remediation": "Serve the site over HTTPS and redirect HTTP to HTTPS, then enable HSTS."})
            possible += weight
            continue
        possible += weight
        value = h.get(name)
        if name == "x-frame-options" and not value and "frame-ancestors" in h.get("content-security-policy", ""):
            value = "CSP frame-ancestors"
        if not value:
            findings.append({"title": f"Missing {name}", "severity": sev, "header": name, "detail": why, "remediation": fix})
            continue
        pts = weight
        if name == "content-security-policy" and re.search(r"'unsafe-(inline|eval)'", value):
            pts = weight * 0.5
            findings.append({"title": "CSP allows unsafe-inline / unsafe-eval", "severity": "medium", "header": name,
                             "detail": "These keywords re-enable most XSS vectors the policy is meant to block.",
                             "remediation": "Replace inline scripts with nonces or hashes and drop 'unsafe-*'."})
        if name == "strict-transport-security":
            m = re.search(r"max-age=(\d+)", value)
            if not m or int(m.group(1)) < 15552000:
                pts = weight * 0.5
                findings.append({"title": "HSTS max-age is shorter than 180 days", "severity": "low", "header": name,
                                 "detail": f"Current value: {value}", "remediation": "Use max-age=31536000."})
        if name == "x-content-type-options" and value.strip().lower() != "nosniff":
            pts = 0
            findings.append({"title": "Invalid X-Content-Type-Options", "severity": "medium", "header": name,
                             "detail": f"Value '{value}' is ignored by browsers.", "remediation": "Use nosniff."})
        earned += pts

    for leak in ("server", "x-powered-by", "x-aspnet-version"):
        v = h.get(leak)
        if v and re.search(r"\d", v):
            findings.append({"title": f"Version disclosed in {leak}", "severity": "low", "header": leak,
                             "detail": f"'{v}' tells attackers which exploits to try.",
                             "remediation": f"Remove or genericize the {leak} header."})
            earned -= 3

    for c in cookies:
        name = c.split("=", 1)[0]
        low = c.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in low]
        if https is False and "secure" in missing:
            missing.remove("secure")
        if missing:
            findings.append({"title": f"Cookie '{name}' missing {', '.join(missing)}", "severity": "medium",
                             "header": "set-cookie", "detail": "Session cookies without these flags can be stolen or sent cross-site.",
                             "remediation": "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies."})
            earned -= 2

    score = max(0.0, min(100.0, round(100 * earned / possible, 1))) if possible else 0.0
    present = sorted(n for n, *_ in CHECKS if n in h)
    return {"score": score, "grade": grade_for(score), "findings": findings,
            "details": {"present": present, "headers": {k: v for k, v in h.items() if not k.startswith("set-cookie")}}}


def audit_headers(url: str, timeout: float = 8.0) -> dict:
    ensure_url_in_scope(url)
    with httpx.Client(timeout=timeout, follow_redirects=False, verify=False,
                      headers={"User-Agent": "NexusSentinel-Audit/1.0"}) as client:
        resp = client.get(url)
    cookies = resp.headers.get_list("set-cookie")
    result = analyze_headers(url, dict(resp.headers), cookies)
    result["details"].update({"status_code": resp.status_code, "final_url": str(resp.url),
                              "redirect": resp.headers.get("location")})
    return result
