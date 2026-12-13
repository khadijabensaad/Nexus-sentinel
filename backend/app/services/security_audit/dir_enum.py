"""PDF tool 9 — Directory enumeration, safe authorized mode.

Restrictions (not configurable away): allowlisted hosts only, a short curated
wordlist (max DIR_ENUM_MAX_WORDS), GET with no body kept, a hard request-rate
limit and no recursion. It audits exposure of well-known sensitive paths, it is
not an aggressive brute-forcer.
"""
from __future__ import annotations

import time
from urllib.parse import urljoin

import httpx

from app.core.config import get_settings
from app.core.scope import ensure_url_in_scope

DEFAULT_WORDLIST = {
    ".git/HEAD": "critical", ".env": "critical", ".svn/entries": "high", "backup.zip": "high", "backup.sql": "critical",
    "db.sql": "critical", "dump.sql": "critical", "config.php.bak": "high", "wp-config.php.bak": "critical",
    ".DS_Store": "low", ".htaccess": "medium", ".htpasswd": "critical", "admin/": "medium", "administrator/": "medium",
    "phpmyadmin/": "high", "adminer.php": "high", "server-status": "medium", "server-info": "medium",
    "actuator/env": "high", "actuator/health": "info", "debug/": "medium", "console/": "medium", "swagger-ui.html": "low",
    "api/docs": "low", "docs": "low", "openapi.json": "low", "graphql": "low", "metrics": "medium", "phpinfo.php": "high",
    "test.php": "low", "info.php": "high", "uploads/": "low", "logs/": "medium", "log.txt": "medium", "error.log": "medium",
    "robots.txt": "info", "sitemap.xml": "info", "crossdomain.xml": "low", ".well-known/security.txt": "info",
    "web.config": "high", "composer.json": "low", "package.json": "low", "Dockerfile": "medium", "docker-compose.yml": "high",
    "id_rsa": "critical", ".ssh/": "critical", "private/": "medium", "old/": "low", "tmp/": "low",
}


def enumerate_paths(base_url: str, words: list[str] | None = None, timeout: float = 5.0) -> dict:
    ensure_url_in_scope(base_url)
    s = get_settings()
    words = (words or list(DEFAULT_WORDLIST))[: s.dir_enum_max_words]
    interval = 1.0 / max(0.5, s.http_audit_requests_per_second)
    base = base_url if base_url.endswith("/") else base_url + "/"
    results, findings = [], []
    with httpx.Client(timeout=timeout, follow_redirects=False, verify=False,
                      headers={"User-Agent": "NexusSentinel-Audit/1.0 (authorized)"}) as client:
        # baseline for soft-404 detection
        try:
            soft = client.get(urljoin(base, "nexus-sentinel-nonexistent-7f3a9"))
            soft_len, soft_code = len(soft.content), soft.status_code
        except httpx.HTTPError:
            soft_len, soft_code = -1, 404
        for w in words:
            t0 = time.monotonic()
            url = urljoin(base, w.lstrip("/"))
            try:
                r = client.get(url)
                code, length = r.status_code, len(r.content)
            except httpx.HTTPError as exc:
                results.append({"path": w, "status": None, "error": type(exc).__name__})
                continue
            finally:
                time.sleep(max(0.0, interval - (time.monotonic() - t0)))
            soft404 = code == soft_code and abs(length - soft_len) < 32 and code == 200
            results.append({"path": w, "status": code, "length": length, "soft_404": soft404})
            if soft404 or code == 404:
                continue
            sev = DEFAULT_WORDLIST.get(w, "low")
            if code == 200 and sev != "info":
                findings.append({"title": f"Exposed path /{w}", "severity": sev,
                                 "detail": f"HTTP 200, {length} bytes. This resource should not be publicly reachable.",
                                 "remediation": "Remove the file or restrict access at the web server / reverse proxy."})
            elif code in (401, 403) and sev in ("high", "critical"):
                findings.append({"title": f"Sensitive path exists but is protected: /{w}", "severity": "low",
                                 "detail": f"HTTP {code}. Its existence is disclosed.",
                                 "remediation": "Prefer returning 404 for sensitive paths that should not exist."})
    weights = {"critical": 30, "high": 18, "medium": 8, "low": 3, "info": 0}
    score = max(0.0, 100.0 - sum(weights[f["severity"]] for f in findings))
    from app.services.security_audit.headers import grade_for

    return {"score": score, "grade": grade_for(score), "findings": findings,
            "details": {"requests": len(results), "results": results, "rate_limit_rps": s.http_audit_requests_per_second}}
