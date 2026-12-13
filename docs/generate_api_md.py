"""Regenerate docs/API.md from the FastAPI OpenAPI schema.

Run from backend/:
    RUN_BACKGROUND_TASKS=false SEED_DEMO_DATA=false DATABASE_URL=sqlite:///./tmp_openapi.db python ../docs/generate_api_md.py
"""
import sys
from pathlib import Path

sys.path.insert(0, ".")
from app.main import app  # noqa: E402

ORDER = ["auth", "system", "dashboard", "assets", "audits", "traffic", "ai", "incidents", "fim", "honeypot", "ioc",
         "reports", "assistant", "secure-channel"]
HEADER = """# NEXUS SENTINEL — REST API reference

Base URL: `/api`. Interactive docs: `/api/docs` (Swagger) and `/api/redoc`. Machine-readable schema: `/api/openapi.json`.

Authentication: `POST /api/auth/login` returns a JWT. Send it as `Authorization: Bearer <token>`.
Roles: **viewer** (read), **analyst** (read + operate: scans, audits, incidents, reports), **admin** (+ configure: mode, capture, honeypot, FIM paths; + manage users).

Mode rules: every read endpoint returns data of the *current mode* (`demo` or `live`) only. Endpoints that touch real systems (discovery, port scans, audits, FIM paths, honeypot, capture, IoC storage) return **409** in Demo Mode.
Scope rules: targets outside `SCAN_ALLOWLIST` (`LAB_ALLOWLIST` for the firewall mapper) return **403**; rate limits return **429**.

This file is generated from the OpenAPI schema by `docs/generate_api_md.py`.
"""


def main() -> None:
    spec = app.openapi()
    rows: dict[str, list] = {}
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            tag = (op.get("tags") or ["other"])[0]
            body = ""
            for ct, sch in op.get("requestBody", {}).get("content", {}).items():
                ref = sch.get("schema", {}).get("$ref", "")
                body = ref.split("/")[-1] if ref else ct
            params = ", ".join(p["name"] for p in op.get("parameters", []) if p["in"] == "query")
            rows.setdefault(tag, []).append((method.upper(), path, op.get("summary", ""), body, params))
    md = [HEADER]
    for tag in ORDER + [t for t in rows if t not in ORDER]:
        if tag not in rows:
            continue
        md += [f"## {tag}", "", "| Method | Path | Summary | Body | Query |", "|---|---|---|---|---|"]
        md += [f"| {m} | `{p}` | {s} | {b and '`' + b + '`'} | {q} |" for m, p, s, b, q in rows[tag]]
        md.append("")
    md += ["## Request schemas", ""]
    for name, sch in sorted(spec["components"]["schemas"].items()):
        if name.startswith(("HTTPValidationError", "ValidationError", "Body_")):
            continue
        req = set(sch.get("required", []))
        md += [f"**{name}**: " + ", ".join(f"`{k}`{'*' if k in req else ''}" for k in sch.get("properties", {})), ""]
    out = Path(__file__).with_name("API.md")
    out.write_text("\n".join(md))
    print(f"wrote {out} ({sum(len(v) for v in rows.values())} endpoints)")


if __name__ == "__main__":
    main()
