import os
import sys
import tempfile
from pathlib import Path

_tmp = Path(tempfile.mkdtemp(prefix="nexus-test-"))
os.environ.update({
    "DATABASE_URL": f"sqlite:///{_tmp / 'test.db'}",
    "ENVIRONMENT": "test",
    "JWT_SECRET": "test-secret-" + "x" * 40,
    "ADMIN_EMAIL": "admin@nexus.local",
    "ADMIN_PASSWORD": "ChangeMe!2026",
    "SEED_DEMO_DATA": "true",
    "RUN_BACKGROUND_TASKS": "false",
    "SCAN_ALLOWLIST": "127.0.0.1/32,localhost",
    "LAB_ALLOWLIST": "127.0.0.1/32",
    "FIM_ALLOWED_ROOTS": f"{_tmp / 'fim'},{Path(__file__).resolve().parents[1] / 'fim_sandbox'}",
    "MODEL_DIR": str(_tmp / "models"),
    "SENSOR_TOKEN": "sensor-test-token-123",
})
(_tmp / "fim").mkdir()
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture(scope="session")
def tmp_root() -> Path:
    return _tmp


@pytest.fixture(scope="session")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def admin_headers(client):
    r = client.post("/api/auth/login", json={"email": "admin@nexus.local", "password": "ChangeMe!2026"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture()
def db(client):
    from app.database.session import SessionLocal

    s = SessionLocal()
    yield s
    s.close()
