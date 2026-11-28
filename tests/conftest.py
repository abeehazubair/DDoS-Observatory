import dataclasses
import random

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

PW = "Str0ngPassw0rd!"


def make_settings(tmp_path, **kw):
    base = dict(db_path=str(tmp_path / "t.db"), admin_username="admin", admin_password=PW, rate_limit_enabled=False)
    base.update(kw)
    return Settings(**base)


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path)


@pytest.fixture
def client(settings):
    with TestClient(create_app(settings)) as c:
        yield c


def login(client, username="admin", password=PW):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    return r


def auth(client, username="admin", password=PW):
    r = login(client, username, password)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


@pytest.fixture
def admin(client):
    return auth(client)


@pytest.fixture
def operator(client, admin):
    client.post("/api/admin/users", headers=admin, json={"username": "oper", "password": PW, "role": "operator"})
    return auth(client, "oper")


@pytest.fixture
def viewer(client, admin):
    client.post("/api/admin/users", headers=admin, json={"username": "view", "password": PW, "role": "viewer"})
    return auth(client, "view")


def traffic(n, span_s, sources=5, label="t", seed=1):
    rnd = random.Random(seed)
    ev = [{"offset_ms": int(i * span_s * 1000 / n), "source_ip": f"10.0.0.{rnd.randint(1, sources)}",
           "path": "/index", "method": "GET", "status": 200} for i in range(n)]
    return {"scenario_label": label, "events": ev}


NORMAL = lambda: traffic(60, 60, sources=20, label="normal")      # ~1 rps
ATTACK = lambda: traffic(2000, 5, sources=50, label="flood")     # ~400 rps
