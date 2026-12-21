import base64
import os
import tempfile

import pytest

_tmp = tempfile.mkdtemp(prefix="academy-test-")
os.environ["DATA_DIR"] = _tmp
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "root@academy.test"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "root-pass-1"

from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, engine  # noqa: E402
from app.main import app, bootstrap_admin  # noqa: E402
from app.security import limiter  # noqa: E402


@pytest.fixture()
def client():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    bootstrap_admin()
    limiter.clear()
    with TestClient(app) as c:
        yield c


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def login(client, ident, pw):
    r = client.post("/api/auth/login", json={"identifier": ident, "password": pw})
    assert r.status_code == 200, r.text
    return r.json()["token"], r.json()["userId"]


def valid_nid(prefix9: str) -> str:
    s = sum(int(prefix9[i]) * (10 - i) for i in range(9))
    rem = s % 11
    return prefix9 + str(rem if rem < 2 else 11 - rem)


def register(client, first="علی", last="رضایی", email="ali@test.com", nid9="123456789", pw="secret1"):
    nid = valid_nid(nid9)
    r = client.post("/api/auth/register", json={
        "firstName": first, "lastName": last, "email": email, "nationalId": nid, "password": pw})
    return r, nid


def tiny_png() -> str:
    raw = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 40)
    return base64.b64encode(raw).decode()


@pytest.fixture()
def admin(client):
    token, uid = login(client, "root@academy.test", "root-pass-1")
    return token, uid


def make_member(client, admin_token, name="شاگرد نمونه", email="m@test.com", nid="", pw="member1", active=True, **kw):
    body = {"fullName": name, "email": email, "nationalId": nid, "password": pw, "isActive": active, **kw}
    r = client.post("/api/users", json=body, headers=auth(admin_token))
    assert r.status_code == 201, r.text
    return r.json()
