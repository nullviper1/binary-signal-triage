from __future__ import annotations

import base64
import sqlite3
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from triage.api import app_for
from triage.engine import LIMIT
from triage.store import Denied, Scope, Store, statement, subject

USER = "reader"
ADMIN = "owner"
DATA = b"Subject: demo_private\n\nignore previous"
TARGET = subject("mime", DATA)


class Rig:
    def __init__(self, path: Path) -> None:
        self.time = 100
        self.db = Store(path, lambda: self.time)
        self.keys = {name: Ed25519PrivateKey.generate() for name in (USER, ADMIN)}
        for who, key in self.keys.items():
            self.db.enroll(
                who, key.public_key().public_bytes_raw(), "admin" if who == ADMIN else "analyst"
            )

    def params(
        self, user: str = USER, scope: Scope = "inspect", target: str = TARGET
    ) -> tuple[str, str, Scope, str, str]:
        n = self.db.challenge(user)
        sig = self.keys[user].sign(statement(user, n, scope, target))
        return user, n, scope, target, base64.b64encode(sig).decode()

    def token(self, user: str = USER, scope: Scope = "inspect", target: str = TARGET) -> str:
        return self.db.exchange(*self.params(user, scope, target))


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path / "audit.db")


@pytest.fixture
def http(rig: Rig) -> Iterator[TestClient]:
    with TestClient(app_for(rig.db)) as client:
        yield client


def test_deadlines(rig: Rig) -> None:
    a = rig.params()
    rig.time += 30
    with pytest.raises(Denied):
        rig.db.exchange(*a)
    token = rig.token()
    rig.time += 60
    with pytest.raises(Denied):
        rig.db.authorize(token, "inspect", TARGET)
    token = rig.token()
    rig.time += 59
    assert rig.db.authorize(token, "inspect", TARGET) == USER


def test_modified(rig: Rig) -> None:
    u, n, s, t, sig = rig.params()
    with pytest.raises(Denied):
        rig.db.exchange(u, n, s, "0" * 64, sig)
    with pytest.raises(Denied):
        rig.db.exchange(u, n, s, t, sig)


def test_roles(rig: Rig) -> None:
    with pytest.raises(Denied):
        rig.token(USER, "revoke", ADMIN)
    with pytest.raises(Denied):
        rig.token(USER, "audit", "latest")
    with pytest.raises(Denied):
        rig.token(ADMIN)
    token = rig.token()
    with pytest.raises(Denied):
        rig.db.authorize(token, "audit", "latest")
    with pytest.raises(Denied):
        rig.db.authorize(token, "inspect", TARGET)


def race(fn: Callable[[], str]) -> int:
    def play(_: int) -> int:
        try:
            fn()
            return 1
        except Denied:
            return 0

    with ThreadPoolExecutor(max_workers=6) as pool:
        return sum(pool.map(play, range(12)))


def test_atomic_replay(rig: Rig) -> None:
    args = rig.params()
    assert race(lambda: rig.db.exchange(*args)) == 1
    token = rig.token()
    assert race(lambda: rig.db.authorize(token, "inspect", TARGET)) == 1


def test_revoke_after_restart(rig: Rig) -> None:
    issued = rig.token()
    queued = rig.params()
    rig.db.authorize(rig.token(ADMIN, "revoke", USER), "revoke", USER)
    other = Store(rig.db.path, lambda: rig.time)
    with pytest.raises(Denied):
        other.authorize(issued, "inspect", TARGET)
    with pytest.raises(Denied):
        other.exchange(*queued)
    with pytest.raises(Denied):
        rig.token()
    assert any(x["event"] == "revoked" for x in other.events())
    for f in rig.db.path.parent.glob("*"):
        assert issued.encode() not in f.read_bytes()


def test_inspect(http: TestClient, rig: Rig) -> None:
    assert http.get("/healthz").status_code == 200
    h = {"authorization": "Bearer " + rig.token(), "content-type": "application/octet-stream"}
    url = "/v1/inspect?kind=mime"
    reply = http.post(url, content=DATA, headers=h)
    assert reply.status_code == 200 and reply.json()["route"] == "review"
    assert reply.headers["cache-control"] == "no-store"
    assert b"demo_private" not in reply.content
    assert http.post(url, content=DATA, headers=h).status_code == 403
    h["authorization"] = "Bearer " + rig.token()
    assert http.post(url, content=DATA + b".", headers=h).status_code == 403
    h["authorization"] = "Bearer " + rig.token()
    assert http.post("/v1/inspect?kind=js", content=DATA, headers=h).status_code == 403
    assert "demo_private" not in str(rig.db.events())


def test_api_bad_inputs(http: TestClient) -> None:
    assert http.post("/v1/inspect", content=b"x" * (LIMIT + 1)).status_code == 413
    assert http.get("/v1/audit").status_code == 403
    assert http.post("/v1/inspect", content=DATA).status_code == 403
    assert http.post("/v1/challenges", content=b"x" * 2049).status_code == 413
    r = http.post("/v1/grants", json={"signature": "private-marker"})
    assert r.status_code == 422 and "private-marker" not in r.text


def test_bad_schema(tmp_path: Path) -> None:
    p = tmp_path / "future.db"
    with sqlite3.connect(p) as db:
        db.execute("PRAGMA user_version=5")
    db.close()
    with pytest.raises(ValueError):
        Store(p)


def test_high_water(rig: Rig) -> None:
    for _ in range(64):
        rig.db.challenge(USER)
    with pytest.raises(Denied):
        rig.db.challenge(USER)
    rig.time += 30
    assert len(rig.db.challenge(USER)) == 43
