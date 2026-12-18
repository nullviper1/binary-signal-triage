"""Single-tenant authorization. Use a dedicated database and OS identity per deployment."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

Role = Literal["analyst", "admin"]
Scope = Literal["inspect", "revoke", "audit"]


class Denied(Exception):
    """Authentication is intentionally opaque."""


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def statement(principal: str, nonce: str, scope: Scope, target: str) -> bytes:
    return json.dumps(["bst/v1", principal, nonce, scope, target], separators=(",", ":")).encode()


def subject(kind: str, data: bytes) -> str:
    return hashlib.sha256(kind.encode("ascii") + b"\x00" + data).hexdigest()


_SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts(
 id TEXT PRIMARY KEY, key BLOB NOT NULL UNIQUE, role TEXT NOT NULL CHECK(role IN ('analyst','admin')), active INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS proof(
 nonce TEXT PRIMARY KEY, account TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grants(
 token TEXT PRIMARY KEY, account TEXT NOT NULL, scope TEXT NOT NULL, target TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit(
 seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, account TEXT NOT NULL, event TEXT NOT NULL, outcome TEXT NOT NULL
);
PRAGMA user_version=1;
"""


class Store:
    def __init__(self, path: Path, now: Callable[[], float] = time.time):
        self.path = path
        self.now = now
        with self.transaction() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] not in (0, 1):
                raise ValueError("unsupported database version")
            db.execute("COMMIT")
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(_SCHEMA)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        finally:
            db.close()

    def _event(self, db: sqlite3.Connection, user: str, event: str, outcome: str) -> None:
        db.execute(
            "INSERT INTO audit(at,account,event,outcome) VALUES(?,?,?,?)",
            (int(self.now()), user, event, outcome),
        )

    def enroll(self, user: str, key: bytes, role: Role) -> None:
        Ed25519PublicKey.from_public_bytes(key)
        with self.transaction() as db:
            db.execute("INSERT INTO accounts VALUES (?,?,?,1)", (user, key, role))
            self._event(db, user, "enroll", role)

    def challenge(self, user: str) -> str:
        nonce = secrets.token_urlsafe(32)
        with self.transaction() as db:
            now = int(self.now())
            db.execute("DELETE FROM proof WHERE expires<=?", (now,))
            db.execute("DELETE FROM grants WHERE expires<=?", (now,))
            if db.execute("SELECT 1 FROM accounts WHERE id=? AND active=1", (user,)).fetchone():
                if (
                    db.execute("SELECT COUNT(*) FROM proof WHERE account=?", (user,)).fetchone()[
                        0
                    ]
                    >= 64
                ):
                    raise Denied
                db.execute("INSERT INTO proof VALUES (?,?,?)", (digest(nonce), user, now + 30))
        return nonce

    def exchange(self, user: str, nonce: str, scope: Scope, target: str, signature: str) -> str:
        token = secrets.token_urlsafe(32)
        with self.transaction() as db:
            now = int(self.now())
            row = db.execute(
                "SELECT a.key,a.role FROM proof p JOIN accounts a ON p.account=a.id WHERE p.nonce=? AND p.account=? AND p.expires>? AND a.active=1",
                (digest(nonce), user, now),
            ).fetchone()
            valid = False
            if row:
                db.execute("DELETE FROM proof WHERE nonce=?", (digest(nonce),))
                try:
                    Ed25519PublicKey.from_public_bytes(row[0]).verify(
                        base64.b64decode(signature, validate=True),
                        statement(user, nonce, scope, target),
                    )
                    valid = (row[1] == "analyst" and scope == "inspect") or (
                        row[1] == "admin" and scope in ("revoke", "audit")
                    )
                except (InvalidSignature, ValueError):
                    valid = False
            if valid:
                db.execute(
                    "INSERT INTO grants VALUES(?,?,?,?,?)",
                    (digest(token), user, scope, target, now + 60),
                )
            self._event(db, user if row else "-", "exchange", scope if valid else "deny")
        if not valid:
            raise Denied
        return token

    def authorize(self, token: str, scope: Scope, target: str) -> str:
        with self.transaction() as db:
            row = db.execute(
                "SELECT a.id,g.scope,g.target FROM grants g JOIN accounts a ON a.id=g.account WHERE g.token=? AND g.expires>? AND a.active=1",
                (digest(token), int(self.now())),
            ).fetchone()
            db.execute("DELETE FROM grants WHERE token=?", (digest(token),))
            valid = bool(row and row[1:] == (scope, target))
            user = str(row[0]) if row else "-"
            self._event(db, user, scope, "authorized" if valid else "deny")
            if valid and scope == "revoke":
                db.execute("UPDATE accounts SET active=0 WHERE id=?", (target,))
                db.execute("DELETE FROM grants WHERE account=?", (target,))
                db.execute("DELETE FROM proof WHERE account=?", (target,))
                self._event(db, target, "revoked", user)
        if not valid:
            raise Denied
        return user

    def record(self, user: str, result: str) -> None:
        with self.transaction() as db:
            self._event(db, user, "result", result)

    def events(self) -> list[dict[str, object]]:
        with self.transaction() as db:
            db.row_factory = sqlite3.Row
            return [
                dict(r) for r in db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 100")
            ]
