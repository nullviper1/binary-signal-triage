"""Local signed client for the single-host deployment."""

from __future__ import annotations

import base64

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .store import Scope, statement


def grant(
    http: httpx.Client, principal: str, key: Ed25519PrivateKey, scope: Scope, target: str
) -> str:
    r = http.post("/v1/challenges", json={"principal": principal})
    r.raise_for_status()
    nonce = r.json()["nonce"]
    signature = key.sign(statement(principal, nonce, scope, target))
    r = http.post(
        "/v1/grants",
        json=dict(
            principal=principal,
            nonce=nonce,
            signature=base64.b64encode(signature).decode(),
            scope=scope,
            target=target,
        ),
    )
    r.raise_for_status()
    token = r.json()["token"]
    if not isinstance(token, str):
        raise ValueError("invalid grant")
    return token
