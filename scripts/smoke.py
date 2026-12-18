"""Use an isolated Compose project. Send only generated public keys into the container."""

from __future__ import annotations

import os
import secrets
import subprocess  # nosec B404
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from triage.client import grant
from triage.store import subject


def compose(*args: str, data: bytes | None = None) -> None:
    subprocess.run(["docker", "compose", *args], input=data, check=True, timeout=120)  # nosec B603 B607


def require(ok: bool) -> None:
    if not ok:
        raise RuntimeError("smoke check failed")


def main() -> None:
    if not os.getenv("COMPOSE_PROJECT_NAME", "").startswith("bst-check-"):
        raise SystemExit("Use a dedicated COMPOSE_PROJECT_NAME starting with bst-check-")
    url = "http://127.0.0.1:" + os.getenv("BST_PORT", "8765")
    analyst, admin = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    name = "demo-" + secrets.token_hex(4)
    for role, key in (("analyst", analyst), ("admin", admin)):
        compose(
            "exec",
            "-T",
            "triage",
            "python",
            "-c",
            "import os,sys;from pathlib import Path;from triage.store import Store;Store(Path(os.environ['BST_DB'])).enroll(sys.argv[1],sys.stdin.buffer.read(),sys.argv[2])",
            name + role,
            role,
            data=key.public_key().public_bytes_raw(),
        )
    data = Path("fixtures/example.mail").read_bytes()
    target = subject("mime", data)

    def headers(token: str) -> dict[str, str]:
        return {"authorization": "Bearer " + token, "content-type": "application/octet-stream"}

    with httpx.Client(base_url=url, trust_env=False, timeout=20) as h:
        token = grant(h, name + "analyst", analyst, "inspect", target)
        response = h.post("/v1/inspect?kind=mime", content=data, headers=headers(token))
        require(response.status_code == 200 and response.json()["route"] == "review")
        require(b"DEMO-NEVER" not in response.content)
        require(
            h.post("/v1/inspect?kind=mime", content=data, headers=headers(token)).status_code
            == 403
        )
        unused = grant(h, name + "analyst", analyst, "inspect", target)
        admin_token = grant(h, name + "admin", admin, "revoke", name + "analyst")
        require(
            h.post(
                "/v1/revoke",
                json={"principal": name + "analyst"},
                headers={"Authorization": "Bearer " + admin_token},
            ).status_code
            == 200
        )
        require(
            h.post("/v1/inspect?kind=mime", content=data, headers=headers(unused)).status_code
            == 403
        )
    compose("restart", "triage")
    compose("up", "--wait", "--no-build", "--wait-timeout", "90")
    with httpx.Client(base_url=url, trust_env=False, timeout=20) as h:
        auth = grant(h, name + "admin", admin, "audit", "latest")
        log = h.get("/v1/audit", headers=headers(auth))
        require(
            log.status_code == 200
            and any(
                e["event"] == "revoked" and e["account"] == name + "analyst" for e in log.json()
            )
        )
        require(b"DEMO-NEVER" not in log.content)
        try:
            grant(h, name + "analyst", analyst, "inspect", target)
        except httpx.HTTPStatusError as exc:
            require(exc.response.status_code == 403)
        else:
            raise RuntimeError("revoked analyst restored")
    print("Signed review, replay denial, revocation, audit and restart verified")


if __name__ == "__main__":
    main()
