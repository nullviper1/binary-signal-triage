import json
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from tests.test_service import ADMIN, USER, Rig
from triage.api import app_for
from triage.cli import display, parser, run
from triage.engine import Observations, decide
from triage.model import shortlist
from triage.parsers import parse
from triage.worker import inspect


def test_signed_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    r = Rig(tmp_path / "test.db")
    for user, key in r.keys.items():
        (tmp_path / user).write_bytes(key.private_bytes_raw())

    def call(args: list[str], user: str) -> int:
        with patch("triage.cli.httpx.Client", return_value=TestClient(app_for(r.db))):
            return run(
                parser().parse_args([*args, "--principal", user, "--key", str(tmp_path / user)])
            )

    assert call(["inspect", "fixtures/example.mail", "--format", "sarif"], USER) == 1
    assert json.loads(capsys.readouterr().out)["runs"][0]["results"][0]["ruleId"] == "R5"
    assert call(["revoke", USER], ADMIN) == 0
    assert json.loads(capsys.readouterr().out)["revoked"]
    assert call(["audit"], ADMIN) == 0
    assert any(e["event"] == "revoked" for e in json.loads(capsys.readouterr().out))


def test_local_outputs() -> None:
    for kind in ("pe", "elf", "mime", "js"):
        value = decide(
            Observations.model_validate(
                {"kind": kind, "size": 5000, "status": "ok", "entropy": 7.6}
            )
        )
        assert "T1027" in shortlist(value)
        assert "Evidence card" in display(value)
    assert "T1566.001" in shortlist(
        decide(
            parse(
                b"Subject: test\nContent-Disposition: attachment; filename=sample.exe\n\n", "mime"
            )
        )
    )


def test_no_mime_js_ambiguity() -> None:
    assert inspect(b"Subject: Test\n\nHi", "js").status == "invalid"


def test_fails_closed(tmp_path: Path) -> None:
    cases = [
        ["inspect", "fixtures/example.mail", "--principal", "one"],
        ["inspect", str(tmp_path)],
        ["enroll", str(tmp_path / "db"), "bad account", "pub", "admin"],
    ]
    for args in cases:
        with pytest.raises(ValueError):
            run(parser().parse_args(args))
    with TestClient(app_for(Rig(tmp_path / "test.db").db)) as client:
        r = client.post(
            "/v1/grants",
            json={
                "principal": USER,
                "scope": "inspect",
                "target": "unknown",
                "nonce": "a" * 43,
                "signature": "a" * 86 + "==",
            },
        )
        assert r.status_code == 422
        assert (
            client.post(
                "/v1/inspect", headers={"Authorization": "Bearer " + "a" * 43}, content=b"x"
            ).status_code
            == 415
        )
