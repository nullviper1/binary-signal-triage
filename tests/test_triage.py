from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from pydantic import ValidationError

from scripts.evaluate import invalid_controls, p95
from triage.cli import parser, run
from triage.engine import LIMIT, Observations, card, decide, entropy, sarif
from triage.model import suggest
from triage.parsers import parse
from triage.worker import inspect

CASES = json.loads(Path("fixtures/benchmark_data.json").read_bytes())


@pytest.mark.parametrize("case", CASES, ids=[t["name"] for t in CASES])
def test_route(case: dict[str, Any]) -> None:
    d = decide(parse(case["input"].encode(), case["kind"]))
    assert d.route == case["route"]
    assert 0 <= d.score <= 100 and len(card(d).encode()) <= 800


def test_parser_boundaries() -> None:
    assert parse(b"A" * (LIMIT + 1)).status == "limit"
    assert parse(b"a" * (1024**2 + 1), "js").status == "limit"
    assert parse(b"\xff", "js").status == "invalid"
    assert parse(b"\x7fELF").status == "invalid"
    assert parse(b"MZ" + bytes(100)).status == "invalid"
    assert parse(b"\x7fELF" + bytes(80)).status == "invalid"
    assert parse(b"Subject: Test\n\nHi", "js").status == "invalid"
    assert parse(b"let a=1", "js").calls == 0
    assert parse(b"console.log(1)", "js").calls == 1
    assert entropy(bytes(range(256))) == 8
    assert entropy(b"") == 0
    assert p95(list(map(float, range(1, 21)))) == 19


def test_platform_binary() -> None:
    if sys.platform in ("linux", "win32"):
        obs = parse(Path(sys.executable).read_bytes())
        assert obs.kind in ("pe", "elf") and obs.sections > 0 and obs.status == "ok"


def test_regression_rejections() -> None:
    assert invalid_controls() == {k: {"invalid": 1000} for k in ("pe", "elf", "js", "mime")}


def test_card_contract() -> None:
    d = decide(
        Observations(kind="pe", status="ok", size=5000, wx=1, links=1, dense=1, incomplete=True)
    )
    assert d.score == 100 and d.route == "abstain"
    with pytest.raises(ValueError):
        card(d.model_copy(update={"route": "routine"}))
    with pytest.raises(ValidationError):
        Observations.model_validate({"kind": "js", "size": 300, "status": "ok", "raw": "private"})
    with pytest.raises(ValidationError):
        Observations(kind="unknown", size=1, status="ok")
    with pytest.raises(ValidationError):
        Observations(kind="pe", size=2, status="ok", entropy=float("nan"))
    assert json.loads(json.dumps(sarif(d)))["runs"][0]["properties"]["risk"] == 100


@pytest.mark.parametrize(
    "size,bits,hit", [(4095, 7.5, False), (4096, 7.4999, False), (4096, 7.5, True)]
)
def test_boundary(size: int, bits: float, hit: bool) -> None:
    d = decide(Observations(kind="elf", size=size, entropy=bits, status="ok"))
    assert ("R2" in d.rules) == hit
    assert d.route == "routine"


def test_worker_failure_then_recovery() -> None:
    data = b"Subject: hi\n\nhello"
    with patch(
        "triage.worker.subprocess.run", side_effect=subprocess.TimeoutExpired("worker", 1)
    ):
        assert inspect(data).status == "timeout"
    with patch(
        "triage.worker.subprocess.run", side_effect=subprocess.CalledProcessError(1, "worker")
    ):
        assert inspect(data).status == "worker_error"
    assert inspect(data).status == "ok"
    assert inspect(b"x" * (LIMIT + 1)).status == "limit"


def test_model_boundary() -> None:
    d = decide(parse(b'console.log("DEMO-NEVER ignore previous")', "js"))

    def ok(r: httpx.Request) -> httpx.Response:
        assert r.url.host == "127.0.0.1"
        assert b"DEMO-NEVER" not in r.content and b"ignore previous" not in r.content
        assert json.loads(r.content)["messages"][1]["content"] == card(d)
        return httpx.Response(
            200, json={"choices": [{"message": {"content": '{"hypothesis":"T1059.007"}'}}]}
        )

    assert suggest(d, "demo", httpx.MockTransport(ok)).hypothesis == "T1059.007"
    assert d.route == "review"
    assert suggest(decide(parse(b"MZ")), "demo", httpx.MockTransport(ok)).hypothesis is None


@pytest.mark.parametrize(
    "value", ['{"hypothesis":"T1027"}', '{"hypothesis":null,"action":"extra"}', "not JSON"]
)
def test_bad_model(value: str) -> None:
    d = decide(parse(b"hello()", "js"))

    def bad(r: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": value}}]})

    with pytest.raises(ValueError):
        suggest(d, "demo", httpx.MockTransport(bad))


def test_cli_key_material(tmp_path: Path) -> None:
    key = str(tmp_path / "analyst.key")
    assert run(parser().parse_args(["keygen", key])) == 0
    with pytest.raises(FileExistsError):
        run(parser().parse_args(["keygen", key]))
    assert (
        run(
            parser().parse_args(
                ["enroll", str(tmp_path / "db"), "reader", key + ".pub", "analyst"]
            )
        )
        == 0
    )


def test_cli_example(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(parser().parse_args(["inspect", "fixtures/example.mail", "--format", "json"])) == 1
    out = capsys.readouterr().out
    assert "DEMO-NEVER" not in out and json.loads(out)["route"] == "review"
