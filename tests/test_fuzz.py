"""Seeded mutation tests: hostile bytes must end in a status, never an exception."""

import random
from pathlib import Path

import pytest

from triage.engine import Kind
from triage.parsers import parse

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
SEEDS: dict[Kind, bytes] = {
    "pe": b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0" + bytes(400),
    "elf": b"\x7fELF\x02\x01\x01" + bytes(400),
    "mime": (FIXTURES / "example.mail").read_bytes(),
    "js": (FIXTURES / "demo.js").read_bytes(),
}


def mutate(rng: random.Random, data: bytes) -> bytes:
    out = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        at = rng.randrange(len(out) + 1)
        match rng.randrange(4):
            case 0:
                out[at : at + 4] = rng.randbytes(4)
            case 1:
                out[at : at + 4] = rng.choice((b"\x00" * 4, b"\xff" * 4, b"\x7f\xff\xff\xff"))
            case 2:
                del out[at:]
            case _:
                out[at:at] = out[: rng.randrange(1, 64)]
    return bytes(out)


@pytest.mark.parametrize("kind", SEEDS)
def test_mutated_inputs_end_in_a_status(kind: Kind) -> None:
    rng = random.Random(f"fuzz-{kind}")
    for n in range(500):
        data = mutate(rng, SEEDS[kind])
        try:
            result = parse(data, kind)
        except Exception as error:
            pytest.fail(f"case {n}: {type(error).__name__} on {data[:80]!r}")
        assert result.status in {"ok", "invalid", "limit", "unsupported"}


def test_random_bytes_end_in_a_status() -> None:
    rng = random.Random("fuzz-random")
    for _ in range(500):
        data = rng.randbytes(rng.randrange(2048))
        hints: tuple[Kind, ...] = ("unknown", *SEEDS)
        for hint in hints:
            assert parse(data, hint).status in {"ok", "invalid", "limit", "unsupported"}
