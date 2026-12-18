"""Only numeric observations and fields from a closed vocabulary can reach a model."""

from __future__ import annotations

import json
import math
from collections import Counter
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

Kind = Literal["pe", "elf", "mime", "js", "unknown"]
Status = Literal["ok", "unsupported", "invalid", "limit", "timeout", "worker_error"]
Rule = Literal["R1", "R2", "R3", "R4", "R5"]
Count = Annotated[int, Field(ge=0, le=2**31 - 1)]
LIMIT = 4 * 1024 * 1024
WEIGHTS: dict[Rule, int] = {"R1": 30, "R2": 20, "R3": 20, "R4": 25, "R5": 5}
RULES: dict[Rule, str] = {
    "R1": "Evidence incomplete or parser failed",
    "R2": "High byte entropy for a substantial input",
    "R3": "Writable executable section or executable attachment",
    "R4": "Multiple independent inspection cues",
    "R5": "External reference or instruction-like content",
}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Observations(Strict):
    kind: Kind
    size: Count
    status: Status
    entropy: float = Field(default=0, ge=0, le=8)
    sections: Count = 0
    dense: Count = 0
    wx: Count = 0
    imports: Count = 0
    parts: Count = 0
    attachments: Count = 0
    executables: Count = 0
    calls: Count = 0
    links: Count = 0
    markers: Count = 0
    incomplete: bool = False

    @model_validator(mode="after")
    def valid(self) -> Self:
        if self.status == "ok" and (self.kind == "unknown" or not self.size or self.size > LIMIT):
            raise ValueError("unsupported result")
        return self


class Decision(Strict):
    version: Literal["1.0"] = "1.0"
    observations: Observations
    score: int = Field(ge=0, le=100)
    rules: tuple[Rule, ...]
    route: Literal["routine", "review", "abstain"]


def entropy(data: bytes) -> float:
    return (
        round(-sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values()), 4)
        if data
        else 0.0
    )


def decide(o: Observations) -> Decision:
    missing = o.status != "ok" or o.incomplete
    dense = (o.entropy >= 7.5 and o.size >= 4096) or o.dense > 0
    risky = o.wx > 0 or o.executables > 0
    context = o.links > 0 or o.markers > 0
    flags: dict[Rule, bool] = {
        "R1": missing,
        "R2": dense,
        "R3": risky,
        "R4": sum([dense, risky, context]) >= 2,
        "R5": context,
    }
    hits = tuple(r for r, fired in flags.items() if fired)
    score = sum(WEIGHTS[r] for r in hits)
    return Decision(
        observations=o,
        score=score,
        rules=hits,
        route="abstain"
        if missing
        else "review"
        if score >= 40 or risky or o.markers
        else "routine",
    )


def card(d: Decision) -> str:
    # ASCII byte length bounds token count for byte-level BPE without injected wrappers.
    clean = Decision.model_validate_json(d.model_dump_json())
    if clean != decide(clean.observations):
        raise ValueError("inconsistent evidence")
    out = json.dumps(
        clean.model_dump(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    if len(out) > 800:
        raise ValueError("evidence budget exceeded")
    return out


def sarif(d: Decision) -> dict[str, object]:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Binary Signal Triage",
                        "rules": [
                            {"id": k, "shortDescription": {"text": v}} for k, v in RULES.items()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": r,
                        "level": "note" if d.route == "routine" else "warning",
                        "message": {"text": RULES[r]},
                    }
                    for r in d.rules
                ],
                "properties": {"route": d.route, "risk": d.score},
            }
        ],
    }
