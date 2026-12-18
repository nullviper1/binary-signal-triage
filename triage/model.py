"""One opt-in local model call. Constrain suggestions to hypotheses backed by observations."""

from __future__ import annotations

import json
from typing import Literal

import httpx

from .engine import Decision, Strict, card

Technique = Literal["T1027", "T1059.007", "T1566.001"]
CATALOG: dict[Technique, str] = {
    "T1027": "Check for obfuscation. High entropy alone can be ordinary compression.",
    "T1059.007": "Check the use of JavaScript. Static syntax does not establish execution.",
    "T1566.001": "Examine the attachment in context. Email structure does not establish phishing.",
}


class Suggestion(Strict):
    hypothesis: Technique | None


def shortlist(d: Decision) -> list[Technique]:
    o = d.observations
    if d.route == "abstain":
        return []
    result: list[Technique] = []
    if "R2" in d.rules:
        result.append("T1027")
    if o.kind == "js" and o.calls:
        result.append("T1059.007")
    if o.kind == "mime" and o.executables:
        result.append("T1566.001")
    return result


def suggest(d: Decision, model: str, transport: httpx.BaseTransport | None = None) -> Suggestion:
    allowed = shortlist(d)
    if not allowed:
        return Suggestion(hypothesis=None)
    prompt = (
        'Select at most one investigation lead. Reply with JSON {"hypothesis":null} or replace null with one allowed ID. Choices: '
        + json.dumps({k: CATALOG[k] for k in allowed})
    )
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": prompt}, {"role": "user", "content": card(d)}],
        "max_tokens": 64,
        "temperature": 0,
        "stream": False,
    }
    with httpx.Client(
        trust_env=False, follow_redirects=False, timeout=10.0, transport=transport
    ) as client:
        with client.stream(
            "POST",
            "http://127.0.0.1:11434/v1/chat/completions",
            json=payload,
            headers={"Accept-Encoding": "identity"},
        ) as res:
            res.raise_for_status()
            if res.headers.get("content-encoding", "identity") != "identity":
                raise ValueError("unexpected encoding")
            body = bytearray()
            for chunk in res.iter_bytes():
                if len(body) + len(chunk) > 16384:
                    raise ValueError("oversized response")
                body.extend(chunk)
    value = json.loads(body)["choices"][0]["message"]["content"]
    if not isinstance(value, str):
        raise ValueError("unexpected response")
    suggestion = Suggestion.model_validate_json(value)
    if suggestion.hypothesis is not None and suggestion.hypothesis not in allowed:
        raise ValueError("unsupported hypothesis")
    return suggestion
