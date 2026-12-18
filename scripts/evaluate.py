"""Offline evaluation on trusted local controls. No content, names or individual hashes in reports."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import statistics
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter_ns
from typing import Any, cast

import tiktoken

from triage.engine import Kind, Observations, card, decide
from triage.parsers import parse
from triage.worker import inspect


def p95(values: list[float]) -> float:
    return round(sorted(values)[math.ceil(0.95 * len(values)) - 1], 3)


def clock() -> float:
    return perf_counter_ns() / 1e6


def controls(root: Path, kind: Kind, enc: tiktoken.Encoding, workers: int) -> dict[str, Any]:
    folder = root / kind
    manifest = (folder / "manifest.jsonl").read_bytes()
    seen = set()
    status: Counter[str] = Counter()
    route: Counter[str] = Counter()
    lat: list[float] = []
    wall: list[float] = []
    baseline: list[int] = []
    compact: list[int] = []
    mismatch = 0
    short_headers: Counter[str] = Counter()
    isolated_short: Counter[str] = Counter()
    for row in manifest.splitlines():
        d = json.loads(row)
        sha = d["sha256"]
        if (
            sha in seen
            or len(sha) != 64
            or set(sha) - set("abcdef0123456789")
            or d["kind"] != kind
        ):
            raise ValueError("Duplicate or invalid manifest row")
        seen.add(sha)
        data = (folder / (sha + ".input")).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha:
            raise ValueError("Corrupt input")
        if kind in ("pe", "elf"):
            partial = data[:32]
            try:
                short_headers[parse(partial, kind).status] += 1
            except Exception as exc:
                short_headers[type(exc).__name__] += 1
            if len(wall) < workers:
                isolated_short[inspect(partial, kind).status] += 1
        start = clock()
        try:
            obs = parse(data, kind)
        except Exception:
            obs = Observations(kind=kind, status="worker_error", size=len(data))
        decision = decide(obs)
        value = card(decision)
        lat.append(clock() - start)
        if len(wall) < workers:
            start = clock()
            remote = inspect(data, kind)
            wall.append(clock() - start)
            mismatch += int(remote != obs)
        status[obs.status] += 1
        route[decision.route] += 1
        # Offline cost of omitting a 256-bin byte distribution. Never send source text.
        detail = decision.model_dump()
        freq = Counter(data)
        detail["byte_counts"] = [freq[i] for i in range(256)]
        reference = json.dumps(detail, sort_keys=True, separators=(",", ":"))
        baseline.append(len(enc.encode_ordinary(reference)))
        compact.append(len(enc.encode_ordinary(value)))
    n = len(seen)
    if not n:
        raise ValueError("Empty manifest")
    return dict(
        n=n,
        manifest_sha256=hashlib.sha256(manifest).hexdigest(),
        status=dict(status),
        route=dict(route),
        fp_rate_presumed_benign=round(route["review"] / max(1, n - route["abstain"]), 6)
        if kind in ("pe", "elf") and n > route["abstain"]
        else None,
        parser_card_p50_ms=round(statistics.median(lat), 3),
        parser_card_p95_ms=p95(lat),
        isolated_n=len(wall),
        isolated_p95_ms=p95(wall) if wall else None,
        isolated_disagreement=mismatch,
        incomplete_headers=dict(short_headers),
        isolated_incomplete_headers=dict(isolated_short),
        detail_tokens=sum(baseline),
        card_tokens=sum(compact),
        max_card_tokens=max(compact),
        reduction=round(1 - sum(compact) / sum(baseline), 5),
    )


def invalid_controls() -> dict[str, dict[str, int]]:
    # Predictable incomplete inputs exercising contract rejection, not a parser fuzzer.
    totals = {}
    for kind, prefix in (
        ("pe", b"MZ"),
        ("elf", b"\x7fELF"),
        ("mime", b"Subject: incomplete\nbad header\n"),
        ("js", b"function unfinished("),
    ):
        counts: Counter[str] = Counter()
        for i in range(1000):
            data = prefix + str(i).encode()
            try:
                counts[parse(data, cast(Kind, kind)).status] += 1
            except Exception as exc:
                counts[type(exc).__name__] += 1
        totals[kind] = dict(counts)
    return totals


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--isolated", type=int, default=25)
    args = parser.parse_args()
    report: dict[str, Any] = {
        "python": sys.version.split()[0],
        "system": platform.system(),
        "rejections": invalid_controls(),
    }
    if args.corpus:
        enc = tiktoken.get_encoding("cl100k_base")
        report["tokenizer"] = enc.name
        report["cohorts"] = {}
        for k in ("pe", "elf", "mime", "js"):
            entry = controls(args.corpus, k, enc, args.isolated)
            report["cohorts"][k] = entry
            print(k, entry, flush=True)
    else:
        print("Rejection controls only. Pass --corpus for the measured workload.")
    result = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(result, encoding="utf8")
    else:
        print(result)
    if any(x != {"invalid": 1000} for x in report["rejections"].values()) or any(
        c["isolated_disagreement"]
        or c["status"].get("worker_error")
        or (
            k in ("pe", "elf")
            and (
                c["incomplete_headers"] != {"invalid": c["n"]}
                or (
                    c["isolated_n"]
                    and c["isolated_incomplete_headers"] != {"invalid": c["isolated_n"]}
                )
            )
        )
        for k, c in report.get("cohorts", {}).items()
    ):
        raise SystemExit("Review the reported parser failures")


if __name__ == "__main__":
    main()
