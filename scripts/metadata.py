"""Chronological metadata experiment. No program bytes, filenames or vendor tags are used."""

from __future__ import annotations

import argparse
import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any

import numpy as np
from numpy.typing import NDArray

Float = NDArray[np.float64]
HASHES = {
    "ELF": "c86fa72164d7ac5d47ac4798d27b65978402f39f8cad0b2186b01ba55d528bfe",
    "Win64": "52a5a05c1bfa5bb021bb8b44c2e0afcf8983dfa1c6c0a9d76db393e5c682ce10",
}


def counts(y: Float, pred: NDArray[np.bool_]) -> dict[str, int | float]:
    pos = y == 1
    tp, fn, fp, tn = [int(v.sum()) for v in (pos & pred, pos & ~pred, ~pos & pred, ~pos & ~pred)]
    return dict(
        tp=tp,
        fn=fn,
        fp=fp,
        tn=tn,
        precision=round(tp / max(tp + fp, 1), 5),
        recall=round(tp / max(tp + fn, 1), 5),
        f1=round(2 * tp / max(2 * tp + fp + fn, 1), 5),
        fpr=round(fp / max(fp + tn, 1), 5),
    )


def evaluate(root: Path, kind: str) -> dict[str, Any]:
    archive = root / (kind + "_test.zip")
    with archive.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != HASHES[kind]:
            raise ValueError("Wrong archive revision")
    # Read entire published test archive. Purposefully repurpose early weeks for a new
    # development split. These scores must not be compared with EMBER's official benchmark.
    seen: set[str] = set()
    rows: list[list[float]] = []
    rejected = 0
    weeks: list[str] = []
    with zipfile.ZipFile(archive) as z:
        for wk, name in enumerate(sorted(n for n in z.namelist() if n.endswith(".jsonl"))):
            weeks.append(name[:10])
            with z.open(name) as entries:
                for line in entries:
                    item = json.loads(line)
                    h = item["histogram"]
                    size = sum(h)
                    if (
                        item["sha256"] in seen
                        or size <= 0
                        or len(h) != 256
                        or item["label"] not in (0, 1)
                    ):
                        rejected += 1
                        continue
                    seen.add(item["sha256"])
                    rows.append(
                        [
                            wk,
                            item["label"],
                            item["general"]["entropy"],
                            np.log2(size),
                            *(v / size for v in h),
                        ]
                    )
    if len(weeks) != 12:
        raise ValueError("Expected twelve weekly partitions")
    data = np.array(rows, dtype=np.float64)
    del rows
    fit = data[:, 0] < 4
    hold = data[:, 0] >= 4
    x = data[:, 2:]
    y = data[:, 1]
    mu = x[fit].mean(axis=0)
    sd = np.maximum(x[fit].std(axis=0), 1e-6)
    x = np.clip((x - mu) / sd, -5, 5)
    x = np.column_stack([x, np.ones(len(x))])

    def logistic(matrix: Float) -> dict[str, int | float]:
        train = matrix[fit]
        w = np.zeros(train.shape[1])
        for _ in range(180):
            p = 1 / (1 + np.exp(-np.clip(train @ w, -40, 40)))
            w -= 0.035 * (train.T @ (p - y[fit]) / len(train) + 0.01 * w)
        return counts(y[hold], matrix[hold] @ w >= 0)

    return dict(
        first_week=weeks[0],
        first_holdout=weeks[4],
        last_week=weeks[-1],
        excluded=rejected,
        fit=int(fit.sum()),
        holdout=int(hold.sum()),
        entropy_only=counts(y[hold], data[hold, 2] >= 7.5),
        size_entropy_logistic=logistic(x[:, [0, 1, -1]]),
        histogram_logistic=logistic(x),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archives", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    results = {k: evaluate(args.archives, k) for k in HASHES}
    args.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf8")
    print(json.dumps(results))
