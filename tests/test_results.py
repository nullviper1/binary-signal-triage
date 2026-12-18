import json
from pathlib import Path

import numpy as np
import pytest

from scripts.metadata import counts, evaluate
from scripts.validate import upper95


def test_upper_bound() -> None:
    assert upper95(0, 100) == pytest.approx(1 - 0.05**0.01)
    assert upper95(3, 600) > 0.01
    assert upper95(7, 600) > upper95(3, 600)


def test_symmetric_counts() -> None:
    stats = counts(np.array([1.0, 1.0, 0.0, 0.0]), np.array([True, False, True, False]))
    assert [stats[k] for k in ("precision", "f1", "recall", "fpr")] == [0.5] * 4


def test_reject_wrong_archive(tmp_path: Path) -> None:
    (tmp_path / "Win64_test.zip").write_bytes(b"wrong version")
    with pytest.raises(ValueError, match="revision"):
        evaluate(tmp_path, "Win64")


def test_published_totals() -> None:
    controls = json.loads(Path("reports/controls.json").read_bytes())["cohorts"]
    assert sum(c["n"] for c in controls.values()) == 2000
    assert sum(c["route"].get("review", 0) for c in controls.values()) == 10
    assert sum(c["detail_tokens"] for c in controls.values()) == 1252316
    assert sum(c["card_tokens"] for c in controls.values()) == 175750
