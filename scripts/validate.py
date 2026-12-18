"""Check the published figures and validate SARIF with an independently pinned schema."""

import hashlib
import json
import math
import sys
from pathlib import Path

import jsonschema

from triage.engine import decide, sarif
from triage.parsers import parse


def check(ok: bool) -> None:
    if not ok:
        raise ValueError("inconsistent evidence")


def upper95(errors: int, total: int) -> float:
    """Invert a binomial CDF for the small historical error counts."""
    low, high = 0.0, 1.0
    for _ in range(60):
        p = (low + high) / 2
        cdf = sum(math.comb(total, i) * p**i * (1 - p) ** (total - i) for i in range(errors + 1))
        if cdf > 0.05:
            low = p
        else:
            high = p
    return high


def main() -> None:
    raw = Path(sys.argv[1]).read_bytes()
    check(
        hashlib.sha256(raw).hexdigest()
        == "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
    )
    validator = jsonschema.Draft4Validator(json.loads(raw))
    demo = sarif(decide(parse(Path("fixtures/example.mail").read_bytes())))
    validator.validate(demo)
    check(not validator.is_valid({"runs": []}))
    check(demo == json.loads(Path("reports/example.sarif").read_bytes()))
    report = json.loads(Path("reports/controls.json").read_bytes())
    kinds = {"pe", "elf", "mime", "js"}
    check(set(report["cohorts"]) == kinds)
    check(report["rejections"] == {k: {"invalid": 1000} for k in kinds})
    for k, c in report["cohorts"].items():
        check(c["n"] >= c["isolated_n"] > 0)
        check(set(c["route"]) <= {"routine", "review", "abstain"})
        check(set(c["status"]) <= {"ok", "invalid", "limit", "unsupported"})
        check(0 < c["card_tokens"] and 0 < c["detail_tokens"])
        check(sum(c["route"].values()) == sum(c["status"].values()) == c["n"])
        check(c["max_card_tokens"] <= 800 and c["isolated_disagreement"] == 0)
        check(c["reduction"] == round(1 - c["card_tokens"] / c["detail_tokens"], 5))
        if k in ("pe", "elf"):
            conclusive = c["n"] - c["route"].get("abstain", 0)
            check(
                conclusive > 0
                and round(c["route"].get("review", 0) / conclusive, 6)
                == c["fp_rate_presumed_benign"]
            )
            print(
                k,
                "one-sided 95% upper bound",
                format(upper95(c["route"].get("review", 0), conclusive), ".3%"),
            )
            check(c["incomplete_headers"] == {"invalid": c["n"]})
            check(c["isolated_incomplete_headers"] == {"invalid": c["isolated_n"]})
    metadata = json.loads(Path("reports/metadata.json").read_bytes())
    check(set(metadata) == {"ELF", "Win64"})
    for cohort in metadata.values():
        check(cohort["holdout"] > 0 and cohort["fit"] > 0)
        for kind in ("entropy_only", "size_entropy_logistic", "histogram_logistic"):
            cm = cohort[kind]
            a, b, c, d = [cm[k] for k in ("tp", "fp", "fn", "tn")]
            check(a + b + c + d == cohort["holdout"])
            check(
                cm["precision"] == round(a / (a + b), 5) and cm["recall"] == round(a / (a + c), 5)
            )
            check(
                cm["f1"] == round(2 * a / (2 * a + b + c), 5)
                and cm["fpr"] == round(b / (b + d), 5)
            )
    print("SARIF schema, sample, counts, budgets and reported classifier metrics verified")


if __name__ == "__main__":
    main()
