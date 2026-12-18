"""Single-use parser process. Wall time and abnormal exit are enforced by the parent."""

from __future__ import annotations

import os
import subprocess  # nosec B404
import sys
from typing import cast

from .engine import LIMIT, Kind, Observations


def inspect(data: bytes, kind: Kind = "unknown", timeout: float = 6.0) -> Observations:
    if len(data) > LIMIT:
        return Observations(kind=kind, size=len(data), status="limit")
    env = {
        k: os.environ[k]
        for k in ("SYSTEMROOT", "WINDIR", "PATH", "TMP", "TEMP", "LANG")
        if k in os.environ
    }
    try:
        job = subprocess.run(
            [sys.executable, "-I", "-B", "-m", "triage.worker", kind],  # nosec B603
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            check=True,
            timeout=timeout,
        )
        result = Observations.model_validate_json(job.stdout)
        if result.size != len(data):
            raise ValueError("worker mismatch")
        return result
    except subprocess.TimeoutExpired:
        return Observations(kind=kind, size=len(data), status="timeout")
    except (OSError, subprocess.CalledProcessError, ValueError):
        return Observations(kind=kind, size=len(data), status="worker_error")


def main() -> None:
    if sys.platform.startswith("linux"):
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    from .parsers import parse

    data = sys.stdin.buffer.read(LIMIT + 1)
    print(parse(data, cast(Kind, sys.argv[1])).model_dump_json())


if __name__ == "__main__":
    main()
