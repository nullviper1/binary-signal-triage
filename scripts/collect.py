"""Copy an explicitly selected, local presumed-benign cohort. Never run inputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import tarfile
from collections.abc import Iterator
from pathlib import Path

LIMIT = 4 * 1024 * 1024


def candidates(root: Path, kind: str) -> Iterator[tuple[str, bytes]]:
    if kind == "mime":
        with tarfile.open(root, mode="r|bz2") as archive:
            for member in archive:
                if (
                    member.isfile()
                    and 0 < member.size <= LIMIT
                    and not member.name.endswith("cmds")
                ):
                    stream = archive.extractfile(member)
                    if stream:
                        yield root.stem, stream.read(LIMIT + 1)
        return
    files = root.rglob("*.js") if kind == "js" else root.iterdir()
    items = sorted(files)
    random.Random(20261218).shuffle(items)  # nosec B311
    for path in items:
        if path.is_symlink() or not path.is_file():
            continue
        if kind == "pe" and path.suffix.lower() not in {".exe", ".dll"}:
            continue
        try:
            if not 64 <= path.stat().st_size <= LIMIT:
                continue
            with path.open("rb") as f:
                data = f.read(LIMIT + 1)
        except OSError:
            continue
        if kind == "pe" and not data.startswith(b"MZ"):
            continue
        if kind == "elf" and not data.startswith(b"\x7fELF"):
            continue
        yield path.parent.name if kind == "js" else path.suffix, data


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("kind", choices=["pe", "elf", "mime", "js"])
    parser.add_argument("out", type=Path)
    parser.add_argument("roots", type=Path, nargs="+")
    parser.add_argument("--limit", type=int, default=600)
    parser.add_argument("--source", required=True)
    args = parser.parse_args()
    dest = args.out / args.kind
    dest.mkdir(parents=True, exist_ok=False)
    seen: set[str] = set()
    with (dest / "manifest.jsonl").open("w", encoding="utf8") as manifest:
        for root in args.roots:
            for group, data in candidates(root, args.kind):
                digest = hashlib.sha256(data).hexdigest()
                if digest in seen or len(data) > LIMIT:
                    continue
                seen.add(digest)
                (dest / (digest + ".input")).write_bytes(data)
                print(
                    json.dumps(
                        dict(
                            source=args.source,
                            group=group,
                            sha256=digest,
                            size=len(data),
                            kind=args.kind,
                        )
                    ),
                    file=manifest,
                )
                if len(seen) >= args.limit:
                    break
            if len(seen) >= args.limit:
                break
    print(args.kind, len(seen), "distinct inputs")
    if len(seen) < args.limit:
        raise SystemExit("Insufficient unique files. Do not count copies.")


if __name__ == "__main__":
    main()
