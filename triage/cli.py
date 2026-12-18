"""Command-line interface. Private keys and file contents never go to standard output."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .client import grant
from .engine import LIMIT, RULES, Decision, card, decide, sarif
from .model import CATALOG, suggest
from .store import Store, subject
from .worker import inspect


def display(result: Decision) -> str:
    o = result.observations
    lines = [
        f"{o.kind.upper()}   {o.size:,} bytes   parser {o.status}",
        f"{result.route.upper()}   {result.score}/100   entropy {o.entropy:.2f} bits/byte",
    ]
    if o.kind in ("pe", "elf"):
        lines.append(f"sections {o.sections}   imports {o.imports}   writable+executable {o.wx}")
    elif o.kind == "mime":
        lines.append(
            f"parts {o.parts}   attachments {o.attachments}   executable hints {o.executables}"
        )
    elif o.kind == "js":
        lines.append(f"call expressions {o.calls}")
    lines.append(f"URL markers {o.links}   instruction markers {o.markers}")
    lines.extend(f"{r}   {RULES[r]}" for r in result.rules)
    lines.append(f"Evidence card   {len(card(result))} ASCII bytes   source strings excluded")
    return "\n".join(lines)


def client(args: argparse.Namespace, data: bytes = b"") -> Any:
    key = Ed25519PrivateKey.from_private_bytes(args.key.read_bytes())
    with httpx.Client(base_url=f"http://127.0.0.1:{args.port}", timeout=15, trust_env=False) as h:
        target = (
            "latest"
            if args.command == "audit"
            else args.account
            if args.command == "revoke"
            else subject(args.kind, data)
        )
        token = grant(h, args.principal, key, args.command, target)
        headers = {"Authorization": "Bearer " + token}
        if args.command == "inspect":
            r = h.post(
                "/v1/inspect",
                params={"kind": args.kind},
                content=data,
                headers={**headers, "Content-Type": "application/octet-stream"},
            )
        elif args.command == "audit":
            r = h.get("/v1/audit", headers=headers)
        else:
            r = h.post("/v1/revoke", json={"principal": target}, headers=headers)
        r.raise_for_status()
        return r.json()


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="signal-triage")
    sub = p.add_subparsers(dest="command", required=True)
    key = sub.add_parser("keygen")
    key.add_argument("path", type=Path)
    add = sub.add_parser("enroll")
    add.add_argument("db", type=Path)
    add.add_argument("principal")
    add.add_argument("public", type=Path)
    add.add_argument("role", choices=["admin", "analyst"])
    for verb in ("inspect", "audit", "revoke"):
        cmd = sub.add_parser(verb)
        cmd.add_argument("--principal", required=verb != "inspect")
        cmd.add_argument("--key", type=Path, required=verb != "inspect")
        cmd.add_argument("--port", type=int, default=8765)
        if verb == "revoke":
            cmd.add_argument("account")
        if verb == "inspect":
            cmd.add_argument("path", type=Path)
            cmd.add_argument(
                "--kind", choices=["pe", "elf", "js", "mime", "unknown"], default="unknown"
            )
            cmd.add_argument("--format", choices=["text", "json", "sarif"], default="text")
            cmd.add_argument(
                "--local-model", help="Optional local model name on loopback port 11434"
            )
    return p


def run(args: argparse.Namespace) -> int:
    if args.command == "keygen":
        key = Ed25519PrivateKey.generate()
        with open(os.open(args.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
            f.write(key.private_bytes_raw())
        with Path(str(args.path) + ".pub").open("xb") as f:
            f.write(key.public_key().public_bytes_raw())
        return 0
    if args.command == "enroll":
        if not re.fullmatch("[a-zA-Z0-9_-]{3,48}", args.principal):
            raise ValueError("invalid account name")
        Store(args.db).enroll(args.principal, args.public.read_bytes(), args.role)
        return 0
    if args.command != "inspect":
        print(json.dumps(client(args)))
        return 0
    if bool(args.key) != bool(args.principal):
        raise ValueError("client options must be paired")
    if not args.path.is_file():
        raise ValueError("expected a regular file")
    with args.path.open("rb") as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("size limit")
    if args.key:
        result = Decision.model_validate_json(json.dumps(client(args, data)))
    else:
        result = decide(inspect(data, args.kind))
    out = card(result)
    if args.local_model:
        try:
            proposal = suggest(result, args.local_model)
            print(
                "Analyst lead:",
                proposal.hypothesis,
                CATALOG[proposal.hypothesis] if proposal.hypothesis else "No suggestion",
                file=sys.stderr,
            )
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError):
            print(
                "Local suggestion unavailable or invalid. Deterministic result retained.",
                file=sys.stderr,
            )
    print(
        out
        if args.format == "json"
        else json.dumps(sarif(result))
        if args.format == "sarif"
        else display(result)
    )
    return {"routine": 0, "review": 1, "abstain": 2}[result.route]


def main() -> int:
    try:
        return run(parser().parse_args())
    except (OSError, ValueError, sqlite3.Error, httpx.HTTPError):
        print(
            "Request failed. Check file size, configuration, credentials and service availability.",
            file=sys.stderr,
        )
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
