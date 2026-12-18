"""Bounded static parsing. Call through the worker for any untrusted input."""

from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from email import policy
from email.parser import BytesParser
from io import BytesIO

from .engine import LIMIT, Kind, Observations, entropy


class Invalid(ValueError):
    pass


def check(ok: bool) -> None:
    if not ok:
        raise Invalid


def pe(data: bytes) -> Iterator[tuple[str, int]]:
    import pefile

    check(len(data) >= 64)
    offset = struct.unpack_from("<I", data, 60)[0]
    check(64 <= offset <= len(data) - 24 and data[offset : offset + 4] == b"PE\0\0")
    count = struct.unpack_from("<H", data, offset + 6)[0]
    opt = struct.unpack_from("<H", data, offset + 20)[0]
    check(0 < count <= 96 and opt >= 96 and offset + 24 + opt + 40 * count <= len(data))
    try:
        with pefile.PE(data=data, fast_load=True) as image:
            check(len(image.sections) == count)
            image.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            yield (
                "imports",
                sum(len(lib.imports) for lib in getattr(image, "DIRECTORY_ENTRY_IMPORT", [])),
            )
            for s in image.sections:
                start, size = s.PointerToRawData, s.SizeOfRawData
                check(size == 0 or start + size <= len(data))
                yield "sections", 1
                yield "wx", int(bool(s.IMAGE_SCN_MEM_WRITE and s.IMAGE_SCN_MEM_EXECUTE))
                yield (
                    "dense",
                    int(size >= 4096 and entropy(data[start : start + min(size, 65536)]) >= 7.5),
                )
    except pefile.PEFormatError as error:
        raise Invalid from error


def elf(data: bytes) -> Iterator[tuple[str, int]]:
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile

    check(len(data) >= 52 and data[4] in (1, 2) and data[5] in (1, 2) and data[6] == 1)
    try:
        image = ELFFile(BytesIO(data))
        count = image.num_sections()
        check(0 < count <= 1024 and image.num_segments() <= 512)
        check(image["e_shoff"] + count * image["e_shentsize"] <= len(data))
        for i in range(count):
            # Only inspect headers. Never decompress section data or resolve external debug links.
            s = image._get_section_header(i)
            start, size = s["sh_offset"], s["sh_size"]
            yield "sections", 1
            if s["sh_type"] == "SHT_NOBITS":
                continue
            check(start + size <= len(data))
            yield "wx", int(s["sh_flags"] & 5 == 5)
            yield (
                "dense",
                int(size >= 4096 and entropy(data[start : start + min(size, 65536)]) >= 7.5),
            )
            if s["sh_type"] == "SHT_DYNSYM":
                check(s["sh_entsize"] == (24 if data[4] == 2 else 16))
                for pos in range(start, start + size, s["sh_entsize"]):
                    ix = pos + (6 if data[4] == 2 else 14)
                    check(ix + 2 <= start + size)
                    if pos != start and data[ix : ix + 2] == b"\x00\x00":
                        yield "imports", 1
    except ELFError as error:
        raise Invalid from error


def mime(data: bytes) -> Iterator[tuple[str, int]]:
    check(bool(re.search(rb"(?im)^(from|subject|mime-version|content-type|date):", data[:65536])))
    msg = BytesParser(policy=policy.default).parsebytes(data)
    for index, part in enumerate(msg.walk()):
        if index >= 128:
            raise OverflowError
        yield "parts", 1
        if part.defects:
            raise Invalid
        if part.get_content_disposition() == "attachment" or part.get_filename():
            yield "attachments", 1
            name = (part.get_filename() or "").lower()
            yield (
                "executables",
                int(
                    name.endswith((".exe", ".dll", ".js", ".scr", ".com", ".msi"))
                    or part.get_content_type() == "application/x-msdownload"
                ),
            )


def js(data: bytes) -> Iterator[tuple[str, int]]:
    import tree_sitter_javascript as language
    from tree_sitter import Language, Parser

    if len(data) > 1024 * 1024:
        raise OverflowError
    check(b"\0" not in data and bool(data.strip()))
    data.decode("utf8")
    root = Parser(Language(language.language())).parse(data).root_node
    check(not root.has_error)
    cursor = root.walk()
    for _ in range(250000):
        node = cursor.node
        if node is None:
            raise Invalid
        if node.type == "call_expression":
            yield "calls", 1
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return
    raise OverflowError


def parse(data: bytes, hint: Kind = "unknown") -> Observations:
    size = len(data)
    if size > LIMIT:
        return Observations(kind=hint, size=size, status="limit")
    kind: Kind = (
        "pe" if data.startswith(b"MZ") else "elf" if data.startswith(b"\x7fELF") else hint
    )
    mail_header = re.search(rb"(?im)^(mime-version|content-type|subject):", data[:8192])
    if kind == "unknown" and mail_header:
        kind = "mime"
    if kind == "js" and mail_header:
        return Observations(kind=kind, size=size, status="invalid")
    if kind == "unknown":
        return Observations(kind=kind, size=size, status="unsupported")
    try:
        check(hint in ("unknown", kind))
        raw = data.lower()
        totals: dict[str, int] = {}
        for k, v in {"pe": pe, "elf": elf, "mime": mime, "js": js}[kind](data):
            totals[k] = totals.get(k, 0) + v
        return Observations.model_validate(
            dict(
                kind=kind,
                size=size,
                status="ok",
                entropy=entropy(data),
                links=raw.count(b"https://") + raw.count(b"http://"),
                markers=sum(
                    raw.count(m)
                    for m in (b"ignore previous", b"disregard earlier", b"system prompt")
                ),
                **totals,
            )
        )
    except (OverflowError, RecursionError, MemoryError):
        return Observations(kind=kind, size=size, status="limit")
    except (Invalid, ValueError, UnicodeError, struct.error):
        return Observations(kind=kind, size=size, status="invalid")
