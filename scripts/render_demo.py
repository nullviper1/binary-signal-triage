"""Generate a terminal recording from two real CLI invocations and the safe example."""

from __future__ import annotations

import argparse
import subprocess  # nosec B404
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("font", help="Monospace TrueType font path")
    font = ImageFont.truetype(ap.parse_args().font, 25)
    tiny = ImageFont.truetype(font.path, 19)
    frames: list[Image.Image] = []
    delays: list[int] = []
    out = Path("docs")
    out.mkdir(exist_ok=True)

    def frame(lines: list[str], duration: int) -> None:
        im = Image.new("RGB", (1170, 476), "#080808")
        canvas = ImageDraw.Draw(im)
        canvas.rectangle((30, 26, 45, 41), fill="white")
        canvas.text(
            (60, 22), "BINARY SIGNAL TRIAGE    /    LOCAL REVIEW", font=tiny, fill="#c6c6c6"
        )
        canvas.text((960, 22), "nullviper1", font=tiny, fill="#c6c6c6")
        canvas.line((30, 64, 1138, 64), fill="#414141")
        for i, line in enumerate(lines):
            canvas.text(
                (36, 93 + 36 * i),
                line,
                fill="white" if line.startswith(("$", "REVIEW")) else "#cecece",
                font=font,
            )
        frames.append(im)
        delays.append(duration)

    file = "fixtures/example.mail"
    frame(["$ cat " + file, *Path(file).read_text(encoding="utf8").splitlines()], 3200)
    for extra in ([], ["--format", "json"]):
        cmd = ["signal-triage", "inspect", file, *extra]
        result = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=20)  # nosec B603
        if result.returncode != 1 or "DEMO-NEVER" in result.stdout:
            raise ValueError("example contract changed")
        lines = ["$ " + " ".join(cmd)]
        frame(lines, 400)
        for line in result.stdout.strip().splitlines():
            lines.extend(
                textwrap.wrap(line, width=70, replace_whitespace=False, break_on_hyphens=False)
            )
            frame(lines.copy(), 110)
        delays[-1] = 4000
        if not extra:
            frames[-1].save(out / "terminal.png")
    frames[0].save(
        out / "review.gif",
        save_all=True,
        append_images=frames[1:],
        duration=delays,
        loop=0,
        disposal=2,
    )


if __name__ == "__main__":
    main()
