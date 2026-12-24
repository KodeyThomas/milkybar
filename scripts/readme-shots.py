#!/usr/bin/env python3
"""Draw the pictures of the README from what the commands really print.

    cargo build --release --locked -p milkybar-cli
    python3 scripts/readme-shots.py

Each picture is one command run on a pseudo-terminal, as typed, saved as SVG
under docs/. A command draws its own seed and times itself, so the pictures
change every time you run this. Set MILKYBAR to use another binary.
"""

import argparse
import fcntl
import os
import pty
import re
import struct
import subprocess
import sys
import termios
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
BINARY = Path(os.environ.get("MILKYBAR") or ROOT / "target/release/milkybar").resolve()

EXAMPLE = "examples/goals/unsound_no_challenge.mb"

# name, arguments, expected exit status
TERMINALS = [
    ("scan", ["scan", EXAMPLE], 2),
    ("run", ["run", EXAMPLE, "--tamper", "s"], 1),
    ("test", ["test", "lib/lang/sha256.mb"], 0),
]

CELL, LINE, PAD, MARGIN, BAR = 8.4, 20, 18, 16, 38
TEXT = "#e6edf3"
DIM = "#8b949e"
INK = {31: "#ff7b72", 32: "#3fb950", 33: "#e3b341", 34: "#79c0ff", 35: "#d2a8ff", 36: "#56d4dd", 37: TEXT}
INK |= {90: DIM} | {code + 60: colour for code, colour in INK.items()}
FILL = {42: "#3fb950", 41: "#ff7b72", 43: "#e3b341", 47: "#c9d1d9"}
BLOCKS = {"█": 1, "▉": 7 / 8, "▊": 3 / 4, "▋": 5 / 8, "▌": 1 / 2, "▍": 3 / 8, "▎": 1 / 4, "▏": 1 / 8}
ESCAPE = re.compile(r"\x1b\[([0-9;]*)([A-Za-z])|(\r)|(\n)|([^\x1b\r\n])")
PLAIN = (None, None, False, False)


def capture(args, status):
    """Run the binary on a pseudo-terminal and return what a user would see."""
    env = {k: v for k, v in os.environ.items() if k not in ("NO_COLOR", "COLUMNS")}
    env.update(LANG="C.UTF-8", LC_ALL="C.UTF-8", TERM="xterm-256color")
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 500, 1000, 0, 0))
    process = subprocess.Popen(
        [BINARY, *args],
        cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=slave, stderr=slave,
    )
    os.close(slave)
    chunks = []
    while True:
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        if not chunk:
            break
        chunks.append(chunk)
    os.close(master)
    if process.wait() != status:
        sys.exit(f"{' '.join(args)}: exit {process.returncode}, expected {status}")
    return b"".join(chunks).decode()


def screen(output):
    """Turn terminal output into rows of (character, style) cells."""
    rows, row, column, style = [], [], 0, PLAIN
    position = 0
    for match in ESCAPE.finditer(output):
        if match.start() != position:
            sys.exit(f"unknown control sequence: {output[position:match.start() + 8]!r}")
        position = match.end()
        parameters, final, carriage, newline, character = match.groups()
        if final == "m":
            for code in map(int, (parameters or "0").split(";")):
                ink, fill, bold, dim = style
                if code == 0:
                    style = PLAIN
                elif code == 1:
                    style = (ink, fill, True, dim)
                elif code == 2:
                    style = (ink, fill, bold, True)
                elif code == 30:
                    style = (30, fill, bold, dim)
                elif code in INK:
                    style = (code, fill, bold, dim)
                elif code in FILL:
                    style = (ink, code, bold, dim)
                else:
                    sys.exit(f"unknown colour code {code}")
        elif final == "K" and parameters == "2":
            row = []
        elif final:
            sys.exit(f"unknown control sequence ending in {final!r}")
        elif carriage:
            column = 0
        elif newline:
            rows.append(row)
            row, column = [], 0
        else:
            row += [(" ", PLAIN)] * (column + 1 - len(row))
            row[column] = (character, style)
            column += 1
    if position != len(output):
        sys.exit(f"unknown control sequence: {output[position:]!r}")
    if row:
        rows.append(row)
    return rows


def number(value):
    return f"{value:.1f}".removesuffix(".0")


def rect(x, y, width, height, colour, extra=""):
    return (f'<rect x="{number(x)}" y="{number(y)}" width="{number(width)}" '
            f'height="{number(height)}" fill="{colour}"{extra}/>')


def text(x, y, content, colour, extra=""):
    return f'<text x="{number(x)}" y="{number(y)}" fill="{colour}"{extra}>{escape(content)}</text>'


def colour_of(style):
    ink, _, _, dim = style
    if ink == 30:
        return "#0d1117"
    return INK.get(ink, DIM if dim else TEXT)


def draw_row(cells, left, top):
    """Words are placed on the grid; lines and blocks are drawn so that they join in any font."""
    shapes = [
        rect(left + column * CELL, top + 1, CELL + 0.3, LINE - 2, FILL[style[1]])
        for column, (_, style) in enumerate(cells)
        if style[1]
    ]
    words = []
    base, middle = top + 14.5, top + LINE / 2
    column = 0
    while column < len(cells):
        character, style = cells[column]
        x, colour = left + column * CELL, colour_of(style)
        weight = ' font-weight="700"' if style[2] else ""
        if character in "│┼":
            shapes.append(rect(x + CELL / 2 - 0.6, top, 1.2, LINE, colour))
        if character in "─┼":
            shapes.append(rect(x, middle - 0.6, CELL + 0.3, 1.2, colour))
        if character in BLOCKS:
            shapes.append(rect(x, top + 4, CELL * BLOCKS[character] + 0.3, LINE - 8, colour))
        elif character == "▕":
            shapes.append(rect(x + CELL * 7 / 8, top + 4, CELL / 8, LINE - 8, colour))
        elif character in " │─┼":
            pass
        elif character.isascii():
            end = column + 1
            while end < len(cells) and cells[end][1] == style and "!" <= cells[end][0] <= "~":
                end += 1
            word = "".join(c for c, _ in cells[column:end])
            length = f' textLength="{number(len(word) * CELL)}" lengthAdjust="spacingAndGlyphs"'
            words.append(text(x, base, word, colour, weight + length))
            column = end
            continue
        else:
            words.append(text(x + CELL / 2, base, character, colour, weight + ' text-anchor="middle"'))
        column += 1
    return shapes + words


def svg(command, rows):
    """The terminal is as wide as its longest line, so that no line wraps."""
    columns = max(len(command) + 12, *map(len, rows))
    width = columns * CELL + 2 * (PAD + MARGIN)
    height = BAR + len(rows) * LINE + 2 * PAD + 2 * MARGIN
    inner, top = width - 2 * MARGIN, MARGIN + BAR + PAD
    plain = "\n".join("".join(c for c, _ in row).rstrip() for row in rows)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{number(width)}" height="{number(height)}" '
        f'viewBox="0 0 {number(width)} {number(height)}" role="img" aria-labelledby="title desc">',
        f"<title id=\"title\">Terminal: {escape(command)}</title>",
        f'<desc id="desc">{escape(plain)}</desc>',
        rect(0, 0, width, height, "#0d1117"),
        rect(MARGIN, MARGIN, inner, height - 2 * MARGIN, "#161b22", ' rx="10" stroke="#30363d"'),
        f'<path d="M{MARGIN} {MARGIN + BAR}V{MARGIN + 10}q0-10 10-10h{number(inner - 20)}'
        f'q10 0 10 10v{BAR - 10}z" fill="#21262d"/>',
    ]
    for index, dot in enumerate(("#ff5f57", "#febc2e", "#28c840")):
        parts.append(f'<circle cx="{MARGIN + 18 + index * 20}" cy="{MARGIN + BAR / 2:g}" r="6" fill="{dot}"/>')
    parts.append(text(MARGIN + 82, MARGIN + BAR / 2 + 4.5, command, DIM,
                      ' font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif" font-size="13"'))
    parts.append('<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,DejaVu Sans Mono,monospace" '
                 'font-size="14" aria-hidden="true">')
    for index, row in enumerate(rows):
        parts += draw_row(row, MARGIN + PAD, top + index * LINE)
    parts += ["</g>", "</svg>", ""]
    return "\n".join(parts)


def terminal(name, args, status):
    command = " ".join(["milkybar", *args])
    output = capture(args, status)
    rows = screen(f"\x1b[32m$\x1b[0m {command}\r\n{output}")
    (ROOT / f"docs/{name}.svg").write_text(svg(command, rows), encoding="utf-8")
    seed = re.search(r"seed: (0x[0-9a-f]{64})", output)
    print(f"docs/{name}.svg: {command} (exit {status}{', seed ' + seed[1] if seed else ''})")


def main():
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args()
    if not BINARY.is_file():
        sys.exit(f"{BINARY} is missing; run `cargo build --release --locked -p milkybar-cli`")
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.strip()
    print(f"commit: {commit}")
    for shot in TERMINALS:
        terminal(*shot)


if __name__ == "__main__":
    main()
