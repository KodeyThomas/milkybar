#!/usr/bin/env python3
"""Extract the RFC 8032 section 7.1 Ed25519 test vectors into a JSON file.

The RFC text is the pinned source document; this script only selects and
normalises the published test-vector values. Page headers, footers and blank
lines are discarded. Vector values are emitted as lowercase hex.

Usage: extract_rfc8032.py <rfc8032.txt> <out.json>
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SECTION_START = re.compile(r"(?m)^7\.1\.  Test Vectors for Ed25519[ \t]*$")
SECTION_END = re.compile(r"(?m)^7\.2\.  Test Vectors for Ed25519ctx[ \t]*$")
TEST_START = re.compile(r"(?m)^[ \t]*-----TEST ")

FIELD_RE = {
    "algorithm": re.compile(
        r"(?ms)^[ \t]*ALGORITHM:[ \t]*\n(.*?)(?=^[ \t]*(?:SECRET KEY:|PUBLIC KEY:|MESSAGE|SIGNATURE:)|\Z)"
    ),
    "secret_key": re.compile(
        r"(?ms)^[ \t]*SECRET KEY:[ \t]*\n(.*?)(?=^[ \t]*(?:ALGORITHM:|PUBLIC KEY:|MESSAGE|SIGNATURE:)|\Z)"
    ),
    "public_key": re.compile(
        r"(?ms)^[ \t]*PUBLIC KEY:[ \t]*\n(.*?)(?=^[ \t]*(?:ALGORITHM:|SECRET KEY:|MESSAGE|SIGNATURE:)|\Z)"
    ),
    "message": re.compile(
        r"(?ms)^[ \t]*MESSAGE[^\n]*:[ \t]*\n(.*?)(?=^[ \t]*(?:ALGORITHM:|SECRET KEY:|PUBLIC KEY:|SIGNATURE:)|\Z)"
    ),
    "signature": re.compile(
        r"(?ms)^[ \t]*SIGNATURE:[ \t]*\n(.*?)(?=^[ \t]*(?:ALGORITHM:|SECRET KEY:|PUBLIC KEY:|MESSAGE)|\Z)"
    ),
}


def strip_page_furniture(section: str) -> str:
    kept = []
    for line in section.splitlines():
        if line.startswith("\x0c"):
            continue
        if line.startswith("Josefsson & Liusvaara"):
            continue
        if line.startswith("RFC 8032"):
            continue
        kept.append(line)
    return "\n".join(kept)


def hex_value(block: str, key: str) -> str:
    match = FIELD_RE[key].search(block)
    if match is None:
        raise ValueError(f"missing {key}")
    value = "".join(re.findall(r"[0-9a-fA-F]+", match.group(1)))
    if key != "message" and not value:
        raise ValueError(f"empty {key}")
    if len(value) % 2 != 0:
        raise ValueError(f"odd-length hex in {key}")
    return value.lower()


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: extract_rfc8032.py <rfc8032.txt> <out.json>", file=sys.stderr)
        return 2
    source = Path(argv[1]).read_text(encoding="utf-8")
    start = SECTION_START.search(source)
    if start is None:
        raise SystemExit("section 7.1 not found")
    end = SECTION_END.search(source, start.end())
    if end is None:
        raise SystemExit("section 7.2 not found")
    section = strip_page_furniture(source[start.end() : end.start()])

    starts = [m.start() for m in TEST_START.finditer(section)]
    if not starts:
        raise SystemExit("no TEST vectors found")
    vectors = []
    for index, offset in enumerate(starts):
        stop = starts[index + 1] if index + 1 < len(starts) else len(section)
        block = section[offset:stop]
        first_line = block.splitlines()[0].strip()
        name = TEST_START.sub("", first_line, count=1).strip()
        algo_match = FIELD_RE["algorithm"].search(block)
        if algo_match is None:
            raise SystemExit(f"{name}: missing algorithm")
        algorithm_name = algo_match.group(1).strip()
        if algorithm_name != "Ed25519":
            raise SystemExit(f"{name}: unexpected algorithm {algorithm_name!r}")
        vector = {
            "name": name,
            "algorithm": algorithm_name,
            "secret_key": hex_value(block, "secret_key"),
            "public_key": hex_value(block, "public_key"),
            "message": hex_value(block, "message"),
            "signature": hex_value(block, "signature"),
        }
        if len(vector["secret_key"]) != 64:
            raise SystemExit(f"{name}: secret key is not 32 bytes")
        if len(vector["public_key"]) != 64:
            raise SystemExit(f"{name}: public key is not 32 bytes")
        if len(vector["signature"]) != 128:
            raise SystemExit(f"{name}: signature is not 64 bytes")
        vectors.append(vector)

    output = {
        "source": "RFC 8032 section 7.1 (Ed25519), test vectors only",
        "algorithm": "Ed25519",
        "vectors": vectors,
    }
    with open(argv[2], "w", encoding="utf-8", newline="\n") as handle:
        json.dump(output, handle, indent=2)
        handle.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
