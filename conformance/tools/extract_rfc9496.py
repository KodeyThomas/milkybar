#!/usr/bin/env python3
"""Extract the RFC 9496 appendix A ristretto255 test vectors into a JSON file.

Usage: extract_rfc9496.py <rfc9496.txt> <out.json>
"""

import json
import re
import sys

HEX_BLOCK = r"((?:[ \t]*[0-9a-f]{8,64})+)"


def section(text, start, end):
    match = re.search(r"(?ms)^%s.*?(?=^%s)" % (re.escape(start), re.escape(end)), text)
    if match is None:
        raise SystemExit("section %r not found" % start)
    return match.group(0)


def hex32(chunk):
    value = "".join(chunk.split())
    if len(value) != 64:
        raise SystemExit("expected 32 bytes, got %r" % value)
    return value


def main(argv):
    if len(argv) != 3:
        print("usage: extract_rfc9496.py <rfc9496.txt> <out.json>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        text = section(fh.read(), "Appendix A.", "Appendix B.")
    multiples = [hex32(m) for m in re.findall(r"B\[ ?\d+\]:((?:\s+[0-9a-f]{8})+)", section(text, "A.1.", "A.2."))]
    a2 = section(text, "A.2.", "A.3.")
    invalid = [hex32(a + b) for a, b in re.findall(r"(?m)^%s\n%s$" % (HEX_BLOCK, HEX_BLOCK), a2)]
    uniform, inputs = [], []
    for kind, value in re.findall(r"([IO]):((?:\s+[0-9a-f]{8,64})+)", section(text, "A.3.", "A.4.")):
        value = "".join(value.split())
        if kind == "I":
            if len(value) != 128:
                raise SystemExit("A.3 input is not 64 bytes")
            inputs.append([value[:64], value[64:]])  # halves, as printed in the RFC
        else:
            uniform += [{"input": i, "output": hex32(value)} for i in inputs]
            inputs = []
    sqrt_ratio = [{"u": u, "v": v, "was_square": w == "TRUE", "r": hex32(r)}
                  for u, v, w, r in re.findall(r"u: (\w+)\s+v: (\w+)\s+was_square: (TRUE|FALSE)\s+r: (\w+)", text)]
    if (len(multiples), len(invalid), len(uniform), len(sqrt_ratio)) != (16, 29, 11, 6) or inputs:
        raise SystemExit("unexpected vector counts")
    out = {
        "source": "RFC 9496 appendix A (ristretto255), test vectors only",
        "multiples": multiples,
        "invalid": invalid,
        "uniform": uniform,
        "sqrt_ratio_m1": sqrt_ratio,
    }
    with open(argv[2], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
