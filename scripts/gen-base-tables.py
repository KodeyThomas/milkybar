#!/usr/bin/env python3
"""Print a fixed-base table for lib/lang: row i, column j holds j * 16^i * G (64 rows, 16 columns).

`ed` prints `ED_BASE` for lib/lang/ed25519.mb ((y + x, y - x, 2dxy) per entry); `secp` prints
`SECP_BASE` for lib/lang/secp256k1.mb (affine (x, y) per entry). Each library's self-tests check
every entry against its own group law.

Usage: scripts/gen-base-tables.py ed|secp
"""
import sys

def ed_tables():
    p = 2**255 - 19
    d = (-121665 * pow(121666, -1, p)) % p
    bx = 0x216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A
    by = 0x6666666666666666666666666666666666666666666666666666666666666658
    def add(a, b):
        (x1, y1), (x2, y2) = a, b
        t = d * x1 * x2 * y1 * y2 % p
        return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, p) % p, (y1 * y2 + x1 * x2) * pow(1 - t, -1, p) % p)
    words = []
    base = (bx, by)
    for _ in range(64):
        acc = (0, 1)
        for j in range(16):
            x, y = acc
            words += [(y + x) % p, (y - x) % p, 2 * d * x * y % p]
            acc = add(acc, base)
        for _ in range(4):
            base = add(base, base)
    return words

def secp_tables():
    p = 2**256 - 2**32 - 977
    gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    def add(a, b):
        if a is None: return b
        if b is None: return a
        (x1, y1), (x2, y2) = a, b
        if x1 == x2:
            if (y1 + y2) % p == 0: return None
            lam = 3 * x1 * x1 * pow(2 * y1, -1, p) % p
        else:
            lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)
    words = []
    base = (gx, gy)
    for _ in range(64):
        acc = None
        for j in range(16):
            # Column 0 (infinity) holds the column-1 point as a placeholder; pmul_base never uses it.
            x, y = acc if acc is not None else base
            words += [x, y]
            acc = add(acc, base)
        for _ in range(4):
            base = add(base, base)
    return words

def emit(name, words, per_line):
    row = len(words) // 64
    lines = ["table %s: [[u256; %d]; 64] = [" % (name, row)]
    for r in range(64):
        lines.append("    [")
        for i in range(r * row, (r + 1) * row, per_line):
            lines.append("        " + ", ".join("0x%064Xu256" % w for w in words[i:i + per_line]) + ",")
        lines.append("    ],")
    lines.append("];")
    return "\n".join(lines)

if __name__ == "__main__":
    which = sys.argv[1]
    print(emit("ED_BASE", ed_tables(), 3) if which == "ed" else emit("SECP_BASE", secp_tables(), 2))
