#!/usr/bin/env python3
"""Print the generator tables for lib/lang.

`ed` and `secp` print `ED_BASE` and `SECP_BASE`, the fixed-base tables: row i, column j holds
j * 16^i * G (64 rows, 16 columns). `ed-odd` and `secp-odd` print `ED_ODD_B` and `SECP_ODD_G`,
the odd multiples G, 3G, ..., 127G for the width-8 wNAF in double-scalar verification. Ed25519
entries are (y + x, y - x, 2dxy), secp256k1 entries affine (x, y). Each library's self-tests
check every entry against its own group law.

Usage: scripts/gen-base-tables.py ed|secp|ed-odd|secp-odd
"""
import sys

ED_P = 2**255 - 19
ED_D = (-121665 * pow(121666, -1, ED_P)) % ED_P
ED_B = (0x216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A,
        0x6666666666666666666666666666666666666666666666666666666666666658)

def ed_add(a, b):
    p, d = ED_P, ED_D
    (x1, y1), (x2, y2) = a, b
    t = d * x1 * x2 * y1 * y2 % p
    return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, p) % p, (y1 * y2 + x1 * x2) * pow(1 - t, -1, p) % p)

def ed_niels(pt):
    (x, y), p = pt, ED_P
    return [(y + x) % p, (y - x) % p, 2 * ED_D * x * y % p]

def ed_tables():
    add = ed_add
    words = []
    base = ED_B
    for _ in range(64):
        acc = (0, 1)
        for j in range(16):
            words += ed_niels(acc)
            acc = add(acc, base)
        for _ in range(4):
            base = add(base, base)
    return words

SECP_P = 2**256 - 2**32 - 977
SECP_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
          0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def secp_add(a, b):
    p = SECP_P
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

def secp_tables():
    add = secp_add
    words = []
    base = SECP_G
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

def odd_multiples(g, add, entry):
    words, acc, g2 = [], g, add(g, g)
    for _ in range(64):
        words += entry(acc)
        acc = add(acc, g2)
    return words

def emit_flat(name, words, per_line):
    lines = ["table %s: [u256; %d] = [" % (name, len(words))]
    for i in range(0, len(words), per_line):
        lines.append("    " + ", ".join("0x%064Xu256" % w for w in words[i:i + per_line]) + ",")
    lines.append("];")
    return "\n".join(lines)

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
    print({
        "ed": lambda: emit("ED_BASE", ed_tables(), 3),
        "secp": lambda: emit("SECP_BASE", secp_tables(), 2),
        "ed-odd": lambda: emit_flat("ED_ODD_B", odd_multiples(ED_B, ed_add, ed_niels), 3),
        "secp-odd": lambda: emit_flat("SECP_ODD_G", odd_multiples(SECP_G, secp_add, list), 2),
    }[sys.argv[1]]())
