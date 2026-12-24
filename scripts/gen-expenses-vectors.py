#!/usr/bin/env python3
"""Print the splits, balances, payments and messages expected of examples/unified/expenses.mb.

The splits are computed with another algorithm: this script sorts the remainders, and the program
compares each pair by cross-multiplication. The balances and payments follow the same formulas in
both. Refusals are not computed here.

Usage: scripts/gen-expenses-vectors.py
"""

from fractions import Fraction
from math import floor
from struct import pack

THIRDS = [Fraction(1, 3)] * 3
GROCERIES = (10_000, THIRDS)
DINNER = (8_645, [Fraction(1, 2), Fraction(1, 3), Fraction(1, 6)])
POWER = (5_000, [Fraction(2, 7), Fraction(2, 7), Fraction(3, 7)])

PRIME = 2**31 - 1
SPLITS = {
    "groceries": GROCERIES,
    "dinner": DINNER,
    "power": POWER,
    "a share of zero": (1_001, [Fraction(1, 2), Fraction(0), Fraction(1, 2)]),
    "four flatmates": (9_999, [Fraction(n, 10) for n in (1, 2, 3, 4)]),
    "the largest numbers": (
        2**32 - 1,
        [Fraction(n, PRIME) for n in (1_000_000_007, 715_827_882, 431_655_758)],
    ),
}


def split(amount, shares):
    assert sum(shares) == 1
    exact = [amount * share for share in shares]
    parts = [floor(cents) for cents in exact]
    by_remainder = sorted(range(len(shares)), key=lambda i: (parts[i] - exact[i], i))
    for i in by_remainder[: amount - sum(parts)]:
        parts[i] += 1
    return parts


def settle(bills):
    people = range(len(bills))
    parts = [split(*bill) for bill in bills]
    before = [bills[i][0] - sum(part[i] for part in parts) for i in people]
    owed = [[parts[j][i] for j in people] for i in people]
    paid = [[max(0, owed[i][j] - owed[j][i]) for j in people] for i in people]
    return before, owed, paid


def wire(amount, shares):
    return pack(">I", amount) + b"".join(pack(">ii", s.numerator, s.denominator) for s in shares)


if __name__ == "__main__":
    for name, bill in SPLITS.items():
        print(f"{name}: {split(*bill)}")
    for name, bills in {
        "the three bills": [GROCERIES, DINNER, POWER],
        "one payer": [(0, THIRDS), (0, THIRDS), GROCERIES],
    }.items():
        before, owed, paid = settle(bills)
        print(f"{name}: balances {before}, payments {paid}")
        for owes, pays in zip(owed, paid):
            print(f"  statement as sent: {pack('>6I', *owes, *pays).hex()}")
    for name in ("groceries", "dinner", "power"):
        print(f"{name} as sent: {wire(*SPLITS[name]).hex()}")
