#!/usr/bin/env python3
"""Print the roots, proofs and messages expected of lib/lang/merkle.mb and
examples/unified/release_log.mb.

Written from the definitions in RFC 9162, sections 2.1.1 and 2.1.3.1, which are recursive. The
library works level by level instead. `root_from` unrolls the definition of a proof, so it needs no
other entries and works for trees of any size.

Usage: scripts/gen-merkle-vectors.py
"""

from hashlib import sha256
from struct import pack

ENTRIES = [
    bytes.fromhex(entry)
    for entry in (
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    )
]

FILE = b"print('hello, world')\n"
RELEASES = [
    (b"hello   ", (1, 0, 0), b"print('hello')\n"),
    (b"calendar", (2, 4, 1), b"import calendar\n"),
    (b"hello   ", (1, 1, 0), FILE),
    (b"tide    ", (0, 9, 0), b"print('low tide')\n"),
    (b"calendar", (2, 5, 0), b"import calendar, sys\n"),
]


def digest(data):
    return sha256(data).digest()


def leaf(entry):
    return digest(b"\x00" + entry)


def node(left, right):
    return digest(b"\x01" + left + right)


def split(n):
    k = 1
    while 2 * k < n:
        k *= 2
    return k


def root(entries):
    n = len(entries)
    if n == 0:
        return digest(b"")
    if n == 1:
        return leaf(entries[0])
    k = split(n)
    return node(root(entries[:k]), root(entries[k:]))


def path(m, entries):
    n = len(entries)
    if n == 1:
        return []
    k = split(n)
    if m < k:
        return path(m, entries[:k]) + [root(entries[k:])]
    return path(m - k, entries[k:]) + [root(entries[:k])]


def root_from(leaf_hash, m, n, proof):
    if n == 1:
        assert not proof
        return leaf_hash
    k = split(n)
    if m < k:
        return node(root_from(leaf_hash, m, k, proof[:-1]), proof[-1])
    return node(proof[-1], root_from(leaf_hash, m - k, n - k, proof[:-1]))


def record(name, version, file):
    return name + bytes(version) + digest(file)


if __name__ == "__main__":
    for n in range(len(ENTRIES) + 1):
        print(f"root of {n}: {root(ENTRIES[:n]).hex()}")
    for m in (0, 3, 4, 6):
        proof = path(m, ENTRIES[:7])
        assert root_from(leaf(ENTRIES[m]), m, 7, proof) == root(ENTRIES[:7])
        print(f"proof of entry {m} of 7:", *(p.hex() for p in proof))
    m, n, proof = 2**63, 2**63 + 1, [bytes([1]) * 32]
    print(f"root for entry {m} of {n}: {root_from(leaf(b'entry'), m, n, proof).hex()}")
    log = [record(*release) for release in RELEASES]
    print(f"record of the release: {log[2].hex()}")
    print(f"head of the release log: {(pack('>Q', len(log)) + root(log)).hex()}")
    print(f"leaf hash of the release: {leaf(log[2]).hex()}")
    print("proof of the release:", *(p.hex() for p in path(2, log)))
