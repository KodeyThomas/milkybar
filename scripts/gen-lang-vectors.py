#!/usr/bin/env python3
"""Generate Milkybar-subset test suites from the committed conformance vectors.

Writes one `.mb` per suite (library source, or imports of a migrated library, plus one
`test "<suite>#<i>"` block per vector).
--public adds the pinned public hash suites, --tier-a the law suites with expected values
from the independent Python oracles below; --tamper SUITE#I flips one expected value.

Usage:
    scripts/gen-lang-vectors.py [--out DIR] [--suite NAME]... [--public] [--tier-a] [--tamper SUITE#INDEX]
"""

import argparse
import hashlib
import json
import math
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEC_DIR = os.path.join(ROOT, "conformance", "vectors", "generated")
LIB_DIR = os.path.join(ROOT, "lib", "lang")



def manifest_bundle(name):
    """The files of the lib/lang/bundles.txt bundle `name`, in include order."""
    with open(os.path.join(LIB_DIR, "bundles.txt"), "r", encoding="utf-8") as fh:
        for line in fh:
            head, _, files = line.partition(":")
            if not line.startswith("#") and head == name:
                return tuple(files.split())
    raise KeyError("no bundle %s in lib/lang/bundles.txt" % name)


# A curve library pasted into a suite of legacy files goes after prims.mb, whose field
# precompiles it calls, tests stripped; the suites below list files without it, which
# read_library adds.
CURVE_LIBS = {"ed25519.mb": ("prims.mb",), "secp256k1.mb": ("prims.mb",)}
# Libraries that import their dependencies (WS17 M7(b), M7(c)), with their aliases. A suite of
# only these is a root that imports them and calls `ALIAS::name` (`qualify`); pasted into a suite
# of legacy files, one loses its imports and qualifiers (`read_library`).
IMPORTED = {"ed25519.mb": "ed", "ristretto255.mb": "rist", "secp256k1.mb": "secp"}
# SUITE name -> (vector file under generated/, library file(s), pinned data-line count, curve tag)
RISTRETTO_LIBS = ("ed25519.mb", "ristretto255.mb")
SUITES = {
    "keccak_f": ("keccak_f.vec", "keccak.mb", 64, "keccak"),
    "hashes": ("hashes.vec", "keccak.mb", 208, "keccak"),
    "secp256k1_arith": ("secp256k1_arith.vec", "secp256k1.mb", 115, "secp"),
    "ed25519_arith": ("ed25519_arith.vec", "ed25519.mb", 109, "ed"),
    "ristretto255": ("ristretto255.vec", RISTRETTO_LIBS, 800, "rist"),
    "rfc9496": ("../upstream/rfc9496/ristretto255.json", RISTRETTO_LIBS, 77, "rist"),
    "mb_protocol": ("mb_protocol.vec", manifest_bundle("Protocol")[1:], 1000, "mb"),
    "mb_protocol_secp256k1": ("mb_protocol_secp256k1.vec", manifest_bundle("Protocol-secp256k1-runtime")[1:],
                              1200, "mbsecp"),
}

# Public pinned suites: name -> (path relative to conformance/vectors/,
# parser kind, pinned record count). These are generated only with --public;
# the generator reads the committed upstream files in place.
PUBLIC_SUITES = {
    "sha3_256_short": ("upstream/nist/SHA3_256ShortMsg.rsp", "nist-sha3-256", 137),
    "sha3_256_long": ("upstream/nist/SHA3_256LongMsg.rsp", "nist-sha3-256", 100),
    "shake256_short": ("upstream/nist/SHAKE256ShortMsg.rsp", "nist-shake256", 273),
    "shake256_long": ("upstream/nist/SHAKE256LongMsg.rsp", "nist-shake256", 100),
    "shake256_varout": ("upstream/nist/SHAKE256VariableOut.rsp", "nist-shake256-varout", 1246),
    "keccak_256_kat": ("upstream/keccak/ShortMsgKAT_256.txt", "keccak-kat-256", 256),
    "keccak_f_public": ("upstream/xkcp/KeccakF-1600-IntermediateValues.txt", "xkcp-permutation", 2),
}

# The libraries own the modulus and order constants; the generator only needs
# to know the endianness of the 32-byte field/scalar values in each vector file.


class GenError(Exception):
    pass


# ---------------------------------------------------------------- parsing

def hex_bytes(token, where, allow_dash=False):
    if token == "-":
        if allow_dash:
            return b""
        raise GenError("%s: '-' not allowed here" % where)
    if len(token) % 2 != 0:
        raise GenError("%s: odd-length hex %r" % (where, token[:40]))
    try:
        return bytes.fromhex(token)
    except ValueError:
        raise GenError("%s: bad hex %r" % (where, token[:40]))


def hex32(token, where):
    b = hex_bytes(token, where)
    if len(b) != 32:
        raise GenError("%s: expected 32 bytes, got %d" % (where, len(b)))
    return b


def data_lines(path):
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            out.append(line)
    return out


# --------------------------------------------------------------- emitting

def bytes_lit(b, indent="        "):
    """A `b"\\x.."` literal; long values are split into `+`-joined pieces, parenthesised in runs
    of 64 so the expression stays far below the parser's 256-level depth limit."""
    if not b:
        return 'b""'
    pieces = []
    for i in range(0, len(b), 32):
        pieces.append('b"' + "".join("\\x%02x" % c for c in b[i:i + 32]) + '"')
    sep = " +\n" + indent + "    "
    if len(pieces) > 64:
        pieces = ["(" + sep.join(pieces[i:i + 64]) + ")" for i in range(0, len(pieces), 64)]
    return sep.join(pieces)


def u256_lit(v):
    assert 0 <= v < 2**256
    return "0x%064xu256" % v


def flip(b):
    """Tamper: flip the low bit of the last byte."""
    if not b:
        raise GenError("cannot tamper an empty expected value")
    return b[:-1] + bytes([b[-1] ^ 1])


def block(name, src_line, body):
    lines = ['// %s' % src_line, 'test "%s" {' % name]
    lines += ["    " + l for l in body]
    lines.append("}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- keccak

def gen_keccak_f(cols, where, tamper):
    if len(cols) != 2:
        raise GenError("%s: keccak_f line needs 2 columns, got %d" % (where, len(cols)))
    state = hex_bytes(cols[0], where)
    expected = hex_bytes(cols[1], where)
    if len(state) != 200 or len(expected) != 200:
        raise GenError("%s: keccak_f state/expected must be 200 bytes" % where)
    if tamper:
        expected = flip(expected)
    return [
        "let st = load_state(%s);" % bytes_lit(state, "    "),
        "let out = store_state(keccak_f(st));",
        "assert(eq200(out, %s));" % bytes_lit(expected, "    "),
    ]


def gen_hash(cols, where, tamper):
    op = cols[0]
    if op in ("sha3_256", "keccak_256"):
        if len(cols) != 3:
            raise GenError("%s: %s line needs 3 columns, got %d" % (where, op, len(cols)))
        msg = hex_bytes(cols[1], where, allow_dash=True)
        digest = hex_bytes(cols[2], where)
        if len(digest) != 32:
            raise GenError("%s: digest must be 32 bytes" % where)
        if tamper:
            digest = flip(digest)
        return ["assert(eq32(%s(%s), %s));" % (op, bytes_lit(msg, "    "), bytes_lit(digest, "    "))]
    if op == "shake256":
        if len(cols) != 4:
            raise GenError("%s: shake256 line needs 4 columns, got %d" % (where, len(cols)))
        msg = hex_bytes(cols[1], where, allow_dash=True)
        if not cols[2].isdigit():
            raise GenError("%s: bad out_len %r" % (where, cols[2]))
        n = int(cols[2])
        out = hex_bytes(cols[3], where, allow_dash=True)
        if len(out) != n:
            raise GenError("%s: out_len %d but expected has %d bytes" % (where, n, len(out)))
        if n > 512:
            raise GenError("%s: out_len %d exceeds the library's 512-byte output" % (where, n))
        if tamper:
            out = flip(out)
        return [
            "let out = shake256(%s, %du64);" % (bytes_lit(msg, "    "), n),
            "assert(eq_prefix512(out, %du64, %s));" % (n, bytes_lit(out, "    ")),
        ]
    raise GenError("%s: unknown hash op %r" % (where, op))


# ----------------------------------------------------- curve arithmetic

class Curve:
    """Per-curve naming and encoding rules."""

    def __init__(self, tag):
        self.tag = tag
        self.endian = "big" if tag == "secp" else "little"

    def to_int(self, b):
        return int.from_bytes(b, self.endian)


def gen_arith(curve, cols, where, tamper):
    kind = cols[0]
    if kind in ("field", "scalar"):
        if len(cols) != 5:
            raise GenError("%s: %s line needs 5 columns, got %d" % (where, kind, len(cols)))
        op = cols[1]
        if op not in ("add", "sub", "mul", "neg", "inv"):
            raise GenError("%s: unknown %s op %r" % (where, kind, op))
        binary = op in ("add", "sub", "mul")
        if binary and cols[3] == "-":
            raise GenError("%s: binary op %s needs a second operand" % (where, op))
        if not binary and cols[3] != "-":
            raise GenError("%s: unary op %s must use '-' for b" % (where, op))
        a = curve.to_int(hex32(cols[2], where))
        fn = ("f" if kind == "field" else "s") + op
        if binary:
            b = curve.to_int(hex32(cols[3], where))
            call = "%s(%s, %s)" % (fn, u256_lit(a), u256_lit(b))
        else:
            call = "%s(%s)" % (fn, u256_lit(a))
        if cols[4] == "ERR":
            if tamper:
                raise GenError("%s: --tamper needs a non-ERR vector" % where)
            return ["let r = %s;" % call, "assert(r.ok == false);"]
        expected = curve.to_int(hex32(cols[4], where))
        if tamper:
            expected ^= 1
        return ["let r = %s;" % call, "assert(r.ok == true);", "assert(r.v == %s);" % u256_lit(expected)]

    if kind == "point_add":
        if len(cols) != 4:
            raise GenError("%s: point_add line needs 4 columns, got %d" % (where, len(cols)))
        a = hex_bytes(cols[1], where, allow_dash=True)
        b = hex_bytes(cols[2], where, allow_dash=True)
        body = ["let pa = decode(%s);" % bytes_lit(a, "    "),
                "let pb = decode(%s);" % bytes_lit(b, "    ")]
        if cols[3] == "ERR":
            if tamper:
                raise GenError("%s: --tamper needs a non-ERR vector" % where)
            body.append("assert(pa.ok == false || pb.ok == false);")
            return body
        expected = hex_bytes(cols[3], where)
        if tamper:
            expected = flip(expected)
        body += ["assert(pa.ok == true);", "assert(pb.ok == true);"]
        body += curve_compare(curve, "r", "%s(pa.p, pb.p)" % ("padd" if curve.tag == "secp" else "eadd"), expected)
        return body

    if kind == "point_mul":
        if len(cols) != 4:
            raise GenError("%s: point_mul line needs 4 columns, got %d" % (where, len(cols)))
        kbytes = hex32(cols[1], where)
        k = curve.to_int(kbytes)
        point = hex_bytes(cols[2], where, allow_dash=True)
        call = "%s_checked(%s, %s)" % ("pmul" if curve.tag == "secp" else "emul", u256_lit(k), bytes_lit(point, "    "))
        body = ["let r = %s;" % call]
        if cols[3] == "ERR":
            if tamper:
                raise GenError("%s: --tamper needs a non-ERR vector" % where)
            # A non-canonical scalar or an undecodable point is a declared
            # rejection of the checked wrapper, which is the operation the
            # conformance interface declares.
            body.append("assert(r.ok == false);")
            return body
        expected = hex_bytes(cols[3], where)
        if tamper:
            expected = flip(expected)
        body.append("assert(r.ok == true);")
        body += curve_compare(curve, "s", "r.p", expected)
        return body

    if kind == "point_encode":
        if len(cols) != 4:
            raise GenError("%s: point_encode line needs 4 columns, got %d" % (where, len(cols)))
        point = hex_bytes(cols[1], where, allow_dash=True)
        if cols[2] not in ("0", "1"):
            raise GenError("%s: compressed flag must be 0 or 1, got %r" % (where, cols[2]))
        body = ["let d = decode(%s);" % bytes_lit(point, "    ")]
        if cols[3] == "ERR":
            if tamper:
                raise GenError("%s: --tamper needs a non-ERR vector" % where)
            body.append("assert(d.ok == false);")
            return body
        expected = hex_bytes(cols[3], where)
        if tamper:
            expected = flip(expected)
        body.append("assert(d.ok == true);")
        if curve.tag == "secp":
            flag = "true" if cols[2] == "1" else "false"
            body.append("assert(enc_eq(encode(d.p, %s), %s));" % (flag, bytes_lit(expected, "    ")))
        else:
            # Ed25519 has a single canonical form; the flag is accepted and ignored.
            body.append("assert(eq32(encode(d.p), %s));" % bytes_lit(expected, "    "))
        return body

    if kind == "point_decode":
        if len(cols) != 3:
            raise GenError("%s: point_decode line needs 3 columns, got %d" % (where, len(cols)))
        data = hex_bytes(cols[1], where, allow_dash=True)
        body = ["let d = decode(%s);" % bytes_lit(data, "    ")]
        if cols[2] == "ERR":
            if tamper:
                raise GenError("%s: --tamper needs a non-ERR vector" % where)
            body.append("assert(d.ok == false);")
            return body
        expected = hex_bytes(cols[2], where)
        if tamper:
            expected = flip(expected)
        body.append("assert(d.ok == true);")
        if curve.tag == "secp":
            body.append("assert(enc_eq(encode(d.p, false), %s));" % bytes_lit(expected, "    "))
        else:
            body.append("assert(eq32(encode(d.p), %s));" % bytes_lit(expected, "    "))
        return body

    raise GenError("%s: unknown op %r" % (where, kind))


def le_lit(token, where):
    return u256_lit(int.from_bytes(hex32(token, where), "little"))


def arr64_lit(token, where):
    b = hex_bytes(token, where)
    if len(b) != 64:
        raise GenError("%s: expected 64 bytes, got %d" % (where, len(b)))
    return "[%s]" % ", ".join("0x%02xu8" % c for c in b)


def gen_rist(cols, where, tamper):
    """ristretto255.vec and RFC 9496 lines: decode | add | mul | from_uniform | sqrt_ratio."""
    op, args, want = cols[0], cols[1:-1], cols[-1]
    if tamper and want == "ERR":
        raise GenError("%s: --tamper needs a non-ERR vector" % where)
    if op == "sqrt_ratio" and len(args) == 3:
        r = int.from_bytes(hex32(want, where), "little") ^ int(tamper)
        return ["let r = rist_sqrt_ratio(%s, %s);" % (le_lit(args[0], where), le_lit(args[1], where)),
                "assert(r.ok == %s);" % ("true" if args[2] == "1" else "false"),
                "assert(r.v == %s);" % u256_lit(r)]
    if op == "from_uniform" and len(args) == 1:
        body, expr = [], "rist_from_uniform(%s)" % arr64_lit(args[0], where)
    elif (op, len(args)) in (("decode", 1), ("add", 2), ("mul", 2)):
        points = args[1:] if op == "mul" else args
        body = ["let p%d = rist_decode(%s);" % (i, bytes_lit(hex32(a, where), "    ")) for i, a in enumerate(points)]
        if want == "ERR":
            if op != "decode":
                raise GenError("%s: only decode may expect ERR" % where)
            return body + ["assert(!p0.ok);"]
        body += ["assert(p%d.ok);" % i for i in range(len(points))]
        expr = {"decode": "p0.p", "add": "eadd(p0.p, p1.p)"}.get(op) or "emul(%s, p0.p)" % le_lit(args[0], where)
    else:
        raise GenError("%s: bad ristretto255 line %r" % (where, op))
    expected = hex32(want, where)
    if tamper:
        expected = flip(expected)
    return body + ["assert(eq32(rist_encode(%s), %s));" % (expr, bytes_lit(expected, "    "))]


def gen_mb(cols, where, tamper, secp=False):
    """mb_protocol.vec and mb_protocol_secp256k1.vec lines: hash | hash_scalar | generator |
    scalar_wide | scalar_decode, and point_decode for secp256k1. Scalars are little-endian for
    Ristretto255 and big-endian for secp256k1."""
    op, args, want = cols[0], cols[1:-1], cols[-1]
    if tamper and want == "ERR":
        raise GenError("%s: --tamper needs a non-ERR vector" % where)
    order = "big" if secp else "little"
    plen = 33 if secp else 32

    def scalar_lit(token):
        return u256_lit(int.from_bytes(hex32(token, where), order))

    def point(token):
        b = hex_bytes(token, where)
        if len(b) != plen:
            raise GenError("%s: expected a %d-byte point" % (where, plen))
        return b

    scalar_ops = ("hash_scalar", "scalar_wide", "scalar_decode")
    scalar = u256_lit(int.from_bytes(hex32(want, where), order) ^ int(tamper)) if want != "ERR" and op in scalar_ops else None
    digest = bytes_lit(flip(hex32(want, where)) if tamper else hex32(want, where), "    ") if op == "hash" else None
    if op in ("hash", "hash_scalar") and len(args) == 2:
        body, items = [], []
        for k, item in enumerate([] if args[1] == "-" else args[1].split(",")):
            kind, _, value = item.partition(":")
            if kind == "p":
                body += ["let p%d = mbg_decode(%s);" % (k, bytes_lit(point(value), "    ")), "assert(p%d.ok);" % k]
                items.append("mbg_item_point(p%d.p)" % k)
            elif kind in ("s", "b"):
                items.append("mb_item_scalar(%s)" % scalar_lit(value) if kind == "s"
                             else "mb_item_bytes(%s)" % bytes_lit(hex_bytes(value, where), "    "))
            else:
                raise GenError("%s: bad payload item %r" % (where, item))
        call = "mb_%s(%s, %s)" % ("hash_bytes" if op == "hash" else op,
                                  bytes_lit(hex_bytes(args[0], where, allow_dash=True), "    "), " + ".join(items) or 'b""')
        return body + (["assert(mb_bytes32(%s) == %s);" % (call, digest)] if op == "hash" else ["assert(%s == %s);" % (call, scalar)])
    if op == "generator" and len(args) == 3 and args[0].isdigit():
        call = "mbg_generator(%su64, %s, %s)" % (args[0], bytes_lit(hex_bytes(args[1], where)), bytes_lit(hex_bytes(args[2], where)))
        expected = point(want)
        if tamper:
            expected = flip(expected)
        return ["assert(mbg_point_bytes(%s) == %s);" % (call, bytes_lit(expected, "    "))]
    if op == "scalar_wide" and len(args) == 1:
        b = hex_bytes(args[0], where)
        if len(b) != (48 if secp else 64):
            raise GenError("%s: bad wide input length %d" % (where, len(b)))
        return ["assert(mb_scalar_from_wide(%s) == %s);" % (arr64_lit((b + bytes(64 - len(b))).hex(), where), scalar)]
    if op == "scalar_decode" and len(args) == 1:
        body = ["let r = mb_scalar_decode(%s);" % bytes_lit(hex32(args[0], where))]
        return body + (["assert(!r.ok);"] if want == "ERR" else ["assert(r.ok);", "assert(r.v == %s);" % scalar])
    if secp and op == "point_decode" and len(args) == 1:
        body = ["let d = mbg_decode(%s);" % bytes_lit(hex_bytes(args[0], where, allow_dash=True))]
        if want == "ERR":
            return body + ["assert(!d.ok);"]
        expected = hex_bytes(want, where)
        if tamper:
            expected = flip(expected)
        return body + ["assert(d.ok);", "assert(enc_eq(encode(d.p, false), %s));" % bytes_lit(expected, "    ")]
    raise GenError("%s: bad mb_protocol line %r" % (where, op))


def rfc9496_lines(path):
    """RFC 9496 appendix A as ristretto255.vec lines (B[k] = k * B[1] = B[k-1] + B[1])."""
    with open(path, "r", encoding="utf-8") as fh:
        d = json.load(fh)
    m = d["multiples"]
    return (["mul %s %s %s" % (k.to_bytes(32, "little").hex(), m[1], e) for k, e in enumerate(m)]
            + ["add %s %s %s" % (m[k - 1], m[1], m[k]) for k in range(1, len(m))]
            + ["decode %s ERR" % e for e in d["invalid"]]
            + ["from_uniform %s %s" % ("".join(u["input"]), u["output"]) for u in d["uniform"]]
            + ["sqrt_ratio %s %s %d %s" % (r["u"], r["v"], r["was_square"], r["r"]) for r in d["sqrt_ratio_m1"]])


def curve_compare(curve, var, expr, expected):
    if curve.tag == "secp":
        return ["let %s = %s;" % (var, expr),
                "assert(enc_eq(encode(%s, false), %s));" % (var, bytes_lit(expected, "    "))]
    return ["let %s = %s;" % (var, expr),
            "assert(eq32(encode(%s), %s));" % (var, bytes_lit(expected, "    "))]



# Tier A law suites: every expected value comes from the Python oracles here, not lib/lang.

TIER_A_SEED = "milkybar-tier-a-laws-v1"
TIER_A_ED_ID_ENC = b"\x01" + b"\x00" * 31

_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_KECCAK_ROT = {
    (0, 0): 0, (1, 0): 1, (2, 0): 62, (3, 0): 28, (4, 0): 27,
    (0, 1): 36, (1, 1): 44, (2, 1): 6, (3, 1): 55, (4, 1): 20,
    (0, 2): 3, (1, 2): 10, (2, 2): 43, (3, 2): 25, (4, 2): 39,
    (0, 3): 41, (1, 3): 45, (2, 3): 15, (3, 3): 21, (4, 3): 8,
    (0, 4): 18, (1, 4): 2, (2, 4): 61, (3, 4): 56, (4, 4): 14,
}
_U64_MASK = (1 << 64) - 1


def _rot64(v, n):
    if n == 0:
        return v
    return ((v << n) | (v >> (64 - n))) & _U64_MASK


def keccak_f_lanes(state):
    """Keccak-f[1600] on 25 u64 lanes, lane index i = x + 5*y."""
    s = list(state)
    for rnd in range(24):
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rot64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                s[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                nx, ny = y, (2 * x + 3 * y) % 5
                b[nx + 5 * ny] = _rot64(s[x + 5 * y], _KECCAK_ROT[(x, y)])
        for x in range(5):
            for y in range(5):
                s[x + 5 * y] = b[x + 5 * y] ^ (((~b[(x + 1) % 5 + 5 * y]) & _U64_MASK)
                                               & b[(x + 2) % 5 + 5 * y])
        s[0] ^= _KECCAK_RC[rnd]
    return s


def keccak_f_bytes(data):
    """Apply Keccak-f[1600] to a 200-byte little-endian state."""
    if len(data) != 200:
        raise GenError("keccak_f_bytes needs 200 bytes")
    lanes = [int.from_bytes(data[8 * i:8 * i + 8], "little") for i in range(25)]
    out = keccak_f_lanes(lanes)
    return b"".join(lane.to_bytes(8, "little") for lane in out)


def keccak_sponge(msg, suffix, out_len):
    """FIPS 202 sponge with rate 136 bytes and the given domain suffix."""
    rate = 136
    padded = bytearray(msg)
    padded.append(suffix)
    while len(padded) % rate != 0:
        padded.append(0)
    padded[-1] |= 0x80
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        state = keccak_f_lanes(state)
    out = b""
    while len(out) < out_len:
        out += b"".join(state[i].to_bytes(8, "little") for i in range(rate // 8))
        if len(out) < out_len:
            state = keccak_f_lanes(state)
    return out[:out_len]


def seeded_bytes(label, n):
    """Deterministic bytes from the fixed tier A seed (SHA-256 counter mode)."""
    out = b""
    counter = 0
    while len(out) < n:
        msg = "%s|%s|%d" % (TIER_A_SEED, label, counter)
        out += hashlib.sha256(msg.encode("utf-8")).digest()
        counter += 1
    return out[:n]


def seeded_scalar(label, modulus):
    """Deterministic nonzero scalar in [1, modulus - 1]."""
    raw = seeded_bytes(label, 64)
    return int.from_bytes(raw, "big") % (modulus - 1) + 1


# ---- secp256k1 reference arithmetic (affine, Python big integers) ----

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP_G = (SECP_GX, SECP_GY)


def secp_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, SECP_P - 2, SECP_P) % SECP_P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % SECP_P, SECP_P - 2, SECP_P) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def secp_mul(k, p=SECP_G):
    r = None
    a = p
    while k:
        if k & 1:
            r = secp_add(r, a)
        a = secp_add(a, a)
        k >>= 1
    return r


def secp_enc(p):
    if p is None:
        return b"\x00"
    return b"\x04" + p[0].to_bytes(32, "big") + p[1].to_bytes(32, "big")


# ---- Ed25519 reference arithmetic (affine twisted Edwards, a = -1) ----

ED_P = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_BX = 0x216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A
ED_BY = 0x6666666666666666666666666666666666666666666666666666666666666658
ED_B = (ED_BX, ED_BY)
ED_ID = (0, 1)


def ed_add(p, q):
    x1, y1 = p
    x2, y2 = q
    den1 = (1 + ED_D * x1 * x2 * y1 * y2) % ED_P
    den2 = (1 - ED_D * x1 * x2 * y1 * y2) % ED_P
    x3 = (x1 * y2 + x2 * y1) * pow(den1, ED_P - 2, ED_P) % ED_P
    y3 = (y1 * y2 + x1 * x2) * pow(den2, ED_P - 2, ED_P) % ED_P
    return (x3, y3)


def ed_mul(k, p=ED_B):
    r = ED_ID
    a = p
    while k:
        if k & 1:
            r = ed_add(r, a)
        a = ed_add(a, a)
        k >>= 1
    return r


def ed_enc(p):
    x, y = p
    b = bytearray(y.to_bytes(32, "little"))
    b[31] |= (x & 1) << 7
    return bytes(b)


def _ed_sqrt(a):
    a %= ED_P
    if a == 0:
        return 0
    x = pow(a, (ED_P + 3) // 8, ED_P)
    if x * x % ED_P != a:
        x = x * pow(2, (ED_P - 1) // 4, ED_P) % ED_P
    if x * x % ED_P != a:
        raise GenError("tier-a oracle: no square root")
    return x


def ed_torsion_points():
    """Return (T2 order 2, T4 order 4, T8 order 8) pure torsion points."""
    t8 = None
    for xv in range(1, 300):
        num = (1 + xv * xv) % ED_P
        den = (1 - ED_D * xv * xv) % ED_P
        y2 = num * pow(den, ED_P - 2, ED_P) % ED_P
        try:
            yv = _ed_sqrt(y2)
        except GenError:
            continue
        cand = (xv, yv)
        if (-xv * xv + yv * yv - 1 - ED_D * xv * xv * yv * yv) % ED_P != 0:
            continue
        t = ed_mul(ED_L, cand)
        if t != ED_ID and ed_mul(4, t) != ED_ID:
            t8 = t
            break
    if t8 is None:
        raise GenError("tier-a oracle: no order-8 torsion point found")
    t4 = ed_mul(2, t8)
    t2 = ed_mul(4, t8)
    if ed_mul(2, t2) != ED_ID or ed_mul(4, t4) != ED_ID or ed_mul(4, t8) == ED_ID:
        raise GenError("tier-a oracle: torsion orders wrong")
    return t2, t4, t8


def tier_a_selfcheck():
    """Fail generation if the independent Python oracles are inconsistent."""
    keccak_empty = bytes([197, 210, 70, 1, 134, 247, 35, 60, 146, 126, 125, 178, 220,
                          199, 3, 192, 229, 0, 182, 83, 202, 130, 39, 59, 123, 250,
                          216, 4, 93, 133, 164, 112])
    if keccak_sponge(b"", 0x01, 32) != keccak_empty:
        raise GenError("tier-a oracle: keccak_256 empty mismatch")
    if keccak_sponge(b"", 0x06, 32) != hashlib.sha3_256(b"").digest():
        raise GenError("tier-a oracle: sha3_256 sponge mismatch")
    if keccak_sponge(b"", 0x1F, 32) != hashlib.shake_256(b"").digest(32):
        raise GenError("tier-a oracle: shake256 sponge mismatch")
    if secp_mul(SECP_N) is not None or secp_mul(SECP_N - 1) != (SECP_GX, (SECP_P - SECP_GY) % SECP_P):
        raise GenError("tier-a oracle: secp256k1 order mismatch")
    if ed_enc(ED_B).hex() != "58" + "66" * 31 or ed_mul(ED_L) != ED_ID:
        raise GenError("tier-a oracle: ed25519 base point/order mismatch")
    t2, t4, t8 = ed_torsion_points()
    if ed_enc(t2).hex() != "ec" + "ff" * 30 + "7f" or ed_enc(t4).hex() != "00" * 31 + "80":
        raise GenError("tier-a oracle: torsion encodings mismatch known values")
    if math.gcd(ED_L, 8) != 1:
        raise GenError("tier-a oracle: gcd(L, 8) != 1")
    if not t8:
        raise GenError("tier-a oracle: empty torsion point")


def tier_a_hash_tests(tamper):
    tests = []
    lengths = [0, 1, 135, 136, 137, 271, 272, 273]
    for idx, n in enumerate(lengths):
        msg = seeded_bytes("hash-msg-%d" % n, n)
        sha = hashlib.sha3_256(msg).digest()
        kec = keccak_sponge(msg, 0x01, 32)
        shk = hashlib.shake_256(msg).digest(32)
        tp = tamper == idx
        want_sha = flip(sha) if tp else sha
        want_kec = flip(kec) if tp else kec
        want_shk = flip(shk) if tp else shk
        body = [
            "let m = %s;" % bytes_lit(msg),
            "let a1 = sha3_256(m);",
            "let a2 = sha3_256(m);",
            "assert(eq32(a1, %s));" % bytes_lit(want_sha),
            "assert(eq32(a2, %s));" % bytes_lit(want_sha),
            "assert(eq32(a1, %s) == false);" % bytes_lit(kec),
            "let k1 = keccak_256(m);",
            "let k2 = keccak_256(m);",
            "assert(eq32(k1, %s));" % bytes_lit(want_kec),
            "assert(eq32(k2, %s));" % bytes_lit(want_kec),
            "let s1 = shake256(m, 32u64);",
            "let s2 = shake256(m, 32u64);",
            "assert(eq_prefix512(s1, 32u64, %s));" % bytes_lit(want_shk),
            "assert(eq_prefix512(s2, 32u64, %s));" % bytes_lit(want_shk),
            "assert(eq_prefix512(s1, 32u64, %s) == false);" % bytes_lit(sha),
        ]
        tests.append(("sha3_256/keccak_256/shake256 len=%d repeated" % n, body))
    states = [
        ("all-zero", bytes(200)),
        ("all-one", b"\xff" * 200),
        ("structured", bytes((i * 13 + 7) & 0xFF for i in range(200))),
        ("seeded-nonzero", seeded_bytes("perm-state", 200)),
    ]
    base = len(lengths)
    for j, (label, st) in enumerate(states):
        if label == "seeded-nonzero" and not any(st):
            raise GenError("tier-a oracle: seeded permutation state is all zero")
        expected = keccak_f_bytes(st)
        want = flip(expected) if tamper == base + j else expected
        body = [
            "let st = load_state(%s);" % bytes_lit(st),
            "let o1 = store_state(keccak_f(st));",
            "let o2 = store_state(keccak_f(st));",
            "assert(eq200(o1, %s));" % bytes_lit(want),
            "assert(eq200(o2, %s));" % bytes_lit(want),
        ]
        tests.append(("keccak_f %s repeated" % label, body))
    return tests


def tier_a_secp_commutativity_tests(tamper):
    tests = []
    for i in range(2):
        a = seeded_scalar("secp-comm-a-%d" % i, SECP_N)
        b = seeded_scalar("secp-comm-b-%d" % i, SECP_N)
        p = secp_mul(a)
        q = secp_mul(b)
        r = secp_add(p, q)
        want = flip(secp_enc(r)) if tamper == i else secp_enc(r)
        body = [
            "let pa = decode(%s);" % bytes_lit(secp_enc(p)),
            "assert(pa.ok);",
            "let pb = decode(%s);" % bytes_lit(secp_enc(q)),
            "assert(pb.ok);",
            "let r1 = padd(pa.p, pb.p);",
            "let r2 = padd(pb.p, pa.p);",
            "assert(enc_eq(encode(r1, false), %s));" % bytes_lit(want),
            "assert(enc_eq(encode(r2, false), %s));" % bytes_lit(want),
        ]
        tests.append(("sample %d: P=[a]G Q=[b]G padd(P,Q)=padd(Q,P)" % i, body))
    return tests


def tier_a_secp_associativity_tests(tamper):
    tests = []
    for i in range(2):
        a = seeded_scalar("secp-assoc-a-%d" % i, SECP_N)
        b = seeded_scalar("secp-assoc-b-%d" % i, SECP_N)
        c = seeded_scalar("secp-assoc-c-%d" % i, SECP_N)
        p, q, r = secp_mul(a), secp_mul(b), secp_mul(c)
        want_pt = secp_add(secp_add(p, q), r)
        want = flip(secp_enc(want_pt)) if tamper == i else secp_enc(want_pt)
        body = [
            "let pa = decode(%s);" % bytes_lit(secp_enc(p)),
            "assert(pa.ok);",
            "let pb = decode(%s);" % bytes_lit(secp_enc(q)),
            "assert(pb.ok);",
            "let pc = decode(%s);" % bytes_lit(secp_enc(r)),
            "assert(pc.ok);",
            "let left = padd(padd(pa.p, pb.p), pc.p);",
            "let right = padd(pa.p, padd(pb.p, pc.p));",
            "assert(enc_eq(encode(left, false), %s));" % bytes_lit(want),
            "assert(enc_eq(encode(right, false), %s));" % bytes_lit(want),
        ]
        tests.append(("sample %d: padd(padd(P,Q),R)=padd(P,padd(Q,R))" % i, body))
    return tests


def tier_a_secp_scalar_composition_tests(tamper):
    a = seeded_scalar("secp-comp-a", SECP_N)
    b = seeded_scalar("secp-comp-b", SECP_N)
    ab = (a * b) % SECP_N
    k = seeded_scalar("secp-comp-point", SECP_N)
    p = secp_mul(k)
    expected = secp_enc(secp_mul(ab, p))
    want = flip(expected) if tamper == 0 else expected
    body = [
        "let p = decode(%s);" % bytes_lit(secp_enc(p)),
        "assert(p.ok);",
        "let bp = pmul(%s, p.p);" % u256_lit(b),
        "let abp = pmul(%s, bp);" % u256_lit(a),
        "let s = smul(%s, %s);" % (u256_lit(a), u256_lit(b)),
        "assert(s.ok);",
        "assert(s.v == %s);" % u256_lit(ab),
        "assert(enc_eq(encode(abp, false), %s));" % bytes_lit(want),
        "let abP = pmul(s.v, p.p);",
        "assert(enc_eq(encode(abP, false), %s));" % bytes_lit(want),
    ]
    return [("sample 0: a(bP)=(ab)P", body)]


def tier_a_ed_commutativity_tests(tamper):
    tests = []
    for i in range(2):
        a = seeded_scalar("ed-comm-a-%d" % i, ED_L)
        b = seeded_scalar("ed-comm-b-%d" % i, ED_L)
        p = ed_mul(a, ED_B)
        q = ed_mul(b, ED_B)
        r = ed_add(p, q)
        want = flip(ed_enc(r)) if tamper == i else ed_enc(r)
        body = [
            "let pa = decode(%s);" % bytes_lit(ed_enc(p)),
            "assert(pa.ok);",
            "let pb = decode(%s);" % bytes_lit(ed_enc(q)),
            "assert(pb.ok);",
            "let r1 = eadd(pa.p, pb.p);",
            "let r2 = eadd(pb.p, pa.p);",
            "assert(eq32(encode(r1), %s));" % bytes_lit(want),
            "assert(eq32(encode(r2), %s));" % bytes_lit(want),
        ]
        tests.append(("sample %d: P=[a]B Q=[b]B eadd(P,Q)=eadd(Q,P)" % i, body))
    return tests


def tier_a_ed_associativity_tests(tamper):
    tests = []
    for i in range(2):
        a = seeded_scalar("ed-assoc-a-%d" % i, ED_L)
        b = seeded_scalar("ed-assoc-b-%d" % i, ED_L)
        c = seeded_scalar("ed-assoc-c-%d" % i, ED_L)
        p, q, r = ed_mul(a, ED_B), ed_mul(b, ED_B), ed_mul(c, ED_B)
        want_pt = ed_add(ed_add(p, q), r)
        want = flip(ed_enc(want_pt)) if tamper == i else ed_enc(want_pt)
        body = [
            "let pa = decode(%s);" % bytes_lit(ed_enc(p)),
            "assert(pa.ok);",
            "let pb = decode(%s);" % bytes_lit(ed_enc(q)),
            "assert(pb.ok);",
            "let pc = decode(%s);" % bytes_lit(ed_enc(r)),
            "assert(pc.ok);",
            "let left = eadd(eadd(pa.p, pb.p), pc.p);",
            "let right = eadd(pa.p, eadd(pb.p, pc.p));",
            "assert(eq32(encode(left), %s));" % bytes_lit(want),
            "assert(eq32(encode(right), %s));" % bytes_lit(want),
        ]
        tests.append(("sample %d: eadd(eadd(P,Q),R)=eadd(P,eadd(Q,R))" % i, body))
    return tests


def tier_a_ed_scalar_composition_tests(tamper):
    a = seeded_scalar("ed-comp-a", ED_L)
    b = seeded_scalar("ed-comp-b", ED_L)
    ab = (a * b) % ED_L
    k = seeded_scalar("ed-comp-point", ED_L)
    p = ed_mul(k, ED_B)
    expected = ed_enc(ed_mul(ab, p))
    want = flip(expected) if tamper == 0 else expected
    body = [
        "let p = decode(%s);" % bytes_lit(ed_enc(p)),
        "assert(p.ok);",
        "let bp = emul(%s, p.p);" % u256_lit(b),
        "let abp = emul(%s, bp);" % u256_lit(a),
        "let s = smul(%s, %s);" % (u256_lit(a), u256_lit(b)),
        "assert(s.ok);",
        "assert(s.v == %s);" % u256_lit(ab),
        "assert(eq32(encode(abp), %s));" % bytes_lit(want),
        "let abP = emul(s.v, p.p);",
        "assert(eq32(encode(abP), %s));" % bytes_lit(want),
    ]
    return [("sample 0: a(bP)=(ab)P", body)]


def tier_a_ed_scalar_add_tests(tamper):
    tests = []
    cases = [
        ("sample 0", seeded_scalar("ed-add-a-0", ED_L), seeded_scalar("ed-add-b-0", ED_L)),
        ("sample 1 wrap", seeded_scalar("ed-add-a-1", ED_L), ED_L - 1),
    ]
    for i, (label, a, b) in enumerate(cases):
        total = (a + b) % ED_L
        if total == 0:
            raise GenError("tier-a oracle: (a+b)B sample has zero scalar")
        expected = ed_enc(ed_mul(total, ED_B))
        want = flip(expected) if tamper == i else expected
        body = [
            "let s = sadd(%s, %s);" % (u256_lit(a), u256_lit(b)),
            "assert(s.ok);",
            "assert(s.v == %s);" % u256_lit(total),
            "let left = eadd(emul(%s, B), emul(%s, B));" % (u256_lit(a), u256_lit(b)),
            "let right = emul(s.v, B);",
            "assert(eq32(encode(left), %s));" % bytes_lit(want),
            "assert(eq32(encode(right), %s));" % bytes_lit(want),
        ]
        tests.append(("%s: (a+b)B=aB+bB" % label, body))
    return tests


def tier_a_ed_torsion_tests(tamper):
    t2, t4, t8 = ed_torsion_points()
    tests = []
    # With cofactor h = 8, `decode_strict` must reject pure torsion and mixed P+T points.
    for idx, (label, tpt) in enumerate([
        ("order-2", t2), ("order-4", t4), ("order-8", t8),
    ]):
        if tamper == idx:
            raise GenError("--tamper needs a non-rejection vector")
        enc = ed_enc(tpt)
        body = [
            "let d = decode_strict(%s);" % bytes_lit(enc),
            "assert(d.ok == false);",
        ]
        tests.append(("pure torsion %s rejected by decode_strict" % label, body))

    # Mixed point P+T with P in the prime-order subgroup.
    if tamper == 3:
        raise GenError("--tamper needs a non-rejection vector")
    k2 = seeded_scalar("ed-torsion-mixed-k", ED_L)
    p2 = ed_mul(k2, ED_B)
    mixed = ed_add(p2, t8)
    if mixed[0] == 0:
        k2 = (k2 % (ED_L - 1)) + 1
        p2 = ed_mul(k2, ED_B)
        mixed = ed_add(p2, t8)
    enc_m = ed_enc(mixed)
    body = [
        "let d = decode_strict(%s);" % bytes_lit(enc_m),
        "assert(d.ok == false);",
    ]
    tests.append(("mixed P+T rejected by decode_strict", body))

    # Prime-order point: q*decode(b) == identity for an accepted decode.
    # L & 7 == 5 is L mod 8, and gcd(8, 5) = 1, i.e. gcd(q, h) = 1 for h = 8;
    # the generator also asserts math.gcd(L, 8) == 1 independently.
    k = seeded_scalar("ed-torsion-prime-k", ED_L)
    p = ed_mul(k, ED_B)
    enc_p = ed_enc(p)
    want_rt = flip(enc_p) if tamper == 4 else enc_p
    body = [
        "assert((L & 7u256) == 5u256);",
        "let d = decode_strict(%s);" % bytes_lit(enc_p),
        "assert(d.ok);",
        "assert(eq32(encode(d.p), %s));" % bytes_lit(want_rt),
        "let qP = emul(%s, d.p);" % u256_lit(ED_L),
        "assert(eq32(encode(qP), %s));" % bytes_lit(TIER_A_ED_ID_ENC),
    ]
    tests.append(("gcd(q,h)=1 and prime-order decode_strict: q*decode(b)=identity", body))
    return tests


# name -> (library file, pinned test count, policy string, test builder)
TIER_A_SUITES = {
    "tier_a_hash_determinism": (
        "keccak.mb", 12,
        "repeated-calls-exact-expected;len=0,1,135,136,137,271,272,273;perm-edge-states",
        tier_a_hash_tests,
    ),
    "tier_a_secp_commutativity": (
        "secp256k1.mb", 2, "SEC1-canonical-strict-decode", tier_a_secp_commutativity_tests,
    ),
    "tier_a_secp_associativity": (
        "secp256k1.mb", 2, "SEC1-canonical-strict-decode", tier_a_secp_associativity_tests,
    ),
    "tier_a_secp_scalar_composition": (
        "secp256k1.mb", 1, "SEC1-canonical-strict-decode;canonical-scalar", tier_a_secp_scalar_composition_tests,
    ),
    "tier_a_ed_commutativity": (
        "ed25519.mb", 2, "RFC8032-canonical-full-curve-decode", tier_a_ed_commutativity_tests,
    ),
    "tier_a_ed_associativity": (
        "ed25519.mb", 2, "RFC8032-canonical-full-curve-decode", tier_a_ed_associativity_tests,
    ),
    "tier_a_ed_scalar_composition": (
        "ed25519.mb", 1, "RFC8032-canonical-full-curve-decode;canonical-scalar", tier_a_ed_scalar_composition_tests,
    ),
    "tier_a_ed_scalar_add": (
        "ed25519.mb", 2, "RFC8032-canonical-full-curve-decode;canonical-scalar", tier_a_ed_scalar_add_tests,
    ),
    "tier_a_ed_torsion_cofactor": (
        "ed25519.mb", 5, "require-subgroup-rejection;gcd(q,h)=gcd(L,8)=1;h=8;q*decode=identity",
        tier_a_ed_torsion_tests,
    ),
}


def read_library(lib_file):
    """A lib/lang file, after the rest of its bundle without tests for a curve library, and
    without its imports and their qualifiers for an imported one."""
    with open(os.path.join(LIB_DIR, lib_file), "r", encoding="utf-8") as fh:
        src = fh.read()
    aliases = re.findall(r'^import "[^"]*" as (\w+);\n', src, re.M)
    if aliases:
        src = re.sub(r'^(import [^\n]*\n)+\n', "", src, count=1, flags=re.M)
        src = re.sub(r"\b(?:%s)::" % "|".join(aliases), "", src)
    if lib_file not in CURVE_LIBS:
        return src
    prefix, skip = [], False
    for dep in CURVE_LIBS[lib_file]:
        with open(os.path.join(LIB_DIR, dep), "r", encoding="utf-8") as fh:
            for line in fh:
                skip = skip or line.startswith('test "')
                if not skip:
                    prefix.append(line)
                elif line.rstrip("\n") == "}":
                    skip = False
    return "".join(prefix) + "\n" + src


def imports(lib_files):
    """The root's imports of `lib_files`, or None unless every one is imported."""
    if not all(f in IMPORTED for f in lib_files):
        return None
    return "".join('import "std/%s" as %s;\n' % (f, IMPORTED[f]) for f in lib_files)


# A name that a test body uses, outside a string, not after `.`, `::` or inside a word.
BODY_NAME = re.compile(r'b?"(?:\\.|[^"\\])*"|(?<![.\w:])([A-Za-z_]\w*)(?![\w:])')


def qualify(body, lib_files):
    """`body` with each `pub` item of the imported `lib_files` written `ALIAS::name`."""
    owners = {}
    for f in lib_files:
        with open(os.path.join(LIB_DIR, f), "r", encoding="utf-8") as fh:
            for n in re.findall(r"^pub (?:fn|struct|const|table) (\w+)", fh.read(), re.M):
                owners.setdefault(n, []).append(IMPORTED[f])
    local = {n for line in body for n in re.findall(r"\blet (?:mut )?(\w+)", line)}

    def name(m):
        n = m.group(1)
        if n is None or n in local or n not in owners:
            return m.group(0)
        if len(owners[n]) > 1:
            raise GenError("%s is in more than one of %s" % (n, ", ".join(lib_files)))
        return "%s::%s" % (owners[n][0], n)

    return [BODY_NAME.sub(name, line) for line in body]


def build_tier_a_suite(name, tamper_index):
    lib_file, expected_count, policy, gen = TIER_A_SUITES[name]
    if tamper_index is not None and not (0 <= tamper_index < expected_count):
        raise GenError("--tamper index %d out of range for %s" % (tamper_index, name))
    tier_a_selfcheck()
    lib_path = os.path.join(LIB_DIR, lib_file)
    if not os.path.isfile(lib_path):
        raise GenError("missing library %s" % lib_path)
    lib_src = imports([lib_file]) or read_library(lib_file)
    tests = gen(tamper_index)
    if len(tests) != expected_count:
        raise GenError("%s: built %d tests, expected %d" % (name, len(tests), expected_count))
    if lib_file in IMPORTED:
        tests = [(desc, qualify(body, [lib_file])) for desc, body in tests]
    out = [
        lib_src.rstrip("\n") + "\n",
        "// ===== tier-a law vectors: %s (independent Python oracle, seed %s) =====\n"
        % (name, TIER_A_SEED),
        "// policy: %s\n" % policy,
    ]
    for index, (desc, body) in enumerate(tests):
        out.append(block("%s#%d" % (name, index),
                         "tier-a law %s: %s" % (name, desc), body))
    return "\n".join(out), len(tests)


# ------------------------------------------------------ pinned public suites

VEC_ROOT = os.path.join(ROOT, "conformance", "vectors")
MANIFEST_PATH = os.path.join(VEC_ROOT, "MANIFEST.sha256")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_pins():
    """The `path -> sha256` map of conformance/vectors/MANIFEST.sha256."""
    pins = {}
    try:
        with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) != 2:
                    raise GenError("%s: malformed line %r" % (MANIFEST_PATH, line[:60]))
                pins[parts[1]] = parts[0]
    except OSError as err:
        raise GenError("cannot read %s: %s" % (MANIFEST_PATH, err))
    return pins


def verify_pinned(rel, pins):
    path = os.path.join(VEC_ROOT, rel)
    if not os.path.isfile(path):
        raise GenError("missing pinned vector file conformance/vectors/%s" % rel)
    want = pins.get(rel)
    if want is None:
        raise GenError("conformance/vectors/%s is not pinned in MANIFEST.sha256" % rel)
    got = sha256_file(path)
    if got != want:
        raise GenError("conformance/vectors/%s sha256 %s does not match MANIFEST.sha256 %s"
                       % (rel, got, want))
    return path


def msg_bytes(record, where):
    """The declared message: `Len` bits, big-endian in the file, byte-oriented.

    CAVP writes one `00` pad byte for a zero-length message; every other record
    carries exactly ceil(Len/8) bytes.
    """
    bits = record["Len"]
    if bits % 8 != 0:
        raise GenError("%s: Len=%d is not a whole number of bytes" % (where, bits))
    raw = hex_bytes(record["Msg"], where)
    want = bits // 8
    if len(raw) == want:
        return raw
    if want == 0 and raw == b"\x00":
        return b""
    raise GenError("%s: Len=%d needs %d message bytes, record has %d"
                   % (where, bits, want, len(raw)))


def nist_records(rel, kind):
    """Parse one NIST CAVP byte-oriented .rsp file into hash records."""
    path = os.path.join(VEC_ROOT, rel)
    block_key = "COUNT" if kind == "nist-shake256-varout" else "Len"
    fixed_in_bits = None
    fixed_out_bits = None
    raw_records = []
    cur = None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                for part in line[1:-1].split(","):
                    if "=" not in part:
                        continue
                    k, v = [x.strip() for x in part.split("=", 1)]
                    if k == "Input Length":
                        fixed_in_bits = int(v)
                    elif k == "Outputlen":
                        fixed_out_bits = int(v)
                continue
            if "=" not in line:
                raise GenError("%s: malformed line %r" % (rel, line[:60]))
            k, v = [x.strip() for x in line.split("=", 1)]
            if k == block_key:
                if cur is not None:
                    raw_records.append(cur)
                cur = {"where": "%s record %d" % (rel, len(raw_records))}
            if cur is None:
                raise GenError("%s: data before the first record" % rel)
            cur[k] = v
    if cur is not None:
        raw_records.append(cur)

    out = []
    for rec in raw_records:
        if "Len" in rec:
            bits = int(rec["Len"])
        elif fixed_in_bits is not None:
            bits = fixed_in_bits
        else:
            raise GenError("%s: record has no input length" % rec["where"])
        # msg_bytes reads rec["Len"]; normalize the fixed-input set onto it.
        rec = dict(rec)
        rec["Len"] = bits
        msg = msg_bytes(rec, rec["where"])
        if "MD" in rec:
            expected = hex_bytes(rec["MD"], rec["where"])
            out_bits = len(expected) * 8
            if out_bits != 256:
                raise GenError("%s: MD is %d bits, expected 256" % (rec["where"], out_bits))
            op = "sha3_256" if kind == "nist-sha3-256" else None
            if op is None:
                raise GenError("%s: MD in a SHAKE file" % rec["where"])
        elif "Output" in rec:
            expected = hex_bytes(rec["Output"], rec["where"])
            out_bits = int(rec["Outputlen"]) if "Outputlen" in rec else fixed_out_bits
            if out_bits is None:
                raise GenError("%s: record has no output length" % rec["where"])
            if out_bits % 8 != 0:
                raise GenError("%s: Outputlen=%d is not a whole number of bytes"
                               % (rec["where"], out_bits))
            if len(expected) != out_bits // 8:
                raise GenError("%s: Outputlen=%d needs %d bytes, record has %d"
                               % (rec["where"], out_bits, out_bits // 8, len(expected)))
            if out_bits > 512 * 8:
                raise GenError("%s: Outputlen=%d exceeds the library's 512-byte output"
                               % (rec["where"], out_bits))
            op = "shake256"
        else:
            raise GenError("%s: no MD/Output value" % rec["where"])
        out.append({"where": rec["where"], "op": op, "msg": msg,
                    "out": expected, "out_bits": out_bits})
    return out


def keccak_kat_records(rel):
    """Parse the Keccak team ShortMsgKAT_256 file (uppercase hex, same layout)."""
    path = os.path.join(VEC_ROOT, rel)
    raw_records = []
    cur = None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise GenError("%s: malformed line %r" % (rel, line[:60]))
            k, v = [x.strip() for x in line.split("=", 1)]
            if k == "Len":
                if cur is not None:
                    raw_records.append(cur)
                cur = {"where": "%s record %d" % (rel, len(raw_records))}
            if cur is None:
                raise GenError("%s: data before the first record" % rel)
            cur[k] = v
    if cur is not None:
        raw_records.append(cur)

    out = []
    for rec in raw_records:
        rec["Len"] = int(rec["Len"])
        msg = msg_bytes(rec, rec["where"])
        expected = hex_bytes(rec["MD"], rec["where"])
        if len(expected) != 32:
            raise GenError("%s: MD is %d bytes, expected 32" % (rec["where"], len(expected)))
        out.append({"where": rec["where"], "op": "keccak_256", "msg": msg,
                    "out": expected, "out_bits": 256})
    return out


def next_hex_block(lines, start, rel, what):
    """The next non-blank line after `start`, read as one hex byte string."""
    i = start
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i >= len(lines):
        raise GenError("%s: missing %s" % (rel, what))
    tokens = lines[i].split()
    try:
        data = bytes.fromhex("".join(tokens))
    except ValueError:
        raise GenError("%s: bad hex in %s" % (rel, what))
    if len(data) != 200:
        raise GenError("%s: %s is %d bytes, expected 200" % (rel, what, len(data)))
    return data


def xkcp_records(rel):
    """Input and final state of each chained Keccak-f[1600] example."""
    path = os.path.join(VEC_ROOT, rel)
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    out = []
    i = 0
    while i < len(lines):
        if lines[i].strip() == "Input of permutation:":
            inp = next_hex_block(lines, i + 1, rel, "input of permutation")
            j = i + 1
            while j < len(lines) and lines[j].strip() != "State after permutation:":
                j += 1
            if j >= len(lines):
                raise GenError("%s: example %d has no final state" % (rel, len(out)))
            fin = next_hex_block(lines, j + 1, rel, "state after permutation")
            out.append({"where": "%s permutation %d" % (rel, len(out)),
                        "op": "keccak_f", "input": inp, "final": fin})
            i = j
        i += 1
    return out


def gen_public_hash(rec, tamper):
    msg = bytes_lit(rec["msg"], "    ")
    expected = flip(rec["out"]) if tamper else rec["out"]
    if rec["op"] in ("sha3_256", "keccak_256"):
        return ["assert(eq32(%s(%s), %s));"
                % (rec["op"], msg, bytes_lit(expected, "    "))]
    n = rec["out_bits"] // 8
    return ["let out = shake256(%s, %du64);" % (msg, n),
            "assert(eq_prefix512(out, %du64, %s));" % (n, bytes_lit(expected, "    "))]


def gen_public_perm(rec, tamper):
    final = flip(rec["final"]) if tamper else rec["final"]
    return ["let st = load_state(%s);" % bytes_lit(rec["input"], "    "),
            "let out = store_state(keccak_f(st));",
            "assert(eq200(out, %s));" % bytes_lit(final, "    ")]


def build_public_suite(name, tamper_index):
    rel, kind, expected_count = PUBLIC_SUITES[name]
    verify_pinned(rel, manifest_pins())
    if kind in ("nist-sha3-256", "nist-shake256", "nist-shake256-varout"):
        records = nist_records(rel, kind)
    elif kind == "keccak-kat-256":
        records = keccak_kat_records(rel)
    elif kind == "xkcp-permutation":
        records = xkcp_records(rel)
    else:
        raise GenError("unknown public suite kind %r" % kind)
    if len(records) != expected_count:
        raise GenError("%s: expected %d records, found %d" % (rel, expected_count, len(records)))
    if tamper_index is not None and not (0 <= tamper_index < len(records)):
        raise GenError("--tamper index %d out of range for %s" % (tamper_index, name))

    lib_path = os.path.join(LIB_DIR, "keccak.mb")
    if not os.path.isfile(lib_path):
        raise GenError("missing library %s" % lib_path)
    with open(lib_path, "r", encoding="utf-8") as fh:
        lib_src = fh.read()

    text = [lib_src.rstrip("\n") + "\n",
            "// ===== pinned public vectors: %s (from conformance/vectors/%s) =====\n"
            % (name, rel)]
    for index, rec in enumerate(records):
        tamper = tamper_index == index
        if rec["op"] == "keccak_f":
            body = gen_public_perm(rec, tamper)
            desc = "permutation"
        else:
            body = gen_public_hash(rec, tamper)
            desc = "%s len=%d out=%d" % (rec["op"], len(rec["msg"]), rec["out_bits"] // 8)
        text.append(block("%s#%d" % (name, index),
                          "%s %s" % (rec["where"], desc), body))
    return "\n".join(text), len(records)


# ------------------------------------------------------------------ main

def build_suite(name, tamper_index):
    vec_file, lib_file, expected_count, tag = SUITES[name]
    vec_path = os.path.join(VEC_DIR, vec_file)
    lib_paths = [os.path.join(LIB_DIR, f) for f in ((lib_file,) if isinstance(lib_file, str) else lib_file)]
    for path in [vec_path] + lib_paths:
        if not os.path.isfile(path):
            raise GenError("missing %s" % path)
    lines = rfc9496_lines(vec_path) if vec_file.endswith(".json") else data_lines(vec_path)
    if len(lines) != expected_count:
        raise GenError("%s: expected %d data lines, found %d" % (vec_file, expected_count, len(lines)))
    lib_files = [os.path.basename(path) for path in lib_paths]
    imported = imports(lib_files)
    lib_src = imported or "".join(read_library(f).rstrip("\n") + "\n\n" for f in lib_files)
    if tamper_index is not None and not (0 <= tamper_index < len(lines)):
        raise GenError("--tamper index %d out of range for %s" % (tamper_index, name))

    curve = Curve(tag) if tag in ("secp", "ed") else None
    out = [lib_src.rstrip("\n") + "\n",
           "// ===== generated vectors: %s (from %s) =====\n" % (name, os.path.relpath(vec_path, ROOT))]
    for index, line in enumerate(lines):
        where = "%s:%d" % (vec_file, index)
        cols = line.split()
        tamper = tamper_index == index
        if name == "keccak_f":
            body = gen_keccak_f(cols, where, tamper)
        elif name == "hashes":
            body = gen_hash(cols, where, tamper)
        elif tag == "rist":
            body = gen_rist(cols, where, tamper)
        elif tag in ("mb", "mbsecp"):
            body = gen_mb(cols, where, tamper, secp=tag == "mbsecp")
        else:
            body = gen_arith(curve, cols, where, tamper)
        if imported:
            body = qualify(body, lib_files)
        desc = " ".join(cols[:2]) if cols[0] in ("field", "scalar") else cols[0]
        out.append(block("%s#%d" % (name, index), "%s data line %d: %s" % (vec_file, index, desc), body))
    return "\n".join(out), len(lines)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=os.path.join(ROOT, "target", "lang-vectors"),
                    help="output directory (default: target/lang-vectors)")
    all_names = set(SUITES) | set(PUBLIC_SUITES) | set(TIER_A_SUITES)
    ap.add_argument("--suite", action="append", choices=sorted(all_names),
                    help="suite to generate (repeatable; default: the generated suites)")
    ap.add_argument("--public", action="store_true",
                    help="also generate the pinned public hash suites")
    ap.add_argument("--tier-a", action="store_true",
                    help="also generate the tier A law suites (independent Python oracle)")
    ap.add_argument("--tamper", metavar="SUITE#INDEX",
                    help="flip one bit of the expected value of one vector (non-vacuity check)")
    args = ap.parse_args(argv)

    tamper_suite, tamper_index = None, None
    if args.tamper:
        try:
            tamper_suite, idx = args.tamper.split("#")
            tamper_index = int(idx)
        except ValueError:
            print("gen-lang-vectors: --tamper must look like SUITE#INDEX", file=sys.stderr)
            return 2
        if tamper_suite not in SUITES and tamper_suite not in PUBLIC_SUITES and tamper_suite not in TIER_A_SUITES:
            print("gen-lang-vectors: unknown suite %r in --tamper" % tamper_suite, file=sys.stderr)
            return 2

    suites = list(args.suite) if args.suite else list(SUITES)
    if args.public:
        for name in PUBLIC_SUITES:
            if name not in suites:
                suites.append(name)
    if args.tier_a:
        for name in TIER_A_SUITES:
            if name not in suites:
                suites.append(name)
    if tamper_suite is not None and tamper_suite not in suites:
        print("gen-lang-vectors: --tamper suite %r is not being generated" % tamper_suite, file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    try:
        for name in suites:
            if name in PUBLIC_SUITES:
                text, count = build_public_suite(name, tamper_index if name == tamper_suite else None)
                source = " source=conformance/vectors/%s" % PUBLIC_SUITES[name][0]
            elif name in TIER_A_SUITES:
                text, count = build_tier_a_suite(name, tamper_index if name == tamper_suite else None)
                source = " oracle=python-independent seed=%s" % TIER_A_SEED
            else:
                text, count = build_suite(name, tamper_index if name == tamper_suite else None)
                source = ""
            path = os.path.join(args.out, name + ".mb")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("gen-lang-vectors: %s vectors=%d%s -> %s"
                  % (name, count, source, os.path.relpath(path, ROOT)))
    except GenError as err:
        print("gen-lang-vectors: error: %s" % err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
