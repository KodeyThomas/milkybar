#!/usr/bin/env python3
"""Generate Milkybar-subset test suites from the committed conformance vectors.

Reads (from conformance/vectors/generated/):
    keccak_f.vec          64 vectors
    hashes.vec            208 vectors
    secp256k1_arith.vec   115 vectors
    ed25519_arith.vec     109 vectors

and writes one `.mb` file per suite into the output directory (default
target/lang-vectors/). Each file is the library source (lib/lang/keccak.mb,
lib/lang/secp256k1.mb or lib/lang/ed25519.mb) verbatim, followed by one
`test "<suite>#<index>" { ... }` block per vector, so a failure names exactly
one vector. The index is the 0-based position among the file's data lines.

The generator fails (non-zero exit) on an unknown op, a malformed line, bad
hex, or a vector file whose data-line count differs from the pinned count.

Usage:
    scripts/gen-lang-vectors.py [--out DIR] [--suite NAME]... [--tamper SUITE#INDEX]

`--tamper keccak_f#3` flips one bit of the expected value of that vector in
the generated file. It exists to show the harness is not vacuous: the
resulting suite must report that vector as failed.

Python 3, standard library only.
"""

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEC_DIR = os.path.join(ROOT, "conformance", "vectors", "generated")
LIB_DIR = os.path.join(ROOT, "lib", "lang")

# SUITE name -> (vector file, library file, pinned data-line count, curve tag)
SUITES = {
    "keccak_f": ("keccak_f.vec", "keccak.mb", 64, "keccak"),
    "hashes": ("hashes.vec", "keccak.mb", 208, "keccak"),
    "secp256k1_arith": ("secp256k1_arith.vec", "secp256k1.mb", 115, "secp"),
    "ed25519_arith": ("ed25519_arith.vec", "ed25519.mb", 109, "ed"),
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
    """A `b"\\x.."` literal; long values are split into `+`-joined pieces."""
    if not b:
        return 'b""'
    pieces = []
    for i in range(0, len(b), 32):
        pieces.append('b"' + "".join("\\x%02x" % c for c in b[i:i + 32]) + '"')
    if len(pieces) == 1:
        return pieces[0]
    return (" +\n" + indent + "    ").join(pieces)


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


def curve_compare(curve, var, expr, expected):
    if curve.tag == "secp":
        return ["let %s = %s;" % (var, expr),
                "assert(enc_eq(encode(%s, false), %s));" % (var, bytes_lit(expected, "    "))]
    return ["let %s = %s;" % (var, expr),
            "assert(eq32(encode(%s), %s));" % (var, bytes_lit(expected, "    "))]


# ------------------------------------------------------------------ main

def build_suite(name, tamper_index):
    vec_file, lib_file, expected_count, tag = SUITES[name]
    vec_path = os.path.join(VEC_DIR, vec_file)
    lib_path = os.path.join(LIB_DIR, lib_file)
    if not os.path.isfile(vec_path):
        raise GenError("missing vector file %s" % vec_path)
    if not os.path.isfile(lib_path):
        raise GenError("missing library %s" % lib_path)
    lines = data_lines(vec_path)
    if len(lines) != expected_count:
        raise GenError("%s: expected %d data lines, found %d" % (vec_file, expected_count, len(lines)))
    with open(lib_path, "r", encoding="utf-8") as fh:
        lib_src = fh.read()
    if tamper_index is not None and not (0 <= tamper_index < len(lines)):
        raise GenError("--tamper index %d out of range for %s" % (tamper_index, name))

    curve = Curve(tag) if tag in ("secp", "ed") else None
    out = [lib_src.rstrip("\n") + "\n",
           "// ===== generated vectors: %s (from conformance/vectors/generated/%s) =====\n" % (name, vec_file)]
    for index, line in enumerate(lines):
        where = "%s:%d" % (vec_file, index)
        cols = line.split()
        tamper = tamper_index == index
        if name == "keccak_f":
            body = gen_keccak_f(cols, where, tamper)
        elif name == "hashes":
            body = gen_hash(cols, where, tamper)
        else:
            body = gen_arith(curve, cols, where, tamper)
        desc = " ".join(cols[:2]) if cols[0] in ("field", "scalar") else cols[0]
        out.append(block("%s#%d" % (name, index), "%s data line %d: %s" % (vec_file, index, desc), body))
    return "\n".join(out), len(lines)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=os.path.join(ROOT, "target", "lang-vectors"),
                    help="output directory (default: target/lang-vectors)")
    ap.add_argument("--suite", action="append", choices=sorted(SUITES),
                    help="suite to generate (repeatable; default: all four)")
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
        if tamper_suite not in SUITES:
            print("gen-lang-vectors: unknown suite %r in --tamper" % tamper_suite, file=sys.stderr)
            return 2

    suites = args.suite or list(SUITES)
    if tamper_suite is not None and tamper_suite not in suites:
        print("gen-lang-vectors: --tamper suite %r is not being generated" % tamper_suite, file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)
    try:
        for name in suites:
            text, count = build_suite(name, tamper_index if name == tamper_suite else None)
            path = os.path.join(args.out, name + ".mb")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("gen-lang-vectors: %s vectors=%d -> %s" % (name, count, os.path.relpath(path, ROOT)))
    except GenError as err:
        print("gen-lang-vectors: error: %s" % err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
