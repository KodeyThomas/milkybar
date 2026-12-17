#!/usr/bin/env python3
"""Run the Milkybar signature libraries against pinned conformance vectors.

Libraries under test (new files, concatenated because lang-subset-1 has no
imports):

  lib/lang/sha256.mb, lib/lang/sha512.mb      SHA-2 and HMAC-SHA-256
  lib/lang/ecdsa_secp256k1.mb                 ECDSA (RFC 6979, low-S, strict DER)
  lib/lang/bip340.mb                          BIP-340 Schnorr
  lib/lang/ed25519_sig.mb                     Ed25519 (RFC 8032 + strict policy)

Suites (focused subsets, read in place from conformance/vectors/ after checking
the file against MANIFEST.sha256; no vector is copied into the repository):

  self_hashes, self_ecdsa, self_bip340, self_ed25519
      the new libraries' own test blocks (old library test blocks are stripped
      from the concatenated program so they are not run four times)
  ed25519_rfc8032
      RFC 8032 section 7.1 Ed25519 vectors: key derivation, exact signing,
      strict verification (5 vectors)
  ed25519_wycheproof_subset
      selected Wycheproof Ed25519 vectors: valid, invalid, and acceptable
      small/mixed-order keys (expected rejected under the strict policy)
  ecdsa_wycheproof_subset
      selected Wycheproof ECDSA secp256k1/SHA-256 vectors, including valid
      high-S and low-S signatures and malformed DER / out-of-range r,s
  bip340_official
      all 19 BIP-340 verify rows; sign + public-key checks for rows 0, 1, 3, 15
  generated_sign_subset
      a few pinned lines from the generated secp256k1_sign.vec and
      ed25519_sign.vec files (exact signatures against the reference oracle)

The runner prints one summary line per suite and exits non-zero on any
mismatch, trap, resource abort, compile error or missing test result.

Usage:
    scripts/check-lang-signatures.py [--bin PATH] [--suite NAME ...]

Python 3, standard library only.
"""

import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(ROOT, "lib", "lang")
VEC = os.path.join(ROOT, "conformance", "vectors")
OUT = os.path.join(ROOT, "target", "lang-signatures")
MANIFEST = os.path.join(VEC, "MANIFEST.sha256")

ED_WYCHEPROOF_IDS = [
    1, 2, 3, 7, 80, 119,             # valid (Valid, Ktv, TinkOverflow)
    10, 30, 33, 38, 42, 63, 85, 210, # invalid: r/s edge, truncation, garbage, encoding, S+L, S>L
    152, 153, 160, 161,              # acceptable under Wycheproof, rejected under strict policy
]

ECDSA_WYCHEPROOF_IDS = [
    1, 2, 3, 4, 5, 7, 295, 350, 352, 355, 427, 446,   # valid, incl. high-S (1,2,5,350,352,427)
    6, 8, 9, 10, 48, 67, 152, 155, 158, 168, 171, 232,
    351, 361, 374, 390, 428,                         # invalid DER / values / point duplication
]

BIP340_SIGN_ROWS = {0, 1, 3, 15}


class RunnerError(Exception):
    pass


def read_text(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def library(name):
    return read_text(os.path.join(LIB, name))


def strip_tests(source):
    """Remove top-level `test "..." { ... }` blocks from a library file.

    Test blocks in lib/lang/ close with a lone `}` in column 0; the runner
    keeps them only in the dedicated self-test programs.
    """
    out = []
    lines = source.splitlines(True)
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith('test "'):
            while i < len(lines) and lines[i].rstrip("\n") != "}":
                i += 1
            if i >= len(lines):
                raise RunnerError("unterminated test block while stripping tests")
            i += 1
            continue
        out.append(line)
        i += 1
    return "".join(out)


def manifest_pins():
    pins = {}
    for raw in read_text(MANIFEST).splitlines():
        parts = raw.strip().split()
        if not parts:
            continue
        if len(parts) != 2:
            raise RunnerError("malformed MANIFEST.sha256 line: %r" % raw)
        pins[parts[1]] = parts[0]
    return pins


def verify_pin(pins, rel):
    path = os.path.join(VEC, rel)
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    want = pins.get(rel)
    if want is None:
        raise RunnerError("vector file not pinned in MANIFEST.sha256: %s" % rel)
    if digest != want:
        raise RunnerError("pin mismatch for %s: got %s want %s" % (rel, digest, want))
    return path


def bytes_lit(b, indent="    "):
    if not b:
        return 'b""'
    pieces = []
    for i in range(0, len(b), 32):
        pieces.append('b"' + "".join("\\x%02x" % c for c in b[i:i + 32]) + '"')
    if len(pieces) == 1:
        return pieces[0]
    return (" +\n" + indent + "    ").join(pieces)


def hex_bytes(token, allow_dash=False):
    if token == "-" and allow_dash:
        return b""
    return bytes.fromhex(token)


def make_block(name, body):
    return ['test "%s" {' % name] + ["    " + line for line in body] + ["}"]


def write_program(filename, library_text, blocks):
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, filename)
    parts = [library_text.rstrip("\n"), ""]
    for block in blocks:
        parts.extend(block)
        parts.append("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(parts) + "\n")
    return path


def self_programs():
    sha_both = library("sha256.mb").rstrip("\n") + "\n\n" + library("sha512.mb")
    ecdsa_text = strip_tests(library("secp256k1.mb")) + "\n" + strip_tests(library("sha256.mb")) + "\n" + library("ecdsa_secp256k1.mb")
    bip_text = strip_tests(library("secp256k1.mb")) + "\n" + strip_tests(library("sha256.mb")) + "\n" + library("bip340.mb")
    ed_text = strip_tests(library("ed25519.mb")) + "\n" + strip_tests(library("sha512.mb")) + "\n" + library("ed25519_sig.mb")
    programs = [
        ("self_hashes", "self_hashes.mb", sha_both, None),
        ("self_ecdsa", "self_ecdsa.mb", ecdsa_text, None),
        ("self_bip340", "self_bip340.mb", bip_text, None),
        ("self_ed25519", "self_ed25519.mb", ed_text, None),
    ]
    out = []
    for name, filename, text, _ in programs:
        path = os.path.join(OUT, filename)
        os.makedirs(OUT, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.rstrip("\n") + "\n")
        out.append((name, path, None))
    return out


def ed25519_lib_text():
    return strip_tests(library("ed25519.mb")) + "\n" + strip_tests(library("sha512.mb")) + "\n" + strip_tests(library("ed25519_sig.mb"))


def ecdsa_lib_text():
    return strip_tests(library("secp256k1.mb")) + "\n" + strip_tests(library("sha256.mb")) + "\n" + strip_tests(library("ecdsa_secp256k1.mb"))


def bip340_lib_text():
    return strip_tests(library("secp256k1.mb")) + "\n" + strip_tests(library("sha256.mb")) + "\n" + strip_tests(library("bip340.mb"))


def suite_ed25519_rfc8032(pins):
    path = verify_pin(pins, "upstream/rfc8032/ed25519.json")
    data = json.loads(read_text(path))
    vectors = data["vectors"]
    if len(vectors) != 5:
        raise RunnerError("expected 5 RFC 8032 vectors, got %d" % len(vectors))
    blocks = []
    for vec in vectors:
        name = "rfc8032_%s" % re.sub(r"[^A-Za-z0-9_]", "_", vec["name"])
        seed = bytes.fromhex(vec["secret_key"])
        pk = bytes.fromhex(vec["public_key"])
        msg = bytes.fromhex(vec["message"])
        sig = bytes.fromhex(vec["signature"])
        body = [
            "let seed = %s;" % bytes_lit(seed),
            "let pk = %s;" % bytes_lit(pk),
            "let msg = %s;" % bytes_lit(msg),
            "let sig = %s;" % bytes_lit(sig),
            "assert(ed25519_key_eq(ed25519_public_key(seed), pk));",
            "assert(ed25519_sig_eq(ed25519_sign(seed, msg), sig));",
            "assert(ed25519_verify(pk, msg, sig));",
        ]
        blocks.append(make_block(name, body))
    return ed25519_lib_text(), blocks, "RFC8032-ed25519-sign-verify-strict"


def suite_ed25519_wycheproof(pins):
    path = verify_pin(pins, "upstream/wycheproof/ed25519_test.json")
    data = json.loads(read_text(path))
    rows = {}
    for group in data["testGroups"]:
        pk = bytes.fromhex(group["publicKey"]["pk"])
        for test in group["tests"]:
            rows[test["tcId"]] = (
                test["result"],
                pk,
                bytes.fromhex(test["msg"]),
                bytes.fromhex(test["sig"]),
                test.get("flags", []),
                test.get("comment", ""),
            )
    blocks = []
    missing = [i for i in ED_WYCHEPROOF_IDS if i not in rows]
    if missing:
        raise RunnerError("selected Ed25519 Wycheproof ids missing: %r" % missing)
    for tc_id in ED_WYCHEPROOF_IDS:
        result, pk, msg, sig, flags, comment = rows[tc_id]
        if result == "valid":
            expected = True
        elif result in ("invalid", "acceptable"):
            expected = False
        else:
            raise RunnerError("unknown Wycheproof result %r" % result)
        body = [
            "let pk = %s;" % bytes_lit(pk),
            "let msg = %s;" % bytes_lit(msg),
            "let sig = %s;" % bytes_lit(sig),
            "assert(ed25519_verify(pk, msg, sig) == %s);" % ("true" if expected else "false"),
        ]
        blocks.append(make_block("wycheproof_ed25519_%d" % tc_id, body))
    policy = "strict-canonical-S<L-prime-order-pk-and-R; acceptable-rejected"
    return ed25519_lib_text(), blocks, policy


def suite_ecdsa_wycheproof(pins):
    path = verify_pin(pins, "upstream/wycheproof/ecdsa_secp256k1_sha256_test.json")
    data = json.loads(read_text(path))
    rows = {}
    for group in data["testGroups"]:
        pk = bytes.fromhex(group["publicKey"]["uncompressed"])
        for test in group["tests"]:
            rows[test["tcId"]] = (
                test["result"],
                pk,
                bytes.fromhex(test["msg"]),
                bytes.fromhex(test["sig"]),
            )
    missing = [i for i in ECDSA_WYCHEPROOF_IDS if i not in rows]
    if missing:
        raise RunnerError("selected ECDSA Wycheproof ids missing: %r" % missing)
    blocks = []
    for tc_id in ECDSA_WYCHEPROOF_IDS:
        result, pk, msg, sig = rows[tc_id]
        if result == "valid":
            expected = True
        elif result == "invalid":
            expected = False
        elif result == "acceptable":
            expected = False
        else:
            raise RunnerError("unknown Wycheproof result %r" % result)
        body = [
            "let pk = %s;" % bytes_lit(pk),
            "let msg = %s;" % bytes_lit(msg),
            "let sig = %s;" % bytes_lit(sig),
            "assert(ecdsa_verify(pk, msg, sig) == %s);" % ("true" if expected else "false"),
        ]
        blocks.append(make_block("wycheproof_ecdsa_%d" % tc_id, body))
    policy = "strict-DER-canonical-SEC1-low-and-high-S-accepted"
    return ecdsa_lib_text(), blocks, policy


def suite_bip340(pins):
    path = verify_pin(pins, "upstream/bip340/test-vectors.csv")
    blocks = []
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows.append(row)
    if len(rows) != 19:
        raise RunnerError("expected 19 BIP-340 rows, got %d" % len(rows))
    for row in rows:
        index = int(row["index"])
        sk_hex = row["secret key"]
        pk = bytes.fromhex(row["public key"])
        aux = bytes.fromhex(row["aux_rand"])
        msg = bytes.fromhex(row["message"])
        sig = bytes.fromhex(row["signature"])
        expected = row["verification result"] == "TRUE"
        body = [
            "let pk = %s;" % bytes_lit(pk),
            "let msg = %s;" % bytes_lit(msg),
            "let sig = %s;" % bytes_lit(sig),
            "assert(bip340_verify(pk, msg, sig) == %s);" % ("true" if expected else "false"),
        ]
        if sk_hex and index in BIP340_SIGN_ROWS:
            sk = bytes.fromhex(sk_hex)
            body += [
                "let sk = %s;" % bytes_lit(sk),
                "let aux = %s;" % bytes_lit(aux),
                "assert(bip340_key_eq(bip340_key(sk), pk));",
                "assert(bip340_sig_eq(bip340_sign(sk, msg, aux), sig));",
            ]
        blocks.append(make_block("bip340_%d" % index, body))
    policy = "x-only-even-y-lift-64B-r||s-aux32; all-verify-sign-rows-0,1,3,15"
    return bip340_lib_text(), blocks, policy


def suite_generated(pins):
    secp_path = verify_pin(pins, "generated/secp256k1_sign.vec")
    ed_path = verify_pin(pins, "generated/ed25519_sign.vec")
    secp_lines = [l.strip() for l in read_text(secp_path).splitlines() if l.strip() and not l.startswith("#")]
    ed_lines = [l.strip() for l in read_text(ed_path).splitlines() if l.strip() and not l.startswith("#")]

    def pick(lines, kind, count):
        picked = []
        for line in lines:
            cols = line.split()
            if cols[0] == kind:
                picked.append(cols)
                if len(picked) == count:
                    break
        if len(picked) != count:
            raise RunnerError("generated file has fewer than %d %s lines" % (count, kind))
        return picked

    def pick_value(lines, kind, count, value=None):
        picked = []
        for line in lines:
            cols = line.split()
            if cols[0] != kind:
                continue
            if value is not None and int(cols[-1]) != value:
                continue
            picked.append(cols)
            if len(picked) == count:
                break
        if len(picked) != count:
            raise RunnerError("generated file has fewer than %d %s lines" % (count, kind))
        return picked

    secp_blocks = []
    for idx, cols in enumerate(pick(secp_lines, "ecdsa_key", 2)):
        sk = hex_bytes(cols[1])
        pk = hex_bytes(cols[2])
        secp_blocks.append(make_block("gen_ecdsa_key_%d" % idx, [
            "let k = ecdsa_public_key(%s);" % bytes_lit(sk),
            "assert(k.ok);",
            "assert(enc_eq(k.e, %s));" % bytes_lit(pk),
        ]))
    for idx, cols in enumerate(pick(secp_lines, "ecdsa_sign", 3)):
        sk = hex_bytes(cols[1])
        msg = hex_bytes(cols[2], allow_dash=True)
        sig = hex_bytes(cols[3])
        secp_blocks.append(make_block("gen_ecdsa_sign_%d" % idx, [
            "assert(ecdsa_der_eq(ecdsa_sign(%s, %s), %s));" % (bytes_lit(sk), bytes_lit(msg), bytes_lit(sig)),
        ]))
    verify_rows = pick_value(secp_lines, "ecdsa_verify", 3, 1) + pick_value(secp_lines, "ecdsa_verify", 1, 0)
    for idx, cols in enumerate(verify_rows):
        pk = hex_bytes(cols[1])
        msg = hex_bytes(cols[2], allow_dash=True)
        sig = hex_bytes(cols[3])
        want = cols[4] == "1"
        secp_blocks.append(make_block("gen_ecdsa_verify_%d" % idx, [
            "assert(ecdsa_verify(%s, %s, %s) == %s);" % (
                bytes_lit(pk), bytes_lit(msg), bytes_lit(sig), "true" if want else "false"),
        ]))
    for idx, cols in enumerate(pick(secp_lines, "bip340_key", 2)):
        sk = hex_bytes(cols[1])
        pk = hex_bytes(cols[2])
        secp_blocks.append(make_block("gen_bip340_key_%d" % idx, [
            "assert(bip340_key_eq(bip340_key(%s), %s));" % (bytes_lit(sk), bytes_lit(pk)),
        ]))
    for idx, cols in enumerate(pick(secp_lines, "bip340_sign", 2)):
        sk = hex_bytes(cols[1])
        msg = hex_bytes(cols[2])
        aux = hex_bytes(cols[3])
        sig = hex_bytes(cols[4])
        secp_blocks.append(make_block("gen_bip340_sign_%d" % idx, [
            "assert(bip340_sig_eq(bip340_sign(%s, %s, %s), %s));" % (
                bytes_lit(sk), bytes_lit(msg), bytes_lit(aux), bytes_lit(sig)),
        ]))
    bverify_rows = pick_value(secp_lines, "bip340_verify", 2, 1) + pick_value(secp_lines, "bip340_verify", 1, 0)
    for idx, cols in enumerate(bverify_rows):
        pk = hex_bytes(cols[1])
        msg = hex_bytes(cols[2])
        sig = hex_bytes(cols[3])
        want = cols[4] == "1"
        secp_blocks.append(make_block("gen_bip340_verify_%d" % idx, [
            "assert(bip340_verify(%s, %s, %s) == %s);" % (
                bytes_lit(pk), bytes_lit(msg), bytes_lit(sig), "true" if want else "false"),
        ]))

    ed_blocks = []
    for idx, cols in enumerate(pick(ed_lines, "ed25519_key", 2)):
        seed = hex_bytes(cols[1])
        pk = hex_bytes(cols[2])
        ed_blocks.append(make_block("gen_ed25519_key_%d" % idx, [
            "assert(ed25519_key_eq(ed25519_public_key(%s), %s));" % (bytes_lit(seed), bytes_lit(pk)),
        ]))
    for idx, cols in enumerate(pick(ed_lines, "ed25519_sign", 2)):
        seed = hex_bytes(cols[1])
        msg = hex_bytes(cols[2], allow_dash=True)
        sig = hex_bytes(cols[3])
        ed_blocks.append(make_block("gen_ed25519_sign_%d" % idx, [
            "assert(ed25519_sig_eq(ed25519_sign(%s, %s), %s));" % (bytes_lit(seed), bytes_lit(msg), bytes_lit(sig)),
        ]))
    everify_rows = pick_value(ed_lines, "ed25519_verify", 2, 1) + pick_value(ed_lines, "ed25519_verify", 1, 0)
    for idx, cols in enumerate(everify_rows):
        pk = hex_bytes(cols[1])
        msg = hex_bytes(cols[2], allow_dash=True)
        sig = hex_bytes(cols[3])
        want = cols[4] == "1"
        ed_blocks.append(make_block("gen_ed25519_verify_%d" % idx, [
            "assert(ed25519_verify(%s, %s, %s) == %s);" % (
                bytes_lit(pk), bytes_lit(msg), bytes_lit(sig), "true" if want else "false"),
        ]))

    secp_text = ecdsa_lib_text() + "\n" + strip_tests(library("bip340.mb"))
    return [
        ("generated_secp_sign_subset", secp_text, secp_blocks,
         "pinned-generated-oracle-sign-verify-subset"),
        ("generated_ed25519_sign_subset", ed25519_lib_text(), ed_blocks,
         "pinned-generated-oracle-sign-verify-subset"),
    ]


def run_program(binary, name, path, expected_count, policy, fuel, mem):
    proc = subprocess.run(
        [binary, "lang", "run", path, "--fuel", str(fuel), "--mem", str(mem)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output = proc.stdout
    ok_lines = [l for l in output.splitlines() if l.startswith("ok: ")]
    fail_lines = [l for l in output.splitlines() if l.startswith("FAIL ")]
    other = [l for l in output.splitlines()
             if l and not l.startswith("ok: ") and not l.startswith("FAIL ")
             and not l.startswith("1 test(s) failed") and not l.startswith("2 test(s)")
             and not l.startswith("3 test(s)") and not l.startswith("4 test(s)")
             and not l.startswith("5 test(s)")]
    passed = len(ok_lines)
    failed = len(fail_lines)
    aborted = 0
    if expected_count is not None:
        missing = expected_count - (passed + failed)
        if missing > 0:
            aborted += missing
        if passed + failed > expected_count:
            failed += (passed + failed - expected_count)
    status = "ok"
    if proc.returncode != 0 or failed != 0 or aborted != 0 or other:
        status = "failed"
        if proc.returncode != 0 and failed == 0 and aborted == 0:
            aborted += 1
    print("lang-signatures: %-30s status=%s tests=%d passed=%d failed=%d aborted=%d exit=%d policy=%s" % (
        name, status, expected_count if expected_count is not None else passed + failed + aborted,
        passed, failed, aborted, proc.returncode, policy))
    for line in fail_lines[:10]:
        print("    " + line)
    for line in other[:10]:
        print("    " + line)
    return status == "ok"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", default=os.environ.get("MILKYBAR_BIN", os.path.join(ROOT, "target", "release", "milkybar")))
    parser.add_argument("--suite", action="append", default=None, help="run only named suite (repeatable)")
    args = parser.parse_args()
    binary = args.bin
    if not os.path.exists(binary):
        raise SystemExit("error: milkybar binary not found at %s (build with cargo build --release -p milkybar-cli)" % binary)
    fuel = int(os.environ.get("LANG_SIG_FUEL", "2000000000"))
    mem = int(os.environ.get("LANG_SIG_MEM", "2147483648"))
    pins = manifest_pins()

    suite_builders = [
        ("ed25519_rfc8032", lambda: suite_ed25519_rfc8032(pins)),
        ("ed25519_wycheproof_subset", lambda: suite_ed25519_wycheproof(pins)),
        ("ecdsa_wycheproof_subset", lambda: suite_ecdsa_wycheproof(pins)),
        ("bip340_official", lambda: suite_bip340(pins)),
    ]
    generated = suite_generated(pins)

    def want(name):
        return args.suite is None or name in args.suite

    all_ok = True
    ran = 0
    # Self-tests first (no external vectors).
    for name, path, expected in self_programs():
        if not want(name):
            continue
        ran += 1
        # Self-test programs have a fixed number of test blocks in the new files.
        expected = len([l for l in read_text(path).splitlines() if l.startswith('test "')])
        all_ok = run_program(binary, name, path, expected, "library-self-tests", fuel, mem) and all_ok

    for name, builder in suite_builders:
        if not want(name):
            continue
        ran += 1
        lib_text, blocks, policy = builder()
        path = write_program(name + ".mb", lib_text, blocks)
        all_ok = run_program(binary, name, path, len(blocks), policy, fuel, mem) and all_ok

    for name, lib_text, blocks, policy in generated:
        if not want(name):
            continue
        ran += 1
        path = write_program(name + ".mb", lib_text, blocks)
        all_ok = run_program(binary, name, path, len(blocks), policy, fuel, mem) and all_ok

    if ran == 0:
        raise SystemExit("error: no suite matched --suite")
    if all_ok:
        print("lang-signatures: all %d suite(s) ok (subset run; not full tier B, no tier A laws)" % ran)
        return 0
    print("lang-signatures: FAILED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
