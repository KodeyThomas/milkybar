#!/usr/bin/env python3
"""Run the Milkybar signature libraries against pinned conformance vectors.

Libraries under test (new files, concatenated because lang-subset-1 has no
imports):

  lib/lang/sha256.mb, lib/lang/sha512.mb      SHA-2 and HMAC-SHA-256
  lib/lang/ecdsa_secp256k1.mb                 ECDSA (RFC 6979, low-S, strict DER)
  lib/lang/ecdh_secp256k1.mb                  ECDH (strict SPKI + canonical SEC1)
  lib/lang/bip340.mb                          BIP-340 Schnorr
  lib/lang/ed25519_sig.mb                     Ed25519 (RFC 8032 + strict policy)

Suites are read in place from conformance/vectors/after checking the file
against MANIFEST.sha256; no vector is copied into the repository:

Default bounded run (opt-in full tier B public signature suites via --tier-b):

  self_hashes, self_ecdsa, self_bip340, self_ecdh, self_ed25519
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
      all 19 BIP-340 verify rows; key derivation and exact signing for every
      row with a secret key (0, 1, 2, 3, 15, 16, 17, 18)
  generated_sign_subset
      a few pinned lines from the generated secp256k1_sign.vec and
      ed25519_sign.vec files (exact signatures against the reference oracle)

With --tier-b, in addition to the self-tests and RFC 8032/BIP-340 suites, the
full pinned public signature suites declared in design/conformance-tiers.md
tier B run:

  ed25519_wycheproof      all 210 Wycheproof Ed25519 rows (strict policy;
                          all 29 acceptable rows annotated expected-rejected)
  ecdsa_wycheproof        all 476 Wycheproof ECDSA secp256k1/SHA-256 rows
                          (strict DER; canonical SEC1; low/high-S accepted)

  ecdh_secp256k1          all 752 Wycheproof ECDH secp256k1 rows through
                          lib/lang/ecdh_secp256k1.mb (strict DER SPKI with
                          id-ecPublicKey + secp256k1, canonical SEC1 point,
                          non-identity, canonical scalar). Wycheproof
                          'acceptable' rows are accepted only for the
                          canonical compressed-point flag pair; all other
                          acceptable rows are declared rejections.

--negative runs a negative control: the RFC 8032 suite is generated with the
verify assertion of the named vector rfc8032_2 inverted, and the run must
report exactly that vector as an assertion mismatch with every other vector
passing, no abort and a non-zero exit.

The runner prints one summary line per suite (executed/skipped/aborted/
mismatched counts), prints a record line whose tier_b is complete only when
every declared tier B suite ran fully with zero mismatches, aborts and skips
and every other declared tier B obligation also ran and passed (signature
tier A obligations are not implemented by this runner and the full generated
signature suites remain sampled, so tier_b stays incomplete and the record
lists them in remaining), and exits non-zero on any mismatch, trap, resource
abort, compile error, missing/extra test result or failed negative control.

Usage:
    scripts/check-lang-signatures.py [--bin PATH] [--suite NAME ...]
                                     [--tier-b] [--negative]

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

ED_WYCHEPROOF_SOURCE = "upstream/wycheproof/ed25519_test.json"
ECDSA_WYCHEPROOF_SOURCE = "upstream/wycheproof/ecdsa_secp256k1_sha256_test.json"
ECDH_WYCHEPROOF_SOURCE = "upstream/wycheproof/ecdh_secp256k1_test.json"
RFC8032_SOURCE = "upstream/rfc8032/ed25519.json"
BIP340_SOURCE = "upstream/bip340/test-vectors.csv"
GENERATED_SECP_SOURCE = "generated/secp256k1_sign.vec"
GENERATED_ED_SOURCE = "generated/ed25519_sign.vec"

ED_WYCHEPROOF_TOTAL = 210
ECDSA_WYCHEPROOF_TOTAL = 476
ECDH_WYCHEPROOF_TOTAL = 752
ECDH_ACCEPTABLE_TOTAL = 230
ECDH_ACCEPTABLE_ACCEPTED = 1
RFC8032_TOTAL = 5
BIP340_TOTAL = 19
BIP340_SIGN_INDICES = [0, 1, 2, 3, 15, 16, 17, 18]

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

ED_POLICY = "strict-canonical-S<L-prime-order-pk-and-R; acceptable-29-rejected"
ECDSA_POLICY = "strict-DER-canonical-SEC1-low-and-high-S-accepted; acceptable=0"
ECDH_POLICY = "strict-SPKI-id-ecPublicKey+secp256k1; canonical-SEC1-non-identity; canonical-scalar; acceptable-compressed-pair-only"
RFC8032_POLICY = "RFC8032-ed25519-sign-verify-strict"
BIP340_POLICY = "x-only-even-y-lift-64B-r||s-aux32; 19-verify-and-8-key-sign-rows"

# Other obligations declared by design/conformance-tiers.md tier B outside the
# public vector suites: tier A must pass for the library claiming tier B, and
# generated differential files must agree with the library/reference in full.
# This runner does not implement signature tier A obligations, and the full
# generated signature suites remain sampled, so the record keeps tier_b
# incomplete and lists these in remaining.
TIER_B_REMAINING_OBLIGATIONS = [
    "signature-tier-a-obligations",
    "generated-signature-suites-full",
]

# Declared tier B public signature suites in design/conformance-tiers.md.
TIER_B_NAMES = [
    "ed25519_rfc8032",
    "ed25519_wycheproof",
    "ecdsa_wycheproof",
    "bip340_official",
    "ecdh_secp256k1",
]

TIER_B_META = {
    "ed25519_rfc8032": {
        "declared": RFC8032_TOTAL,
        "source": RFC8032_SOURCE,
        "policy": RFC8032_POLICY,
    },
    "ed25519_wycheproof": {
        "declared": ED_WYCHEPROOF_TOTAL,
        "source": ED_WYCHEPROOF_SOURCE,
        "policy": ED_POLICY,
    },
    "ecdsa_wycheproof": {
        "declared": ECDSA_WYCHEPROOF_TOTAL,
        "source": ECDSA_WYCHEPROOF_SOURCE,
        "policy": ECDSA_POLICY,
    },
    "bip340_official": {
        "declared": BIP340_TOTAL,
        "source": BIP340_SOURCE,
        "policy": BIP340_POLICY,
    },
    "ecdh_secp256k1": {
        "declared": ECDH_WYCHEPROOF_TOTAL,
        "source": ECDH_WYCHEPROOF_SOURCE,
        "policy": ECDH_POLICY,
    },
}

LIBRARY_HASH_FILES = [
    "sha256.mb",
    "sha512.mb",
    "secp256k1.mb",
    "ed25519.mb",
    "ecdsa_secp256k1.mb",
    "ecdh_secp256k1.mb",
    "bip340.mb",
    "ed25519_sig.mb",
]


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
    ecdh_text = strip_tests(library("secp256k1.mb")) + "\n" + library("ecdh_secp256k1.mb")
    bip_text = strip_tests(library("secp256k1.mb")) + "\n" + strip_tests(library("sha256.mb")) + "\n" + library("bip340.mb")
    ed_text = strip_tests(library("ed25519.mb")) + "\n" + strip_tests(library("sha512.mb")) + "\n" + library("ed25519_sig.mb")
    programs = [
        ("self_hashes", "self_hashes.mb", sha_both, None),
        ("self_ecdsa", "self_ecdsa.mb", ecdsa_text, None),
        ("self_bip340", "self_bip340.mb", bip_text, None),
        ("self_ecdh", "self_ecdh.mb", ecdh_text, None),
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


def ecdh_lib_text():
    return strip_tests(library("secp256k1.mb")) + "\n" + strip_tests(library("ecdh_secp256k1.mb"))


def bip340_lib_text():
    return strip_tests(library("secp256k1.mb")) + "\n" + strip_tests(library("sha256.mb")) + "\n" + strip_tests(library("bip340.mb"))


def suite_ed25519_rfc8032(pins, tamper_index=None):
    path = verify_pin(pins, RFC8032_SOURCE)
    data = json.loads(read_text(path))
    vectors = data["vectors"]
    if len(vectors) != RFC8032_TOTAL:
        raise RunnerError("expected %d RFC 8032 vectors, got %d" % (RFC8032_TOTAL, len(vectors)))
    if tamper_index is not None and not (0 <= tamper_index < len(vectors)):
        raise RunnerError("RFC 8032 tamper index out of range: %r" % tamper_index)
    blocks = []
    for idx, vec in enumerate(vectors):
        name = "rfc8032_%s" % re.sub(r"[^A-Za-z0-9_]", "_", vec["name"])
        seed = bytes.fromhex(vec["secret_key"])
        pk = bytes.fromhex(vec["public_key"])
        msg = bytes.fromhex(vec["message"])
        sig = bytes.fromhex(vec["signature"])
        verify_assert = "assert(ed25519_verify(pk, msg, sig));"
        if tamper_index == idx:
            verify_assert = "assert(ed25519_verify(pk, msg, sig) == false);"
        body = [
            "let seed = %s;" % bytes_lit(seed),
            "let pk = %s;" % bytes_lit(pk),
            "let msg = %s;" % bytes_lit(msg),
            "let sig = %s;" % bytes_lit(sig),
            "assert(ed25519_key_eq(ed25519_public_key(seed), pk));",
            "assert(ed25519_sig_eq(ed25519_sign(seed, msg), sig));",
            verify_assert,
        ]
        blocks.append(make_block(name, body))
    return ed25519_lib_text(), blocks, RFC8032_POLICY


def ed25519_wycheproof_rows(pins):
    path = verify_pin(pins, ED_WYCHEPROOF_SOURCE)
    data = json.loads(read_text(path))
    rows = []
    for group in data["testGroups"]:
        pk = bytes.fromhex(group["publicKey"]["pk"])
        for test in group["tests"]:
            rows.append({
                "tcId": test["tcId"],
                "result": test["result"],
                "pk": pk,
                "msg": bytes.fromhex(test["msg"]),
                "sig": bytes.fromhex(test["sig"]),
                "flags": test.get("flags", []),
                "comment": test.get("comment", ""),
            })
    if len(rows) != ED_WYCHEPROOF_TOTAL:
        raise RunnerError("expected %d Wycheproof Ed25519 rows, got %d" % (ED_WYCHEPROOF_TOTAL, len(rows)))
    ids = [row["tcId"] for row in rows]
    if len(set(ids)) != len(ids):
        raise RunnerError("duplicate Wycheproof Ed25519 tcId values")
    return rows


def suite_ed25519_wycheproof(pins, full=False):
    rows = ed25519_wycheproof_rows(pins)
    by_id = {row["tcId"]: row for row in rows}
    if full:
        selected = sorted(rows, key=lambda row: row["tcId"])
    else:
        missing = [i for i in ED_WYCHEPROOF_IDS if i not in by_id]
        if missing:
            raise RunnerError("selected Ed25519 Wycheproof ids missing: %r" % missing)
        selected = [by_id[i] for i in ED_WYCHEPROOF_IDS]
    blocks = []
    acceptable = 0
    for row in selected:
        result = row["result"]
        if result == "valid":
            expected = True
        elif result == "invalid":
            expected = False
        elif result == "acceptable":
            acceptable += 1
            expected = False
        else:
            raise RunnerError("unknown Wycheproof result %r" % result)
        body = [
            "let pk = %s;" % bytes_lit(row["pk"]),
            "let msg = %s;" % bytes_lit(row["msg"]),
            "let sig = %s;" % bytes_lit(row["sig"]),
            "assert(ed25519_verify(pk, msg, sig) == %s);" % ("true" if expected else "false"),
        ]
        blocks.append(make_block("wycheproof_ed25519_%d" % row["tcId"], body))
    if full and len(blocks) != ED_WYCHEPROOF_TOTAL:
        raise RunnerError("materialized %d Wycheproof Ed25519 vectors, want %d" % (len(blocks), ED_WYCHEPROOF_TOTAL))
    if full and acceptable != 29:
        raise RunnerError("expected 29 acceptable Wycheproof Ed25519 rows, got %d" % acceptable)
    return ed25519_lib_text(), blocks, ED_POLICY


def ecdsa_wycheproof_rows(pins):
    path = verify_pin(pins, ECDSA_WYCHEPROOF_SOURCE)
    data = json.loads(read_text(path))
    rows = []
    for group in data["testGroups"]:
        pk = bytes.fromhex(group["publicKey"]["uncompressed"])
        for test in group["tests"]:
            rows.append({
                "tcId": test["tcId"],
                "result": test["result"],
                "pk": pk,
                "msg": bytes.fromhex(test["msg"]),
                "sig": bytes.fromhex(test["sig"]),
                "flags": test.get("flags", []),
                "comment": test.get("comment", ""),
            })
    if len(rows) != ECDSA_WYCHEPROOF_TOTAL:
        raise RunnerError("expected %d Wycheproof ECDSA rows, got %d" % (ECDSA_WYCHEPROOF_TOTAL, len(rows)))
    ids = [row["tcId"] for row in rows]
    if len(set(ids)) != len(ids):
        raise RunnerError("duplicate Wycheproof ECDSA tcId values")
    return rows


def suite_ecdsa_wycheproof(pins, full=False):
    rows = ecdsa_wycheproof_rows(pins)
    by_id = {row["tcId"]: row for row in rows}
    if full:
        selected = sorted(rows, key=lambda row: row["tcId"])
    else:
        missing = [i for i in ECDSA_WYCHEPROOF_IDS if i not in by_id]
        if missing:
            raise RunnerError("selected ECDSA Wycheproof ids missing: %r" % missing)
        selected = [by_id[i] for i in ECDSA_WYCHEPROOF_IDS]
    blocks = []
    acceptable = 0
    for row in selected:
        result = row["result"]
        if result == "valid":
            expected = True
        elif result == "invalid":
            expected = False
        elif result == "acceptable":
            acceptable += 1
            expected = False
        else:
            raise RunnerError("unknown Wycheproof result %r" % result)
        body = [
            "let pk = %s;" % bytes_lit(row["pk"]),
            "let msg = %s;" % bytes_lit(row["msg"]),
            "let sig = %s;" % bytes_lit(row["sig"]),
            "assert(ecdsa_verify(pk, msg, sig) == %s);" % ("true" if expected else "false"),
        ]
        blocks.append(make_block("wycheproof_ecdsa_%d" % row["tcId"], body))
    if full and len(blocks) != ECDSA_WYCHEPROOF_TOTAL:
        raise RunnerError("materialized %d Wycheproof ECDSA vectors, want %d" % (len(blocks), ECDSA_WYCHEPROOF_TOTAL))
    if full and acceptable != 0:
        raise RunnerError("expected 0 acceptable Wycheproof ECDSA rows, got %d" % acceptable)
    return ecdsa_lib_text(), blocks, ECDSA_POLICY


def canonical_ecdh_scalar(raw):
    """Normalize the Wycheproof hex scalar integer to canonical 32-byte form.

    The vector format may include leading zero bytes (or omit them for short
    scalars); the library takes the canonical 32-byte big-endian scalar in
    [1, N-1] and rejects zero, out-of-range and wrong-length inputs itself.
    """
    first = 0
    while first < len(raw) and raw[first] == 0:
        first += 1
    significant = raw[first:]
    if not significant or len(significant) > 32:
        return raw
    return b"\x00" * (32 - len(significant)) + significant


def ecdh_wycheproof_rows(pins):
    path = verify_pin(pins, ECDH_WYCHEPROOF_SOURCE)
    data = json.loads(read_text(path))
    rows = []
    for group in data["testGroups"]:
        for test in group["tests"]:
            rows.append({
                "tcId": test["tcId"],
                "result": test["result"],
                "public": bytes.fromhex(test["public"]),
                "private": canonical_ecdh_scalar(bytes.fromhex(test["private"])),
                "shared": bytes.fromhex(test["shared"]),
                "flags": test["flags"],
                "comment": test.get("comment", ""),
            })
    if len(rows) != ECDH_WYCHEPROOF_TOTAL:
        raise RunnerError("expected %d Wycheproof ECDH rows, got %d" % (ECDH_WYCHEPROOF_TOTAL, len(rows)))
    ids = [row["tcId"] for row in rows]
    if len(set(ids)) != len(ids):
        raise RunnerError("duplicate Wycheproof ECDH tcId values")
    return rows


def suite_ecdh_secp256k1(pins):
    rows = ecdh_wycheproof_rows(pins)
    blocks = []
    accepted = 0
    rejected = 0
    acceptable = 0
    acceptable_accepted = 0
    for row in sorted(rows, key=lambda row: row["tcId"]):
        result = row["result"]
        flags = row["flags"]
        if not isinstance(flags, list):
            raise RunnerError("Wycheproof ECDH tcId %r flags is not a list" % row["tcId"])
        if result == "valid":
            expected_accept = True
        elif result == "invalid":
            expected_accept = False
        elif result == "acceptable":
            acceptable += 1
            # Same policy as conformance/tests/support/upstream.rs: accept a
            # Wycheproof 'acceptable' row only when its flags are a non-empty
            # subset of the canonical compressed-point pair. Malformed ASN.1
            # and unnamed/modified-parameter rows are declared rejections.
            expected_accept = len(flags) > 0 and all(
                flag == "CompressedPoint" or flag == "CompressedPublic" for flag in flags)
            if expected_accept:
                acceptable_accepted += 1
        else:
            raise RunnerError("unknown Wycheproof result %r" % result)
        pub = bytes_lit(row["public"])
        sk = bytes_lit(row["private"])
        if expected_accept:
            accepted += 1
            body = [
                "let pub = %s;" % pub,
                "let sk = %s;" % sk,
                "let want = %s;" % bytes_lit(row["shared"]),
                "let r = ecdh_shared(pub, sk);",
                "assert(r.ok);",
                "assert(ecdh_eq(r, want));",
            ]
        else:
            rejected += 1
            body = [
                "let pub = %s;" % pub,
                "let sk = %s;" % sk,
                "assert(ecdh_shared(pub, sk).ok == false);",
            ]
        blocks.append(make_block("wycheproof_ecdh_%d" % row["tcId"], body))
    if len(blocks) != ECDH_WYCHEPROOF_TOTAL:
        raise RunnerError("materialized %d Wycheproof ECDH vectors, want %d" % (len(blocks), ECDH_WYCHEPROOF_TOTAL))
    if acceptable != ECDH_ACCEPTABLE_TOTAL or acceptable_accepted != ECDH_ACCEPTABLE_ACCEPTED:
        raise RunnerError(
            "unexpected Wycheproof ECDH acceptable mapping: total=%d accepted=%d (want %d/%d)"
            % (acceptable, acceptable_accepted, ECDH_ACCEPTABLE_TOTAL, ECDH_ACCEPTABLE_ACCEPTED))
    if accepted + rejected != ECDH_WYCHEPROOF_TOTAL:
        raise RunnerError("ECDH accepted+rejected count mismatch: %d+%d" % (accepted, rejected))
    return ecdh_lib_text(), blocks, ECDH_POLICY


def suite_bip340(pins):
    path = verify_pin(pins, BIP340_SOURCE)
    blocks = []
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows.append(row)
    if len(rows) != BIP340_TOTAL:
        raise RunnerError("expected %d BIP-340 rows, got %d" % (BIP340_TOTAL, len(rows)))
    sign_indices = []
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
        if sk_hex:
            sign_indices.append(index)
            sk = bytes.fromhex(sk_hex)
            body += [
                "let sk = %s;" % bytes_lit(sk),
                "let aux = %s;" % bytes_lit(aux),
                "assert(bip340_key_eq(bip340_key(sk), pk));",
                "assert(bip340_sig_eq(bip340_sign(sk, msg, aux), sig));",
            ]
        blocks.append(make_block("bip340_%d" % index, body))
    if sign_indices != BIP340_SIGN_INDICES:
        raise RunnerError("unexpected BIP-340 secret-key rows: %r (want %r)" % (sign_indices, BIP340_SIGN_INDICES))
    return bip340_lib_text(), blocks, BIP340_POLICY


def suite_generated(pins):
    secp_path = verify_pin(pins, GENERATED_SECP_SOURCE)
    ed_path = verify_pin(pins, GENERATED_ED_SOURCE)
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
         "pinned-generated-oracle-sign-verify-subset", GENERATED_SECP_SOURCE),
        ("generated_ed25519_sign_subset", ed25519_lib_text(), ed_blocks,
         "pinned-generated-oracle-sign-verify-subset", GENERATED_ED_SOURCE),
    ]


def execute_program(binary, path, fuel, mem):
    proc = subprocess.run(
        [binary, "lang", "run", path, "--fuel", str(fuel), "--mem", str(mem)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = proc.stdout.splitlines()
    ok_lines = [l for l in lines if l.startswith("ok: ")]
    fail_lines = [l for l in lines if l.startswith("FAIL ")]
    mismatch_lines = [l for l in fail_lines if "assert failed" in l]
    abort_lines = [l for l in fail_lines if "assert failed" not in l]
    other = [
        l for l in lines
        if l.strip()
        and not l.startswith("ok: ")
        and not l.startswith("FAIL ")
        and not re.match(r"^\d+ test\(s\)", l)
    ]
    return {
        "exit": proc.returncode,
        "output": proc.stdout,
        "ok_lines": ok_lines,
        "fail_lines": fail_lines,
        "mismatch_lines": mismatch_lines,
        "abort_lines": abort_lines,
        "other": other,
    }


def test_name(line):
    return line.split(" (", 1)[0][5:] if line.startswith("FAIL ") else line.split(" (", 1)[0][4:]


def run_program(binary, name, path, expected_count, policy, fuel, mem, source="library-self-tests", notes=""):
    result = execute_program(binary, path, fuel, mem)
    passed = len(result["ok_lines"])
    mismatched = len(result["mismatch_lines"])
    aborted = len(result["abort_lines"])
    total_seen = passed + len(result["fail_lines"])
    if expected_count is not None:
        missing = expected_count - total_seen
        if missing > 0:
            aborted += missing
        if total_seen > expected_count:
            mismatched += total_seen - expected_count
    if result["exit"] != 0 and mismatched == 0 and aborted == 0:
        aborted += 1
    status = "ok"
    if result["exit"] != 0 or mismatched != 0 or aborted != 0 or result["other"]:
        status = "failed"
    declared = expected_count if expected_count is not None else total_seen
    if expected_count is not None and declared == 0:
        declared = total_seen
    line = (
        "lang-signatures: %-30s status=%-7s declared=%d executed=%d skipped=0 aborted=%d mismatched=%d exit=%d policy=%s source=%s"
        % (name, status, declared, passed, aborted, mismatched, result["exit"], policy, source)
    )
    if notes:
        line += " notes=%s" % notes
    print(line)
    for l in result["mismatch_lines"][:10]:
        print("    " + l)
    for l in result["abort_lines"][:10]:
        print("    " + l)
    for l in result["other"][:10]:
        print("    " + l)
    return {
        "name": name,
        "status": status,
        "declared": declared,
        "executed": passed,
        "skipped": 0,
        "aborted": aborted,
        "mismatched": mismatched,
        "exit": result["exit"],
        "policy": policy,
        "source": source,
    }


def print_skipped(name, declared, policy, source, reason):
    print(
        "lang-signatures: %-30s status=skipped declared=%d executed=0 skipped=%d aborted=0 mismatched=0 reason=%s policy=%s source=%s"
        % (name, declared, declared, reason, policy, source)
    )
    return {
        "name": name,
        "status": "skipped",
        "declared": declared,
        "executed": 0,
        "skipped": declared,
        "aborted": 0,
        "mismatched": 0,
        "exit": 0,
        "policy": policy,
        "source": source,
        "reason": reason,
    }


def run_negative_control(binary, pins, fuel, mem):
    target_index = 1
    target_name = "rfc8032_2"
    lib_text, blocks, policy = suite_ed25519_rfc8032(pins, tamper_index=target_index)
    path = write_program("negative_ed25519_rfc8032.mb", lib_text, blocks)
    result = execute_program(binary, path, fuel, mem)
    expected_ok = len(blocks) - 1
    passed = len(result["ok_lines"])
    mismatched = len(result["mismatch_lines"])
    aborted = len(result["abort_lines"])
    named = [l for l in result["mismatch_lines"] if test_name(l) == target_name]
    ok_ok = result["exit"] != 0 and mismatched == 1 and len(named) == 1 and aborted == 0 \
        and passed == expected_ok and not result["other"]
    status = "detected" if ok_ok else "failed"
    print(
        "lang-signatures: negative-control suite=ed25519_rfc8032 target=%s status=%s passed=%d mismatched=%d aborted=%d named_assert_mismatch=%d exit=%d"
        % (target_name, status, passed, mismatched, aborted, len(named), result["exit"])
    )
    if not ok_ok:
        for l in result["fail_lines"][:10] + result["other"][:10]:
            print("    " + l)
    return status


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", default=os.environ.get("MILKYBAR_BIN", os.path.join(ROOT, "target", "release", "milkybar")))
    parser.add_argument("--suite", action="append", default=None, help="run only named suite (repeatable)")
    parser.add_argument("--tier-b", action="store_true", help="run the full pinned public tier B signature suites")
    parser.add_argument("--negative", action="store_true", help="run the negative control (tampered rfc8032_2 must fail an assertion)")
    args = parser.parse_args()
    binary = args.bin
    if not os.path.exists(binary):
        raise SystemExit("error: milkybar binary not found at %s (build with cargo build --release -p milkybar-cli)" % binary)
    fuel = int(os.environ.get("LANG_SIG_FUEL", "2000000000"))
    mem = int(os.environ.get("LANG_SIG_MEM", "2147483648"))
    pins = manifest_pins()

    known_suites = [
        "self_hashes", "self_ecdsa", "self_bip340", "self_ecdh", "self_ed25519",
        "ed25519_rfc8032",
        "ed25519_wycheproof_subset", "ecdsa_wycheproof_subset",
        "ed25519_wycheproof", "ecdsa_wycheproof",
        "bip340_official",
        "generated_secp_sign_subset", "generated_ed25519_sign_subset",
        "ecdh_secp256k1",
    ]
    if args.suite is not None:
        unknown = [s for s in args.suite if s not in known_suites]
        if unknown:
            raise SystemExit("error: unknown suite(s): %s" % ", ".join(unknown))
        requested = set(args.suite)
    else:
        requested = None

    tier_b_results = {}
    all_ok = True
    ran = 0

    def record_tier_b(name, result):
        tier_b_results[name] = result

    def skip_tier_b(name, reason):
        meta = TIER_B_META[name]
        record_tier_b(name, print_skipped(name, meta["declared"], meta["policy"], meta["source"], reason))

    # Self-tests.
    for name, path, _ in self_programs():
        if requested is not None and name not in requested:
            continue
        ran += 1
        expected = len([l for l in read_text(path).splitlines() if l.startswith('test "')])
        res = run_program(binary, name, path, expected, "library-self-tests", fuel, mem, source="library-self-tests")
        all_ok = (res["status"] == "ok") and all_ok

    # Plan for the tier B public suites plus the focused subsets.
    if requested is not None:
        run_rfc = "ed25519_rfc8032" in requested
        run_ed_full = "ed25519_wycheproof" in requested
        run_ecdsa_full = "ecdsa_wycheproof" in requested
        run_ed_subset = "ed25519_wycheproof_subset" in requested
        run_ecdsa_subset = "ecdsa_wycheproof_subset" in requested
        run_bip340 = "bip340_official" in requested
        run_ecdh = "ecdh_secp256k1" in requested
        run_gen = requested is not None and any(
            n in requested for n in ("generated_secp_sign_subset", "generated_ed25519_sign_subset"))
    elif args.tier_b:
        run_rfc = True
        run_ed_full = True
        run_ecdsa_full = True
        run_ed_subset = False
        run_ecdsa_subset = False
        run_bip340 = True
        run_ecdh = True
        run_gen = False
    else:
        run_rfc = True
        run_ed_full = False
        run_ecdsa_full = False
        run_ed_subset = True
        run_ecdsa_subset = True
        run_bip340 = True
        run_ecdh = False
        run_gen = True

    # Tier B public signature suites in declared order.
    if run_rfc:
        ran += 1
        lib_text, blocks, policy = suite_ed25519_rfc8032(pins)
        path = write_program("ed25519_rfc8032.mb", lib_text, blocks)
        res = run_program(binary, "ed25519_rfc8032", path, len(blocks), policy, fuel, mem, source=RFC8032_SOURCE)
        record_tier_b("ed25519_rfc8032", res)
        all_ok = (res["status"] == "ok") and all_ok
    else:
        skip_tier_b("ed25519_rfc8032", "not-requested")

    if run_ed_full:
        ran += 1
        lib_text, blocks, policy = suite_ed25519_wycheproof(pins, full=True)
        path = write_program("ed25519_wycheproof.mb", lib_text, blocks)
        res = run_program(binary, "ed25519_wycheproof", path, len(blocks), policy, fuel, mem, source=ED_WYCHEPROOF_SOURCE)
        record_tier_b("ed25519_wycheproof", res)
        all_ok = (res["status"] == "ok") and all_ok
    else:
        skip_tier_b("ed25519_wycheproof", "not-requested")

    if run_ecdsa_full:
        ran += 1
        lib_text, blocks, policy = suite_ecdsa_wycheproof(pins, full=True)
        path = write_program("ecdsa_wycheproof.mb", lib_text, blocks)
        res = run_program(binary, "ecdsa_wycheproof", path, len(blocks), policy, fuel, mem, source=ECDSA_WYCHEPROOF_SOURCE)
        record_tier_b("ecdsa_wycheproof", res)
        all_ok = (res["status"] == "ok") and all_ok
    else:
        skip_tier_b("ecdsa_wycheproof", "not-requested")

    if run_bip340:
        ran += 1
        lib_text, blocks, policy = suite_bip340(pins)
        path = write_program("bip340_official.mb", lib_text, blocks)
        res = run_program(binary, "bip340_official", path, len(blocks), policy, fuel, mem, source=BIP340_SOURCE)
        record_tier_b("bip340_official", res)
        all_ok = (res["status"] == "ok") and all_ok
    else:
        skip_tier_b("bip340_official", "not-requested")

    if run_ecdh:
        ran += 1
        lib_text, blocks, policy = suite_ecdh_secp256k1(pins)
        path = write_program("ecdh_secp256k1.mb", lib_text, blocks)
        res = run_program(binary, "ecdh_secp256k1", path, len(blocks), policy, fuel, mem, source=ECDH_WYCHEPROOF_SOURCE)
        record_tier_b("ecdh_secp256k1", res)
        all_ok = (res["status"] == "ok") and all_ok
    else:
        skip_tier_b("ecdh_secp256k1", "not-requested")

    # Focused subset suites (default bounded run).
    if run_ed_subset:
        ran += 1
        lib_text, blocks, policy = suite_ed25519_wycheproof(pins, full=False)
        path = write_program("ed25519_wycheproof_subset.mb", lib_text, blocks)
        res = run_program(binary, "ed25519_wycheproof_subset", path, len(blocks), policy, fuel, mem, source=ED_WYCHEPROOF_SOURCE)
        all_ok = (res["status"] == "ok") and all_ok
    if run_ecdsa_subset:
        ran += 1
        lib_text, blocks, policy = suite_ecdsa_wycheproof(pins, full=False)
        path = write_program("ecdsa_wycheproof_subset.mb", lib_text, blocks)
        res = run_program(binary, "ecdsa_wycheproof_subset", path, len(blocks), policy, fuel, mem, source=ECDSA_WYCHEPROOF_SOURCE)
        all_ok = (res["status"] == "ok") and all_ok

    generated = suite_generated(pins)
    for name, lib_text, blocks, policy, source in generated:
        if requested is not None:
            if name not in requested:
                continue
        elif not run_gen:
            continue
        ran += 1
        path = write_program(name + ".mb", lib_text, blocks)
        res = run_program(binary, name, path, len(blocks), policy, fuel, mem, source=source)
        all_ok = (res["status"] == "ok") and all_ok

    if ran == 0:
        raise SystemExit("error: no suite matched --suite")

    negative_status = "not-run"
    if args.negative:
        negative_status = run_negative_control(binary, pins, fuel, mem)
        if negative_status != "detected":
            all_ok = False

    declared_count = len(TIER_B_NAMES)
    complete_suites = []
    not_run = []
    incomplete_suites = []
    tb_executed = 0
    tb_skipped = 0
    tb_aborted = 0
    tb_mismatched = 0
    for name in TIER_B_NAMES:
        res = tier_b_results[name]
        tb_executed += res["executed"]
        tb_skipped += res["skipped"]
        tb_aborted += res["aborted"]
        tb_mismatched += res["mismatched"]
        clean = (
            res["status"] == "ok"
            and res["declared"] == res["executed"]
            and res["skipped"] == 0
            and res["aborted"] == 0
            and res["mismatched"] == 0
        )
        if clean:
            complete_suites.append(name)
        elif res["status"] == "skipped":
            not_run.append(name)
        else:
            incomplete_suites.append(name)

    missing_obligations = list(TIER_B_REMAINING_OBLIGATIONS)
    remaining = not_run + incomplete_suites + missing_obligations
    tier_b_complete = (
        len(complete_suites) == declared_count
        and not not_run
        and not incomplete_suites
        and not missing_obligations
    )
    tier_b = "complete" if tier_b_complete else "incomplete"

    manifest_sha = hashlib.sha256(open(MANIFEST, "rb").read()).hexdigest()
    lib_hash_builder = hashlib.sha256()
    for filename in LIBRARY_HASH_FILES:
        with open(os.path.join(LIB, filename), "rb") as fh:
            lib_hash_builder.update(fh.read())
    library_sha = lib_hash_builder.hexdigest()

    record = (
        "lang-signatures: record tier_b=%s tier_a=not-run remaining=%s not_run=%s incomplete_suites=%s declared_suites=%d complete_suites=%d executed=%d skipped=%d aborted=%d mismatched=%d suites_run=%d manifest_sha256=%s library_sha256=%s negative_control=%s"
        % (
            tier_b,
            ",".join(remaining) if remaining else "none",
            ",".join(not_run) if not_run else "none",
            ",".join(incomplete_suites) if incomplete_suites else "none",
            declared_count,
            len(complete_suites),
            tb_executed,
            tb_skipped,
            tb_aborted,
            tb_mismatched,
            ran,
            manifest_sha,
            library_sha,
            negative_status,
        )
    )
    print(record)

    if not all_ok:
        print("lang-signatures: FAILED")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
