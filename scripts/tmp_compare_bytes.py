"""Compares the builds of several milkybar binaries byte for byte."""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

repo, bins, ops, work = (Path(p).resolve() for p in sys.argv[1:5])
roots = work / "roots"
roots.mkdir(parents=True)
lib = repo / "lib/lang"
cases = []  # (name, file, entry or None, required)
RESEARCHER = ["--profile", "researcher", "--gas", "1000000000000"]


def module(name, text):
    (roots / f"{name}.mb").write_text(text)
    for entry in re.findall(r"^pub fn (e_\w+)\(", text, re.M):
        cases.append((f"{name}/{entry}", roots / f"{name}.mb", entry, True))


for sign, bits in [("UInt", 512), ("UInt", 768), ("UInt", 1024), ("UInt", 4096), ("UInt", 8192),
                   ("Int", 512), ("Int", 768), ("Int", 1024), ("Int", 4096)]:
    t = f"{sign}<{bits}>"
    body = [f"pub fn e_{n}(a: {t}, b: {t}) -> {t} {{ return a {op} b; }}" for n, op in
            [("add", "+"), ("sub", "-"), ("mul", "*"), ("div", "/"), ("rem", "%"),
             ("wrap_add", "+%"), ("wrap_sub", "-%"), ("wrap_mul", "*%")]]
    body.append(f"pub fn e_less(a: {t}, b: {t}) -> bool {{ return a < b; }}")
    if sign == "Int":
        body.append(f"pub fn e_neg(a: {t}) -> {t} {{ return -a; }}")
    else:
        body.append(f"pub fn e_shl(a: {t}, n: u64) -> {t} {{ return a << n; }}")
        body.append(f"pub fn e_shr(a: {t}, n: u64) -> {t} {{ return a >> n; }}")
        for f in ["add", "sub", "mul"]:
            body.append(f"pub fn e_checked_{f}(a: {t}, b: {t}) -> {t} "
                        f"{{ let r = checked_{f}(a, b); assert(r.ok); return r.v; }}")
    module(f"{sign.lower()}{bits}", "\n".join(body) + "\n")

declared = re.findall(r'declared: "(.*?)",\s*bytes: (\d+),\s*words: (\d+),',
                      (repo / "crates/milkybar-lower/tests/wide_fields.rs").read_text())
assert len(declared) >= 5, len(declared)
for i, (modulus, size, words) in enumerate(declared):
    v = f"UInt<{256 * int(words)}>"
    text = f"field F = {modulus};\n"
    text += "".join(f"pub fn e_{n}(a: {v}, b: {v}) -> {v} {{ return F::value(F::reduce(a) {op} F::reduce(b)); }}\n"
                    for n, op in [("add", "+"), ("sub", "-"), ("mul", "*"), ("div", "/")])
    text += f"""pub fn e_neg(a: {v}) -> {v} {{ return F::value(-F::reduce(a)); }}
pub fn e_inv(a: {v}) -> {v} {{ return F::value(inv(F::reduce(a))); }}
pub fn e_try_inv(a: {v}) -> {v} {{ let r = try_inv(F::reduce(a)); assert(r.ok); return F::value(r.v); }}
pub fn e_sqrt(a: {v}) -> {v} {{ let r = sqrt(F::reduce(a)); assert(r.ok); return F::value(r.v); }}
pub fn e_pow(a: {v}, e: u256) -> {v} {{ return F::value(pow(F::reduce(a), e)); }}
pub fn e_bytes(x: [u8; {size}]) -> [u8; {size}] {{ let r = F::from_be_bytes(x); assert(r.ok); return to_be_bytes(r.v); }}
"""
    module(f"field{i}", text)

prims = (lib / "prims.mb").read_text() + "\n"
for name, params in [("fadd", "mab"), ("fsub", "mab"), ("fneg", "ma"), ("fmul", "mab"), ("fsqr", "ma"),
                     ("finv", "ma"), ("fpow", "mab"), ("fsqrt", "mab")]:
    sig = ", ".join(f"{p}: u256" for p in params)
    prims += (f"pub fn e_{name}({sig}) -> u256 {{ let r = prim_{name}({', '.join(params)}); "
              "assert(r.ok); return r.v; }\n")
for curve, struct, coords in [("sw", "PrimSw", "xyz"), ("te", "PrimTe", "xyzt")]:
    n = len(coords)
    scalars = ["m", "a", "b", "k"] + [f"{v}{i}" for v in "uw" for i in range(n)]
    points = ", ".join(f"{name}: u256" for name in scalars)
    lets = "let d = PrimCurve { p: m, a: a, b: b }; "
    for var, arg in [("p", "u"), ("q", "w")]:
        fields = ", ".join(f"{f}: {arg}{i}" for i, f in enumerate(coords))
        lets += f"let {var} = {struct} {{ {fields} }}; "
    for name, args in [("add", "d, p, q"), ("dbl", "d, p"), ("neg", "d, p"), ("to_affine", "d, p"),
                       ("smul", "d, k, p"), ("smul_vt", "d, k, p"),
                       ("msm2", "d, [k, m], [p, q]"), ("msm_vt2", "d, [k, m], [p, q]")]:
        prims += (f"pub fn e_{curve}_{name}({points}) -> u256 {{ {lets}let r = prim_{curve}_{name}({args}); "
                  "assert(r.ok); return r.p.x ^ r.p.y ^ r.p.z; }\n")
    for name, args in [("eq", "d, p, q"), ("on_curve", "d, p")]:
        prims += f"pub fn e_{curve}_{name}({points}) -> bool {{ {lets}return prim_{curve}_{name}({args}); }}\n"
module("prims", prims)
for name, file, sig, args, ret in [
        ("sha256_block", "sha256", "h: u32, w: u32", "[h; 8], [w; 16]", "u32"),
        ("sha512_block", "sha512", "h: u64, w: u64", "[h; 8], [w; 16]", "u64"),
        ("keccak_f1600", "keccak", "a: u64", "[a; 25]", "u64")]:
    module(file, (lib / f"{file}.mb").read_text()
           + f"\npub fn e_{name}({sig}) -> {ret} {{ let r = prim_{name}({args}); return r[0] ^ r[7]; }}\n")
module("library", '''import "std/ed25519.mb" as ed;
import "std/secp256k1.mb" as secp;
import "std/sha256.mb" as sha256;
import "std/keccak.mb" as keccak;
pub fn e_ed25519(k: u256) -> u256 { return ed::emul(k, ed::B).x; }
pub fn e_secp256k1(k: u256) -> u256 { return secp::pmul(k, secp::G).x; }
pub fn e_sha256(m: [u8; 32]) -> [u8; 32] { return sha256::sha256_final(sha256::sha256_update_arr32(sha256::sha256_init(), m)); }
pub fn e_keccak() -> [u8; 32] { return keccak::keccak_256(b""); }
''')
for file in sorted((repo / "examples").rglob("*.mb")):
    if re.search(r"^protocol ", file.read_text(), re.M):
        cases.append((str(file.relative_to(repo).with_suffix("")), file, None, False))


def build(variant):
    """The files of every case, or how it failed."""
    out, found = work / variant, {}
    out.mkdir()
    for name, file, entry, required in cases:
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        args = [bins / variant, "build", file, "--out", name]
        args += (["--entry", entry] if entry else []) + (RESEARCHER if required else [])
        ran = subprocess.run(args, cwd=out, capture_output=True, text=True)
        assert ran.returncode in (0, 1, 2), (variant, name, ran)
        tree = sorted(p for p in (out / name).rglob("*") if p.is_file()) if (out / name).is_dir() else []
        found[name] = (ran.returncode, ran.stdout, ran.stderr,
                       {str(p.relative_to(out / name)): p.read_bytes() for p in tree})
        if required and ran.returncode:
            errors = re.findall(r"^error.*", ran.stdout + ran.stderr, re.M)
            print("BUILD FAILED", variant, name, *errors, sep="\n  ")
    return found


order = ["old", "old_low", "new", "control_uint", "control_word"]
failed = False
old = build("old")
broken = [n for n, _, _, required in cases if required and old[n][0]]
if broken:
    sys.exit(f"{len(broken)} required builds failed")
results = {"old": old, **{variant: build(variant) for variant in order[1:]}}

artifacts = {}
for variant in ["old", "new"]:
    paths = [str(p.relative_to(work / variant)) for p in sorted((work / variant).rglob("*.mbvm"))]
    shown = subprocess.run([ops, *paths], cwd=work / variant, capture_output=True, text=True, check=True)
    artifacts[variant] = shown.stdout
if artifacts["old"] != artifacts["new"]:
    failed = True
    print("ARTIFACT HASHES DIFFER")
rows = [line.split("\t") for line in artifacts["new"].splitlines()]
for path, digest, _, _, _ in rows:
    assert hashlib.sha256((work / "new" / path).read_bytes()).hexdigest() == digest
(work / "artifacts.tsv").write_text(artifacts["new"])

pairs = set()
for name in old:
    if name.startswith("prims/") or name in ("sha256/e_sha256_block", "sha512/e_sha512_block", "keccak/e_keccak_f1600"):
        xops = {x.split("x")[0] for p, _, _, _, xs in rows if p.startswith(name + "/") for x in xs.split(",") if x}
        if not xops:
            failed = True
            print("NO PRECOMPILE in", name)
        pairs |= xops
print("precompile entries:", sum(n.startswith("prims/") for n in old) + 3, "distinct op/mode pairs:", len(pairs), sorted(pairs))
print("artifacts:", len(rows), "with an XOP:", sum(bool(r[4]) for r in rows), "with MULHI:", sum(r[3] != "0" for r in rows))
print("cases:", len(cases), "built:", sum(r[0] == 0 for r in old.values()),
      "refused by the old binary:", sum(r[0] != 0 for r in old.values()))
print("files compared:", sum(len(r[3]) for r in old.values()))
kinds = {}
for r in old.values():
    for path in r[3]:
        kind = path.rsplit("/", 1)[-1]
        kind = kind if kind in ("build.json", "current") else ".".join(kind.split(".")[-2:]) if kind.endswith(".json") else kind.rsplit(".", 1)[-1]
        kinds[kind] = kinds.get(kind, 0) + 1
print("kinds:", kinds)
for variant in order[1:]:
    different = [n for n in old if old[n] != results[variant][n]]
    code = [n for n in different if {p: b for p, b in old[n][3].items() if p.endswith(".mbvm")}
            != {p: b for p, b in results[variant][n][3].items() if p.endswith(".mbvm")}]
    print(f"{variant}: {len(different)} cases differ from old, {len(code)} in bytecode", different[:80])
    if variant in ("old_low", "new", "control_word") and different:
        failed = True
    if variant == "control_uint" and not any("/e_div" in n for n in code):
        failed = True
        print("THE CONTROL CHANGED NOTHING")
print("--- representative artifacts (path, artifact hash, bytes, MULHI, XOP op/mode x count)")
for row in rows:
    if re.match(r"(uint512|int768|uint4096|field\d|prims|sha256|sha512|keccak|library|examples/unified)/", row[0]):
        print("\t".join(row))
print("RESULT", "FAILED" if failed else "identical")
sys.exit(failed)
