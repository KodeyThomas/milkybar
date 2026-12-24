"""The least stack for each form and command in a debug build, and what fills it."""
import os, resource, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, ".scratch-stack"); sys.argv = ["x"]
import explore
BINARY = os.path.abspath("target/debug/milkybar")
SCRIPT = os.path.abspath(".scratch-stack/frames.py")
LIMITS = {"plus": 254, "parens": 254, "neg": 254, "cast": 254, "call": 253, "generic call": 253, "select value": 253, "index": 253, "match first arm": 253, "algebra plus": 254,
          "array first": 126, "checked": 126, "match option": 126, "generic struct": 126, "struct": 126, "slice bound": 126, "width in cast": 254}
CASES = []
for kind, n in LIMITS.items():
    CASES.append(("return", kind, n, ["check"]))
for kind in ("plus", "call", "select value", "match first arm", "array first", "parens"):
    CASES += [("return", kind, LIMITS[kind], c) for c in (["test"], ["test", "--interpreter"], ["fmt", "--check"], ["audit"])]
    CASES += [("role", kind, LIMITS[kind], c) for c in (["check"], ["run"], ["build", "--out", "out"], ["scan", "--budget", "20"])]
CASES += [("body", form, n, c) for form, n in (("block", 254), ("if", 127), ("else if", 253)) for c in (["check"], ["test"], ["test", "--interpreter"])]
CASES += [("type", form, n, ["check"]) for form, n in (("width", 250), ("angles", 60), ("array", 120))]

def text(place, kind, n):
    if place == "body": return explore.body("function", kind, n)[0]
    if place == "type":
        ty = {"width": "UInt<" + "(" * n + "64" + ")" * n + ">", "angles": "Option<" * n + "u64" + ">" * n, "array": "[" * n + "u64" + "; 1]" * n}[kind]
        return f"fn f(x: {ty}) -> bool {{ return true; }}\n"
    return explore.source(place, kind, n)[0]

def limited(kib): return lambda: resource.setrlimit(resource.RLIMIT_STACK, (kib * 1024, kib * 1024))

def case(c):
    place, kind, n, command = c
    d = tempfile.mkdtemp(); open(d + "/main.mb", "w").write(text(place, kind, n))
    def ends(kib):
        shutil.rmtree(d + "/out", ignore_errors=True)
        p = subprocess.run([BINARY, *command, "main.mb"], cwd=d, capture_output=True, preexec_fn=limited(kib), timeout=120)
        return p.returncode >= 0
    if not ends(65536): return c, None, "overflows 64 MiB"
    low, high = 128, 65536
    while high - low > max(32, low // 50):
        mid = (low + high) // 2
        if ends(mid): high = mid
        else: low = mid
    gdb = ["gdb", "-batch", "-nx", "-x", SCRIPT, "--args", BINARY, *command, "main.mb"]
    shutil.rmtree(d + "/out", ignore_errors=True)
    env = dict(os.environ, KIB=str(int(low * 0.95)), LIMITED=os.path.abspath(".scratch-stack/limited.sh"))
    p = subprocess.run(gdb, cwd=d, capture_output=True, text=True, timeout=600, env=env)
    found = [l[7:] for l in p.stdout.splitlines() if l.startswith("FRAMES")]
    return c, high, "\n".join(found) or (p.stdout + p.stderr)[-600:]

with ThreadPoolExecutor(os.cpu_count()) as pool:
    done = list(pool.map(case, CASES))
done.sort(key=lambda r: -(r[1] or 10**9))
for (place, kind, n, command), least, _ in done: print(f"{least} KiB  {place} / {kind} x {n}: {' '.join(command)}")
for (place, kind, n, command), least, found in done: print(f"\n== {place} / {kind} x {n}: {' '.join(command)}: {least} KiB\n{found}")
