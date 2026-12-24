"""The smallest stack, in KiB, with which `check` accepts the deepest program of each form."""
import os, resource, subprocess, sys, tempfile
sys.path.insert(0, ".scratch-stack"); sys.argv = ["x"]
import explore
from concurrent.futures import ThreadPoolExecutor
BINARIES = {n: f"/tmp/{n}" for n in ("old-release", "new-release", "old-debug", "new-debug")}
CASES = [(p, k) for p in ("return", "if", "generic function", "role", "step if", "handler if", "goal", "property filter") for k in
         ("parens", "plus", "plus right", "neg", "not", "call", "generic call", "select value", "index", "array first", "struct", "generic struct", "match first arm",
          "match subject", "match option", "declassify", "casts and widths", "algebra plus", "algebra right", "point plus", "point scale", "point call", "slice bound", "hash")]
def passes(binary, path, kib):
    limit = lambda: resource.setrlimit(resource.RLIMIT_STACK, (kib * 1024, kib * 1024))
    try: return subprocess.run([binary, "check", path], capture_output=True, preexec_fn=limit, timeout=15).returncode
    except subprocess.TimeoutExpired: return "timeout"
def least(binary, path):
    low, high = 64, 65536
    first = passes(binary, path, high)
    if first != 0: return "timeout" if first == "timeout" else None
    while high - low > max(32, low // 40):
        mid = (low + high) // 2
        if passes(binary, path, mid) == 0: high = mid
        else: low = mid
    return high
def case(c):
    place, kind = c
    explore.RELEASE = BINARIES["new-release"]
    explore.check.__defaults__ = (BINARIES["new-release"], 30)
    make = lambda n: explore.source(place, kind, n)
    if explore.check(make(2)[0])[0] != 0: return None
    top = explore.deepest(make)
    path = tempfile.mktemp(suffix=".mb"); open(path, "w").write(make(top)[0])
    return f"{place} / {kind}", top, {n: least(b, path) for n, b in BINARIES.items()}
for p in ("release", "debug"):
    if open(BINARIES["old-" + p], "rb").read() == open(BINARIES["new-" + p], "rb").read(): sys.exit("the two binaries are the same")
with ThreadPoolExecutor(os.cpu_count()) as pool: rows = [r for r in pool.map(case, CASES) if r]
rows.sort(key=lambda r: -(r[2].get("new-debug") or 0))
print(f"{'form':42} {'n':>4} " + " ".join(f"{n:>12}" for n in BINARIES))
for name, top, need in rows: print(f"{name:42} {top:4} " + " ".join(f"{str(need.get(n)):>12}" for n in BINARIES))
