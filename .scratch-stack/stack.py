"""The least stack for each form and command in a debug build, and what fills it."""
import os, resource, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, ".scratch-stack"); sys.argv = ["x"]
import explore
BINARY = os.path.abspath("target/debug/milkybar")
SCRIPT = os.path.abspath(".scratch-stack/frames.py")
LIMITS = {"plus": 254, "parens": 254, "neg": 254, "cast": 254, "call": 253, "generic call": 253, "select value": 253, "index": 253, "match first arm": 253, "algebra plus": 254,
          "array first": 126, "checked": 126, "match option": 126, "generic struct": 126, "struct": 126, "slice bound": 126, "width in cast": 254}
NESTS = [(1, "", "Checked<", "u8", ">", ""), (1, "", "T<", "u8", ">", ""), (1, "", "secret ", "u8", "", ""), (1, "", "[", "u8", "; 1]", ""), (1, "[u8; ", "(", "1", ")", "]"),
 (1, "[u8; ", "- ", "1", "", "]"), (1, "[u8; ", "", "1", " + 1", "]"), (1, "[u8; ", "", "1", " as u8", "]"), (1, "[u8; ", "", "x", "[0]", "]"), (1, "[u8; ", "f(", "1", ")", " + 1]"),
 (1, "[u8; ", "len(", "1", ")", " + 1]"), (1, "[u8; ", "[", "1", "]", " + 1]"), (1, "[u8; ", "[", "1", "; 1]", " + 1]"), (1, "[u8; ", "[1; ", "2 + 1", "]", " + 1]"),
 (1, "[u8; 1 as ", "Checked<", "u8", ">", "]"), (1, "[u8; 1 as ", "secret ", "u8", "", "]"), (1, "[u8; 1 as ", "T<", "u8", ">", "]"), (2, "", "[u8; f::<", "T", ">(1)]", ""), (2, "[u8; ", "1 as [u8; ", "1 + 1", "]", "]")]
CASES = [("type", k, 256 // NESTS[k][0] - 6, ["fmt", "--check"]) for k in range(len(NESTS))] + [("return", kind, n, ["fmt", "--check"]) for kind, n in LIMITS.items()] + [(place, kind, n, ["check"]) for place in ("return", "role") for kind, n in LIMITS.items() if kind in ("parens", "plus", "call", "select value", "match first arm", "array first", "struct", "generic struct", "match option", "algebra plus")]

def text(place, kind, n):
    if place == "type":
        _, before, open_, core, close, after = NESTS[kind]
        return f"fn f(x: {before}{open_ * n}{core}{close * n}{after}) -> bool {{ return true; }}\n"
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
for (place, kind, n, command), least, _ in [((p, NESTS[k][2] + ' .. ' + NESTS[k][4] if p == 'type' else k, n, c), l, f) for (p, k, n, c), l, f in done]: print(f"{least} KiB  {place} / {kind} x {n}: {' '.join(command)}")
for (place, kind, n, command), least, found in done: print(f"\n== {place} / {kind} x {n}: {' '.join(command)}: {least} KiB\n{found}")
