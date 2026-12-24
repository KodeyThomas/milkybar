import os, re, shutil, statistics, subprocess, tempfile
from concurrent.futures import ThreadPoolExecutor
OLD, COPY, NEW = "/tmp/old", "/tmp/copy", "/tmp/new"
LIMITS = ["--interpreter", "--fuel", "2000000000", "--mem", "268435456"]
LIBS = [f"lib/lang/{n}.mb" for n in ("sha256", "ed25519", "secp256k1", "prims", "mb_ristretto255")]
def run(b, args): return subprocess.run([b, *args], capture_output=True)
def cpu(b, args):
    p = subprocess.Popen([b, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _, _, u = os.wait4(p.pid, 0); return u.ru_utime + u.ru_stime
def count(b, args):
    p = subprocess.run(["valgrind", "--tool=cachegrind", "--cache-sim=no", "--cachegrind-out-file=/dev/null", b, *args], capture_output=True, text=True)
    return int(re.search(r"I\s+refs:\s+([\d,]+)", p.stderr)[1].replace(",", ""))
def files(d): return {os.path.relpath(os.path.join(b, n), d): open(os.path.join(b, n), "rb").read() for b, _, ns in os.walk(d) for n in ns}
def same(path):
    bad = []
    for args in (["check", "--json", path], ["audit", path]):
        a, b = run(OLD, args), run(NEW, args)
        if (a.returncode, a.stdout, a.stderr) != (b.returncode, b.stdout, b.stderr): bad.append(args[0])
    built = []
    for b in (OLD, NEW):
        d = tempfile.mkdtemp(); out = d + "/out"; r = run(b, ["build", "--out", out, path])
        built.append((r.returncode, r.stdout.replace(d.encode(), b"D"), r.stderr.replace(d.encode(), b"D"), files(d))); shutil.rmtree(d)
    if built[0] != built[1]: bad.append("build")
    return path, bad, built[0][0] == 0
tracked = subprocess.check_output(["git", "ls-files", "*.mb"], text=True).split()
with ThreadPoolExecutor(4) as pool: found = list(pool.map(same, tracked))
print("RESULT", len(found), "programs,", sum(f[2] for f in found), "built, differ:", [f for f in found if f[1]])
for path in LIBS:
    args = ["test", path, *LIMITS]; a, b = run(OLD, args), run(NEW, args)
    clean = lambda r: (r.returncode, re.sub(rb"\d+(\.\d+)? ?m?s\b", b"T", r.stdout), r.stderr)
    n = 5 if cpu(OLD, args) > 3 else 15; t = {k: [] for k in (OLD, COPY, NEW)}
    for r in range(n):
        for k in (OLD, COPY, NEW)[r % 3:] + (OLD, COPY, NEW)[:r % 3]: t[k].append(cpu(k, args))
    m = {k: statistics.median(v) for k, v in t.items()}
    pct = lambda x, y: f"{100 * (y - x) / x:+.2f}%"
    line = f"RESULT {path} same output {clean(a) == clean(b)}, exit {a.returncode}; CPU {m[OLD]:.3f} s, copy {pct(m[OLD], m[COPY])}, new {pct(m[OLD], m[NEW])}"
    if m[OLD] < 1.0: i, j = count(OLD, args), count(NEW, args); line += f"; instructions {i}, new {pct(i, j)}"
    print(line, flush=True)
