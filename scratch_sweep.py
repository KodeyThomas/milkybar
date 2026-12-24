"""Compares `scan` and `run --trace` of two binaries on every example, and looks for hidden values."""
import base64, concurrent.futures as cf, glob, hashlib, json, os, subprocess, sys
OLD, NEW = sys.argv[1:3]
ALLOW = "--dangerously-allow-secrets"
WARN = f"warning: {ALLOW} prints every secret of this run\n"
SEED = "0x" + "11" * 32
def call(binary, *args, tty=False):
    env = dict(os.environ, NO_COLOR="1", **({"MILKYBAR_TEST_FORCE_TTY": "1"} if tty else {}))
    r = subprocess.run([binary, *args], capture_output=True, text=True, env=env, timeout=600)
    return r.returncode, r.stdout, r.stderr
def forms(h):
    v = bytes.fromhex(h); out = {hashlib.sha256(v).hexdigest()}
    for o in (v, v[::-1]):
        out |= {o[:8].hex(), str(int.from_bytes(o, "big")), base64.b64encode(o).decode().rstrip("="), ",".join(map(str, o)), ", ".join(map(str, o))}
    return out
def inside(v): return v[v.index("(") + 1:-1]
def one(path):
    bad, n = [], dict(files=1, compared=0, hidden=0, draws=0, traced=0)
    def same(what, old, new):
        n["compared"] += 1
        new = (new[0], new[1], new[2].replace(WARN, "", 1))
        if old != new: bad.append(f"{path} {what}: old {old[0]} new {new[0]}\n{old[1][:300]}\n{new[1][:300]}\n{old[2][:300]}\n{new[2][:300]}")
    for engine in ("ast", "vm", "both"):
        scan = ["scan", path, "--seed", SEED, "--engine", engine]
        full = {}
        for extra in ([], ["--json"]):
            old, new = call(OLD, *scan, *extra), call(NEW, *scan, *extra, ALLOW)
            same(f"{engine} {extra}", old, new); full[bool(extra)] = old
        plain = {k: call(NEW, *scan, *(["--json"] if k else [])) for k in (False, True)}
        for k in plain:
            if plain[k][0] != full[k][0]: bad.append(f"{path} {engine}: another exit code")
        a, b = ([json.loads(l) for l in t[1].splitlines()] for t in (full[True], plain[True]))
        secrets, sent = set(), set()
        for x, y in zip(a, b, strict=True):
            if "attack_trace" not in x: continue
            x, y = x["attack_trace"], y["attack_trace"]
            if x["wires"] != y["wires"]: bad.append(f"{path} {engine}: the wires differ")
            for w in x["wires"]: sent |= {w["sent"], w["delivered"]}
            pairs = list(zip(x["draws"], y["draws"], strict=True)) + list(zip(x["claim"].get("values", []), y["claim"].get("values", []), strict=True))
            pairs += [(x["claim"], y["claim"])] if "value" in x["claim"] else []
            n["draws"] += len(pairs)
            for p, q in pairs:
                if p["value"] == q["value"]: continue
                if q["value"] != "<secret>": bad.append(f"{path} {engine}: {q}")
                secrets.add(p["value"])
        secrets -= sent
        n["hidden"] += len(secrets)
        shown = "\n".join(plain[k][1] + plain[k][2] for k in plain)
        shown += "".join(call(NEW, *scan, "--full-values", tty=True)[1:]).lower()
        shown = shown.replace(SEED, "").lower()
        for s in secrets:
            if "(" not in s or len(inside(s)) < 16 or any(c not in "0123456789abcdef" for c in inside(s)): continue
            for f in forms(inside(s)):
                if f.lower() in shown and f not in "".join(map(str, sent)): bad.append(f"{path} {engine}: holds {f}")
    run = ["run", path, "--seed", SEED, "--trace"]
    old = call(OLD, *run); same("run --trace", old, call(NEW, *run, ALLOW))
    new = call(NEW, *run)
    lines, shown = old[1].splitlines(), new[1].splitlines()
    if len(lines) != len(shown): bad.append(f"{path}: another trace")
    for p, q in zip(lines, shown):
        if p != q:
            n["traced"] += 1
            if q != p.split(" = ")[0] + " = <secret>": bad.append(f"{path}: {p} became {q}")
    if old[2] != new[2]: bad.append(f"{path}: stderr of the trace differs")
    return bad, n
files = sorted(glob.glob("examples/**/*.mb", recursive=True))
total, failures = {}, []
with cf.ThreadPoolExecutor(os.cpu_count()) as pool:
    for bad, n in pool.map(one, files):
        failures += bad
        for k, v in n.items(): total[k] = total.get(k, 0) + v
print("SWEEP", total, "failures", len(failures))
print("\n".join(failures[:40]))
sys.exit(bool(failures))
