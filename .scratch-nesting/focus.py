"""Times `check` for each length of a form, in modules that do and do not load a `Counter` or a group line."""
import subprocess, sys, tempfile, os, time
BIN = "target/release/milkybar"
DIR = tempfile.mkdtemp()

def rep(o, c, core="x"): return lambda n: o * n + core + c * n
FORMS = {
    "sum": rep("", " + x"), "sum of ones": rep("", " + 1"), "difference": rep("", " - 0"), "product": rep("", " * x"),
    "call of a sum": rep("pick(", " + x)"), "call": rep("pick(", ")"), "plain call of a sum": rep("id(", " + x)"),
    "select of a sum": rep("select(t, ", " + x, x)"), "select": rep("select(t, ", ", x)"),
    "array of a sum": rep("[", " + x][0]"), "generic struct of a sum": rep("(Box { v: ", " + x }).v"),
    "match arm with a sum": rep("match c { C::P => ", " + x, C::Q => x }"),
    "match on an option of a sum": rep("match Option::Some(", " + x) { Option::Some(v) => v, Option::None => x }"),
    "saturating sum": rep("saturating_add(", " + x, x)"), "checked sum": rep("checked_add(", " + x, x).v"),
    "declassified sum": rep('declassify(', ' + x, "r")'), "complement": rep("~pick(", ")"), "cast of a sum": rep("(", " + x) as u64"),
}
PRE = """enum C { P, Q }
struct Box<T> { v: T }
fn id(x: u64) -> u64 { return x; }
fn pick<T>(x: T) -> T { return x; }
"""
def function(lines, extra=""):
    return lambda v: PRE + f"fn f(x: u64, t: bool, c: C) -> bool {{ return {v} == x; }}\n" + f"protocol P {{ {lines} role A {{ let z = 1u64; {extra} }} }}\n"
def role(lines, extra=""):
    return lambda v: PRE + f"protocol P {{ {lines} role A {{ {extra} let x = 1u64; let t = true; let c = C::P; let y = {v} == x; }} }}\n"
def typed(lines, extra=""):
    return lambda v: PRE + f"protocol P {{ {lines} role A {{ {extra} let x = 1u64; let t = true; let c = C::P; let y: u64 = {v}; }} }}\n"
G, N, H = "group G = Ristretto255;", "state public n: Counter = 0;", "hash H = sha256;"
PLACES = {
    "plain role": role(""), "role, group": role(G), "role, counter": role("", N), "role, group and counter": role(G, N),
    "typed role, group": typed(G), "typed role, counter": typed("", N),
    "function, plain": function(""), "function, group": function(G), "function, counter": function("", N),
}
def check(text, limit=12):
    path = os.path.join(DIR, "m.mb"); open(path, "w").write(text)
    t = time.time()
    try: p = subprocess.run([BIN, "check", path], capture_output=True, timeout=limit)
    except subprocess.TimeoutExpired: return None, limit
    return p, time.time() - t
found = []
for place, wrap in PLACES.items():
    for form, value in FORMS.items():
        times, note = [], ""
        for n in list(range(1, 41)) + [60, 100, 150, 200, 250]:
            p, s = check(wrap(value(n)))
            if p is not None and p.returncode != 0:
                first = (p.stderr.decode() + p.stdout.decode()).strip().splitlines()[:1]
                note = f"stops at n={n}: {first}"; break
            times.append((n, round(s, 2)))
            if p is None or s > 5: note = "SLOW"; break
        shown = [t for t in times if t[1] > 0.04][-9:] if note == "SLOW" else [max(times, key=lambda t: t[1])] if times else []
        print(f"{'SLOW' if note == 'SLOW' else 'fine'} | {place} | {form} | {shown} {'' if note == 'SLOW' else note}", flush=True)
        if note == "SLOW": found.append((next(n for n, s in times if s > 1), place, form, wrap(value(next(n for n, s in times if s > 1)))))
print("\nSmallest programs that take more than one second:")
for n, place, form, text in sorted(found, key=lambda f: len(f[3]))[:12]: print(f"--- n={n} {place}, {form}, {len(text)} bytes\n{text}")
