"""Finds how deep each construct nests, what the later commands do there, and what takes too long."""
import collections, itertools, json, os, re, shutil, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

RELEASE, DEBUG = "target/release/milkybar", "target/debug/milkybar"
LOCAL = threading.local()

PRE = """enum C { P, Q }
enum E { A(u64), B }
struct S { v: u64 }
struct Box<T> { v: T }
field F = 97u256;
trait Step { fn step(x: u64) -> u64; }
impl Step for S { fn step(x: u64) -> u64 { return x; } }
fn id(x: u64) -> u64 { return x; }
fn pick<T>(x: T) -> T { return x; }
fn same<const N: usize>(x: u64) -> u64 { return x; }
fn boxed(x: u64) -> S { return S { v: x }; }
fn ok<T>(x: T) -> bool { return true; }
"""
ALGEBRA = "import \"std/algebra.mb\" as algebra;\nimport \"std/residue.mb\" as residue;\ntype R = residue::Residue<12>;\n"
NAMES = {
    "x": ("u64", "1u64"), "t": ("bool", "true"), "i": ("i64", "1i64"), "a": ("[u64; 2]", "[1u64, 1u64]"),
    "b": ("bytes", 'b"a"'), "c": ("C", "C::P"), "m": ("E", "E::A(1u64)"), "e": ("F", "1"),
    "k": ("Bytes<1>", 'b"a"'), "z": ("UInt<512>", "1"),
}

def rep(open_, core, close):
    return lambda n: open_ * n + core + close * n

def fixed(before, f, after):
    return lambda n: before + f(n) + after

U = lambda n: "u64"
KINDS = {}
def kind(name, f, ty=U): KINDS[name] = (f, ty)

# Forms from u64 to u64, which can also alternate.
WRAPS = {
    "parens": ("(", ")"), "plus": ("", " + 0u64"), "plus right": ("0u64 + (", ")"), "times": ("", " * 1u64"),
    "bitnot": ("~", ""), "cast": ("", " as u64"), "cast width": ("", " as UInt<64>"),
    "call": ("id(", ")"), "generic call": ("pick(", ")"), "generic call typed": ("pick::<u64>(", ")"),
    "generic call const": ("same::<1>(", ")"), "trait call": ("S::step(", ")"),
    "select value": ("select(t, ", ", x)"), "select other": ("select(t, x, ", ")"), "select condition": ("select(", " == x, x, x)"),
    "saturating": ("saturating_add(", ", 0)"), "checked": ("checked_add(", ", 0).v"),
    "declassify": ("declassify(", ', "r")'),
    "index": ("a[", "]"), "array first": ("[", "][0]"), "array second": ("[x, ", "][1]"), "repeat": ("[", "; 1][0]"),
    "struct": ("S { v: ", " }.v"), "struct in parens": ("(S { v: ", " }).v"), "generic struct": ("(Box { v: ", " }).v"),
    "field of call": ("boxed(", ").v"),
    "match first arm": ("match c { C::P => ", ", C::Q => x }"), "match last arm": ("match c { C::Q => x, C::P => ", " }"),
    "match payload arm": ("match m { E::A(v) => ", ", E::B => x }"),
    "match variant": ("match E::A(", ") { E::A(v) => v, E::B => x }"),
    "match option": ("match Option::Some(", ") { Option::Some(v) => v, Option::None => x }"),
    "slice bound": ('len(b[0..', "])"),
}
for name, (o, c) in WRAPS.items(): kind(name, rep(o, "x", c))
for op in ["-", "*", "/", "%", "&", "|", "^", "<<", ">>", "+%", "-%", "*%"]:
    kind("left " + op, rep("", "x", f" {op} {'2' if op == '%' else '1' if op in '*/*%&' else '0'}"))
B = lambda n: "bool"
kind("not", rep("!", "t", ""), B); kind("and", rep("", "t", " && t"), B); kind("or", rep("", "t", " || t"), B)
kind("and right", rep("t && (", "t", ")"), B); kind("equal", rep("(", "t", " == t)"), B)
kind("neg", rep("-", "i", ""), lambda n: "i64")
kind("select bool", rep("select(", "t", ", t, t)"), B)
FT = lambda n: "F"
kind("field inv", rep("inv(", "e", ")"), FT); kind("field reduce", rep("F::reduce(to_u256(", "e", "))"), FT)
kind("field pow", rep("pow(", "e", ", 1)"), FT); kind("field plus", rep("", "e", " + 1"), FT)
BY = lambda n: "bytes"
kind("slice", rep("", "b", "[0..1]"), BY); kind("bytes plus", rep("", "b", ' + b""'), BY); kind("bytes plus right", rep("b + (", "b", ")"), BY)
kind("join", rep("", "k", ' ++ b"a"'), lambda n: f"Bytes<{n + 1}>")
kind("join right", rep('k ++ (', "k", ")"), lambda n: f"Bytes<{n + 1}>")
kind("match subject", rep("match ", "m", " { E::A(v) => E::A(v), E::B => E::B }"), lambda n: "E")
W = lambda n: "UInt<512>"
kind("wide plus", rep("", "z", " + 0"), W); kind("wide parens", rep("(", "z", ")"), W); kind("wide times right", rep("1 * (", "z", ")"), W)
kind("width in cast", lambda n: "x as UInt<" + "(" * n + "64" + ")" * n + ">")
kind("width sum in cast", lambda n: "x as UInt<64" + " + 0" * n + ">")
kind("const argument", lambda n: "same::<" + "(" * n + "1" + ")" * n + ">(x)")
kind("const argument sum", lambda n: "same::<1" + " + 0" * n + ">(x)")
kind("repeat count", lambda n: "[x; " + "(" * n + "1" + ")" * n + "][0]")
kind("casts and widths", lambda n: "(" * n + "x as UInt<" + "(" * n + "64" + ")" * n + ">" + ")" * n)
kind("array", rep("[", "x", "]"), lambda n: "[" * n + "u64" + "; 1]" * n)
kind("array repeat", rep("[", "x", "; 1]"), lambda n: "[" * n + "u64" + "; 1]" * n)
kind("array indexes", lambda n: "[" * n + "x" + "]" * n + "[0]" * n)
kind("generic structs", rep("Box { v: ", "x", " }"), lambda n: "Box<" * n + "u64" + ">" * n)
kind("generic struct fields", lambda n: "(" + "Box { v: " * n + "x" + " }" * n + ")" + ".v" * n)
kind("options", rep("Option::Some(", "x", ")"), lambda n: "Option<" * n + "u64" + ">" * n)
kind("type argument", lambda n: "ok::<" + "Option<" * n + "u64" + ">" * n + ">(" + "Option::Some(" * n + "x" + ")" * n + ")", B)
kind("hash", rep('hash("t", ', "k", ")"), lambda n: "Bytes<32>" if n else "Bytes<1>")
ALG = lambda n: "R"
NAMES["r"] = ("R", "residue::Residue::reduce(1u256)")
kind("algebra plus", rep("", "r", " + r"), ALG); kind("algebra right", rep("r * (", "r", ")"), ALG); kind("algebra neg", rep("-", "r", ""), ALG)
kind("algebra call", rep("pick(", "r", " + r)"), ALG)
kind("point plus", rep("(", "G", " + G)"), lambda n: "Point"); kind("point scale", rep("s * (", "G", ")"), lambda n: "Point")
kind("point call", rep("pick(", "G", " + G)"), lambda n: "Point")
NAMES["s"] = ("Scalar", "2")

STATEMENTS = {
    "block": ("{ ", " }"), "if": ("if t { ", " }"), "else": ("if t {} else { ", " }"), "for": ("for j in 0..1 { ", " }"),
}

def used(value):
    text = re.sub(r'b?"[^"]*"', "", value)
    return [n for n in NAMES if re.search(rf"(?<![\w.:]){n}(?![\w:(])", text)]

def header(ty, value): return value if ty == "bool" else f"ok::<{ty}>({value})"

def decls(names, word="let"): return " ".join(f"{word} {n}: {NAMES[n][0]} = {NAMES[n][1]};" for n in names)

def function(names, ret, clauses, body, generic=""):
    params = ", ".join(f"{n}: {NAMES[n][0]}" for n in names)
    return f"fn f{generic}({params}) -> {ret} {clauses}{{ {body} }}\n"

def tested(names, call="f"):
    args = ", ".join(NAMES[n][1] for n in names)
    return f'test "run" {{ let r = {call}({args}); assert true; }}\n'

def consts(names): return "".join(f"const {n}: {NAMES[n][0]} = {NAMES[n][1]};\n" for n in names)

LINES = "hash H = sha256; group G = Ristretto255; "
OTHER = "role Z { on receive(q: bool) from A { assert q; } } "

def in_function(ret, clauses, body, generic="", call="f"):
    def place(ty, v):
        h = header(ty, v)
        fill = lambda s: s.replace("VALUE", v).replace("HOLDS", h).replace("TYPE", ty)
        names = used(fill(clauses + body))
        return function(names, fill(ret), fill(clauses), fill(body), generic) + tested(names, call), "fn"
    return place

def with_consts(item, what="fn"):
    def place(ty, v):
        s = item.replace("VALUE", v).replace("HOLDS", header(ty, v)).replace("TYPE", ty)
        return consts(used(s)) + s, what
    return place

def in_role(item, what="proto", lines=LINES):
    def place(ty, v):
        s = item.replace("VALUE", v).replace("HOLDS", header(ty, v)).replace("TYPE", ty)
        return "protocol P { " + lines + s.replace("DECLS", decls(used(s))) + " }\n", what
    return place

PLACES = {
    "return": in_function("TYPE", "", "return VALUE;"),
    "let": in_function("u64", "", "let y: TYPE = VALUE; return 1;"),
    "let without type": in_function("u64", "", "let y = VALUE; return 1;"),
    "generic function": in_function("TYPE", "", "return VALUE;", "<const L: usize>", "f::<1>"),
    "if": in_function("u64", "", "if HOLDS { return 1; } return 2;"),
    "assign": in_function("u64", "", "let mut y: TYPE = VALUE; y = VALUE; return 1;"),
    "place": in_function("u64", "", "let mut y = [1u64, 1u64]; y[VALUE] = 1; return y[1];"),
    "requires": in_function("u64", "requires HOLDS ", "return 1;"),
    "ensures": in_function("u64", "ensures HOLDS ", "return 1;"),
    "const": with_consts("const K: TYPE = VALUE;\ntest \"k\" { let y = K; assert true; }\n"),
    "test": with_consts("test \"t\" { assert HOLDS; }\n"),
    "property": with_consts("property p(q: bool) { assert HOLDS; }\n"),
    "property filter": with_consts("property p(q: bool) where HOLDS { assert true; }\n"),
    "role": in_role("role A { DECLS let y = VALUE; }"),
    "step": in_role("role A { DECLS } step w { A { let y = VALUE; } }"),
    "step if": in_role("role A { DECLS let u = 1u64; } step w { A { if HOLDS { let y = u; } } }"),
    "verify": in_role("role A { DECLS } verify A { assert HOLDS; }"),
    "helper": lambda ty, v: ("protocol P { role A { " + decls(used(v)) + " " + function(used(v), ty, "", f"return {v};") + f" let y = f({', '.join(used(v))}); }} }}\n", "proto"),
    "goal": with_consts("protocol P { role A { let u = true; } goal never { HOLDS }; }\n", "proto"),
    "handler": in_role("role A { DECLS on timeout { let y = VALUE; send true to Z; } } " + OTHER, "event"),
    "handler if": in_role("role A { DECLS on timeout { if HOLDS { send true to Z; } } } " + OTHER, "event"),
    "send": lambda ty, v: ("protocol P { " + LINES + "role A { " + decls(used(v)) + f" on timeout {{ send {v} to Z; }} }} role Z {{ on receive(q: {ty}) from A {{ assert true; }} }} }}\n", "event"),
    "template": lambda ty, v: ("role W(peer o) { " + decls(used(v)) + f" on timeout {{ let y = {v}; send true to o; }} }}\nprotocol P {{ role A = W(o = Z); {OTHER} }}\n", "event"),
}
COUNTED = "protocol P { role A { state public cc: Counter = 0; } }\n"
def beside_counter(place):
    def counted(ty, v):
        text, what = place(ty, v)
        return COUNTED + text, what
    return counted
PLACES["return, counter"] = beside_counter(PLACES["return"])
PLACES["if, counter"] = beside_counter(PLACES["if"])
PLACES["role, counter"] = in_role("role A { state public cc: Counter = 0; DECLS let y = VALUE; }", lines="")
PLACES["role, group and counter"] = in_role("role A { state public cc: Counter = 0; DECLS let y = VALUE; }")
BODIES = {
    "function": lambda b: ('fn f(t: bool) -> u64 { BODY return 1; }\ntest "run" { let r = f(true); assert true; }\n'.replace("BODY", b), "fn"),
    "test": lambda b: (f'test "t" {{ let t = true; {b} }}\n', "fn"),
    "property": lambda b: (f"property p(t: bool) {{ {b} }}\n", "fn"),
    "step": lambda b: (f"protocol P {{ role A {{ let t = true; }} step w {{ A {{ {b} }} }} }}\n", "proto"),
    "helper": lambda b: (f"protocol P {{ role A {{ fn f(t: bool) -> u64 {{ {b} return 1; }} let y = f(true); }} }}\n", "proto"),
    "handler": lambda b: (f"protocol P {{ role A {{ on timeout {{ let t = true; {b} send true to Z; }} }} {OTHER} }}\n", "event"),
    "template": lambda b: (f"role W(peer o) {{ on timeout {{ let t = true; {b} send true to o; }} }}\nprotocol P {{ role A = W(o = Z); {OTHER} }}\n", "event"),
}

def source(place, kind_, n):
    f, ty = KINDS[kind_]
    text, what = PLACES[place](ty(n), f(n))
    return (ALGEBRA if kind_.startswith("algebra") else "") + PRE + text, what

def body(place, form, n):
    if form == "else if":
        nest = "if !t {} else " * n + "{ assert t; }"
    else:
        o, c = STATEMENTS[form]
        nest = o * n + "assert t;" + c * n
    return BODIES[place](nest)

def run(args, text=None, limit=20, stdin=None):
    d = getattr(LOCAL, "dir", None)
    if d is None: d = LOCAL.dir = tempfile.mkdtemp()
    path = os.path.join(d, "main.mb")
    if text is not None: open(path, "w").write(text)
    shutil.rmtree(d + "/out", ignore_errors=True)
    if os.path.exists(d + "/trace.json"): os.remove(d + "/trace.json")
    args = [a.replace("MAIN", path).replace("DIR", d) for a in args]
    started = time.time()
    try:
        p = subprocess.run(args, input=stdin, capture_output=True, timeout=limit)
        return p.returncode, time.time() - started, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return "timeout", time.time() - started, "", ""

def crashed(r): return isinstance(r[0], int) and (r[0] < 0 or r[0] == 101 or r[0] >= 128 or "panicked" in r[3] or "overflowed" in r[3])

def codes(r): return re.findall(r"^(?:error|unsupported|limited)\[([A-Z]\d+)\]: (.*)$", r[3] + r[2], re.M)

def check(text, binary=RELEASE, limit=6): return run([binary, "check", "MAIN"], text, limit)

def later(what):
    common = [["check", "--all", "MAIN"], ["audit", "MAIN"], ["inspect", "--ir", "MAIN"], ["fmt", "--check", "MAIN"]]
    if what == "fn": return common + [["test", "MAIN"], ["test", "--interpreter", "MAIN"]]
    out = common + [["run", "MAIN"], ["scan", "--budget", "50", "MAIN"], ["build", "--out", "DIR/out", "MAIN"], ["fuzz", "--role", "A", "--iterations", "5", "MAIN"], ["debug", "--out", "DIR/trace.json", "MAIN"]]
    return out

def deepest(make):
    low, high = 0, 1
    while high < 700:
        r = check(make(high)[0])
        if r[0] != 0: break
        low, high = high, high * 2
    while high - low > 1:
        mid = (low + high) // 2
        if check(make(mid)[0])[0] == 0: low = mid
        else: high = mid
    return low

def study(name, make):
    lines = []
    for n in (1, 2):
        r = check(make(n)[0])
        if r[0] != 0:
            why = codes(r)[:1] or [(str(r[0]), (r[3] + r[2]).strip().splitlines()[-1:] )]
            return f"SKIP {name} | n={n} {why[0]}"
    top = deepest(make)
    over = check(make(top + 1)[0])
    found = codes(over)
    lines.append(f"LIMIT {name} | accepted {top} | then {[c for c, _ in found]} {found[0][1][:70] if found else over[0]} | {over[1]:.2f}s")
    if over[0] == "timeout":
        growth = []
        for n in range(1, top + 1):
            s = check(make(n)[0])[1]
            if s > 0.1: growth.append((n, round(s, 2)))
            if s > 3: break
        lines.append(f"SLOW {name} | {growth[:12]}")
    text, what = make(top)
    slow = check(text)[1]
    if slow > 2: lines.append(f"SLOW {name} | check of {top} takes {slow:.1f}s")
    half = min(check(make(top // 2)[0])[1] for _ in range(2))
    lines.append(f"TIME {name} | {top // 2}: {half:.3f}s, {top}: {min(slow, check(text)[1]):.3f}s")
    for binary, limit in ((RELEASE, 10), (DEBUG, 40)):
        if slow > 2 and binary == DEBUG: break
        for args in [["check", "--all", "MAIN"], ["test" if what == "fn" else "run", "MAIN"]] if binary == DEBUG else later(what):
            r = run([binary] + args, text, limit)
            tag = f"{'debug' if binary == DEBUG else 'release'} {args[0]}"
            if crashed(r): lines.append(f"CRASH {name} | n={top} {tag} | {r[0]} {(r[3] + r[2]).strip().splitlines()[-2:]}")
            elif r[0] == "timeout": lines.append(f"TIMEOUT {name} | n={top} {tag}")
            elif r[1] > (5 if binary == RELEASE else 40): lines.append(f"SLOW {name} | n={top} {tag} {r[1]:.1f}s")
            elif binary == RELEASE and r[0] != 0 and args[0] != "fmt": lines.append(f"EXIT {name} | n={top} {tag} | {r[0]} {(codes(r) or [(r[3] + r[2]).strip().splitlines()[-1:]])[0]}")
    deep, _ = make(30000)
    for binary, args in ((RELEASE, ["check", "MAIN"]), (DEBUG, ["check", "MAIN"]), (RELEASE, ["fmt", "--check", "MAIN"])):
        r = run([binary] + args, deep, 20)
        found = [c for c, _ in codes(r)]
        tag = f"{'debug' if binary == DEBUG else 'release'} {args[0]}"
        lines.append(f"BOMB {name} | {tag} {r[1]:.2f}s")
        if crashed(r): lines.append(f"CRASH {name} | n=30000 {tag} | {r[0]} {(r[3] + r[2]).strip().splitlines()[-2:]}")
        elif r[0] == "timeout" or r[1] > (5 if binary == RELEASE else 30): lines.append(f"SLOW {name} | n=30000 {tag} {r[1]:.1f}s")
        elif found != ["L0102"]: lines.append(f"DEEP {name} | {tag} {found[:4]} {r[0]} {(r[3] + r[2]).strip().splitlines()[-1:]}")
    return "\n".join(lines)

def pair(env, one, two):
    (o1, c1), (o2, c2) = WRAPS[one], WRAPS[two]
    value = lambda n: (o1 + o2) * n + "x" + (c2 + c1) * n
    def make(n):
        v = value(n)
        if env in PLACES: text, what = PLACES[env]("u64", v); return PRE + text, what
        text, what = PLACES["return"]("u64", v)
        return (ALGEBRA if env == "algebra" else "") + PRE + text, what
    r = check(make(1)[0])
    name = f"{env}: {one} / {two}"
    if r[0] != 0: return f"SKIP {name} | {codes(r)[:1]}"
    for n in (8, 14, 20, 26, 40, 60):
        r = check(make(n)[0], limit=4)
        if crashed(r): return f"CRASH {name} | n={n} {r[0]}"
        if r[0] == "timeout" or r[1] > 1:
            times = []
            for k in range(1, n + 1):
                s = check(make(k)[0], limit=4)[1]
                if s > 0.05: times.append((k, round(s, 2)))
                if s > 1.5: break
            return f"SLOW {name} | n={n} | {times}"
        if r[0] != 0:
            if codes(r)[:1] and codes(r)[0][0] == "L0102": break
            return f"REFUSED {name} | n={n} {codes(r)[:1]}"
    return f"FAST {name}"

def main():
    print("stack", subprocess.run("ulimit -s", shell=True, capture_output=True, text=True).stdout.strip(), flush=True)
    jobs = []
    for place, kind_ in itertools.product(PLACES, KINDS):
        jobs.append((study, (f"{place} / {kind_}", lambda n, p=place, k=kind_: source(p, k, n))))
    for place, form in itertools.product(BODIES, list(STATEMENTS) + ["else if"]):
        jobs.append((study, (f"{place} body / {form}", lambda n, p=place, k=form: body(p, k, n))))
    for env, one, two in itertools.product(["function", "role", "algebra", "return, counter", "role, group and counter"], WRAPS, WRAPS):
        if one != two: jobs.append((pair, (env, one, two)))
    shard, shards = int(sys.argv[1]), int(sys.argv[2])
    jobs = [j for i, j in enumerate(sorted(jobs, key=lambda j: j[0] is study)) if i % shards == shard]
    started, out, lock = time.time(), open("nesting.txt", "w"), threading.Lock()
    def one(job):
        f, a = job
        if time.time() - started > 40 * 60: text = f"NOTRUN {a if f is pair else a[0]}"
        else:
            try: text = f(*a)
            except Exception as e: text = f"ERROR {a[0]} {e!r}"
        with lock:
            out.write(text + "\n"); out.flush()
            for line in text.splitlines():
                if line.startswith(("CRASH", "SLOW", "TIMEOUT", "DEEP", "ERROR", "NOTRUN", "REFUSED")): print(line, flush=True)
    with ThreadPoolExecutor(os.cpu_count()) as pool: list(pool.map(one, jobs))
    out.close()
    done = open("nesting.txt").read().splitlines()
    print(dict(collections.Counter(l.split(" ")[0] for l in done)))
    slowest = lambda word: sorted((l for l in done if l.startswith(word)), key=lambda l: -float(re.findall(r"([\d.]+)s", l)[-1]))[:15]
    print("slowest at the limit:", *slowest("TIME"), "slowest of 30,000 levels:", *slowest("BOMB"), sep="\n  ")

if __name__ == "__main__":
    if sys.argv[1:] == ["print"]:
        for p, k in (("return", "match option"), ("role", "hash"), ("template", "call"), ("goal", "parens"), ("handler if", "point plus"), ("property filter", "index")):
            print(source(p, k, 2)[0][len(PRE):])
        print(body("template", "else if", 2)[0])
    else: main()
