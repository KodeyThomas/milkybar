"""Two errors, or two operands with an effect, in every pair of places of every form, for the build before and after the split."""
import collections, hashlib, itertools, json, os, random, re, shutil, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
OLD, NEW, OLDT, NEWT = "/tmp/old", "/tmp/new", "/tmp/old-t", "/tmp/new-t"
SMOKE = "--smoke" in sys.argv
STARTED = time.time()
LOCAL = threading.local()

ALGEBRA = """import "std/algebra.mb" as algebra;
import "std/residue.mb" as residue;
type R = residue::Residue<12>;
"""
PRE = """enum C { P, Q }
enum E { A(u64), B }
struct D { v: u64, w: u64 }
struct Box<T> { v: T }
field F = 97u256;
fn two(x: u64, y: u64) -> u64 { return x ^ y; }
fn pick<T>(x: T, y: T) -> T { return x; }
fn trap(x: u64) -> u64 { assert x != 7; return x; }
fn dbl(x: u64) -> u64 { let y = x +% x; return y; }
"""
FUNCTION = PRE + "fn t(x: u64, w: u64, t: bool, i: i64, a: [u64; 2], b: bytes, c: C, m: E, e: F, k: Bytes<1>, g: u256REST) -> u64 {\n@\nreturn x; }\n"
ROLE = PRE + """protocol Z {
    hash H = sha256; group G = Ristretto255; SIG
    role A {
        fn tw(v: Scalar) -> Scalar { let u = v + v; return u; }
        fn tp(v: Point) -> Point { let u = v + v; return u; }
        KEYS
    }
    role B {}
    step one { A {
        secret h = random(u64); let x = random(u64); let w = random(u64); let s = random(Scalar); let z = random(Scalar); let k = random(Bytes<1>);
        let t = x == w; let a = [x, w]; let p = s * G; let c = C::P; let m = E::A(x);
@
    } }
}
"""
HANDLER = PRE + """protocol Z {
    hash H = sha256; group G = Ristretto255; SIG
    role A {
        fn tw(v: Scalar) -> Scalar { let u = v + v; return u; }
        fn tp(v: Point) -> Point { let u = v + v; return u; }
        KEYS state public x: u64 = 3; state public w: u64 = 5; state public s: Scalar = 2; state public z: Scalar = 3; state public k: Bytes<1> = b"a"; secret h = random(u64);
        on timeout {
        let t = x == w; let a = [x, w]; let p = s * G; let c = C::P; let m = E::A(x);
@
        }
    }
    role B {}
}
"""
SIG, KEYS = "sig Q = ecdsa_secp256k1;", 'secret sk = random(Q.Sk); public vk = Q.pk(sk);'

# What a place holds: a good value, one whose error ends the check of the form, and those after which the check goes on.
ERRORS = {"U": ("x", "~t", "t"), "B": ("t", "!x", "x"), "I": ("i", "t"), "A": ("a", "t"), "Y": ("b", "t"), "C": ("c", "t"), "E": ("m", "t"), "F": ("e", "t"), "K": ("k", "t"), "W": ("g", "~t", "t"), "R": ("r", "t")}
INT = "+ - * / % & | ^ << >> +% -% *% == != < <= > >=".split()
CHECKED = {f"u64 {o}": f"let q = @U {o} @U;" for o in INT} | {f"bool {o}": f"let q = @B {o} @B;" for o in ("&&", "||", "==", "!=")}
CHECKED |= {f"field {o}": f"let q = @F {o} @F;" for o in ("+", "-", "*", "/", "==", "<")} | {f"signed {o}": f"let q = @I {o} @I;" for o in ("+", "-", "*", "/", "==", "<", "<<")}
CHECKED |= {f"declared {o}": f"let q = @R {o} @R;" for o in ("+", "-", "*", "==")} | {f"literal {o}": f"let q = 1 {o} @U {o} @U;" for o in ("+", "*", "-")}
CHECKED |= {
    "bytes +": "let q = @Y + @Y;", "bytes chain": 'let q = @Y + b"a" + @Y;', "join": "let q = @K ++ @K;", "literal ==": "let q = (1 == @U) || (@U == 1);", "literal <": "let q = (1 < @U) || (@U < 1);",
    "unary": "let q = (-@I < 1) || !@B;", "bitnot": "let q = ~@U ^ ~@U;", "index": "let q = @A[@U];", "indexes": "let q = @A[@U] + @A[@U];", "slice": "let q = @Y[@U..@U];", "len": "let q = len(@Y) + len(@Y);",
    "array": "let q = [@U, @U, @U];", "typed array": "let q: [u64; 3] = [@U, @U, @U];", "long array": "let q: [u64; 2] = [@U, @U, @U];", "repeat": "let q: [u64; 2] = [@U; 3];", "repeat index": "let q = [@U; 2][@U];",
    "struct": "let q = D { v: @U, w: @U };", "struct other order": "let q = D { w: @U, v: @U };", "duplicate field": "let q = D { v: @U, v: @U };", "missing field": "let q = [D { v: @U }.v, @U];",
    "generic struct": "let q = Box { v: @U }.v + @U;", "field": "let q = D { v: @U, w: @U }.w + @U;", "call": "let q = two(@U, @U);", "call arity": "let q = two(@U, @U, @U);", "unknown call": "let q = [unknown(@U), @U];",
    "generic call": "let q = pick(@U, @U);", "generic call typed": "let q = pick::<u64>(@U, @U);", "nested calls": "let q = two(two(@U, @U), two(@U, @U));",
    "select": "let q = select(@B, @U, @U);", "select literal": "let q = select(@B, 1, @U);", "checked": "let q = checked_add(@U, @U).v;", "saturating": "let q: u64 = saturating_add(@U, @U);", "saturating literal": "let q = saturating_add(1, @U) + @U;",
    "cast": "let q = (@U as u8) ^ (@U as u8);", "cast to bool": "let q = [@U as bool, @B];", "declassify": 'let q = declassify(@U, "r") + @U;', "match": "let q = match @C { C::P => @U, C::Q => @U };", "match payload": "let q = match @E { E::A(v) => @U, E::B => @U };",
    "variant": "let q = [E::A(@U), E::A(@U)];", "option": "let q = [Option::Some(@U), Option::Some(@U)];", "pow": "let q = pow(@F, @U);", "inverse": "let q = inv(@F) * inv(@F);", "reduce wide": "let q = F::reduce_wide(@W, @W);", "reduce": "let q = F::reduce(@W) + F::reduce(@W);",
    "statement": "let q: u64 = @U; assert @B; let o = @U;",
}
# What a place in a role holds: values that trap, that name a new variable of the engine, that the engine does not know, and a draw in place.
EFFECTS = {
    "U": ("x", "(x / w)", "trap(x)", "dbl(w)", "a[w]", "random(u64)"), "B": ("t", "(x / w == 1)", "(trap(w) == x)", "(p == s * G)"), "C": ("c",), "E": ("m", "E::A(x / w)"),
    "S": ("s", "tw(s)", "inv(z)", "(s * z)", 'hash_scalar("a", k)', "random(Scalar)"), "P": ("p", "tp(p)", "(z * G)", "(p - s * G)"), "K": ("k", "pick(k, k)", "[k, k][1]"), "A": ("a", "[x / w, trap(x)]"),
}
TRANSLATED = {f"u64 {o}": f"let q = @U {o} @U;" for o in INT} | {f"scalar {o}": f"let q = @S {o} @S;" for o in ("+", "-", "*", "==", "!=")} | {f"point {o}": f"let q = @P {o} @P;" for o in ("+", "-", "==", "!=")}
TRANSLATED |= {
    "bool &&": "let q = @B && @B;", "bool ||": "let q = !@B || @B;", "scale left": "let q = @P * @S;", "scale": "let q = @S * @P;", "scale sum": "let q = @S * @P + @S * @P;", "scale minus": "let q = @S * G - @S * @P;", "negated point": "let q = -@P + @P;", "negated scalar": "let q = -@S + @S;",
    "hash": 'let q = hash("t", @K, @K);', "hash of group values": 'let q = hash("t", @P, @S, @P);', "hash scalar": 'let q = hash_scalar("t", @P, @S, @P);', "join": "let q = @K ++ @K;", "slice of hash": 'let q = hash("t", @K, @K)[0..16];', "inverse": "let q = inv(@S) * inv(@S);",
    "select": "let q = select(@B, @U, @U);", "select scalar": "let q = select(@B, @S, @S);", "index": "let q = @A[@U];", "array": "let q = [@U, @U, @U];", "repeat": "let q = [@U; 2][@U];", "struct": "let q = D { v: @U, w: @U };", "struct other order": "let q = D { w: @U, v: @U };",
    "field": "let q = D { v: @U, w: @U }.w + @U;", "match": "let q = match @C { C::P => @U, C::Q => @U };", "match payload": "let q = match @E { E::A(v) => v + @U, E::B => @U };", "match scalar": "let q = match @C { C::P => @S, C::Q => @S };", "call": "let q = two(@U, @U);", "generic call": "let q = pick(@U, @U);",
    "calls in calls": "let q = two(two(@U, @U), dbl(@U));", "scalar calls": "let q = tw(@S) * tw(@S);", "point calls": "let q = tp(@P) + tp(@P);", "saturating": "let q = saturating_add(@U, @U);", "checked": "let q = checked_add(@U, @U).v;", "cast": "let q = (@U as u8) ^ (@U as u8);",
    "declassify": 'let q = declassify(h ^ @U, "r") + @U;', "assertions": "assert @B; let q = @U; assert @B;", "variant": "let q = E::A(@U); let o = E::A(@U);",
}
SIGNED = {"sign": 'let q = Q.sign(sk, "m", @K, @K);', "verify": 'let y = Q.sign(sk, "m", k, k); assert Q.verify(vk, "m", @K, @K, y);', "sign and verify": 'let y = Q.sign(sk, "m", @K); let q = Q.verify(vk, "m", @K, y);'}

CALLS = {"U": "dbl(w)", "S": "tw(s)", "P": "tp(p)", "K": "pick(k, k)", "B": "(trap(w) == x)"}
GROUPED = re.compile(r"\b(s|z|p|G|tw|tp|Scalar|inv|hash_scalar)\b")
# Only a program that names a value of a group loads one, since its library takes a second to analyse.
PARTS = [" group G = Ristretto255;", "        fn tw(v: Scalar) -> Scalar { let u = v + v; return u; }\n", "        fn tp(v: Point) -> Point { let u = v + v; return u; }\n", " let p = s * G;", " let s = random(Scalar); let z = random(Scalar);", " state public s: Scalar = 2; state public z: Scalar = 3;"]
OTHERS = PARTS[-2:]
def fill(form, chosen):
    """The text of the form, and where each chosen place is in it."""
    out, at, k = "", {}, 0
    for part in re.split(r"(@[A-Z])", form):
        if re.fullmatch(r"@[A-Z]", part):
            at[k] = len(out); out += chosen(k, part[1]); k += 1
        else: out += part
    return out, at
def slots(form): return re.findall(r"@([A-Z])", form)

def programs():
    rng = random.Random(7)
    for name, form in CHECKED.items():
        kinds = slots(form)
        for i, j in itertools.combinations(range(len(kinds)), 2):
            for n, (a, b) in enumerate(itertools.product(["hard", *ERRORS[kinds[i]][1:]], ["hard", *ERRORS[kinds[j]][1:]])):
                text, at = fill(form, lambda k, kind: {i: f"nope{i}" if a == "hard" else a, j: f"nope{j}" if b == "hard" else b}.get(k, ERRORS[kind][0]))
                before = ALGEBRA if "@R" in form else ""; program = before + FUNCTION.replace("REST", ", r: R" if before else "")
                yield "checked", name, program.replace("@", text), (program.split("@")[0].count("\n") + 1, at[i] + 1, at[j] + 1, a == b == "hard"), True
    for kind, forms in (("translated", TRANSLATED), ("handled", TRANSLATED), ("signed", SIGNED)):
        for name, form in forms.items():
            kinds = slots(form)
            for i, j in itertools.combinations(range(len(kinds)), 2):
                pairs = list(itertools.product(EFFECTS[kinds[i]], EFFECTS[kinds[j]])); calls = (CALLS.get(kinds[i], EFFECTS[kinds[i]][-1]), CALLS.get(kinds[j], EFFECTS[kinds[j]][-1])); pairs.remove(calls)
                pairs = [calls] + rng.sample(pairs, min({"translated": 14, "handled": 5, "signed": 9}[kind] - 1, len(pairs))); sample = range(2)
                for n, (a, b) in enumerate(pairs):
                    text, _ = fill(form, lambda k, kind: {i: a, j: b}.get(k, EFFECTS[kind][0]))
                    role = (HANDLER if kind == "handled" else ROLE).replace("SIG", SIG if kind == "signed" else "").replace("KEYS", KEYS if kind == "signed" else "")
                    if kind != "signed" and not GROUPED.search(text):
                        for part in PARTS: assert part in role or part in OTHERS, part; role = role.replace(part, "")
                    yield kind, name, role.replace("@", text), None, n in sample

def once(binary, args, path, env=()):
    out = os.path.join(LOCAL.dir, "out"); shutil.rmtree(out, ignore_errors=True)
    if args[0] == "plan": binary, args = binary + "-plan", args[1:]
    started = time.time()
    p = subprocess.run([binary, *(a.replace("FILE", path).replace("OUT", out) for a in args)], capture_output=True, timeout=900, env={**os.environ, **dict(env)})
    TIMES[args[0] if not binary.endswith("-plan") else "plan"] += time.time() - started
    files = {os.path.relpath(os.path.join(b, n), out): open(os.path.join(b, n), "rb").read() for b, _, ns in os.walk(out) for n in ns}
    return p.returncode, p.stdout.replace(LOCAL.dir.encode(), b"DIR"), p.stderr.replace(LOCAL.dir.encode(), b"DIR"), files
def place():
    if not hasattr(LOCAL, "dir"): LOCAL.dir = tempfile.mkdtemp()
    return os.path.join(LOCAL.dir, "p.mb")

COMMANDS = {"checked": [["check", "--json", "FILE"], ["check", "FILE"]], "translated": [["check", "--json", "FILE"], ["plan", "FILE"], ["inspect", "--ir", "FILE"], ["build", "--out", "OUT", "FILE"]]}
COMMANDS["signed"] = COMMANDS["handled"] = COMMANDS["translated"]
TIMES = collections.Counter()
LOGGED = {"checked": [["check", "FILE"]], "translated": [["plan", "FILE"]], "signed": [["plan", "FILE"]], "handled": [["plan", "FILE"]]}
SWAPS = {"checked": ["check-operands", "check-slice", "check-index", "check-shift", "check-select", "check-struct", "check-array", "check-associated"],
         "translated": ["engine-operands", "engine-scaled", "engine-hash", "engine-report", "direct-operands", "direct-index", "direct-slice", "direct-arguments", "direct-match", "direct-place"], "signed": ["engine-primitive"], "handled": []}
SWAPS["handled"] = [s for s in SWAPS["translated"] if s.startswith("direct")]

def sites(result): return [((d["site"]["line"], d["site"]["column"]), d["code"]) for d in (json.loads(l) for l in result[1].splitlines() if l.startswith(b"{")) if d.get("kind") == "diagnostic"]
def steps(log): return collections.Counter((l.split(b" ")[0].decode(), l.split(b"(")[1].split(b")")[0].decode()) for l in log.splitlines() if l.startswith(b"@"))

def case(c):
    if time.time() - STARTED > 70 * 60: return None
    kind, name, text, where, is_sample = c
    path = place(); open(path, "w").write(text)
    commands = COMMANDS[kind][:4 if is_sample else 3]
    old = [once(OLD, a, path) for a in commands]
    different = [a[0] for a, r in zip(commands, old) if once(NEW, a, path) != r]
    log = [once(OLDT, a, path, {"TRACE": "1"}) for a in LOGGED[kind]]
    logs_differ = [once(NEWT, a, path, {"TRACE": "1"}) for a in LOGGED[kind]] != log
    found = {}
    if is_sample:
        for swap in SWAPS[kind]:
            env = {"SWAP": swap}
            if swap.startswith("engine"):
                env["ENGINE_ONLY"] = "1"; (_, out, _, _), (_, logged, visits, _) = (once(NEWT, ["plan", "FILE"], path, {**env, **e}) for e in ({}, {"TRACE": "1"}))
                found[swap] = (not old[1][1].startswith(out), not (log[0][1].startswith(logged) and log[0][2].startswith(visits)))
                continue
            shown = [once(NEWT, a, path, env) for a in COMMANDS[kind][:3]] != old[:3]
            found[swap] = (shown, [once(NEWT, a, path, {**env, "TRACE": "1"}) for a in LOGGED[kind]] != log)
    first = None
    if where and where[3]:
        reported = sites(old[0]); first = reported and reported[0][0] == where[:2]
    return kind, name, text, old[0][0], len(sites(old[0])), different, logs_differ, found, first, sum((steps(r[2]) for r in log), collections.Counter()), sites(old[0])[:2]

def main():
    cases = list(programs())
    if SMOKE:
        seen = set(); cases = [c for c in cases if not ((c[0], c[1]) in seen or seen.add((c[0], c[1])))]
    random.Random(3).shuffle(cases); not_run = 0
    totals, bad, seen, visits, firsts, accepted, several = collections.Counter(), [], collections.defaultdict(lambda: [0, 0, 0, set(), set()]), collections.Counter(), collections.defaultdict(list), collections.defaultdict(lambda: [0, 0, None]), 0
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        for c, result in zip(cases, pool.map(case, cases)):
            if result is None: not_run += 1; continue
            kind, name, text, code, errors, different, logs_differ, found, first, steps_, some = result
            totals[kind] += 1; visits += steps_; several += errors > 1
            if different or logs_differ: bad.append((kind, name, different, logs_differ, text))
            for swap, (shown, logged) in found.items():
                s = seen[swap]; s[0] += 1; s[1] += shown; s[2] += logged
                if shown: s[3].add(name)
                if logged: s[4].add(name)
            if first is not None: firsts[bool(first)].append((name, text.split("\n")[c[3][0] - 1], some))
            a = accepted[kind, name]; a[0] += 1; a[1] += code == 0
            if code: a[2] = (some, next((l for l in text.split("\n") if l.startswith(("let q", "let y", "assert"))), ""))
    print("NOT RUN:", not_run)
    print("programs:", dict(totals), "with more than one error:", several)
    for (kind, name), (n, ok, why) in accepted.items():
        if kind != "checked" and ok == 0: print("NEVER ACCEPTED", kind, name, why)
    print("accepted in a role:", sum(a[1] for (k, _), a in accepted.items() if k != "checked"), "of", sum(a[0] for (k, _), a in accepted.items() if k != "checked"))
    print("two unknown names, the first in the text is reported first:", len(firsts[True]), "another:", len(firsts[False]))
    for n in {x[0]: x for x in firsts[False]}.values(): print("   ", n)
    print("visits in the logs:", {part: sum(n for (p, _), n in visits.items() if p == part) for part in ("@check", "@engine", "@direct")}, "kinds:", {part: len([1 for (p, _) in visits if p == part]) for part in ("@check", "@engine", "@direct")})
    for swap in dict.fromkeys(sum(SWAPS.values(), [])):
        n, shown, logged, a, b = seen[swap]
        print(f"SWAP {swap:18} {n:5} programs, output differs in {shown:5}, log differs in {logged:5}; forms {len(a)} and {len(b)}: {sorted(a)[:8]} | {sorted(b)[:8]}")
    for b in bad[:20]: print("DIFFERENT", b[:4], b[4][-900:])
    print("programs with a difference:", len(bad))
    print("seconds in", {k: round(v) for k, v in TIMES.items()}, flush=True)

def tracked():
    files = subprocess.check_output(["git", "ls-files", "*.mb"], text=True).split()
    if SMOKE: files = files[::60]
    def one(path):
        place(); out = []
        for args in (["check", "FILE"], ["plan", "FILE"]):
            r = [once(b, args, path, {"TRACE": "1"}) for b in (OLDT, NEWT)]
            out.append((r[0] == r[1], steps(r[0][2])))
        return path, out
    visits, bad = collections.Counter(), []
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        for path, out in pool.map(one, files):
            for same, s in out: visits += s
            if not all(same for same, _ in out): bad.append(path)
    print("tracked programs:", len(files), "with ed25519.mb and secp256k1.mb:", {"lib/lang/ed25519.mb", "lib/lang/secp256k1.mb"} <= set(files), "visits:", {part: sum(n for (p, _), n in visits.items() if p == part) for part in ("@check", "@engine", "@direct")}, "kinds:", {part: sorted(int(k) for (p, k) in visits if p == part) for part in ("@check", "@engine", "@direct")})
    print("tracked programs with a difference:", len(bad), bad[:10])

if "--list" in sys.argv:
    cases = list(programs()); print(collections.Counter(c[0] for c in cases), sum(c[4] for c in cases)); print(cases[0][2]); print(next(c for c in cases if c[0] == "signed")[2]); print(next(c for c in cases if c[0] == "handled")[2]); print(next(c for c in cases if c[1] == "declared +")[2:4])
else: main(); tracked()
