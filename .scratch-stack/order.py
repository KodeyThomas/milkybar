"""Two errors in every pair of places of every form: which one is reported, by two builds."""
import itertools, json, os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
OLD, NEW = sys.argv[1], sys.argv[2]
# V is a value, T a value in a type.
OPS = "+ - * / % & | ^ << >> +% -% *% == != < <= > >= && || ++".split()
FORMS = {f"binary {o}": f"let y = V {o} V;" for o in OPS}
FORMS |= {
    "left chain": "let y = V + V - V * V;", "grouped": "let y = V - (V * (V + V));", "unary": "let y = -V + ~V;",
    "index": "let y = [V, V][V];", "slice": "let y = [V, V][V..V];", "array": "let y = [V, V, V];", "repeat": "let y = [V; V];",
    "struct": "let y = S { v: V, w: V, x: V };", "field": "let y = S { v: V, w: V }.v + V;", "match": "let y = match V { C::P => V, C::Q => V };",
    "match payload": "let y = match f(V, V) { E::A(q) => V, E::B => V };", "call": "let y = f(V, V, V);", "generic call": "let y = f::<[u8; T], [u8; T]>(V, V);",
    "const args": "let y = f::<{ V }, [u8; T], { V }>(V);", "dotted call": "let y = H.g(V, V);", "select": "let y = select(V, V, V);", "declassify": 'let y = declassify(V + V, "r");',
    "cast": "let y = V as [u8; T];", "cast in cast": "let y = V as [[u8; T]; T] as [u8; T];", "typed let": "let y: [u8; T] = V;", "len": "let y = len(V) + len(V);",
    "tagged hash": 'let y = sha256(V, V);', "nested": "let y = f([V, S { v: V, w: V }.v], match V { C::P => V, C::Q => [V; V] })[V];",
    "type array": "let y: [[u8; T]; T] = V;", "type sum": "let y: [u8; T + T - T * T] = V;", "type unary": "let y: [u8; -T + ~T] = V;", "type generic": "let y: G<[u8; T], [u8; T]> = V;",
    "type width": "let y: [UInt<T>; T] = V;", "type call": "let y: [u8; f::<[u8; T]>(T, T)] = V;", "type len": "let y: [u8; len([T, T]) + T] = V;", "type index": "let y: [u8; [T, T][T]] = V;",
    "type repeat": "let y: [u8; [T; T][T]] = V;", "type cast": "let y: [u8; T as [u8; T]] = V;", "type cast in cast": "let y: [u8; T as [u8; T] as [u8; T]] = V;",
    "type checked": "let y: Checked<[u8; T]> = V;", "type secret": "let y: [secret [u8; T]; T] = V;", "type declassify": 'let y: [u8; declassify(T, "r") + T] = V;',
}
PLACES = {"function": "fn t(x: u64) -> u64 {\n@\nreturn x; }\n", "step": "protocol P { role A { } step w { A {\n@\n} } }\n", "role": "protocol P { role A {\n@\n} }\n"}
# The first is an error that only the reading of an expression or a type raises. The others are errors of the scanner or of one form.
ERRORS = {"hex": "0xab", "syntax": "; ;", "text": '"st"', "escape": 'b"\\q"', "unit": "()", "slice": "x[..1]", "draw": "random(u64)", "big": "9" * 6, "suffix": "300u8"}

def run(binary, text):
    path = tempfile.mktemp(suffix=".mb")
    open(path, "w").write(text)
    out = []
    for args, data in ((["check", "--json", path], None), (["fmt", "-"], text.encode())):
        p = subprocess.run([binary, *args], capture_output=True, input=data, timeout=60)
        out.append((p.returncode, p.stdout.decode().replace(path, "F"), p.stderr.decode().replace(path, "F")))
    os.unlink(path)
    return out

def place(result):
    """The line and column of the only error."""
    found = [json.loads(l) for l in result[0][1].splitlines() if l.startswith("{")]
    sites = [(r["site"]["line"], r["site"]["column"]) for r in found if r.get("kind") == "diagnostic"]
    return sites[0] if len(sites) == 1 else sites

def program(where, form, errors):
    text, starts, k = "", [], 0
    for c in form:
        if c in "VT":
            if k in errors: starts.append((k, len(text))); text += errors[k]
            else: text += "1"
            k += 1
        else: text += c
    return PLACES[where].replace("@", text), {k: at for k, at in starts}

def slots(form): return form.count("V") + form.count("T")

def case(c):
    where, name, i, j, a, b = c
    text, at = program(where, FORMS[name], {i: ERRORS[a], j: ERRORS[b]})
    old, new = run(OLD, text), run(NEW, text)
    first = None
    if a == b == "hex": first = place(old) == (2, at[i] + 1)
    return c, old == new, first, text, old, new

cases = [(w, n, i, j, a, b) for w in PLACES for n, f in FORMS.items() for i, j in itertools.combinations(range(slots(f)), 2)
         for a, b in ([("hex", "hex")] + [(a, b) for a in ERRORS for b in ERRORS if w != "role" and (a == "hex") != (b == "hex")])]
different, other, sensitive, total = {}, {}, set(), 0
with ThreadPoolExecutor(os.cpu_count()) as pool:
    for c, same, first, text, old, new in pool.map(case, cases):
        total += 1
        if not same:
            different.setdefault(c[1], []).append((c, text, old, new))
        if first: sensitive.add(c[:4])
        elif first is False: other.setdefault(c[1], []).append((c[:4], place(old), text.split("\n")[1]))
pairs = sum(1 for c in cases if c[4] == c[5] == "hex")
print(f"{total} programs, {len(FORMS)} forms; {pairs} pairs of the same error, in {len(sensitive)} of them the first in the text is reported")
for n, v in other.items(): print("NOT THE FIRST", n, len(v), v[0])
for n, v in different.items(): print("DIFFERENT", n, len(v), v[0][0], v[0][1].split("\n")[1])
for n, v in list(different.items())[:3]: print(v[0][2], v[0][3], sep="\n")
print("forms with a difference:", len(different))
