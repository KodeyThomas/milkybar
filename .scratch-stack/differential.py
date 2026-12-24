"""Compares two builds of `milkybar` on every tracked program and on mutated ones."""
import collections, json, os, random, re, shutil, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

OLD, NEW, SHARD, SHARDS, MINUTES = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
FILES = subprocess.check_output(["git", "ls-files", "*.mb"], text=True).split()
MUTATED = FILES + ["lib/lang/ed25519.mb", "lib/lang/secp256k1.mb"] * 12
TOKEN = re.compile(r'b?"(?:\\.|[^"\\\n])*"|//[^\n]*|\w+|\s+|[^\w\s]')
WORDS = {"fn", "let", "mut", "return", "if", "else", "for", "in", "as", "assert", "role", "step", "protocol", "struct", "enum", "const",
         "table", "test", "match", "pub", "import", "state", "secret", "public", "nonce", "verify", "goal", "threat", "group", "hash",
         "trait", "impl", "type", "field", "where", "requires", "ensures", "property", "set", "send", "on", "receive", "timeout", "from", "to"}
OPERATORS = ["+", "-", "*", "/", "%", "==", "!=", "<", "<=", "<<", ">>", "&", "|", "^", "&&", "||", "++", "+%", "*%"]
KEEP = ["({0})", "[{0}][0]", "[{0}; 1][0]", "[{0}; 2][1]", "select(true, {0}, {0})", "({0} + 0)", "(0 + {0})", "({0} * 1)", "(1 * {0})", "[{0}, {0}][1]"]
OTHER = ["-{0}", "!{0}", "~{0}", "{0} + {0}", "{0} * 2", "2 * {0}", "1 + {0}", "{0} + true", "{0} == {0}", "{0} + b\"a\"", "({0} as u64)", "[{0}; 3]",
         "len({0})", "checked_add({0}, 1).v", "saturating_add({0}, {0})", "declassify({0}, \"r\")", "hash(\"t\", {0})", "{0} + 1 + 1", "[{0} + 1; 2][0] + {0}", "{0} - G", "{0} * G", "G + {0}", "[[{0}, {0}][7]; 3][0]", "[[[{0}][3]; 2]; 2][0][0]", "[-{0}; 2][0]", "[!{0}; 2][0]", "({0} as bool)", "({0} as Scalar)", "({0} as UInt<64>)", "{0}[0..1]", "{0}[99]", "{0}.v", "{0}.missing", "inv({0})", "pow({0}, 2)", "select({0}, 1, 2)", "select(true, {0})",
         "S {{ v: {0} }}", "S {{ v: {0}, v: {0} }}", "S {{ }}", "[]", "~true", "~{0}", "1 << {0}", "{0} << 1", "{0} >> 300", "{0} < {0}", "1 < {0}", "{0} <= 1", "1 == {0}", "unknown({0})", "{0}::x", "to_u256({0})",
         "random(Scalar)", "random({0})", "be_bytes({0})", "Option::Some({0})", "match {0} {{ C::P => 1, C::Q => 2 }}", "wrapping_add({0}, 1)", "hash({0})", "hash_scalar(\"t\", {0})", "Scalar::from({0})", "[{0}; 2][{0}]", "len([{0}; 3])", "{0} && {0}", "{0} % {0}", "{0} +% {0}", "{0}({0})", "{0}::<1>({0})", "()"]

TYPES = ["[{0}; 2]", "[{0}; (1 + 1)]", "[{0}; 8 - 1 - 1]", "[{0}; 9 - 2 - 3 + 1]", "[{0}; 2 * 3 + 1]", "[{0}; 16 / 4 / 2]", "Checked<{0}>", "secret {0}", "public {0}", "secret [Checked<{0}>; 2]", "Option<{0}>",
         "[{0}; len([1, 2])]", "[{0}; [1, 2][0]]", "[{0}; 2 as u64]", "UInt<(8 * 8)>", "UInt<72 - 4 - 4>", "Int<64>", "UInt<{0}>", "[{0}; f(1)]", "[{0}; f::<{0}>(1)]", "({0})", "()", "{0}<{0}>", "[{0}; -1]", "[{0}; ~0]",
         "[{0}; 1 << 2]", "[{0};]", "[{0}", "{0}::T", "[{0}; declassify(2, \"r\")]", "[[{0}; 1]; 1]", "{0}>", "Checked<Checked<{0}>>"]
STRAY = ["(", ")", "[", "]", "{", "}", "<", ">", ">>", ";", ",", ":", "::", ".", "..", "as", "match", "-", "!", "+", "=", "=>", "1", "x", "true", "\"s\"", "b\"s\"", "0xff", "random", "_"]

def mutate(rng, text):
    if rng.random() < 0.3: return mutate_types(rng, text)
    if rng.random() < 0.25: return mutate_syntax(rng, text)
    return mutate_values(rng, text)

def mutate_types(rng, text):
    tokens = TOKEN.findall(text)
    solid = [i for i, t in enumerate(tokens) if not t.isspace() and not t.startswith("//")]
    before = {b: a for a, b in zip(solid, solid[1:])}
    types = [i for i in solid if i in before and re.fullmatch(r"[A-Za-z]\w*", tokens[i]) and tokens[i] not in WORDS and tokens[before[i]] in (":", "[", ">", "<")]
    if not types: return text
    for _ in range(rng.choice([1, 1, 2])):
        i = rng.choice(types); tokens[i] = rng.choice(TYPES).format(tokens[i])
    return "".join(tokens)

def mutate_syntax(rng, text):
    tokens = TOKEN.findall(text)
    for _ in range(rng.choice([1, 1, 2])):
        solid = [i for i, t in enumerate(tokens) if not t.isspace() and not t.startswith("//")]
        if len(solid) < 4: return text
        k = rng.randrange(len(solid) - 1); i, j = solid[k], solid[k + 1]
        choice = rng.random()
        if choice < 0.3: tokens[i] = rng.choice(STRAY) + " " + tokens[i]
        elif choice < 0.55: tokens[i] = rng.choice(STRAY)
        elif choice < 0.75: tokens[i] = ""
        elif choice < 0.9: tokens[i], tokens[j] = tokens[j], tokens[i]
        else: return "".join(tokens[:i])
    return "".join(tokens)

def mutate_values(rng, text):
    tokens = TOKEN.findall(text)
    for _ in range(rng.choice([1, 1, 1, 2, 2, 3])):
        solid = [i for i, t in enumerate(tokens) if not t.isspace() and not t.startswith("//")]
        if len(solid) < 4: break
        before = {b: a for a, b in zip(solid, solid[1:])}
        values = [i for i in solid if i in before and re.fullmatch(r"\w+", tokens[i]) and tokens[i] not in WORDS
                  and tokens[before[i]] in ("(", ",", "=", "+", "-", "*", "/", "<", ">", "[", "return", "assert", "&", "|", ":")]
        choice = rng.random()
        if choice < 0.45 and values:
            i = rng.choice(values); tokens[i] = rng.choice(KEEP).format(tokens[i])
        elif choice < 0.63 and values:
            i = rng.choice(values); tokens[i] = rng.choice(OTHER).format(tokens[i])
        elif choice < 0.72:
            ops = [i for i in solid if tokens[i] in OPERATORS]
            if ops: tokens[rng.choice(ops)] = rng.choice(OPERATORS)
        elif choice < 0.8:
            roles = [m.end() for m in re.finditer(r"\brole \w+ \{", "".join(tokens))]
            if roles:
                at = rng.choice(roles); joined = "".join(tokens)
                tokens = TOKEN.findall(joined[:at] + " state public zz9: Counter = 0; " + joined[at:])
        elif choice < 0.85:
            joined = "".join(tokens); m = re.search(r"\bprotocol \w+ \{", joined)
            if m and "group " not in joined: tokens = TOKEN.findall(joined[:m.end()] + " group G = Ristretto255; " + joined[m.end():])
        elif choice < 0.9: del tokens[rng.choice(solid)]
        elif choice < 0.94:
            i = rng.choice(solid); tokens.insert(i, tokens[i] + " ")
        else:
            names = [i for i in solid if re.fullmatch(r"\w+", tokens[i])]
            if len(names) > 1: tokens[rng.choice(names)] = tokens[rng.choice(names)]
    return "".join(tokens)

def run(binary, args, path, out):
    shutil.rmtree(out, ignore_errors=True)
    if args[0] == "plan": binary, args = binary + "-plan", args[1:]
    try: p = subprocess.run([binary] + [a.replace("FILE", path).replace("OUT", out) for a in args], capture_output=True, timeout=600, input=open(path, "rb").read() if args == ["fmt", "-"] else None)
    except subprocess.TimeoutExpired: return "timeout", "", "", {}
    files = {}
    for base, _, names in os.walk(out):
        for n in names: files[os.path.relpath(os.path.join(base, n), out)] = open(os.path.join(base, n), "rb").read()
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"), files

def strict(old, new):
    """How the JSON lines of a refused program differ, if the new ones only leave out errors of the old ones."""
    if not (old[0] == new[0] == 1 and old[2] == new[2] and old[3] == new[3]): return "DIFFERENT", []
    rows = [[json.loads(l) for l in side[1].splitlines()] for side in (old, new)]
    errors = [[r for r in side if r["kind"] == "diagnostic"] for side in rows]
    rest = [[{k: v for k, v in r.items() if k != "errors"} for r in side if r["kind"] != "diagnostic"] for side in rows]
    counts = [[r["errors"] for r in side if r["kind"] == "summary"] for side in rows]
    failed = [[sum(r["severity"] == "error" for r in side)] for side in errors]
    if rest[0] != rest[1] or counts != failed or not errors[1]: return "DIFFERENT", []
    left, gone = list(errors[1]), []
    for row in errors[0]:
        if left and row == left[0]: left.pop(0)
        else: gone.append(row)
    if left: return "DIFFERENT", []
    other = [r for r in gone if r not in errors[1]]
    return ("another error about the same element is gone" if other else "a repeated error is gone"), other

CASES = open(f"differences-{SHARD}.jsonl", "w")
LOCAL, LOCK, COUNT, SAMPLES = threading.local(), threading.Lock(), collections.Counter(), collections.defaultdict(list)

def compare(path, label, commands, few=False):
    accepted = None
    for args in commands:
        if accepted is False and (args[0] in ("build", "scan", "run", "test") or few and args[0] != "fmt"): continue
        d = getattr(LOCAL, "dir", None)
        if d is None: d = LOCAL.dir = tempfile.mkdtemp()
        old, new = run(OLD, args, path, d + "/out"), run(NEW, args, path, d + "/out")
        if args[0] == "check": accepted = new[0] == 0
        if old == new: kind = "BOTH TIMED OUT" if old[0] == "timeout" else "same"
        elif old[0] == "timeout": kind = "old timed out"
        else:
            kind, other = "DIFFERENT", []
            if args[:2] == ["check", "--json"]:
                with LOCK: CASES.write(json.dumps({"label": label, "kind": kind, "other": other, "old": old[:3], "new": new[:3], "source": open(path).read()}) + "\n")
        with LOCK:
            COUNT[(args[0], kind, "accepted" if accepted else "refused")] += 1
            if kind != "same" and len(SAMPLES[kind]) < 12:
                SAMPLES[kind].append((label, args[0], open(path).read(), old, new))
                if kind == "DIFFERENT": print("DIFFERENT", label, args, old[0], new[0], flush=True)

ALL = [["check", "--json", "FILE"], ["fmt", "-"], ["plan", "FILE"], ["check", "FILE"], ["inspect", "--ir", "FILE"], ["audit", "FILE"], ["test", "FILE"], ["build", "--out", "OUT", "FILE"],
       ["run", "--seed", "0x" + "07" * 32, "FILE"], ["scan", "--budget", "200", "--seed", "0x" + "07" * 32, "FILE"]]
FEW = [["check", "--json", "FILE"], ["fmt", "-"], ["plan", "FILE"], ["inspect", "--ir", "FILE"]]
started = time.time()
if open(OLD, "rb").read() == open(NEW, "rb").read(): sys.exit("the two binaries are the same")
def mutant(i):
    if time.time() - started > MINUTES * 60: return
    rng = random.Random(i * SHARDS + SHARD)
    seed = rng.choice(MUTATED)
    text = open(seed).read()
    changed = mutate(rng, text)
    if changed == text: return
    path = os.path.join(os.path.dirname(seed), f"zz_mutant_{SHARD}_{i}.mb")
    open(path, "w").write(changed)
    try: compare(path, f"{seed} #{i}", FEW, True)
    finally: os.remove(path)

with ThreadPoolExecutor(os.cpu_count()) as pool:
    started_files = time.time()
    list(pool.map(lambda f: compare(f, f, ALL), FILES[SHARD::SHARDS]))
    print(f"{time.time() - started_files:.0f}s for the files", flush=True)
    started = time.time()
    print("tracked files:", len(FILES[SHARD::SHARDS]), flush=True)
    for k, n in sorted(COUNT.items()): print("  ", n, *k, flush=True)
    COUNT.clear()
    list(pool.map(mutant, range(200_000)))
print("mutants, by command:")
for k, n in sorted(COUNT.items()): print("  ", n, *k)
for kind, found in SAMPLES.items():
    for label, command, text, old, new in found[:12 if kind == "DIFFERENT" else 3]:
        print(f"\n=== {kind}: {label}, {command}\n--- old {old[0]}\n{(old[1] + old[2])[-1500:]}\n--- new {new[0]}\n{(new[1] + new[2])[-1500:]}")
        if kind == "DIFFERENT": print("--- source\n" + text[:3000])
CASES.close()
sys.exit(any(k[1] == "DIFFERENT" for k in COUNT) or bool(SAMPLES["DIFFERENT"]))
