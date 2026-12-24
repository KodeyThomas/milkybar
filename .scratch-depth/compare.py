"""Runs two binaries on the same programs and compares all that they print, and their exit codes."""
import collections, concurrent.futures, os, random, re, resource, subprocess, sys, tempfile

OLD, NEW, ROOT, COUNT, FIRST = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
SEED = "0x" + "07" * 32

def cap():
    resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (40, 45))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

SPENT = collections.Counter()

def run(binary, args, cwd):
    p = subprocess.Popen([binary, *args], cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=cap)
    # Both pipes are read to their end before the exit code and the time are taken.
    with concurrent.futures.ThreadPoolExecutor(1) as other:
        err = other.submit(p.stderr.read)
        out = p.stdout.read()
        err = err.result()
    _, status, usage = os.wait4(p.pid, 0)
    p.returncode = os.waitstatus_to_exitcode(status)
    SPENT[binary, args[0]] += usage.ru_utime + usage.ru_stime
    return p.returncode, out, err

def findings(out):
    """The ways in an output, and its other parts without the names on the ways and without counts."""
    text = out.decode(errors="replace")
    way = r"(note: |flow: |\"message\":\")((?:possible flow, [^:]*: )?[^\n\"]* -> )(the [^\n\"]*)"
    ways = [before + end for _, before, end in re.findall(way, text)]
    text = re.sub(way, r"\1\3", text)
    text = re.sub(r"\d+ secrecy error", "N secrecy error", text)
    text = re.sub(r"\"errors\":\d+", '"errors":N', text)
    blocks = re.split(r"\n(?=error|warning|\{|[a-z]+: |\d|N )", text)
    return ways, list(dict.fromkeys(blocks))

def renamed(old, new):
    """Whether two outputs differ only in the names on possible ways, and in how many there are."""
    (before, old), (after, new) = findings(old), findings(new)
    exact = [w for w in after if not w.startswith("possible")]
    return old == new and set(exact) <= set(before) and len(exact) < len(after) <= len(before)

class Program:
    """A random program whose types nest a few levels, with labels on some of the fields."""
    def __init__(self, seed):
        self.r = r = random.Random(seed)
        self.structs, self.out, self.funcs = [], [], []
        self.opaque = r.random() < 0.35
        if self.opaque:
            self.out.append('import "std/algebra.mb" as algebra;\nopaque struct O { v: u8 }\nimpl algebra::Equal for O { fn equal(a: Self, b: Self) -> bool { return a.v == b.v; } }')
        for i in range(r.randint(2, 6)):
            wide = r.random() < 0.3
            fields = []
            for k in range(r.randint(120, 140) if wide else r.randint(1, 5)):
                ty = "u8" if wide and r.random() < 0.97 else self.type(i)
                fields.append((f"f{k}", ty, self.label(0.03 if wide else 0.2)))
            self.structs.append(fields)
            self.out.append(f"struct T{i} {{ " + ", ".join(f"{n}: {l}{t}" for n, t, l in fields) + " }")
        if r.random() < 0.4:
            self.out.append(f"enum E {{ Full({self.type(len(self.structs))}), Pair(u8, {self.type(len(self.structs))}), Empty }}")
        for i in range(r.randint(2, 6)):
            self.function(i)

    def label(self, p):
        x = self.r.random()
        return "secret " if x < p else "public " if x < 1.4 * p else ""

    def type(self, below):
        r, x = self.r, self.r.random()
        if below and x < 0.55:
            return f"T{r.randrange(below)}"
        if x < 0.7:
            return f"[{self.type(below)}; {r.randint(1, 3)}]"
        if self.opaque and x < 0.78:
            return "O"
        return r.choice(["u8", "u8", "u64", "bool"])

    def path(self, name, ty):
        """A path from a value of `ty` to a scalar, or to where it stops."""
        r = self.r
        while True:
            if ty[0] == "T":
                n, ty, _ = r.choice(self.structs[int(ty[1:])])
                name += f".{n}"
            elif ty[0] == "[":
                inner, count = ty[1:-1].rsplit("; ", 1)
                name, ty = f"{name}[{r.randrange(int(count))}]", inner
            else:
                return name, ty
            if r.random() < 0.08:
                return name, ty

    def function(self, i):
        r = self.r
        most = f"T{len(self.structs) - 1}"
        params = [(f"p{k}", most if r.random() < 0.5 else self.type(len(self.structs)), self.label(0.2)) for k in range(r.randint(1, 3))]
        known, body = [(n, t, False) for n, t, _ in params], []
        for k in range(r.randint(3, 14)):
            name, ty, _ = r.choice(known)
            at, end = self.path(name, ty)
            x = r.random()
            if x < 0.2:
                body.append(f"let mut v{k}: {self.label(0.15)}{end} = {at};")
                known.append((f"v{k}", end, True))
            elif x < 0.42 and end in ("u8", "u64"):
                body.append(f"if {at} == 1{end} {{ return {r.randint(0, 9)}u8; }}")
            elif x < 0.5 and end == "bool":
                body.append(f"if {at} {{ return 3u8; }}")
            elif x < 0.6:
                other = [n for n, t, _ in known if t == ty]
                if self.opaque and r.random() < 0.3:
                    body.append(f"let e{k} = algebra::Codec::encode({name});")
                body.append(f"let q{k} = {r.choice(other)} == {name};")
                if r.random() < 0.5:
                    body.append(f"if q{k} {{ return 4u8; }}")
            elif x < 0.75:
                mutable = [(n, t) for n, t, m in known if m]
                if mutable:
                    to, want = self.path(*r.choice(mutable))
                    values = [v for v, t in (self.path(n, t) for n, t, _ in known for _ in range(6)) if t == want]
                    if values:
                        body.append(f"{to} = {r.choice(values)};")
            elif self.funcs:
                callee, wants = r.choice(self.funcs)
                args = []
                for want in wants:
                    values = [v for v, t in (self.path(n, t) for n, t, _ in known for _ in range(8)) if t == want]
                    values += [n for n, t, _ in known if t == want]
                    if values:
                        args.append(r.choice(values))
                if len(args) == len(wants):
                    body.append(f"let c{k} = {callee}({', '.join(args)});")
                    known.append((f"c{k}", "u8", False))
        name, ty, _ = r.choice(known)
        at, end = self.path(name, ty)
        body.append(f"return {at};" if end == "u8" else "return 0u8;")
        self.out.append(f"fn g{i}({', '.join(f'{n}: {l}{t}' for n, t, l in params)}) -> {self.label(0.15)}u8 {{\n  " + "\n  ".join(body) + "\n}")
        self.funcs.append((f"g{i}", [t for _, t, _ in params]))

    def text(self):
        return "\n".join(self.out) + '\ntest "t" { assert(true); }\n'

def compared(name, args, cwd):
    old, new = run(OLD, args, cwd), run(NEW, args, cwd)
    if old[0] in (-9, -24):
        return name, args[0], "old hit a cap", None
    codes = set(w.split("]")[0] for w in old[2].decode(errors="replace").split("[")[1:] if w[:1] in "LMV" and w[1:5].isdigit())
    if old[0] == new[0] and old != new and all(a == b or renamed(a, b) for a, b in zip(old[1:], new[1:])):
        return name, args[0], "possible ways named", codes
    if old != new:
        return name, args, "DIFFERS", (old, new)
    return name, args[0], old[0], codes

COMMANDS = [["check"], ["check", "--all"], ["check", "--json"], ["audit"], ["inspect", "--ir"], ["test"], ["test", "--interpreter"], ["test", "--samples", "3", "--seed", SEED]]
with tempfile.TemporaryDirectory() as d:
    files = subprocess.run(["git", "ls-files", "*.mb"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    jobs = [(f, [*c, f], ROOT) for f in files for c in COMMANDS]
    for seed in range(FIRST, FIRST + COUNT):
        path = os.path.join(d, f"r{seed}.mb")
        open(path, "w").write(Program(seed).text())
        jobs += [(f"random {seed}", [*c, path], d) for c in COMMANDS]
    print(f"{len(files)} files and {COUNT} random programs, {len(jobs)} runs of each binary", flush=True)
    results, codes, bad = collections.Counter(), collections.Counter(), []
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        for name, args, result, more in pool.map(lambda j: compared(*j), jobs):
            kind = "random" if name.startswith("random") else "file"
            if result == "DIFFERS":
                bad.append((name, args, more))
            else:
                results[kind, args, result] += 1
                for code in more or ():
                    codes[kind, code] += 1
    for key, n in sorted(results.items(), key=str):
        print(*key, n)
    print("codes:", ", ".join(f"{k} {c}: {n}" for (k, c), n in sorted(codes.items())))
    for command in sorted({c for _, c in SPENT}):
        print(f"processor time of {command}: old {SPENT[OLD, command]:.1f}s, new {SPENT[NEW, command]:.1f}s")
    print(f"{len(bad)} runs differ")
    for name, args, (old, new) in bad[:12]:
        print("=" * 20, name, args, "exit", old[0], new[0])
        for a, b in ((old[1], new[1]), (old[2], new[2])):
            a, b = a.decode(errors="replace").split("\n"), b.decode(errors="replace").split("\n")
            shown = 0
            for x, y in zip(a + [""] * len(b), b + [""] * len(a)):
                if x != y and shown < 6:
                    print("  old:", x[:300]); print("  new:", y[:300]); shown += 1
        if name.startswith("random"):
            print(Program(int(name.split()[1])).text()[:3000])
    sys.exit(bool(bad))
