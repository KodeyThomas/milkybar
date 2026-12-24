"""Sorts every difference between the verdicts of two builds into a category."""
import collections, concurrent.futures, json, os, random, re, resource, shutil, subprocess, sys, tempfile

OLD, NEW, ROOT = sys.argv[1:4]
here = os.path.dirname(os.path.abspath(__file__))
text = open(os.path.join(here, "compare.py")).read()
exec(text[text.index("class Program:"):text.index("def compared(")])
PROTOCOL = open(os.path.join(ROOT, "examples/checks/paired_echo.mb")).read()

def cap():
    if sys.platform != "linux":
        return
    resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (40, 45))

def run(binary, args, cwd):
    p = subprocess.run([binary, *args], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, preexec_fn=cap)
    return p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")

def place(site):
    return site and (site.get("path"), site.get("start"), site.get("end"))

def finding(d):
    """All that a finding says but for the names of the parts on its way."""
    sinks = tuple((r["message"].rsplit(" -> ", 1)[-1], place(r)) for r in d.get("related") or ())
    return d.get("code"), d.get("severity"), d.get("message"), place(d.get("site")), d.get("stage"), d.get("help"), sinks

def way(d):
    return tuple(r["message"] for r in d.get("related") or ())

def check(binary, path, cwd):
    code, out, _ = run(binary, ["check", "--json", path], cwd)
    found = [json.loads(l) for l in out.splitlines() if '"kind":"diagnostic"' in l]
    return code, found

def two(which, held):
    held = dict(held)
    s = "struct W { " + ", ".join(f"f{i}: u8" for i in range(1, 131)) + " }\n"
    s += "fn reads(w: W) -> u8 { if w.f130 == 0u8 { return 1u8; } return 2u8; }\n"
    s += "fn mid(a: u8, b: u8) -> u8 { return reads(W { " + ", ".join(f"f{i}: {held.get(i, '0u8')}" for i in range(1, 131)) + " }); }\n"
    if "first" in which: s += "fn first(k: secret u8) -> u8 { return mid(k, 0u8); }\n"
    if "second" in which: s += "fn second(k: secret u8) -> u8 { return mid(0u8, k); }\n"
    return s

def record(binary, name, source, root):
    with tempfile.TemporaryDirectory() as out:
        code, a, b = run(binary, ["--root", root, "--source", source, "--out", os.path.join(out, "c.json"), "--engine-binary", "/bin/true", "--commit", "0" * 40, "--budget", "1"], root)
        text = (a + b).replace(out, "OUT")
        count = re.search(r"(\d+) diagnostic", text)
        return code, text, count and int(count[1])

with tempfile.TemporaryDirectory() as d:
    files = subprocess.run(["git", "ls-files", "*.mb"], cwd=ROOT, capture_output=True, text=True).stdout.split()[: int(os.environ.get("FILES", 100_000))]
    jobs = [("tracked " + f, f, ROOT) for f in files]
    recorded = [("tracked " + f, f, ROOT) for f in files]
    for held in (((127, "a"), (128, "b"), (129, "a")), ((127, "a"), (130, "b"))):
        for which in (("first",), ("second",), ("first", "second")):
            name = f"callers{len(held)}_{'_'.join(which)}.mb"
            open(os.path.join(d, name), "w").write(two(which, held))
            jobs.append((name, name, d))
    LAST = int(os.environ.get("LAST", 502_000))
    for seed in range(500_000, LAST):
        source = Program(seed).text()
        open(os.path.join(d, f"r{seed}.mb"), "w").write(source)
        jobs.append((f"random {seed}", f"r{seed}.mb", d))
        if "import" not in source:
            open(os.path.join(d, f"p{seed}.mb"), "w").write(source + PROTOCOL)
            recorded.append((f"random {seed}", f"p{seed}.mb", d))
    lists = collections.defaultdict(list)
    counts = collections.Counter()
    def compare(job):
        name, path, cwd = job
        return name, check(OLD, path, cwd), check(NEW, path, cwd)
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        for name, (oc, old), (nc, new) in pool.map(compare, jobs):
            kind = name.split()[0] if " " in name else "callers"
            counts[kind, "programs"] += 1
            counts[kind, "refused by main"] += oc != 0
            counts[kind, "findings on main"] += len(old); counts[kind, "findings on the branch"] += len(new)
            if oc < 0 or nc < 0: lists["a build hit a cap"].append(name); continue
            if oc != 0 and nc == 0: lists["refused by main, accepted by the branch"].append(name)
            if oc == 0 and nc != 0: lists["accepted by main, refused by the branch"].append(name)
            if oc != nc: lists["another exit code"].append(name)
            a, b = [finding(x) for x in old], [finding(x) for x in new]
            if a and b:
                for at, what in enumerate(("code", "severity", "message", "position", "stage", "help", "sink")):
                    if a[0][at] != b[0][at]: lists[f"first error: another {what}"].append(name)
            if set(a) - set(b): lists["a finding of main is absent"].append((name, sorted(set(a) - set(b), key=str)[:2]))
            if set(b) - set(a): lists["a finding is new"].append((name, sorted(set(b) - set(a), key=str)[:2]))
            if list(dict.fromkeys(a)) != list(dict.fromkeys(b)): lists["another order"].append(name)
            if len(a) != len(b):
                lists["fewer or more copies of a finding"].append((name, len(a), len(b)))
                extra = collections.Counter(b) - collections.Counter(a)
                if extra: lists["more copies than main"].append(name)
            exact = [x for x in new if not any(m.startswith("possible flow") for m in way(x))]
            if {(finding(x), way(x)) for x in exact} - {(finding(x), way(x)) for x in old}: lists["other names without `possible flow`"].append(name)
            if [way(x) for x in old] != [way(x) for x in new] or [finding(x) for x in old] != [finding(x) for x in new]: counts[kind, "programs with a renamed or merged finding"] += 1
            if kind == "callers": print(name, "main:", [way(x)[0] for x in old], "branch:", [way(x)[0] for x in new], "exit", oc, nc)
    for key, n in sorted(counts.items()): print(*key, n)
    print("== categories")
    for what in ("a build hit a cap", "refused by main, accepted by the branch", "accepted by main, refused by the branch", "another exit code", *(f"first error: another {w}" for w in ("code", "severity", "message", "position", "stage", "help", "sink")), "a finding of main is absent", "a finding is new", "another order", "more copies than main", "fewer or more copies of a finding", "other names without `possible flow`"):
        print(f"{len(lists[what]):6} {what}", lists[what][:12] if lists[what] else "")
    def both(job):
        name, path, cwd = job
        return name, record(OLD + "-record", name, path, cwd), record(NEW + "-record", name, path, cwd)
    print("== milkybar-record")
    kinds, texts, changed = collections.Counter(), collections.Counter(), []
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        for name, old, new in pool.map(both, recorded):
            kind = name.split()[0]
            kinds[kind, "refused with a count" if old[2] else "other refusal" if old[0] else "recorded"] += 1
            kinds[kind, "count above 1"] += bool(old[2] and old[2] > 1)
            texts[kind, re.sub(r"\d+", "N", old[1].strip().split("\n")[0])[:110]] += 1
            if old != new: changed.append((name, old[0], old[2], new[0], new[2]))
    for key, n in sorted(kinds.items()): print(*key, n)
    for key, n in texts.most_common(12): print("  ", n, *key)
    print(len(changed), "with another exit code, text or count", changed[:12])
