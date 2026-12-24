"""Bounded probes of types that hold the one before twice, and what each binary prints for examples."""
import os, resource, subprocess, sys, tempfile, time

BIN, KIND = sys.argv[1], sys.argv[2]
NEW = KIND == "new"
MEM, SECS = (4 if NEW else 2) << 30, 60 if NEW else 20

def cap():
    resource.setrlimit(resource.RLIMIT_AS, (MEM, MEM))
    resource.setrlimit(resource.RLIMIT_CPU, (SECS, SECS + 5))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

def run(name, source, commands, show=False):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "main.mb")
        open(path, "w").write(source)
        for command in commands:
            start = time.time()
            with open(os.path.join(d, "out"), "w+b") as out:
                p = subprocess.Popen([BIN, *command.split(), path], stdout=out, stderr=out, preexec_fn=cap)
                _, status, usage = os.wait4(p.pid, 0)
                out.seek(0)
                text = out.read(60000).decode(errors="replace").replace(path, "main.mb").strip().split("\n")
            code = os.waitstatus_to_exitcode(status)
            shown = [l for l in text if "error" in l or " -> " in l or "panicked" in l or "alloc" in l]
            print(f"{KIND} {name:18} {command:36} exit {code:4} {time.time()-start:6.1f}s {usage.ru_maxrss>>10:5} MB  {len(shown)} lines", flush=True)
            for line in shown[: 12 if show else 1]:
                print("      ", line.strip()[:240])

def doubling(n, held="S#", first="x: u8"):
    text = f"struct S0 {{ {first} }}\n"
    for i in range(1, n + 1):
        h = held.replace("#", str(i - 1))
        text += f"struct S{i} {{ a: {h}, b: {h} }}\n"
    return text

LEVELS = (14, 18, 40, 63, 64, 65, 66, 100, 5000) if NEW else (10, 14, 18)
for n in LEVELS:
    use = f"fn f(s: S{n}) -> S{n} {{ let t = s; return t; }}\n"
    run(f"checked {n}", doubling(n) + use, ["check"])
    secret = doubling(n, first="p: u8, k: secret u8")
    if n <= 100:
        reads = f"fn r(s: S{n}) -> u8 {{ if s{'.b' * n}.p == 0u8 {{ return 1u8; }} return 2u8; }}\nfn c(s: S{n}) -> u8 {{ return r(s); }}\n"
        run(f"called {n}", secret + reads, ["check"], show=NEW)
    run(f"empty arrays {n}", doubling(n, "[S#; 0]") + use, ["check --all"])
    run(f"drawn {n}", doubling(n, "[S#; 0]") + use + f"property p(s: S{n}) {{ let t = f(s); assert true; }}\n", ["test --samples 2", "test --interpreter --samples 2"])
for n in ((8, 10, 12, 14) if NEW else (8, 10, 12)):
    # The names that supplied functions reach are still copied for each of them.
    run(f"equal {n}", doubling(n) + f"fn e(a: S{n}, b: S{n}) -> bool {{ return a == b; }}\n", ["check"])

def fields(entry, n=130):
    return ", ".join(entry(i) for i in range(1, n + 1))

for read in (127, 128, 130):
    source = f"""struct W {{ {fields(lambda i: f"f{i}: u8")} }}
fn reads(w: W) -> u8 {{ if w.f{read} == 0u8 {{ return 1u8; }} return 2u8; }}
fn caller(k: secret u8) -> u8 {{ return reads(W {{ {fields(lambda i: f"f{i}: " + ("k" if i == 128 else "0u8"))} }}); }}
"""
    run(f"f128 held, f{read}", source, ["check", "check --json", "audit"], show=True)
source = f"""import "std/algebra.mb" as algebra;
opaque struct O {{ v: u8 }}
impl algebra::Equal for O {{ fn equal(a: Self, b: Self) -> bool {{ if a.v == b.v {{ return true; }} return false; }} }}
struct Mid {{ {fields(lambda i: f"f{i}: u8", 126)}, p1: O, k2: secret O }}
struct Out {{ m: Mid }}
fn g(a: Out, b: Out) -> bool {{ return a == b; }}
"""
run("mixed siblings", source, ["check", "audit"], show=True)
