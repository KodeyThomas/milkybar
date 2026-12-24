"""Bounded probes of the functions that the language supplies for nested types."""
import os, resource, subprocess, sys, tempfile, time

BIN, KIND = sys.argv[1], sys.argv[2]
FULL = KIND == "new"
MEM, SECS = (4 if FULL else 2) << 30, 90 if FULL else 30

def cap():
    resource.setrlimit(resource.RLIMIT_AS, (MEM, MEM))
    resource.setrlimit(resource.RLIMIT_CPU, (SECS, SECS + 5))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

STOPPED = set()

def run(name, n, source, commands=("check",)):
    if name in STOPPED:
        return
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "main.mb")
        open(path, "w").write(source)
        for command in commands:
            start = time.time()
            with open(os.path.join(d, "out"), "w+b") as out:
                p = subprocess.Popen([BIN, *command.split(), path], stdout=out, stderr=out, preexec_fn=cap)
                _, status, usage = os.wait4(p.pid, 0)
                out.seek(0)
                text = out.read(20000).decode(errors="replace").strip().split("\n")
            code = os.waitstatus_to_exitcode(status)
            shown = next((l for l in text if "error" in l or "panicked" in l or "alloc" in l), "passed" if code == 0 else "")
            print(f"{KIND:8} {name:16} {n:6} {command:26} exit {code:4} {time.time()-start:6.1f}s {usage.ru_maxrss>>10:5} MB  {shown[:110]}", flush=True)
            if code < 0:
                STOPPED.add(name)

def chain(n, beside="", first="x: u8"):
    return f"struct S0 {{ {first} }}\n" + "".join(f"struct S{i} {{ x: S{i-1}{beside} }}\n" for i in range(1, n + 1))

def doubling(n, first="x: u8"):
    return f"struct S0 {{ {first} }}\n" + "".join(f"struct S{i} {{ a: S{i-1}, b: S{i-1} }}\n" for i in range(1, n + 1))

ALGEBRA = 'import "std/algebra.mb" as algebra;\n'
OPAQUE = ALGEBRA + "opaque struct O { v: u8 }\nimpl algebra::Equal for O { fn equal(a: Self, b: Self) -> bool { return a.v == b.v; } }\n"
BRANCH = ALGEBRA + "opaque struct O { v: u8 }\nimpl algebra::Equal for O { fn equal(a: Self, b: Self) -> bool { if a.v == b.v { return true; } return false; } }\n"
SOME = "Option::Some(x) => true, Option::None => false"
TWICE = 'test "t" { let v: Option<[u8; 1]> = algebra::Codec::encode(1u8); assert(true); }\n'

for n in (10, 25, 50, 100) + ((200, 400, 640) if FULL else ()):
    run("encoded", n, ALGEBRA + chain(n, ", y: u8") + f"fn g(a: S{n}) -> bool {{ return match algebra::Codec::encode(a) {{ {SOME} }}; }}\n", ("check", "check --all") if FULL else ("check",))
    run("decoded", n, ALGEBRA + chain(n, ", y: u8") + f"fn g(w: [u8; {n+1}]) -> bool {{ let v: Option<S{n}> = algebra::Codec::decode(w); return match v {{ {SOME} }}; }}\n")
for n in (250, 500, 1000, 2000) + ((4000, 8000, 20000) if FULL else ()):
    use = f"fn g(a: S{n}, b: S{n}) -> bool {{ return a == b; }}\n"
    run("equal inner", n, OPAQUE + chain(n, "", "x: O") + use)
    run("equal each", n, OPAQUE + chain(n, ", y: O", "x: O") + use)
    run("equal branches", n, BRANCH + chain(n, ", y: O", "x: O") + use)
for n in (500, 1000, 2000) + ((4000, 8000) if FULL else ()):
    aliases = "type A0 = O;\n" + "".join(f"type A{i} = [A{i-1}; 1];\n" for i in range(1, n + 1))
    run("equal arrays", n, OPAQUE + aliases + f"fn g(a: A{n}, b: A{n}) -> bool {{ return a == b; }}\n")
for n in (8, 12, 16) + ((40, 64, 2000) if FULL else ()):
    run("equal twice", n, OPAQUE + doubling(n, "x: O") + f"fn g(a: S{n}, b: S{n}) -> bool {{ return a == b; }}\n")
