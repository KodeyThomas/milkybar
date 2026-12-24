"""Bounded probes. Each command runs alone with a cap on memory, time and output."""
import os, resource, subprocess, sys, tempfile, time

BIN, KIND = sys.argv[1], sys.argv[2]
FULL = KIND == "after"
MEM = (4 if FULL else 2) << 30
SECS = 90 if FULL else 20
TEST = 'test "t" { assert(true); }\n'

def aliases(n):
    return "type A0 = u8;\n" + "".join(f"type A{i} = [A{i-1}; 1];\n" for i in range(1, n + 1))

def structs(n, beside="", first="x: u8"):
    return f"struct S0 {{ {first} }}\n" + "".join(f"struct S{i} {{ x: S{i-1}{beside} }}\n" for i in range(1, n + 1))

def value(n, first="S0 { x: 1u8 }", step=200):
    out, at, k = [f"let v0 = {first};"], 0, 0
    while at < n:
        hi = min(n, at + step)
        out.append(f"let v{k+1} = " + "".join(f"S{i} {{ x: " for i in range(hi, at, -1)) + f"v{k}" + " }" * (hi - at) + ";")
        at, k = hi, k + 1
    return " ".join(out) + f" let v = v{k};"

def cap():
    resource.setrlimit(resource.RLIMIT_AS, (MEM, MEM))
    resource.setrlimit(resource.RLIMIT_CPU, (SECS, SECS + 5))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

def run(name, source, commands):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "main.mb")
        open(path, "w").write(source)
        for command in commands:
            start = time.time()
            out = open(os.path.join(d, "out"), "w+b")
            p = subprocess.Popen([BIN, *command.split(), path], stdout=out, stderr=out, preexec_fn=cap)
            _, status, usage = os.wait4(p.pid, 0)
            code = os.waitstatus_to_exitcode(status)
            out.seek(0)
            text = out.read(4000).decode(errors="replace").strip().replace(path, "main.mb").split("\n")
            last = next((l for l in text if "error" in l or "overflow" in l or "panicked" in l or "alloc" in l), text[0] if text else "")
            print(f"{name:22} {command:34} exit {code:4} {time.time()-start:6.1f}s {usage.ru_maxrss>>10:5} MB  {last[:110]}", flush=True)

ALL = ["check", "check --all", "test", "test --interpreter"]
sizes = (1000, 4000, 20000) if FULL else (1000, 4000)
for n in sizes:
    use = f"fn f(a: S{n}) -> S{n} {{ let b = a; return b; }}\nfn g(a: S{n}, b: S{n}) -> bool {{ return f(a) == b; }}\n"
    run(f"structs {n}", structs(n) + use + TEST, ALL)
    run(f"two fields {n}", structs(n, ", y: u8") + use + TEST, ALL)
for n in ((1000, 4000, 20000, 100000) if FULL else (1000, 4000)):
    use = f"fn f(a: A{n}) -> A{n} {{ let b = a; return b; }}\nfn g(a: A{n}, b: A{n}) -> bool {{ return f(a) == b; }}\n"
    run(f"aliases {n}", aliases(n) + use + TEST, ALL)
    if FULL or n < 2000:
        run(f"generic {n}", aliases(n) + f"fn id<T>(a: T) -> T {{ return a; }}\nfn f(a: A{n}) -> A{n} {{ return id(a); }}\n" + TEST, ["check"])
for n in ((200, 1000, 2000, 5000, 20000) if FULL else (200, 1000)):
    run(f"value {n}", structs(n) + f'test "t" {{ {value(n)} let w = v; assert(w == v); }}\n', ["test", "test --interpreter"])
    run(f"property {n}", structs(n) + f"property p(a: S{n}) {{ let b = a; assert a == b; }}\n", ["check --all", "test --samples 2", "test --interpreter --samples 2"])
    run(f"property two {n}", structs(n, ", y: u8") + f"property p(a: S{n}) {{ let b = a; assert a == b; }}\n", ["check --all", "test --samples 2", "test --interpreter --samples 2"])
for n in ((200, 1000, 4000, 5000) if FULL else (200, 1000)):
    run(f"empty variant {n}", structs(n) + f'enum E {{ Full(S{n}), Empty }}\ntest "t" {{ let e = E::Empty; let ok = match e {{ E::Full(s) => false, E::Empty => true }}; assert(ok); }}\n', ALL)
OPAQUE = 'import "std/algebra.mb" as algebra;\nopaque struct O { v: u8 }\nimpl algebra::Equal for O { fn equal(a: Self, b: Self) -> bool { return a.v == b.v; } }\n'
for n in (100, 500, 1000, 2000, 4000, 8000):
    for side, beside in (("inner", ""), ("each", ", y: O")):
        run(f"equal {side} {n}", OPAQUE + structs(n, beside, "x: O") + f"fn g(a: S{n}, b: S{n}) -> bool {{ return a == b; }}\n" + TEST, ["check", "check --all"])
    run(f"equal arrays {n}", OPAQUE + aliases(n).replace("type A0 = u8", "type A0 = O") + f"fn g(a: A{n}, b: A{n}) -> bool {{ return a == b; }}\n" + TEST, ["check"])
CODEC = 'import "std/algebra.mb" as algebra;\n'
for n in (50, 200, 500, 1000, 2000):
    some = "Option::Some(x) => true, Option::None => false"
    run(f"encoded {n}", CODEC + structs(n, ", y: u8") + f"fn g(a: S{n}) -> bool {{ return match algebra::Codec::encode(a) {{ {some} }}; }}\n" + TEST, ["check", "check --all"])
    run(f"decoded {n}", CODEC + structs(n, ", y: u8") + f"fn g(w: [u8; {n+1}]) -> bool {{ let v: Option<S{n}> = algebra::Codec::decode(w); return match v {{ {some} }}; }}\n" + TEST, ["check"])
for n in ((1000, 20000, 100000) if FULL else (1000, 4000)):
    run(f"calls {n}", "fn f0() -> u8 { return 1; }\n" + "".join(f"fn f{i}() -> u8 {{ return f{i-1}(); }}\n" for i in range(1, n + 1)) + TEST, ["check", "check --all"])
    c = "const C0: S0 = S0 { x: 1u8 };\n" + "".join(f"const C{i}: S{i} = S{i} {{ x: C{i-1} }};\n" for i in range(1, 350))
    deep, top = "const K0: S0 = S0 { x: 1u8 };\n", 5250
    for k in range(1, top // 250 + 1):
        deep += f"const K{k}: S{250*k} = " + "".join(f"S{i} {{ x: " for i in range(250 * k, 250 * k - 250, -1)) + f"K{k-1}" + " }" * 250 + ";\n"
    if n == 1000:
        run(f"constants {top}", structs(top) + deep + f'test "t" {{ assert(K{top//250} == K{top//250}); }}\n', ALL)
        run("constants 349", structs(349) + c + 'test "t" { assert(C349 == C349); }\n', ALL)
