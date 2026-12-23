import json
import os
import re
import subprocess
import sys
import tempfile

capabilities_rev, tooling_rev = sys.argv[1:]
failures = []


def page(rev, name):
    return subprocess.check_output(["git", "show", f"{rev}:docs/single-language/{name}"], text=True)


def blocks(text, lang):
    return re.findall(rf"^```{lang}\n(.*?)^```$", text, re.M | re.S)


def run(command, code, contains=(), matches=()):
    env = dict(os.environ, PATH=f"{os.getcwd()}/target/release:{os.environ['PATH']}")
    script = f"mb=target/release/milkybar\nout={out}\n{command}\n"
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env)
    print(f"$ {command}\n[exit {r.returncode}]\n{r.stdout}--- stderr\n{r.stderr}", flush=True)
    wrong = []
    if r.returncode != code:
        wrong.append(f"exit {r.returncode}, expected {code}")
    wrong += [f"stdout lacks {s!r}" for s in contains if s not in r.stdout]
    wrong += [f"stdout does not match {p!r}" for p in matches if not re.search(p, r.stdout, re.M)]
    failures.extend(f"{command}: {w}" for w in wrong)
    return r


def expect(what, ok):
    print(f"{'ok' if ok else 'MISMATCH'}: {what}", flush=True)
    if not ok:
        failures.append(what)


out = tempfile.mkdtemp()

print("=== #508 14a-capabilities.md", capabilities_rev, flush=True)
setup = ("cargo ", "mb=", "out=")
commands = [
    line.strip()
    for block in blocks(page(capabilities_rev, "14a-capabilities.md"), "sh")
    for line in block.splitlines()
    if line.strip() and not line.startswith(setup)
]
stages = [f"{s}: passed\n" for s in ("parse", "resolve", "type", "effects", "secrecy")]
expected = [
    (0, stages, []),
    (0, ["ok: small_cap (all 256 case(s) of `x: u8`)"], []),
    (0, ["  verify Server: PASS"], []),
    (0, [], []),
    (0, ["  verify Server: PASS"], []),
    (2, [], [r"secrecy Prover\.x +HOLDS", r"soundness Verifier accepts => knows Prover\.x +HOLDS",
             r"agreement Verifier accepts with Prover on .* VIOLATED"]),
    (1, ["  [submit] Client -> Server send enabled: 00  (TAMPERED, sent 01)", "  verify Server: FAIL"], []),
    (0, [], []),
]
for c in commands:
    print("listed:", c)
expect(f"14a lists {len(expected)} commands", len(commands) == len(expected))
for command, (code, contains, matches) in zip(commands, expected):
    run(command, code, contains, matches)

print("=== #509 14c-tooling-contracts.md", tooling_rev, flush=True)
tooling = page(tooling_rev, "14c-tooling-contracts.md")
[gate] = blocks(tooling, "python")
with open("gate.py", "w") as f:
    f.write(gate)
[example] = [b for b in blocks(tooling, "sh") if "gate.py" in b]
mutate, invoke = example.strip().splitlines()
[shown] = [b.strip() for b in blocks(tooling, "text") if b.startswith("p.mb:")]

r = run("python3 gate.py examples/unified/small_cap.mb", 0)
expect("passing gate prints nothing", r.stdout == "")
run(mutate, 0)
r = run(invoke, 1)
expect("failing gate prints exactly the documented line", r.stdout.strip() == shown)
r = run("python3 gate.py absent.mb", 1, contains=["-: error[L0463]"])

[record] = [json.loads(b) for b in blocks(tooling, "json") if '"property"' in b]
r = run("milkybar test p.mb --json", 1)
records = [json.loads(line) for line in r.stdout.splitlines()]
expect("documented property record equals the emitted one", record in records)

[scan_lines] = blocks(tooling, "jsonl")
r = run("milkybar scan --json examples/corpus/vacuous_corrupt_goal.mb", 0)
expect("documented scan lines equal the emitted ones", r.stdout == scan_lines)
[jq] = [b.strip() for b in blocks(tooling, "sh") if "jq -r" in b]
run(jq, 0, contains=["37: VACUOUS secrecy Prover.x", "38: VACUOUS agreement"])

print("=== result")
for f in failures:
    print("MISMATCH:", f)
print(f"{len(failures)} mismatch(es)")
sys.exit(1 if failures else 0)
