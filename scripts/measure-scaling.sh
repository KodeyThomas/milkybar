#!/usr/bin/env bash
# Measure and gate the performance fixtures of docs/single-language/01b-scaling.md on the legacy
# and the unified frontend. The report gives wall time, peak RSS, phase medians, work counts and
# output sizes. --check compares work counts and output sizes with scripts/scaling-baseline.txt,
# requires repeated runs to agree byte for byte, and exits 1 on any difference. --bless records the
# current figures instead; explain the change in its review.
#
# Usage: scripts/measure-scaling.sh [--steps "5 10 20 40 80"] [--assertions "100 400 1600"]
#        [--functions "100 400 1600"] [--runs 5] [--warmup 1] [--bin PATH] [--out FILE]
#        | [--bin PATH] [--baseline FILE] --check | --bless
# Environment: MILKYBAR_BIN, MILKYBAR_SCALING_STEPS, MILKYBAR_SCALING_RUNS,
# MILKYBAR_SCALING_WARMUP. Builds nothing; run cargo build --release first.
set -euo pipefail
export LC_ALL=C

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bin=${MILKYBAR_BIN:-target/release/milkybar}
steps=${MILKYBAR_SCALING_STEPS:-"5 10 20 40 80"}
runs=${MILKYBAR_SCALING_RUNS:-5}
warmup=${MILKYBAR_SCALING_WARMUP:-1}
assertions="100 400 1600"
functions="100 400 1600"
baseline=scripts/scaling-baseline.txt
out_file=
mode=report

while [ $# -gt 0 ]; do
    case $1 in
    --steps)
        [ $# -ge 2 ] || { echo "usage: --steps needs a list" >&2; exit 2; }
        steps=$2
        shift 2
        ;;
    --assertions)
        [ $# -ge 2 ] || { echo "usage: --assertions needs a list" >&2; exit 2; }
        assertions=$2
        shift 2
        ;;
    --functions)
        [ $# -ge 2 ] || { echo "usage: --functions needs a list" >&2; exit 2; }
        functions=$2
        shift 2
        ;;
    --baseline)
        [ $# -ge 2 ] || { echo "usage: --baseline needs a file" >&2; exit 2; }
        baseline=$2
        shift 2
        ;;
    --runs)
        [ $# -ge 2 ] || { echo "usage: --runs needs a count" >&2; exit 2; }
        runs=$2
        shift 2
        ;;
    --warmup)
        [ $# -ge 2 ] || { echo "usage: --warmup needs a count" >&2; exit 2; }
        warmup=$2
        shift 2
        ;;
    --bin)
        [ $# -ge 2 ] || { echo "usage: --bin needs a path" >&2; exit 2; }
        bin=$2
        shift 2
        ;;
    --out)
        [ $# -ge 2 ] || { echo "usage: --out needs a file" >&2; exit 2; }
        out_file=$2
        shift 2
        ;;
    --check | --bless)
        mode=${1#--}
        shift
        ;;
    *)
        echo "usage: $0 [--steps ...] [--assertions ...] [--functions ...] [--runs N] [--warmup N] [--bin PATH] [--out FILE] | [--baseline FILE] --check | --bless" >&2
        exit 2
        ;;
    esac
done

if [ ! -x "$bin" ]; then
    echo "error: $bin is missing; run 'cargo build --release -p milkybar-cli' first" >&2
    exit 2
fi
case $runs in
'' | *[!0-9]* | 0) echo "error: --runs needs a positive integer" >&2; exit 2 ;;
esac
case $warmup in
'' | *[!0-9]*) echo "error: --warmup needs a non-negative integer" >&2; exit 2 ;;
esac

if [ "$mode" = check ] && [ ! -f "$baseline" ]; then
    echo "error: $baseline is missing; record it with --bless" >&2
    exit 2
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

python3 - "$bin" "$tmp" "$mode" "$baseline" "$steps" "$assertions" "$functions" "$runs" "$warmup" >"$tmp/report" <<'PY'
import hashlib
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time

bin_path, tmp, mode, baseline_path = sys.argv[1:5]
steps, assertions, functions = ([int(n) for n in sizes.split()] for sizes in sys.argv[5:8])
runs, warmup = int(sys.argv[8]), int(sys.argv[9])
bin_path = os.path.abspath(bin_path)
baseline_path = os.path.abspath(baseline_path)
revision = subprocess.run(
    ["git", "rev-parse", "HEAD"], capture_output=True, text=True
).stdout.strip() or "unknown"
# Legacy sidecars record the output path, so a relative one keeps their size independent of $TMPDIR.
os.chdir(tmp)

WORK = [
    "line-tables",
    "reachability-traversals",
    "primitive-scans",
    "artifact-passes",
]
SIZES = [
    "files",
    "generated-bytes",
    "sidecar-bytes",
    "map-bytes",
    "artifact-bytes",
    "total-bytes",
]
COLUMNS = WORK + SIZES
GATED = {
    "steps": [5, 10, 20, 40, 80],
    "assertions": [100, 400, 1600],
    "functions": [100, 400, 1600],
}


def protocol(n, header, value, footer):
    lines = ["protocol Scaling {", *header, "    role A {}", "    role B {}", ""]
    for i in range(n):
        lines += [
            f"    step s{i} {{",
            f"        A {{ let x{i} = {value}; }}",
            f"        A -> B: x{i};",
            "    }",
            "",
        ]
    return "\n".join([*lines, *footer, "}"]) + "\n"


def legacy_steps(n):
    threat = "    threat { sessions A = 1, B = 1; network active; }"
    return protocol(n, ["    hash H = sha256;", ""], 'b"a"', [threat])


def unified_steps(n):
    return protocol(n, [], "97u8", [])


def constant_assertions(n):
    return "".join(f'test "t{i}" {{ assert({n} == {n}); }}\n' for i in range(n))


def tested_functions(n):
    return "".join(
        f"pub fn f{i}(x: u64) -> u64 {{ return x + {i}u64; }}\n"
        f'test "t{i}" {{ assert(f{i}(1u64) == {i + 1}u64); }}\n'
        for i in range(n)
    )


CASES = {
    ("steps", "legacy"): (legacy_steps, ["compile"], ["--profile", "default", "--out", "out"]),
    ("steps", "unified"): (unified_steps, ["build"], ["--unified", "--out", "out"]),
    ("assertions", "legacy"): (constant_assertions, ["lang", "test"], []),
    ("assertions", "unified"): (constant_assertions, ["test"], ["--unified"]),
    ("functions", "unified"): (tested_functions, ["check"], ["--unified", "--all"]),
}


class Run:
    def __init__(self, fixture, frontend, n):
        source, command, options = CASES[fixture, frontend]
        with open("input.mb", "w", encoding="utf-8") as f:
            f.write(source(n))
        shutil.rmtree("out", ignore_errors=True)
        argv = [bin_path, *command, "input.mb", *options]
        env = dict(os.environ, MILKYBAR_TIMING="1")
        with open("stdout", "wb") as out, open("stderr", "wb") as err:
            start = time.perf_counter()
            child = subprocess.Popen(argv, stdout=out, stderr=err, env=env)
            _, status, usage = os.wait4(child.pid, 0)
            self.elapsed = time.perf_counter() - start
        child.returncode = os.waitstatus_to_exitcode(status)
        with open("stderr", encoding="utf-8") as f:
            stderr = f.read()
        if child.returncode != 0:
            sys.exit(f"FAIL {fixture} {frontend} {n}: exit {child.returncode}\n{stderr}")
        self.peak_kib = usage.ru_maxrss // (1024 if platform.system() == "Darwin" else 1)
        self.phases, counts = {}, {}
        for line in stderr.splitlines():
            words = line.split()
            if len(words) == 4 and words[0] == "timing":
                self.phases[words[1]] = int(words[2])
            elif len(words) == 3 and words[0] == "count":
                counts[words[1]] = int(words[2])
        self.files, sizes = {}, dict.fromkeys(SIZES, 0)
        self.sidecars = self.maps = 0
        for root, _dirs, names in os.walk("out"):
            for name in names:
                path = os.path.join(root, name)
                with open(path, "rb") as f:
                    content = f.read()
                self.files[path] = hashlib.sha256(content).hexdigest()
                sizes["files"] += 1
                sizes["total-bytes"] += len(content)
                if name.endswith(".mbvm.map.json"):
                    self.maps += 1
                    sizes["map-bytes"] += len(content)
                elif name.endswith(".manifest.json") and ".mbvm." in name:
                    self.sidecars += 1
                    sizes["sidecar-bytes"] += len(content)
                elif name.endswith(".mbvm"):
                    sizes["artifact-bytes"] += len(content)
                elif name.endswith(".mb"):
                    sizes["generated-bytes"] += len(content)
        self.figures = [counts.get(name, -1) for name in WORK] + list(sizes.values())


def broken_invariants(fixture, frontend, n, run):
    tables, traversals, scans, passes = run.figures[: len(WORK)]
    found = {
        "line tables": tables,
        "reachability traversals": traversals,
        "primitive scans": scans,
        "artifact passes": passes,
        "sidecars": run.sidecars,
        "source maps": run.maps,
    }
    lowered = 3 if frontend == "unified" else 2
    if fixture == "steps":
        want = [2, 2 * n, 1, 2 * (lowered + (frontend == "unified")), 2 * n, 2]
    elif fixture == "assertions":
        want = [0, n, 1, n * lowered, 0, 0]
    else:
        want = [0, 2 * n, 1, 2 * n * lowered, 0, 0]
    for (what, count), expected in zip(found.items(), want):
        if count != expected:
            yield f"{count} {what}, want {expected}"


def read_baseline():
    rows = {}
    with open(baseline_path, encoding="utf-8") as f:
        header, *lines = [line.split() for line in f if not line.startswith("#")]
    if header != ["fixture", "frontend", "size", *COLUMNS]:
        sys.exit(f"FAIL {baseline_path}: unexpected columns")
    for fixture, frontend, n, *figures in lines:
        rows[fixture, frontend, int(n)] = [int(figure) for figure in figures]
    return rows


def gate():
    failures, measured = [], {}
    for fixture, frontend in CASES:
        for n in GATED[fixture]:
            label = f"{fixture} {frontend} {n}"
            first, second = (Run(fixture, frontend, n) for _ in range(2))
            measured[fixture, frontend, n] = first.figures
            if (first.files, first.figures) != (second.files, second.figures):
                failures.append(f"{label}: repeated runs differ")
            for broken in broken_invariants(fixture, frontend, n, first):
                failures.append(f"{label}: {broken}")
    if mode == "check":
        recorded = read_baseline()
        for key in recorded.keys() | measured.keys():
            label = " ".join(map(str, key))
            if key not in recorded or key not in measured:
                where = "measured" if key in recorded else "in the baseline"
                failures.append(f"{label}: not {where}")
                continue
            for name, was, now in zip(COLUMNS, recorded[key], measured[key]):
                if now != was:
                    kind = "regression" if now > was else "improvement"
                    failures.append(f"{label}: {name} {was} -> {now}, unreviewed {kind}")
    if failures:
        print(*(f"FAIL {failure}" for failure in sorted(failures)), sep="\n", file=sys.stderr)
        if mode == "check":
            hint = "record an intended change with scripts/measure-scaling.sh --bless"
            print(f"{hint} and explain it in its review", file=sys.stderr)
        sys.exit(1)
    if mode == "bless":
        rows = [["fixture", "frontend", "size", *COLUMNS]]
        rows += [[*map(str, key), *map(str, figures)] for key, figures in measured.items()]
        widths = [max(map(len, column)) for column in zip(*rows)]
        with open(baseline_path, "w", encoding="utf-8") as f:
            for row in rows:
                print("  ".join(cell.ljust(w) for cell, w in zip(row, widths)).rstrip(), file=f)
    print(f"scaling {mode} ok: {len(measured)} fixtures, 2 identical runs each")


def report():
    print(f"revision: {revision}")
    print(f"platform: {platform.system()} {platform.machine()} {platform.release()}")
    try:
        rustc = subprocess.run(["rustc", "--version"], capture_output=True, text=True)
        print("rustc:", rustc.stdout.strip())
    except OSError:
        pass
    print(f"binary: {bin_path}")
    print(f"warmup runs excluded: {warmup}; measured runs per size: {runs}")
    phase_lines = []
    for fixture, sizes in (
        ("steps", steps),
        ("assertions", assertions),
        ("functions", functions),
    ):
        titles = [name for name in COLUMNS if fixture == "steps" or name in WORK]
        print()
        print(f"| {fixture.capitalize()} | Frontend | Median | Min | Max | Peak RSS |", end="")
        print("".join(f" {title} |" for title in titles))
        print("|---:|---|" + "---:|" * (4 + len(titles)))
        for n in sizes:
            for frontend in (frontend for kind, frontend in CASES if kind == fixture):
                for _ in range(warmup):
                    Run(fixture, frontend, n)
                measured = [Run(fixture, frontend, n) for _ in range(runs)]
                times = [run.elapsed * 1000 for run in measured]
                peak = statistics.median(run.peak_kib for run in measured)
                print(
                    f"| {n} | {frontend} | {statistics.median(times):.1f} ms | "
                    f"{min(times):.1f} ms | {max(times):.1f} ms | {peak:.0f} KiB |",
                    end="",
                )
                print("".join(f" {figure} |" for figure in measured[-1].figures[: len(titles)]))
                phases = (
                    f"{phase} {statistics.median(run.phases[phase] for run in measured):.0f} ms"
                    for phase in measured[-1].phases
                )
                phase_lines.append(f"  {fixture} {n} {frontend}: {', '.join(phases)}")
    print("\nphase medians:")
    print(*phase_lines, sep="\n")


if mode == "report":
    report()
else:
    gate()
PY

cat "$tmp/report"
if [ -n "$out_file" ]; then
    cp "$tmp/report" "$out_file"
fi
