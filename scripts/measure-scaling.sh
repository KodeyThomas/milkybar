#!/usr/bin/env bash
# PERF1: reproducible compile benchmarks for docs/single-language/01b-scaling.md.
# Generates, for each step count, a protocol with `hash H = sha256;`, two empty
# roles A and B, and N steps; step i binds a fresh x_i to b"a" in A and sends it
# to B. Each size is compiled once to warm up (excluded), then `runs` times with
# the default profile; the report gives the median wall time, min and max, the
# median peak RSS, phase medians from MILKYBAR_TIMING, and deterministic output
# sizes. Wall time is for investigation; output counts and bytes are the
# deterministic gate. --check compiles 5 and 10 steps twice and requires
# byte-identical outputs with exactly 2N entry sidecars, two source maps, two
# line tables and 2N reachability traversals.
#
# Usage: scripts/measure-scaling.sh [--steps "5 10 20 40"] [--runs 5]
#        [--warmup 1] [--bin PATH] [--out FILE] | --check
# Environment: MILKYBAR_BIN, MILKYBAR_SCALING_STEPS, MILKYBAR_SCALING_RUNS,
# MILKYBAR_SCALING_WARMUP. Builds nothing; run cargo build --release first.
set -euo pipefail
export LC_ALL=C

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bin=${MILKYBAR_BIN:-target/release/milkybar}
steps=${MILKYBAR_SCALING_STEPS:-"5 10 20 40"}
runs=${MILKYBAR_SCALING_RUNS:-5}
warmup=${MILKYBAR_SCALING_WARMUP:-1}
out_file=
check=0

while [ $# -gt 0 ]; do
    case $1 in
    --steps)
        [ $# -ge 2 ] || { echo "usage: --steps needs a list" >&2; exit 2; }
        steps=$2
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
    --check)
        check=1
        steps="5 10"
        runs=2
        warmup=0
        shift
        ;;
    *)
        echo "usage: $0 [--steps ...] [--runs N] [--warmup N] [--bin PATH] [--out FILE] | --check" >&2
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

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

python3 - "$bin" "$tmp" "$steps" "$runs" "$warmup" "$check" >"$tmp/report" <<'PY'
import hashlib
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time

bin_path, tmp, steps_arg, runs, warmup, check = (
    sys.argv[1],
    sys.argv[2],
    sys.argv[3].split(),
    int(sys.argv[4]),
    int(sys.argv[5]),
    sys.argv[6] == "1",
)
revision = subprocess.run(
    ["git", "rev-parse", "HEAD"], capture_output=True, text=True
).stdout.strip() or "unknown"


def fixture(n, path):
    lines = ["protocol Scaling {", "    hash H = sha256;", "", "    role A {}", "    role B {}", ""]
    for i in range(n):
        lines += [
            f"    step s{i} {{",
            f'        A {{ let x{i} = b"a"; }}',
            f"        A -> B: x{i};",
            "    }",
            "",
        ]
    lines += ["    threat { sessions A = 1, B = 1; network active; }", "}"]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def run(argv, env):
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.dup2(out_w, 1)
        os.dup2(err_w, 2)
        os.close(out_r)
        os.close(out_w)
        os.close(err_r)
        os.close(err_w)
        try:
            os.execve(argv[0], argv, env)
        except OSError:
            os._exit(127)
    os.close(out_w)
    os.close(err_w)
    data = b""
    err = b""
    for fd, acc in ((out_r, "out"), (err_r, "err")):
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        os.close(fd)
        if acc == "out":
            data = b"".join(chunks)
        else:
            err = b"".join(chunks)
    _, status, usage = os.wait4(pid, 0)
    return os.waitstatus_to_exitcode(status), data.decode(), err.decode(), usage


def compile_once(n, out_dir, env):
    shutil.rmtree(out_dir, ignore_errors=True)
    start = time.perf_counter()
    rc, stdout, stderr, usage = run(
        [bin_path, "compile", f"{tmp}/scaling{n}.mb", "--profile", "default", "--out", out_dir],
        env,
    )
    return rc, time.perf_counter() - start, stdout, stderr, usage.ru_maxrss


def snapshot(out_dir):
    files = {}
    for root, _dirs, names in os.walk(out_dir):
        for name in names:
            path = os.path.join(root, name)
            with open(path, "rb") as f:
                files[os.path.relpath(path, out_dir)] = hashlib.sha256(f.read()).hexdigest()
    return files


def output_stats(out_dir):
    total = sidecars = maps = artifacts = generated = 0
    for root, _dirs, names in os.walk(out_dir):
        for name in names:
            size = os.path.getsize(os.path.join(root, name))
            total += size
            if name.endswith(".manifest.json") and ".mbvm." in name:
                sidecars += size
            elif name.endswith(".mbvm.map.json"):
                maps += size
            elif name.endswith(".mbvm"):
                artifacts += size
            elif name.endswith(".mb"):
                generated += size
    return total, sidecars, maps, artifacts, generated


def phases(stderr):
    found = {}
    for line in stderr.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0] == "timing" and parts[3] == "ms" and parts[2].isdigit():
            found[parts[1]] = int(parts[2])
    return found


env = dict(os.environ, MILKYBAR_TIMING="1")
failures = []

if check:
    for n in map(int, steps_arg):
        fixture(n, f"{tmp}/scaling{n}.mb")
        seen = None
        for _ in range(runs):
            rc, _elapsed, _stdout, stderr, _rss = compile_once(n, f"{tmp}/check{n}", env)
            if rc != 0:
                failures.append(f"{n} steps: compile exited {rc}")
                break
            counts = [line for line in stderr.splitlines() if line.startswith("count ")]
            want = ["count line-tables 2", f"count reachability-traversals {2 * n}"]
            if counts != want:
                failures.append(f"{n} steps: work counts {counts}, want {want}")
            files = snapshot(f"{tmp}/check{n}")
            if seen is None:
                seen = files
            elif files != seen:
                failures.append(f"{n} steps: repeated compiles differ")
                break
            map_count = sum(1 for name in files if name.endswith(".mbvm.map.json"))
            if map_count != 2:
                failures.append(f"{n} steps: {map_count} source maps, want 2")
            sidecar_count = sum(1 for name in files if ".mbvm." in name) - map_count
            if sidecar_count != 2 * n:
                failures.append(f"{n} steps: {sidecar_count} sidecars, want {2 * n}")
            if len(files) != 2 * n + 6:
                failures.append(f"{n} steps: {len(files)} files, want {2 * n + 6}")
    if failures:
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        sys.exit(1)
    print(f"scaling check ok: steps {steps_arg}, {runs} byte-identical compiles each")
    sys.exit(0)

print(f"revision: {revision}")
print(f"platform: {platform.system()} {platform.machine()} {platform.release()}")
try:
    print("rustc:", subprocess.run(["rustc", "--version"], capture_output=True, text=True).stdout.strip())
except OSError:
    pass
print(f"binary: {bin_path}")
print(f"warmup runs excluded: {warmup}; measured runs per size: {runs}")
print()
print("| Steps | Input | Generated source | Median | Min | Max | Peak RSS | Sidecars | Source maps | Artifact bytes | Total bytes |")
print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
rows = []
for n in map(int, steps_arg):
    fixture(n, f"{tmp}/scaling{n}.mb")
    with open(f"{tmp}/scaling{n}.mb", "rb") as f:
        source = f.read()
    for _ in range(warmup):
        rc, *_rest = compile_once(n, f"{tmp}/warm{n}", env)
        if rc != 0:
            print(f"FAIL {n} steps: warmup compile exited {rc}", file=sys.stderr)
            sys.exit(1)
    times, peaks, phase_rows = [], [], []
    for _ in range(runs):
        rc, elapsed, _stdout, stderr, rss = compile_once(n, f"{tmp}/run{n}", env)
        if rc != 0:
            print(f"FAIL {n} steps: compile exited {rc}", file=sys.stderr)
            sys.exit(1)
        times.append(elapsed)
        peaks.append(rss // 1024 if platform.system() == "Darwin" else rss)
        phase_rows.append(phases(stderr))
    total, sidecar_bytes, map_bytes, artifact_bytes, generated = output_stats(f"{tmp}/run{n}")
    rows.append(
        (
            f"| {n} | {len(source)} B | {generated} B | {statistics.median(times):.3f} s | "
            f"{min(times):.3f} s | {max(times):.3f} s | {statistics.median(peaks):.0f} KiB | "
            f"{sidecar_bytes} B | {map_bytes} B | {artifact_bytes} B | {total} B |",
            phase_rows,
        )
    )
for row, phase_rows in rows:
    print(row)
print()
for n, (_row, phase_rows) in zip(map(int, steps_arg), rows):
    print(f"phases, {n} steps:")
    for phase in sorted({name for row in phase_rows for name in row}):
        values = [row[phase] for row in phase_rows if phase in row]
        if values:
            print(f"  {phase}: median {statistics.median(values):.0f} ms (min {min(values)} ms, max {max(values)} ms)")
PY

cat "$tmp/report"
if [ -n "$out_file" ]; then
    cp "$tmp/report" "$out_file"
fi
