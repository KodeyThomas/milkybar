import argparse
import json
import math
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

PROTO = "milkybar-proto::differential"
SECP256K1_PART = "unified_secp256k1_roles_match_the_runtime_part"
ISOLATED = [
    *(f"{SECP256K1_PART}_{part}" for part in (1, 2, 3, 4)),
    "unified_roles_match_the_runtime",
    "generated_secp256k1_roles_match_the_runtime",
    "generated_roles_match_the_runtime",
]
SWEEP_BINARIES = [
    PROTO,
    "milkybar-symvm::lockstep",
    "milkybar-core::attack_replay",
    "milkybar-host::differential",
    "milkybar-fuzz::secp256k1",
    "milkybar-lower::prims",
]
SWEEP_UNITS = [*(f"{PROTO} {name}" for name in ISOLATED), *SWEEP_BINARIES]
SWEEP_SHARDS = ["A", "B", "C"]
WORKSPACE_SHARDS = [1, 2, 3, 4, 5, 6]

LIBRARY_KINDS = ["lib", "rlib", "dylib", "cdylib", "staticlib"]

COMPILE_SECONDS = 3
DEFAULT_SECONDS = 3
FALLBACK_SECONDS = {
    f"{PROTO} {SECP256K1_PART}_1": 190,
    f"{PROTO} {SECP256K1_PART}_2": 180,
    f"{PROTO} {SECP256K1_PART}_3": 110,
    f"{PROTO} {SECP256K1_PART}_4": 160,
    f"{PROTO} unified_roles_match_the_runtime": 210,
    f"{PROTO} generated_secp256k1_roles_match_the_runtime": 80,
    f"{PROTO} generated_roles_match_the_runtime": 40,
    PROTO: 45,
    "milkybar-core::attack_replay": 70,
    "milkybar-lower::prims": 60,
    "milkybar-symvm::lockstep": 50,
    "milkybar-host::differential": 20,
    "milkybar-cli::conversion": 280,
    "milkybar-proto::core_inputs": 210,
    "milkybar-symvm::direct": 170,
    "milkybar-symvm::runs": 160,
    "milkybar-cli::unified_tools": 110,
    "milkybar-cli::unified_roots": 70,
    "milkybar-cli::unified_check_cli": 60,
    "milkybar-proto::group": 60,
    "milkybar-proto::families": 50,
    "milkybar-proto::labels": 50,
    "milkybar-proto::secrecy": 50,
    "milkybar-cli::lsp_cli": 40,
    "milkybar-cli::confirm_vm": 40,
    "milkybar-cli::unified_counterparts_cli": 40,
    "milkybar-core": 40,
}


def cases(report):
    for case in ET.parse(report).iter("testcase"):
        yield case.attrib["classname"], case.attrib["name"], case


def shares(report):
    """Splits the time of a run evenly between the tests that ran at each moment, because the time
    of a test alone does not tell how many cores it used."""
    changes = []
    for binary, name, case in cases(report):
        isolated = binary == PROTO and name in ISOLATED
        unit = f"{binary} {name}" if isolated else binary
        start = datetime.fromisoformat(case.attrib["timestamp"]).timestamp()
        duration = float(case.attrib["time"])
        if not math.isfinite(duration) or duration < 0:
            raise ValueError("invalid test duration")
        changes += [(start, 1, unit), (start + duration, -1, unit)]
    seconds, running, last = Counter(), Counter(), 0
    for moment, change, unit in sorted(changes):
        if tests := sum(running.values()):
            for other, count in running.items():
                seconds[other] += (moment - last) * count / tests
        running[unit] += change
        last = moment
    return seconds


def durations(reports):
    seconds = Counter()
    try:
        for report in reports:
            seconds.update(shares(report))
    except (OSError, ET.ParseError, LookupError, ValueError):
        return {}
    return seconds


def cost(units, seconds):
    return sum(
        COMPILE_SECONDS + seconds.get(unit, FALLBACK_SECONDS.get(unit, DEFAULT_SECONDS))
        for unit in units
    )


def balance(costs, shards):
    groups = {shard: [] for shard in shards}
    loads = dict.fromkeys(shards, 0)
    for item in sorted(costs, key=costs.get, reverse=True):
        shard = min(loads, key=loads.get)
        groups[shard].append(item)
        loads[shard] += costs[item]
    return groups


def sweep_job(shard, units):
    filters, packages, targets = [], set(), set()
    for unit in units:
        binary, _, name = unit.partition(" ")
        package, target = binary.split("::")
        packages.add(f"-p {package}")
        targets.add(f"--test {target}")
        if name:
            filters.append(f"(binary_id({binary}) & test(={name}))")
        elif binary == PROTO:
            isolated = " | ".join(f"test(={name})" for name in ISOLATED)
            filters.append(f"(binary_id({binary}) & !({isolated}))")
        else:
            filters.append(f"binary_id({binary})")
    flags = [*sorted(packages), *sorted(targets)]
    return {"shard": shard, "targets": " ".join(flags), "filter": " | ".join(filters)}


def targets_by_flag(metadata):
    """Yields the flag that selects each cargo target, its test binary and whether it has tests."""
    for package in metadata["packages"]:
        for target in package["targets"]:
            kind, name = target["kind"][0], target["name"]
            binary = f"{package['name']}::{kind}/{name}"
            if kind in LIBRARY_KINDS:
                flag, binary = "--lib", package["name"]
            elif kind == "proc-macro":
                flag = "--lib"
            elif kind == "bin":
                flag = "--bins"
            elif kind == "test":
                flag, binary = f"--test {name}", f"{package['name']}::{name}"
            elif kind in ("example", "bench"):
                flag = f"--{kind} {name}"
            elif kind == "custom-build":
                continue  # Cargo builds it with its package.
            else:
                raise ValueError(f"{package['name']}: no job builds a target of kind {kind}")
            yield flag, binary, target["test"]


def test_targets(metadata):
    """Maps each cargo target flag to the test binaries it selects."""
    targets = defaultdict(list)
    for flag, binary, tested in targets_by_flag(metadata):
        if tested:
            targets[flag].append(binary)
    return targets


def build_flags(metadata):
    """Selects the targets of `--all-targets` that the test shards do not build as it does."""
    flags = {
        flag
        for flag, _, tested in targets_by_flag(metadata)
        if not (tested and flag.startswith("--test "))
    }
    return " ".join(sorted(flags))


def plan(metadata, seconds):
    sweeps = balance({unit: cost([unit], seconds) for unit in SWEEP_UNITS}, SWEEP_SHARDS)
    costs = {
        flag: cost(rest, seconds)
        for flag, binaries in test_targets(metadata).items()
        if (rest := [binary for binary in binaries if binary not in SWEEP_BINARIES])
    }
    workspace = balance(costs, WORKSPACE_SHARDS)
    not_sweeps = "not (" + " | ".join(f"binary_id({binary})" for binary in SWEEP_BINARIES) + ")"
    return {
        "build": build_flags(metadata),
        "sweeps": {"include": [sweep_job(*group) for group in sweeps.items()]},
        "workspace": {
            "include": [
                {"shard": shard, "targets": " ".join(flags), "filter": not_sweeps}
                for shard, flags in workspace.items()
            ]
        },
    }


def coverage(metadata, listings, reports):
    """Returns the tests of the workspace and the differences from running each exactly once."""
    built = {}
    for listing in listings:
        built.update(listing["rust-suites"])
    tests = Counter(
        (binary, name)
        for binary, suite in built.items()
        for name, case in suite["testcases"].items()
        if case["filter-match"]["status"] == "matches"
    )
    ran = Counter((binary, name) for report in reports for binary, name, _ in cases(report))
    binaries = {binary for group in test_targets(metadata).values() for binary in group}
    differences = [f"not built: {binary}" for binary in binaries - built.keys()]
    differences += [f"not a target: {binary}" for binary in built.keys() - binaries]
    differences += [f"not run: {' '.join(test)}" for test in tests - ran]
    differences += [f"run again or not listed: {' '.join(test)}" for test in ran - tests]
    return tests, sorted(differences)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", type=Path, metavar="CARGO_METADATA")
    mode.add_argument("--check-coverage", type=Path, metavar="CARGO_METADATA")
    args = parser.parse_args()
    metadata = json.loads((args.plan or args.check_coverage).read_text())
    reports = sorted(args.reports.glob("*.xml"))
    if args.plan:
        print(json.dumps(plan(metadata, durations(reports))))
    else:
        listings = [json.loads(path.read_text()) for path in args.reports.glob("*.json")]
        tests, differences = coverage(metadata, listings, reports)
        if differences:
            sys.exit("\n".join(differences))
        print(f"{len(tests)} tests ran exactly once across {len(reports)} jobs")
