import argparse
import json
import math
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

PROTO = "milkybar-proto::differential"
ISOLATED = [
    "unified_secp256k1_roles_match_the_runtime",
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
SWEEP_SHARDS = ["A", "B"]
WORKSPACE_SHARDS = [1, 2, 3, 4]

COMPILE_SECONDS = 12
DEFAULT_SECONDS = 10
FALLBACK_SECONDS = {
    f"{PROTO} unified_secp256k1_roles_match_the_runtime": 650,
    f"{PROTO} unified_roles_match_the_runtime": 210,
    f"{PROTO} generated_secp256k1_roles_match_the_runtime": 80,
    f"{PROTO} generated_roles_match_the_runtime": 40,
    "milkybar-core::attack_replay": 70,
    "milkybar-lower::prims": 60,
    "milkybar-symvm::lockstep": 50,
    "milkybar-host::differential": 20,
    "milkybar-cli::conversion": 1390,
    "milkybar-cli::unified_tools": 560,
    "milkybar-proto::core_inputs": 470,
    "milkybar-symvm::runs": 300,
    "milkybar-cli::lsp_cli": 270,
    "milkybar-cli::unified_check_cli": 250,
    "milkybar-proto::families": 240,
    "milkybar-proto::group": 230,
    "milkybar-proto::asymmetric": 200,
    "milkybar-cli::unified_roots": 190,
    "milkybar-proto::labels": 170,
    "milkybar-cli::unified_counterparts_cli": 170,
    "milkybar-symvm::pins": 140,
    "milkybar-symvm::direct": 140,
    "milkybar-core": 140,
    "milkybar-proto::goals": 130,
}


def cases(reports):
    for report in reports:
        for case in ET.parse(report).iter("testcase"):
            yield case.attrib["classname"], case.attrib["name"], case.attrib["time"]


def durations(reports):
    seconds = Counter()
    try:
        for binary, name, time in cases(reports):
            isolated = binary == PROTO and name in ISOLATED
            duration = float(time)
            if not math.isfinite(duration) or duration < 0:
                raise ValueError("invalid test duration")
            seconds[f"{binary} {name}" if isolated else binary] += duration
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


def workspace_targets(metadata):
    """Maps each cargo target flag to the test binaries it selects outside the sweeps."""
    flags = {"bin": "--bins", "example": "--examples", "bench": "--benches"}
    targets = defaultdict(list)
    for package in metadata["packages"]:
        for target in package["targets"]:
            if not target["test"]:
                continue
            kind, name = target["kind"][0], target["name"]
            if kind == "lib":
                flag, binary = "--lib", package["name"]
            elif kind == "test":
                flag, binary = f"--test {name}", f"{package['name']}::{name}"
            else:
                flag, binary = flags[kind], f"{package['name']}::{kind}/{name}"
            if binary not in SWEEP_BINARIES:
                targets[flag].append(binary)
    return targets


def plan(metadata, seconds):
    sweeps = balance({unit: cost([unit], seconds) for unit in SWEEP_UNITS}, SWEEP_SHARDS)
    targets = workspace_targets(metadata)
    costs = {flag: cost(binaries, seconds) for flag, binaries in targets.items()}
    workspace = balance(costs, WORKSPACE_SHARDS)
    not_sweeps = "not (" + " | ".join(f"binary_id({binary})" for binary in SWEEP_BINARIES) + ")"
    return {
        "sweeps": {"include": [sweep_job(*group) for group in sweeps.items()]},
        "workspace": {
            "include": [
                {"shard": shard, "targets": " ".join(flags), "filter": not_sweeps}
                for shard, flags in workspace.items()
            ]
        },
    }


def coverage(listing, reports):
    """Returns the listed tests and the differences from running each of them exactly once."""
    listed = Counter(
        (binary, name)
        for binary, suite in listing["rust-suites"].items()
        for name, case in suite["testcases"].items()
        if case["filter-match"]["status"] == "matches"
    )
    ran = Counter((binary, name) for binary, name, _ in cases(reports))
    differences = [f"not run: {' '.join(test)}" for test in listed - ran]
    differences += [f"run again or not listed: {' '.join(test)}" for test in ran - listed]
    return listed, sorted(differences)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", type=Path, metavar="CARGO_METADATA")
    mode.add_argument("--check-coverage", type=Path, metavar="NEXTEST_LIST")
    args = parser.parse_args()
    reports = sorted(args.reports.glob("*.xml"))
    if args.plan:
        print(json.dumps(plan(json.loads(args.plan.read_text()), durations(reports))))
    else:
        listed, differences = coverage(json.loads(args.check_coverage.read_text()), reports)
        if differences:
            sys.exit("\n".join(differences))
        print(f"{len(listed)} listed tests ran exactly once across {len(reports)} jobs")
