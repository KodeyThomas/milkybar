import argparse
import json
import math
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

PROTO = "milkybar-proto::differential"
GENERATED = {
    "A": "generated_secp256k1_roles_match_the_runtime",
    "B": "generated_roles_match_the_runtime",
}
DEFAULT = {
    "A": [PROTO, "milkybar-symvm::lockstep"],
    "B": [
        "milkybar-core::attack_replay",
        "milkybar-host::differential",
        "milkybar-fuzz::secp256k1",
        "milkybar-lower::prims",
    ],
}
BINARIES = [binary for group in DEFAULT.values() for binary in group]


def durations(reports):
    seconds = Counter()
    for report in reports:
        for case in ET.parse(report).iter("testcase"):
            binary, name = case.attrib["classname"], case.attrib["name"]
            group = name if binary == PROTO and name in GENERATED.values() else binary
            duration = float(case.attrib["time"])
            if not math.isfinite(duration) or duration < 0:
                raise ValueError("invalid test duration")
            seconds[group] += duration
    return seconds


def balance(reports):
    try:
        seconds = durations(reports)
    except (OSError, ET.ParseError, LookupError, ValueError):
        return DEFAULT
    if any(group not in seconds for group in [*BINARIES, *GENERATED.values()]):
        return DEFAULT
    groups = {shard: [] for shard in DEFAULT}
    loads = {shard: seconds[test] for shard, test in GENERATED.items()}
    for binary in sorted(BINARIES, key=seconds.get, reverse=True):
        shard = min(loads, key=loads.get)
        groups[shard].append(binary)
        loads[shard] += seconds[binary]
    return groups


def job(shard, binaries):
    generated = GENERATED[shard]
    filters = [f"(binary_id({PROTO}) & test(={generated}))"]
    for binary in binaries:
        if binary == PROTO:
            excluded = " | ".join(f"test(={name})" for name in GENERATED.values())
            filters.append(f"(binary_id({PROTO}) & !({excluded}))")
        else:
            filters.append(f"binary_id({binary})")
    packages, targets = zip(*(binary.split("::") for binary in [PROTO, *binaries]))
    flags = [f"-p {package}" for package in sorted(set(packages))]
    flags.extend(f"--test {target}" for target in sorted(set(targets)))
    return {"shard": shard, "targets": " ".join(flags), "filter": " | ".join(filters)}


def matrix(reports):
    groups = balance(reports)
    return {"include": [job(shard, binaries) for shard, binaries in groups.items()]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--reports", type=Path)
    mode.add_argument("--workspace", action="store_true")
    args = parser.parse_args()
    if args.reports:
        print(json.dumps(matrix([args.reports / f"{shard}.xml" for shard in DEFAULT])))
    else:
        print("not (" + " | ".join(f"binary_id({binary})" for binary in BINARIES) + ")")
