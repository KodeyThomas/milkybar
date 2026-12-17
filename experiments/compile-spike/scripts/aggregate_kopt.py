#!/usr/bin/env python3
"""Aggregate the repeat campaigns of the Keccak lane-vector headroom study.

Reads results/keccak_opt_summary.csv (one row per build x variant x campaign)
and writes results/keccak_opt_campaigns.csv with the per-campaign spread:
the minimum, median and maximum of the per-campaign minima, plus the
corresponding throughput for each unit.
"""
import csv
import os
import statistics

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")

UNIT = {"W1_perm": "perms/s", "W3_chain": "hashes/s"}
rows = list(csv.DictReader(open(os.path.join(RESULTS, "keccak_opt_summary.csv"))))
groups = {}
for r in rows:
    build = r["build"].rsplit("_r", 1)[0]
    key = (build, r["variant"], r["tier"], r["workload"], UNIT[r["workload"]])
    groups.setdefault(key, []).append(float(r["min_ns_per_unit"]))

out = [
    "build,variant,tier,workload,unit,campaigns,min_ns_per_unit,median_ns_per_unit,"
    "max_ns_per_unit,best_units_per_s,median_units_per_s,worst_units_per_s,"
    "steps_per_unit,gas_per_unit,note"
]
notes = {r["variant"]: r["note"] for r in rows}
steps = {(r["variant"], r["workload"]): (r["steps_per_unit"], r["gas_per_unit"]) for r in rows}
for key in sorted(groups):
    build, variant, tier, workload, unit = key
    v = sorted(groups[key])
    st, gas = steps[(variant, workload)]
    out.append(
        f"{build},{variant},{tier},{workload},{unit},{len(v)},{v[0]:.1f},"
        f"{statistics.median(v):.1f},{v[-1]:.1f},{1e9/v[0]:.0f},{1e9/statistics.median(v):.0f},"
        f"{1e9/v[-1]:.0f},{st},{gas},\"{notes[variant]}\""
    )
open(os.path.join(RESULTS, "keccak_opt_campaigns.csv"), "w").write("\n".join(out) + "\n")
print(f"wrote {len(out)-1} campaign rows")
