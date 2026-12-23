"""Builds every example with two binaries and compares all that they print, return and publish."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

EXAMPLES = 198
VARIANTS = {
    "default-text": ["--profile", "default"],
    "default-json": ["--profile", "default", "--json"],
    "researcher-text": ["--profile", "researcher", "--gas", "1000000000"],
    "researcher-json": ["--profile", "researcher", "--gas", "1000000000", "--json"],
}


def tree(root):
    """Every entry below `root`, by relative path: its type, mode and bytes."""
    found = {}
    if not os.path.lexists(root):
        return found
    for directory, names, files in os.walk(root):
        for name in names + files:
            path = Path(directory, name)
            key = str(path.relative_to(root))
            mode = path.lstat().st_mode
            if path.is_symlink():
                found[key] = (mode, os.readlink(path).encode())
            else:
                found[key] = (mode, b"" if path.is_dir() else path.read_bytes())
    return found


def build(binary, work, example, variant):
    out = f"out/{variant}/{example}"
    ran = subprocess.run(
        [binary, "build", example, "--out", out, *VARIANTS[variant]],
        cwd=work,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        env={"PATH": os.environ["PATH"], "NO_COLOR": "1"},
        timeout=600,
    )
    return {"exit": ran.returncode, "stdout": ran.stdout, "stderr": ran.stderr, "files": tree(work / out)}


def differences(old, new):
    found = [part for part in ("exit", "stdout", "stderr") if old[part] != new[part]]
    paths = sorted(old["files"].keys() | new["files"].keys())
    return found + [p for p in paths if old["files"].get(p) != new["files"].get(p)]


def check_the_comparison(sample):
    """Each kind of change to a published build must be seen."""
    assert differences(sample, dict(sample)) == []
    for part, other in [("exit", 77), ("stdout", sample["stdout"] + b"x"), ("stderr", sample["stderr"] + b"x")]:
        assert differences(sample, {**sample, part: other}) == [part]
    for path, (mode, content) in sample["files"].items():
        if content:
            changed = bytes([content[0] ^ 1]) + content[1:]
            files = {**sample["files"], path: (mode, changed)}
            assert differences(sample, {**sample, "files": files}) == [path]
        files = {k: v for k, v in sample["files"].items() if k != path}
        assert differences(sample, {**sample, "files": files}) == [path]


def main():
    base, head, source, scratch, report = (Path(arg).resolve() for arg in sys.argv[1:])
    examples = sorted(str(p.relative_to(source)) for p in (source / "examples").rglob("*.mb"))
    assert len(examples) == EXAMPLES, len(examples)
    sides = {}
    for name, binary in [("base", base), ("head", head)]:
        work = scratch / name
        work.mkdir(parents=True)
        shutil.copytree(source / "examples", work / "examples")
        sides[name] = (binary, work)
        print(name, "binary sha256", hashlib.sha256(binary.read_bytes()).hexdigest())

    def compare(case):
        example, variant = case
        old, new = (build(*side, example, variant) for side in sides.values())
        return example, variant, old, new

    cases = [(example, variant) for variant in VARIANTS for example in examples]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(compare, cases))
    assert len(results) == EXAMPLES * len(VARIANTS)

    rows, failures = [], []
    counts = {variant: Counter() for variant in VARIANTS}
    sample = None
    for example, variant, old, new in results:
        found = differences(old, new)
        published = old["exit"] == 0
        if published != bool(old["files"]) or old["exit"] < 0 or b"panicked at" in old["stderr"]:
            failures.append(f"{variant} {example}: unexpected base result, exit {old['exit']}")
        if not published and not old["stdout"] + old["stderr"]:
            failures.append(f"{variant} {example}: refused without a message")
        if found:
            failures.append(f"{variant} {example}: {found}")
        regular = {p: c for p, (_, c) in old["files"].items() if c}
        count = counts[variant]
        count["published" if published else f"refused, exit {old['exit']}"] += 1
        count["files"] += len(regular)
        count["bytes"] += sum(map(len, regular.values()))
        count["manifests"] += sum(p.endswith("manifest.json") for p in regular)
        count["protocol manifests"] += sum(b'"milkybar-proto-manifest' in c for c in regular.values())
        count["artifacts"] += sum(p.endswith(".mbvm") for p in regular)
        if published and sample is None:
            sample = old
        rows.append({
            "example": example, "variant": variant, "exit": old["exit"], "differences": found,
            "stdout": hashlib.sha256(old["stdout"]).hexdigest(),
            "stderr": hashlib.sha256(old["stderr"]).hexdigest(),
            "files": {p: hashlib.sha256(c).hexdigest() for p, c in sorted(regular.items())},
        })
    check_the_comparison(sample)
    report.write_text(json.dumps(rows, indent=1))
    for variant, count in counts.items():
        print(variant, dict(sorted(count.items())))
        if not count["published"] or count["published"] == EXAMPLES or not count["protocol manifests"]:
            failures.append(f"{variant}: the examples are not both published and refused")
    refused = [r["example"] for r in rows if r["variant"] == "default-text" and r["exit"]]
    print("refused with the default profile:", *refused, sep="\n  ")
    print(f"{len(results)} builds on each side, {len(failures)} failures")
    print(*failures, sep="\n")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
