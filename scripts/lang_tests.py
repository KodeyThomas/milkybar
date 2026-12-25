#!/usr/bin/env python3
"""Check a root file, or run its `test` blocks and classify each one by its JSON v2 diagnostic.

`test` runs the interpreter, and also the VM on its default profile with --vm, or on the profile
`researcher` with --gas. The VM must give every test the same outcome at the same place. A test that
fails with V0002, a false assertion, is a `mismatch`; any other failure is an `abort`. A warning
other than L0428, or output that is not understood, is an `error:` line.
Exit 1 if only tests failed and 2 on any `error:` line. --library takes the import path of a
library module, and --result writes a summary of the run as JSON.

`table` prints one row for each module of lib/lang/manifest.txt from the results in DIRECTORY,
where the result of `std/a/b.mb` is `a/b.mb.json`. Exit 1 unless every module passed.

Usage:
    scripts/lang_tests.py check BINARY FILE
    scripts/lang_tests.py test BINARY FILE [--library] [--fuel N] [--mem N] [--vm | --gas N]
        [--result JSON]
    scripts/lang_tests.py table DIRECTORY
"""

import argparse
import json
import re
import subprocess
import sys
from itertools import zip_longest
from pathlib import Path
from typing import NamedTuple, Optional

FALSE_ASSERTION = "V0002"
# Some library code wraps on purpose where the bounds prove that it need not.
NEEDLESS_WRAP = "L0428"
NO_TEST = "L0461"
MANIFEST = Path(__file__).parent.parent / "lib/lang/manifest.txt"
DEFAULT_FUEL = 10_000_000
PASSED = re.compile(r"ok: (.*) \((?:fuel|gas) (\d+)\)")
SUMMARY = re.compile(r"summary: (\d+) test\(s\) passed, (\d+) failed")
UNCHECKED = "unchecked: contract of "


class Test(NamedTuple):
    name: str
    outcome: str
    fuel: Optional[int] = None
    gas: Optional[int] = None
    diagnostic: Optional[dict] = None

    def line(self):
        if self.outcome == "ok":
            costs = [("fuel", self.fuel), ("gas", self.gas)]
            note = ", ".join("%s %d" % cost for cost in costs if cost[1] is not None)
            return "ok: %s (%s)" % (self.name, note)
        return "FAIL %s (%s %s)" % (self.name, self.outcome, describe(self.diagnostic))


class Run(NamedTuple):
    exit: int
    tests: list
    errors: list
    limited: bool = False
    untested: bool = False

    def result(self):
        if self.untested:
            return "no test"
        if self.limited:
            return "limited"
        passed = self.tests and all(test.outcome == "ok" for test in self.tests)
        if not passed or self.errors:
            return "failed"
        return "interpreter only" if any(test.gas is None for test in self.tests) else "passed"

    def summary(self):
        def largest(cost):
            return max((getattr(test, cost) or 0 for test in self.tests), default=0)
        return {"result": self.result(), "tests": len(self.tests),
                "fuel": largest("fuel"), "gas": largest("gas")}


def describe(diagnostic):
    site = diagnostic["site"]
    at = " at %s:%d:%d" % (site["path"], site["line"], site["column"]) if site else ""
    return "%s%s: %s" % (diagnostic["code"], at, diagnostic["message"])


def execute(command):
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf-8")


def run_command(binary, command, path, options=()):
    """The exit code, the error diagnostics, the lines on stderr, what is wrong with the stream and
    whether a stage reached a limit."""
    proc = execute([binary, command, path, "--json", *options])
    progress = proc.stderr.splitlines()
    try:
        records = [json.loads(line) for line in proc.stdout.splitlines()]
    except ValueError:
        records = []
    if (len(records) < 2 or records[0]["kind"] != "begin" or records[-1]["kind"] != "summary"
            or any(record["v"] != 2 for record in records)):
        broken = "%s exited %d without a complete JSON v2 stream" % (command, proc.returncode)
        return proc.returncode, [], [], [broken, *progress[:10]], False
    summary = records[-1]
    diagnostics = [record for record in records if record["kind"] == "diagnostic"]
    failures = [d for d in diagnostics if d["severity"] == "error"]
    warnings = [d for d in diagnostics if d["severity"] != "error"]
    errors = ["warning %s" % describe(d) for d in warnings if d["code"] != NEEDLESS_WRAP]
    if (summary["errors"], summary["warnings"]) != (len(failures), len(warnings)):
        errors.append("the summary counts %d error(s) and %d warning(s), the stream has %d and %d"
                      % (summary["errors"], summary["warnings"], len(failures), len(warnings)))
    if summary["ok"] != (proc.returncode == 0) or summary["ok"] == bool(failures):
        errors.append("%s exited %d with ok=%s and %d error(s)"
                      % (command, proc.returncode, summary["ok"], len(failures)))
    limited = any(r["kind"] == "stage" and r["status"] == "limited" for r in records)
    return proc.returncode, failures, progress, errors, limited


def run_engine(binary, path, options, cost):
    """Runs the tests on one engine. `cost` names the field of `Test` that holds what it reports."""
    code, failures, progress, errors, limited = run_command(binary, "test", path, options)
    errors += [describe(d) for d in failures if d["stage"] != "test"]
    failed = iter([d for d in failures if d["stage"] == "test"])
    tests = []
    total = None
    for line in progress:
        passed = PASSED.fullmatch(line)
        summary = SUMMARY.fullmatch(line)
        if passed:
            tests.append(Test(passed[1], "ok", **{cost: int(passed[2])}))
        elif line.startswith("FAIL "):
            diagnostic = next(failed, None)
            note = diagnostic and " (%s)" % diagnostic["message"]
            if note is None or not line.endswith(note):
                errors.append("no diagnostic for: %s" % line)
                continue
            outcome = "mismatch" if diagnostic["code"] == FALSE_ASSERTION else "abort"
            name = line[len("FAIL "):-len(note)]
            tests.append(Test(name, outcome, diagnostic=diagnostic))
        elif summary:
            total = (int(summary[1]), int(summary[2]))
        elif not line.startswith(UNCHECKED):
            errors.append("unexpected output: %s" % line)
    errors += ["no test for: %s" % describe(d) for d in failed]
    passed = sum(test.outcome == "ok" for test in tests)
    if tests and total != (passed, len(tests) - passed):
        errors.append("the summary counts %s tests, passed and failed, of %d and %d"
                      % (total, passed, len(tests) - passed))
    return Run(code, tests, errors, limited, any(d["code"] == NO_TEST for d in failures))


def differences(ours, theirs, label, view):
    """One line for each test that `view` shows differently in the two lists."""
    out = []
    for a, b in zip_longest(ours, theirs):
        a, b = a and view(a), b and view(b)
        if a != b:
            out.append("%s: %s, not %s" % (label, b, a))
    return out[:10] + (["%s: %d more" % (label, len(out) - 10)] if len(out) > 10 else [])


def limits(fuel, mem):
    given = [("--fuel", fuel), ("--mem", mem)]
    return [word for flag, value in given if value is not None for word in (flag, str(value))]


def researcher(gas):
    return ["--profile", "researcher", "--gas", str(gas)]


def run_tests(binary, path, fuel=None, mem=None, gas=None, library=False, vm=False):
    source = ["--library"] if library else []
    options = [*source, "--interpreter", *limits(fuel, mem)]
    code, tests, errors, limited, untested = run_engine(binary, path, options, "fuel")
    if vm or gas is not None:
        profile = [] if gas is None else researcher(gas)
        compiled = run_engine(binary, path, [*source, *profile], "gas")
        errors += ["VM: %s" % error for error in compiled.errors]
        errors += differences(tests, compiled.tests, "VM",
                              lambda t: (t.name, t.outcome, t.diagnostic))
        code = code or compiled.exit
        limited = limited or compiled.limited
        tests = [test._replace(gas=other.gas) for test, other in zip(tests, compiled.tests)]
    return Run(code, tests, errors, limited, untested)


def modules():
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    entries = [line.split() for line in lines if line and not line.startswith("#")]
    return [(path[len("std/"):], level) for path, _, level in entries]


def table(directory):
    row = "%-40s %-9s %5s %11s %11s  %s"
    print(row % ("module", "class", "tests", "most fuel", "most gas", "result"))
    unproven = 0
    for module, level in modules():
        found = Path(directory) / (module + ".json")
        run = (json.loads(found.read_text(encoding="utf-8")) if found.exists()
               else {"result": "not run", "tests": 0, "fuel": 0, "gas": 0})
        result = run["result"]
        unproven += result != "passed"
        if result == "passed" and run["fuel"] > DEFAULT_FUEL:
            result = "passed, needs more than the default fuel"
        print(row % (module[:-len(".mb")], level, run["tests"], run["fuel"], run["gas"], result))
    print("%d module(s), %d without a passed run on both engines" % (len(modules()), unproven))
    return int(unproven > 0)


def check(binary, path):
    code, failures, _, errors, _ = run_command(binary, "check", path)
    errors = [describe(d) for d in failures] + errors
    return Run(code, [], errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ["check", "test"]:
        command = commands.add_parser(name)
        command.add_argument("binary")
        command.add_argument("file")
    command.add_argument("--library", action="store_true")
    command.add_argument("--fuel", type=int)
    command.add_argument("--mem", type=int)
    engine = command.add_mutually_exclusive_group()
    engine.add_argument("--vm", action="store_true")
    engine.add_argument("--gas", type=int)
    command.add_argument("--result", type=Path)
    commands.add_parser("table").add_argument("directory")
    args = parser.parse_args()
    if args.command == "table":
        return table(args.directory)
    if args.command == "check":
        run = check(args.binary, args.file)
    else:
        run = run_tests(args.binary, args.file, args.fuel, args.mem, args.gas,
                        args.library, args.vm)
        if args.result:
            args.result.parent.mkdir(parents=True, exist_ok=True)
            args.result.write_text(json.dumps(run.summary()), encoding="utf-8")
    for test in run.tests:
        print(test.line())
    for error in run.errors:
        print("error: %s" % error)
    failed = sum(test.outcome != "ok" for test in run.tests)
    if args.command == "test":
        both = args.vm or args.gas is not None
        engines = "the interpreter and the VM" if both else "the interpreter"
        print("summary: %d test(s) passed, %d failed on %s"
              % (len(run.tests) - failed, failed, engines))
    return 2 if run.errors else int(failed > 0)


if __name__ == "__main__":
    sys.exit(main())
