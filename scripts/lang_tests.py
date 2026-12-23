#!/usr/bin/env python3
"""Check a root file, or run its `test` blocks and classify each one by its JSON v2 diagnostic.

`test` runs the interpreter, and with --gas also the VM, which must give every test the same
outcome at the same place. A test that fails with V0002, a false assertion, is a `mismatch`; any
other failure is an `abort`. A warning other than L0428, or output that is not understood, is an
`error:` line.
--legacy also runs the legacy command. With --gas it must give every test the same outcome, fuel and
gas. Without, only the same outcome: `lang run` interprets the isa-1 code of the libraries and
`test --unified` their isa-2 code, so both fuel figures are printed.
Exit 1 if only tests failed and 2 on any `error:` line.

Usage:
    scripts/lang_tests.py check BINARY FILE [--legacy]
    scripts/lang_tests.py test BINARY FILE [--fuel N] [--mem N] [--gas N] [--legacy]
"""

import argparse
import json
import re
import subprocess
import sys
from itertools import zip_longest
from typing import NamedTuple, Optional

FALSE_ASSERTION = "V0002"
# Some library code wraps on purpose where the bounds prove that it need not.
NEEDLESS_WRAP = "L0428"
PASSED = re.compile(r"ok: (.*) \((?:fuel|gas) (\d+)\)")
SUMMARY = re.compile(r"summary: (\d+) test\(s\) passed, (\d+) failed")
UNCHECKED = "unchecked: contract of "

LEGACY_PASSED = re.compile(r"ok: (.*) \(fuel (\d+), allocated \d+ B\)")
LEGACY_FAILED = re.compile(r"FAIL (.*) \((assert failed|sticky) .*\)")
LEGACY_BOTH_PASSED = re.compile(
    r"ok: (.*) \(class RETURN; interpreter fuel (\d+), mem \d+ B; compiled gas (\d+)\)")
LEGACY_BOTH_FAILED = re.compile(r"(?:FAIL|UNKNOWN) (.*?) \(class (REJECTION|UNKNOWN); agree: .*\)")
LEGACY_NOTES = re.compile(
    r"(profile|interpreter profile|differential): |\d+ test\(s\) ")


class Test(NamedTuple):
    name: str
    outcome: str
    fuel: Optional[int] = None
    gas: Optional[int] = None
    legacy_fuel: Optional[int] = None
    diagnostic: Optional[dict] = None

    def line(self):
        if self.outcome == "ok":
            costs = [("fuel", self.fuel), ("gas", self.gas), ("legacy fuel", self.legacy_fuel)]
            note = ", ".join("%s %d" % cost for cost in costs if cost[1] is not None)
            return "ok: %s (%s)" % (self.name, note)
        return "FAIL %s (%s %s)" % (self.name, self.outcome, describe(self.diagnostic))


class Run(NamedTuple):
    exit: int
    tests: list
    errors: list


def describe(diagnostic):
    site = diagnostic["site"]
    at = " at %s:%d:%d" % (site["path"], site["line"], site["column"]) if site else ""
    return "%s%s: %s" % (diagnostic["code"], at, diagnostic["message"])


def execute(command):
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf-8")


def unified(binary, command, path, options=()):
    """The exit code, the error diagnostics, the lines on stderr and what is wrong with the stream."""
    proc = execute([binary, command, path, "--unified", "--json", *options])
    progress = proc.stderr.splitlines()
    try:
        records = [json.loads(line) for line in proc.stdout.splitlines()]
    except ValueError:
        records = []
    if (len(records) < 2 or records[0]["kind"] != "begin" or records[-1]["kind"] != "summary"
            or any(record["v"] != 2 for record in records)):
        broken = "%s exited %d without a complete JSON v2 stream" % (command, proc.returncode)
        return proc.returncode, [], [], [broken, *progress[:10]]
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
    return proc.returncode, failures, progress, errors


def run_engine(binary, path, options, cost):
    """Runs the tests on one engine. `cost` names the field of `Test` that holds what it reports."""
    code, failures, progress, errors = unified(binary, "test", path, options)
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
    return Run(code, tests, errors)


def differences(ours, theirs, label, view):
    """One line for each test that `view` shows differently in the two lists."""
    out = []
    for a, b in zip_longest(ours, theirs):
        a, b = a and view(a), b and view(b)
        if a != b:
            out.append("%s: %s, not %s" % (label, b, a))
    return out[:10] + (["%s: %d more" % (label, len(out) - 10)] if len(out) > 10 else [])


def limits(fuel, mem, memory_flag="--mem"):
    given = [("--fuel", fuel), (memory_flag, mem)]
    return [word for flag, value in given if value is not None for word in (flag, str(value))]


def researcher(gas):
    return ["--profile", "researcher", "--gas", str(gas)]


def run_legacy(binary, path, fuel, mem, gas):
    if gas is None:
        command = ["lang", "run", path, *limits(fuel, mem)]
    else:
        command = ["lower", "run-tests", path, *researcher(gas),
                   *limits(fuel, mem, "--interp-mem")]
    proc = execute([binary, *command])
    tests, errors = [], []
    for line in (proc.stdout + proc.stderr).splitlines():
        if passed := LEGACY_PASSED.fullmatch(line):
            tests.append(Test(passed[1], "ok", int(passed[2])))
        elif passed := LEGACY_BOTH_PASSED.fullmatch(line):
            tests.append(Test(passed[1], "ok", int(passed[2]), int(passed[3])))
        elif failed := LEGACY_BOTH_FAILED.fullmatch(line) or LEGACY_FAILED.fullmatch(line):
            is_mismatch = failed[2] in ("assert failed", "REJECTION")
            tests.append(Test(failed[1], "mismatch" if is_mismatch else "abort"))
        elif line.strip() and not LEGACY_NOTES.match(line):
            errors.append("legacy: %s" % line)
    if (proc.returncode == 0) != all(test.outcome == "ok" for test in tests):
        errors.append("legacy: exited %d" % proc.returncode)
    return Run(proc.returncode, tests, errors)


def run_tests(binary, path, fuel=None, mem=None, gas=None, legacy=False):
    options = ["--interpreter", *limits(fuel, mem)]
    code, tests, errors = run_engine(binary, path, options, "fuel")
    if gas is not None:
        compiled = run_engine(binary, path, researcher(gas), "gas")
        errors += ["VM: %s" % error for error in compiled.errors]
        errors += differences(tests, compiled.tests, "VM",
                              lambda t: (t.name, t.outcome, t.diagnostic))
        code = code or compiled.exit
        tests = [test._replace(gas=other.gas) for test, other in zip(tests, compiled.tests)]
    if legacy:
        old = run_legacy(binary, path, fuel, mem, gas)
        errors += old.errors
        errors += differences(
            tests, old.tests, "legacy",
            lambda t: (t.name, t.outcome) if gas is None else (t.name, t.outcome, t.fuel, t.gas))
        if gas is None:
            tests = [test._replace(legacy_fuel=other.fuel) for test, other in zip(tests, old.tests)]
    return Run(code, tests, errors)


def check(binary, path, legacy):
    code, failures, _, errors = unified(binary, "check", path)
    errors = [describe(d) for d in failures] + errors
    if legacy:
        old = execute([binary, "lang", "check", path, "--secrecy"])
        if old.returncode != 0:
            errors.append("legacy: exited %d" % old.returncode)
            errors += (old.stdout + old.stderr).splitlines()
    return Run(code, [], errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("command", choices=["check", "test"])
    parser.add_argument("binary")
    parser.add_argument("file")
    parser.add_argument("--fuel", type=int)
    parser.add_argument("--mem", type=int)
    parser.add_argument("--gas", type=int)
    parser.add_argument("--legacy", action="store_true")
    args = parser.parse_args()
    if args.command == "check":
        run = check(args.binary, args.file, args.legacy)
    else:
        run = run_tests(args.binary, args.file, args.fuel, args.mem, args.gas, args.legacy)
    for test in run.tests:
        print(test.line())
    for error in run.errors:
        print("error: %s" % error)
    failed = sum(test.outcome != "ok" for test in run.tests)
    if args.command == "test":
        engines = "the interpreter" if args.gas is None else "the interpreter and the VM"
        print("summary: %d test(s) passed, %d failed on %s"
              % (len(run.tests) - failed, failed, engines))
    return 2 if run.errors else int(failed > 0)


if __name__ == "__main__":
    sys.exit(main())
