import unittest
from io import StringIO

import ci_sweeps as sweeps


def report(*tests):
    cases = (
        f'<testcase classname="{binary}" name="{name}" time="{time}"'
        f' timestamp="2000-01-01T00:00:{(*start, 0)[0]:02}.000+00:00"/>'
        for binary, name, time, *start in tests
    )
    return StringIO("<testsuites><testsuite>" + "".join(cases) + "</testsuite></testsuites>")


def package(name, *targets):
    return {
        "name": name,
        "targets": [
            {"kind": [kind], "name": target, "test": kind not in ("example", "bench")}
            for kind, target in targets
        ],
    }


METADATA = {
    "packages": [
        package("milkybar-core", ("lib", "milkybar_core"), ("test", "attack_replay")),
        package("milkybar-cli", ("bin", "milkybar"), ("test", "conversion"), ("test", "brand_new")),
        package(
            "milkybar-proto",
            ("lib", "milkybar_proto"),
            ("example", "measure"),
            ("test", "differential"),
            ("test", "prims"),
            ("test", "direct"),
        ),
        package("milkybar-host", ("test", "differential"), ("test", "direct")),
        package("milkybar-lower", ("test", "prims")),
    ]
}


def flags(job):
    return ["--" + flag.strip() for flag in job["targets"].split("--")[1:]]


class Plan(unittest.TestCase):
    def test_every_workspace_target_is_in_one_shard(self):
        history = sweeps.durations([report(("milkybar-cli::conversion", "a", 9000))])
        for seconds in [{}, history]:
            jobs = sweeps.plan(METADATA, seconds)["workspace"]["include"]
            self.assertEqual([job["shard"] for job in jobs], sweeps.WORKSPACE_SHARDS)
            self.assertCountEqual(
                [flag for job in jobs for flag in flags(job)],
                [
                    "--lib",
                    "--bins",
                    "--test conversion",
                    "--test brand_new",
                    "--test prims",
                    "--test direct",
                ],
            )

    def test_the_build_has_every_target_that_no_shard_builds(self):
        self.assertEqual(sweeps.build_flags(METADATA), "--bins --example measure --lib")
        later = [
            package("later", ("proc-macro", "macros"), ("bench", "speed"), ("custom-build", "b")),
            package("more", ("cdylib", "more"), ("bench", "size"), ("test", "manual")),
        ]
        later[1]["targets"][-1]["test"] = False
        self.assertEqual(
            sweeps.plan({"packages": METADATA["packages"] + later}, {})["build"],
            "--bench size --bench speed --bins --example measure --lib --test manual",
        )

    def test_a_target_of_an_unknown_kind_is_refused(self):
        for tested in [True, False]:
            unknown = package("later", ("novel", "x"))
            unknown["targets"][0]["test"] = tested
            for check in [
                lambda metadata: sweeps.plan(metadata, {}),
                lambda metadata: sweeps.coverage(metadata, [], []),
            ]:
                with self.assertRaisesRegex(ValueError, "later: .* kind novel"):
                    check({"packages": [unknown]})

    def test_every_sweep_unit_is_in_one_shard(self):
        slow = f"{sweeps.PROTO} {sweeps.ISOLATED[-1]}"
        for seconds in [{}, {slow: 9000}, dict.fromkeys(sweeps.SWEEP_UNITS, 0)]:
            jobs = sweeps.plan(METADATA, seconds)["sweeps"]["include"]
            self.assertEqual([job["shard"] for job in jobs], sweeps.SWEEP_SHARDS)
            filters = [part for job in jobs for part in job["filter"].split(" | ")]
            for binary in sweeps.SWEEP_BINARIES[1:]:
                self.assertEqual(filters.count(f"binary_id({binary})"), 1)
            for name in sweeps.ISOLATED:
                only = f"(binary_id({sweeps.PROTO}) & test(={name}))"
                self.assertEqual(filters.count(only), 1)
            rest = f"(binary_id({sweeps.PROTO}) & !("
            self.assertEqual(sum(part.startswith(rest) for part in filters), 1)

    def test_a_slow_target_gets_a_shard_of_its_own(self):
        history = sweeps.durations([report(("milkybar-cli::brand_new", "a", 9000))])
        jobs = sweeps.plan(METADATA, history)["workspace"]["include"]
        self.assertIn(["--test brand_new"], [flags(job) for job in jobs])

    def test_tests_that_run_at_once_share_the_time(self):
        slow, isolated = sweeps.PROTO, sweeps.ISOLATED[0]
        history = sweeps.durations(
            [
                report(("one", "a", 10), ("one", "b", 4), ("two", "a", 4), ("two", "b", 0, 7)),
                report((slow, isolated, 5), (slow, "other", 5, 5), ("one", "c", 1, 10)),
            ]
        )
        want = {"one": 4 * 2 / 3 + 6 + 1, "two": 4 / 3, f"{slow} {isolated}": 5, slow: 5}
        self.assertEqual(history.keys(), want.keys())
        for unit, seconds in want.items():
            self.assertAlmostEqual(history[unit], seconds)

    def test_unusable_history_is_ignored(self):
        valid = ("milkybar-core", "a", 1)
        for reports in [
            [StringIO("broken")],
            [report(valid), report(("milkybar-core", "b", "nan"))],
            [report(valid), report(("milkybar-core", "b", -1))],
            ["/nonexistent/report.xml"],
        ]:
            self.assertEqual(sweeps.durations(reports), {})


class Coverage(unittest.TestCase):
    METADATA = {"packages": [package("one", ("lib", "one")), package("two", ("lib", "two"))]}
    ONE = {
        "testcases": {
            "a": {"filter-match": {"status": "matches"}},
            "b": {"filter-match": {"status": "mismatch", "reason": "ignored"}},
        }
    }
    TWO = {"testcases": {"a": {"filter-match": {"status": "matches"}}}}
    # Two shards can build the same binary.
    LISTINGS = [{"rust-suites": {"one": ONE, "two": TWO}}, {"rust-suites": {"two": TWO}}]

    def differences(self, *reports, listings=LISTINGS):
        return sweeps.coverage(self.METADATA, listings, reports)[1]

    def test_each_listed_test_runs_once(self):
        one, two = ("one", "a", 1), ("two", "a", 1)
        self.assertEqual(self.differences(report(one), report(two)), [])
        self.assertEqual(self.differences(report(one)), ["not run: two a"])
        self.assertEqual(
            self.differences(report(one, two), report(two)),
            ["run again or not listed: two a"],
        )
        self.assertEqual(
            self.differences(report(one, two, ("three", "a", 1))),
            ["run again or not listed: three a"],
        )

    def test_each_target_is_built(self):
        one, two = ("one", "a", 1), ("two", "a", 1)
        self.assertEqual(
            self.differences(report(one), listings=[{"rust-suites": {"one": self.ONE}}]),
            ["not built: two"],
        )
        three = {"rust-suites": {"three": {"testcases": {}}}}
        self.assertEqual(
            self.differences(report(one, two), listings=[*self.LISTINGS, three]),
            ["not a target: three"],
        )


if __name__ == "__main__":
    unittest.main()
