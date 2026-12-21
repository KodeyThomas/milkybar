import unittest
from io import StringIO

import ci_sweeps as sweeps


def report(shard, duration):
    binary = sweeps.PROTO
    name = sweeps.GENERATED[shard]
    cases = [f'<testcase classname="{binary}" name="{name}" time="{duration}"/>']
    for binary in sweeps.DEFAULT[shard]:
        cases.append(f'<testcase classname="{binary}" name="other" time="1"/>')
    return StringIO("<testsuite>" + "".join(cases) + "</testsuite>")


class SweepPlan(unittest.TestCase):
    def test_unusable_history_keeps_the_default_split(self):
        for reports in [
            [],
            [report("A", 20)],
            [StringIO("broken")],
            [report("A", "nan"), report("B", 20)],
        ]:
            self.assertEqual(sweeps.balance(reports), sweeps.DEFAULT)

    def test_equal_costs_distribute_each_binary_once(self):
        groups = sweeps.balance([report("A", 5), report("B", 5)])
        self.assertCountEqual(groups["A"] + groups["B"], sweeps.BINARIES)
        self.assertLessEqual(abs(len(groups["A"]) - len(groups["B"])), 1)

    def test_slower_generated_sweep_gets_less_work(self):
        for slow, fast in [("A", "B"), ("B", "A")]:
            groups = sweeps.balance([report(slow, 10), report(fast, 1)])
            self.assertEqual(groups[slow], [])
            self.assertCountEqual(groups[fast], sweeps.BINARIES)
            job = sweeps.job(slow, groups[slow])
            self.assertEqual(job["targets"], "-p milkybar-proto --test differential")
            self.assertIn(sweeps.GENERATED[slow], job["filter"])
            self.assertNotIn(sweeps.GENERATED[fast], job["filter"])


if __name__ == "__main__":
    unittest.main()
