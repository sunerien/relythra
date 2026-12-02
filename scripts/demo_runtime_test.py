import unittest

from demo_assertions import runtime_memory_growth_observed


class RuntimeMemoryGrowthTests(unittest.TestCase):
    def test_detects_growth_for_same_raw_cgroup(self):
        before = {"/raw/cgroup/a": 64 * 1024 * 1024}
        after = {"/raw/cgroup/a": 80 * 1024 * 1024}

        self.assertTrue(runtime_memory_growth_observed(before, after, 16 * 1024 * 1024))

    def test_rejects_growth_below_threshold(self):
        before = {"/raw/cgroup/a": 64 * 1024 * 1024}
        after = {"/raw/cgroup/a": 80 * 1024 * 1024 - 1}

        self.assertFalse(runtime_memory_growth_observed(before, after, 16 * 1024 * 1024))

    def test_does_not_compare_replaced_cgroup_identity(self):
        before = {"/raw/cgroup/a": 64 * 1024 * 1024}
        after = {"/raw/cgroup/b": 96 * 1024 * 1024}

        self.assertFalse(runtime_memory_growth_observed(before, after, 16 * 1024 * 1024))

    def test_ignores_invalid_or_negative_samples(self):
        before = {"/raw/cgroup/a": -1}
        after = {"/raw/cgroup/a": 128 * 1024 * 1024}

        self.assertFalse(runtime_memory_growth_observed(before, after, 16 * 1024 * 1024))


if __name__ == "__main__":
    unittest.main()
