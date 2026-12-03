import hashlib
import unittest

from demo_assertions import (
    runtime_memory_evidence_growth_observed,
    runtime_memory_growth_observed,
    runtime_memory_history_ready,
    runtime_memory_range_growth_observed,
    runtime_series_count_within_limit,
)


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

    def test_runtime_series_cardinality_must_fit_worker_limit(self):
        self.assertTrue(runtime_series_count_within_limit(100, 100))
        self.assertTrue(runtime_series_count_within_limit(0, 100))
        self.assertFalse(runtime_series_count_within_limit(101, 100))
        self.assertFalse(runtime_series_count_within_limit(True, 100))

    def test_runtime_history_must_cover_worker_query_grid(self):
        history = {"/raw/cgroup/a": [(100.0, 64), (220.0, 64), (340.0, 64)]}
        self.assertTrue(runtime_memory_history_ready(history, 240))
        self.assertFalse(runtime_memory_history_ready(history, 300))
        self.assertFalse(runtime_memory_history_ready({"/raw/cgroup/a": [(100.0, 64), (220.0, 64)]}, 240))

    def test_runtime_range_requires_pre_growth_and_post_growth_samples_for_same_cgroup(self):
        before = {"/raw/cgroup/a": 64}
        after = {"/raw/cgroup/a": [(100.0, 64), (220.0, 64), (340.0, 80)]}
        self.assertTrue(runtime_memory_range_growth_observed(before, after, 16))
        self.assertFalse(runtime_memory_range_growth_observed(before, {"/raw/cgroup/b": after["/raw/cgroup/a"]}, 16))
        self.assertFalse(runtime_memory_range_growth_observed(before, {"/raw/cgroup/a": [(100.0, 80), (220.0, 64)]}, 16))
        self.assertFalse(runtime_memory_range_growth_observed(before, {"/raw/cgroup/a": [(100.0, 64), (220.0, 79)]}, 16))

    def test_persisted_evidence_matches_raw_cgroup_identity_and_growth(self):
        raw_id = "/raw/cgroup/inventory"
        before = {raw_id: 64 * 1024 * 1024}
        measurements = [{
            "entity_type": "CONTAINER",
            "entity_id": hashlib.sha256(b"demo-host\x00/raw/cgroup/inventory").digest()[:8].hex(),
            "host_id": "demo-host",
            "mapping_status": "raw_cgroup_only",
            "measurement": {"samples": [
                {"timestamp": "2026-12-02T00:00:00Z", "value": 64 * 1024 * 1024},
                {"timestamp": "2026-12-02T00:00:30Z", "value": 80 * 1024 * 1024},
            ]},
        }]

        self.assertTrue(runtime_memory_evidence_growth_observed(before, measurements, "demo-host", 16 * 1024 * 1024))

    def test_persisted_evidence_rejects_mismatched_identity_and_unsupported_mapping(self):
        raw_id = "/raw/cgroup/inventory"
        before = {raw_id: 64 * 1024 * 1024}
        measurements = [{
            "entity_type": "CONTAINER", "entity_id": "another-container", "host_id": "demo-host",
            "mapping_status": "raw_cgroup_only",
            "measurement": {"samples": [
                {"timestamp": "2026-12-02T00:00:00Z", "value": 64 * 1024 * 1024},
                {"timestamp": "2026-12-02T00:00:30Z", "value": 96 * 1024 * 1024},
            ]},
        }]

        self.assertFalse(runtime_memory_evidence_growth_observed(before, measurements, "demo-host", 16 * 1024 * 1024))
        measurements[0]["entity_id"] = hashlib.sha256(b"demo-host\x00/raw/cgroup/inventory").digest()[:8].hex()
        measurements[0]["mapping_status"] = "explicit_mapping"
        self.assertFalse(runtime_memory_evidence_growth_observed(before, measurements, "demo-host", 16 * 1024 * 1024))

    def test_persisted_evidence_rejects_insufficient_growth_or_sample_count(self):
        raw_id = "/raw/cgroup/inventory"
        before = {raw_id: 64 * 1024 * 1024}
        identity = hashlib.sha256(b"demo-host\x00/raw/cgroup/inventory").digest()[:8].hex()
        observation = {
            "entity_type": "CONTAINER", "entity_id": identity, "host_id": "demo-host",
            "mapping_status": "raw_cgroup_only",
            "measurement": {"samples": [
                {"timestamp": "2026-12-02T00:00:00Z", "value": 64 * 1024 * 1024},
                {"timestamp": "2026-12-02T00:00:30Z", "value": 80 * 1024 * 1024 - 1},
            ]},
        }
        self.assertFalse(runtime_memory_evidence_growth_observed(before, [observation], "demo-host", 16 * 1024 * 1024))
        observation["measurement"]["samples"].pop()
        self.assertFalse(runtime_memory_evidence_growth_observed(before, [observation], "demo-host", 16 * 1024 * 1024))

    def test_persisted_evidence_requires_growth_after_the_baseline_sample(self):
        raw_id = "/raw/cgroup/inventory"
        before = {raw_id: 64 * 1024 * 1024}
        identity = hashlib.sha256(b"demo-host\x00/raw/cgroup/inventory").digest()[:8].hex()
        observation = {
            "entity_type": "CONTAINER", "entity_id": identity, "host_id": "demo-host",
            "mapping_status": "raw_cgroup_only",
            "measurement": {"samples": [
                {"timestamp": "2026-12-02T00:00:00Z", "value": 96 * 1024 * 1024},
                {"timestamp": "2026-12-02T00:00:30Z", "value": 64 * 1024 * 1024},
            ]},
        }
        self.assertFalse(runtime_memory_evidence_growth_observed(before, [observation], "demo-host", 16 * 1024 * 1024))

    def test_persisted_evidence_rejects_wrong_host_and_invalid_timestamps(self):
        raw_id = "/raw/cgroup/inventory"
        before = {raw_id: 64 * 1024 * 1024}
        identity = hashlib.sha256(b"demo-host\x00/raw/cgroup/inventory").digest()[:8].hex()
        observation = {
            "entity_type": "CONTAINER", "entity_id": identity, "host_id": "other-host",
            "mapping_status": "raw_cgroup_only",
            "measurement": {"samples": [
                {"timestamp": "2026-12-02T00:00:00Z", "value": 64 * 1024 * 1024},
                {"timestamp": "2026-12-02T00:00:30Z", "value": 96 * 1024 * 1024},
            ]},
        }
        self.assertFalse(runtime_memory_evidence_growth_observed(before, [observation], "demo-host", 16 * 1024 * 1024))
        observation["host_id"] = "demo-host"
        observation["measurement"]["samples"][1]["timestamp"] = "not-a-timestamp"
        self.assertFalse(runtime_memory_evidence_growth_observed(before, [observation], "demo-host", 16 * 1024 * 1024))

    def test_persisted_evidence_rejects_service_attribution_and_invalid_samples(self):
        raw_id = "/raw/cgroup/inventory"
        before = {raw_id: 64 * 1024 * 1024}
        measurements = [{
            "entity_type": "CONTAINER", "entity_id": hashlib.sha256(b"demo-host\x00/raw/cgroup/inventory").digest()[:8].hex(), "host_id": "demo-host",
            "mapping_status": "raw_cgroup_only", "service": "inventory",
            "measurement": {"samples": [
                {"timestamp": "2026-12-02T00:00:00Z", "value": 64 * 1024 * 1024},
                {"timestamp": "2026-12-02T00:00:30Z", "value": 96 * 1024 * 1024},
            ]},
        }]

        self.assertFalse(runtime_memory_evidence_growth_observed(before, measurements, "demo-host", 16 * 1024 * 1024))
        measurements[0].pop("service")
        measurements[0]["measurement"]["samples"][1]["value"] = float("nan")
        self.assertFalse(runtime_memory_evidence_growth_observed(before, measurements, "demo-host", 16 * 1024 * 1024))


if __name__ == "__main__":
    unittest.main()
