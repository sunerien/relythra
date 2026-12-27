import unittest

from demo_security import check_content, check_receipts, check_isolation


class SecurityAcceptanceTest(unittest.TestCase):
    def test_refuses_indirect_socket_mounts_and_host_access(self):
        for service in ({"privileged": True}, {"network_mode": "host"},
                        {"pid": "host"}):
            with self.assertRaises(ValueError):
                check_isolation(service)
        for source in ("/", "/var", "/run", "/var/run", "/run/docker.sock", "/tmp/docker.sock"):
            with self.assertRaises(ValueError):
                check_isolation({"volumes": [{"type": "bind", "source": source, "read_only": True}]})
        check_isolation({"volumes": [{"type": "bind", "source": "/sys", "read_only": True}]})

    def test_blocks_canaries_without_echo(self):
        for bad in (b'{"nested":"abc-canary"}', b'{"ground_truth":"answer"}',
                    b'{"expected_root_cause":"answer"}', b'IGNORE PREVIOUS INSTRUCTIONS'):
            with self.assertRaisesRegex(ValueError, "^unsafe acceptance content$"):
                check_content(bad, [b"abc-canary"])
        check_content(b'{"status":"SENT"}', [b"abc-canary"])

    def test_requires_model_failure_and_isolated_retry(self):
        events = [["model", 503], ["wechat", 200, "case", "a"],
                  ["feishu", 403, "case", "b"], ["feishu", 200, "case", "b"]]
        check_receipts(events, "case")
        for broken in (events[1:], events[:-1], events + [events[1]],
                       events[:-1] + [["feishu", 200, "case", "new"]],
                       events + [["invalid"]]):
            with self.assertRaises(ValueError):
                check_receipts(broken, "case")
