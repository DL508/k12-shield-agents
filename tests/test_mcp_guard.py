import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from atd.mcp.guard import (  # noqa: E402
    AccessMode, ArgError, ParamSpec, ReadOnlyToolRegistry,
    v_ip, v_host, v_cve, v_identity, v_limit,
)
from atd.mcp.server import DataProviders, build_registry  # noqa: E402


class TestValidators(unittest.TestCase):
    def test_ip(self):
        self.assertEqual(v_ip("10.0.0.5"), "10.0.0.5")
        for bad in ["$(curl x)", "169.254.169.254/latest", "http://x", "1.2.3.4; rm", "../x"]:
            with self.assertRaises(ValueError):
                v_ip(bad)

    def test_host(self):
        self.assertEqual(v_host("web01.corp"), "web01.corp")
        for bad in ["../../etc/passwd", "a/b", "a\\b", "a b", "x" * 300, ""]:
            with self.assertRaises(ValueError):
                v_host(bad)

    def test_cve(self):
        self.assertEqual(v_cve("cve-2021-44228"), "CVE-2021-44228")
        for bad in ["CVE-21-1", "'; DROP TABLE--", "log4j"]:
            with self.assertRaises(ValueError):
                v_cve(bad)

    def test_limit(self):
        f = v_limit(500)
        self.assertEqual(f("50"), 50)
        for bad in [0, -1, 10_000_000, "abc"]:
            with self.assertRaises(ValueError):
                f(bad)


class TestRegistry(unittest.TestCase):
    def setUp(self):
        self.audit = []
        self.reg = build_registry(audit=self.audit.append)

    def test_valid_call(self):
        self.assertEqual(self.reg.call("get_asset_info", {"host": "web01"})["host"], "web01")

    def test_rejects_bad_arg(self):
        with self.assertRaises(ArgError):
            self.reg.call("get_recent_events_for_ip", {"ip": "$(x)"})

    def test_rejects_unexpected_arg(self):
        with self.assertRaises(ArgError):
            self.reg.call("get_asset_info", {"host": "web01", "extra": "x"})

    def test_rejects_missing_required(self):
        with self.assertRaises(ArgError):
            self.reg.call("get_asset_info", {})

    def test_optional_arg_omitted(self):
        # limit is optional on get_recent_events_for_ip
        self.assertEqual(self.reg.call("get_recent_events_for_ip", {"ip": "10.0.0.1"}), [])

    def test_unknown_tool(self):
        with self.assertRaises(ArgError):
            self.reg.call("rm_rf", {})

    def test_denials_audited_without_raw_values(self):
        try:
            self.reg.call("get_recent_events_for_ip", {"ip": "evil$(x)"})
        except ArgError:
            pass
        denied = [a for a in self.audit if a["decision"] == "denied"]
        self.assertTrue(denied)
        # raw arg value must never appear in the audit record
        self.assertNotIn("evil$(x)", str(denied))

    def test_write_tool_registration_refused(self):
        with self.assertRaises(PermissionError):
            self.reg.tool("delete_host", [ParamSpec("host", v_host)], mode=AccessMode.WRITE)

    def test_result_size_cap(self):
        class BigProvider(DataProviders):
            def recent_events_for_ip(self, ip, limit=50):
                return [{"i": i} for i in range(10_000)]
        reg = build_registry(providers=BigProvider())
        out = reg.call("get_recent_events_for_ip", {"ip": "10.0.0.1", "limit": 500})
        self.assertLessEqual(len(out), 500)


if __name__ == "__main__":
    unittest.main(verbosity=2)
