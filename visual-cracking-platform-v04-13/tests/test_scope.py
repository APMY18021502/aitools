"""Scope gate tests — stdlib unittest, no hardware."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vizcrack.scope import Scope


class TestScope(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
        self.tmp.write(
            "# comment\n"
            "asus3000|60:CF:84:66:DE:1D|6|自家\n"
            "asus3000-5G|60:CF:84:66:DE:1E|36|\n"
            "1601|TO-FILL|TO-FILL|待填\n"
            "bad|not-a-mac|6|\n"
            "\n")
        self.tmp.close()
        self.scope = Scope(self.tmp.name)

    def tearDown(self):
        os.unlink(self.tmp.name)

    def test_loads_only_valid_entries(self):
        self.assertEqual(len(self.scope.entries), 2)

    def test_bssid_case_insensitive(self):
        self.assertTrue(self.scope.check_bssid("60:cf:84:66:de:1d")[0])

    def test_off_list_refused(self):
        ok, reason = self.scope.check_bssid("11:22:33:44:55:66")
        self.assertFalse(ok)
        self.assertIn("越界拒绝", reason)

    def test_placeholder_not_in_scope(self):
        self.assertNotIn("TO-FILL", self.scope.bssids)
        self.assertFalse(self.scope.check_ssid("1601")[0])

    def test_malformed_bssid_refused(self):
        self.assertFalse(self.scope.check_bssid("not-a-mac")[0])
        self.assertFalse(self.scope.check_bssid("")[0])

    def test_empty_target_refused(self):
        self.assertFalse(self.scope.check()[0])


if __name__ == "__main__":
    unittest.main()
