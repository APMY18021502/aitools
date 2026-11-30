"""Parser + state-machine tests — stdlib unittest, no hardware."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vizcrack import chains
from vizcrack.state import TaskStore

SAMPLE_CSV = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Auth, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
60:CF:84:66:DE:1D, 2026-11-20 10:00:00, 2026-11-20 10:05:00, 6, 130, WPA2, CCMP, PSK, -44, 485, 32, 0.0.0.0, 8, asus3000,
Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
48:8F:4C:81:C0:FE, 2026-11-20 10:01:00, 2026-11-20 10:05:00, -40, 120, 60:CF:84:66:DE:1D,
AA:BB:CC:11:22:33, 2026-11-20 10:02:00, 2026-11-20 10:04:30, -55, 48, 60:CF:84:66:DE:1D,
"""


class TestParsers(unittest.TestCase):
    def test_airodump_csv(self):
        aps, stations = chains.parse_airodump_csv(SAMPLE_CSV)
        self.assertEqual(len(aps), 1)
        self.assertEqual(aps[0]["ssid"], "asus3000")
        self.assertEqual(aps[0]["power"], "-44")
        self.assertEqual(len(stations), 2)
        self.assertEqual(stations[0]["mac"], "48:8F:4C:81:C0:FE")
        self.assertEqual(stations[1]["packets"], "48")

    def test_hashcat_status_lines(self):
        self.assertEqual(
            chains.parse_hashcat_line("Status...........: Cracked")["status"], "Cracked")
        self.assertEqual(
            chains.parse_hashcat_line("Recovered........: 1/1 (100.00%) Digests")["recovered"], (1, 1))
        self.assertEqual(
            chains.parse_hashcat_line("Progress.........: 28578237/28578237 (100.00%)")["progress"],
            (28578237, 28578237, 100.0))
        self.assertTrue(
            chains.parse_hashcat_line("Status...........: Exhausted")["exhausted"])

    def test_reaver_lines(self):
        self.assertEqual(chains.parse_reaver_line("[+] 42.5% complete")["progress"], 42.5)
        self.assertEqual(chains.parse_reaver_line("WPS PIN: '12345670'")["pin"], "12345670")

    def test_failure_next_step(self):
        self.assertIn("rockyou", chains.classify_failure("wordlist_exhausted"))
        self.assertNotIn("8 分钟", chains.classify_failure("timeout"))

    def test_hashcat_command_guards(self):
        with self.assertRaises(ValueError):
            chains.hashcat_command("/tmp/x.cap")
        cmd = chains.hashcat_command("/tmp/x.hc22000")
        self.assertEqual(cmd[:3], ["hashcat", "-m", "22000"])
        self.assertIn("-w", cmd)

    def test_wps_command(self):
        cmd = chains.wps_command("60:CF:84:66:DE:1D", "6")
        self.assertIn("wlan1mon", cmd)
        self.assertIn("-K", cmd)


class TestStateMachine(unittest.TestCase):
    def setUp(self):
        self.store = TaskStore(db_path=":memory:")

    def tearDown(self):
        self.store.close()

    def test_full_flow(self):
        tid = self.store.create_task("asus3000", "60:CF:84:66:DE:1D", "6")
        self.assertEqual(self.store.get_task(tid)["state"], "待扫描")
        for state in ("已发现", "攻击中", "已破解", "归档"):
            self.store.transition(tid, state)
        self.assertEqual(self.store.get_task(tid)["state"], "归档")

    def test_illegal_transition_rejected(self):
        tid = self.store.create_task("asus3000", "60:CF:84:66:DE:1D", "6")
        with self.assertRaises(ValueError):
            self.store.transition(tid, "已破解")

    def test_no_deadline_field(self):
        # No 8-min rule: no deadline_at column at all.
        tid = self.store.create_task("asus3000", "60:CF:84:66:DE:1D", "6")
        self.store.transition(tid, "已发现")
        self.store.transition(tid, "攻击中")
        self.assertNotIn("deadline_at", self.store.get_task(tid))
        self.assertIsNotNone(self.store.elapsed_s(tid))

    def test_stats(self):
        tid = self.store.create_task("asus3000", "60:CF:84:66:DE:1D", "6")
        self.store.transition(tid, "已发现")
        self.assertEqual(self.store.stats()["found"], 1)


if __name__ == "__main__":
    unittest.main()
