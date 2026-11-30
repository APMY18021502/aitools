"""v0.2 tests — stdlib unittest, no hardware, no subprocess attack."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vizcrack import chains, nic, report
from vizcrack.ai_bridge import parse_tool_calls, run_tool_call_loop
from vizcrack.scope import Scope
from vizcrack.state import TaskStore


def _scope():
    tmp = tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
    tmp.write("asus3000|60:CF:84:66:DE:1D|6|\n")
    tmp.close()
    # v0.4: attack tools require a valid authorization header.
    from vizcrack.authorization import write_authorization
    write_authorization(tmp.name, "TEST-AUTH", "2099-12-31",
                        not_before="2020-01-01")
    return tmp.name, Scope(tmp.name)


class TestSortHelpers(unittest.TestCase):
    def test_sort_devices_by_signal(self):
        devs = [{"mac": "A", "power": "-80", "packets": "1"},
                {"mac": "B", "power": "-40", "packets": "9"}]
        out = chains.sort_devices(devs, "signal")
        self.assertEqual(out[0]["mac"], "B")  # strongest first

    def test_sort_devices_by_packets(self):
        devs = [{"mac": "A", "power": "-40", "packets": "1"},
                {"mac": "B", "power": "-80", "packets": "9"}]
        self.assertEqual(chains.sort_devices(devs, "packets")[0]["mac"], "B")

    def test_sort_aps_by_channel(self):
        aps = [{"ssid": "b", "channel": "36", "power": "-75"},
               {"ssid": "a", "channel": "6", "power": "-44"}]
        self.assertEqual(chains.sort_aps(aps, "channel")[0]["ssid"], "a")


class TestHandshakeValidation(unittest.TestCase):
    def test_parse_handshake_check(self):
        self.assertTrue(chains.parse_handshake_check("1 handshake")["has_handshake"])
        self.assertFalse(chains.parse_handshake_check("No handshake found")["has_handshake"])
        self.assertEqual(chains.parse_handshake_check("1 handshake")["count"], 1)

    def test_validate_missing_file(self):
        res = chains.validate_handshake_file("/tmp/does-not-exist-xyz.hc22000")
        self.assertFalse(res["checked"])

    def test_validate_hc22000(self):
        with tempfile.NamedTemporaryFile("w", suffix=".hc22000", delete=False) as fh:
            fh.write("WPA*02*abc\n")
            path = fh.name
        try:
            res = chains.validate_handshake_file(path)
            self.assertTrue(res["checked"])
            self.assertTrue(res["has_handshake"])
        finally:
            os.unlink(path)


class TestPMKID(unittest.TestCase):
    def test_pmkid_capture_command(self):
        cmd = chains.pmkid_capture_command("6", "/tmp/pmkid-1")
        self.assertIn("hcxdumptool", cmd)
        self.assertIn("-c", cmd)

    def test_pmkid_convert_command(self):
        cmd = chains.pmkid_convert_command("/tmp/x.pcapng", "/tmp/x.hc22000")
        self.assertEqual(cmd[0], "hcxpcapngtool")
        with self.assertRaises(ValueError):
            chains.pmkid_convert_command("/tmp/x.cap", "/tmp/x.hc22000")

    def test_deauth_station_command(self):
        cmd = chains.deauth_station_command("60:CF:84:66:DE:1D", "AA:BB:CC:11:22:33")
        self.assertIn("-c", cmd)
        self.assertIn("AA:BB:CC:11:22:33", cmd)
        with self.assertRaises(ValueError):
            chains.deauth_station_command("60:CF:84:66:DE:1D", "")

    def test_pmkid_tools_present_returns_tuple(self):
        ok, reason = chains.pmkid_tools_present()
        self.assertIsInstance(ok, bool)
        self.assertIsInstance(reason, str)


class TestParallelRunner(unittest.TestCase):
    def test_max_two(self):
        from vizcrack.chains import ChainRunner, ParallelRunner
        pr = ParallelRunner()
        self.assertTrue(pr.register(1, ChainRunner()))
        self.assertTrue(pr.register(2, ChainRunner()))
        self.assertFalse(pr.register(3, ChainRunner()))
        self.assertEqual(pr.active_count(), 2)
        pr.unregister(1)
        self.assertTrue(pr.register(3, ChainRunner()))


class TestNICv02(unittest.TestCase):
    def test_start_eth0_empty(self):
        self.assertEqual(nic.start_interface_commands("eth0"), [])

    def test_start_wlan1mon(self):
        cmds = nic.start_interface_commands("wlan1mon")
        self.assertTrue(len(cmds) >= 1)

    def test_switch_channel_invalid(self):
        ok, _ = nic.switch_channel("not-a-channel")
        self.assertFalse(ok)

    def test_parse_iw_dev_info(self):
        info = nic.parse_iw_dev_info("Interface wlan1mon\n\ttype monitor\n\tchannel 6\n")
        self.assertEqual(info["channel"], "6")


class TestAIToolLoop(unittest.TestCase):
    def test_parse_json_tool_call(self):
        calls = parse_tool_calls('{"tool": "scan_targets", "args": {}}')
        self.assertEqual(calls[0]["tool"], "scan_targets")

    def test_parse_fenced_tool_call(self):
        calls = parse_tool_calls('```json\n{"tool": "run_hashcat", "args": {"bssid": "60:CF:84:66:DE:1D"}}\n```')
        self.assertEqual(calls[0]["args"]["bssid"], "60:CF:84:66:DE:1D")

    def test_loop_refuses_off_list_without_executor(self):
        _path, scope = _scope()
        try:
            res = run_tool_call_loop(
                '{"tool": "run_hashcat", "args": {"bssid": "11:22:33:44:55:66"}}', scope)
            self.assertFalse(res[0]["allowed"])
            self.assertIsNone(res[0]["result"])
        finally:
            os.unlink(_path)

    def test_loop_executes_in_scope_only(self):
        _path, scope = _scope()
        try:
            seen = []
            res = run_tool_call_loop(
                '{"tool": "run_hashcat", "args": {"bssid": "60:CF:84:66:DE:1D"}}',
                scope, executor=lambda t, a: seen.append(t))
            self.assertTrue(res[0]["allowed"])
            self.assertEqual(seen, ["run_hashcat"])
        finally:
            os.unlink(_path)


class TestReportAndArchive(unittest.TestCase):
    def setUp(self):
        self.store = TaskStore(db_path=":memory:")
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        self.store.close()

    def test_report_html_contains_ptes_and_scope(self):
        _path, scope = _scope()
        try:
            tid = self.store.create_task("asus3000", "60:CF:84:66:DE:1D", "6", "WPS")
            self.store.transition(tid, "已发现")
            out = os.path.join(self.tmpdir, "report.html")
            report.generate_html_report(self.store, scope, [("自检", True, "ok")],
                                        ["log line 1"], out)
            with open(out, encoding="utf-8") as fh:
                html = fh.read()
            self.assertIn("PTES", html)
            self.assertIn("60:CF:84:66:DE:1D", html)
            self.assertIn("Pre-engagement", html)
        finally:
            os.unlink(_path)

    def test_evidence_pack(self):
        _path, scope = _scope()
        try:
            dest = report.export_evidence_pack(
                self.store, scope, [], ["a", "b"], target_label="asus3000",
                base_dir=self.tmpdir)
            self.assertTrue(os.path.exists(os.path.join(dest, "report.html")))
            self.assertTrue(os.path.exists(os.path.join(dest, "tasks.json")))
            self.assertTrue(os.path.exists(os.path.join(dest, "log.txt")))
        finally:
            os.unlink(_path)

    def test_archive_filter(self):
        tid = self.store.create_task("asus3000", "60:CF:84:66:DE:1D", "6", "WPS")
        self.store.transition(tid, "已发现")
        tid2 = self.store.create_task("asus3000-5G", "60:CF:84:66:DE:1E", "36", "握手+hashcat")
        self.assertEqual(len(self.store.filter_tasks(query="5G")), 1)
        self.assertEqual(len(self.store.filter_tasks(state="已发现")), 1)
        self.assertEqual(len(self.store.filter_tasks()), 2)

    def test_update_progress_and_signal_history(self):
        tid = self.store.create_task("asus3000", "60:CF:84:66:DE:1D", "6", "WPS")
        self.store.update_progress(tid, progress=42.5, speed="289.8 kH/s")
        self.assertEqual(self.store.get_task(tid)["progress"], 42.5)
        self.store.record_signal(tid, "-44")
        self.assertEqual(self.store.get_signal_history(tid)[0]["power"], "-44")
        self.assertTrue(self.store.get_events(tid))


if __name__ == "__main__":
    unittest.main()
