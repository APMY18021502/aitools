"""v0.4 tests — merge core: authorization gate, Kill Switch lock,
audit hash chain, verification queue, 10-section report, tool
registry. Hardware-free (stdlib unittest only).
"""
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from vizcrack import Scope, TaskStore, ai_bridge, report, tools
from vizcrack.audit import AuditWriter, verify as verify_audit
from vizcrack.authorization import check_authorization, write_authorization
from vizcrack.gui import TABS
from vizcrack.killswitch import KillSwitch
from vizcrack.state import suggest_queue_outcome


def _write_scope(path, entries=("asus3000|60:CF:84:66:DE:1D|6|自家\n",),
                 auth_id="TEST-AUTH", expires="2099-12-31"):
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(entries)
    if auth_id is not None:
        write_authorization(path, auth_id, expires, not_before="2020-01-01")
    return path


class TestAuthorization(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.td.name, "scope_list.txt")

    def tearDown(self):
        self.td.cleanup()

    def test_valid_scope_passes(self):
        _write_scope(self.path)
        scope = Scope(self.path)
        self.assertTrue(scope.authorization_ok())
        self.assertEqual(scope.auth_id, "TEST-AUTH")

    def test_missing_header_refused(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("asus3000|60:CF:84:66:DE:1D|6|自家\n")
        self.assertFalse(Scope(self.path).authorization_ok())

    def test_tampered_scope_refused(self):
        _write_scope(self.path)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write("asus3000-5G|60:CF:84:66:DE:1E|36|自家\n")
        ok, reason, _info = check_authorization(self.path)
        self.assertFalse(ok)
        self.assertIn("哈希", reason)

    def test_expired_scope_refused(self):
        _write_scope(self.path, expires="2000-01-01")
        self.assertFalse(Scope(self.path).authorization_ok())

    def test_missing_file_refused(self):
        ok, _reason, _info = check_authorization(
            os.path.join(self.td.name, "nope.txt"))
        self.assertFalse(ok)


class TestKillSwitch(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.ks = KillSwitch(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_lock_blocks_and_persists(self):
        self.assertFalse(self.ks.is_locked())
        self.assertTrue(self.ks.lock("测试急停"))
        self.assertTrue(self.ks.is_locked())
        self.assertTrue(KillSwitch(self.td.name).is_locked())

    def test_lock_is_idempotent(self):
        self.ks.lock("第一次")
        self.assertFalse(self.ks.lock("第二次"))

    def test_unlock_needs_reason_and_valid_auth(self):
        self.ks.lock("测试急停")
        ok, _ = self.ks.unlock("", authorization_ok=True)
        self.assertFalse(ok)
        ok, _ = self.ks.unlock("有原因", authorization_ok=False)
        self.assertFalse(ok)
        ok, _ = self.ks.unlock("有原因", authorization_ok=True)
        self.assertTrue(ok)
        self.assertFalse(self.ks.is_locked())


class TestAudit(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.writer = AuditWriter(self.td.name)
        for action in ("放行", "执行", "急停"):
            self.writer.append(action, action=f"测试{action}", target="asus3000")

    def tearDown(self):
        self.td.cleanup()

    def test_chain_verifies(self):
        res = verify_audit(self.writer.path)
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 3)

    def test_tamper_detected(self):
        lines = open(self.writer.path, encoding="utf-8").read().splitlines()
        lines[1] = lines[1].replace("执行", "执行X")
        open(self.writer.path, "w", encoding="utf-8").write(
            "\n".join(lines) + "\n")
        res = verify_audit(self.writer.path)
        self.assertFalse(res["ok"])
        self.assertIsNotNone(res["broken_at"])

    def test_deletion_detected(self):
        lines = open(self.writer.path, encoding="utf-8").read().splitlines()
        del lines[1]
        open(self.writer.path, "w", encoding="utf-8").write(
            "\n".join(lines) + "\n")
        res = verify_audit(self.writer.path)
        self.assertFalse(res["ok"])

    def test_seal_starts_new_segment(self):
        self.writer.seal_segment("测试封段")
        self.writer.append("恢复", action="测试恢复")
        res = verify_audit(self.writer.path)
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 5)


class TestVerificationQueue(unittest.TestCase):
    def setUp(self):
        self.store = TaskStore(db_path=":memory:")

    def tearDown(self):
        self.store.close()

    def _failed_task(self, fail_reason="密码不在 sage.policy.txt"):
        tid = self.store.create_task("asus3000", "60:CF:84:66:DE:1D",
                                     "6", "握手+hashcat")
        self.store.transition(tid, "已发现")
        self.store.transition(tid, "攻击中")
        self.store.transition(tid, "失败", fail_reason=fail_reason)
        return tid

    def test_failed_task_lands_in_queue_not_report(self):
        self._failed_task()
        items = self.store.list_queue()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["status"], "待验证")
        self.assertEqual(items[0]["suggested_outcome"], "无法复现")
        self.assertEqual(report.build_findings(self.store), [])

    def test_suggest_outcome_mapping(self):
        self.assertEqual(suggest_queue_outcome("密码不在 sage.policy.txt"), "无法复现")
        self.assertEqual(suggest_queue_outcome("Status: Exhausted"), "无法复现")
        self.assertEqual(suggest_queue_outcome("未抓到握手"), "无法复现")
        self.assertEqual(suggest_queue_outcome("WPS 已锁定"), "")

    def test_high_severity_needs_reviewer(self):
        self._failed_task()
        qid = self.store.list_queue()[0]["id"]
        self.store.conn.execute(
            "UPDATE verification_queue SET claimed_severity='高' WHERE id=?",
            (qid,))
        self.store.conn.commit()
        with self.assertRaises(ValueError):
            self.store.verify_queue_item(qid, "误报", verifier="甲", reason="r")
        item = self.store.verify_queue_item(
            qid, "误报", verifier="甲", reason="r", reviewer="乙",
            review_note="已复核")
        self.assertEqual(item["status"], "误报")

    def test_verify_and_reopen(self):
        self._failed_task()
        qid = self.store.list_queue()[0]["id"]
        item = self.store.verify_queue_item(qid, "已确认", verifier="甲",
                                            reason="二次复现成功")
        self.assertEqual(item["status"], "已确认")
        item = self.store.reopen_queue_item(qid, "出现新证据")
        self.assertEqual(item["status"], "待验证")

    def test_no_duplicate_open_entries(self):
        tid = self._failed_task()
        self.store.transition(tid, "已发现")
        self.store.transition(tid, "攻击中")
        self.store.transition(tid, "失败", fail_reason="又失败了")
        self.assertEqual(len(self.store.list_queue()), 1)


class TestReport(unittest.TestCase):
    def setUp(self):
        self.store = TaskStore(db_path=":memory:")
        self.td = tempfile.TemporaryDirectory()
        self.scope_path = os.path.join(self.td.name, "scope_list.txt")
        _write_scope(self.scope_path)
        self.scope = Scope(self.scope_path)

    def tearDown(self):
        self.store.close()
        self.td.cleanup()

    def _cracked(self):
        tid = self.store.create_task("asus3000", "60:CF:84:66:DE:1D",
                                     "6", "WPS")
        self.store.transition(tid, "已发现")
        self.store.transition(tid, "攻击中")
        self.store.transition(tid, "已破解", note="WPS PIN 已取回")
        return tid

    def _failed(self):
        tid = self.store.create_task("other-ap", "AA:BB:CC:11:22:33",
                                     "6", "握手+hashcat")
        self.store.transition(tid, "已发现")
        self.store.transition(tid, "攻击中")
        self.store.transition(tid, "失败", fail_reason="未抓到握手")
        return tid

    def test_report_has_10_sections(self):
        self._cracked()
        path = os.path.join(self.td.name, "report.html")
        report.generate_html_report(self.store, self.scope, [], [], path)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for section in report.REPORT_SECTIONS:
            self.assertIn(section, text)
        self.assertEqual(len(report.REPORT_SECTIONS), 10)

    def test_failed_task_not_in_findings_but_in_pending_list(self):
        self._cracked()
        self._failed()
        path = os.path.join(self.td.name, "report.html")
        report.generate_html_report(self.store, self.scope, [], [], path)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        sec6 = text.split("6 逐条发现")[1].split("7 攻击链")[0]
        self.assertIn("asus3000", sec6)
        self.assertNotIn("other-ap", sec6)
        self.assertIn("other-ap", text)  # in the 待验证清单
        self.assertIn("人工注明", text)  # CVSS is human-entered, never invented

    def test_evidence_pack_includes_audit_copy(self):
        self._cracked()
        audit_dir = os.path.join(self.td.name, "audit")
        writer = AuditWriter(self.td.name)
        writer.append("放行", action="测试")
        dest = report.export_evidence_pack(
            self.store, self.scope, [], [], base_dir=self.td.name,
            audit_dir=audit_dir)
        self.assertTrue(os.path.exists(os.path.join(dest, "report.html")))
        self.assertTrue(os.path.exists(os.path.join(dest, "queue.json")))
        self.assertTrue(os.path.exists(os.path.join(dest, "audit.log")))
        # The original audit log is untouched (copy only).
        self.assertTrue(os.path.exists(writer.path))


class TestToolsAndTabs(unittest.TestCase):
    def test_registry_lists_wifi_tools(self):
        names = {t["name"] for t in tools.list_tools("wifi")}
        self.assertGreaterEqual(
            names, {"airodump-ng", "aireplay-ng", "reaver", "hashcat",
                    "hcxdumptool", "hcxpcapngtool"})

    def test_ptes_stages_mapped(self):
        self.assertEqual(tools.ptes_stage_for_method("WPS"), "ptes-5-exploit")
        self.assertEqual(tools.ptes_stage_for_method("握手+hashcat"),
                         "ptes-5-exploit")
        self.assertEqual(tools.ptes_stage_for_method("PMKID"), "ptes-5-exploit")
        self.assertEqual(tools.ptes_stage_for_method("实时扫描"), "ptes-2-intel")
        self.assertEqual(tools.ptes_stage_for_method("不知道的方法"), "")

    def test_ai_tool_checked_against_registry_and_lock(self):
        path = os.path.join(tempfile.gettempdir(), "scope-v04-test.txt")
        try:
            _write_scope(path)
            scope = Scope(path)
            ok, _ = ai_bridge.validate_tool_call(
                "run_hashcat", {"bssid": "60:CF:84:66:DE:1D"}, scope)
            self.assertTrue(ok)
            ok, reason = ai_bridge.validate_tool_call(
                "run_hashcat", {"bssid": "60:CF:84:66:DE:1D"}, scope,
                locked=True)
            self.assertFalse(ok)
            self.assertIn("锁定", reason)
            ok, _ = ai_bridge.validate_tool_call("stop_task", {}, scope,
                                                 locked=True)
            self.assertTrue(ok)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_tabs_include_queue_and_defense(self):
        self.assertIn("验证队列", TABS)
        self.assertIn("防守（预留）", TABS)
        self.assertIn("仪表盘", TABS)
        self.assertIn("Web（预留）", TABS)

    def test_ap_listboxes_do_not_export_selection(self):
        # v0.4.1 regression (Kali 2026-11-20 22:59): clicking asus3000
        # in the AP list froze the GUI. Root cause: the two AP
        # listboxes (dashboard + WiFi tab) both exported their
        # selection to the X selection by default, so selecting in one
        # cleared the other, whose <<ListboxSelect>> handler selected
        # back — an infinite ping-pong. exportselection=False on every
        # Listbox breaks that loop (plus the _syncing_ap_selection
        # guard in the two handlers).
        import pathlib
        src = pathlib.Path(__file__).resolve().parent.parent.joinpath(
            "vizcrack", "gui.py").read_text(encoding="utf-8")
        for widget in ("self.dash_ap_list", "self.ap_list",
                       "self.today_list"):
            start = src.index(widget + " = tk.Listbox(")
            chunk = src[start:start + 400]
            self.assertIn("exportselection=False", chunk, widget)


class TestWlan1monReady(unittest.TestCase):
    # v0.4.2 regression (Kali 2026-11-20 23:32): airodump was capturing
    # on wlan1mon while the GUI said 'wlan1mon 未 UP' and refused to
    # start live scan. Root cause: the gate required ip-link state ==
    # 'UP', but a monitor interface reports state UNKNOWN (no carrier)
    # while administratively UP. Ready = type monitor + UP flag set.
    IW_MON = ("phy#1\n\tInterface wlan1mon\n\t\tifindex 6\n"
              "\t\twdev 0x100000002\n\t\taddr 48:8f:4c:81:c0:fe\n"
              "\t\ttype monitor\n\t\twiphy 1\n")
    IP_UNKNOWN_UP = ("6: wlan1mon: <BROADCAST,MULTICAST,UP,LOWER_UP> "
                     "mtu 1500 qdisc noqueue state UNKNOWN mode DEFAULT "
                     "group default qlen 1000\n")
    IP_DOWN = ("6: wlan1mon: <BROADCAST,MULTICAST> mtu 1500 qdisc "
               "noqueue state DOWN mode DEFAULT group default qlen 1000\n")

    def _run_with(self, iw_text, ip_text):
        from unittest import mock
        calls = {"iw": iw_text, "ip": ip_text}
        return mock.patch("vizcrack.nic._run",
                          side_effect=lambda cmd, timeout=5: calls[
                              "iw" if cmd[0] == "iw" else "ip"])

    def test_state_unknown_but_up_flag_is_ready(self):
        from vizcrack import nic
        with self._run_with(self.IW_MON, self.IP_UNKNOWN_UP):
            ok, reason = nic.wlan1mon_ready()
        self.assertTrue(ok, reason)
        self.assertIn("UNKNOWN", reason)

    def test_down_flags_is_not_ready(self):
        from vizcrack import nic
        with self._run_with(self.IW_MON, self.IP_DOWN):
            ok, _ = nic.wlan1mon_ready()
        self.assertFalse(ok)

    def test_missing_interface_is_not_ready(self):
        from vizcrack import nic
        with self._run_with("", self.IP_UNKNOWN_UP):
            ok, _ = nic.wlan1mon_ready()
        self.assertFalse(ok)

    def test_parse_ip_link_flags(self):
        from vizcrack import nic
        flags = nic.parse_ip_link_flags(self.IP_UNKNOWN_UP)
        self.assertEqual(flags["wlan1mon"],
                         "BROADCAST,MULTICAST,UP,LOWER_UP")


class TestPrivileged(unittest.TestCase):
    # v0.4.4 (Kali 2026-11-23): the platform ran the v2 script directly,
    # so launched as a normal user it aborted at step 3 with rc=255
    # (iw/ip need root) and wlan1mon was never rebuilt. Root-only
    # commands must go through pkexec when the platform is non-root.
    def test_root_runs_direct(self):
        from vizcrack import nic
        with mock.patch("os.geteuid", return_value=0):
            self.assertEqual(nic.privileged(["iw", "dev"]),
                             ["iw", "dev"])

    def test_non_root_with_pkexec_prefixes_it(self):
        from vizcrack import nic
        real_which = shutil.which
        with mock.patch("os.geteuid", return_value=1000), \
                mock.patch("shutil.which",
                           side_effect=lambda c: "/usr/bin/pkexec"
                           if c == "pkexec" else real_which(c)):
            self.assertEqual(nic.privileged(["iw", "dev", "wlan1mon", "del"]),
                             ["pkexec", "iw", "dev", "wlan1mon", "del"])

    def test_non_root_without_pkexec_runs_direct(self):
        from vizcrack import nic
        with mock.patch("os.geteuid", return_value=1000), \
                mock.patch("shutil.which", return_value=None):
            self.assertEqual(nic.privileged(["iw", "dev"]),
                             ["iw", "dev"])

    def test_start_wlan1mon_uses_pkexec_when_non_root(self):
        from vizcrack import nic
        real_which = shutil.which
        with mock.patch("os.geteuid", return_value=1000), \
                mock.patch("shutil.which",
                           side_effect=lambda c: "/usr/bin/pkexec"
                           if c == "pkexec" else real_which(c)):
            cmds = nic.start_interface_commands("wlan1mon")
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0][0], "pkexec")
            self.assertIn("setup-wlan1mon-v2.sh", cmds[0][1])
            self.assertEqual(cmds[0][2], "6")


class TestSwitchChannelWlan1Fallback(unittest.TestCase):
    # v0.4.6 (Kali 2026-11-24 00:07): WPS task #5 never started reaver
    # — it died at the channel-switch gate because wlan1mon never
    # reports a channel on this card (-1 quirk), so every attack was
    # refused before running. Second verification: wlan1's own
    # association DOES report its channel, and the radio is on it.
    IW_MON_NO_CHANNEL = "Interface wlan1mon\n\tifindex 6\n\taddr 48:8f:4c:81:c0:fe\n\ttype monitor\n\twiphy 1\n"
    IW_DEV_WLAN1_CH6 = ("phy#1\n\tInterface wlan1\n\t\tifindex 5\n"
                        "\t\taddr 48:8f:4c:81:c0:fe\n\t\tssid asus3000\n"
                        "\t\ttype managed\n\t\twiphy 1\n"
                        "\t\tchannel 6 (2437 MHz), width: 20 MHz\n"
                        "\tInterface wlan1mon\n\t\tifindex 6\n"
                        "\t\taddr 48:8f:4c:81:c0:fe\n\t\ttype monitor\n"
                        "\t\twiphy 1\n")
    IW_DEV_WLAN1_DOWN = ("phy#1\n\tInterface wlan1\n\t\tifindex 5\n"
                         "\t\taddr 48:8f:4c:81:c0:fe\n\t\ttype managed\n"
                         "\t\twiphy 1\n")

    def _run_switch(self, iw_dev_text):
        from vizcrack import nic
        def fake_run(cmd, timeout=5):
            if cmd == ["iw", "dev", "wlan1mon", "info"]:
                return self.IW_MON_NO_CHANNEL
            if cmd == ["iw", "dev"]:
                return iw_dev_text
            return ""
        with mock.patch("vizcrack.nic._run", side_effect=fake_run), \
                mock.patch("vizcrack.nic.run_commands",
                           return_value=[{"rc": 0, "out": ""}]):
            return nic.switch_channel(6)

    def test_wlan1_associated_on_channel_passes(self):
        ok, reason = self._run_switch(self.IW_DEV_WLAN1_CH6)
        self.assertTrue(ok)
        self.assertIn("wlan1", reason)

    def test_wlan1_not_associated_still_fails(self):
        ok, reason = self._run_switch(self.IW_DEV_WLAN1_DOWN)
        self.assertFalse(ok)
        self.assertIn("wlan1", reason)


class TestStoreThreadSafety(unittest.TestCase):
    # v0.4.8 (Kali 2026-11-24 09:09): the handshake thread died with
    # sqlite3.ProgrammingError at update_progress(handshake_file=cap)
    # — the connection was created on the main thread and SQLite
    # refuses cross-thread use. The .cap HAD been captured, but the
    # chain never reached hcxpcapngtool/hashcat and the task sat at
    # 攻击中 for 20 min with no outcome. On unfixed code this test
    # raises the same ProgrammingError from the worker thread.
    def test_worker_thread_may_update_progress(self):
        from vizcrack.state import TaskStore
        with tempfile.TemporaryDirectory() as td:
            store = TaskStore(os.path.join(td, "tasks.db"))
            tid = store.create_task("asus3000", "60:CF:84:66:DE:1D", "6")
            store.transition(tid, "已发现")
            store.transition(tid, "攻击中")
            errors: list[BaseException] = []

            def worker():
                try:
                    store.update_progress(tid, handshake_file="/tmp/x.cap")
                    store.transition(tid, "已破解")
                except BaseException as exc:  # noqa: BLE001 - test
                    errors.append(exc)

            t = threading.Thread(target=worker)
            t.start()
            t.join(timeout=10)
            self.assertFalse(t.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(store.get_task(tid)["state"], "已破解")

    def test_concurrent_read_write_no_errors(self):
        from vizcrack.state import TaskStore
        with tempfile.TemporaryDirectory() as td:
            store = TaskStore(os.path.join(td, "tasks.db"))
            tid = store.create_task("asus3000", "60:CF:84:66:DE:1D", "6")
            store.transition(tid, "已发现")
            errors: list[BaseException] = []

            def hammer(n):
                try:
                    for i in range(20):
                        store.update_progress(tid, progress=float(i))
                        store.get_task(tid)
                        store.list_tasks()
                except BaseException as exc:  # noqa: BLE001 - test
                    errors.append(exc)

            threads = [threading.Thread(target=hammer, args=(i,))
                       for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            self.assertEqual(errors, [])

    def test_attack_thread_exception_marks_task_failed(self):
        # A chain crash must queue task_done 失败, never leave the
        # task stuck at 攻击中.
        from vizcrack.gui import Dashboard
        q: queue.Queue = queue.Queue()
        fake_self = SimpleNamespace(
            demo=False, _ui_queue=q,
            parallel=mock.Mock(),
            _run_handshake=mock.Mock(
                side_effect=RuntimeError("boom")))
        fake_self.parallel.register.return_value = True
        with mock.patch("vizcrack.gui.nic.switch_channel",
                        return_value=(True, "ok")):
            Dashboard._attack_thread(
                fake_self, 1, {"bssid": "60:CF:84:66:DE:1D",
                               "channel": "6"}, "handshake")
        kinds = [item[0] for item in list(q.queue)]
        self.assertIn("task_done", kinds)
        done = [item[1] for item in list(q.queue)
                if item[0] == "task_done"]
        self.assertEqual(done[0][1], "失败")
        self.assertIn("boom", done[0][2])


class TestCloseCleanup(unittest.TestCase):
    # v0.4.7 (Kali 2026-11-24 08:30): last night's live-scan airodump
    # (PID 488867) was still running at 101.8% CPU with 8h27m CPU
    # time — the platform had been closed from the terminal, which
    # bypasses WM_DELETE_WINDOW, so _on_close never ran. The window
    # X button already cleaned up; the terminal/Ctrl+C/kill paths did
    # not. Two nets: signal handlers set a flag that _tick honours,
    # and every launch reaps orphaned platform scans (ppid 1, the
    # platform's own 'vizcrack-scan' prefix).
    PS_LISTING = (
        "  PID  PPID COMMAND\n"
        "  111     1 airodump-ng --channel 6 --write /tmp/vizcrack-scan-1"
        " --output-format csv wlan1mon\n"
        "  222  9999 airodump-ng --channel 6 --write /tmp/vizcrack-scan-2"
        " --output-format csv wlan1mon\n"
        "  333     1 airodump-ng --channel 6 --ignore-negative-one"
        " wlan1mon\n"
        "  444     1 python3 main.py\n")

    def test_sweep_reaps_only_orphaned_platform_scans(self):
        from vizcrack import gui
        killed: list[tuple[int, int]] = []

        def fake_kill(pid, sig):
            killed.append((pid, sig))

        fake_ps = mock.Mock()
        fake_ps.stdout = self.PS_LISTING
        with mock.patch("vizcrack.gui.subprocess.run",
                        return_value=fake_ps), \
                mock.patch("vizcrack.gui.os.kill",
                           side_effect=fake_kill), \
                mock.patch("vizcrack.gui._pid_alive",
                           return_value=False):
            reaped = gui._reap_stale_scan_procs()
        self.assertEqual(reaped, [111])
        sigs = {pid: sig for pid, sig in killed}
        self.assertIn(111, sigs)
        self.assertEqual(sigs[111], signal.SIGTERM)
        self.assertNotIn(222, sigs)  # live parent: another instance
        self.assertNotIn(333, sigs)  # hand-run airodump, no prefix
        self.assertNotIn(444, sigs)

    def test_signal_handler_sets_close_flag(self):
        from vizcrack import gui
        import threading
        fake_dash = mock.Mock()
        fake_dash._close_requested = threading.Event()
        fake_dash._scan_proc = None
        handlers: dict[int, object] = {}
        with mock.patch("vizcrack.gui.signal.signal",
                        side_effect=lambda s, h: handlers.__setitem__(s, h)), \
                mock.patch("vizcrack.gui.atexit.register"):
            gui._install_close_handlers(fake_dash)
        self.assertIn(signal.SIGTERM, handlers)
        self.assertIn(signal.SIGINT, handlers)
        self.assertIn(signal.SIGHUP, handlers)
        handlers[signal.SIGTERM](signal.SIGTERM, None)
        self.assertTrue(fake_dash._close_requested.is_set())

    def _write_fake_airodump(self, td, body):
        fake = os.path.join(td, "airodump-ng")
        with open(fake, "w") as fh:
            fh.write("#!/bin/sh\n" + body)
        os.chmod(fake, 0o755)
        return fake

    def test_scan_proc_registered_before_liveness_check(self):
        # Race the e2e SIGTERM test caught: _start_scan_proc slept 2 s
        # for its liveness check BEFORE assigning self._scan_proc, so
        # a close inside those 2 s reaped nothing and the scan thread
        # then orphaned the live proc. The proc must be visible to
        # _stop_all from the moment it is spawned.
        from vizcrack.gui import Dashboard, _reap_scan_proc
        with tempfile.TemporaryDirectory() as td:
            fake = self._write_fake_airodump(td, "sleep 300\n")
            fake_self = SimpleNamespace(
                _ui_queue=queue.Queue(), _scan_proc=None,
                _scan_stop=threading.Event())
            result = {}

            def run():
                result["proc"] = Dashboard._start_scan_proc(
                    fake_self, [fake, "--channel", "6"])

            t = threading.Thread(target=run, daemon=True)
            t.start()
            time.sleep(0.5)  # inside the 2 s liveness check
            proc = fake_self._scan_proc
            self.assertIsNotNone(
                proc, "scan proc must be registered before the check")
            self.assertIsNone(proc.poll())
            fake_self._scan_stop.set()  # what _stop_all does on close
            _reap_scan_proc(proc)
            self.assertIsNotNone(proc.poll())
            t.join(timeout=10)
            self.assertFalse(t.is_alive())

    def test_no_pkexec_retry_when_stopping(self):
        # Closing while the scan is starting must never spawn the
        # pkexec retry — the user already asked to stop.
        from vizcrack.gui import Dashboard
        with tempfile.TemporaryDirectory() as td:
            fake = self._write_fake_airodump(td, "exit 1\n")
            fake_self = SimpleNamespace(
                _ui_queue=queue.Queue(), _scan_proc=None,
                _scan_stop=threading.Event())
            fake_self._scan_stop.set()
            with mock.patch("vizcrack.gui.os.geteuid",
                            return_value=1000), \
                    mock.patch("vizcrack.gui.nic.privileged") as priv:
                result = Dashboard._start_scan_proc(fake_self, [fake])
            self.assertIsNone(result)
            priv.assert_not_called()
            self.assertIsNone(fake_self._scan_proc)


class TestReapScanProc(unittest.TestCase):
    # v0.4.5 (Kali 2026-11-23 23:38): a dead airodump lingered as
    # <defunct> because the scan thread never waited on it, while the
    # GUI kept claiming the scan was running. _reap_scan_proc must
    # terminate the whole process group (the scan may run via pkexec,
    # which parents the real airodump) and wait() to reap it.
    def test_reaps_live_process_group(self):
        from vizcrack.gui import _reap_scan_proc
        proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
        _reap_scan_proc(proc)
        self.assertIsNotNone(proc.poll())

    def test_reaps_already_dead_process(self):
        from vizcrack.gui import _reap_scan_proc
        proc = subprocess.Popen(["true"])
        proc.wait()
        _reap_scan_proc(proc)
        self.assertEqual(proc.poll(), 0)

    def test_scan_thread_retries_via_pkexec(self):
        import pathlib
        src = pathlib.Path(__file__).resolve().parent.parent.joinpath(
            "vizcrack", "gui.py").read_text(encoding="utf-8")
        self.assertIn('airodump_command("6", prefix, iface=self._monitor_iface)',
                      src)
        self.assertIn("nic.privileged(cmd)", src)
        self.assertIn("实时扫描已停止：airodump 已退出", src)


class TestScanPrefix(unittest.TestCase):
    # v0.4.3 regression (Kali 2026-11-21 17:25): the GUI kept showing
    # 16:58 scan data while the platform's airodump had run since
    # 17:20, because airodump-ng never overwrites an existing dump
    # file — with the fixed /tmp/vizcrack-scan prefix it wrote
    # -02.csv while the reader stayed on the stale -01.csv.
    def test_prefix_is_timestamped_and_unique_per_run(self):
        from vizcrack.gui import scan_prefix
        first = scan_prefix(now=1763729200.0)
        second = scan_prefix(now=1763729260.0)
        self.assertEqual(first, "/tmp/vizcrack-scan-1763729200")
        self.assertNotEqual(first, second)
        self.assertTrue(second.endswith("-1763729260"))

    def test_scan_thread_uses_scan_prefix(self):
        import pathlib
        src = pathlib.Path(__file__).resolve().parent.parent.joinpath(
            "vizcrack", "gui.py").read_text(encoding="utf-8")
        self.assertIn("prefix = scan_prefix()", src)
        self.assertNotIn('prefix = "/tmp/vizcrack-scan"', src)


class TestHandshakeCapture(unittest.TestCase):
    # v0.4.7 regression (Kali 2026-11-24 00:22): 握手+hashcat 第一次
    # 在平台上跑就失败。根因是 _run_handshake 复用了只写 csv 的
    # airodump_command：--output-format csv 时 airodump 只写 .csv，
    # 不写 .cap；代码随后却去读 {prefix}-01.cap，文件永远不存在，
    # 转换跳过、.hc22000 永远不产生，每次都报“未抓到握手”。
    # 第二个同类问题：deauth 前后两次抓包用同一个 prefix，第二次
    # 会写 -02.cap，代码只读 -01.cap（v0.4.3 实时扫描同款 bug）。
    def test_handshake_capture_command_includes_pcap(self):
        from vizcrack import chains
        cmd = chains.handshake_capture_command("6", "/tmp/vizcrack-9")
        self.assertIn("airodump-ng", cmd[0])
        fmt = cmd[cmd.index("--output-format") + 1]
        self.assertIn("pcap", fmt.split(","))
        self.assertIn("csv", fmt.split(","))

    def test_live_scan_command_stays_csv_only(self):
        # 实时扫描只要 csv，别把它的行为也改了。
        from vizcrack import chains
        cmd = chains.airodump_command("6", "/tmp/vizcrack-scan-1")
        fmt = cmd[cmd.index("--output-format") + 1]
        self.assertEqual(fmt, "csv")

    def test_run_handshake_uses_distinct_post_prefix(self):
        import pathlib
        src = pathlib.Path(__file__).resolve().parent.parent.joinpath(
            "vizcrack", "gui.py").read_text(encoding="utf-8")
        self.assertIn(
            'handshake_capture_command(str(ap["channel"]), prefix,', src)
        self.assertIn('post_prefix = prefix + "-post"', src)
        self.assertIn(
            'handshake_capture_command(str(ap["channel"]), post_prefix,',
            src)
        # v0.4.10: the cap is picked by newest_cap (airodump bumps
        # -01 -> -02 -> -03 when a same-prefix file already exists),
        # never by a hardcoded -01.
        self.assertIn("newest_cap(post_prefix)", src)
        self.assertIn("newest_cap(prefix)", src)
        self.assertNotIn(
            "cap = post_cap if os.path.exists(post_cap)", src)


class TestChainStdinDevNull(unittest.TestCase):
    # v0.4.9 regression (Kali 2026-11-24 09:15): reaver 1.6.6 prints
    # '[?] Restore previous session? [n/Y]' and reads stdin. The
    # platform launched it with stdin inherited from the launch
    # terminal, so reaver sat blocked 13+ min with 0 CPU, the GUI
    # log stuck at 'Switching wlan1mon to channel 6', and the user
    # could not type into the launch terminal at all. Chain
    # subprocesses must get stdin=DEVNULL, so a stdin-reading tool
    # gets EOF at once instead of blocking forever.
    def test_stdin_reading_command_returns_promptly(self):
        # The fake command reads one line from stdin, like reaver's
        # restore prompt. The test process's own stdin is swapped
        # for a pipe whose write end stays open, so an inherited
        # stdin BLOCKS (a TTY would do the same); DEVNULL stdin
        # must make the child see EOF and exit at once. Run in a
        # thread so a hang on unpatched code fails the test instead
        # of hanging the suite.
        from vizcrack.chains import ChainRunner
        r, w = os.pipe()
        saved = os.dup(0)
        runner = ChainRunner(log_cb=lambda line: None)
        result = {}

        def run():
            result["res"] = runner.run(
                [sys.executable, "-c", "input()"], timeout_s=5)

        t = threading.Thread(target=run, daemon=True)
        try:
            os.dup2(r, 0)
            t.start()
            t.join(timeout=8)
            self.assertFalse(
                t.is_alive(),
                "chain subprocess must not block on inherited stdin")
            self.assertIn("res", result)
        finally:
            runner.stop()
            os.dup2(saved, 0)
            os.close(saved)
            os.close(r)
            os.close(w)

    def test_all_chain_launch_sites_use_devnull_stdin(self):
        import pathlib
        base = pathlib.Path(__file__).resolve().parent.parent
        chains_src = base.joinpath("vizcrack", "chains.py").read_text(
            encoding="utf-8")
        gui_src = base.joinpath("vizcrack", "gui.py").read_text(
            encoding="utf-8")
        # ChainRunner.run: reaver / airodump / aireplay / hashcat / hcx.
        self.assertIn("stdin=subprocess.DEVNULL", chains_src)
        # validate_handshake_file: aircrack-ng / tshark check.
        self.assertEqual(chains_src.count("stdin=subprocess.DEVNULL"), 2)
        # Live-scan airodump spawn in gui.py.
        self.assertIn("stdin=subprocess.DEVNULL", gui_src)


class TestStopLiveScanOnly(unittest.TestCase):
    # v0.4.9 (promised 2026-11-24 09:07): the user asked whether the
    # live scan can be stopped after a handshake starts. There was
    # no scan-only control — _scan_stop was set only by _stop_all
    # (one-click stop: kills attack tasks AND triggers the Kill
    # Switch lock) and _on_close. "停止实时扫描" must stop the scan
    # proc only: attack tasks untouched, no lock.
    def _fake_dash(self, proc):
        return SimpleNamespace(
            _scan_proc=proc, _scan_stop=threading.Event(),
            parallel=mock.Mock(), store=mock.Mock(),
            killswitch=mock.Mock(),
            log=lambda line: None)

    def test_stop_live_scan_reaps_scan_only(self):
        from vizcrack.gui import Dashboard
        proc = subprocess.Popen(["sleep", "300"], start_new_session=True)
        fake_self = self._fake_dash(proc)
        fake_self.store.attacking_tasks.return_value = [{"id": 1}]
        Dashboard._stop_live_scan(fake_self)
        self.assertIsNotNone(proc.poll())
        self.assertIsNone(fake_self._scan_proc)
        self.assertTrue(fake_self._scan_stop.is_set())
        fake_self.parallel.stop_all.assert_not_called()
        fake_self.killswitch.lock.assert_not_called()
        fake_self.store.transition.assert_not_called()
        fake_self.store.attacking_tasks.assert_not_called()

    def test_stop_live_scan_when_not_running_is_noop(self):
        from vizcrack.gui import Dashboard
        logged: list[str] = []
        fake_self = self._fake_dash(None)
        fake_self.log = logged.append
        Dashboard._stop_live_scan(fake_self)
        self.assertTrue(any("未在运行" in line for line in logged))
        fake_self.parallel.stop_all.assert_not_called()
        fake_self.killswitch.lock.assert_not_called()
        fake_self.store.transition.assert_not_called()

    def test_stop_scan_button_wired_in_wifi_view(self):
        import pathlib
        src = pathlib.Path(__file__).resolve().parent.parent.joinpath(
            "vizcrack", "gui.py").read_text(encoding="utf-8")
        self.assertIn("停止实时扫描", src)
        self.assertIn("command=self._stop_live_scan", src)


class TestChainRunnerSelectLoop(unittest.TestCase):
    # v0.4.10 (Kali 2026-11-24 09:15 + sandbox): the old run() loop
    # blocked in readline() between timeout checks, so a silent
    # child starved the 900 s timeout entirely (sandbox: a silent
    # 10 s child with timeout_s=2 returned after 10.0 s with
    # timed_out=False — the 09:15 reaver was still alive past 09:30
    # for exactly this reason). It also span at ~100% CPU when a
    # child closed stdout but kept running: readline() returned ''
    # at once while poll() stayed None (measured 2.99 s CPU in a
    # 3 s window, plus a wasted 5 s blocking wait on the live
    # child after the timeout fired). The loop now waits on the fd
    # with select and a deadline.
    def test_silent_child_timeout_fires(self):
        from vizcrack.chains import ChainRunner
        runner = ChainRunner(log_cb=lambda line: None)
        t0 = time.time()
        res = runner.run(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            timeout_s=2)
        self.assertTrue(res["timed_out"])
        self.assertLess(time.time() - t0, 5)

    def test_eof_child_does_not_spin(self):
        # Child closes stdout+stderr (EOF for the reader) but keeps
        # running 30 s. Old code spun readline() at ~100% CPU for
        # the whole timeout window, then wasted 5 s more in a
        # blocking wait() on the live child (8.0 s wall, 2.99 s CPU).
        from vizcrack.chains import ChainRunner
        runner = ChainRunner(log_cb=lambda line: None)
        t0 = time.time()
        c0 = time.process_time()
        res = runner.run(
            [sys.executable, "-c",
             "import os, time; os.close(1); os.close(2); time.sleep(30)"],
            timeout_s=3)
        wall = time.time() - t0
        cpu = time.process_time() - c0
        self.assertTrue(res["timed_out"])
        self.assertLess(wall, 5)
        self.assertLess(cpu, 1.0)

    def test_returncode_reported(self):
        # Old code always returned rc=None: finally ran stop()
        # (which clears self.proc) before the return statement.
        from vizcrack.chains import ChainRunner
        runner = ChainRunner(log_cb=lambda line: None)
        self.assertEqual(runner.run(["true"], timeout_s=5)["rc"], 0)
        self.assertNotEqual(runner.run(["false"], timeout_s=5)["rc"], 0)

    def test_lines_still_streamed_with_parser(self):
        from vizcrack.chains import ChainRunner, parse_reaver_line
        lines: list[str] = []
        runner = ChainRunner(log_cb=lines.append)
        res = runner.run(
            [sys.executable, "-c", "print('[+] test 42.5% complete')"],
            timeout_s=5, parser=parse_reaver_line)
        self.assertFalse(res["timed_out"])
        self.assertEqual(res["rc"], 0)
        self.assertEqual(res["parsed"].get("progress"), 42.5)
        self.assertIn("[+] test 42.5% complete", lines)

    def test_flooding_child_all_lines_delivered(self):
        # A fast child must not lose lines to the new reader.
        from vizcrack.chains import ChainRunner
        lines: list[str] = []
        runner = ChainRunner(log_cb=lines.append)
        t0 = time.time()
        res = runner.run(
            [sys.executable, "-c",
             "for i in range(20000): print('x' * 80)"],
            timeout_s=30)
        self.assertFalse(res["timed_out"])
        self.assertEqual(len(lines), 20000)
        self.assertLess(time.time() - t0, 10)


class TestLogBound(unittest.TestCase):
    # v0.4.10 (Kali 2026-11-24 09:57): while handshake task #2 ran,
    # python3 sat at 99.1% CPU with RES 6.9 GB and the GUI froze.
    # Sandbox reproduction: a child printing ~100k lines/s through
    # the handshake path grew the log to 1.52M lines / +585 MB, and
    # the mainloop probe fired once in 155 s — _drain_queue never
    # returned because the queue filled faster than the Text widget
    # could absorb lines. The log list, the Text widget and the
    # per-tick drain are all bounded now; only informational log
    # lines are ever dropped, never task outcomes.
    class _FakeText:
        def __init__(self):
            self.lines: list[str] = []

        def insert(self, index, text):
            self.lines.extend(text.splitlines())

        def see(self, index):
            pass

        def delete(self, start, end):
            # delete("1.0", "N.0") removes lines 1..N-1.
            n = int(str(end).split(".")[0])
            del self.lines[:max(0, n - 1)]

    def _fake_dash(self):
        return SimpleNamespace(
            _log_lines=[], _log_widget_lines=0,
            log_text=self._FakeText())

    def test_log_caps_list_and_widget(self):
        from vizcrack.gui import (Dashboard, LOG_MAX_LINES,
                                  LOG_TRIM_CHUNK)
        dash = self._fake_dash()
        for i in range(LOG_MAX_LINES + 3000):
            Dashboard.log(dash, f"line {i}")
        self.assertLessEqual(len(dash._log_lines), LOG_MAX_LINES)
        # The widget is trimmed in chunks, so it may hold up to
        # one chunk past the cap between trims — still bounded.
        self.assertLessEqual(len(dash.log_text.lines),
                             LOG_MAX_LINES + LOG_TRIM_CHUNK)
        self.assertEqual(dash._log_lines[-1],
                         f"line {LOG_MAX_LINES + 2999}")

    def test_drain_drops_excess_log_but_keeps_task_done(self):
        from vizcrack.gui import Dashboard, LOG_MAX_PER_TICK
        q: queue.Queue = queue.Queue()
        for i in range(LOG_MAX_PER_TICK + 500):
            q.put(("log", f"flood {i}"))
        q.put(("task_done", (7, "失败", "done")))
        dash = self._fake_dash()
        dash._ui_queue = q
        dash.store = mock.Mock()
        dash.store.get_task.return_value = {
            "id": 7, "method": "握手+hashcat",
            "ssid": "asus3000", "bssid": "60:CF:84:66:DE:1D"}
        dash.parallel = mock.Mock()
        dash._audit_event = lambda *a, **k: True
        dash._refresh_tasks = lambda: None
        dash._refresh_queue = lambda: None
        dash.log = lambda line: Dashboard.log(dash, line)
        t0 = time.time()
        Dashboard._drain_queue(dash)
        self.assertLess(time.time() - t0, 2)
        self.assertEqual(q.qsize(), 0)
        # At most the per-tick cap of flood lines (+ the 1-line
        # dropped summary) reached the widget; on unpatched code
        # all 700 flood lines are inserted.
        self.assertLessEqual(len(dash.log_text.lines),
                             LOG_MAX_PER_TICK + 1)
        # The task outcome behind the flood was still processed.
        dash.store.transition.assert_called_once()
        args = dash.store.transition.call_args[0]
        self.assertEqual((args[0], args[1]), (7, "失败"))

    def test_put_log_bounded_drops_when_queue_deep(self):
        from vizcrack.gui import _put_log_bounded, UI_QUEUE_LOG_MAX
        q: queue.Queue = queue.Queue()
        for _ in range(UI_QUEUE_LOG_MAX + 10):
            q.put(("log", "x"))
        before = q.qsize()
        _put_log_bounded(q, "new line")
        self.assertEqual(q.qsize(), before)
        q2: queue.Queue = queue.Queue()
        _put_log_bounded(q2, "hello")
        self.assertEqual(q2.qsize(), 1)


class TestNewestCap(unittest.TestCase):
    # v0.4.10 (Kali 2026-11-24 09:54): the post-deauth capture
    # wrote -post-02.cap because -post-01.csv already existed from
    # the 08:53 run, but _run_handshake only ever read -01.cap —
    # on every repeat run of one task id it would read the
    # pre-deauth capture and report 'no handshake' even though the
    # post capture caught one.
    def test_prefers_newest_post_cap(self):
        from vizcrack.gui import newest_cap
        with tempfile.TemporaryDirectory() as td:
            post = os.path.join(td, "vizcrack-2-post")
            pre = os.path.join(td, "vizcrack-2")
            open(post + "-01.csv", "w").close()
            open(post + "-02.cap", "w").close()
            open(pre + "-01.cap", "w").close()
            self.assertEqual(newest_cap(post), post + "-02.cap")
            self.assertEqual(newest_cap(pre), pre + "-01.cap")

    def test_none_when_no_cap(self):
        from vizcrack.gui import newest_cap
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(newest_cap(os.path.join(td, "vizcrack-9")))


class TestWpsPin(unittest.TestCase):
    # v0.4.11 (Kali 2026-11-24 10:17): `reaver -p <PIN>` recovered
    # the asus3000 PSK in 33 s (full M1-M7) while Pixie-Dust failed
    # four times on the same AP. WPS -p is a real chain now — but
    # the PIN and the PSK must never reach the log, tasks.db, or
    # the audit log; the PSK lives only in memory for the task
    # detail dialog.
    PIN = "12345670"
    PSK = "hunter2"
    BSSID = "60:CF:84:66:DE:1D"

    def test_pin_format_validation(self):
        from vizcrack.chains import validate_wps_pin
        for good in ("12345670", "00000000", "87654321"):
            validate_wps_pin(good)
        for bad in ("123", "1234567", "123456789", "1234567a", "",
                    "1234567 ", " 12345670", None, 12345670):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_wps_pin(bad)  # type: ignore[arg-type]

    def test_wps_pin_command_shape(self):
        from vizcrack.chains import wps_pin_command
        cmd = wps_pin_command(self.BSSID, "6", self.PIN)
        self.assertEqual(cmd, ["reaver", "-i", "wlan1mon", "-b", self.BSSID,
                               "-c", "6", "-p", self.PIN, "-vv"])
        self.assertNotIn("-K", cmd)  # no Pixie on the -p path
        self.assertEqual(
            wps_pin_command(self.BSSID, "6", self.PIN, iface="wlan2mon")[2],
            "wlan2mon")
        with self.assertRaises(ValueError):
            wps_pin_command(self.BSSID, "6", "123")

    def test_psk_line_parsed(self):
        from vizcrack.chains import parse_reaver_line
        parsed = parse_reaver_line(f"[+] WPA PSK: '{self.PSK}'")
        self.assertEqual(parsed.get("psk"), self.PSK)
        parsed = parse_reaver_line(f"[+] WPS PIN: '{self.PIN}'")
        self.assertEqual(parsed.get("pin"), self.PIN)

    def test_redaction_masks_pin_and_psk(self):
        from vizcrack.chains import redact_reaver_line
        for raw, secret in (
                (f'[!] Trying pin "{self.PIN}"', self.PIN),
                (f"[+] WPS PIN: '{self.PIN}'", self.PIN),
                (f"[+] WPA PSK: '{self.PSK}'", self.PSK)):
            redacted = redact_reaver_line(raw)
            self.assertNotIn(secret, redacted)
            self.assertIn("********", redacted)
        # Ordinary lines pass through untouched.
        self.assertEqual(redact_reaver_line("[+] 42.5% complete"),
                         "[+] 42.5% complete")

    def test_run_wps_pin_keeps_pin_and_psk_out_of_log_and_db(self):
        # Full path: _run_wps_pin with a fake runner that emits the
        # raw reaver lines. The log queue must contain neither the
        # PIN nor the PSK; the task note must contain neither; the
        # PSK is kept only in memory (_cracked_psk) for the detail
        # dialog; update_progress gets no PIN/PSK either.
        from vizcrack.gui import Dashboard, format_psk_detail_line
        from vizcrack.chains import redact_reaver_line
        q: queue.Queue = queue.Queue()
        store = mock.Mock()
        fake_self = SimpleNamespace(
            _monitor_iface="wlan1mon", _cracked_psk={}, store=store)

        class FakeRunner:
            def __init__(self, log_cb=None, progress_cb=None):
                self.log_cb = log_cb

            def run(self, cmd, timeout_s=None, parser=None):
                self.cmd = cmd
                for line in (f'[!] Trying pin "{TestWpsPin.PIN}"',
                             f"[+] WPA PSK: '{TestWpsPin.PSK}'"):
                    if self.log_cb:
                        self.log_cb(line)
                return {"parsed": {"psk": TestWpsPin.PSK},
                        "timed_out": False, "rc": 0}

        # _run_wps_pin itself does not redact — the redaction lives
        # in the runner's log callback, which _attack_thread builds
        # for wps-pin (see test_attack_thread_redacts_wps_pin_log).
        # Here we call the real _run_wps_pin with a redacting
        # callback, exactly as _attack_thread does.
        runner = FakeRunner(
            log_cb=lambda line: q.put(
                ("log", redact_reaver_line(line))))
        Dashboard._run_wps_pin(
            fake_self, 7, {"bssid": self.BSSID, "channel": "6"},
            runner, q, self.PIN)
        logs = [item[1] for item in list(q.queue) if item[0] == "log"]
        self.assertTrue(logs)
        for line in logs:
            self.assertNotIn(self.PIN, line)
            self.assertNotIn(self.PSK, line)
        done = [item[1] for item in list(q.queue) if item[0] == "task_done"]
        self.assertEqual(done[0][1], "已破解")
        self.assertNotIn(self.PIN, done[0][2])
        self.assertNotIn(self.PSK, done[0][2])
        self.assertEqual(fake_self._cracked_psk[7], self.PSK)
        store.update_progress.assert_called_once()
        _args, kwargs = store.update_progress.call_args
        self.assertEqual(kwargs.get("wps_status"), "WPS -p 已破解")
        self.assertNotIn(self.PIN, str(store.update_progress.call_args))
        self.assertNotIn(self.PSK, str(store.update_progress.call_args))
        # The detail line is the ONLY place the PSK is shown.
        self.assertIn(self.PSK, format_psk_detail_line(self.PSK))

    def test_run_wps_pin_failure_has_no_psk(self):
        from vizcrack.gui import Dashboard
        q: queue.Queue = queue.Queue()
        fake_self = SimpleNamespace(
            _monitor_iface="wlan1mon", _cracked_psk={},
            store=mock.Mock())

        class FakeRunner:
            def run(self, cmd, timeout_s=None, parser=None):
                return {"parsed": {}, "timed_out": False, "rc": 1}

        Dashboard._run_wps_pin(
            fake_self, 8, {"bssid": self.BSSID, "channel": "6"},
            FakeRunner(), q, self.PIN)
        done = [item[1] for item in list(q.queue) if item[0] == "task_done"]
        self.assertEqual(done[0][1], "失败")
        self.assertNotIn(7, fake_self._cracked_psk)

    def test_run_wps_pixie_keeps_pin_out_of_db_and_note(self):
        # v0.4.12: the Pixie path used to persist the recovered PIN
        # twice — tasks.wps_status ("PIN <value>") and the task_done
        # note ("WPS PIN: <value>", which transition() also writes
        # into task_events.note and the report renders). Both must
        # now carry only the redacted marker; the PSK, if any, lives
        # only in memory (_cracked_psk) for the task-detail dialog.
        from vizcrack.gui import Dashboard
        q: queue.Queue = queue.Queue()
        store = mock.Mock()
        fake_self = SimpleNamespace(
            _monitor_iface="wlan1mon", _cracked_psk={}, store=store)

        class FakeRunner:
            def run(self, cmd, timeout_s=None, parser=None):
                return {"parsed": {"pin": TestWpsPin.PIN,
                                   "psk": TestWpsPin.PSK},
                        "timed_out": False, "rc": 0}

        Dashboard._run_wps(
            fake_self, 7, {"bssid": self.BSSID, "channel": "6"},
            FakeRunner(), q)
        done = [item[1] for item in list(q.queue) if item[0] == "task_done"]
        self.assertEqual(done[0][1], "已破解")
        self.assertNotIn(self.PIN, done[0][2])
        self.assertNotIn(self.PSK, done[0][2])
        self.assertIn("PIN: ***", done[0][2])
        self.assertEqual(fake_self._cracked_psk[7], self.PSK)
        store.update_progress.assert_called_once()
        _args, kwargs = store.update_progress.call_args
        self.assertIn("PIN: ***", kwargs.get("wps_status", ""))
        self.assertNotIn(self.PIN, str(store.update_progress.call_args))
        self.assertNotIn(self.PSK, str(store.update_progress.call_args))

    def test_run_wps_pixie_persists_no_pin_in_real_db_and_audit(self):
        # End to end on real storage: _run_wps success -> task_done
        # -> _drain_queue (transition + audit). After the drain, the
        # PIN must appear in NEITHER tasks.db table NOR audit.log;
        # the audit hash chain must still verify.
        from vizcrack.audit import AuditWriter, verify as verify_audit
        from vizcrack.gui import Dashboard
        from vizcrack.state import TaskStore
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        store = TaskStore(db_path=":memory:")
        self.addCleanup(store.close)
        tid = store.create_task("asus3000", self.BSSID, "6", "WPS")
        store.transition(tid, "已发现")
        store.transition(tid, "攻击中")
        writer = AuditWriter(td.name)
        q: queue.Queue = queue.Queue()
        run_self = SimpleNamespace(
            _monitor_iface="wlan1mon", _cracked_psk={}, store=store)

        class FakeRunner:
            def run(self, cmd, timeout_s=None, parser=None):
                return {"parsed": {"pin": TestWpsPin.PIN,
                                   "psk": TestWpsPin.PSK},
                        "timed_out": False, "rc": 0}

        Dashboard._run_wps(
            run_self, tid, {"bssid": self.BSSID, "channel": "6"},
            FakeRunner(), q)
        self.assertEqual(run_self._cracked_psk[tid], self.PSK)
        drain_self = SimpleNamespace(
            _ui_queue=q, store=store, parallel=mock.Mock(),
            audit=writer,
            scope=SimpleNamespace(auth_id="TEST-AUTH",
                                  auth_sha256="0" * 64),
            _refresh_tasks=lambda: None, _refresh_queue=lambda: None,
            _in_audit_fail=False,
            _audit_fail_closed=lambda what: None,
            log=lambda *a, **k: None)
        drain_self._audit_event = (
            lambda *a, **k: Dashboard._audit_event(drain_self, *a, **k))
        Dashboard._drain_queue(drain_self)
        task = store.get_task(tid)
        self.assertEqual(task["state"], "已破解")
        self.assertNotIn(self.PIN, task.get("wps_status", ""))
        self.assertIn("PIN: ***", task.get("wps_status", ""))
        notes = [e["note"] for e in store.get_events(tid)]
        self.assertTrue(notes)
        for note in notes:
            self.assertNotIn(self.PIN, note)
            self.assertNotIn(self.PSK, note)
        with open(writer.path, encoding="utf-8") as fh:
            audit_text = fh.read()
        self.assertNotIn(self.PIN, audit_text)
        self.assertNotIn(self.PSK, audit_text)
        self.assertTrue(verify_audit(writer.path)["ok"])

    def test_attack_thread_redacts_wps_pixie_log(self):
        # v0.4.12: _attack_thread now feeds BOTH WPS paths through
        # the redacting log callback (before, only wps-pin was
        # redacted, so a Pixie success printed the raw PIN/PSK into
        # the scrolling GUI log). NEGATIVE CONTROL: with the plain
        # callback the raw lines would reach the queue — this test
        # fails on that code.
        from vizcrack.gui import Dashboard
        q: queue.Queue = queue.Queue()
        store = mock.Mock()
        fake_self = SimpleNamespace(
            demo=False, _ui_queue=q, _monitor_iface="wlan1mon",
            _attack_iface="wlan1", _cracked_psk={}, store=store,
            parallel=mock.Mock())
        fake_self.parallel.register.return_value = True
        fake_self._run_wps = lambda tid, ap, runner, qq: (
            Dashboard._run_wps(fake_self, tid, ap, runner, qq))

        class FakeRunner:
            def __init__(self, log_cb=None, progress_cb=None):
                self.log_cb = log_cb

            def run(self, cmd, timeout_s=None, parser=None):
                self.cmd = cmd
                if self.log_cb:
                    self.log_cb(f'[!] Trying pin "{TestWpsPin.PIN}"')
                    self.log_cb(f"[+] WPS PIN: '{TestWpsPin.PIN}'")
                    self.log_cb(f"[+] WPA PSK: '{TestWpsPin.PSK}'")
                return {"parsed": {"pin": TestWpsPin.PIN,
                                   "psk": TestWpsPin.PSK},
                        "timed_out": False, "rc": 0}

        with mock.patch("vizcrack.gui.nic.switch_channel",
                        return_value=(True, "ok")), \
                mock.patch("vizcrack.gui.ChainRunner", FakeRunner):
            Dashboard._attack_thread(
                fake_self, 9, {"bssid": self.BSSID, "channel": "6"},
                "wps")
        logs = [item[1] for item in list(q.queue) if item[0] == "log"]
        self.assertTrue(logs)
        for line in logs:
            self.assertNotIn(self.PIN, line, f"PIN leaked to log: {line!r}")
            self.assertNotIn(self.PSK, line, f"PSK leaked to log: {line!r}")
        self.assertTrue(any("********" in line for line in logs))
        done = [item[1] for item in list(q.queue) if item[0] == "task_done"]
        self.assertEqual(done[0][1], "已破解")
        self.assertNotIn(self.PIN, done[0][2])
        self.assertIn("PIN: ***", done[0][2])

    def test_attack_thread_redacts_wps_pin_log(self):
        # _attack_thread builds the ChainRunner with a redacting
        # log callback for wps-pin. NEGATIVE CONTROL: if the
        # callback were the plain one (as for handshake/pmkid), the
        # raw 'Trying pin' line would reach the queue with the PIN
        # in clear — this test fails on that code (verified by
        # reverting the redacting branch on a copy).
        from vizcrack.gui import Dashboard
        from vizcrack.chains import redact_reaver_line
        q: queue.Queue = queue.Queue()
        store = mock.Mock()
        fake_self = SimpleNamespace(
            demo=False, _ui_queue=q, _monitor_iface="wlan1mon",
            _attack_iface="wlan1", _cracked_psk={}, store=store,
            parallel=mock.Mock())
        fake_self.parallel.register.return_value = True
        # Run the REAL _run_wps_pin (bound to this fake self) so the
        # test exercises the actual dispatch, not a mock of it.
        fake_self._run_wps_pin = lambda tid, ap, runner, qq, pin: (
            Dashboard._run_wps_pin(fake_self, tid, ap, runner, qq, pin))

        class FakeRunner:
            def __init__(self, log_cb=None, progress_cb=None):
                self.log_cb = log_cb

            def run(self, cmd, timeout_s=None, parser=None):
                self.cmd = cmd
                if self.log_cb:
                    self.log_cb(f'[!] Trying pin "{TestWpsPin.PIN}"')
                    self.log_cb(f"[+] WPA PSK: '{TestWpsPin.PSK}'")
                return {"parsed": {"psk": TestWpsPin.PSK},
                        "timed_out": False, "rc": 0}

        with mock.patch("vizcrack.gui.nic.switch_channel",
                        return_value=(True, "ok")), \
                mock.patch("vizcrack.gui.ChainRunner", FakeRunner):
            Dashboard._attack_thread(
                fake_self, 9, {"bssid": self.BSSID, "channel": "6"},
                "wps-pin", pin=self.PIN)
        logs = [item[1] for item in list(q.queue) if item[0] == "log"]
        self.assertTrue(logs)
        for line in logs:
            self.assertNotIn(self.PIN, line, f"PIN leaked to log: {line!r}")
            self.assertNotIn(self.PSK, line, f"PSK leaked to log: {line!r}")
        done = [item[1] for item in list(q.queue) if item[0] == "task_done"]
        self.assertEqual(done[0][1], "已破解")

    def test_ai_wps_pin_tool_validation(self):
        td = tempfile.TemporaryDirectory()
        path = os.path.join(td.name, "scope_list.txt")
        _write_scope(path)
        scope = Scope(path)
        ok, _ = ai_bridge.validate_tool_call(
            "start_wps_pin_attack", {"bssid": self.BSSID}, scope)
        self.assertTrue(ok)
        ok, reason = ai_bridge.validate_tool_call(
            "start_wps_pin_attack",
            {"bssid": self.BSSID, "pin": self.PIN}, scope)
        self.assertFalse(ok)
        self.assertIn("PIN", reason)
        ok, _ = ai_bridge.validate_tool_call(
            "start_wps_pin_attack", {"bssid": "11:22:33:44:55:66"}, scope)
        self.assertFalse(ok)
        ok, _ = ai_bridge.validate_tool_call(
            "start_wps_pin_attack", {"bssid": self.BSSID}, scope, locked=True)
        self.assertFalse(ok)
        td.cleanup()


class TestNicHardwareDetection(unittest.TestCase):
    # v0.4.11: the platform used to assume wlan1/wlan1mon by name
    # with hardcoded RTL8812AU/AX200 notes. On another machine the
    # names differ, so hardware is detected per interface (driver
    # + USB/PCI ID + `iw phy` modes) and the attack/monitor
    # interfaces are picked by capability, with wlan1/wlan1mon as
    # fallback. Unknown hardware is reported honestly, never guessed.
    IW_PHY_MODES = (
        "Wiphy phy1\n\tmax # scan SSIDs: 4\n"
        "\tSupported interface modes:\n"
        "\t\t * IBSS\n\t\t * managed\n\t\t * AP\n\t\t * monitor\n"
        "\t\t * P2P-client\n\tBand 1:\n")

    def test_chipset_map_known_ids(self):
        from vizcrack import nic
        self.assertEqual(nic.chipset_for("0bda", "8812"), "RTL8812AU")
        self.assertEqual(nic.chipset_for("0bda", "8814"), "RTL8814AU")
        self.assertEqual(nic.chipset_for("8086", "2723"), "AX200")
        self.assertEqual(nic.chipset_for("0e8d", "7612"), "MT7612U")
        self.assertEqual(nic.chipset_for("0cf3", "9271"), "AR9271")
        # Case-insensitive, 0x prefix tolerated.
        self.assertEqual(nic.chipset_for("0BDA", "8812"), "RTL8812AU")
        self.assertEqual(nic.chipset_for("0x0bda", "0x8812"), "RTL8812AU")

    def test_chipset_unknown_id_honest(self):
        from vizcrack import nic
        self.assertEqual(nic.chipset_for("9999", "9999"), "未知芯片")
        self.assertEqual(nic.chipset_for("", ""), "未知芯片")
        self.assertEqual(nic.chipset_for("0bda", "9999"), "未知芯片")

    def test_chipset_driver_fallback_only_when_unambiguous(self):
        from vizcrack import nic
        self.assertEqual(nic.chipset_for("", "", "rtw88_8812au"), "RTL8812AU")
        self.assertEqual(nic.chipset_for("", "", "rtl8812au"), "RTL8812AU")
        # iwlwifi drives several chips — never guess from it alone.
        self.assertEqual(nic.chipset_for("", "", "iwlwifi"), "未知芯片")
        # An ID always beats the driver.
        self.assertEqual(nic.chipset_for("8086", "2723", "rtw88_8812au"), "AX200")

    def test_injection_note_proven_only(self):
        from vizcrack import nic
        note = nic.injection_note("RTL8812AU")
        self.assertIn("30/30", note)
        self.assertIn("2.4G 定向 0/30", note)
        self.assertEqual(nic.injection_note("AX200"), "未测")
        self.assertEqual(nic.injection_note("未知芯片"), "未测")

    def test_parse_iw_phy_info_modes(self):
        from vizcrack import nic
        modes = nic.parse_iw_phy_info_modes(self.IW_PHY_MODES)
        self.assertEqual(modes, {"IBSS", "managed", "AP", "monitor", "P2P-client"})
        self.assertEqual(nic.parse_iw_phy_info_modes("Wiphy phy1\n"), set())

    def test_parse_ethtool_i(self):
        from vizcrack import nic
        out = nic.parse_ethtool_i(
            "driver: rtw88_8812au\nversion: 6.8.0\nbus-info: 1-1\n")
        self.assertEqual(out.get("driver"), "rtw88_8812au")
        self.assertEqual(out.get("bus-info"), "1-1")
        self.assertEqual(nic.parse_ethtool_i(""), {})

    def test_parse_lsusb_and_lspci_ids(self):
        from vizcrack import nic
        lsusb = ("Bus 001 Device 002: ID 0bda:8812 Realtek Semiconductor "
                 "Corp. RTL8812AU\nBus 001 Device 003: ID 046d:c52b "
                 "Logitech, Inc. Unifying Receiver\n")
        self.assertEqual(nic.parse_lsusb_ids(lsusb), [("0bda", "8812")])
        lspci = ("00:14.3 Network controller [0280]: Intel Corporation "
                 "Wi-Fi 6 AX200 [8086:2723] (rev 1a)\n"
                 "01:00.0 VGA compatible controller [0300]: NVIDIA "
                 "[10de:2487]\n")
        self.assertEqual(nic.parse_lspci_n_ids(lspci), [("8086", "2723")])

    def test_parse_iw_dev_captures_phy(self):
        from vizcrack import nic
        parsed = nic.parse_iw_dev(
            "phy#1\n\tInterface wlan1\n\t\tifindex 5\n\t\ttype managed\n"
            "phy#2\n\tInterface wlan0\n\t\tifindex 6\n\t\ttype managed\n")
        self.assertEqual(parsed["wlan1"].get("phy"), "phy1")
        self.assertEqual(parsed["wlan0"].get("phy"), "phy2")

    def test_detect_iface_hardware_from_sysfs(self):
        from vizcrack import nic
        with tempfile.TemporaryDirectory() as td:
            dev = os.path.join(td, "wlan1", "device")
            os.makedirs(os.path.join(td, "wlan1", "phy80211"))
            os.makedirs(dev)
            with open(os.path.join(dev, "vendor"), "w") as fh:
                fh.write("0x0bda\n")
            with open(os.path.join(dev, "device"), "w") as fh:
                fh.write("0x8812\n")
            with open(os.path.join(td, "wlan1", "phy80211", "name"), "w") as fh:
                fh.write("phy1\n")
            os.symlink("/sys/bus/usb/drivers/rtw88_8812au",
                       os.path.join(dev, "driver"))
            with mock.patch("vizcrack.nic._run", return_value=""):
                info = nic.detect_iface_hardware("wlan1", sysfs_base=td)
        self.assertEqual(info["driver"], "rtw88_8812au")
        self.assertEqual(info["chipset"], "RTL8812AU")
        self.assertEqual(info["phy"], "phy1")

    def test_detect_iface_hardware_unknown_without_sysfs(self):
        from vizcrack import nic
        with tempfile.TemporaryDirectory() as td:
            with mock.patch("vizcrack.nic._run", return_value=""):
                info = nic.detect_iface_hardware("wlan9", sysfs_base=td)
        self.assertEqual(info["chipset"], "未知芯片")
        self.assertEqual(info["driver"], "")

    def test_auto_select_picks_proven_capable_card(self):
        from vizcrack import nic
        rows = [
            {"name": "wlan0", "wireless": True, "mode": "managed",
             "chipset": "AX200", "monitor": True, "driver": "iwlwifi"},
            {"name": "wlan1", "wireless": True, "mode": "managed",
             "chipset": "RTL8812AU", "monitor": True, "driver": "rtw88_8812au"},
            {"name": "wlan1mon", "wireless": True, "mode": "monitor",
             "chipset": "RTL8812AU", "monitor": True, "driver": "rtw88_8812au"},
        ]
        attack, monitor, _reason = nic.auto_select_interfaces(_rows=rows)
        self.assertEqual(attack, "wlan1")
        self.assertEqual(monitor, "wlan1mon")

    def test_auto_select_fallback_when_nothing_detected(self):
        from vizcrack import nic
        attack, monitor, reason = nic.auto_select_interfaces(_rows=[])
        self.assertEqual((attack, monitor), ("wlan1", "wlan1mon"))
        self.assertIn("沿用", reason)

    def test_auto_select_names_monitor_after_attack(self):
        from vizcrack import nic
        rows = [{"name": "wlan2", "wireless": True, "mode": "managed",
                 "chipset": "未知芯片", "monitor": True, "driver": ""}]
        attack, monitor, _reason = nic.auto_select_interfaces(_rows=rows)
        self.assertEqual(attack, "wlan2")
        self.assertEqual(monitor, "wlan2mon")

    def test_wlan1mon_ready_generalized_to_any_monitor_iface(self):
        from vizcrack import nic
        iw = ("phy#1\n\tInterface wlan2mon\n\t\tifindex 6\n"
              "\t\ttype monitor\n\t\twiphy 1\n")
        ip = ("6: wlan2mon: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 "
              "state UNKNOWN\n")

        def fake_run(cmd, timeout=5):
            if cmd == ["iw", "dev"]:
                return iw
            if cmd == ["ip", "link"]:
                return ip
            return ""
        with mock.patch("vizcrack.nic._run", side_effect=fake_run):
            ok, _reason = nic.wlan1mon_ready("wlan2mon")
            self.assertTrue(ok)
            ok, _reason = nic.wlan1mon_ready("wlan1mon")
            self.assertFalse(ok)

    def test_interface_status_falls_back_to_known_names(self):
        from vizcrack import nic
        with mock.patch("vizcrack.nic._run", return_value=""):
            rows = nic.interface_status()
        self.assertEqual({r["name"] for r in rows},
                         {"wlan1", "wlan1mon", "wlan0", "eth0"})


class TestP2PDeviceMode(unittest.TestCase):
    # v0.4.11 regression (Kali 2026-11-24 13:02): clicking the NIC
    # 启动 button for wlan1 crashed the GUI with ValueError
    # "未知网卡: wlan1". Root cause: this machine's wlan1 reports
    # `type P2P-device` in `iw dev` (rtw88 quirk, known since
    # 2026-11-20 — the GUI has always shown "wlan1: P2P-device"),
    # but the v0.4.11 mode-based dispatch only accepted "managed"
    # or "" for the nmcli branch. Any non-monitor mode is a managed
    # device as far as nmcli is concerned.
    IW_P2P = ("phy#1\n\tInterface wlan1\n\t\tifindex 5\n"
              "\t\taddr 48:8f:4c:81:c0:fe\n\t\ttype P2P-device\n"
              "\t\tchannel 6 (2437 MHz), width: 20 MHz\n\t\twiphy 1\n")
    IP_WLAN1 = ("5: wlan1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 "
                "state UP\n")

    def _run_with(self, iw_text, ip_text):
        def fake_run(cmd, timeout=5):
            if cmd == ["iw", "dev"]:
                return iw_text
            if cmd == ["ip", "link"]:
                return ip_text
            return ""
        return mock.patch("vizcrack.nic._run", side_effect=fake_run)

    def test_start_p2p_device_returns_nmcli_connect(self):
        from vizcrack import nic
        with self._run_with(self.IW_P2P, self.IP_WLAN1):
            cmds = nic.start_interface_commands("wlan1")
        self.assertEqual(cmds, [["nmcli", "device", "connect", "wlan1"]])

    def test_stop_p2p_device_returns_nmcli_disconnect(self):
        from vizcrack import nic
        with self._run_with(self.IW_P2P, self.IP_WLAN1):
            cmds = nic.stop_interface_commands("wlan1")
        self.assertEqual(cmds, [["nmcli", "device", "disconnect", "wlan1"]])

    def test_unknown_name_still_raises(self):
        from vizcrack import nic
        with self._run_with(self.IW_P2P, self.IP_WLAN1):
            with self.assertRaises(ValueError):
                nic.start_interface_commands("wlan99")
            with self.assertRaises(ValueError):
                nic.stop_interface_commands("wlan99")

    def test_auto_select_picks_p2p_device_attack_card(self):
        # v0.4.11 audit fix (same class as the crash above): the
        # auto-select used to require mode in ("managed", ""), so on
        # this machine it skipped wlan1 (P2P-device, actually
        # associated to the target) and picked wlan0 (AX200) as the
        # attack card — which then broke the channel check, because
        # wlan0 is not associated to the target AP.
        from vizcrack import nic
        rows = [
            {"name": "wlan1", "wireless": True, "mode": "P2P-device",
             "chipset": "RTL8812AU", "monitor": True, "driver": "rtw_8812au"},
            {"name": "wlan1mon", "wireless": True, "mode": "monitor",
             "chipset": "RTL8812AU", "monitor": True, "driver": "rtw_8812au"},
            {"name": "wlan0", "wireless": True, "mode": "managed",
             "chipset": "AX200", "monitor": True, "driver": "iwlwifi"},
        ]
        attack, monitor, _reason = nic.auto_select_interfaces(_rows=rows)
        self.assertEqual(attack, "wlan1")
        self.assertEqual(monitor, "wlan1mon")


class TestTopmostDialogs(unittest.TestCase):
    # v0.4.11 audit fix (Kali 2026-11-24 13:22): the stock
    # simpledialog PIN dialog slipped behind the main window and
    # wedged the GUI (hidden modal grab, clock still ticking).
    # All modal dialogs now go through Dashboard._modal_dialog,
    # which pins the dialog on top. These tests need a display;
    # they skip headless and run under xvfb.
    def _make_root(self):
        import tkinter as tk
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("no display (run under xvfb)")
        root.withdraw()
        self.addCleanup(root.destroy)
        return root

    def _drive(self, root, steps):
        # steps: [(delay_ms, fill_or_None, button_text), ...].
        # Runs via after() while wait_window processes events.
        # A watchdog destroys any open dialog after 8s so a
        # failure shows up as a wrong return value, never a hang.
        import tkinter as tk

        def _find_win():
            for w in root.winfo_children():
                if isinstance(w, tk.Toplevel):
                    return w
            return None

        def _all_widgets(w):
            yield w
            for c in w.winfo_children():
                yield from _all_widgets(c)

        def _force_close():
            for w in list(root.winfo_children()):
                if isinstance(w, tk.Toplevel):
                    w.destroy()

        def _step(idx):
            if idx >= len(steps):
                return
            _delay, fill, button = steps[idx]
            win = _find_win()
            self.assertIsNotNone(win, "dialog did not appear")
            if fill is not None:
                for w in _all_widgets(win):
                    if isinstance(w, tk.Entry):
                        w.delete(0, tk.END)
                        w.insert(0, fill)
            for w in _all_widgets(win):
                if isinstance(w, tk.Button) and w.cget("text") == button:
                    w.invoke()
                    break
            root.after(150, _step, idx + 1)

        root.after(8000, _force_close)
        root.after(200, _step, 0)

    def test_ask_text_returns_typed_value_and_releases_grab(self):
        import tkinter as tk
        from vizcrack.gui import Dashboard
        root = self._make_root()
        stub = SimpleNamespace(root=root)
        self._drive(root, [(0, "12345678", "OK")])
        value = Dashboard._modal_dialog(stub, "WPS -p：已知 PIN",
                                        "输入已知的 8 位 WPS PIN：",
                                        entry=True, show="*")
        self.assertEqual(value, "12345678")
        self.assertIsNone(root.grab_status())

    def test_ask_int_rejects_out_of_range_then_accepts(self):
        from vizcrack.gui import Dashboard
        root = self._make_root()
        stub = SimpleNamespace(root=root)
        self._drive(root, [(0, "999", "OK"), (0, "6", "OK")])
        value = Dashboard._modal_dialog(stub, "换信道", "目标信道：",
                                        integer=True, minvalue=1,
                                        maxvalue=200)
        self.assertEqual(value, 6)
        self.assertIsNone(root.grab_status())

    def test_confirm_ok_and_cancel(self):
        from vizcrack.gui import Dashboard
        root = self._make_root()
        stub = SimpleNamespace(root=root)
        self._drive(root, [(0, None, "OK")])
        self.assertTrue(Dashboard._modal_dialog(stub, "人工确认",
                                                "确认攻击？", confirm=True))
        self.assertIsNone(root.grab_status())
        self._drive(root, [(0, None, "Cancel")])
        self.assertFalse(Dashboard._modal_dialog(stub, "人工确认",
                                                 "确认攻击？", confirm=True))
        self.assertIsNone(root.grab_status())


class TestVersionConsistency(unittest.TestCase):
    # v0.4.13: tonight's three patches (leak fix, report fix,
    # handshake->hashcat / PMKID hardening) were folded into a versioned
    # zip so the Nov 27 teacher test cannot accidentally run the old
    # v0.4.12 zip. The user-visible version strings must agree, and no
    # stale v0.4.12 user-visible string may survive in main.py / gui.py.
    # (Historical "v0.4.11"/"v0.4.12" mentions in comments, tests and
    # the README history section are fine — only user-visible strings
    # are checked.)
    VERSION = "v0.4.13"

    def _read(self, rel):
        import pathlib
        root = pathlib.Path(__file__).resolve().parent.parent
        return (root / rel).read_text(encoding="utf-8")

    def test_version_strings_agree(self):
        self.assertIn(self.VERSION, self._read("main.py"))
        self.assertIn(self.VERSION, self._read("vizcrack/gui.py"))
        self.assertTrue(self._read("README.md").startswith(
            f"# 可视化自动破解平台 {self.VERSION}"))

    def test_no_stale_user_visible_version(self):
        stale = "可视化自动破解平台 v0.4.12"
        self.assertNotIn(stale, self._read("main.py"))
        self.assertNotIn(stale, self._read("vizcrack/gui.py"))
        self.assertNotIn("平台启动 v0.4.12", self._read("vizcrack/gui.py"))


if __name__ == "__main__":
    unittest.main()
