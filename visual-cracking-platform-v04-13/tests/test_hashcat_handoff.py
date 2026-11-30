"""Handshake->hashcat handoff + PMKID chain tests (v0.4.12 hardening).

Fake tool output only — no live Kali run, no real airodump /
hcxdumptool / hashcat. A ScriptedRunner stands in for ChainRunner
and materializes the files the real tools would write (.cap,
.pcapng, .hc22000) in /tmp, so the GUI runners are exercised end
to end: capture -> convert -> validate -> hashcat -> task_done.

Bugs covered (all found by tracing the chain, not by a live run):
  1. hashcat success lost the PSK: parse_hashcat_line never looked
     for the cracked `WPA*02*...:<password>` line, so a crack
     reported only 'Recovered (1, 1)' and the PSK never reached
     the task-detail dialog (unlike the WPS paths).
  2. Speed regex never matched (`Speed.#1.........:` has many dots).
  3. validate_handshake_file called ANY existing .hc22000 valid,
     including a 0-byte file from a failed convert.
  4. A stale .hc22000 from an earlier run was hashed when the new
     capture/convert produced nothing (same class as the -01.cap
     bug) — the chain could report a stale crack as this task's.
  5. Convert return values were ignored (timeout / non-zero rc
     collapsed into 'hashcat 未破解'); hashcat timeout / rc were
     collapsed the same way.
  6. The hashcat step was duplicated between _run_handshake and
     _run_pmkid (now shared _run_hashcat).
  7. PMKID capture ran on wlan1mon, which hcxdumptool explicitly
     does not support (logical/virtual monitor interface) — it
     takes the physical card and enables monitor mode itself.
  8. PMKID tools-missing was a dead end (alert + return) although
     the documented fallback is the handshake chain.
  9. PMKID never validated the converted file (handshake did).

No PIN paths are touched here at all.
"""
import glob
import os
import queue
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vizcrack import chains
from vizcrack.gui import Dashboard
import vizcrack.gui as gui_mod

BSSID = "60:CF:84:66:DE:1D"
AP = {"ssid": "asus3000", "bssid": BSSID, "channel": "6"}
HC22000_LINE = ("WPA*02*deadbeefdeadbeefdeadbeefdeadbeef*001122334455*"
                "aabbccddeeff*6173757333303030*0102030405060708*"
                "03040102030405060708090a0b0c0d0e0f*96\n")
CRACKED_LINE = ("WPA*02*deadbeefdeadbeefdeadbeefdeadbeef*001122334455*"
                "aabbccddeeff*6173757333303030*0102030405060708*"
                "03040102030405060708090a0b0c0d0e0f*96:SecretPass1")


def _drain(q):
    items = []
    while not q.empty():
        items.append(q.get_nowait())
    return items


def _task_done(q):
    return [item[1] for item in _drain(q) if item[0] == "task_done"]


class ScriptedRunner:
    """Fake ChainRunner: canned results per command, materializing
    the files the real tools would write."""

    def __init__(self, hashcat_parsed=None, hashcat_timed_out=False,
                 hashcat_rc=0, convert_rc=0, convert_timed_out=False,
                 write_cap=True, write_pcapng=True, write_hc22000=True,
                 hc22000_content=HC22000_LINE):
        self.calls = []
        self.hashcat_parsed = hashcat_parsed if hashcat_parsed is not None else {}
        self.hashcat_timed_out = hashcat_timed_out
        self.hashcat_rc = hashcat_rc
        self.convert_rc = convert_rc
        self.convert_timed_out = convert_timed_out
        self.write_cap = write_cap
        self.write_pcapng = write_pcapng
        self.write_hc22000 = write_hc22000
        self.hc22000_content = hc22000_content

    def run(self, cmd, timeout_s=None, parser=None):
        self.calls.append((list(cmd), timeout_s))
        prog = cmd[0]
        if prog == "airodump-ng":
            if self.write_cap:
                prefix = cmd[cmd.index("--write") + 1]
                with open(prefix + "-01.cap", "w") as fh:
                    fh.write("fake pcap")
            return {"rc": 0, "timed_out": False, "parsed": {}}
        if prog == "aireplay-ng":
            return {"rc": 0, "timed_out": False, "parsed": {}}
        if prog == "hcxdumptool":
            if self.write_pcapng:
                out = cmd[cmd.index("-o") + 1]
                with open(out, "w") as fh:
                    fh.write("fake pcapng")
            return {"rc": 0, "timed_out": False, "parsed": {}}
        if prog == "hcxpcapngtool":
            if self.convert_timed_out:
                return {"rc": None, "timed_out": True, "parsed": {}}
            if self.write_hc22000 and self.convert_rc == 0:
                out = cmd[cmd.index("-o") + 1]
                with open(out, "w") as fh:
                    fh.write(self.hc22000_content)
            return {"rc": self.convert_rc, "timed_out": False, "parsed": {}}
        if prog == "hashcat":
            if "--show" in cmd:
                return {"rc": 0, "timed_out": False, "parsed": {}}
            return {"rc": self.hashcat_rc, "timed_out": self.hashcat_timed_out,
                    "parsed": dict(self.hashcat_parsed)}
        return {"rc": 0, "timed_out": False, "parsed": {}}

    def hashcat_calls(self):
        return [c for c, _ in self.calls
                if c and c[0] == "hashcat" and "--show" not in c]


class _WordlistMixin:
    """Patch gui.WORDLIST to a real temp file for _run_hashcat."""

    def setUp(self):
        super().setUp()
        fd, self._wl = tempfile.mkstemp(prefix="sage.policy.")
        os.close(fd)
        self._wl_patch = mock.patch("vizcrack.gui.WORDLIST", self._wl)
        self._wl_patch.start()
        self.addCleanup(self._wl_patch.stop)
        self.addCleanup(lambda: os.path.exists(self._wl) and os.unlink(self._wl))

    def _fake_self(self):
        ns = SimpleNamespace(_monitor_iface="wlan1mon",
                             _attack_iface="wlan1",
                             _cracked_psk={}, store=mock.Mock())
        # The real runners delegate the hashcat step to
        # Dashboard._run_hashcat; bind it onto the fake the way an
        # unbound-method call on the real Dashboard would resolve it.
        ns._run_hashcat = lambda tid, hc22000, runner, q, label: \
            Dashboard._run_hashcat(ns, tid, hc22000, runner, q, label)
        return ns


class TestHashcatParser(unittest.TestCase):
    def test_speed_line_parses(self):
        # Was {} forever: the regex allowed at most one '.' before
        # the ':', but hashcat prints `Speed.#1.........:`.
        parsed = chains.parse_hashcat_line(
            "Speed.#1.........:  123.4 kH/s")
        self.assertEqual(parsed.get("speed"), "123.4 kH/s")
        parsed = chains.parse_hashcat_line(
            "Speed.#2.........:   55.0 H/s")
        self.assertEqual(parsed.get("speed"), "55.0 H/s")

    def test_cracked_wpa02_line_extracts_psk(self):
        parsed = chains.parse_hashcat_line(CRACKED_LINE)
        self.assertEqual(parsed.get("psk"), "SecretPass1")
        pmkid = ("WPA*01*abcdef*001122334455**6173757333303030***96"
                 ":PmkidPass2")
        self.assertEqual(chains.parse_hashcat_line(pmkid).get("psk"),
                         "PmkidPass2")

    def test_cracked_psk_with_colon_preserved(self):
        line = CRACKED_LINE.rsplit(":SecretPass1", 1)[0] + ":a:b:c123"
        self.assertEqual(chains.parse_hashcat_line(line).get("psk"),
                         "a:b:c123")

    def test_status_lines_do_not_yield_psk(self):
        self.assertNotIn(
            "psk", chains.parse_hashcat_line("Status...........: Cracked"))
        self.assertNotIn(
            "psk",
            chains.parse_hashcat_line("Recovered........: 1/1 (100.00%) Digests"))
        self.assertNotIn(
            "psk",
            chains.parse_hashcat_line("Session..........: hashcat"))

    def test_hashcat_show_command_shape(self):
        cmd = chains.hashcat_show_command("/tmp/x.hc22000")
        self.assertEqual(cmd, ["hashcat", "-m", "22000", "/tmp/x.hc22000",
                               "--show"])
        with self.assertRaises(ValueError):
            chains.hashcat_show_command("/tmp/x.cap")

    def test_hcxpcapngtool_convert_command(self):
        cmd = chains.hcxpcapngtool_convert_command("/tmp/x-01.cap",
                                                   "/tmp/x.hc22000")
        self.assertEqual(cmd, ["hcxpcapngtool", "-o", "/tmp/x.hc22000",
                               "/tmp/x-01.cap"])
        with self.assertRaises(ValueError):
            chains.hcxpcapngtool_convert_command("/tmp/x.txt",
                                                 "/tmp/x.hc22000")

    def test_pmkid_convert_still_guards_input(self):
        cmd = chains.pmkid_convert_command("/tmp/x.pcapng", "/tmp/x.hc22000")
        self.assertEqual(cmd[0], "hcxpcapngtool")
        with self.assertRaises(ValueError):
            chains.pmkid_convert_command("/tmp/x.cap", "/tmp/x.hc22000")
        with self.assertRaises(ValueError):
            chains.pmkid_convert_command("/tmp/x.pcapng", "/tmp/x.cap")

    def test_pmkid_capture_defaults_to_physical_iface(self):
        # hcxdumptool must NOT run on the virtual monitor interface.
        cmd = chains.pmkid_capture_command("6", "/tmp/pmkid-1")
        self.assertIn("hcxdumptool", cmd)
        self.assertEqual(cmd[cmd.index("-i") + 1], "wlan1")
        self.assertNotIn("wlan1mon", cmd)
        # Explicit override still possible.
        cmd = chains.pmkid_capture_command("6", "/tmp/pmkid-1",
                                           iface="wlan1mon")
        self.assertEqual(cmd[cmd.index("-i") + 1], "wlan1mon")


class TestValidateHc22000(unittest.TestCase):
    def _write(self, suffix, content):
        fd, path = tempfile.mkstemp(suffix=suffix)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        return path

    def test_valid_wpa_line(self):
        res = chains.validate_handshake_file(
            self._write(".hc22000", "WPA*02*abc\n"))
        self.assertTrue(res["checked"])
        self.assertTrue(res["has_handshake"])

    def test_empty_hc22000_is_invalid(self):
        res = chains.validate_handshake_file(self._write(".hc22000", ""))
        self.assertTrue(res["checked"])
        self.assertFalse(res["has_handshake"])

    def test_garbage_hc22000_is_invalid(self):
        res = chains.validate_handshake_file(
            self._write(".hc22000", "not a hash line\n"))
        self.assertTrue(res["checked"])
        self.assertFalse(res["has_handshake"])


class TestRunHashcat(_WordlistMixin, unittest.TestCase):
    PSK = "SecretPass1"

    def _run(self, runner, label="hashcat"):
        q = queue.Queue()
        fake_self = self._fake_self()
        ok = Dashboard._run_hashcat(fake_self, 7, "/tmp/x.hc22000",
                                    runner, q, label)
        return ok, fake_self, _drain(q)

    def test_cracked_live_psk_stored_only_in_memory(self):
        runner = ScriptedRunner(
            hashcat_parsed={"recovered": (1, 1), "psk": self.PSK})
        # No --show call is needed when the live output has the PSK.
        with mock.patch("vizcrack.gui.ChainRunner",
                        side_effect=AssertionError("--show must not run")):
            ok, fake_self, items = self._run(runner)
        self.assertTrue(ok)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertEqual(done[0][1], "已破解")
        self.assertNotIn(self.PSK, done[0][2])
        self.assertEqual(fake_self._cracked_psk[7], self.PSK)
        fake_self.store.update_progress.assert_called_once()
        _args, kwargs = fake_self.store.update_progress.call_args
        self.assertEqual(kwargs.get("progress"), 100.0)
        self.assertNotIn(self.PSK,
                         str(fake_self.store.update_progress.call_args))

    def test_cracked_without_live_psk_uses_show_fallback(self):
        runner = ScriptedRunner(hashcat_parsed={"recovered": (1, 1)})
        show_calls = {}

        class FakeShow:
            def __init__(self, log_cb=None, progress_cb=None):
                show_calls["log_cb"] = log_cb

            def run(self, cmd, timeout_s=None, parser=None):
                show_calls["cmd"] = cmd
                self._parsed = {}
                if parser:
                    self._parsed.update(
                        parser("WPA*02*deadbeef*001122334455*aabbccddeeff*"
                               "6173757333303030*0102*0304*96:PotfilePass2"))
                return {"rc": 0, "timed_out": False,
                        "parsed": self._parsed}

        with mock.patch("vizcrack.gui.ChainRunner", FakeShow):
            ok, fake_self, items = self._run(runner)
        self.assertTrue(ok)
        self.assertEqual(show_calls["cmd"][:4],
                         ["hashcat", "-m", "22000", "/tmp/x.hc22000"])
        self.assertIn("--show", show_calls["cmd"])
        # The --show log callback discards everything: the PSK
        # must never reach the GUI log queue.
        show_calls["log_cb"]("WPA*02*deadbeef:PotfilePass2")
        logs = [i[1] for i in items if i[0] == "log"]
        self.assertNotIn("PotfilePass2", "".join(logs))
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertEqual(done[0][1], "已破解")
        self.assertNotIn("PotfilePass2", done[0][2])
        self.assertEqual(fake_self._cracked_psk[7], "PotfilePass2")

    def test_cracked_show_failure_still_cracked_without_psk(self):
        runner = ScriptedRunner(
            hashcat_parsed={"status": "Cracked", "recovered": (1, 1)})

        class FailingShow:
            def __init__(self, log_cb=None, progress_cb=None):
                pass

            def run(self, cmd, timeout_s=None, parser=None):
                raise FileNotFoundError("hashcat not installed")

        with mock.patch("vizcrack.gui.ChainRunner", FailingShow):
            ok, fake_self, items = self._run(runner)
        self.assertTrue(ok)
        self.assertNotIn(7, fake_self._cracked_psk)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertEqual(done[0][1], "已破解")
        logs = [i[1] for i in items if i[0] == "log"]
        self.assertTrue(any("--show" in line for line in logs))

    def test_exhausted_reports_wordlist(self):
        runner = ScriptedRunner(
            hashcat_parsed={"exhausted": True, "status": "Exhausted"})
        ok, _self, items = self._run(runner)
        self.assertFalse(ok)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertEqual(done[0][1], "失败")
        self.assertIn("密码不在 sage.policy.txt", done[0][2])

    def test_timeout_is_distinct(self):
        runner = ScriptedRunner(hashcat_timed_out=True)
        ok, _self, items = self._run(runner)
        self.assertFalse(ok)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("超时被停止", done[0][2])

    def test_nonzero_rc_is_distinct(self):
        runner = ScriptedRunner(hashcat_rc=2)
        ok, _self, items = self._run(runner)
        self.assertFalse(ok)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("rc=2", done[0][2])

    def test_missing_wordlist_fails_before_running(self):
        runner = ScriptedRunner(
            hashcat_parsed={"recovered": (1, 1), "psk": self.PSK})
        with mock.patch("vizcrack.gui.WORDLIST", "/tmp/no-such-wordlist.txt"):
            ok, _self, items = self._run(runner)
        self.assertFalse(ok)
        self.assertEqual(runner.calls, [])
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("词表缺失", done[0][2])

    def test_plain_failure_is_generic(self):
        runner = ScriptedRunner(hashcat_parsed={})
        ok, _self, items = self._run(runner)
        self.assertFalse(ok)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("未破解", done[0][2])


class TestRunHandshake(_WordlistMixin, unittest.TestCase):
    TID = 99173

    def setUp(self):
        super().setUp()
        self.addCleanup(
            lambda: [os.path.exists(p) and os.unlink(p)
                     for p in glob.glob(f"/tmp/vizcrack-{self.TID}*")])

    def _run(self, runner):
        q = queue.Queue()
        fake_self = self._fake_self()
        with mock.patch("shutil.which",
                        return_value="/usr/bin/hcxpcapngtool"):
            Dashboard._run_handshake(fake_self, self.TID, AP, runner, q)
        return fake_self, _drain(q)

    def test_happy_path_cracked(self):
        runner = ScriptedRunner(
            hashcat_parsed={"recovered": (1, 1), "psk": "SecretPass1"})
        fake_self, items = self._run(runner)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0][1], "已破解")
        self.assertNotIn("SecretPass1", done[0][2])
        self.assertEqual(fake_self._cracked_psk[self.TID], "SecretPass1")
        self.assertEqual(runner.hashcat_calls()[0][3],
                         f"/tmp/vizcrack-{self.TID}.hc22000")
        convert = [c for c, _ in runner.calls if c[0] == "hcxpcapngtool"]
        self.assertEqual(convert[0][:3],
                         ["hcxpcapngtool", "-o",
                          f"/tmp/vizcrack-{self.TID}.hc22000"])
        files = [kw.get("handshake_file")
                 for _a, kw in fake_self.store.update_progress.call_args_list]
        self.assertIn(f"/tmp/vizcrack-{self.TID}.hc22000", files)

    def test_stale_hc22000_never_hashed(self):
        # The key regression: a previous run's .hc22000 exists, the
        # new capture produces NO .cap at all. The chain must report
        # 'no handshake' and never call hashcat — on unfixed code it
        # hashed the stale file and reported its crack as this task's.
        stale = f"/tmp/vizcrack-{self.TID}.hc22000"
        with open(stale, "w") as fh:
            fh.write(HC22000_LINE)
        runner = ScriptedRunner(
            write_cap=False,
            hashcat_parsed={"recovered": (1, 1), "psk": "StalePass9"})
        _self, items = self._run(runner)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertEqual(done[0][1], "失败")
        self.assertIn("未抓到握手", done[0][2])
        self.assertEqual(runner.hashcat_calls(), [])
        self.assertFalse(os.path.exists(stale))

    def test_convert_timeout_is_distinct(self):
        runner = ScriptedRunner(convert_timed_out=True)
        _self, items = self._run(runner)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("转换超时", done[0][2])
        self.assertEqual(runner.hashcat_calls(), [])

    def test_empty_hc22000_after_convert_fails_validation(self):
        runner = ScriptedRunner(hc22000_content="")
        _self, items = self._run(runner)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("握手校验失败", done[0][2])
        self.assertEqual(runner.hashcat_calls(), [])

    def test_convert_nonzero_rc_is_distinct(self):
        runner = ScriptedRunner(convert_rc=1, write_hc22000=False)
        _self, items = self._run(runner)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("转换失败（rc=1）", done[0][2])
        self.assertEqual(runner.hashcat_calls(), [])


class TestRunPmkid(_WordlistMixin, unittest.TestCase):
    TID = 99174

    def setUp(self):
        super().setUp()
        self.addCleanup(
            lambda: [os.path.exists(p) and os.unlink(p)
                     for p in glob.glob(f"/tmp/vizcrack-pmkid-{self.TID}*")])
        self._tools = mock.patch("vizcrack.gui.pmkid_tools_present",
                                 return_value=(True, "ok"))
        self._tools.start()
        self.addCleanup(self._tools.stop)

    def _run(self, runner):
        q = queue.Queue()
        fake_self = self._fake_self()
        Dashboard._run_pmkid(fake_self, self.TID, AP, runner, q)
        return fake_self, _drain(q)

    def test_happy_path_cracked_on_physical_iface(self):
        runner = ScriptedRunner(
            hashcat_parsed={"recovered": (1, 1), "psk": "SecretPass1"})
        fake_self, items = self._run(runner)
        capture = [c for c, _ in runner.calls if c[0] == "hcxdumptool"]
        self.assertEqual(len(capture), 1)
        # Physical card, NOT the virtual monitor interface.
        self.assertEqual(capture[0][capture[0].index("-i") + 1], "wlan1")
        self.assertNotIn("wlan1mon", capture[0])
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertEqual(done[0][1], "已破解")
        self.assertNotIn("SecretPass1", done[0][2])
        self.assertEqual(fake_self._cracked_psk[self.TID], "SecretPass1")

    def test_tools_missing_fails_fast(self):
        with mock.patch("vizcrack.gui.pmkid_tools_present",
                        return_value=(False, "hcxdumptool 未装")):
            runner = ScriptedRunner(
                hashcat_parsed={"recovered": (1, 1), "psk": "SecretPass1"})
            _self, items = self._run(runner)
        self.assertEqual(runner.calls, [])
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("PMKID 工具缺失", done[0][2])
        self.assertIn("改走握手链", done[0][2])

    def test_stale_hc22000_without_pcapng_is_not_hashed(self):
        stale = f"/tmp/vizcrack-pmkid-{self.TID}.hc22000"
        with open(stale, "w") as fh:
            fh.write(HC22000_LINE)
        runner = ScriptedRunner(
            write_pcapng=False,
            hashcat_parsed={"recovered": (1, 1), "psk": "StalePass9"})
        _self, items = self._run(runner)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertEqual(done[0][1], "失败")
        self.assertIn("PMKID 未抓到包", done[0][2])
        self.assertEqual(runner.hashcat_calls(), [])
        self.assertFalse(os.path.exists(stale))

    def test_stale_pcapng_is_not_converted(self):
        # The sharper PMKID stale case: a previous run's .pcapng
        # AND .hc22000 both exist, the new capture produces nothing.
        # On unfixed code the stale .pcapng converts and the stale
        # hash gets hashed as this task's result.
        stale_pcapng = f"/tmp/vizcrack-pmkid-{self.TID}.pcapng"
        stale_hc = f"/tmp/vizcrack-pmkid-{self.TID}.hc22000"
        for path, content in ((stale_pcapng, "fake pcapng"),
                              (stale_hc, HC22000_LINE)):
            with open(path, "w") as fh:
                fh.write(content)
        runner = ScriptedRunner(
            write_pcapng=False,
            hashcat_parsed={"recovered": (1, 1), "psk": "StalePass9"})
        _self, items = self._run(runner)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertEqual(done[0][1], "失败")
        self.assertIn("PMKID 未抓到包", done[0][2])
        self.assertEqual(runner.hashcat_calls(), [])
        self.assertFalse(os.path.exists(stale_pcapng))
        self.assertFalse(os.path.exists(stale_hc))

    def test_convert_failure_rc_is_distinct(self):
        runner = ScriptedRunner(convert_rc=1, write_hc22000=False)
        _self, items = self._run(runner)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("PMKID 转换失败（rc=1）", done[0][2])
        self.assertEqual(runner.hashcat_calls(), [])

    def test_empty_hc22000_after_convert_fails_validation(self):
        runner = ScriptedRunner(hc22000_content="")
        _self, items = self._run(runner)
        done = [i[1] for i in items if i[0] == "task_done"]
        self.assertIn("PMKID 校验失败", done[0][2])
        self.assertEqual(runner.hashcat_calls(), [])


class TestPmkidFallback(unittest.TestCase):
    def _fake_dashboard(self, confirm_answers):
        store = mock.Mock()
        store.create_task.return_value = 5
        return SimpleNamespace(
            _gate_active_action=mock.Mock(return_value=(True, "")),
            _selected_ap=mock.Mock(return_value=dict(AP)),
            scope=mock.Mock(check=mock.Mock(return_value=(True, "ok"))),
            parallel=mock.Mock(can_start=mock.Mock(return_value=True)),
            _confirm=mock.Mock(side_effect=list(confirm_answers)),
            _alert=mock.Mock(), log=mock.Mock(),
            store=store, _audit_event=mock.Mock(return_value=True),
            _refresh_tasks=mock.Mock(), _attack_thread=mock.Mock())

    def test_start_attack_falls_back_to_handshake_when_confirmed(self):
        fake_self = self._fake_dashboard([True, True])
        with mock.patch("vizcrack.gui.pmkid_tools_present",
                        return_value=(False, "hcxdumptool 未装")), \
                mock.patch.object(threading, "Thread") as thread_cls:
            Dashboard._start_attack(fake_self, "pmkid")
        fake_self.store.create_task.assert_called_once()
        _args, _kwargs = fake_self.store.create_task.call_args
        self.assertEqual(_args[3], "握手+hashcat")
        thread_cls.assert_called_once()
        _args, kwargs = thread_cls.call_args
        self.assertEqual(kwargs["args"][2], "handshake")
        self.assertEqual(kwargs["kwargs"], {"pin": ""})

    def test_start_attack_stays_put_when_fallback_declined(self):
        fake_self = self._fake_dashboard([False])
        with mock.patch("vizcrack.gui.pmkid_tools_present",
                        return_value=(False, "hcxdumptool 未装")), \
                mock.patch.object(threading, "Thread") as thread_cls:
            Dashboard._start_attack(fake_self, "pmkid")
        fake_self.store.create_task.assert_not_called()
        thread_cls.assert_not_called()


if __name__ == "__main__":
    unittest.main()
