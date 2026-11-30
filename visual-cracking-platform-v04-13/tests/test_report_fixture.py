"""Report generation from a realistic populated fixture (v0.4.12).

The fixture mirrors the real asus3000 session on Kali 2026-11-24
(user-run, user-reported):
  - live scan completed (asus3000 found on CH6)
  - WPS Pixie-Dust failed: "WPS pin not found!" (5th time, ~79 ms)
  - handshake captured: /tmp/vizcrack-2-post-02.cap (1 handshake,
    aircrack-verified) -> hashcat Exhausted, Recovered 0/1
    ("密码不在 sage.policy.txt")
No cracked task: the no-PIN chains recovered nothing on this AP,
so sections 5-6 must be EMPTY and the failures must appear only
in the task timeline + 待验证清单 — never as findings.

Hardware-free (stdlib unittest only). No live Kali run, no real
platform session — this verifies report logic against real
outcomes, not a live run.
"""
import json
import os
import sys
import tempfile
import unittest
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vizcrack import Scope, TaskStore, report
from vizcrack.audit import AuditWriter
from vizcrack.authorization import write_authorization

SSID = "asus3000"
BSSID = "60:CF:84:66:DE:1D"
CAP = "/tmp/vizcrack-2-post-02.cap"
HC22000 = "/tmp/vizcrack-2.hc22000"

# Exact outcome strings the platform records (vizcrack/gui.py
# _run_wps / _run_handshake) — the fixture uses them verbatim.
WPS_FAIL_NOTE = "WPS 未破解：看日志原文"
HASHCAT_FAIL_NOTE = "密码不在 sage.policy.txt：不要重跑 rockyou"

# Realistic log lines (redacted — no PIN/PSK values anywhere).
LOG_LINES = [
    "实时扫描已启动（airodump-ng，wlan1mon）。",
    "换信道 wlan1mon → 6：PASS（信道 6，wlan1 已关联在该信道）",
    "[+] Waiting for beacon from 60:CF:84:66:DE:1D",
    "[+] Received beacon from 60:CF:84:66:DE:1D",
    "[+] Received M1 message",
    "[+] Sending M2 message",
    "[-] WPS pin not found!",
    "[*] Time taken: 0 s 79 ms",
    "握手校验：.hc22000 文件本身即含有效握手（hc22000）",
    "Status: Exhausted",
    "Recovered.: 0/1",
    "Time.: 1m38s",
]


def _write_scope(path):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("asus3000|60:CF:84:66:DE:1D|6|自家\n")
        fh.write("asus3000-5G|60:CF:84:66:DE:1E|36|自家\n")
    write_authorization(path, "TEST-AUTH", "2099-12-31", not_before="2020-01-01")
    return path


def _real_session(store):
    """Populate the store with the real asus3000 session.

    Returns (scan_tid, wps_tid, handshake_tid)."""
    scan_tid = store.create_task(SSID, BSSID, "6", "实时扫描")
    store.transition(scan_tid, "已发现", note="扫描完成：发现 asus3000")
    wps_tid = store.create_task(SSID, BSSID, "6", "WPS")
    store.transition(wps_tid, "已发现")
    store.transition(wps_tid, "攻击中")
    # The real GUI records failures with note only (_drain_queue) —
    # no explicit fail_reason. That is the path under test.
    store.transition(wps_tid, "失败", note=WPS_FAIL_NOTE)
    hs_tid = store.create_task(SSID, BSSID, "6", "握手+hashcat")
    store.transition(hs_tid, "已发现")
    store.transition(hs_tid, "攻击中")
    store.update_progress(hs_tid, handshake_file=CAP)
    store.update_progress(hs_tid, handshake_file=HC22000)
    store.transition(hs_tid, "失败", note=HASHCAT_FAIL_NOTE)
    return scan_tid, wps_tid, hs_tid


class _H2Collector(HTMLParser):
    """Collect <h2> heading texts in document order."""

    def __init__(self):
        super().__init__()
        self.headings = []
        self._in_h2 = False

    def handle_starttag(self, tag, attrs):
        if tag == "h2":
            self._in_h2 = True

    def handle_endtag(self, tag):
        if tag == "h2":
            self._in_h2 = False

    def handle_data(self, data):
        if self._in_h2:
            text = data.strip()
            if text:
                self.headings.append(text)


def _section(text, start_marker, end_marker):
    """HTML between two section markers (exclusive)."""
    return text.split(start_marker)[1].split(end_marker)[0]


def _pending_table(text):
    return _section(text, "待验证清单（未进汇总表）", "5 发现汇总表")


class TestRealSessionReport(unittest.TestCase):
    def setUp(self):
        self.store = TaskStore(db_path=":memory:")
        self.td = tempfile.TemporaryDirectory()
        self.scope = Scope(_write_scope(os.path.join(self.td.name, "scope_list.txt")))
        self.tids = _real_session(self.store)
        self.path = os.path.join(self.td.name, "report.html")

    def tearDown(self):
        self.store.close()
        self.td.cleanup()

    def _generate(self, preflight=None):
        report.generate_html_report(
            self.store, self.scope, preflight or [], LOG_LINES, self.path)
        with open(self.path, encoding="utf-8") as fh:
            return fh.read()

    def test_all_10_sections_present_in_order(self):
        text = self._generate()
        parser = _H2Collector()
        parser.feed(text)
        self.assertEqual(parser.headings, report.REPORT_SECTIONS)

    def test_no_confirmed_findings_sections_5_6_empty(self):
        text = self._generate()
        self.assertEqual(report.build_findings(self.store), [])
        sec5 = _section(text, "5 发现汇总表", "6 逐条发现")
        sec6 = _section(text, "6 逐条发现", "7 攻击链")
        self.assertIn("本次无已确认发现", sec5)
        self.assertIn("本次无已确认发现", sec6)
        # The failed AP must NOT appear as a finding.
        self.assertNotIn(SSID, sec6)

    def test_failures_visible_only_where_they_belong(self):
        text = self._generate()
        # Task timeline (appendix) shows all three tasks + failure notes.
        # (The handshake file itself lives in the evidence pack's
        # tasks.json / tasks.db, not in the timeline table — see the
        # evidence-pack test.)
        timeline = _section(text, "任务时间线", "日志摘录")
        self.assertIn(WPS_FAIL_NOTE, timeline)
        self.assertIn(HASHCAT_FAIL_NOTE, timeline)
        # 待验证清单 holds both failed tasks, with their notes' queue
        # titles and the hashcat 无法复现 suggestion.
        pending = _pending_table(text)
        self.assertIn("Q-001", pending)
        self.assertIn("Q-002", pending)
        self.assertIn("无法复现", pending)
        # Section 2 summary counts match the real session.
        self.assertIn("任务总数 3，已破解 0，失败 2，已确认发现 0 条，待验证 2 条", text)

    def test_fail_reason_recorded_from_note(self):
        # Regression: the real GUI flow passes only a note on
        # failure, so tasks.fail_reason used to stay empty and the
        # report's 失败原因 column was blank.
        _, wps_tid, hs_tid = self.tids
        self.assertEqual(self.store.get_task(wps_tid)["fail_reason"], WPS_FAIL_NOTE)
        self.assertEqual(self.store.get_task(hs_tid)["fail_reason"], HASHCAT_FAIL_NOTE)
        items = {q["task_id"]: q for q in self.store.list_queue()}
        self.assertEqual(items[hs_tid]["suggested_outcome"], "无法复现")
        text = self._generate()
        timeline = _section(text, "任务时间线", "日志摘录")
        self.assertIn(HASHCAT_FAIL_NOTE, timeline)

    def test_log_lines_rendered_and_escaped(self):
        text = self._generate()
        self.assertIn("WPS pin not found!", text)
        self.assertIn("Recovered.: 0/1", text)
        self.assertIn("Time.: 1m38s", text)

    def test_closed_unreproducible_leaves_pending_list(self):
        # Regression: a queue item closed as 无法复现 used to stay
        # listed in the 待验证清单 as if still awaiting verification.
        items = self.store.list_queue()
        hs_item = [q for q in items if q["task_id"] == self.tids[2]][0]
        self.store.verify_queue_item(
            hs_item["id"], "无法复现", verifier="甲", reason="词表已穷举 0/1")
        text = self._generate()
        pending = _pending_table(text)
        self.assertNotIn("Q-002", pending)
        self.assertIn("Q-001", pending)  # still open
        self.assertIn("待验证 1 条", text)

    def test_confirmed_queue_item_enters_sections_5_6(self):
        items = self.store.list_queue()
        wps_item = [q for q in items if q["task_id"] == self.tids[1]][0]
        hs_item = [q for q in items if q["task_id"] == self.tids[2]][0]
        self.store.verify_queue_item(
            wps_item["id"], "已确认", verifier="甲", reason="人工复现确认")
        self.store.verify_queue_item(
            hs_item["id"], "误报", verifier="甲", reason="词表问题，非漏洞")
        text = self._generate()
        sec5 = _section(text, "5 发现汇总表", "6 逐条发现")
        sec6 = _section(text, "6 逐条发现", "7 攻击链")
        self.assertIn("F-Q-001", sec5)
        self.assertIn("F-Q-001", sec6)
        # The 误报 item enters neither sections 5-6 nor the pending list.
        self.assertNotIn("F-Q-002", sec5)
        self.assertNotIn("F-Q-002", sec6)
        self.assertNotIn("Q-002", _pending_table(text))
        self.assertIn("已确认发现 1 条", text)

    def test_finding_ids_unique(self):
        # Regression: a cracked task #1 and a confirmed queue item
        # Q-001 used to both become finding F-001.
        tid = self.store.create_task(SSID, BSSID, "6", "WPS")
        self.store.transition(tid, "已发现")
        self.store.transition(tid, "攻击中")
        self.store.transition(tid, "已破解", note="WPS 已破解（PIN: ***）")
        items = self.store.list_queue()
        wps_item = [q for q in items if q["task_id"] == self.tids[1]][0]
        self.store.verify_queue_item(
            wps_item["id"], "已确认", verifier="甲", reason="人工复现确认")
        findings = report.build_findings(self.store)
        ids = [f["id"] for f in findings]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("F-Q-001", ids)


class TestEmptyStoreReport(unittest.TestCase):
    def test_empty_store_generates_all_sections(self):
        store = TaskStore(db_path=":memory:")
        td = tempfile.TemporaryDirectory()
        try:
            scope = Scope(_write_scope(os.path.join(td.name, "scope_list.txt")))
            path = os.path.join(td.name, "report.html")
            report.generate_html_report(store, scope, [], [], path)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            parser = _H2Collector()
            parser.feed(text)
            self.assertEqual(parser.headings, report.REPORT_SECTIONS)
            self.assertIn("暂无任务", text)
            self.assertIn("本次无已确认发现", text)
            self.assertIn("待验证清单为空", text)
        finally:
            store.close()
            td.cleanup()


class TestEvidencePackFromRealSession(unittest.TestCase):
    def test_pack_contains_all_six_files(self):
        td = tempfile.TemporaryDirectory()
        try:
            db_path = os.path.join(td.name, "tasks.db")
            store = TaskStore(db_path=db_path)
            try:
                _real_session(store)
                writer = AuditWriter(td.name)
                writer.append("放行", action="启动")
                writer.append("执行", action="任务 #2 WPS 失败",
                              target=f"{SSID} {BSSID}", result="失败：已入验证队列")
                audit_dir = os.path.join(td.name, "audit")
                dest = report.export_evidence_pack(
                    store, Scope(_write_scope(os.path.join(td.name, "scope_list.txt"))),
                    [], LOG_LINES, base_dir=td.name, audit_dir=audit_dir)
                for name in ("report.html", "tasks.json", "queue.json",
                             "log.txt", "tasks.db", "audit.log"):
                    self.assertTrue(
                        os.path.exists(os.path.join(dest, name)), name)
                with open(os.path.join(dest, "tasks.json"), encoding="utf-8") as fh:
                    tasks = json.load(fh)
                self.assertEqual(len(tasks), 3)
                self.assertEqual(
                    {t["state"] for t in tasks}, {"已发现", "失败"})
                hs = [t for t in tasks if t["method"] == "握手+hashcat"][0]
                self.assertEqual(hs["handshake_file"], HC22000)
                self.assertEqual(hs["fail_reason"], HASHCAT_FAIL_NOTE)
                with open(os.path.join(dest, "queue.json"), encoding="utf-8") as fh:
                    queue = json.load(fh)
                self.assertEqual(len(queue), 2)
                # The audit copy is byte-identical; the original is untouched.
                with open(writer.path, "rb") as fh:
                    original = fh.read()
                with open(os.path.join(dest, "audit.log"), "rb") as fh:
                    self.assertEqual(fh.read(), original)
                with open(os.path.join(dest, "report.html"), encoding="utf-8") as fh:
                    text = fh.read()
                parser = _H2Collector()
                parser.feed(text)
                self.assertEqual(parser.headings, report.REPORT_SECTIONS)
                self.assertIn("审计日志：", text)
            finally:
                store.close()
        finally:
            td.cleanup()


if __name__ == "__main__":
    unittest.main()
