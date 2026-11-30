#!/usr/bin/env python3
"""Visualization auto-cracking platform — v0.4.13.

Usage:
  python3 main.py            # GUI (Kali, Tkinter stdlib only)
  python3 main.py --demo     # GUI with sample data, no real attack
  python3 main.py --self-test   # headless checks, no GUI, no hardware

This platform is NOT the 2026-11-21 exam project (deadline early
Dec 2026). Only agreed targets, offline local only. Scope is
hardcoded in scope_list.txt; off-list = 越界拒绝 + stop at once.
One-click stop is the only stop — there is NO 8-minute rule here
(correction 2026-11-20 13:53; the 8-min rule belongs to the
local-ai-tools exam pipeline only).

v0.4 (user 2026-11-20 20:01): merge with the career autonomous
defense & attack platform's functional layout — merge core first
(authorization gate + Kill Switch lock, audit hash chain,
10-section report, failure verification queue, PTES tags + tool
registry), other functions as originally planned.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vizcrack import Scope, TaskStore  # noqa: E402
from vizcrack import ai_bridge, chains, nic  # noqa: E402


def self_test() -> int:
    """Headless checks: scope, state machine, parsers, NIC parsing,
    AI tool validation. No GUI, no hardware, no subprocess attack."""
    failures = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
        if not ok:
            failures.append(name)

    scope = Scope()
    check("scope loads asus3000 2.4G", scope.check_bssid("60:CF:84:66:DE:1D")[0])
    check("scope loads asus3000 5G", scope.check_bssid("60:cf:84:66:de:1e")[0])
    check("scope refuses off-list", not scope.check_bssid("11:22:33:44:55:66")[0])
    check("scope refuses TO-FILL placeholder",
          not scope.check_bssid("")[0] and "TO-FILL" not in scope.bssids)

    store = TaskStore(db_path=":memory:")
    tid = store.create_task("asus3000", "60:CF:84:66:DE:1D", "6", "wps")
    store.transition(tid, "已发现")
    store.transition(tid, "攻击中")
    check("state machine reaches 攻击中", store.get_task(tid)["state"] == "攻击中")
    check("no 480s deadline stored", store.get_task(tid).get("deadline_at") is None)
    check("elapsed is tracked, not a deadline", store.elapsed_s(tid) is not None)
    try:
        store.transition(tid, "待扫描")
        check("illegal transition rejected", False)
    except ValueError:
        check("illegal transition rejected", True)
    store.transition(tid, "失败", fail_reason="manual", next_step="retry")
    check("state machine reaches 失败", store.get_task(tid)["state"] == "失败")
    store.close()

    parsed = chains.parse_hashcat_line("Status...........: Exhausted")
    check("hashcat parser Exhausted", parsed.get("status") == "Exhausted")
    parsed = chains.parse_hashcat_line("Recovered........: 0/1 (0.00%) Digests")
    check("hashcat parser Recovered 0/1", parsed.get("recovered") == (0, 1))
    parsed = chains.parse_reaver_line("[+] 42.5% complete")
    check("reaver parser %", parsed.get("progress") == 42.5)
    try:
        chains.hashcat_command("/tmp/x.cap")
        check("hashcat rejects .cap", False)
    except ValueError:
        check("hashcat rejects .cap", True)
    check("hashcat cmd is .hc22000 form",
          chains.hashcat_command("/tmp/x.hc22000")[:3] == ["hashcat", "-m", "22000"])

    iw = nic.parse_iw_dev("Interface wlan1mon\n\ttype monitor\n\tchannel 6\n")
    check("nic parses wlan1mon monitor", iw.get("wlan1mon", {}).get("mode") == "monitor")
    check("nic never stops eth0", nic.stop_interface_commands("eth0") == [])
    check("nic stops wlan1mon by deleting it",
          nic.stop_interface_commands("wlan1mon") == [["iw", "dev", "wlan1mon", "del"]])

    ok, reason = ai_bridge.validate_tool_call(
        "run_hashcat", {"bssid": "11:22:33:44:55:66"}, scope)
    check("AI tool call off-list refused", not ok, reason)
    ok, _ = ai_bridge.validate_tool_call(
        "run_hashcat", {"bssid": "60:CF:84:66:DE:1D"}, scope)
    check("AI tool call in-scope allowed", ok)
    ok, _ = ai_bridge.validate_tool_call("web_scan", {}, scope)
    check("AI web_scan unwired refused", not ok)

    # v0.2 checks
    check("sort devices by signal", chains.sort_devices(
        [{"mac": "A", "power": "-80"}, {"mac": "B", "power": "-40"}], "signal")[0]["mac"] == "B")
    check("handshake check parser", chains.parse_handshake_check("1 handshake")["has_handshake"])
    check("deauth station cmd", "-c" in chains.deauth_station_command(
        "60:CF:84:66:DE:1D", "AA:BB:CC:11:22:33"))
    check("PMKID capture cmd", chains.pmkid_capture_command("6", "/tmp/p")[0] == "hcxdumptool")
    check("PMKID tools probe returns tuple",
          isinstance(chains.pmkid_tools_present(), tuple))
    pr = chains.ParallelRunner()
    check("parallel max 2", pr.register(1, chains.ChainRunner())
          and pr.register(2, chains.ChainRunner())
          and not pr.register(3, chains.ChainRunner()))
    check("nic start eth0 empty", nic.start_interface_commands("eth0") == [])
    check("nic switch channel invalid refused", not nic.switch_channel("bad")[0])
    # v0.4.11 checks: WPS -p PIN validation + PSK parsing + redaction,
    # NIC hardware detection, AI tool validation for start_wps_pin_attack.
    try:
        chains.validate_wps_pin("12345670")
        check("wps-pin accepts 8 digits", True)
    except ValueError:
        check("wps-pin accepts 8 digits", False)
    try:
        chains.validate_wps_pin("123")
        check("wps-pin rejects short PIN", False)
    except ValueError:
        check("wps-pin rejects short PIN", True)
    check("wps-pin command is reaver -p",
          chains.wps_pin_command("60:CF:84:66:DE:1D", "6", "12345670")[:7]
          == ["reaver", "-i", "wlan1mon", "-b", "60:CF:84:66:DE:1D", "-c", "6"]
          and "-p" in chains.wps_pin_command("60:CF:84:66:DE:1D", "6", "12345670"))
    check("reaver parser WPA PSK",
          chains.parse_reaver_line("[+] WPA PSK: 'hunter2'").get("psk") == "hunter2")
    redacted = chains.redact_reaver_line('[!] Trying pin "12345670"')
    check("reaver log redacts PIN", "12345670" not in redacted and "********" in redacted)
    check("chipset 0bda:8812 is RTL8812AU",
          nic.chipset_for("0bda", "8812") == "RTL8812AU")
    check("unknown chipset reported honestly",
          nic.chipset_for("9999", "9999") == "未知芯片")
    sel = nic.auto_select_interfaces()
    check("auto-select returns attack/monitor/reason",
          isinstance(sel, tuple) and len(sel) == 3 and bool(sel[0]) and bool(sel[1]))
    ok, _ = ai_bridge.validate_tool_call(
        "start_wps_pin_attack", {"bssid": "60:CF:84:66:DE:1D"}, scope)
    check("AI wps-pin in-scope allowed", ok)
    ok, reason = ai_bridge.validate_tool_call(
        "start_wps_pin_attack", {"bssid": "60:CF:84:66:DE:1D", "pin": "12345670"}, scope)
    check("AI wps-pin with PIN refused", not ok, reason)
    calls = ai_bridge.parse_tool_calls('{"tool": "scan_targets", "args": {}}')
    check("AI tool-call parse", calls and calls[0]["tool"] == "scan_targets")
    loop = ai_bridge.run_tool_call_loop(
        '{"tool": "run_hashcat", "args": {"bssid": "11:22:33:44:55:66"}}', scope)
    check("AI tool-call loop refuses off-list", loop and not loop[0]["allowed"])
    # report + archive (temp dir, no hardware)
    import tempfile
    from vizcrack import report as _report
    store2 = TaskStore(db_path=":memory:")
    tid2 = store2.create_task("asus3000", "60:CF:84:66:DE:1D", "6", "WPS")
    store2.update_progress(tid2, progress=42.5, speed="289.8 kH/s")
    check("task progress stored", store2.get_task(tid2)["progress"] == 42.5)
    check("archive filter", len(store2.filter_tasks(query="asus3000")) == 1)
    with tempfile.TemporaryDirectory() as td:
        dest = _report.export_evidence_pack(store2, scope, [], ["log"], base_dir=td)
        check("evidence pack exported",
              os.path.exists(os.path.join(dest, "report.html")))
    store2.close()

    # v0.3 checks: counselor theme, column widths, Web reserved slots
    from vizcrack import gui as _gui
    check("theme bg is dark navy", _gui.BG == "#0f172a")
    check("theme card is navy", _gui.CARD == "#1e293b")
    check("theme green is soft, not neon #00ff00",
          _gui.GREEN == "#4ade80" and _gui.GREEN != "#00ff00")
    check("theme main text is light grey-white", _gui.FG == "#e2e8f0")
    check("device MAC column wide enough", _gui.DEVICE_WIDTHS["MAC"] >= 150)
    check("device date columns wide enough",
          _gui.DEVICE_WIDTHS["首次发现"] >= 170
          and _gui.DEVICE_WIDTHS["最后出现"] >= 170)
    from web.stub import WEB_RESERVED_ITEMS, WebModule
    check("web reserved items are SQLi/XSS/upload",
          [i["name"] for i in WEB_RESERVED_ITEMS] == ["SQL注入", "XSS", "文件上传"])
    web = WebModule()
    for _m in ("sqli_scan", "xss_scan", "file_upload_scan"):
        try:
            getattr(web, _m)()
            check(f"web stub {_m} refuses", False)
        except NotImplementedError:
            check(f"web stub {_m} refuses", True)
    for _tool in ("sqli_scan", "xss_scan", "file_upload_scan"):
        ok, _ = ai_bridge.validate_tool_call(_tool, {}, scope)
        check(f"AI {_tool} unwired refused", not ok)

    # v0.4 checks: authorization gate, Kill Switch lock, audit hash
    # chain, verification queue, 10-section report, tool registry.
    import tempfile as _tempfile
    from vizcrack import authorization as _auth
    from vizcrack import audit as _audit
    from vizcrack import tools as _tools
    from vizcrack.killswitch import KillSwitch as _KS
    from vizcrack.state import suggest_queue_outcome as _suggest
    with _tempfile.TemporaryDirectory() as td:
        spath = os.path.join(td, "scope_list.txt")
        with open(spath, "w", encoding="utf-8") as fh:
            fh.write("asus3000|60:CF:84:66:DE:1D|6|自家\n")
        _auth.write_authorization(spath, "TEST-AUTH", "2099-12-31",
                                  not_before="2020-01-01")
        s_ok = Scope(spath)
        check("auth valid scope passes", s_ok.authorization_ok(),
              s_ok.auth_reason)
        check("auth id recorded", s_ok.auth_id == "TEST-AUTH")
        with open(spath, "a", encoding="utf-8") as fh:
            fh.write("asus3000-5G|60:CF:84:66:DE:1E|36|自家\n")
        check("auth tampered scope refused",
              not Scope(spath).authorization_ok())
        _auth.write_authorization(spath, "TEST-AUTH2", "2000-01-01")
        check("auth expired scope refused",
              not Scope(spath).authorization_ok())
        with open(spath, "w", encoding="utf-8") as fh:
            fh.write("asus3000|60:CF:84:66:DE:1D|6|自家\n")
        check("auth missing header refused",
              not Scope(spath).authorization_ok())
        # Kill Switch: lock persists, unlock needs reason + valid auth.
        ks = _KS(td)
        check("killswitch starts unlocked", not ks.is_locked())
        ks.lock("测试急停")
        check("killswitch locks", ks.is_locked())
        check("killswitch lock survives reload", _KS(td).is_locked())
        ok, _m = ks.unlock("", authorization_ok=True)
        check("killswitch unlock without reason refused", not ok)
        ok, _m = ks.unlock("测试解除", authorization_ok=False)
        check("killswitch unlock without valid auth refused", not ok)
        ok, _m = ks.unlock("测试解除", authorization_ok=True)
        check("killswitch unlock with reason+auth ok", ok and not ks.is_locked())
        # Audit: chain verifies, tamper detected, deletion detected.
        aw = _audit.AuditWriter(td)
        aw.append("放行", action="测试放行", target="asus3000")
        aw.append("执行", action="测试执行", target="asus3000")
        aw.append("急停", action="测试急停", target="asus3000")
        res = _audit.verify(aw.path)
        check("audit chain verifies", res["ok"] and res["count"] == 3, res["reason"])
        lines = open(aw.path, encoding="utf-8").read().splitlines()
        lines[1] = lines[1].replace("测试执行", "测试执行X")
        open(aw.path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        res = _audit.verify(aw.path)
        check("audit tamper detected", not res["ok"], res["reason"])
        del lines[1]
        open(aw.path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        res = _audit.verify(aw.path)
        check("audit deletion detected", not res["ok"], res["reason"])
        # Tool registry + AI registry check.
        check("tool registry lists wifi tools",
              {t["name"] for t in _tools.list_tools("wifi")} >=
              {"airodump-ng", "reaver", "hashcat", "hcxdumptool",
               "hcxpcapngtool", "aireplay-ng"})
        check("ptes stage for WPS is exploit",
              _tools.ptes_stage_for_method("WPS") == "ptes-5-exploit")
        check("ptes stage for scan is intel",
              _tools.ptes_stage_for_method("实时扫描") == "ptes-2-intel")
        check("attck never invented", _tools.ptes_stage_for_method("WPS") != "")
        ok, _ = ai_bridge.validate_tool_call(
            "run_hashcat", {"bssid": "60:CF:84:66:DE:1D"}, Scope(spath))
        check("AI run_hashcat with expired auth refused", not ok)
        ok, _ = ai_bridge.validate_tool_call(
            "run_hashcat", {"bssid": "60:CF:84:66:DE:1D"}, Scope(spath), locked=True)
        check("AI attack tool while locked refused", not ok)
        ok, _ = ai_bridge.validate_tool_call("stop_task", {}, Scope(spath), locked=True)
        check("AI stop_task while locked still allowed", ok)
        check("hashcat exhausted suggests 无法复现",
              _suggest("密码不在 sage.policy.txt：不要重跑 rockyou") == "无法复现")
    # Verification queue: failed task lands in queue, not in report;
    # high-severity false-positive needs a reviewer.
    store3 = TaskStore(db_path=":memory:")
    tid3 = store3.create_task("asus3000", "60:CF:84:66:DE:1D", "6", "握手+hashcat")
    check("task carries ptes stage",
          store3.get_task(tid3)["ptes_stage"] == "ptes-5-exploit")
    check("task attck stays 待填", store3.get_task(tid3)["attck"] == "待填")
    store3.transition(tid3, "已发现")
    store3.transition(tid3, "攻击中")
    store3.transition(tid3, "失败", fail_reason="密码不在 sage.policy.txt：不要重跑 rockyou")
    qitems = store3.list_queue()
    check("failed task lands in verification queue", len(qitems) == 1)
    check("queue item starts 待验证", qitems[0]["status"] == "待验证")
    check("queue suggests 无法复现",
          qitems[0]["suggested_outcome"] == "无法复现")
    # claimed_severity is 中 by default — raise it to 高: a
    # high-severity 误报 / 无法复现 without a reviewer must refuse.
    store3.conn.execute(
        "UPDATE verification_queue SET claimed_severity='高' WHERE id=?",
        (qitems[0]["id"],))
    store3.conn.commit()
    try:
        store3.verify_queue_item(qitems[0]["id"], "误报", verifier="测试员",
                                 reason="测试")
        check("high-severity 误报 without reviewer refused", False)
    except ValueError:
        check("high-severity 误报 without reviewer refused", True)
    item = store3.verify_queue_item(qitems[0]["id"], "无法复现",
                                    verifier="测试员", reason="词表穷举 0/1",
                                    reviewer="复核员", review_note="已复核")
    check("high-severity 无法复现 with reviewer ok",
          item["status"] == "无法复现" and item["reviewer"] == "复核员")
    item = store3.reopen_queue_item(qitems[0]["id"], "出现新证据")
    check("queue item reopens to 待验证", item["status"] == "待验证")
    # 10-section report: confirmed finding in, failed task out.
    tid4 = store3.create_task("asus3000", "60:CF:84:66:DE:1D", "6", "WPS")
    store3.transition(tid4, "已发现")
    store3.transition(tid4, "攻击中")
    store3.transition(tid4, "已破解", note="WPS PIN 已取回")
    tid5 = store3.create_task("other-ap", "AA:BB:CC:11:22:33", "6", "握手+hashcat")
    store3.transition(tid5, "已发现")
    store3.transition(tid5, "攻击中")
    store3.transition(tid5, "失败", fail_reason="未抓到握手")
    with _tempfile.TemporaryDirectory() as td:
        rpath = os.path.join(td, "report.html")
        _report.generate_html_report(store3, scope, [], ["log"], rpath)
        html_text = open(rpath, encoding="utf-8").read()
        check("report has 10 sections",
              all(s in html_text for s in _report.REPORT_SECTIONS))
        sec6 = html_text.split("6 逐条发现")[1].split("7 攻击链")[0]
        check("cracked task in report findings", "asus3000" in sec6)
        check("failed task NOT in report findings", "other-ap" not in sec6)
        check("failed task in 待验证清单", "other-ap" in html_text)
        check("report says CVSS human-entered", "人工注明" in html_text)
    store3.close()

    print(f"\nself-test: {len(failures)} failure(s)")
    print("注意：本机无 wlan1 / hashcat / AI 桥接是正常的，"
          "自检只验逻辑；真机预检见 README。")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="可视化自动破解平台 v0.4.13")
    parser.add_argument("--demo", action="store_true", help="演示模式：样例数据，不执行攻击")
    parser.add_argument("--self-test", action="store_true", help="无界面自检")
    parser.add_argument("--no-gui", action="store_true", help="= --self-test")
    args = parser.parse_args(argv)

    if args.self_test or args.no_gui:
        return self_test()

    from vizcrack.gui import run_gui
    run_gui(demo=args.demo)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
