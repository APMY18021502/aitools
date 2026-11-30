#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
复测与收口（closeout.py）

依据（不另发明规则）：
  - 《P0 报告模板 v1》：报告只取已确认发现；收口报告只取
    “已确认 + 复测通过”的发现，第 9 节复测结果写清每条的
    复测结论与证据位置；未复测、复测失败、无法复现一律不进
    第 5 节汇总表和第 6 节逐条发现。
  - 《P0 误报队列设计》：高严重度（严重/高）判误报或无法复现
    要第二人复核并署名，复核人不能与验证人是同一人——复测
    沿用同一条硬规则：高严重度发现的复测结论要第二人复核，
    复核人不能与复测人是同一人。
  - 攻击循环的回填纪律（attack_loop.py）：结果只能由人在真实
    靶场跑完后回来填，填时必须写证据位置；没有证据的结果不记。
    本模块同理：复测结论必须带证据位置，没有证据不记。
  - 防守循环的日志做法（defense_loop.py）：全部决定进哈希链
    日志（seq / prev_hash / record_hash），写不进去就拒绝，
    不悄悄放行。

  !!! 演练模式（DRY-RUN） !!!
  本模块只做记录与收口：它不运行任何攻击工具、不发包、
  不改防火墙/账号/服务/文件。复测本身发生在真实靶场，
  由人在跑完后回来填结论 + 证据位置；本模块不假装已经
  复测过，不编造复测成功。

收口规则（状态只走下面这条线）：
  待复测 -> 复测通过 / 复测失败 / 无法复现
  复测失败 / 无法复现 -> 再复测（复测通过 / 复测失败 / 无法复现）
  复测通过 -> 已关闭（须写关闭理由）
  无法复现 -> 已关闭（须写关闭理由，且那次无法复现的复测
             须有第二人复核署名；高严重度本来就强制复核，
             低严重度判无法复现同样要复核人，否则不给关）
  已关闭的发现不再复测；出现新证据时回误报队列重开，
  重开后重新走验证，不沿用旧的复测结论。

存放：脚本同目录 platform-data/closeout_state.json（复测记录）
      platform-data/closeout_log.jsonl（全部决定，哈希链）

依赖：Python 3 标准库；同目录的 p0_false_positive_queue.py、
p0_report.py（在场时调用，缺失时对应操作按失败关闭处理，
不悄悄放行——队列缺失时复测/收口全部拒绝，报告模块缺失时
收口报告拒绝生成）。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS_HASH = "0" * 64

OUTCOMES = ("已复测通过", "复测失败", "无法复现")
HIGH_SEVERITIES = ("严重", "高")
# 收口后仍可再复测的状态（复测失败、无法复现都可以再测一次；
# 无法复现无复核人时关不了，必须能再测一次带复核人的，否则死锁）。
OPEN_STATUSES = ("待复测", "复测失败", "无法复现")


class CloseoutError(Exception):
    """收口拒绝操作。message 可直接显示给操作者。"""


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _record_hash(prev_hash: str, record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "record_hash"}
    return hashlib.sha256(
        (prev_hash + "|").encode("utf-8") + _canonical(body)).hexdigest()


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()
            if l.strip()]


def _find_file(filename: str, *subdirs: str) -> Path | None:
    """按顺序找模块文件：本文件同目录 -> 工作区同名子目录。"""
    candidates = [HERE / filename]
    for sub in subdirs:
        candidates.append(HERE.parent / sub / filename)
    for path in candidates:
        if path.exists():
            return path
    return None


def _load_module(name: str, filename: str, *subdirs: str):
    path = _find_file(filename, *subdirs)
    if path is None:
        return None
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules.setdefault(name, module)
        spec.loader.exec_module(module)
        return module
    except Exception:
        return None


class Closeout:
    """复测与收口：已确认发现 -> 复测 -> 关闭 -> 收口报告（演练模式）。"""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.state_path = self.dir / "closeout_state.json"
        self.log_path = self.dir / "closeout_log.jsonl"
        self._queue_mod = None
        self._report_mod = None
        self.state: dict = self._load_state()

    # -- 模块加载 -------------------------------------------------------------
    def _queue(self):
        if self._queue_mod is None:
            self._queue_mod = _load_module(
                "p0_false_positive_queue", "p0_false_positive_queue.py",
                "p0-false-positive-queue")
            if self._queue_mod is None:
                raise CloseoutError(
                    "同目录没有 p0_false_positive_queue.py，"
                    "读不到已确认条目，按失败关闭处理：拒绝复测与收口。")
        return self._queue_mod

    def _report(self):
        if self._report_mod is None:
            self._report_mod = _load_module(
                "p0_report", "p0_report.py", "p0-report-template-v1")
            if self._report_mod is None:
                raise CloseoutError(
                    "同目录没有 p0_report.py，收口报告生成不了，"
                    "按失败关闭处理：拒绝生成。")
        return self._report_mod

    # -- 状态读写 ---------------------------------------------------------------
    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return {"findings": {}}
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and "findings" in data else {
            "findings": {}}

    def _save_state(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(self.state_path)

    def _append_log(self, event: str, **fields) -> dict:
        records = _read_jsonl(self.log_path)
        prev = records[-1]["record_hash"] if records else GENESIS_HASH
        record = {"seq": len(records) + 1, "prev_hash": prev,
                  "event": event, "time": now_iso(), **fields}
        record["record_hash"] = _record_hash(prev, record)
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return record

    def log_records(self) -> list[dict]:
        return _read_jsonl(self.log_path)

    def verify_log(self) -> str | None:
        prev = GENESIS_HASH
        for idx, rec in enumerate(self.log_records(), start=1):
            if rec.get("seq") != idx or rec.get("prev_hash") != prev \
                    or rec.get("record_hash") != _record_hash(prev, rec):
                return f"第 {idx} 条链断。"
            prev = rec["record_hash"]
        return None

    # -- 已确认发现 ---------------------------------------------------------------
    def confirmed_findings(self) -> list[dict]:
        """只从误报队列的 已确认 条目取；未验证、误报、无法复现、
        需客户确认一律不在复测范围里。"""
        queue = self._queue().FalsePositiveQueue(self.dir)
        return queue.export_report_findings()

    def _find_confirmed(self, finding_id: str) -> dict:
        fid = (finding_id or "").strip()
        for f in self.confirmed_findings():
            if fid in (f["finding_id"], f["queue_id"]):
                return f
        raise CloseoutError(
            f"{fid or '（空）'} 不是已确认发现：未确认的发现不能复测、"
            "不能关闭，先回误报队列走验证（二次复现成功才进已确认）。")

    def _finding_state(self, finding_id: str) -> dict:
        return self.state["findings"].setdefault(
            finding_id, {"finding_id": finding_id, "status": "待复测",
                         "retests": [], "closed": False,
                         "closed_via": "", "close_reason": "",
                         "closed_by": "", "closed_at": ""})

    def finding_status(self, finding_id: str) -> str:
        return self._finding_state(finding_id)["status"]

    # -- 复测清单 ---------------------------------------------------------------
    def list_retest_items(self) -> list[dict]:
        """还等着复测的已确认发现：没测过的、上次复测失败的、
        上次无法复现但还没关的。复测通过、已关闭的不在清单里。"""
        items = []
        for f in self.confirmed_findings():
            st = self._finding_state(f["finding_id"])
            if st["status"] in OPEN_STATUSES and not st["closed"]:
                items.append({**f, "retest_status": st["status"],
                              "retest_count": len(st["retests"]),
                              "last_outcome": (st["retests"][-1]["outcome"]
                                               if st["retests"] else "")})
        return items

    def summary(self) -> dict:
        """收口计数：只数已确认发现，不把未确认的算进来。"""
        counts = {"confirmed": 0, "pending": 0, "passed": 0, "failed": 0,
                  "unreproducible": 0, "closed": 0}
        for f in self.confirmed_findings():
            counts["confirmed"] += 1
            st = self._finding_state(f["finding_id"])
            if st["closed"]:
                counts["closed"] += 1
            # 已关闭的按关法归类（复测通过后关的仍算复测通过，
            # 无法复现后关的仍算无法复现），否则关闭后计数全丢。
            if st["status"] == "已复测通过" \
                    or st.get("closed_via") == "retest_passed":
                counts["passed"] += 1
            elif st["status"] == "复测失败":
                counts["failed"] += 1
            elif st["status"] == "无法复现" \
                    or st.get("closed_via") == "unreproducible":
                counts["unreproducible"] += 1
            elif st["status"] == "待复测":
                counts["pending"] += 1
        return counts

    # -- 记录复测 ---------------------------------------------------------------
    def record_retest(self, finding_id: str, outcome: str, *,
                      evidence_location: str, tester: str = "",
                      second_reviewer: str = "") -> dict:
        """记录一次复测结论。结论只许三种；必须带证据位置；
        高严重度发现的复测要第二人复核，复核人不能与复测人是同一人。
        复测结论是人在真实靶场跑完后回来填的，本模块不替人跑。"""
        finding = self._find_confirmed(finding_id)
        fid = finding["finding_id"]
        st = self._finding_state(fid)
        if st["closed"]:
            raise CloseoutError(
                f"{fid} 已关闭，不能再复测；出现新证据时回误报队列重开，"
                "重开后重新走验证，不沿用旧的复测结论。")
        if st["status"] not in OPEN_STATUSES:
            raise CloseoutError(
                f"{fid} 现在是{st['status']}，不能再记复测结论；"
                "复测通过的走关闭，复测失败/无法复现的可以再测一次。")
        outcome = (outcome or "").strip()
        if outcome not in OUTCOMES:
            raise CloseoutError(
                f"复测结论只许 {'/'.join(OUTCOMES)}，不是自由文本。")
        evidence_location = (evidence_location or "").strip()
        if not evidence_location:
            raise CloseoutError(
                "复测结论必须写证据位置（复测记录、证据包位置），"
                "没有证据的结论不记。")
        tester = (tester or "").strip() or "operator"
        second_reviewer = (second_reviewer or "").strip()
        if finding["severity"] in HIGH_SEVERITIES:
            if not second_reviewer:
                raise CloseoutError(
                    f"这条发现严重度是{finding['severity']}，复测结论要"
                    "第二人复核并署名，一个人不能自己给自己复核。")
            if second_reviewer == tester:
                raise CloseoutError("复核人不能与复测人是同一人。")
        record = {"outcome": outcome, "evidence_location": evidence_location,
                  "tester": tester, "second_reviewer": second_reviewer,
                  "time": now_iso()}
        st["retests"].append(record)
        st["status"] = outcome
        self._save_state()
        self._append_log("retest", finding_id=fid, queue_id=finding["queue_id"],
                         title=finding["title"], severity=finding["severity"],
                         outcome=outcome, evidence_location=evidence_location,
                         tester=tester, second_reviewer=second_reviewer)
        return record

    # -- 关闭发现 ---------------------------------------------------------------
    def close_finding(self, finding_id: str, reason: str,
                      actor: str = "") -> dict:
        """关闭一条发现。只许两种关法：复测通过后关，或有复核人署名
        的无法复现后关；复测失败、待复测的关不了，关了等于把没修好
        的问题藏起来。"""
        finding = self._find_confirmed(finding_id)
        fid = finding["finding_id"]
        st = self._finding_state(fid)
        reason = (reason or "").strip()
        if not reason:
            raise CloseoutError("关闭要写理由（修好了 / 无法复现已确认），"
                                "理由不能空。")
        if st["closed"]:
            raise CloseoutError(f"{fid} 已经关闭了，不用再关。")
        if st["status"] == "已复测通过":
            st["closed_via"] = "retest_passed"
        elif st["status"] == "无法复现":
            last = st["retests"][-1] if st["retests"] else {}
            if not (last.get("second_reviewer") or "").strip():
                raise CloseoutError(
                    f"{fid} 是无法复现，那次复测没有第二人复核署名，"
                    "不能关闭：先补一次带复核人的无法复现复测。")
            st["closed_via"] = "unreproducible"
        else:
            raise CloseoutError(
                f"{fid} 现在是{st['status']}，不能关闭：复测通过后关，"
                "或有复核人署名的无法复现后关；复测失败的先修再测。")
        st["closed"] = True
        st["status"] = "已关闭"
        st["close_reason"] = reason
        st["closed_by"] = (actor or "").strip() or "operator"
        st["closed_at"] = now_iso()
        self._save_state()
        self._append_log("close", finding_id=fid, queue_id=finding["queue_id"],
                         title=finding["title"], severity=finding["severity"],
                         closed_via=st["closed_via"], reason=reason,
                         actor=st["closed_by"])
        return dict(st)

    # -- 收口报告 ---------------------------------------------------------------
    def retest_summary_text(self) -> str:
        """第 9 节复测结果的文字：计数 + 每条发现的复测结论与证据位置。
        未复测、复测失败、无法复现的如实列，不写成已通过。"""
        counts = self.summary()
        lines = [
            f"已确认发现 {counts['confirmed']} 条：复测通过 "
            f"{counts['passed']} 条，复测失败 {counts['failed']} 条，"
            f"无法复现 {counts['unreproducible']} 条，"
            f"待复测 {counts['pending']} 条，已关闭 {counts['closed']} 条。",
            "复测结论由人在真实靶场跑完后回填，每条带证据位置；"
            "没有证据的结论不记，复测失败的不进报告正文。",
            "",
        ]
        for f in self.confirmed_findings():
            st = self._finding_state(f["finding_id"])
            if st["retests"]:
                last = st["retests"][-1]
                lines.append(
                    f"- {f['finding_id']} {f['title']}（{f['severity']}）："
                    f"{last['outcome']}，复测人 {last['tester']}"
                    + (f"，复核人 {last['second_reviewer']}"
                       if last.get("second_reviewer") else "")
                    + f"，证据：{last['evidence_location']}；"
                    f"状态：{st['status']}"
                    + (f"，已关闭：{st['close_reason']}"
                       if st["closed"] else ""))
            else:
                lines.append(
                    f"- {f['finding_id']} {f['title']}（{f['severity']}）："
                    "待复测，结论与证据未填。")
        return "\n".join(lines)

    def _reportable_findings(self) -> list[dict]:
        """进报告正文的发现：已确认 + 复测通过（含复测通过后已关闭的）。
        无法复现后关闭的、复测失败的、待复测的一律不进。"""
        out = []
        for f in self.confirmed_findings():
            st = self._finding_state(f["finding_id"])
            if st["status"] == "已复测通过":
                out.append(f)
            elif st["closed"] and st.get("closed_via") == "retest_passed":
                out.append(f)
        return out

    def generate_closeout_report(self, **kwargs) -> dict:
        """生成收口报告：走 p0_report 的十节模板，但只取已确认 +
        复测通过的发现；第 9 节写复测汇总；返回里附收口检查单。"""
        mod = self._report()
        reportable_ids = {f["finding_id"]
                          for f in self._reportable_findings()}

        class _CloseoutGenerator(mod.ReportGenerator):
            def confirmed_findings(self):  # 只取复测通过的
                return [f for f in super().confirmed_findings()
                        if f["finding_id"] in reportable_ids]

        gen = _CloseoutGenerator(self.dir)
        res = gen.generate(retest=self.retest_summary_text(), **kwargs)
        checklist = list(res["checklist"])
        counts = self.summary()
        checklist.append({
            "item": "报告里的每条发现都复测通过且带证据位置",
            "passed": all(
                self._finding_state(f["finding_id"])["retests"]
                and self._finding_state(f["finding_id"])["retests"][-1]
                    ["evidence_location"]
                for f in res["findings"]),
            "note": ""})
        checklist.append({
            "item": "复测失败 / 无法复现 / 待复测的发现没有进报告正文",
            "passed": all(f["finding_id"] in reportable_ids
                          for f in res["findings"]),
            "note": ""})
        checklist.append({
            "item": "复测与收口日志哈希链完整",
            "passed": self.verify_log() is None,
            "note": self.verify_log() or ""})
        self._append_log("closeout_report", path=res["path"],
                         findings=[f["finding_id"] for f in res["findings"]],
                         blocked=[b["finding_id"] for b in res["blocked"]],
                         summary=counts)
        return {"path": res["path"], "findings": res["findings"],
                "blocked": res["blocked"], "checklist": checklist,
                "retest_summary": self.retest_summary_text(),
                "summary": counts, "body": res["body"]}


def cmd_selftest() -> int:
    import shutil
    import tempfile
    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        # 把三个模块复制到同一临时目录，模拟真实平铺部署。
        for filename, subdir in (
                ("closeout.py", ""),
                ("p0_report.py", "p0-report-template-v1"),
                ("p0_false_positive_queue.py", "p0-false-positive-queue")):
            src = None
            for cand in (HERE / filename,
                         HERE.parent / subdir / filename if subdir else HERE / filename):
                if cand.exists():
                    src = cand
                    break
            if src is None:
                print(f"  FAIL  自检缺文件：{filename}")
                return 1
            shutil.copy(src, base / filename)
        sys.path.insert(0, str(base))
        import importlib
        qmod = importlib.import_module("p0_false_positive_queue")
        importlib.import_module("p0_report")
        cmod = importlib.import_module("closeout")
        data = base / "platform-data"
        q = qmod.FalsePositiveQueue(data)
        cvss = ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/"
                "SC:N/SI:N/SA:N")

        def _confirm(title, severity, assets=("10.0.0.6",)):
            item = q.add(title=title, source="手工测试", severity=severity,
                         assets=list(assets), cvss=cvss, cwe="CWE-89",
                         description="SQL 注入", impact="数据泄露",
                         reproduce_steps="1. 登录测试账号；2. 搜索框输入单引号。",
                         fix="参数化查询。", evidence_location="证据包/001",
                         audit_seq="12")
            q.move(item["queue_id"], "验证中", actor="tester", reason="开始验证")
            q.move(item["queue_id"], "已确认", actor="tester",
                   reason="干净会话二次复现成功", verifier="tester",
                   verify_location="验证记录/001", confirmed_twice=True)
            return item

        a = _confirm("高危真漏洞样本", "高")
        b = _confirm("中危真漏洞样本", "中", ("10.0.0.7",))
        c = q.add(title="未验证样本", source="扫描器", severity="中",
                  assets=["10.0.0.8"])
        d = _confirm("无法复现样本", "中", ("10.0.0.9",))
        co = cmod.Closeout(data)
        # 1. 未确认的发现不能复测、不能关闭。
        try:
            co.record_retest(c["queue_id"], "已复测通过",
                             evidence_location="复测记录/001", tester="tester")
            check("未确认发现复测被拒", False)
        except cmod.CloseoutError:
            check("未确认发现复测被拒", True)
        try:
            co.close_finding(c["queue_id"], "修好了")
            check("未确认发现关闭被拒", False)
        except cmod.CloseoutError:
            check("未确认发现关闭被拒", True)
        # 2. 复测结论不写证据被拒；结论不在三档里被拒。
        try:
            co.record_retest(a["queue_id"], "已复测通过",
                             evidence_location="", tester="tester",
                             second_reviewer="reviewer2")
            check("复测不写证据被拒", False)
        except cmod.CloseoutError:
            check("复测不写证据被拒", True)
        try:
            co.record_retest(a["queue_id"], "大概修好了",
                             evidence_location="复测记录/001", tester="tester",
                             second_reviewer="reviewer2")
            check("复测结论不在三档里被拒", False)
        except cmod.CloseoutError:
            check("复测结论不在三档里被拒", True)
        # 3. 高严重度复测没有第二人复核被拒；复核人与复测人同一人被拒。
        try:
            co.record_retest(a["queue_id"], "已复测通过",
                             evidence_location="复测记录/001", tester="tester")
            check("高严重度复测无复核被拒", False)
        except cmod.CloseoutError:
            check("高严重度复测无复核被拒", True)
        try:
            co.record_retest(a["queue_id"], "已复测通过",
                             evidence_location="复测记录/001", tester="tester",
                             second_reviewer="tester")
            check("复核人与复测人同一人被拒", False)
        except cmod.CloseoutError:
            check("复核人与复测人同一人被拒", True)
        # 4. 高严重度复测通过 + 关闭成功。
        co.record_retest(a["queue_id"], "已复测通过",
                         evidence_location="复测记录/001", tester="tester",
                         second_reviewer="reviewer2")
        check("高严重度复测通过（有复核）",
              co.finding_status("F-001") == "已复测通过")
        check("复测通过的进待关闭清单外、不在复测清单里",
              all(i["finding_id"] != "F-001" for i in co.list_retest_items()))
        co.close_finding(a["queue_id"], "已按修复建议修复并复测通过",
                         actor="tester")
        check("复测通过后关闭成功",
              co.finding_status("F-001") == "已关闭")
        try:
            co.record_retest(a["queue_id"], "已复测通过",
                             evidence_location="复测记录/002", tester="tester",
                             second_reviewer="reviewer2")
            check("已关闭发现再复测被拒", False)
        except cmod.CloseoutError:
            check("已关闭发现再复测被拒", True)
        # 5. 复测失败保持开放：关不了，再测一次通过后才能关。
        co.record_retest(b["queue_id"], "复测失败",
                         evidence_location="复测记录/002", tester="tester")
        check("复测失败状态记下",
              co.finding_status("F-002") == "复测失败")
        check("复测失败的仍在复测清单里",
              any(i["finding_id"] == "F-002" for i in co.list_retest_items()))
        try:
            co.close_finding(b["queue_id"], "修好了")
            check("复测失败关闭被拒", False)
        except cmod.CloseoutError:
            check("复测失败关闭被拒", True)
        co.record_retest(b["queue_id"], "已复测通过",
                         evidence_location="复测记录/003", tester="tester")
        co.close_finding(b["queue_id"], "已按修复建议修复并复测通过",
                         actor="tester")
        check("失败后再测通过并关闭",
              co.finding_status("F-002") == "已关闭")
        # 6. 无法复现：无复核人关不了，有复核人才能关，且不进报告。
        co.record_retest(d["queue_id"], "无法复现",
                         evidence_location="复测记录/004", tester="tester")
        try:
            co.close_finding(d["queue_id"], "靶场已重建，复现条件不存在")
            check("无法复现无复核关闭被拒", False)
        except cmod.CloseoutError:
            check("无法复现无复核关闭被拒", True)
        co.record_retest(d["queue_id"], "无法复现",
                         evidence_location="复测记录/004", tester="tester",
                         second_reviewer="reviewer2")
        check("无法复现再记一次（仍在开放态）",
              co.finding_status("F-004") == "无法复现")
        co.close_finding(d["queue_id"], "靶场已重建，复现条件不存在",
                         actor="tester")
        check("无法复现带复核关闭成功",
              co.finding_status("F-004") == "已关闭")
        # 7. 收口报告：只含已确认 + 复测通过的发现，带复测汇总。
        res = co.generate_closeout_report(
            project="样本项目", author="tester", reviewer="reviewer2",
            scope_matches_authorization=True, desensitised=True)
        body = Path(res["path"]).read_text(encoding="utf-8")
        check("收口报告文件已生成", Path(res["path"]).exists())
        check("收口报告只含复测通过的发现",
              {f["finding_id"] for f in res["findings"]} == {"F-001", "F-002"})
        check("无法复现关闭的不进报告正文",
              "无法复现样本" not in body.split("## 6 逐条技术发现")[1]
              .split("## 7 攻击链")[0])
        check("未验证样本不进报告", "未验证样本" not in body)
        check("第 9 节是复测汇总",
              "复测通过 2 条" in body and "无法复现 1 条" in body)
        check("复测汇总带证据位置",
              "复测记录/001" in res["retest_summary"])
        check("收口检查单十节齐全且链完整",
              all(c["passed"] for c in res["checklist"]))
        check("日志链完整", co.verify_log() is None)
        check("日志含复测/关闭/收口报告记录",
              {r["event"] for r in co.log_records()}
              >= {"retest", "close", "closeout_report"})
    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过"
          + (f"，失败：{failed}" if failed else "。"))
    print("未覆盖：真实靶场复测执行（自检用构造结论与证据位置）；"
          "真实客户交付（报告生成后仍须人工确认范围与脱敏）；"
          "组合包打包（本版不做）。")
    return 1 if failed else 0


if __name__ == "__main__":
    import sys
    raise SystemExit(cmd_selftest())
