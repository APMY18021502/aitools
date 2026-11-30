#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
P0 · 误报队列（p0_false_positive_queue.py）

依据：《P0 误报队列设计》
  - 扫描输出不是发现，没验证的只能排队；只有二次复现确认的才进正式报告。
  - 状态只有一条流转线：
      待验证 -> 验证中 -> 已确认 / 误报 / 无法复现 / 需客户确认
      需客户确认 -> 已确认 / 误报
      已关闭条目 --出现新证据--> 重开为待验证
  - 硬检查（条件不满足改不动状态，不靠人自觉）：
      * 高严重度（严重/高）判误报或无法复现，要第二人复核并署名，
        复核人不能与验证人是同一人。
      * 判误报/无法复现要附处置理由（一句话以上，不许只写“误报”二字）。
      * 进已确认要验证人、验证记录位置、二次复现成功三样齐全。
  - 未验证的结果不进报告汇总表和逐条发现：export_report_findings()
    只返回 已确认 条目。
  - 每次状态变化都记 history（谁、何时、从什么状态改成什么状态、依据什么）。

存放：脚本同目录 platform-data/false_positive_queue.json（JSON 列表）。
队列文件本身改得动，审计底账改不动——状态变化的审计记录由调用方
（界面/报告）按审计字段记，本模块不擅自往七类事件的底账里加新类型。

依赖：Python 3 标准库。
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent

STATUSES = ("待验证", "验证中", "已确认", "误报", "无法复现", "需客户确认")
SEVERITIES = ("严重", "高", "中", "低", "信息")
HIGH_SEVERITIES = ("严重", "高")
# 允许的状态转移（终态只能经重开回待验证）
ALLOWED = {
    "待验证": {"验证中"},
    "验证中": {"已确认", "误报", "无法复现", "需客户确认"},
    "需客户确认": {"已确认", "误报"},
    "已确认": set(),
    "误报": set(),
    "无法复现": set(),
}
CLOSED = ("已确认", "误报", "无法复现")


class QueueError(Exception):
    """队列拒绝操作。message 可直接显示给操作者。"""


def _now() -> dict:
    now = datetime.now().astimezone()
    return {"local": now.isoformat(timespec="seconds"),
            "utc": now.astimezone(timezone.utc).isoformat(timespec="seconds")}


def _norm(text: str) -> str:
    return re.sub(r"\s+", "", (text or "").strip().lower())


class FalsePositiveQueue:
    def __init__(self, data_dir: Path | None = None) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.path = self.dir / "false_positive_queue.json"
        self.items: list[dict] = self._load()

    # -- 读写 -----------------------------------------------------------------
    def _load(self) -> list[dict]:
        if not self.path.exists():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise QueueError(f"队列文件读不了：{exc}") from exc
        if not isinstance(data, list):
            raise QueueError("队列文件格式不对，应为 JSON 列表。")
        return data

    def _save(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.items, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(self.path)

    def _next_id(self) -> str:
        nums = [int(m.group(1)) for it in self.items
                for m in [re.match(r"Q-(\d+)$", str(it.get("queue_id", "")))]
                if m]
        return f"Q-{max(nums, default=0) + 1:03d}"

    def get(self, queue_id: str) -> dict:
        for it in self.items:
            if it["queue_id"] == queue_id:
                return it
        raise QueueError(f"队列里没有 {queue_id}。")

    # -- 入队（归一 + 去重） -----------------------------------------------------
    def add(self, *, title: str, source: str, severity: str, assets,
            evidence_location: str = "", audit_seq: str = "",
            source_confidence: str = "", cvss: str = "", cwe: str = "",
            description: str = "", impact: str = "",
            reproduce_steps: str = "", fix: str = "",
            priority: str = "", public_exploit: str = "") -> dict:
        """入队。同一问题在多个资产上只入一条主记录，资产逐条列；
        同一资产、同一问题、同一来源重复入队时合并到已有条目，不新建。"""
        title = (title or "").strip()
        if not title:
            raise QueueError("标题必填，一句话说清问题，不写工具名代替问题。")
        if severity not in SEVERITIES:
            raise QueueError(f"声称严重度应是 {'/'.join(SEVERITIES)} 之一。")
        asset_list = [a.strip() for a in (assets if isinstance(assets, list)
                                          else str(assets).split(";")) if a.strip()]
        if not asset_list:
            raise QueueError("受影响资产必填，逐条列，与授权范围对得上。")
        for it in self.items:
            if (it["status"] not in CLOSED
                    and _norm(it["title"]) == _norm(title)
                    and sorted(it["assets"]) == sorted(asset_list)):
                if source not in it["sources"]:
                    it["sources"].append(source)
                self._save()
                return it  # 去重：合并到已有条目，不新建
        now = _now()
        item = {
            "queue_id": self._next_id(),
            "title": title,
            "sources": [source],
            "source": source,
            "source_confidence": source_confidence,
            "claimed_severity": severity,
            "cvss": cvss, "cwe": cwe,
            "assets": asset_list,
            "evidence_location": evidence_location,
            "audit_seq": audit_seq,
            "created_local": now["local"], "created_utc": now["utc"],
            "status": "待验证",
            "verifier": "", "second_reviewer": "",
            "verify_location": "", "confirmed_twice": False,
            "reason": "",
            "description": description, "impact": impact,
            "reproduce_steps": reproduce_steps, "fix": fix,
            "priority": priority, "public_exploit": public_exploit,
            "history": [{"time": now["local"], "actor": "",
                         "from": "", "to": "待验证", "reason": "入队"}],
        }
        self.items.append(item)
        self._save()
        return item

    # -- 状态流转（硬检查） -------------------------------------------------------
    def move(self, queue_id: str, to_status: str, *, actor: str,
             reason: str = "", verifier: str = "", second_reviewer: str = "",
             verify_location: str = "", confirmed_twice: bool = False) -> dict:
        item = self.get(queue_id)
        if to_status not in STATUSES:
            raise QueueError(f"状态应是 {'/'.join(STATUSES)} 之一。")
        if to_status not in ALLOWED.get(item["status"], set()):
            raise QueueError(
                f"不能从“{item['status']}”直接改成“{to_status}”。"
                "状态只有一条流转线，不许跳步。")
        reason = (reason or "").strip()
        if to_status in ("误报", "无法复现"):
            if len(reason) < 4 or reason in ("误报", "无法复现"):
                raise QueueError("判误报/无法复现必须附处置理由（一句话以上），"
                                 "不许只写“误报”二字。")
            if item["claimed_severity"] in HIGH_SEVERITIES:
                if not second_reviewer.strip():
                    raise QueueError(
                        f"声称严重度是{item['claimed_severity']}，"
                        "判误报/无法复现要第二人复核并署名，"
                        "一个人不能把真漏洞随手判成误报。")
                if verifier and second_reviewer.strip() == verifier.strip():
                    raise QueueError("复核人不能与验证人是同一人。")
        if to_status == "已确认":
            if not verifier.strip():
                raise QueueError("进已确认要填验证人。")
            if not verify_location.strip():
                raise QueueError("进已确认要填验证记录位置（复现步骤、版本核查、证据存放处）。")
            if not confirmed_twice:
                raise QueueError("进已确认要从干净会话二次复现成功；"
                                 "只有一次成功、一次失败的留在验证中。")
        old = item["status"]
        item["status"] = to_status
        item["reason"] = reason
        if verifier:
            item["verifier"] = verifier
        if second_reviewer:
            item["second_reviewer"] = second_reviewer
        if verify_location:
            item["verify_location"] = verify_location
        item["confirmed_twice"] = bool(confirmed_twice) if to_status == "已确认" \
            else item["confirmed_twice"]
        item["history"].append({"time": _now()["local"], "actor": actor,
                                "from": old, "to": to_status, "reason": reason})
        self._save()
        return item

    def reopen(self, queue_id: str, *, actor: str, reason: str,
               new_evidence: str = "") -> dict:
        """已关闭条目重开：出现新证据、组件版本变化、抑制到期三类情况。
        重开回到待验证，重新走验证，不沿用旧结论，也不直接推翻旧结论。"""
        item = self.get(queue_id)
        if item["status"] not in CLOSED:
            raise QueueError(f"只有已关闭条目能重开，{queue_id} 现在是{item['status']}。")
        if not (reason or "").strip():
            raise QueueError("重开要写理由（新证据 / 版本变化 / 抑制到期）。")
        old = item["status"]
        item["status"] = "待验证"
        item["reason"] = (reason or "").strip()
        if new_evidence:
            item["evidence_location"] = new_evidence
        item["history"].append({"time": _now()["local"], "actor": actor,
                                "from": old, "to": "待验证",
                                "reason": f"重开：{reason}"})
        self._save()
        return item

    # -- 查询与统计 --------------------------------------------------------------
    def sorted_items(self) -> list[dict]:
        """按声称严重度排序（严重/高先验），同档按入队时间先后。"""
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        return sorted(self.items,
                      key=lambda it: (rank.get(it["claimed_severity"], 9),
                                      it["created_local"]))

    def stats(self) -> dict:
        counts: dict[str, int] = {s: 0 for s in STATUSES}
        for it in self.items:
            counts[it["status"]] = counts.get(it["status"], 0) + 1
        return {"total": len(self.items), "by_status": counts,
                "pending_high": sum(1 for it in self.items
                                    if it["status"] in ("待验证", "验证中")
                                    and it["claimed_severity"] in HIGH_SEVERITIES)}

    # -- 报告出口：只有 已确认 ---------------------------------------------------
    def export_report_findings(self) -> list[dict]:
        """报告的唯一入口。只返回 已确认 条目；未验证、误报、无法复现、
        需客户确认一律不进汇总表和逐条发现。字段缺失的已确认条目
        不静默补齐，报告生成时按缺字段拦截并列出。"""
        out = []
        for it in self.sorted_items():
            if it["status"] != "已确认":
                continue
            out.append({
                "finding_id": it["queue_id"].replace("Q-", "F-"),
                "queue_id": it["queue_id"],
                "title": it["title"],
                "severity": it["claimed_severity"],
                "cvss": it.get("cvss", ""),
                "cwe": it.get("cwe", ""),
                "assets": list(it["assets"]),
                "status": "已确认",
                "description": it.get("description", ""),
                "impact": it.get("impact", ""),
                "reproduce_steps": it.get("reproduce_steps", ""),
                "fix": it.get("fix", ""),
                "priority": it.get("priority", ""),
                "public_exploit": it.get("public_exploit", ""),
                "evidence_location": it.get("evidence_location", ""),
                "audit_seq": it.get("audit_seq", ""),
                "verifier": it.get("verifier", ""),
            })
        return out


def cmd_selftest() -> int:
    import tempfile
    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    with tempfile.TemporaryDirectory() as td:
        q = FalsePositiveQueue(Path(td) / "platform-data")
        a = q.add(title="回退补丁型误报样本", source="扫描器 v1 模板 T-01",
                  severity="高", assets=["10.0.0.5"],
                  evidence_location="证据包/001")
        check("入队编号 Q-001", a["queue_id"] == "Q-001")
        dup = q.add(title="回退补丁型误报样本", source="扫描器 v2 模板 T-02",
                    severity="高", assets=["10.0.0.5"])
        check("同一问题去重只留一条", len(q.items) == 1 and len(dup["sources"]) == 2)
        try:
            q.move("Q-001", "已确认", actor="tester", reason="看着像")
            check("待验证跳步到已确认被拒", False)
        except QueueError:
            check("待验证跳步到已确认被拒", True)
        q.move("Q-001", "验证中", actor="tester", reason="开始验证")
        try:
            q.move("Q-001", "误报", actor="tester", reason="误报")
            check("高严重度判误报无复核被拒", False)
        except QueueError:
            check("高严重度判误报无复核被拒", True)
        try:
            q.move("Q-001", "误报", actor="tester", reason="已装包版本证明已打补丁",
                   verifier="tester", second_reviewer="tester")
            check("复核人与验证人同一人被拒", False)
        except QueueError:
            check("复核人与验证人同一人被拒", True)
        q.move("Q-001", "误报", actor="tester",
               reason="已装包版本证明已打补丁，厂商公告已附",
               verifier="tester", second_reviewer="reviewer2")
        check("高严重度判误报有复核通过", q.get("Q-001")["status"] == "误报")
        check("误报不进报告出口", q.export_report_findings() == [])
        b = q.add(title="真漏洞样本", source="手工测试", severity="中",
                  assets=["10.0.0.6"], cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                  cwe="CWE-89", description="SQL 注入", impact="数据泄露",
                  reproduce_steps="1. 登录测试账号；2. 在搜索框输入单引号。",
                  fix="参数化查询。")
        q.move(b["queue_id"], "验证中", actor="tester", reason="开始验证")
        try:
            q.move(b["queue_id"], "已确认", actor="tester", reason="复现了",
                   verifier="tester", verify_location="验证记录/002")
            check("已确认缺二次复现被拒", False)
        except QueueError:
            check("已确认缺二次复现被拒", True)
        q.move(b["queue_id"], "已确认", actor="tester", reason="干净会话二次复现成功",
               verifier="tester", verify_location="验证记录/002",
               confirmed_twice=True)
        out = q.export_report_findings()
        check("只有已确认进报告出口", len(out) == 1 and out[0]["queue_id"] == b["queue_id"])
        q.reopen("Q-001", actor="tester", reason="组件版本变化，原定性依据失效")
        check("已关闭条目重开回待验证", q.get("Q-001")["status"] == "待验证")
        check("排序高严重度在前",
              q.sorted_items()[0]["claimed_severity"] == "高")
    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过"
          + (f"，失败：{failed}" if failed else "。"))
    print("未覆盖：争议包生成、抑制规则到期（设计有，本版队列未做抑制规则表）；"
          "真实靶场样本集（自检用构造样本）。")
    return 1 if failed else 0


if __name__ == "__main__":
    import sys
    raise SystemExit(cmd_selftest())
