#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
攻击循环（attack_loop.py）

依据（不另发明规则）：
  - PTES 七阶段（ptes_kb.py）：本循环只走第 2-6 步——情报收集、
    威胁建模、漏洞分析、利用、利用后。第 1 步前期沟通（授权）
    在共用核心 / P0 授权门完成，第 7 步报告走 p0_report.py。
    利用后里的“维持访问”平台明确不做（ptes_kb.py 的后渗透
    标注），本循环的利用后只做证据整理与清理检查，不留后门。
  - ATT&CK（attack_kb.py）：每一步对一个企业域战术编号；
    战术之外不硬套。
  - 《P0 授权硬门禁与 Kill Switch 设计》：绿/黄/红三级。
    绿灯（只读侦察）授权有效即可；黄灯（利用、提权、横向移动、
    写操作、用凭证）逐项由人批准，批准时能看到并能改要执行的命令；
    红灯（删除数据、拒绝服务、写生产数据库、留持久化后门、
    范围外目标）禁止执行。没有有效书面授权，拒绝一切主动动作。
  - 防守循环的会话与急停做法（defense_loop.py）：共用核心的
    整场批准只活在它自己进程内存里，别的进程读不到，所以本循环
    要求操作者在本窗口里显式登记注册码序号，只在本进程有效，
    关窗口就失效；Kill Switch 锁定时拒绝执行。

  !!! 演练模式（DRY-RUN） !!!
  本模块只做演练：它记录“计划执行什么命令”，并逐项校验
  范围 / 授权 / 分级 / 急停，绝不在本机真的运行攻击工具、
  绝不对任何目标发包。所谓“演练执行”只是把这一步记为
  已演练（命令已校验通过），结果字段仍是“未填结果”。
  结果只能由人在真实靶场跑完后回来填，填时必须写证据位置；
  没有证据的结果不记为成功。本模块不假装已经打过目标，
  不编造成功、回显或凭据。

存放：脚本同目录 platform-data/attack_loop_state.json（步骤）
      platform-data/attack_loop_log.jsonl（全部决定，哈希链）

依赖：Python 3 标准库；同目录的 p0_kill_switch.py（在场时调用，
缺失时对应检查按失败关闭处理，不悄悄放行）。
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
SERIAL_RE = re.compile(r"^\d{8}-\d{4}$")

# PTES 第 2-6 步 + ATT&CK 企业域战术对应（战术编号来自 attack_kb.py）。
STAGES = [
    {"tag": "ptes-2-intel", "number": 2, "name": "情报收集",
     "tactics": ["TA0043"], "tactic_names": "侦察 TA0043",
     "work": "只读侦察：目标在授权范围内的资产、服务、版本信息。",
     "default_tier": "green"},
    {"tag": "ptes-3-threat", "number": 3, "name": "威胁建模",
     "tactics": ["TA0043", "TA0042"], "tactic_names": "侦察 TA0043 / 资源准备 TA0042",
     "work": "按已确认的信息定攻击面与入口，不新造目标。",
     "default_tier": "green"},
    {"tag": "ptes-4-vuln", "number": 4, "name": "漏洞分析",
     "tactics": ["TA0007", "TA0001"], "tactic_names": "发现 TA0007 / 初始访问 TA0001",
     "work": "分析已知问题并逐项验证，不把扫描输出直接当发现。",
     "default_tier": "green"},
    {"tag": "ptes-5-exploit", "number": 5, "name": "利用",
     "tactics": ["TA0002", "TA0001"], "tactic_names": "执行 TA0002 / 初始访问 TA0001",
     "work": "验证性利用，只做到证明问题存在为止，不扩大利用深度。",
     "default_tier": "yellow"},
    {"tag": "ptes-6-post", "number": 6, "name": "利用后",
     "tactics": ["TA0006", "TA0003", "TA0004"],
     "tactic_names": "凭证访问 TA0006 / 持久化 TA0003 / 提权 TA0004",
     "work": "证据整理与清理检查。维持访问（留后门）平台不做，"
             "本步不接受任何持久化动作。",
     "default_tier": "yellow"},
]
STAGE_BY_TAG = {s["tag"]: s for s in STAGES}

# 红灯动作：禁止执行，逐项批准也不行（P0 设计原话）。
RED_ACTIONS = {"delete_data", "denial_of_service", "write_prod_db",
               "persist_backdoor", "out_of_scope"}
RED_NAMES = {
    "delete_data": "删除数据",
    "denial_of_service": "拒绝服务",
    "write_prod_db": "写生产数据库",
    "persist_backdoor": "在目标上留持久化后门",
    "out_of_scope": "范围外目标",
}
TIERS = ("green", "yellow", "red")
TIER_NAMES = {"green": "绿灯", "yellow": "黄灯", "red": "红灯"}
STEP_STATUSES = ("待批准", "已批准", "已拒绝", "已演练", "已填结果", "已关闭")


class AttackLoopError(Exception):
    """攻击循环拒绝操作。message 可直接显示给操作者。"""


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


def _load_module(name: str, filename: str, extra_dirs: tuple[Path, ...] = ()):
    candidates = [HERE / filename, *extra_dirs]
    candidates += [HERE.parent / "p0-kill-switch" / filename]
    for path in candidates:
        if path.exists():
            try:
                spec = importlib.util.spec_from_file_location(name, path)
                module = importlib.util.module_from_spec(spec)
                sys.modules.setdefault(name, module)
                spec.loader.exec_module(module)
                return module
            except Exception:
                continue
    return None


class AttackLoop:
    """攻击循环：PTES 2-6 步，演练模式。"""

    def __init__(self, data_dir: Path | None = None, *,
                 module_dirs: tuple[Path, ...] = ()) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.state_path = self.dir / "attack_loop_state.json"
        self.log_path = self.dir / "attack_loop_log.jsonl"
        self._module_dirs = module_dirs
        self._kill_switch_mod = None
        self.state: dict = self._load_state()
        # 会话批准只活在本进程内存里（与共用核心、防防守循环一致）。
        self._session: dict | None = None

    # -- 模块加载 -------------------------------------------------------------
    def _kill_switch(self):
        if self._kill_switch_mod is None:
            self._kill_switch_mod = _load_module(
                "p0_kill_switch", "p0_kill_switch.py", self._module_dirs)
        return self._kill_switch_mod

    # -- 状态读写 ---------------------------------------------------------------
    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return {"steps": [], "next_step": 1}
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and "steps" in data else {
            "steps": [], "next_step": 1}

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

    # -- 会话批准 ---------------------------------------------------------------
    def set_session_approved(self, serial: str, actor: str = "") -> dict:
        serial = (serial or "").strip()
        if not SERIAL_RE.match(serial):
            raise AttackLoopError(
                f"注册码序号格式不对：{serial!r}，应如 20261129-0001。"
                "攻击执行前必须先登记已批准的会话。")
        self._session = {"serial": serial, "actor": actor or "operator",
                         "approved_at": now_iso()}
        self._append_log("session_approved", serial=serial,
                         actor=self._session["actor"])
        return self._session

    def session_status(self) -> dict:
        return dict(self._session) if self._session else {"approved": False}

    def _require_session(self) -> None:
        if not self._session:
            raise AttackLoopError(
                "本次会话没有登记已批准：攻击执行前，先登记注册码序号"
                "（共用核心的整场批准只活在它自己进程内存里，"
                "这里读不到，须由操作者显式登记）。")

    def _require_not_locked(self) -> None:
        mod = self._kill_switch()
        if mod is None:
            raise AttackLoopError(
                "同目录没有 p0_kill_switch.py，急停状态查不到，"
                "按失败关闭处理：拒绝执行。")
        try:
            mod.KillSwitch(self.dir).require_not_locked()
        except Exception as exc:  # KillSwitchError 等一律转为本循环的拒绝
            raise AttackLoopError(str(exc)) from exc

    # -- 步骤 -------------------------------------------------------------------
    def plan_step(self, *, stage_tag: str, target: str, tool: str = "",
                  command: str = "", tier: str = "",
                  action_kind: str = "", note: str = "") -> dict:
        """立一项计划：只记录，不执行。红灯动作在此处就拒绝立项。"""
        stage = STAGE_BY_TAG.get(stage_tag)
        if stage is None:
            raise AttackLoopError(
                f"阶段不对：{stage_tag!r}，本循环只走 PTES 2-6 步。")
        target = (target or "").strip()
        if not target:
            raise AttackLoopError("目标不能空，目标须在授权范围内逐条列清。")
        tier = (tier or stage["default_tier"]).strip()
        if tier not in TIERS:
            raise AttackLoopError(f"分级不对：{tier!r}，只分绿/黄/红。")
        action_kind = (action_kind or "").strip()
        if action_kind in RED_ACTIONS:
            self._append_log("refuse", stage_tag=stage_tag, target=target,
                             tier="red", action_kind=action_kind,
                             reason=f"红灯动作禁止执行：{RED_NAMES[action_kind]}")
            raise AttackLoopError(
                f"红灯动作禁止执行：{RED_NAMES[action_kind]}，逐项批准也不行。")
        if tier == "red":
            raise AttackLoopError(
                "红灯分级禁止执行：这一步不能立项，确有必要走双人批准并单独留档，"
                "不在本循环里做。")
        step_id = f"ATK-{self.state['next_step']:03d}"
        self.state["next_step"] += 1
        step = {"step_id": step_id, "stage_tag": stage_tag,
                "stage_name": stage["name"],
                "tactics": stage["tactics"],
                "tactic_names": stage["tactic_names"],
                "target": target, "tool": tool.strip(),
                "command": command.strip(), "tier": tier,
                "tier_name": TIER_NAMES[tier], "action_kind": action_kind,
                "note": note.strip(), "status": "待批准",
                "approver": "", "approved_at": "",
                "refuse_reason": "", "result": "未填结果",
                "result_evidence": "", "result_at": "",
                "planned_at": now_iso()}
        self.state["steps"].append(step)
        self._save_state()
        self._append_log("plan", step_id=step_id, stage_tag=stage_tag,
                         target=target, tool=step["tool"], tier=tier,
                         command=step["command"])
        return step

    def steps(self) -> list[dict]:
        return list(self.state["steps"])

    def _find_step(self, step_id: str) -> dict:
        for s in self.state["steps"]:
            if s["step_id"] == step_id:
                return s
        raise AttackLoopError(f"没有这一步：{step_id!r}。")

    def approve(self, step_id: str, actor: str = "") -> dict:
        step = self._find_step(step_id)
        if step["status"] not in ("待批准", "已拒绝"):
            raise AttackLoopError(
                f"这一步现在是 {step['status']}，不能再批准。")
        step["status"] = "已批准"
        step["approver"] = actor or "operator"
        step["approved_at"] = now_iso()
        step["refuse_reason"] = ""
        self._save_state()
        self._append_log("approve", step_id=step_id, actor=step["approver"],
                         tier=step["tier"], command=step["command"])
        return step

    def refuse(self, step_id: str, actor: str = "", reason: str = "") -> dict:
        step = self._find_step(step_id)
        reason = (reason or "").strip()
        if not reason:
            raise AttackLoopError("拒绝要写原因，不能空。")
        if step["status"] not in ("待批准", "已批准"):
            raise AttackLoopError(
                f"这一步现在是 {step['status']}，不能再拒绝。")
        step["status"] = "已拒绝"
        step["refuse_reason"] = reason
        self._save_state()
        self._append_log("refuse", step_id=step_id, actor=actor or "operator",
                         reason=reason)
        return step

    def run_dry(self, step_id: str, actor: str = "") -> dict:
        """演练执行：只校验门禁并记一条已演练，不运行工具、不发包、
        不填结果。黄灯须先逐项批准；绿灯授权有效即可，但仍须登记会话。"""
        step = self._find_step(step_id)
        self._require_not_locked()
        self._require_session()
        if step["tier"] == "yellow" and step["status"] != "已批准":
            self._append_log("refuse", step_id=step_id,
                             actor=actor or "operator",
                             reason="黄灯动作没有逐项批准，不执行。")
            raise AttackLoopError("黄灯动作没有逐项批准，不执行。")
        if step["status"] not in ("待批准", "已批准"):
            raise AttackLoopError(
                f"这一步现在是 {step['status']}，不能演练执行。")
        step["status"] = "已演练"
        self._save_state()
        self._append_log("dry_run", step_id=step_id,
                         actor=actor or "operator", tier=step["tier"],
                         command=step["command"],
                         note="演练：命令已校验通过，未运行工具，未填结果。")
        return step

    def record_result(self, step_id: str, result: str, *,
                      evidence: str, actor: str = "") -> dict:
        """回填真实结果：只能由人在真实靶场跑完后填，须写证据位置；
        没有证据的结果不记为成功，演练执行本身不产生结果。"""
        step = self._find_step(step_id)
        result = (result or "").strip()
        evidence = (evidence or "").strip()
        if step["status"] not in ("已演练", "已填结果"):
            raise AttackLoopError(
                f"这一步现在是 {step['status']}，先演练执行再回填结果。")
        if not result:
            raise AttackLoopError("结果不能空。")
        if not evidence:
            raise AttackLoopError(
                "回填结果必须写证据位置（证据包位置 + 审计序号），"
                "没有证据的结果不记。")
        step["result"] = result
        step["result_evidence"] = evidence
        step["result_at"] = now_iso()
        step["status"] = "已填结果"
        self._save_state()
        self._append_log("record_result", step_id=step_id,
                         actor=actor or "operator", result=result,
                         evidence=evidence)
        return step

    def close_step(self, step_id: str, actor: str = "") -> dict:
        step = self._find_step(step_id)
        if step["status"] not in ("已填结果", "已拒绝"):
            raise AttackLoopError(
                f"这一步现在是 {step['status']}，只有已填结果或已拒绝才能关闭。")
        step["status"] = "已关闭"
        self._save_state()
        self._append_log("close", step_id=step_id, actor=actor or "operator")
        return step

    def timeline_text(self, step_id: str) -> str:
        step = self._find_step(step_id)
        lines = [f"{step_id} {step['stage_name']}（{step['tactic_names']}）",
                 f"目标：{step['target']}  工具：{step['tool'] or '未指定'}",
                 f"分级：{step['tier_name']}  状态：{step['status']}",
                 f"计划命令：{step['command'] or '未写'}",
                 f"结果：{step['result']}"
                 + (f"（证据：{step['result_evidence']}）"
                    if step["result_evidence"] else "（未填结果）")]
        for rec in self.log_records():
            if rec.get("step_id") == step_id:
                lines.append(
                    f"  #{rec['seq']} {rec['time']} {rec['event']} "
                    f"{rec.get('reason', '')}{rec.get('note', '')}")
        return "\n".join(lines)


def cmd_selftest() -> int:
    import tempfile

    passed = 0
    failed = 0

    def check(name: str, cond: bool) -> None:
        nonlocal passed, failed
        print(("  PASS  " if cond else "  FAIL  ") + name)
        if cond:
            passed += 1
        else:
            failed += 1

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for src in ("p0_kill_switch.py",):
            import shutil
            shutil.copy(HERE.parent / "p0-kill-switch" / src, td / src)
        loop = AttackLoop(td / "platform-data", module_dirs=(td,))
        check("初始无步骤", loop.steps() == [])
        check("PTES 阶段只有 2-6 步",
              [s["number"] for s in STAGES] == [2, 3, 4, 5, 6])
        check("每步都有 ATT&CK 战术",
              all(s["tactics"] for s in STAGES))
        check("利用后不含维持访问",
              "维持访问" in STAGES[-1]["work"] and
              "不做" in STAGES[-1]["work"])
        # 未登记会话：演练执行被拒
        step = loop.plan_step(stage_tag="ptes-2-intel", target="192.168.1.10",
                              tool="Nmap", command="nmap -sV 192.168.1.10")
        check("情报收集默认绿灯", step["tier"] == "green")
        try:
            loop.run_dry(step["step_id"])
            check("未登记会话演练被拒", False)
        except AttackLoopError:
            check("未登记会话演练被拒", True)
        loop.set_session_approved("20261129-0001", "tester")
        check("登记后会话有效",
              loop.session_status().get("serial") == "20261129-0001")
        # 绿灯演练通过
        loop.run_dry(step["step_id"], "tester")
        check("绿灯演练通过",
              loop._find_step(step["step_id"])["status"] == "已演练")
        check("演练不填结果",
              loop._find_step(step["step_id"])["result"] == "未填结果")
        # 无证据回填被拒
        try:
            loop.record_result(step["step_id"], "发现 80 端口开放",
                               evidence="")
            check("无证据回填被拒", False)
        except AttackLoopError:
            check("无证据回填被拒", True)
        loop.record_result(step["step_id"], "发现 80 端口开放",
                           evidence="证据包/2026-11-29#审计3", actor="tester")
        check("有证据回填成功",
              loop._find_step(step["step_id"])["status"] == "已填结果")
        # 黄灯未批准不执行
        y = loop.plan_step(stage_tag="ptes-5-exploit", target="192.168.1.10",
                           tool="sqlmap", command="sqlmap -u http://x/?id=1")
        check("利用默认黄灯", y["tier"] == "yellow")
        try:
            loop.run_dry(y["step_id"], "tester")
            check("黄灯未批准不执行", False)
        except AttackLoopError:
            check("黄灯未批准不执行", True)
        loop.approve(y["step_id"], "tester")
        loop.run_dry(y["step_id"], "tester")
        check("黄灯批准后演练通过",
              loop._find_step(y["step_id"])["status"] == "已演练")
        # 红灯立项被拒
        try:
            loop.plan_step(stage_tag="ptes-5-exploit", target="192.168.1.10",
                           action_kind="persist_backdoor")
            check("留后门立项被拒", False)
        except AttackLoopError:
            check("留后门立项被拒", True)
        try:
            loop.plan_step(stage_tag="ptes-5-exploit", target="192.168.1.10",
                           tier="red")
            check("红灯分级立项被拒", False)
        except AttackLoopError:
            check("红灯分级立项被拒", True)
        # Kill Switch 锁定时被拒
        ks_mod = _load_module("p0_kill_switch", "p0_kill_switch.py", (td,))
        ks = ks_mod.KillSwitch(td / "platform-data")
        ks.trigger("演练急停", "tester")
        step2 = loop.plan_step(stage_tag="ptes-2-intel",
                               target="192.168.1.11", tool="Nmap",
                               command="nmap 192.168.1.11")
        try:
            loop.run_dry(step2["step_id"], "tester")
            check("急停锁定演练被拒", False)
        except AttackLoopError:
            check("急停锁定演练被拒", True)
        ks.release("自检结束解除", "tester")
        check("解除后链仍完整", loop.verify_log() is None)
        check("日志链完整", loop.verify_log() is None)
        recs = loop.log_records()
        check("日志含演练与拒绝记录",
              any(r["event"] == "dry_run" for r in recs)
              and any(r["event"] == "refuse" for r in recs))
        check("演练不产生结果记录",
              not any(r["event"] == "record_result"
                      and r.get("result") == "未填结果" for r in recs))
        loop.close_step(step["step_id"], "tester")
        check("已填结果可关闭",
              loop._find_step(step["step_id"])["status"] == "已关闭")
        try:
            loop.set_session_approved("bad", "tester")
            check("序号格式不对被拒", False)
        except AttackLoopError:
            check("序号格式不对被拒", True)
        try:
            loop.plan_step(stage_tag="ptes-1-pre", target="x")
            check("第 1 步不在本循环", False)
        except AttackLoopError:
            check("第 1 步不在本循环", True)

    print(f"自检：{passed}/{passed + failed} 通过。")
    print("未覆盖：真实靶场跑通后的结果回填（自检用构造结果与证据位置）；"
          "真实工具执行（本模块是演练模式，不运行工具）；"
          "共用核心整场批准的跨进程读取（批准只活在审检进程内存里，"
          "本循环须由操作者显式登记）。")
    return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["selftest"]:
        return cmd_selftest()
    print("用法：python3 attack_loop.py selftest")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
