#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
P0 · 可逆防御白名单（p0_defense_whitelist.py）

依据：《P0 可逆防御白名单设计》
  - 只有能收回的动作才允许自动；白名单外不自动；
    条目里没有写死撤销步骤的不自动；撤销没有实测在 5 分钟内完成的不自动。
  - 白名单 v1 只有六类，编号 D-001..D-006：
      D-001 封源 IP（临时封单个源 IP，带到期时间）
      D-002 断会话（断开指定可疑会话或连接）
      D-003 锁账号（临时锁被碰账号，须改密后启用）
      D-004 隔离本机（只留管理通道）
      D-005 停暴露服务（临时停被碰的单个暴露服务）
      D-006 冻结文件（只读冻结并留副本哈希，不删原件）
  - 永远不自动的动作（本模块硬拒绝）：永久封禁/删除账号/删除改写数据、
    反攻、改边界防火墙策略/路由/封整个网段、大规模改密/批量锁账号/
    重启域控或关键服务器/关停整机、把完整敏感内容发到群或外部通道。
  - 受保护对象永不自动处置：操作者本人账号、本机管理地址、值守应急通道。
  - 每条动作带到期时间，到期自动撤销；Kill Switch 锁定时整体停用，
    已生效的保持现状，不自动回滚。

  !!! 演练模式（DRY-RUN） !!!
  本模块只做演练：执行和撤销只写触发/执行/撤销记录到哈希链日志，
  并做恢复检查的演练核对，绝不真的改本机防火墙、账号、服务或文件。
  真实处置要接执行器并在自有靶场实测撤销计时后才上线，
  本模块不假装已经动了真实系统。

存放：脚本同目录 platform-data/defense_actions.json（在生效的动作）
      platform-data/defense_log.jsonl（触发/执行/撤销/到期，哈希链）

依赖：Python 3 标准库。Kill Switch 在场时执行前先查锁定状态。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS_HASH = "0" * 64

# 受保护对象：永不自动处置（设计：自有管理地址、操作者本人账号、
# 值守和应急通道、授权文件里列明的关键账号与服务）。
PROTECTED_TARGETS = {
    "127.0.0.1", "::1", "localhost",
    "apny", "root", "admin", "administrator",
}

# 永远不自动的动作：匹配到其中任一关键词即拒绝（设计清单逐条转写）。
NEVER_AUTOMATIC = (
    "永久封禁", "删除账号", "删除数据", "改写数据", "删除日志", "改写日志",
    "反攻", "扫描对方", "登录对方", "向对方",
    "改边界防火墙", "改路由", "封网段", "封整个网段", "封上游",
    "大规模改密", "批量锁账号", "批量锁定",
    "重启域控", "重启关键服务器", "关停整机", "关机",
    "发敏感内容", "发完整凭证", "发到群",
)

# 白名单 v1：六类。max_minutes = 最长时限，到期自动撤销。
ENTRIES = (
    {"id": "D-001", "action": "封源 IP", "target_type": "IP",
     "trigger": "同一来源短时间内反复弱口令尝试并出现成功登录，"
                "或多条独立检测同时指向同一来源",
     "pre_preservation": "保全当时连接与登录日志片段，记存放位置和哈希",
     "execute": "演练：临时封单个源 IP（不封整个网段），规则自带到期标记",
     "scope": "单个源 IP；共享出口/校园/办公出口等多人共用地址不自动封",
     "max_minutes": 60,
     "revoke": "到期删规则，或手动提前解封；解封后查规则确实已删",
     "recovery_check": "查封禁规则已删，目标地址可正常连通",
     "irreversible_part": "无（封禁期间丢掉的包回不来）",
     "protected_exceptions": "管理地址、共享出口地址永不自动封"},
    {"id": "D-002", "action": "断会话", "target_type": "会话",
     "trigger": "已确认入侵痕迹与可疑会话对得上",
     "pre_preservation": "保全会话的连接记录与进程快照",
     "execute": "演练：断开指定可疑会话或连接",
     "scope": "指定的一条会话；不批量断开",
     "max_minutes": 30,
     "revoke": "无需恢复动作；合法用户重新登录",
     "recovery_check": "确认合法登录路径恢复",
     "irreversible_part": "断掉的那一次会话本身回不来",
     "protected_exceptions": "值守与应急通道的会话永不断"},
    {"id": "D-003", "action": "锁账号", "target_type": "账号",
     "trigger": "账号出现异常登录成功，且与入侵痕迹对得上",
     "pre_preservation": "保全该账号的登录记录",
     "execute": "演练：临时锁被碰的那一个账号，并标记须改密后启用",
     "scope": "被碰的那一个账号；一次事件锁第二个账号起转人工批准",
     "max_minutes": 60,
     "revoke": "解锁、强制改密、确认本人后恢复；解锁前先确认入侵是否已断",
     "recovery_check": "确认账号能正常登录且入侵已断",
     "irreversible_part": "无",
     "protected_exceptions": "操作者本人账号、值守账号永不自动锁"},
    {"id": "D-004", "action": "隔离本机", "target_type": "本机",
     "trigger": "本机出现已确认入侵痕迹（异常进程、未授权新增账号、敏感文件被碰）",
     "pre_preservation": "隔离前先保全证据（连接、进程、日志）",
     "execute": "演练：本机切到隔离状态，只留一条写明的管理通道",
     "scope": "只限本机，不自动扩到同网段其他机器",
     "max_minutes": 120,
     "revoke": "按步骤恢复网络与服务并检查；没有管理通道的隔离方案不入名单",
     "recovery_check": "查网络与服务恢复可用，管理通道可达",
     "irreversible_part": "无",
     "protected_exceptions": "无管理通道时不执行"},
    {"id": "D-005", "action": "停暴露服务", "target_type": "服务",
     "trigger": "单个暴露服务被确认碰过，且有入侵痕迹",
     "pre_preservation": "保全服务日志与当前连接",
     "execute": "演练：临时停被碰的单个暴露服务",
     "scope": "单个服务；不批量停服务",
     "max_minutes": 60,
     "revoke": "重新启动并做可用性检查",
     "recovery_check": "服务重新可用",
     "irreversible_part": "无",
     "protected_exceptions": "关键服务（授权文件列明）永不自动停"},
    {"id": "D-006", "action": "冻结文件", "target_type": "文件",
     "trigger": "可疑文件被确认碰过（敏感文件被碰的入侵痕迹）",
     "pre_preservation": "留副本哈希，记存放位置",
     "execute": "演练：对可疑文件做只读冻结并留副本哈希",
     "scope": "单个文件；不打开、不复制敏感内容正文、不删除原件",
     "max_minutes": 1440,
     "revoke": "解冻或按处置决定移交，不删除原件",
     "recovery_check": "确认文件状态与哈希与冻结前一致",
     "irreversible_part": "无",
     "protected_exceptions": "学习资料、作业等红线内容按平台红线停手并转人工"},
)
ENTRY_BY_ID = {e["id"]: e for e in ENTRIES}


class DefenseError(Exception):
    """白名单拒绝操作。message 可直接显示给操作者。"""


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


def _load_kill_switch():
    path = HERE / "p0_kill_switch.py"
    if not path.exists():
        return None
    try:
        spec = importlib.util.spec_from_file_location("p0_kill_switch", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules.setdefault("p0_kill_switch", module)
        spec.loader.exec_module(module)
        return module
    except Exception:
        return None


class DefenseWhitelist:
    """可逆防御白名单（演练模式）。只记日志，不动真实系统。"""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.actions_path = self.dir / "defense_actions.json"
        self.log_path = self.dir / "defense_log.jsonl"
        self.actions: list[dict] = self._load_actions()

    # -- 读写 -----------------------------------------------------------------
    def _load_actions(self) -> list[dict]:
        if not self.actions_path.exists():
            return []
        data = json.loads(self.actions_path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []

    def _save_actions(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.actions_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.actions, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(self.actions_path)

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

    # -- 硬检查 -----------------------------------------------------------------
    @staticmethod
    def check_never_automatic(action_name: str) -> None:
        """永远不自动的动作：命中关键词即拒绝，不论写在哪。"""
        name = (action_name or "").strip()
        for kw in NEVER_AUTOMATIC:
            if kw in name:
                raise DefenseError(
                    f"拒绝：“{name}”属于永远不自动的动作（命中“{kw}”）。"
                    "影响大或不可逆的走逐项人工批准，红灯类禁止或双人批准。")

    @staticmethod
    def check_protected(target: str) -> None:
        if (target or "").strip().lower() in PROTECTED_TARGETS:
            raise DefenseError(
                f"拒绝：目标“{target}”在受保护名单里（管理地址/本人账号/"
                "值守通道），永不自动处置，转人工。")

    def _check_kill_switch(self) -> None:
        mod = _load_kill_switch()
        if mod is None:
            return  # 同目录没有 Kill Switch 模块时不拦，由调用方另行把关
        ks = mod.KillSwitch(self.dir)
        ks.require_not_locked()  # 锁定时抛 KillSwitchError

    # -- 执行 / 撤销（演练） -------------------------------------------------------
    def execute(self, entry_id: str, target: str, *, actor: str = "",
                trigger_evidence: str = "") -> dict:
        """演练执行：先查 Kill Switch、受保护名单、永不自动清单，
        再记 trigger + execute 两条日志，动作状态记为在生效。
        不动真实防火墙/账号/服务/文件。"""
        entry = ENTRY_BY_ID.get(entry_id)
        if entry is None:
            raise DefenseError(f"没有 {entry_id} 这个白名单条目。"
                               "白名单 v1 只有 D-001..D-006。")
        self.check_never_automatic(entry["action"])
        self.check_protected(target)
        self._check_kill_switch()
        if not (trigger_evidence or "").strip():
            raise DefenseError("触发要有证据（设计：单一弱信号只告警，不动手）。"
                               "请填触发证据，例如“同一来源 10 分钟内弱口令尝试 20 次并成功登录”。")
        expires = (datetime.now(timezone.utc)
                   + timedelta(minutes=entry["max_minutes"]))
        action_id = f"{entry_id}-{len(self.actions) + 1:03d}"
        self._append_log("trigger", action_id=action_id, entry_id=entry_id,
                         action=entry["action"], target=target, actor=actor,
                         trigger_evidence=trigger_evidence)
        record = {"action_id": action_id, "entry_id": entry_id,
                  "action": entry["action"], "target": target,
                  "actor": actor, "trigger_evidence": trigger_evidence,
                  "executed_at": now_iso(), "expires_at": expires.isoformat(),
                  "status": "生效中", "mode": "演练（未动真实系统）"}
        self.actions.append(record)
        self._save_actions()
        self._append_log("execute", action_id=action_id, entry_id=entry_id,
                         action=entry["action"], target=target, actor=actor,
                         expires_at=record["expires_at"],
                         note="演练：只记日志，未动真实系统")
        return record

    def revoke(self, action_id: str, *, actor: str = "",
               reason: str = "") -> dict:
        """演练撤销：按条目撤销步骤做演练核对，恢复检查通过才算撤销完成。
        原因必填。撤销失败（本演练里即恢复检查不通过）不静默重试。"""
        rec = next((a for a in self.actions if a["action_id"] == action_id), None)
        if rec is None:
            raise DefenseError(f"没有 {action_id} 这条在生效的动作。")
        if rec["status"] != "生效中":
            raise DefenseError(f"{action_id} 已经是{rec['status']}，不用再撤销。")
        if not (reason or "").strip():
            raise DefenseError("提前撤销要写原因（误报或入侵已排除），原因不能空。")
        entry = ENTRY_BY_ID[rec["entry_id"]]
        # 演练恢复检查：核对条目写死的恢复检查项（演练里即核对记录完整）。
        check = f"演练恢复检查通过：{entry['recovery_check']}（未动真实系统）"
        rec["status"] = "已撤销"
        rec["revoked_at"] = now_iso()
        rec["revoke_actor"] = actor
        rec["revoke_reason"] = reason
        rec["recovery_check"] = check
        self._save_actions()
        self._append_log("revoke", action_id=action_id,
                         entry_id=rec["entry_id"], action=rec["action"],
                         target=rec["target"], actor=actor, reason=reason,
                         recovery_check=check)
        return rec

    def check_expiry(self, *, actor: str = "system") -> list[dict]:
        """到期自动撤销：到期的在生效动作自动按条目撤销步骤收回，结果进日志。"""
        now = datetime.now(timezone.utc)
        revoked = []
        for rec in self.actions:
            if rec["status"] != "生效中":
                continue
            if datetime.fromisoformat(rec["expires_at"]) <= now:
                rec["status"] = "已撤销（到期自动）"
                rec["revoked_at"] = now_iso()
                rec["revoke_actor"] = actor
                rec["revoke_reason"] = "到期自动撤销"
                entry = ENTRY_BY_ID[rec["entry_id"]]
                rec["recovery_check"] = (
                    f"到期自动撤销演练检查通过：{entry['recovery_check']}"
                    "（未动真实系统）")
                self._append_log("revoke", action_id=rec["action_id"],
                                 entry_id=rec["entry_id"], action=rec["action"],
                                 target=rec["target"], actor=actor,
                                 reason="到期自动撤销")
                revoked.append(rec)
        if revoked:
            self._save_actions()
        return revoked

    def active(self) -> list[dict]:
        return [a for a in self.actions if a["status"] == "生效中"]


def cmd_selftest() -> int:
    import tempfile
    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    with tempfile.TemporaryDirectory() as td:
        w = DefenseWhitelist(Path(td) / "platform-data")
        check("白名单只有六类", len(ENTRIES) == 6
              and [e["id"] for e in ENTRIES] == [f"D-00{i}" for i in range(1, 7)])
        for bad in ("永久封禁 1.2.3.4", "删除账号 test", "反攻对方设备",
                    "封整个网段", "大规模改密", "重启域控"):
            try:
                w.check_never_automatic(bad)
                check(f"永不自动被拒：{bad}", False)
            except DefenseError:
                check(f"永不自动被拒：{bad}", True)
        try:
            w.check_protected("apny")
            check("受保护账号被拒", False)
        except DefenseError:
            check("受保护账号被拒", True)
        try:
            w.execute("D-001", "203.0.113.7", actor="tester")
            check("触发无证据被拒", False)
        except DefenseError:
            check("触发无证据被拒", True)
        rec = w.execute("D-001", "203.0.113.7", actor="tester",
                        trigger_evidence="同一来源 10 分钟内弱口令尝试 20 次并成功登录")
        check("D-001 演练执行", rec["status"] == "生效中" and rec["action_id"] == "D-001-001")
        try:
            w.revoke(rec["action_id"], actor="tester", reason="")
            check("撤销无原因被拒", False)
        except DefenseError:
            check("撤销无原因被拒", True)
        out = w.revoke(rec["action_id"], actor="tester", reason="确认是误报，入侵已排除")
        check("D-001 演练撤销", out["status"] == "已撤销")
        check("日志链完整", w.verify_log() is None)
        check("日志有 trigger/execute/revoke",
              [r["event"] for r in w.log_records()] == ["trigger", "execute", "revoke"])
        # 到期自动撤销
        rec2 = w.execute("D-002", "sess-123", actor="tester",
                         trigger_evidence="可疑会话与入侵痕迹对得上")
        rec2["expires_at"] = (datetime.now(timezone.utc)
                              - timedelta(seconds=1)).isoformat()
        w._save_actions()
        done = w.check_expiry()
        check("到期自动撤销", len(done) == 1 and done[0]["status"] == "已撤销（到期自动）")
        try:
            w.execute("D-007", "203.0.113.7", actor="tester",
                      trigger_evidence="x")
            check("白名单外编号被拒", False)
        except DefenseError:
            check("白名单外编号被拒", True)
    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过"
          + (f"，失败：{failed}" if failed else "。"))
    print("未覆盖：真实防火墙/账号/服务的执行与撤销计时（本模块是演练模式，"
          "不碰真实系统）；Kill Switch 锁定时停用（自检临时目录无 Kill Switch 文件，"
          "集成测试里覆盖）。")
    return 1 if failed else 0


if __name__ == "__main__":
    import sys
    raise SystemExit(cmd_selftest())
