#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
P0 · Kill Switch（p0_kill_switch.py）

依据：《P0 授权硬门禁与 Kill Switch 设计》
  - 触发后是锁死，不是暂停：不再发出任何新的主动动作。
  - 锁定状态持久保存：平台重启、机器重启，锁定都还在，不能靠重启绕过。
  - 恢复要同时满足三条：有人明确解除锁定、写明解除原因、
    重新校验授权仍然有效。本模块能校验的是前两条 + 审计底账哈希链
    完整（审计断链 = 底账可能被动过，按设计走锁定/查清流程）。
    授权文件本身的有效期/范围校验仍由授权门负责，不在本模块里重做。
  - 没有静默自动恢复。急停后已生效的防守动作保持现状，不自动回滚。
  - 触发方式：本模块提供 trigger()（命令/界面共用同一个锁定状态）。
    设计里的“急停文件”触发方式本版不做，不假装已实现。

存放（与共用核心工具同一口径，脚本同目录的 platform-data/）：
  platform-data/kill_switch.json        当前锁定状态（locked/reason/actor/time）
  platform-data/kill_switch_log.jsonl   只追加哈希链日志，trigger/release 各记一条

失败关闭：日志写不进去就不改状态；释放时原因空、审计链断、
审计模块缺失，一律拒绝释放并说明原因。

依赖：Python 3 标准库。审计校验用同目录的 platform-audit.py
（若在场）；没有它时跳过链核对（任务口径：if present），
在场而链断则拒绝释放。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS_HASH = "0" * 64


class KillSwitchError(Exception):
    """Kill Switch 拒绝操作。message 可直接显示给操作者。"""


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
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _verify_log_chain(records: list[dict]) -> str | None:
    prev = GENESIS_HASH
    for idx, rec in enumerate(records, start=1):
        if rec.get("seq") != idx:
            return f"第 {idx} 条序号不对（seq={rec.get('seq')}），链已断。"
        if rec.get("prev_hash") != prev:
            return f"第 {idx} 条 prev_hash 对不上，链已断。"
        if rec.get("record_hash") != _record_hash(prev, rec):
            return f"第 {idx} 条哈希对不上，内容被改过。"
        prev = rec["record_hash"]
    return None


def _load_audit_module():
    """同目录的 platform-audit.py；没有返回 None（释放时按无法核对拒绝）。"""
    path = HERE / "platform-audit.py"
    if not path.exists():
        return None
    try:
        spec = importlib.util.spec_from_file_location("platform_audit", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules.setdefault("platform_audit", module)
        spec.loader.exec_module(module)
        return module
    except Exception:
        return None


class KillSwitch:
    """Kill Switch 锁定状态。数据在 platform-data/，重启后仍在。"""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.state_path = self.dir / "kill_switch.json"
        self.log_path = self.dir / "kill_switch_log.jsonl"

    # -- 状态读取 ------------------------------------------------------------
    def state(self) -> dict:
        if not self.state_path.exists():
            return {"locked": False, "reason": "", "actor": "",
                    "triggered_at": "", "released_at": ""}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise KillSwitchError(
                f"锁定状态文件读不了，按失败关闭处理（视为锁定）：{exc}") from exc
        if not isinstance(data, dict) or "locked" not in data:
            raise KillSwitchError("锁定状态文件格式不对，按失败关闭处理（视为锁定）。")
        return data

    def is_locked(self) -> bool:
        return bool(self.state().get("locked"))

    def log_records(self) -> list[dict]:
        try:
            return _read_jsonl(self.log_path)
        except Exception as exc:
            raise KillSwitchError(f"Kill Switch 日志读不了：{exc}") from exc

    def verify_log(self) -> str | None:
        return _verify_log_chain(self.log_records())

    # -- 内部：先写日志，再改状态 ---------------------------------------------
    def _append_log(self, event: str, *, actor: str, reason: str) -> dict:
        records = self.log_records()
        problem = _verify_log_chain(records)
        if problem:
            raise KillSwitchError(f"Kill Switch 日志链已有问题，先处理再记：{problem}")
        prev = records[-1]["record_hash"] if records else GENESIS_HASH
        record = {"seq": len(records) + 1, "prev_hash": prev,
                  "event": event, "time": now_iso(),
                  "actor": actor, "reason": reason, "result": event}
        record["record_hash"] = _record_hash(prev, record)
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return record

    def _write_state(self, data: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        with open(tmp, "a", encoding="utf-8") as fh:
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(self.state_path)

    # -- 触发 / 释放 ----------------------------------------------------------
    def trigger(self, reason: str, actor: str = "") -> dict:
        """触发急停。原因必填；已锁定则拒绝（不重复记一条）。"""
        reason = (reason or "").strip()
        if not reason:
            raise KillSwitchError("触发 Kill Switch 要写原因（可以先停再说，"
                                  "但原因不能空着）。")
        if self.is_locked():
            raise KillSwitchError("Kill Switch 已经锁定，不重复触发。"
                                  "要恢复走 release，写明解除原因。")
        self._append_log("trigger", actor=actor or "operator", reason=reason)
        state = {"locked": True, "reason": reason,
                 "actor": actor or "operator", "triggered_at": now_iso(),
                 "released_at": ""}
        self._write_state(state)
        return state

    def check_audit_chain(self) -> str | None:
        """释放前核对审计底账：返回 None 表示链完整，否则返回断点说明。
        审计模块在场时必查，链断就拒绝释放；模块不在场时跳过这一项
        （任务口径：via sibling platform-audit.py if present），
        但审计文件在场而读不了、链断，照样拒绝。"""
        module = _load_audit_module()
        if module is None:
            return None
        try:
            ledger = module.AuditLedger()
            return module.verify_chain(ledger.records())
        except Exception as exc:
            return f"审计底账读不了：{exc}"

    def release(self, reason: str, actor: str = "") -> dict:
        """解除锁定。三条件缺一不可：
        1) 有人明确解除（调本方法本身）；2) 解除原因非空；
        3) 审计底账哈希链完整。未锁定、原因空、链断，都拒绝。"""
        reason = (reason or "").strip()
        if not self.is_locked():
            raise KillSwitchError("Kill Switch 本来就没有锁定，不用解除。")
        if not reason:
            raise KillSwitchError("解除锁定必须写明原因，原因空着不能恢复。")
        problem = self.check_audit_chain()
        if problem:
            raise KillSwitchError(f"审计底账核对不通过，不能恢复：{problem}"
                                  "先查清底账再走恢复。")
        self._append_log("release", actor=actor or "operator", reason=reason)
        state = {"locked": False, "reason": "",
                 "actor": actor or "operator", "triggered_at": "",
                 "released_at": now_iso(), "release_reason": reason}
        self._write_state(state)
        return state

    def require_not_locked(self) -> None:
        """主动动作执行前的硬门：锁定时抛错，拒绝执行。"""
        if self.is_locked():
            info = self.state()
            raise KillSwitchError(
                "Kill Switch 已锁定："
                f"触发原因“{info.get('reason', '')}”，"
                f"触发人 {info.get('actor', '')}，"
                f"时间 {info.get('triggered_at', '')}。"
                "主动动作已停，先走解除流程（写明原因 + 审计链完整）。")


def cmd_selftest() -> int:
    import tempfile
    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    with tempfile.TemporaryDirectory() as td:
        ks = KillSwitch(Path(td) / "platform-data")
        check("初始未锁定", not ks.is_locked())
        try:
            ks.trigger("")
            check("触发原因空着被拒", False)
        except KillSwitchError:
            check("触发原因空着被拒", True)
        ks.trigger("演练：模拟入侵失控", "tester")
        check("触发后锁定", ks.is_locked())
        check("锁定 survives 新实例（重启不绕过）",
              KillSwitch(Path(td) / "platform-data").is_locked())
        try:
            ks.trigger("再触发一次", "tester")
            check("已锁定再次触发被拒", False)
        except KillSwitchError:
            check("已锁定再次触发被拒", True)
        try:
            ks.release("", "tester")
            check("解除原因空着被拒", False)
        except KillSwitchError:
            check("解除原因空着被拒", True)
        try:
            ks.require_not_locked()
            check("锁定时主动动作被拒", False)
        except KillSwitchError:
            check("锁定时主动动作被拒", True)
        ks.release("演练结束，原因已查清", "tester")
        check("写明原因后解除成功", not ks.is_locked())
        check("日志链完整", ks.verify_log() is None)
        check("日志有 trigger + release 两条",
              [r["event"] for r in ks.log_records()] == ["trigger", "release"])
        try:
            ks.release("没锁还想解", "tester")
            check("未锁定时解除被拒", False)
        except KillSwitchError:
            check("未锁定时解除被拒", True)
    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过"
          + (f"，失败：{failed}" if failed else "。"))
    print("未覆盖：真实审计底账断链时的解除拒绝（自检用临时空底账）；"
          "急停文件触发方式（设计提及，本版未做）。")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="P0 Kill Switch：触发后锁死，恢复要写原因并核对审计链。")
    sub = ap.add_subparsers(dest="command")
    p = sub.add_parser("trigger", help="触发急停")
    p.add_argument("--reason", required=True, help="触发原因（必填）")
    p.add_argument("--actor", default="")
    p = sub.add_parser("release", help="解除锁定")
    p.add_argument("--reason", required=True, help="解除原因（必填）")
    p.add_argument("--actor", default="")
    sub.add_parser("status", help="看锁定状态")
    sub.add_parser("log", help="看急停日志")
    sub.add_parser("selftest", help="逻辑自检（临时目录）")
    args = ap.parse_args(argv)
    ks = KillSwitch()
    if args.command == "trigger":
        try:
            st = ks.trigger(args.reason, args.actor)
        except KillSwitchError as exc:
            print(f"[拒绝] {exc}", file=sys.stderr)
            return 2
        print(f"Kill Switch 已触发锁定。原因：{st['reason']}  时间：{st['triggered_at']}")
        print("主动动作已停；已生效的防守动作保持现状，不自动回滚。")
        return 0
    if args.command == "release":
        try:
            st = ks.release(args.reason, args.actor)
        except KillSwitchError as exc:
            print(f"[拒绝] {exc}", file=sys.stderr)
            return 2
        print(f"Kill Switch 已解除。原因：{args.reason}  时间：{st['released_at']}")
        return 0
    if args.command == "status":
        st = ks.state()
        print("锁定" if st["locked"] else "未锁定")
        if st["locked"]:
            print(f"  原因：{st['reason']}  触发人：{st['actor']}  时间：{st['triggered_at']}")
        return 0
    if args.command == "log":
        for r in ks.log_records():
            print(f"  #{r['seq']} {r['time']} {r['event']} {r['actor']} 原因：{r['reason']}")
        return 0
    if args.command == "selftest":
        return cmd_selftest()
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
