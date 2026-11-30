#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
防守自动拦截 / 锁定 / 追踪循环（defense_loop.py）

依据：
  - 《P0 可逆防御白名单设计》：触发分两档——单一弱信号只告警，
    不动手；已确认入侵才触发白名单动作。受保护对象永不自动处置；
    每条动作带到期时间，到期自动撤销；Kill Switch 锁定时白名单
    整体停用，已生效的保持现状，不自动回滚。
  - 《P0 授权硬门禁与 Kill Switch 设计》：绿/黄/红三级；黄灯动作
    逐项由人批准；只有 5 分钟内能撤销的才允许预先批准后自动执行。
  - 《P0 报告模板 v1》：防守事件按模板写进报告事件与发现部分，
    带审计序号（本模块的哈希链日志序号）。

状态机：监控 -> 发现 -> 拦截 / 锁定 / 追踪 -> 报告。

  !!! 演练模式（DRY-RUN） !!!
  本模块只做演练：拦截/锁定动作调白名单模块的演练执行，
  只写触发/执行/撤销记录到哈希链日志，绝不真的改本机防火墙、
  账号、服务或文件。真实处置要接执行器并在自有靶场实测撤销
  计时后才上线，本模块不假装已经动了真实系统。
  本模块也不做 7×24 无人值守、不接外部威胁情报自动封禁、
  不做跨机器自动联动（设计明确本阶段不做）。

触发阈值说明（诚实标注）：设计说“具体阈值数字在条目登记时按
自有靶场实测写死，不在本设计里编一个通用数字充数”。下面
BRUTE_FORCE_MIN_FAILS / WINDOW_MINUTES 等只是 v1 默认值，
供靶场实测的起点，正式上线前必须按自有靶场实测改写并留记录，
不是已验证的通用阈值。

会话批准：共用核心的整场批准只活在它自己进程的内存里，
别的进程读不到，所以本循环要求操作者在本窗口里显式登记
“本次会话已批准”（登记注册码序号 + 操作人），只在本进程
有效，关窗口就失效，下次要重新登记；没登记就拒绝执行。
这与共用核心“批准只在内存、退出即清”的纪律一致。

存放：脚本同目录 platform-data/defense_loop_state.json（告警/提议/事件）
      platform-data/defense_loop_log.jsonl（全部决定，哈希链）

依赖：Python 3 标准库；同目录的 p0_defense_whitelist.py、
p0_kill_switch.py（在场时调用，缺失时对应检查按失败关闭处理，
不悄悄放行——白名单缺失时拒绝执行，Kill Switch 缺失时由调用方
另行把关，本模块在自检里用临时目录复制两份模块来覆盖）。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS_HASH = "0" * 64

# -- 信号分类 ---------------------------------------------------------------
# 弱信号：单一出现只告警，不动手（设计原话）。
WEAK_SIGNALS = {"port_scan", "login_fail", "tool_signature", "unknown_traffic"}
# 弱口令尝试：计入暴力破解阈值，但单次仍是弱信号。
BRUTE_FORCE_SIGNALS = {"brute_force_attempt", "login_fail"}
# 已确认入侵痕迹：与来源对得上即可触发白名单动作。
CONFIRMED_SIGNALS = {"abnormal_process", "unauthorized_account",
                     "sensitive_file_touched", "suspicious_session",
                     "confirmed_intrusion"}
SIGNAL_NAMES = {
    "port_scan": "单次端口扫描",
    "login_fail": "单次登录失败",
    "tool_signature": "单个工具特征命中",
    "unknown_traffic": "来源不明的异常流量",
    "brute_force_attempt": "弱口令尝试",
    "login_success": "登录成功",
    "abnormal_process": "异常进程",
    "unauthorized_account": "未授权新增账号",
    "sensitive_file_touched": "敏感文件被碰",
    "suspicious_session": "可疑会话",
    "confirmed_intrusion": "已确认入侵",
}

# v1 默认阈值（见模块头说明：靶场实测起点，不是已验证的通用数字）。
BRUTE_FORCE_MIN_FAILS = 5        # 同一来源 10 分钟内弱口令尝试次数
BRUTE_FORCE_WINDOW_MINUTES = 10  # 暴力破解统计窗口
CORRELATION_WINDOW_MINUTES = 30  # 多条独立检测指向同一来源的关联窗口
MAX_ACTIVE_ACTIONS = 10          # 同时生效的自动动作上限（设计：到上限只告警转人工）

# 已确认入侵痕迹 -> 白名单条目（D-004 隔离本机影响最大，排在最后，
# 且永远不自动执行，必须人批准）。
CONFIRMED_TO_ENTRY = {
    "abnormal_process": ("D-004", "本机"),
    "unauthorized_account": ("D-004", "本机"),
    "sensitive_file_touched": ("D-006", None),   # 目标 = 被碰的文件
    "suspicious_session": ("D-002", None),       # 目标 = 可疑会话
    "confirmed_intrusion": ("D-001", None),      # 目标 = 来源 IP
}

SERIAL_RE = re.compile(r"^\d{8}-\d{4}$")


class DefenseLoopError(Exception):
    """防守循环拒绝操作。message 可直接显示给操作者。"""


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(text: str) -> datetime:
    return datetime.fromisoformat(text)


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
    """按顺序找模块文件：本文件同目录 -> 传入的目录 -> 工作区同名子目录。"""
    candidates = [HERE / filename, *extra_dirs]
    candidates += [HERE.parent / "p0-reversible-defense-whitelist" / filename,
                   HERE.parent / "p0-kill-switch" / filename]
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


class DefenseLoop:
    """防守循环：监控 -> 发现 -> 拦截/锁定/追踪 -> 报告（演练模式）。"""

    def __init__(self, data_dir: Path | None = None, *,
                 max_active: int = MAX_ACTIVE_ACTIONS,
                 module_dirs: tuple[Path, ...] = ()) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.state_path = self.dir / "defense_loop_state.json"
        self.log_path = self.dir / "defense_loop_log.jsonl"
        self.max_active = max_active
        self._module_dirs = module_dirs
        self._whitelist_mod = None
        self._kill_switch_mod = None
        self.state: dict = self._load_state()
        # 会话批准只活在本进程内存里（与共用核心一致），关掉就失效。
        self._session: dict | None = None

    # -- 模块加载 -------------------------------------------------------------
    def _whitelist(self):
        if self._whitelist_mod is None:
            self._whitelist_mod = _load_module(
                "p0_defense_whitelist", "p0_defense_whitelist.py",
                self._module_dirs)
            if self._whitelist_mod is None:
                raise DefenseLoopError(
                    "同目录没有 p0_defense_whitelist.py，白名单不在场，"
                    "按失败关闭处理：拒绝执行。")
        return self._whitelist_mod

    def _kill_switch(self):
        if self._kill_switch_mod is None:
            self._kill_switch_mod = _load_module(
                "p0_kill_switch", "p0_kill_switch.py", self._module_dirs)
        return self._kill_switch_mod

    # -- 状态读写 ---------------------------------------------------------------
    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return {"alerts": [], "proposals": [], "incidents": [],
                    "next_alert": 1, "next_proposal": 1, "next_incident": 1}
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {
            "alerts": [], "proposals": [], "incidents": [],
            "next_alert": 1, "next_proposal": 1, "next_incident": 1}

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
        """操作者显式登记本次会话已批准。序号须是注册码序号格式；
        只活在本进程内存里，关掉就失效。"""
        serial = (serial or "").strip()
        if not SERIAL_RE.match(serial):
            raise DefenseLoopError(
                f"注册码序号格式不对：{serial!r}，应如 20261129-0001。"
                "防守执行前必须先登记已批准的会话。")
        self._session = {"serial": serial, "actor": actor or "operator",
                         "approved_at": now_iso()}
        self._append_log("session_approved", serial=serial,
                         actor=self._session["actor"])
        return self._session

    def session_status(self) -> dict:
        return dict(self._session) if self._session else {"approved": False}

    def _require_session(self) -> None:
        if not self._session:
            raise DefenseLoopError(
                "本次会话没有登记已批准：防守执行前，先登记注册码序号"
                "（共用核心的整场批准只活在它自己进程内存里，"
                "这里读不到，须由操作者显式登记）。")

    def _require_not_locked(self) -> None:
        mod = self._kill_switch()
        if mod is None:
            return  # 同目录没有 Kill Switch 模块时不拦，由调用方另行把关
        mod.KillSwitch(self.dir).require_not_locked()

    # -- 监控：上报告警 -----------------------------------------------------------
    def ingest_alert(self, source: str, signal: str, *, strength: str = "weak",
                     detector: str = "", account: str = "", session_id: str = "",
                     service: str = "", file_path: str = "",
                     note: str = "") -> dict:
        """上报告警。单一弱信号只进告警记录，绝不直接触发动作；
        返回告警记录（含所属事件编号）。"""
        source = (source or "").strip()
        signal = (signal or "").strip()
        if not source:
            raise DefenseLoopError("告警要写来源（IP 或来源标识），不能空。")
        if signal not in SIGNAL_NAMES:
            raise DefenseLoopError(
                f"未知信号 {signal!r}，可用：{sorted(SIGNAL_NAMES)}。")
        if strength not in ("weak", "strong"):
            raise DefenseLoopError("强度只分 weak / strong。")
        incident = self._open_incident(source)
        alert_id = f"AL-{self.state['next_alert']:03d}"
        self.state["next_alert"] += 1
        alert = {"alert_id": alert_id, "incident_id": incident["incident_id"],
                 "time": now_iso(), "source": source, "signal": signal,
                 "signal_name": SIGNAL_NAMES[signal], "strength": strength,
                 "detector": detector, "account": account,
                 "session_id": session_id, "service": service,
                 "file_path": file_path, "note": note,
                 "status": "告警（未处置）"}
        self.state["alerts"].append(alert)
        self._save_state()
        self._append_log("alert", alert_id=alert_id,
                         incident_id=incident["incident_id"], source=source,
                         signal=signal, strength=strength,
                         detector=detector, account=account,
                         session_id=session_id, note=note)
        return alert

    def _open_incident(self, source: str) -> dict:
        """同一来源 60 分钟内的告警归到同一个事件；否则新开事件。"""
        now = _now_utc()
        for inc in reversed(self.state["incidents"]):
            if inc["source"] == source and inc["status"] == "进行中":
                if now - _parse_time(inc["last_seen"]) <= timedelta(minutes=60):
                    inc["last_seen"] = now_iso()
                    return inc
        incident_id = f"INC-{self.state['next_incident']:03d}"
        self.state["next_incident"] += 1
        inc = {"incident_id": incident_id, "source": source,
               "opened_at": now_iso(), "last_seen": now_iso(),
               "status": "进行中"}
        self.state["incidents"].append(inc)
        return inc

    def alerts(self) -> list[dict]:
        return list(self.state["alerts"])

    def incidents(self) -> list[dict]:
        return list(self.state["incidents"])

    def proposals(self) -> list[dict]:
        return list(self.state["proposals"])

    # -- 发现：评估证据，提出动作 ---------------------------------------------------
    def evaluate(self, incident_id: str = "") -> list[dict]:
        """按白名单触发条件评估，提出动作。单一弱信号不提案；
        返回本次新提出的提议列表（已提过的不重复提）。"""
        made: list[dict] = []
        incidents = ([i for i in self.state["incidents"]
                      if i["incident_id"] == incident_id]
                     if incident_id else list(self.state["incidents"]))
        for inc in incidents:
            if inc["status"] != "进行中":
                continue
            alerts = [a for a in self.state["alerts"]
                      if a["incident_id"] == inc["incident_id"]]
            made += self._evaluate_brute_force(inc, alerts)
            made += self._evaluate_confirmed(inc, alerts)
            made += self._evaluate_correlation(inc, alerts)
        if made:
            self._save_state()
        return made

    def _already_proposed(self, incident_id: str, entry_id: str,
                          target: str) -> bool:
        return any(p["incident_id"] == incident_id
                   and p["entry_id"] == entry_id and p["target"] == target
                   and p["status"] in ("已提议", "已批准", "已执行")
                   for p in self.state["proposals"])

    def _propose(self, incident: dict, entry_id: str, target: str,
                 evidence: str, *, auto_eligible: bool,
                 alert_ids: list[str]) -> dict | None:
        if self._already_proposed(incident["incident_id"], entry_id, target):
            return None
        proposal_id = f"PR-{self.state['next_proposal']:03d}"
        self.state["next_proposal"] += 1
        entry = next(e for e in self._whitelist().ENTRIES if e["id"] == entry_id)
        prop = {"proposal_id": proposal_id,
                "incident_id": incident["incident_id"],
                "entry_id": entry_id, "action": entry["action"],
                "target": target, "evidence": evidence,
                "alert_ids": alert_ids, "auto_eligible": auto_eligible,
                "status": "已提议", "proposed_at": now_iso(),
                "approver": "", "approved_at": "",
                "whitelist_action_id": "", "refuse_reason": ""}
        self.state["proposals"].append(prop)
        self._append_log("propose", proposal_id=proposal_id,
                         incident_id=incident["incident_id"],
                         entry_id=entry_id, action=entry["action"],
                         target=target, evidence=evidence,
                         auto_eligible=auto_eligible)
        return prop

    def _evaluate_brute_force(self, inc: dict, alerts: list[dict]) -> list[dict]:
        """同一来源短时间内反复弱口令尝试并出现成功登录 -> D-001 + D-003，
        有可疑会话再加 D-002。单次尝试、只有失败没有成功，都不提案。"""
        now = _now_utc()
        window = now - timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
        fails = [a for a in alerts
                 if a["signal"] in BRUTE_FORCE_SIGNALS
                 and _parse_time(a["time"]) >= window]
        success = [a for a in alerts
                   if a["signal"] == "login_success"
                   and _parse_time(a["time"]) >= window]
        if len(fails) < BRUTE_FORCE_MIN_FAILS or not success:
            return []
        made = []
        evidence = (f"同一来源 {inc['source']} 在 {BRUTE_FORCE_WINDOW_MINUTES} 分钟内"
                    f"弱口令尝试 {len(fails)} 次并成功登录"
                    f"（账号 {success[-1].get('account') or '未记'}）")
        alert_ids = [a["alert_id"] for a in fails + success]
        p = self._propose(inc, "D-001", inc["source"], evidence,
                          auto_eligible=True, alert_ids=alert_ids)
        if p:
            made.append(p)
        account = success[-1].get("account") or ""
        if account:
            p = self._propose(inc, "D-003", account, evidence,
                              auto_eligible=True, alert_ids=alert_ids)
            if p:
                made.append(p)
        session_id = success[-1].get("session_id") or ""
        if session_id:
            p = self._propose(inc, "D-002", session_id, evidence,
                              auto_eligible=True, alert_ids=alert_ids)
            if p:
                made.append(p)
        return made

    def _evaluate_confirmed(self, inc: dict, alerts: list[dict]) -> list[dict]:
        """已确认入侵痕迹与来源对得上 -> 按痕迹类型提案。
        D-004（隔离本机）永远不自动执行，必须人批准。"""
        made = []
        for a in alerts:
            if a["signal"] not in CONFIRMED_SIGNALS or a["strength"] != "strong":
                continue
            entry_id, default_target = CONFIRMED_TO_ENTRY[a["signal"]]
            target = default_target
            if a["signal"] == "sensitive_file_touched":
                target = a.get("file_path") or "可疑文件"
            elif a["signal"] == "suspicious_session":
                target = a.get("session_id") or "可疑会话"
            elif a["signal"] == "confirmed_intrusion":
                target = inc["source"]
            evidence = (f"已确认入侵痕迹：{a['signal_name']}"
                        f"（来源 {inc['source']}，告警 {a['alert_id']}）")
            p = self._propose(inc, entry_id, target, evidence,
                              auto_eligible=(entry_id != "D-004"),
                              alert_ids=[a["alert_id"]])
            if p:
                made.append(p)
        return made

    def _evaluate_correlation(self, inc: dict, alerts: list[dict]) -> list[dict]:
        """多条独立检测同时指向同一来源和同一事件 -> D-001。
        同一检测器、同一种信号重复报，不算独立。"""
        now = _now_utc()
        window = now - timedelta(minutes=CORRELATION_WINDOW_MINUTES)
        recent = [a for a in alerts
                  if _parse_time(a["time"]) >= window]
        pairs = {(a["detector"] or "未记检测器", a["signal"]) for a in recent}
        if len(pairs) < 2:
            return []
        # 已确认类信号走 _evaluate_confirmed，这里只处理弱信号的关联。
        weak_pairs = {(d, s) for d, s in pairs if s in WEAK_SIGNALS}
        if len(weak_pairs) < 2:
            return []
        evidence = (f"多条独立检测同时指向同一来源 {inc['source']}："
                    + "、".join(f"{d}/{SIGNAL_NAMES[s]}" for d, s in sorted(weak_pairs)))
        alert_ids = [a["alert_id"] for a in recent]
        p = self._propose(inc, "D-001", inc["source"], evidence,
                          auto_eligible=True, alert_ids=alert_ids)
        return [p] if p else []

    # -- 批准 / 拒绝 ---------------------------------------------------------------
    def approve(self, proposal_id: str, actor: str = "") -> dict:
        prop = self._find_proposal(proposal_id)
        if prop["status"] != "已提议":
            raise DefenseLoopError(
                f"{proposal_id} 现在是{prop['status']}，不能批准。")
        prop["status"] = "已批准"
        prop["approver"] = actor or "operator"
        prop["approved_at"] = now_iso()
        self._save_state()
        self._append_log("approve", proposal_id=proposal_id,
                         incident_id=prop["incident_id"],
                         entry_id=prop["entry_id"], action=prop["action"],
                         target=prop["target"], actor=prop["approver"])
        return prop

    def refuse(self, proposal_id: str, actor: str = "", reason: str = "") -> dict:
        prop = self._find_proposal(proposal_id)
        if prop["status"] != "已提议":
            raise DefenseLoopError(
                f"{proposal_id} 现在是{prop['status']}，不能拒绝。")
        if not (reason or "").strip():
            raise DefenseLoopError("拒绝提议要写原因（误报或证据不足），原因不能空。")
        prop["status"] = "已拒绝"
        prop["refuse_reason"] = reason
        self._save_state()
        self._append_log("refuse", proposal_id=proposal_id,
                         incident_id=prop["incident_id"],
                         entry_id=prop["entry_id"], action=prop["action"],
                         target=prop["target"], actor=actor or "operator",
                         reason=reason)
        return prop

    def _find_proposal(self, proposal_id: str) -> dict:
        for p in self.state["proposals"]:
            if p["proposal_id"] == proposal_id:
                return p
        raise DefenseLoopError(f"没有 {proposal_id} 这个提议。")

    # -- 执行 / 撤销（演练） -----------------------------------------------------------
    def execute(self, proposal_id: str, actor: str = "", *,
                auto: bool = False) -> dict:
        """演练执行。硬门顺序：Kill Switch -> 会话批准 -> 批准/automatic
        资格 -> 永不自动 -> 受保护名单 -> 防重复 -> 总量上限，
        再调白名单演练执行。任一不过只记一条 refuse，不执行。"""
        prop = self._find_proposal(proposal_id)
        if prop["status"] not in ("已提议", "已批准"):
            raise DefenseLoopError(
                f"{proposal_id} 现在是{prop['status']}，不能执行。")
        try:
            self._require_not_locked()
            self._require_session()
            if prop["entry_id"] == "D-004":
                if prop["status"] != "已批准":
                    raise DefenseLoopError(
                        "D-004 隔离本机影响最大，必须先由人逐项批准，"
                        "不许自动执行。")
            elif not auto and prop["status"] != "已批准":
                raise DefenseLoopError(
                    "这个提议还没批准：先点批准，或确认走白名单预先批准"
                    "的自动执行（auto=True，仅限触发条件已全对上的提议）。")
            if auto and not prop["auto_eligible"]:
                raise DefenseLoopError(
                    "这个提议不在白名单预先批准的自动范围里，"
                    "必须先由人批准再执行。")
            mod = self._whitelist()
            mod.DefenseWhitelist.check_never_automatic(prop["action"])
            mod.DefenseWhitelist.check_protected(prop["target"])
            wl = mod.DefenseWhitelist(self.dir)
            if any(a["entry_id"] == prop["entry_id"]
                   and a["target"] == prop["target"]
                   and a["status"] == "生效中" for a in wl.active()):
                raise DefenseLoopError(
                    f"{prop['entry_id']} 对 {prop['target']} 已在生效，"
                    "防重复：同一对象同一动作在时限内不重复执行。")
            if len(wl.active()) >= self.max_active:
                raise DefenseLoopError(
                    f"同时生效的自动动作已到上限（{self.max_active} 条），"
                    "新触发只告警转人工，不继续自动处置。")
            rec = wl.execute(prop["entry_id"], prop["target"],
                             actor=actor or "operator",
                             trigger_evidence=prop["evidence"])
        except Exception as exc:  # noqa: BLE001
            self._append_log("refuse", proposal_id=proposal_id,
                             incident_id=prop["incident_id"],
                             entry_id=prop["entry_id"], action=prop["action"],
                             target=prop["target"], actor=actor or "operator",
                             reason=str(exc))
            raise DefenseLoopError(str(exc)) from exc
        prop["status"] = "已执行"
        prop["whitelist_action_id"] = rec["action_id"]
        self._save_state()
        self._append_log("execute", proposal_id=proposal_id,
                         incident_id=prop["incident_id"],
                         entry_id=prop["entry_id"], action=prop["action"],
                         target=prop["target"], actor=actor or "operator",
                         whitelist_action_id=rec["action_id"],
                         expires_at=rec["expires_at"],
                         note="演练：只记日志，未动真实系统")
        return rec

    def revoke_action(self, action_id: str, actor: str = "",
                      reason: str = "") -> dict:
        """按白名单撤销步骤演练收回，并把对应提议标为已撤销。"""
        self._require_not_locked()
        wl = self._whitelist().DefenseWhitelist(self.dir)
        rec = wl.revoke(action_id, actor=actor or "operator", reason=reason)
        for p in self.state["proposals"]:
            if p.get("whitelist_action_id") == action_id:
                p["status"] = "已撤销"
        self._save_state()
        self._append_log("revoke", action_id=action_id,
                         entry_id=rec["entry_id"], action=rec["action"],
                         target=rec["target"], actor=actor or "operator",
                         reason=reason)
        return rec

    def check_expiry(self, actor: str = "system") -> list[dict]:
        """到期自动撤销：到期的在生效动作自动收回，结果进日志。"""
        wl = self._whitelist().DefenseWhitelist(self.dir)
        done = wl.check_expiry(actor=actor)
        for rec in done:
            for p in self.state["proposals"]:
                if p.get("whitelist_action_id") == rec["action_id"]:
                    p["status"] = "已撤销（到期自动）"
            self._append_log("expire", action_id=rec["action_id"],
                             entry_id=rec["entry_id"], action=rec["action"],
                             target=rec["target"], actor=actor,
                             reason="到期自动撤销")
        if done:
            self._save_state()
        return done

    def active_actions(self) -> list[dict]:
        return self._whitelist().DefenseWhitelist(self.dir).active()

    # -- 追踪：时间线 / 报告段落 ---------------------------------------------------------
    def timeline(self, incident_id: str) -> list[dict]:
        """一个事件从第一次告警到撤销恢复的完整时间线（按日志顺序）。"""
        return [r for r in self.log_records()
                if r.get("incident_id") == incident_id]

    def timeline_text(self, incident_id: str) -> str:
        rows = self.timeline(incident_id)
        if not rows:
            return f"事件 {incident_id} 在防守日志里没有记录。"
        lines = [f"事件 {incident_id} 时间线（防守日志序号 #seq）："]
        for r in rows:
            detail = r.get("signal") or r.get("action") or r.get("event")
            extra = ""
            if r.get("target"):
                extra += f" 目标 {r['target']}"
            if r.get("reason"):
                extra += f" 原因：{r['reason']}"
            lines.append(f"  #{r['seq']} {r['time']} {r['event']} {detail}{extra}")
        return "\n".join(lines)

    def report_section(self, incident_id: str) -> str:
        """供报告模板引用的事件段落：触发证据、动作、时间线、撤销与
        恢复结果，带防守日志序号；误封误锁也要如实记，不只记成功拦截。"""
        inc = next((i for i in self.state["incidents"]
                    if i["incident_id"] == incident_id), None)
        if inc is None:
            raise DefenseLoopError(f"没有 {incident_id} 这个事件。")
        lines = [f"## 防守事件 {incident_id}",
                 f"来源：{inc['source']}；打开时间：{inc['opened_at']}；"
                 f"状态：{inc['status']}",
                 "",
                 "### 告警",
                 "（单一弱信号只告警，不动手；已确认入侵才触发白名单动作。）"]
        for a in self.state["alerts"]:
            if a["incident_id"] == incident_id:
                lines.append(f"- {a['time']} {a['alert_id']} {a['signal_name']} "
                             f"（强度 {a['strength']}，检测器 "
                             f"{a['detector'] or '未记'}）状态：{a['status']}")
        lines += ["", "### 处置提议与执行（演练模式，未动真实系统）"]
        for p in self.state["proposals"]:
            if p["incident_id"] == incident_id:
                lines.append(f"- {p['proposal_id']} {p['entry_id']} {p['action']} "
                             f"-> {p['target']}；状态：{p['status']}；"
                             f"证据：{p['evidence']}"
                             + (f"；白名单动作 {p['whitelist_action_id']}"
                                if p.get("whitelist_action_id") else "")
                             + (f"；批准人 {p['approver']}"
                                if p.get("approver") else "")
                             + (f"；拒绝原因：{p['refuse_reason']}"
                                if p.get("refuse_reason") else ""))
        lines += ["", "### 时间线（防守日志序号）",
                  self.timeline_text(incident_id)]
        return "\n".join(lines)


def cmd_selftest() -> int:
    import shutil
    import tempfile
    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # 把白名单与 Kill Switch 模块复制到同一临时目录，模拟真实平铺部署。
        for src in ("p0_defense_whitelist.py", "p0_kill_switch.py"):
            for base in (HERE.parent / "p0-reversible-defense-whitelist",
                         HERE.parent / "p0-kill-switch", HERE):
                if (base / src).exists():
                    shutil.copy(base / src, td / src)
                    break
        data = td / "platform-data"
        loop = DefenseLoop(data, module_dirs=(td,))
        # 1. 单次端口扫描：只告警，不提案、不动作。
        loop.ingest_alert("203.0.113.7", "port_scan", detector="det-a")
        check("单次端口扫描只告警", len(loop.alerts()) == 1
              and loop.evaluate() == []
              and loop.proposals() == [])
        # 2. 未登记会话：执行被拒。
        for _ in range(5):
            loop.ingest_alert("203.0.113.7", "brute_force_attempt",
                              detector="det-a")
        loop.ingest_alert("203.0.113.7", "login_success", detector="det-a",
                          account="user1", session_id="sess-9")
        props = loop.evaluate()
        check("暴力破解+成功登录提案 D-001/D-003/D-002",
              {p["entry_id"] for p in props} == {"D-001", "D-002", "D-003"})
        try:
            loop.execute(props[0]["proposal_id"], actor="tester")
            check("未登记会话执行被拒", False)
        except DefenseLoopError:
            check("未登记会话执行被拒", True)
        # 3. 登记会话 + 批准 + 演练执行，时间线完整。
        loop.set_session_approved("20261129-0001", "tester")
        d1 = next(p for p in props if p["entry_id"] == "D-001")
        loop.approve(d1["proposal_id"], "tester")
        rec = loop.execute(d1["proposal_id"], actor="tester")
        check("批准后 D-001 演练执行",
              rec["status"] == "生效中" and rec["action_id"] == "D-001-001")
        check("时间线含告警/提议/批准/执行",
              {r["event"] for r in loop.timeline("INC-001")}
              >= {"alert", "propose", "approve", "execute"})
        check("日志链完整", loop.verify_log() is None)
        # 4. 自动执行路径（触发全对上、无需逐项批准）与 D-004 限制。
        d3 = next(p for p in props if p["entry_id"] == "D-003")
        rec3 = loop.execute(d3["proposal_id"], actor="tester", auto=True)
        check("白名单预先批准自动执行 D-003", rec3["status"] == "生效中")
        loop.ingest_alert("203.0.113.8", "abnormal_process", strength="strong",
                          detector="det-b")
        props2 = loop.evaluate("INC-002")
        check("异常进程提案 D-004（不自动）",
              len(props2) == 1 and props2[0]["entry_id"] == "D-004"
              and props2[0]["auto_eligible"] is False)
        try:
            loop.execute(props2[0]["proposal_id"], actor="tester", auto=True)
            check("D-004 自动执行被拒", False)
        except DefenseLoopError:
            check("D-004 自动执行被拒", True)
        loop.approve(props2[0]["proposal_id"], "tester")
        rec4 = loop.execute(props2[0]["proposal_id"], actor="tester")
        check("人批准后 D-004 演练执行", rec4["status"] == "生效中")
        # 5. 受保护对象：提案目标是本人账号时执行被拒。
        loop.ingest_alert("203.0.113.9", "brute_force_attempt",
                          detector="det-a")
        for _ in range(4):
            loop.ingest_alert("203.0.113.9", "brute_force_attempt",
                              detector="det-a")
        loop.ingest_alert("203.0.113.9", "login_success", detector="det-a",
                          account="apny")
        props3 = loop.evaluate("INC-003")
        d3b = next(p for p in props3 if p["entry_id"] == "D-003")
        loop.approve(d3b["proposal_id"], "tester")
        try:
            loop.execute(d3b["proposal_id"], actor="tester")
            check("受保护账号执行被拒", False)
        except DefenseLoopError:
            check("受保护账号执行被拒", True)
        # 6. Kill Switch 锁定时全部动作被拒，已生效的保持现状。
        ks_mod = _load_module("p0_kill_switch", "p0_kill_switch.py", (td,))
        ks = ks_mod.KillSwitch(data)
        ks.trigger("演练急停", "tester")
        d2 = next(p for p in props if p["entry_id"] == "D-002")
        try:
            loop.execute(d2["proposal_id"], actor="tester", auto=True)
            check("Kill Switch 锁定时执行被拒", False)
        except DefenseLoopError:
            check("Kill Switch 锁定时执行被拒", True)
        check("锁定时已生效动作保持现状",
              len(loop.active_actions()) == 3)
        ks.release("演练结束，原因已查清", "tester")
        # 7. 永不自动动作被拒（直接调白名单检查 + 循环内检查）。
        wl_mod = _load_module("p0_defense_whitelist",
                              "p0_defense_whitelist.py", (td,))
        try:
            wl_mod.DefenseWhitelist(data).check_never_automatic("永久封禁 1.2.3.4")
            check("永不自动动作被拒", False)
        except Exception:
            check("永不自动动作被拒", True)
        # 8. 到期自动撤销 + 报告段落。
        recs = loop.active_actions()
        target = next(r for r in recs if r["action_id"] == "D-001-001")
        target["expires_at"] = (_now_utc() - timedelta(seconds=1)).isoformat()
        wl = wl_mod.DefenseWhitelist(data)
        wl.actions = [dict(a) for a in wl.actions]
        for a in wl.actions:
            if a["action_id"] == "D-001-001":
                a["expires_at"] = target["expires_at"]
        wl._save_actions()
        done = loop.check_expiry()
        check("到期自动撤销",
              len(done) == 1 and done[0]["action_id"] == "D-001-001")
        section = loop.report_section("INC-001")
        check("报告段落含证据/动作/时间线",
              "D-001" in section and "时间线" in section
              and "防守日志序号" in section)
        # 到期撤销后，威胁证据仍在，再评估应提一条新的 D-001（旧动作已收回，
        # 不是重复提议）；未到期的已提议/已执行不重复提。
        again = loop.evaluate("INC-001")
        check("到期后威胁仍在可再提一条新 D-001，别的提议不重复",
              len(again) == 1 and again[0]["entry_id"] == "D-001"
              and again[0]["proposal_id"] != d1["proposal_id"])
    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过"
          + (f"，失败：{failed}" if failed else "。"))
    print("未覆盖：真实防火墙/账号/服务的执行与撤销计时（本模块是演练模式，"
          "不碰真实系统）；7×24 无人值守；外部威胁情报自动封禁；"
          "跨机器自动联动；共用核心整场批准的跨进程读取（批准只活在"
          "审检进程内存里，本循环须由操作者显式登记）。")
    return 1 if failed else 0


if __name__ == "__main__":
    import sys
    raise SystemExit(cmd_selftest())
