#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
共用核心第 5 步：审计底账接入（platform-audit.py）

归属：职业平台共用核心。WiFi 只是第一个接入方，本文件不写任何 WiFi 逻辑。
本文件只做第 5 步：把七类事件接进已有审计底账。不另起日志格式。

七类事件（写死，不许临时发明新名字）：
  issue         签发    第 2 步 admin-issuer.py 签发注册码
  revoke        撤销    第 2 步按序号撤销 / 第 3 步导入撤销
  verify        验码    第 3 步 platform-verify.py 验码（通过或拒绝都记）
  approve       批准    第 4 步口令通过、整场批准打开
  consume       消费    第 4 步口令通过那一刻消费注册码
  lock          锁定    第 4 步目标锁定快照生成
  action_check  动作校验 第 4 步每次动作前 check_action 的结果

共用规矩（与第 2 步 issuance_log.jsonl / 第 3 步 consumed.jsonl 完全一致，
本文件逐字沿用，不改算法、不改字段名）：
  - 只追加 JSONL，一行一条，json.dumps(..., ensure_ascii=False,
    sort_keys=True)，写后 flush + fsync。
  - 哈希链：seq 从 1 连续递增；prev_hash 指上一条 record_hash，
    第一条的 prev_hash = GENESIS_HASH（64 个 0）。
  - record_hash = SHA-256((prev_hash + "|") + canonical_json(去掉
    record_hash 后的整条记录))，canonical_json = sort_keys +
    separators=(",", ":") + ensure_ascii=False。
  - 读的时候坏行直接报错、不跳过；追加前先验链，链断了拒绝追加
    （失败关闭），先处理底账再记新事件。
  - 通用字段每条都有：event / time / serial / result。
    time = 本地带时区 ISO 秒（与前几步 now_iso 同格式）。
  - 只记摘要，不记秘密：machine_hash 只存前 16 位
    machine_hash_prefix；注册码全文、口令原文、admin_verifier、
    私钥一律不进底账——字段里带这些名字直接拒绝写入。

底账文件（一个文件就是一条链，管理员侧和运行侧各存自己那份，
格式相同、可用同一个 verify-chain / trace 验）：
  默认：脚本同目录 platform-data/audit_log.jsonl
  改目录：VIZCORE_AUDIT_DIR=/path/to/dir
  改全路径：VIZCORE_AUDIT_PATH=/path/to/audit_log.jsonl

已有记录怎么办：前几步已经写在 issuance_log.jsonl（签发/撤销）和
consumed.jsonl（消费）里的记录，用 import-existing 导入本底账：
导入前先验来源文件自己的哈希链，断链拒绝导入；导入时按原样带上
source_file / source_seq / source_record_hash 出处，重新续在本底账
的链上；重复导入同一条会跳过（按出处去重），不会记两遍。
第 4 步 platform-session.py 的 consumed.json（JSON 数组）也能导入。

怎么跑（放到 /media/data/ai tools 里，和前几步工具同目录）：
  python3 platform-audit.py selftest
  python3 platform-audit.py verify-chain
  python3 platform-audit.py list [--serial 20261128-0001] [--event lock]
  python3 platform-audit.py trace --serial 20261128-0001
  python3 platform-audit.py import-existing
      [--admin-log admin-data/issuance_log.jsonl]
      [--consumed platform-data/consumed.jsonl]
      [--consumed-json platform-data/consumed.json]
      [--revoked platform-data/revoked.jsonl]
  python3 platform-audit.py record --event verify --serial 20261128-0001 \
      --result pass --actor operator [--detail 备注]

作为库接入（文件名带连字符，用 importlib 加载）：
  ledger = AuditLedger()                      # 默认路径
  ledger.log_issue(serial=..., issuer=..., machine_hash=...)
  ledger.log_revoke(serial=..., actor=..., reason=...)
  ledger.log_verify(serial=..., result="pass", actor=...)
  ledger.log_approve(serial=..., session_id=...)
  ledger.log_consume(serial=..., session_id=..., machine_hash=...)
  ledger.log_lock(serial=..., snapshot_hash=..., target_count=...,
                  bssids=[...])
  ledger.log_action_check(serial=..., action="wps", bssid=...,
                          allowed=True, reason=...)
  每个 log_* 都是先落盘成功才返回记录；抛 OSError 就是没记上，
  调用方按前几步规矩失败关闭，不要假装事件发生过。

依赖：只要 Python 3 标准库，不需要 cryptography。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path

GENESIS_HASH = "0" * 64

EVENT_TYPES = {
    "issue": "签发",
    "revoke": "撤销",
    "verify": "验码",
    "approve": "批准",
    "consume": "消费",
    "lock": "锁定",
    "action_check": "动作校验",
}
ALLOWED_ACTIONS = ("scan", "wps", "handshake", "hashcat", "pmkid", "report")
# 这些字段名带秘密，出现在任何一层字段里都拒绝写入底账。
FORBIDDEN_KEYS = {
    "code", "reg_code", "registration_code", "password", "passwd",
    "admin_verifier", "private_key", "secret", "token",
}

import re
_SERIAL_RE = re.compile(r"^\d{8}-\d{4}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")


class AuditError(Exception):
    """字段不合规矩，拒绝写入。message 可直接显示给操作者。"""


# ---------------------------------------------------------------------------
# 编码与时间：与第 2、3 步逐字一致
# ---------------------------------------------------------------------------

def canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _record_hash(prev_hash: str, record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "record_hash"}
    return hashlib.sha256(
        (prev_hash + "|").encode("utf-8") + canonical_json(body)
    ).hexdigest()


def _hash_prefix(machine_hash: str) -> str:
    """全量 machine_hash 只许以这个形式进底账：前 16 位。"""
    mh = (machine_hash or "").strip().lower()
    if mh and not _HEX64_RE.match(mh):
        raise AuditError("machine_hash 必须是 64 位小写十六进制，"
                         "底账只存它的前 16 位。")
    return mh[:16]


def _check_no_secrets(obj, where: str = "") -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in FORBIDDEN_KEYS:
                raise AuditError(
                    f"字段 {where + str(key)} 是秘密类字段，禁止进审计底账："
                    "注册码全文、口令、校验值、私钥一律只记摘要。")
            _check_no_secrets(value, where + str(key) + ".")
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _check_no_secrets(item, where)


def _check_serial(serial: str, *, required: bool = True) -> str:
    serial = (serial or "").strip()
    if not serial and required:
        raise AuditError("serial 必填：审计事件必须能按序号查到那个码。")
    if serial and not _SERIAL_RE.match(serial):
        raise AuditError(f"serial 格式不对：{serial!r}，应是 YYYYMMDD-NNNN。")
    return serial

# ---------------------------------------------------------------------------
# 底账读写：只追加 + 哈希链（与第 2 步 append_log / 第 3 步 _append_jsonl 同规矩）
# ---------------------------------------------------------------------------

def default_audit_path() -> Path:
    env_path = os.environ.get("VIZCORE_AUDIT_PATH", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    env_dir = os.environ.get("VIZCORE_AUDIT_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser() / "audit_log.jsonl"
    return Path(__file__).resolve().parent / "platform-data" / "audit_log.jsonl"


def read_records(path: Path) -> list[dict]:
    """读全部记录；文件不存在返回空表。坏行直接报错，不跳过。"""
    if not path.exists():
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"{path.name} 读不了：{exc}") from exc
    records: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path.name} 第 {lineno} 行不是合法 JSON：{exc}")
    return records


def verify_chain(records: list[dict]) -> str | None:
    """校验哈希链与序号连续性；通过返回 None，否则返回断点说明。"""
    prev = GENESIS_HASH
    for idx, rec in enumerate(records, start=1):
        if rec.get("seq") != idx:
            return f"第 {idx} 条记录序号不对（seq={rec.get('seq')}），链已断。"
        if rec.get("prev_hash") != prev:
            return f"第 {idx} 条记录 prev_hash 对不上，链已断。"
        if rec.get("record_hash") != _record_hash(prev, rec):
            return f"第 {idx} 条记录哈希对不上，内容被改过或写坏了。"
        prev = rec["record_hash"]
    return None


def append_record(path: Path, record: dict) -> dict:
    """追加一条并 fsync 落盘。追加前先验链；写不进去抛 OSError。"""
    try:
        records = read_records(path)
    except ValueError as exc:
        raise OSError(str(exc)) from exc
    problem = verify_chain(records)
    if problem:
        raise OSError(f"审计底账哈希链已有问题，先处理再记新事件：{problem}")
    prev = records[-1]["record_hash"] if records else GENESIS_HASH
    record = dict(record)
    record["seq"] = len(records) + 1
    record["prev_hash"] = prev
    record["record_hash"] = _record_hash(prev, record)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return record


# ---------------------------------------------------------------------------
# 七类事件：统一入口 + 每类一个 log_*（字段规矩写死在这里）
# ---------------------------------------------------------------------------

class AuditLedger:
    """一个底账文件一个实例。前几步工具各持一个，指向自己那份底账。"""

    def __init__(self, path: Path | None = None):
        self.path = path if path is not None else default_audit_path()

    # -- 统一入口：所有事件都从这里过，先查规矩再落盘 ---------------------
    def append_event(self, event: str, *, serial: str = "",
                     result: str = "", time: str = "", **fields) -> dict:
        if event not in EVENT_TYPES:
            raise AuditError(
                f"未知事件：{event!r}，只许七类：{sorted(EVENT_TYPES)}。"
                "不许临时发明新事件名，要加先改本文件定版。")
        serial = _check_serial(serial, required=(event != "revoke" or True))
        record: dict = {
            "event": event,
            "time": time or now_iso(),
            "serial": serial,
            "result": result or "recorded",
        }
        for key, value in fields.items():
            if value is None or value == "":
                continue
            record[key] = value
        _check_no_secrets(record)
        return append_record(self.path, record)

    # -- 1 签发（第 2 步 issue 成功、日志已落盘之后记） ---------------------
    def log_issue(self, *, serial: str, issuer: str = "",
                  machine_hash: str = "", machine_code: str = "",
                  note: str = "", **kw) -> dict:
        return self.append_event(
            "issue", serial=serial, result="issued",
            issuer=issuer, machine_code=machine_code,
            machine_hash_prefix=_hash_prefix(machine_hash) or kw.get(
                "machine_hash_prefix", ""),
            launch_allowance=1, note=note)

    # -- 2 撤销（原因必填，与第 2 步 revoke 同规矩） -----------------------
    def log_revoke(self, *, serial: str, reason: str, actor: str = "",
                   **kw) -> dict:
        if not (reason or "").strip():
            raise AuditError("撤销原因必填，会写进底账，不能空着撤销。")
        return self.append_event(
            "revoke", serial=serial, result="revoked", actor=actor,
            reason=reason.strip(),
            source=kw.get("source", ""))

    # -- 3 验码（通过记 pass，拒绝记 rejected + 卡住的步号和原因） ---------
    def log_verify(self, *, serial: str, result: str, actor: str = "",
                   reject_step: int | None = None, reason: str = "",
                   machine_hash: str = "") -> dict:
        if result not in ("pass", "rejected"):
            raise AuditError("验码 result 只许 pass / rejected。")
        return self.append_event(
            "verify", serial=serial, result=result, actor=actor,
            reject_step=reject_step, reason=reason,
            machine_hash_prefix=_hash_prefix(machine_hash))

    # -- 4 批准（口令通过、整场批准打开；批准本身只在内存，事件落盘） -----
    def log_approve(self, *, serial: str, session_id: str = "",
                    machine_hash: str = "") -> dict:
        return self.append_event(
            "approve", serial=serial, result="approved",
            session_id=session_id,
            machine_hash_prefix=_hash_prefix(machine_hash))

    # -- 5 消费（字段与第 3 步 append_consumed 一致） ----------------------
    def log_consume(self, *, serial: str, session_id: str = "",
                    machine_hash: str = "", **kw) -> dict:
        return self.append_event(
            "consume", serial=serial, result="consumed",
            session_id=session_id,
            machine_hash_prefix=_hash_prefix(machine_hash) or kw.get(
                "machine_hash_prefix", ""))

    # -- 6 锁定（快照哈希 + 目标数 + BSSID 清单，不记口令） ----------------
    def log_lock(self, *, serial: str, snapshot_hash: str,
                 target_count: int, bssids: list[str] | None = None,
                 session_id: str = "") -> dict:
        snap = (snapshot_hash or "").strip().lower()
        if not _HEX64_RE.match(snap):
            raise AuditError("锁定事件必须带 64 位快照哈希 snapshot_hash。")
        cleaned = []
        for bssid in bssids or []:
            mac = str(bssid).strip().upper()
            if not _MAC_RE.match(mac):
                raise AuditError(f"BSSID 格式不对：{bssid!r}。")
            cleaned.append(mac)
        if target_count != len(cleaned) and cleaned:
            raise AuditError("target_count 与 BSSID 清单数量对不上。")
        return self.append_event(
            "lock", serial=serial, result="locked", session_id=session_id,
            snapshot_hash=snap, target_count=int(target_count),
            bssids=sorted(cleaned))

    # -- 7 动作校验（允许和拒绝都记，拒绝必须带原因） ----------------------
    def log_action_check(self, *, serial: str, action: str, bssid: str = "",
                         allowed: bool, reason: str = "",
                         snapshot_hash: str = "") -> dict:
        act = (action or "").strip().lower()
        if act not in ALLOWED_ACTIONS:
            raise AuditError(
                f"未知动作：{action!r}，不在允许列表 {ALLOWED_ACTIONS} 内。")
        mac = (bssid or "").strip().upper()
        if mac and not _MAC_RE.match(mac):
            raise AuditError(f"BSSID 格式不对：{bssid!r}。")
        if not allowed and not (reason or "").strip():
            raise AuditError("动作被拒绝时必须带原因，底账要能查清为什么拒。")
        return self.append_event(
            "action_check", serial=serial,
            result="allowed" if allowed else "denied",
            action=act, bssid=mac, reason=reason,
            snapshot_hash=(snapshot_hash or "").strip().lower())

    # -- 查询 ---------------------------------------------------------------
    def records(self) -> list[dict]:
        return read_records(self.path)

    def trace(self, serial: str) -> list[dict]:
        """按序号查全程：这个码从签发一路到动作校验的所有事件，按 seq 序。"""
        serial = _check_serial(serial)
        return [r for r in self.records() if r.get("serial") == serial]

# ---------------------------------------------------------------------------
# import-existing：把前几步已有的记录搬进本底账（带出处，不改原文件）
# ---------------------------------------------------------------------------

def _source_ref(rec: dict) -> str:
    return f"{rec.get('source_file', '')}#{rec.get('source_seq', '')}"


def import_existing(ledger: AuditLedger, *, admin_log: Path | None,
                    consumed: Path | None, consumed_json: Path | None,
                    revoked: Path | None) -> tuple[int, int]:
    """返回 (新导入条数, 跳过条数)。来源链断了直接抛 ValueError，不导入。"""
    existing_refs = {_source_ref(r) for r in ledger.records()
                     if r.get("source_file")}
    added = skipped = 0

    def take(record: dict) -> None:
        nonlocal added, skipped
        if _source_ref(record) in existing_refs:
            skipped += 1
            return
        saved = append_record(ledger.path, record)
        existing_refs.add(_source_ref(saved))
        added += 1

    if admin_log is not None and admin_log.exists():
        records = read_records(admin_log)
        problem = verify_chain(records)
        if problem:
            raise ValueError(f"管理员签发日志哈希链有问题，拒绝导入：{problem}")
        for rec in records:
            base = {"time": rec.get("time", ""), "serial": rec.get("serial", ""),
                    "source_file": admin_log.name,
                    "source_seq": rec.get("seq", ""),
                    "source_record_hash": rec.get("record_hash", "")}
            if rec.get("event") == "issue" and base["serial"]:
                take({**base, "event": "issue", "result": "issued",
                      "issuer": rec.get("issuer", ""),
                      "machine_code": rec.get("machine_code", ""),
                      "machine_hash_prefix": rec.get(
                          "machine_hash_prefix", ""),
                      "launch_allowance": rec.get("launch_allowance", 1),
                      "note": rec.get("note", "")})
            elif rec.get("event") == "revoke" and base["serial"]:
                take({**base, "event": "revoke", "result": "revoked",
                      "actor": rec.get("issuer", ""),
                      "reason": rec.get("reason", "")})
            # key_init 等非七类事件不搬：它不是某个码的事件，留在原日志里。

    if consumed is not None and consumed.exists():
        records = read_records(consumed)
        problem = verify_chain(records)
        if problem:
            raise ValueError(f"已消费表哈希链有问题，拒绝导入：{problem}")
        for rec in records:
            if rec.get("event") == "consume" and rec.get("serial"):
                take({"event": "consume", "result": "consumed",
                      "time": rec.get("time", ""),
                      "serial": rec.get("serial", ""),
                      "session_id": rec.get("session_id", ""),
                      "machine_hash_prefix": rec.get(
                          "machine_hash_prefix", ""),
                      "source_file": consumed.name,
                      "source_seq": rec.get("seq", ""),
                      "source_record_hash": rec.get("record_hash", "")})

    if consumed_json is not None and consumed_json.exists():
        try:
            rows = json.loads(consumed_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"第 4 步消费表 {consumed_json.name} 读不了：{exc}")
        for idx, row in enumerate(rows if isinstance(rows, list) else [],
                                  start=1):
            if row.get("serial"):
                mh = str(row.get("machine_hash", ""))
                take({"event": "consume", "result": "consumed",
                      "time": str(row.get("consumed_at", "")),
                      "serial": str(row["serial"]), "session_id": "",
                      "machine_hash_prefix": mh[:16] if mh else "",
                      "source_file": consumed_json.name,
                      "source_seq": idx, "source_record_hash": ""})

    if revoked is not None and revoked.exists():
        for rec in read_records(revoked):
            if rec.get("event") == "revoke_import" and rec.get("serial"):
                take({"event": "revoke", "result": "revoked",
                      "time": rec.get("time", ""),
                      "serial": rec.get("serial", ""), "actor": "",
                      "reason": rec.get("reason", ""),
                      "source": rec.get("source", ""),
                      "source_file": revoked.name,
                      "source_seq": rec.get("seq", ""),
                      "source_record_hash": rec.get("record_hash", "")})
    return added, skipped


# ---------------------------------------------------------------------------
# 命令行：verify-chain / list / trace / import-existing / record
# ---------------------------------------------------------------------------

def _fmt_record(rec: dict) -> str:
    label = EVENT_TYPES.get(rec.get("event", ""), rec.get("event", ""))
    line = (f"  #{rec.get('seq')}  {rec.get('time', '')}  "
            f"{label}({rec.get('event', '')})  {rec.get('serial', '')}  "
            f"结果 {rec.get('result', '')}")
    extras = []
    for key in ("issuer", "actor", "session_id", "machine_code",
                "machine_hash_prefix", "snapshot_hash", "target_count",
                "action", "bssid", "reason", "reject_step",
                "source_file", "source_seq"):
        if rec.get(key) not in (None, ""):
            extras.append(f"{key}={rec[key]}")
    if rec.get("bssids"):
        extras.append(f"bssids={','.join(rec['bssids'])}")
    return line + (("  " + "  ".join(extras)) if extras else "")


def cmd_verify_chain(ledger: AuditLedger) -> int:
    try:
        records = ledger.records()
    except ValueError as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    problem = verify_chain(records)
    if problem:
        print(f"[失败] 审计底账哈希链不通过：{problem}", file=sys.stderr)
        return 5
    print(f"审计底账哈希链完整：共 {len(records)} 条记录，"
          "序号连续、哈希逐条对得上。")
    return 0


def cmd_list(ledger: AuditLedger, serial: str, event: str,
             as_json: bool) -> int:
    try:
        records = ledger.records()
    except ValueError as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    problem = verify_chain(records)
    rows = records
    if serial:
        rows = [r for r in rows if r.get("serial") == serial.strip()]
    if event:
        rows = [r for r in rows if r.get("event") == event.strip()]
    if as_json:
        print(json.dumps({"chain_ok": problem is None,
                          "chain_problem": problem, "records": rows},
                         ensure_ascii=False, indent=2))
        return 0 if problem is None else 5
    if problem:
        print(f"[警告] 审计底账哈希链有问题：{problem}")
    if not rows:
        print("没有符合条件的审计记录。")
        return 0
    for rec in rows:
        print(_fmt_record(rec))
    print(f"共 {len(rows)} 条。")
    return 0


def cmd_trace(ledger: AuditLedger, serial: str) -> int:
    try:
        rows = ledger.trace(serial)
        records = ledger.records()
    except (ValueError, AuditError) as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    problem = verify_chain(records)
    if problem:
        print(f"[警告] 审计底账哈希链有问题：{problem}")
    if not rows:
        print(f"底账里没有序号 {serial.strip()} 的记录。"
              "先跑 import-existing 把前几步的记录导入，"
              "或确认这个码的事件记的是本底账。")
        return 0
    print(f"序号 {serial.strip()} 全程（按底账顺序）：")
    for rec in rows:
        print(_fmt_record(rec))
    have = {r.get("event") for r in rows}
    missing = [f"{k}({v})" for k, v in EVENT_TYPES.items() if k not in have]
    print(f"共 {len(rows)} 条，已覆盖事件："
          f"{'、'.join(EVENT_TYPES[e] for e in EVENT_TYPES if e in have)}。")
    if missing:
        print(f"还没记到的事件：{'、'.join(missing)}"
              "（没发生过就不用补，底账只记真发生的事）。")
    return 0


def cmd_import(ledger: AuditLedger, args) -> int:
    here = Path(__file__).resolve().parent
    admin_log = (Path(args.admin_log) if args.admin_log
                 else here / "admin-data" / "issuance_log.jsonl")
    consumed = (Path(args.consumed) if args.consumed
                else here / "platform-data" / "consumed.jsonl")
    consumed_json = (Path(args.consumed_json) if args.consumed_json
                     else here / "platform-data" / "consumed.json")
    revoked = (Path(args.revoked) if args.revoked
               else here / "platform-data" / "revoked.jsonl")
    try:
        added, skipped = import_existing(
            ledger, admin_log=admin_log, consumed=consumed,
            consumed_json=consumed_json, revoked=revoked)
    except (ValueError, OSError) as exc:
        print(f"[失败] 导入中止：{exc}", file=sys.stderr)
        return 5
    print(f"导入完成：新导入 {added} 条，重复跳过 {skipped} 条。"
          f"底账现在共 {len(ledger.records())} 条。")
    return cmd_verify_chain(ledger)


def cmd_record(ledger: AuditLedger, args) -> int:
    try:
        saved = ledger.append_event(
            args.event, serial=args.serial, result=args.result or "recorded",
            actor=args.actor, reason=args.reason, detail=args.detail)
    except (AuditError, OSError) as exc:
        print(f"[失败] 没记上：{exc}", file=sys.stderr)
        return 3
    print(f"已写入审计底账第 {saved['seq']} 条"
          f"（{EVENT_TYPES[args.event]}，哈希链已续上）。")
    return 0

# ---------------------------------------------------------------------------
# 自检（逻辑级）：七类事件、哈希链、篡改检出、秘密拦截、导入去重
# ---------------------------------------------------------------------------

def cmd_selftest() -> int:
    import tempfile
    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    serial = "20261128-0001"
    mh = "a3b0" + "0" * 60
    snap_hash = "0996" + "0" * 60
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "platform-data" / "audit_log.jsonl"
        led = AuditLedger(path)
        led.log_issue(serial=serial, issuer="admin", machine_hash=mh)
        led.log_verify(serial=serial, result="pass", actor="operator")
        led.log_verify(serial="20261128-0002", result="rejected",
                       reject_step=2, reason="机器对不上")
        led.log_approve(serial=serial, session_id="S1")
        led.log_consume(serial=serial, session_id="S1", machine_hash=mh)
        led.log_lock(serial=serial, snapshot_hash=snap_hash,
                     target_count=1, bssids=["60:cf:84:66:de:1d"])
        led.log_action_check(serial=serial, action="wps",
                             bssid="60:CF:84:66:DE:1D", allowed=True,
                             reason="批准会话有效，目标在锁定快照内。")
        led.log_action_check(serial=serial, action="wps",
                             bssid="60:CF:84:66:DE:99", allowed=False,
                             reason="目标不在锁定快照内。")
        led.log_revoke(serial="20261128-0002", reason="发错机器",
                       actor="admin")
        records = led.records()
        check("九条事件全落盘", len(records) == 9)
        check("哈希链完整", verify_chain(records) is None)
        check("序号从 1 连续", [r["seq"] for r in records]
              == list(range(1, 10)))
        trace = led.trace(serial)
        check("按序号 trace 到 7 条本码事件", len(trace) == 7)
        check("trace 覆盖签发/验码/批准/消费/锁定/动作校验",
              {r["event"] for r in trace} == {
                  "issue", "verify", "approve", "consume", "lock",
                  "action_check"})
        first = records[0]
        check("第一条 prev_hash 是创世哈希",
              first["prev_hash"] == GENESIS_HASH)
        check("机器哈希只存前 16 位",
              first["machine_hash_prefix"] == mh[:16]
              and mh not in json.dumps(records))
        check("锁定 BSSID 已规范化大写",
              records[5]["bssids"] == ["60:CF:84:66:DE:1D"])
        # 秘密拦截
        try:
            led.append_event("verify", serial=serial, result="pass",
                             password="should-never-be-logged")
            check("口令字段拒绝写入", False)
        except AuditError:
            check("口令字段拒绝写入", True)
        # 未知事件 / 撤销无原因 / 拒绝无原因 / 坏快照哈希
        for name, fn in (
            ("未知事件拒绝", lambda: led.append_event(
                "nuke", serial=serial)),
            ("撤销无原因拒绝", lambda: led.log_revoke(
                serial=serial, reason="")),
            ("动作拒绝无原因拒绝", lambda: led.log_action_check(
                serial=serial, action="wps", allowed=False)),
            ("锁定无快照哈希拒绝", lambda: led.log_lock(
                serial=serial, snapshot_hash="x", target_count=0)),
        ):
            try:
                fn()
                check(name, False)
            except AuditError:
                check(name, True)
        check("拒绝的事件一条都没落盘", len(led.records()) == 9)
        # 篡改检出：改一个字，链必须断
        lines = path.read_text(encoding="utf-8").splitlines()
        bad = json.loads(lines[2])
        bad["result"] = "tampered"
        lines[2] = json.dumps(bad, ensure_ascii=False, sort_keys=True)
        bad_path = Path(td) / "tampered.jsonl"
        bad_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        check("改一条内容验链报断",
              verify_chain(read_records(bad_path)) is not None)
        try:
            AuditLedger(bad_path).log_verify(serial=serial, result="pass")
            check("链断后追加被拒（失败关闭）", False)
        except OSError:
            check("链断后追加被拒（失败关闭）", True)
        # import-existing：造第 2 步签发日志 + 第 3 步消费表，导入两次
        src_dir = Path(td) / "src"
        src_dir.mkdir()
        admin_log = src_dir / "issuance_log.jsonl"
        append_record(admin_log, {
            "event": "key_init", "time": now_iso(), "issuer": "admin",
            "public_key_fingerprint": "f" * 64})
        append_record(admin_log, {
            "event": "issue", "time": now_iso(), "issuer": "admin",
            "serial": serial, "machine_code": "MC1-DEMO",
            "machine_hash_prefix": mh[:16], "launch_allowance": 1,
            "note": "", "result": "issued"})
        consumed = src_dir / "consumed.jsonl"
        append_record(consumed, {
            "event": "consume", "serial": serial, "time": now_iso(),
            "session_id": "S1", "machine_hash_prefix": mh[:16]})
        led2 = AuditLedger(Path(td) / "imported" / "audit_log.jsonl")
        a1, _ = import_existing(led2, admin_log=admin_log,
                                consumed=consumed, consumed_json=None,
                                revoked=None)
        a2, s2 = import_existing(led2, admin_log=admin_log,
                                 consumed=consumed, consumed_json=None,
                                 revoked=None)
        check("导入跳过 key_init、只导签发+消费", a1 == 2)
        check("重复导入全跳过不记两遍", a2 == 0 and s2 == 2)
        check("导入后链完整且出处在",
              verify_chain(led2.records()) is None
              and led2.records()[0]["source_file"] == "issuance_log.jsonl")
    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过"
          + (f"，失败：{failed}" if failed else "。"))
    print("未覆盖：Kali 实机上 20261128-0001 的真实底账导入与 trace、"
          "前几步工具在真实流程里逐个调 log_* 落盘。")
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="共用核心第 5 步：审计底账接入（七类事件，一条哈希链）")
    sub = ap.add_subparsers(dest="command")
    sub.add_parser("selftest", help="逻辑自检（临时目录，不碰真实底账）")
    sub.add_parser("verify-chain", help="校验审计底账哈希链")
    p_list = sub.add_parser("list", help="查审计记录")
    p_list.add_argument("--serial", default="", help="只看某个序号")
    p_list.add_argument("--event", default="", help="只看某一类事件")
    p_list.add_argument("--json", action="store_true", help="JSON 输出")
    p_trace = sub.add_parser("trace", help="按序号查一个码的全程")
    p_trace.add_argument("--serial", required=True, help="注册码序号")
    p_imp = sub.add_parser("import-existing",
                           help="导入前几步已有的签发/消费/撤销记录")
    p_imp.add_argument("--admin-log", default="")
    p_imp.add_argument("--consumed", default="")
    p_imp.add_argument("--consumed-json", default="")
    p_imp.add_argument("--revoked", default="")
    p_rec = sub.add_parser("record", help="手工记一条通用事件")
    p_rec.add_argument("--event", required=True, choices=sorted(EVENT_TYPES))
    p_rec.add_argument("--serial", required=True)
    p_rec.add_argument("--result", default="")
    p_rec.add_argument("--actor", default="")
    p_rec.add_argument("--reason", default="")
    p_rec.add_argument("--detail", default="")
    args = ap.parse_args(argv)

    if args.command == "selftest":
        return cmd_selftest()
    ledger = AuditLedger()
    if args.command == "verify-chain":
        return cmd_verify_chain(ledger)
    if args.command == "list":
        return cmd_list(ledger, args.serial, args.event, args.json)
    if args.command == "trace":
        return cmd_trace(ledger, args.serial)
    if args.command == "import-existing":
        return cmd_import(ledger, args)
    if args.command == "record":
        return cmd_record(ledger, args)
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
