#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
共用核心 · 第 4 步：会话批准与目标锁定（平台运行侧）

定位：
  审检和注册是共用核心，属于职业平台，WiFi 只是先用它。
  本文件只做第 4 步，不做发现/扫描/攻击链，那些留在 WiFi 平台里调用本接口。

链条：
  机器码 -> 注册码（一码一次启动）-> 管理员口令（一次会话）
        -> 整场批准（仅内存）-> 目标锁定快照（锁定后不可改）-> 动作校验

前置：
  注册码必须先过第 3 步 platform-verify.py 的 1-3 步校验
  （格式/签名、机器哈希、未消费/未撤销）。本文件不重复验签，
  只解码载荷取 admin_verifier / serial / machine_hash 做口令校验。
  生产接入时不要绕过第 3 步直接调本文件。

消费点（与第 3 步一致）：
  只验码不烧码；口令通过、打开会话的那一刻才消费。
  口令输错不消费；同一进程内输错上限 5 次，本次启动锁定，
  码不消费，重启进程后可再试。

批准状态：
  只活在运行进程的内存里，不落盘。进程退出 = 会话结束 = 批准消失，
  下次启动必须用新码重新 login。落盘的只有消费记录（防一码二用）。

审计接入（第 5 步 log_*，本版新增）：
  同目录有 platform-audit.py 时自动接上审计底账（默认
  platform-data/audit_log.jsonl，可用 VIZCORE_AUDIT_DIR /
  VIZCORE_AUDIT_PATH 改，口径与第 5 步一致）：
    login 口令通过 -> 先写消费记录，再 log_consume + log_approve；
    lock_targets   -> 快照先 log_lock 写进底账，写成功才算锁定；
    check_action   -> 有序号可记时，每次校验都 log_action_check
                      （允许和拒绝都记，拒绝带原因）。
  失败关闭：审计写不进去，login 不开会话（此时码已消费，会明确提示）、
  锁定不生效、动作一律拒绝——不假装事件发生过。
  同目录没有 platform-audit.py 时不接审计，行为与上一版一致
  （自检和离线调试不受影响）；正式跑 20261128-0002 那一遍时，
  四个文件必须同目录，trace 才查得到批准/消费/锁定/动作校验。

用法（单进程演示，批准/锁定/校验在同一次运行内完成）：
  python3 platform-session.py login-demo
  python3 platform-session.py selftest

作为库接入平台主进程（文件名带连字符，用 importlib 加载，
或改名为 platform_session.py 后直接 import）：
  manager = SessionManager(consumed_path=...)
  manager.login(code_text, password)          # 口令通过即消费 + 批准 + 审计两笔
  manager.lock_targets([{"bssid": "...", "ssid": "...", "channel": 6}])
  ok, reason = manager.check_action("scan", bssid="...")
  manager.require_action("wps", bssid="...")  # 不允许时抛 SessionError
  manager.end_session()                       # 主动结束，清空内存批准
  不接审计时传 audit_ledger=None；自检/测试可注入带 log_* 的假底账对象。
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MAX_PASSWORD_ATTEMPTS = 5
ALLOWED_ACTIONS = ("scan", "wps", "handshake", "hashcat", "pmkid", "report")
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


class SessionError(Exception):
    """会话/锁定/动作校验不通过。message 可直接显示给操作者。"""


# --------------------------------------------------------------------------
# 审计底账接入（第 5 步 platform-audit.py 的 AuditLedger，可选）
# --------------------------------------------------------------------------

def _load_audit_ledger(audit_path: Path | None = None):
    """加载同目录 platform-audit.py 的 AuditLedger；没有就返回 None。

    文件名带连字符，用 importlib 按路径加载。底账路径口径完全交给
    第 5 步：audit_path 显式给了就用它，否则 AuditLedger() 自己按
    VIZCORE_AUDIT_PATH / VIZCORE_AUDIT_DIR / 默认 platform-data/ 找。
    加载失败（文件坏、缺类）按没接上处理返回 None，不让会话工具
    因为审计模块本身的问题起不来；真正的写入失败在 _audit 里
    失败关闭，那是另一回事。
    """
    audit_py = Path(__file__).resolve().parent / "platform-audit.py"
    if not audit_py.exists():
        return None
    try:
        spec = importlib.util.spec_from_file_location(
            "platform_audit", audit_py)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        ledger_cls = module.AuditLedger
        return ledger_cls(audit_path) if audit_path is not None \
            else ledger_cls()
    except Exception:
        return None


# --------------------------------------------------------------------------
# 注册码载荷解码与口令校验
# --------------------------------------------------------------------------

def _b64url_decode(text: str) -> bytes:
    raw = text.strip().encode("ascii")
    raw += b"=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw)


def decode_code_payload(code_text: str) -> dict:
    """解码 VZREG1.<payload>.<sig> 的载荷。注意：这里不验签，验签在第 3 步。"""
    code = code_text.strip()
    parts = code.split(".")
    if len(parts) != 3 or parts[0] != "VZREG1":
        raise SessionError("注册码格式不对：应为 VZREG1.<载荷>.<签名>，请先过第 3 步验码。")
    try:
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        raise SessionError("注册码载荷解码失败，请先过第 3 步验码。") from None
    for key in ("serial", "machine_hash", "admin_verifier"):
        if not payload.get(key):
            raise SessionError(f"注册码载荷缺字段：{key}")
    return payload


def _decode_verifier_part(text: str) -> bytes:
    try:
        return _b64url_decode(text)
    except Exception:
        return text.encode("utf-8")


def verify_password(password: str, admin_verifier: str) -> bool:
    """
    校验口令。admin_verifier 格式（第 2 步签发时写入）：
      pbkdf2_sha256$<iterations>$<salt_b64url>$<hash_b64url>
    用 hmac.compare_digest 做常时比较；格式不对直接返回 False。
    """
    try:
        scheme, iter_s, salt_s, hash_s = admin_verifier.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_s)
        salt = _decode_verifier_part(salt_s)
        expected = _decode_verifier_part(hash_s)
    except Exception:
        return False
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=len(expected)
    )
    return hmac.compare_digest(derived, expected)


def make_admin_verifier(password: str, *, iterations: int = 260_000,
                        salt: bytes | None = None) -> str:
    """生成 admin_verifier（仅供 selftest 和签发侧复用，运行侧不需要）。"""
    import os
    salt = salt if salt is not None else os.urandom(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=32
    )
    enc = lambda b: base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")  # noqa: E731
    return f"pbkdf2_sha256${iterations}${enc(salt)}${enc(derived)}"


# --------------------------------------------------------------------------
# 消费记录（唯一落盘的东西：防同一个码被用第二次）
# --------------------------------------------------------------------------

class ConsumedStore:
    """已消费序号表，JSON 文件。只记 serial，不记注册码原文、不记口令。"""

    def __init__(self, path: Path | None):
        self.path = path  # None = 仅内存（测试用）

    def _load(self) -> list[dict]:
        if self.path is None or not self.path.exists():
            return getattr(self, "_mem", [])
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            raise SessionError(f"已消费表读不了：{self.path}， fail-closed，拒绝 login。") from None

    def is_consumed(self, serial: str) -> bool:
        return any(row.get("serial") == serial for row in self._load())

    def record(self, serial: str, machine_hash: str) -> None:
        row = {
            "serial": serial,
            "machine_hash": machine_hash,
            "consumed_at": datetime.now(timezone.utc).isoformat(),
        }
        if self.path is None:
            self._mem = [*self._load(), row]
            return
        rows = [*self._load(), row]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.path)


def default_consumed_path() -> Path:
    return Path(__file__).resolve().parent / "platform-data" / "consumed.json"


# --------------------------------------------------------------------------
# 目标与锁定快照
# --------------------------------------------------------------------------

def normalize_bssid(value: str) -> str:
    bssid = (value or "").strip().upper()
    if not _MAC_RE.match(bssid):
        raise SessionError(f"BSSID 格式不对：{value!r}，应为 AA:BB:CC:DD:EE:FF。")
    return bssid


@dataclass(frozen=True)
class Target:
    bssid: str
    ssid: str = ""
    channel: int | None = None

    @classmethod
    def from_dict(cls, row: dict) -> "Target":
        return cls(
            bssid=normalize_bssid(str(row.get("bssid", ""))),
            ssid=str(row.get("ssid", "")).strip(),
            channel=int(row["channel"]) if row.get("channel") not in (None, "") else None,
        )

    def to_dict(self) -> dict:
        return {"bssid": self.bssid, "ssid": self.ssid, "channel": self.channel}


@dataclass(frozen=True)
class TargetSnapshot:
    """锁定快照：锁定后不可变。snapshot_hash 供日志/报告引用，不含口令。"""
    serial: str
    targets: tuple[Target, ...]
    locked_at: str
    snapshot_hash: str

    def to_dict(self) -> dict:
        return {
            "serial": self.serial,
            "targets": [t.to_dict() for t in self.targets],
            "locked_at": self.locked_at,
            "snapshot_hash": self.snapshot_hash,
        }


def _snapshot_hash(serial: str, targets: list[Target]) -> str:
    canonical = json.dumps(
        {"serial": serial, "targets": [t.to_dict() for t in targets]},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# 会话批准（整场批准，仅内存）
# --------------------------------------------------------------------------

@dataclass
class SessionState:
    serial: str
    machine_hash: str
    approved_at: str
    session_id: str = ""
    snapshot: TargetSnapshot | None = None
    ended: bool = False


class SessionManager:
    """
    一个进程一个实例。平台主进程持有它，WiFi 链每次动作前调 check/require。
    管理员与操作员是同一界面：管理员在本界面输一次口令打开整场批准，
    操作员在本会话内只能对锁定快照里的目标动作，没有单独的管理员界面。
    """

    def __init__(self, consumed_path: Path | None = None, *,
                 consumed_store: ConsumedStore | None = None,
                 audit_ledger="auto",
                 audit_path: Path | None = None):
        self._consumed = consumed_store or ConsumedStore(
            consumed_path if consumed_path is not None else default_consumed_path()
        )
        # audit_ledger="auto"：同目录有 platform-audit.py 就接上；
        # 传 None 表示明确不接；传对象就用它（自检注入假底账走这条）。
        if audit_ledger == "auto":
            self._audit = _load_audit_ledger(audit_path)
        else:
            self._audit = audit_ledger
        self._session: SessionState | None = None
        self._attempts = 0
        self._locked_this_launch = False
        # 会话结束也要能给“结束后动作拒绝”记一笔 action_check，
        # 所以序号在 login 后单独留一份，不随会话对象一起清掉。
        self._audit_serial = ""
        self._audit_machine_hash = ""

    # -- 审计写入：接上了就必须写成功，写不进去失败关闭 -------------------
    def _audit_call(self, method: str, **kwargs) -> None:
        if self._audit is None:
            return
        try:
            getattr(self._audit, method)(**kwargs)
        except Exception as exc:
            raise SessionError(
                f"审计底账写入失败（{method}）：{exc}。"
                "按失败关闭处理，本次操作不算生效；"
                "先修底账（platform-audit.py verify-chain）再继续。"
            ) from exc

    @property
    def audit_enabled(self) -> bool:
        return self._audit is not None

    # -- 状态查询 -----------------------------------------------------------
    @property
    def is_approved(self) -> bool:
        return self._session is not None and not self._session.ended

    @property
    def snapshot(self) -> TargetSnapshot | None:
        return self._session.snapshot if self.is_approved else None

    def status(self) -> dict:
        if not self.is_approved:
            return {"approved": False, "locked_this_launch": self._locked_this_launch,
                    "attempts_used": self._attempts}
        s = self._session
        return {
            "approved": True, "serial": s.serial, "machine_hash": s.machine_hash,
            "approved_at": s.approved_at, "session_id": s.session_id,
            "audit_enabled": self.audit_enabled,
            "snapshot": s.snapshot.to_dict() if s.snapshot else None,
        }

    # -- 第 4 步 1：口令校验 + 消费 + 打开整场批准 --------------------------
    def login(self, code_text: str, password: str) -> SessionState:
        if self._locked_this_launch:
            raise SessionError(
                f"本次启动已锁定：口令输错达 {MAX_PASSWORD_ATTEMPTS} 次。"
                "码未消费，重启进程后可再试。")
        if self.is_approved:
            raise SessionError("本进程已有批准会话，一次启动只开一场，结束后再 login。")
        payload = decode_code_payload(code_text)
        serial = str(payload["serial"])
        if self._consumed.is_consumed(serial):
            raise SessionError(f"注册码已消费：{serial}，一码一次启动，请签发新码。")
        if not verify_password(password, str(payload["admin_verifier"])):
            self._attempts += 1
            left = MAX_PASSWORD_ATTEMPTS - self._attempts
            if left <= 0:
                self._locked_this_launch = True
                raise SessionError(
                    f"口令错误，已达上限 {MAX_PASSWORD_ATTEMPTS} 次，本次启动锁定。"
                    "码未消费，重启进程后可再试。")
            raise SessionError(f"口令错误，还可试 {left} 次。码未消费。")
        # 消费点：口令通过的这一刻。先写消费记录，写成功才往下走，
        # 写失败 fail-closed，不批准，避免一码二用。
        machine_hash = str(payload["machine_hash"])
        self._consumed.record(serial, machine_hash)
        session_id = secrets.token_hex(8)
        # 审计：消费已落盘，接着把 consume + approve 两笔写进底账；
        # 任一笔写不进去就不开会话（码已消费的事实会如实提示，
        # 不假装批准发生过，底账缺的那笔也不要事后补造）。
        try:
            self._audit_call("log_consume", serial=serial,
                             session_id=session_id,
                             machine_hash=machine_hash)
            self._audit_call("log_approve", serial=serial,
                             session_id=session_id,
                             machine_hash=machine_hash)
        except SessionError as exc:
            raise SessionError(
                f"{exc} 注意：序号 {serial} 的消费记录已经落盘、码已消费，"
                "但会话未打开；修好底账后用新码重新 login，"
                "不要给这个码补记批准。") from exc
        self._session = SessionState(
            serial=serial,
            machine_hash=machine_hash,
            approved_at=datetime.now(timezone.utc).isoformat(),
            session_id=session_id,
        )
        self._audit_serial = serial
        self._audit_machine_hash = machine_hash
        self._attempts = 0
        return self._session

    def end_session(self) -> None:
        """主动结束：只清内存批准，快照随会话一起失效。消费记录不回滚。"""
        if self._session is not None:
            self._session.ended = True
        self._session = None


    # -- 第 4 步 2：目标锁定（现场发现后，管理员批准的那一批） --------------
    def lock_targets(self, targets: list[dict]) -> TargetSnapshot:
        if not self.is_approved:
            raise SessionError("未批准：先 login 打开会话，才能锁定目标。")
        if self._session.snapshot is not None:
            raise SessionError("目标已锁定，本场快照不可改。结束会话、用新码重开一场再改。")
        if not targets:
            raise SessionError("锁定列表为空：现场发现的目标至少选一个再锁定。")
        parsed: list[Target] = []
        seen: set[str] = set()
        for row in targets:
            target = Target.from_dict(row)
            if target.bssid in seen:
                raise SessionError(f"锁定列表有重复目标：{target.bssid}")
            seen.add(target.bssid)
            parsed.append(target)
        parsed.sort(key=lambda t: t.bssid)
        snapshot = TargetSnapshot(
            serial=self._session.serial,
            targets=tuple(parsed),
            locked_at=datetime.now(timezone.utc).isoformat(),
            snapshot_hash=_snapshot_hash(self._session.serial, parsed),
        )
        # 审计：先把 lock 写进底账，写成功快照才生效；
        # 写不进去抛 SessionError，快照不挂到会话上，可以修好再锁。
        self._audit_call(
            "log_lock", serial=self._session.serial,
            snapshot_hash=snapshot.snapshot_hash,
            target_count=len(parsed),
            bssids=[t.bssid for t in parsed],
            session_id=self._session.session_id)
        self._session.snapshot = snapshot
        return snapshot

    # -- 第 4 步 3：动作校验接口（WiFi 链每次动作前调用） ------------------
    def _check_action_inner(self, action: str,
                            bssid: str | None) -> tuple[bool, str]:
        act = (action or "").strip().lower()
        if act not in ALLOWED_ACTIONS:
            return False, f"未知动作：{action!r}，不在允许列表 {ALLOWED_ACTIONS} 内。"
        if not self.is_approved:
            return False, "未批准：本场没有管理员批准会话，动作拒绝。"
        if self._session.snapshot is None:
            return False, "目标未锁定：先 lock_targets 锁定快照，动作拒绝。"
        if bssid is None:
            return False, "动作缺目标 BSSID，拒绝。"
        try:
            wanted = normalize_bssid(bssid)
        except SessionError as exc:
            return False, str(exc)
        if wanted not in {t.bssid for t in self._session.snapshot.targets}:
            return False, f"目标不在锁定快照内：{wanted}，拒绝并应记一条越界日志。"
        return True, "批准会话有效，目标在锁定快照内。"

    def check_action(self, action: str, bssid: str | None = None) -> tuple[bool, str]:
        """返回 (允许, 原因)。不抛异常，适合链路里做分支和写日志。

        审计：本进程 login 过（有序号可记）且动作名在允许列表内时，
        每次校验都写一笔 log_action_check，允许和拒绝都记。
        未知动作底账不收（第 5 步写死），只返回拒绝、不落盘；
        还没 login 过时没有序号，同样只返回不落盘。
        审计写不进去时失败关闭：本来允许的也改判拒绝。
        """
        ok, reason = self._check_action_inner(action, bssid)
        act = (action or "").strip().lower()
        if self._audit is not None and self._audit_serial \
                and act in ALLOWED_ACTIONS:
            snap_hash = ""
            if self._session is not None and self._session.snapshot:
                snap_hash = self._session.snapshot.snapshot_hash
            mac = ""
            if bssid:
                try:
                    mac = normalize_bssid(bssid)
                except SessionError:
                    mac = ""
            try:
                self._audit.log_action_check(
                    serial=self._audit_serial, action=act, bssid=mac,
                    allowed=ok, reason=reason, snapshot_hash=snap_hash)
            except Exception as exc:
                return False, (f"审计底账写入失败（log_action_check）：{exc}。"
                               "按失败关闭处理，动作拒绝；"
                               "先修底账再继续。")
        return ok, reason

    def require_action(self, action: str, bssid: str | None = None) -> None:
        """check_action 的抛异常版：不允许就抛 SessionError，链路不用自己判断。"""
        ok, reason = self.check_action(action, bssid)
        if not ok:
            raise SessionError(reason)


# --------------------------------------------------------------------------
# 命令行：单进程演示 + 自检
# --------------------------------------------------------------------------

def _load_targets_arg(text: str) -> list[dict]:
    """演示用目标录入：AA:BB:CC:DD:EE:FF[,SSID,channel];... 或 JSON 文件路径。"""
    text = text.strip()
    if text.endswith(".json"):
        return json.loads(Path(text).read_text(encoding="utf-8"))
    rows = []
    for item in text.split(";"):
        parts = [p.strip() for p in item.split(",")]
        if parts and parts[0]:
            rows.append({"bssid": parts[0],
                         "ssid": parts[1] if len(parts) > 1 else "",
                         "channel": int(parts[2]) if len(parts) > 2 and parts[2] else None})
    return rows


def cmd_login_demo() -> int:
    print("=== 共用核心 · 第 4 步：会话批准与目标锁定（单进程演示）===")
    print("注意：批准只活在本进程内存里，本演示退出即结束，码已消费不退。")
    code = input("粘贴注册码（一行 VZREG1....）：").strip()
    manager = SessionManager()
    if manager.audit_enabled:
        print("审计底账：已接上（批准/消费/锁定/动作校验都会落盘）。")
    else:
        print("审计底账：未接上（同目录没有 platform-audit.py），"
              "本场事件不会进底账，trace 查不到。")
    try:
        session = manager.login(code, getpass.getpass("管理员口令（输入不显示）："))
    except SessionError as exc:
        print(f"login 失败：{exc}")
        return 1
    print(f"口令通过，码已消费，会话已批准。序号：{session.serial}"
          f"（会话编号 {session.session_id}）")
    raw = input("锁定目标（BSSID[,SSID,channel];... 或 .json 路径）：")
    try:
        snap = manager.lock_targets(_load_targets_arg(raw))
    except SessionError as exc:
        print(f"锁定失败：{exc}")
        return 1
    print(f"已锁定 {len(snap.targets)} 个目标，快照哈希：{snap.snapshot_hash}")
    print("动作校验（输入 action BSSID，如 wps AA:BB:...；空行结束）：")
    while True:
        line = input("  > ").strip()
        if not line:
            break
        bits = line.split(None, 1)
        ok, reason = manager.check_action(bits[0], bits[1] if len(bits) > 1 else None)
        print(f"  {'允许' if ok else '拒绝'}：{reason}")
    manager.end_session()
    print("会话已结束，内存批准已清空。")
    return 0


def _demo_code(password: str, serial: str = "SELFTEST-0001") -> str:
    payload = {
        "v": 1, "serial": serial, "machine_hash": "0" * 64,
        "launch_allowance": 1, "admin_verifier": make_admin_verifier(password),
    }
    enc = lambda b: base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")  # noqa: E731
    body = enc(json.dumps(payload).encode("utf-8"))
    return f"VZREG1.{body}.selftest-no-signature"


def cmd_selftest() -> int:
    """逻辑自检（不碰真实码/真实消费表/真实底账）：口令、消费、锁定、
    动作校验、审计 log_* 接线（假底账）。"""
    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    def fresh() -> SessionManager:
        # 自检不碰真实底账：默认明确不接审计，审计检查单独注入假底账。
        return SessionManager(consumed_store=ConsumedStore(None),
                              audit_ledger=None)

    code, pw, ap = _demo_code("correct-password"), "correct-password", "AA:BB:CC:DD:EE:01"
    m = fresh()
    try:
        m.login(code, "wrong-password"); check("错口令拒绝且不批准", False)
    except SessionError:
        check("错口令拒绝且不批准", not m.is_approved)
    m.login(code, pw)
    check("对口令通过即批准", m.is_approved)
    try:
        m.login(code, pw); check("同进程二次 login 拒绝", False)
    except SessionError:
        check("同进程二次 login 拒绝", True)
    check("未锁定前动作拒绝", m.check_action("wps", ap)[0] is False)
    snap = m.lock_targets([{"bssid": ap.lower(), "ssid": "demo", "channel": 6}])
    check("锁定后快照哈希为 64 位", len(snap.snapshot_hash) == 64)
    check("快照内目标动作允许", m.check_action("wps", ap)[0] is True)
    check("快照外目标动作拒绝", m.check_action("wps", "AA:BB:CC:DD:EE:99")[0] is False)
    check("未知动作拒绝", m.check_action("nuke", ap)[0] is False)
    try:
        m.lock_targets([{"bssid": ap}]); check("二次锁定拒绝（快照不可改）", False)
    except SessionError:
        check("二次锁定拒绝（快照不可改）", True)
    m.end_session()
    check("结束会话后动作拒绝", m.check_action("wps", ap)[0] is False)

    m2 = fresh()
    for _ in range(MAX_PASSWORD_ATTEMPTS):
        try:
            m2.login(code, "bad")
        except SessionError:
            pass
    try:
        m2.login(code, pw); check("输错达上限后对口令也锁定", False)
    except SessionError:
        check("输错达上限后对口令也锁定", True)

    store, m3 = ConsumedStore(None), None
    m3 = SessionManager(consumed_store=store, audit_ledger=None)
    m3.login(code, pw)
    m4 = SessionManager(consumed_store=store, audit_ledger=None)
    try:
        m4.login(code, pw); check("已消费码二次使用拒绝", False)
    except SessionError:
        check("已消费码二次使用拒绝", True)

    # -- 审计接入（假底账，只记调用，不落盘） ------------------------------
    class FakeLedger:
        def __init__(self, fail_on: str = ""):
            self.calls: list[tuple[str, dict]] = []
            self.fail_on = fail_on

        def _rec(self, name, **kw):
            if name == self.fail_on:
                raise OSError("假底账：模拟写入失败")
            self.calls.append((name, kw))

        def log_consume(self, **kw):
            self._rec("log_consume", **kw)

        def log_approve(self, **kw):
            self._rec("log_approve", **kw)

        def log_lock(self, **kw):
            self._rec("log_lock", **kw)

        def log_action_check(self, **kw):
            self._rec("log_action_check", **kw)

    fake = FakeLedger()
    ma = SessionManager(consumed_store=ConsumedStore(None),
                        audit_ledger=fake)
    ma.login(code, pw)
    names = [n for n, _ in fake.calls]
    check("login 写了 consume + approve 两笔审计",
          names == ["log_consume", "log_approve"])
    check("审计里带了会话编号",
          bool(fake.calls[0][1].get("session_id"))
          and fake.calls[0][1]["session_id"]
          == fake.calls[1][1]["session_id"])
    ma.lock_targets([{"bssid": ap, "ssid": "demo", "channel": 6}])
    check("锁定写了 log_lock 且带快照哈希",
          fake.calls[-1][0] == "log_lock"
          and len(fake.calls[-1][1].get("snapshot_hash", "")) == 64)
    ma.check_action("wps", ap)
    ma.check_action("wps", "AA:BB:CC:DD:EE:99")
    ac = [kw for n, kw in fake.calls if n == "log_action_check"]
    check("动作校验允许和拒绝都记了审计",
          len(ac) == 2 and ac[0]["allowed"] is True
          and ac[1]["allowed"] is False and bool(ac[1]["reason"]))
    ma.end_session()
    before = len(fake.calls)
    ok_after_end, _ = ma.check_action("wps", ap)
    check("结束会话后动作拒绝且仍记审计",
          ok_after_end is False and len(fake.calls) == before + 1)

    bad = FakeLedger(fail_on="log_lock")
    mb = SessionManager(consumed_store=ConsumedStore(None),
                        audit_ledger=bad)
    mb.login(code, pw)
    try:
        mb.lock_targets([{"bssid": ap}])
        check("审计写失败时锁定不生效（失败关闭）", False)
    except SessionError:
        check("审计写失败时锁定不生效（失败关闭）",
              mb.snapshot is None)

    bad2 = FakeLedger(fail_on="log_approve")
    mc = SessionManager(consumed_store=ConsumedStore(None),
                        audit_ledger=bad2)
    try:
        mc.login(code, pw)
        check("审计写失败时 login 不开会话（失败关闭）", False)
    except SessionError:
        check("审计写失败时 login 不开会话（失败关闭）",
              not mc.is_approved)

    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过"
          + (f"，失败：{failed}" if failed else "。"))
    print("未覆盖：真实注册码验签（第 3 步）、WiFi 发现/攻击链、"
          "真实机器消费表落盘、真实审计底账文件落盘"
          "（自检用假底账，真链要到 Kali 同目录四件套一起跑）。")
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "selftest":
        return cmd_selftest()
    if len(argv) == 2 and argv[1] == "login-demo":
        return cmd_login_demo()
    print(__doc__.strip().splitlines()[0])
    print("用法：python3 platform-session.py selftest | login-demo")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
