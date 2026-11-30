#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
共用核心第 3 步：平台侧验码与消费（platform-verify.py）

归属：职业平台共用核心。WiFi 只是第一个接入方，本文件不写任何 WiFi 逻辑。
本文件只做第 3 步：平台运行侧验码和消费。与管理员工具是两个入口——
本工具只有公钥，只能验码、不能发码；私钥不在这里。

本步做（设计稿最小实现顺序第 3 步）：
  验码（固定校验顺序，见下）/ 已消费表 / 撤销表 / 口令输错锁定
本步不做（第 4 步，不冒充已做）：
  整场批准的完整会话管理、目标锁定、动作校验接口。
  本步 login 成功只打开一个内存里的会话编号，进程结束即消失，
  这只是为了把“消费点”钉死，不是第 4 步的会话批准实现。

审计接入（第 5 步 platform-audit.py 的 log_*，本文件负责三类）：
  verify（验码通过记 pass，拒绝记 rejected + 步号 + 原因）、
  consume（login 消费落盘成功之后记）、
  revoke（import-revoked / sync-revoked 录入成功之后记）。
  approve / lock / action_check 在第 4 步 platform-session.py 里记，
  本文件不记：本步 login 只钉消费点、不冒充批准，所以不写 approve。
  底账从同目录 platform-audit.py 加载（或环境变量
  VIZCORE_AUDIT_MODULE 指明路径），与第 5 步共用同一份
  platform-data/audit_log.jsonl。审计写失败会明确警告、绝不假装
  记上了；验码/消费本身仍以各自的表为准（已消费表哈希链），
  底账修好后可用 platform-audit.py import-existing 补导消费，
  但当时没记上的 verify 事件补不回来，不要事后补造。

校验顺序（写死，任何一步不过就停在未注册，不往下走）：
  第 1 步 格式与签名：VZREG1 结构能解析、payload 是 canonical JSON、
          字段齐全合法、Ed25519 签名验得过。验不过按伪造/损坏处理。
  第 2 步 机器绑定：码里的 machine_hash 与本机现算的 machine_hash 全量相等。
          对不上只说对不上，不提示差在哪一项硬件上。
  第 3 步 状态：序号不在已消费表里，也不在撤销表里。任一命中即拒绝。
  第 4 步 口令（仅 login）：用码里的 admin_verifier 校验口令（PBKDF2）。
          输错不消费、要计数；本进程内连续输错达上限，本次启动锁定。
  消费点：口令通过的那一刻才消费——先把消费记录追加进已消费表并
          fsync 落盘，写成功才打开会话；写不进去不开会话、不算通过。
          只验码不输口令（verify）永远不消费，输码后退出不烧码。

已消费表与撤销表（都在 platform-data/，只存序号，不存注册码全文/口令）：
  consumed.jsonl  只追加 + 哈希链，消费记录只能加、不能改回未消费；
                  读的时候验链，链断了按状态损坏处理、全部拒绝（失败关闭）。
  revoked.jsonl   只追加，管理员撤销信息离线带过来后用 import-revoked
                  录入，或用 sync-revoked 从管理员签发日志导入 revoke 事件。

输错锁定口径（按设计稿）：上限 MAX_PASSWORD_ATTEMPTS=5，写死，不做配置。
  锁定是“本次启动”级别的：锁只活在本进程内存里，进程结束即消失；
  被锁后在本进程里再输多少次都拒绝，重启本工具重新走验码即可再试，
  且被锁的那张码没有被消费。不要把它改成永久拉黑某个序号。

怎么跑（放到 /media/data/ai tools 里，和 admin-issuer.py 同目录最省事）：
  python3 platform-verify.py                  # 无参数 = 菜单模式
  python3 platform-verify.py show-machine-code
  python3 platform-verify.py verify --code VZREG1....
  python3 platform-verify.py login  --code VZREG1....
  python3 platform-verify.py status
  python3 platform-verify.py list-consumed
  python3 platform-verify.py list-revoked
  python3 platform-verify.py import-revoked --serial 20261128-0001 --reason "发错机器"
  python3 platform-verify.py sync-revoked --from admin-data/issuance_log.jsonl
  python3 platform-verify.py selftest

依赖：Python 3 + cryptography 库（只用它验 Ed25519 签名）。
  缺了直接报错退出，不降级。安装：sudo apt install python3-cryptography

公钥从哪来（运行侧只能有公钥，第 2 步 init 生成的那一份）：
  依次找：--public-key 参数 / 环境变量 VIZCORE_PUBLIC_KEY /
          platform-data/admin_public_key.pem /
          脚本同目录 admin_public_key.pem /
          脚本同目录 admin-data/admin_public_key.pem（与管理员工具同目录时）
  找不到就报错退出（退出码 4），不会跳过验签。

数据目录：默认脚本同目录 platform-data/，可用 VIZCORE_PLATFORM_DIR 改。
机器码规则与第 1 步 MC1 定版完全一致（同文件内实现，不另 invent 一套）：
  machine_id + DMI product_uuid/product_serial/board_serial，组合 SHA-256，
  注册码绑全量 64 位 machine_hash；测试可用 VIZCORE_MACHINE_HASH 注入
  一个 64 位哈希冒充本机（只供自测多机场景，正常运行不要设）。
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import importlib.util
import json
import os
import re
import secrets
import sys
from datetime import datetime
from pathlib import Path

CODE_PREFIX = "VZREG1"
PBKDF2_ROUNDS_EXPECTED = 260000
MAX_PASSWORD_ATTEMPTS = 5
GENESIS_HASH = "0" * 64

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey,
    )
except ImportError:
    print("[失败] 缺少 cryptography 库，无法验 Ed25519 签名，已退出。",
          file=sys.stderr)
    print("处理：sudo apt install python3-cryptography"
          "，或 python3 -m pip install cryptography，装好再跑。",
          file=sys.stderr)
    raise SystemExit(4)


# ---------------------------------------------------------------------------
# 小工具：编码、canonical JSON、时间
# ---------------------------------------------------------------------------

def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", text or ""):
        raise ValueError("base64url 字符不合法")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# 机器码：与第 1 步 MC1 定版完全一致（来源、占位过滤、组合、哈希）
# ---------------------------------------------------------------------------
_PLACEHOLDERS = {
    "", "none", "n/a", "na", "unknown", "not specified",
    "to be filled by o.e.m.", "to be filled by oem",
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "0123456789", "system serial number", "default string",
}


def _read_text(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="strip")
    except OSError:
        return None


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    v = value.strip().lower()
    if v in _PLACEHOLDERS or len(v) < 4:
        return None
    return v


def compute_local_machine_hash() -> str:
    """现算本机 machine_hash（64 位）。

    自测注入：环境变量 VIZCORE_MACHINE_HASH 设了合法 64 位哈希时用它
    冒充本机，只供在一台机器上模拟 A/B 两机；正常运行不要设。
    """
    injected = os.environ.get("VIZCORE_MACHINE_HASH", "").strip().lower()
    if injected:
        if not re.fullmatch(r"[0-9a-f]{64}", injected):
            raise ValueError("VIZCORE_MACHINE_HASH 不是 64 位小写十六进制")
        return injected
    raw: dict[str, str | None] = {}
    mid = _read_text("/etc/machine-id")
    if mid is None:
        mid = _read_text("/var/lib/dbus/machine-id")
    raw["machine_id"] = mid
    raw["dmi_product_uuid"] = _read_text("/sys/class/dmi/id/product_uuid")
    raw["dmi_product_serial"] = _read_text("/sys/class/dmi/id/product_serial")
    raw["dmi_board_serial"] = _read_text("/sys/class/dmi/id/board_serial")
    present: list[tuple[str, str]] = []
    for name in sorted(raw):
        cleaned = _clean(raw[name])
        if cleaned is not None:
            present.append((name, cleaned))
    strong = [p for p in present
              if p[0] in ("machine_id", "dmi_product_uuid")]
    if not strong:
        raise ValueError(
            "machine_id 与 dmi_product_uuid 都不可用，算不出本机机器码")
    parts = "|".join(f"{name}={value}" for name, value in present)
    normalized = f"vizcore-mc-v1|{parts}"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def machine_code_display(machine_hash: str) -> str:
    head = machine_hash[:32].upper()
    return "MC1-" + "-".join(head[i:i + 4] for i in range(0, len(head), 4))


# ---------------------------------------------------------------------------
# 数据目录、公钥
# ---------------------------------------------------------------------------

def data_dir() -> Path:
    env = os.environ.get("VIZCORE_PLATFORM_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    return Path(__file__).resolve().parent / "platform-data"


def consumed_path(base: Path) -> Path:
    return base / "consumed.jsonl"


def revoked_path(base: Path) -> Path:
    return base / "revoked.jsonl"


def find_public_key(base: Path, explicit: str) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env = os.environ.get("VIZCORE_PUBLIC_KEY", "").strip()
    if env:
        candidates.append(Path(env).expanduser())
    here = Path(__file__).resolve().parent
    candidates += [
        base / "admin_public_key.pem",
        here / "admin_public_key.pem",
        here / "admin-data" / "admin_public_key.pem",
    ]
    for cand in candidates:
        if cand.exists():
            return cand
    return None


def load_public_key(base: Path, explicit: str) -> Ed25519PublicKey:
    path = find_public_key(base, explicit)
    if path is None:
        raise FileNotFoundError(
            "找不到管理员公钥 admin_public_key.pem：先把第 2 步 init 生成的"
            "公钥放到 platform-data/ 或脚本同目录，或用 --public-key 指明。"
            "没有公钥不许跳过验签。")
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"公钥文件 {path} 不是 Ed25519 公钥，拒绝使用。")
    return key


# ---------------------------------------------------------------------------
# 只追加表：已消费（带哈希链）/ 撤销（只追加）
# ---------------------------------------------------------------------------

def _record_hash(prev_hash: str, record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "record_hash"}
    return hashlib.sha256(
        (prev_hash + "|").encode("utf-8") + canonical_json(body)
    ).hexdigest()


def _read_jsonl(path: Path) -> list[dict]:
    """读一个只追加 JSONL 表；不存在返回空表；坏行直接报错，不跳过。"""
    if not path.exists():
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        # 路径被占成目录、没权限等：按状态损坏处理，调用方失败关闭，
        # 不许 traceback，也不许当作空表放行。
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


def _verify_chain(records: list[dict], label: str) -> str | None:
    prev = GENESIS_HASH
    for idx, rec in enumerate(records, start=1):
        if rec.get("seq") != idx:
            return f"{label}第 {idx} 条 seq 不对，链已断。"
        if rec.get("prev_hash") != prev:
            return f"{label}第 {idx} 条 prev_hash 对不上，链已断。"
        if rec.get("record_hash") != _record_hash(prev, rec):
            return f"{label}第 {idx} 条哈希对不上，内容被改过或写坏了。"
        prev = rec["record_hash"]
    return None


def _append_jsonl(path: Path, record: dict, chained: bool) -> dict:
    """追加一条并 fsync 落盘；写不进去抛 OSError，调用方必须失败关闭。"""
    try:
        records = _read_jsonl(path)
    except ValueError as exc:
        raise OSError(str(exc)) from exc
    if chained:
        problem = _verify_chain(records, path.name)
        if problem:
            raise OSError(f"本地状态已有问题，先处理再继续：{problem}")
    record = dict(record)
    if chained:
        prev = records[-1]["record_hash"] if records else GENESIS_HASH
        record["seq"] = len(records) + 1
        record["prev_hash"] = prev
        record["record_hash"] = _record_hash(prev, record)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return record


def read_consumed(base: Path) -> list[dict]:
    records = _read_jsonl(consumed_path(base))
    problem = _verify_chain(records, "已消费表")
    if problem:
        raise ValueError(problem)
    return records


def consumed_serials(base: Path) -> set[str]:
    return {str(r.get("serial", "")) for r in read_consumed(base)}


def append_consumed(base: Path, serial: str, session_id: str,
                    machine_hash: str) -> dict:
    """消费的落盘动作：只记序号/时间/会话编号/机器摘要，不记码全文。"""
    return _append_jsonl(consumed_path(base), {
        "event": "consume",
        "serial": serial,
        "time": now_iso(),
        "session_id": session_id,
        "machine_hash_prefix": machine_hash[:16],
    }, chained=True)


def read_revoked(base: Path) -> list[dict]:
    return _read_jsonl(revoked_path(base))


def revoked_serials(base: Path) -> set[str]:
    return {str(r.get("serial", "")) for r in read_revoked(base)}


def append_revoked(base: Path, serial: str, reason: str,
                   source: str) -> dict:
    return _append_jsonl(revoked_path(base), {
        "event": "revoke_import",
        "serial": serial,
        "time": now_iso(),
        "reason": reason or "",
        "source": source,
    }, chained=False)


# ---------------------------------------------------------------------------
# 注册码解析与校验（第 1、2、3 步）+ 口令校验（第 4 步的校验函数）
# ---------------------------------------------------------------------------
_SERIAL_RE = re.compile(r"^\d{8}-\d{4}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")


class Reject(Exception):
    """验码拒绝：step 是卡住的步号，reason 给操作者看，不泄露多余信息。"""

    def __init__(self, step: int, reason: str):
        super().__init__(reason)
        self.step = step
        self.reason = reason


def parse_and_verify_signature(code: str,
                               public_key: Ed25519PublicKey) -> dict:
    """第 1 步：格式、字段、canonical、签名。任何问题都抛 Reject(step=1)。"""
    text = (code or "").strip()
    parts = text.split(".")
    if len(parts) != 3 or parts[0] != CODE_PREFIX:
        raise Reject(1, "注册码格式不对：应是一行 VZREG1.<payload>.<签名>，"
                        "可能复制不全或已损坏。")
    try:
        payload_bytes = b64url_decode(parts[1])
        signature = b64url_decode(parts[2])
    except (ValueError, Exception) as exc:  # base64 解码失败一律按损坏处理
        raise Reject(1, f"注册码编码解不开，按损坏处理（{exc}）。") from exc
    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Reject(1, "注册码内容不是合法 JSON，按损坏处理。") from exc
    if not isinstance(payload, dict):
        raise Reject(1, "注册码内容不是对象，按损坏处理。")
    if canonical_json(payload) != payload_bytes:
        raise Reject(1, "注册码内容不是 canonical JSON，按损坏/伪造处理。")
    required = {"v", "serial", "machine_hash", "issued_at",
                "launch_allowance", "admin_verifier", "nonce"}
    if set(payload) != required:
        raise Reject(1, "注册码字段不齐或多出未知字段，按伪造处理。")
    if payload["v"] != 1:
        raise Reject(1, f"注册码版本 v={payload['v']} 不受支持，按伪造处理。")
    if not _SERIAL_RE.match(str(payload["serial"])):
        raise Reject(1, "注册码序号格式不对，按伪造处理。")
    if not _HEX64_RE.match(str(payload["machine_hash"])):
        raise Reject(1, "注册码里的 machine_hash 格式不对，按伪造处理。")
    if payload["launch_allowance"] != 1:
        raise Reject(1, "注册码 launch_allowance 不是 1，本步只认一码一次启动。")
    if not _HEX32_RE.match(str(payload["nonce"])):
        raise Reject(1, "注册码 nonce 格式不对，按伪造处理。")
    try:
        datetime.fromisoformat(str(payload["issued_at"]))
    except ValueError as exc:
        raise Reject(1, "注册码 issued_at 不是合法时间，按伪造处理。") from exc
    _parse_admin_verifier(str(payload["admin_verifier"]))  # 格式坏也算第 1 步
    try:
        public_key.verify(signature, payload_bytes)
    except InvalidSignature as exc:
        raise Reject(1, "签名验不过：按伪造或损坏处理，拒绝。") from exc
    return payload


def _parse_admin_verifier(verifier: str) -> tuple[bytes, bytes, int]:
    parts = verifier.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        raise Reject(1, "口令校验值格式不对，按伪造处理。")
    try:
        rounds = int(parts[1])
        salt = b64url_decode(parts[2])
        expected = b64url_decode(parts[3])
    except (ValueError, Exception) as exc:
        raise Reject(1, "口令校验值解不开，按伪造处理。") from exc
    if rounds != PBKDF2_ROUNDS_EXPECTED or len(salt) != 16 \
            or len(expected) != 32:
        raise Reject(1, "口令校验值参数不对，按伪造处理。")
    return salt, expected, rounds


def verify_password(payload: dict, password: str) -> bool:
    """第 4 步的校验函数：PBKDF2 重算后恒时比较。口令原文不落盘。"""
    salt, expected, rounds = _parse_admin_verifier(
        str(payload["admin_verifier"]))
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, rounds, dklen=32)
    return secrets.compare_digest(digest, expected)


def verify_code(base: Path, code: str,
                public_key: Ed25519PublicKey) -> dict:
    """按写死的顺序跑第 1-3 步；全过返回 payload（待批准，未消费）。

    本函数不消费、不问口令。本地状态读不了/链断了抛 ValueError，
    调用方按失败关闭处理（退出码 5），不能当作“没消费过”放行。
    """
    payload = parse_and_verify_signature(code, public_key)          # 第 1 步
    local_hash = compute_local_machine_hash()
    if str(payload["machine_hash"]) != local_hash:                   # 第 2 步
        raise Reject(2, "注册码不是发给这台机器的：机器码对不上，拒绝。"
                        "（不提示差在哪一项硬件上）")
    serial = str(payload["serial"])
    if serial in consumed_serials(base):                             # 第 3 步
        raise Reject(3, f"序号 {serial} 已消费：一码一次启动已用完，"
                        "需要新码时走管理员重新签发。")
    if serial in revoked_serials(base):
        raise Reject(3, f"序号 {serial} 已被撤销，拒绝。"
                        "需要新码时走管理员重新签发。")
    return payload


# ---------------------------------------------------------------------------
# 审计底账接入（第 5 步）：加载同目录 platform-audit.py 的 AuditLedger
# ---------------------------------------------------------------------------
_AUDIT_LEDGER = None
_AUDIT_TRIED = False


def _audit_ledger():
    """懒加载审计底账；找不到/加载失败返回 None（调用方只警告，不假装）。"""
    global _AUDIT_LEDGER, _AUDIT_TRIED
    if _AUDIT_TRIED:
        return _AUDIT_LEDGER
    _AUDIT_TRIED = True
    env_mod = os.environ.get("VIZCORE_AUDIT_MODULE", "").strip()
    here = Path(__file__).resolve().parent
    mod_path = Path(env_mod).expanduser() if env_mod else here / "platform-audit.py"
    if not mod_path.exists():
        print("[审计] 没找到 platform-audit.py，本次事件不会记入审计底账；"
              "把第 5 步工具放到同目录后重跑，验码结果本身不受影响。",
              file=sys.stderr)
        return None
    try:
        spec = importlib.util.spec_from_file_location("platform_audit",
                                                      mod_path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["platform_audit"] = mod
        spec.loader.exec_module(mod)
        _AUDIT_LEDGER = mod.AuditLedger()
    except Exception as exc:  # 加载失败只警告：底账坏了不能拖垮验码本身
        print(f"[审计] 审计底账加载失败，本次事件不会记入底账：{exc}",
              file=sys.stderr)
        _AUDIT_LEDGER = None
    return _AUDIT_LEDGER


def _audit_call(method: str, **kwargs) -> bool:
    """调一个 log_*；落盘成功返回 True，失败明确警告并返回 False。"""
    ledger = _audit_ledger()
    if ledger is None:
        return False
    try:
        getattr(ledger, method)(**kwargs)
        return True
    except Exception as exc:
        print(f"[审计] {method} 没记进审计底账：{exc}"
              "（底账只记真落盘的事件，先修底账再继续）", file=sys.stderr)
        return False


def _actor() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return ""


def _serial_for_audit(code: str) -> str:
    """第 1 步就被拒时，尽力从载荷里取出序号供底账记 rejected。

    取不到或格式不对返回空串（不记）。第 1 步拒绝时签名还没验过，
    这个序号未验真，记进底账时 reason 里会写明。
    """
    try:
        parts = (code or "").strip().split(".")
        if len(parts) != 3:
            return ""
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
        serial = str(payload.get("serial", ""))
        return serial if _SERIAL_RE.match(serial) else ""
    except Exception:
        return ""


def _log_verify_rejected(code: str, rej: "Reject") -> bool:
    serial = _serial_for_audit(code)
    if not serial:
        return False
    reason = rej.reason
    if rej.step == 1:
        reason = f"第 1 步拒绝（序号未验真）：{rej.reason}"
    return _audit_call("log_verify", serial=serial, result="rejected",
                       actor=_actor(), reject_step=rej.step, reason=reason)


def _log_verify_pass(payload: dict) -> bool:
    return _audit_call("log_verify", serial=str(payload["serial"]),
                       result="pass", actor=_actor(),
                       machine_hash=str(payload["machine_hash"]))


# ---------------------------------------------------------------------------
# 本次启动锁定（只活在本进程内存里，进程结束即消失——见文件头口径）
# ---------------------------------------------------------------------------
class LaunchLock:
    def __init__(self) -> None:
        self.failed_attempts = 0
        self.locked = False

    def note_failure(self) -> bool:
        """记一次输错；返回 True 表示这一次输错已达上限、本次启动锁定。"""
        self.failed_attempts += 1
        if self.failed_attempts >= MAX_PASSWORD_ATTEMPTS:
            self.locked = True
        return self.locked


# ---------------------------------------------------------------------------
# 命令：show-machine-code / verify / login / status / 表格管理
# ---------------------------------------------------------------------------

def _load_key_or_exit(base: Path, explicit: str) -> Ed25519PublicKey | None:
    try:
        return load_public_key(base, explicit)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return None


def cmd_show_machine_code() -> int:
    try:
        local_hash = compute_local_machine_hash()
    except ValueError as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    print(f"机器码：    {machine_code_display(local_hash)}")
    print(f"machine_hash：{local_hash}")
    print("把这两行交给管理员发码；不要发送任何原始硬件序列号。")
    return 0


def _ask_code(code_arg: str) -> str:
    if code_arg:
        return code_arg.strip()
    return input("粘贴注册码（一行 VZREG1....）：").strip()


def cmd_verify(base: Path, public_key_arg: str, code_arg: str) -> int:
    public_key = _load_key_or_exit(base, public_key_arg)
    if public_key is None:
        return 4
    code = _ask_code(code_arg)
    try:
        payload = verify_code(base, code, public_key)
    except Reject as rej:
        _log_verify_rejected(code, rej)
        print(f"[拒绝·第 {rej.step} 步] {rej.reason}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"[失败] 本地状态读不了或已损坏，按失败关闭拒绝：{exc}",
              file=sys.stderr)
        return 5
    logged = _log_verify_pass(payload)
    print("验码通过（第 1-3 步全过）：平台已注册，待批准。")
    print(f"  序号：{payload['serial']}")
    print(f"  机器：{machine_code_display(str(payload['machine_hash']))}")
    print("  状态：未消费。只验码不输口令不会烧码；"
          "口令通过打开会话的那一刻才消费（login）。")
    if logged:
        print("  审计：verify 事件已记入审计底账。")
    return 0


def do_login(base: Path, payload: dict, lock: LaunchLock) -> int:
    """第 4 步 + 消费点：口令循环（本进程内计数）→ 通过先落盘消费 → 开会话。

    会话只存在本函数返回值/内存里，不写任何文件；进程结束即消失。
    返回进程退出码：0 通过 / 2 口令始终不对（未达上限但输入结束）/
    3 消费落盘失败 / 6 本次启动已锁定。
    """
    serial = str(payload["serial"])
    if lock.locked:
        print(f"[锁定] 本次启动口令输错已达上限（{MAX_PASSWORD_ATTEMPTS} 次），"
              "这一次不能再试。注册码未消费，重启平台重新走验码即可再试。",
              file=sys.stderr)
        return 6
    while True:
        try:
            password = getpass.getpass(
                "管理员口令（输入不显示）：")
        except EOFError:
            print("[结束] 没收到口令输入，本次未消费。", file=sys.stderr)
            return 2
        if verify_password(payload, password):
            break
        just_locked = lock.note_failure()
        left = MAX_PASSWORD_ATTEMPTS - lock.failed_attempts
        if just_locked:
            print(f"[锁定] 口令连续输错 {MAX_PASSWORD_ATTEMPTS} 次，"
                  "本次启动锁定。注册码未消费，输错已计数；"
                  "重启平台重新走验码即可再试。", file=sys.stderr)
            return 6
        print(f"口令不对，还可再试 {left} 次（输错不消费，但要计数）。")
    # 消费点：口令已通过。先落盘消费，写成功才开会话（失败关闭）。
    session_id = secrets.token_hex(8)
    try:
        saved = append_consumed(base, serial, session_id,
                                str(payload["machine_hash"]))
    except (OSError, ValueError) as exc:
        print(f"[失败] 消费记录写不进去，本次不开会话、不算通过：{exc}",
              file=sys.stderr)
        print("处理：确认 platform-data/ 可写、磁盘有空间，修好后重新 login。",
              file=sys.stderr)
        return 3
    # 消费已落盘，再记审计 consume。本步只钉消费点、不冒充批准，
    # 所以不写 approve（approve 由第 4 步会话工具在批准打开时记）。
    logged = _audit_call("log_consume", serial=serial,
                         session_id=session_id,
                         machine_hash=str(payload["machine_hash"]))
    print("口令通过，已消费并打开会话（消费点在此刻）。")
    print(f"  序号：{serial}（已消费表第 {saved['seq']} 条，哈希链已续上）")
    if logged:
        print("  审计：consume 事件已记入审计底账。")
    print(f"  会话编号：{session_id}（只在内存里，进程结束即消失，"
          "下次启动要新码）")
    print("  注意：整场批准/目标锁定是第 4 步，本步只钉死消费点，"
          "不冒充批准已实现。")
    return 0


def cmd_login(base: Path, public_key_arg: str, code_arg: str,
              lock: LaunchLock) -> int:
    public_key = _load_key_or_exit(base, public_key_arg)
    if public_key is None:
        return 4
    code = _ask_code(code_arg)
    try:
        payload = verify_code(base, code, public_key)
    except Reject as rej:
        _log_verify_rejected(code, rej)
        print(f"[拒绝·第 {rej.step} 步] {rej.reason}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"[失败] 本地状态读不了或已损坏，按失败关闭拒绝：{exc}",
              file=sys.stderr)
        return 5
    _log_verify_pass(payload)
    print(f"验码通过（第 1-3 步），序号 {payload['serial']} 待批准，"
          "现在输口令：")
    return do_login(base, payload, lock)


def cmd_status(base: Path, public_key_arg: str) -> int:
    try:
        local_hash = compute_local_machine_hash()
        print(f"本机机器码：{machine_code_display(local_hash)}")
        print(f"machine_hash：{local_hash}")
    except ValueError as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    key_path = find_public_key(base, public_key_arg)
    print(f"公钥：{key_path if key_path else '未找到（验码会报错退出）'}")
    try:
        consumed = read_consumed(base)
        print(f"已消费：{len(consumed)} 个序号"
              + ("（" + "、".join(str(r['serial']) for r in consumed) + "）"
                 if consumed else ""))
    except ValueError as exc:
        print(f"[失败] 已消费表已损坏：{exc}", file=sys.stderr)
        return 5
    try:
        revoked = read_revoked(base)
    except ValueError as exc:
        print(f"[失败] 撤销表已损坏：{exc}", file=sys.stderr)
        return 5
    print(f"已撤销（本机撤销表）：{len(revoked)} 个序号"
          + ("（" + "、".join(str(r['serial']) for r in revoked) + "）"
             if revoked else ""))
    print(f"口令输错上限：{MAX_PASSWORD_ATTEMPTS} 次（本次启动内计数，"
          "锁定只活在本进程内存里）")
    return 0


def cmd_list_consumed(base: Path) -> int:
    try:
        records = read_consumed(base)
    except ValueError as exc:
        print(f"[失败] 已消费表已损坏：{exc}", file=sys.stderr)
        return 5
    if not records:
        print("已消费表是空的：还没有任何注册码被消费。")
        return 0
    print("已消费记录（只存序号，不存注册码全文）：")
    for r in records:
        print(f"  {r.get('serial')}  消费 {r.get('time')}"
              f"  会话 {r.get('session_id')}")
    print(f"共 {len(records)} 条，哈希链完整。"
          "消费记录只能追加，不能改回未消费；补发走管理员新序号。")
    return 0


def cmd_list_revoked(base: Path) -> int:
    try:
        records = read_revoked(base)
    except ValueError as exc:
        print(f"[失败] 撤销表已损坏：{exc}", file=sys.stderr)
        return 5
    if not records:
        print("本机撤销表是空的：还没有录入任何撤销序号。")
        return 0
    print("本机撤销表（验码第 3 步对照它拒绝）：")
    for r in records:
        print(f"  {r.get('serial')}  录入 {r.get('time')}"
              f"  来源 {r.get('source')}  原因 {r.get('reason')}")
    return 0


def cmd_import_revoked(base: Path, serial: str, reason: str) -> int:
    serial = (serial or "").strip()
    if not serial:
        serial = input("录入要加入撤销表的序号（如 20261128-0001）：").strip()
    if not _SERIAL_RE.match(serial):
        print("[拒绝] 序号格式不对，应是 YYYYMMDD-NNNN。", file=sys.stderr)
        return 2
    try:
        already = revoked_serials(base)
    except ValueError as exc:
        print(f"[失败] 撤销表已损坏：{exc}", file=sys.stderr)
        return 5
    if serial in already:
        print(f"[拒绝] 序号 {serial} 已在本机撤销表里，不重复录入。",
              file=sys.stderr)
        return 2
    reason = (reason or "").strip()
    try:
        append_revoked(base, serial, reason, source="manual-import")
    except (OSError, ValueError) as exc:
        print(f"[失败] 撤销表写不进去，本次录入不生效：{exc}",
              file=sys.stderr)
        return 3
    if _audit_call("log_revoke", serial=serial,
                   reason=reason or "手工录入撤销表（未填原因）",
                   actor=_actor(), source="manual-import"):
        print("  审计：revoke 事件已记入审计底账。")
    print(f"已录入撤销表：序号 {serial}。之后验码第 3 步会拒绝它。")
    return 0


def cmd_sync_revoked(base: Path, from_path: str) -> int:
    """从管理员签发日志导入 revoke 事件到本机撤销表（离线传递的正路）。

    只导入日志里 event=revoke 的序号；导入前先按管理员侧同样的
    哈希链规则粗验一遍日志，链断了拒绝导入，不拿坏日志当依据。
    """
    src = Path(from_path).expanduser() if from_path else None
    if src is None:
        here = Path(__file__).resolve().parent
        src = here / "admin-data" / "issuance_log.jsonl"
    if not src.exists():
        print(f"[失败] 找不到管理员签发日志 {src}，没法导入撤销。",
              file=sys.stderr)
        return 4
    try:
        records = _read_jsonl(src)
    except ValueError as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    problem = _verify_chain(records, "管理员签发日志")
    if problem:
        print(f"[失败] 管理员签发日志哈希链有问题，拒绝导入：{problem}",
              file=sys.stderr)
        return 5
    try:
        already = revoked_serials(base)
    except ValueError as exc:
        print(f"[失败] 本机撤销表已损坏：{exc}", file=sys.stderr)
        return 5
    imported, skipped = 0, 0
    for rec in records:
        if rec.get("event") != "revoke":
            continue
        serial = str(rec.get("serial", ""))
        if not _SERIAL_RE.match(serial) or serial in already:
            skipped += 1
            continue
        try:
            append_revoked(base, serial, str(rec.get("reason", "")),
                           source=f"admin-log:{src.name}")
        except (OSError, ValueError) as exc:
            print(f"[失败] 撤销表写不进去，导入中断：{exc}",
                  file=sys.stderr)
            return 3
        _audit_call("log_revoke", serial=serial,
                    reason=str(rec.get("reason", "")) or "管理员日志撤销",
                    actor=_actor(), source=f"admin-log:{src.name}")
        already.add(serial)
        imported += 1
    print(f"撤销导入完成：新录入 {imported} 个，已在表里/无效跳过 {skipped} 个。")
    return 0


# ---------------------------------------------------------------------------
# 自检（逻辑级，临时目录）：真签名 + 审计 verify/consume 落盘核对
# ---------------------------------------------------------------------------

def cmd_selftest() -> int:
    """不碰真实数据目录/真实底账：临时目录里生成密钥、签一个真码，
    走 cmd_verify（通过/篡改/错机器）和 do_login（消费），再核对
    审计底账里 verify/consume 是否落盘、哈希链是否完整、秘密是否缺席。
    需要同目录有 platform-audit.py（或设 VIZCORE_AUDIT_MODULE）。"""
    global _AUDIT_LEDGER, _AUDIT_TRIED
    import tempfile
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )
    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    serial = "20261128-9001"
    fake_hash = "a3b0b7c2" + "0" * 56
    password = "selftest-password"
    env_keys = ("VIZCORE_PLATFORM_DIR", "VIZCORE_MACHINE_HASH",
                "VIZCORE_AUDIT_PATH")
    saved_env = {k: os.environ.get(k) for k in env_keys}
    saved_getpass = getpass.getpass
    with tempfile.TemporaryDirectory() as td:
        pdata = Path(td) / "platform-data"
        pdata.mkdir(parents=True)
        audit_path = pdata / "audit_log.jsonl"
        os.environ["VIZCORE_PLATFORM_DIR"] = str(pdata)
        os.environ["VIZCORE_MACHINE_HASH"] = fake_hash
        os.environ["VIZCORE_AUDIT_PATH"] = str(audit_path)
        _AUDIT_LEDGER, _AUDIT_TRIED = None, False
        try:
            priv = Ed25519PrivateKey.generate()
            (pdata / "admin_public_key.pem").write_bytes(
                priv.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo))
            salt = secrets.token_bytes(16)
            digest = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                         salt, PBKDF2_ROUNDS_EXPECTED,
                                         dklen=32)
            verifier = (f"pbkdf2_sha256${PBKDF2_ROUNDS_EXPECTED}$"
                        f"{b64url_encode(salt)}${b64url_encode(digest)}")
            payload = {"v": 1, "serial": serial, "machine_hash": fake_hash,
                       "issued_at": now_iso(), "launch_allowance": 1,
                       "admin_verifier": verifier,
                       "nonce": secrets.token_hex(16)}
            body = canonical_json(payload)
            code = (f"{CODE_PREFIX}.{b64url_encode(body)}."
                    f"{b64url_encode(priv.sign(body))}")
            base = data_dir()
            check("验码通过返回 0", cmd_verify(base, "", code) == 0)
            ledger = _audit_ledger()
            check("审计底账可加载", ledger is not None)
            recs = ledger.records() if ledger else []
            check("verify pass 已落盘",
                  any(r.get("event") == "verify"
                      and r.get("result") == "pass"
                      and r.get("serial") == serial for r in recs))
            head, mid, sig = code.split(".")
            bad_code = ".".join([head, mid,
                                 ("A" if sig[0] != "A" else "B") + sig[1:]])
            check("篡改签名验码拒绝", cmd_verify(base, "", bad_code) == 2)
            recs = ledger.records() if ledger else []
            check("verify rejected（第 1 步）已落盘",
                  any(r.get("event") == "verify"
                      and r.get("result") == "rejected"
                      and r.get("reject_step") == 1 for r in recs))
            os.environ["VIZCORE_MACHINE_HASH"] = "b" * 64
            check("错机器验码拒绝", cmd_verify(base, "", code) == 2)
            os.environ["VIZCORE_MACHINE_HASH"] = fake_hash
            recs = ledger.records() if ledger else []
            check("verify rejected（第 2 步）已落盘",
                  any(r.get("event") == "verify"
                      and r.get("result") == "rejected"
                      and r.get("reject_step") == 2 for r in recs))
            getpass.getpass = lambda prompt="": password
            pub = load_public_key(base, "")
            payload2 = verify_code(base, code, pub)
            check("login 消费返回 0",
                  do_login(base, payload2, LaunchLock()) == 0)
            getpass.getpass = saved_getpass
            recs = ledger.records() if ledger else []
            check("consume 已落盘",
                  any(r.get("event") == "consume"
                      and r.get("serial") == serial for r in recs))
            check("已消费表含该序号", serial in consumed_serials(base))
            mod = sys.modules.get("platform_audit")
            check("审计哈希链完整",
                  mod is not None and mod.verify_chain(recs) is None)
            text = audit_path.read_text(encoding="utf-8")
            check("底账无注册码/口令/校验值",
                  code not in text and password not in text
                  and verifier not in text)
        finally:
            getpass.getpass = saved_getpass
            for key, val in saved_env.items():
                if val is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = val
            _AUDIT_LEDGER, _AUDIT_TRIED = None, False
    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过"
          + (f"，失败：{failed}" if failed else "。"))
    print("未覆盖：Kali 实机真实码全流程、真实撤销日志同步落盘。")
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# 菜单模式 + 命令行入口（菜单模式是一个“本次启动”：锁定计数在进程内）
# ---------------------------------------------------------------------------

def menu(base: Path, public_key_arg: str) -> int:
    lock = LaunchLock()
    print("=== 共用核心 · 平台侧验码与消费（第 3 步）===")
    print("这是运行侧入口：只能验码、不能发码。"
          "菜单进程活着就是同一次启动，输错锁定只在这个进程内算。")
    while True:
        print()
        print("  1  看本机机器码")
        print("  2  验码（只验不消费）")
        print("  3  输口令打开会话（login，口令通过即消费）")
        print("  4  看状态（已消费 / 已撤销 / 公钥）")
        print("  5  查已消费记录")
        print("  6  查本机撤销表")
        print("  7  录入撤销序号")
        print("  8  从管理员签发日志导入撤销")
        print("  9  自检（临时目录，含审计落盘核对）")
        print("  0  退出（会话与锁定随进程结束消失）")
        try:
            choice = input("选一项：").strip()
        except EOFError:
            return 0
        if choice == "0":
            return 0
        elif choice == "1":
            cmd_show_machine_code()
        elif choice == "2":
            cmd_verify(base, public_key_arg, "")
        elif choice == "3":
            cmd_login(base, public_key_arg, "", lock)
        elif choice == "4":
            cmd_status(base, public_key_arg)
        elif choice == "5":
            cmd_list_consumed(base)
        elif choice == "6":
            cmd_list_revoked(base)
        elif choice == "7":
            serial = input("序号：").strip()
            reason = input("原因（可空）：").strip()
            cmd_import_revoked(base, serial, reason)
        elif choice == "8":
            cmd_sync_revoked(base, "")
        elif choice == "9":
            cmd_selftest()
        else:
            print("没有这一项，输 0 到 9 的数字。")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="共用核心第 3 步：平台侧验码与消费（只能验、不能发）")
    ap.add_argument("--public-key", default="",
                    help="管理员公钥 PEM 路径（默认按文件头顺序自动找）")
    sub = ap.add_subparsers(dest="command")
    sub.add_parser("show-machine-code", help="显示本机机器码")
    p_verify = sub.add_parser("verify", help="只验码（第 1-3 步，不消费）")
    p_verify.add_argument("--code", default="", help="注册码一行")
    p_login = sub.add_parser("login", help="验码 + 输口令，通过即消费")
    p_login.add_argument("--code", default="", help="注册码一行")
    sub.add_parser("status", help="看本机状态汇总")
    sub.add_parser("list-consumed", help="查已消费记录")
    sub.add_parser("list-revoked", help="查本机撤销表")
    p_imp = sub.add_parser("import-revoked", help="手工录入一个撤销序号")
    p_imp.add_argument("--serial", default="", help="要撤销的序号")
    p_imp.add_argument("--reason", default="", help="撤销原因")
    p_sync = sub.add_parser("sync-revoked",
                            help="从管理员签发日志导入撤销事件")
    p_sync.add_argument("--from", dest="from_path", default="",
                        help="管理员签发日志 issuance_log.jsonl 路径")
    sub.add_parser("selftest", help="逻辑自检（临时目录，含审计落盘核对）")
    args = ap.parse_args(argv)

    base = data_dir()
    if args.command is None:
        return menu(base, args.public_key)
    if args.command == "show-machine-code":
        return cmd_show_machine_code()
    if args.command == "verify":
        return cmd_verify(base, args.public_key, args.code)
    if args.command == "login":
        return cmd_login(base, args.public_key, args.code, LaunchLock())
    if args.command == "status":
        return cmd_status(base, args.public_key)
    if args.command == "list-consumed":
        return cmd_list_consumed(base)
    if args.command == "list-revoked":
        return cmd_list_revoked(base)
    if args.command == "import-revoked":
        return cmd_import_revoked(base, args.serial, args.reason)
    if args.command == "sync-revoked":
        return cmd_sync_revoked(base, args.from_path)
    if args.command == "selftest":
        return cmd_selftest()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
