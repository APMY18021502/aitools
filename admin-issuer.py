#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
共用核心第 2 步：管理员签发工具（admin-issuer.py）

归属：职业平台共用核心。WiFi 只是第一个接入方，本文件不写任何 WiFi 逻辑。
本文件只做第 2 步：管理员功能。与操作员平台是两个入口——
本工具能发码，运行中的平台只能验码、不能发码（私钥只在本工具一侧）。

功能（最小实现，不多做）：
  init            生成管理员 Ed25519 密钥对（私钥只留本机，0600）
  issue           录入机器码、定本次口令、签发注册码（一码一次启动）
  revoke          按序号撤销未用码（要写原因）
  list            查签发记录（序号 / 机器 / 状态 / 时间）
  verify-chain    校验签发日志的哈希链有没有断、被改
  show-public-key 打印公钥（第 3 步给运行侧验码用，只验不发）

最硬的一条（第一版就有，不许绕）：
  签发先写日志，写成功（落盘 fsync）之后才显示注册码；
  日志写不进去就不发码，注册码一个字也不显示。

怎么跑（在 /media/data/ai tools 里，命令一样）：
  python3 admin-issuer.py                  # 无参数 = 菜单模式
  python3 admin-issuer.py init
  python3 admin-issuer.py issue
  python3 admin-issuer.py revoke --serial 20261128-0001 --reason "发错机器"
  python3 admin-issuer.py list
  python3 admin-issuer.py list --json
  python3 admin-issuer.py verify-chain

依赖：Python 3 + cryptography 库（只用它做 Ed25519 签名）。
  缺了会直接报错退出，不会降级成别的签名方式。安装任选其一：
    sudo apt install python3-cryptography
    python3 -m pip install cryptography

数据放在哪（默认脚本同目录的 admin-data/，可用环境变量改）：
  VIZCORE_ADMIN_DIR=/path/to/dir python3 admin-issuer.py ...
  admin-data/
    admin_private_key.pem   管理员私钥，权限 0600，丢了就再也发不了码
    admin_public_key.pem    公钥，可公开，第 3 步交给运行侧
    issuance_log.jsonl      签发日志，只追加，带哈希链；不存注册码全文、
                            不存口令原文，只记序号和机器摘要

注册码格式沿用第 1 步定版 v1，不许在本步改字段：
  VZREG1.<base64url(payload_json)>.<base64url(Ed25519 签名)>
  payload = v / serial / machine_hash / issued_at /
            launch_allowance=1 / admin_verifier / nonce
  admin_verifier = pbkdf2_sha256$260000$<salt_b64url>$<hash_b64url>
  口令原文只在内存里参与计算，不落盘、不进日志、不进注册码明文。

录入机器码时注意：第 1 步探针显示的 MC1-... 只是 machine_hash 的
前 32 位展示形，注册码绑的是全量 64 位 machine_hash。所以发码时
两个都要（探针输出里都有）：工具会交叉核对，对不上直接拒绝发码，
不会拿截断的展示形去绑码。
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import secrets
import sys
from datetime import datetime
from pathlib import Path

CODE_PREFIX = "VZREG1"
PBKDF2_ROUNDS = 260000
PASSWORD_MIN_LEN = 8
GENESIS_HASH = "0" * 64

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
except ImportError:
    print("[失败] 缺少 cryptography 库，无法做 Ed25519 签名，已退出。",
          file=sys.stderr)
    print("处理：sudo apt install python3-cryptography"
          "，或 python3 -m pip install cryptography，装好再跑。",
          file=sys.stderr)
    raise SystemExit(4)


# ---------------------------------------------------------------------------
# 小工具：编码、口令校验值、机器码校验
# ---------------------------------------------------------------------------

def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def make_admin_verifier(password: str) -> str:
    """口令 -> pbkdf2 校验值（第 1 步定版格式）。口令原文不外传。"""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS, dklen=32)
    return (f"pbkdf2_sha256${PBKDF2_ROUNDS}$"
            f"{b64url_encode(salt)}${b64url_encode(digest)}")


_MACHINE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MACHINE_CODE_RE = re.compile(r"^MC1-(?:[0-9A-F]{4}-){7}[0-9A-F]{4}$")


def machine_code_display(machine_hash: str) -> str:
    """由全量 machine_hash 还原 MC1-... 展示形（与第 1 步规则一致）。"""
    head = machine_hash[:32].upper()
    return "MC1-" + "-".join(head[i:i + 4] for i in range(0, len(head), 4))


def validate_machine(machine_hash: str, machine_code: str) -> str | None:
    """校验管理员录入的机器信息；通过返回 None，否则返回错误说明。"""
    mh = (machine_hash or "").strip().lower()
    if not _MACHINE_HASH_RE.match(mh):
        return ("machine_hash 必须是 64 位小写十六进制"
                "（第 1 步探针输出里 machine_hash 那一行），"
                f"收到的是 {len(mh)} 个字符。")
    mc = (machine_code or "").strip().upper()
    if mc:
        if not _MACHINE_CODE_RE.match(mc):
            return "机器码展示形格式不对，应是 MC1-XXXX-...（共 8 组 4 位）。"
        if mc != machine_code_display(mh):
            return ("机器码展示形和 machine_hash 对不上：展示形应是 "
                    f"{machine_code_display(mh)}，收到 {mc}。"
                    "两个可能抄自不同机器，已拒绝发码。")
    return None


def ask_password() -> str:
    """定本次口令：掩码输入两次，一致且够长才过。口令不回显、不落盘。"""
    while True:
        pw1 = getpass.getpass("定本次管理员口令（至少 "
                              f"{PASSWORD_MIN_LEN} 位，输入不显示）：")
        if len(pw1) < PASSWORD_MIN_LEN:
            print(f"口令太短，至少 {PASSWORD_MIN_LEN} 位，重输。")
            continue
        pw2 = getpass.getpass("再输一次确认：")
        if pw1 != pw2:
            print("两次不一致，重输。")
            continue
        return pw1


# ---------------------------------------------------------------------------
# 数据目录与签发日志（只追加 + 哈希链）
# ---------------------------------------------------------------------------

def data_dir() -> Path:
    env = os.environ.get("VIZCORE_ADMIN_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    return Path(__file__).resolve().parent / "admin-data"


def key_paths(base: Path) -> tuple[Path, Path]:
    return base / "admin_private_key.pem", base / "admin_public_key.pem"


def log_path(base: Path) -> Path:
    return base / "issuance_log.jsonl"


def _record_hash(prev_hash: str, record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "record_hash"}
    return hashlib.sha256(
        (prev_hash + "|").encode("utf-8") + canonical_json(body)
    ).hexdigest()


def read_log(base: Path) -> list[dict]:
    """读全部日志记录；文件不存在返回空表。坏行直接报错，不跳过。"""
    path = log_path(base)
    if not path.exists():
        return []
    records: list[dict] = []
    for lineno, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"签发日志第 {lineno} 行不是合法 JSON：{exc}")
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


def append_log(base: Path, record: dict) -> dict:
    """把一条记录追加进日志并 fsync 落盘。写不进去就抛 OSError。

    这是签发的命门：调用方必须先走完这一步、拿到成功返回，
    才许把注册码显示出来。抛错时调用方不许发码。
    """
    try:
        records = read_log(base)
    except ValueError as exc:
        raise OSError(str(exc)) from exc
    problem = verify_chain(records)
    if problem:
        raise OSError(f"签发日志哈希链已有问题，先处理再发码：{problem}")
    prev = records[-1]["record_hash"] if records else GENESIS_HASH
    record = dict(record)
    record["seq"] = len(records) + 1
    record["prev_hash"] = prev
    record["record_hash"] = _record_hash(prev, record)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    base.mkdir(parents=True, exist_ok=True)
    with open(log_path(base), "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return record


# ---------------------------------------------------------------------------
# 密钥：init / 加载
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def cmd_init(base: Path, issuer: str) -> int:
    priv_path, pub_path = key_paths(base)
    if priv_path.exists() or pub_path.exists():
        print("[拒绝] 密钥已存在，不覆盖。重建密钥会让之前发的码全部验不过；"
              "真要重建，先把 admin-data 改名备份，再跑 init。",
              file=sys.stderr)
        return 2
    base.mkdir(parents=True, exist_ok=True)
    private_key = Ed25519PrivateKey.generate()
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption())
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo)
    # 先写公钥，再以 0600 独占创建私钥；私钥写失败则删掉公钥，不留半套。
    pub_path.write_bytes(pub_pem)
    try:
        fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(priv_pem)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pub_path.unlink(missing_ok=True)
        raise
    raw_pub = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)
    fingerprint = hashlib.sha256(raw_pub).hexdigest()
    try:
        append_log(base, {"event": "key_init", "time": now_iso(),
                          "issuer": issuer,
                          "public_key_fingerprint": fingerprint})
    except OSError as exc:
        print(f"[警告] 密钥已生成，但 key_init 没写进日志：{exc}",
              file=sys.stderr)
    print("管理员密钥已生成：")
    print(f"  私钥（只留本机，别外发）：{priv_path}")
    print(f"  公钥（第 3 步给运行侧）：{pub_path}")
    print(f"  公钥指纹：{fingerprint}")
    print("下一步：跑 issue 发第一个码。")
    return 0


def load_private_key(base: Path) -> Ed25519PrivateKey:
    priv_path, _ = key_paths(base)
    if not priv_path.exists():
        raise FileNotFoundError(
            f"找不到管理员私钥 {priv_path}，先跑 init 生成密钥。")
    key = serialization.load_pem_private_key(
        priv_path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("私钥文件不是 Ed25519 密钥，拒绝使用。")
    return key


# ---------------------------------------------------------------------------
# 签发：先写日志，写成功才显示注册码
# ---------------------------------------------------------------------------

def next_serial(records: list[dict], today: str) -> str:
    count = sum(1 for r in records
                if r.get("event") == "issue"
                and str(r.get("serial", "")).startswith(today + "-"))
    return f"{today}-{count + 1:04d}"


def cmd_issue(base: Path, issuer: str,
              machine_hash: str, machine_code: str,
              note: str) -> int:
    if not machine_hash:
        machine_hash = input(
            "录入 machine_hash（探针输出的 64 位那一行）：").strip()
    if not machine_code:
        machine_code = input(
            "录入机器码展示形 MC1-...（可直接回车跳过，"
            "但建议录入做交叉核对）：").strip()
    problem = validate_machine(machine_hash, machine_code)
    if problem:
        print(f"[拒绝] {problem}", file=sys.stderr)
        return 2
    machine_hash = machine_hash.strip().lower()

    try:
        private_key = load_private_key(base)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 4

    password = ask_password()
    issued_at = now_iso()
    today = datetime.now().astimezone().strftime("%Y%m%d")
    try:
        existing = read_log(base)
    except ValueError as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    except OSError as exc:
        print(f"[失败] 签发日志读不了，本次不发码：{exc}", file=sys.stderr)
        return 3
    serial = next_serial(existing, today)
    payload = {
        "v": 1,
        "serial": serial,
        "machine_hash": machine_hash,
        "issued_at": issued_at,
        "launch_allowance": 1,
        "admin_verifier": make_admin_verifier(password),
        "nonce": secrets.token_hex(16),
    }
    # 注册码只在内存里拼出来；日志没落盘之前，一个字都不许显示。
    payload_bytes = canonical_json(payload)
    signature = private_key.sign(payload_bytes)
    reg_code = (f"{CODE_PREFIX}.{b64url_encode(payload_bytes)}"
                f".{b64url_encode(signature)}")

    log_record = {
        "event": "issue",
        "time": issued_at,
        "issuer": issuer,
        "serial": serial,
        "machine_code": machine_code_display(machine_hash),
        "machine_hash_prefix": machine_hash[:16],
        "launch_allowance": 1,
        "admin_verifier_set": True,
        "note": note or "",
        "result": "issued",
    }
    try:
        saved = append_log(base, log_record)
    except OSError as exc:
        # 命门：日志写不进去就不发码，内存里的码直接丢弃。
        print(f"[失败] 签发日志写入失败，本次不发码：{exc}",
              file=sys.stderr)
        print("处理：确认数据目录可写、磁盘有空间，修好后重新跑 issue。",
              file=sys.stderr)
        return 3

    print("签发成功（已先写入签发日志"
          f"第 {saved['seq']} 条，哈希链已续上）。")
    print(f"  序号：{serial}")
    print(f"  机器：{machine_code_display(machine_hash)}")
    print(f"  时效：一码一次启动（launch_allowance=1）")
    print("  注册码（一行，交给操作者；不要和口令放同一条消息发）：")
    print(reg_code)
    print("  口令是你刚才定的那个，只活这一次启动，码消费/撤销后同时失效。")
    return 0


# ---------------------------------------------------------------------------
# 撤销 / 查记录 / 验链 / 公钥
# ---------------------------------------------------------------------------

def issuance_status(records: list[dict]) -> dict[str, dict]:
    """按序号汇总每个码的当前状态：issued / revoked。"""
    status: dict[str, dict] = {}
    for rec in records:
        if rec.get("event") == "issue":
            status[rec["serial"]] = {
                "serial": rec["serial"],
                "machine_code": rec.get("machine_code", ""),
                "machine_hash_prefix": rec.get("machine_hash_prefix", ""),
                "issued_at": rec.get("time", ""),
                "issuer": rec.get("issuer", ""),
                "note": rec.get("note", ""),
                "status": "issued",
                "revoked_at": "", "revoke_reason": "",
            }
        elif rec.get("event") == "revoke":
            entry = status.get(rec.get("serial", ""))
            if entry is not None:
                entry["status"] = "revoked"
                entry["revoked_at"] = rec.get("time", "")
                entry["revoke_reason"] = rec.get("reason", "")
    return status


def cmd_revoke(base: Path, issuer: str, serial: str, reason: str) -> int:
    serial = (serial or "").strip()
    reason = (reason or "").strip()
    if not serial:
        serial = input("录入要撤销的序号（如 20261128-0001）：").strip()
    if not reason:
        reason = input("撤销原因（必填，会写进日志）：").strip()
    if not serial or not reason:
        print("[拒绝] 序号和撤销原因都必填。", file=sys.stderr)
        return 2
    try:
        records = read_log(base)
    except (ValueError, OSError) as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    status = issuance_status(records)
    entry = status.get(serial)
    if entry is None:
        print(f"[拒绝] 日志里没有序号 {serial}，没有可撤销的码。",
              file=sys.stderr)
        return 2
    if entry["status"] == "revoked":
        print(f"[拒绝] 序号 {serial} 已经撤销过了，不重复撤销。",
              file=sys.stderr)
        return 2
    try:
        saved = append_log(base, {
            "event": "revoke", "time": now_iso(), "issuer": issuer,
            "serial": serial, "reason": reason, "result": "revoked"})
    except OSError as exc:
        print(f"[失败] 撤销没写进日志，本次撤销不生效：{exc}",
              file=sys.stderr)
        return 3
    print(f"已撤销：序号 {serial}（日志第 {saved['seq']} 条）。")
    print("注意：撤销要等运行侧拿到撤销信息才拦得住——"
          "第 3 步验码时会对照撤销表，本步先把撤销事实记死在日志里。")
    return 0


def cmd_list(base: Path, as_json: bool, serial_filter: str) -> int:
    try:
        records = read_log(base)
    except (ValueError, OSError) as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    problem = verify_chain(records)
    status = issuance_status(records)
    rows = [status[k] for k in sorted(status)]
    if serial_filter:
        rows = [r for r in rows if r["serial"] == serial_filter.strip()]
    if as_json:
        print(json.dumps(
            {"chain_ok": problem is None, "chain_problem": problem,
             "records": rows}, ensure_ascii=False, indent=2))
        return 0 if problem is None else 5
    if problem:
        print(f"[警告] 签发日志哈希链有问题：{problem}")
    if not rows:
        print("暂无签发记录。")
        return 0
    print("签发记录（状态：issued=已签发未撤销 / revoked=已撤销）：")
    for r in rows:
        line = (f"  {r['serial']}  {r['status']:<8} "
                f"{r['machine_code']}  签发 {r['issued_at']}"
                f"  签发人 {r['issuer']}")
        if r["note"]:
            line += f"  备注 {r['note']}"
        print(line)
        if r["status"] == "revoked":
            print(f"      撤销 {r['revoked_at']}  原因 {r['revoke_reason']}")
    print(f"共 {len(rows)} 个码。注册码全文和口令原文不在日志里，"
          "丢码只能重新签发。")
    return 0


def cmd_verify_chain(base: Path) -> int:
    try:
        records = read_log(base)
    except (ValueError, OSError) as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        return 5
    problem = verify_chain(records)
    if problem:
        print(f"[失败] 签发日志哈希链不通过：{problem}", file=sys.stderr)
        return 5
    print(f"签发日志哈希链完整：共 {len(records)} 条记录，"
          "序号连续、哈希逐条对得上。")
    return 0


def cmd_show_public_key(base: Path) -> int:
    _, pub_path = key_paths(base)
    if not pub_path.exists():
        print(f"[失败] 找不到公钥 {pub_path}，先跑 init。", file=sys.stderr)
        return 4
    pem = pub_path.read_text(encoding="utf-8")
    print(pem, end="" if pem.endswith("\n") else "\n")
    try:
        key = serialization.load_pem_public_key(pem.encode("utf-8"))
        raw = key.public_bytes(serialization.Encoding.Raw,
                               serialization.PublicFormat.Raw)
        print(f"公钥指纹（SHA-256）：{hashlib.sha256(raw).hexdigest()}")
    except (ValueError, TypeError):
        pass
    print("这把公钥第 3 步交给运行侧：运行侧只能验码，不能发码。")
    return 0


# ---------------------------------------------------------------------------
# 菜单模式 + 命令行入口
# ---------------------------------------------------------------------------

def menu(base: Path, issuer: str) -> int:
    print("=== 共用核心 · 管理员功能（第 2 步）===")
    print("这是管理员入口，和操作员平台分开；发码先写日志，写不进不发码。")
    while True:
        print()
        print("  1  初始化密钥（第一次用才跑）")
        print("  2  签发注册码")
        print("  3  撤销注册码")
        print("  4  查签发记录")
        print("  5  校验签发日志哈希链")
        print("  6  看公钥")
        print("  0  退出")
        choice = input("选一项：").strip()
        try:
            if choice == "0":
                return 0
            elif choice == "1":
                cmd_init(base, issuer)
            elif choice == "2":
                cmd_issue(base, issuer, "", "", "")
            elif choice == "3":
                cmd_revoke(base, issuer, "", "")
            elif choice == "4":
                cmd_list(base, False, "")
            elif choice == "5":
                cmd_verify_chain(base)
            elif choice == "6":
                cmd_show_public_key(base)
            else:
                print("没有这一项，输 0 到 6 的数字。")
        except (OSError, ValueError) as exc:
            print(f"[失败] {exc}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="共用核心第 2 步：管理员签发工具（发码/撤销/查记录）")
    ap.add_argument("--issuer", default=getpass.getuser(),
                    help="签发人名字，写进日志（默认当前系统用户名）")
    sub = ap.add_subparsers(dest="command")
    sub.add_parser("init", help="生成管理员密钥对")
    p_issue = sub.add_parser("issue", help="签发注册码")
    p_issue.add_argument("--machine-hash", default="",
                         help="目标机器 machine_hash（64 位十六进制）")
    p_issue.add_argument("--machine-code", default="",
                         help="目标机器码展示形 MC1-...（交叉核对用）")
    p_issue.add_argument("--note", default="",
                         help="备注，如哪台机器/给谁，写进日志")
    p_revoke = sub.add_parser("revoke", help="按序号撤销未用码")
    p_revoke.add_argument("--serial", default="", help="要撤销的序号")
    p_revoke.add_argument("--reason", default="", help="撤销原因（必填）")
    p_list = sub.add_parser("list", help="查签发记录")
    p_list.add_argument("--json", action="store_true", help="JSON 输出")
    p_list.add_argument("--serial", default="", help="只看某个序号")
    sub.add_parser("verify-chain", help="校验签发日志哈希链")
    sub.add_parser("show-public-key", help="打印公钥")
    args = ap.parse_args(argv)

    base = data_dir()
    if args.command is None:
        return menu(base, args.issuer)
    if args.command == "init":
        return cmd_init(base, args.issuer)
    if args.command == "issue":
        return cmd_issue(base, args.issuer, args.machine_hash,
                         args.machine_code, args.note)
    if args.command == "revoke":
        return cmd_revoke(base, args.issuer, args.serial, args.reason)
    if args.command == "list":
        return cmd_list(base, args.json, args.serial)
    if args.command == "verify-chain":
        return cmd_verify_chain(base)
    if args.command == "show-public-key":
        return cmd_show_public_key(base)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
