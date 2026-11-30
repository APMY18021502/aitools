#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
共用核心第 1 步：机器码实测脚本 + 注册码格式定义（v1）

归属：职业平台共用核心。WiFi 只是第一个接入方，不在这里写 WiFi 逻辑。
本文件只做第 1 步的两件事，不做发码、不做验码、不做口令、不做批准。

  1) 定注册码格式 v1（见下方 REGISTRATION_CODE_FORMAT_V1）
  2) 实测机器码生成规则 v1（运行本脚本即可测）

怎么跑（Ubuntu / Kali 命令一样）：
  python3 machine-code-probe.py
  python3 machine-code-probe.py --json

跑完贴回给职业平台聊天看的只有三样：
  - 机器码显示形式（MC1-.... 那一行）
  - machine_hash（64 位十六进制那一行）
  - 来源表（每个来源是 present / filtered / missing，哪几个有）
不要贴任何原始序列号——本脚本本来就不打印原始值。

本脚本纪律：
  - 只用 Python 标准库，不联网，不写文件（除非你用 shell 重定向 --json 输出）。
  - 原始硬件标识只在内存里参与哈希，不打印、不落盘、不进日志。
  - 同一台机器连跑两次，机器码应当一字不差；两台不同机器应当分得开。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# 一、注册码格式 v1（本步定死，后续发码/验码按此实现，不得自行改字段）
# ---------------------------------------------------------------------------
# 传输形式（一行，可复制，不带换行）：
#   VZREG1.<base64url(payload_json)>.<base64url(signature)>
#
# payload_json：UTF-8、键排序、无多余空格的 canonical JSON，字段如下：
#   v               int   固定 1
#   serial          str   全局唯一序号，如 "20261128-0001"；撤销/查账靠它
#   machine_hash    str   目标机器的 machine_hash（64 位小写 hex，见第二节）
#   issued_at       str   签发时间，ISO 8601 带时区，如 "2026-11-28T14:00:00+08:00"
#   launch_allowance int  固定 1：一码一次启动，不按天数
#   admin_verifier  str   口令校验值（见下方口令校验定义），不存口令原文
#   nonce           str   16 字节随机数的 hex（32 字符），防同机同日撞码
#
# signature：Ed25519 对 payload_json 原始字节的签名（base64url，无填充符也可，
#   验码时先补齐填充再解码）。选 Ed25519 的硬理由：满足设计里的分离要求——
#   管理员侧持私钥才能签发，平台运行侧只带公钥只能验、不能发。
#   HMAC 这类对称方案不选：验码材料同时能发码，分离不成立。
#   实现第 2 步用 cryptography 库做 Ed25519；本步探针不需要签名，故不引入。
#
# 口令校验值 admin_verifier 格式：
#   pbkdf2_sha256$260000$<salt_b64url>$<hash_b64url>
#   salt 16 字节随机；hash = PBKDF2-HMAC-SHA256(口令 UTF-8, salt, 260000 轮, 32 字节)
#   用标准库 hashlib.pbkdf2_hmac 即可实现，离线可用。口令原文永不入码外存储。
#
# 红线（与设计稿一致）：
#   - 注册码全文不入日志；日志只记 serial + machine_hash 摘要 + 结果。
#   - 消费点不在输码时，在口令通过、会话打开那一刻（第 3/4 步实现，本步不做）。
REGISTRATION_CODE_FORMAT_V1 = {
    "prefix": "VZREG1",
    "payload_fields": [
        "v", "serial", "machine_hash", "issued_at",
        "launch_allowance", "admin_verifier", "nonce",
    ],
    "signature_algorithm": "Ed25519",
    "admin_verifier_format": "pbkdf2_sha256$260000$<salt_b64url>$<hash_b64url>",
    "launch_allowance": 1,
}

# ---------------------------------------------------------------------------
# 二、机器码生成规则 v1（本步定死，实测后如需改必须升 MC2，不静默改 MC1）
# ---------------------------------------------------------------------------
# 取值来源（只用这四项，按来源名排序后组合；缺失/占位值直接剔除）：
#   machine_id      /etc/machine-id（或 /var/lib/dbus/machine-id 兜底）
#   dmi_product_uuid  /sys/class/dmi/id/product_uuid
#   dmi_product_serial /sys/class/dmi/id/product_serial
#   dmi_board_serial   /sys/class/dmi/id/board_serial
#
# 故意不入码的项（写明理由，防止第 2 步有人顺手加回来）：
#   - MAC 地址：换网卡、开随机化、插拔 USB 网卡都会变，且容易伪造。
#   - 主机名：用户随时可改，不是硬件标识。
#   - 硬盘序列号：换盘/加盘太常见，且本用户机器有多盘与移动盘。
# 以上三项本脚本会“看见也不用”——来源表里不列它们，避免误会。
#
# 组合与哈希：
#   normalized = "vizcore-mc-v1|" + "|".join(f"{name}={value.strip().lower()}")
#                # 仅包含剔除后剩下的来源，按 name 字典序
#   digest     = SHA256(normalized 的 UTF-8) 的 hex
#   machine_code_display = "MC1-" + digest[:32] 按 4 字符分组、大写、"-" 连接
#   machine_hash = digest 全量（64 位小写 hex）——注册码里绑的是这个全量值，
#                  不是显示形式，避免只绑 32 位截断值被人撞。
#
# 稳定性口径（按设计稿推荐，从严）：
#   任一入码来源变化或消失 => 判为新机器 => 出新机器码、发新注册码。
#   不做“多数项不变就算同一台”的容错。宁可多发一次码，不让一码两机。
# 强来源要求：machine_id 与 dmi_product_uuid 至少有一项可用，
#   两项都缺失时本脚本报错退出（exit 2），不生成一个谁都能撞的弱机器码。
MACHINE_CODE_VERSION = "MC1"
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
    """归一化一项原始值；空值/占位值返回 None（即剔除）。"""
    if value is None:
        return None
    v = value.strip().lower()
    if v in _PLACEHOLDERS or len(v) < 4:
        return None
    return v


def collect_sources() -> list[dict]:
    """读取全部候选来源，返回每项的状态；不向外暴露原始值。

    每项：name / status(present|filtered|missing) / fingerprint
    fingerprint 是该项归一化值的 SHA256 前 12 位，仅用于同机比对稳定性，
    不能反推出原始值，不同机器之间比对它也没有意义之外的泄露。
    """
    raw: dict[str, str | None] = {}

    mid = _read_text("/etc/machine-id")
    if mid is None:
        mid = _read_text("/var/lib/dbus/machine-id")
    raw["machine_id"] = mid
    raw["dmi_product_uuid"] = _read_text("/sys/class/dmi/id/product_uuid")
    raw["dmi_product_serial"] = _read_text("/sys/class/dmi/id/product_serial")
    raw["dmi_board_serial"] = _read_text("/sys/class/dmi/id/board_serial")

    out: list[dict] = []
    for name in sorted(raw):
        value = raw[name]
        if value is None:
            out.append({"name": name, "status": "missing",
                        "fingerprint": None, "_value": None})
            continue
        cleaned = _clean(value)
        if cleaned is None:
            out.append({"name": name, "status": "filtered",
                        "fingerprint": None, "_value": None})
        else:
            fp = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]
            out.append({"name": name, "status": "present",
                        "fingerprint": fp, "_value": cleaned})
    return out


def compute_machine_code(sources: list[dict]) -> dict:
    """按 v1 规则组合并哈希。强来源全缺失时抛 ValueError。"""
    present = [s for s in sources if s["status"] == "present"]
    strong = [s for s in present
              if s["name"] in ("machine_id", "dmi_product_uuid")]
    if not strong:
        raise ValueError(
            "machine_id 与 dmi_product_uuid 都不可用，拒绝生成弱机器码")
    parts = "|".join(f'{s["name"]}={s["_value"]}' for s in present)
    normalized = f"vizcore-mc-v1|{parts}"
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    head = digest[:32].upper()
    display = "MC1-" + "-".join(
        head[i:i + 4] for i in range(0, len(head), 4))
    return {"display": display, "machine_hash": digest,
            "source_count": len(present)}


def probe() -> dict:
    """连算两次验证本次运行内稳定，再组装可贴回的结果（无原始值）。"""
    s1 = collect_sources()
    r1 = compute_machine_code(s1)
    s2 = collect_sources()
    r2 = compute_machine_code(s2)
    stable = (r1["machine_hash"] == r2["machine_hash"])
    public_sources = [
        {"name": s["name"], "status": s["status"],
         "fingerprint": s["fingerprint"]} for s in s1
    ]
    return {
        "machine_code_version": MACHINE_CODE_VERSION,
        "machine_code": r1["display"],
        "machine_hash": r1["machine_hash"],
        "stable_within_run": stable,
        "source_count_used": r1["source_count"],
        "sources": public_sources,
        "system": platform.system(),
        "python": platform.python_version(),
        "reg_code_format": REGISTRATION_CODE_FORMAT_V1["prefix"],
        "note": ("stable_within_run 只证明本次运行内连算两次一致；"
                 "跨重启稳定性要靠同一台机器重启后再跑一次比对 machine_hash。"),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="共用核心第 1 步：机器码实测（只读，不联网，不写文件）")
    ap.add_argument("--json", action="store_true",
                    help="以 JSON 输出，方便保存后贴回比对")
    args = ap.parse_args(argv)

    try:
        result = probe()
    except ValueError as exc:
        print(f"[失败] {exc}", file=sys.stderr)
        print("处理：确认在真实系统（非精简容器）里跑；仍缺失就把本行贴回，"
              "不要手编一个机器码。", file=sys.stderr)
        return 2
    if not result["stable_within_run"]:
        print("[失败] 本次运行内两次计算不一致，机器码不稳定，不能发码。",
              file=sys.stderr)
        return 3

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    print("=== 共用核心 · 机器码实测（第 1 步）===")
    print(f"机器码：    {result['machine_code']}")
    print(f"machine_hash：{result['machine_hash']}")
    print(f"本次运行内稳定：是（连算两次一致）")
    print(f"入码来源：{result['source_count_used']} 项")
    print("来源明细（present=可用 / filtered=占位值已剔除 / missing=读不到）：")
    for s in result["sources"]:
        fp = s["fingerprint"] or "-"
        print(f"  - {s['name']:<20} {s['status']:<9} 指纹 {fp}")
    print()
    print("下一步：在另一台自有机器上跑同一个脚本；再在本机重启后重跑一次。")
    print("三次的 machine_hash 满足“同机两次相同、两机不同”，第 1 步才算实测通过。")
    print("贴回时只贴机器码、machine_hash 和来源明细，不要贴任何原始序列号。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
