#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
考试模式开关（exam_mode.py）

唯一事实来源：考试模式开还是关，只看 platform-data/exam_mode.json。
界面（career-platform-gui.py）和循环（wifi_auto_loop.py）都调
本模块的 get_mode() / set_mode()，绝不在各自文件里另写一份
旗标逻辑。

两种模式（用户 2026-12-01 22:54 定，23:55 确认现在就做）：
  professional（默认）：全门。注册码登记 + 管理员口令（一次批准）
      都要，缺一道就拒绝。
  exam：只暂停两道门——注册码登记、管理员口令（一次批准）。
      人剩下的门是选目标 + 点开始（点开始即批准）。
      其余照常，一样不少：Kill Switch、目标锁定快照、审计底账、
      红灯拒绝、WPS -p 永不自动、PIN/PSK 永不进日志。

  考试模式不是删门：注册码、管理员口令、Kill Switch、审计底账
  一个都没删、没禁用。切回 professional 立即恢复全门。

切换规矩（与第 2 步签发“先写日志再显示码”同一条）：
  先写底账、再写旗标。底账写不进去（模块不在场、链已断、
  写盘失败），切换被拒，旗标不动——绝不出现“切了模式、
  底账里却没记录”的静默切换。

底账记录：事件名 mode_switch，写进共用核心同一条哈希链
（platform-audit.py 的 append_record：追加前先验链、落盘 fsync）。
没有用 append_event / log_*：底账定版只许七类事件
（issue / revoke / verify / approve / consume / lock /
action_check），append_event 会拒掉第八个名字；本模块不改
共用核心的定版，只用它自己的追加入口把切换事件写进同一条
链——链校验只看序号与哈希，不看事件名，所以 mode_switch
记录一样可验链、一样防篡改。将来要把它升成第八类正式事件，
再改 platform-audit.py 的 EVENT_TYPES。
记录里没有注册码序号：mode_switch 不是某个码的事件，
serial 留空，from_mode / to_mode / actor 写明是谁切的。

旗标文件：platform-data/exam_mode.json，内容
  {"mode": "exam", "switched_at": "...", "actor": "...",
   "from_mode": "professional"}
文件不存在、读坏了、值不在两种模式里，一律按 professional
处理（默认全门，失败关闭）。

依赖：Python 3 标准库；同目录的 platform-audit.py（在场时
记切换事件，缺失时切换被拒）。

用法：
  python3 exam_mode.py selftest
  python3 exam_mode.py get
  python3 exam_mode.py set exam|professional [--actor NAME]
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent

MODES = ("professional", "exam")
DEFAULT_MODE = "professional"
FLAG_FILENAME = "exam_mode.json"
# 考试模式下审计记录里的序号标记：不是真序号，只是如实说明
# “本轮没有注册码序号”。绝不能编一个 2026xxxx-xxxx 冒充。
EXAM_SERIAL = "exam-mode"
MODE_NAMES = {"professional": "职业（全门）", "exam": "考试（审检暂停）"}


class ExamModeError(Exception):
    """考试模式开关拒绝操作。message 可直接显示给操作者。"""


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _default_data_dir() -> Path:
    return HERE / "platform-data"


def _flag_path(data_dir: Path | None) -> Path:
    base = Path(data_dir) if data_dir else _default_data_dir()
    return base / FLAG_FILENAME


def _audit_path(data_dir: Path | None) -> Path:
    base = Path(data_dir) if data_dir else _default_data_dir()
    return base / "audit_log.jsonl"


def get_mode(data_dir: Path | None = None) -> str:
    """读当前模式。旗标不存在、读坏了、值不对，一律回默认
    professional（全门，失败关闭），不抛错。"""
    path = _flag_path(data_dir)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return DEFAULT_MODE
    mode = data.get("mode") if isinstance(data, dict) else None
    return mode if mode in MODES else DEFAULT_MODE


def is_exam_mode(data_dir: Path | None = None) -> bool:
    return get_mode(data_dir) == "exam"


def mode_label(mode: str) -> str:
    return MODE_NAMES.get(mode, MODE_NAMES[DEFAULT_MODE])


def _load_audit_module(extra_dirs: tuple[Path, ...] = ()):
    """找 platform-audit.py：传入的目录 -> 本文件同目录 ->
    工作区 shared-core-step5-audit-ledger 子目录 -> 生产平铺目录。"""
    candidates: list[Path] = []
    for d in extra_dirs:
        d = Path(d)
        candidates.append(d / "platform-audit.py" if d.is_dir() else d)
    candidates.append(HERE / "platform-audit.py")
    candidates.append(HERE.parent / "shared-core-step5-audit-ledger"
                      / "platform-audit.py")
    candidates.append(Path("/media/data/aitools/platform-audit.py"))
    for path in candidates:
        if path.exists():
            try:
                spec = importlib.util.spec_from_file_location(
                    "platform_audit", path)
                module = importlib.util.module_from_spec(spec)
                sys.modules.setdefault("platform_audit", module)
                spec.loader.exec_module(module)
                return module
            except Exception:
                continue
    return None


def set_mode(mode: str, *, data_dir: Path | None = None,
             actor: str = "",
             audit_dirs: tuple[Path, ...] = ()) -> dict:
    """切换模式：先写底账、再写旗标。

    底账模块不在场、链已断、写盘失败，一律抛 ExamModeError，
    旗标不动——绝不静默切换。切到当前已是的模式时不写新记录，
    直接回 changed=False。"""
    mode = (mode or "").strip()
    if mode not in MODES:
        raise ExamModeError(
            f"模式不对：{mode!r}，只许 professional / exam。")
    current = get_mode(data_dir)
    if mode == current:
        return {"mode": mode, "changed": False, "from_mode": current,
                "seq": None}
    audit = _load_audit_module(audit_dirs)
    if audit is None:
        raise ExamModeError(
            "同目录没有 platform-audit.py，底账记不了切换事件，"
            "按失败关闭处理：模式切换被拒，旗标不动。")
    ledger_path = _audit_path(data_dir)
    record = {"event": "mode_switch", "time": now_iso(), "serial": "",
              "result": "switched", "from_mode": current, "to_mode": mode,
              "actor": actor or "operator"}
    try:
        written = audit.append_record(ledger_path, record)
    except Exception as exc:
        raise ExamModeError(
            f"底账写不进切换事件，模式切换被拒，旗标不动：{exc}") from exc
    flag = _flag_path(data_dir)
    flag.parent.mkdir(parents=True, exist_ok=True)
    tmp = flag.with_suffix(".tmp")
    tmp.write_text(json.dumps(
        {"mode": mode, "switched_at": now_iso(),
         "actor": actor or "operator", "from_mode": current},
        ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(flag)
    return {"mode": mode, "changed": True, "from_mode": current,
            "seq": written.get("seq")}


def cmd_selftest() -> int:
    """自检：旗标读写、底账记录、拒绝路径。底账用真的
    platform-audit.py（工作区同级子目录或生产平铺目录），
    旗标与底账都写进临时目录，不动真文件。"""
    import tempfile

    passed = 0
    failed = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal passed, failed
        print(f"{'PASS' if cond else 'FAIL'}  {name}  {detail}")
        if cond:
            passed += 1
        else:
            failed += 1

    with tempfile.TemporaryDirectory() as td:
        data = Path(td) / "platform-data"
        # 1. 默认 professional。
        check("旗标不存在时默认 professional",
              get_mode(data) == "professional")
        check("is_exam_mode 默认 False", is_exam_mode(data) is False)
        # 2. 切到 exam：旗标 + 底账记录 + 链完整。
        audit = _load_audit_module()
        check("自检能找到真的 platform-audit.py", audit is not None)
        if audit is None:
            print(f"自检：{passed}/{passed + failed} 通过。")
            return 1
        out = set_mode("exam", data_dir=data, actor="tester")
        check("切到 exam 成功，changed=True",
              out["changed"] is True and out["mode"] == "exam"
              and out["from_mode"] == "professional")
        flag = json.loads((_flag_path(data)).read_text(encoding="utf-8"))
        check("旗标文件写明 exam 与切换人",
              flag["mode"] == "exam" and flag["actor"] == "tester"
              and flag["from_mode"] == "professional")
        check("get_mode 读回 exam", get_mode(data) == "exam")
        records = audit.read_records(_audit_path(data))
        check("底账多一条 mode_switch 记录",
              len(records) == 1 and records[0]["event"] == "mode_switch"
              and records[0]["from_mode"] == "professional"
              and records[0]["to_mode"] == "exam"
              and records[0]["serial"] == "")
        check("mode_switch 记录在同一条哈希链上",
              audit.verify_chain(records) is None)
        check("mode_switch 记录不含秘密字段",
              not any(k in records[0] for k in
                      ("code", "password", "private_key", "secret")))
        # 3. 切到已是的模式：不写新记录。
        out = set_mode("exam", data_dir=data, actor="tester")
        check("切到已是的模式不写新记录",
              out["changed"] is False
              and len(audit.read_records(_audit_path(data))) == 1)
        # 4. 切回 professional：全门恢复，记录第二条。
        out = set_mode("professional", data_dir=data, actor="tester")
        check("切回 professional 成功",
              out["changed"] is True and out["mode"] == "professional")
        check("切回后 get_mode 是 professional",
              get_mode(data) == "professional")
        records = audit.read_records(_audit_path(data))
        check("切回也记一条 mode_switch，链仍完整",
              len(records) == 2
              and records[1]["from_mode"] == "exam"
              and records[1]["to_mode"] == "professional"
              and audit.verify_chain(records) is None)
        # 5. 非法模式被拒，旗标不动。
        try:
            set_mode("bogus", data_dir=data, actor="tester")
            check("非法模式被拒", False)
        except ExamModeError:
            check("非法模式被拒", True)
        check("非法模式被拒后旗标仍是 professional",
              get_mode(data) == "professional")
        # 6. 旗标读坏了按 professional（失败关闭）。
        _flag_path(data).write_text("{not json", encoding="utf-8")
        check("旗标读坏时默认 professional",
              get_mode(data) == "professional")
        _flag_path(data).write_text('{"mode": "bogus"}',
                                    encoding="utf-8")
        check("旗标值不对时默认 professional",
              get_mode(data) == "professional")
        # 7. 底账模块不在场：切换被拒，旗标不动。
        # audit_dirs 只影响传入目录，_load_audit_module 仍会从
        # 工作区/生产目录找到真模块，所以这里直接换掉本模块的
        # _load_audit_module 模拟“模块不在场”（注意：自检跑在
        # __main__ 里，import exam_mode 会是第二份模块，patch
        # 必须打在本模块的 globals 上才生效）。
        data2 = Path(td) / "platform-data-2"
        orig = globals()["_load_audit_module"]
        globals()["_load_audit_module"] = lambda *a, **k: None
        try:
            set_mode("exam", data_dir=data2, actor="tester")
            check("底账模块不在场时切换被拒", False)
        except ExamModeError:
            check("底账模块不在场时切换被拒", True)
        finally:
            globals()["_load_audit_module"] = orig
        check("被拒后旗标仍不存在（没切过去）",
              not _flag_path(data2).exists())
        # 8. 底账链已断：切换被拒（append_record 先验链），旗标不动。
        data3 = Path(td) / "platform-data-3"
        set_mode("exam", data_dir=data3, actor="tester")
        ledger = _audit_path(data3)
        lines = ledger.read_text(encoding="utf-8").splitlines()
        bad = json.loads(lines[0])
        bad["to_mode"] = "professional"
        ledger.write_text(json.dumps(bad, ensure_ascii=False) + "\n",
                          encoding="utf-8")
        check("底账被改后链校验能检出",
              audit.verify_chain(audit.read_records(ledger)) is not None)
        try:
            set_mode("professional", data_dir=data3, actor="tester")
            check("底账链断时切换被拒", False)
        except ExamModeError:
            check("底账链断时切换被拒", True)
        check("链断被拒后旗标仍是 exam",
              get_mode(data3) == "exam")

    print(f"自检：{passed}/{passed + failed} 通过。")
    print("未覆盖：真实 Kali 上 /media/data/aitools/platform-data "
          "里的旗标与底账（自检用临时目录）；界面上的切换按钮与确认框"
          "（界面自检另做）。")
    return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["selftest"]:
        return cmd_selftest()
    if args == ["get"]:
        print(get_mode())
        return 0
    if len(args) >= 2 and args[0] == "set" and args[1] in MODES:
        actor = ""
        if "--actor" in args:
            actor = args[args.index("--actor") + 1]
        try:
            out = set_mode(args[1], actor=actor)
        except ExamModeError as exc:
            print(f"切换失败：{exc}")
            return 1
        print(f"已切到 {out['mode']}（{mode_label(out['mode'])}）"
              + ("，底账已记。" if out["changed"] else "，本来就是这个模式。"))
        return 0
    print("用法：python3 exam_mode.py selftest | get | "
          "set exam|professional [--actor NAME]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
