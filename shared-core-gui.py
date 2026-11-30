#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
共用核心 · 图形界面（shared-core-gui.py）

定位：薄前端，不发明新逻辑。所有规矩仍在原工具里：
  第 1 步 machine-code-probe.py：机器码
  第 2 步 admin-issuer.py：管理员签发 / 撤销（私钥只在管理员侧）
  第 3 步 platform-verify.py：验码（只验不发）
  第 4 步 platform-session.py：会话批准 + 目标锁定 + 动作校验
  第 5 步 platform-audit.py：七类事件审计底账

用法：把本文件放到和上面五个文件同一个目录里（/media/data/ai tools），再跑：
  python3 shared-core-gui.py
在 Ubuntu 上用 /usr/bin/python3 跑，Kali 上用 python3 跑。
依赖：Python 3 标准库 tkinter + cryptography（第 2、3 步本来就要）。

样式：WiFi 深蓝样式统一（辅导员给的，2026-11-20 定版，2026-11-29 用户定）：
  底 #0f172a，卡片 #1e293b，边框 #334155，正文 #e2e8f0，
  柔和绿 #4ade80，次要文字 #94a3b8，主按钮蓝 #2563eb，结束/撤销红 #dc2626。

  操作员：本机机器码 -> 粘贴注册码验码 -> 输口令开会话（口令通过即消费）
          -> 锁定目标 -> 动作校验 -> 结束会话
  管理员：初始化密钥 -> 录入机器信息、定口令、签发 -> 查签发记录 / 撤销
  底账：验链、按序号查全程、导入已有记录（只导入一次）

硬规矩（界面里也一样，不许绕）：
  - 验码不通过，口令按钮打不开；不绕过第 3 步直接 login。
  - 签发先写日志，日志写成功才在界面上显示注册码；写不进不显示。
  - 批准只活在本进程内存里，关窗口 = 会话结束，下次启动要新码。
  - 注册码全文、口令原文不进底账、不进日志；界面上的注册码有“一键清除”。
  - 动作校验每次都记底账，允许和拒绝都记。
  - Kill Switch（P0）：启动时查锁定状态，锁定时登录、锁定、动作校验
    的按钮都打不开；每次执行前再查一次，锁住就拒绝。
    验码是只读检查，不拦。Kill Switch 模块不在场时不拦，由调用方把关。
"""

from __future__ import annotations

import getpass
import importlib.util
import io
import re
import secrets
import sys
import tkinter as tk
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk

HERE = Path(__file__).resolve().parent
ACTIONS = ("scan", "wps", "handshake", "hashcat", "pmkid", "report")
SERIAL_RE = re.compile(r"(\d{8}-\d{4})")


def load_module(name: str, filename: str):
    """按路径加载同目录的工具模块（文件名带连字符，不能直接 import）。"""
    path = HERE / filename
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # 先注册，dataclass 等装饰器要查 sys.modules
    spec.loader.exec_module(module)
    return module


ADMIN = load_module("admin_issuer", "admin-issuer.py")
VERIFY = load_module("platform_verify", "platform-verify.py")
SESSION = load_module("platform_session", "platform-session.py")
AUDIT = load_module("platform_audit", "platform-audit.py")
KS_MOD = load_module("p0_kill_switch", "p0_kill_switch.py")

MISSING = [f for m, f in
           ((ADMIN, "admin-issuer.py"), (VERIFY, "platform-verify.py"),
            (SESSION, "platform-session.py"), (AUDIT, "platform-audit.py"))
           if m is None]


def capture(func, *args, **kwargs):
    """跑一个原工具的 cmd_*，把它的打印收进字符串返回 (返回码, 输出)。"""
    buf = io.StringIO()
    try:
        with redirect_stdout(buf), redirect_stderr(buf):
            rc = func(*args, **kwargs)
    except SystemExit as exc:  # 有些 cmd_* 用 SystemExit 退出
        rc = int(exc.code or 0)
    except Exception as exc:  # noqa: BLE001 - 界面要把失败原因原样显示出来
        return 1, f"[失败] {exc}"
    return int(rc or 0), buf.getvalue()


# WiFi 深蓝样式（辅导员给的，2026-11-20 定版，职业平台与可视化平台统一）：
#   底 #0f172a，卡片 #1e293b，边框 #334155，正文 #e2e8f0，
#   柔和绿 #4ade80（点缀，不大面积用纯 #00ff00），次要文字 #94a3b8，
#   主按钮蓝 #2563eb，结束/撤销红 #dc2626。
BG = "#0f172a"
CARD = "#1e293b"
BORDER = "#334155"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
GREEN = "#4ade80"
BLUE = "#2563eb"
BLUE_DARK = "#1d4ed8"
RED = "#dc2626"


def apply_style(root: tk.Tk) -> None:
    root.configure(bg=BG)
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure("TFrame", background=BG)
    style.configure("TLabel", background=BG, foreground=TEXT)
    style.configure("TButton", background=CARD, foreground=TEXT,
                    borderwidth=1, relief="flat", padding=6)
    style.map("TButton",
              background=[("active", BORDER), ("disabled", CARD)],
              foreground=[("disabled", MUTED)])
    style.configure("Primary.TButton", background=BLUE, foreground="white")
    style.map("Primary.TButton", background=[("active", BLUE_DARK)],
              foreground=[("disabled", MUTED)])
    style.configure("Danger.TButton", background=RED, foreground="white")
    style.map("Danger.TButton", background=[("active", "#b91c1c")],
              foreground=[("disabled", MUTED)])
    style.configure("TNotebook", background=BG, borderwidth=0)
    style.configure("TNotebook.Tab", background=CARD, foreground=MUTED,
                    padding=(12, 6))
    style.map("TNotebook.Tab",
              background=[("selected", BG)],
              foreground=[("selected", TEXT)])
    style.configure("TEntry", fieldbackground=CARD, foreground=TEXT,
                    bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER,
                    insertcolor=TEXT)
    style.configure("TMenubutton", background=CARD, foreground=TEXT)
    style.configure("TOptionMenu", background=CARD, foreground=TEXT)


class Gui:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        apply_style(root)
        root.title("共用核心 · 审检与注册")
        root.geometry("760x640")
        self.manager = None
        self.verified_code = ""
        self.verified_serial = ""
        self.targets: list[dict] = []
        self.issued_code = ""

        self.status = tk.StringVar(value="未批准：先验码，再输口令开会话。")
        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=8)
        self._build_operator()
        self._build_admin()
        self._build_audit()
        ttk.Label(root, textvariable=self.status, wraplength=720,
                  foreground=GREEN).pack(fill="x", padx=8, pady=(0, 8))
        self._apply_kill_switch()
        if MISSING:
            messagebox.showwarning(
                "缺文件",
                "同目录缺这些工具，相关按钮会失败：\n" + "\n".join(MISSING)
                + "\n\n请把五个工具文件和本文件放同一个目录再跑。")

    # -- Kill Switch（P0）：锁定时主动动作全停 ---------------------------------
    def _kill_locked(self) -> tuple[bool, str]:
        """返回 (是否锁定, 原因说明)。模块不在场返回 (False, '')；
        状态文件读不了按锁定处理（失败关闭）。"""
        if KS_MOD is None:
            return False, ""
        try:
            ks = KS_MOD.KillSwitch()
            if not ks.is_locked():
                return False, ""
            info = ks.state()
            return True, (f"Kill Switch 已锁定：原因“{info.get('reason', '')}”，"
                          f"触发人 {info.get('actor', '')}，"
                          f"时间 {info.get('triggered_at', '')}。")
        except Exception as exc:  # noqa: BLE001 - 含 KillSwitchError
            return True, f"Kill Switch 状态读不了，按锁定处理：{exc}"

    def _apply_kill_switch(self) -> None:
        locked, reason = self._kill_locked()
        if locked:
            self.status.set(reason + "主动动作已停，先走解除流程。")
            self.login_btn.configure(state="disabled")
            self.lock_btn.configure(state="disabled")
            self.check_btn.configure(state="disabled")
            self.log(self.op_log, "[拒绝] " + reason)

    # -- 通用小件 ------------------------------------------------------------
    def log(self, widget: tk.Text, text: str) -> None:
        widget.configure(state="normal")
        widget.insert("end", text.rstrip() + "\n")
        widget.see("end")
        widget.configure(state="disabled")

    def _logbox(self, parent) -> tk.Text:
        box = tk.Text(parent, height=12, state="disabled", wrap="word",
                      bg=CARD, fg=TEXT, insertbackground=TEXT,
                      selectbackground=BLUE, relief="flat",
                      highlightbackground=BORDER)
        box.pack(fill="both", expand=True, padx=8, pady=4)
        return box

    def _row(self, parent, label: str, width: int = 56, show: str = ""):
        frame = ttk.Frame(parent)
        frame.pack(fill="x", padx=8, pady=3)
        ttk.Label(frame, text=label, width=14).pack(side="left")
        entry = ttk.Entry(frame, width=width, show=show)
        entry.pack(side="left", fill="x", expand=True)
        return entry

    # -- 操作员页 ------------------------------------------------------------
    def _build_operator(self) -> None:
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="操作员")

        ttk.Button(tab, text="1. 显示本机机器码",
                   command=self.show_machine_code).pack(
            anchor="w", padx=8, pady=4)
        self.machine_text = tk.Text(tab, height=3, wrap="word",
                                    bg=CARD, fg=TEXT, insertbackground=TEXT,
                                    relief="flat", highlightbackground=BORDER)
        self.machine_text.pack(fill="x", padx=8, pady=2)
        self.machine_text.insert("end",
            "机器码交给管理员发码；不要发送任何原始硬件序列号。")
        self.machine_text.configure(state="disabled")

        self.code_entry = self._row(tab, "2. 注册码（一行）")
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=8, pady=3)
        self.verify_btn = ttk.Button(row, text="验码（不消费）",
                                     command=self.do_verify,
                                     style="Primary.TButton")
        self.verify_btn.pack(side="left")
        ttk.Button(row, text="清除注册码",
                   command=self.clear_code).pack(side="left", padx=6)
        self.verify_label = ttk.Label(row, text="未验码")
        self.verify_label.pack(side="left", padx=6)

        self.pw_entry = self._row(tab, "3. 管理员口令", show="*")
        row2 = ttk.Frame(tab)
        row2.pack(fill="x", padx=8, pady=3)
        self.login_btn = ttk.Button(row2, text="打开会话（口令通过即消费）",
                                    command=self.do_login, state="disabled",
                                    style="Primary.TButton")
        self.login_btn.pack(side="left")
        self.end_btn = ttk.Button(row2, text="结束会话",
                                  command=self.end_session, state="disabled",
                                  style="Danger.TButton")
        self.end_btn.pack(side="left", padx=6)

        ttk.Label(tab, text="4. 锁定目标（现场发现后，管理员批准的那一批）"
                  ).pack(anchor="w", padx=8, pady=(6, 0))
        self.bssid_entry = self._row(tab, "BSSID")
        self.ssid_entry = self._row(tab, "SSID")
        self.channel_entry = self._row(tab, "信道")
        row3 = ttk.Frame(tab)
        row3.pack(fill="x", padx=8, pady=3)
        ttk.Button(row3, text="加入列表",
                   command=self.add_target).pack(side="left")
        self.lock_btn = ttk.Button(row3, text="锁定这一批",
                                   command=self.do_lock, state="disabled",
                                   style="Primary.TButton")
        self.lock_btn.pack(side="left", padx=6)
        self.target_list = tk.Listbox(tab, height=3, bg=CARD, fg=TEXT,
                                      selectbackground=BLUE, relief="flat",
                                      highlightbackground=BORDER)
        self.target_list.pack(fill="x", padx=8, pady=2)

        ttk.Label(tab, text="5. 动作校验（每次动作前都先校验）"
                  ).pack(anchor="w", padx=8, pady=(6, 0))
        row4 = ttk.Frame(tab)
        row4.pack(fill="x", padx=8, pady=3)
        ttk.Label(row4, text="动作", width=14).pack(side="left")
        self.action_var = tk.StringVar(value="wps")
        ttk.OptionMenu(row4, self.action_var, "wps", *ACTIONS).pack(side="left")
        self.check_bssid = ttk.Entry(row4, width=24)
        self.check_bssid.pack(side="left", padx=6)
        self.check_btn = ttk.Button(row4, text="校验",
                                    command=self.do_check, state="disabled",
                                    style="Primary.TButton")
        self.check_btn.pack(side="left")
        self.op_log = self._logbox(tab)

    def show_machine_code(self) -> None:
        if VERIFY is None:
            self.log(self.op_log, "[失败] 缺 platform-verify.py")
            return
        try:
            h = VERIFY.compute_local_machine_hash()
            text = (f"机器码：    {VERIFY.machine_code_display(h)}\n"
                    f"machine_hash：{h}")
        except Exception as exc:  # noqa: BLE001
            self.log(self.op_log, f"[失败] {exc}")
            return
        self.machine_text.configure(state="normal")
        self.machine_text.delete("1.0", "end")
        self.machine_text.insert("end", text)
        self.machine_text.configure(state="disabled")
        self.log(self.op_log, text)

    def clear_code(self) -> None:
        self.code_entry.delete(0, "end")
        self.verified_code = ""
        self.verified_serial = ""
        self.verify_label.configure(text="未验码")
        self.login_btn.configure(state="disabled")
        self.log(self.op_log, "注册码已从界面清除。")

    def do_verify(self) -> None:
        code = self.code_entry.get().strip()
        if not code:
            messagebox.showwarning("缺注册码", "先粘贴注册码（一行 VZREG1....）。")
            return
        rc, out = capture(VERIFY.cmd_verify, VERIFY.data_dir(), "", code)
        self.log(self.op_log, out)
        if rc == 0:
            m = SERIAL_RE.search(out)
            self.verified_code = code
            self.verified_serial = m.group(1) if m else ""
            self.verify_label.configure(
                text=f"已验码：{self.verified_serial}，待批准，未消费")
            self.login_btn.configure(state="normal")
            self.status.set(f"已验码 {self.verified_serial}，待批准，未消费。")
        else:
            self.verified_code = ""
            self.verify_label.configure(text="验码未通过")
            self.login_btn.configure(state="disabled")

    def do_login(self) -> None:
        locked, reason = self._kill_locked()
        if locked:
            self.log(self.op_log, "[拒绝] " + reason + "登录已停。")
            return
        if not self.verified_code:
            messagebox.showwarning("先验码", "口令按钮要等验码通过才打开。")
            return
        password = self.pw_entry.get()
        if not password:
            messagebox.showwarning("缺口令", "先输管理员口令。")
            return
        if self.manager is None:
            self.manager = SESSION.SessionManager()
        try:
            state = self.manager.login(self.verified_code, password)
        except Exception as exc:  # noqa: BLE001 - SessionError 直接显示
            self.log(self.op_log, f"[失败] {exc}")
            return
        self.pw_entry.delete(0, "end")
        self.status.set(f"会话已批准：{state.serial}，会话编号 {state.session_id}。")
        self.log(self.op_log,
                 f"口令通过，码已消费，会话已批准。\n序号：{state.serial}\n"
                 f"会话编号：{state.session_id}\n审计：consume + approve 已落盘。")
        self.login_btn.configure(state="disabled")
        self.end_btn.configure(state="normal")
        self.lock_btn.configure(state="normal")
        self.check_btn.configure(state="normal")

    def end_session(self) -> None:
        if self.manager is not None:
            self.manager.end_session()
        self.manager = None
        self.verified_code = ""
        self.verified_serial = ""
        self.targets = []
        self.target_list.delete(0, "end")
        self.status.set("会话已结束，批准消失。下次启动要新码。")
        self.log(self.op_log, "会话已结束，批准消失。码已消费不退。")
        self.end_btn.configure(state="disabled")
        self.lock_btn.configure(state="disabled")
        self.check_btn.configure(state="disabled")
        self.login_btn.configure(state="disabled")
        self.verify_label.configure(text="未验码")

    def add_target(self) -> None:
        bssid = self.bssid_entry.get().strip()
        if not bssid:
            messagebox.showwarning("缺 BSSID", "先填 BSSID，如 60:CF:84:66:DE:1D。")
            return
        try:
            channel = int(self.channel_entry.get().strip() or 0) or None
        except ValueError:
            messagebox.showwarning("信道不对", "信道填数字，或留空。")
            return
        row = {"bssid": bssid, "ssid": self.ssid_entry.get().strip(),
               "channel": channel}
        self.targets.append(row)
        self.target_list.insert("end",
            f"{row['bssid']}  {row['ssid']}  CH{row['channel'] or ''}")
        self.bssid_entry.delete(0, "end")
        self.ssid_entry.delete(0, "end")
        self.channel_entry.delete(0, "end")

    def do_lock(self) -> None:
        locked, reason = self._kill_locked()
        if locked:
            self.log(self.op_log, "[拒绝] " + reason + "锁定已停。")
            return
        if self.manager is None or not self.manager.is_approved:
            messagebox.showwarning("未批准", "先开会话，再锁定目标。")
            return
        if not self.targets:
            messagebox.showwarning("列表为空", "先把现场发现的目标加入列表。")
            return
        try:
            snap = self.manager.lock_targets(list(self.targets))
        except Exception as exc:  # noqa: BLE001
            self.log(self.op_log, f"[失败] {exc}")
            return
        self.log(self.op_log,
                 f"已锁定 {len(snap.targets)} 个目标。\n"
                 f"快照哈希：{snap.snapshot_hash}")
        self.lock_btn.configure(state="disabled")

    def do_check(self) -> None:
        locked, reason = self._kill_locked()
        if locked:
            self.log(self.op_log, "[拒绝] " + reason + "动作校验已停。")
            return
        if self.manager is None:
            messagebox.showwarning("未批准", "先开会话、锁定目标，再校验动作。")
            return
        ok, reason = self.manager.check_action(
            self.action_var.get(), self.check_bssid.get().strip() or None)
        self.log(self.op_log, f"{'允许' if ok else '拒绝'}：{reason}")

    # -- 管理员页 ------------------------------------------------------------
    def _build_admin(self) -> None:
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="管理员")

        ttk.Label(tab, text="管理员入口，和操作员分开；发码先写日志，"
                  "写不进不发码。").pack(anchor="w", padx=8, pady=4)
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=8, pady=3)
        ttk.Button(row, text="初始化密钥",
                   command=self.admin_init).pack(side="left")
        ttk.Button(row, text="查签发记录",
                   command=self.admin_list).pack(side="left", padx=6)
        ttk.Button(row, text="显示公钥指纹",
                   command=self.admin_pubkey).pack(side="left")
        self.hash_entry = self._row(tab, "machine_hash（64 位）")
        self.code_display_entry = self._row(tab, "机器码 MC1-（可空）")
        self.note_entry = self._row(tab, "备注（可空）")
        self.admin_pw1 = self._row(tab, "本次口令（≥8 位）", show="*")
        self.admin_pw2 = self._row(tab, "再输一次确认", show="*")
        ttk.Button(tab, text="签发注册码（一码一次启动）",
                   command=self.admin_issue,
                   style="Primary.TButton").pack(anchor="w", padx=8, pady=4)
        self.issued_text = tk.Text(tab, height=4, wrap="word",
                                   bg=CARD, fg=TEXT, insertbackground=TEXT,
                                   relief="flat", highlightbackground=BORDER)
        self.issued_text.pack(fill="x", padx=8, pady=2)
        self.issued_text.insert("end", "签发成功后，注册码只在这里显示一次。")
        self.issued_text.configure(state="disabled")
        row2 = ttk.Frame(tab)
        row2.pack(fill="x", padx=8, pady=3)
        ttk.Button(row2, text="复制注册码",
                   command=self.copy_issued).pack(side="left")
        ttk.Button(row2, text="清除注册码",
                   command=self.clear_issued).pack(side="left", padx=6)
        self.revoke_serial = self._row(tab, "撤销序号")
        self.revoke_reason = self._row(tab, "撤销原因（必填）")
        ttk.Button(tab, text="撤销这个码",
                   command=self.admin_revoke,
                   style="Danger.TButton").pack(anchor="w", padx=8, pady=4)
        self.admin_log = self._logbox(tab)

    def admin_init(self) -> None:
        rc, out = capture(ADMIN.cmd_init, ADMIN.data_dir(),
                          getpass.getuser())
        self.log(self.admin_log, out)
        if rc != 0:
            messagebox.showwarning("初始化失败", out.strip() or "密钥已存在，不覆盖。")

    def admin_list(self) -> None:
        rc, out = capture(ADMIN.cmd_list, ADMIN.data_dir(), False, "")
        self.log(self.admin_log, out)

    def admin_pubkey(self) -> None:
        rc, out = capture(ADMIN.cmd_show_public_key, ADMIN.data_dir())
        self.log(self.admin_log, out)

    def admin_issue(self) -> None:
        """复刻 cmd_issue 的规矩，但口令从界面取，不走终端 getpass。"""
        machine_hash = self.hash_entry.get().strip()
        machine_code = self.code_display_entry.get().strip()
        password = self.admin_pw1.get()
        password2 = self.admin_pw2.get()
        if len(password) < 8:
            messagebox.showwarning("口令太短", "口令至少 8 位。")
            return
        if password != password2:
            messagebox.showwarning("两次不一致", "两次口令不一样，重输。")
            return
        problem = ADMIN.validate_machine(machine_hash, machine_code)
        if problem:
            self.log(self.admin_log, f"[拒绝] {problem}")
            return
        machine_hash = machine_hash.strip().lower()
        base = ADMIN.data_dir()
        try:
            private_key = ADMIN.load_private_key(base)
            existing = ADMIN.read_log(base)
        except Exception as exc:  # noqa: BLE001
            self.log(self.admin_log, f"[失败] {exc}")
            return
        serial = ADMIN.next_serial(existing, datetime.now().astimezone().strftime("%Y%m%d"))
        payload = {"v": 1, "serial": serial, "machine_hash": machine_hash,
                   "issued_at": ADMIN.now_iso(), "launch_allowance": 1,
                   "admin_verifier": ADMIN.make_admin_verifier(password),
                   "nonce": secrets.token_hex(16)}
        payload_bytes = ADMIN.canonical_json(payload)
        reg_code = (f"{ADMIN.CODE_PREFIX}."
                    f"{ADMIN.b64url_encode(payload_bytes)}."
                    f"{ADMIN.b64url_encode(private_key.sign(payload_bytes))}")
        # 先写日志，写成功才显示注册码；写不进，内存里的码直接丢弃。
        try:
            saved = ADMIN.append_log(base, {
                "event": "issue", "time": ADMIN.now_iso(),
                "issuer": getpass.getuser(), "serial": serial,
                "machine_code": ADMIN.machine_code_display(machine_hash),
                "machine_hash_prefix": machine_hash[:16],
                "launch_allowance": 1, "admin_verifier_set": True,
                "note": self.note_entry.get().strip(), "result": "issued"})
        except Exception as exc:  # noqa: BLE001
            self.log(self.admin_log, f"[失败] 签发日志写入失败，本次不发码：{exc}")
            return
        self.issued_code = reg_code
        self.admin_pw1.delete(0, "end")
        self.admin_pw2.delete(0, "end")
        text = (f"签发成功（已先写入签发日志第 {saved['seq']} 条，哈希链已续上）。\n"
                f"序号：{serial}\n机器：{ADMIN.machine_code_display(machine_hash)}\n"
                f"时效：一码一次启动\n注册码：\n{reg_code}")
        self.issued_text.configure(state="normal")
        self.issued_text.delete("1.0", "end")
        self.issued_text.insert("end", text)
        self.issued_text.configure(state="disabled")
        self.log(self.admin_log, text)

    def copy_issued(self) -> None:
        if not self.issued_code:
            messagebox.showwarning("没有注册码", "先签发一个码。")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self.issued_code)
        self.log(self.admin_log, "注册码已复制到剪贴板。")

    def clear_issued(self) -> None:
        self.issued_code = ""
        self.issued_text.configure(state="normal")
        self.issued_text.delete("1.0", "end")
        self.issued_text.insert("end", "注册码已清除。")
        self.issued_text.configure(state="disabled")

    def admin_revoke(self) -> None:
        serial = self.revoke_serial.get().strip()
        reason = self.revoke_reason.get().strip()
        if not serial or not reason:
            messagebox.showwarning("缺信息", "序号和撤销原因都必填。")
            return
        rc, out = capture(ADMIN.cmd_revoke, ADMIN.data_dir(),
                          getpass.getuser(), serial, reason)
        self.log(self.admin_log, out)

    # -- 底账页 --------------------------------------------------------------
    def _build_audit(self) -> None:
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="底账")
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=8, pady=4)
        ttk.Button(row, text="验链",
                   command=self.audit_chain).pack(side="left")
        ttk.Button(row, text="导入已有记录（只一次）",
                   command=self.audit_import).pack(side="left", padx=6)
        self.trace_serial = self._row(tab, "查全程的序号")
        ttk.Button(tab, text="按序号查全程",
                   command=self.audit_trace).pack(anchor="w", padx=8, pady=4)
        self.audit_log = self._logbox(tab)

    def audit_chain(self) -> None:
        ledger = AUDIT.AuditLedger()
        problem = AUDIT.verify_chain(ledger.records())
        if problem:
            self.log(self.audit_log, f"[失败] 哈希链不通过：{problem}")
        else:
            self.log(self.audit_log,
                     f"审计底账哈希链完整：共 {len(ledger.records())} 条记录，"
                     "序号连续、哈希逐条对得上。")

    def audit_import(self) -> None:
        ledger = AUDIT.AuditLedger()
        here = HERE
        try:
            added, skipped = AUDIT.import_existing(
                ledger,
                admin_log=here / "admin-data" / "issuance_log.jsonl",
                consumed=here / "platform-data" / "consumed.jsonl",
                consumed_json=here / "platform-data" / "consumed.json",
                revoked=here / "platform-data" / "revoked.jsonl")
        except Exception as exc:  # noqa: BLE001
            self.log(self.audit_log, f"[失败] 导入中止：{exc}")
            return
        self.log(self.audit_log,
                 f"导入完成：新导入 {added} 条，重复跳过 {skipped} 条。"
                 f"底账现在共 {len(ledger.records())} 条。")
        self.audit_chain()

    def audit_trace(self) -> None:
        serial = self.trace_serial.get().strip()
        if not serial:
            messagebox.showwarning("缺序号", "先填序号，如 20261129-0001。")
            return
        ledger = AUDIT.AuditLedger()
        try:
            rows = ledger.trace(serial)
        except Exception as exc:  # noqa: BLE001
            self.log(self.audit_log, f"[失败] {exc}")
            return
        if not rows:
            self.log(self.audit_log, f"序号 {serial} 在底账里没有记录。")
            return
        lines = [f"序号 {serial} 全程（按底账顺序）："]
        for r in rows:
            lines.append(
                f"  #{r.get('seq')}  {r.get('time')}  "
                f"{AUDIT.EVENT_TYPES.get(r.get('event'), r.get('event'))}  "
                f"结果 {r.get('result')}"
                + (f"  动作 {r.get('action')} {r.get('bssid', '')}" if r.get("action") else "")
                + (f"  原因 {r.get('reason')}" if r.get("reason") else ""))
        covered = sorted({r.get("event") for r in rows})
        lines.append(f"共 {len(rows)} 条，已覆盖事件：{'、'.join(covered)}。")
        missing = sorted(set(AUDIT.EVENT_TYPES) - set(covered))
        if missing:
            lines.append("还没记到的事件：" + "、".join(missing)
                         + "（没发生过就不用补，底账只记真发生的事）。")
        self.log(self.audit_log, "\n".join(lines))


def main() -> int:
    root = tk.Tk()
    Gui(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
