#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
职业平台 · 主界面（career-platform-gui.py）

版块（2026-11-29 用户定：先把所有功能的样式都加入；P0 已做完）：
  仪表盘        统计卡 + 各版块状态（数字只读底账有的，不造数）
  审检与注册    共用核心，已跑通；点按钮打开 shared-core-gui.py
  Kill Switch   P0 已跑通：触发锁死，解除要写原因 + 审计链完整
  误报队列      P0 已跑通：待验证->验证中->已确认/误报/无法复现/需客户确认
  防守白名单    P0 已跑通：D-001..D-006 演练执行/撤销，永不自动清单硬拒绝
  防守          已跑通：监控 -> 发现 -> 拦截/锁定/追踪 -> 报告（演练模式，
                单一弱信号只告警；D-004 必须人批准；Kill Switch 锁定时全停）
  报告          P0 已跑通：十节报告，只取已确认发现，附交付前检查单
  WiFi 安全实验 v0.4.13 仪表盘直接嵌进本窗口（viz_embed.py，懒加载，
                第一次选 WiFi 版块才嵌）；v0.4.13 已复制到职业平台目录内
                （/media/data/aitools/visual-cracking-platform-v04-13），
                单平台，不分两个；链本身在那个本地副本里，不在本界面重做；
                嵌不进去时走启动兜底；关窗口前先停仪表盘的扫描子进程
  Web 安全检测  左边栏独立版块（不在 WiFi 里）：SQL 注入 / XSS /
                文件上传，只做检测；锁定目标后才检测（web-sidebar-v1）
  知识库        PTES 七阶段骨架 + ATT&CK 企业域 15 战术骨架 +
                OWASP WSTG v4.2 12 测试类别骨架已入库；
                全文、逐项条目、ASVS、移动域不在本版里
  AI 调用       已跑通：攻击循环 PTES 2-6 步 + 30 工具库（演练模式，
                不运行工具、不发包；黄灯逐项批准，红灯拒绝，
                结果须回填证据位置）；本地 AI 真调起来了
                （ai_calling.py：Ollama 模型 local，诊断 / 知识库
                先行选方法 / 写报告草稿，工具只提议不执行）
  AI 自主（WiFi 版块顶部） 人只选目标、批一次，机器自己跑
                诊断 -> 选方法 -> WPS / 握手 / PMKID -> 报告草稿
                （wifi_auto_loop.py；WPS -p 永不自动；只动锁定
                快照内的一个目标；一键停止只停本轮，不锁急停）
  底账          已跑通：读 platform-audit.py 的底账，验链、按序号查全程

样式：WiFi 深蓝统一（辅导员给的，2026-11-20 定版）：
  底 #0f172a，卡片 #1e293b，边框 #334155，正文 #e2e8f0，
  柔和绿 #4ade80，次要文字 #94a3b8，主按钮蓝 #2563eb，危险红 #dc2626。

用法：把本文件放到和 shared-core-gui.py、五个共用核心工具、
四个 P0 模块（p0_kill_switch.py、p0_false_positive_queue.py、
p0_defense_whitelist.py、p0_report.py）、防守循环模块
（defense_loop.py）、攻击循环模块（attack_loop.py、
tool_library.py）、WiFi 薄接入模块（wifi_integration.py、viz_embed.py）和三个
方法论知识库模块
（ptes_kb.py、attack_kb.py、owasp_kb.py）、AI 调用模块
（ai_calling.py）同一个目录里（/media/data/aitools），再跑：
  python3 career-platform-gui.py
在 Ubuntu 上用 /usr/bin/python3 跑，Kali 上用 python3 跑。
依赖：Python 3 标准库 tkinter；P0 模块缺失时对应版块显示缺文件，
不影响其他版块。
"""

from __future__ import annotations

import getpass
import importlib.util
import os
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

HERE = Path(__file__).resolve().parent

BG = "#0f172a"
CARD = "#1e293b"
BORDER = "#334155"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
GREEN = "#4ade80"
BLUE = "#2563eb"
BLUE_DARK = "#1d4ed8"
RED = "#dc2626"
AMBER = "#f59e0b"


def load_module(name: str, filename: str):
    path = HERE / filename
    if not path.exists():
        return None
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules.setdefault(name, module)
        spec.loader.exec_module(module)
        return module
    except Exception:
        return None


AUDIT = load_module("platform_audit", "platform-audit.py")
KS_MOD = load_module("p0_kill_switch", "p0_kill_switch.py")
QUEUE_MOD = load_module("p0_false_positive_queue", "p0_false_positive_queue.py")
DEFENSE_MOD = load_module("p0_defense_whitelist", "p0_defense_whitelist.py")
LOOP_MOD = load_module("defense_loop", "defense_loop.py")
ATK_LOOP_MOD = load_module("attack_loop", "attack_loop.py")
TOOL_MOD = load_module("tool_library", "tool_library.py")
REPORT_MOD = load_module("p0_report", "p0_report.py")
CLOSEOUT_MOD = load_module("closeout", "closeout.py")
PTES_MOD = load_module("ptes_kb", "ptes_kb.py")
ATTACK_MOD = load_module("attack_kb", "attack_kb.py")
OWASP_MOD = load_module("owasp_kb", "owasp_kb.py")
WIFI_MOD = load_module("wifi_integration", "wifi_integration.py")
VIZ_EMBED_MOD = load_module("viz_embed", "viz_embed.py")
AI_MOD = load_module("ai_calling", "ai_calling.py")
AUTO_LOOP_MOD = load_module("wifi_auto_loop", "wifi_auto_loop.py")
EXAM_MOD = load_module("exam_mode", "exam_mode.py")
PRIV_MOD = load_module("privilege", "privilege.py")


def audit_counts():
    """只读底账有的数，不造数：返回 (总条数, 各事件计数, 链是否完整)。"""
    if AUDIT is None:
        return 0, {}, None
    try:
        ledger = AUDIT.AuditLedger()
        records = ledger.records()
        counts: dict[str, int] = {}
        for r in records:
            counts[str(r.get("event", ""))] = counts.get(str(r.get("event", "")), 0) + 1
        ok = AUDIT.verify_chain(records) is None
        return len(records), counts, ok
    except Exception:
        return 0, {}, False


class Shell:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        root.title("职业平台 · 本地 AI 安全运营平台")
        root.geometry("1280x1080")
        root.configure(bg=BG)
        style = ttk.Style(root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        self._apply_career_style(style)
        style.configure("Treeview", background=CARD, foreground=TEXT,
                        fieldbackground=CARD, bordercolor=BORDER)
        style.configure("Treeview.Heading", background=BORDER, foreground=TEXT)
        style.map("Treeview", background=[("selected", BLUE)])

        header = ttk.Frame(root)
        header.pack(fill="x", padx=12, pady=(10, 0))
        ttk.Label(header, text="职业平台 · 本地 AI 安全运营平台",
                  font=("TkDefaultFont", 14, "bold")).pack(side="left")
        # 当前模式常驻顶栏：考试模式一眼能看见，绝不在哪个版块里
        # 藏着。职业=全门（绿），考试=审检暂停（琥珀）。
        self.mode_var = tk.StringVar(value="模式：未知")
        self.mode_label = ttk.Label(header, textvariable=self.mode_var,
                                    font=("TkDefaultFont", 11, "bold"),
                                    foreground=RED)
        self.mode_label.pack(side="right", padx=(0, 8))
        ttk.Label(header, text="仅限于校内实验教学",
                  foreground=AMBER).pack(side="right")

        # 主体：左侧边栏导航 + 右侧内容区（2026-12-02：顶栏
        # Notebook 改侧边栏；11 个版块不变，只换导航容器）。
        body = ttk.Frame(root)
        body.pack(fill="both", expand=True, padx=12, pady=10)
        sidebar = tk.Frame(body, bg=CARD, width=200)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        self._content = ttk.Frame(body)
        self._content.pack(side="left", fill="both", expand=True)
        self._sections: dict[str, ttk.Frame] = {}
        self._nav_buttons: dict[str, tk.Button] = {}
        self._current_section: str | None = None
        self._build_sidebar(sidebar)
        self._build_dashboard()
        self._build_core()
        self._build_kill_switch()
        self._build_queue()
        self._build_defense()
        self._build_defense_loop()
        self._build_report()
        self._build_wifi()
        self._build_web()
        self._build_kb()
        self._build_attack()
        self._build_audit_tab()
        self._select_section("仪表盘")
        ttk.Label(root, text="人做决定、机器干活、人只审检。",
                  foreground=GREEN).pack(fill="x", padx=12, pady=(0, 10))
        self._refresh_mode_ui()

    # -- 左侧边栏导航 --------------------------------------------------------
    def _build_sidebar(self, parent) -> None:
        """左侧边栏：分组导航（工作台 / 安全作业 / 能力中心），
        选中项高亮。只做导航，不动任何版块内容。"""
        groups = [
            ("工作台", ["仪表盘"]),
            ("安全作业", ["审检与注册", "Kill Switch", "误报队列",
                        "防守白名单", "防守", "报告", "WiFi 安全实验",
                        "Web 安全检测"]),
            ("能力中心", ["知识库", "AI 调用", "底账"]),
        ]
        for gname, items in groups:
            tk.Label(parent, text=gname, bg=CARD, fg=MUTED,
                     font=("TkDefaultFont", 9, "bold"),
                     anchor="w").pack(fill="x", padx=10, pady=(12, 4))
            for name in items:
                btn = tk.Button(parent, text=name, bg=CARD, fg=TEXT,
                                activebackground=BORDER,
                                activeforeground=TEXT,
                                relief="flat", anchor="w", padx=14, pady=4,
                                font=("TkDefaultFont", 11),
                                command=lambda n=name: self._select_section(n))
                btn.pack(fill="x", padx=6, pady=1)
                self._nav_buttons[name] = btn

    def _new_section(self, name: str) -> ttk.Frame:
        """新建一个版块的内容框：放在右侧内容区里，登记后由
        _select_section 决定显隐。只建框不显示，首个版块由
        __init__ 末尾的 _select_section("仪表盘") 显示。"""
        frame = ttk.Frame(self._content)
        self._sections[name] = frame
        return frame

    def _select_section(self, name: str) -> None:
        """切版块：藏当前、显选中、高亮侧边栏、跑版块切换逻辑
        （WiFi 第一次选中时懒加载嵌仪表盘）。"""
        if name == self._current_section:
            return
        if self._current_section is not None:
            cur = self._sections.get(self._current_section)
            if cur is not None:
                cur.pack_forget()
        frame = self._sections.get(name)
        if frame is None:
            return
        frame.pack(fill="both", expand=True)
        self._current_section = name
        for item, btn in self._nav_buttons.items():
            if item == name:
                btn.configure(bg=BLUE, fg="white",
                              activebackground=BLUE_DARK)
            else:
                btn.configure(bg=CARD, fg=TEXT,
                              activebackground=BORDER)
        self._on_section_changed(name)

    # -- 考试模式开关 --------------------------------------------------------
    def _exam_mode(self) -> str:
        """当前模式：exam / professional。exam_mode.py 不在场时
        回空串，界面按未知显示，循环按全门处理。"""
        if EXAM_MOD is None:
            return ""
        try:
            return EXAM_MOD.get_mode(data_dir=HERE / "platform-data")
        except Exception:
            return ""

    def _refresh_mode_label(self) -> None:
        mode = self._exam_mode()
        if mode == "exam":
            self.mode_var.set("模式：考试（审检暂停）")
            self.mode_label.configure(foreground=AMBER)
        elif mode == "professional":
            self.mode_var.set("模式：职业（全门）")
            self.mode_label.configure(foreground=GREEN)
        else:
            self.mode_var.set("模式：未知（缺 exam_mode.py）")
            self.mode_label.configure(foreground=RED)

    def _refresh_mode_ui(self) -> None:
        """模式变了之后全界面同步：顶栏常驻标签、审检版块的
        当前模式行、AI 自主面板的登记/批准按钮状态。"""
        self._refresh_mode_label()
        mode = self._exam_mode()
        if hasattr(self, "core_mode_var"):
            if mode == "exam":
                self.core_mode_var.set("当前模式：考试（审检暂停）")
            elif mode == "professional":
                self.core_mode_var.set("当前模式：职业（全门）")
            else:
                self.core_mode_var.set("当前模式：未知（缺 exam_mode.py）")
        self._apply_mode_to_auto_panel()

    def _apply_mode_to_auto_panel(self) -> None:
        """考试模式：登记会话、一次批准两个按钮变灰（不用点了）；
        职业模式：恢复可用。面板的说明行也跟着换。"""
        if not hasattr(self, "_auto_register_btn"):
            return
        exam = self._exam_mode() == "exam"
        state = "disabled" if exam else "normal"
        self._auto_register_btn.configure(state=state)
        self._auto_approve_btn.configure(state=state)
        self.auto_serial.configure(state=state)
        if hasattr(self, "auto_mode_note"):
            self.auto_mode_note.configure(
                text="考试模式：不用登记注册码、不用一次批准——"
                     "选目标、点开始即批准；Kill Switch、快照锁定、"
                     "审计照常。"
                if exam else
                "WPS -p 永不自动；只动锁定快照内的一个目标；"
                "停止只停本轮，不锁 Kill Switch；跑完换目标要结束会话、"
                "用新码重开一场。")

    def _apply_career_style(self, style: ttk.Style) -> None:
        """职业平台自己的 ttk 样式（TFrame/TLabel/TButton/页签/输入框）。

        Dashboard._style() 会全局改这些样式（改成 Monospace 字体），
        嵌仪表盘后调一次这个方法刷回来。Treeview 不在这里刷，
        留给 Dashboard 的表用。
        """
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
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=CARD, foreground=MUTED,
                        padding=(12, 6))
        style.map("TNotebook.Tab",
                  background=[("selected", BG)],
                  foreground=[("selected", TEXT)])
        style.configure("TEntry", fieldbackground=CARD, foreground=TEXT,
                        bordercolor=BORDER, lightcolor=BORDER,
                        darkcolor=BORDER, insertcolor=TEXT)
        style.configure("Vertical.TScrollbar", background=CARD,
                        troughcolor=BG, bordercolor=BORDER,
                        arrowcolor=TEXT)

    def close(self) -> None:
        """关职业窗口：先停仪表盘的扫描子进程，再关窗口。

        不先停的话，airodump 这类扫描子进程会残留（v0.4.7 的
        教训）。close_dashboard 走 Dashboard 自己的 _on_close，
        只销毁嵌入框，不动职业窗口本身。
        """
        loop = getattr(self, "_auto_obj", None)
        if loop is not None:
            try:
                loop.request_stop("close")
            except Exception:  # noqa: BLE001
                pass
        if (getattr(self, "_viz_dash", None) is not None
                and VIZ_EMBED_MOD is not None):
            try:
                VIZ_EMBED_MOD.close_dashboard(self._viz_dash)
            except Exception:  # noqa: BLE001
                pass
            self._viz_dash = None
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    # -- 通用 ---------------------------------------------------------------
    def _card(self, parent, title: str, value: str, note: str = ""):
        frame = tk.Frame(parent, bg=CARD, relief="flat",
                         highlightbackground=BORDER, highlightthickness=1)
        frame.pack(side="left", fill="both", expand=True, padx=6, pady=6)
        tk.Label(frame, text=title, bg=CARD, fg=MUTED).pack(anchor="w",
                                                            padx=10, pady=(8, 0))
        tk.Label(frame, text=value, bg=CARD, fg=TEXT,
                 font=("TkDefaultFont", 16, "bold")).pack(anchor="w", padx=10)
        if note:
            tk.Label(frame, text=note, bg=CARD, fg=MUTED,
                     wraplength=180, justify="left").pack(anchor="w",
                                                          padx=10, pady=(0, 8))
        return frame

    def _stub_body(self, parent, badge: str, body: str):
        ttk.Label(parent, text=badge, foreground=AMBER).pack(
            anchor="w", padx=12, pady=(10, 0))
        box = tk.Text(parent, wrap="word", bg=CARD, fg=TEXT,
                      insertbackground=TEXT, relief="flat",
                      highlightbackground=BORDER, height=16)
        box.pack(fill="both", expand=True, padx=12, pady=10)
        box.insert("end", body)
        box.configure(state="disabled")
        return box

    def _build_stub(self, title: str, badge: str, body: str):
        tab = self._new_section(title)
        self._stub_body(tab, badge, body)

    def _textbox(self, parent, height: int = 8) -> tk.Text:
        box = tk.Text(parent, wrap="word", bg=CARD, fg=TEXT, relief="flat",
                      highlightbackground=BORDER, height=height)
        box.pack(fill="both", expand=True, padx=12, pady=6)
        box.configure(state="disabled")
        return box

    def _append(self, box: tk.Text, text: str) -> None:
        box.configure(state="normal")
        box.insert("end", text.rstrip() + "\n")
        box.see("end")
        box.configure(state="disabled")

    def _row(self, parent, label: str, width: int = 48, show: str = ""):
        frame = ttk.Frame(parent)
        frame.pack(fill="x", padx=12, pady=3)
        ttk.Label(frame, text=label, width=16).pack(side="left")
        entry = ttk.Entry(frame, width=width, show=show)
        entry.pack(side="left", fill="x", expand=True)
        return entry

    def _scrollable(self, page) -> ttk.Frame:
        """把一个版块包进可纵向滚动的容器：Canvas + 纵向滚动条。

        版块内容比窗口高时（AI 调用版块），滚轮 / 拖滚动条可
        翻到下面的面板。只改容器，不动里面的面板逻辑与样式。
        滚轮只在指针落在该版块内容上时才滚这个 Canvas，
        不影响其他版块和小文本框自己的滚动。
        """
        bar = ttk.Scrollbar(page, orient="vertical")
        bar.pack(side="right", fill="y")
        canvas = tk.Canvas(page, bg=BG, highlightthickness=0,
                           yscrollcommand=bar.set)
        canvas.pack(side="left", fill="both", expand=True)
        bar.configure(command=canvas.yview)
        inner = ttk.Frame(canvas)
        win = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>",
                   lambda _e: canvas.configure(
                       scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>",
                    lambda e: canvas.itemconfigure(win, width=e.width))

        def _over_inner(event) -> bool:
            under = event.widget.winfo_containing(event.x_root,
                                                  event.y_root)
            while under is not None:
                if under == inner:
                    return True
                parent = under.winfo_parent()
                under = under.nametowidget(parent) if parent else None
            return False

        def _scroll(event) -> None:
            if not _over_inner(event):
                return
            if event.num == 4:
                canvas.yview_scroll(-1, "units")
            elif event.num == 5:
                canvas.yview_scroll(1, "units")
            else:
                canvas.yview_scroll(-1 * int(event.delta / 120), "units")

        canvas.bind_all("<MouseWheel>", _scroll, add="+")
        canvas.bind_all("<Button-4>", _scroll, add="+")
        canvas.bind_all("<Button-5>", _scroll, add="+")
        return inner

    # -- 仪表盘 --------------------------------------------------------------
    def _build_dashboard(self) -> None:
        tab = self._new_section("仪表盘")
        total, counts, chain_ok = audit_counts()
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=6, pady=6)
        self._card(row, "底账记录", str(total),
                   "已落盘的审计事件" if AUDIT else "缺 platform-audit.py，未读数")
        self._card(row, "已签发", str(counts.get("issue", 0)))
        self._card(row, "已消费", str(counts.get("consume", 0)))
        self._card(row, "哈希链",
                   "完整" if chain_ok else ("断链" if chain_ok is False else "未知"),
                   "底账只记真发生的事")
        ttk.Label(tab, text="各版块状态", foreground=GREEN).pack(
            anchor="w", padx=12, pady=(6, 0))
        box = self._textbox(tab, height=12)
        box.configure(state="normal")
        box.insert("end",
                   "审检与注册：已跑通（机器码 / 发码 / 验码 / 批准 / 锁定 / 底账）\n"
                   "Kill Switch：已跑通（触发锁死，解除要写原因 + 审计链完整）\n"
                   "误报队列：已跑通（高严重度判误报要第二人复核）\n"
                   "防守白名单：已跑通（D-001..D-006 演练，未动真实系统）\n"
                   "防守：已跑通（监控->发现->拦截/锁定/追踪->报告，演练；"
                   "单一弱信号只告警，D-004 必须人批准）\n"
                   "报告：已跑通（十节，只取已确认发现）\n"
                   "WiFi 安全实验：v0.4.13 仪表盘嵌进本窗口（本地副本，单平台）\n"
                   "知识库：PTES 七阶段骨架 + ATT&CK 15 战术骨架 + "
                   "OWASP WSTG v4.2 12 类别骨架已入库；方法论三件收口\n"
                   "AI 调用：已跑通（攻击循环 PTES 2-6 步 + 30 工具库，演练）\n")
        box.configure(state="disabled")

    # -- 审检与注册 ----------------------------------------------------------
    def _build_core(self) -> None:
        tab = self._new_section("审检与注册")
        ttk.Label(tab, text="共用核心，已跑通",
                  foreground=GREEN).pack(anchor="w", padx=12, pady=(10, 0))
        box = self._textbox(tab, height=10)
        box.configure(state="normal")
        box.insert("end",
                   "机器码 -> 注册码（一码一次启动）-> 管理员口令（一次会话）\n"
                   "-> 整场批准（仅内存）-> 目标锁定快照 -> 动作校验\n\n"
                   "验码不通过，口令按钮打不开；签发先写日志再显示码；\n"
                   "关窗口会话就结束，下次启动要新码。\n"
                   "注册码全文、口令原文不进底账、不进日志。\n"
                   "Kill Switch 锁定时，登录、锁定、动作校验都拒绝。")
        box.configure(state="disabled")
        ttk.Button(tab, text="打开审检与注册界面",
                   command=self.open_core_gui,
                   style="Primary.TButton").pack(anchor="w", padx=12, pady=6)
        # -- 考试模式开关：只暂停注册码登记与管理员口令，其余照常。
        ttk.Label(tab, text="考试模式开关", foreground=GREEN).pack(
            anchor="w", padx=12, pady=(10, 0))
        ttk.Label(tab, text="考试模式只暂停两道门：注册码登记、"
                  "管理员口令（一次批准）。点开始即批准，人只剩"
                  "选目标 + 点开始。\n其余照常，一样不少：Kill Switch、"
                  "目标锁定快照、审计底账、红灯拒绝、WPS -p 永不自动。"
                  "切回职业模式立即恢复全门。切换本身也记进底账。",
                  foreground=MUTED, wraplength=900,
                  justify="left").pack(anchor="w", padx=12)
        self.core_mode_var = tk.StringVar(value="当前模式：未知")
        ttk.Label(tab, textvariable=self.core_mode_var,
                  foreground=AMBER).pack(anchor="w", padx=12)
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=12, pady=6)
        ttk.Button(row, text="切到考试模式",
                   command=self._switch_to_exam,
                   style="Primary.TButton").pack(side="left")
        ttk.Button(row, text="切回职业模式",
                   command=self._switch_to_professional).pack(
                       side="left", padx=6)

    def _switch_to_exam(self) -> None:
        """切到考试模式：先弹确认框，说清暂停什么、留下什么。"""
        if EXAM_MOD is None:
            messagebox.showwarning("缺文件",
                                   "同目录没有 exam_mode.py，"
                                   "先下载那个文件再切换。")
            return
        if not messagebox.askyesno(
                "切到考试模式",
                "切到考试模式后暂停两道门：\n"
                "· 注册码登记（不用发码、不用登记序号）\n"
                "· 管理员口令 / 一次批准（选目标、点开始即批准）\n\n"
                "以下照常，一样不少：\n"
                "· Kill Switch（锁定时全停）\n"
                "· 目标锁定快照（只动快照内的一个目标）\n"
                "· 审计底账（这次切换本身也记进底账）\n"
                "· 红灯拒绝、WPS -p 永不自动\n\n"
                "确定切到考试模式吗？"):
            return
        try:
            EXAM_MOD.set_mode("exam", data_dir=HERE / "platform-data",
                              actor=getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("切换失败", str(exc))
            return
        self._refresh_mode_ui()
        messagebox.showinfo("已切到考试模式",
                            "审检暂停：选目标、点开始即批准。\n"
                            "切回职业模式立即恢复全门。")

    def _switch_to_professional(self) -> None:
        """切回职业模式：立即恢复全门，不用确认。"""
        if EXAM_MOD is None:
            messagebox.showwarning("缺文件",
                                   "同目录没有 exam_mode.py，"
                                   "先下载那个文件再切换。")
            return
        try:
            EXAM_MOD.set_mode("professional",
                              data_dir=HERE / "platform-data",
                              actor=getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("切换失败", str(exc))
            return
        self._refresh_mode_ui()
        messagebox.showinfo("已切回职业模式",
                            "全门已恢复：注册码登记、管理员口令都要。")

    def open_core_gui(self) -> None:
        path = HERE / "shared-core-gui.py"
        if not path.exists():
            messagebox.showwarning("缺文件",
                                   "同目录没有 shared-core-gui.py，"
                                   "先下载那个文件再打开。")
            return
        try:
            subprocess.Popen([sys.executable, str(path)], cwd=str(HERE))
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("打不开", f"启动失败：{exc}")

    # -- Kill Switch ---------------------------------------------------------
    def _kill_switch(self):
        if KS_MOD is None:
            raise RuntimeError("同目录没有 p0_kill_switch.py。")
        return KS_MOD.KillSwitch()

    def _build_kill_switch(self) -> None:
        tab = self._new_section("Kill Switch")
        self.ks_status = tk.StringVar(value="状态：未知")
        ttk.Label(tab, textvariable=self.ks_status,
                  foreground=RED).pack(anchor="w", padx=12, pady=(10, 0))
        self.ks_reason = self._row(tab, "原因（必填）")
        self.ks_actor = self._row(tab, "操作人")
        self.ks_actor.insert(0, getpass.getuser())
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=12, pady=6)
        ttk.Button(row, text="触发急停（锁死）", command=self.ks_trigger,
                   style="Danger.TButton").pack(side="left")
        ttk.Button(row, text="解除锁定", command=self.ks_release).pack(
            side="left", padx=6)
        ttk.Button(row, text="刷新状态", command=self.ks_refresh).pack(side="left")
        ttk.Label(tab, text="触发后：新动作不再发出，已生效的防守动作保持现状，"
                  "不自动回滚；重启不绕过锁定。",
                  foreground=MUTED).pack(anchor="w", padx=12)
        self.ks_log = self._textbox(tab, height=10)
        self.ks_refresh()

    def ks_refresh(self) -> None:
        if KS_MOD is None:
            self.ks_status.set("状态：缺 p0_kill_switch.py")
            return
        try:
            ks = self._kill_switch()
            st = ks.state()
            if st["locked"]:
                self.ks_status.set(
                    f"状态：已锁定（触发人 {st['actor']}，时间 {st['triggered_at']}）\n"
                    f"原因：{st['reason']}")
            else:
                self.ks_status.set("状态：未锁定")
            self.ks_log.configure(state="normal")
            self.ks_log.delete("1.0", "end")
            for r in ks.log_records():
                self.ks_log.insert(
                    "end", f"#{r['seq']} {r['time']} {r['event']} "
                           f"{r['actor']} 原因：{r['reason']}\n")
            self.ks_log.configure(state="disabled")
        except Exception as exc:  # noqa: BLE001
            self.ks_status.set(f"状态：读不了（{exc}），按锁定处理。")

    def ks_trigger(self) -> None:
        try:
            self._kill_switch().trigger(self.ks_reason.get(),
                                        self.ks_actor.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("触发失败", str(exc))
            return
        self._append(self.ks_log, "Kill Switch 已触发锁定。")
        self.ks_refresh()

    def ks_release(self) -> None:
        try:
            self._kill_switch().release(self.ks_reason.get(),
                                        self.ks_actor.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("解除失败", str(exc))
            return
        self._append(self.ks_log, "Kill Switch 已解除。")
        self.ks_refresh()

    # -- 误报队列 ------------------------------------------------------------
    def _queue(self):
        if QUEUE_MOD is None:
            raise RuntimeError("同目录没有 p0_false_positive_queue.py。")
        return QUEUE_MOD.FalsePositiveQueue()

    def _build_queue(self) -> None:
        tab = self._new_section("误报队列")
        self.q_title = self._row(tab, "标题")
        self.q_source = self._row(tab, "来源（工具+版本）")
        self.q_source.insert(0, "手工测试")
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=12, pady=3)
        ttk.Label(row, text="声称严重度", width=16).pack(side="left")
        self.q_severity = tk.StringVar(value="中")
        ttk.OptionMenu(row, self.q_severity, "中",
                       "严重", "高", "中", "低", "信息").pack(side="left")
        self.q_assets = self._row(tab, "受影响资产（;分隔）")
        self.q_cvss = self._row(tab, "CVSS 向量（可空）")
        self.q_cwe = self._row(tab, "CWE（可空）")
        row2 = ttk.Frame(tab)
        row2.pack(fill="x", padx=12, pady=3)
        ttk.Button(row2, text="入队", command=self.q_add,
                   style="Primary.TButton").pack(side="left")
        ttk.Button(row2, text="刷新列表", command=self.q_refresh).pack(
            side="left", padx=6)
        self.q_reason = self._row(tab, "处置理由（必填）")
        self.q_verifier = self._row(tab, "验证人")
        self.q_reviewer = self._row(tab, "第二复核人（高严重度判误报必填）")
        self.q_verify_loc = self._row(tab, "验证记录位置")
        self.q_twice = tk.BooleanVar(value=False)
        ttk.Checkbutton(tab, text="已从干净会话二次复现成功",
                        variable=self.q_twice).pack(anchor="w", padx=12)
        row3 = ttk.Frame(tab)
        row3.pack(fill="x", padx=12, pady=3)
        for label, cmd in (("开始验证", "验证中"), ("确认", "已确认"),
                           ("判误报", "误报"), ("无法复现", "无法复现"),
                           ("需客户确认", "需客户确认")):
            ttk.Button(row3, text=label,
                       command=lambda s=cmd: self.q_move(s)).pack(side="left", padx=2)
        ttk.Button(row3, text="重开", command=self.q_reopen).pack(side="left", padx=2)
        self.q_tree = ttk.Treeview(tab, columns=("id", "title", "sev", "status"),
                                   show="headings", height=6)
        for col, name in (("id", "编号"), ("title", "标题"),
                          ("sev", "严重度"), ("status", "状态")):
            self.q_tree.heading(col, text=name)
        self.q_tree.column("id", width=70)
        self.q_tree.column("title", width=320)
        self.q_tree.column("sev", width=70)
        self.q_tree.column("status", width=100)
        self.q_tree.pack(fill="both", expand=True, padx=12, pady=6)
        self.q_refresh()

    def _q_selected(self) -> str:
        sel = self.q_tree.selection()
        if not sel:
            messagebox.showwarning("没选条目", "先在列表里选一条。")
            return ""
        return self.q_tree.item(sel[0], "values")[0]

    def q_refresh(self) -> None:
        if QUEUE_MOD is None:
            return
        for row in self.q_tree.get_children():
            self.q_tree.delete(row)
        for it in self._queue().sorted_items():
            self.q_tree.insert("", "end", values=(
                it["queue_id"], it["title"], it["claimed_severity"], it["status"]))

    def q_add(self) -> None:
        try:
            it = self._queue().add(
                title=self.q_title.get(), source=self.q_source.get(),
                severity=self.q_severity.get(), assets=self.q_assets.get(),
                cvss=self.q_cvss.get(), cwe=self.q_cwe.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("入队失败", str(exc))
            return
        self.q_refresh()
        messagebox.showinfo("已入队", f"队列编号：{it['queue_id']}，状态：待验证。")

    def q_move(self, to_status: str) -> None:
        qid = self._q_selected()
        if not qid:
            return
        try:
            self._queue().move(
                qid, to_status, actor=self.q_verifier.get() or getpass.getuser(),
                reason=self.q_reason.get(), verifier=self.q_verifier.get(),
                second_reviewer=self.q_reviewer.get(),
                verify_location=self.q_verify_loc.get(),
                confirmed_twice=self.q_twice.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("改状态失败", str(exc))
            return
        self.q_refresh()

    def q_reopen(self) -> None:
        qid = self._q_selected()
        if not qid:
            return
        try:
            self._queue().reopen(qid, actor=self.q_verifier.get() or getpass.getuser(),
                                 reason=self.q_reason.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("重开失败", str(exc))
            return
        self.q_refresh()

    # -- 防守白名单 ----------------------------------------------------------
    def _defense(self):
        if DEFENSE_MOD is None:
            raise RuntimeError("同目录没有 p0_defense_whitelist.py。")
        return DEFENSE_MOD.DefenseWhitelist()

    def _build_defense(self) -> None:
        tab = self._new_section("防守白名单")
        ttk.Label(tab, text="演练模式：只记日志，不动真实防火墙/账号/服务/文件。",
                  foreground=AMBER).pack(anchor="w", padx=12, pady=(10, 0))
        self.d_entry = tk.StringVar(value="D-001")
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=12, pady=3)
        ttk.Label(row, text="条目", width=16).pack(side="left")
        ttk.OptionMenu(row, self.d_entry, "D-001",
                       "D-001", "D-002", "D-003", "D-004", "D-005",
                       "D-006").pack(side="left")
        self.d_target = self._row(tab, "目标（IP/账号/会话）")
        self.d_evidence = self._row(tab, "触发证据（必填）")
        row2 = ttk.Frame(tab)
        row2.pack(fill="x", padx=12, pady=3)
        ttk.Button(row2, text="演练执行", command=self.d_execute,
                   style="Primary.TButton").pack(side="left")
        ttk.Button(row2, text="检查到期并自动撤销",
                   command=self.d_expiry).pack(side="left", padx=6)
        self.d_action = self._row(tab, "撤销的动作编号")
        row3 = ttk.Frame(tab)
        row3.pack(fill="x", padx=12, pady=3)
        ttk.Button(row3, text="演练撤销", command=self.d_revoke).pack(side="left")
        self.d_log = self._textbox(tab, height=12)
        if DEFENSE_MOD is not None:
            lines = []
            for e in DEFENSE_MOD.ENTRIES:
                lines.append(f"{e['id']} {e['action']}：{e['trigger']}\n"
                             f"    最长 {e['max_minutes']} 分钟，撤销：{e['revoke']}\n")
            lines.append("\n永远不自动：永久封禁、删除账号/数据、反攻、改边界防火墙/"
                         "封网段、大规模改密、批量锁账号、重启域控、关停整机、"
                         "发完整敏感内容。")
            self.d_log.configure(state="normal")
            self.d_log.insert("end", "".join(lines))
            self.d_log.configure(state="disabled")

    def d_execute(self) -> None:
        try:
            rec = self._defense().execute(
                self.d_entry.get(), self.d_target.get(),
                actor=getpass.getuser(),
                trigger_evidence=self.d_evidence.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("执行失败", str(exc))
            return
        self._append(self.d_log,
                     f"演练执行：{rec['action_id']} {rec['action']} -> {rec['target']}，"
                     f"到期 {rec['expires_at']}。")

    def d_revoke(self) -> None:
        aid = self.d_action.get().strip()
        if not aid:
            messagebox.showwarning("缺编号", "先填要撤销的动作编号，如 D-001-001。")
            return
        try:
            rec = self._defense().revoke(aid, actor=getpass.getuser(),
                                         reason="界面提前撤销")
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("撤销失败", str(exc))
            return
        self._append(self.d_log, f"演练撤销：{rec['action_id']} 已撤销。")

    def d_expiry(self) -> None:
        try:
            done = self._defense().check_expiry()
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("检查失败", str(exc))
            return
        self._append(self.d_log,
                     f"到期检查：自动撤销 {len(done)} 条。"
                     if done else "到期检查：没有到期的动作。")

    # -- 防守循环：监控 -> 发现 -> 拦截/锁定/追踪 -> 报告 -------------------
    def _loop(self):
        if LOOP_MOD is None:
            raise RuntimeError("同目录没有 defense_loop.py。")
        if getattr(self, "_loop_obj", None) is None:
            self._loop_obj = LOOP_MOD.DefenseLoop()
        return self._loop_obj

    def _build_defense_loop(self) -> None:
        tab = self._new_section("防守")
        ttk.Label(tab, text="演练模式：只记日志，不动真实防火墙/账号/服务/文件。",
                  foreground=AMBER).pack(anchor="w", padx=12, pady=(10, 0))
        self.dl_status = tk.StringVar(value="Kill Switch：未知；会话：未登记")
        ttk.Label(tab, textvariable=self.dl_status,
                  foreground=RED).pack(anchor="w", padx=12)
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=12, pady=3)
        ttk.Label(row, text="已批准会话序号", width=16).pack(side="left")
        self.dl_serial = ttk.Entry(row, width=24)
        self.dl_serial.pack(side="left")
        ttk.Button(row, text="登记已批准会话", command=self.dl_set_session,
                   style="Primary.TButton").pack(side="left", padx=6)
        ttk.Label(tab, text="会话批准只在本窗口有效，关窗口就失效；"
                  "共用核心的批准读不到，须由操作者显式登记。",
                  foreground=MUTED).pack(anchor="w", padx=12)
        self.dl_source = self._row(tab, "来源（IP）")
        row2 = ttk.Frame(tab)
        row2.pack(fill="x", padx=12, pady=3)
        ttk.Label(row2, text="信号", width=16).pack(side="left")
        self.dl_signal = tk.StringVar(value="port_scan")
        signals = ["port_scan", "login_fail", "tool_signature",
                   "unknown_traffic", "brute_force_attempt", "login_success",
                   "abnormal_process", "unauthorized_account",
                   "sensitive_file_touched", "suspicious_session",
                   "confirmed_intrusion"]
        ttk.OptionMenu(row2, self.dl_signal, "port_scan", *signals).pack(
            side="left")
        self.dl_detector = self._row(tab, "检测器")
        self.dl_account = self._row(tab, "账号（登录相关）")
        self.dl_session = self._row(tab, "会话号（可疑会话）")
        self.dl_file = self._row(tab, "文件（被碰文件）")
        row3 = ttk.Frame(tab)
        row3.pack(fill="x", padx=12, pady=3)
        ttk.Button(row3, text="上报告警并评估", command=self.dl_ingest,
                   style="Primary.TButton").pack(side="left")
        ttk.Button(row3, text="刷新", command=self.dl_refresh).pack(
            side="left", padx=6)
        self.dl_reason = self._row(tab, "拒绝原因（必填）")
        row4 = ttk.Frame(tab)
        row4.pack(fill="x", padx=12, pady=3)
        for label, cmd in (("批准", "approve"), ("拒绝", "refuse"),
                           ("批准并演练执行", "approve_execute"),
                           ("自动演练执行", "auto_execute")):
            ttk.Button(row4, text=label,
                       command=lambda c=cmd: self.dl_proposal_action(c)
                       ).pack(side="left", padx=2)
        self.dl_tree = ttk.Treeview(
            tab, columns=("id", "entry", "target", "status"),
            show="headings", height=4)
        for col, name in (("id", "提议"), ("entry", "条目"),
                          ("target", "目标"), ("status", "状态")):
            self.dl_tree.heading(col, text=name)
        self.dl_tree.column("id", width=70)
        self.dl_tree.column("entry", width=70)
        self.dl_tree.column("target", width=220)
        self.dl_tree.column("status", width=100)
        self.dl_tree.pack(fill="x", padx=12, pady=6)
        self.dl_active = ttk.Treeview(
            tab, columns=("id", "entry", "target", "expires"),
            show="headings", height=3)
        for col, name in (("id", "动作"), ("entry", "条目"),
                          ("target", "目标"), ("expires", "到期")):
            self.dl_active.heading(col, text=name)
        self.dl_active.column("id", width=90)
        self.dl_active.column("entry", width=70)
        self.dl_active.column("target", width=220)
        self.dl_active.column("expires", width=180)
        self.dl_active.pack(fill="x", padx=12, pady=6)
        row5 = ttk.Frame(tab)
        row5.pack(fill="x", padx=12, pady=3)
        self.dl_action = ttk.Entry(row5, width=24)
        self.dl_action.pack(side="left")
        ttk.Button(row5, text="演练撤销该动作",
                   command=self.dl_revoke).pack(side="left", padx=6)
        ttk.Button(row5, text="检查到期并自动撤销",
                   command=self.dl_expiry).pack(side="left")
        self.dl_incident = self._row(tab, "事件编号（INC-xxx）")
        row6 = ttk.Frame(tab)
        row6.pack(fill="x", padx=12, pady=3)
        ttk.Button(row6, text="看时间线", command=self.dl_timeline).pack(
            side="left")
        ttk.Button(row6, text="生成报告段落",
                   command=self.dl_report_section).pack(side="left", padx=6)
        self.dl_log = self._textbox(tab, height=8)
        self.dl_refresh()

    def _dl_selected(self) -> str:
        sel = self.dl_tree.selection()
        if not sel:
            messagebox.showwarning("没选提议", "先在提议列表里选一条。")
            return ""
        return self.dl_tree.item(sel[0], "values")[0]

    def dl_refresh(self) -> None:
        if LOOP_MOD is None:
            self.dl_status.set("缺 defense_loop.py")
            return
        try:
            loop = self._loop()
            ks = "Kill Switch：未知"
            if KS_MOD is not None:
                ks = ("Kill Switch：已锁定" if KS_MOD.KillSwitch().is_locked()
                      else "Kill Switch：未锁定")
            sess = loop.session_status()
            ss = (f"会话：已批准（{sess['serial']}）" if sess.get("serial")
                  else "会话：未登记")
            self.dl_status.set(f"{ks}；{ss}")
            for row in self.dl_tree.get_children():
                self.dl_tree.delete(row)
            for p in loop.proposals():
                self.dl_tree.insert("", "end", values=(
                    p["proposal_id"], p["entry_id"], p["target"], p["status"]))
            for row in self.dl_active.get_children():
                self.dl_active.delete(row)
            for a in loop.active_actions():
                self.dl_active.insert("", "end", values=(
                    a["action_id"], a["entry_id"], a["target"],
                    a["expires_at"]))
        except Exception as exc:  # noqa: BLE001
            self.dl_status.set(f"刷新失败：{exc}")

    def dl_set_session(self) -> None:
        try:
            self._loop().set_session_approved(self.dl_serial.get(),
                                              getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("登记失败", str(exc))
            return
        self.dl_refresh()

    def dl_ingest(self) -> None:
        try:
            loop = self._loop()
            alert = loop.ingest_alert(
                self.dl_source.get(), self.dl_signal.get(),
                detector=self.dl_detector.get(), account=self.dl_account.get(),
                session_id=self.dl_session.get(), file_path=self.dl_file.get(),
                strength=("strong" if self.dl_signal.get()
                          in ("abnormal_process", "unauthorized_account",
                              "sensitive_file_touched", "suspicious_session",
                              "confirmed_intrusion") else "weak"))
            made = loop.evaluate(alert["incident_id"])
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("上报告警失败", str(exc))
            return
        self.dl_refresh()
        self._append(self.dl_log,
                     f"告警 {alert['alert_id']}（{alert['signal_name']}）"
                     f"已记入事件 {alert['incident_id']}。"
                     + (f"新提议 {len(made)} 条："
                        + "、".join(f"{p['proposal_id']} {p['entry_id']}"
                                    f"->{p['target']}" for p in made)
                        if made else "单一弱信号，只告警，不提案。"))

    def dl_proposal_action(self, cmd: str) -> None:
        pid = self._dl_selected()
        if not pid:
            return
        try:
            loop = self._loop()
            if cmd == "approve":
                loop.approve(pid, getpass.getuser())
            elif cmd == "refuse":
                loop.refuse(pid, getpass.getuser(), self.dl_reason.get())
            elif cmd == "approve_execute":
                loop.approve(pid, getpass.getuser())
                loop.execute(pid, getpass.getuser())
            elif cmd == "auto_execute":
                loop.execute(pid, getpass.getuser(), auto=True)
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("操作失败", str(exc))
            return
        self.dl_refresh()
        self._append(self.dl_log, f"提议 {pid}：{cmd} 已执行（演练）。")

    def dl_revoke(self) -> None:
        aid = self.dl_action.get().strip()
        if not aid:
            messagebox.showwarning("缺编号", "先填要撤销的动作编号，如 D-001-001。")
            return
        try:
            self._loop().revoke_action(aid, getpass.getuser(),
                                       self.dl_reason.get() or "界面提前撤销")
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("撤销失败", str(exc))
            return
        self.dl_refresh()

    def dl_expiry(self) -> None:
        try:
            done = self._loop().check_expiry()
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("检查失败", str(exc))
            return
        self.dl_refresh()
        self._append(self.dl_log,
                     f"到期检查：自动撤销 {len(done)} 条。"
                     if done else "到期检查：没有到期的动作。")

    def dl_timeline(self) -> None:
        inc = self.dl_incident.get().strip()
        if not inc:
            messagebox.showwarning("缺编号", "先填事件编号，如 INC-001。")
            return
        try:
            text = self._loop().timeline_text(inc)
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("看时间线失败", str(exc))
            return
        self._append(self.dl_log, text)

    def dl_report_section(self) -> None:
        inc = self.dl_incident.get().strip()
        if not inc:
            messagebox.showwarning("缺编号", "先填事件编号，如 INC-001。")
            return
        try:
            text = self._loop().report_section(inc)
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("生成失败", str(exc))
            return
        self._append(self.dl_log, text)

    # -- 攻击循环 + 30 工具库 -------------------------------------------------
    def _attack_loop(self):
        if ATK_LOOP_MOD is None:
            raise RuntimeError("同目录没有 attack_loop.py。")
        if getattr(self, "_attack_obj", None) is None:
            self._attack_obj = ATK_LOOP_MOD.AttackLoop()
        return self._attack_obj

    def _build_attack(self) -> None:
        tab = self._new_section("AI 调用")
        # 内容比窗口高：包进滚动容器，滚轮可翻到底部面板。
        tab = self._scrollable(tab)
        ttk.Label(tab, text="演练模式：只记计划与校验，不运行工具、不发包、不填假结果。",
                  foreground=AMBER).pack(anchor="w", padx=12, pady=(10, 0))
        self.ak_status = tk.StringVar(value="Kill Switch：未知；会话：未登记")
        ttk.Label(tab, textvariable=self.ak_status,
                  foreground=RED).pack(anchor="w", padx=12)
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=12, pady=3)
        ttk.Label(row, text="已批准会话序号", width=16).pack(side="left")
        self.ak_serial = ttk.Entry(row, width=24)
        self.ak_serial.pack(side="left")
        ttk.Button(row, text="登记已批准会话", command=self.ak_set_session,
                   style="Primary.TButton").pack(side="left", padx=6)
        ttk.Label(tab, text="会话批准只在本窗口有效，关窗口就失效；"
                  "共用核心的批准读不到，须由操作者显式登记。",
                  foreground=MUTED).pack(anchor="w", padx=12)
        row2 = ttk.Frame(tab)
        row2.pack(fill="x", padx=12, pady=3)
        ttk.Label(row2, text="PTES 阶段", width=16).pack(side="left")
        self.ak_stage = tk.StringVar(value="ptes-2-intel")
        stages = ["ptes-2-intel", "ptes-3-threat", "ptes-4-vuln",
                  "ptes-5-exploit", "ptes-6-post"]
        ttk.OptionMenu(row2, self.ak_stage, "ptes-2-intel", *stages).pack(
            side="left")
        ttk.Label(row2, text="分级", width=8).pack(side="left", padx=(12, 0))
        self.ak_tier = tk.StringVar(value="默认")
        ttk.OptionMenu(row2, self.ak_tier, "默认", "默认", "green",
                       "yellow").pack(side="left")
        ttk.Label(row2, text="红灯不让立项", foreground=MUTED).pack(
            side="left", padx=6)
        self.ak_target = self._row(tab, "目标（授权范围内）")
        self.ak_tool = self._row(tab, "工具（30 库里选）")
        self.ak_command = self._row(tab, "计划命令")
        row3 = ttk.Frame(tab)
        row3.pack(fill="x", padx=12, pady=3)
        ttk.Button(row3, text="立一项计划", command=self.ak_plan,
                   style="Primary.TButton").pack(side="left")
        ttk.Button(row3, text="刷新", command=self.ak_refresh).pack(
            side="left", padx=6)
        self.ak_reason = self._row(tab, "拒绝原因（必填）")
        row4 = ttk.Frame(tab)
        row4.pack(fill="x", padx=12, pady=3)
        for label, cmd in (("批准", "approve"), ("拒绝", "refuse"),
                           ("演练执行", "dry_run"), ("关闭", "close")):
            ttk.Button(row4, text=label,
                       command=lambda c=cmd: self.ak_step_action(c)
                       ).pack(side="left", padx=2)
        self.ak_tree = ttk.Treeview(
            tab, columns=("id", "stage", "target", "tier", "status"),
            show="headings", height=4)
        for col, name in (("id", "步骤"), ("stage", "阶段"),
                          ("target", "目标"), ("tier", "分级"),
                          ("status", "状态")):
            self.ak_tree.heading(col, text=name)
        self.ak_tree.column("id", width=70)
        self.ak_tree.column("stage", width=90)
        self.ak_tree.column("target", width=180)
        self.ak_tree.column("tier", width=60)
        self.ak_tree.column("status", width=90)
        self.ak_tree.pack(fill="x", padx=12, pady=6)
        self.ak_result = self._row(tab, "回填结果（真实跑完）")
        self.ak_evidence = self._row(tab, "证据位置（必填）")
        row5 = ttk.Frame(tab)
        row5.pack(fill="x", padx=12, pady=3)
        ttk.Button(row5, text="回填结果", command=self.ak_record_result,
                   style="Primary.TButton").pack(side="left")
        ttk.Button(row5, text="看时间线", command=self.ak_timeline).pack(
            side="left", padx=6)
        ttk.Label(tab, text="30 工具库（调研第 6.1 节，6+7+7+4+2+4 = 30，"
                  "默认全是未练）", foreground=GREEN).pack(
                      anchor="w", padx=12, pady=(6, 0))
        row6 = ttk.Frame(tab)
        row6.pack(fill="x", padx=12, pady=3)
        ttk.Label(row6, text="分类", width=16).pack(side="left")
        self.ak_cat = tk.StringVar(value="全部")
        cats = ["全部", "基础/侦察/扫描", "Web", "内网/AD", "WiFi",
                "密码/凭证", "Android"]
        ttk.OptionMenu(row6, self.ak_cat, "全部", *cats,
                       command=lambda _: self.ak_refresh_tools()).pack(
                           side="left")
        self.ak_tool_tree = ttk.Treeview(
            tab, columns=("name", "cat", "tier", "mastery"),
            show="headings", height=5)
        for col, name in (("name", "工具"), ("cat", "分类"),
                          ("tier", "分级"), ("mastery", "掌握")):
            self.ak_tool_tree.heading(col, text=name)
        self.ak_tool_tree.column("name", width=170)
        self.ak_tool_tree.column("cat", width=110)
        self.ak_tool_tree.column("tier", width=80)
        self.ak_tool_tree.column("mastery", width=70)
        self.ak_tool_tree.pack(fill="x", padx=12, pady=6)
        self.ak_tool_tree.bind("<<TreeviewSelect>>",
                               lambda _: self.ak_show_tool())
        row7 = ttk.Frame(tab)
        row7.pack(fill="x", padx=12, pady=3)
        ttk.Label(row7, text="掌握改为", width=16).pack(side="left")
        self.ak_mastery = tk.StringVar(value="练过")
        ttk.OptionMenu(row7, self.ak_mastery, "练过", "未练", "练过",
                       "精通").pack(side="left")
        self.ak_note = ttk.Entry(row7, width=40)
        self.ak_note.pack(side="left", padx=6)
        ttk.Button(row7, text="登记掌握", command=self.ak_set_mastery,
                   style="Primary.TButton").pack(side="left")
        ttk.Label(tab, text="登记掌握须写清在哪个自有靶场跑完了全流程，"
                  "只会跑 --help 不算会。", foreground=MUTED).pack(
                      anchor="w", padx=12)
        self.ak_detail = self._textbox(tab, height=4)
        self.ak_log = self._textbox(tab, height=3)
        self.ak_refresh()
        self.ak_refresh_tools()
        self._build_ai_panels(tab)

    # -- 本地 AI：真模型（ai_calling.py）--------------------------------------
    def _ai(self):
        if AI_MOD is None:
            raise RuntimeError("同目录没有 ai_calling.py。")
        if getattr(self, "_ai_obj", None) is None:
            self._ai_obj = AI_MOD.AICalling()
        return self._ai_obj

    def _build_ai_panels(self, tab) -> None:
        ttk.Label(tab, text="本地 AI（真模型 local，Ollama 127.0.0.1:11434）："
                  "诊断 / 选方法 / 写草稿是真问模型；工具只提议、不执行。",
                  foreground=GREEN).pack(anchor="w", padx=12, pady=(10, 0))
        self.ai_status = tk.StringVar(value="模型：未检查")
        ttk.Label(tab, textvariable=self.ai_status,
                  foreground=MUTED).pack(anchor="w", padx=12)
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=12, pady=3)
        ttk.Button(row, text="检查模型", command=self.ai_check_model,
                   style="Primary.TButton").pack(side="left")
        ttk.Button(row, text="AI 诊断", command=self.ai_diagnose,
                   style="Primary.TButton").pack(side="left", padx=6)
        ttk.Label(row, text="诊断只读，Kill Switch 锁定时也能看。",
                  foreground=MUTED).pack(side="left")
        self.ai_diag_box = self._textbox(tab, height=4)
        ttk.Label(tab, text="AI 选方法（知识库先行：先查 PTES / ATT&CK / OWASP，"
                  "查不到就明说；模型在允许列表里选一个）",
                  foreground=GREEN).pack(anchor="w", padx=12, pady=(6, 0))
        self.ai_target = self._row(tab, "目标（类型/标识）")
        self.ai_target.insert(0, "asus3000 WPS")
        self.ai_bssid = self._row(tab, "目标 BSSID（提议用）")
        self.ai_bssid.insert(0, "60:CF:84:66:DE:1D")
        row2 = ttk.Frame(tab)
        row2.pack(fill="x", padx=12, pady=3)
        ttk.Button(row2, text="AI 选方法", command=self.ai_select_method,
                   style="Primary.TButton").pack(side="left")
        ttk.Button(row2, text="提议这个工具（只提议，不执行）",
                   command=self.ai_propose).pack(side="left", padx=6)
        ttk.Label(row2, text="提议要已登记会话 + 未锁定 + 快照内目标。",
                  foreground=MUTED).pack(side="left")
        self.ai_method_box = self._textbox(tab, height=5)
        ttk.Label(tab, text="AI 写报告草稿（只取已确认且字段全的发现，"
                  "缺字段的列出不进；模型不在就不写）",
                  foreground=GREEN).pack(anchor="w", padx=12, pady=(6, 0))
        row3 = ttk.Frame(tab)
        row3.pack(fill="x", padx=12, pady=3)
        ttk.Button(row3, text="AI 写报告草稿", command=self.ai_draft_report,
                   style="Primary.TButton").pack(side="left")
        self.ai_report_box = self._textbox(tab, height=5)

    def _ai_register_session(self) -> None:
        serial = self.ak_serial.get().strip()
        if not serial:
            raise RuntimeError("先在上面“已批准会话序号”里填序号并点登记。")
        self._ai().set_session_approved(serial, getpass.getuser())

    def ai_check_model(self) -> None:
        try:
            st = self._ai().model_status()
        except Exception as exc:  # noqa: BLE001
            self.ai_status.set(f"模型检查失败：{exc}")
            return
        self.ai_status.set(
            f"模型 {st['model']}：{'已接通' if st['ok'] else '不可用'}"
            f"——{st['detail']}")

    def _ai_state(self) -> dict:
        tasks: dict[str, int] = {}
        try:
            for s in self._attack_loop().steps():
                tasks[s["status"]] = tasks.get(s["status"], 0) + 1
        except Exception:  # noqa: BLE001
            pass
        queue: dict[str, int] = {}
        try:
            if QUEUE_MOD is not None:
                for it in QUEUE_MOD.FalsePositiveQueue().sorted_items():
                    queue[it["status"]] = queue.get(it["status"], 0) + 1
        except Exception:  # noqa: BLE001
            pass
        locked = None
        try:
            if KS_MOD is not None:
                locked = bool(KS_MOD.KillSwitch().is_locked())
        except Exception:  # noqa: BLE001
            pass
        wifi = "未知"
        try:
            if WIFI_MOD is not None:
                st = WIFI_MOD.find_viz_platform()
                wifi = ("已找到" if st.get("found") else "未找到")
        except Exception:  # noqa: BLE001
            pass
        aps = 0
        try:
            if getattr(self, "_viz_dash", None) is not None:
                aps = len(getattr(self._viz_dash, "aps", []) or [])
        except Exception:  # noqa: BLE001
            pass
        return {"aps": aps, "tasks": tasks, "queue": queue,
                "alerts": 0, "kill_switch_locked": locked, "wifi": wifi}

    def ai_diagnose(self) -> None:
        try:
            res = self._ai().diagnose(self._ai_state())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("诊断失败", str(exc))
            return
        src = "模型" if res["source"] == "model" else "规则兜底"
        self._append(self.ai_diag_box,
                     f"【AI 诊断 · 来源：{src}】\n{res['text']}"
                     + (f"\n注：{res.get('note', '')}"
                        if res.get("note") else ""))

    def ai_select_method(self) -> None:
        try:
            res = self._ai().select_method(self.ai_target.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("选方法失败", str(exc))
            return
        hits = "\n".join(
            f"- [{h['kb']}] {h['title']}（{h['ref']}）：{h['snippet']}"
            for h in res.get("kb_hits", [])) or "知识库无命中。"
        self._last_method = res.get("method")
        self._append(self.ai_method_box,
                     f"【AI 选方法 · 来源：{res['source']}】\n"
                     f"知识库命中：\n{hits}\n"
                     f"模型选的方法：{res.get('method') or '没选'}\n"
                     f"{res.get('reason') or ''}"
                     + (f"\n注：{res.get('note', '')}"
                        if res.get("note") else ""))

    def ai_propose(self) -> None:
        method = getattr(self, "_last_method", None)
        if not method:
            messagebox.showwarning("没选方法", "先点“AI 选方法”，模型选出方法再提议。")
            return
        try:
            self._ai_register_session()
            prop = self._ai().propose_tool(
                method, self.ai_bssid.get(), actor=getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("提议被拒", str(exc))
            return
        self._append(self.ai_method_box,
                     f"【已提议 {prop['proposal_id']}，只提议、没执行】\n"
                     f"动作：{prop['action']} 目标：{prop['bssid']} "
                     f"校验：{prop['check_reason']}\n"
                     "执行是另外的人工步骤：WiFi 走左边 WiFi 安全实验，"
                     "攻击走上面“批准 / 演练执行”。")

    def ai_draft_report(self) -> None:
        try:
            findings = CLOSEOUT_MOD.Closeout().confirmed_findings()
            res = self._ai().draft_report_section(findings)
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("写草稿失败", str(exc))
            return
        excl = "\n".join(
            f"- {e['finding_id']}：{e['reason']}"
            for e in res.get("excluded", [])) or "无"
        self._append(self.ai_report_box,
                     f"【AI 写报告草稿 · 来源：{res['source']}】\n"
                     f"{res.get('text') or res.get('note', '')}\n"
                     f"被排除的：\n{excl}")

    def _ak_selected(self) -> str:
        sel = self.ak_tree.selection()
        if not sel:
            messagebox.showwarning("没选步骤", "先在步骤列表里选一步。")
            return ""
        return self.ak_tree.item(sel[0], "values")[0]

    def ak_refresh(self) -> None:
        if ATK_LOOP_MOD is None:
            self.ak_status.set("缺 attack_loop.py")
            return
        try:
            loop = self._attack_loop()
            ks = "Kill Switch：未知"
            if KS_MOD is not None:
                ks = ("Kill Switch：已锁定" if KS_MOD.KillSwitch().is_locked()
                      else "Kill Switch：未锁定")
            sess = loop.session_status()
            ss = (f"会话：已批准（{sess['serial']}）" if sess.get("serial")
                  else "会话：未登记")
            self.ak_status.set(f"{ks}；{ss}")
            for row in self.ak_tree.get_children():
                self.ak_tree.delete(row)
            for s in loop.steps():
                self.ak_tree.insert("", "end", values=(
                    s["step_id"], s["stage_name"], s["target"],
                    s["tier_name"], s["status"]))
        except Exception as exc:  # noqa: BLE001
            self.ak_status.set(f"刷新失败：{exc}")

    def ak_set_session(self) -> None:
        try:
            self._attack_loop().set_session_approved(self.ak_serial.get(),
                                                getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("登记失败", str(exc))
            return
        self.ak_refresh()

    def ak_plan(self) -> None:
        try:
            tier = self.ak_tier.get()
            step = self._attack_loop().plan_step(
                stage_tag=self.ak_stage.get(), target=self.ak_target.get(),
                tool=self.ak_tool.get(), command=self.ak_command.get(),
                tier="" if tier == "默认" else tier)
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("立项失败", str(exc))
            return
        self.ak_refresh()
        self._append(self.ak_log,
                     f"已立项 {step['step_id']} {step['stage_name']} "
                     f"{step['tier_name']}，状态待批准。")

    def ak_step_action(self, cmd: str) -> None:
        sid = self._ak_selected()
        if not sid:
            return
        try:
            loop = self._attack_loop()
            if cmd == "approve":
                loop.approve(sid, getpass.getuser())
            elif cmd == "refuse":
                loop.refuse(sid, getpass.getuser(), self.ak_reason.get())
            elif cmd == "dry_run":
                loop.run_dry(sid, getpass.getuser())
            elif cmd == "close":
                loop.close_step(sid, getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("操作失败", str(exc))
            return
        self.ak_refresh()
        self._append(self.ak_log, f"步骤 {sid}：{cmd} 已执行（演练）。")

    def ak_record_result(self) -> None:
        sid = self._ak_selected()
        if not sid:
            return
        try:
            self._attack_loop().record_result(
                sid, self.ak_result.get(), evidence=self.ak_evidence.get(),
                actor=getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("回填失败", str(exc))
            return
        self.ak_refresh()
        self._append(self.ak_log, f"步骤 {sid}：结果已回填（须有证据位置）。")

    def ak_timeline(self) -> None:
        sid = self._ak_selected()
        if not sid:
            return
        try:
            text = self._attack_loop().timeline_text(sid)
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("看时间线失败", str(exc))
            return
        self._append(self.ak_log, text)

    def ak_refresh_tools(self) -> None:
        if TOOL_MOD is None:
            return
        try:
            cat = self.ak_cat.get()
            tools = (TOOL_MOD.list_tools()
                     if cat == "全部" else TOOL_MOD.list_tools(cat))
            for row in self.ak_tool_tree.get_children():
                self.ak_tool_tree.delete(row)
            for t in tools:
                self.ak_tool_tree.insert("", "end", values=(
                    t["name"], t["category"], t["tier"], t["mastery"]))
        except Exception as exc:  # noqa: BLE001
            self._append(self.ak_log, f"工具库刷新失败：{exc}")

    def ak_show_tool(self) -> None:
        sel = self.ak_tool_tree.selection()
        if not sel or TOOL_MOD is None:
            return
        name = self.ak_tool_tree.item(sel[0], "values")[0]
        try:
            t = TOOL_MOD.get_tool(name)
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("看工具失败", str(exc))
            return
        self.ak_detail.configure(state="normal")
        self.ak_detail.delete("1.0", "end")
        self.ak_detail.insert("end",
                              f"{t['name']}（{t['category']}，{t['tier']}）\n"
                              f"用途：{t['purpose']}\n"
                              f"适用：{t['use_when']}\n"
                              f"禁用：{t['not_when']}\n"
                              f"PTES：{t['ptes_stage']}  "
                              f"ATT&CK：{t['attack_tactic']}\n"
                              f"掌握：{t['mastery']}"
                              + (f"（{t['mastery_date']}：{t['mastery_note']}）"
                                 if t["mastery_note"] else "（未练）"))
        self.ak_detail.configure(state="disabled")

    def ak_set_mastery(self) -> None:
        sel = self.ak_tool_tree.selection()
        if not sel or TOOL_MOD is None:
            messagebox.showwarning("没选工具", "先在工具列表里选一个工具。")
            return
        name = self.ak_tool_tree.item(sel[0], "values")[0]
        try:
            TOOL_MOD.set_mastery(name, self.ak_mastery.get(),
                                 self.ak_note.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("登记失败", str(exc))
            return
        self.ak_refresh_tools()
        self.ak_show_tool()

    # -- WiFi 安全实验：v0.4.13 仪表盘嵌进本窗口（viz_embed.py）
    def _wifi(self):
        if WIFI_MOD is None:
            raise RuntimeError("同目录没有 wifi_integration.py。")
        if getattr(self, "_wifi_obj", None) is None:
            self._wifi_obj = WIFI_MOD.WifiIntegration()
        return self._wifi_obj

    def _build_wifi(self) -> None:
        # v0.4.13 仪表盘直接嵌进本版块（viz_embed.py），不再另开窗口。
        # 仪表盘是 v0.4.13 本身：范围、授权、Kill Switch、审计都按
        # 它自己的门走；共用核心的发码、验码、批准在“审检与注册”版块。
        tab = self._new_section("WiFi 安全实验")
        # AI 自主面板 + 仪表盘加进来后内容比窗口高：包进滚动容器，
        # 与 AI 调用版块同一套做法（2026-12-01：页面上下滑不动）。
        tab = self._scrollable(tab)
        self._viz_dash = None
        self._viz_frame = None
        self._viz_embedded = False
        self._viz_embed_failed = False
        self._wifi_fallback = None
        self.wf_log = None
        top = ttk.Frame(tab)
        top.pack(fill="x", padx=12, pady=(8, 0))
        self.wf_status = tk.StringVar(
            value="状态：仪表盘未打开，选一下左边 WiFi 安全实验就嵌进来。")
        ttk.Label(top, textvariable=self.wf_status, foreground=AMBER,
                  wraplength=1000, justify="left").pack(
                      side="left", fill="x", expand=True)
        ttk.Button(top, text="关闭仪表盘",
                   command=self.wf_close_embedded).pack(side="right", padx=6)
        ttk.Label(tab, text="仪表盘是 v0.4.13 本身（本地副本，7 个内页签），"
                  "链在副本里，不在这里重做；关职业窗口前会先停掉"
                  "仪表盘的扫描子进程。",
                  foreground=MUTED, wraplength=1200,
                  justify="left").pack(anchor="w", padx=12)
        self._build_auto_panel(tab)
        self._wifi_body = ttk.Frame(tab)
        self._wifi_body.pack(fill="both", expand=True, padx=6, pady=6)

    # -- Web 安全检测：左边栏独立版块，不在 WiFi 里（web-sidebar-v1）--------
    # 锁定修复（web-lockfix-v1）：每张卡只保留一个模块对象，锁定和
    # 检测共用它；之前每次点都新建对象，锁存在一个对象里、检测去
    # 另一个新对象里找快照，才会出现“已锁定又让重新锁定”的死锁。
    # 重启后锁定修复（web-restartlock-v1）：XSS/文件上传把快照存到
    # 磁盘，重启后新对象一加载就有快照，界面内存里的锁定记录却丢
    # 了——结束会话必须先建对象再清磁盘快照，锁定被拒“已锁定”时
    # 也要先看磁盘快照是不是同一个目标。
    # 三个模块（web_sqli / web_xss / web_upload）只做检测，不取数据、
    # 不写、不删、不 POST 破坏性内容；接线只按任务给的接口写：
    # lock_target(url, param) + sqli_scan / xss_scan / file_upload_scan，
    # 返回 {vulnerable, evidence, method, reason}。模块文件本身不
    # 在这里读、不在这里改；缺模块时显示“模块未安装”，不崩界面。
    _WEB_SPECS = [
        ("sqli", "SQL注入", "web_sqli.py", "WebSqli", "sqli_scan", "id"),
        ("xss", "XSS", "web_xss.py", "WebXss", "xss_scan", "q"),
        ("upload", "文件上传", "web_upload.py", "WebUpload",
         "file_upload_scan", "file"),
    ]

    def _web_module(self, filename: str, modname: str):
        """取一个 Web 模块：先同目录（load_module），再
        /media/data/aitools。取不到返回 None，调用方显示
        “模块未安装”，不抛错。"""
        mod = load_module(modname, filename)
        if mod is not None:
            return mod
        path = Path("/media/data/aitools") / filename
        if not path.exists():
            return None
        try:
            spec = importlib.util.spec_from_file_location(modname, path)
            module = importlib.util.module_from_spec(spec)
            sys.modules.setdefault(modname, module)
            spec.loader.exec_module(module)
            return module
        except Exception:
            return None

    def _web_new_obj(self, spec):
        """按规格建一个全新的模块对象（web-lockfix-v1 的第二处标记）。
        只在该卡第一次需要时调用一次，结果缓存在
        self._web_modules 里，锁定和检测共用同一个对象；
        不再每次点击都新建——新建对象丢快照正是死锁的根子。"""
        _key, _name, filename, classname, _scan, _param = spec
        mod = self._web_module(filename, filename[:-3])
        if mod is None:
            raise RuntimeError("模块未安装")
        cls = getattr(mod, classname, None)
        if cls is None:
            raise RuntimeError("模块未安装")
        return cls()

    def _web_obj(self, key: str, spec):
        """取该卡缓存的模块对象，没有就建一个并缓存。"""
        obj = self._web_modules.get(key)
        if obj is None:
            obj = self._web_new_obj(spec)
            self._web_modules[key] = obj
        return obj

    def _build_web(self) -> None:
        tab = self._new_section("Web 安全检测")
        tab = self._scrollable(tab)
        self._web_cards: dict = {}
        self._web_locked: dict = {}
        self._web_pending: dict = {}
        self._web_modules: dict = {}
        ttk.Label(tab, text="Web 安全检测",
                  font=("TkDefaultFont", 13, "bold")).pack(
                      anchor="w", padx=12, pady=(10, 0))
        ttk.Label(tab, text="只做检测，不取数据、不写、不删；"
                  "先填目标、点锁定，锁定成功才能点检测；"
                  "检测不在打开页面时自动跑，只在点检测时跑。",
                  foreground=MUTED, wraplength=1100,
                  justify="left").pack(anchor="w", padx=12)
        for key, name, _fn, _cls, _scan, default_param in self._WEB_SPECS:
            card = tk.Frame(tab, bg=CARD, highlightbackground=BORDER,
                            highlightthickness=1)
            card.pack(fill="x", padx=12, pady=6)
            tk.Label(card, text=name, bg=CARD, fg=TEXT,
                     font=("TkDefaultFont", 11, "bold")).pack(
                         anchor="w", padx=10, pady=(8, 0))
            url_entry = self._row(card, "目标 URL")
            param_entry = self._row(card, "参数")
            param_entry.insert(0, default_param)
            result_var = tk.StringVar(value="未锁定")
            tk.Label(card, textvariable=result_var, bg=CARD, fg=MUTED,
                     wraplength=1000, justify="left").pack(
                         anchor="w", padx=10, pady=(0, 4))
            btn_row = ttk.Frame(card)
            btn_row.pack(fill="x", padx=10, pady=(0, 8))
            ttk.Button(btn_row, text="锁定",
                       command=lambda k=key: self._web_lock(k),
                       style="Primary.TButton").pack(side="left")
            ttk.Button(btn_row, text="检测",
                       command=lambda k=key: self._web_scan(k),
                       style="Primary.TButton").pack(side="left", padx=6)
            ttk.Button(btn_row, text="结束会话",
                       command=lambda k=key: self._web_end_session(k),
                       ).pack(side="left", padx=6)
            self._web_cards[key] = {
                "name": name, "url_entry": url_entry,
                "param_entry": param_entry, "result_var": result_var,
            }
        self.web_log = self._textbox(tab, height=6)

    def _web_spec(self, key: str):
        for spec in self._WEB_SPECS:
            if spec[0] == key:
                return spec
        return None

    def _web_set_result(self, key: str, text: str, ok: bool = False) -> None:
        card = self._web_cards.get(key)
        if card is None:
            return
        card["result_var"].set(text[:200])
        # 日志只记模块名 + 结果，不记目标 URL、口令、PIN、证据全文。
        try:
            self._append(self.web_log,
                         f"[{card['name']}] {text[:120]}")
        except Exception:
            pass

    def _web_snapshot_targets(self, obj) -> list:
        """从模块对象的 snapshot() 里读出已锁定的 (URL, 参数) 对。

        快照形状不统一：有的是 {"target_url", "target_param"}，
        有的是 {"targets": [{"url", "param"}]}，有的只有
        snapshot_hash。能读到的对都返回，读不到返回空列表。"""
        try:
            snap = obj.snapshot() if hasattr(obj, "snapshot") else None
        except Exception:  # noqa: BLE001
            return []
        if not isinstance(snap, dict):
            return []
        pairs: list = []

        def _add(d) -> None:
            if not isinstance(d, dict):
                return
            u = d.get("target_url") or d.get("url") or ""
            p = d.get("target_param") or d.get("param") or ""
            if u and p:
                pairs.append((str(u), str(p)))

        _add(snap)
        targets = snap.get("targets")
        if isinstance(targets, list):
            for t in targets:
                _add(t)
        return pairs

    def _web_has_snapshot(self, obj) -> bool:
        """模块对象现在有没有磁盘/内存快照（目标对或哈希任一）。"""
        if self._web_snapshot_targets(obj):
            return True
        try:
            snap = obj.snapshot() if hasattr(obj, "snapshot") else None
        except Exception:  # noqa: BLE001
            return False
        return bool(isinstance(snap, dict) and snap.get("snapshot_hash"))

    @staticmethod
    def _web_is_refusal(res) -> bool:
        """lock_target / reset_snapshot 的返回值是不是拒绝。

        形状有：False、(False, 原因)、{"ok": False}、
        {"locked": False}、{"error"/"refused": ...}。成功形状：
        True、(True, ...)、快照 dict、None，都不算拒绝。"""
        if res is False:
            return True
        if isinstance(res, (tuple, list)):
            return len(res) > 0 and res[0] is False
        if isinstance(res, dict):
            return (res.get("ok") is False or res.get("locked") is False
                    or bool(res.get("error") or res.get("refused")))
        return False

    @staticmethod
    def _web_reason_text(res, exc=None) -> str:
        """从拒绝返回值或异常里取出原因文字。"""
        if exc is not None:
            return str(exc)
        if isinstance(res, (tuple, list)):
            parts = [str(p) for p in res[1:] if p]
            return parts[0] if parts else ""
        if isinstance(res, dict):
            return str(res.get("reason") or res.get("error")
                       or res.get("refused") or "")
        if isinstance(res, str):
            return res
        return ""

    def _web_lock(self, key: str) -> None:
        spec = self._web_spec(key)
        card = self._web_cards.get(key)
        if spec is None or card is None:
            return
        url = card["url_entry"].get().strip()
        param = card["param_entry"].get().strip()
        if not url or not param:
            self._web_set_result(key, "被拒：先填目标 URL 和参数")
            return
        # 同一个目标再点锁定：已经锁了，不再调 lock_target，直接
        # 显示已锁定——之前这里每次都新建对象再调一次，才会被
        # 模块以“本场快照不可改”拒绝。
        if self._web_locked.get(key) == (url, param):
            self._web_set_result(key, f"已锁定（参数 {param}），可以点检测",
                                 ok=True)
            return
        # 已锁了另一个目标：先结束会话再锁新目标，不直接调 lock。
        if self._web_locked.get(key) is not None:
            self._web_set_result(key, "先结束会话再锁定新目标")
            return
        obj = None
        res = None
        try:
            obj = self._web_obj(key, spec)
            res = obj.lock_target(url, param)
        except Exception as exc:  # noqa: BLE001
            reason = str(exc)[:120]
            if "已锁定" in reason and obj is not None:
                # 重启后遗留的磁盘快照：同一个目标就认作已锁定，
                # 不同目标才让先结束会话。
                pairs = self._web_snapshot_targets(obj)
                if (url, param) in pairs:
                    self._web_locked[key] = (url, param)
                    self._web_set_result(
                        key, f"已锁定（参数 {param}），可以点检测", ok=True)
                    return
                if pairs:
                    self._web_set_result(key, "先结束会话再锁定新目标")
                    return
            self._web_set_result(key, f"被拒：{reason}")
            return
        if self._web_is_refusal(res):
            reason = self._web_reason_text(res)[:120]
            if "已锁定" in reason and obj is not None:
                pairs = self._web_snapshot_targets(obj)
                if (url, param) in pairs:
                    self._web_locked[key] = (url, param)
                    self._web_set_result(
                        key, f"已锁定（参数 {param}），可以点检测", ok=True)
                    return
                if pairs:
                    self._web_set_result(key, "先结束会话再锁定新目标")
                    return
            self._web_set_result(key, f"被拒：{reason or '锁定失败'}")
            return
        self._web_locked[key] = (url, param)
        self._web_set_result(key, f"已锁定（参数 {param}），可以点检测",
                             ok=True)

    def _web_end_session(self, key: str) -> None:
        """结束本场会话（web-restartlock-v1）：先建对象再清磁盘快照。

        重启后界面内存里的锁定记录丢了，但 XSS/文件上传的快照
        还在磁盘上。旧代码只在有缓存对象时才调 reset_snapshot，
        重启后缓存是空的，于是只显示“未锁定”，磁盘快照永远清
        不掉，再点锁定就一直被拒。现在不管有没有缓存，都先建
        一个对象（它会加载磁盘快照），再调 reset_snapshot() 清
        掉。职业模式下模块拒绝清快照时，显示拒绝，不清界面
        里的锁定记录；本来就没锁、磁盘上也没有快照时，只显示
        “未锁定”，不报错。"""
        card = self._web_cards.get(key)
        if card is None:
            return
        spec = self._web_spec(key)
        if spec is None:
            self._web_locked.pop(key, None)
            self._web_modules.pop(key, None)
            self._web_set_result(key, "未锁定")
            return
        had_lock = self._web_locked.get(key) is not None
        try:
            obj = self._web_obj(key, spec)
        except Exception as exc:  # noqa: BLE001
            if had_lock:
                self._web_set_result(key, f"被拒：{str(exc)[:120]}")
                return
            self._web_locked.pop(key, None)
            self._web_modules.pop(key, None)
            self._web_set_result(key, "未锁定")
            return
        has_snapshot = self._web_has_snapshot(obj)
        try:
            try:
                res = obj.reset_snapshot()
            except TypeError:
                res = obj.reset_snapshot("结束会话")
        except Exception as exc:  # noqa: BLE001
            self._web_set_result(key, f"被拒：{str(exc)[:120]}")
            return
        if self._web_is_refusal(res):
            reason = self._web_reason_text(res)[:120]
            if had_lock or has_snapshot:
                # 真有锁/快照但清不掉（职业模式）：显示拒绝，
                # 界面锁定记录不动，磁盘快照也不动。
                self._web_set_result(key, f"被拒：{reason or '清快照被拒'}")
                return
            # 本来就没锁、磁盘上也没有快照：拒绝没有意义。
            self._web_locked.pop(key, None)
            self._web_modules.pop(key, None)
            self._web_set_result(key, "未锁定")
            return
        self._web_locked.pop(key, None)
        self._web_modules.pop(key, None)
        self._web_set_result(key, "未锁定")

    def _web_scan(self, key: str) -> None:
        spec = self._web_spec(key)
        card = self._web_cards.get(key)
        if spec is None or card is None:
            return
        url = card["url_entry"].get().strip()
        param = card["param_entry"].get().strip()
        locked = self._web_locked.get(key)
        if locked is None or locked != (url, param):
            self._web_set_result(key, "被拒：未锁定目标")
            return
        if self._web_modules.get(key) is None:
            # 锁定的对象丢了（例如重启后）：当作未锁定，不新建
            # 对象去测——新建对象没有快照，测了也是白拒。
            self._web_set_result(key, "被拒：未锁定目标")
            return
        if self._web_pending.get(key, {}).get("thread") is not None \
                and self._web_pending[key]["thread"].is_alive():
            self._web_set_result(key, "检测进行中，稍等")
            return
        pending: dict = {"done": False, "result": None, "error": ""}
        self._web_pending[key] = pending

        def _run() -> None:
            try:
                # 用锁定那同一个缓存对象测，不新建：新建对象没有
                # 快照，模块会以“未锁定目标”拒绝。
                obj = self._web_modules.get(key)
                if obj is None:
                    raise RuntimeError("未锁定目标")
                scan = getattr(obj, spec[4])
                pending["result"] = scan(url, param)
            except Exception as exc:  # noqa: BLE001
                pending["error"] = str(exc)
            finally:
                pending["done"] = True

        pending["thread"] = threading.Thread(target=_run, daemon=True)
        pending["thread"].start()
        self._web_set_result(key, "检测进行中……")
        self.root.after(500, lambda k=key: self._web_poll(k))

    def _web_poll(self, key: str) -> None:
        pending = self._web_pending.get(key)
        if pending is None:
            return
        thread = pending.get("thread")
        if thread is not None and thread.is_alive():
            self.root.after(500, lambda k=key: self._web_poll(k))
            return
        if pending.get("error"):
            self._web_set_result(key, f"被拒：{pending['error'][:120]}")
            return
        res = pending.get("result")
        if isinstance(res, dict):
            vulnerable = res.get("vulnerable")
            method = str(res.get("method") or "")[:60]
            reason = str(res.get("reason") or "")[:120]
            evidence = str(res.get("evidence") or "")[:120]
            if vulnerable:
                text = f"发现可利用（{method}）：{reason}"
                if evidence:
                    text += f"；证据：{evidence}"
            elif vulnerable is False:
                text = f"未发现（{method}）：{reason}" if reason \
                    else "未发现"
            else:
                text = f"被拒：{reason}" if reason else "被拒：检测无结果"
            self._web_set_result(key, text, ok=bool(vulnerable))
        elif isinstance(res, bool):
            self._web_set_result(key,
                                 "发现可利用" if res else "未发现",
                                 ok=res)
        else:
            self._web_set_result(key, "被拒：检测无结果")

    # -- AI 自主：人只选目标、批一次，机器跑全程 ------------------------------
    def _build_auto_panel(self, tab) -> None:
        # 不自动启动任何东西：面板只在人点了“开始自主”后才跑。
        self._auto_obj = None
        self._auto_thread = None
        self._auto_last_seq = 0
        self._auto_error = ""
        panel = ttk.Frame(tab)
        panel.pack(fill="x", padx=12, pady=(6, 0))
        ttk.Label(panel, text="AI 自主：人只选目标、批一次，机器自己跑"
                  "诊断 -> 选方法 -> WPS / 握手 / PMKID -> 报告草稿。",
                  foreground=GREEN).pack(anchor="w")
        row = ttk.Frame(panel)
        row.pack(fill="x", pady=3)
        ttk.Label(row, text="已批准会话序号", width=16).pack(side="left")
        self.auto_serial = ttk.Entry(row, width=20)
        self.auto_serial.pack(side="left")
        self._auto_register_btn = ttk.Button(
            row, text="登记会话", command=self._auto_register,
            style="Primary.TButton")
        self._auto_register_btn.pack(side="left", padx=6)
        self.auto_status = tk.StringVar(value="状态：未登记")
        ttk.Label(row, textvariable=self.auto_status,
                  foreground=MUTED).pack(side="left")
        row2 = ttk.Frame(panel)
        row2.pack(fill="x", pady=3)
        ttk.Label(row2, text="目标 BSSID", width=16).pack(side="left")
        self.auto_bssid = ttk.Entry(row2, width=20)
        self.auto_bssid.pack(side="left")
        self.auto_bssid.insert(0, "60:CF:84:66:DE:1D")
        ttk.Label(row2, text="SSID", width=8).pack(side="left")
        self.auto_ssid = ttk.Entry(row2, width=16)
        self.auto_ssid.pack(side="left")
        self.auto_ssid.insert(0, "asus3000")
        ttk.Label(row2, text="信道", width=6).pack(side="left")
        self.auto_channel = ttk.Entry(row2, width=6)
        self.auto_channel.pack(side="left")
        self.auto_channel.insert(0, "6")
        ttk.Label(row2, text="门牌号（可选）", width=11).pack(side="left")
        self.auto_room = ttk.Entry(row2, width=8)
        self.auto_room.pack(side="left")
        ttk.Button(row2, text="从仪表盘选中目标填入",
                   command=self._auto_fill_target).pack(side="left", padx=6)
        ttk.Button(row2, text="锁定目标", command=self._auto_lock,
                   style="Primary.TButton").pack(side="left")
        row3 = ttk.Frame(panel)
        row3.pack(fill="x", pady=3)
        self._auto_approve_btn = ttk.Button(
            row3, text="一次批准（管整场）", command=self._auto_approve,
            style="Primary.TButton")
        self._auto_approve_btn.pack(side="left")
        ttk.Button(row3, text="开始自主", command=self._auto_start,
                   style="Primary.TButton").pack(side="left", padx=6)
        ttk.Button(row3, text="停止", command=self._auto_stop,
                   style="Danger.TButton").pack(side="left")
        self.auto_step = tk.StringVar(value="步骤：未开始")
        ttk.Label(row3, textvariable=self.auto_step,
                  foreground=MUTED).pack(side="left", padx=6)
        self.auto_mode_note = ttk.Label(
            panel, text="WPS -p 永不自动；只动锁定快照内的一个目标；"
            "停止只停本轮，不锁 Kill Switch；跑完换目标要结束会话、"
            "用新码重开一场；deauth 后端默认 aireplay-ng，"
            "mdk4 缺失自动回落；特权默认 root 直跑，polkit 需先装策略。",
            foreground=MUTED)
        self.auto_mode_note.pack(anchor="w")
        row4 = ttk.Frame(panel)
        row4.pack(fill="x", pady=3)
        ttk.Label(row4, text="deauth 后端", width=16).pack(side="left")
        self.auto_deauth = ttk.Combobox(
            row4, values=["aireplay-ng", "mdk4", "auto"], width=12,
            state="readonly")
        self.auto_deauth.set("aireplay-ng")
        self.auto_deauth.pack(side="left")
        ttk.Label(row4, text="特权", width=8).pack(side="left")
        self.auto_priv = ttk.Combobox(
            row4, values=["root", "polkit"], width=10, state="readonly")
        self.auto_priv.set("root")
        self.auto_priv.pack(side="left")
        self.auto_priv_status = tk.StringVar(value="特权：未检测")
        ttk.Label(row4, textvariable=self.auto_priv_status,
                  foreground=MUTED).pack(side="left", padx=6)
        self.auto_log = self._textbox(panel, height=5)

    def _auto_loop(self):
        if AUTO_LOOP_MOD is None:
            raise RuntimeError("同目录没有 wifi_auto_loop.py。")
        if getattr(self, "_auto_obj", None) is None:
            dry = os.environ.get("WIFI_AUTO_DRY_RUN") == "1"
            deauth = getattr(self, "auto_deauth", None)
            priv = getattr(self, "auto_priv", None)
            self._auto_obj = AUTO_LOOP_MOD.WifiAutoLoop(
                dry_run=dry,
                deauth_backend=deauth.get() if deauth else "aireplay-ng",
                privilege=priv.get() if priv else "root")
            self._auto_attach_dash()
        return self._auto_obj

    def _auto_attach_dash(self) -> None:
        """仪表盘在场时，把它的任务队列 / 并行注册 / 范围门接给循环：
        任务进同一个队列，一键停止连循环的链一起杀，范围多一道门。
        仪表盘没嵌进来时循环照样跑，只是没有这两样。"""
        loop = getattr(self, "_auto_obj", None)
        dash = getattr(self, "_viz_dash", None)
        if loop is None:
            return
        if dash is not None:
            loop._task_sink = getattr(dash, "store", None)
            loop._parallel = getattr(dash, "parallel", None)
            loop._scope_check = (
                lambda ssid, bssid: dash.scope.check(ssid=ssid,
                                                     bssid=bssid))

    def _auto_refresh_status(self) -> None:
        try:
            st = self._auto_loop().status()
        except Exception:
            return
        tgt = st.get("target") or {}
        if st.get("serial") == "exam-mode":
            sess = "考试模式（无序号）"
        elif st.get("serial"):
            sess = "已登记 " + st["serial"]
        else:
            sess = "未登记"
        self.auto_status.set(
            f"状态：{sess}"
            f"；{'已锁定 ' + str(tgt.get('bssid', '')) if tgt else '未锁定'}"
            f"；{'已批准一次' if st.get('approved') else '未批准'}")
        self.auto_step.set(f"步骤：{st.get('step') or '未开始'}"
                           f"（{st.get('status') or ''}）")
        if PRIV_MOD is not None:
            try:
                pst = PRIV_MOD.status()
                self.auto_priv_status.set(
                    "特权：" + {"root": "root 运行",
                               "polkit": "polkit 可用",
                               "unprivileged": "未装 polkit，按 root 跑"}
                    [pst["mode"]])
            except Exception:
                pass

    def _auto_register(self) -> None:
        try:
            self._auto_loop().register(self.auto_serial.get(),
                                       getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("登记失败", str(exc))
            return
        self._auto_refresh_status()
        self._append(self.auto_log, "【已登记会话】")

    def _auto_fill_target(self) -> None:
        dash = getattr(self, "_viz_dash", None)
        if dash is None:
            messagebox.showwarning(
                "仪表盘没嵌进来",
                "先选左边 WiFi 安全实验，等仪表盘嵌进来、在 AP 列表里选一个目标，"
                "再点这个按钮；也可以直接在上面手填 BSSID / SSID / 信道。")
            return
        try:
            ap = dash._selected_ap()
        except Exception:
            ap = None
        if not ap:
            messagebox.showwarning("未选目标", "先在仪表盘 AP 列表里点选一个目标。")
            return
        for entry, value in ((self.auto_bssid, str(ap.get("bssid", ""))),
                             (self.auto_ssid, str(ap.get("ssid", ""))),
                             (self.auto_channel, str(ap.get("channel", "")))):
            entry.delete(0, "end")
            entry.insert(0, value)
        self._append(self.auto_log,
                     f"【目标已填入】{ap.get('ssid', '')} {ap.get('bssid', '')} "
                     f"CH{ap.get('channel', '')}")

    def _auto_lock(self) -> None:
        try:
            self._auto_attach_dash()
            snap = self._auto_loop().lock_target(
                self.auto_bssid.get(), self.auto_ssid.get(),
                self.auto_channel.get(), room=self.auto_room.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("锁定失败", str(exc))
            return
        self._auto_refresh_status()
        self._append(self.auto_log,
                     f"【目标已锁定】快照 {snap['snapshot_hash'][:16]}…")

    def _auto_approve(self) -> None:
        try:
            self._auto_loop().approve(getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("批准失败", str(exc))
            return
        self._auto_refresh_status()
        self._append(self.auto_log, "【已批准一次：管整场】")

    def _auto_start(self) -> None:
        if (getattr(self, "_auto_thread", None) is not None
                and self._auto_thread.is_alive()):
            messagebox.showwarning("已在跑", "自主循环正在跑，先点停止。")
            return
        try:
            loop = self._auto_loop()
            # 面板选择在开始前生效：循环对象已建好时也照样改，
            # 下一轮就用新的后端与特权方式。
            loop.set_deauth_backend(self.auto_deauth.get())
            loop.set_privilege(self.auto_priv.get())
            self._auto_attach_dash()
            self._auto_last_seq = loop.status()["log_seq"]
            self._auto_error = ""
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("启动失败", str(exc))
            return
        self._append(self.auto_log, "【开始自主：诊断 -> 选方法 -> 执行 -> 报告】")
        self._auto_thread = threading.Thread(
            target=self._auto_run_in_thread, daemon=True)
        self._auto_thread.start()
        self.root.after(500, self._auto_poll)

    def _auto_run_in_thread(self) -> None:
        try:
            self._auto_loop().run()
        except Exception as exc:  # noqa: BLE001
            self._auto_error = str(exc)

    def _auto_poll(self) -> None:
        try:
            loop = self._auto_loop()
            for rec in loop.log_records():
                if rec.get("seq", 0) > self._auto_last_seq:
                    self._auto_last_seq = rec["seq"]
                    self._append(
                        self.auto_log,
                        f"#{rec['seq']} {rec['time'][11:19]} {rec['event']} "
                        f"{rec.get('reason', '')}{rec.get('note', '')}")
            self._auto_refresh_status()
        except Exception:
            pass
        thread = getattr(self, "_auto_thread", None)
        if thread is not None and thread.is_alive():
            self.root.after(1000, self._auto_poll)
        else:
            if getattr(self, "_auto_error", ""):
                self._append(self.auto_log,
                             f"【自主循环被拒：{self._auto_error}】")
            self._auto_refresh_status()

    def _auto_stop(self) -> None:
        try:
            self._auto_loop().request_stop(getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("停止失败", str(exc))
            return
        self._append(self.auto_log, "【已点停止：先杀当前链，再在步骤之间停下】")

    def _on_section_changed(self, name: str) -> None:
        # 懒加载：第一次点进 WiFi 版块才嵌仪表盘，启动不被它拖住；
        # 平台不在场时不反复试，等用户点“重试嵌入”。
        if (name == "WiFi 安全实验" and not self._viz_embedded
                and not self._viz_embed_failed):
            self._embed_wifi()

    def _embed_wifi(self) -> None:
        if VIZ_EMBED_MOD is None:
            self._viz_embed_failed = True
            self.wf_status.set("状态：缺 viz_embed.py，改走启动兜底。")
            self._show_wifi_fallback("同目录没有 viz_embed.py。")
            return
        try:
            dash, _frame = VIZ_EMBED_MOD.embed_dashboard(self._wifi_body)
        except Exception as exc:  # noqa: BLE001
            self._viz_embed_failed = True
            self.wf_status.set(f"状态：嵌不进去——{exc}")
            self._show_wifi_fallback(str(exc))
            return
        self._viz_dash = dash
        self._viz_frame = _frame
        self._viz_embedded = True
        self.wf_status.set(
            "状态：仪表盘已嵌进本窗口（本地副本 v0.4.13，7 个内页签）。")
        # Dashboard 改了全局 ttk 样式，刷回职业平台自己的。
        self._restyle_career()

    def _restyle_career(self) -> None:
        try:
            self._apply_career_style(ttk.Style(self.root))
        except tk.TclError:
            pass

    def _show_wifi_fallback(self, reason: str) -> None:
        # 嵌不进去时的兜底：说清原因，给启动和重试，不崩主界面。
        for child in self._wifi_body.winfo_children():
            child.destroy()
        self._wifi_fallback = ttk.Frame(self._wifi_body)
        self._wifi_fallback.pack(fill="both", expand=True, padx=12, pady=12)
        ttk.Label(self._wifi_fallback, text=f"仪表盘没嵌进来：{reason}",
                  foreground=RED, wraplength=1100,
                  justify="left").pack(anchor="w", pady=6)
        row = ttk.Frame(self._wifi_fallback)
        row.pack(fill="x", pady=6)
        ttk.Button(row, text="启动 WiFi 平台（本地副本）",
                   command=self.wf_launch,
                   style="Primary.TButton").pack(side="left")
        ttk.Button(row, text="重试嵌入", command=self.wf_retry_embed).pack(
            side="left", padx=6)
        self.wf_log = self._textbox(self._wifi_fallback, height=8)

    def wf_retry_embed(self) -> None:
        if self._wifi_fallback is not None:
            self._wifi_fallback.destroy()
            self._wifi_fallback = None
        self._viz_embed_failed = False
        self._embed_wifi()

    def wf_close_embedded(self) -> None:
        # 关仪表盘：先停扫描子进程，再销毁嵌入框；不自动重嵌。
        if (VIZ_EMBED_MOD is not None and self._viz_dash is not None):
            try:
                VIZ_EMBED_MOD.close_dashboard(self._viz_dash)
            except Exception:  # noqa: BLE001
                pass
        self._viz_dash = None
        self._viz_frame = None
        self._viz_embedded = False
        self._viz_embed_failed = True
        self.wf_status.set(
            "状态：仪表盘已关闭（扫描子进程已停）。点“重试嵌入”才再嵌。")
        self._show_wifi_fallback("仪表盘已由操作者关闭。")

    def wf_launch(self) -> None:
        # 启动兜底：嵌不进去时才用，另开一个窗口跑本地副本。
        try:
            launched = self._wifi().launch_viz(getpass.getuser())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("启动失败", str(exc))
            return
        if getattr(self, "wf_log", None) is not None:
            try:
                self._append(self.wf_log,
                             f"可视化平台已启动（pid {launched['pid']}）："
                             f"{launched['path']}。")
            except tk.TclError:
                pass
        self.wf_status.set(
            f"状态：可视化平台已另开窗口启动（pid {launched['pid']}）。")

    # -- 报告 ----------------------------------------------------------------
    def _build_report(self) -> None:
        tab = self._new_section("报告")
        self.r_project = self._row(tab, "项目代号")
        self.r_client = self._row(tab, "客户")
        self.r_author = self._row(tab, "作者")
        self.r_reviewer = self._row(tab, "复核人")
        self.r_scope = self._row(tab, "范围（逐条列）")
        self.r_auth = self._row(tab, "授权引用")
        self.r_scope_ok = tk.BooleanVar(value=False)
        ttk.Checkbutton(tab, text="范围一节已与授权文件逐条核对",
                        variable=self.r_scope_ok).pack(anchor="w", padx=12)
        self.r_desens = tk.BooleanVar(value=False)
        ttk.Checkbutton(tab, text="全文脱敏检查已通过",
                        variable=self.r_desens).pack(anchor="w", padx=12)
        ttk.Button(tab, text="生成十节报告（只取已确认发现）",
                   command=self.r_generate,
                   style="Primary.TButton").pack(anchor="w", padx=12, pady=6)
        # -- 复测与收口 ------------------------------------------------------
        ttk.Label(tab, text="复测与收口：只对已确认发现复测；结论须由人在"
                  "真实靶场跑完后回填，带证据位置。",
                  foreground=AMBER).pack(anchor="w", padx=12, pady=(6, 0))
        self.co_list = tk.Listbox(tab, bg=CARD, fg=TEXT, relief="flat",
                                  highlightbackground=BORDER, height=5)
        self.co_list.pack(fill="x", padx=12, pady=3)
        self.co_list.bind("<<ListboxSelect>>", self.co_pick)
        self.co_finding = self._row(tab, "发现编号（F-xxx）")
        row_co = ttk.Frame(tab)
        row_co.pack(fill="x", padx=12, pady=3)
        ttk.Label(row_co, text="复测结论", width=16).pack(side="left")
        self.co_outcome = tk.StringVar(value="已复测通过")
        ttk.OptionMenu(row_co, self.co_outcome, "已复测通过",
                       "已复测通过", "复测失败", "无法复现").pack(side="left")
        self.co_evidence = self._row(tab, "证据位置（必填）")
        self.co_tester = self._row(tab, "复测人")
        self.co_reviewer = self._row(tab, "复核人（高严重度必填）")
        row_co2 = ttk.Frame(tab)
        row_co2.pack(fill="x", padx=12, pady=3)
        ttk.Button(row_co2, text="刷新复测清单", command=self.co_refresh,
                   ).pack(side="left")
        ttk.Button(row_co2, text="记录复测", command=self.co_record,
                   style="Primary.TButton").pack(side="left", padx=6)
        ttk.Button(row_co2, text="关闭发现", command=self.co_close,
                   ).pack(side="left")
        ttk.Button(row_co2, text="生成收口报告（只取复测通过）",
                   command=self.co_closeout_report,
                   style="Primary.TButton").pack(side="left", padx=6)
        self.r_log = self._textbox(tab, height=8)

    def _closeout(self):
        if CLOSEOUT_MOD is None:
            raise RuntimeError("同目录没有 closeout.py。")
        if getattr(self, "_closeout_obj", None) is None:
            self._closeout_obj = CLOSEOUT_MOD.Closeout()
        return self._closeout_obj

    def co_refresh(self) -> None:
        try:
            items = self._closeout().list_retest_items()
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("刷新失败", str(exc))
            return
        self.co_list.delete(0, "end")
        if not items:
            self.co_list.insert("end", "（没有等着复测的已确认发现）")
            return
        for it in items:
            self.co_list.insert(
                "end", f"{it['finding_id']} {it['title']}"
                       f"（{it['severity']}，{it['retest_status']}，"
                       f"已测 {it['retest_count']} 次）")

    def co_pick(self, _event=None) -> None:
        sel = self.co_list.curselection()
        if not sel:
            return
        text = self.co_list.get(sel[0])
        fid = text.split(" ", 1)[0]
        if fid.startswith("F-"):
            self.co_finding.delete(0, "end")
            self.co_finding.insert(0, fid)

    def co_record(self) -> None:
        try:
            rec = self._closeout().record_retest(
                self.co_finding.get(), self.co_outcome.get(),
                evidence_location=self.co_evidence.get(),
                tester=self.co_tester.get(),
                second_reviewer=self.co_reviewer.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("记录复测失败", str(exc))
            return
        self._append(self.r_log,
                     f"复测已记：{self.co_finding.get()} {rec['outcome']}，"
                     f"证据：{rec['evidence_location']}。")
        self.co_refresh()

    def co_close(self) -> None:
        try:
            st = self._closeout().close_finding(
                self.co_finding.get(), "复测收口关闭", actor="operator")
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("关闭失败", str(exc))
            return
        self._append(self.r_log,
                     f"发现已关闭：{st['finding_id']}（{st['closed_via']}）。")
        self.co_refresh()

    def co_closeout_report(self) -> None:
        if REPORT_MOD is None:
            messagebox.showwarning("缺文件", "同目录没有 p0_report.py。")
            return
        try:
            res = self._closeout().generate_closeout_report(
                project=self.r_project.get(), client=self.r_client.get(),
                author=self.r_author.get(), reviewer=self.r_reviewer.get(),
                scope=self.r_scope.get(), authorization_ref=self.r_auth.get(),
                scope_matches_authorization=self.r_scope_ok.get(),
                desensitised=self.r_desens.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("生成收口报告失败", str(exc))
            return
        s = res["summary"]
        lines = [f"收口报告已生成：{res['path']}",
                 f"已确认 {s['confirmed']} 条：复测通过 {s['passed']} 条，"
                 f"复测失败 {s['failed']} 条，无法复现 {s['unreproducible']} 条，"
                 f"待复测 {s['pending']} 条，已关闭 {s['closed']} 条。",
                 f"进报告正文 {len(res['findings'])} 条；"
                 f"字段缺失被拦截 {len(res['blocked'])} 条。"]
        for b in res["blocked"]:
            lines.append(f"  拦截 {b['finding_id']} {b['title']}：缺 {','.join(b['missing'])}")
        lines.append("收口检查单：")
        for c in res["checklist"]:
            lines.append(f"  {'通过' if c['passed'] else '未通过'}：{c['item']}"
                         + (f"（{c['note']}）" if c["note"] else ""))
        self._append(self.r_log, "\n".join(lines))

    def r_generate(self) -> None:
        if REPORT_MOD is None:
            messagebox.showwarning("缺文件", "同目录没有 p0_report.py。")
            return
        try:
            gen = REPORT_MOD.ReportGenerator()
            res = gen.generate(
                project=self.r_project.get(), client=self.r_client.get(),
                author=self.r_author.get(), reviewer=self.r_reviewer.get(),
                scope=self.r_scope.get(), authorization_ref=self.r_auth.get(),
                scope_matches_authorization=self.r_scope_ok.get(),
                desensitised=self.r_desens.get())
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("生成失败", str(exc))
            return
        lines = [f"报告已生成：{res['path']}",
                 f"已确认发现 {len(res['findings'])} 条进报告；"
                 f"字段缺失被拦截 {len(res['blocked'])} 条。"]
        for b in res["blocked"]:
            lines.append(f"  拦截 {b['finding_id']} {b['title']}：缺 {','.join(b['missing'])}")
        lines.append("交付前检查单：")
        for c in res["checklist"]:
            lines.append(f"  {'通过' if c['passed'] else '未通过'}：{c['item']}"
                         + (f"（{c['note']}）" if c["note"] else ""))
        self._append(self.r_log, "\n".join(lines))

    # -- 知识库 · PTES + ATT&CK -------------------------------------------
    def _ptes(self):
        if PTES_MOD is None:
            raise RuntimeError("同目录没有 ptes_kb.py。")
        return PTES_MOD.PTESKB()

    def _attack(self):
        if ATTACK_MOD is None:
            raise RuntimeError("同目录没有 attack_kb.py。")
        return ATTACK_MOD.ATTCKKB()

    def _owasp(self):
        if OWASP_MOD is None:
            raise RuntimeError("同目录没有 owasp_kb.py。")
        return OWASP_MOD.OWASPKB()

    def _build_kb(self) -> None:
        tab = self._new_section("知识库")
        self.kb_mode = tk.StringVar(value="PTES")
        if PTES_MOD is None and ATTACK_MOD is None and OWASP_MOD is None:
            self._stub_body(tab, "缺 ptes_kb.py / attack_kb.py / owasp_kb.py",
                            "同目录没有 ptes_kb.py、attack_kb.py 和 owasp_kb.py，"
                            "知识库打不开。\n先下载这三个文件再选这个版块。")
            return
        header = ("PTES 七阶段骨架 + ATT&CK 企业域 15 战术骨架 + "
                  "OWASP WSTG v4.2 12 测试类别骨架已入库；"
                  "全文、逐项条目、ASVS、移动域不在本版里，方法论三件收口。"
                  if OWASP_MOD is not None else
                  "PTES 七阶段骨架 + ATT&CK 企业域 15 战术骨架已入库；"
                  "全文、技术逐项、移动域、OWASP 下一批。"
                  if ATTACK_MOD is not None else
                  "PTES 七阶段骨架已入库；ATT&CK 下一批（缺 attack_kb.py）。")
        ttk.Label(tab, text=header, foreground=GREEN).pack(
            anchor="w", padx=12, pady=(6, 0))
        mode_row = ttk.Frame(tab)
        mode_row.pack(fill="x", padx=12, pady=3)
        ttk.Label(mode_row, text="看哪一套", width=8).pack(side="left")
        values = ["PTES"] + (["ATT&CK"] if ATTACK_MOD is not None else []) \
            + (["OWASP"] if OWASP_MOD is not None else [])
        self.kb_mode_combo = ttk.Combobox(
            mode_row, textvariable=self.kb_mode, values=values,
            state="readonly", width=12)
        self.kb_mode_combo.pack(side="left")
        self.kb_mode_combo.bind("<<ComboboxSelected>>", self.kb_switch_mode)
        if ATTACK_MOD is not None:
            ver = ATTACK_MOD.PACKAGE_VERSION
            ttk.Label(mode_row,
                      text=("ATT&CK：企业域 15 战术；整包版本未定，"
                            "取源第 1 步写死。" if ver is None else
                            f"ATT&CK：企业域 15 战术；整包版本 {ver}。"),
                      foreground=MUTED).pack(side="left", padx=8)
        if OWASP_MOD is not None:
            ttk.Label(mode_row,
                      text="OWASP：WSTG v4.2 12 测试类别；只入冻结发布，v5.0 不入。",
                      foreground=MUTED).pack(side="left", padx=8)
        search_row = ttk.Frame(tab)
        search_row.pack(fill="x", padx=12, pady=3)
        ttk.Label(search_row, text="检索", width=6).pack(side="left")
        self.kb_search_entry = ttk.Entry(search_row, width=40)
        self.kb_search_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(search_row, text="查", command=self.kb_search,
                   style="Primary.TButton").pack(side="left", padx=6)
        main = ttk.Frame(tab)
        main.pack(fill="both", padx=12, pady=3)
        self.kb_list = tk.Listbox(main, bg=CARD, fg=TEXT, relief="flat",
                                  highlightbackground=BORDER, width=28, height=14,
                                  selectbackground=BLUE)
        self.kb_list.pack(side="left", fill="y", padx=(0, 6))
        self.kb_list.bind("<<ListboxSelect>>", self.kb_show_item)
        self.kb_detail = tk.Text(main, wrap="word", bg=CARD, fg=TEXT, height=14,
                                 relief="flat", highlightbackground=BORDER)
        self.kb_detail.pack(side="left", fill="both", expand=True)
        self.kb_detail.configure(state="disabled")
        self.kb_form_title = ttk.Label(tab, text="", foreground=MUTED)
        self.kb_form_title.pack(anchor="w", padx=12)
        # PTES 入库表单（13 格，两列）。
        self.kb_ptes_form = ttk.Frame(tab)
        self.kb_f = {}
        fields = [("document_id", "PTES-1-001"), ("title", "前期沟通：范围与授权"),
                  ("source", "http://www.pentest-standard.org/index.php/Main_Page"),
                  ("version", "主站 2014 年大改后版本"),
                  ("sha256", ""), ("license", "未标明"),
                  ("ingest_date", "2026-11-29"), ("applicable_devices", "全部项目"),
                  ("tags", "ptes-1-pre"), ("stage", "ptes-1-pre"),
                  ("source_location", "Pre-engagement Interactions"),
                  ("timeliness", "细节已旧仅作骨架"),
                  ("platform_mapping", "Step 0 批准门")]
        for i, (name, default) in enumerate(fields):
            r, c = divmod(i, 2)
            cell = ttk.Frame(self.kb_ptes_form)
            cell.grid(row=r, column=c, sticky="ew", padx=4, pady=2)
            ttk.Label(cell, text=name, width=18).pack(side="left")
            entry = ttk.Entry(cell, width=34)
            entry.pack(side="left", fill="x", expand=True)
            if default:
                entry.insert(0, default)
            self.kb_f[name] = entry
        self.kb_ptes_form.columnconfigure(0, weight=1)
        self.kb_ptes_form.columnconfigure(1, weight=1)
        # ATT&CK 入库表单（18 格，三列；对象状态三选一，检测/缓解没有写无）。
        self.kb_attack_form = ttk.Frame(tab)
        self.kb_af = {}
        afields = [("document_id", "ATTCK-ENT-TA0001"), ("title", "初始访问战术登记"),
                   ("source", "https://attack.mitre.org/matrices/enterprise/"),
                   ("version", "待取源第 1 步写死"),
                   ("sha256", ""), ("license", "MITRE Terms of Use（取源时核对）"),
                   ("ingest_date", "2026-11-29"),
                   ("applicable_devices", "Windows、Linux、macOS、云、容器、网络设备"),
                   ("tags", "attack-initial"), ("tactic", "attack-initial"),
                   ("technique_id", "TA0001"), ("platforms", "Windows、Linux"),
                   ("object_status", "现行"), ("detection_ref", "无"),
                   ("mitigation_ref", "无"),
                   ("source_location", "Enterprise 矩阵 · 初始访问"),
                   ("timeliness", "须与现行标准对照"),
                   ("platform_mapping", "ptes-5-exploit 利用")]
        for i, (name, default) in enumerate(afields):
            r, c = divmod(i, 3)
            cell = ttk.Frame(self.kb_attack_form)
            cell.grid(row=r, column=c, sticky="ew", padx=4, pady=2)
            ttk.Label(cell, text=name, width=14).pack(side="left")
            entry = ttk.Entry(cell, width=22)
            entry.pack(side="left", fill="x", expand=True)
            if default:
                entry.insert(0, default)
            self.kb_af[name] = entry
        for c in range(3):
            self.kb_attack_form.columnconfigure(c, weight=1)
        # OWASP 入库表单（19 格，三列；版本只认 v4.2，判定口径须出现 ASVS）。
        self.kb_owasp_form = ttk.Frame(tab)
        self.kb_of = {}
        ofields = [("document_id", "WSTG-INPV-01-R1"),
                   ("title", "Testing for SQL Injection"),
                   ("source", "https://wstg.owasp.org/"),
                   ("version", "v4.2"),
                   ("sha256", ""), ("license", "CC BY-SA（取源时核对）"),
                   ("ingest_date", "2026-11-29"),
                   ("applicable_devices", "Web 应用 / Web 服务 / 接口"),
                   ("tags", "wstg-inpv"), ("test_id", "WSTG-INPV-01"),
                   ("category", "wstg-inpv"),
                   ("test_objective", "确认注入类问题是否可利用"),
                   ("verdict_rule", "本条只给测法，通过与否按 ASVS 对应要求另判；"
                                    "无对应 ASVS 要求的写明无。"),
                   ("ptes_mapping", "ptes-4-vuln 漏洞分析"),
                   ("attack_mapping", "无固定唯一对应"),
                   ("coverage_rule", "本条在项目里只能记测过 / 未测 / 不适用三态"),
                   ("source_location", "WSTG v4.2 · 输入验证"),
                   ("timeliness", "现行可用"),
                   ("platform_mapping", "ptes-4-vuln 漏洞分析")]
        for i, (name, default) in enumerate(ofields):
            r, c = divmod(i, 3)
            cell = ttk.Frame(self.kb_owasp_form)
            cell.grid(row=r, column=c, sticky="ew", padx=4, pady=2)
            ttk.Label(cell, text=name, width=14).pack(side="left")
            entry = ttk.Entry(cell, width=22)
            entry.pack(side="left", fill="x", expand=True)
            if default:
                entry.insert(0, default)
            self.kb_of[name] = entry
        for c in range(3):
            self.kb_owasp_form.columnconfigure(c, weight=1)
        ttk.Button(tab, text="入库（缺项拒绝）", command=self.kb_add_doc,
                   style="Primary.TButton").pack(anchor="w", padx=12, pady=6)
        self.kb_switch_mode()

    def _kb_set_detail(self, text: str) -> None:
        self.kb_detail.configure(state="normal")
        self.kb_detail.delete("1.0", "end")
        self.kb_detail.insert("end", text)
        self.kb_detail.configure(state="disabled")

    def kb_switch_mode(self, event=None) -> None:
        mode = self.kb_mode.get()
        if mode == "OWASP" and OWASP_MOD is not None:
            self.kb_ptes_form.pack_forget()
            self.kb_attack_form.pack_forget()
            self.kb_owasp_form.pack(fill="x", padx=12, pady=3)
            self.kb_form_title.configure(
                text="入库登记：19 项必填（八项沿用 + 测试编号/所属类别/测试目标/"
                     "判定口径/PTES 对应/ATT&CK 对应/覆盖状态口径/原文位置/时效/"
                     "平台对应），版本只认 v4.2，判定口径须出现 ASVS，"
                     "缺一项拒绝入库，并点名缺哪一项。")
        elif mode == "ATT&CK" and ATTACK_MOD is not None:
            self.kb_ptes_form.pack_forget()
            self.kb_owasp_form.pack_forget()
            self.kb_attack_form.pack(fill="x", padx=12, pady=3)
            self.kb_form_title.configure(
                text="入库登记：18 项必填（八项沿用 + 战术/技术编号/适用平台/"
                     "对象状态/检测关联/缓解关联/原文位置/时效/平台对应），"
                     "缺一项拒绝入库，并点名缺哪一项。")
        else:
            self.kb_mode.set("PTES")
            self.kb_attack_form.pack_forget()
            self.kb_owasp_form.pack_forget()
            self.kb_ptes_form.pack(fill="x", padx=12, pady=3)
            self.kb_form_title.configure(
                text="入库登记：12 项必填，缺一项拒绝入库，并点名缺哪一项。")
        self.kb_fill_list()
        self.kb_list.selection_set(0)
        self.kb_show_item()

    def kb_fill_list(self) -> None:
        self.kb_list.delete(0, "end")
        if self.kb_mode.get() == "OWASP" and OWASP_MOD is not None:
            for c in self._owasp().list_categories():
                self.kb_list.insert("end", f"{c['name']}  {c['prefix']}")
        elif self.kb_mode.get() == "ATT&CK" and ATTACK_MOD is not None:
            for t in self._attack().list_tactics():
                self.kb_list.insert("end", f"{t['name']}  {t['tactic_id']}")
        elif PTES_MOD is not None:
            for s in self._ptes().list_stages():
                self.kb_list.insert("end", f"{s['number']}. {s['name']}  {s['tag']}")

    def kb_show_item(self, event=None) -> None:
        if self.kb_mode.get() == "OWASP" and OWASP_MOD is not None:
            self.kb_show_category()
        elif self.kb_mode.get() == "ATT&CK" and ATTACK_MOD is not None:
            self.kb_show_tactic()
        else:
            self.kb_show_stage()

    def kb_show_category(self, event=None) -> None:
        sel = self.kb_list.curselection()
        if not sel:
            return
        try:
            cat = self._owasp().list_categories()[sel[0]]
        except Exception:
            return
        lines = [f"{cat['name']}  {cat['prefix']}  {cat['tag']}",
                 f"这一类测什么：{cat['what']}",
                 f"PTES 对应：{cat['ptes_mapping']}",
                 f"ATT&CK 对应：{cat['attack_mapping']}",
                 f"平台里做什么：{cat['platform_work']}",
                 "",
                 "黄金问题："]
        for q in cat["golden_questions"]:
            lines.append(f"  · {q}")
        docs = self._owasp().list_docs(cat["tag"])
        lines.append("")
        lines.append(f"已入库文档：{len(docs)} 篇" if docs else "已入库文档：0 篇")
        for d in docs:
            lines.append(f"  · {d['document_id']} {d['title']}（测试编号 "
                         f"{d['test_id']}；判定口径 {d['verdict_rule']}）")
        lines.append("")
        lines.append("版本：只入 WSTG v4.2 冻结发布，v5.0 开发版不入；"
                     "未取冻结发布全文，无已入库原件；正式入库时以所取原件的"
                     "目录逐项复核。WSTG 只给测法，判定只引 ASVS，两套分开登记。")
        self._kb_set_detail("\n".join(lines))

    def kb_show_stage(self, event=None) -> None:
        sel = self.kb_list.curselection()
        if not sel:
            return
        try:
            stage = self._ptes().list_stages()[sel[0]]
        except Exception:
            return
        lines = [f"{stage['number']}. {stage['name']}  {stage['tag']}",
                 f"平台对应：{stage['platform_step']}",
                 f"平台里做什么：{stage['platform_work']}",
                 f"产出：{stage['deliverable']}",
                 "",
                 f"目的：{stage['purpose']}",
                 f"进入条件：{stage['entry']}",
                 f"退出条件：{stage['exit']}",
                 "",
                 "黄金问题："]
        for q in stage["golden_questions"]:
            lines.append(f"  · {q}")
        docs = self._ptes().list_docs(stage["tag"])
        lines.append("")
        lines.append(f"已入库文档：{len(docs)} 篇" if docs else "已入库文档：0 篇")
        for d in docs:
            lines.append(f"  · {d['document_id']} {d['title']}（{d['timeliness']}）")
        self._kb_set_detail("\n".join(lines))

    def kb_show_tactic(self, event=None) -> None:
        sel = self.kb_list.curselection()
        if not sel:
            return
        try:
            tactic = self._attack().list_tactics()[sel[0]]
        except Exception:
            return
        lines = [f"{tactic['name']}  {tactic['tactic_id']}  {tactic['tag']}",
                 f"PTES 对应：{tactic['ptes_mapping']}",
                 f"平台里做什么：{tactic['platform_work']}",
                 "",
                 f"对手想干什么：{tactic['purpose']}",
                 "",
                 "黄金问题："]
        for q in tactic["golden_questions"]:
            lines.append(f"  · {q}")
        docs = self._attack().list_docs(tactic["tag"])
        lines.append("")
        lines.append(f"已入库文档：{len(docs)} 篇" if docs else "已入库文档：0 篇")
        for d in docs:
            lines.append(f"  · {d['document_id']} {d['title']}（技术编号 "
                         f"{d['technique_id']}；状态 {d['object_status']}）")
        lines.append("")
        lines.append("版本：整包未取，无已入库版本；取源第 1 步先写死版本号，"
                     "正式入库时按所定版本逐项复核。")
        self._kb_set_detail("\n".join(lines))

    def kb_search(self) -> None:
        q = self.kb_search_entry.get().strip()
        if not q:
            messagebox.showwarning("缺关键词", "先填要查的词。")
            return
        hits = []
        try:
            if PTES_MOD is not None:
                hits += [("[PTES] " + h["kind"], h) for h in self._ptes().search(q)]
            if ATTACK_MOD is not None:
                hits += [("[ATT&CK] " + h["kind"], h) for h in self._attack().search(q)]
            if OWASP_MOD is not None:
                hits += [("[OWASP] " + h["kind"], h) for h in self._owasp().search(q)]
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning("检索失败", str(exc))
            return
        if not hits:
            self._kb_set_detail(f"查「{q}」：PTES 骨架、ATT&CK 战术、OWASP 类别"
                                "和已入库文档里没有。\n"
                                "没有就是没有，不拿相近的旧内容冒充。")
            return
        lines = [f"查「{q}」：{len(hits)} 条"]
        for label, h in hits:
            lines.append(f"  · {label} {h['ref']} {h['title']}\n    {h['snippet']}")
        self._kb_set_detail("\n".join(lines))

    def kb_add_doc(self) -> None:
        if self.kb_mode.get() == "OWASP" and OWASP_MOD is not None:
            fields = {name: e.get() for name, e in self.kb_of.items()}
            try:
                doc = self._owasp().add_doc(**fields)
            except Exception as exc:  # noqa: BLE001
                messagebox.showwarning("入库被拒", str(exc))
                return
            messagebox.showinfo("已入库",
                                f"{doc['document_id']} 已入库，类别 {doc['category']}，"
                                f"测试编号 {doc['test_id']}。")
        elif self.kb_mode.get() == "ATT&CK" and ATTACK_MOD is not None:
            fields = {name: e.get() for name, e in self.kb_af.items()}
            try:
                doc = self._attack().add_doc(**fields)
            except Exception as exc:  # noqa: BLE001
                messagebox.showwarning("入库被拒", str(exc))
                return
            messagebox.showinfo("已入库",
                                f"{doc['document_id']} 已入库，战术 {doc['tactic']}，"
                                f"技术编号 {doc['technique_id']}。")
        else:
            fields = {name: e.get() for name, e in self.kb_f.items()}
            try:
                doc = self._ptes().add_doc(**fields)
            except Exception as exc:  # noqa: BLE001
                messagebox.showwarning("入库被拒", str(exc))
                return
            messagebox.showinfo("已入库",
                                f"{doc['document_id']} 已入库，阶段 {doc['stage']}。")
        self.kb_show_item()

    # -- 底账 ---------------------------------------------------------------
    def _build_audit_tab(self) -> None:
        tab = self._new_section("底账")
        row = ttk.Frame(tab)
        row.pack(fill="x", padx=12, pady=6)
        ttk.Button(row, text="验链", command=self.audit_chain).pack(side="left")
        self.trace_entry = ttk.Entry(row, width=24)
        self.trace_entry.pack(side="left", padx=6)
        ttk.Button(row, text="按序号查全程",
                   command=self.audit_trace,
                   style="Primary.TButton").pack(side="left")
        self.audit_box = self._textbox(tab, height=12)

    def _audit_log(self, text: str) -> None:
        self._append(self.audit_box, text)

    def audit_chain(self) -> None:
        if AUDIT is None:
            self._audit_log("[失败] 同目录没有 platform-audit.py。")
            return
        ledger = AUDIT.AuditLedger()
        problem = AUDIT.verify_chain(ledger.records())
        if problem:
            self._audit_log(f"[失败] 哈希链不通过：{problem}")
        else:
            self._audit_log(
                f"审计底账哈希链完整：共 {len(ledger.records())} 条记录，"
                "序号连续、哈希逐条对得上。")

    def audit_trace(self) -> None:
        serial = self.trace_entry.get().strip()
        if not serial:
            messagebox.showwarning("缺序号", "先填序号，如 20261129-0001。")
            return
        if AUDIT is None:
            self._audit_log("[失败] 同目录没有 platform-audit.py。")
            return
        ledger = AUDIT.AuditLedger()
        try:
            rows = ledger.trace(serial)
        except Exception as exc:  # noqa: BLE001
            self._audit_log(f"[失败] {exc}")
            return
        if not rows:
            self._audit_log(f"序号 {serial} 在底账里没有记录。")
            return
        lines = [f"序号 {serial} 全程（按底账顺序）："]
        for r in rows:
            lines.append(
                f"  #{r.get('seq')}  {r.get('time')}  "
                f"{AUDIT.EVENT_TYPES.get(r.get('event'), r.get('event'))}  "
                f"结果 {r.get('result')}"
                + (f"  动作 {r.get('action')} {r.get('bssid', '')}"
                   if r.get("action") else "")
                + (f"  原因 {r.get('reason')}" if r.get("reason") else ""))
        covered = sorted({r.get("event") for r in rows})
        lines.append(f"共 {len(rows)} 条，已覆盖事件：{'、'.join(covered)}。")
        missing = sorted(set(AUDIT.EVENT_TYPES) - set(covered))
        if missing:
            lines.append("还没记到的事件：" + "、".join(missing)
                         + "（没发生过就不用补，底账只记真发生的事）。")
        self._audit_log("\n".join(lines))


def main() -> int:
    root = tk.Tk()
    shell = Shell(root)
    root.protocol("WM_DELETE_WINDOW", shell.close)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
