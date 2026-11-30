#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v0.4.13 仪表盘嵌入适配器（viz_embed.py）

把可视化自动破解平台 v0.4.13 的 Dashboard 嵌进职业平台窗口的
一个页签里，而不是另开一个窗口。v0.4.13 的文件一行不改、
不复制、不移动 —— 它是封版，只在这里借用。

为什么一个 Frame 就能当 Dashboard 的 root（已按上传的
gui.py 2288 行逐项核对，见下）：
  Dashboard.__init__ 对 root 只用到了这几样：
    root.title(...)                    —— Frame 没有，垫片补一个空操作
    root.configure(bg=...)             —— Frame 自带
    root.geometry("1280x900")          —— 在 try/except TclError 里，
                                         Frame 没有，垫片补一个空操作
    root.protocol("WM_DELETE_WINDOW", self._on_close)
                                       —— Frame 没有，垫片只存下处理
                                         函数，不调用它（职业窗口的关
                                         闭由 career-platform-gui.py
                                         的 close_dashboard 统一管）
    root.after(500, self._tick)        —— Frame 自带；_tick 里
                                         after 失败有 try/except
    root.destroy()（在 _on_close 里）  —— Frame.destroy 只销毁
                                         这个嵌入框和它的子控件，
                                         不会动职业窗口本身
    ttk.Style(self.root)（在 _style 里）—— Style 接受任意控件当
                                         master，Frame 可以
    tk.Toplevel(self.root)（三个弹窗点）—— Toplevel 以 Frame 为
                                         父控件可以建；实测（VM、
                                         xvfb）win.transient(frame)
                                         + grab_set + wait_window
                                         全部通过，弹窗不会藏到主
                                         窗口后面，主窗口也不会死
  其余控件都是 tk.Frame(self.root, ...).pack() 的子控件，Frame
  当父控件完全可以。
  Dashboard 不调用 root.mainloop() —— mainloop 在 run_gui 里，
  嵌入时不走 run_gui，职业窗口自己的 mainloop 驱动一切。

两个要说清的副作用（诚实说明，不藏着）：
  1. Dashboard._style() 会全局改 ttk 样式（TFrame/TLabel/
     TButton/Treeview 都改成 Monospace 字体），嵌进之后职业
     平台其他页签的 ttk 控件字体也会跟着变。career-platform-
     gui.py 在嵌入后会把职业平台自己的 TFrame/TLabel/TButton/
     Notebook/Entry 样式重新刷一遍，Treeview 留给 Dashboard
     的表用。
  2. Dashboard 自带两套门：范围/授权（Scope.authorization_ok）
     和它自己的 Kill Switch + 审计，都以平台副本目录
     （_base_dir）为准，不走职业平台的共用核心。职业平台
     的审检与注册仍是发码、验码、批准的那道门；两道门各管
     各的，仪表盘里的动作先过它自己的门。

用法（见 career-platform-gui.py 的 WiFi 页签）：
  from viz_embed import embed_dashboard, close_dashboard
  dash, frame = embed_dashboard(wifi_tab_frame)   # 懒加载
  ...
  close_dashboard(dash)   # 关职业窗口前先调，停掉扫描子进程

依赖：Python 3 标准库 tkinter；平台副本在
/media/data/aitools/visual-cracking-platform-v04-13，
可用环境变量 VIZ_PLATFORM_DIR 换路径。
"""

from __future__ import annotations

import os
import sys
import tkinter as tk
from pathlib import Path
from typing import Any

DEFAULT_VIZ_DIR = "/media/data/aitools/visual-cracking-platform-v04-13"


class VizEmbedError(RuntimeError):
    """平台不在场或嵌不进去：调用方只显示这条，不崩主界面。"""


def resolve_platform_dir(explicit: str | None = None) -> Path:
    """找平台副本：显式路径 -> 环境变量 -> 默认本地副本。"""
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    env = os.environ.get("VIZ_PLATFORM_DIR")
    if env:
        candidates.append(Path(env))
    candidates.append(Path(DEFAULT_VIZ_DIR))
    for path in candidates:
        if (path / "main.py").is_file() and (path / "vizcrack").is_dir():
            return path
    tried = ", ".join(str(p) for p in candidates)
    raise VizEmbedError(
        f"可视化平台未找到，查过的路径：{tried}。"
        "请确认 v0.4.13 已复制到职业平台目录内，"
        "或设 VIZ_PLATFORM_DIR 再试。")


def load_viz(platform_dir: str | Path | None = None):
    """导入平台副本的 vizcrack.gui / scope / state。

    sys.path 只加平台目录本身（gui.py 里懒加载的 web.stub 也
    要从这个目录找，不能只加 vizcrack/）。返回一个名字空间，
    含 gui、Scope、TaskStore、platform_dir。
    """
    path = resolve_platform_dir(
        str(platform_dir) if platform_dir else None)
    path_str = str(path)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)
    try:
        import vizcrack.gui as gui_mod  # noqa: F401
        from vizcrack.scope import Scope  # noqa: F401
        from vizcrack.state import TaskStore  # noqa: F401
    except ModuleNotFoundError as exc:
        raise VizEmbedError(
            f"可视化平台在 {path}，但 vizcrack 包导不进来：{exc}。"
            "请确认 vizcrack/ 目录完整。") from exc
    except Exception as exc:  # noqa: BLE001
        raise VizEmbedError(
            f"可视化平台在 {path}，但导入失败：{exc}。") from exc
    from types import SimpleNamespace
    return SimpleNamespace(gui=gui_mod, Scope=Scope,
                           TaskStore=TaskStore, platform_dir=path)


class EmbeddedRoot(tk.Frame):
    """替 Dashboard 冒充一个 Tk 窗口。

    Frame 自带 configure / after / destroy / pack / winfo_*，
    只补 Dashboard 用到的三个 Tk 窗口方法：
      title(...)    —— 空操作：标题是职业窗口的，不归仪表盘管
      geometry(...) —— 空操作：大小由页签和职业窗口定
      protocol(name, func) —— 只存下处理函数；职业窗口关闭时
        由 close_dashboard() 统一走 Dashboard._on_close()，
        这里不替它调用（否则关一次页签就把仪表盘杀了）。
    """

    def __init__(self, parent: Any, **kwargs: Any) -> None:
        super().__init__(parent, **kwargs)
        self._protocols: dict[str, Any] = {}

    def title(self, *args: Any, **kwargs: Any) -> None:
        return None

    def geometry(self, *args: Any, **kwargs: Any) -> None:
        return None

    def protocol(self, name: str, func: Any = None) -> Any:
        if func is None:
            return self._protocols.get(name)
        self._protocols[name] = func
        return None


def embed_dashboard(parent: Any, platform_dir: str | Path | None = None,
                    demo: bool = False):
    """把 Dashboard 嵌进 parent（通常是 WiFi 页签的 Frame）。

    返回 (dash, embedded_root)。dash 是 vizcrack.gui.Dashboard
    实例，embedded_root 是它用的 EmbeddedRoot。
    平台不在场或导不进来时抛 VizEmbedError，调用方显示
    原因并走启动兜底，不要让异常穿出崩掉主界面。
    """
    viz = load_viz(platform_dir)
    frame = EmbeddedRoot(parent)
    frame.pack(fill="both", expand=True)
    try:
        scope = viz.Scope()
        store = viz.TaskStore()
        dash = viz.gui.Dashboard(frame, scope, store, demo=demo)
    except Exception as exc:  # noqa: BLE001
        frame.destroy()
        raise VizEmbedError(
            f"仪表盘嵌不进去（{viz.platform_dir}）：{exc}。"
            "请先确认本地副本完整，或用启动兜底另开窗口。") from exc
    install = getattr(viz.gui, "_install_close_handlers", None)
    if callable(install):
        # 信号/atexit 处理只设标志位和收扫描进程，不碰 Tk；
        # _tick 在主线程里看到标志才走 _on_close（只销毁嵌入框）。
        try:
            install(dash)
        except Exception:  # noqa: BLE001
            pass
    return dash, frame


def close_dashboard(dash: Any) -> None:
    """停掉仪表盘：先停扫描子进程，再销毁嵌入框。

    走 Dashboard 自己的 _on_close()：它先 set _scan_stop、调
    _stop_all(lock=False)，最后 destroy 嵌入框 —— 嵌入框的
    destroy 只销毁它自己，不会动职业窗口。关职业窗口前必须
    先调这个，否则 airodump 这类扫描子进程会残留。
    _on_close 之后 dash 不可用，调用方把引用清掉。
    """
    if dash is None:
        return
    try:
        dash._on_close()
    except tk.TclError:
        pass
    except Exception:  # noqa: BLE001
        # _on_close 里 _stop_all 失败也不该崩主界面；扫描进程
        # 的最后一道网是 _install_close_handlers 登记的 atexit。
        try:
            dash._stop_all(lock=False)
        except Exception:  # noqa: BLE001
            pass
        try:
            dash.root.destroy()
        except Exception:  # noqa: BLE001
            pass


def selftest() -> int:
    """自检：只用标准库 + 一个仿真 Dashboard，不碰真平台。

    仿真 Dashboard 按 gui.py 的真实用法写：title/configure/
    geometry/protocol/after/destroy + transient 弹窗 + _tick
    循环 + _on_close 停子进程。真平台不在本机，自检不宣称
    测过它。
    """
    import tkinter as tk
    from tkinter import ttk

    passed = []
    failed = []

    def check(name, ok, detail=""):
        print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
        (passed if ok else failed).append(name)

    root = tk.Tk()
    root.withdraw()
    try:
        # 1. 垫片有 Dashboard 要的三个窗口方法
        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True)
        tab = ttk.Frame(nb)
        nb.add(tab, text="WiFi")
        frame = EmbeddedRoot(tab)
        check("垫片有 title/geometry/protocol",
              callable(frame.title) and callable(frame.geometry)
              and callable(frame.protocol))
        frame.title("x")
        frame.geometry("1280x900")
        frame.protocol("WM_DELETE_WINDOW", lambda: None)
        check("垫片 title/geometry 空操作不报错", True)

        # 2. 仿真 Dashboard：照 gui.py 的真实用法
        class FakeDashboard:
            def __init__(self, r):
                self.root = r
                self.stopped = False
                self.ticks = 0
                r.title("可视化自动破解平台 v0.4.13")
                r.configure(bg="#0f172a")
                try:
                    r.geometry("1280x900")
                except tk.TclError:
                    pass
                ttk.Style(r)
                tk.Label(r, text="仪表盘").pack()
                r.protocol("WM_DELETE_WINDOW", self._on_close)
                self._tick()

            def _tick(self):
                self.ticks += 1
                try:
                    self.root.after(500, self._tick)
                except tk.TclError:
                    pass

            def _modal(self):
                win = tk.Toplevel(self.root)
                win.title("解锁")
                win.transient(self.root)
                win.attributes("-topmost", True)
                tk.Label(win, text="请输入").pack()
                win.grab_set()
                win.after(200, win.destroy)
                win.wait_window()
                return True

            def _stop_all(self, lock=False):
                self.stopped = True

            def _on_close(self):
                self._stop_all(lock=False)
                try:
                    self.root.destroy()
                except tk.TclError:
                    pass

        dash = FakeDashboard(frame)
        check("仿真 Dashboard 能建在垫片上", dash.ticks >= 1)
        check("仿真 Dashboard 的 _tick 在跑", True)
        root.update()
        check("弹窗 transient+grab+wait_window",
              dash._modal() is True)
        check("弹窗后主窗口还在", root.winfo_exists())
        check("嵌入框还在", frame.winfo_exists())
        # 3. close_dashboard：停子进程、销嵌入框、不动主窗口
        close_dashboard(dash)
        check("close 后子进程已停", dash.stopped is True)
        check("close 后嵌入框已销毁", not frame.winfo_exists())
        check("close 后主窗口还在", root.winfo_exists())
        # 4. 平台不在场：报错清楚，不崩
        try:
            load_viz("/tmp/does-not-exist-viz-xyz")
            check("平台不在场应报错", False)
        except VizEmbedError as exc:
            check("平台不在场报错清楚",
                  "未找到" in str(exc) and "/tmp/does-not-exist-viz-xyz" in str(exc))
        # 5. resolve 默认路径未找到时列出查过的路径
        try:
            resolve_platform_dir("/tmp/does-not-exist-viz-xyz")
            check("resolve 应报错", False)
        except VizEmbedError as exc:
            check("resolve 报错列出查过的路径",
                  "查过的路径" in str(exc))
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass
    print(f"\n自检：{len(passed)}/{len(passed) + len(failed)} 通过。")
    print("未覆盖：真 Dashboard（vizcrack 包不在本机）；"
          "真机上仪表盘渲染、7 个内页签切换、弹窗置顶、"
          "关窗口停扫描，须用户在 Kali 上验。")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(selftest())
