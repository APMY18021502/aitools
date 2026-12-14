#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WiFi 薄接入（wifi_integration.py）

定位：职业平台 -> 可视化平台的薄接入层，不重做 WiFi 链。

  !!! 薄接入，不建链 !!!
  扫描、WPS、握手包、hashcat、PMKID 这些链和界面都在可视化平台
  （v0.4.13），本模块一行都不写、不改、不复制。本模块只做四件事：
    1) 查可视化平台在不在（main.py + vizcrack/ 都在才算找到）；
    2) 按共用核心的契约做会话登记、目标锁定快照、动作校验；
    3) 平台在场时启动它（python3 main.py），不在场时明确拒绝启动；
    4) 每一步决定写进本模块的哈希链日志。

  平台位置（用户决定 2026-11-29：全部合到一个平台，不分两个）：
  v0.4.13 已复制到职业平台目录内，本地副本
  /media/data/aitools/visual-cracking-platform-v04-13（与职业平台
  的工具同目录），是默认查找位置；旧位置
  /media/models/安全测试/visual-cracking-platform-v04-13 只作
  兜底。本模块仍不写、不改、不复制链本身，只查它、验它、启动它。

  两种会话模式（诚实说明，两种都不能绕过核心）：
  (a) 直连模式：调用方在同一个进程里已经用 SessionManager
      login 打开过会话（口令通过、码已消费），把 manager 交给
      attach_manager()，锁定和动作校验直接调 SessionManager 的
      lock_targets / check_action，lock / action_check 两笔审计
      落进共用核心的底账。
  (b) 登记模式（界面用这一种）：共用核心的整场批准只活在审检界面
      那个进程的内存里，别的进程读不到，所以操作者在本窗口显式
      登记“本次会话已批准”（注册码序号 + 操作人），只在本进程
      有效，关窗口就失效。本模块按核心完全相同的规则（同一套
      动作列表、同一套快照哈希算法、快照锁定后不可改）维护一份
      本地快照副本；可视化平台自己在每条链开始前还要再向核心
      调一次动作校验——本模块的放行不是最终放行，只是接入层的
      前置校验。

  校验顺序（任一不过即拒绝，不执行、不降级、不重试）：
    Kill Switch 锁定 -> 会话已登记/已批准 -> 动作在允许列表内
    -> 快照已锁定 -> 目标 BSSID 在快照内。
  优先级与设计一致：Kill Switch 最高，其次是硬性禁止与范围，
  整场批准最低，低的不能推翻高的。

  演练说明：本模块不发包、不扫描、不破解。launch_viz() 只启动
  可视化平台的界面进程，真正的链由那个平台自己跑；本机没有
  那个目录时，launch 明确拒绝，不假装启动成功。

存放：脚本同目录 platform-data/wifi_integration_state.json（平台路径
      + 会话登记 + 锁定快照）
      platform-data/wifi_integration_log.jsonl（全部决定，哈希链）

依赖：Python 3 标准库；同目录的 p0_kill_switch.py（在场时调用，
      缺失时按失败关闭处理：拒绝执行）、platform-session.py
      （直连模式才用，登记模式不用）。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS_HASH = "0" * 64

# 可视化平台默认位置：职业平台目录内的本地副本（用户 2026-11-29
# 已把 v0.4.13 复制到 /media/data/aitools，ls 已确认 main.py、
# vizcrack/、web/、tests/、scope_list.txt、tasks.db 都在）。
# 查找顺序：传入的显式路径 > 本地副本 > 环境变量 VIZ_PLATFORM_DIR
# > 旧位置（/media/models/...，只作兜底）。
# 本机 VM 没有这些目录，find_viz_platform() 会如实报“找不到”，
# 不假装它存在。
DEFAULT_VIZ_DIR = "/media/data/aitools/visual-cracking-platform-v04-13"
LEGACY_VIZ_DIR = "/media/models/安全测试/visual-cracking-platform-v04-13"


def _default_candidates() -> list[tuple[Path, str]]:
    """默认查找候选（路径，去向标签），按顺序：本地副本 -> 环境变量
    -> 旧位置。本地副本有三个等价写法：绝对路径、本文件同目录的
    子目录（Kali 上工具平铺在 /media/data/aitools）、本文件父目录
    的子目录（本工作区的 wifi-integration/ 子目录布局）。"""
    seen: set[str] = set()
    out: list[tuple[Path, str]] = []

    def add(raw, label: str) -> None:
        path = Path(raw)
        if str(path) not in seen:
            seen.add(str(path))
            out.append((path, label))

    add(DEFAULT_VIZ_DIR, "local_copy")
    add(HERE / "visual-cracking-platform-v04-13", "local_copy")
    add(HERE.parent / "visual-cracking-platform-v04-13", "local_copy")
    env = os.environ.get("VIZ_PLATFORM_DIR")
    if env:
        add(Path(env).expanduser(), "env")
    add(LEGACY_VIZ_DIR, "legacy")
    return out

# 共用核心允许的 WiFi 动作（与 platform-session.py 的 ALLOWED_ACTIONS 一致）。
ALLOWED_ACTIONS = ("scan", "wps", "handshake", "hashcat", "pmkid", "report")
ACTION_NAMES = {
    "scan": "扫描",
    "wps": "WPS",
    "handshake": "握手包捕获",
    "hashcat": "握手 + hashcat",
    "pmkid": "PMKID",
    "report": "生成报告",
}

BSSID_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
SERIAL_RE = re.compile(r"^\d{8}-\d{4}$")


class WifiIntegrationError(Exception):
    """WiFi 薄接入拒绝操作。message 可直接显示给操作者。"""


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _record_hash(prev_hash: str, record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "record_hash"}
    return hashlib.sha256(
        (prev_hash + "|").encode("utf-8") + _canonical(body)).hexdigest()


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()
            if l.strip()]


def normalize_bssid(value: str) -> str:
    bssid = (value or "").strip().upper()
    if not BSSID_RE.match(bssid):
        raise WifiIntegrationError(
            f"BSSID 格式不对：{value!r}，应为 AA:BB:CC:DD:EE:FF。")
    return bssid


def _snapshot_hash(serial: str, targets: list[dict]) -> str:
    """与共用核心 SessionManager 完全相同的快照哈希算法：
    SHA-256( canonical JSON {serial, targets} )。"""
    canonical = json.dumps(
        {"serial": serial, "targets": targets},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _load_module(name: str, filename: str, extra_dirs: tuple[Path, ...] = ()):
    """按顺序找模块文件：本文件同目录 -> 传入的目录 -> 工作区同名子目录。"""
    candidates = [HERE / filename, *extra_dirs]
    candidates += [HERE.parent / "p0-kill-switch" / filename,
                   HERE.parent / "shared-core-step4-session-lock" / filename]
    for path in candidates:
        if path.exists():
            try:
                spec = importlib.util.spec_from_file_location(name, path)
                module = importlib.util.module_from_spec(spec)
                sys.modules.setdefault(name, module)
                spec.loader.exec_module(module)
                return module
            except Exception:
                continue
    return None


def _check_dir(path: Path) -> dict:
    """查一个目录：main.py + vizcrack/ 都在才算找到。"""
    checks = {
        "main.py": (path / "main.py").is_file(),
        "vizcrack/": (path / "vizcrack").is_dir(),
    }
    missing = [k for k, ok in checks.items() if not ok]
    return {"path": str(path), "found": not missing,
            "checks": checks, "missing": missing}


def find_viz_platform(platform_dir: str | Path | None = None,
                      search_dirs: list[tuple[Path, str]] | None = None
                      ) -> dict:
    """查可视化平台在不在。显式传入路径时只查它（source=explicit）；
    否则按默认顺序找：本地副本 -> 环境变量 -> 旧位置，第一个找到的
    胜出，source 写明去向（local_copy / env / legacy）；一个都没
    找到时如实报 missing，source=not_found，并列出查过的路径，
    不编造、不猜测。search_dirs 只供自检用，传入 (路径, 去向) 列表
    代替默认候选。"""
    if platform_dir is not None:
        path = Path(platform_dir).expanduser()
        result = _check_dir(path)
        result["source"] = "explicit"
        result["reason"] = (
            f"可视化平台已找到（显式路径 {path}）："
            "main.py 与 vizcrack/ 都在。" if result["found"]
            else f"可视化平台不在 {path}：缺 {', '.join(result['missing'])}。")
        return result
    candidates = search_dirs if search_dirs is not None \
        else _default_candidates()
    for path, label in candidates:
        result = _check_dir(path)
        if result["found"]:
            result["source"] = label
            result["reason"] = (
                f"可视化平台已找到（{label}：{path}）："
                "main.py 与 vizcrack/ 都在。")
            return result
    path, _label = candidates[0]
    result = _check_dir(path)
    result["source"] = "not_found"
    result["tried"] = [str(p) for p, _ in candidates]
    result["reason"] = (
        f"可视化平台不在本地副本 {path}：缺 {', '.join(result['missing'])}。"
        "查过的路径：" + "、".join(result["tried"]) + "。"
        "先确认 v0.4.13 目录在不在这台机器上，或在界面里改平台路径。")
    return result


class WifiIntegration:
    """WiFi 薄接入：查平台 -> 登记会话 -> 锁定快照 -> 动作校验 -> 启动平台。"""

    def __init__(self, data_dir: Path | None = None, *,
                 platform_dir: str | Path | None = None,
                 module_dirs: tuple[Path, ...] = ()) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.state_path = self.dir / "wifi_integration_state.json"
        self.log_path = self.dir / "wifi_integration_log.jsonl"
        self._platform_dir = platform_dir
        self._module_dirs = module_dirs
        self._kill_switch_mod = None
        self._manager = None  # 直连模式的 SessionManager（可空）
        self.state: dict = self._load_state()
        # 会话登记只活在本进程内存里（与共用核心、防防守循环一致）。
        self._session: dict | None = None

    # -- 模块加载 -------------------------------------------------------------
    def _kill_switch(self):
        if self._kill_switch_mod is None:
            self._kill_switch_mod = _load_module(
                "p0_kill_switch", "p0_kill_switch.py", self._module_dirs)
        return self._kill_switch_mod

    def attach_manager(self, manager) -> None:
        """直连模式：交一个已 login 的 SessionManager。锁定/校验改走它，
        审计落进共用核心底账；本模块只同步一份快照副本供界面显示。"""
        self._manager = manager

    # -- 状态读写 ---------------------------------------------------------------
    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return {"platform_path": "", "targets": [], "snapshot_hash": "",
                    "serial": ""}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            return {"platform_path": "", "targets": [], "snapshot_hash": "",
                    "serial": ""}
        return data if isinstance(data, dict) else {
            "platform_path": "", "targets": [], "snapshot_hash": "", "serial": ""}

    def _save_state(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(self.state_path)

    def _append_log(self, event: str, **fields) -> dict:
        records = _read_jsonl(self.log_path)
        prev = records[-1]["record_hash"] if records else GENESIS_HASH
        record = {"seq": len(records) + 1, "prev_hash": prev,
                  "event": event, "time": now_iso(), **fields}
        record["record_hash"] = _record_hash(prev, record)
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return record

    def log_records(self) -> list[dict]:
        return _read_jsonl(self.log_path)

    def verify_log(self) -> str | None:
        prev = GENESIS_HASH
        for idx, rec in enumerate(self.log_records(), start=1):
            if rec.get("seq") != idx or rec.get("prev_hash") != prev \
                    or rec.get("record_hash") != _record_hash(prev, rec):
                return f"第 {idx} 条链断。"
            prev = rec["record_hash"]
        return None

    # -- 平台查找 ---------------------------------------------------------------
    def find_platform(self, platform_dir: str | Path | None = None) -> dict:
        """查平台。传入路径优先，其次是构造时给的，再次是环境变量/默认值。"""
        result = find_viz_platform(platform_dir or self._platform_dir)
        self.state["platform_path"] = result["path"]
        self._save_state()
        self._append_log("platform_check", path=result["path"],
                         found=result["found"], missing=result["missing"])
        return result

    def platform_status(self) -> dict:
        """不写日志的只读状态查询（界面刷新用）。"""
        return find_viz_platform(
            self.state.get("platform_path") or self._platform_dir)

    # -- 会话登记 ---------------------------------------------------------------
    def set_session_approved(self, serial: str, actor: str = "") -> dict:
        """操作者显式登记本次会话已批准。序号须是注册码序号格式；
        只活在本进程内存里，关掉就失效。本方法不输口令、不消费码——
        真正的 login 在审检界面那个进程里已经做完。"""
        serial = (serial or "").strip()
        if not SERIAL_RE.match(serial):
            raise WifiIntegrationError(
                f"注册码序号格式不对：{serial!r}，应如 20261129-0001。"
                "WiFi 执行前必须先登记已批准的会话。")
        self._session = {"serial": serial, "actor": actor or "operator",
                         "approved_at": now_iso()}
        self._append_log("session_approved", serial=serial,
                         actor=self._session["actor"])
        return self._session

    def set_exam_mode(self, actor: str = "") -> dict:
        """考试模式会话：没有注册码序号（2026-12-01 用户定：考试时
        审检暂停，点开始即执行）。快照哈希仍按核心同一套算法算，
        只是 serial 用 "exam-mode" 这个标记参与计算——快照仍绑定
        目标、仍不可改；动作校验其余照常（急停 -> 会话 -> 快照 ->
        目标在快照内）。审计记录里 serial 如实写 "exam-mode"，
        绝不编一个真序号冒充。"""
        self._session = {"serial": "exam-mode",
                         "actor": actor or "operator",
                         "approved_at": now_iso(), "mode": "exam"}
        self._append_log("session_approved", serial="exam-mode",
                         actor=self._session["actor"], mode="exam")
        return self._session

    def session_status(self) -> dict:
        if self._manager is not None:
            try:
                return self._manager.status()
            except Exception:
                pass
        return dict(self._session) if self._session else {"approved": False}

    def _require_session(self) -> None:
        if self._manager is not None:
            try:
                if self._manager.is_approved:
                    return
            except Exception as exc:
                raise WifiIntegrationError(
                    f"共用核心会话状态读不了，按失败关闭处理：{exc}") from exc
            raise WifiIntegrationError(
                "未批准：直连的共用核心会话没有打开，先在审检界面 login。")
        if not self._session:
            raise WifiIntegrationError(
                "本次会话没有登记已批准：WiFi 执行前，先登记注册码序号"
                "（共用核心的整场批准只活在审检界面那个进程的内存里，"
                "这里读不到，须由操作者显式登记）。")

    def _require_not_locked(self) -> None:
        mod = self._kill_switch()
        if mod is None:
            raise WifiIntegrationError(
                "同目录没有 p0_kill_switch.py，急停状态查不到，"
                "按失败关闭处理：拒绝执行。")
        try:
            mod.KillSwitch(self.dir).require_not_locked()
        except Exception as exc:  # KillSwitchError 等一律转为本模块的拒绝
            raise WifiIntegrationError(str(exc)) from exc

    # -- 目标锁定 ---------------------------------------------------------------
    def lock_targets(self, targets: list[dict]) -> dict:
        """锁定一批目标，生成不可变快照。直连模式调 SessionManager 的
        lock_targets（审计落核心底账）；登记模式按核心完全相同的
        规则维护本地快照。快照已存在时拒绝再锁——要改目标，结束会话、
        用新码重开一场。"""
        self._require_not_locked()
        self._require_session()
        if self.state.get("snapshot_hash"):
            raise WifiIntegrationError(
                "目标已锁定，本场快照不可改。结束会话、用新码重开一场再改。")
        if not targets:
            raise WifiIntegrationError("锁定列表为空：现场发现的目标至少选一个再锁定。")
        parsed: list[dict] = []
        seen: set[str] = set()
        for row in targets:
            bssid = normalize_bssid(str(row.get("bssid", "")))
            if bssid in seen:
                raise WifiIntegrationError(f"锁定列表有重复目标：{bssid}")
            seen.add(bssid)
            channel = row.get("channel")
            parsed.append({
                "bssid": bssid,
                "ssid": str(row.get("ssid", "")).strip(),
                "channel": int(channel) if channel not in (None, "") else None,
            })
        parsed.sort(key=lambda t: t["bssid"])
        if self._manager is not None:
            try:
                snap = self._manager.lock_targets(parsed)
                snap_dict = snap.to_dict()
            except Exception as exc:
                raise WifiIntegrationError(f"共用核心锁定失败：{exc}") from exc
            self.state["targets"] = snap_dict["targets"]
            self.state["snapshot_hash"] = snap_dict["snapshot_hash"]
            self.state["serial"] = snap_dict["serial"]
        else:
            serial = self._session["serial"]
            self.state["targets"] = parsed
            self.state["snapshot_hash"] = _snapshot_hash(serial, parsed)
            self.state["serial"] = serial
        self._save_state()
        self._append_log("lock", serial=self.state["serial"],
                         snapshot_hash=self.state["snapshot_hash"],
                         target_count=len(parsed),
                         bssids=[t["bssid"] for t in parsed])
        return self.snapshot()

    def lock_target(self, bssid: str, ssid: str = "",
                    channel: int | str | None = None) -> dict:
        """锁定单个目标（lock_targets 的单目标版）。"""
        return self.lock_targets([{"bssid": bssid, "ssid": ssid,
                                   "channel": channel}])

    def snapshot(self) -> dict | None:
        if not self.state.get("snapshot_hash"):
            return None
        return {"serial": self.state.get("serial", ""),
                "targets": list(self.state.get("targets", [])),
                "snapshot_hash": self.state["snapshot_hash"]}

    # -- 动作校验 ---------------------------------------------------------------
    def check_chain(self, action: str, bssid: str | None = None) -> tuple[bool, str]:
        """每次链动作前调一次。返回 (允许, 原因)，允许和拒绝都记进本模块日志。
        直连模式时同时调 SessionManager.check_action，任一边拒绝即拒绝。"""
        act = (action or "").strip().lower()
        if act not in ALLOWED_ACTIONS:
            reason = f"未知动作：{action!r}，不在允许列表 {ALLOWED_ACTIONS} 内。"
            self._append_log("action_check", action=act, bssid="",
                             allowed=False, reason=reason)
            return False, reason
        # 校验顺序：急停 -> 会话 -> 快照 -> 目标在快照内。
        try:
            self._require_not_locked()
            self._require_session()
        except WifiIntegrationError as exc:
            reason = str(exc)
            self._append_log("action_check", action=act,
                             bssid=(bssid or "").strip().upper(),
                             allowed=False, reason=reason)
            return False, reason
        if self._manager is not None:
            try:
                ok, reason = self._manager.check_action(act, bssid)
            except Exception as exc:
                reason = f"共用核心动作校验出错，按失败关闭处理：{exc}"
                self._append_log("action_check", action=act,
                                 bssid=(bssid or "").strip().upper(),
                                 allowed=False, reason=reason)
                return False, reason
            self._append_log("action_check", action=act,
                             bssid=(bssid or "").strip().upper(),
                             allowed=ok, reason=reason,
                             via="session_manager")
            return ok, reason
        snap = self.snapshot()
        if snap is None:
            reason = "目标未锁定：先锁定快照，动作拒绝。"
            self._append_log("action_check", action=act,
                             bssid=(bssid or "").strip().upper(),
                             allowed=False, reason=reason)
            return False, reason
        if not bssid:
            reason = "动作缺目标 BSSID，拒绝。"
            self._append_log("action_check", action=act, bssid="",
                             allowed=False, reason=reason)
            return False, reason
        try:
            wanted = normalize_bssid(bssid)
        except WifiIntegrationError as exc:
            reason = str(exc)
            self._append_log("action_check", action=act, bssid="",
                             allowed=False, reason=reason)
            return False, reason
        if wanted not in {t["bssid"] for t in snap["targets"]}:
            reason = f"目标不在锁定快照内：{wanted}，拒绝并应记一条越界日志。"
            self._append_log("action_check", action=act, bssid=wanted,
                             allowed=False, reason=reason)
            return False, reason
        reason = "批准会话有效，目标在锁定快照内。"
        self._append_log("action_check", action=act, bssid=wanted,
                         allowed=True, reason=reason,
                         snapshot_hash=snap["snapshot_hash"])
        return True, reason

    def require_chain(self, action: str, bssid: str | None = None) -> None:
        """check_chain 的抛异常版：不允许就抛错，链路不用自己判断。"""
        ok, reason = self.check_chain(action, bssid)
        if not ok:
            raise WifiIntegrationError(reason)

    # -- 启动可视化平台 -----------------------------------------------------------
    def launch_viz(self, actor: str = "") -> dict:
        """启动可视化平台界面进程（python3 main.py，工作目录就是平台目录）。
        平台不在场 -> 明确拒绝，不启动；Kill Switch 锁定 -> 拒绝启动。
        本机 VM 没有那个目录，launch 在这里永远走拒绝分支——这是对的，
        真机上目录在场时才启动。返回 {pid, path}。"""
        self._require_not_locked()
        # 用上一次查到的平台路径（界面里改过路径后存在 state 里）；
        # 没有就走构造参数 / 环境变量 / 默认路径。
        found = self.find_platform(self.state.get("platform_path") or None)
        if not found["found"]:
            reason = found["reason"]
            self._append_log("launch_refused", path=found["path"],
                             reason=reason)
            raise WifiIntegrationError(reason)
        try:
            proc = subprocess.Popen(
                [sys.executable, "main.py"],
                cwd=found["path"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            reason = f"启动可视化平台失败：{exc}"
            self._append_log("launch_refused", path=found["path"],
                             reason=reason)
            raise WifiIntegrationError(reason) from exc
        self._append_log("launch", path=found["path"], pid=proc.pid,
                         actor=actor or "operator")
        return {"pid": proc.pid, "path": found["path"]}

    def status_text(self) -> str:
        plat = self.platform_status()
        sess = self.session_status()
        snap = self.snapshot()
        locked = None
        mod = self._kill_switch()
        if mod is not None:
            try:
                locked = mod.KillSwitch(self.dir).is_locked()
            except Exception:
                locked = True
        parts = [
            f"可视化平台：{'已找到' if plat['found'] else '未找到'}"
            f"（{plat['path']}）",
            "Kill Switch：" + ("已锁定" if locked else
                              "未锁定" if locked is False else "未知（查不到）"),
            "会话：" + ("已批准（" + str(sess.get("serial", "")) + "）"
                       if sess.get("approved") or sess.get("serial") else "未登记"),
            "快照：" + (f"已锁定 {len(snap['targets'])} 个目标，"
                       f"哈希 {snap['snapshot_hash'][:16]}…"
                       if snap else "未锁定"),
        ]
        return "；".join(parts)


def cmd_selftest() -> int:
    import shutil
    import tempfile

    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        data = base / "platform-data"
        # 把 Kill Switch 模块复制进临时目录，覆盖自检里的急停检查。
        # 找两处：平铺目录（Kali，HERE 下）与工作区子目录。
        # 只写子目录路径时 Kali 上崩（/media/data 下没有
        # p0-kill-switch/），2026-12-02 现形。
        ks_src = HERE / "p0_kill_switch.py"
        if not ks_src.exists():
            ks_src = HERE.parent / "p0-kill-switch" / "p0_kill_switch.py"
        shutil.copy(ks_src, base / "p0_kill_switch.py")

        # 1) 平台不在场：用显式的不存在路径，不能靠默认路径——
        # Kali 上本地副本在场，默认路径能找到真平台，2026-12-02
        # 现形：三项失败，且 launch_viz 真把平台打开了。
        wifi = WifiIntegration(data, module_dirs=(base,))
        found = wifi.find_platform(base / "no-such-platform")
        check("默认平台路径不在本机，如实报未找到", not found["found"])
        check("缺 main.py 与 vizcrack/ 两项都点名",
              set(found["missing"]) == {"main.py", "vizcrack/"})
        try:
            wifi.launch_viz()
            check("平台不在场时启动被拒", False)
        except WifiIntegrationError:
            check("平台不在场时启动被拒", True)

        # 2) 未登记会话：锁定与动作校验都拒绝。
        try:
            wifi.lock_target("60:CF:84:66:DE:1D", "asus3000", 6)
            check("未登记会话锁定被拒", False)
        except WifiIntegrationError:
            check("未登记会话锁定被拒", True)
        ok, _ = wifi.check_chain("wps", "60:CF:84:66:DE:1D")
        check("未登记会话动作校验被拒", not ok)

        # 3) 序号格式不对，登记被拒；登记后锁定，快照哈希 64 位。
        try:
            wifi.set_session_approved("bad", "tester")
            check("序号格式不对登记被拒", False)
        except WifiIntegrationError:
            check("序号格式不对登记被拒", True)
        wifi.set_session_approved("20261129-0001", "tester")
        snap = wifi.lock_targets([
            {"bssid": "60:CF:84:66:DE:1D", "ssid": "asus3000", "channel": 6},
            {"bssid": "60:CF:84:66:DE:99", "ssid": "other", "channel": 6},
        ])
        check("一批锁定 2 个目标，按 BSSID 排好序",
              [t["bssid"] for t in snap["targets"]]
              == ["60:CF:84:66:DE:1D", "60:CF:84:66:DE:99"])
        check("快照哈希 64 位十六进制",
              len(snap["snapshot_hash"]) == 64
              and all(c in "0123456789abcdef" for c in snap["snapshot_hash"]))
        try:
            wifi.lock_target("60:CF:84:66:DE:AA", "x", 6)
            check("快照已锁定后再次锁定被拒", False)
        except WifiIntegrationError:
            check("快照已锁定后再次锁定被拒", True)

        # 4) 动作校验：快照内允许，快照外拒绝，未知动作拒绝。
        ok, _ = wifi.check_chain("wps", "60:CF:84:66:DE:1D")
        check("快照内 wps 允许", ok)
        ok, _ = wifi.check_chain("scan", "60:CF:84:66:DE:1D")
        check("快照内 scan 允许", ok)
        ok, reason = wifi.check_chain("wps", "60:CF:84:66:DE:77")
        check("快照外目标 wps 拒绝", not ok and "不在锁定快照内" in reason)
        ok, _ = wifi.check_chain("crack_all", "60:CF:84:66:DE:1D")
        check("未知动作拒绝", not ok)
        ok, _ = wifi.check_chain("hashcat", "")
        check("缺 BSSID 拒绝", not ok)

        # 5) 平台在场：假平台目录（main.py 写标记文件）能启动。
        fake = base / "viz"
        (fake / "vizcrack").mkdir(parents=True)
        (fake / "main.py").write_text(
            "from pathlib import Path\n"
            "Path('started.txt').write_text('ok', encoding='utf-8')\n",
            encoding="utf-8")
        found = wifi.find_platform(str(fake))
        check("假平台 main.py + vizcrack/ 都在，报已找到", found["found"])
        launched = wifi.launch_viz("tester")
        check("平台在场时启动成功，有 pid", launched["pid"] > 0)
        # 等 stub 写完标记文件。
        import time
        for _ in range(50):
            if (fake / "started.txt").exists():
                break
            time.sleep(0.1)
        check("启动的 main.py 真正在平台目录里跑了",
              (fake / "started.txt").read_text(encoding="utf-8") == "ok")

        # 6) Kill Switch 锁定：锁定/校验/启动全拒。
        ks_mod = _load_module("p0_kill_switch", "p0_kill_switch.py", (base,))
        ks_mod.KillSwitch(data).trigger("演练急停", "tester")
        wifi2 = WifiIntegration(data, module_dirs=(base,))
        wifi2.set_session_approved("20261129-0001", "tester")
        try:
            wifi2.lock_target("60:CF:84:66:DE:1D", "asus3000", 6)
            check("急停锁定时锁定被拒", False)
        except WifiIntegrationError:
            check("急停锁定时锁定被拒", True)
        ok, _ = wifi2.check_chain("wps", "60:CF:84:66:DE:1D")
        check("急停锁定时动作校验被拒", not ok)
        try:
            wifi2.launch_viz()
            check("急停锁定时启动被拒", False)
        except WifiIntegrationError:
            check("急停锁定时启动被拒", True)
        ks_mod.KillSwitch(data).release("演练结束", "tester")

        # 7) 直连模式：假 SessionManager 的锁定/校验被委托，审计不由本模块造。
        class FakeManager:
            def __init__(self):
                self.is_approved = True
                self.lock_calls: list = []
                self.check_calls: list = []

            def lock_targets(self, targets):
                self.lock_calls.append(targets)
                snap = {"serial": "20261129-0001", "targets": targets,
                        "locked_at": now_iso(),
                        "snapshot_hash": _snapshot_hash("20261129-0001",
                                                        targets)}
                self._snap = snap

                class S:
                    def to_dict(self_inner):
                        return snap
                return S()

            def check_action(self, action, bssid=None):
                self.check_calls.append((action, bssid))
                return (True, "假核心：允许。") \
                    if bssid == "60:CF:84:66:DE:1D" \
                    else (False, "假核心：不在快照内。")

            def status(self):
                return {"approved": True, "serial": "20261129-0001"}

        wifi3 = WifiIntegration(base / "platform-data-3", module_dirs=(base,))
        fake_mgr = FakeManager()
        wifi3.attach_manager(fake_mgr)
        wifi3.set_session_approved("20261129-0001", "tester")
        snap3 = wifi3.lock_target("60:CF:84:66:DE:1D", "asus3000", 6)
        check("直连模式锁定走了 SessionManager",
              len(fake_mgr.lock_calls) == 1
              and fake_mgr.lock_calls[0][0]["bssid"] == "60:CF:84:66:DE:1D"
              and snap3["snapshot_hash"]
              == _snapshot_hash("20261129-0001",
                                fake_mgr.lock_calls[0]))
        ok, _ = wifi3.check_chain("wps", "60:CF:84:66:DE:1D")
        check("直连模式动作校验走了 SessionManager",
              ok and fake_mgr.check_calls == [("wps", "60:CF:84:66:DE:1D")])
        ok, _ = wifi3.check_chain("wps", "60:CF:84:66:DE:99")
        check("直连模式快照外目标被核心拒绝", not ok)

        # 8) 日志链完整。
        check("接入日志链完整", wifi.verify_log() is None)
        check("接入日志记了拒绝与允许",
              {"action_check", "lock", "launch", "platform_check"}
              <= {r["event"] for r in wifi.log_records()})

        # 9) 查找顺序：本地副本优先于旧位置，旧位置只作兜底；
        #    环境变量可改路径（本地副本不在时才轮到它）。
        fake_local = base / "local_copy" / "visual-cracking-platform-v04-13"
        (fake_local / "vizcrack").mkdir(parents=True)
        (fake_local / "main.py").write_text("", encoding="utf-8")
        fake_legacy = base / "legacy" / "visual-cracking-platform-v04-13"
        (fake_legacy / "vizcrack").mkdir(parents=True)
        (fake_legacy / "main.py").write_text("", encoding="utf-8")
        pref = find_viz_platform(search_dirs=[
            (fake_local, "local_copy"), (fake_legacy, "legacy")])
        check("本地副本与旧位置都在，优先用本地副本",
              pref["found"] and pref["path"] == str(fake_local)
              and pref["source"] == "local_copy")
        only_legacy = find_viz_platform(search_dirs=[(fake_legacy, "legacy")])
        check("只有旧位置时，旧位置可作兜底",
              only_legacy["found"] and only_legacy["source"] == "legacy")
        fake_env = base / "envdir"
        (fake_env / "vizcrack").mkdir(parents=True)
        (fake_env / "main.py").write_text("", encoding="utf-8")
        old_env = os.environ.get("VIZ_PLATFORM_DIR")
        os.environ["VIZ_PLATFORM_DIR"] = str(fake_env)
        try:
            cands = _default_candidates()
            labels = [label for _, label in cands]
            check("默认候选中本地副本在环境变量之前，旧位置在最后",
                  labels.index("local_copy") < labels.index("env")
                  < labels.index("legacy"))
            env_first = find_viz_platform(search_dirs=[
                (fake_env, "env"), (fake_legacy, "legacy")])
            check("环境变量路径能被找到并标明去向",
                  env_first["found"] and env_first["source"] == "env")
        finally:
            if old_env is None:
                os.environ.pop("VIZ_PLATFORM_DIR", None)
            else:
                os.environ["VIZ_PLATFORM_DIR"] = old_env

        # 10) 考试模式：不用注册码序号也能锁定与校验；快照哈希
        # 仍按同一套算法（serial 用 "exam-mode" 标记参与计算）；
        # 急停锁定在考试模式下一样全拒。
        wifi_ex = WifiIntegration(base / "platform-data-exam",
                                  module_dirs=(base,))
        wifi_ex.set_exam_mode("tester")
        snap_ex = wifi_ex.lock_target("60:CF:84:66:DE:1D", "asus3000", 6)
        check("考试模式不用序号也能锁定，快照哈希 64 位",
              len(snap_ex["snapshot_hash"]) == 64
              and snap_ex["serial"] == "exam-mode")
        check("考试模式快照哈希与核心算法一致（serial 为 exam-mode）",
              snap_ex["snapshot_hash"] == _snapshot_hash(
                  "exam-mode",
                  [{"bssid": "60:CF:84:66:DE:1D", "ssid": "asus3000",
                    "channel": 6}]))
        ok, _ = wifi_ex.check_chain("wps", "60:CF:84:66:DE:1D")
        check("考试模式快照内 wps 允许", ok)
        ok, reason = wifi_ex.check_chain("wps", "60:CF:84:66:DE:77")
        check("考试模式快照外目标一样拒绝", not ok and "不在锁定快照内" in reason)
        check("考试模式锁定记录 serial 如实写 exam-mode，不编真序号",
              any(r.get("event") == "lock"
                  and r.get("serial") == "exam-mode"
                  for r in wifi_ex.log_records()))
        ks_mod.KillSwitch(base / "platform-data-exam").trigger(
            "演练急停", "tester")
        wifi_ex2 = WifiIntegration(base / "platform-data-exam",
                                   module_dirs=(base,))
        wifi_ex2.set_exam_mode("tester")
        try:
            wifi_ex2.lock_target("60:CF:84:66:DE:AA", "x", 6)
            check("急停锁定时考试模式锁定一样被拒", False)
        except WifiIntegrationError:
            check("急停锁定时考试模式锁定一样被拒", True)
        ok, _ = wifi_ex2.check_chain("wps", "60:CF:84:66:DE:1D")
        check("急停锁定时考试模式动作校验一样被拒", not ok)
        ks_mod.KillSwitch(base / "platform-data-exam").release(
            "演练结束", "tester")

    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过。")
    if failed:
        print("失败：", "；".join(failed))
    print("未覆盖：真实 Kali 上 v0.4.13 目录在场时的启动（本机 VM 没有"
          "那个目录）；真实共用核心 SessionManager 的 login/消费流程"
          "（自检用假 manager 覆盖委托路径）；真实 WiFi 扫描/破解链"
          "（链在可视化平台，不在本模块）。")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "selftest":
        return cmd_selftest()
    if argv and argv[0] == "find":
        print(json.dumps(find_viz_platform(argv[1] if len(argv) > 1 else None),
                         ensure_ascii=False, indent=2))
        return 0
    print("用法：python3 wifi_integration.py selftest | find [平台目录]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
