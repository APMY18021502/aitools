#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Web XSS 检测（web_xss.py）—— Web 部分第二项，顺序 SQL注入 / XSS / 文件上传。

只做 XSS。SQL 注入已在 web_sqli.py 里做完，文件上传不在本模块，
仍是 stub.py 里的预留项。

依据（不另发明规则，照抄职业平台已有的门）：
  - stub.py（WEB_RESERVED_ITEMS）：顺序 SQL注入、XSS、文件上传，
    工具名 sqli_scan / xss_scan / file_upload_scan；本模块只实现
    xss_scan，文件上传不在这里。
  - web_sqli.py：会话登记（只活在本进程内存里）、目标锁定
    快照（快照哈希算法与共用核心完全相同）、动作校验顺序
    Kill Switch -> 会话 -> 快照 -> 目标在快照内；考试模式读
    platform-data/exam_mode.json 旗标（2026-12-03 #65 教训：
    考试会话只活在内存里，重启就丢，校验层必须每次现读旗标、
    自动重建 exam-mode 会话，职业模式原规则不动）。
  - wifi_auto_loop.py：红灯（删除数据、拒绝服务、写生产数据库、
    留持久化后门、范围外目标）禁止执行，逐项批准也不行；
    口令原文永不进日志、状态文件、证据文件。
  - 审计：哈希链底账，与 web_sqli.py / wifi_integration.py 同一套
    _record_hash / GENESIS_HASH；日志只记动作、目标 URL、参数名、
    是否可注入、方法、原因，绝不记响应全文、绝不记任何口令。

只做检测，不做利用：
  - 只发 GET 请求，只动锁定目标的 URL 和参数，不发 POST，
    不提交表单，不存、不取、不删任何东西。
  - 检测探针只有反射型一种：两个不同的唯一随机标记（random hex，
    与目标无关），第一个是纯文本标记，第二个包在一个无害的 <b>
    标签里；两个都原样出现在各自响应里、且一个从未发出的对照
    标记不在基线响应里，才判可注入。标记本身不是脚本，不执行、
    不窃取、不外发任何东西。
  - 不做存储型 XSS（不提交、不留存），不用 <script>、不用事件
    处理器、不用 javascript:/data:、不用 document.cookie /
    fetch / XMLHttpRequest / eval——含这些的探针在发出前就被
    拒绝，绝不发到目标上。

WEB_XSS_MARKER = "web-xss-v1"
__version__ = "1.0.0"
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

# web-noproxy-v1: Python urllib 不认 no_proxy 里的 CIDR（127.0.0.0/8），
# 127.0.0.1 的探针会被 http_proxy（127.0.0.1:10808）拦下；curl 认 CIDR，
# 所以探针直连，不走代理。
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _urlopen_no_proxy(req, timeout):  # web-noproxy-v1
    return _NO_PROXY_OPENER.open(req, timeout=timeout)

from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS_HASH = "0" * 64
WEB_XSS_MARKER = "web-xss-v1"
__version__ = "1.0.0"

EXAM_SERIAL = "exam-mode"
SERIAL_RE = re.compile(r"^\d{8}-\d{4}$")
PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# 危险探针：发出前就拒绝。含脚本标签、事件处理器、伪协议、
# cookie 窃取、网络外发、代码执行。检测探针（纯文本随机标记、
# 无害 <b> 标签）一条都不命中这条。
_DANGEROUS_RE = re.compile(
    r"(?i)<\s*(script|img|svg|iframe|object|embed|form|input|"
    r"video|audio|link|meta|base|style|body|details)"
    r"|\bon\w+\s*="
    r"|javascript\s*:"
    r"|data\s*:"
    r"|vbscript\s*:"
    r"|document\s*\.\s*(cookie|domain|write)"
    r"|window\s*\.\s*(location|open)"
    r"|location\s*\.\s*(href|replace)"
    r"|\bfetch\s*\("
    r"|xmlhttprequest"
    r"|\beval\s*\("
    r"|function\s*\("
    r"|settimeout\s*\("
    r"|setinterval\s*\("
    r"|innerhtml"
    r"|outerhtml"
    r"|fromcharcode"
)

# 红灯动作（与 attack_loop.RED_ACTIONS 一致）：XSS 里对应的是
# 窃取、持久化、写生产，逐项批准也不行。
RED_ACTIONS = {"delete_data", "denial_of_service", "write_prod_db",
               "persist_backdoor"}
RED_NAMES = {
    "delete_data": "删除数据",
    "denial_of_service": "拒绝服务",
    "write_prod_db": "写生产数据库",
    "persist_backdoor": "留持久化后门",
}


class WebXssError(Exception):
    """Web XSS 检测拒绝操作。message 可直接显示给操作者。"""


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


def _snapshot_hash(serial: str, targets: list[dict]) -> str:
    """与共用核心 / web_sqli.py / wifi_integration 完全相同的快照哈希算法：
    SHA-256( canonical JSON {serial, targets} )。"""
    canonical = json.dumps(
        {"serial": serial, "targets": targets},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _load_module(name: str, filename: str, extra_dirs: tuple[Path, ...] = ()):
    """按顺序找模块文件：传入的目录在先，再本文件同目录，
    再工作区同名子目录。生产调用 extra_dirs 为空，不影响生产。"""
    candidates = []
    for d in extra_dirs:
        d = Path(d)
        candidates.append(d / filename if d.is_dir() else d)
    candidates.append(HERE / filename)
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


def _normalise_url(url: str) -> str:
    """目标 URL 归一化：去片段，scheme/host 小写。拒绝非 http(s)、
    拒绝带用户名口令的 URL（口令绝不进日志、绝不进请求）。"""
    raw = (url or "").strip()
    if not raw:
        raise WebXssError("目标 URL 为空。")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        raise WebXssError(
            f"目标 URL 只能是 http/https，收到：{parsed.scheme or '(无协议)'}。")
    if parsed.username or parsed.password:
        raise WebXssError("目标 URL 里不能带用户名口令。")
    if not parsed.hostname:
        raise WebXssError(f"目标 URL 缺主机名：{raw!r}。")
    return urllib.parse.urlunparse((
        parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/",
        parsed.params, parsed.query, ""))


def _validate_param(param: str) -> str:
    name = (param or "").strip()
    if not PARAM_RE.match(name):
        raise WebXssError(
            f"参数名不对：{param!r}，应为字母/下划线开头、只含字母数字下划线。")
    return name


def _build_url(base_url: str, param: str, value: str) -> str:
    """把参数换成指定值（只动这一个参数，其余查询参数原样保留）。"""
    parsed = urllib.parse.urlparse(base_url)
    qs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    qs = [(k, v) for k, v in qs if k != param] + [(param, value)]
    return urllib.parse.urlunparse((
        parsed.scheme, parsed.netloc, parsed.path, parsed.params,
        urllib.parse.urlencode(qs), ""))


def _check_probe(value: str) -> None:
    """危险探针在发出前就拒绝。命中即抛错，绝不发到目标上。"""
    if _DANGEROUS_RE.search(value or ""):
        raise WebXssError(
            "危险探针被拒：只做反射检测，不发脚本、事件处理器、"
            "伪协议、cookie 窃取、外发请求等探针。")


def _new_marker(prefix: str) -> str:
    """唯一随机标记：前缀 + 12 位 hex，每轮都不一样，绝不重复使用。"""
    return f"{prefix}{secrets.token_hex(6)}"


class WebXss:
    """Web XSS 检测：登记会话 -> 锁定目标 -> 动作校验 -> 只读检测。"""

    def __init__(self, data_dir: Path | None = None, *,
                 module_dirs: tuple[Path, ...] = (),
                 http_timeout: float = 10.0) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.state_path = self.dir / "web_xss_state.json"
        self.log_path = self.dir / "web_xss_log.jsonl"
        self._module_dirs = module_dirs
        self._kill_switch_mod = None
        self.http_timeout = float(http_timeout)
        # 会话登记只活在本进程内存里（与共用核心、web_sqli 一致）。
        self._session: dict | None = None
        self.state: dict = self._load_state()

    # -- 模块加载 -------------------------------------------------------------
    def _kill_switch(self):
        if self._kill_switch_mod is None:
            self._kill_switch_mod = _load_module(
                "p0_kill_switch", "p0_kill_switch.py", self._module_dirs)
        return self._kill_switch_mod

    # -- 状态读写 ---------------------------------------------------------------
    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return {"target_url": "", "target_param": "",
                    "snapshot_hash": "", "serial": ""}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            return {"target_url": "", "target_param": "",
                    "snapshot_hash": "", "serial": ""}
        return data if isinstance(data, dict) else {
            "target_url": "", "target_param": "",
            "snapshot_hash": "", "serial": ""}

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

    # -- 会话登记 ---------------------------------------------------------------
    def set_session_approved(self, serial: str, actor: str = "") -> dict:
        """操作者显式登记本次会话已批准。序号须是注册码序号格式；
        只活在本进程内存里，关掉就失效。本方法不输口令、不消费码——
        真正的 login 在审检界面那个进程里已经做完。"""
        serial = (serial or "").strip()
        if not SERIAL_RE.match(serial):
            raise WebXssError(
                f"注册码序号格式不对：{serial!r}，应如 20261129-0001。"
                "XSS 检测前必须先登记已批准的会话。")
        self._session = {"serial": serial, "actor": actor or "operator",
                         "approved_at": now_iso()}
        self._append_log("session_approved", serial=serial,
                         actor=self._session["actor"])
        return self._session

    def set_exam_mode(self, actor: str = "") -> dict:
        """考试模式会话：没有注册码序号。快照哈希仍按核心同一套算法算，
        只是 serial 用 "exam-mode" 这个标记参与计算——快照仍绑定
        目标、仍不可改；审计记录里 serial 如实写 "exam-mode"，
        绝不编一个真序号冒充。"""
        self._session = {"serial": EXAM_SERIAL,
                         "actor": actor or "operator",
                         "approved_at": now_iso(), "mode": "exam"}
        self._append_log("session_approved", serial=EXAM_SERIAL,
                         actor=self._session["actor"], mode="exam")
        return self._session

    def session_status(self) -> dict:
        return dict(self._session) if self._session else {"approved": False}

    def _exam_mode_now(self) -> bool:
        """考试模式是不是开着：只读旗标文件 self.dir/exam_mode.json，
        与 exam_mode.py 同一事实来源，不缓存。读不到、格式不对时
        按职业模式处理（失败关闭）。"""
        try:
            data = json.loads(
                (self.dir / "exam_mode.json").read_text(encoding="utf-8"))
        except Exception:
            return False
        return isinstance(data, dict) and data.get("mode") == "exam"

    def _require_session(self) -> None:
        # 考试模式：注册码登记已暂停，旗标开着即视为已批准。
        # 2026-12-03 #65 教训：考试会话只活在内存里，重启平台就没了；
        # 磁盘上的锁定快照还在，校验层又要求登记，于是被拒。
        # 现改为校验层每次现读旗标，考试模式自动重建 exam-mode 会话
        # （不记日志，批准已由调用方记过；不编真序号），职业模式原规则不动。
        if self._exam_mode_now():
            if not self._session or self._session.get("serial") != EXAM_SERIAL:
                self._session = {"serial": EXAM_SERIAL,
                                 "actor": "operator",
                                 "approved_at": now_iso(), "mode": "exam"}
            return
        if not self._session:
            raise WebXssError(
                "本次会话没有登记已批准：XSS 检测前，先登记注册码序号"
                "（共用核心的整场批准只活在审检界面那个进程的内存里，"
                "这里读不到，须由操作者显式登记）。")

    def _require_not_locked(self) -> None:
        mod = self._kill_switch()
        if mod is None:
            raise WebXssError(
                "同目录没有 p0_kill_switch.py，急停状态查不到，"
                "按失败关闭处理：拒绝执行。")
        try:
            mod.KillSwitch(self.dir).require_not_locked()
        except Exception as exc:  # KillSwitchError 等一律转为本模块的拒绝
            raise WebXssError(str(exc)) from exc

    # -- 目标锁定 ---------------------------------------------------------------
    def lock_target(self, url: str, param: str) -> dict:
        """锁定一个 Web 目标（URL + 参数），生成不可变快照。
        快照已存在时拒绝再锁——要改目标，结束会话、用新码重开一场
        （考试模式走 reset_snapshot 换轮）。"""
        target_url = _normalise_url(url)
        target_param = _validate_param(param)
        self._require_not_locked()
        self._require_session()
        if self.state.get("snapshot_hash"):
            raise WebXssError(
                "目标已锁定，本场快照不可改。结束会话、用新码重开一场再改。")
        serial = self._session["serial"]
        targets = [{"url": target_url, "param": target_param}]
        self.state["target_url"] = target_url
        self.state["target_param"] = target_param
        self.state["snapshot_hash"] = _snapshot_hash(serial, targets)
        self.state["serial"] = serial
        self._save_state()
        self._append_log("lock", serial=self.state["serial"],
                         snapshot_hash=self.state["snapshot_hash"],
                         target_url=target_url, target_param=target_param)
        return self.snapshot()

    def reset_snapshot(self, reason: str = "") -> dict:
        """考试模式换轮：清掉旧快照（目标/哈希/序号），好锁新目标。
        职业模式不调这里（一码一场，快照不可改，原规则不变）；
        职业模式调了直接拒绝。"""
        if not self._exam_mode_now():
            raise WebXssError(
                "职业模式不能清快照：本场目标已锁定，快照不可改。")
        old = self.snapshot()
        self.state["target_url"] = ""
        self.state["target_param"] = ""
        self.state["snapshot_hash"] = ""
        self.state["serial"] = ""
        self._save_state()
        self._append_log("snapshot_reset",
                         old_snapshot_hash=(old or {}).get(
                             "snapshot_hash", ""),
                         reason=reason)
        return {"reset": True,
                "old_snapshot_hash": (old or {}).get("snapshot_hash", "")}

    def snapshot(self) -> dict | None:
        if not self.state.get("snapshot_hash"):
            return None
        return {"serial": self.state.get("serial", ""),
                "target_url": self.state.get("target_url", ""),
                "target_param": self.state.get("target_param", ""),
                "snapshot_hash": self.state["snapshot_hash"]}

    def _require_locked_target(self, url: str, param: str) -> None:
        snap = self.snapshot()
        if snap is None:
            raise WebXssError("目标未锁定：先锁定快照，检测拒绝。")
        if url != snap["target_url"] or param != snap["target_param"]:
            raise WebXssError(
                f"目标不在锁定快照内：{url} ?{param}=，拒绝并应记一条越界日志。")

    # -- HTTP 只读探针 -------------------------------------------------------------
    def _http_get(self, url: str) -> tuple[int, str]:
        """GET 一次。只读，不发 POST、不带 Cookie、不传口令。
        出错不抛：返回 (0, "")，由检测方判为“无证据”。"""
        req = urllib.request.Request(
            url, method="GET",
            headers={"User-Agent": "career-platform-xss-check/1.0"})
        try:
            with _urlopen_no_proxy(req, timeout=self.http_timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return resp.status, body
        except Exception:
            return 0, ""

    def _reflected_scan(self, url: str, param: str) -> dict:
        """反射型检测：两个不同的唯一随机标记 + 一个对照标记。

        探针 1：纯文本标记 marker1。
        探针 2：无害 <b> 标签包着的标记 marker2。
        对照：从未发出的 control 标记，必须不在基线响应里——
        在，就说明页面本来就有这类串，判为无法确认，不报可注入。
        两个探针标记都原样出现在各自响应里，才判可注入。"""
        marker1 = _new_marker("xssprobe")
        marker2 = _new_marker("xssprobe")
        control = _new_marker("xssctrl")
        probe2 = f"<b>{marker2}</b>"
        for value in (marker1, probe2):
            _check_probe(value)

        # 基线：正常值 "1"，同时验对照标记不在基线里。
        _, baseline = self._http_get(_build_url(url, param, "1"))
        if control in baseline:
            return {"vulnerable": False, "evidence": "",
                    "method": "manual:reflected",
                    "reason": "对照标记出现在基线响应里，无法确认是反射，"
                              "不报可注入。"}

        _, body1 = self._http_get(_build_url(url, param, marker1))
        _, body2 = self._http_get(_build_url(url, param, probe2))
        if marker1 in body1 and marker2 in body2:
            return {"vulnerable": True,
                    "evidence": ("reflected markers "
                                 f"...{marker1[-6:]} and ...{marker2[-6:]} "
                                 "in responses"),
                    "method": "manual:reflected",
                    "reason": "反射型检测：两个不同随机标记都原样反射，"
                              "对照标记不在基线里。"}
        return {"vulnerable": False, "evidence": "",
                "method": "manual:reflected",
                "reason": "随机标记未原样反射。"}

    # -- 主入口 -------------------------------------------------------------------
    def xss_scan(self, url: str, param: str) -> dict:
        """XSS 检测（只读）。校验顺序：急停 -> 会话 -> 快照 ->
        目标在快照内 -> 检测。任一门不过即拒绝并记日志，
        绝不绕过。返回 {vulnerable, evidence, method, reason}，
        evidence 最多 120 字，绝不含响应全文、绝不含口令。"""
        target_url = _normalise_url(url)
        target_param = _validate_param(param)
        try:
            self._require_not_locked()
            self._require_session()
            self._require_locked_target(target_url, target_param)
        except WebXssError as exc:
            self._append_log("xss_scan_refused", url=target_url,
                             param=target_param, reason=str(exc))
            raise
        result = self._reflected_scan(target_url, target_param)
        result = {"vulnerable": bool(result["vulnerable"]),
                  "evidence": str(result["evidence"])[:120],
                  "method": str(result["method"]),
                  "reason": str(result["reason"])}
        self._append_log("xss_scan", url=target_url, param=target_param,
                         vulnerable=result["vulnerable"],
                         method=result["method"], reason=result["reason"])
        return result


def xss_scan(url: str, param: str, data_dir: Path | None = None,
             **kwargs) -> dict:
    """模块级便捷入口：新建一个 WebXss 再调 xss_scan。
    没有登记会话时照样拒绝（失败关闭），不自动登记。"""
    return WebXss(data_dir, **kwargs).xss_scan(url, param)


def cmd_selftest() -> int:
    """自检：只用本机假 HTTP 服务器，不碰外网。"""
    import shutil
    import tempfile
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    # 假 HTTP 服务器：mode 控制行为。reflect 模式原样回显参数值，
    # 并在响应尾部跟一个唯一标记，验日志时用它证明日志里没有响应全文。
    class FakeHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            value = (qs.get("q") or [""])[0]
            mode = self.server.mode  # type: ignore[attr-defined]
            if mode == "reflect":
                body = ("search results for: " + value +
                        " [FULL-BODY-MARKER-7d2e9b]")
            else:  # clean
                body = "search results for: nothing here"
            data = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)
    server.mode = "clean"  # type: ignore[attr-defined]
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}/search"

    def new_scanner(data, **kw):
        return WebXss(data, module_dirs=(base,), http_timeout=5, **kw)

    try:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # 把 Kill Switch 模块复制进临时目录，覆盖自检里的急停检查。
            ks_src = HERE / "p0_kill_switch.py"
            if not ks_src.exists():
                ks_src = HERE.parent / "p0-kill-switch" / "p0_kill_switch.py"
            shutil.copy(ks_src, base / "p0_kill_switch.py")

            data = base / "platform-data"
            ws = new_scanner(data)

            # 1) 未登记会话：锁定与检测都拒绝（职业模式，无旗标）。
            try:
                ws.lock_target(base_url, "q")
                check("未登记会话锁定被拒", False)
            except WebXssError:
                check("未登记会话锁定被拒", True)
            try:
                ws.xss_scan(base_url, "q")
                check("未登记会话检测被拒", False)
            except WebXssError:
                check("未登记会话检测被拒", True)

            # 2) Kill Switch 锁定：锁定与检测都拒绝（急停优先于会话）。
            ks_mod = _load_module("p0_kill_switch", "p0_kill_switch.py",
                                  (base,))
            ks_mod.KillSwitch(data).trigger("演练急停", "tester")
            ws_ks = new_scanner(data)
            try:
                ws_ks.lock_target(base_url, "q")
                check("急停锁定时锁定被拒", False)
            except WebXssError:
                check("急停锁定时锁定被拒", True)
            try:
                ws_ks.xss_scan(base_url, "q")
                check("急停锁定时检测被拒", False)
            except WebXssError:
                check("急停锁定时检测被拒", True)
            ks_mod.KillSwitch(data).release("演练结束", "tester")

            # 3) 危险探针在发出前就拒绝；检测探针本身是干净的。
            bad = ["<script>alert(1)</script>",
                   "<img src=x onerror=alert(1)>",
                   "javascript:alert(1)",
                   "<svg onload=alert(1)>",
                   "x'\" onmouseover=alert(1)",
                   "document.cookie",
                   "fetch('http://evil.example/x')",
                   "<iframe src=javascript:alert(1)>",
                   "data:text/html,<script>alert(1)</script>",
                   "eval(document.cookie)"]
            refused = True
            for payload in bad:
                try:
                    _check_probe(payload)
                    refused = False
                except WebXssError:
                    pass
            check("危险探针（script/事件/javascript:/cookie/fetch/eval）被拒",
                  refused)
            clean = True
            for value in (_new_marker("xssprobe"),
                          f"<b>{_new_marker('xssprobe')}</b>"):
                try:
                    _check_probe(value)
                except WebXssError:
                    clean = False
            check("检测探针本身不含危险关键字", clean)

            # 4) 目标格式：非 http(s)、带用户名口令、参数名不对，都拒绝。
            ws.set_session_approved("20261129-0001", "tester")
            try:
                ws.lock_target("ftp://127.0.0.1/x", "q")
                check("非 http(s) 目标锁定被拒", False)
            except WebXssError:
                check("非 http(s) 目标锁定被拒", True)
            try:
                ws.lock_target("http://user:pass@127.0.0.1/x", "q")
                check("带用户名口令的目标锁定被拒", False)
            except WebXssError:
                check("带用户名口令的目标锁定被拒", True)
            try:
                ws.lock_target(base_url, "q; DROP")
                check("参数名不对锁定被拒", False)
            except WebXssError:
                check("参数名不对锁定被拒", True)

            # 5) 反射型检测：假服务器 mode=reflect。
            server.mode = "reflect"  # type: ignore[attr-defined]
            data_refl = base / "platform-data-refl"
            ws_refl = new_scanner(data_refl)
            ws_refl.set_session_approved("20261129-0001", "tester")
            ws_refl.lock_target(base_url, "q")
            res = ws_refl.xss_scan(base_url, "q")
            check("反射型检测命中（vulnerable 且方法正确）",
                  res["vulnerable"] is True
                  and res["method"] == "manual:reflected"
                  and len(res["evidence"]) <= 120)
            check("审计日志链完整且不含响应全文标记",
                  ws_refl.verify_log() is None
                  and "FULL-BODY-MARKER-7d2e9b" not in
                  (data_refl / "web_xss_log.jsonl").read_text(
                      encoding="utf-8"))

            # 6) 干净目标：假服务器 mode=clean，不报可注入。
            server.mode = "clean"  # type: ignore[attr-defined]
            data_clean = base / "platform-data-clean"
            ws_clean = new_scanner(data_clean)
            ws_clean.set_session_approved("20261129-0001", "tester")
            ws_clean.lock_target(base_url, "q")
            res = ws_clean.xss_scan(base_url, "q")
            check("干净目标不报可注入",
                  res["vulnerable"] is False
                  and res["method"] == "manual:reflected")

            # 7) 越界：锁定 A，检测 B，拒绝。
            try:
                ws_clean.xss_scan(f"http://127.0.0.1:{port}/other", "q")
                check("锁定外目标检测被拒", False)
            except WebXssError:
                check("锁定外目标检测被拒", True)

            # 8) 考试模式重启复现（2026-12-03 #65 同款）：先在考试模式下
            # 锁定，再建一个全新对象（模拟重启，内存会话已丢），
            # 不调 set_exam_mode、也不登记序号，直接检测——旗标开着
            # 就该自动重建 exam-mode 会话、放行。
            server.mode = "reflect"  # type: ignore[attr-defined]
            data_exam = base / "platform-data-exam"
            data_exam.mkdir(parents=True, exist_ok=True)
            (data_exam / "exam_mode.json").write_text(
                json.dumps({"mode": "exam"}, ensure_ascii=False),
                encoding="utf-8")
            ws_e1 = new_scanner(data_exam)
            ws_e1.set_exam_mode("tester")
            ws_e1.lock_target(base_url, "q")
            ws_e2 = new_scanner(data_exam)
            res = ws_e2.xss_scan(base_url, "q")
            check("考试模式重启后全新对象不登记也能检测",
                  res["vulnerable"] is True
                  and ws_e2.session_status().get("serial") == "exam-mode")
            check("考试模式快照哈希 64 位且算法与核心一致",
                  len((ws_e2.snapshot() or {})["snapshot_hash"]) == 64
                  and (ws_e2.snapshot() or {})["snapshot_hash"]
                  == _snapshot_hash("exam-mode",
                                    [{"url": _normalise_url(base_url),
                                      "param": "q"}]))

            # 9) 职业模式全新对象不登记照样拒绝（失败关闭）。
            data_prof = base / "platform-data-prof"
            ws_p = new_scanner(data_prof)
            try:
                ws_p.xss_scan(base_url, "q")
                check("职业模式全新对象不登记照样拒绝", False)
            except WebXssError:
                check("职业模式全新对象不登记照样拒绝", True)

            # 10) 标记唯一：两轮检测的证据标记不同（每轮都换新标记）。
            res_a = ws_e2.xss_scan(base_url, "q")
            res_b = ws_e2.xss_scan(base_url, "q")
            check("每轮检测换新标记（证据不重复）",
                  res_a["evidence"] != res_b["evidence"])

            # 11) 职业模式 reset_snapshot 被拒（快照不可改）。
            try:
                ws_clean.reset_snapshot("换目标")
                check("职业模式清快照被拒", False)
            except WebXssError:
                check("职业模式清快照被拒", True)
    finally:
        server.shutdown()
        server.server_close()

    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过。")
    if failed:
        print("失败：", "；".join(failed))
    print("未覆盖：真实 Web 靶场（自检只用本机假 HTTP 服务器）；"
          "真实共用核心 SessionManager 的 login/消费流程；"
          "存储型 XSS（本模块不做，见 README）。")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "selftest":
        return cmd_selftest()
    print("用法：python3 web_xss.py selftest")
    print("检测走 Python API：WebXss(...).lock_target(url, param) "
          "后再调 xss_scan(url, param)。")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
