#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Web 文件上传检测（web_upload.py）—— web-upload-v1

Web 部分第三项，顺序 SQL 注入 / XSS / 文件上传。本模块只做文件上传，
前两项不在本模块。

定位：职业平台的 Web 检测薄模块，只做一件事——对已锁定的上传接口，
用一个无害的 .txt 文件试一次，看服务器接不接受。接不接受只做检测
结论，不取数据、不执行、不留后门。

只做检测，不做破坏：
  * 只 POST 一个文件，内容固定为 "web-upload-probe-<随机 hex>"，
    文件名 probe-<hex>.txt，MIME 固定 text/plain；
  * 不传任何可执行/脚本扩展名（.php .jsp .asp .aspx .sh .exe .py
    .js .html .htm .phtml .cgi .war 等），不传任何含脚本/命令
    标记的内容，不用别的 MIME；
  * 绝不取回上传后的文件来执行：服务器回的地址只记一个截断后的
    位置字符串，不 GET、不打开、不下载；
  * 不覆盖、不删除服务器上任何文件，不测存储型利用。

校验顺序（任一不过即拒绝，不执行、不降级、不重试）：
    Kill Switch 锁定 -> 会话已登记/已批准 -> 快照已锁定
    -> 目标 URL+参数在快照内 -> 上传候选安全检查。
  优先级与 WiFi 接入层一致：Kill Switch 最高，其次是硬性禁止
  与范围，整场批准最低，低的不能推翻高的。

两种会话模式（与 wifi_integration.py 同一套规则）：
  (a) 职业模式：操作者显式登记注册码序号（set_session_approved），
      只活在本进程内存里，重启就失效；
  (b) 考试模式：旗标 platform-data/exam_mode.json 开着即视为已批准，
      每次校验现读旗标，重启后全新对象自动重建 exam-mode 会话
      （不记日志、不编真序号）——2026-12-03 #65 的教训。

存放：脚本同目录 platform-data/web_upload_state.json（锁定快照）
      platform-data/web_upload_log.jsonl（全部决定，哈希链）

依赖：Python 3 标准库；同目录的 p0_kill_switch.py（在场时调用，
      缺失时按失败关闭处理：拒绝执行）。

注意：本模块从已有模式现场重写，没有读入、复制或执行其他 Web
模块文件；快照哈希、审计链、考试模式自动重建的算法与共用核心
及 wifi_integration.py 完全相同。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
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
MARKER = "web-upload-v1"

SERIAL_RE = re.compile(r"^\d{8}-\d{4}$")
PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]{0,63}$")

# 绝不上传的扩展名：可执行、脚本、服务端模板、打包格式。
BLOCKED_EXTENSIONS = frozenset({
    "php", "php3", "php4", "php5", "phtml", "jsp", "jspx", "asp", "aspx",
    "ashx", "asmx", "cfm", "cgi", "pl", "py", "pyc", "rb", "sh", "bash",
    "bat", "cmd", "exe", "dll", "so", "com", "scr", "msi", "jar", "war",
    "js", "mjs", "html", "htm", "xhtml", "shtml", "xml", "swf", "htaccess",
})

# 绝不出现在上传内容里的标记：脚本、命令执行、webshell 特征。
BLOCKED_CONTENT_MARKERS = (
    "<script", "<?php", "<%", "eval(", "exec(", "system(", "shell_exec",
    "passthru", "popen(", "proc_open", "document.cookie", "os.system",
    "subprocess", "cmd.exe", "/bin/sh", "/bin/bash", "base64_decode",
    "webshell", "onerror", "onload=", "javascript:",
)

ALLOWED_MIME = "text/plain"
MAX_EVIDENCE = 120
MAX_BODY_READ = 8192
REQUEST_TIMEOUT = 15


class WebUploadError(Exception):
    """文件上传检测拒绝操作。message 可直接显示给操作者。"""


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
    return [json.loads(line) for line in path.read_text(
        encoding="utf-8").splitlines() if line.strip()]


def _snapshot_hash(serial: str, targets: list[dict]) -> str:
    """与共用核心 SessionManager 完全相同的快照哈希算法：
    SHA-256( canonical JSON {serial, targets} )。"""
    canonical = json.dumps(
        {"serial": serial, "targets": targets},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _load_module(name: str, filename: str,
                 extra_dirs: tuple[Path, ...] = ()):
    """按顺序找模块文件：本文件同目录 -> 传入的目录 -> 工作区同名子目录。"""
    candidates = [HERE / filename, *extra_dirs]
    candidates += [HERE.parent / "p0-kill-switch" / filename]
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


def _url_host(url: str) -> str:
    """日志用：只留协议+主机+路径，不记查询串（查询串可能含敏感值）。"""
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path}"


def check_upload_candidate(filename: str, content: bytes,
                           mime: str) -> None:
    """上传前的安全检查：文件名、内容、MIME 任一不过即拒绝。
    本模块内部的探针也要先过这一关；调用方也可以直接调它验候选。"""
    name = (filename or "").strip()
    if not name or "/" in name or "\\" in name or ".." in name:
        raise WebUploadError(f"文件名不对：{name!r}，只允许单个纯文件名。")
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if not ext:
        raise WebUploadError(f"文件没有扩展名：{name!r}，只允许 .txt 探针。")
    if ext in BLOCKED_EXTENSIONS:
        raise WebUploadError(
            f"扩展名 .{ext} 被禁：可执行/脚本类文件一律不上传。")
    if ext != "txt":
        raise WebUploadError(
            f"只允许 .txt 探针，.{ext} 不上传。")
    if mime != ALLOWED_MIME:
        raise WebUploadError(
            f"MIME 只允许 {ALLOWED_MIME}，{mime!r} 不上传。")
    text = content.decode("utf-8", errors="ignore").lower()
    for marker in BLOCKED_CONTENT_MARKERS:
        if marker in text:
            raise WebUploadError(
                f"上传内容含禁止标记 {marker!r}，不上传。")
    if len(content) > 4096:
        raise WebUploadError("探针内容超过 4KB，不上传。")


def _validate_target(url: str, param: str) -> tuple[str, str]:
    """锁定/检测前的目标合法性检查：协议、口令、参数名。"""
    raw_url = (url or "").strip()
    raw_param = (param or "").strip()
    if not raw_url:
        raise WebUploadError("目标 URL 为空。")
    parts = urllib.parse.urlsplit(raw_url)
    if parts.scheme not in ("http", "https"):
        raise WebUploadError(
            f"只允许 http/https 目标，{parts.scheme!r} 不做。")
    if not parts.netloc or not parts.hostname:
        raise WebUploadError(f"目标 URL 没有主机：{raw_url!r}。")
    if parts.username or parts.password:
        raise WebUploadError("目标 URL 里不允许带用户名口令。")
    if not PARAM_RE.match(raw_param):
        raise WebUploadError(
            f"参数名不对：{raw_param!r}，应为字母/下划线开头，"
            "只含字母、数字、下划线、连字符。")
    return raw_url, raw_param


class WebUpload:
    """文件上传检测：锁定一个上传接口 -> 用无害 .txt 试一次 -> 给结论。"""

    def __init__(self, data_dir: Path | None = None, *,
                 module_dirs: tuple[Path, ...] = ()) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.state_path = self.dir / "web_upload_state.json"
        self.log_path = self.dir / "web_upload_log.jsonl"
        self._module_dirs = module_dirs
        self._kill_switch_mod = None
        self.state: dict = self._load_state()
        # 会话登记只活在本进程内存里（与共用核心、WiFi 接入层一致）。
        self._session: dict | None = None

    # -- 模块加载 -------------------------------------------------------------
    def _kill_switch(self):
        if self._kill_switch_mod is None:
            self._kill_switch_mod = _load_module(
                "p0_kill_switch", "p0_kill_switch.py", self._module_dirs)
        return self._kill_switch_mod

    # -- 状态读写 ---------------------------------------------------------------
    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return {"targets": [], "snapshot_hash": "", "serial": ""}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            return {"targets": [], "snapshot_hash": "", "serial": ""}
        return data if isinstance(data, dict) else {
            "targets": [], "snapshot_hash": "", "serial": ""}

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
            import os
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
        只活在本进程内存里，关掉就失效。"""
        serial = (serial or "").strip()
        if not SERIAL_RE.match(serial):
            raise WebUploadError(
                f"注册码序号格式不对：{serial!r}，应如 20261129-0001。"
                "Web 检测前必须先登记已批准的会话。")
        self._session = {"serial": serial, "actor": actor or "operator",
                         "approved_at": now_iso()}
        self._append_log("session_approved", serial=serial,
                         actor=self._session["actor"])
        return self._session

    def set_exam_mode(self, actor: str = "") -> dict:
        """考试模式会话：没有注册码序号，审计里 serial 如实写
        "exam-mode"，绝不编一个真序号冒充。"""
        self._session = {"serial": "exam-mode",
                         "actor": actor or "operator",
                         "approved_at": now_iso(), "mode": "exam"}
        self._append_log("session_approved", serial="exam-mode",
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
        # 2026-12-03 #65 的教训：考试会话只活在内存里，重启平台
        # 就没了，磁盘上的锁定快照还在；校验层每次现读旗标，考试
        # 模式自动重建 exam-mode 会话（不记日志、不编真序号），
        # 职业模式原规则不动。
        if self._exam_mode_now():
            if not self._session or self._session.get("serial") != "exam-mode":
                self._session = {"serial": "exam-mode",
                                 "actor": "operator",
                                 "approved_at": now_iso(), "mode": "exam"}
            return
        if not self._session:
            raise WebUploadError(
                "本次会话没有登记已批准：Web 检测前，先登记注册码序号"
                "（共用核心的整场批准只活在审检界面那个进程的内存里，"
                "这里读不到，须由操作者显式登记）。")

    def _require_not_locked(self) -> None:
        mod = self._kill_switch()
        if mod is None:
            raise WebUploadError(
                "同目录没有 p0_kill_switch.py，急停状态查不到，"
                "按失败关闭处理：拒绝执行。")
        try:
            mod.KillSwitch(self.dir).require_not_locked()
        except Exception as exc:
            raise WebUploadError(str(exc)) from exc

    # -- 目标锁定 ---------------------------------------------------------------
    def lock_target(self, url: str, param: str) -> dict:
        """锁定一个上传接口（URL + 参数名），生成不可变快照。
        快照已存在时拒绝再锁——要改目标，结束会话、用新码重开一场
        （考试模式走 reset_snapshot 换轮）。"""
        self._require_not_locked()
        self._require_session()
        if self.state.get("snapshot_hash"):
            raise WebUploadError(
                "目标已锁定，本场快照不可改。结束会话、用新码重开一场再改。")
        clean_url, clean_param = _validate_target(url, param)
        target = {"url": clean_url, "param": clean_param}
        serial = self._session["serial"]
        self.state["targets"] = [target]
        self.state["snapshot_hash"] = _snapshot_hash(serial, [target])
        self.state["serial"] = serial
        self._save_state()
        self._append_log("lock", serial=serial,
                         snapshot_hash=self.state["snapshot_hash"],
                         url_host=_url_host(clean_url), param=clean_param)
        return self.snapshot()

    def reset_snapshot(self, reason: str = "") -> dict:
        """考试模式换轮：清掉旧快照，好锁新目标。职业模式拒绝——
        一码一场，快照不可改，原规则不变。"""
        if not self._exam_mode_now():
            raise WebUploadError(
                "职业模式快照不可改：要改目标，结束会话、用新码重开一场。")
        old = self.snapshot()
        self.state["targets"] = []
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
                "targets": list(self.state.get("targets", [])),
                "snapshot_hash": self.state["snapshot_hash"]}

    # -- 检测 -------------------------------------------------------------------
    def _build_probe(self) -> tuple[str, bytes, str]:
        """唯一的上传探针：无害 .txt。文件名、内容、MIME 固定，
        每次只换随机标记。"""
        token = secrets.token_hex(6)
        filename = f"probe-{token}.txt"
        content = f"web-upload-probe-{token}\n".encode("utf-8")
        return filename, content, ALLOWED_MIME

    def file_upload_scan(self, url: str, param: str) -> dict:
        """对已锁定的上传接口做一次检测：POST 一个无害 .txt，看
        服务器接不接受。返回 {vulnerable, evidence, method, reason}，
        evidence 最多 120 字，绝不含响应全文。"""
        clean_url, clean_param = _validate_target(url, param)
        self._require_not_locked()
        self._require_session()
        snap = self.snapshot()
        if snap is None:
            raise WebUploadError("还没锁定目标：先 lock_target 再检测。")
        if snap["targets"] != [{"url": clean_url, "param": clean_param}]:
            raise WebUploadError(
                "目标不在锁定快照内：只打已锁定的目标，别的目标不做。")
        filename, content, mime = self._build_probe()
        # 探针本身也要过安全检查（可执行扩展名、脚本标记一律拦下）。
        check_upload_candidate(filename, content, mime)
        token = content.decode("utf-8").strip().split("-", 2)[-1]
        boundary = "----webuploadprobe" + secrets.token_hex(8)
        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{clean_param}"; '
            f'filename="{filename}"\r\n'
            f"Content-Type: {mime}\r\n\r\n"
        ).encode("utf-8") + content + f"\r\n--{boundary}--\r\n".encode("utf-8")
        request = urllib.request.Request(
            clean_url, data=body, method="POST",
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                     "User-Agent": "career-platform-web-upload-probe"})
        try:
            with _urlopen_no_proxy(request,
                                        timeout=REQUEST_TIMEOUT) as resp:
                status = resp.status
                raw = resp.read(MAX_BODY_READ)
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                raw = exc.read(MAX_BODY_READ)
            except Exception:
                raw = b""
        except Exception as exc:
            raise WebUploadError(f"上传请求发不出去：{exc}") from exc
        text = raw.decode("utf-8", errors="ignore")
        # 证据只取截断后的片段，标记用占位符代替，不记响应全文。
        accepted = status in (200, 201, 202) and (
            token in text or filename in text
            or "uploaded" in text.lower() or "success" in text.lower())
        if accepted:
            evidence = text.replace(token, "[标记]").replace(
                filename, "[文件]").strip()[:MAX_EVIDENCE]
            result = {"vulnerable": True, "evidence": evidence or
                      f"HTTP {status}，服务器接受了 .txt 上传",
                      "method": "file_upload",
                      "reason": f"HTTP {status}，服务器接受了无害 .txt "
                                "探针并回显了文件名/标记。"}
        else:
            if status in (200, 201, 202):
                reason = (f"HTTP {status}，但未回显文件名/标记，"
                          "未确认可上传。")
            else:
                reason = f"服务器拒绝上传（HTTP {status}）。"
            result = {"vulnerable": False, "evidence": "",
                      "method": "file_upload", "reason": reason}
        self._append_log("file_upload_scan",
                         url_host=_url_host(clean_url), param=clean_param,
                         vulnerable=result["vulnerable"],
                         http_status=status)
        return result


def cmd_selftest() -> int:
    """自检：只用本机假 HTTP 服务器，不上网。返回失败数。"""
    import shutil
    import tempfile
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    passed = 0
    failed = 0

    def check(name: str, cond: bool) -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  PASS  {name}")
        else:
            failed += 1
            print(f"  FAIL  {name}")

    def expect_refuse(name: str, fn) -> None:
        try:
            fn()
        except WebUploadError:
            check(name, True)
        except Exception:
            check(name, False)
        else:
            check(name, False)

    base = Path(tempfile.mkdtemp(prefix="web_upload_selftest_"))
    try:
        # 急停模块：先找真的 p0_kill_switch.py，找不到再写一个同接口的假模块。
        ks_src = None
        for cand in (HERE / "p0_kill_switch.py",
                     HERE.parent / "p0-kill-switch" / "p0_kill_switch.py",
                     Path("/media/data/aitools/p0_kill_switch.py"),
                     Path.home() / "workspace" / "goals"
                     / "local-ai-red-blue-exam-preparation" / "files"
                     / "p0-kill-switch" / "p0_kill_switch.py"):
            if cand.exists():
                ks_src = cand
                break
        if ks_src is not None:
            shutil.copy(ks_src, base / "p0_kill_switch.py")
            real_ks = True
        else:
            (base / "p0_kill_switch.py").write_text(
                "import json\nfrom pathlib import Path\n\n"
                "class KillSwitchError(Exception):\n    pass\n\n"
                "class KillSwitch:\n"
                "    def __init__(self, data_dir=None):\n"
                "        self.dir = Path(data_dir)\n"
                "        self.state_path = self.dir / 'kill_switch.json'\n"
                "    def is_locked(self):\n"
                "        try:\n"
                "            return bool(json.loads(self.state_path.read_text())"
                ".get('locked'))\n"
                "        except Exception:\n"
                "            return False\n"
                "    def require_not_locked(self):\n"
                "        if self.is_locked():\n"
                "            raise KillSwitchError('Kill Switch 已锁定')\n"
                "    def trigger(self, reason, actor=''):\n"
                "        self.dir.mkdir(parents=True, exist_ok=True)\n"
                "        self.state_path.write_text(json.dumps("
                "{'locked': True, 'reason': reason}))\n"
                "    def release(self, reason, actor=''):\n"
                "        self.state_path.write_text(json.dumps("
                "{'locked': False, 'reason': ''}))\n",
                encoding="utf-8")
            real_ks = False

        def fresh(data_name: str = "platform-data") -> WebUpload:
            return WebUpload(base / data_name, module_dirs=(base,))

        def ks(data: Path):
            mod = _load_module("p0_kill_switch_test", "p0_kill_switch.py",
                               (base,))
            return mod.KillSwitch(data)

        # 假上传服务器：/upload 接受带探针标记的 multipart，200 回显文件名；
        # /reject 一律 403。
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                if self.path == "/upload":
                    if b"web-upload-probe-" in body and b'filename="probe-' in body:
                        import re as _re
                        m = _re.search(rb'filename="([^"]+)"', body)
                        fname = m.group(1).decode() if m else "probe.txt"
                        payload = json.dumps(
                            {"status": "ok", "file": fname}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        return
                    self.send_response(400)
                    self.end_headers()
                    return
                self.send_response(403)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        up_url = f"http://127.0.0.1:{port}/upload"
        rej_url = f"http://127.0.0.1:{port}/reject"

        # 1) 未登记会话锁定被拒
        w = fresh()
        expect_refuse("未登记会话锁定被拒",
                      lambda: w.lock_target(up_url, "file"))
        # 2) 未登记会话检测被拒
        expect_refuse("未登记会话检测被拒",
                      lambda: w.file_upload_scan(up_url, "file"))
        # 3) 急停锁定时锁定被拒
        w2 = fresh("platform-data-ks")
        w2.set_session_approved("20261129-0001")
        ks(base / "platform-data-ks").trigger("演练急停", "tester")
        expect_refuse("急停锁定时锁定被拒",
                      lambda: w2.lock_target(up_url, "file"))
        # 4) 急停锁定时检测被拒
        expect_refuse("急停锁定时检测被拒",
                      lambda: w2.file_upload_scan(up_url, "file"))
        ks(base / "platform-data-ks").release("演练结束", "tester")
        # 5) 可执行扩展名被拒
        expect_refuse("可执行扩展名被拒",
                      lambda: check_upload_candidate(
                          "shell.php", b"hello", "text/plain"))
        expect_refuse("脚本扩展名 .jsp 被拒",
                      lambda: check_upload_candidate(
                          "a.jsp", b"hello", "text/plain"))
        # 6) 脚本内容被拒
        expect_refuse("脚本内容被拒",
                      lambda: check_upload_candidate(
                          "probe.txt", b"<script>alert(1)</script>",
                          "text/plain"))
        expect_refuse("命令执行标记内容被拒",
                      lambda: check_upload_candidate(
                          "probe.txt", b"system('id')", "text/plain"))
        # 7) 非 http(s) 目标锁定被拒
        w3 = fresh("platform-data-3")
        w3.set_session_approved("20261129-0001")
        expect_refuse("非 http(s) 目标锁定被拒",
                      lambda: w3.lock_target("ftp://127.0.0.1/x", "file"))
        # 8) 带用户名口令的目标锁定被拒
        expect_refuse("带用户名口令的目标锁定被拒",
                      lambda: w3.lock_target(
                          "http://user:pass@127.0.0.1/x", "file"))
        # 9) 参数名不对锁定被拒
        expect_refuse("参数名不对锁定被拒",
                      lambda: w3.lock_target(up_url, "bad param!"))
        # 10) 无害 .txt 被接受，报可上传
        w3.lock_target(up_url, "file")
        res = w3.file_upload_scan(up_url, "file")
        check("无害 .txt 被接受且报可上传",
              res["vulnerable"] is True
              and res["method"] == "file_upload"
              and len(res["evidence"]) <= MAX_EVIDENCE)
        # 11) 审计日志链完整且不含响应全文
        check("审计日志链完整",
              w3.verify_log() is None and len(w3.log_records()) >= 2)
        # 12) 拒绝上传的目标不报可上传
        w4 = fresh("platform-data-4")
        w4.set_session_approved("20261129-0001")
        w4.lock_target(rej_url, "file")
        res4 = w4.file_upload_scan(rej_url, "file")
        check("拒绝上传的目标不报可上传",
              res4["vulnerable"] is False and "403" in res4["reason"])
        # 13) 锁定外目标检测被拒
        expect_refuse("锁定外目标检测被拒",
                      lambda: w3.file_upload_scan(rej_url, "file"))
        # 14) 考试模式重启后全新对象不登记也能检测（#65 复现）
        exam_dir = base / "platform-data-exam"
        (exam_dir).mkdir(parents=True, exist_ok=True)
        (exam_dir / "exam_mode.json").write_text(
            json.dumps({"mode": "exam"}), encoding="utf-8")
        we = WebUpload(exam_dir, module_dirs=(base,))
        we.lock_target(up_url, "file")
        we2 = WebUpload(exam_dir, module_dirs=(base,))  # 全新对象，内存会话已丢
        res_e = we2.file_upload_scan(up_url, "file")
        check("考试模式重启后全新对象不登记也能检测",
              res_e["vulnerable"] is True)
        # 15) 考试模式快照哈希 64 位
        snap = we2.snapshot()
        check("考试模式快照哈希 64 位且 serial 为 exam-mode",
              snap is not None and len(snap["snapshot_hash"]) == 64
              and snap["serial"] == "exam-mode")
        # 16) 职业模式全新对象不登记照样拒绝
        w5 = fresh("platform-data-5")
        w5.set_session_approved("20261129-0001")
        w5.lock_target(up_url, "file")
        w5b = fresh("platform-data-5")
        expect_refuse("职业模式全新对象不登记照样拒绝",
                      lambda: w5b.file_upload_scan(up_url, "file"))
        # 17) 职业模式清快照被拒
        expect_refuse("职业模式清快照被拒",
                      lambda: w5.reset_snapshot("换目标"))
        # 18) 考试模式清快照放行
        check("考试模式清快照放行",
              we2.reset_snapshot("换轮")["reset"] is True
              and we2.snapshot() is None)
        server.shutdown()
        print(f"自检：{passed}/{passed + failed} 通过"
              f"（急停模块：{'真实' if real_ks else '假模块'}）。")
        print("未覆盖：真实 Web 靶场（自检只用本机假 HTTP 服务器）；"
              "真实共用核心 SessionManager 的 login/消费流程。")
        return failed
    finally:
        shutil.rmtree(base, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "selftest":
        return 1 if cmd_selftest() else 0
    print("用法：python3 web_upload.py selftest")
    print("  检测：WebUpload(data_dir).lock_target(url, param) 后"
          " file_upload_scan(url, param)")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
