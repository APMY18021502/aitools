# web_sqli.py — SQL注入检测（检测专用） (web-sqli-v1)
"""SQL injection detection only.

GET-only, detection-only, no POST, no data extraction, no
destructive statements. Scope gate, Kill Switch, hash-chained
audit log and exam-mode auto-rebuild (restart lesson) are built
in. Detection order: sqlmap first when present, then manual
error-based / boolean-based probes; only not vulnerable when
both sqlmap (if present) and manual agree.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request

# web-noproxy-v1: Python urllib 不认 no_proxy 里的 CIDR（127.0.0.0/8），
# 127.0.0.1 的探针会被 http_proxy（127.0.0.1:10808）拦下；curl 认 CIDR，
# 所以探针直连，不走代理。
# web-unreachable-v1: _http_get 连不上返回 None，不再当空页面；
# sqli_scan 连不上时报“目标连不上”，不再报“未发现”。
# web-selftestfix-v1: 自检与真机环境隔离（考试模式/sqlmap 在场都不误报 FAIL）。
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _urlopen_no_proxy(req, timeout):  # web-noproxy-v1
    return _NO_PROXY_OPENER.open(req, timeout=timeout)

from datetime import datetime, timezone

__version__ = "web-sqli-v1"

_MODULE_DIR = os.path.dirname(os.path.abspath(__file__))
_AUDIT_FILE = os.path.join(_MODULE_DIR, "web_sqli_audit.log")

_PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DESTRUCTIVE = (
    "DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "TRUNCATE",
    "UNION", "SLEEP", "BENCHMARK", "OUTFILE", "XP_CMDSHELL", "--",
)
_ERROR_PHRASES = (
    "sql syntax", "mysql", "sqlite", "postgres", "ora-", "syntax error",
)


def _sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_destructive(text):
    if not text:
        return False
    upper = text.upper()
    return any(word in upper for word in _DESTRUCTIVE)


def _search_dirs(base_dir):
    # web-selftestfix-v1: 显式给了 base_dir（自检的临时目录）就只查它，
    # 不让真机 /media/data/aitools 的考试模式漏进自检；生产默认路径不变。
    if base_dir and os.path.abspath(base_dir) != os.path.abspath(_MODULE_DIR):
        return [base_dir]
    dirs = []
    for d in (base_dir, "/media/data/aitools", os.getcwd()):
        if d and d not in dirs:
            dirs.append(d)
    return dirs


class WebSqli:
    """Detection-only SQL injection scanner for one locked target."""

    def __init__(self, base_dir=None):
        self.base_dir = base_dir or _MODULE_DIR
        self._session = None
        self._snapshot = None
        self.last_reason = ""

    def _exam_mode_now(self):
        for d in _search_dirs(self.base_dir):
            path = os.path.join(d, "platform-data", "exam_mode.json")
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception:
                continue
            if isinstance(data, dict) and data.get("mode") == "exam":
                return True
            return False
        return False

    def _kill_locked(self):
        for d in _search_dirs(self.base_dir):
            for rel in ("kill_switch.json", "audit/lock.json",
                        "platform-data/kill_switch.json"):
                path = os.path.join(d, rel)
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                if data.get("locked") is True or data.get("lock") is True \
                        or data.get("state") == "locked":
                    return True
                return False
        return False

    def register_session(self, serial):
        if not serial or not isinstance(serial, str):
            return False
        self._session = {"serial": serial}
        return True

    def _require_session(self):
        if self._kill_locked():
            self.last_reason = "Kill Switch 已锁定"
            return False
        if self._exam_mode_now():
            self._session = {"serial": "exam-mode"}
            return True
        if self._session:
            return True
        self.last_reason = "本次会话没有登记"
        return False

    def _audit(self, action, url, param, outcome):
        prev = "0" * 64
        try:
            if os.path.exists(_AUDIT_FILE):
                with open(_AUDIT_FILE, "r", encoding="utf-8") as f:
                    lines = [ln for ln in f if ln.strip()]
                if lines:
                    prev = json.loads(lines[-1]).get("hash", prev)
        except Exception:
            prev = "0" * 64
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "url": url,
            "param": param,
            "outcome": outcome,
            "prev_hash": prev,
        }
        payload = json.dumps(record, sort_keys=True, ensure_ascii=False)
        record["hash"] = _sha256(prev + payload)
        try:
            with open(_AUDIT_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def lock_target(self, url, param):
        """Lock one target. Returns (True, reason) or (False, reason)."""
        if self._kill_locked():
            self.last_reason = "Kill Switch 已锁定"
            self._audit("lock", url or "", param or "", "refused:kill")
            return False, self.last_reason
        if not self._require_session():
            self._audit("lock", url or "", param or "", "refused:session")
            return False, self.last_reason
        if not url or not isinstance(url, str):
            return False, "目标 URL 为空"
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False, "目标不是 http(s)"
        if "@" in parsed.netloc:
            return False, "目标 URL 带用户名口令"
        if _is_destructive(url):
            return False, "目标含破坏性关键字"
        if not param or not _PARAM_RE.match(param):
            return False, "参数名不合规"
        if _is_destructive(param):
            return False, "参数含破坏性关键字"
        snapshot = _sha256(url + "|" + param)
        self._snapshot = {"url": url, "param": param, "hash": snapshot}
        self.last_reason = "已锁定"
        self._audit("lock", url, param, "locked")
        return True, "已锁定"

    def reset_snapshot(self):
        if self._exam_mode_now():
            self._snapshot = None
            return True
        return False

    def _http_get(self, url, timeout=10):
        # web-unreachable-v1: 连不上返回 None（不是空页面），调用方据此区分
        # “目标没响应”和“目标返回了空页面”。
        try:
            req = urllib.request.Request(url, method="GET",
                                         headers={"User-Agent": "web-sqli-probe"})
            with _urlopen_no_proxy(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", "ignore")
        except Exception:
            return None

    def _url_with(self, url, param, value):
        parsed = urllib.parse.urlparse(url)
        query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        query = [(k, v) for k, v in query if k != param]
        query.append((param, value))
        new_query = urllib.parse.urlencode(query)
        return urllib.parse.urlunparse(parsed._replace(query=new_query))

    def _sqlmap_probe(self, url, param):
        path = shutil.which("sqlmap")
        if not path:
            return None
        target = self._url_with(url, param, "1")
        try:
            proc = subprocess.run(
                [path, "-u", target, "--batch", "--level", "1",
                 "--risk", "1", "--technique", "BE", "--timeout", "30"],
                capture_output=True, text=True, timeout=45)
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        except Exception as exc:
            return {"vulnerable": False, "error": str(exc)[:80]}
        low = out.lower()
        if "is vulnerable" in low or "injectable" in low:
            snippet = "sqlmap: parameter appears injectable"
            return {"vulnerable": True, "evidence": snippet}
        return {"vulnerable": False, "error": "sqlmap 未检测出可注入"}

    def _manual_probe(self, url, param):
        baseline = self._http_get(self._url_with(url, param, "1"))
        if baseline is None:
            return {"vulnerable": False, "method": "unreachable",
                    "evidence": "", "error": "目标连不上"}
        err_body = self._http_get(self._url_with(url, param, "1'"))
        if err_body is None:
            return {"vulnerable": False, "method": "unreachable",
                    "evidence": "", "error": "目标连不上"}
        low = err_body.lower()
        for phrase in _ERROR_PHRASES:
            if phrase in low:
                return {"vulnerable": True, "method": "manual:error",
                        "evidence": "error phrase '%s' in response" % phrase}
        true_body = self._http_get(self._url_with(url, param, "1 AND 1=1"))
        false_body = self._http_get(self._url_with(url, param, "1 AND 1=2"))
        if true_body is None or false_body is None:
            return {"vulnerable": False, "method": "unreachable",
                    "evidence": "", "error": "目标连不上"}
        if baseline and true_body == baseline and false_body != baseline \
                and true_body != false_body:
            return {"vulnerable": True, "method": "manual:boolean",
                    "evidence": "boolean true matches baseline, false differs"}
        return {"vulnerable": False, "method": "manual",
                "evidence": "manual error/boolean probes found nothing"}

    def sqli_scan(self, url, param):
        def refused(reason):
            self.last_reason = reason
            self._audit("scan", url or "", param or "", "refused:" + reason)
            return {"vulnerable": False, "evidence": "", "method": "refused",
                    "reason": reason}

        if self._kill_locked():
            return refused("Kill Switch 已锁定")
        if not self._require_session():
            return refused("本次会话没有登记")
        if not self._snapshot:
            return refused("未锁定目标")
        if self._snapshot.get("url") != url or self._snapshot.get("param") != param:
            return refused("目标不在锁定快照内")
        if not url or urllib.parse.urlparse(url).scheme not in ("http", "https"):
            return refused("目标不是 http(s)")
        if "@" in urllib.parse.urlparse(url).netloc:
            return refused("目标 URL 带用户名口令")
        if not param or not _PARAM_RE.match(param):
            return refused("参数名不合规")
        if _is_destructive(url) or _is_destructive(param):
            return refused("含破坏性关键字")

        # web-unreachable-v1: 先验连通性，连不上直接报，不跑 sqlmap
        #（sqlmap 连不上也只记“未检出”，会把“没响应”误写成“没漏洞”）。
        if self._http_get(self._url_with(url, param, "1")) is None:
            self._audit("scan", url, param, "unreachable")
            return {"vulnerable": False, "evidence": "",
                    "method": "unreachable",
                    "reason": "目标连不上：请先确认目标在运行，再重新锁定检测"}

        tried = []
        sqlmap_result = self._sqlmap_probe(url, param)
        if sqlmap_result is not None:
            tried.append("sqlmap")
            if sqlmap_result.get("vulnerable"):
                evidence = sqlmap_result.get("evidence", "")[:120]
                self._audit("scan", url, param, "vulnerable:sqlmap")
                return {"vulnerable": True, "evidence": evidence,
                        "method": "sqlmap", "reason": "sqlmap 检测出可注入"}
        manual = self._manual_probe(url, param)
        tried.append("manual")
        if manual.get("method") == "unreachable":
            self._audit("scan", url, param, "unreachable")
            return {"vulnerable": False, "evidence": "",
                    "method": "unreachable",
                    "reason": "目标连不上：请先确认目标在运行，再重新锁定检测"}
        if manual.get("vulnerable"):
            evidence = manual.get("evidence", "")[:120]
            self._audit("scan", url, param, "vulnerable:" + manual["method"])
            return {"vulnerable": True, "evidence": evidence,
                    "method": manual["method"],
                    "reason": "手动探针检测出可注入"}
        if sqlmap_result is not None:
            reason = "sqlmap 未检测出可注入；手动报错/布尔探针均未命中"
        else:
            reason = "未找到 sqlmap，走手动探针；手动报错/布尔探针均未命中"
        self._audit("scan", url, param, "not-vulnerable:" + "+".join(tried))
        return {"vulnerable": False, "evidence": "",
                "method": "sqlmap+manual" if sqlmap_result is not None else "manual",
                "reason": reason}


def _make_fake_server(kind):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            value = qs.get("id", [""])[0]
            if kind == "clean":
                body = "item 1 details"
            elif kind == "boolonly":
                if "1=2" in value:
                    body = "no item found"
                else:
                    body = "item 1 details"
            else:
                if "'" in value:
                    body = "You have an error in your SQL syntax near '1''"
                elif "1=2" in value:
                    body = "no item found"
                else:
                    body = "item 1 details"
            data = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    import threading
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _make_fake_sqlmap(directory, mode):
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "sqlmap")
    if mode == "vuln":
        text = "#!/bin/sh\necho \"parameter 'id' is vulnerable to SQL injection\"\n"
    else:
        text = "#!/bin/sh\necho \"no injection found\"\n"
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o755)
    return path


def cmd_selftest():
    import tempfile

    checks = []

    def check(name, ok):
        checks.append((name, bool(ok)))
        print(("  PASS  " if ok else "  FAIL  ") + name)

    _iso = tempfile.TemporaryDirectory()  # web-selftestfix-v1
    def fresh(tmp=None):
        return WebSqli(base_dir=tmp or _iso.name)

    vuln_srv = _make_fake_server("vuln")
    bool_srv = _make_fake_server("boolonly")
    clean_srv = _make_fake_server("clean")
    vuln_url = "http://127.0.0.1:%d/item" % vuln_srv.server_address[1]
    bool_url = "http://127.0.0.1:%d/item" % bool_srv.server_address[1]
    clean_url = "http://127.0.0.1:%d/item" % clean_srv.server_address[1]

    old_path = os.environ.get("PATH", "")
    # web-selftestfix-v1: 自检默认藏起真机 sqlmap，手动探针那几项才测得准；
    # 假 sqlmap 那两项自己把临时目录加回 PATH。
    os.environ["PATH"] = _iso.name

    try:
        w = fresh()
        ok, _ = w.lock_target(vuln_url, "id")
        check("未登记会话锁定被拒", not ok)
        r = w.sqli_scan(vuln_url, "id")
        check("未登记会话检测被拒",
              not r["vulnerable"] and r["method"] == "refused")

        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "kill_switch.json"), "w") as f:
                json.dump({"locked": True}, f)
            w = fresh(tmp)
            w.register_session("TEST-1")
            ok, _ = w.lock_target(vuln_url, "id")
            check("急停锁定时锁定被拒", not ok)
            r = w.sqli_scan(vuln_url, "id")
            check("急停锁定时检测被拒",
                  not r["vulnerable"] and r["method"] == "refused")

        w = fresh()
        w.register_session("TEST-1")
        ok, _ = w.lock_target(vuln_url + "?x=DROP", "id")
        check("破坏性探针（DROP）被拒", not ok)

        w = fresh()
        w.register_session("TEST-1")
        ok, _ = w.lock_target("ftp://127.0.0.1/item", "id")
        check("非 http(s) 目标锁定被拒", not ok)
        ok, _ = w.lock_target("http://user:pass@127.0.0.1/item", "id")
        check("带用户名口令的目标锁定被拒", not ok)
        ok, _ = w.lock_target(vuln_url, "1bad")
        check("参数名不对锁定被拒", not ok)

        check("自检环境已隔离真机 sqlmap", shutil.which("sqlmap") is None)  # web-selftestfix-v1
        w = fresh()
        w.register_session("TEST-1")
        ok, _ = w.lock_target(vuln_url, "id")
        r = w.sqli_scan(vuln_url, "id")
        check("报错型检测命中（vulnerable 且方法正确）",
              ok and r["vulnerable"] and r["method"].startswith("manual"))
        w = fresh()
        w.register_session("TEST-1")
        ok, _ = w.lock_target(bool_url, "id")
        r = w.sqli_scan(bool_url, "id")
        check("布尔型检测命中（vulnerable 且方法正确）",
              ok and r["vulnerable"] and r["method"] == "manual:boolean")

        w = fresh()
        w.register_session("TEST-1")
        ok, _ = w.lock_target(clean_url, "id")
        r = w.sqli_scan(clean_url, "id")
        check("干净目标不报可注入", ok and not r["vulnerable"])

        # web-unreachable-v1: 取一个肯定没监听的本地端口当死目标。
        import socket
        _s = socket.socket()
        _s.bind(("127.0.0.1", 0))
        _dead_port = _s.getsockname()[1]
        _s.close()
        _dead_url = "http://127.0.0.1:%d/item" % _dead_port
        w = fresh()
        w.register_session("TEST-1")
        ok, _ = w.lock_target(_dead_url, "id")
        check("_http_get 连不上返回 None",
              ok and w._http_get(_dead_url) is None)
        r = w.sqli_scan(_dead_url, "id")
        check("连不上目标报目标连不上而不是未发现",
              ok and not r["vulnerable"] and r["method"] == "unreachable"
              and "目标连不上" in r.get("reason", ""))

        w = fresh()
        w.register_session("TEST-1")
        w.lock_target(vuln_url, "id")
        r = w.sqli_scan(clean_url, "id")
        check("锁定外目标检测被拒",
              not r["vulnerable"] and r["method"] == "refused")

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "platform-data"), exist_ok=True)
            with open(os.path.join(tmp, "platform-data", "exam_mode.json"), "w") as f:
                json.dump({"mode": "exam"}, f)
            w = fresh(tmp)
            ok, _ = w.lock_target(vuln_url, "id")
            r = w.sqli_scan(vuln_url, "id")
            check("考试模式重启后全新对象不登记也能检测",
                  ok and r["vulnerable"])

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "platform-data"), exist_ok=True)
            with open(os.path.join(tmp, "platform-data", "exam_mode.json"), "w") as f:
                f.write("{not json")
            w = fresh(tmp)
            ok, _ = w.lock_target(vuln_url, "id")
            check("职业模式全新对象不登记照样拒绝", not ok)

        with tempfile.TemporaryDirectory() as tmp:
            _make_fake_sqlmap(tmp, "vuln")
            os.environ["PATH"] = tmp + os.pathsep + _iso.name  # web-selftestfix-v1
            try:
                w = fresh()
                w.register_session("TEST-1")
                ok, _ = w.lock_target(clean_url, "id")
                r = w.sqli_scan(clean_url, "id")
                check("假 sqlmap 在场时检出可注入（方法 sqlmap）",
                      ok and r["vulnerable"] and r["method"] == "sqlmap")
            finally:
                os.environ["PATH"] = _iso.name  # web-selftestfix-v1

        w = fresh()
        w.register_session("TEST-1")
        w.lock_target(vuln_url, "id")
        r = w.sqli_scan(vuln_url, "id")
        check("sqlmap 不在场时走手动探针",
              r["vulnerable"] and r["method"].startswith("manual"))

        with tempfile.TemporaryDirectory() as tmp:
            _make_fake_sqlmap(tmp, "clean")
            os.environ["PATH"] = tmp + os.pathsep + _iso.name  # web-selftestfix-v1
            try:
                w = fresh()
                w.register_session("TEST-1")
                ok, _ = w.lock_target(vuln_url, "id")
                r = w.sqli_scan(vuln_url, "id")
                check("假 sqlmap 报未发现时手动兜底仍报可注入",
                      ok and r["vulnerable"] and r["method"].startswith("manual"))
            finally:
                os.environ["PATH"] = _iso.name  # web-selftestfix-v1

        w = fresh()
        w.register_session("TEST-1")
        w.lock_target(vuln_url, "id")
        check("职业模式清快照被拒", w.reset_snapshot() is False)

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "platform-data"), exist_ok=True)
            with open(os.path.join(tmp, "platform-data", "exam_mode.json"), "w") as f:
                json.dump({"mode": "exam"}, f)
            w = fresh(tmp)
            w.lock_target(vuln_url, "id")
            check("考试模式清快照放行", w.reset_snapshot() is True)

        try:
            with open(_AUDIT_FILE, "r", encoding="utf-8") as f:
                lines = [json.loads(ln) for ln in f if ln.strip()]
            ok_chain = len(lines) > 0
            prev = lines[0].get("prev_hash", "") if lines else ""
            for rec in lines:
                if rec.get("prev_hash") != prev:
                    ok_chain = False
                    break
                prev = rec.get("hash", "")
            check("审计日志链完整", ok_chain)
        except Exception:
            check("审计日志链完整", False)

        w = fresh()
        w.register_session("TEST-1")
        w.lock_target(vuln_url, "id")
        r = w.sqli_scan(vuln_url, "id")
        check("证据不超过 120 字", len(r.get("evidence", "")) <= 120)

        w = fresh()
        w.register_session("TEST-1")
        w.lock_target(vuln_url, "id")
        h = w._snapshot.get("hash", "") if w._snapshot else ""
        check("快照哈希 64 位十六进制",
              len(h) == 64 and all(c in "0123456789abcdef" for c in h))
    finally:
        os.environ["PATH"] = old_path
        for srv in (vuln_srv, bool_srv, clean_srv):
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass

    passed = sum(1 for _, ok in checks if ok)
    total = len(checks)
    print("自检：%d/%d 通过。" % (passed, total))
    print("未覆盖：真实 Kali 上 sqlmap 实装时的检测（本机 VM 没有 sqlmap）；"
          "真实 Web 靶场（自检只用本机假 HTTP 服务器）；"
          "真实共用核心 SessionManager 的 login/消费流程。")
    return passed, total


def main(argv):
    if len(argv) >= 2 and argv[1] == "selftest":
        passed, total = cmd_selftest()
        return 0 if passed == total else 1
    print("用法：python3 web_sqli.py selftest")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
