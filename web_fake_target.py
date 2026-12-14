#!/usr/bin/env python3
"""web_fake_target.py — 本地假目标 web-fake-target-v1

给职业平台 Web 安全检测（SQL 注入 / XSS / 文件上传）用的本机测试目标。
不用等约定的真实目标，先在 127.0.0.1 上把锁定和检测全程走一遍。

安全边界（刻意写死，不可改）：
- 只绑 127.0.0.1，不绑 0.0.0.0，不上外网；关掉即停（Ctrl+C）。
- 故意留的三个口子只存在于本机这个进程里：SQL 注入用真实 sqlite3
  跑拼接查询（探针会看到真正的 sqlite 报错和真假条件返回不同行）；
  XSS 原样反射 q 参数；上传只接受 .txt。
- 不要把这个文件放到任何对外服务器上；不要用它测别人的站。
- 上传的文件只落在 /tmp/web_fake_target_uploads/，不执行。

三张卡在平台里这样填（端口 18080，避开 Strata 8080 / Ollama 11434）：
- SQL 注入：目标 http://127.0.0.1:18080/item ，参数 id（默认）
- XSS：目标 http://127.0.0.1:18080/search ，参数 q（默认）
- 文件上传：目标 http://127.0.0.1:18080/upload ，参数 file（默认）

启动：cd /media/data/aitools && python3 web_fake_target.py
自测：python3 web_fake_target.py --selftest
"""

import html
import os
import re
import sqlite3
import sys
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MARKER = "web-fake-target-v1"
HOST = "127.0.0.1"
PORT = 18080
UPLOAD_DIR = "/tmp/web_fake_target_uploads"


def _init_db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.executemany(
        "INSERT INTO items VALUES (?, ?)",
        [(1, "apple"), (2, "banana"), (3, "cherry")],
    )
    conn.commit()
    return conn


DB = _init_db()


def _page(title, body):
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{title}</title></head><body><h1>{title}</h1>{body}"
        "<hr><p><a href='/'>回首页</a> | "
        "<a href='/item?id=1'>/item?id=1</a> | "
        "<a href='/search?q=test'>/search?q=test</a> | "
        "<a href='/upload'>/upload</a></p></body></html>"
    ).encode("utf-8")


def _item_page(raw_id):
    # 故意拼接：本地假目标就是要让探针看到真报错、真假条件返回不同。
    sql = "SELECT id, name FROM items WHERE id = %s" % raw_id
    try:
        rows = DB.execute(sql).fetchall()
    except sqlite3.Error as exc:
        body = "<p>数据库出错：sqlite3.%s: %s</p>" % (
            type(exc).__name__,
            html.escape(str(exc)),
        )
        return 500, _page("出错", body)
    if rows:
        items = "".join(
            "<li>%s: %s</li>" % (r[0], html.escape(str(r[1]))) for r in rows
        )
        body = "<ul>%s</ul>" % items
    else:
        body = "<p>没有找到记录。</p>"
    return 200, _page("商品", body)


def _parse_multipart(body, boundary):
    """只取第一个带 filename 的 part，返回 (文件名, 内容)。"""
    for part in body.split(b"--" + boundary):
        if b'filename="' not in part:
            continue
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        match = re.search(rb'filename="([^"]*)"', head)
        filename = (
            match.group(1).decode("utf-8", "replace") if match else "upload.bin"
        )
        return filename, content
    return None, None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # 保持终端干净，只打一行
        sys.stderr.write("%s - %s\n" % (self.address_string(), args[0] % args[1:]))

    def _send(self, code, payload, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path in ("/", "/item"):
            raw_id = query.get("id", ["1"])[0]
            code, payload = _item_page(raw_id)
            self._send(code, payload)
        elif parsed.path == "/search":
            q = query.get("q", [""])[0]
            # 故意原样反射：探针的标记会原样出现在返回里。
            body = "<p>搜索：%s</p>" % q
            body += (
                "<form action='/search' method='get'>"
                "<input name='q'><input type='submit' value='搜'></form>"
            )
            self._send(200, _page("搜索", body))
        elif parsed.path == "/upload":
            body = (
                "<form action='/upload' method='post' "
                "enctype='multipart/form-data'>"
                "<input type='file' name='file'>"
                "<input type='submit' value='上传'></form>"
                "<p>只接受 .txt 文件。</p>"
            )
            self._send(200, _page("上传", body))
        else:
            self._send(404, _page("404", "<p>没有这个页面。</p>"))

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/upload":
            self._send(404, _page("404", "<p>没有这个页面。</p>"))
            return
        ctype = self.headers.get("Content-Type", "")
        match = re.search(r"boundary=(.+)$", ctype)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if not match:
            self._send(400, _page("上传失败", "<p>需要 multipart 表单。</p>"))
            return
        filename, content = _parse_multipart(body, match.group(1).encode())
        if filename is None:
            self._send(400, _page("上传失败", "<p>没收到文件。</p>"))
            return
        safe_name = os.path.basename(filename)
        if not safe_name.lower().endswith(".txt"):
            self._send(
                400,
                _page("上传失败", "<p>只接受 .txt 文件，%s 被拒绝。</p>"
                     % html.escape(safe_name)),
            )
            return
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        with open(os.path.join(UPLOAD_DIR, safe_name), "wb") as fh:
            fh.write(content)
        self._send(
            200,
            _page("上传成功", "<p>收到文件：%s（%d 字节，已保存到本机临时目录）</p>"
                  % (html.escape(safe_name), len(content))),
        )


def _http_get(port, path):
    with urllib.request.urlopen(
        "http://127.0.0.1:%d%s" % (port, path), timeout=5
    ) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def _http_get_expect_error(port, path):
    try:
        return _http_get(port, path)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _http_post_file(port, filename, content):
    boundary = "----fake-target-boundary"
    body = (
        ("--%s\r\n" % boundary).encode()
        + ('Content-Disposition: form-data; name="file"; filename="%s"\r\n'
           % filename).encode()
        + b"Content-Type: text/plain\r\n\r\n"
        + content
        + ("\r\n--%s--\r\n" % boundary).encode()
    )
    req = urllib.request.Request(
        "http://127.0.0.1:%d/upload" % port,
        data=body,
        headers={"Content-Type": "multipart/form-data; boundary=%s" % boundary},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def selftest():
    """起一个临时端口的服务，把三条检测链路都探一遍。"""
    server = ThreadingHTTPServer((HOST, 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    checks = []
    try:
        status, body = _http_get(port, "/item?id=1")
        checks.append(("SQLi 正常 id=1 返回 apple", status == 200 and "apple" in body))
        status, body = _http_get_expect_error(port, "/item?id=1%27")
        checks.append(("SQLi 单引号看到 sqlite 报错", status == 500 and "OperationalError" in body))
        _, true_body = _http_get(port, "/item?id=1%20AND%201%3D1")
        _, false_body = _http_get(port, "/item?id=1%20AND%201%3D2")
        checks.append(("SQLi 真假条件返回不同", "apple" in true_body and "apple" not in false_body))
        marker = "XSSMARK123<script>alert(1)</script>"
        _, body = _http_get(port, "/search?q=" + urllib.parse.quote(marker))
        checks.append(("XSS 标记原样反射", marker in body))
        status, body = _http_post_file(port, "probe.txt", b"hello-fake-target")
        checks.append((".txt 上传被接受", status == 200 and "probe.txt" in body))
        status, _ = _http_post_file(port, "evil.php", b"<?php echo 1;")
        checks.append((".php 上传被拒绝", status == 400))
    finally:
        server.shutdown()
        server.server_close()
    passed = 0
    for name, ok in checks:
        print(("通过" if ok else "失败") + "：" + name)
        passed += bool(ok)
    print("自测：%d 通过 / %d 失败（共 %d 项）" % (passed, len(checks) - passed, len(checks)))
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        sys.exit(selftest())
    print("本地假目标运行中：http://%s:%d/ （只绑本机，Ctrl+C 停止）" % (HOST, PORT))
    print("SQL 注入：/item?id=1　XSS：/search?q=test　上传：/upload（只收 .txt）")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
