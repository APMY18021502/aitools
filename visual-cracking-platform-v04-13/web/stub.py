"""Reserved Web slot — interface only, NO implementation (v0.3).

The Web function is reserved for later addition (user, 2026-11-20
19:17): SQL注入 / XSS / 文件上传 stay as named reserved slots.
The UI Web tab and these names exist so filling Web in later does
not require changing the WiFi structure. Calling anything here
raises NotImplementedError. Same scope-gate rule will apply when
filled (agreed targets only).
Reserved tool names (unwired): web_scan, web_test, sqli_scan,
xss_scan, file_upload_scan.
"""
from __future__ import annotations

# Reserved Web items shown in the GUI Web tab (name + tool name).
WEB_RESERVED_ITEMS = [
    {"name": "SQL注入", "tool": "sqli_scan"},
    {"name": "XSS", "tool": "xss_scan"},
    {"name": "文件上传", "tool": "file_upload_scan"},
]


class WebModule:
    """Stub for the future Web function. Do not implement in v0.3."""

    def web_scan(self, *args, **kwargs):
        raise NotImplementedError("Web 功能预留，未实现（web_scan）")

    def web_test(self, *args, **kwargs):
        raise NotImplementedError("Web 功能预留，未实现（web_test）")

    def sqli_scan(self, *args, **kwargs):
        raise NotImplementedError("Web 功能预留，未实现（SQL注入 sqli_scan）")

    def xss_scan(self, *args, **kwargs):
        raise NotImplementedError("Web 功能预留，未实现（XSS xss_scan）")

    def file_upload_scan(self, *args, **kwargs):
        raise NotImplementedError("Web 功能预留，未实现（文件上传 file_upload_scan）")
