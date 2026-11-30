"""v0.3 tests — counselor theme, column widths, Web reserved slots.
Hardware-free (stdlib unittest only).
"""
import unittest

from vizcrack import ai_bridge, gui
from vizcrack.gui import DEVICE_WIDTHS
from web.stub import WEB_RESERVED_ITEMS, WebModule


class TestTheme(unittest.TestCase):
    def test_dark_navy_theme(self):
        self.assertEqual(gui.BG, "#0f172a")
        self.assertEqual(gui.CARD, "#1e293b")
        self.assertEqual(gui.BORDER, "#334155")
        self.assertEqual(gui.FG, "#e2e8f0")
        self.assertEqual(gui.MUTED, "#94a3b8")
        self.assertEqual(gui.BLUE, "#0ea5e9")

    def test_green_is_soft_not_neon(self):
        # Soft green #4ade80; pure #00ff00 over large areas is too neon.
        self.assertEqual(gui.GREEN, "#4ade80")
        self.assertNotEqual(gui.GREEN, "#00ff00")

    def test_no_8min_in_theme(self):
        # v0.3 keeps the correction: no deadline / countdown anywhere.
        self.assertNotIn("deadline", gui.__doc__.lower())
        self.assertIn("No 8-minute rule", gui.__doc__)


class TestDeviceColumns(unittest.TestCase):
    def test_mac_and_dates_not_truncated(self):
        # A full MAC (17 chars) and a full datetime (19 chars) must fit
        # at 1280 px: MAC = 150, dates = 170 (monospace ~8 px/char).
        self.assertGreaterEqual(DEVICE_WIDTHS["MAC"], 150)
        self.assertGreaterEqual(DEVICE_WIDTHS["首次发现"], 170)
        self.assertGreaterEqual(DEVICE_WIDTHS["最后出现"], 170)

    def test_columns_fit_1280px_with_ap_list(self):
        # Total column width must fit beside the (34-char) AP list in a
        # 1280 px window, otherwise the last date column is cut off.
        self.assertLessEqual(sum(DEVICE_WIDTHS.values()), 1000)


class TestWebReserved(unittest.TestCase):
    def test_reserved_items_listed(self):
        names = [i["name"] for i in WEB_RESERVED_ITEMS]
        self.assertEqual(names, ["SQL注入", "XSS", "文件上传"])
        tools = [i["tool"] for i in WEB_RESERVED_ITEMS]
        self.assertEqual(tools, ["sqli_scan", "xss_scan", "file_upload_scan"])

    def test_stubs_raise_not_implemented(self):
        web = WebModule()
        for method in ("web_scan", "web_test", "sqli_scan", "xss_scan",
                       "file_upload_scan"):
            with self.assertRaises(NotImplementedError, msg=method):
                getattr(web, method)()

    def test_ai_refuses_web_tools(self):
        from vizcrack import Scope
        scope = Scope()
        for tool in ("web_scan", "web_test", "sqli_scan", "xss_scan",
                     "file_upload_scan"):
            ok, reason = ai_bridge.validate_tool_call(tool, {}, scope)
            self.assertFalse(ok, tool)
            self.assertIn("未接线", reason)


if __name__ == "__main__":
    unittest.main()
