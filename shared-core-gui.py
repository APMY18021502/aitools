#!/usr/bin/env python3
# Agent 版: 在原 strata_gui_ctk.py (Qwen3.8 / Strata 桌面端) 基础上加了通用本地助手工具.
# 模型不变: Qwen3.8-flash-next-iq3_s, Strata http://127.0.0.1:8080/v1, 桥 11436.
# 新增工具 (一次全给模型): read_file / list_dir / run_command / check_updates,
# 原有 web_search / weather 保留. 人一句话定任务, 模型执行完汇报.
# 轻安全 (本地模型, Kali 只是工具, 重要东西在 Ubuntu 和 git 里):
#  - 人定做什么, 模型不自己开工; 危险命令 (rm / apt 升级安装卸载 / 重启等)
#    第一次先拒绝并请人在聊天里明确确认, 人说 "确认/更新/执行" 或直接下令
#    (如 "更新") 后才跑; 更新前建议先做 Timeshift 快照.
#  - 密钥不读: 拒绝读 ~/.ssh、/media/data/aitools/admin-data,
#    以及文件名含 key/secret、.pem、id_ 开头的文件.
#  - 只读工具不改不删; 读文件最多 8000 字, 列目录最多 100 条, 命令 60 秒超时.
# 用法同原版: python3 strata_gui_ctk_agent.py
#   直连: python3 strata_gui_ctk_agent.py --base-url http://127.0.0.1:8080/v1
#   自检 (不用模型、不联网、不升级): python3 strata_gui_ctk_agent.py --selftest
"""Qwen3.8 桌面聊天前端 (CustomTkinter, 不用浏览器)
终端风 (黑底绿字, 等宽字体, 行距加大): 左侧栏 (新建会话 + 历史) + 气泡对话 + 代码块 + 底部输入.
一个小窗口, 直接接桥 (11436) 或直连 Strata (8080) 对话.
功能: 对话 + 联网搜索 (DuckDuckGo) + 查天气 (Open-Meteo) + 传图 (视觉已开)
  + 本地助手: 读文件 / 列目录 / 跑命令 / 查系统更新 (apt 可升级 + hold 包, 给本机建议).
执行器逻辑和 strata_search_chat.py 同一套; 界面用 customtkinter.
用法:
  0) 先装库: pip install customtkinter --break-system-packages
  1) 模型和桥要在跑: bash ~/start-qwen38.sh (第 5 步起的前台桥, 11436)
  2) 跑本程序 (任意终端): python3 strata_gui_ctk.py
     直连 Strata 不走桥: python3 strata_gui_ctk.py --base-url http://127.0.0.1:8080/v1
  3) 窗口里打字, 回车发送 (Shift+回车换行); 传图 选图片一起发;
     新建会话 开始新对话 (旧会话有内容时, 先总结一段摘要带进新会话);
     历史自动保存在 strata_gui_sessions/ 里
     (图片只存占位, 不存 base64, 文件不会变大).
     左侧栏: 设置 (温度/最大 token/Top-p/字体大小/系统提示词/联网开关, 存在
     strata_gui_settings.json), 导出 (当前会话存 .md), 清空历史.
     对话中: 思考过程可折叠展开, 代码块可一键复制, 回答下面有
     复制/重新生成, 发送时可点停止, 答完状态栏显示 token 数和速度.
     顶上 🌐 徽标点一下就能开关联网搜索 (考试/学校用时关掉).
注意: 联网搜索和天气走本机网络, 会读 http_proxy/https_proxy 环境变量
(socks 的 ALL_PROXY 会被忽略, 标准库不支持 socks).
"""
import argparse
import base64
import fnmatch
import html as htmlmod
import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
from tkinter import filedialog, scrolledtext, ttk
import urllib.request
import urllib.error
import urllib.parse

SYSTEM = ("你是用户的本地助手，能帮用户解决电脑上的问题。"
 "搜索结果里已经有答案就直接回答，不要为了同一个问题反复换词重搜。"
 "你也是这台电脑的通用本地助手：你有读文件、列目录、跑命令、查系统更新这套工具，"
 "一次全给你，任务由人一句话定，你执行完汇报结果。危险操作（删文件、装/升/卸软件、"
 "重启等）先在回答里把要跑的命令写清楚，等人明确说确认/更新/执行再动手，不要悄悄跑。"
 "系统更新先看可升级列表和被 hold 住的包，hold 住的包（比如 cuda-toolkit）不要动，"
 "也不要建议动，升级前建议先做 Timeshift 快照。密钥文件不要读也不要念出来。")
WEB_SEARCH = {"type": "function", "function": {
    "name": "web_search",
    "description": "联网搜索最新资料，查训练数据里没有的实时信息",
    "parameters": {"type": "object",
                   "properties": {"query": {"type": "string"}},
                   "required": ["query"]}}}
WEATHER = {"type": "function", "function": {
    "name": "weather",
    "description": "查指定城市的实时天气（气温、体感、湿度、降水、风力）和未来3天预报。问天气时优先用这个，不要用 web_search",
    "parameters": {"type": "object",
                   "properties": {"city": {"type": "string"}},
                   "required": ["city"]}}}
READ_FILE = {"type": "function", "function": {
    "name": "read_file",
    "description": "读一个本地文本文件的内容（最多约8000字）。只读，不改不删。密钥文件会被拒绝。",
    "parameters": {"type": "object",
                   "properties": {"path": {"type": "string", "description": "文件路径，可用 ~，如 ~/a.txt 或 /home/apny/b.py"}},
                   "required": ["path"]}}}
LIST_DIR = {"type": "function", "function": {
    "name": "list_dir",
    "description": "列出一个文件夹里的文件和子目录（最多100条），含类型和大小。",
    "parameters": {"type": "object",
                   "properties": {"path": {"type": "string", "description": "文件夹路径，缺省为当前目录"}},
                   "required": []}}}
RUN_COMMAND = {"type": "function", "function": {
    "name": "run_command",
    "description": "在本机跑一条 shell 命令，60秒超时，返回输出。只读命令直接跑；删文件、装/升/卸软件、重启等危险命令第一次会被拒绝，请人确认后再跑。",
    "parameters": {"type": "object",
                   "properties": {"command": {"type": "string", "description": "要跑的命令，如 apt list --upgradable 或 ls -la"}},
                   "required": ["command"]}}}
CHECK_UPDATES = {"type": "function", "function": {
    "name": "check_updates",
    "description": "查系统更新：跑 apt list --upgradable 看可升级的包，再跑 apt-mark showhold 看被 hold 住的包。返回列表后，结合本机情况给建议：hold 住的包不要动。只查不升。",
    "parameters": {"type": "object", "properties": {}, "required": []}}}
TOOLS = [WEB_SEARCH, WEATHER, READ_FILE, LIST_DIR, RUN_COMMAND, CHECK_UPDATES]
WEATHER_CODE = {0: "晴", 1: "大部晴", 2: "多云", 3: "阴", 45: "雾", 48: "雾凇",
                51: "小毛毛雨", 53: "毛毛雨", 55: "大毛毛雨", 56: "冻毛毛雨", 57: "冻毛毛雨",
                61: "小雨", 63: "中雨", 65: "大雨", 66: "冻雨", 67: "冻雨",
                71: "小雪", 73: "中雪", 75: "大雪", 77: "雪粒",
                80: "小阵雨", 81: "中阵雨", 82: "大阵雨", 85: "小阵雪", 86: "大阵雪",
                95: "雷阵雨", 96: "雷阵雨伴冰雹", 99: "雷阵雨伴冰雹"}
MAX_ROUNDS = 5  # 本地助手工具循环最多 5 轮；满轮后强制无工具整理最终答案
FINALIZE_AFTER_TOOLS_PROMPT = (
    "工具轮数已用完。不要再调用任何工具，也不要说还要继续搜索。"
    "直接根据上面已经拿到的工具结果回答用户最初的问题；"
    "如果信息不足，就明确说还缺什么、已确认什么，不要编造。")
MAX_TOKENS = 4096
CHAT_LINE_SPACING = 10  # 聊天正文行距 (像素)
TEMPERATURE = 0.2
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

# 本地调用 (127.0.0.1) 不走代理, 否则代理环境变量可能把本地请求也拐走.
LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def build_search_opener():
    proxies = {}
    for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        val = os.environ.get(key) or ""
        if val.split("://")[0].lower() in ("http", "https"):
            proxies[key.split("_")[0].lower()] = val
    return urllib.request.build_opener(urllib.request.ProxyHandler(proxies))


def _clean(text):
    text = re.sub(r"<[^>]+>", "", text or "")
    text = htmlmod.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def _real_url(href):
    href = (href or "").strip()
    if not href:
        return ""
    m = re.search(r"[?&]uddg=([^&]+)", href)
    if m:
        return urllib.parse.unquote(m.group(1))
    if href.startswith("//"):
        href = "https:" + href
    return href


def parse_ddg(page):
    """同时认 lite (result-link / result-snippet) 和 html 端
    (result__a / result__snippet) 两种写法, 按顺序配对."""
    links = []
    for m in re.finditer(r"<a([^>]*)>(.*?)</a>", page, re.S):
        attrs, inner = m.group(1), m.group(2)
        if "result-link" in attrs or "result__a" in attrs:
            href = re.search(r'href="([^"]+)"', attrs)
            title = _clean(inner)
            if href and title:
                links.append((_real_url(href.group(1)), title))
    snippets = []
    for m in re.finditer(r'<td[^>]*class="result-snippet"[^>]*>(.*?)</td>', page, re.S):
        snippets.append(_clean(m.group(1)))
    for m in re.finditer(r'<a[^>]*class="result__snippet"[^>]*>(.*?)</a>', page, re.S):
        snippets.append(_clean(m.group(1)))
    out = []
    for i, (url, title) in enumerate(links):
        snip = snippets[i] if i < len(snippets) else ""
        out.append((title, url, snip))
    return out


def fetch_page_text(url, limit=1200):
    """抓正文: 搜回来的光是链接标题, 模型没数据可答, 才一直重搜.
    把头两条结果的正文摘一段回来, 模型就有东西可答了."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with build_search_opener().open(req, timeout=20) as r:
            raw = r.read().decode("utf-8", "ignore")
        raw = re.sub(r"<(script|style|noscript)[^>]*>.*?</\1>", " ", raw, flags=re.S | re.I)
        text = _clean(raw)
        return text[:limit]
    except Exception:
        return ""


def ddg_search(query, count=5):
    q = urllib.parse.quote_plus(query)
    attempts = [
        ("lite", "https://lite.duckduckgo.com/lite/?q=" + q),
        ("html", "https://html.duckduckgo.com/html/?q=" + q),
    ]
    opener = build_search_opener()
    last_err = ""
    for name, url in attempts:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with opener.open(req, timeout=25) as r:
                page = r.read().decode("utf-8", "ignore")
            results = parse_ddg(page)
            if results:
                lines = []
                for j, (title, link, snip) in enumerate(results[:count]):
                    item = "- %s\n  %s" % (title, link)
                    if snip:
                        item += "\n  " + snip[:300]
                    if j < 2:
                        body = fetch_page_text(link)
                        if body:
                            item += "\n  正文摘录: " + body
                    lines.append(item)
                return "\n".join(lines)
            last_err = "%s: 返回 0 条结果" % name
        except Exception as e:
            last_err = "%s: %s: %s" % (name, type(e).__name__, str(e)[:200])
    return "联网搜索失败 (%s)。请如实告诉用户这次没搜到, 不要编造结果。" % last_err


def get_weather(city):
    """天气走结构化接口 (Open-Meteo, 免费免 key): 先地理解析城市拿经纬度,
    再拿实时 + 未来 3 天预报. 天气页多是 JS 渲染, 抓正文拿不到数字,
    所以天气问题不走 web_search, 走这个."""
    try:
        opener = build_search_opener()
        gurl = ("https://geocoding-api.open-meteo.com/v1/search?name=" +
                urllib.parse.quote_plus(city) + "&count=1&language=zh&format=json")
        with opener.open(urllib.request.Request(gurl, headers={"User-Agent": UA}), timeout=20) as r:
            geo = json.loads(r.read().decode("utf-8"))
        res = geo.get("results") or []
        if not res:
            return "查不到城市“%s”的位置, 换个城市名再试。" % city
        place = res[0]
        lat, lon = place["latitude"], place["longitude"]
        name = place.get("name", city)
        furl = ("https://api.open-meteo.com/v1/forecast?latitude=%s&longitude=%s"
                "&current=temperature_2m,relative_humidity_2m,apparent_temperature,"
                "precipitation,weather_code,wind_speed_10m,wind_direction_10m"
                "&daily=weather_code,temperature_2m_max,temperature_2m_min,"
                "precipitation_probability_max&timezone=auto&forecast_days=3" % (lat, lon))
        with opener.open(urllib.request.Request(furl, headers={"User-Agent": UA}), timeout=20) as r:
            w = json.loads(r.read().decode("utf-8"))
        cur = w.get("current") or {}
        daily = w.get("daily") or {}

        def _at(lst, i):
            return (lst or [None])[i] if isinstance(lst, list) and i < len(lst) else None

        code = cur.get("weather_code")
        lines = ["%s 实时天气 (%s): %s, 气温 %s°C (体感 %s°C), 湿度 %s%%, 降水 %s mm, 风速 %s km/h, 风向 %s°" % (
            name, cur.get("time", ""), WEATHER_CODE.get(code, "天气代码 %s" % code),
            cur.get("temperature_2m"), cur.get("apparent_temperature"),
            cur.get("relative_humidity_2m"), cur.get("precipitation"),
            cur.get("wind_speed_10m"), cur.get("wind_direction_10m"))]
        for i, d in enumerate(daily.get("time") or []):
            dc = _at(daily.get("weather_code"), i)
            lines.append("%s: %s, 最高 %s°C / 最低 %s°C, 降水概率最高 %s%%" % (
                d, WEATHER_CODE.get(dc, "天气代码 %s" % dc),
                _at(daily.get("temperature_2m_max"), i),
                _at(daily.get("temperature_2m_min"), i),
                _at(daily.get("precipitation_probability_max"), i)))
        return "\n".join(lines)
    except Exception as e:
        return "天气查询失败 (%s: %s)。请如实告诉用户这次没查到, 不要编造数字。" % (
            type(e).__name__, str(e)[:200])


# ---------------- 本地助手工具 (Agent, 轻安全) ----------------
READ_MAX_CHARS = 8000
LIST_MAX_ENTRIES = 100
CMD_TIMEOUT = 60
CMD_MAX_CHARS = 8000
FORBIDDEN_DIRS = (os.path.expanduser("~/.ssh"),
                  "/media/data/aitools/admin-data")
FORBIDDEN_NAME_PATTERNS = ("*key*", "*secret*", "*.pem", "id_*")
CONFIRM_WORDS = ("确认", "确认执行", "确认更新", "执行吧", "同意执行", "可以执行",
                 "继续执行", "就这样执行", "批准", "更新吧", "升级吧")


def _is_forbidden_path(path_str):
    """密钥不读: ~/.ssh、admin-data、文件名含 key/secret、.pem、id_ 开头。"""
    p = os.path.expanduser(str(path_str or ""))
    ap = os.path.abspath(p)
    for d in FORBIDDEN_DIRS:
        if ap == d or ap.startswith(d.rstrip("/") + "/"):
            return True
    name = os.path.basename(ap).lower()
    for pat in FORBIDDEN_NAME_PATTERNS:
        if fnmatch.fnmatch(name, pat):
            return True
    return False


def read_file(path, max_chars=READ_MAX_CHARS):
    if not path:
        return "read_file 缺少 path 参数，未执行。"
    if _is_forbidden_path(path):
        return "拒绝读取 %s：这是密钥/敏感位置，本地助手不读密钥文件。" % path
    p = os.path.expanduser(str(path))
    if not os.path.exists(p):
        return "文件不存在：%s" % p
    if os.path.isdir(p):
        return "%s 是文件夹不是文件，用 list_dir 看它。" % p
    try:
        size = os.path.getsize(p)
        if size > 512 * 1024:
            return "文件太大不读（%.1f MB，上限 512KB）：%s" % (size / 1048576, p)
        with open(p, "rb") as f:
            raw = f.read()
        if b"\x00" in raw[:8192]:
            return "这是二进制文件，不读：%s" % p
        text_out = raw.decode("utf-8", "ignore")
    except Exception as e:
        return "读文件失败：%s: %s" % (p, e)
    if len(text_out) > max_chars:
        return text_out[:max_chars] + "\n……（已截断，只显示前 %d 字）" % max_chars
    return text_out or "（文件是空的）"


def list_dir(path=".", max_entries=LIST_MAX_ENTRIES):
    p = os.path.expanduser(str(path or "."))
    if _is_forbidden_path(p):
        return "拒绝列出 %s：这是密钥/敏感位置。" % p
    if not os.path.exists(p):
        return "文件夹不存在：%s" % p
    if not os.path.isdir(p):
        return "%s 不是文件夹。" % p
    try:
        names = sorted(os.listdir(p))
    except Exception as e:
        return "列目录失败：%s: %s" % (p, e)
    lines = ["%s（共 %d 项）：" % (p, len(names))]
    for name in names[:max_entries]:
        fp = os.path.join(p, name)
        try:
            if os.path.isdir(fp):
                lines.append("[目录] %s/" % name)
            else:
                lines.append("[文件] %s (%d 字节)" % (name, os.path.getsize(fp)))
        except Exception:
            lines.append("[?] %s" % name)
    if len(names) > max_entries:
        lines.append("……（已截断，只显示前 %d 条）" % max_entries)
    return "\n".join(lines)


def parse_apt_upgradable(text):
    """纯解析 (给自检用): apt list --upgradable 的行 -> [(包名, 旧版, 新版)]。"""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("Listing") or "/" not in line:
            continue
        m = re.match(r"^(\S+)/\S+\s+\S+\s+\S+\s+\[upgradable from:\s*([^\]]+)\]", line)
        if m:
            out.append((m.group(1), m.group(2).strip(), line.split()[1]))
    return out


def parse_held(text):
    """纯解析 (给自检用): apt-mark showhold 的输出 -> [包名]。"""
    return [l.strip() for l in (text or "").splitlines() if l.strip()]


def _run_capture(argv, timeout=CMD_TIMEOUT):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")
    except Exception as e:
        return "命令失败：%s: %s" % (argv, e)


def check_updates():
    """真查系统更新：apt list --upgradable + apt-mark showhold，返回给模型做建议。"""
    raw = _run_capture(["apt", "list", "--upgradable"], timeout=CMD_TIMEOUT)
    ups = parse_apt_upgradable(raw)
    held_raw = _run_capture(["apt-mark", "showhold"], timeout=30)
    held = parse_held(held_raw)
    lines = ["系统更新检查（只查不升）："]
    if not ups:
        lines.append("没有可升级的包。")
    else:
        lines.append("可升级 %d 个包：" % len(ups))
        for name, old, new in ups[:50]:
            flag = " [被 hold 住，千万别动]" if name in held else ""
            lines.append("- %s：%s -> %s%s" % (name, old, new, flag))
        if len(ups) > 50:
            lines.append("……（还有 %d 个，未全列）" % (len(ups) - 50))
    if held:
        lines.append("被 hold 住的包（不要动，也不要建议动）：" + "、".join(held))
    else:
        lines.append("没有被 hold 住的包。")
    lines.append("建议：先确认上面列表里没有 hold 包，再决定升不升；升级前先做 Timeshift 快照，升级要人明确说“更新”才动手。")
    return "\n".join(lines)


_DESTRUCTIVE_RE = re.compile(
    r"(^|\s|;|&&|\|)(rm\s|rm\s+-[rf]+|sudo\s+rm\s|"
    r"apt(-get)?\s+(upgrade|dist-upgrade|full-upgrade|install|remove|purge|autoremove)|"
    r"sudo\s+apt(-get)?\s+(upgrade|dist-upgrade|full-upgrade|install|remove|purge|autoremove)|"
    r"reboot|shutdown|poweroff|halt|mkfs|dd\s+|shred\s|"
    r"mv\s+\S+\s+/dev/null|chmod\s+777|chown\s+-R\s+\S+\s+/)",
    re.I)


def _is_destructive_command(cmd):
    return bool(_DESTRUCTIVE_RE.search(str(cmd or "")))


def _last_user_text(history):
    for m in reversed(history or []):
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, list):
                c = " ".join(p.get("text", "") for p in c if p.get("type") == "text")
            return str(c or "")
    return ""


def _user_authorised_destructive(history, cmd):
    """轻确认：人这句话本身就是确认/下令，才放行。
    例：人说“更新” -> apt upgrade 放行；人说“确认执行” -> 放行。
    模型自己想删/想升，人没说过 -> 不放行。"""
    last = _last_user_text(history)
    if not last:
        return False
    if any(w in last for w in CONFIRM_WORDS):
        return True
    c = str(cmd or "").lower()
    if "更新" in last or "升级" in last:
        if "apt" in c and ("upgrade" in c or "full-upgrade" in c or "dist-upgrade" in c):
            return True
    if "安装" in last and "apt" in c and "install" in c:
        return True
    if ("删除" in last or "删掉" in last) and c.strip().startswith(("rm", "sudo rm")):
        return True
    if "重启" in last and "reboot" in c:
        return True
    return False


def run_command(command, history=None):
    if not (command or "").strip():
        return "run_command 缺少 command 参数，未执行。"
    cmd = str(command).strip()
    if _is_destructive_command(cmd) and not _user_authorised_destructive(history, cmd):
        return ("【需确认，未执行】这条是破坏性/系统改动命令：%s\n"
                "请先在回答里把这条命令和影响写清楚，等人在聊天里明确说“确认执行”"
                "（系统更新就说“更新”）后再让我跑。更新前建议先做 Timeshift 快照。" % cmd)
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           timeout=CMD_TIMEOUT)
        out = (r.stdout or "") + (("\n[stderr]\n" + r.stderr) if r.stderr else "")
        out = out.strip()
        if not out:
            out = "（命令跑完了，没有输出，退出码 %d）" % r.returncode
        if r.returncode != 0:
            out = "退出码 %d：\n%s" % (r.returncode, out)
        if len(out) > CMD_MAX_CHARS:
            out = out[:CMD_MAX_CHARS] + "\n……（输出太长，已截断前 %d 字）" % CMD_MAX_CHARS
        return out
    except subprocess.TimeoutExpired:
        return "命令超时（超过 %d 秒），已停止：%s" % (CMD_TIMEOUT, cmd)
    except Exception as e:
        return "跑命令失败：%s: %s" % (cmd, e)


def execute_tool(name, args, history=None, web_enabled=True, agent_enabled=True):
    """工具总入口：6 个工具一次全给模型，执行完把结果还给模型。
    本地助手关了，读文件/列目录/跑命令/查更新这 4 个一律拒绝，不执行。"""
    args = args if isinstance(args, dict) else {}
    if name == "web_search":
        if not web_enabled:
            return "联网已关，web_search 未执行。"
        query = (args.get("query") or "").strip()
        return "web_search 缺少 query 参数，未执行。" if not query else ddg_search(query)
    if name == "weather":
        if not web_enabled:
            return "联网已关，weather 未执行。"
        city = (args.get("city") or "").strip()
        return "weather 缺少 city 参数，未执行。" if not city else get_weather(city)
    if name in ("read_file", "list_dir", "run_command", "check_updates"):
        if not agent_enabled:
            return "本地助手已关，%s 未执行。点顶上 🤖 本地助手开关打开后才能用。" % name
    if name == "read_file":
        return read_file(args.get("path") or "")
    if name == "list_dir":
        return list_dir(args.get("path") or ".")
    if name == "run_command":
        return run_command(args.get("command") or "", history=history)
    if name == "check_updates":
        return check_updates()
    return "未知工具 %s，未执行。" % name


def post_chat(base_url, model, messages, tools=None, timeout=300,
              temperature=None, max_tokens=None, top_p=None):
    body = {"model": model, "messages": messages,
            "temperature": TEMPERATURE if temperature is None else temperature,
            "max_tokens": MAX_TOKENS if max_tokens is None else max_tokens}
    if top_p is not None:
        body["top_p"] = top_p
    if tools:
        body["tools"] = tools
    req = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with LOCAL_OPENER.open(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def discover_model(base_url):
    try:
        with LOCAL_OPENER.open(base_url.rstrip("/") + "/models", timeout=15) as r:
            data = json.loads(r.read().decode("utf-8"))
            ids = [m["id"] for m in data.get("data", []) if m.get("id")]
            return ids[0] if ids else None
    except Exception:
        return None


def convert_tool_to_user(messages):
    """工具消息改普通用户消息的兜底: 某端点不接受 tool 角色时用."""
    out, pending = [], []
    for m in messages:
        if m.get("role") == "tool":
            pending.append(m.get("content") or "")
        elif m.get("role") == "assistant" and m.get("tool_calls"):
            out.append({"role": "assistant", "content": "我调用了联网搜索工具去查资料。"})
        else:
            if pending:
                out.append({"role": "user", "content":
                            "（联网搜索结果如下, 请根据结果回答, 不要编造:\n" +
                            "\n---\n".join(pending) + "）"})
                pending = []
            out.append(m)
    if pending:
        out.append({"role": "user", "content":
                    "（联网搜索结果如下, 请根据结果回答, 不要编造:\n" +
                    "\n---\n".join(pending) + "）"})
    return out


def _tool_call_signature(name, args):
    """同一轮对话里识别完全重复的工具调用，避免模型反复搜同一句话耗光轮数。"""
    try:
        payload = json.dumps(args or {}, sort_keys=True, ensure_ascii=False,
                             default=str)
    except Exception:
        payload = str(args)
    return "%s:%s" % (name or "", payload)


def _fallback_answer_from_tool_results(messages):
    """满轮后模型仍不给正文时，把已拿到的工具结果交回用户，不再只报占位句。"""
    results = []
    for m in messages:
        content = (m.get("content") or "").strip() if isinstance(m.get("content"), str) else ""
        if not content:
            continue
        if m.get("role") == "tool":
            results.append(content)
        elif "联网搜索结果如下" in content:
            results.append(content)
    if not results:
        return "工具轮数已用完，但没有拿到可整理的工具结果。请换个更具体的问法再试。"
    picked = results[-5:]
    lines = ["工具轮数已用完，模型没有整理出最终答案。下面是已经拿到的工具结果要点："]
    for i, text in enumerate(picked, 1):
        text = text.strip()
        if len(text) > 1200:
            text = text[:1200] + "\n……（已截断）"
        lines.append("\n【结果 %d】\n%s" % (i, text))
    return "\n".join(lines)


def run_turn(base_url, model, history, on_status=None, enable_tools=True,
             temperature=None, max_tokens=None, top_p=None, agent_enabled=True):
    """一轮对话: 可能调用工具 0-5 轮 (搜索/天气/读文件/跑命令/查更新).
    联网开关只关 web_search/weather; 本地助手开关关了，读文件/列目录/跑命令/
    查更新这 4 个工具就不给模型，模型只能聊天 + 联网搜索/天气。
    返回 (最终答案, 错误信息, 速度信息).
    速度信息: {"tokens": 生成 token 数, "seconds": 用时秒, "tok_s": 每秒 token}
    (上游没给 usage 时为 None). on_status: 状态回调 (界面显示用)."""
    tools_offered = TOOLS if agent_enabled else [WEB_SEARCH, WEATHER]
    def _status(s):
        if on_status:
            on_status(s)
        else:
            print(s, flush=True)

    messages = list(history)
    fallback_done = False
    finalize = False
    seen_tool_calls = set()
    tool_rounds = 0
    t0 = time.time()

    def _info(data):
        u = data.get("usage") or {}
        ct = u.get("completion_tokens")
        if not ct:
            return None
        el = max(time.time() - t0, 0.1)
        return {"tokens": ct, "seconds": el, "tok_s": ct / el}

    while True:
        try:
            data = post_chat(base_url, model, messages,
                             tools=None if finalize else tools_offered,
                             temperature=temperature, max_tokens=max_tokens,
                             top_p=top_p)
        except Exception as e:
            if not fallback_done and any(m.get("role") == "tool" for m in messages):
                messages = convert_tool_to_user(messages)
                fallback_done = True
                continue
            return None, "调用模型失败: %s" % e, None
        msg = (data.get("choices") or [{}])[0].get("message") or {}
        calls = msg.get("tool_calls") or []
        if not calls:
            thinking = msg.get("reasoning_content") or ""
            if thinking:
                _status("[思考] " + thinking)
            content = msg.get("content") or ""
            if finalize and not content.strip():
                content = _fallback_answer_from_tool_results(messages)
            return content, None, _info(data)
        if finalize:
            # 已经不给工具了，模型还硬要调用工具时，不再执行，直接交回已有结果。
            content = (msg.get("content") or "").strip()
            return (content or _fallback_answer_from_tool_results(messages),
                    None, _info(data))
        messages.append({"role": "assistant",
                         "content": msg.get("content"),
                         "tool_calls": calls})
        for i, c in enumerate(calls):
            fn = c.get("function") or {}
            name = fn.get("name")
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except Exception:
                args = {}
            if not isinstance(args, dict):
                args = {}
            label = str(args.get("query") or args.get("city") or
                        args.get("path") or args.get("command") or "").strip()[:80]
            signature = _tool_call_signature(name, args)
            if signature in seen_tool_calls:
                _status("[重复工具调用，已跳过: %s %s]" % (name, label))
                result = ("重复工具调用，未重复执行：%s %s。"
                          "请直接使用上面的已有结果；如果还不够，换一个不同的"
                          "查询/路径/命令，或直接回答用户。" % (name, label))
            else:
                seen_tool_calls.add(signature)
                _status("[正在调用工具: %s %s]" % (name, label))
                result = execute_tool(name, args, history=messages,
                                      web_enabled=enable_tools,
                                      agent_enabled=agent_enabled)
            messages.append({"role": "tool",
                             "tool_call_id": c.get("id") or ("call_%d" % i),
                             "content": result})
        tool_rounds += 1
        if tool_rounds >= MAX_ROUNDS:
            finalize = True
            _status("[工具轮数已满，正在整理最终答案]")
            messages.append({"role": "user",
                             "content": FINALIZE_AFTER_TOOLS_PROMPT})


SUMMARY_SYSTEM = ("你是会话摘要助手。把下面这段对话压缩成一段摘要，保留关键事实、"
                  "用户做过的决定、未完成的事和重要上下文，控制在 500 字以内。"
                  "只输出摘要本身，不要寒暄，不要编造对话里没有的内容。")
SUMMARY_MAX_CHARS = 60000
SUMMARY_PREFIX = "【上个会话摘要】"


def _history_text(history):
    """把历史消息拼成纯文本 (给摘要用); 图片只留占位。"""
    lines = []
    for m in history:
        role = m.get("role")
        if role == "system":
            continue
        c = m.get("content")
        if isinstance(c, list):
            parts = []
            for p in c:
                if p.get("type") == "text":
                    parts.append(p.get("text") or "")
                elif p.get("type") == "image_url":
                    parts.append("[图片]")
            c = " ".join(parts)
        if role == "user":
            lines.append("用户：" + (c or ""))
        elif role == "assistant":
            lines.append("助手：" + (c or ""))
    return "\n".join(lines)


def summarize_history(base_url, model, history, temperature=0.2):
    """把一段历史对话总结成摘要; 失败返回 None (不抛异常)。"""
    text = _history_text(history)
    if not text.strip():
        return None
    if len(text) > SUMMARY_MAX_CHARS:
        text = text[:5000] + "\n……（中间省略）……\n" + text[-(SUMMARY_MAX_CHARS - 5000):]
    try:
        data = post_chat(base_url, model,
                         [{"role": "system", "content": SUMMARY_SYSTEM},
                          {"role": "user", "content": text}],
                         tools=None, temperature=temperature,
                         max_tokens=MAX_TOKENS)
        content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        return content.strip() or None
    except Exception:
        return None


def _selected_text_from_textbox(tb):
    """优先按 sel 标签取选区；selection_get 在 X11/Wayland 下不稳定，只作兜底。"""
    try:
        ranges = tb.tag_ranges("sel")
    except Exception:
        ranges = []
    parts = []
    for i in range(0, len(ranges) - 1, 2):
        try:
            parts.append(tb.get(ranges[i], ranges[i + 1]))
        except Exception:
            pass
    text = "\n".join(parts)
    if text:
        return text
    try:
        return tb.selection_get() or ""
    except Exception:
        return ""


def _copy_text_from_textbox(tb, copy_fn):
    """右键/Ctrl+C 复制用: 有选区就复制选区, 没选区就复制整段。纯函数, 可自检。"""
    text = _selected_text_from_textbox(tb)
    if not text:
        try:
            text = tb.get("1.0", "end-1c")
        except Exception:
            text = ""
    if text:
        return copy_fn(text)
    return False


def _select_all_textbox(tb):
    """全选文本框内容，并把焦点放回框里，保证随后 Ctrl+C 能落到这个框。"""
    try:
        tb.focus_set()
    except Exception:
        pass
    try:
        tb.tag_remove("sel", "1.0", "end")
    except Exception:
        pass
    tb.tag_add("sel", "1.0", "end-1c")
    try:
        tb.mark_set("insert", "1.0")
        tb.see("1.0")
    except Exception:
        pass
    return "break"


def _readonly_key_action(state, keysym):
    """只读框按键判定：Ctrl+C 复制，Ctrl+A 全选，导航键放行，其余拦住。"""
    key = (keysym or "").lower()
    if state & 0x4 and key == "c":
        return "copy"
    if state & 0x4 and key == "a":
        return "select_all"
    if key in ("left", "right", "up", "down", "home", "end",
               "prior", "next", "shift_l", "shift_r",
               "control_l", "control_r"):
        return None
    return "block"


def run_selftest():
    """--selftest：不连模型、不联网、不升级，测工具执行器本身。返回 (通过数, 失败数, [行])。"""
    lines, passed, failed = [], 0, 0

    def check(label, ok, detail=""):
        nonlocal passed, failed
        if ok:
            passed += 1
            lines.append("PASS  %s" % label)
        else:
            failed += 1
            lines.append("FAIL  %s  %s" % (label, detail))

    check("TOOLS 有 6 个工具", [t["function"]["name"] for t in TOOLS] ==
          ["web_search", "weather", "read_file", "list_dir", "run_command", "check_updates"])
    check("人设是本地助手", "你是用户的本地助手" in SYSTEM
          and "刺客" not in SYSTEM)
    check("红蓝人设已删", "红蓝" not in SYSTEM)
    check("MAX_ROUNDS >= 5", MAX_ROUNDS >= 5, str(MAX_ROUNDS))
    with tempfile.TemporaryDirectory() as td:
        # 临时目录随机名偶尔含 key，会被密钥文件名规则误伤；固定子目录名避开。
        d = os.path.join(td, "case")
        os.mkdir(d)
        p = os.path.join(d, "a.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("hello agent\n第二行")
        check("read_file 读正常文件", read_file(p) == "hello agent\n第二行", read_file(p)[:40])
        big = os.path.join(d, "big.txt")
        with open(big, "w", encoding="utf-8") as f:
            f.write("x" * 9000)
        check("read_file 超长截断 8000", "已截断" in read_file(big) and len(read_file(big)) <= 8100)
        check("read_file 不存在", "不存在" in read_file(os.path.join(d, "nope.txt")))
        check("list_dir 列出文件", "a.txt" in list_dir(d) and "big.txt" in list_dir(d),
              list_dir(d)[:80])
        check("list_dir 不存在", "不存在" in list_dir(os.path.join(d, "nope")))
        sec = os.path.join(d, "mysecret.txt")
        with open(sec, "w", encoding="utf-8") as f:
            f.write("s")
        check("read_file 拒绝 *secret*", "拒绝" in read_file(sec))
        key = os.path.join(d, "id_ed25519")
        with open(key, "w", encoding="utf-8") as f:
            f.write("k")
        check("read_file 拒绝 id_*", "拒绝" in read_file(key))
    check("read_file 拒绝 ~/.ssh", "拒绝" in read_file("~/.ssh/id_ed25519"))
    check("read_file 拒绝 admin-data", "拒绝" in read_file("/media/data/aitools/admin-data/x.json"))
    check("list_dir 拒绝 ~/.ssh", "拒绝" in list_dir("~/.ssh"))
    check("run_command 只读直接跑", run_command("echo hello-agent").strip() == "hello-agent")
    check("run_command 截断长输出", "已截断" in run_command("python3 -c \"print('y'*9000)\""))
    check("破坏性识别 rm", _is_destructive_command("rm -rf /tmp/x"))
    check("破坏性识别 apt upgrade", _is_destructive_command("sudo apt upgrade -y"))
    check("破坏性识别 reboot", _is_destructive_command("reboot"))
    check("只读不误判 ls", not _is_destructive_command("ls -la /tmp"))
    check("rm 未确认被拒", "需确认" in run_command("rm -rf /tmp/x12345", history=[]))
    check("apt upgrade 未确认被拒", "需确认" in run_command("sudo apt upgrade -y", history=[]))
    check("人说更新后放行判定", _user_authorised_destructive(
        [{"role": "user", "content": "更新"}], "sudo apt upgrade -y"))
    check("人说确认执行后放行判定", _user_authorised_destructive(
        [{"role": "user", "content": "确认执行"}], "rm -rf /tmp/x12345"))
    check("模型自作主张不放行", not _user_authorised_destructive(
        [{"role": "user", "content": "帮我看看这个文件夹"}], "rm -rf /tmp/x12345"))
    sample = ("Listing... Done\n"
              "cuda-toolkit/noble 13.4.3-1 amd64 [upgradable from: 13.4.2-1]\n"
              "curl/noble 8.5.0-2 amd64 [upgradable from: 8.5.0-1]\n")
    ups = parse_apt_upgradable(sample)
    check("解析 apt 可升级", len(ups) == 2 and ups[0][0] == "cuda-toolkit", str(ups))
    check("解析 hold 包", parse_held("cuda-toolkit\nnvidia-settings\n") ==
          ["cuda-toolkit", "nvidia-settings"])
    try:
        cu = check_updates()
        check("check_updates 真跑不崩", isinstance(cu, str) and "系统更新检查" in cu, cu[:80])
    except Exception as e:
        check("check_updates 真跑不崩", False, str(e))
    check("开关默认都开", DEFAULT_SETTINGS.get("memory_enabled") is True
          and DEFAULT_SETTINGS.get("agent_enabled") is True)
    check("本地助手关了读文件被拒",
          "本地助手已关" in execute_tool("read_file", {"path": "/tmp/x.txt"},
                                      agent_enabled=False))
    check("本地助手关了列目录被拒",
          "本地助手已关" in execute_tool("list_dir", {"path": "/tmp"},
                                      agent_enabled=False))
    check("本地助手关了查更新被拒",
          "本地助手已关" in execute_tool("check_updates", {},
                                      agent_enabled=False))
    check("本地助手关了跑命令被拒",
          "本地助手已关" in execute_tool("run_command", {"command": "echo hi"},
                                      agent_enabled=False))
    check("长期记忆空了不改 system",
          build_system_prompt("SYS", "") == "SYS")
    check("长期记忆只剩注释不改 system",
          build_system_prompt("SYS", "# 说明\n\n") == "SYS")
    mem = build_system_prompt("SYS", "# 说明\n- kas 在 /media/models/kas_bot\n")
    check("长期记忆拼进 system，注释不发",
          "kas 在 /media/models/kas_bot" in mem and "# 说明" not in mem, mem[:80])
    check("长期记忆默认有本机配置",
          "RTX 3060" in DEFAULT_LONG_TERM_MEMORY
          and "/media/models/kas_bot" in DEFAULT_LONG_TERM_MEMORY)
    with tempfile.TemporaryDirectory() as d:
        mp = os.path.join(d, "m.md")
        check("长期记忆文件不存在返回默认",
              "RTX 3060" in load_long_term_memory(mp))
        save_long_term_memory("- 测试一条\n", mp)
        check("长期记忆保存再读回",
              load_long_term_memory(mp).strip() == "- 测试一条")

    class _FakeTB:
        def __init__(self, sel=None, full="全文内容", tag_sel=None):
            self._sel, self._full, self._tag_sel = sel, full, tag_sel
            self.focused = False
            self.added = []
        def selection_get(self):
            if self._sel is None:
                raise Exception("no selection")
            return self._sel
        def tag_ranges(self, tag):
            return ("1.0", "1.4") if self._tag_sel else ()
        def get(self, a, b):
            if self._tag_sel and a == "1.0" and b == "1.4":
                return self._tag_sel
            return self._full
        def focus_set(self):
            self.focused = True
        def tag_remove(self, tag, a, b):
            pass
        def tag_add(self, tag, a, b):
            self.added.append((tag, a, b))
        def mark_set(self, mark, index):
            pass
        def see(self, index):
            pass
    got = []
    _copy_text_from_textbox(_FakeTB(sel="选中部分"), got.append)
    check("右键复制选区", got == ["选中部分"], str(got))
    got.clear()
    _copy_text_from_textbox(_FakeTB(sel=None), got.append)
    check("右键无选区复制整段", got == ["全文内容"], str(got))
    got.clear()
    _copy_text_from_textbox(_FakeTB(sel=None, tag_sel="全选内容"), got.append)
    check("全选后按选区复制", got == ["全选内容"], str(got))
    fake_tb = _FakeTB()
    _select_all_textbox(fake_tb)
    check("全选会聚焦并加 sel 标签",
          fake_tb.focused and fake_tb.added == [("sel", "1.0", "end-1c")],
          str((fake_tb.focused, fake_tb.added)))
    check("只读框 Ctrl+C/Ctrl+A 判定",
          _readonly_key_action(0x4, "c") == "copy"
          and _readonly_key_action(0x4, "a") == "select_all"
          and _readonly_key_action(0, "x") == "block")

    _orig_post_chat = globals().get("post_chat")
    _orig_execute_tool = globals().get("execute_tool")
    try:
        made = {"post": 0, "exec": 0, "last_tools": "unset"}

        def _fake_execute_tool(name, args, history=None, web_enabled=True,
                               agent_enabled=True):
            made["exec"] += 1
            return "工具结果:" + str(args.get("query") or "")

        def _tool_reply(query):
            return {"choices": [{"message": {
                "content": None,
                "tool_calls": [{"id": "call_" + query,
                                "function": {"name": "web_search",
                                             "arguments": json.dumps(
                                                 {"query": query})}}]}}],
                    "usage": {"completion_tokens": 10}}

        def _fake_post_chat(base_url, model, messages, tools=None,
                            temperature=None, max_tokens=None, top_p=None):
            made["post"] += 1
            made["last_tools"] = tools
            if tools:
                return _tool_reply("q%d" % made["post"])
            return {"choices": [{"message": {"content": "最终答案"}}],
                    "usage": {"completion_tokens": 10}}

        globals()["post_chat"] = _fake_post_chat
        globals()["execute_tool"] = _fake_execute_tool
        ans, err, _info = run_turn(
            "http://127.0.0.1:11436/v1", "fake",
            [{"role": "user", "content": "查一下"}],
            on_status=lambda s: None)
        check("满轮后强制整理最终答案",
              ans == "最终答案" and err is None
              and made["exec"] == MAX_ROUNDS and made["last_tools"] is None,
              str((ans, err, made)))

        dup = {"post": 0, "exec": 0, "messages": []}

        def _dup_execute_tool(name, args, history=None, web_enabled=True,
                              agent_enabled=True):
            dup["exec"] += 1
            return "第一次结果"

        def _dup_post_chat(base_url, model, messages, tools=None,
                           temperature=None, max_tokens=None, top_p=None):
            dup["post"] += 1
            dup["messages"].append(list(messages))
            if dup["post"] <= 2:
                return _tool_reply("same-query")
            return {"choices": [{"message": {"content": "去重后答案"}}],
                    "usage": {"completion_tokens": 10}}

        globals()["post_chat"] = _dup_post_chat
        globals()["execute_tool"] = _dup_execute_tool
        ans, err, _info = run_turn(
            "http://127.0.0.1:11436/v1", "fake",
            [{"role": "user", "content": "查一下"}],
            on_status=lambda s: None)
        check("重复工具调用不重复执行",
              ans == "去重后答案" and dup["exec"] == 1 and any(
                  "重复工具调用" in (m.get("content") or "")
                  for m in dup["messages"][-1]
                  if isinstance(m.get("content"), str)),
              str((ans, err, dup["exec"])))

        hard = {"post": 0, "exec": 0}

        def _hard_execute_tool(name, args, history=None, web_enabled=True,
                               agent_enabled=True):
            hard["exec"] += 1
            return "工具结果:" + str(args.get("query") or "")

        def _hard_post_chat(base_url, model, messages, tools=None,
                            temperature=None, max_tokens=None, top_p=None):
            hard["post"] += 1
            return _tool_reply("q%d" % hard["post"])

        globals()["post_chat"] = _hard_post_chat
        globals()["execute_tool"] = _hard_execute_tool
        ans, err, _info = run_turn(
            "http://127.0.0.1:11436/v1", "fake",
            [{"role": "user", "content": "查一下"}],
            on_status=lambda s: None)
        check("满轮仍要工具时交回已有结果",
              "工具结果:q1" in ans and "最大搜索轮数" not in ans
              and hard["exec"] == MAX_ROUNDS,
              ans[:120])
    finally:
        globals()["post_chat"] = _orig_post_chat
        globals()["execute_tool"] = _orig_execute_tool
    return passed, failed, lines


# ---------------- 界面 ----------------

import tkinter as tk
import tkinter.font as tkfont
import time
from tkinter import filedialog, messagebox
try:
    import customtkinter as ctk
except ImportError:  # --selftest 不用界面, 没装 ctk 也能跑
    ctk = None

if ctk is not None:
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")

# 配色: 深色底 + 霓虹蓝 (照参考图)
C_BG      = "#070b16"   # 窗口底
C_SIDE    = "#0c1327"   # 左侧栏
C_PANEL   = "#101a33"   # 气泡/卡片底
C_CODE    = "#0a1122"   # 代码块底
C_BORDER  = "#1e3a6e"   # 描边
C_ACCENT  = "#4d9fff"   # 主蓝
C_ACCENT2 = "#00c8ff"   # 亮蓝
C_TEXT    = "#e8f0ff"   # 正文
C_CHAT    = "#00ff00"   # 聊天文字 (终端绿, 跟截图上边一样)
C_BLACK   = "#000000"   # 聊天区黑底
C_GBORDER = "#005500"   # 聊天区深绿描边
C_UBORDER = "#00a000"   # 用户气泡绿描边
C_CODEBG  = "#001100"   # 代码块底 (黑里带点绿)
C_MUTED   = "#7a8bb0"   # 灰蓝
C_USER_BG = "#12294d"   # 用户气泡
C_USER_BD = "#2b7fff"   # 用户气泡描边
C_HOVER   = "#1a2c55"   # 悬停

MIME_BY_EXT = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
               ".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp"}

# 中文字体: Tk 默认字体在有的系统上没有中文字形, 界面会显示方框,
# 打的字也看不见。启动时从已装字体里挑第一个可用的中文字体。
CJK_FONTS = ["Noto Sans CJK SC", "Noto Sans CJK HK", "Noto Sans CJK TC",
             "WenQuanYi Micro Hei", "AR PL UMing CN", "AR PL UKai CN",
             "Source Han Sans SC", "Noto Serif CJK SC"]
MONO_CJK_FONTS = ["Noto Sans Mono CJK SC", "Noto Sans Mono CJK HK"]

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SESSIONS_DIR = os.path.join(_BASE_DIR, "strata_gui_sessions")


def _session_files():
    if not os.path.isdir(SESSIONS_DIR):
        return []
    out = []
    for name in os.listdir(SESSIONS_DIR):
        if name.endswith(".json"):
            out.append(os.path.join(SESSIONS_DIR, name))
    out.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return out


def _load_session_file(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _clean_history(history):
    """保存前把图片 base64 换成占位, 文件不会变大。"""
    clean = []
    for m in history:
        content = m.get("content")
        if isinstance(content, list):
            parts = []
            for p in content:
                if p.get("type") == "image_url":
                    parts.append({"type": "image_url",
                                  "image_url": {"url": "[图片已发送]"}})
                else:
                    parts.append(p)
            m = dict(m, content=parts)
        clean.append(m)
    return clean


def _title_of(history):
    for m in history:
        if m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, list):
                c = " ".join(p.get("text", "") for p in c if p.get("type") == "text")
            return (c or "新会话").strip().split("\n")[0][:24] or "新会话"
    return "新会话"


def _time_of(path):
    return time.strftime("%m-%d %H:%M", time.localtime(os.path.getmtime(path)))


def _split_code(text):
    """把回答按 ``` 代码围栏切成 ("text"|"code", 片段) 列表。"""
    parts = []
    buf = ""
    in_code = False
    for line in (text or "").split("\n"):
        if line.strip().startswith("```"):
            if in_code:
                parts.append(("code", buf))
            else:
                if buf:
                    parts.append(("text", buf))
            buf = ""
            in_code = not in_code
        else:
            buf += line + "\n"
    if buf:
        parts.append(("code" if in_code else "text", buf))
    return parts or [("text", text or "")]


SETTINGS_FILE = os.path.join(_BASE_DIR, "strata_gui_settings.json")
DEFAULT_SETTINGS = {"temperature": 0.2, "max_tokens": 4096, "top_p": 0.95,
                    "font_size": 16, "tools_enabled": True, "system": SYSTEM,
                    "memory_enabled": True, "agent_enabled": True}


def load_settings():
    s = dict(DEFAULT_SETTINGS)
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        for k in s:
            if k in data:
                s[k] = data[k]
    except Exception:
        pass
    return s


def save_settings(s):
    try:
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(s, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


# ---------------- 长期记忆 (手动记的，长期有效) ----------------
# 现在的“记忆”只是会话摘要：新建会话时把上个会话压缩成 500 字带过来，
# 换个会话、清掉历史就没了。长期记忆是另一份：一个文本文件
# strata_gui_memory.md，放在桌面端同一个文件夹里，用户一行一条手动加
# 本机配置、文件位置、决定、偏好；每轮对话都拼进 system 提示词里发给
# 模型，所以模型一直知道。文件也能直接用编辑器改，不用进界面。
MEMORY_FILE = os.path.join(_BASE_DIR, "strata_gui_memory.md")
DEFAULT_LONG_TERM_MEMORY = """# 长期记忆（手动记的，长期有效）
# 一行一条，写本机配置、文件位置、决定、偏好。模型每轮都会看到这份。
# 不想让模型知道的别写在这里，尤其密钥、密码、token。

- 本机：Kali 是主系统，Ubuntu 保留重要东西；Kali 本身没重要东西，是个工具
- 显卡：RTX 3060 12GB 显存；内存 128GB
- 模型：Qwen4-35B-A3B Compact 走 Strata（8080），Ollama local 是 Qwen2.5（11434），12GB 显存装不下两个，不能同时跑
- local-ai-tools：/home/apny/local-ai-tools
- kas 工作目录：Kali /media/models/kas_bot（只跑模拟，不碰实盘）
- 职业平台：/media/data/aitools
- 模型文件：Qwen4 在 /media/models/Strata-data，Qwen3.8 备用在 /media/models/SC117/IQ3_S（79GB，试用期别删）
"""


def load_long_term_memory(path=MEMORY_FILE):
    """读长期记忆文件；文件不存在就返回默认那份（不写盘）。"""
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except Exception:
        return DEFAULT_LONG_TERM_MEMORY


def save_long_term_memory(text, path=MEMORY_FILE):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def ensure_long_term_memory_file(path=MEMORY_FILE):
    """桌面端第一次启动时，把默认长期记忆写成文件，方便用户找到、改。"""
    if not os.path.exists(path):
        try:
            save_long_term_memory(DEFAULT_LONG_TERM_MEMORY, path)
        except Exception:
            pass


def build_system_prompt(system, memory_text):
    """把长期记忆拼进 system 提示词。# 开头的行是给人看的说明，不发给模型。"""
    lines = [ln.strip() for ln in (memory_text or "").splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        return system
    return (system + "\n\n【长期记忆：下面是用户手动记的长期事实，长期有效，"
            "回答时优先按这个来，不要反问已经记过的事。】\n" + "\n".join(lines))


class ChatGUI:
    def __init__(self, root, base_url, model):
        self.root = root
        self.base_url = base_url
        self.model = model
        self.queue = queue.Queue()
        self.busy = False
        self._turn_id = 0
        self.settings = load_settings()
        ensure_long_term_memory_file()
        self.long_term_memory = load_long_term_memory()
        self.image_path = None
        self.image_b64 = None
        self.image_mime = None
        self.session_path = None
        self.history = [{"role": "system", "content": self._system_prompt()}]
        self._search_text = ""
        # 挑中文字体: 没挑到就用默认 (Kali 默认字体本身带中文)
        avail = set(tkfont.families())
        self.font_family = next((f for f in CJK_FONTS if f in avail), None)
        self.mono_family = next((f for f in MONO_CJK_FONTS if f in avail),
                                None) or self.font_family

        root.title("AI 对话")
        root.geometry("1100x700")
        root.configure(fg_color=C_BG)
        root.grid_columnconfigure(1, weight=1)
        root.grid_rowconfigure(0, weight=1)

        # ---------- 左侧栏 ----------
        side = ctk.CTkFrame(root, width=260, fg_color=C_SIDE, corner_radius=0)
        side.grid(row=0, column=0, sticky="nsew")
        side.grid_propagate(False)

        ctk.CTkLabel(side, text="🧠  AI 对话", font=self._f(20, "bold"),
                     text_color=C_TEXT).pack(anchor="w", padx=16, pady=(16, 0))
        ctk.CTkLabel(side, text="本地 Qwen4 · Strata",
                     font=self._f(11), text_color=C_MUTED).pack(
                         anchor="w", padx=16, pady=(2, 14))

        ctk.CTkButton(side, text="+  新建会话", command=self.new_session,
                      fg_color="transparent", border_width=1, border_color=C_ACCENT,
                      text_color=C_ACCENT, hover_color=C_HOVER,
                      corner_radius=10, height=38).pack(fill="x", padx=14, pady=(0, 10))

        ctk.CTkButton(side, text="🧠  长期记忆", command=self.show_long_term_memory,
                      fg_color="transparent", border_width=1, border_color=C_GBORDER,
                      text_color=C_TEXT, hover_color=C_HOVER,
                      corner_radius=10, height=38).pack(fill="x", padx=14, pady=(0, 10))

        self.search_entry = ctk.CTkEntry(
            side, placeholder_text="🔍  搜索历史会话...",
            fg_color=C_PANEL, border_color=C_BORDER, text_color=C_TEXT,
            placeholder_text_color=C_MUTED, corner_radius=10, height=36)
        self.search_entry.pack(fill="x", padx=14, pady=(0, 10))
        self.search_entry.bind("<KeyRelease>", self._on_search)

        ctk.CTkLabel(side, text="历史会话", font=self._f(12, "bold"),
                     text_color=C_MUTED).pack(anchor="w", padx=16, pady=(4, 6))

        self.history_frame = ctk.CTkScrollableFrame(
            side, fg_color="transparent", scrollbar_button_color=C_BORDER,
            scrollbar_button_hover_color=C_ACCENT)
        self.history_frame.pack(fill="both", expand=True, padx=8, pady=0)

        side_bottom = ctk.CTkFrame(side, fg_color="transparent")
        side_bottom.pack(fill="x", padx=8, pady=10)
        ctk.CTkButton(side_bottom, text="⚙ 设置", command=self.show_settings,
                      fg_color="transparent", text_color=C_MUTED,
                      hover_color=C_HOVER, corner_radius=8, width=70).pack(side="left")
        ctk.CTkButton(side_bottom, text="⬇ 导出", command=self.export_session,
                      fg_color="transparent", text_color=C_MUTED,
                      hover_color=C_HOVER, corner_radius=8, width=70).pack(side="left")
        ctk.CTkButton(side_bottom, text="🗑 清空历史", command=self.clear_all_sessions,
                      fg_color="transparent", text_color=C_MUTED,
                      hover_color=C_HOVER, corner_radius=8, width=86).pack(side="left")

        # ---------- 主区 ----------
        main = ctk.CTkFrame(root, fg_color=C_BLACK, corner_radius=0)
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(main, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=20, pady=(14, 4))
        top.grid_columnconfigure(0, weight=1)
        self.title_label = ctk.CTkLabel(
            top, text="新会话", font=self._f(18, "bold"),
            text_color=C_TEXT)
        self.title_label.grid(row=0, column=0, sticky="w")

        badges = ctk.CTkFrame(top, fg_color="transparent")
        badges.grid(row=0, column=1, sticky="e")
        ctk.CTkLabel(badges, text="模型: %s" % model, font=self._f(11),
                     text_color=C_CHAT, fg_color=C_BLACK,
                     corner_radius=8, padx=8, pady=3).pack(side="left", padx=(0, 6))
        self.agent_badge = ctk.CTkButton(
            badges, text="", font=self._f(11), corner_radius=8,
            height=24, command=self.toggle_agent)
        self.agent_badge.pack(side="left", padx=(0, 6))
        self._refresh_agent_badge()
        self.net_badge = ctk.CTkButton(
            badges, text="", font=self._f(11), corner_radius=8,
            height=24, command=self.toggle_tools)
        self.net_badge.pack(side="left", padx=(0, 6))
        self._refresh_net_badge()
        self.memory_badge = ctk.CTkButton(
            badges, text="", font=self._f(11), corner_radius=8,
            height=24, command=self.toggle_memory)
        self.memory_badge.pack(side="left")
        self._refresh_memory_badge()

        self.chat_frame = ctk.CTkScrollableFrame(
            main, fg_color=C_BLACK, scrollbar_button_color=C_GBORDER,
            scrollbar_button_hover_color=C_ACCENT)
        self.chat_frame.grid(row=1, column=0, sticky="nsew", padx=12, pady=(4, 0))
        self.chat_frame.grid_columnconfigure(0, weight=1)

        # 底部输入: 外层描边框模拟发光, 内层输入框
        input_outer = ctk.CTkFrame(main, fg_color=C_GBORDER, corner_radius=14)
        input_outer.grid(row=2, column=0, sticky="ew", padx=20, pady=(10, 4))
        input_inner = ctk.CTkFrame(input_outer, fg_color=C_BLACK, corner_radius=12)
        input_inner.pack(fill="both", expand=True, padx=1, pady=1)

        self.input_text = ctk.CTkTextbox(
            input_inner, height=64, wrap="word",
            font=self._chat_f(), text_color=C_CHAT,
            fg_color="transparent", border_width=0)
        self.input_text.pack(fill="both", expand=True, padx=10, pady=(8, 0))
        self.input_text.bind("<Return>", self._on_enter)
        self._text_copy_bindings(self.input_text, readonly=False)
        self.input_text.focus_set()

        input_row = ctk.CTkFrame(input_inner, fg_color="transparent")
        input_row.pack(fill="x", padx=10, pady=6)
        ctk.CTkButton(input_row, text="📎 传图", command=self.attach,
                      fg_color="transparent", border_width=1, border_color=C_GBORDER,
                      text_color=C_MUTED, hover_color=C_HOVER,
                      corner_radius=8, width=76, height=30).pack(side="left")
        ctk.CTkButton(input_row, text="✕ 取消图片", command=self.clear_image,
                      fg_color="transparent", text_color=C_MUTED,
                      hover_color=C_HOVER, corner_radius=8, width=92, height=30).pack(side="left", padx=(6, 0))
        self.image_label = ctk.CTkLabel(input_row, text="", font=self._f(11),
                                        text_color=C_MUTED)
        self.image_label.pack(side="left", padx=8)
        self.send_btn = ctk.CTkButton(input_row, text="↑  发送", command=self.send,
                                      fg_color="#008800", hover_color="#00aa00",
                                      text_color="#ffffff", corner_radius=8,
                                      width=92, height=32)
        self.send_btn.pack(side="right")
        self.stop_btn = ctk.CTkButton(input_row, text="⏹ 停止", command=self.stop,
                                      fg_color="transparent", border_width=1,
                                      border_color=C_GBORDER, text_color=C_MUTED,
                                      hover_color=C_HOVER, corner_radius=8,
                                      width=76, height=32, state="disabled")
        self.stop_btn.pack(side="right", padx=(0, 6))

        self.status_label = ctk.CTkLabel(
            main, text="就绪: %s" % model, font=self._f(11),
            text_color=C_MUTED)
        self.status_label.grid(row=3, column=0, sticky="w", padx=20, pady=(0, 10))

        self.append_status("已连上 %s, 直接打字回车发送, 传图可以一起发。" % model)
        if self.settings.get("agent_enabled", True):
            self.append_status("🤖 本地助手已开：能读文件、跑命令、查更新。你一句话定任务，它执行完汇报；删文件/升级/重启这类操作，它会先问你确认，更新前建议先做 Timeshift 快照。")
        else:
            self.append_status("🤖 本地助手已关：现在只能聊天和联网搜索，不能读文件、跑命令、查更新。点顶上 🤖 开关打开。")
        self.refresh_history_list()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(100, self.poll)

    def _system_prompt(self, system=None):
        """当前 system 提示词 = 设置里的 system + 长期记忆。"""
        return build_system_prompt(
            system if system is not None else self.settings.get("system", SYSTEM),
            self.long_term_memory)

    def _refresh_system_in_history(self):
        """长期记忆改了之后，让当前会话的 system 提示词跟上（下一轮生效）。"""
        if self.history and self.history[0].get("role") == "system":
            self.history[0] = {"role": "system", "content": self._system_prompt()}

    def _f(self, size, weight="normal"):
        if self.font_family:
            return ctk.CTkFont(family=self.font_family, size=size, weight=weight)
        return ctk.CTkFont(size=size, weight=weight)

    def _chat_f(self):
        """聊天文字的字体: 等宽 (跟终端一样), 大小跟设置走, 默认 16。"""
        size = self.settings.get("font_size", 16)
        if self.mono_family:
            return ctk.CTkFont(family=self.mono_family, size=size)
        return self._f(size)

    def _code_font(self):
        if self.mono_family:
            return ctk.CTkFont(family=self.mono_family, size=12)
        return self._f(12)

    # ---------- 滚动 ----------
    def _scroll_bottom(self):
        try:
            self.chat_frame._parent_canvas.yview_moveto(1.0)
        except Exception:
            pass

    # ---------- 消息气泡 ----------
    def append_status(self, text):
        row = ctk.CTkFrame(self.chat_frame, fg_color="transparent")
        row.grid(sticky="ew", pady=2)
        row.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(row, text=text, font=self._f(11),
                     text_color=C_MUTED).grid(row=0, column=0)
        self._scroll_bottom()
        return row

    def append_thinking(self, text):
        """可折叠的思考过程: 默认收起, 点标题展开。"""
        box = ctk.CTkFrame(self.chat_frame, fg_color=C_BLACK, border_width=1,
                           border_color=C_GBORDER, corner_radius=10)
        box.grid(sticky="ew", pady=4, padx=(0, 60))
        state = {"open": False}
        tb = ctk.CTkTextbox(box, height=150, wrap="word",
                            font=self._f(12), text_color=C_MUTED,
                            fg_color="transparent", border_width=0)

        def toggle():
            state["open"] = not state["open"]
            if state["open"]:
                tb.pack(fill="both", expand=True, padx=10, pady=(0, 8))
                head.configure(text="💭 思考过程 (点击收起)")
            else:
                tb.pack_forget()
                head.configure(text="💭 思考过程 (点击展开)")

        head = ctk.CTkButton(box, text="💭 思考过程 (点击展开)",
                             font=self._f(11), anchor="w",
                             fg_color="transparent", text_color=C_MUTED,
                             hover_color=C_HOVER, corner_radius=8,
                             command=toggle)
        head.pack(fill="x", padx=4, pady=4)
        tb.insert("1.0", text)
        self._readonly_with_copy(tb)
        self._scroll_bottom()
        return box

    def _refresh_net_badge(self):
        on = self.settings.get("tools_enabled", True)
        self.net_badge.configure(
            text="🌐 已启用联网" if on else "🌐 联网已关",
            fg_color=C_BLACK if on else "transparent",
            text_color=C_CHAT if on else C_MUTED,
            border_width=0 if on else 1, border_color=C_GBORDER)

    def toggle_tools(self):
        self.settings["tools_enabled"] = not self.settings.get("tools_enabled", True)
        save_settings(self.settings)
        self._refresh_net_badge()
        self.set_status("联网搜索已%s。" % ("开启" if self.settings["tools_enabled"] else "关闭"))

    def _refresh_agent_badge(self):
        on = self.settings.get("agent_enabled", True)
        self.agent_badge.configure(
            text="🤖 本地助手已开" if on else "🤖 本地助手已关",
            fg_color=C_BLACK if on else "transparent",
            text_color=C_CHAT if on else C_MUTED,
            border_width=0 if on else 1, border_color=C_GBORDER)

    def toggle_agent(self):
        self.settings["agent_enabled"] = not self.settings.get("agent_enabled", True)
        save_settings(self.settings)
        self._refresh_agent_badge()
        on = self.settings["agent_enabled"]
        self.set_status("本地助手已%s。%s" % (
            "开启" if on else "关闭",
            "能读文件、跑命令、查更新。" if on else "现在只能聊天和联网搜索，不能读文件、跑命令、查更新。"))

    def _refresh_memory_badge(self):
        on = self.settings.get("memory_enabled", True)
        self.memory_badge.configure(
            text="记忆已开启" if on else "记忆已关闭",
            fg_color=C_BLACK if on else "transparent",
            text_color=C_CHAT if on else C_MUTED,
            border_width=0 if on else 1, border_color=C_GBORDER)

    def toggle_memory(self):
        self.settings["memory_enabled"] = not self.settings.get("memory_enabled", True)
        save_settings(self.settings)
        self._refresh_memory_badge()
        on = self.settings["memory_enabled"]
        self.set_status("记忆已%s。%s" % (
            "开启" if on else "关闭",
            "新建会话时会把上个会话的摘要带过来。" if on else "新建会话时不再带上个会话的摘要，从空开始。"))

    def _text_copy_bindings(self, box, readonly=False):
        """给文本框绑复制/全选。

        Tk 默认 Ctrl+A 在 Unix 下不是全选，selection_get 也不稳定；
        这里自己处理 Ctrl+A/Ctrl+C 和右键菜单，按 sel 标签取选区。
        """
        tb = getattr(box, "_textbox", box)

        def _copy(_ev=None):
            _copy_text_from_textbox(tb, self.copy_text)
            return "break"

        def _select_all(_ev=None):
            return _select_all_textbox(tb)

        def _on_key(ev):
            action = _readonly_key_action(ev.state, ev.keysym)
            if action == "copy":
                return _copy(ev)
            if action == "select_all":
                return _select_all(ev)
            if readonly and action == "block":
                return "break"  # 只读框其他按键一律拦住
            return None

        if readonly:
            tb.bind("<Key>", _on_key)
        else:
            tb.bind("<Control-c>", _copy)
            tb.bind("<Control-C>", _copy)
            tb.bind("<Control-a>", _select_all)
            tb.bind("<Control-A>", _select_all)

        def _on_right_click(ev):
            try:
                tb.focus_set()
            except Exception:
                pass
            menu = tk.Menu(self.root, tearoff=0)
            menu.add_command(label="复制", command=_copy)
            menu.add_command(label="全选", command=_select_all)
            try:
                menu.tk_popup(ev.x_root, ev.y_root)
            finally:
                menu.grab_release()
            return "break"

        tb.bind("<Button-3>", _on_right_click)
        return tb

    def _readonly_with_copy(self, box):
        """只读气泡框: 打字改不了内容, 但鼠标能选中, 右键能复制, Ctrl+C 也能用。
        以前用 state="disabled", 鼠标选不中, 右键也没菜单, 所以复制不了。"""
        return self._text_copy_bindings(box, readonly=True)

    def _chat_textbox(self, parent, text, width, padx=12, pady=6):
        """聊天正文: 只读文本框, 行距比默认大, 绿字黑底, 高度按内容自适应。
        注意: 必须先 pack 再量行数, 没排版时量出来的行数是错的, 气泡会变得特别高。"""
        box = ctk.CTkTextbox(parent, width=width, wrap="word",
                             font=self._chat_f(), text_color=C_CHAT,
                             fg_color="transparent", border_width=0,
                             spacing2=CHAT_LINE_SPACING)
        box.insert("1.0", text)
        self._readonly_with_copy(box)
        box.pack(padx=padx, pady=pady)
        box.update_idletasks()
        tb = getattr(box, "_textbox", box)
        try:
            lines = tb.count("1.0", "end-1c", "displaylines")[0]
        except Exception:
            lines = max(1, text.count("\n") + 1)
        ls = self._chat_f().metrics("linespace")
        box.configure(height=max(24, lines * (ls + CHAT_LINE_SPACING) + 8))
        return box

    def append_user(self, text):
        row = ctk.CTkFrame(self.chat_frame, fg_color="transparent")
        row.grid(sticky="ew", pady=4)
        row.grid_columnconfigure(0, weight=1)
        bubble = ctk.CTkFrame(row, fg_color=C_BLACK, border_width=1,
                              border_color=C_UBORDER, corner_radius=12)
        bubble.grid(row=0, column=1, sticky="e", padx=(60, 4))
        self._chat_textbox(bubble, text, 520, padx=12, pady=8)
        ctk.CTkLabel(row, text=time.strftime("%H:%M"),
                     font=self._f(10), text_color=C_MUTED).grid(
                         row=1, column=1, sticky="e", padx=(0, 8))
        self._scroll_bottom()

    def append_model(self, text):
        row = ctk.CTkFrame(self.chat_frame, fg_color="transparent")
        row.grid(sticky="ew", pady=4)
        row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(row, text="🧠", font=self._f(20)).grid(
            row=0, column=0, sticky="nw", padx=(4, 8), pady=2)
        body = ctk.CTkFrame(row, fg_color="transparent")
        body.grid(row=0, column=1, sticky="w")
        ctk.CTkLabel(body, text="AI 助手  ● 在线", font=self._f(12, "bold"),
                     text_color=C_CHAT).pack(anchor="w", pady=(0, 4))
        bubble = ctk.CTkFrame(body, fg_color=C_BLACK, border_width=1,
                              border_color=C_GBORDER, corner_radius=12)
        bubble.pack(anchor="w", padx=(0, 60))
        for kind, part in _split_code(text):
            if kind == "code":
                code_box = ctk.CTkFrame(bubble, fg_color=C_CODEBG, border_width=1,
                                        border_color=C_GBORDER, corner_radius=8)
                code_box.pack(fill="x", padx=10, pady=6)
                ctk.CTkButton(code_box, text="📋 复制代码", width=86, height=24,
                              fg_color="transparent", text_color=C_MUTED,
                              hover_color=C_HOVER, corner_radius=6,
                              command=lambda p=part: self.copy_text(p)).pack(
                                  anchor="e", padx=6, pady=(4, 0))
                box = ctk.CTkTextbox(code_box, width=560,
                                     height=max(60, min(260, 20 * (part.count("\n") + 1))),
                                     wrap="none", font=self._code_font(),
                                     text_color=C_CHAT, fg_color="transparent",
                                     border_width=0)
                box.insert("1.0", part)
                self._readonly_with_copy(box)
                box.pack(fill="x", padx=6, pady=(0, 6))
            elif part.strip():
                self._chat_textbox(bubble, part.strip(), 600, padx=12, pady=6)
        btns = ctk.CTkFrame(body, fg_color="transparent")
        btns.pack(anchor="w", pady=(4, 0))
        ctk.CTkButton(btns, text="📋 复制", width=70, height=26,
                      fg_color="transparent", border_width=1, border_color=C_GBORDER,
                      text_color=C_MUTED, hover_color=C_HOVER, corner_radius=8,
                      command=lambda t=text: self.copy_text(t)).pack(side="left")
        ctk.CTkButton(btns, text="↻ 重新生成", width=92, height=26,
                      fg_color="transparent", border_width=1, border_color=C_GBORDER,
                      text_color=C_MUTED, hover_color=C_HOVER, corner_radius=8,
                      command=self.regenerate).pack(side="left", padx=(6, 0))
        self._scroll_bottom()

    def copy_text(self, text):
        if not text:
            self.set_status("没有可复制的文字。")
            return False
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            # X11/Wayland 下剪贴板由本进程持有，立刻处理一次事件，
            # 避免刚复制就去别处粘贴时拿到旧内容或空内容。
            self.root.update_idletasks()
            self.root.update()
            self.set_status("已复制到剪贴板（%d 字）。" % len(text))
            return True
        except Exception as e:
            self.set_status("复制失败：%s" % e)
            return False

    # ---------- 会话列表 ----------
    def refresh_history_list(self):
        for w in self.history_frame.winfo_children():
            w.destroy()
        files = _session_files()
        shown = 0
        for path in files:
            try:
                data = _load_session_file(path)
            except Exception:
                continue
            title = data.get("title") or _title_of(data.get("messages", []))
            if self._search_text and self._search_text not in title:
                continue
            count = sum(1 for m in data.get("messages", []) if m.get("role") != "system")
            active = (path == self.session_path)
            btn = ctk.CTkButton(
                self.history_frame, text="%s\n%s · %d条消息" % (title, _time_of(path), count),
                anchor="w", fg_color=C_PANEL if active else "transparent",
                border_width=1 if active else 0, border_color=C_ACCENT,
                text_color=C_TEXT, hover_color=C_HOVER, corner_radius=10,
                height=52, command=lambda p=path: self.load_session(p))
            btn.pack(fill="x", padx=2, pady=3)
            shown += 1
            if shown >= 10:
                break
        if shown == 0:
            ctk.CTkLabel(self.history_frame, text="还没有历史会话",
                         font=self._f(11), text_color=C_MUTED).pack(pady=8)

    def _on_search(self, event=None):
        self._search_text = self.search_entry.get().strip()
        self.refresh_history_list()

    def _render_history(self):
        for w in self.chat_frame.winfo_children():
            w.destroy()
        for m in self.history:
            if m.get("role") == "user":
                c = m.get("content")
                if isinstance(c, list):
                    c = " ".join(p.get("text", "") for p in c if p.get("type") == "text")
                    if any(p.get("type") == "image_url" for p in m["content"]):
                        c = (c + " [图片]").strip()
                self.append_user(c or "")
            elif m.get("role") == "assistant":
                self.append_model(m.get("content") or "")

    def _save_session(self):
        if len(self.history) <= 1:
            return
        try:
            os.makedirs(SESSIONS_DIR, exist_ok=True)
            if not self.session_path:
                name = time.strftime("%Y%m%d_%H%M%S") + ".json"
                self.session_path = os.path.join(SESSIONS_DIR, name)
            data = {"title": _title_of(self.history),
                    "messages": _clean_history(self.history)}
            with open(self.session_path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            self.title_label.configure(text=data["title"])
        except Exception:
            pass

    def new_session(self):
        if self.busy:
            return
        self._save_session()
        old = [m for m in self.history if m.get("role") in ("user", "assistant")]
        self.session_path = None
        self.history = [{"role": "system", "content": self._system_prompt()}]
        self.title_label.configure(text="新会话")
        for w in self.chat_frame.winfo_children():
            w.destroy()
        self.refresh_history_list()
        if not old:
            self.append_status("新会话, 直接打字回车发送。")
            return
        if not self.settings.get("memory_enabled", True):
            self.append_status("记忆已关，新会话是空的，上个会话的摘要没带过来。")
            return
        self.set_busy(True)
        self._turn_id += 1
        tid = self._turn_id
        self.append_status("正在总结上个会话, 摘要会带进新会话…")
        self.set_status("正在总结上个会话…")
        threading.Thread(target=self.summary_worker,
                         args=(tid, old), daemon=True).start()

    def summary_worker(self, tid, old_history):
        text = summarize_history(self.base_url, self.model, old_history,
                                 temperature=self.settings.get("temperature", 0.2))
        self.queue.put((tid, "summary", text))
        self.queue.put((tid, "done", None))

    def load_session(self, path):
        if self.busy:
            return
        self._save_session()
        try:
            data = _load_session_file(path)
        except Exception:
            return
        self.session_path = path
        self.history = data.get("messages") or [{"role": "system", "content": self._system_prompt()}]
        self._refresh_system_in_history()
        self.title_label.configure(text=data.get("title") or _title_of(self.history))
        self._render_history()
        self.refresh_history_list()

    def clear_all_sessions(self):
        if self.busy:
            return
        if not messagebox.askyesno("清空历史", "删除全部历史会话记录? 当前对话也会清空。"):
            return
        for path in _session_files():
            try:
                os.remove(path)
            except Exception:
                pass
        self.new_session()

    def export_session(self):
        if len(self.history) <= 1:
            self.set_status("当前会话是空的, 没什么可导出的。")
            return
        title = _title_of(self.history)
        path = filedialog.asksaveasfilename(
            title="导出对话为 Markdown",
            defaultextension=".md",
            filetypes=[("Markdown", "*.md"), ("全部文件", "*.*")],
            initialfile=re.sub(r"[\\/:*?\"<>|]", "_", title) + ".md")
        if not path:
            return
        try:
            lines = ["# %s" % title, ""]
            for m in self.history:
                if m.get("role") == "system":
                    continue
                c = m.get("content")
                if isinstance(c, list):
                    c = " ".join(p.get("text", "") for p in c if p.get("type") == "text")
                    if any(p.get("type") == "image_url" for p in m["content"]):
                        c = (c + " [图片]").strip()
                lines.append("## %s" % ("你" if m.get("role") == "user" else "AI 助手"))
                lines.append("")
                lines.append(c or "")
                lines.append("")
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines))
            self.set_status("已导出到 %s。" % os.path.basename(path))
        except Exception as e:
            self.set_status("导出失败: %s" % e)

    def show_long_term_memory(self):
        """长期记忆编辑器：一行一条，保存后下一轮生效。"""
        win = ctk.CTkToplevel(self.root)
        win.title("长期记忆")
        win.geometry("560x520")
        win.configure(fg_color=C_SIDE)
        win.transient(self.root)
        win.grab_set()
        ctk.CTkLabel(win, text="一行一条：本机配置、文件位置、决定、偏好。",
                     font=self._f(12), text_color=C_TEXT).pack(
                         anchor="w", padx=16, pady=(12, 2))
        ctk.CTkLabel(win, text="文件在 %s，也能直接用编辑器改。别写密钥、密码、token。" % MEMORY_FILE,
                     font=self._f(11), text_color=C_MUTED).pack(
                         anchor="w", padx=16, pady=(0, 8))
        box = ctk.CTkTextbox(win, wrap="word", font=self._f(13),
                             text_color=C_TEXT, fg_color=C_PANEL,
                             border_color=C_BORDER, corner_radius=8)
        box.pack(fill="both", expand=True, padx=16, pady=(0, 12))
        box.insert("1.0", self.long_term_memory)
        self._text_copy_bindings(box, readonly=False)

        def save():
            text = box.get("1.0", "end")
            try:
                save_long_term_memory(text)
            except Exception as e:
                messagebox.showerror("长期记忆", "保存失败: %s" % e, parent=win)
                return
            self.long_term_memory = text
            self._refresh_system_in_history()
            self.set_status("长期记忆已保存，下一轮生效。")
            win.destroy()

        btns = ctk.CTkFrame(win, fg_color="transparent")
        btns.pack(fill="x", padx=16, pady=(0, 16))
        ctk.CTkButton(btns, text="保存", command=save, fg_color=C_ACCENT,
                      hover_color=C_ACCENT2, corner_radius=8, width=100).pack(side="left")
        ctk.CTkButton(btns, text="取消", command=win.destroy,
                      fg_color="transparent", text_color=C_MUTED,
                      hover_color=C_HOVER, corner_radius=8, width=80).pack(side="left", padx=(8, 0))

    def show_settings(self):
        win = ctk.CTkToplevel(self.root)
        win.title("设置")
        win.geometry("460x580")
        win.configure(fg_color=C_SIDE)
        win.transient(self.root)
        win.grab_set()

        def row_label(text):
            ctk.CTkLabel(win, text=text, font=self._f(12),
                         text_color=C_TEXT).pack(anchor="w", padx=16, pady=(12, 2))

        row_label("温度 (0.0-2.0, 越低越稳)")
        temp_entry = ctk.CTkEntry(win, fg_color=C_PANEL, border_color=C_BORDER,
                                  text_color=C_TEXT, corner_radius=8)
        temp_entry.pack(fill="x", padx=16)
        temp_entry.insert(0, str(self.settings.get("temperature", 0.2)))

        row_label("最大 token (空 = 不限, 思考多时别设太小)")
        max_entry = ctk.CTkEntry(win, fg_color=C_PANEL, border_color=C_BORDER,
                                 text_color=C_TEXT, corner_radius=8)
        max_entry.pack(fill="x", padx=16)
        mt = self.settings.get("max_tokens")
        max_entry.insert(0, "" if mt is None else str(mt))

        row_label("Top-p (0-1, 越低越集中)")
        topp_entry = ctk.CTkEntry(win, fg_color=C_PANEL, border_color=C_BORDER,
                                  text_color=C_TEXT, corner_radius=8)
        topp_entry.pack(fill="x", padx=16)
        topp_entry.insert(0, str(self.settings.get("top_p", 0.95)))

        row_label("聊天字体大小 (13-20, 默认 16)")
        font_entry = ctk.CTkEntry(win, fg_color=C_PANEL, border_color=C_BORDER,
                                  text_color=C_TEXT, corner_radius=8)
        font_entry.pack(fill="x", padx=16)
        font_entry.insert(0, str(self.settings.get("font_size", 16)))

        row_label("系统提示词 (新会话生效)")
        sys_box = ctk.CTkTextbox(win, height=80, wrap="word",
                                 font=self._f(12), text_color=C_TEXT,
                                 fg_color=C_PANEL, border_color=C_BORDER,
                                 corner_radius=8)
        sys_box.pack(fill="x", padx=16)
        sys_box.insert("1.0", self.settings.get("system", SYSTEM))
        self._text_copy_bindings(sys_box, readonly=False)

        net_var = tk.BooleanVar(value=self.settings.get("tools_enabled", True))
        ctk.CTkSwitch(win, text="联网搜索 / 天气", variable=net_var,
                      font=self._f(12), text_color=C_TEXT,
                      progress_color=C_ACCENT).pack(anchor="w", padx=16, pady=(14, 0))

        memory_var = tk.BooleanVar(value=self.settings.get("memory_enabled", True))
        ctk.CTkSwitch(win, text="记忆（新建会话时带上个会话摘要）", variable=memory_var,
                      font=self._f(12), text_color=C_TEXT,
                      progress_color=C_ACCENT).pack(anchor="w", padx=16, pady=(8, 0))

        agent_var = tk.BooleanVar(value=self.settings.get("agent_enabled", True))
        ctk.CTkSwitch(win, text="本地助手（读文件 / 跑命令 / 查更新）", variable=agent_var,
                      font=self._f(12), text_color=C_TEXT,
                      progress_color=C_ACCENT).pack(anchor="w", padx=16, pady=(8, 0))

        btns = ctk.CTkFrame(win, fg_color="transparent")
        btns.pack(fill="x", padx=16, pady=16)

        def save():
            try:
                t = float(temp_entry.get().strip())
                t = max(0.0, min(2.0, t))
            except Exception:
                messagebox.showerror("设置", "温度填个数字, 比如 0.2。", parent=win)
                return
            raw_max = max_entry.get().strip()
            if raw_max == "":
                mt2 = None
            else:
                try:
                    mt2 = int(raw_max)
                    if mt2 < 128:
                        raise ValueError
                except Exception:
                    messagebox.showerror("设置", "最大 token 填空或者一个不小于 128 的整数。", parent=win)
                    return
            try:
                tp = float(topp_entry.get().strip())
                tp = max(0.0, min(1.0, tp))
            except Exception:
                messagebox.showerror("设置", "Top-p 填个 0 到 1 的数字, 比如 0.95。", parent=win)
                return
            try:
                fs = int(font_entry.get().strip())
                fs = max(13, min(20, fs))
            except Exception:
                messagebox.showerror("设置", "字体大小填个 13 到 20 的整数, 比如 16。", parent=win)
                return
            sys_text = sys_box.get("1.0", "end").strip() or SYSTEM
            self.settings.update({"temperature": t, "max_tokens": mt2,
                                  "top_p": tp, "font_size": fs,
                                  "system": sys_text,
                                  "tools_enabled": net_var.get(),
                                  "memory_enabled": memory_var.get(),
                                  "agent_enabled": agent_var.get()})
            save_settings(self.settings)
            self._refresh_net_badge()
            self._refresh_memory_badge()
            self._refresh_agent_badge()
            self.input_text.configure(font=self._chat_f())
            if not any(m.get("role") == "user" for m in self.history):
                self.history[0] = {"role": "system",
                                   "content": self._system_prompt(sys_text)}
            self.set_status("设置已保存, 下一轮生效。")
            win.destroy()

        def reset():
            self.settings = dict(DEFAULT_SETTINGS)
            save_settings(self.settings)
            self._refresh_net_badge()
            self._refresh_memory_badge()
            self._refresh_agent_badge()
            self.set_status("设置已恢复默认。")
            win.destroy()

        ctk.CTkButton(btns, text="保存", command=save, fg_color=C_ACCENT,
                      hover_color=C_ACCENT2, corner_radius=8, width=100).pack(side="left")
        ctk.CTkButton(btns, text="恢复默认", command=reset,
                      fg_color="transparent", border_width=1, border_color=C_BORDER,
                      text_color=C_MUTED, hover_color=C_HOVER,
                      corner_radius=8, width=100).pack(side="left", padx=(8, 0))
        ctk.CTkButton(btns, text="取消", command=win.destroy,
                      fg_color="transparent", text_color=C_MUTED,
                      hover_color=C_HOVER, corner_radius=8, width=80).pack(side="right")

    # ---------- 发送 / 线程 ----------
    def set_status(self, text):
        self.status_label.configure(text=text)

    def set_busy(self, busy):
        self.busy = busy
        self.send_btn.configure(state="disabled" if busy else "normal")
        self.stop_btn.configure(state="normal" if busy else "disabled")
        if busy:
            self.set_status("思考中…")
        # busy=False 时不改状态栏: 上一条回答/错误已经把状态写好了
        # (之前这里会把刚算出的速度又改回"就绪")

    def _on_enter(self, event):
        if event.state & 0x1:  # Shift+回车 = 换行, 不发送
            return None
        self.send()
        return "break"

    def attach(self):
        # 传图框默认从根目录 / 打开，文件夹只能双击进、不能当图片选，
        # 用户容易卡在 / 里。改成默认打开 home，优先 ~/图片 / ~/Pictures。
        _home = os.path.expanduser("~")
        _start = _home
        for _cand in ("图片", "Pictures", "下載", "Downloads"):
            _p = os.path.join(_home, _cand)
            if os.path.isdir(_p):
                _start = _p
                break
        path = filedialog.askopenfilename(
            title="选择图片",
            initialdir=_start,
            filetypes=[("图片", "*.png *.jpg *.jpeg *.gif *.webp *.bmp"),
                       ("全部文件", "*.*")])
        if not path:
            return
        try:
            size = os.path.getsize(path)
            if size > 10 * 1024 * 1024:
                self.append_status("图片超过 10MB, 换张小一点的。")
                return
            with open(path, "rb") as f:
                data = f.read()
            ext = os.path.splitext(path)[1].lower()
            self.image_b64 = base64.b64encode(data).decode()
            self.image_mime = MIME_BY_EXT.get(ext, "image/jpeg")
            self.image_path = path
            self.image_label.configure(
                text="已选: %s (%.1f MB)" % (os.path.basename(path), size / 1048576))
        except Exception as e:
            self.append_status("读图片失败: %s" % e)

    def clear_image(self):
        self.image_path = None
        self.image_b64 = None
        self.image_mime = None
        self.image_label.configure(text="")

    def send(self):
        if self.busy:
            return
        q = self.input_text.get("1.0", "end").strip()
        if not q and not self.image_path:
            return
        if self.image_b64:
            content = [{"type": "text", "text": q or "请看这张图"},
                       {"type": "image_url",
                        "image_url": {"url": "data:%s;base64,%s" % (self.image_mime, self.image_b64)}}]
            disp = (q + "  " if q else "") + "[图片: %s]" % os.path.basename(self.image_path)
        else:
            content = q
            disp = q
        self._refresh_system_in_history()
        self.history.append({"role": "user", "content": content})
        self.append_user(disp)
        self.input_text.delete("1.0", "end")
        self.clear_image()
        self.title_label.configure(text=_title_of(self.history))
        self.set_busy(True)
        self._turn_id += 1
        tid = self._turn_id
        threading.Thread(target=self.worker,
                         args=(tid, list(self.history)), daemon=True).start()

    def stop(self):
        """停止当前这轮: 让旧轮次的号失效, 它再回来的结果会被丢弃。"""
        if not self.busy:
            return
        self._turn_id += 1
        self.set_busy(False)
        self.set_status("已停止。")
        self.append_status("[已停止]")

    def regenerate(self):
        """去掉最后一条助手回答, 按最后一条用户消息重新跑一轮。"""
        if self.busy:
            return
        while (self.history and self.history[-1].get("role") == "assistant"
               and not str(self.history[-1].get("content") or "").startswith(SUMMARY_PREFIX)):
            self.history.pop()
        if not self.history or self.history[-1].get("role") != "user":
            return
        self._render_history()
        self.set_busy(True)
        self._turn_id += 1
        tid = self._turn_id
        threading.Thread(target=self.worker,
                         args=(tid, list(self.history)), daemon=True).start()

    def worker(self, tid, history_snapshot):
        def on_status(s):
            self.queue.put((tid, "status", s))
        answer, err, info = run_turn(
            self.base_url, self.model, history_snapshot, on_status=on_status,
            enable_tools=self.settings.get("tools_enabled", True),
            temperature=self.settings.get("temperature", 0.2),
            max_tokens=self.settings.get("max_tokens", 4096),
            top_p=self.settings.get("top_p", 0.95),
            agent_enabled=self.settings.get("agent_enabled", True))
        if err:
            self.queue.put((tid, "error", err))
        else:
            self.queue.put((tid, "answer", (answer, info)))
        self.queue.put((tid, "done", None))

    def poll(self):
        try:
            while True:
                tid, kind, payload = self.queue.get_nowait()
                if tid != self._turn_id:
                    continue  # 已停止的旧轮次, 结果丢弃
                if kind == "status":
                    if payload.startswith("[思考]"):
                        self.append_thinking(payload[len("[思考] "):])
                    else:
                        self.append_status(payload)
                        self.set_status(payload)
                elif kind == "answer":
                    text, info = payload
                    self.append_model(text)
                    self.history.append({"role": "assistant", "content": text})
                    self._save_session()
                    self.refresh_history_list()
                    if info:
                        self.set_status("已生成 %d tokens · 约 %.1f tok/s · 用时 %.1f 秒" % (
                            info["tokens"], info["tok_s"], info["seconds"]))
                    else:
                        self.set_status("就绪: %s" % self.model)
                elif kind == "error":
                    self.append_status("出错: " + payload)
                    self.set_status("出错了, 见上面。")
                    if self.history and self.history[-1].get("role") == "user":
                        self.history.pop()
                elif kind == "summary":
                    if payload:
                        summary = SUMMARY_PREFIX + "\n" + payload
                        self.append_model(summary)
                        self.history.append({"role": "assistant", "content": summary})
                        self._save_session()
                        self.refresh_history_list()
                        self.set_status("已把上个会话的摘要带过来了。")
                    else:
                        self.append_status("摘要没拿到, 新会话是空的。")
                        self.set_status("新会话 (摘要失败)。")
                elif kind == "done":
                    self.set_busy(False)
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def on_close(self):
        self._save_session()
        try:
            self.root.destroy()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://127.0.0.1:11436/v1")
    ap.add_argument("--model", default=None)
    ap.add_argument("--selftest", action="store_true",
                    help="自检工具执行器 (不连模型、不联网、不升级)")
    args = ap.parse_args()

    if args.selftest:
        passed, failed, lines = run_selftest()
        print("\n".join(lines))
        print("自检：%d 通过 / %d 失败" % (passed, failed))
        return 0 if failed == 0 else 1

    try:
        import customtkinter  # noqa: F401
    except ImportError:
        print("没有装 customtkinter, 先跑: pip install customtkinter --break-system-packages")
        return 1

    model = args.model or discover_model(args.base_url)
    if not model:
        print("连不上 %s, 先确认桥/模型在跑 (bash ~/start-qwen38.sh)." % args.base_url)
        return 1

    root = ctk.CTk()
    ChatGUI(root, args.base_url, model)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
