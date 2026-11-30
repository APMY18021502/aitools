#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
30 工具库（tool_library.py）

依据：2026-11-16 职业需求调研第 6.1 节，工具表逐项照抄，
不另加、不重分组。结构 6 + 7 + 7 + 4 + 2 + 4 = 30：
  基础 / 侦察 / 扫描（6）、Web（7）、内网 / AD（7）、
  WiFi（4）、密码 / 凭证（2）、Android（4）。
Android 的 adb / Android Studio 模拟器是必备前置，不占名额；
Frida 的 objection 是其工作流封装，不另占名额。
分级：T0 必精只认调研点名的六个（Nmap、Burp、BloodHound、
Frida、Aircrack-ng、Hashcat），其余不编 T1/T2，写明待实测定。
刻意不列入 30 的，一律不在库里：Cobalt Strike、商业 EDR/SIEM、
任何自动 getshell 一键工具。

每张工具卡片：用途 / 适用场景 / 禁用场景 / PTES 阶段 /
ATT&CK 战术 / 掌握状态。掌握状态默认“未练”，只在自有靶场
跑完“侦察 -> 发现 -> 验证 -> 写发现 -> 复测”全流程后才能改，
改时必须写说明和日期；只会跑 --help 不算会。
本模块不安装工具、不运行工具，只做卡片和掌握记录。

存储：标准库 JSON 文件（默认与本文件同目录的 tool_mastery.json，
只存掌握状态；工具表本身是代码里的固定表，不靠文件改）。

用法：
  python3 tool_library.py selftest        # 自检
"""

from __future__ import annotations

import json
import re
import sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
MASTERY_VALUES = ("未练", "练过", "精通")

# 类别 -> PTES 阶段 / ATT&CK 战术（按方法论模块的对应关系，不硬套单项）。
CATEGORY_META = {
    "基础/侦察/扫描": {"ptes": "ptes-2-intel 情报收集",
                       "tactic": "TA0043 侦察"},
    "Web": {"ptes": "ptes-4-vuln 漏洞分析",
            "tactic": "TA0001 初始访问"},
    "内网/AD": {"ptes": "ptes-5-exploit 利用",
                "tactic": "TA0006 凭证访问 / TA0008 横向移动"},
    "WiFi": {"ptes": "ptes-2-intel 情报收集 / ptes-5-exploit 利用",
             "tactic": "TA0043 侦察 / TA0001 初始访问"},
    "密码/凭证": {"ptes": "ptes-5-exploit 利用",
                  "tactic": "TA0006 凭证访问"},
    "Android": {"ptes": "ptes-4-vuln 漏洞分析",
                "tactic": "TA0001 初始访问"},
}

# 工具表：名称 / 类别 / 用途（调研第 6.1 节角色栏原话）/
# 适用场景 / 禁用场景 / 分级。顺序与调研表一致。
TOOLS = [
    # 基础 / 侦察 / 扫描（6）
    {"name": "Nmap", "category": "基础/侦察/扫描",
     "purpose": "端口与服务发现、版本与 OS 指纹、NSE 脚本",
     "use_when": "每个项目必开，先精通它",
     "not_when": "范围外目标、未授权网段",
     "tier": "T0 必精"},
    {"name": "Wireshark / tshark", "category": "基础/侦察/扫描",
     "purpose": "流量抓包与协议分析、取证",
     "use_when": "要看清实际发了什么、回了什么时",
     "not_when": "只凭抓包结论写发现，不验证",
     "tier": "待实测定"},
    {"name": "Metasploit Framework", "category": "基础/侦察/扫描",
     "purpose": "已知漏洞的验证性利用（非“扫射”）",
     "use_when": "验证已知漏洞是否存在，只做到证明为止",
     "not_when": "扫射式利用、未授权目标",
     "tier": "待实测定"},
    {"name": "Amass / subfinder", "category": "基础/侦察/扫描",
     "purpose": "子域名与资产发现",
     "use_when": "摸清授权范围内的资产面",
     "not_when": "范围外域名、未授权资产",
     "tier": "待实测定"},
    {"name": "httpx", "category": "基础/侦察/扫描",
     "purpose": "存活探测与 Web 服务指纹批量处理",
     "use_when": "批量确认授权资产是否存活",
     "not_when": "高并发打未授权目标",
     "tier": "待实测定"},
    {"name": "Nuclei", "category": "基础/侦察/扫描",
     "purpose": "模板化已知问题扫描（须人工验证）",
     "use_when": "模板化筛查，模板版本锁定",
     "not_when": "把模板输出直接当发现写进报告",
     "tier": "待实测定"},
    # Web（7）
    {"name": "Burp Suite", "category": "Web",
     "purpose": "拦截代理 + Repeater/Intruder/Scanner；手动 Web 测试的事实标准",
     "use_when": "手动 Web 测试，改请求、重放、比对响应",
     "not_when": "Community 版 Intruder 受限时硬凑结果",
     "tier": "T0 必精"},
    {"name": "OWASP ZAP", "category": "Web",
     "purpose": "免费代理与 DAST 扫描；Burp 的开源对照",
     "use_when": "免费对照扫描、Burp 之外的第二意见",
     "not_when": "把自动扫描输出直接当发现",
     "tier": "待实测定"},
    {"name": "ffuf", "category": "Web",
     "purpose": "高速 Web fuzzing（目录/参数/虚拟主机）",
     "use_when": "目录、参数、虚拟主机的高速 fuzzing",
     "not_when": "未授权站点、无速率控制地打生产",
     "tier": "待实测定"},
    {"name": "sqlmap", "category": "Web",
     "purpose": "SQL 注入的检测与验证性利用（须限定范围）",
     "use_when": "验证 SQL 注入，范围限定、只做到证明",
     "not_when": "拖整库、写生产数据库",
     "tier": "待实测定"},
    {"name": "Dalfox", "category": "Web",
     "purpose": "XSS 检测与验证",
     "use_when": "验证 XSS 是否可触发",
     "not_when": "向他人浏览器投递 payload",
     "tier": "待实测定"},
    {"name": "Nikto", "category": "Web",
     "purpose": "Web 服务器基础配置检查",
     "use_when": "基础配置 hygiene 参考",
     "not_when": "只凭它下严重结论",
     "tier": "待实测定"},
    {"name": "mitmproxy", "category": "Web",
     "purpose": "API/移动后端流量的拦截与改写",
     "use_when": "看 API、移动后端实际发了什么",
     "not_when": "拦截他人流量、未授权后端",
     "tier": "待实测定"},
    # 内网 / AD（7）
    {"name": "BloodHound + SharpHound", "category": "内网/AD",
     "purpose": "图化 AD 攻击路径（从普通用户到域管的最短路径）",
     "use_when": "理清 AD 里从普通用户到域管的路径",
     "not_when": "未授权域、生产域控上直接跑收集器",
     "tier": "T0 必精"},
    {"name": "Impacket", "category": "内网/AD",
     "purpose": "Python 协议工具集（secretsdump、psexec、GetUserSPNs 等）",
     "use_when": "协议层验证、按需取单个结果",
     "not_when": "批量扫射、未授权主机",
     "tier": "待实测定"},
    {"name": "NetExec", "category": "内网/AD",
     "purpose": "多主机协议横扫（喷洒、哈希校验、命令执行）",
     "use_when": "授权内网多主机协议核查",
     "not_when": "未授权网段、无差别横扫",
     "tier": "待实测定"},
    {"name": "Mimikatz / pypykatz", "category": "内网/AD",
     "purpose": "LSASS 凭证提取、Pass-the-Hash/Ticket、DCSync、金票",
     "use_when": "授权实验室内验证凭证类问题",
     "not_when": "现代 EDR 环境下硬用、不懂 LotL 替代时直接上生产",
     "tier": "待实测定"},
    {"name": "Rubeus", "category": "内网/AD",
     "purpose": "Windows 原生 Kerberos 工具（roasting、票据操作）",
     "use_when": "Kerberos 相关验证",
     "not_when": "未授权域、票据滥用",
     "tier": "待实测定"},
    {"name": "Certipy", "category": "内网/AD",
     "purpose": "ADCS 证书服务滥用（ESC1–ESC8）枚举与利用",
     "use_when": "枚举 ADCS 证书模板问题",
     "not_when": "未授权证书服务、签发真实证书",
     "tier": "待实测定"},
    {"name": "Responder", "category": "内网/AD",
     "purpose": "LLMNR/NBT-NS 欺骗与凭证捕获（实验室内）",
     "use_when": "仅授权网络、实验室内",
     "not_when": "授权网络之外、真实办公网",
     "tier": "待实测定"},
    # WiFi（4）
    {"name": "Aircrack-ng 套件", "category": "WiFi",
     "purpose": "无线审计（抓包、握手、破解、注入测试）",
     "use_when": "授权 WiFi 审计，须支持 monitor mode 的网卡",
     "not_when": "未授权 AP、他人网络",
     "tier": "T0 必精"},
    {"name": "hcxtools / hcxdumptool", "category": "WiFi",
     "purpose": "PMKID 与 WPA3-SAE 握手捕获与转换（hashcat mode 22000）",
     "use_when": "PMKID 与 WPA3-SAE 握手捕获",
     "not_when": "未授权 AP",
     "tier": "待实测定"},
    {"name": "Wifite / Wifite2", "category": "WiFi",
     "purpose": "无线审计自动化（扫描→抓包→破解）",
     "use_when": "授权无线审计的自动化流程",
     "not_when": "自动化不等于可直接用于客户，须严控范围",
     "tier": "待实测定"},
    {"name": "Kismet", "category": "WiFi",
     "purpose": "无线侦察与 rogue AP 发现",
     "use_when": "无线侦察、发现 rogue AP",
     "not_when": "未授权空口抓包当结论",
     "tier": "待实测定"},
    # 密码 / 凭证（2）
    {"name": "Hashcat", "category": "密码/凭证",
     "purpose": "GPU 密码/哈希审计",
     "use_when": "授权拿到的哈希做密码审计",
     "not_when": "他人密码、未授权哈希",
     "tier": "T0 必精"},
    {"name": "John the Ripper", "category": "密码/凭证",
     "purpose": "密码审计（经典）",
     "use_when": "经典密码审计对照",
     "not_when": "他人密码、未授权哈希",
     "tier": "待实测定"},
    # Android（4）
    {"name": "MobSF", "category": "Android",
     "purpose": "静态+动态自动化首过（APK/IPA）",
     "use_when": "APK/IPA 静态+动态首过筛查",
     "not_when": "把首过输出直接当发现",
     "tier": "待实测定"},
    {"name": "jadx", "category": "Android",
     "purpose": "APK 反编译到 Java",
     "use_when": "看 APK 里实际做了什么",
     "not_when": "他人应用的商业代码外传",
     "tier": "待实测定"},
    {"name": "apktool", "category": "Android",
     "purpose": "APK 解包/重打包",
     "use_when": "授权应用测试时的解包与重打包",
     "not_when": "未授权应用、重打包后分发",
     "tier": "待实测定"},
    {"name": "Frida", "category": "Android",
     "purpose": "运行时插桩：hook 函数、绕过证书 pinning/root 检测、内存读取",
     "use_when": "运行时插桩验证；objection 作其工作流封装，不另占名额",
     "not_when": "他人设备、未授权应用",
     "tier": "T0 必精"},
]

# 刻意不列入 30 的（调研原话）：库里绝不能出现这些。
FORBIDDEN = ("cobalt strike", "商业 edr", "商业 siem", "edr", "siem",
             "getshell", "一键")
GROUP_COUNTS = {"基础/侦察/扫描": 6, "Web": 7, "内网/AD": 7,
                "WiFi": 4, "密码/凭证": 2, "Android": 4}


class ToolLibraryError(Exception):
    """工具库拒绝操作。message 可直接显示给操作者。"""


def _mastery_path(data_dir: Path | None = None) -> Path:
    base = Path(data_dir) if data_dir else HERE
    return base / "tool_mastery.json"


def _load_mastery(data_dir: Path | None = None) -> dict:
    path = _mastery_path(data_dir)
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _save_mastery(data: dict, data_dir: Path | None = None) -> None:
    path = _mastery_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    tmp.replace(path)


def tool_card(name: str, data_dir: Path | None = None) -> dict:
    tool = next((t for t in TOOLS if t["name"] == name), None)
    if tool is None:
        raise ToolLibraryError(f"库里没有这个工具：{name!r}。")
    meta = CATEGORY_META[tool["category"]]
    mastery = _load_mastery(data_dir).get(name, {})
    return {**tool, "ptes_stage": meta["ptes"], "attack_tactic": meta["tactic"],
            "mastery": mastery.get("status", "未练"),
            "mastery_note": mastery.get("note", ""),
            "mastery_date": mastery.get("date", "")}


def list_tools(category: str = "", data_dir: Path | None = None) -> list[dict]:
    tools = TOOLS if not category else [t for t in TOOLS
                                        if t["category"] == category]
    return [tool_card(t["name"], data_dir) for t in tools]


def get_tool(name: str, data_dir: Path | None = None) -> dict:
    return tool_card(name, data_dir)


def search(keyword: str, data_dir: Path | None = None) -> list[dict]:
    keyword = (keyword or "").strip()
    if not keyword:
        return []
    hits = [t for t in TOOLS
            if keyword in t["name"] or keyword in t["purpose"]
            or keyword in t["category"]]
    return [tool_card(t["name"], data_dir) for t in hits]


def set_mastery(name: str, status: str, note: str, *,
                when: str = "", data_dir: Path | None = None) -> dict:
    """改掌握状态：必须写说明和日期；只会跑 --help 不算会，
    说明须写清在哪个自有靶场跑完了全流程。"""
    tool_card(name, data_dir)  # 库里没有就拒绝
    if status not in MASTERY_VALUES:
        raise ToolLibraryError(
            f"掌握状态不对：{status!r}，只分未练 / 练过 / 精通。")
    note = (note or "").strip()
    if len(note) < 4:
        raise ToolLibraryError(
            "改掌握状态必须写说明：哪个自有靶场、跑完了哪一步全流程，"
            "不能只写“会了”。")
    when = (when or "").strip() or date.today().isoformat()
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", when):
        raise ToolLibraryError(f"日期格式不对：{when!r}，应如 2026-11-29。")
    data = _load_mastery(data_dir)
    data[name] = {"status": status, "note": note, "date": when}
    _save_mastery(data, data_dir)
    return tool_card(name, data_dir)


def group_counts() -> dict:
    counts: dict[str, int] = {}
    for t in TOOLS:
        counts[t["category"]] = counts.get(t["category"], 0) + 1
    return counts


def cmd_selftest() -> int:
    import tempfile

    passed = 0
    failed = 0

    def check(name: str, cond: bool) -> None:
        nonlocal passed, failed
        print(("  PASS  " if cond else "  FAIL  ") + name)
        if cond:
            passed += 1
        else:
            failed += 1

    check("工具总数正好 30", len(TOOLS) == 30)
    check("分组 6+7+7+4+2+4", group_counts() == GROUP_COUNTS)
    check("工具名不重复", len({t["name"] for t in TOOLS}) == 30)
    check("每工具都有用途", all(t["purpose"] for t in TOOLS))
    check("每工具都有适用/禁用场景",
          all(t["use_when"] and t["not_when"] for t in TOOLS))
    t0 = sorted(t["name"] for t in TOOLS if t["tier"] == "T0 必精")
    check("T0 必精正好六个",
          t0 == sorted(["Nmap", "Burp Suite", "BloodHound + SharpHound",
                        "Frida", "Aircrack-ng 套件", "Hashcat"]))
    low = " ".join(t["name"] + " " + t["purpose"] for t in TOOLS).lower()
    check("库里没有 Cobalt Strike", "cobalt strike" not in low)
    check("库里没有商业 EDR/SIEM",
          "edr" not in low and "siem" not in low)
    check("库里没有一键 getshell",
          "getshell" not in low and "一键" not in low)
    check("adb 不占名额",
          not any(t["name"] == "adb" for t in TOOLS))
    check("objection 不另占名额",
          not any(t["name"] == "objection" for t in TOOLS))
    check("检索 Nmap 查到", len(search("Nmap")) == 1)
    check("检索查不到返回空", search("不存在的工具xyz") == [])
    check("空检索返回空", search("") == [])
    check("默认掌握全是未练",
          all(t["mastery"] == "未练" for t in list_tools()))
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        try:
            set_mastery("Nmap", "精通", "", data_dir=td)
            check("改掌握须写说明", False)
        except ToolLibraryError:
            check("改掌握须写说明", True)
        card = set_mastery("Nmap", "练过", "自有靶场跑完侦察到复测",
                           when="2026-11-29", data_dir=td)
        check("写说明后可改掌握", card["mastery"] == "练过")
        check("掌握记录带日期", card["mastery_date"] == "2026-11-29")
        try:
            set_mastery("Cobalt Strike", "精通", "靶场练过", data_dir=td)
            check("库外工具改掌握被拒", False)
        except ToolLibraryError:
            check("库外工具改掌握被拒", True)
        check("分类筛选 Web 7 个",
              len(list_tools("Web", td)) == 7)
        check("卡片含 PTES 与 ATT&CK 对应",
              "ptes_stage" in card and "attack_tactic" in card)

    print(f"自检：{passed}/{passed + failed} 通过。")
    print("未覆盖：真实靶场演练后的掌握认定（自检用构造说明）；"
          "工具安装与执行（本模块不安装、不运行工具）。")
    return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["selftest"]:
        return cmd_selftest()
    print("用法：python3 tool_library.py selftest")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
