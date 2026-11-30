"""Tool registry + PTES stage tags (v0.4).

The career platform's tool chain grows to 30 tools across
Web / intranet / WiFi / Android; every tool is registered in
one shape so a later module (Web, Android) plugs in the same
way instead of inventing its own list. This registry is the
WiFi module's registration: the tools this platform actually
calls, each with its command, version probe, PTES stage and
action level (green = read-only recon, yellow = needs the
per-item human confirm, red = forbidden — none here).

AI tool calls are validated against this registry as well as
against ai_bridge.DECLARED_TOOLS: an AI-called name that has
no registry entry is refused, never guessed into a command.

PTES stage tags (from ptes-platform-mapping.md): every task
carries its PTES stage. WiFi attack tasks (WPS / handshake /
PMKID) are stage 5 利用; live scan is stage 2 情报收集;
report export is stage 7 报告. ATT&CK technique numbers are
NOT invented here — the attck field stays '待填' until it is
filled from the methodology lists (MITRE ATT&CK ingestion).
"""
from __future__ import annotations

import shutil

PTES_STAGES = {
    "ptes-1-pre": "1. 前期沟通 Pre-engagement",
    "ptes-2-intel": "2. 情报收集 Intelligence Gathering",
    "ptes-3-threat": "3. 威胁建模 Threat Modelling",
    "ptes-4-vuln": "4. 漏洞分析 Vulnerability Analysis",
    "ptes-5-exploit": "5. 利用 Exploitation",
    "ptes-6-post": "6. 后渗透 Post-Exploitation",
    "ptes-7-report": "7. 报告 Reporting",
}

# method name (as stored in TaskStore) -> PTES stage
METHOD_TO_PTES = {
    "WPS": "ptes-5-exploit",
    "WPS -p（已知 PIN）": "ptes-5-exploit",
    "握手+hashcat": "ptes-5-exploit",
    "PMKID": "ptes-5-exploit",
    "实时扫描": "ptes-2-intel",
    "scan": "ptes-2-intel",
    "报告": "ptes-7-report",
}

TOOLS = {
    "airodump-ng": {
        "command": "airodump-ng", "version_arg": "--version",
        "domain": "wifi", "ptes_stage": "ptes-2-intel", "level": "green",
        "purpose": "扫描 AP 与连接设备（只读侦察）",
    },
    "aireplay-ng": {
        "command": "aireplay-ng", "version_arg": "--version",
        "domain": "wifi", "ptes_stage": "ptes-5-exploit", "level": "yellow",
        "purpose": "deauth（广播 / 按设备），只对约定目标",
    },
    "reaver": {
        "command": "reaver", "version_arg": "--version",
        "domain": "wifi", "ptes_stage": "ptes-5-exploit", "level": "yellow",
        "purpose": "WPS Pixie-Dust / -p 已知 PIN（只对约定目标）",
    },
    "hashcat": {
        "command": "hashcat", "version_arg": "--version",
        "domain": "wifi", "ptes_stage": "ptes-5-exploit", "level": "yellow",
        "purpose": "离线破解 .hc22000（sage.policy.txt；绝不重跑 rockyou）",
    },
    "hcxdumptool": {
        "command": "hcxdumptool", "version_arg": "--version",
        "domain": "wifi", "ptes_stage": "ptes-5-exploit", "level": "yellow",
        "purpose": "PMKID 抓包（只对约定目标）",
    },
    "hcxpcapngtool": {
        "command": "hcxpcapngtool", "version_arg": "--version",
        "domain": "wifi", "ptes_stage": "ptes-5-exploit", "level": "green",
        "purpose": "PMKID .pcapng 转 .hc22000（本地转换）",
    },
}

# AI tool name -> registry tool (None = no subprocess behind it).
AI_TOOL_TO_REGISTRY = {
    "scan_targets": "airodump-ng",
    "start_wps_attack": "reaver",
    "start_wps_pin_attack": "reaver",
    "capture_handshake": "airodump-ng",
    "run_hashcat": "hashcat",
    "stop_task": None,
    "get_task_status": None,
    "read_log": None,
    "query_kb": None,
}


def ptes_stage_for_method(method: str) -> str:
    """PTES stage for a task method; '' when the method is unknown
    (never guessed — the caller records it as unset)."""
    return METHOD_TO_PTES.get((method or "").strip(), "")


def ptes_stage_name(stage: str) -> str:
    return PTES_STAGES.get(stage, stage or "未标注")


def get_tool(name: str) -> dict | None:
    return TOOLS.get(name)


def list_tools(domain: str | None = None) -> list[dict]:
    out = []
    for name, info in TOOLS.items():
        if domain and info["domain"] != domain:
            continue
        out.append({"name": name, **info})
    return out


def tool_available(name: str) -> bool:
    """Is the tool installed (PATH lookup only — no execution)?"""
    info = TOOLS.get(name)
    if info is None:
        return False
    return shutil.which(info["command"]) is not None
