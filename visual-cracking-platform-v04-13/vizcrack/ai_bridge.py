"""Local AI client — advisory only, never the executor.

Routes (local only, exam is offline):
  1. Bridge  http://127.0.0.1:11436  (Strata 8080 upstream, Qwen3.8 SC117)
  2. Fallback Ollama http://127.0.0.1:11434, model local:latest (Qwen2.5)

The bridge never executes tools itself — it forwards / normalises
tool_calls. This platform's Python is the executor and the approval
boundary: before executing any AI-called tool it validates the
target against the scope whitelist. AI cannot override the scope
gate or the one-click stop. (No 8-min stop exists on this platform
— correction 2026-11-20 13:53 — so there is nothing of that kind
for AI to override either.)

Declared tools (AI may call these names only):
  scan_targets, start_wps_attack, start_wps_pin_attack,
  capture_handshake, run_hashcat,
  stop_task, get_task_status, read_log, query_kb.
Reserved, unwired: web_scan, web_test, sqli_scan, xss_scan,
file_upload_scan (see web/stub.py) — refused by validate_tool_call.

v0.4.11: start_wps_pin_attack is declared and validated exactly
like start_wps_attack (same scope gate, lock, authorization),
BUT it is validation-only: no executor exists in the GUI for ANY
attack tool, and the PIN must be entered by a human in the masked
dialog — an AI-supplied PIN in args is refused outright.

v0.4: every AI-called tool is also checked against the tool
registry (vizcrack/tools.py) — a name with no registry entry is
refused, never guessed into a command. Attack tools additionally
require a valid authorization (scope.authorization_ok()) and a
non-locked Kill Switch; stop_task is always allowed.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

from .tools import AI_TOOL_TO_REGISTRY

BRIDGE_URL = "http://127.0.0.1:11436"
OLLAMA_URL = "http://127.0.0.1:11434"
BRIDGE_MODEL = "qwen3.8-sc117"
OLLAMA_MODEL = "local:latest"
TIMEOUT_S = 30

DECLARED_TOOLS = [
    "scan_targets", "start_wps_attack", "start_wps_pin_attack",
    "capture_handshake", "run_hashcat",
    "stop_task", "get_task_status", "read_log", "query_kb",
]
RESERVED_TOOLS = ("web_scan", "web_test", "sqli_scan", "xss_scan",
                  "file_upload_scan")  # unwired, see web/stub.py


def _post(url: str, payload: dict, timeout: int = TIMEOUT_S) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def diagnose(scan_summary: str, log_tail: str = "") -> dict:
    """Ask the local model for a one-sentence diagnosis + next step.

    Returns {'ok': bool, 'diagnosis': str, 'via': 'bridge'|'ollama'|'none'}.
    Never raises on a missing model — the GUI shows 'AI 未连接'.
    Prompt forces one sentence, in Chinese, no tool execution.
    """
    prompt = (
        "你是本地破解平台的分析助手，只给一句话诊断和一句话下一步建议，"
        "不要执行任何操作，不要编造不存在的目标。\n"
        f"扫描摘要：{scan_summary}\n日志尾部：{log_tail}\n"
        "格式：诊断：……；下一步：……"
    )
    # Bridge first (OpenAI-compatible chat endpoint).
    try:
        data = _post(f"{BRIDGE_URL}/v1/chat/completions", {
            "model": BRIDGE_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2, "max_tokens": 500,
        })
        text = data["choices"][0]["message"]["content"].strip()
        return {"ok": True, "diagnosis": text, "via": "bridge"}
    except Exception:
        pass
    try:
        data = _post(f"{OLLAMA_URL}/api/chat", {
            "model": OLLAMA_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": 500},
        })
        text = data["message"]["content"].strip()
        return {"ok": True, "diagnosis": text, "via": "ollama"}
    except Exception as exc:
        return {"ok": False, "diagnosis": f"AI 未连接：{exc}", "via": "none"}


def check_ai_available() -> tuple[bool, str]:
    """Lightweight availability probe for the pre-flight checklist."""
    for base, label in ((BRIDGE_URL, "bridge"), (OLLAMA_URL, "ollama")):
        try:
            with urllib.request.urlopen(base, timeout=3) as resp:
                if resp.status < 500:
                    return True, label
        except Exception:
            continue
    return False, "none"


def diagnose_task(task: dict, log_tail: str = "") -> dict:
    """Per-task diagnosis (v0.2): task summary + its own log tail."""
    if not task:
        return {"ok": False, "diagnosis": "任务不存在", "via": "none"}
    summary = (
        f"任务 #{task.get('id')} {task.get('ssid')} {task.get('bssid')} "
        f"信道 {task.get('channel')} 状态 {task.get('state')} "
        f"方法 {task.get('method')} 进度 {task.get('progress', 0)}% "
        f"速度 {task.get('speed', '')} 握手文件 {task.get('handshake_file', '')} "
        f"失败原因 {task.get('fail_reason', '')} 下一步 {task.get('next_step', '')}"
    )
    return diagnose(summary, log_tail=log_tail)


def parse_tool_calls(text: str) -> list[dict]:
    """Parse a model reply for tool calls (v0.2, pure, testable).

    Accepted forms (both are text, never executed here):
      {"tool": "scan_targets", "args": {...}}
      ```json {"tool": "run_hashcat", "args": {"bssid": "..."}} ```
      tool: start_wps_attack args: {"bssid": "..."}
    Returns [{'tool': str, 'args': dict}] in order; unknown/malformed
    lines are ignored (never guessed into a call).
    """
    found: list[dict] = []
    if not text:
        return found
    # JSON objects containing a "tool" key, with or without fences.
    # Scan every '{' with JSONDecoder.raw_decode so nested args
    # objects (e.g. {"bssid": "..."}) parse correctly.
    decoder = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            obj, _end = decoder.raw_decode(text[i:])
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict) and isinstance(obj.get("tool"), str):
            args = obj.get("args") or obj.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except (json.JSONDecodeError, ValueError):
                    args = {}
            if isinstance(args, dict):
                found.append({"tool": obj["tool"], "args": args})
    if found:
        return found
    m = re.search(r"tool\s*:\s*([a-z_]+)", text)
    if m:
        args: dict = {}
        am = re.search(r"args\s*:\s*(\{[^}]*\})", text)
        if am:
            try:
                args = json.loads(am.group(1))
            except (json.JSONDecodeError, ValueError):
                args = {}
        found.append({"tool": m.group(1), "args": args})
    return found


def validate_tool_call(tool: str, args: dict, scope, locked: bool = False) -> tuple[bool, str]:
    """Approval boundary for AI-called tools. Returns (allowed, reason).

    Order: reserved/unwired -> unknown name -> Kill Switch lock
    (attack tools only; stop_task always allowed) -> registry
    entry -> authorization (attack tools) -> scope whitelist.
    """
    if tool in RESERVED_TOOLS:
        return False, f"工具 {tool} 未接线（Web 预留），拒绝执行"
    if tool not in DECLARED_TOOLS:
        return False, f"未知工具 {tool}，拒绝执行"
    if tool == "stop_task":
        return True, "一键停止始终允许"
    if tool in AI_TOOL_TO_REGISTRY and AI_TOOL_TO_REGISTRY[tool] is None:
        pass  # read-only tool with no subprocess behind it
    elif AI_TOOL_TO_REGISTRY.get(tool) is None:
        return False, f"工具 {tool} 不在工具注册表里，拒绝执行"
    if locked and tool in ("start_wps_attack", "start_wps_pin_attack",
                           "capture_handshake", "run_hashcat",
                           "scan_targets"):
        return False, "Kill Switch 已锁定：先解除锁定才能执行主动动作"
    bssid = (args or {}).get("bssid", "")
    ssid = (args or {}).get("ssid", "")
    if tool == "start_wps_pin_attack" and (args or {}).get("pin"):
        # v0.4.11: the PIN is human-only, via the masked dialog.
        # An AI-supplied PIN would break that rule at the boundary.
        return False, "WPS -p 的 PIN 只能由人经掩码对话框输入，AI 不可提供 PIN"
    if tool in ("start_wps_attack", "start_wps_pin_attack",
                "capture_handshake", "run_hashcat"):
        if not bssid and not ssid:
            return False, "缺少目标 SSID/BSSID，拒绝执行"
        auth_ok = getattr(scope, "authorization_ok", None)
        if callable(auth_ok) and not auth_ok():
            return False, f"授权校验未通过，拒绝执行：{getattr(scope, 'auth_reason', '')}"
        ok, reason = scope.check(ssid=ssid, bssid=bssid)
        return ok, reason
    return True, "允许（只读类工具）"


def run_tool_call_loop(reply_text: str, scope, executor=None,
                       locked: bool = False) -> list[dict]:
    """Real tool-call loop skeleton (v0.2).

    Parse the model reply, validate EVERY call via validate_tool_call(),
    and only then — if `executor` is provided — call
    executor(tool, args) for allowed calls. The executor is platform
    Python; AI is advisory only and cannot override the scope gate
    or the one-click stop. With executor=None this is validation-only
    (safe for tests / dry runs). Returns per-call results.
    """
    results = []
    for call in parse_tool_calls(reply_text):
        tool, args = call["tool"], call["args"]
        allowed, reason = validate_tool_call(tool, args, scope, locked=locked)
        result = None
        if allowed and executor is not None:
            try:
                result = executor(tool, args)
            except Exception as exc:  # executor failure is not a pass
                allowed, reason = False, f"执行失败：{exc}"
        results.append({"tool": tool, "args": args, "allowed": allowed,
                        "reason": reason, "result": result})
    return results
