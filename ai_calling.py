#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AI 调用（ai_calling.py）——本地模型真的调起来

依据（不另发明规则）：
  - 共用核心设计：Kill Switch 最高优先；整场批准只活在审检进程
    内存里，别的进程读不到，所以本模块要求操作者在本窗口里显式
    登记注册码序号，只在本进程有效，关窗口就失效；审计七类事件
    进哈希链底账，注册码全文、口令原文永不进日志。
  - 攻击循环（attack_loop.py）：绿/黄/红三级；黄灯逐项由人批准；
    结果只能由人在真实靶场跑完后回来填，填时必须写证据位置。
  - 知识库（ptes_kb.py / attack_kb.py / owasp_kb.py）：方法选择
    先查知识库，查不到明确说查不到，不拿相近内容冒充、不编方法。

  !!! 人批准才执行 !!!
  本模块只做三件实事：问模型、选方法、写草稿。模型可以“提议”
  一个工具调用（scan / wps / handshake / hashcat / pmkid /
  report），提议本身只是一条记录，绝不执行。执行是另外一个
  由人点的步骤：WiFi 动作走 wifi_integration.check_chain，
  攻击步骤走 attack_loop.approve。没有已登记的会话、Kill Switch
  锁定时，提议也被拒绝。

  !!! 模型不可用时不编答案 !!!
  Ollama 连不上、报错、超时、返回的 JSON 读不懂，一律返回
  “模型不可用”状态，绝不编造一段像模型说的话。诊断有规则
  兜底（只按平台真实状态数出来的结论），选方法和写报告没有
  兜底——模型不在，方法就不选、草稿就不写。

存放：脚本同目录 platform-data/ai_calling_state.json（提议）
      platform-data/ai_calling_log.jsonl（全部模型调用，哈希链）
      日志只记提示摘要（前 200 字，敏感词已打码）、模型名、
      来源、结果长度；完整提示、口令、注册码永不进日志。

依赖：Python 3 标准库（urllib 调 Ollama HTTP）；同目录的
p0_kill_switch.py（在场时调用，缺失时按失败关闭处理）；
三个方法论知识库模块（在场时查，缺失时明确报缺失）。
Ollama 默认 http://127.0.0.1:11434，模型 local（主模型
qwen2.5-coder-14b），温度 0.2，超时 120 秒；可用环境变量
OLLAMA_URL / AI_CALLING_MODEL 覆盖。
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENESIS_HASH = "0" * 64
SERIAL_RE = re.compile(r"^\d{8}-\d{4}$")
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "local"
DEFAULT_TIMEOUT = 120

# 模型可以提议的动作（与 wifi_integration.ALLOWED_ACTIONS 一致）。
ALLOWED_ACTIONS = ("scan", "wps", "handshake", "hashcat", "pmkid", "report")
# 选方法时模型可挑的方法：上面的动作 + 三个 hashcat 子方法。
# propose_tool 的动作仍只用 ALLOWED_ACTIONS；room_mask / date_mask /
# rules 是 hashcat 的子方法，走 WiFi 动作校验时按 hashcat 算
# （见 wifi_auto_loop.execute 里 _check_chain 的映射）。
SELECT_METHODS = ALLOWED_ACTIONS + ("room_mask", "date_mask", "rules")
# 报告必填字段（与 p0_report.REQUIRED_FINDING_FIELDS 一致）。
REQUIRED_FINDING_FIELDS = (
    "title", "severity", "cvss", "cwe", "assets", "status",
    "description", "impact", "reproduce_steps", "fix",
    "evidence_location", "audit_seq",
)
# 日志打码：提示摘要里出现这些词，后面的值一律打码。
SECRET_RE = re.compile(
    r"(password|passwd|token|secret|api[_-]?key|口令|密码|注册码|VZREG1)"
    r"\s*[:：=]\s*\S+", re.IGNORECASE)


class AICallingError(Exception):
    """AI 调用拒绝操作。message 可直接显示给操作者。"""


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


def _sanitize(text: str, limit: int = 200) -> str:
    """提示摘要：截断 + 敏感词打码，永不把完整提示写进日志。"""
    clean = SECRET_RE.sub(r"\1: ****", (text or ""))
    clean = " ".join(clean.split())
    return clean[:limit]


def _load_module(name: str, filename: str, extra_dirs: tuple[Path, ...] = ()):
    # extra_dirs 优先：自检把假模块放在临时目录里，生产目录
    # （HERE）里有真模块时不能让真模块抢赢假模块。生产上
    # extra_dirs 为空，顺序不变。2026-12-01 wifi_auto_loop
    # 同款毛病：Kali 上真模块抢赢假模块，自检两项失败。
    candidates: list[Path] = []
    for d in extra_dirs:
        d = Path(d)
        candidates.append(d / filename if d.is_dir() else d)
    candidates.append(HERE / filename)
    candidates += [HERE.parent / "methodology-ptes" / filename,
                   HERE.parent / "methodology-attack" / filename,
                   HERE.parent / "methodology-owasp" / filename,
                   HERE.parent / "attack-loop" / filename,
                   HERE.parent / "p0-kill-switch" / filename,
                   HERE.parent / "wifi-integration" / filename]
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


class AICalling:
    """本地模型调用：问模型、选方法、写草稿、提议工具（不执行）。"""

    def __init__(self, data_dir: Path | None = None, *,
                 ollama_url: str | None = None,
                 model: str | None = None,
                 module_dirs: tuple[Path, ...] = ()) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.state_path = self.dir / "ai_calling_state.json"
        self.log_path = self.dir / "ai_calling_log.jsonl"
        self.ollama_url = (ollama_url or os.environ.get("OLLAMA_URL")
                           or DEFAULT_OLLAMA_URL).rstrip("/")
        self.model = (model or os.environ.get("AI_CALLING_MODEL")
                      or DEFAULT_MODEL)
        self._module_dirs = module_dirs
        self._kill_switch_mod = None
        self._kb_mods: dict[str, object] = {}
        self._wifi_mod = None
        self.state: dict = self._load_state()
        self._session: dict | None = None

    # -- 模块加载 ---------------------------------------------------------
    def _kill_switch(self):
        if self._kill_switch_mod is None:
            self._kill_switch_mod = _load_module(
                "p0_kill_switch", "p0_kill_switch.py", self._module_dirs)
        return self._kill_switch_mod

    def _kb(self, name: str, filename: str):
        if name not in self._kb_mods:
            self._kb_mods[name] = _load_module(name, filename,
                                               self._module_dirs)
        return self._kb_mods[name]

    def _wifi(self):
        if self._wifi_mod is None:
            self._wifi_mod = _load_module("wifi_integration",
                                          "wifi_integration.py",
                                          self._module_dirs)
        return self._wifi_mod

    # -- 状态读写 -----------------------------------------------------------
    def _load_state(self) -> dict:
        if not self.state_path.exists():
            return {"proposals": [], "next_proposal": 1}
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and "proposals" in data else {
            "proposals": [], "next_proposal": 1}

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

    # -- 会话与急停 -----------------------------------------------------------
    def set_session_approved(self, serial: str, actor: str = "") -> dict:
        serial = (serial or "").strip()
        if not SERIAL_RE.match(serial):
            raise AICallingError(
                f"注册码序号格式不对：{serial!r}，应如 20261129-0001。"
                "工具提议前必须先登记已批准的会话。")
        self._session = {"serial": serial, "actor": actor or "operator",
                         "approved_at": now_iso()}
        self._append_log("session_approved", serial=serial,
                         actor=self._session["actor"])
        return self._session

    def session_status(self) -> dict:
        return dict(self._session) if self._session else {"approved": False}

    def _require_session(self) -> None:
        if not self._session:
            raise AICallingError(
                "本次会话没有登记已批准：工具提议前，先登记注册码序号"
                "（共用核心的整场批准只活在它自己进程内存里，"
                "这里读不到，须由操作者显式登记）。")

    def _require_not_locked(self) -> None:
        mod = self._kill_switch()
        if mod is None:
            raise AICallingError(
                "同目录没有 p0_kill_switch.py，急停状态查不到，"
                "按失败关闭处理：拒绝执行。")
        try:
            mod.KillSwitch(self.dir).require_not_locked()
        except Exception as exc:  # KillSwitchError 等一律转为本模块的拒绝
            raise AICallingError(str(exc)) from exc

    def kill_switch_locked(self) -> bool | None:
        """只读查急停：True 锁定，False 未锁定，None 查不到。"""
        mod = self._kill_switch()
        if mod is None:
            return None
        try:
            return bool(mod.KillSwitch(self.dir).is_locked())
        except Exception:
            return None

    # -- 模型调用 ---------------------------------------------------------------
    def call_local_model(self, prompt: str, *, tools: list[dict] | None = None,
                         timeout: int = DEFAULT_TIMEOUT) -> dict:
        """调一次本地模型。返回 {ok, source, text, tool_calls, error}。

        source 是 "model"（真模型答的）或 "unavailable"（连不上/
        报错/超时/读不懂返回）。ok 为 False 时 text 一定是空串，
        绝不编造一段像模型说的话。"""
        prompt = (prompt or "").strip()
        if not prompt:
            return {"ok": False, "source": "unavailable", "text": "",
                    "tool_calls": [], "error": "提示为空，没问模型。"}
        body: dict = {"model": self.model,
                      "messages": [{"role": "user", "content": prompt}],
                      "stream": False, "options": {"temperature": 0.2}}
        if tools:
            body["tools"] = tools
        try:
            req = urllib.request.Request(
                self.ollama_url + "/api/chat",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            self._append_log("model_call", model=self.model,
                             source="unavailable",
                             prompt_summary=_sanitize(prompt),
                             result_len=0, error=f"HTTP {exc.code}")
            return {"ok": False, "source": "unavailable", "text": "",
                    "tool_calls": [],
                    "error": f"Ollama 返回 HTTP {exc.code}，模型没答。"}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            self._append_log("model_call", model=self.model,
                             source="unavailable",
                             prompt_summary=_sanitize(prompt),
                             result_len=0, error=str(exc)[:120])
            return {"ok": False, "source": "unavailable", "text": "",
                    "tool_calls": [],
                    "error": f"连不上 Ollama（{self.ollama_url}）：{exc}。"}
        except (ValueError, KeyError) as exc:
            self._append_log("model_call", model=self.model,
                             source="unavailable",
                             prompt_summary=_sanitize(prompt),
                             result_len=0, error=f"返回读不懂：{exc}")
            return {"ok": False, "source": "unavailable", "text": "",
                    "tool_calls": [],
                    "error": "Ollama 返回读不懂，没当模型答过。"}
        msg = raw.get("message") or {}
        text = str(msg.get("content") or "").strip()
        tool_calls = msg.get("tool_calls") or []
        if not text and not tool_calls:
            self._append_log("model_call", model=self.model,
                             source="unavailable",
                             prompt_summary=_sanitize(prompt),
                             result_len=0, error="模型返回了空内容。")
            return {"ok": False, "source": "unavailable", "text": "",
                    "tool_calls": [],
                    "error": "模型返回了空内容，没当答过。"}
        self._append_log("model_call", model=self.model, source="model",
                         prompt_summary=_sanitize(prompt),
                         result_len=len(text),
                         tool_calls=len(tool_calls))
        return {"ok": True, "source": "model", "text": text,
                "tool_calls": tool_calls, "error": ""}

    def model_status(self) -> dict:
        """只读探活：问模型一句，不记长答案。返回 ok / 模型名 / 原因。"""
        res = self.call_local_model("只回一个字：好。", timeout=30)
        if res["ok"]:
            return {"ok": True, "model": self.model,
                    "detail": f"模型已接通，答了 {len(res['text'])} 字。"}
        return {"ok": False, "model": self.model, "detail": res["error"]}

    # -- 知识库 ---------------------------------------------------------------
    def kb_search(self, query: str) -> list[dict]:
        """三个知识库一起查。返回每条带出处（库名 + 引用编号）。
        查询按词拆开逐词查再去重：整串 "asus3000 WPS" 作为一个子串
        在任何条目里都不出现，之前因此永远 0 命中（2026-11-30 真机发现）。"""
        q = (query or "").strip()
        if not q:
            return []
        terms = [t for t in q.split() if len(t) >= 2]
        if not terms:
            terms = [q]
        hits: list[dict] = []
        seen: set[tuple[str, str, str]] = set()
        for name, filename, cls in (
                ("PTES", "ptes_kb.py", "PTESKB"),
                ("ATT&CK", "attack_kb.py", "ATTCKKB"),
                ("OWASP", "owasp_kb.py", "OWASPKB")):
            mod = self._kb(name.lower() + "_kb", filename)
            if mod is None:
                hits.append({"kb": name, "kind": "missing",
                             "ref": "", "title": f"{name} 知识库模块缺失",
                             "snippet": "同目录没有该知识库文件，查不到。"})
                continue
            try:
                kb = getattr(mod, cls)(self.dir)
                for term in terms:
                    for h in kb.search(term):
                        key = (name, h.get("kind", ""), h.get("ref", ""))
                        if key not in seen:
                            seen.add(key)
                            hits.append({"kb": name, **h})
            except Exception as exc:  # noqa: BLE001
                hits.append({"kb": name, "kind": "error", "ref": "",
                             "title": f"{name} 检索出错",
                             "snippet": str(exc)[:120]})
        return [h for h in hits if h["kind"] in ("stage", "tactic",
                                                 "category", "doc")] \
            + [h for h in hits if h["kind"] in ("missing", "error")]

    # -- 诊断 -------------------------------------------------------------------
    def diagnose(self, state: dict) -> dict:
        """按平台真实状态问模型：一句话诊断 + 一个下一步 + PTES 阶段。

        state 只取数：{aps, tasks: {状态: 数量}, queue: {状态: 数量},
        alerts, kill_switch_locked, wifi_found}。模型不可用时用
        规则兜底（只按真实状态数出来的结论），来源标明。"""
        state = state or {}
        aps = int(state.get("aps", 0) or 0)
        tasks = state.get("tasks") or {}
        queue = state.get("queue") or {}
        alerts = int(state.get("alerts", 0) or 0)
        locked = state.get("kill_switch_locked")
        if locked is None:
            locked = self.kill_switch_locked()
        summary = (f"AP 已发现 {aps} 个；任务状态 {tasks or '无'}；"
                   f"验证队列 {queue or '无'}；防守告警 {alerts} 条；"
                   f"Kill Switch：{'已锁定' if locked else '未锁定'}；"
                   f"WiFi 平台：{state.get('wifi', '未知')}。")
        prompt = ("你是本地安全运营平台的 AI，只根据下面真实状态回答，"
                  "不编造不存在的目标、结果或数字。状态：" + summary +
                  "请给三行：第一行一句话诊断；第二行一个下一步动作；"
                  "第三行它属于 PTES 哪个阶段（只写阶段名）。")
        res = self.call_local_model(prompt)
        if res["ok"]:
            self._append_log("diagnose", source="model",
                             prompt_summary=_sanitize(summary),
                             result_len=len(res["text"]))
            return {"ok": True, "source": "model", "text": res["text"],
                    "state_summary": summary}
        # 规则兜底：只按真实状态数出来的结论，不编。
        if locked:
            diag = ("诊断：Kill Switch 已锁定，所有主动动作已停，只剩"
                    "只读查看。\n下一步：写明原因解除锁定，再动手。"
                    "\nPTES 阶段：前期沟通")
        elif alerts:
            diag = (f"诊断：防守告警 {alerts} 条未处理，先看告警再动手。"
                    f"\n下一步：打开防守页签处理告警。"
                    "\nPTES 阶段：情报收集")
        elif aps == 0:
            diag = ("诊断：还没发现目标，先做实时扫描。"
                    "\n下一步：打开 WiFi 页签开始实时扫描。"
                    "\nPTES 阶段：情报收集")
        else:
            diag = (f"诊断：已发现 {aps} 个 AP，暂无告警，可以按锁定"
                    "目标走下一步。\n下一步：锁定目标后选方法。"
                    "\nPTES 阶段：威胁建模")
        self._append_log("diagnose", source="fallback",
                         prompt_summary=_sanitize(summary),
                         result_len=len(diag))
        return {"ok": True, "source": "fallback", "text": diag,
                "state_summary": summary,
                "note": "模型不可用（" + res["error"] + "），这是规则兜底。"}

    # -- 选方法 -------------------------------------------------------------------
    def select_method(self, target: str, *, room: str = "",
                      date_hint: str = "") -> dict:
        """知识库先行选方法：返回知识库命中 + 模型选的方法与理由。

        目标只写类型或标识（如 asus3000、WPS、SQL注入），不写口令。
        room 是目标寝室门牌号（已知才传），date_hint 是日期线索
        （如 2000-2009 或 2023）；有门牌号优先 room_mask，有日期
        线索优先 date_mask，有 WPS 信号优先 wps——这是提示给模型
        的优先顺序，模型仍在允许列表里选，不编方法。
        知识库无命中就明说；模型不可用就不选方法，不编。"""
        target = (target or "").strip()
        if not target:
            raise AICallingError("选方法要先写目标类型或标识。")
        room = (room or "").strip()
        date_hint = (date_hint or "").strip()
        hits = self.kb_search(target)
        real_hits = [h for h in hits
                     if h["kind"] in ("stage", "tactic", "category", "doc")]
        kb_text = "\n".join(
            f"- [{h['kb']}] {h['title']}（{h['ref']}）：{h['snippet']}"
            for h in real_hits[:8]) or "知识库无命中。"
        facts = []
        if room:
            facts.append(f"门牌号 {room}（目标寝室号，已知，可用于 room_mask："
                         "字母 + 门牌号，字母未知、数字已知）。")
        if date_hint:
            facts.append(f"日期线索 {date_hint}（可用于 date_mask："
                         "字母 + 显式日期表，不用 ?d×6）。")
        facts_text = "\n".join(facts) if facts else "暂无目标补充信息。"
        prompt = ("你是本地安全运营平台的 AI，只根据下面知识库内容"
                  "选方法，不编造知识库里没有的方法。目标：" + target +
                  "\n已知事实：\n" + facts_text +
                  "\n知识库命中：\n" + kb_text +
                  "\n请给三行：第一行选的方法（只从 scan / wps / "
                  "handshake / hashcat / pmkid / report / room_mask / "
                  "date_mask / rules 里选一个；优先顺序：有门牌号时"
                  "优先 room_mask，有日期线索时优先 date_mask，有 WPS "
                  "信号时优先 wps，都没有时按知识库选）；"
                  "第二行理由（一句话，引用上面命中的编号）；"
                  "第三行它属于 PTES 哪个阶段。")
        res = self.call_local_model(prompt)
        self._append_log("select_method", target=target,
                         kb_hits=len(real_hits),
                         source=res["source"],
                         result_len=len(res["text"]))
        if not res["ok"]:
            return {"ok": False, "source": "unavailable",
                    "kb_hits": real_hits, "method": None, "reason": "",
                    "text": "",
                    "note": "模型不可用（" + res["error"]
                            + "），方法没选，不编。"}
        method = ""
        for line in res["text"].splitlines():
            for cand in SELECT_METHODS:
                if cand in line.lower():
                    method = cand
                    break
            if method:
                break
        if not method:
            return {"ok": False, "source": "model", "kb_hits": real_hits,
                    "method": None, "reason": "",
                    "text": res["text"],
                    "note": "模型没在允许列表里选方法，这次不采纳。"}
        return {"ok": True, "source": "model", "kb_hits": real_hits,
                "method": method, "reason": res["text"],
                "text": res["text"]}

    # -- 写报告草稿 ---------------------------------------------------------------
    def draft_report_section(self, findings: list[dict]) -> dict:
        """只从已确认发现写报告草稿：缺必填字段的条目排除并列出，
        未确认、误报、无法复现一律不进。模型不可用就不写草稿。"""
        findings = findings or []
        usable: list[dict] = []
        excluded: list[dict] = []
        for f in findings:
            if str(f.get("status", "")) != "已确认":
                excluded.append({"finding_id": f.get("finding_id", "?"),
                                 "reason": "状态不是已确认"})
                continue
            missing = [k for k in REQUIRED_FINDING_FIELDS
                       if f.get(k) in ("", [], None)]
            if missing:
                excluded.append({"finding_id": f.get("finding_id", "?"),
                                 "reason": "缺字段：" + "、".join(missing)})
                continue
            usable.append(f)
        if not usable:
            return {"ok": False, "source": "none", "text": "",
                    "usable": [], "excluded": excluded,
                    "note": "没有能进报告的已确认发现，草稿没写。"}
        body = "\n".join(
            f"- {f.get('finding_id', '?')} {f.get('title', '')}："
            f"严重度 {f.get('severity', '')}，CVSS {f.get('cvss', '')}，"
            f"CWE {f.get('cwe', '')}；{f.get('description', '')}"
            f"影响：{f.get('impact', '')}；复现：{f.get('reproduce_steps', '')}；"
            f"修复：{f.get('fix', '')}；证据：{f.get('evidence_location', '')}"
            for f in usable)
        prompt = ("你是本地安全运营平台的 AI，只根据下面已确认发现"
                  "写报告的“逐条发现”一节，不编造发现、不拔高严重度、"
                  "不写没有证据的结论。发现：\n" + body +
                  "\n每条发现一段：标题、严重度与 CVSS、影响、复现步骤、"
                  "修复建议。最后加一行：以上均须人工复核后才能进正式报告。")
        res = self.call_local_model(prompt)
        self._append_log("draft_report", source=res["source"],
                         usable=len(usable), excluded=len(excluded),
                         result_len=len(res["text"]))
        if not res["ok"]:
            return {"ok": False, "source": "unavailable", "text": "",
                    "usable": usable, "excluded": excluded,
                    "note": "模型不可用（" + res["error"]
                            + "），草稿没写，不编。"}
        return {"ok": True, "source": "model", "text": res["text"],
                "usable": usable, "excluded": excluded}

    # -- 提议工具（只提议，不执行）----------------------------------------------
    def propose_tool(self, action: str, bssid: str | None = None,
                     args: str = "", actor: str = "") -> dict:
        """提议一次工具调用：只记一条提议，绝不执行。

        校验顺序：急停 -> 会话 -> 动作在允许列表 -> WiFi 动作校验
        （check_chain）。任一不过即拒绝。执行是另外的人工步骤。"""
        act = (action or "").strip().lower()
        self._require_not_locked()
        self._require_session()
        if act not in ALLOWED_ACTIONS:
            raise AICallingError(
                f"未知动作：{action!r}，不在允许列表 {ALLOWED_ACTIONS} 内。")
        wifi = self._wifi()
        if wifi is None:
            raise AICallingError(
                "同目录没有 wifi_integration.py，动作校验做不了，"
                "按失败关闭处理：提议被拒绝。")
        integ = wifi.WifiIntegration(self.dir)
        # 登记模式：把本模块的会话序号同步给 WiFi 校验（同一进程内）。
        if self._session is not None:
            try:
                integ.set_session_approved(self._session["serial"],
                                           self._session.get("actor", ""))
            except Exception:
                pass
        ok, reason = integ.check_chain(act, bssid)
        if not ok:
            self._append_log("propose_refused", action=act,
                             bssid=(bssid or "").strip().upper(),
                             reason=reason)
            raise AICallingError(f"提议被拒：{reason}")
        pid = f"P-{self.state['next_proposal']:03d}"
        proposal = {"proposal_id": pid, "action": act,
                    "bssid": (bssid or "").strip().upper(),
                    "args": (args or "").strip(),
                    "actor": actor or "operator",
                    "serial": self._session["serial"],
                    "check_reason": reason, "executed": False,
                    "created_at": now_iso()}
        self.state["proposals"].append(proposal)
        self.state["next_proposal"] += 1
        self._save_state()
        self._append_log("propose", proposal_id=pid, action=act,
                         bssid=proposal["bssid"],
                         check_reason=reason, executed=False)
        return proposal

    def proposals(self) -> list[dict]:
        return list(self.state.get("proposals", []))


def cmd_selftest() -> int:
    """自检：模型不可用路径 + 假 Ollama 服务 + 提议不执行 + 链完整。"""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    failures: list[str] = []

    passed = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal passed
        print(f"{'PASS' if cond else 'FAIL'}  {name}  {detail}")
        if cond:
            passed += 1
        else:
            failures.append(name)

    import tempfile
    td = tempfile.mkdtemp(prefix="ai_calling_test_")
    data = Path(td)
    # 假 Kill Switch 模块（未锁定）+ 假 WiFi 校验（只认已锁定目标）。
    (data / "p0_kill_switch.py").write_text(
        "class KillSwitch:\n"
        "    def __init__(self, d=None): self._locked=False\n"
        "    def is_locked(self): return self._locked\n"
        "    def require_not_locked(self):\n"
        "        if self._locked: raise Exception('已锁定')\n",
        encoding="utf-8")
    (data / "wifi_integration.py").write_text(
        "class WifiIntegration:\n"
        "    def __init__(self, d=None): self._s=None\n"
        "    def set_session_approved(self, s, a=''):\n"
        "        self._s=s; return {'serial': s}\n"
        "    def check_chain(self, action, bssid=None):\n"
        "        if bssid and bssid.upper()=='60:CF:84:66:DE:1D':\n"
        "            return True, '快照内，允许'\n"
        "        return False, '目标不在锁定快照内'\n",
        encoding="utf-8")
    # 假知识库模块（只认 WiFi/WPS 关键词）。
    for fname, cls in (("ptes_kb.py", "PTESKB"),
                       ("attack_kb.py", "ATTCKKB"),
                       ("owasp_kb.py", "OWASPKB")):
        (data / fname).write_text(
            f"class {cls}:\n"
            "    def __init__(self, d=None): pass\n"
            "    def search(self, q):\n"
            "        q=(q or '').lower()\n"
            "        if 'wps' in q or 'wifi' in q or 'asus' in q:\n"
            "            return [{'kind':'stage','ref':'ptes-5-exploit',"
            "'title':'利用 ptes-5-exploit','snippet':'WPS 利用'}]\n"
            "        return []\n",
            encoding="utf-8")

    ai = AICalling(data, ollama_url="http://127.0.0.1:1",
                   module_dirs=(data,))
    # 1. 模型不可用：不编答案。
    res = ai.call_local_model("你好")
    check("模型不可用时 ok=False", not res["ok"]
          and res["source"] == "unavailable")
    check("模型不可用时 text 为空", res["text"] == "")
    check("模型不可用时有明确原因", bool(res["error"]))
    check("模型不可用也记了日志",
          any(r["event"] == "model_call"
              and r["source"] == "unavailable"
              for r in ai.log_records()))
    # 2. 诊断兜底：只按真实状态，不编。
    d = ai.diagnose({"aps": 0, "tasks": {}, "queue": {}, "alerts": 0,
                     "kill_switch_locked": False, "wifi": "未找到"})
    check("诊断兜底来源标明", d["source"] == "fallback")
    check("诊断兜底说没发现目标", "还没发现目标" in d["text"])
    d2 = ai.diagnose({"aps": 2, "tasks": {}, "queue": {}, "alerts": 3,
                      "kill_switch_locked": False})
    check("诊断兜底认告警", "告警 3 条" in d2["text"])
    d3 = ai.diagnose({"aps": 0, "tasks": {}, "queue": {},
                      "alerts": 0, "kill_switch_locked": True})
    check("诊断兜底认急停锁定", "已锁定" in d3["text"])
    # 3. 假 Ollama 服务：真 round-trip。
    seen: dict = {}

    class FakeOllama(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            seen["model"] = body.get("model")
            seen["prompt"] = body["messages"][0]["content"]
            seen["tools"] = body.get("tools")
            answer = ("scan\n理由：知识库 ptes-5-exploit 命中 WPS 利用。"
                      "\nPTES 阶段：利用")
            if "逐条发现" in seen["prompt"]:
                answer = ("## 逐条发现\nF-001 WPS 弱点：严重度 高。\n"
                          "以上均须人工复核后才能进正式报告。")
            elif "诊断" in seen["prompt"] or "状态" in seen["prompt"]:
                answer = ("诊断：已发现 2 个 AP。\n下一步：锁定目标。\n"
                          "PTES 阶段：威胁建模")
            elif re.search(r"门牌号 \d", seen["prompt"]):
                answer = ("room_mask\n理由：门牌号已知，字母 + 门牌号最先试。"
                          "\nPTES 阶段：利用")
            elif re.search(r"日期线索 \d", seen["prompt"]):
                answer = ("date_mask\n理由：日期线索已知，字母 + 显式日期表。"
                          "\nPTES 阶段：利用")
            payload = {"model": body.get("model"), "message": {
                "role": "assistant", "content": answer,
                "tool_calls": ([{"function": {"name": "scan_targets",
                                              "arguments": {}}}]
                               if seen.get("tools") else [])},
                       "done": True}
            data_out = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data_out)))
            self.end_headers()
            self.wfile.write(data_out)

        def log_message(self, *a):  # noqa: D102
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeOllama)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ai2 = AICalling(data, ollama_url=f"http://127.0.0.1:{port}",
                    module_dirs=(data,))
    r = ai2.call_local_model("诊断测试",
                             tools=[{"type": "function", "function": {
                                 "name": "scan_targets", "parameters": {}}}])
    check("假 Ollama 真模型回答 ok", r["ok"] and r["source"] == "model")
    check("假 Ollama 用了 local 模型", seen.get("model") == "local")
    check("假 Ollama 收到 tool_calls",
          len(r["tool_calls"]) == 1
          and r["tool_calls"][0]["function"]["name"] == "scan_targets")
    d4 = ai2.diagnose({"aps": 2, "tasks": {}, "queue": {}, "alerts": 0,
                       "kill_switch_locked": False})
    check("诊断走真模型", d4["source"] == "model"
          and "已发现 2 个 AP" in d4["text"])
    # 4. 选方法：知识库先行，模型选，查不到明说。
    s = ai2.select_method("asus3000 WPS")
    check("选方法有知识库命中", len(s["kb_hits"]) == 3)
    check("选方法模型选了 scan", s["method"] == "scan")
    check("新方法在选方法允许列表里",
          all(m in SELECT_METHODS
              for m in ("room_mask", "date_mask", "rules")))
    check("提议动作列表不动（room_mask 等不是提议动作）",
          "room_mask" not in ALLOWED_ACTIONS
          and "date_mask" not in ALLOWED_ACTIONS)
    s_room = ai2.select_method("asus3000 WPS", room="1401")
    check("有门牌号时模型优先 room_mask", s_room["method"] == "room_mask")
    check("选方法提示里写了门牌号事实",
          "门牌号 1401" in seen.get("prompt", ""))
    s_date = ai2.select_method("asus3000 WPS", date_hint="2000-2009")
    check("有日期线索时模型优先 date_mask", s_date["method"] == "date_mask")
    check("选方法提示里写了日期线索",
          "日期线索 2000-2009" in seen.get("prompt", ""))
    s2 = ai2.select_method("不存在的东西xyz")
    check("知识库无命中时明说", s2["kb_hits"] == [])
    check("知识库无命中模型仍可按允许列表选",
          s2["method"] in SELECT_METHODS or s2["method"] is None)
    # 5. 写报告：只取已确认且字段全的。
    good = {k: "x" for k in REQUIRED_FINDING_FIELDS}
    good.update({"finding_id": "F-001", "title": "WPS 弱点",
                 "severity": "高", "status": "已确认",
                 "assets": ["asus3000"]})
    bad = dict(good, finding_id="F-002", cvss="")
    other = dict(good, finding_id="F-003", status="误报")
    rep = ai2.draft_report_section([good, bad, other])
    check("报告草稿走真模型", rep["ok"] and rep["source"] == "model")
    check("报告草稿只取字段全的已确认", len(rep["usable"]) == 1
          and rep["usable"][0]["finding_id"] == "F-001")
    check("报告草稿列出被排除的", len(rep["excluded"]) == 2)
    rep2 = ai2.draft_report_section([bad, other])
    check("没有能进报告的就不写", not rep2["ok"]
          and rep2["text"] == "")
    # 6. 提议：要会话、要校验、只提议不执行。
    try:
        ai2.propose_tool("scan", "60:CF:84:66:DE:1D")
        check("提议没登记会话被拒", False)
    except AICallingError:
        check("提议没登记会话被拒", True)
    ai2.set_session_approved("20261129-0001", "tester")
    p = ai2.propose_tool("scan", "60:CF:84:66:DE:1D", "airodump")
    check("提议快照内目标通过", p["action"] == "scan"
          and p["executed"] is False)
    check("提议只记不执行", len(ai2.proposals()) == 1
          and ai2.proposals()[0]["executed"] is False)
    try:
        ai2.propose_tool("scan", "60:CF:84:66:DE:99")
        check("提议快照外目标被拒", False)
    except AICallingError:
        check("提议快照外目标被拒", True)
    try:
        ai2.propose_tool("delete_data", "60:CF:84:66:DE:1D")
        check("提议未知动作被拒", False)
    except AICallingError:
        check("提议未知动作被拒", True)
    # 7. 链完整 + 日志不记秘密。
    check("日志链完整", ai2.verify_log() is None)
    check("日志不含完整提示",
          all(len(r.get("prompt_summary", "")) <= 200
              for r in ai2.log_records()))
    server.shutdown()
    print(f"\n自检：{len(failures)} 个失败（共 {passed + len(failures)} 项）")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    if argv and argv[0] == "selftest":
        return cmd_selftest()
    if argv and argv[0] == "status":
        ai = AICalling()
        print(ai.model_status())
        return 0
    print("用法：python3 ai_calling.py selftest | status")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
