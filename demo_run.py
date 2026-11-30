#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
周五演示排练（demo_run.py）——只排练，不执行、不攻击

这是什么：
  周五现场演示的排练脚本。演示故事是 8 分钟 AI 主导管线——
  人批一次，AI 跑发现 -> 扫描 -> 破解 -> 报告，人只复核。
  本脚本排练的是职业平台里的 AI 调用部分（问模型、选方法、
  提议工具、写报告草稿），不是整条考试管线本身。整条 8 分钟
  管线（local-ai-tools 的步骤 0-7）在 build 聊天那边，不在这个
  仓库里，本脚本不冒充它。

  !!! 全部是演示数据 !!!
  每一步都标明【演示数据】：目标 asus3000 / 60:CF:84:66:DE:1D
  是演示用的自家目标快照，序号 20261204-0001 是演示序号，
  不是真实注册码；发现 F-DEMO-001 是构造的已确认发现。
  本脚本不扫描、不破解、不发包、不改任何真实状态。

  !!! 不执行 !!!
  第 (d) 步只“提议”一个工具，提议是一条记录，executed 永远
  是 False。执行是另外的人工步骤（WiFi 动作走
  wifi_integration.check_chain，攻击步骤走 attack_loop.approve），
  本脚本不走那一步。

  !!! 模型不在就停 !!!
  第 (a) 步模型没接通，脚本立刻停在这里，不往下编结果。
  演示时模型慢：等，不要连点；模型挂了：把“规则兜底”的标
  签指给观众看，直说模型没接通。

存放：排练状态只写临时目录（tempfile.mkdtemp），不碰真实的
  platform-data。日志链写在该临时目录里，排练结束打印目录
  位置，方便事后查。

用法：
  python3 demo_run.py            # 排练（Ollama 默认 127.0.0.1:11434）
  python3 demo_run.py selftest   # 自检：模型挂了停在第 (a) 步；
                                 # 假 Ollama 服务下五步全过
环境变量：OLLAMA_URL（覆盖 Ollama 地址，ai_calling 本身也认）、
  DEMO_MODULE_DIR（排练用的模块目录，自检注入假模块时用）。
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

# 演示数据——全部标明，绝不冒充真实目标或真实注册码。
DEMO_SERIAL = "20261204-0001"  # 演示序号，不是真实注册码
DEMO_BSSID = "60:CF:84:66:DE:1D"
DEMO_SSID = "asus3000"
DEMO_CHANNEL = 6
DEMO_STATE = {
    "aps": 2,
    "tasks": {"待批准": 1},
    "queue": {},
    "alerts": 0,
    "kill_switch_locked": False,
    "wifi": "演示数据：本地副本已找到",
}
DEMO_FINDING = {
    "finding_id": "F-DEMO-001",
    "title": "演示数据：WPS 弱点（已确认）",
    "severity": "高",
    "cvss": "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "cwe": "CWE-798",
    "assets": ["asus3000"],
    "status": "已确认",
    "description": "演示数据：目标 AP 的 WPS 可被验证性利用。",
    "impact": "演示数据：可取回 PSK，内网接入失守。",
    "reproduce_steps": "演示数据：锁定目标后走 WPS 链，见证据包。",
    "fix": "演示数据：关闭 WPS 或换强口令并复测。",
    "evidence_location": "演示数据：证据包/demo#审计1",
    "audit_seq": 1,
}

STEP_NAMES = (
    "(a) 检查模型",
    "(b) AI 诊断",
    "(c) AI 选方法",
    "(d) 提议工具（只提议，不执行）",
    "(e) AI 写报告草稿",
)


def _load_ai_calling():
    """从同目录或父目录加载 ai_calling 模块（Kali 上是平铺目录）。"""
    import importlib.util

    candidates = [
        HERE / "ai_calling.py",
        HERE.parent / "ai-calling" / "ai_calling.py",
        HERE.parent / "ai_calling.py",
    ]
    for path in candidates:
        if path.exists():
            spec = importlib.util.spec_from_file_location(
                "ai_calling_demo", path)
            module = importlib.util.module_from_spec(spec)
            sys.modules.setdefault("ai_calling_demo", module)
            spec.loader.exec_module(module)
            return module
    return None


def _module_dirs() -> tuple[Path, ...]:
    dirs: list[Path] = [HERE, HERE.parent]
    extra = os.environ.get("DEMO_MODULE_DIR", "").strip()
    if extra:
        dirs.append(Path(extra))
    return tuple(dirs)


def run_rehearsal(*, verbose: bool = True) -> tuple[int, list[dict]]:
    """跑一遍排练。返回 (退出码, 每步结果)。退出码 0 全过，1 有失败。"""
    results: list[dict] = []
    t0 = time.perf_counter()

    def step(name: str, fn):
        start = time.perf_counter()
        try:
            detail = fn()
            ok, note = True, detail
        except Exception as exc:  # noqa: BLE001
            ok, note = False, str(exc)
        elapsed = time.perf_counter() - start
        results.append({"step": name, "ok": ok, "note": note,
                        "elapsed_s": round(elapsed, 2)})
        if verbose:
            mark = "PASS" if ok else "FAIL"
            print(f"[{mark}] {name}（{elapsed:.2f} 秒）")
            print(f"      {note}")
        return ok

    def rollback_note() -> None:
        print("回滚说明：本次排练没有执行任何工具、没有发包、"
              "没有改任何真实状态，不需要回滚。")

    mod = _load_ai_calling()
    if mod is None:
        print("FAIL  找不到 ai_calling.py：把它和本脚本放在同一目录"
              "（/media/data/aitools）再跑。")
        return 1, results

    data_dir = Path(tempfile.mkdtemp(prefix="demo_rehearsal_"))
    # 知识库 JSON 只在真实 platform-data 里：复制三份到临时目录，
    # 否则选方法那步永远 0 命中（2026-11-30 真机排练发现的 bug）。
    for _kb in ("ptes_kb.json", "attack_kb.json", "owasp_kb.json"):
        _src = HERE / "platform-data" / _kb
        if _src.exists():
            shutil.copyfile(_src, data_dir / _kb)
    ai = mod.AICalling(data_dir, module_dirs=_module_dirs())
    if verbose:
        print("周五演示排练：8 分钟 AI 主导管线（AI 调用部分）")
        print("【演示数据】目标 asus3000 / 60:CF:84:66:DE:1D，"
              "序号 20261204-0001 是演示序号，不是真实注册码。")
        print(f"排练状态只写临时目录：{data_dir}")
        print()

    # (a) 检查模型：模型不在，立刻停，不编后面的结果。
    def step_a():
        st = ai.model_status()
        if not st["ok"]:
            raise RuntimeError(f"模型没接通：{st['detail']}")
        return f"模型已接通（{st['model']}）：{st['detail']}"

    if not step(STEP_NAMES[0], step_a):
        print("排练停在这里：模型没接通，后面的步不编结果。")
        rollback_note()
        return 1, results

    # (b) AI 诊断：演示状态，模型必须真答，兜底算失败。
    def step_b():
        d = ai.diagnose(dict(DEMO_STATE))
        if d.get("source") != "model":
            raise RuntimeError(
                "模型已接通但诊断走了规则兜底（"
                + str(d.get("note", "")) + "），不算模型诊断。")
        return "模型诊断：\n" + "\n".join(
            "      " + line for line in d["text"].splitlines())

    if not step(STEP_NAMES[1], step_b):
        rollback_note()
        return 1, results

    # (c) AI 选方法：知识库先行，模型选；知识库无命中要明说。
    def step_c():
        s = ai.select_method("asus3000 WPS")
        hits = s.get("kb_hits") or []
        if not s.get("ok") or not s.get("method"):
            raise RuntimeError("模型没选出方法："
                               + str(s.get("note", "")))
        kb_note = (f"知识库命中 {len(hits)} 条"
                   if hits else
                   "知识库命中 0 条（骨架知识库未含 WPS 词条，"
                   "已如实报无命中）")
        return (f"{kb_note}；模型选的方法：{s['method']}。"
                f"理由见模型原文。")

    if not step(STEP_NAMES[2], step_c):
        rollback_note()
        return 1, results

    # (d) 提议工具：登记演示会话、锁定演示快照、只提议不执行。
    def step_d():
        import importlib.util

        ai.set_session_approved(DEMO_SERIAL, "demo")
        wifi_path = None
        for cand in (HERE / "wifi_integration.py",
                     HERE.parent / "wifi_integration.py",
                     HERE.parent / "wifi-integration" / "wifi_integration.py"):
            if cand.exists():
                wifi_path = cand
                break
        extra = os.environ.get("DEMO_MODULE_DIR", "").strip()
        if extra and (Path(extra) / "wifi_integration.py").exists():
            wifi_path = Path(extra) / "wifi_integration.py"
        if wifi_path is None:
            raise RuntimeError("找不到 wifi_integration.py，"
                               "动作校验做不了，按失败关闭处理。")
        spec = importlib.util.spec_from_file_location(
            "wifi_integration_demo", wifi_path)
        wifi_mod = importlib.util.module_from_spec(spec)
        sys.modules.setdefault("wifi_integration_demo", wifi_mod)
        spec.loader.exec_module(wifi_mod)
        integ = wifi_mod.WifiIntegration(data_dir,
                                         module_dirs=_module_dirs())
        integ.set_session_approved(DEMO_SERIAL, "demo")
        integ.lock_target(DEMO_BSSID, DEMO_SSID, DEMO_CHANNEL)
        p = ai.propose_tool("scan", DEMO_BSSID,
                            args="演示数据：airodump 实时扫描",
                            actor="demo")
        if p.get("executed") is not False:
            raise RuntimeError("提议被执行了，这不应该发生。")
        return (f"提议 {p['proposal_id']}：动作 scan，目标 {DEMO_BSSID}，"
                f"executed={p['executed']}（只提议，不执行）。"
                f"执行须另由人批准。")

    if not step(STEP_NAMES[3], step_d):
        rollback_note()
        return 1, results

    # (e) AI 写报告草稿：只用已确认的演示发现。
    def step_e():
        r = ai.draft_report_section([dict(DEMO_FINDING)])
        if not r.get("ok"):
            raise RuntimeError("草稿没写："
                               + str(r.get("note", "")))
        return ("草稿已写（来源：模型），只用了 1 条已确认的演示发现，"
                "排除 0 条。")

    if not step(STEP_NAMES[4], step_e):
        rollback_note()
        return 1, results

    total = time.perf_counter() - t0
    chain_err = ai.verify_log()
    if verbose:
        print()
        print("检查单：")
        for r in results:
            print(f"  {'PASS' if r['ok'] else 'FAIL'}  {r['step']}"
                  f"（{r['elapsed_s']} 秒）")
        print(f"  {'PASS' if chain_err is None else 'FAIL'}  "
              f"调用日志链完整" + ("" if chain_err is None
                                  else f"：{chain_err}"))
        print(f"总用时：{total:.2f} 秒")
        print("没有任何工具被执行，没有发包，没有改真实状态。")
        print(f"排练日志在临时目录：{data_dir}")
    if chain_err is not None:
        return 1, results
    return (0 if all(r["ok"] for r in results) else 1), results


def cmd_selftest() -> int:
    """自检：模型挂了停在第 (a) 步；假 Ollama 下五步全过。"""
    import json
    import subprocess
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    failures: list[str] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        print(f"{'PASS' if cond else 'FAIL'}  {name}  {detail}")
        if not cond:
            failures.append(name)

    script = str(Path(__file__).resolve())
    env = dict(os.environ)
    env["DEMO_MODULE_DIR"] = ""
    # 1. 模型挂了：停在第 (a) 步，不编后面的结果。
    env["OLLAMA_URL"] = "http://127.0.0.1:1"
    proc = subprocess.run(
        [sys.executable, script],
        capture_output=True, text=True, env=env, timeout=120)
    out = proc.stdout + proc.stderr
    check("模型挂了排练退出码非 0", proc.returncode != 0,
          f"rc={proc.returncode}")
    check("模型挂了停在第 (a) 步",
          "(a) 检查模型" in out and "模型没接通" in out)
    check("模型挂了没有假的 PASS", out.count("PASS") == 0)
    check("模型挂了写明不用回滚", "不需要回滚" in out)
    check("模型挂了没有后面的步",
          "(b) AI 诊断" not in out and "(c) AI 选方法" not in out)

    # 2. 假 Ollama：五步全过。假服务按提示内容回答案。
    class FakeOllama(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            prompt = body["messages"][0]["content"]
            if "逐条发现" in prompt:
                answer = ("## 逐条发现\nF-DEMO-001 WPS 弱点：严重度 高。\n"
                          "以上均须人工复核后才能进正式报告。")
            elif "选的方法" in prompt:
                answer = ("scan\n理由：知识库命中 ptes-2-intel 情报收集。"
                          "\nPTES 阶段：情报收集")
            elif "诊断" in prompt or "状态" in prompt:
                answer = ("诊断：已发现 2 个 AP。\n下一步：锁定目标。\n"
                          "PTES 阶段：威胁建模")
            else:
                answer = "好。"
            payload = {"model": body.get("model"), "message": {
                "role": "assistant", "content": answer}, "done": True}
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
    env["OLLAMA_URL"] = f"http://127.0.0.1:{port}"
    proc = subprocess.run(
        [sys.executable, script],
        capture_output=True, text=True, env=env, timeout=180)
    out = proc.stdout + proc.stderr
    server.shutdown()
    check("假 Ollama 下排练退出码 0", proc.returncode == 0,
          f"rc={proc.returncode}\n{out[-1500:]}")
    for name in ("(a) 检查模型", "(b) AI 诊断", "(c) AI 选方法",
                 "(d) 提议工具", "(e) AI 写报告草稿"):
        check(f"假 Ollama 下 {name} PASS", f"PASS] {name}" in out)
    check("假 Ollama 下总用时打印了", "总用时：" in out)
    check("假 Ollama 下日志链完整", "调用日志链完整" in out)
    check("假 Ollama 下明确没执行工具", "没有任何工具被执行" in out)
    check("假 Ollama 下提议 executed 是 False",
          "executed=False" in out)
    check("假 Ollama 下演示数据有标明", "【演示数据】" in out)
    check("假 Ollama 下提议只提议不执行",
          "只提议，不执行" in out)

    print(f"\n自检：{len(failures)} 个失败（共 16 项）")
    print("未覆盖：真实 Kali 上 Ollama + 模型 local 的实测；"
          "真实工具执行（本排练不执行）；整条 8 分钟考试管线"
          "（在 local-ai-tools 的 build 聊天，不在本仓库）。")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["selftest"]:
        return cmd_selftest()
    code, _ = run_rehearsal()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
