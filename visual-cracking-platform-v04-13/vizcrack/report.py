"""Evidence pack + one-click report export (v0.4, stdlib only).

Report (v0.4): rewritten from the PTES-7 layout to the career
platform's P0-3 report template v1 — ten fixed sections:
  1 封面与文档控制 / 2 执行摘要 / 3 范围与授权 /
  4 方法论与局限 / 5 发现汇总表 / 6 逐条发现 /
  7 攻击链 / 8 修复路线图 / 9 复测结果 / 10 附录.
The PTES seven stages live inside section 4 (methodology),
not as the report's own skeleton.

Hard rules from the template (enforced here, not just written):
  - Only CONFIRMED findings enter sections 5-6: cracked tasks
    (hashcat Recovered > 0 / WPS PIN recovered) and verification
    -queue items closed as 已确认. Failed / unverified items
    never enter the summary or per-finding sections; they are
    listed only in the 待验证清单 (section 4 limitations +
    appendix).
  - Per-finding fields are fixed: 编号、严重度、CVSS 向量
    (v1: human-entered — this platform does NOT invent a CVSS
    calculator; unknown stays '人工注明：未评')、CWE（待填）、
    受影响资产、状态与验证状态、复现步骤、证据、修复建议.
  - No full credentials / sensitive content in the report text;
    evidence is referenced by evidence-pack path + audit seq.

Evidence pack: evidence/<YYYY-MM-DD>-<target>/ containing
report.html, tasks.json, queue.json, log.txt, a copy of
tasks.db and a copy of audit/audit.log (the original audit
log is never touched — the pack holds a copy only).
"""
from __future__ import annotations

import datetime
import html
import json
import os
import shutil

from .state import QUEUE_TERMINAL
from .tools import PTES_STAGES, list_tools, ptes_stage_name

REPORT_SECTIONS = [
    "1 封面与文档控制",
    "2 执行摘要",
    "3 范围与授权",
    "4 方法论与局限",
    "5 发现汇总表",
    "6 逐条发现",
    "7 攻击链",
    "8 修复路线图",
    "9 复测结果",
    "10 附录",
]

PTES_STAGE_NOTES = {
    "ptes-1-pre": "范围写死在白名单，仅约定目标；越界 = 越界拒绝，立即停止。",
    "ptes-2-intel": "airodump 扫描 AP 与连接设备（MAC / 信号 / 信道 / 加密 / WPS）。",
    "ptes-3-threat": "按特征选打法：WPS 开+未锁定 → reaver Pixie-Dust；否则握手 + hashcat；PMKID 为第三条链。",
    "ptes-4-vuln": "WPS 锁定 / 信号弱 / 无握手 / 词表穷举 — 失败原因与下一步一一对应。",
    "ptes-5-exploit": "仅白名单目标，人工确认后才进攻击队列；一键停止随时可杀子进程。",
    "ptes-6-post": "本平台不做横向移动、不碰学习资料、不藏目标；只记录破解结果。",
    "ptes-7-report": "本报告：十节模板、已确认发现、待验证清单、日志与审计摘录。",
}

SEVERITY_ORDER = {"严重": 0, "高": 1, "中": 2, "低": 3, "信息": 4}

_FIX_BY_METHOD = {
    "WPS": "立即关闭 WPS PIN 功能（或换不支持 PIN 的 AP）；口令换高熵随机口令。",
    "握手+hashcat": "口令换高熵随机口令（不在任何公开词表里）；关闭 WPS；定期换口令。",
    "PMKID": "口令换高熵随机口令；关闭 PMKID 暴露面（如可配，关 roaming 相关选项）。",
}


def _ts(ts: float) -> str:
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError):
        return ""


def _esc(value) -> str:
    return html.escape("" if value is None else str(value))


def build_findings(store) -> list[dict]:
    """Confirmed findings ONLY (report sections 5-6 input).

    Sources: (a) cracked tasks — a recovered password is a
    confirmed finding by construction; (b) verification-queue
    items closed as 已确认. Failed / unverified items are NOT
    returned here (they go to the 待验证清单 instead).
    """
    findings: list[dict] = []
    for t in store.list_tasks():
        if t.get("state") != "已破解":
            continue
        method = t.get("method", "")
        findings.append({
            "id": f"F-{t['id']:03d}",
            "title": f"{t.get('ssid', '')} WiFi 口令被破解（{method}）",
            "severity": "高",
            "cvss": "人工注明：未评（v1 不内置 CVSS 计算）",
            "cwe": "待填",
            "asset": f"{t.get('ssid', '')} {t.get('bssid', '')}",
            "status": "已确认",
            "verify_status": "已确认（hashcat Recovered > 0 / WPS PIN 已取回）",
            "description": f"对约定目标 {t.get('ssid', '')} 用 {method} 成功取回口令，"
                           "说明口令强度不足以抵抗离线穷举。",
            "impact": "拿到口令即可接入该 WiFi 网络，进一步接触内网资产。",
            "steps": f"1. 选定白名单目标 {t.get('ssid', '')}（{t.get('bssid', '')}，信道 {t.get('channel', '')}）\n"
                     f"2. 方法：{method}；握手文件：{t.get('handshake_file', '') or '无'}\n"
                     "3. hashcat -m 22000 + sage.policy.txt，Recovered > 0 即确认",
            "evidence": f"握手文件：{t.get('handshake_file', '') or '无'}；任务 #{t['id']} 时间线见附录",
            "fix": _FIX_BY_METHOD.get(method, "口令换高熵随机口令；关闭 WPS PIN。"),
            "priority": "立即",
            "attck": t.get("attck", "待填"),
            "ptes_stage": t.get("ptes_stage", "ptes-5-exploit"),
        })
    if hasattr(store, "list_queue"):
        for q in store.list_queue(status="已确认"):
            findings.append({
                # Queue-derived findings keep their queue number in
                # the id (F-Q-001): a plain F-001 would collide with
                # the cracked task #1's finding id.
                "id": f"F-{q['queue_no']}",
                "title": q.get("title", ""),
                "severity": q.get("claimed_severity", "中"),
                "cvss": q.get("cvss", "") or "人工注明：未评（v1 不内置 CVSS 计算）",
                "cwe": q.get("cwe", "") or "待填",
                "asset": q.get("asset", ""),
                "status": "已确认",
                "verify_status": f"已确认（验证人：{q.get('verifier', '')}）",
                "description": q.get("title", ""),
                "impact": "见验证记录。",
                "steps": f"验证记录：{q.get('reason', '') or '见队列条目'}",
                "evidence": f"队列 {q['queue_no']}；证据：{q.get('evidence_ref', '') or '无'}；"
                            f"审计序号：{q.get('audit_seq', '') or '未记'}",
                "fix": "按验证结论修：见队列条目 reason。",
                "priority": "本轮修复周期内",
                "attck": "待填",
                "ptes_stage": "ptes-5-exploit",
            })
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    return findings


def _finding_rows(findings: list[dict]) -> str:
    if not findings:
        return "<p>本次无已确认发现。</p>"
    out = []
    for f in findings:
        out.append(
            f"<h3>{_esc(f['id'])} {_esc(f['title'])}</h3>"
            "<table>"
            f"<tr><th>严重度</th><td>{_esc(f['severity'])}</td></tr>"
            f"<tr><th>CVSS</th><td>{_esc(f['cvss'])}</td></tr>"
            f"<tr><th>CWE</th><td>{_esc(f['cwe'])}</td></tr>"
            f"<tr><th>受影响资产</th><td>{_esc(f['asset'])}</td></tr>"
            f"<tr><th>状态</th><td>{_esc(f['status'])}</td></tr>"
            f"<tr><th>验证状态</th><td>{_esc(f['verify_status'])}</td></tr>"
            f"<tr><th>描述</th><td>{_esc(f['description'])}</td></tr>"
            f"<tr><th>业务影响</th><td>{_esc(f['impact'])}</td></tr>"
            f"<tr><th>复现步骤</th><td>{_esc(f['steps'])}</td></tr>"
            f"<tr><th>证据</th><td>{_esc(f['evidence'])}</td></tr>"
            f"<tr><th>修复建议</th><td>{_esc(f['fix'])}</td></tr>"
            f"<tr><th>修复优先级</th><td>{_esc(f['priority'])}</td></tr>"
            f"<tr><th>关联（PTES / ATT&CK）</th><td>{_esc(ptes_stage_name(f.get('ptes_stage', '')))} / {_esc(f.get('attck', '待填'))}</td></tr>"
            "</table>")
    return "".join(out)


def generate_html_report(store, scope, preflight: list, log_lines: list,
                         out_path: str, audit_path: str | None = None,
                         auth_info: dict | None = None) -> str:
    """Build report.html (10 sections). Returns the path written.
    Pure HTML, no JS. Unverified findings never enter sections 5-6."""
    tasks = store.list_tasks()
    findings = build_findings(store)
    queue_open = store.list_queue() if hasattr(store, "list_queue") else []
    # Pending list = open items only. Terminal statuses (已确认 /
    # 误报 / 无法复现) are closed and must not linger here — a
    # 无法复现 item used to stay listed as if still awaiting
    # verification.
    queue_open = [q for q in queue_open if q["status"] not in QUEUE_TERMINAL]
    stats = store.stats() if hasattr(store, "stats") else {}
    audit_note = "审计日志：未提供（本次导出无审计副本）"
    if audit_path and os.path.exists(audit_path):
        from .audit import verify as _verify_audit
        res = _verify_audit(audit_path)
        audit_note = (f"审计日志：{audit_path}；校验：{res['reason']}")
    scope_rows = "".join(
        f"<tr><td>{_esc(e.ssid)}</td><td>{_esc(e.bssid)}</td>"
        f"<td>{_esc(e.channel)}</td><td>{_esc(e.note)}</td></tr>"
        for e in scope.entries)
    preflight_rows = "".join(
        f"<tr><td>{'演示' if good is None else ('✓' if good else '✗')}</td>"
        f"<td>{_esc(name)}</td><td>{_esc(detail)}</td></tr>"
        for name, good, detail in preflight)
    auth = auth_info or {}
    auth_line = (f"授权编号：{_esc(auth.get('auth_id', '') or getattr(scope, 'auth_id', 'none'))}；"
                 f"有效期至：{_esc(auth.get('expires', ''))}；"
                 f"白名单哈希：{_esc((auth.get('sha256', '') or getattr(scope, 'auth_sha256', ''))[:16])}…")
    ptes = "".join(
        f"<h3>{_esc(PTES_STAGES[s])}</h3><p>{_esc(PTES_STAGE_NOTES[s])}</p>"
        for s in PTES_STAGES)
    tools_rows = "".join(
        f"<tr><td>{_esc(t['name'])}</td><td>{_esc(t['purpose'])}</td>"
        f"<td>{_esc(t['ptes_stage'])}</td><td>{_esc(t['level'])}</td></tr>"
        for t in list_tools())
    summary_rows = "".join(
        f"<tr><td>{_esc(f['id'])}</td><td>{_esc(f['title'])}</td>"
        f"<td>{_esc(f['severity'])}</td><td>{_esc(f['cvss'])}</td>"
        f"<td>{_esc(f['cwe'])}</td><td>{_esc(f['asset'])}</td>"
        f"<td>{_esc(f['status'])}</td></tr>" for f in findings)
    task_rows = []
    for t in tasks:
        events = store.get_events(t["id"]) if hasattr(store, "get_events") else []
        timeline = "<br>".join(
            f"{_ts(e['ts'])} {_esc(e['old_state'] or '')} → {_esc(e['new_state'])} {_esc(e['note'])}"
            for e in events) or "—"
        task_rows.append(
            f"<tr><td>{t['id']}</td><td>{_esc(t['ssid'])}</td><td>{_esc(t['bssid'])}</td>"
            f"<td>{_esc(t['channel'])}</td><td>{_esc(t['state'])}</td>"
            f"<td>{_esc(t['method'])}</td><td>{_esc(t.get('ptes_stage', ''))}</td>"
            f"<td>{t.get('progress', 0)}%</td>"
            f"<td>{_esc(t.get('result', ''))}</td>"
            f"<td>{_esc(t.get('fail_reason', ''))}</td></tr>"
            f"<tr><td colspan='10' class='timeline'>{timeline}</td></tr>")
    # Attack chain: only when cracked tasks actually form one.
    cracked = [t for t in tasks if t.get("state") == "已破解"]
    if cracked:
        chain = "".join(
            f"<p>#{t['id']} { _esc(t['ssid'])}（{ _esc(t['method'])}）："
            f"扫描 → 攻击 → 已破解（PTES 2 → 5 → 7）</p>" for t in cracked)
    else:
        chain = "<p>本次发现之间未形成完整攻击链（无已破解任务）。</p>"
    fixes = "".join(
        f"<p><b>{_esc(f['id'])}</b>（{_esc(f['priority'])}）：{_esc(f['fix'])}</p>"
        for f in findings) or "<p>无已确认发现，无修复项。</p>"
    retest = "".join(
        f"<p>{_esc(f['id'])}：待复测（复测方法：按复现步骤重做一遍）</p>"
        for f in findings) or "<p>无已确认发现，暂无复测项。</p>"
    pending = "".join(
        f"<tr><td>{_esc(q['queue_no'])}</td><td>{_esc(q['title'])}</td>"
        f"<td>{_esc(q['claimed_severity'])}</td><td>{_esc(q['status'])}</td>"
        f"<td>{_esc(q.get('suggested_outcome', '') or '—')}</td></tr>"
        for q in queue_open) or "<tr><td colspan='5'>待验证清单为空。</td></tr>"
    logs = "".join(f"<div>{_esc(line)}</div>" for line in (log_lines or [])[-200:])
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    doc = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<title>可视化自动破解平台 — 报告 v0.4</title>
<style>body{{background:#0f172a;color:#e2e8f0;font-family:monospace;margin:24px}}
h1,h2{{border-bottom:1px solid #334155}}h2{{color:#4ade80}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #334155;padding:4px 6px;text-align:left;vertical-align:top}}
.timeline{{color:#94a3b8;font-size:12px}}</style></head><body>
<h1>可视化自动破解平台 — 报告 v0.4</h1>
<h2>1 封面与文档控制</h2>
<p>报告版本：v0.4 · 生成时间：{now} · 仅约定目标 · 无 8 分钟规则 · 一键停止</p>
<p>测试类型：WiFi 授权测试（约定目标） · 密级：内部，不外发</p>
<h2>2 执行摘要</h2>
<p>任务总数 {stats.get('total', len(tasks))}，已破解 {stats.get('cracked', 0)}，失败 {stats.get('failed', 0)}，已确认发现 {len(findings)} 条，待验证 {len(queue_open)} 条。最严重的发现见第 5 节汇总表；先修高严重度口令问题。</p>
<h2>3 范围与授权</h2>
<p>{auth_line}</p>
<p>禁用技术：范围外目标、删除数据、拒绝服务、重跑 rockyou（已穷举 0/1）。排除项：白名单外的所有目标（1601 / 同学目标未填入之前不攻击）。</p>
<table><tr><th>SSID</th><th>BSSID</th><th>信道</th><th>备注</th></tr>{scope_rows}</table>
<h2>4 方法论与局限</h2>
<p>框架：PTES 七阶段；工具见附录工具清单；ATT&CK 技术编号待填（方法论清单未填之前不编造）。</p>
{ptes}
<p><b>局限（未测不等于安全）：</b>1601 / 同学目标未填入白名单，未测；Web 功能预留未测；防守自动拦截未建。</p>
<p><b>待验证清单（未进汇总表）：</b></p>
<table><tr><th>编号</th><th>标题</th><th>声称严重度</th><th>状态</th><th>建议结论</th></tr>{pending}</table>
<h2>5 发现汇总表</h2>
<table><tr><th>编号</th><th>标题</th><th>严重度</th><th>CVSS</th><th>CWE</th><th>受影响资产</th><th>状态</th></tr>
{summary_rows if summary_rows else '<tr><td colspan="7">本次无已确认发现。</td></tr>'}</table>
<h2>6 逐条发现</h2>
{_finding_rows(findings)}
<h2>7 攻击链</h2>
{chain}
<h2>8 修复路线图</h2>
<p><b>立即止血：</b></p>{fixes}
<p><b>结构性修复：</b>口令策略改为高熵随机口令并定期更换；关闭 WPS PIN；弱口令资产复查。</p>
<h2>9 复测结果</h2>
{retest}
<p>复测未做之前，任何发现都不写“已修复”。客户说修了，只到“已修复待复测”。</p>
<h2>10 附录</h2>
<p>{_esc(audit_note)}</p>
<p>证据包：report.html、tasks.json、queue.json、log.txt、tasks.db、audit.log（副本）。</p>
<table><tr><th>工具</th><th>用途</th><th>PTES 阶段</th><th>级别</th></tr>{tools_rows}</table>
<h3>自检结果</h3>
<table><tr><th></th><th>项目</th><th>说明</th></tr>{preflight_rows}</table>
<h3>任务时间线</h3>
<table><tr><th>ID</th><th>SSID</th><th>BSSID</th><th>信道</th><th>状态</th><th>方法</th><th>PTES</th><th>进度</th><th>结果</th><th>失败原因</th></tr>
{''.join(task_rows) if task_rows else '<tr><td colspan="10">暂无任务</td></tr>'}</table>
<h3>日志摘录（最近 200 行）</h3>{logs if logs else '<p>暂无日志</p>'}
</body></html>"""
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return out_path


def export_evidence_pack(store, scope, preflight: list, log_lines: list,
                         target_label: str = "all", base_dir: str | None = None,
                         audit_dir: str | None = None) -> str:
    """Export report + tasks.json + queue.json + log.txt + tasks.db
    copy + audit.log copy (original audit log untouched).

    Returns the evidence directory path.
    """
    base = base_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    date = datetime.datetime.now().strftime("%Y-%m-%d")
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in (target_label or "all")) or "all"
    dest = os.path.join(base, "evidence", f"{date}-{safe}")
    os.makedirs(dest, exist_ok=True)
    audit_path = os.path.join(audit_dir, "audit.log") if audit_dir else None
    generate_html_report(store, scope, preflight, log_lines,
                         os.path.join(dest, "report.html"),
                         audit_path=audit_path,
                         auth_info=getattr(scope, "auth_info", None))
    tasks = store.list_tasks()
    with open(os.path.join(dest, "tasks.json"), "w", encoding="utf-8") as fh:
        json.dump(tasks, fh, ensure_ascii=False, indent=2, default=str)
    if hasattr(store, "list_queue"):
        with open(os.path.join(dest, "queue.json"), "w", encoding="utf-8") as fh:
            json.dump(store.list_queue(), fh, ensure_ascii=False, indent=2, default=str)
    with open(os.path.join(dest, "log.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(log_lines or []))
    db_path = getattr(store, "db_path", "")
    if db_path and os.path.exists(db_path):
        shutil.copy2(db_path, os.path.join(dest, "tasks.db"))
    if audit_path and os.path.exists(audit_path):
        shutil.copy2(audit_path, os.path.join(dest, "audit.log"))
    return dest
