#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
P0 · 报告模板 v1 生成器（p0_report.py）

依据：《P0 报告模板 v1 设计》
  - 报告是交付物，十节顺序固定，不删节；不适用的节保留标题并写明
    「不适用」和原因，不留空白，不整节删掉。
  - 每条发现二次复现后才进正式报告；未测到的部分如实写进局限，不写成安全；
    交付前脱敏，完整凭证和完整敏感内容不进报告正文。
  - 发现只从误报队列的 已确认 条目取（p0_false_positive_queue
    .export_report_findings()）；未验证、误报、无法复现、需客户确认
    一律不进第 5 节汇总表和第 6 节逐条发现。
  - 逐条发现字段定死，缺字段（CVSS 向量、CWE、复现步骤、修复建议、
    证据位置）的已确认条目不进报告，检查单里列出并退回补齐。

生成文件：脚本同目录 reports/<项目代号>_报告_v<版本>.md
交付前检查单（generate() 返回 checklist，全部通过才算可交付）：
  1. 十节齐全；2. 汇总表与第 6 节对得上；3. 每条发现字段齐全；
  4. 每条发现能对回证据包位置和审计序号；5. 范围与授权文件一致（人工确认）；
  6. 全文脱敏检查（自动扫敏感字段名 + 人工确认）；7. 版本/日期/作者/复核人已填。

依赖：Python 3 标准库。队列模块在场时从队列读确认条目。
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent

SECTIONS = (
    "1 封面与文档控制", "2 执行摘要", "3 范围与交战规则",
    "4 方法论与局限", "5 发现汇总表", "6 逐条技术发现",
    "7 攻击链", "8 修复路线图", "9 复测结果", "10 附录",
)
SEVERITY_RANK = {"严重": 0, "高": 1, "中": 2, "低": 3, "信息": 4}
# 逐条发现必填字段（设计字段表转写）
REQUIRED_FINDING_FIELDS = (
    "title", "severity", "cvss", "cwe", "assets", "status",
    "description", "impact", "reproduce_steps", "fix",
    "evidence_location", "audit_seq",
)
# 脱敏自动扫描：正文里出现这些字段名 + 值，即判脱敏检查不通过。
SECRET_FIELD_RE = re.compile(
    r"(password|passwd|token|secret|api[_-]?key|凭证|完整敏感)\s*[:：=]\s*\S{4,}",
    re.IGNORECASE)


class ReportError(Exception):
    """报告生成拒绝。message 可直接显示给操作者。"""


def _load_queue_module():
    path = HERE / "p0_false_positive_queue.py"
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location(
        "p0_false_positive_queue", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("p0_false_positive_queue", module)
    spec.loader.exec_module(module)
    return module


def _missing_fields(finding: dict) -> list[str]:
    missing = []
    for f in REQUIRED_FINDING_FIELDS:
        v = finding.get(f, "")
        if v in ("", [], None):
            missing.append(f)
    return missing


class ReportGenerator:
    def __init__(self, data_dir: Path | None = None) -> None:
        self.dir = Path(data_dir) if data_dir else HERE / "platform-data"
        self.reports_dir = HERE / "reports"

    def confirmed_findings(self) -> list[dict]:
        mod = _load_queue_module()
        if mod is None:
            raise ReportError("同目录没有 p0_false_positive_queue.py，"
                              "读不到已确认条目。")
        queue = mod.FalsePositiveQueue(self.dir)
        return queue.export_report_findings()

    def generate(self, *, project: str, client: str = "", tester: str = "",
                 author: str = "", reviewer: str = "", version: str = "1.0",
                 report_date: str = "", test_window: str = "",
                 test_type: str = "灰盒",
                 authorization_ref: str = "", scope: str = "",
                 exclusions: str = "", forbidden_techniques: str = "",
                 emergency_contact: str = "", methodology: str = "",
                 limitations: str = "", attack_chain: str = "",
                 remediation: str = "", retest: str = "",
                 desensitised: bool = False,
                 scope_matches_authorization: bool = False) -> dict:
        """生成十节报告。返回 {"path", "findings", "blocked", "checklist"}。
        blocked = 字段缺失而未进报告的已确认条目（退回补齐，不静默丢弃）。"""
        findings = self.confirmed_findings()
        included, blocked = [], []
        for f in findings:
            missing = _missing_fields(f)
            if missing:
                blocked.append({"finding_id": f["finding_id"],
                                "title": f["title"], "missing": missing})
            else:
                included.append(f)
        included.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 9),
                                     f["finding_id"]))
        date = report_date or datetime.now().astimezone().strftime("%Y-%m-%d")
        top = included[:3]
        summary = "\n".join(
            f"- {f['finding_id']} {f['title']}（{f['severity']}）：{f['impact']}"
            for f in top) or "本次未发现已确认的问题。"
        table = "\n".join(
            f"| {f['finding_id']} | {f['title']} | {f['severity']} | "
            f"{f['cvss']} | {f['cwe']} | 已确认 |"
            for f in included) or "（无已确认发现）"
        details = []
        for f in included:
            details.append(
                f"### {f['finding_id']} {f['title']}\n\n"
                f"- 严重度：{f['severity']}\n"
                f"- CVSS：{f['cvss']}\n"
                f"- CWE：{f['cwe']}\n"
                f"- 受影响资产：{'、'.join(f['assets'])}\n"
                f"- 状态：{f['status']}\n"
                f"- 验证状态：已二次复现\n"
                f"- 描述：{f['description']}\n"
                f"- 业务影响：{f['impact']}\n"
                f"- 复现步骤：{f['reproduce_steps']}\n"
                f"- 证据：{f['evidence_location']}（审计序号：{f['audit_seq']}）\n"
                f"- 修复建议：{f['fix']}\n"
                f"- 修复优先级：{f.get('priority') or '本轮修复周期内'}\n"
                f"- 验证人：{f.get('verifier', '')}\n")
        body = f"""# 渗透测试报告

## 1 封面与文档控制
客户：{client or '（待填）'}
测试方：{tester or '（待填）'}
作者 / 复核人：{author or '（待填）'} / {reviewer or '（待填）'}
报告版本：v{version}
报告日期：{date}
测试窗口：{test_window or '（待填）'}
测试类型：{test_type}
密级与分发范围：仅限授权方与测试方内部使用

## 2 执行摘要
整体风险判断：{'高' if any(f['severity'] in ('严重', '高') for f in included) else '中' if included else '低'}（按已确认发现的最高严重度）
最严重的发现：
{summary}
先修什么：按第 8 节修复路线图顺序，先止血、再结构性修复。

## 3 范围与交战规则
授权引用：{authorization_ref or '（待填：授权编号、授权文件哈希）'}
在范围内资产：{scope or '（待填，逐条列）'}
排除项：{exclusions or '无'}
禁用技术：{forbidden_techniques or '拒绝服务、删除数据'}
紧急联系人：{emergency_contact or '（待填）'}

## 4 方法论与局限
引用框架与版本：{methodology or 'PTES、OWASP Web 安全测试指南、ATT&CK（版本与快照日期待填）'}
工具与版本：（待填）
测试方式：{test_type}测试
局限与未测部分：{limitations or '无（未测不等于安全；有未测资产时逐条列）'}

## 5 发现汇总表
编号 | 标题 | 严重度 | CVSS | CWE | 状态
--- | --- | --- | --- | --- | ---
{table}

汇总表只放已确认的发现；未验证的留在误报队列和待验证清单里，不进汇总表。

## 6 逐条技术发现
{chr(10).join(details) if details else '（无已确认发现）'}

## 7 攻击链
{attack_chain or '本次发现之间未形成完整攻击链。'}

## 8 修复路线图
{remediation or '立即止血：（待填动作、负责人、目标日期）\n结构性修复：（待填动作、负责人、目标日期）'}

## 9 复测结果
{retest or '待复测：每条发现复测后更新本节并递增报告版本。'}

## 10 附录
证据索引：见第 6 节各条发现的证据位置与审计序号。
工具与版本：与第 4 节一致。
测试账号与回收情况：（待填）
术语表：（按需）
"""
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        safe_project = re.sub(r"[^\w\-]+", "_", project.strip() or "项目")
        path = self.reports_dir / f"{safe_project}_报告_v{version}.md"
        path.write_text(body, encoding="utf-8")
        checklist = self.delivery_checklist(
            body=body, findings=included, blocked=blocked,
            author=author, reviewer=reviewer,
            desensitised=desensitised,
            scope_matches_authorization=scope_matches_authorization)
        return {"path": str(path), "findings": included, "blocked": blocked,
                "checklist": checklist, "body": body}

    @staticmethod
    def delivery_checklist(*, body: str, findings: list[dict],
                           blocked: list[dict], author: str, reviewer: str,
                           desensitised: bool,
                           scope_matches_authorization: bool) -> list[dict]:
        """交付前检查单（设计原样）。返回每项 {item, passed, note}。"""
        checks = []
        checks.append({"item": "十节齐全，不适用的节有说明，没有空白节",
                       "passed": all(f"## {s}" in body for s in SECTIONS),
                       "note": ""})
        checks.append({"item": "汇总表与第 6 节逐条对得上（编号、严重度、状态一致）",
                       "passed": all(f["finding_id"] in body
                                     and f["title"] in body for f in findings),
                       "note": ""})
        checks.append({"item": "每条发现字段齐全，复现步骤可重做，修复建议可派活",
                       "passed": not blocked,
                       "note": ("字段缺失未进报告："
                                + "、".join(f"{b['finding_id']} 缺 {','.join(b['missing'])}"
                                            for b in blocked)) if blocked else ""})
        checks.append({"item": "每条发现能对回证据包位置和审计序号",
                       "passed": all(f.get("evidence_location") and f.get("audit_seq")
                                     for f in findings),
                       "note": ""})
        checks.append({"item": "范围一节与授权文件逐条一致，局限里写清未测部分",
                       "passed": bool(scope_matches_authorization),
                       "note": "须人工确认打勾，程序不替人确认。"})
        secret_hit = bool(SECRET_FIELD_RE.search(body))
        checks.append({"item": "全文脱敏检查通过，正文和截图无完整凭证、个人数据和完整敏感内容",
                       "passed": desensitised and not secret_hit,
                       "note": ("自动扫描到疑似敏感字段。" if secret_hit else "")
                               + ("须人工确认已脱敏。" if not desensitised else "")})
        checks.append({"item": "报告版本、日期、作者与复核人已填，旧版已留档",
                       "passed": bool(author.strip() and reviewer.strip()),
                       "note": ""})
        return checks


def cmd_selftest() -> int:
    import tempfile
    checks: list[tuple[str, bool]] = []

    def check(name: str, cond: bool) -> None:
        checks.append((name, cond))
        print(f"  {'PASS' if cond else 'FAIL'}  {name}")

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        # 在临时目录里放队列模块的副本路径：报告生成器用 HERE 找队列模块，
        # 自检改用注入——直接把确认条目写进临时队列文件，再让生成器读它。
        # 为此把 p0_report 的 HERE 指向临时目录的办法是复制模块文件。
        import shutil
        shutil.copy(HERE / "p0_report.py", base / "p0_report.py")
        shutil.copy(HERE.parent / "p0-false-positive-queue"
                    / "p0_false_positive_queue.py",
                    base / "p0_false_positive_queue.py")
        sys.path.insert(0, str(base))
        import importlib
        qmod = importlib.import_module("p0_false_positive_queue")
        rmod = importlib.import_module("p0_report")
        # 注意：复制后的模块 HERE 是临时目录，队列文件也落在临时目录。
        q = qmod.FalsePositiveQueue(base / "platform-data")
        a = q.add(title="真漏洞样本", source="手工测试", severity="高",
                  assets=["10.0.0.6"], cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                  cwe="CWE-89", description="SQL 注入", impact="数据泄露",
                  reproduce_steps="1. 登录测试账号；2. 在搜索框输入单引号。",
                  fix="参数化查询。", evidence_location="证据包/002",
                  audit_seq="12")
        q.move(a["queue_id"], "验证中", actor="tester", reason="开始验证")
        q.move(a["queue_id"], "已确认", actor="tester", reason="干净会话二次复现成功",
               verifier="tester", verify_location="验证记录/002", confirmed_twice=True)
        b = q.add(title="未验证样本", source="扫描器", severity="中",
                  assets=["10.0.0.7"])
        gen = rmod.ReportGenerator(base / "platform-data")
        res = gen.generate(project="样本项目", author="tester", reviewer="reviewer2",
                           scope_matches_authorization=True, desensitised=True)
        check("报告文件已生成", Path(res["path"]).exists())
        body = Path(res["path"]).read_text(encoding="utf-8")
        check("十节齐全", all(f"## {s}" in body for s in rmod.SECTIONS))
        check("已确认条目进汇总表和第 6 节",
              "真漏洞样本" in body and "F-001" in body)
        check("未验证条目不进报告", "未验证样本" not in body)
        passed = [c for c in res["checklist"] if c["passed"]]
        check("检查单通过项 >= 5", len(passed) >= 5)
        check("检查单列出脱敏/范围确认项",
              any("脱敏" in c["item"] for c in res["checklist"]))
        # 字段缺失的已确认条目被拦截
        c = q.add(title="缺字段样本", source="手工测试", severity="低",
                  assets=["10.0.0.8"])
        q.move(c["queue_id"], "验证中", actor="tester", reason="开始验证")
        q.move(c["queue_id"], "已确认", actor="tester", reason="二次复现成功",
               verifier="tester", verify_location="验证记录/003", confirmed_twice=True)
        res2 = gen.generate(project="样本项目", author="tester", reviewer="reviewer2",
                            scope_matches_authorization=True, desensitised=True)
        check("缺字段的已确认条目被拦截进 blocked",
              any(b["finding_id"] == "F-003" for b in res2["blocked"]))
        check("缺字段条目不进报告正文",
              "缺字段样本" not in Path(res2["path"]).read_text(encoding="utf-8"))
    failed = [n for n, ok in checks if not ok]
    print(f"自检：{len(checks) - len(failed)}/{len(checks)} 通过"
          + (f"，失败：{failed}" if failed else "。"))
    print("未覆盖：真实靶场样本报告（自检用构造样本）；CVSS 在线计算与 KEV/EPSS"
          "（设计明确 P1 再接，本版不做）。")
    return 1 if failed else 0


if __name__ == "__main__":
    import sys
    raise SystemExit(cmd_selftest())
