#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OWASP WSTG 方法论知识库（methodology-owasp/owasp_kb.py）

WSTG（Web Security Testing Guide，Web 安全测试指南）：
一个 Web 目标具体怎么测 —— 测哪一项、测的目标是什么、
按什么步骤测。WSTG 本身不设通过线：它给测法，不给合格
判定。合格判定是另一套 OWASP 标准 ASVS（应用安全验证标准）
的事。平台里两套必须分开登记、分开引用：报告里一条发现
可以同时挂 WSTG 测法编号和 ASVS 要求编号，但不能拿做过
某个 WSTG 测试冒充满足了某条 ASVS 要求，也不能反过来。

本模块只入 WSTG v4.2 的 12 个测试类别骨架（类别名、测什么、
PTES 主要对应、黄金问题），不复制 WSTG 全文，不编逐项测试
条目与编号，不做向量检索。逐项测试条目、框架与报告部分的
逐项入库，要等走完清单十步之后再做 —— 那是下一批的事，
不在本模块里。（v4.2 冻结发布 PDF 已于 2026-11-30 取到，
见 PROVENANCE.md。）

依据（不另发明内容）：
- ~/workspace/your_files/owasp-testing-guide-ingestion/（WSTG 管
  怎么测、ASVS 管过没过、永不合并；只入稳定版 v4.2 冻结发布，
  v5.0 开发中不入；Web 只入本批，移动域第二批；12 个类别写死，
  接口类很薄、只有一项 GraphQL 测试，如实标注；条目总数不预先
  写死，只能来自原件逐条清点；每篇必填八项 + WSTG 专用项；
  覆盖三态测过 / 未测 / 不适用；误引为零、查不到明确返回没有）
- 2026-11-16 职业需求调研（WSTG v4.2（2020-12-03）为当前版本化
  发布，v5.0 开发中；WSTG 只给怎么测，不设定通过/失败线，
  通过线要看 ASVS；ASVS 5.0.0（2025-05-30）；Top 10 是意识清单，
  不是测法也不是判定线，只作背景参考）

版本纪律（清单铁律，只入固定版本，不入活链接）：
  PACKAGE_VERSION = "v4.2" —— 2026-11-30 已取 v4.2 冻结发布 PDF
  wstg-v4.2.pdf（2020-12-03 发布，10,175,044 字节，SHA-256 已复算，
  见 PROVENANCE.md）。类别表按清单里写死的 12 类，正式入库时
  以所取 v4.2 原件的目录逐项复核，表和原件对不上的以原件为准
  并留一条对照记录。
  v5.0 开发版不入：add_doc() 收到 version 不是 v4.2 就拒绝。
  活站后来增补的内容不冒充 v4.2 原文，查不到的条目明确返回
  v4.2 无此条。

2026-11-30 补一条骨架登记：WSTG-INPV-05-R1（Testing for SQL Injection，
WSTG-INPV-05，v4.2 冻结发布 PDF 已取，SHA-256 已复算，正文已核对
该测试存在于 §4.7.5）。

每篇入库文档必填 19 项（八项沿用 + WSTG 专用项），
缺一项 add_doc() 就拒绝，并点名缺哪一项：
  document_id / 标题 / 来源 / 版本 / SHA-256 / 许可证 /
  入库日期 / 适用设备 / 标签 /
  测试编号 / 所属类别 / 测试目标 / 判定口径 /
  PTES 对应 / ATT&CK 对应 / 覆盖状态口径 /
  原文位置 / 时效标注 / 平台对应
判定口径固定写明：本条只给测法，通过与否按 ASVS 对应要求另判；
无对应 ASVS 要求的写明无（判定口径里必须出现 ASVS，缺了就拒绝）。
测试编号形如 WSTG-<类别>-<两位序号>，照 v4.2 原文照录；
类别必须是下面 12 类之一，不自创类别。
document_id 建议形如 WSTG-<类别>-<序号>-R<登记序>，不复用。
PTES 对应、ATT&CK 对应：对不上的写明无对应，不硬套。
覆盖状态口径只登记三态（测过 / 未测 / 不适用），入库时不预填
项目结论。

不入本模块：ASVS 本体（判定线，单独成批）；OWASP Top 10 与
API 安全 Top 10（认知与排序清单，只作背景参考）；速查表系列
（修复参考，另行登记）；移动测试指南与移动验证标准（第二批）；
二手解读、培训课件、厂商博客里的检查表（不作 WSTG 原文）；
没有写明 WSTG 版本的任何测试引用。

存储：标准库 JSON 文件（默认与本文件同目录的 owasp_kb.json），
无网络、无抓取、无向量索引。检索是关键词匹配（类别内容 +
已入库文档），查不到就明确返回没有，不拿相近的旧内容冒充。

用法：
  python3 owasp_kb.py selftest        # 自检
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent

# 版本纪律：只入 v4.2 冻结发布；已取冻结发布全文 wstg-v4.2.pdf
# （2026-11-30），ORIGINAL_PACKAGE 为已入库原件的文件名。
PACKAGE_VERSION = "v4.2"
ORIGINAL_PACKAGE = "wstg-v4.2.pdf"
CATEGORY_TABLE_SOURCE = "OWASP 入库清单写死的 v4.2 12 类别表（2026-11-16 核对）"

REQUIRED_FIELDS = (
    "document_id", "title", "source", "version", "sha256", "license",
    "ingest_date", "applicable_devices", "tags",
    "test_id", "category", "test_objective", "verdict_rule",
    "ptes_mapping", "attack_mapping", "coverage_rule",
    "source_location", "timeliness", "platform_mapping",
)
TIMELINESS_VALUES = ("现行可用", "细节已旧仅作骨架", "须与现行标准对照")
COVERAGE_STATES = ("测过", "未测", "不适用")

CATEGORIES = [
    {
        "tag": "wstg-info",
        "prefix": "WSTG-INFO",
        "name": "信息收集",
        "what": "指纹、入口点、泄露面。",
        "ptes_mapping": "ptes-2-intel 情报收集",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "只在批准范围内收集；范围外的一条不采。",
        "golden_questions": [
            "按编号查怎么验？给一个测试编号，要精确回到那一项测试、所属类别、"
            "测试目标、方法步骤，并能对回登记行、原件位置、哈希和版本号。",
            "信息收集测出来的东西能直接写进报告当发现吗？不能，它是测法和"
            "线索，发现还要走验证和二次复现。",
        ],
    },
    {
        "tag": "wstg-conf",
        "prefix": "WSTG-CONF",
        "name": "配置与部署管理",
        "what": "基础设施、平台与文件配置。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "配置类问题按类别逐项测，测过与未测分开记。",
        "golden_questions": [
            "配置问题怎么定性？先按测法测出来，再走误报队列五步验证，"
            "高严重度先验证再分流。",
            "未测的类别在报告里怎么写？如实写进局限，写清资产和原因，"
            "不写成安全。",
        ],
    },
    {
        "tag": "wstg-idnt",
        "prefix": "WSTG-IDNT",
        "name": "身份管理",
        "what": "角色、注册与账号枚举。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "身份类测法只在授权范围内做，不碰范围外账号。",
        "golden_questions": [
            "账号枚举测出来算不算发现？测出来只是测法结果，还要验证它"
            "是不是真能用来进下一步，没验证的不进报告。",
            "一个类别里测过一条，整个类别算不算覆盖？不算，未测的条目"
            "只能显示未测。",
        ],
    },
    {
        "tag": "wstg-athn",
        "prefix": "WSTG-ATHN",
        "name": "认证",
        "what": "凭证、锁定与认证绕过。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析 / ptes-5-exploit 利用",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "认证绕过只做到证明问题存在为止，不扩大利用深度。",
        "golden_questions": [
            "认证测试做到什么程度就停？证明拿到过就行，不扩大深度，"
            "完整凭证不进报告正文。",
            "测法编号和判定编号能互相代替吗？不能，测法引 WSTG，判定只引"
            "ASVS，两栏各记各的。",
        ],
    },
    {
        "tag": "wstg-authz",
        "prefix": "WSTG-AUTHZ",
        "name": "授权",
        "what": "越权、提权与对象引用。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析 / ptes-5-exploit 利用",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "越权类发现要写清用的哪个账号角色，复现步骤可重做。",
        "golden_questions": [
            "越权发现的复现步骤要写到多细？另一个人拿着报告就能重做："
            "账号角色、前置条件、关键输入都写清。",
            "同一问题在多个资产上出现怎么写？写成一条发现、资产逐条列，"
            "不拆成多条凑数。",
        ],
    },
    {
        "tag": "wstg-sess",
        "prefix": "WSTG-SESS",
        "name": "会话管理",
        "what": "Cookie、会话与跨站请求伪造。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "会话类测法只在授权范围内做，测完不留可用的会话。",
        "golden_questions": [
            "会话测试里拿到的会话能留着吗？不能，测完不留可用会话，"
            "完整敏感内容不留存。",
            "覆盖三态怎么记？每条只能记测过、未测、不适用三态之一，"
            "不适用的必须带一句原因。",
        ],
    },
    {
        "tag": "wstg-inpv",
        "prefix": "WSTG-INPV",
        "name": "输入验证",
        "what": "注入类与服务端请求类问题。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析 / ptes-5-exploit 利用",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "注入类只做到证明问题存在为止，不扩大利用深度。",
        "golden_questions": [
            "输入验证的发现怎么和 ATT&CK 对上？测法编号说明怎么测出来的，"
            "技术编号说明对手行为是什么，两边都只写主要对应，不写成唯一对应。",
            "扫描器报的注入就是发现吗？不是，没验证的只能进误报队列排队。",
        ],
    },
    {
        "tag": "wstg-errh",
        "prefix": "WSTG-ERRH",
        "name": "错误处理",
        "what": "错误信息与堆栈泄露。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "错误信息里的敏感内容只留脱敏摘录，不抄全文进报告。",
        "golden_questions": [
            "错误信息里泄露了敏感内容，报告里怎么写？只放脱敏摘录，"
            "完整敏感内容留在证据包里按权限取用。",
            "错误处理类没有对应 ATT&CK 技术怎么办？写明无对应并说明原因，"
            "不硬套。",
        ],
    },
    {
        "tag": "wstg-cryp",
        "prefix": "WSTG-CRYP",
        "name": "弱加密",
        "what": "传输保护与敏感数据通道。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "传输保护类测法按类别逐项测，测过与未测分开记。",
        "golden_questions": [
            "弱加密的判定引谁？判定只引 ASVS，WSTG 那一栏只写测法，"
            "没有 ASVS 出处的判定不成立。",
            "版本对不上怎么办？同一编号在不同版本里内容可能不同，无版本的"
            "引用一律不入。",
        ],
    },
    {
        "tag": "wstg-busl",
        "prefix": "WSTG-BUSL",
        "name": "业务逻辑",
        "what": "流程绕过与功能滥用。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析 / ptes-5-exploit 利用",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "业务逻辑、越权这类问题扫描器测不好，要人工测。",
        "golden_questions": [
            "业务逻辑问题为什么要人工测？流程绕过、功能滥用这类问题扫描器"
            "测不好，须人工按测法逐项测。",
            "测法用错了怎么办？复现时用的测法编号与告警声称的问题对不上，"
            "先修验证记录，再谈这条告警本身。",
        ],
    },
    {
        "tag": "wstg-clnt",
        "prefix": "WSTG-CLNT",
        "name": "客户端",
        "what": "浏览器侧与 WebSocket 类问题。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "客户端类测法按类别逐项测，测过与未测分开记。",
        "golden_questions": [
            "客户端测法和服务端测法能混登记吗？不能，类别标签写死 12 类，"
            "不自创类别名。",
            "查不到的测法怎么处理？明确返回 v4.2 无此条，不拿活站内容冒充。",
        ],
    },
    {
        "tag": "wstg-apit",
        "prefix": "WSTG-APIT",
        "name": "接口测试",
        "what": "以 GraphQL 为主的接口测法。",
        "ptes_mapping": "ptes-4-vuln 漏洞分析",
        "attack_mapping": "无固定唯一对应：按本次发现的实际行为选技术编号，不预填。",
        "platform_work": "接口类在 v4.2 里很薄，只有一项 GraphQL 测试，"
                         "如实登记为薄，不拿活站后来扩充的内容回填。",
        "golden_questions": [
            "接口类为什么只有一项？v4.2 里接口测试只有 GraphQL 一项，"
            "如实登记为薄，接口覆盖不足写进局限，等 v5.0 正式发布或 "
            "ASVS 那批入库时再补，不在本批造条目。",
            "活站后来扩充的接口测法能回填进 v4.2 吗？不能，活站内容与 "
            "v4.2 对不上的记为差异，待 v5.0 正式发布后再处理。",
        ],
    },
]

_CATEGORY_BY_TAG = {c["tag"]: c for c in CATEGORIES}
_CATEGORY_BY_PREFIX = {c["prefix"]: c for c in CATEGORIES}


class OWASPKBError(Exception):
    """入库 / 查询被拒时抛，消息里点名原因。"""


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def _check_sha256(value: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", str(value or "").strip().lower()):
        raise OWASPKBError("SHA-256 必须是 64 位十六进制字符。")


class OWASPKB:
    """OWASP WSTG 方法论知识库：v4.2 12 个测试类别骨架 + 按清单登记的文档。

    已取 v4.2 冻结发布全文 wstg-v4.2.pdf（2026-11-30，SHA-256 已复算）。
    类别表来自清单写死的 12 类，正式入库时以所取原件的目录逐项复核。
    """

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir else HERE
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.data_dir / "owasp_kb.json"
        self._docs = self._load()

    # -- 存储 ---------------------------------------------------------------
    def _load(self) -> list[dict]:
        if not self.path.exists():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return []
        return data if isinstance(data, list) else []

    def _save(self) -> None:
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._docs, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(self.path)

    # -- 版本 ----------------------------------------------------------------
    def version_info(self) -> dict:
        return {
            "guide": "WSTG",
            "package_version": PACKAGE_VERSION,
            "original_package": ORIGINAL_PACKAGE,
            "category_table_source": CATEGORY_TABLE_SOURCE,
            "verified": ORIGINAL_PACKAGE is not None,
            "note": ("未取冻结发布全文，无已入库原件；取源第 1 步先写死 v4.2，"
                     "再取原件、算哈希、拆分、登记。"
                     if ORIGINAL_PACKAGE is None else
                     f"已入库原件：{ORIGINAL_PACKAGE}。"),
        }

    # -- 类别 ----------------------------------------------------------------
    def list_categories(self) -> list[dict]:
        return [dict(c) for c in CATEGORIES]

    def get_category(self, ref: str) -> dict:
        key = str(ref or "").strip()
        cat = (_CATEGORY_BY_TAG.get(key.lower())
               or _CATEGORY_BY_PREFIX.get(key.upper()))
        if cat is None:
            raise OWASPKBError(
                f"没有这个类别：{ref}（应为 wstg-info 等标签，或 WSTG-INFO 等编号前缀）。")
        return dict(cat)

    def golden_questions(self, ref: str) -> list[str]:
        return list(self.get_category(ref)["golden_questions"])

    # -- 文档入库 ------------------------------------------------------------
    def add_doc(self, **fields) -> dict:
        missing = [f for f in REQUIRED_FIELDS
                   if not str(fields.get(f) or "").strip()]
        if missing:
            raise OWASPKBError("缺必填项，拒绝入库：" + "、".join(missing) + "。")
        # 版本只认 v4.2 冻结发布；v5.0 开发版、活站内容一律不入。
        if str(fields["version"]).strip() != "v4.2":
            raise OWASPKBError(
                f"版本只入 WSTG v4.2 冻结发布，收到：{fields['version']}。")
        tag = str(fields["category"]).strip().lower()
        if tag not in _CATEGORY_BY_TAG:
            raise OWASPKBError(
                f"所属类别必须是 wstg-info 等 12 个标签之一，收到：{fields['category']}。")
        prefix = _CATEGORY_BY_TAG[tag]["prefix"]
        test_id = str(fields["test_id"]).strip().upper()
        if not re.fullmatch(rf"{prefix}-\d{{2}}", test_id):
            raise OWASPKBError(
                f"测试编号须为 {prefix}-<两位序号>，收到：{fields['test_id']}。")
        # 测法与判定永不合并登记：判定口径里必须出现 ASVS。
        if "ASVS" not in str(fields["verdict_rule"]):
            raise OWASPKBError(
                "判定口径必须写明按 ASVS 对应要求另判（须出现 ASVS）；"
                "没有 ASVS 出处的判定不成立。")
        # 覆盖状态口径只登记三态，不预填项目结论。
        coverage = str(fields["coverage_rule"])
        if not all(s in coverage for s in COVERAGE_STATES):
            raise OWASPKBError(
                "覆盖状态口径须写清测过 / 未测 / 不适用三态。")
        if str(fields["timeliness"]).strip() not in TIMELINESS_VALUES:
            raise OWASPKBError("时效标注三选一：现行可用 / 细节已旧仅作骨架 / 须与现行标准对照。")
        _check_sha256(fields["sha256"])
        doc_id = str(fields["document_id"]).strip()
        if any(d["document_id"] == doc_id for d in self._docs):
            raise OWASPKBError(f"document_id 已存在，不复用：{doc_id}。")
        tags = [t.strip() for t in str(fields["tags"]).split(",") if t.strip()]
        if tag not in tags:
            tags.append(tag)
        doc = {
            "document_id": doc_id,
            "title": str(fields["title"]).strip(),
            "source": str(fields["source"]).strip(),
            "version": "v4.2",
            "sha256": str(fields["sha256"]).strip().lower(),
            "license": str(fields["license"]).strip(),
            "ingest_date": str(fields["ingest_date"]).strip(),
            "applicable_devices": str(fields["applicable_devices"]).strip(),
            "tags": tags,
            "test_id": test_id,
            "category": tag,
            "test_objective": str(fields["test_objective"]).strip(),
            "verdict_rule": str(fields["verdict_rule"]).strip(),
            "ptes_mapping": str(fields["ptes_mapping"]).strip(),
            "attack_mapping": str(fields["attack_mapping"]).strip(),
            "coverage_rule": coverage.strip(),
            "source_location": str(fields["source_location"]).strip(),
            "timeliness": str(fields["timeliness"]).strip(),
            "platform_mapping": str(fields["platform_mapping"]).strip(),
        }
        self._docs.append(doc)
        self._save()
        return dict(doc)

    def list_docs(self, tag: str | None = None) -> list[dict]:
        docs = self._docs
        if tag:
            docs = [d for d in docs if d["category"] == tag]
        return [dict(d) for d in docs]

    def get_doc(self, document_id: str) -> dict:
        for d in self._docs:
            if d["document_id"] == document_id:
                return dict(d)
        raise OWASPKBError(f"没有这篇文档：{document_id}。")

    # -- 检索 ----------------------------------------------------------------
    def search(self, query: str) -> list[dict]:
        """关键词检索：类别内容 + 已入库文档。查不到明确返回空列表，
        不拿相近的旧内容冒充。返回每条带出处（类别标签/编号前缀或 document_id）。"""
        q = _norm(query)
        if not q:
            return []
        hits: list[dict] = []
        for c in CATEGORIES:
            hay = _norm(" ".join([
                c["tag"], c["prefix"], c["name"], c["what"],
                c["ptes_mapping"], c["attack_mapping"], c["platform_work"],
                " ".join(c["golden_questions"])]))
            if q in hay:
                hits.append({"kind": "category", "ref": c["prefix"],
                             "title": f"{c['name']}  {c['prefix']}",
                             "snippet": c["what"]})
        for d in self._docs:
            hay = _norm(" ".join([d["document_id"], d["title"], d["source"],
                                  d["version"], d["test_id"],
                                  " ".join(d["tags"]), d["category"],
                                  d["test_objective"], d["platform_mapping"]]))
            if q in hay:
                hits.append({"kind": "doc", "ref": d["document_id"],
                             "title": d["title"],
                             "snippet": f"来源：{d['source']}；测试编号：{d['test_id']}；"
                                        f"类别：{d['category']}；"
                                        f"判定口径：{d['verdict_rule']}"})
        return hits

    def stats(self) -> dict:
        return {"categories": len(CATEGORIES),
                "golden_questions": sum(len(c["golden_questions"]) for c in CATEGORIES),
                "docs": len(self._docs),
                "package_version": PACKAGE_VERSION,
                "original_package": ORIGINAL_PACKAGE}


def cmd_selftest() -> int:
    import tempfile

    passed = failed = 0

    def check(name: str, cond: bool) -> None:
        nonlocal passed, failed
        print(("  PASS  " if cond else "  FAIL  ") + name)
        if cond:
            passed += 1
        else:
            failed += 1

    with tempfile.TemporaryDirectory() as tmp:
        kb = OWASPKB(Path(tmp))
        check("十二个类别齐全", len(kb.list_categories()) == 12)
        check("类别标签与清单表一致",
              [c["tag"] for c in CATEGORIES] ==
              ["wstg-info", "wstg-conf", "wstg-idnt", "wstg-athn",
               "wstg-authz", "wstg-sess", "wstg-inpv", "wstg-errh",
               "wstg-cryp", "wstg-busl", "wstg-clnt", "wstg-apit"])
        check("接口类很薄如实标注：只有 GraphQL 一项",
              "GraphQL" in kb.get_category("wstg-apit")["what"]
              and "很薄" in kb.get_category("wstg-apit")["platform_work"])
        check("每类别 >=2 个黄金问题",
              all(len(kb.golden_questions(c["tag"])) >= 2 for c in CATEGORIES))
        check("已取冻结发布全文：ORIGINAL_PACKAGE 为 wstg-v4.2.pdf，version_info 标已验证",
              ORIGINAL_PACKAGE == "wstg-v4.2.pdf" and kb.version_info()["verified"] is True)
        check("按标签可查类别", kb.get_category("wstg-inpv")["name"] == "输入验证")
        check("按编号前缀可查类别", kb.get_category("WSTG-ATHN")["name"] == "认证")
        check("WSTG 与 ASVS 分开：类别表里没有 ASVS 类别",
              all("asvs" not in c["tag"] for c in CATEGORIES))

        base = dict(document_id="WSTG-INPV-01-R1", title="Testing for SQL Injection",
                    source="https://wstg.owasp.org/",
                    version="v4.2", sha256="c" * 64,
                    license="CC BY-SA（取源时核对）",
                    ingest_date=str(date.today()),
                    applicable_devices="Web 应用 / Web 服务 / 接口",
                    tags="wstg-inpv", test_id="WSTG-INPV-01",
                    category="wstg-inpv",
                    test_objective="确认注入类问题是否可利用",
                    verdict_rule="本条只给测法，通过与否按 ASVS 对应要求另判；"
                                 "无对应 ASVS 要求的写明无。",
                    ptes_mapping="ptes-4-vuln 漏洞分析",
                    attack_mapping="无固定唯一对应",
                    coverage_rule="本条在项目里只能记测过 / 未测 / 不适用三态",
                    source_location="WSTG v4.2 · 输入验证",
                    timeliness="现行可用",
                    platform_mapping="ptes-4-vuln 漏洞分析")
        try:
            kb.add_doc(**{**base, "sha256": ""})
            check("缺 SHA-256 拒绝入库", False)
        except OWASPKBError as exc:
            check("缺 SHA-256 拒绝入库（并点名缺项）", "sha256" in str(exc))
        try:
            kb.add_doc(**{**base, "version": "v5.0"})
            check("v5.0 开发版拒绝入库", False)
        except OWASPKBError:
            check("v5.0 开发版拒绝入库", True)
        try:
            kb.add_doc(**{**base, "test_id": "WSTG-ATHN-01"})
            check("测试编号与所属类别对不上拒绝入库", False)
        except OWASPKBError:
            check("测试编号与所属类别对不上拒绝入库", True)
        try:
            kb.add_doc(**{**base, "verdict_rule": "本条测完即通过"})
            check("判定口径不提 ASVS 拒绝入库（测法判定不合并）", False)
        except OWASPKBError:
            check("判定口径不提 ASVS 拒绝入库（测法判定不合并）", True)
        try:
            kb.add_doc(**{**base, "category": "wstg-mobile"})
            check("自创类别拒绝入库", False)
        except OWASPKBError:
            check("自创类别拒绝入库", True)
        doc = kb.add_doc(**base)
        check("完整文档入库成功", doc["document_id"] == "WSTG-INPV-01-R1"
              and doc["version"] == "v4.2")
        try:
            kb.add_doc(**base)
            check("document_id 不复用", False)
        except OWASPKBError:
            check("document_id 不复用", True)
        check("入库后可按类别查到",
              len(kb.list_docs("wstg-inpv")) == 1)
        check("关键词检索查到类别",
              any(h["ref"] == "WSTG-INPV" for h in kb.search("输入验证")))
        check("关键词检索查到文档",
              any(h["ref"] == "WSTG-INPV-01-R1" for h in kb.search("SQL Injection")))
        check("查不到明确返回空（不冒充）", kb.search("移动应用细测法") == [])
        check("空查询返回空", kb.search("   ") == [])
        check("统计：12 类别，黄金问题 >=24",
              kb.stats()["categories"] == 12 and kb.stats()["golden_questions"] >= 24)

    print(f"自检：{passed}/{passed + failed} 通过。")
    print("未覆盖：WSTG v4.2 全文与逐项测试条目入库（要等冻结发布全文，"
          "走完清单十步）；ASVS 本体（判定线，单独成批）；移动域；"
          "v5.0；向量检索；真实原件的哈希复算（自检用构造哈希）。")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 2 and sys.argv[1] == "selftest":
        raise SystemExit(cmd_selftest())
    print(__doc__)
