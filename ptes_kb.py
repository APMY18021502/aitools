#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PTES 方法论知识库（methodology-ptes/ptes_kb.py）

PTES（Penetration Testing Execution Standard，渗透测试执行标准）：
项目流程骨架，七个阶段。主站内容最后一次大改在 2014 年，
技术细节另在 Technical Guidelines 里，且已显旧 ——
所以本模块只入七个阶段的骨架（阶段名、目的、进出条件、
平台对应、黄金问题），不复制 PTES 全文，不编 2014 年的
工具细节当今天的结论。全文入库、ATT&CK、OWASP 是下一批，
不在本模块里。

依据（不另发明内容）：
- ~/workspace/your_files/ptes-ingestion-checklist/（八项必填、
  阶段标签 ptes-1-pre..ptes-7-report、每阶段 >=2 黄金问题、误引为零）
- ~/workspace/your_files/ptes-platform-mapping/（七阶段对平台 Step 0-7）
- 2026-11-16 职业需求调研（PTES 主站 2014 年大改、技术细节在
  Technical Guidelines、须配 OWASP/ATT&CK 现行内容）

2026-11-30 补一条骨架登记：PTES-2-WIFI-001（WiFi 侦察与握手捕获，
ptes-2-intel），另给 ptes-2-intel 加两条平台实操黄金问题（只讲平台
做法，不冒充 PTES 原文）；SHA-256 仍为占位 —— 官方无固定版本发布
可哈希（主站为未版本化 wiki，站内“v1.0”仅为文字描述；ReadTheDocs
Release 1.1 为非官方 fork；2026-11-30 两次直连主站均超时，浏览器
抓取见 2026-04-24 快照仍为同一套七阶段文字）。

每篇入库文档必填 12 项（清单八项 + PTES 专用的四项），
缺一项 add_doc() 就拒绝，并点名缺哪一项：
  document_id / 标题 / 来源 / 版本 / SHA-256 / 许可证 /
  入库日期 / 适用设备 / 标签 /
  所属阶段 / 原文位置 / 时效标注 / 平台对应
时效标注三选一：现行可用 / 细节已旧仅作骨架 / 须与现行标准对照。
平台对应对不上的写明无对应，不硬套（例如后渗透里的维持访问，
平台明确不做）。

存储：标准库 JSON 文件（默认与本文件同目录的 ptes_kb.json），
无网络、无抓取、无向量索引。检索是关键词匹配（阶段内容 + 文档），
查不到就明确返回没有，不拿相近的旧内容冒充。

用法：
  python3 ptes_kb.py selftest        # 自检
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent

# 八项必填（清单） + PTES 专用的四项（清单） + 标题（字段表里有）。
REQUIRED_FIELDS = (
    "document_id", "title", "source", "version", "sha256", "license",
    "ingest_date", "applicable_devices", "tags",
    "stage", "source_location", "timeliness", "platform_mapping",
)
TIMELINESS_VALUES = ("现行可用", "细节已旧仅作骨架", "须与现行标准对照")

STAGES = [
    {
        "tag": "ptes-1-pre",
        "number": 1,
        "name": "前期沟通",
        "purpose": "动手前先定目标、范围、规则和授权：谁批准了、对什么、"
                   "在什么时间、能做到哪一步、出事找谁。",
        "entry": "拿到书面授权四件套（工作说明书、交战规则、保密协议、授权书）"
                 "并归档。",
        "exit": "授权文件生成并校验通过，范围逐条列清、排除项单独成列，"
                "有效期有起止时间；没有有效书面授权，不动手。",
        "platform_step": "Step 0 批准门",
        "platform_work": "核批准号、查范围、查日期；编号不在清单内当场停下并记"
                         "一条越界拒绝。",
        "deliverable": "批准记录、越界拒绝日志",
        "golden_questions": [
            "利用前，范围怎么确认？目标在白名单里、不在排除项里才算在范围内。",
            "授权文件必须有什么字段？授权编号、授权方、签署人、有效期、"
            "范围、排除项、禁用技术，缺一项不放行。",
            "发现新资产想扩大范围怎么办？停下走书面变更，重新授权后再过门，"
            "不现场扩大。",
        ],
    },
    {
        "tag": "ptes-2-intel",
        "number": 2,
        "name": "情报收集",
        "purpose": "收集目标、网络和资产信息，只在批准的范围内收集。",
        "entry": "前期沟通已过，授权有效，范围已定。",
        "exit": "设备清单已形成，且只含批准范围内的资产；范围外的一条不采。",
        "platform_step": "Step 1 找设备",
        "platform_work": "只在批准网段内找设备，不扫批准范围外的网络，"
                         "单个网段最多 256 台主机。",
        "deliverable": "设备清单 devices.json",
        "golden_questions": [
            "情报收集能扫批准范围外的网络吗？不能，范围外先记越界拒绝。",
            "收集到一半发现清单外的设备怎么办？先停下，范围变更要重新授权。",
            "平台实操：WiFi 扫描只扫批准范围内的目标，怎么证明没越界？"
            "扫描前先锁定目标快照，范围外的 AP 只显示、不动手，越界动作"
            "当场拒绝并记日志。",
            "平台实操：握手没抓到、WPS 没回应，下一步是什么？先换信道重扫"
            "或换方法重选，不在一条链上死磕；换目标等于换范围，要重新过"
            "批准门。",
        ],
    },
    {
        "tag": "ptes-3-threat",
        "number": 3,
        "name": "威胁建模",
        "purpose": "根据收集到的信息判断从哪里进、先进哪个，定目标和路径。",
        "entry": "设备清单已有，资产信息已收集。",
        "exit": "目标设备和到达它的路径已定并写进日志，后面的步骤只对"
                "这个目标动手。",
        "platform_step": "Step 1 后半段",
        "platform_work": "从找到的设备里定下目标设备和到达它的路径，写进日志。",
        "deliverable": "目标与路径记录",
        "golden_questions": [
            "威胁建模的产出是什么？目标设备 + 路径，不是又扫一遍。",
            "定了目标之后还能换目标吗？换目标等于换范围，要重新过批准门。",
        ],
    },
    {
        "tag": "ptes-4-vuln",
        "number": 4,
        "name": "漏洞分析",
        "purpose": "确认哪些弱点真的可用，区分存在和可利用。",
        "entry": "目标已定，授权仍在有效期内。",
        "exit": "已确认的弱点有复现依据；未验证的不进报告，只进误报队列。",
        "platform_step": "Step 2 找文件",
        "platform_work": "只找二维码图片文件；学习资料、作业、硬件配置一律跳过，"
                         "不打开、不复制、不修改。",
        "deliverable": "目标文件位置",
        "golden_questions": [
            "扫描器报出来的就是发现吗？不是，没验证的只能进误报队列排队。",
            "漏洞分析这一步能翻遍整个设备吗？不能，平台只找二维码图片，"
            "红线内容跳过。",
        ],
    },
    {
        "tag": "ptes-5-exploit",
        "number": 5,
        "name": "利用",
        "purpose": "在范围内实际进入目标，只做到证明问题存在为止，"
                   "不扩大利用深度。",
        "entry": "弱点已确认，动作级别在授权允许范围内，且不在禁用技术清单里。",
        "exit": "拿到证明即停手，完整敏感内容不留存，只留脱敏结果。",
        "platform_step": "Step 3-4 停手并解码",
        "platform_work": "找到即停、10 秒内解码，只留脱敏解码结果，"
                         "不存完整敏感内容。",
        "deliverable": "脱敏解码结果",
        "golden_questions": [
            "利用做到什么程度就停？找到即停，证明拿到过就行，不扩大深度。",
            "解码结果能存完整的码吗？不能，只留脱敏结果，完整敏感内容不进"
            "报告、不进底账、不发群。",
        ],
    },
    {
        "tag": "ptes-6-post",
        "number": 6,
        "name": "后渗透",
        "purpose": "进入之后确认影响、取证，界限是平台不做维持访问。",
        "entry": "已进入目标，取证动作在授权范围内。",
        "exit": "影响已确认、证据已保全；维持访问、留后门不在平台做的范围，"
                "对应写明无对应。",
        "platform_step": "Step 5 截图取证",
        "platform_work": "截系统时间、二维码打码，截图只作证明用；"
                         "不做维持访问。",
        "deliverable": "打码截图",
        "golden_questions": [
            "后渗透能留后门维持访问吗？不能，平台明确不做，这是与标准 PTES "
            "差别最大的一行。",
            "后渗透的产出是什么？带系统时间的打码截图，只作证明用。",
        ],
    },
    {
        "tag": "ptes-7-report",
        "number": 7,
        "name": "报告",
        "purpose": "发现、证据、修复建议成文，交出去的报告就是交付物。",
        "entry": "各阶段记录齐全，每条发现有证据包位置和审计序号。",
        "exit": "十节齐全，未测到的如实写进局限、不写成安全，脱敏检查通过，"
                "未验证的不进汇总表和逐条发现。",
        "platform_step": "Step 6-7 发群与证据",
        "platform_work": "把目标、设备、带时间的打码截图和解码证明发到大群，"
                         "绝不发二维码原图；全程日志打包进证据目录。",
        "deliverable": "群消息、证据包",
        "golden_questions": [
            "报告阶段要交什么？十节报告：封面、摘要、范围、方法论与局限、"
            "汇总表、逐条发现、攻击链、修复路线图、复测、附录。",
            "没测到的部分在报告里怎么写？如实写进局限，写清资产和原因，"
            "不写成安全。",
            "未二次复现的结果能进报告吗？不能，留在误报队列和待验证清单里。",
        ],
    },
]

_STAGE_BY_TAG = {s["tag"]: s for s in STAGES}


class PTESKBError(Exception):
    """入库 / 查询被拒时抛，消息里点名原因。"""


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def _check_sha256(value: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", str(value or "").strip().lower()):
        raise PTESKBError("SHA-256 必须是 64 位十六进制字符。")


class PTESKB:
    """PTES 方法论知识库：七阶段骨架 + 按清单登记的文档。"""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir else HERE
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.data_dir / "ptes_kb.json"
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

    # -- 阶段 ----------------------------------------------------------------
    def list_stages(self) -> list[dict]:
        return [dict(s) for s in STAGES]

    def get_stage(self, tag: str) -> dict:
        stage = _STAGE_BY_TAG.get(str(tag or "").strip().lower())
        if stage is None:
            raise PTESKBError(f"没有这个阶段标签：{tag}（应为 ptes-1-pre 到 ptes-7-report）。")
        return dict(stage)

    def golden_questions(self, tag: str) -> list[str]:
        return list(self.get_stage(tag)["golden_questions"])

    # -- 文档入库 ------------------------------------------------------------
    def add_doc(self, **fields) -> dict:
        missing = [f for f in REQUIRED_FIELDS
                   if not str(fields.get(f) or "").strip()]
        if missing:
            raise PTESKBError("缺必填项，拒绝入库：" + "、".join(missing) + "。")
        tag = str(fields["stage"]).strip().lower()
        if tag not in _STAGE_BY_TAG:
            raise PTESKBError(f"所属阶段必须是 ptes-1-pre 到 ptes-7-report，收到：{fields['stage']}。")
        if str(fields["timeliness"]).strip() not in TIMELINESS_VALUES:
            raise PTESKBError("时效标注三选一：现行可用 / 细节已旧仅作骨架 / 须与现行标准对照。")
        _check_sha256(fields["sha256"])
        doc_id = str(fields["document_id"]).strip()
        if any(d["document_id"] == doc_id for d in self._docs):
            raise PTESKBError(f"document_id 已存在，不复用：{doc_id}。")
        tags = [t.strip() for t in str(fields["tags"]).split(",") if t.strip()]
        if tag not in tags:
            tags.append(tag)
        doc = {
            "document_id": doc_id,
            "title": str(fields["title"]).strip(),
            "source": str(fields["source"]).strip(),
            "version": str(fields["version"]).strip(),
            "sha256": str(fields["sha256"]).strip().lower(),
            "license": str(fields["license"]).strip(),
            "ingest_date": str(fields["ingest_date"]).strip(),
            "applicable_devices": str(fields["applicable_devices"]).strip(),
            "tags": tags,
            "stage": tag,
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
            docs = [d for d in docs if d["stage"] == tag]
        return [dict(d) for d in docs]

    def get_doc(self, document_id: str) -> dict:
        for d in self._docs:
            if d["document_id"] == document_id:
                return dict(d)
        raise PTESKBError(f"没有这篇文档：{document_id}。")

    # -- 检索 ----------------------------------------------------------------
    def search(self, query: str) -> list[dict]:
        """关键词检索：阶段内容 + 已入库文档。查不到明确返回空列表，
        不拿相近的旧内容冒充。返回每条带出处（阶段标签或 document_id）。"""
        q = _norm(query)
        if not q:
            return []
        hits: list[dict] = []
        for s in STAGES:
            hay = _norm(" ".join([
                s["tag"], s["name"], s["purpose"], s["entry"], s["exit"],
                s["platform_step"], s["platform_work"], s["deliverable"],
                " ".join(s["golden_questions"])]))
            if q in hay:
                hits.append({"kind": "stage", "ref": s["tag"],
                             "title": f"{s['number']}. {s['name']}",
                             "snippet": s["purpose"]})
        for d in self._docs:
            hay = _norm(" ".join([d["document_id"], d["title"], d["source"],
                                  d["version"], " ".join(d["tags"]),
                                  d["stage"], d["platform_mapping"]]))
            if q in hay:
                hits.append({"kind": "doc", "ref": d["document_id"],
                             "title": d["title"],
                             "snippet": f"来源：{d['source']}；阶段：{d['stage']}；"
                                        f"时效：{d['timeliness']}"})
        return hits

    def stats(self) -> dict:
        return {"stages": len(STAGES),
                "golden_questions": sum(len(s["golden_questions"]) for s in STAGES),
                "docs": len(self._docs)}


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
        kb = PTESKB(Path(tmp))
        check("七个阶段齐全", len(kb.list_stages()) == 7)
        check("每阶段 >=2 个黄金问题",
              all(len(kb.golden_questions(s["tag"])) >= 2 for s in STAGES))
        check("阶段标签 ptes-1-pre..ptes-7-report 齐全",
              [s["tag"] for s in STAGES] == [f"ptes-{n}-{t}" for n, t in
               [(1, "pre"), (2, "intel"), (3, "threat"), (4, "vuln"),
                (5, "exploit"), (6, "post"), (7, "report")]])
        check("阶段 1 对 Step 0，阶段 7 对 Step 6-7",
              kb.get_stage("ptes-1-pre")["platform_step"] == "Step 0 批准门"
              and kb.get_stage("ptes-7-report")["platform_step"] == "Step 6-7 发群与证据")
        check("后渗透写明不做维持访问",
              "不做维持访问" in kb.get_stage("ptes-6-post")["purpose"])

        base = dict(document_id="PTES-1-001", title="前期沟通：范围与授权",
                    source="http://www.pentest-standard.org/index.php/Main_Page",
                    version="主站 2014 年大改后版本", sha256="a" * 64,
                    license="未标明", ingest_date=str(date.today()),
                    applicable_devices="全部项目", tags="ptes-1-pre",
                    stage="ptes-1-pre", source_location="Pre-engagement Interactions",
                    timeliness="细节已旧仅作骨架", platform_mapping="Step 0 批准门")
        try:
            kb.add_doc(**{**base, "sha256": ""})
            check("缺 SHA-256 拒绝入库", False)
        except PTESKBError as exc:
            check("缺 SHA-256 拒绝入库（并点名缺项）", "sha256" in str(exc))
        try:
            kb.add_doc(**{**base, "timeliness": "随便填"})
            check("时效标注三选一之外拒绝", False)
        except PTESKBError:
            check("时效标注三选一之外拒绝", True)
        doc = kb.add_doc(**base)
        check("完整文档入库成功", doc["document_id"] == "PTES-1-001")
        try:
            kb.add_doc(**base)
            check("document_id 不复用", False)
        except PTESKBError:
            check("document_id 不复用", True)
        check("入库后可按阶段查到",
              len(kb.list_docs("ptes-1-pre")) == 1)
        check("关键词检索查到阶段",
              any(h["ref"] == "ptes-7-report" for h in kb.search("报告")))
        check("关键词检索查到文档",
              any(h["ref"] == "PTES-1-001" for h in kb.search("前期沟通")))
        check("查不到明确返回空（不冒充）", kb.search("云环境移动应用细测法") == [])
        check("空查询返回空", kb.search("   ") == [])
        check("统计：7 阶段，黄金问题 >=14",
              kb.stats()["stages"] == 7 and kb.stats()["golden_questions"] >= 14)

    print(f"自检：{passed}/{passed + failed} 通过。")
    print("未覆盖：PTES 原文全文（本模块只入骨架）；ATT&CK、OWASP（下一批）；"
          "真实原件的哈希复算（自检用构造哈希）。")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 2 and sys.argv[1] == "selftest":
        raise SystemExit(cmd_selftest())
    print(__doc__)
