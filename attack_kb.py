#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MITRE ATT&CK 方法论知识库（methodology-attack/attack_kb.py）

ATT&CK：攻击者行为的通用语言 —— 战术（对手想干什么）
→ 技术（用什么方法）→ 子技术 → 程序。PTES 管阶段，
ATT&CK 管行为；一条发现同时挂两套标签，PTES 阶段说明
它在项目流程的哪一步，ATT&CK 编号说明对手行为是什么，
谁也不替代谁。

本模块只入企业域战术骨架（15 项战术，见下表），不复制
ATT&CK 全文，不编技术与子技术清单，不做向量检索。
全文、技术与子技术、检测与缓解的逐项入库，要等走完
清单十步之后再做 —— 那是下一批的事，不在本模块里。
（官方整包 v20.1 已于 2026-11-30 取到，见 PROVENANCE.md。）

依据（不另发明内容）：
- ~/workspace/your_files/mitre-attack-ingestion-checklist/
  （固定版本整包、不抓活网页、升级走差分不覆盖、
  企业域先入、移动域第二批、工业控制域暂缓；
  战术表 15 项，含 2026 年 4 月版本防御规避拆成
  隐匿 TA0005 与防御削弱 TA0112；每战术 >=2 黄金问题、
  误引为零、查不到明确返回没有）
- 2026-11-16 职业需求调研（ATT&CK 是行为语言，只描述
  攻击者怎么做；版本更新快，须记录所用版本与快照日期；
  ATT&CK 当前版本号须以 STIX 发布包的版本文件为准，
  不可只抄综述数字 —— 综述称 Enterprise v20 自
  2026-10-13 发布、含 15 个战术，但官网首页首屏未显示
  版本号，所以本模块不把 v20 写成已入库版本）

版本纪律（清单铁律，只入固定版本，不入活链接）：
  PACKAGE_VERSION = "20.1" —— 2026-11-30 已取官方整包
  enterprise-attack-20.1.json（2026-11-05 发布，55,277,605 字节，
  SHA-256 已复算，见 PROVENANCE.md）。战术表按 15 项写，是按
  清单里 2026-11-16 核对的官方矩阵与版本说明（2026 年 4 月版本）；
  2026-11-30 已对 v20.1 整包逐项差分复核：15 项全对，无增减、
  无改名、无废弃/撤销，隐匿 TA0005 与防御削弱 TA0112 的拆分
  与 v20.1 一致；引用按 v20.1 有效。
  旧的防御规避（单一战术）已退役：拆分前版本写的
  防御规避，必须按官方跨版本对照逐项落到隐匿或防御削弱，
  并留对照记录；查不到对照依据的标注待确认，不猜着归。

2026-11-30 补一条骨架登记：ATTCK-ENT-T1040-001（WiFi 握手捕获，
TA0006/T1040；WPS PIN 猜测与离线跑包属 TA0006/T1110，未单独登记）；
SHA-256 已复算（整包 v20.1，2026-11-30）。

每篇入库文档必填 18 项（八项沿用 + ATT&CK 专用项），
缺一项 add_doc() 就拒绝，并点名缺哪一项：
  document_id / 标题 / 来源 / 版本 / SHA-256 / 许可证 /
  入库日期 / 适用设备 / 标签 /
  战术 / 技术编号 / 适用平台 / 对象状态 /
  检测关联 / 缓解关联 / 原文位置 / 时效标注 / 平台对应
对象状态三选一：现行 / 已废弃 / 已撤销。
检测关联、缓解关联原文没有的写明无，不编造补齐。
技术编号：战术写 TA 开头编号；技术写 T 开头编号，
子技术写全（主技术编号加三位后缀）。
document_id 建议形如 ATTCK-ENT-<技术编号>，不复用。
PTES 对应对不上的写明无对应，不硬套（例如侦察、资源准备
大多发生在目标环境之外，平台的检测覆盖不到）。

域：企业域先入；移动域第二批（战术和技术编号独立，
不和企业域混登记）；工业控制域暂缓 —— 本模块不含
工业控制域战术，只登记暂缓决定。

存储：标准库 JSON 文件（默认与本文件同目录的 attack_kb.json），
无网络、无抓取、无向量索引。检索是关键词匹配（战术内容 +
已入库文档），查不到就明确返回没有，不拿相近的旧内容冒充。

用法：
  python3 attack_kb.py selftest        # 自检
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent

# 版本纪律：已取官方整包 v20.1（2026-11-30），见 PROVENANCE.md。
PACKAGE_VERSION = "20.1"
PACKAGE_DOMAIN = "企业域"
# 战术表来源：清单里 2026-11-16 核对的官方矩阵与版本说明，
# 2026 年 4 月版本防御规避拆成隐匿与防御削弱，战术总数 14 变 15。
# 正式入库时按所定版本逐项复核。
TACTIC_TABLE_SOURCE = "2026-11-30 对 v20.1 整包逐项差分复核（15 项全对，无增减/改名/废弃/撤销，见 PROVENANCE.md）"

REQUIRED_FIELDS = (
    "document_id", "title", "source", "version", "sha256", "license",
    "ingest_date", "applicable_devices", "tags",
    "tactic", "technique_id", "platforms", "object_status",
    "detection_ref", "mitigation_ref",
    "source_location", "timeliness", "platform_mapping",
)
TIMELINESS_VALUES = ("现行可用", "细节已旧仅作骨架", "须与现行标准对照")
OBJECT_STATUS_VALUES = ("现行", "已废弃", "已撤销")

TACTICS = [
    {
        "tag": "attack-recon",
        "tactic_id": "TA0043",
        "name": "侦察",
        "purpose": "动手前先摸清目标。",
        "ptes_mapping": "无对应（PTES 阶段外：动手前阶段，大多发生在目标环境之外）",
        "platform_work": "攻击链记录里保留，用来说明对手是怎么找上门的；"
                         "不拿它算防守覆盖率。",
        "golden_questions": [
            "侦察发生在目标环境之外，平台能检测到吗？大多检测不到，"
            "不拿它算防守覆盖率，但攻击链记录里要保留。",
            "按编号查怎么验？给一个技术编号，要精确回到那一项技术、"
            "所属战术、适用平台、检测和缓解，并对回登记行和版本号。",
        ],
    },
    {
        "tag": "attack-resource",
        "tactic_id": "TA0042",
        "name": "资源准备",
        "purpose": "先备好基础设施和能力。",
        "ptes_mapping": "无对应（PTES 阶段外：动手前阶段，大多发生在目标环境之外）",
        "platform_work": "攻击链记录里保留；不拿它算防守覆盖率。",
        "golden_questions": [
            "资源准备为什么不算防守覆盖？它大多发生在目标环境之外，"
            "平台的检测覆盖不到。",
            "一项技术可以挂多个战术吗？可以，登记时全列，检索时任一"
            "战术都能查到它。",
        ],
    },
    {
        "tag": "attack-initial",
        "tactic_id": "TA0001",
        "name": "初始访问",
        "purpose": "第一次进到目标环境。",
        "ptes_mapping": "ptes-5-exploit 利用",
        "platform_work": "攻击链第一段：对手怎么第一次进来的，逐段标技术编号再回查。",
        "golden_questions": [
            "攻击链查怎么验？拿一条自有靶场真实跑过的链，从初始访问到"
            "影响逐段标技术编号再回查，标不上的段写明是 ATT&CK 没有"
            "对应项还是平台记录缺细节，不拿相近技术硬凑。",
            "一条发现同时挂几套标签？PTES 阶段 + ATT&CK 编号各记各的，"
            "谁也不替代谁。",
        ],
    },
    {
        "tag": "attack-exec",
        "tactic_id": "TA0002",
        "name": "执行",
        "purpose": "在目标上跑起自己的代码。",
        "ptes_mapping": "ptes-5-exploit 利用",
        "platform_work": "利用阶段的行为编号；只做到证明问题存在为止，不扩大深度。",
        "golden_questions": [
            "执行这一步的检测怎么查？给一项技术要能查到它的检测思路；"
            "反过来给一条平台已有的检测规则，要能查到它声称覆盖的技术编号。",
            "两边对不上怎么办？记为覆盖缺口，不算已覆盖。",
        ],
    },
    {
        "tag": "attack-persist",
        "tactic_id": "TA0003",
        "name": "持久化",
        "purpose": "重启、换凭证后还能回来。",
        "ptes_mapping": "ptes-6-post 后渗透",
        "platform_work": "后渗透行为编号；平台本身不做维持访问，这一项只作"
                         "对手行为登记，不作平台动作。",
        "golden_questions": [
            "持久化和平台的后渗透有什么不同？对手想留下来，平台不做"
            "维持访问、不留后门。",
            "没有对应技术的发现怎么写？写明无对应并说明原因，不留空、"
            "不硬套。",
        ],
    },
    {
        "tag": "attack-privesc",
        "tactic_id": "TA0004",
        "name": "权限提升",
        "purpose": "拿到更高的权限。",
        "ptes_mapping": "ptes-5-exploit 利用 / ptes-6-post 后渗透",
        "platform_work": "利用与后渗透之间的行为编号，按实际发生的段标注。",
        "golden_questions": [
            "同一项技术出现在多个战术下，报告里怎么写？写清这次发现用"
            "的是其中哪个战术语境，不把多归属压成一个。",
            "权限提升的检测覆盖怎么算？只算已验收登记的检测，不假装"
            "全覆盖。",
        ],
    },
    {
        "tag": "attack-stealth",
        "tactic_id": "TA0005",
        "name": "隐匿",
        "purpose": "藏住动作，看起来像正常行为。",
        "ptes_mapping": "ptes-5-exploit 利用 / ptes-6-post 后渗透",
        "platform_work": "2026 年 4 月版本由旧防御规避拆分而来；旧记录须走"
                         "跨版本对照才能引用。",
        "golden_questions": [
            "隐匿和防御削弱怎么分？隐匿是藏住动作，防御削弱是破坏防御"
            "本身，让防守方看不见或信不过。",
            "旧记录写着防御规避，能直接沿用吗？不能，必须按官方跨版本"
            "对照逐项落到隐匿或防御削弱，并留对照记录；查不到对照依据"
            "的标注待确认。",
        ],
    },
    {
        "tag": "attack-impair",
        "tactic_id": "TA0112",
        "name": "防御削弱",
        "purpose": "破坏防御本身，让防守方看不见或信不过。",
        "ptes_mapping": "ptes-5-exploit 利用 / ptes-6-post 后渗透",
        "platform_work": "2026 年 4 月版本由旧防御规避拆分而来；旧记录须走"
                         "跨版本对照才能引用。",
        "golden_questions": [
            "防御削弱为什么单独立项？它针对的是防御本身，不是藏动作，"
            "检测和缓解的思路不同。",
            "拆分后战术总数是多少？由 14 项变 15 项，旧的防御规避作为"
            "单一战术退役。",
        ],
    },
    {
        "tag": "attack-cred",
        "tactic_id": "TA0006",
        "name": "凭证访问",
        "purpose": "偷到账号、口令和令牌。",
        "ptes_mapping": "ptes-5-exploit 利用 / ptes-6-post 后渗透",
        "platform_work": "凭证类行为编号；与误报队列衔接：告警声称命中的"
                         "技术编号与实际行为对不对得上，先对编号再谈告警本身。",
        "golden_questions": [
            "告警判误报还是确认，要多对一步什么？它声称命中的技术编号"
            "与实际行为对不对得上；编号对不上的先修检测的映射。",
            "偷到的凭证能写进报告正文吗？不能，完整凭证不进报告正文，"
            "只留脱敏摘录和证据包位置。",
        ],
    },
    {
        "tag": "attack-discovery",
        "tactic_id": "TA0007",
        "name": "发现",
        "purpose": "摸清已控环境里有什么。",
        "ptes_mapping": "ptes-6-post 后渗透",
        "platform_work": "已控环境内的摸查行为编号。",
        "golden_questions": [
            "发现和侦察有什么不同？侦察在动手前、目标环境之外；发现是"
            "已经进来之后摸清已控环境。",
            "查不到的技术怎么处理？明确返回没有或已废弃，不拿现行相近项冒充。",
        ],
    },
    {
        "tag": "attack-lateral",
        "tactic_id": "TA0008",
        "name": "横向移动",
        "purpose": "从一台机器挪到下一台。",
        "ptes_mapping": "ptes-6-post 后渗透",
        "platform_work": "横向移动行为编号；追踪时以技术为线索横向排查同一"
                         "标识是否出现在其它主机。",
        "golden_questions": [
            "横向移动的追踪怎么做？以技术为线索排查同一标识是否出现在"
            "其它主机，拉时间线，先保全再清除。",
            "白名单动作能引用技术编号吗？可以说明防的是哪类行为，但能不"
            "能自动仍只看白名单自己的三条硬规则。",
        ],
    },
    {
        "tag": "attack-collection",
        "tactic_id": "TA0009",
        "name": "收集",
        "purpose": "把要偷的数据先拢到一处。",
        "ptes_mapping": "ptes-6-post 后渗透",
        "platform_work": "收集行为编号；只找二维码图片文件，红线内容跳过。",
        "golden_questions": [
            "收集阶段能翻遍整个设备吗？不能，平台只找二维码图片，"
            "学习资料、作业、硬件配置一律跳过。",
            "收集到的数据能存完整的吗？不能，只留脱敏结果，完整敏感内容"
            "不进报告、不进底账、不发群。",
        ],
    },
    {
        "tag": "attack-c2",
        "tactic_id": "TA0011",
        "name": "命令与控制",
        "purpose": "和已控机器保持联系。",
        "ptes_mapping": "ptes-6-post 后渗透",
        "platform_work": "命令与控制行为编号。",
        "golden_questions": [
            "命令与控制的检测怎么验？给技术查检测思路，给检测规则反查"
            "它声称覆盖的技术编号，两边对不上记覆盖缺口。",
            "版本升级时引用怎么办？新版整包单独登记、旧版保留并标注被"
            "哪个版本接替，引用的是哪个版本永远查得回去。",
        ],
    },
    {
        "tag": "attack-exfil",
        "tactic_id": "TA0010",
        "name": "外传",
        "purpose": "把数据弄出目标环境。",
        "ptes_mapping": "ptes-6-post 后渗透",
        "platform_work": "外传行为编号；完整敏感内容不外传、不发群。",
        "golden_questions": [
            "外传阶段平台发什么？只发脱敏解码结果和打码截图，绝不发"
            "二维码原图。",
            "外传查不到对应技术怎么办？写明是 ATT&CK 没有对应项还是平台"
            "记录缺细节，不硬凑。",
        ],
    },
    {
        "tag": "attack-impact",
        "tactic_id": "TA0040",
        "name": "影响",
        "purpose": "破坏、加密或扰乱业务本身。",
        "ptes_mapping": "ptes-6-post 后渗透 / ptes-7-report 报告",
        "platform_work": "攻击链末段；进报告时按战术先后排列技术编号，"
                         "拼不成链就不硬拼。",
        "golden_questions": [
            "单点发现拼不成链，攻击链一节怎么写？写明未形成完整攻击链，"
            "不硬拼。",
            "影响类发现的报告字段还缺什么？ATT&CK 技术编号和所引版本号是"
            "逐条发现的必填项，没有对应技术的写明无对应并说明原因。",
        ],
    },
]

_TACTIC_BY_TAG = {t["tag"]: t for t in TACTICS}
_TACTIC_BY_ID = {t["tactic_id"]: t for t in TACTICS}


class ATTCKKBError(Exception):
    """入库 / 查询被拒时抛，消息里点名原因。"""


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def _check_sha256(value: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", str(value or "").strip().lower()):
        raise ATTCKKBError("SHA-256 必须是 64 位十六进制字符。")


class ATTCKKB:
    """ATT&CK 方法论知识库：企业域 15 战术骨架 + 按清单登记的文档。

    已取官方整包 v20.1（enterprise-attack-20.1.json，2026-11-30，
    SHA-256 已复算）。战术表已于 2026-11-30 对 v20.1 整包逐项
    差分复核：15 项全对，无增减、无改名、无废弃/撤销。
    """

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir else HERE
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.data_dir / "attack_kb.json"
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
            "domain": PACKAGE_DOMAIN,
            "package_version": PACKAGE_VERSION,
            "tactic_table_source": TACTIC_TABLE_SOURCE,
            "verified": PACKAGE_VERSION is not None,
            "note": ("未取整包，无已入库版本；取源第 1 步先写死版本号。"
                     if PACKAGE_VERSION is None else
                     f"已入库版本：{PACKAGE_VERSION}。"),
        }

    # -- 战术 ----------------------------------------------------------------
    def list_tactics(self) -> list[dict]:
        return [dict(t) for t in TACTICS]

    def get_tactic(self, ref: str) -> dict:
        key = str(ref or "").strip()
        tactic = _TACTIC_BY_TAG.get(key.lower()) or _TACTIC_BY_ID.get(key.upper())
        if tactic is None:
            raise ATTCKKBError(
                f"没有这个战术：{ref}（应为 attack-recon 等标签，或 TA0001 等编号）。")
        return dict(tactic)

    def golden_questions(self, ref: str) -> list[str]:
        return list(self.get_tactic(ref)["golden_questions"])

    # -- 文档入库 ------------------------------------------------------------
    def add_doc(self, **fields) -> dict:
        missing = [f for f in REQUIRED_FIELDS
                   if not str(fields.get(f) or "").strip()]
        if missing:
            raise ATTCKKBError("缺必填项，拒绝入库：" + "、".join(missing) + "。")
        tag = str(fields["tactic"]).strip().lower()
        if tag not in _TACTIC_BY_TAG:
            raise ATTCKKBError(
                f"所属战术必须是 attack-recon 等 15 个标签之一，收到：{fields['tactic']}。")
        if str(fields["timeliness"]).strip() not in TIMELINESS_VALUES:
            raise ATTCKKBError("时效标注三选一：现行可用 / 细节已旧仅作骨架 / 须与现行标准对照。")
        if str(fields["object_status"]).strip() not in OBJECT_STATUS_VALUES:
            raise ATTCKKBError("对象状态三选一：现行 / 已废弃 / 已撤销。")
        _check_sha256(fields["sha256"])
        doc_id = str(fields["document_id"]).strip()
        if any(d["document_id"] == doc_id for d in self._docs):
            raise ATTCKKBError(f"document_id 已存在，不复用：{doc_id}。")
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
            "tactic": tag,
            "technique_id": str(fields["technique_id"]).strip().upper(),
            "platforms": str(fields["platforms"]).strip(),
            "object_status": str(fields["object_status"]).strip(),
            "detection_ref": str(fields["detection_ref"]).strip(),
            "mitigation_ref": str(fields["mitigation_ref"]).strip(),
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
            docs = [d for d in docs if d["tactic"] == tag]
        return [dict(d) for d in docs]

    def get_doc(self, document_id: str) -> dict:
        for d in self._docs:
            if d["document_id"] == document_id:
                return dict(d)
        raise ATTCKKBError(f"没有这篇文档：{document_id}。")

    # -- 检索 ----------------------------------------------------------------
    def search(self, query: str) -> list[dict]:
        """关键词检索：战术内容 + 已入库文档。查不到明确返回空列表，
        不拿相近的旧内容冒充。返回每条带出处（战术标签/编号或 document_id）。"""
        q = _norm(query)
        if not q:
            return []
        hits: list[dict] = []
        for t in TACTICS:
            hay = _norm(" ".join([
                t["tag"], t["tactic_id"], t["name"], t["purpose"],
                t["ptes_mapping"], t["platform_work"],
                " ".join(t["golden_questions"])]))
            if q in hay:
                hits.append({"kind": "tactic", "ref": t["tactic_id"],
                             "title": f"{t['name']}  {t['tactic_id']}",
                             "snippet": t["purpose"]})
        for d in self._docs:
            hay = _norm(" ".join([d["document_id"], d["title"], d["source"],
                                  d["version"], d["technique_id"],
                                  " ".join(d["tags"]), d["tactic"],
                                  d["platform_mapping"]]))
            if q in hay:
                hits.append({"kind": "doc", "ref": d["document_id"],
                             "title": d["title"],
                             "snippet": f"来源：{d['source']}；战术：{d['tactic']}；"
                                        f"技术编号：{d['technique_id']}；"
                                        f"状态：{d['object_status']}"})
        return hits

    def stats(self) -> dict:
        return {"tactics": len(TACTICS),
                "golden_questions": sum(len(t["golden_questions"]) for t in TACTICS),
                "docs": len(self._docs),
                "domain": PACKAGE_DOMAIN,
                "package_version": PACKAGE_VERSION}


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
        kb = ATTCKKB(Path(tmp))
        check("十五个战术齐全", len(kb.list_tactics()) == 15)
        check("战术编号与清单表一致",
              [t["tactic_id"] for t in TACTICS] ==
              ["TA0043", "TA0042", "TA0001", "TA0002", "TA0003", "TA0004",
               "TA0005", "TA0112", "TA0006", "TA0007", "TA0008", "TA0009",
               "TA0011", "TA0010", "TA0040"])
        check("防御规避已拆成隐匿 TA0005 与防御削弱 TA0112，"
              "没有单一防御规避战术",
              kb.get_tactic("TA0005")["name"] == "隐匿"
              and kb.get_tactic("TA0112")["name"] == "防御削弱"
              and all(t["name"] != "防御规避" for t in TACTICS))
        check("每战术 >=2 个黄金问题",
              all(len(kb.golden_questions(t["tag"])) >= 2 for t in TACTICS))
        check("侦察、资源准备写明无对应（动手前，目标环境之外）",
              kb.get_tactic("TA0043")["ptes_mapping"].startswith("无对应")
              and kb.get_tactic("TA0042")["ptes_mapping"].startswith("无对应"))
        check("已取整包 v20.1：PACKAGE_VERSION 为 20.1，version_info 标已验证",
              PACKAGE_VERSION == "20.1" and kb.version_info()["verified"] is True)
        check("工业控制域暂缓：战术表里没有工控战术",
              all("工控" not in t["name"] and "ICS" not in t["tag"] for t in TACTICS))
        check("按编号可查战术", kb.get_tactic("TA0001")["name"] == "初始访问")
        check("按标签可查战术", kb.get_tactic("attack-c2")["tactic_id"] == "TA0011")

        base = dict(document_id="ATTCK-ENT-TA0001", title="初始访问战术登记",
                    source="https://attack.mitre.org/matrices/enterprise/",
                    version="待取源第 1 步写死", sha256="b" * 64,
                    license="MITRE Terms of Use（取源时核对）",
                    ingest_date=str(date.today()),
                    applicable_devices="Windows、Linux、macOS、云、容器、网络设备",
                    tags="attack-initial", tactic="attack-initial",
                    technique_id="TA0001", platforms="Windows、Linux",
                    object_status="现行", detection_ref="无",
                    mitigation_ref="无",
                    source_location="Enterprise 矩阵 · 初始访问",
                    timeliness="须与现行标准对照",
                    platform_mapping="ptes-5-exploit 利用")
        try:
            kb.add_doc(**{**base, "sha256": ""})
            check("缺 SHA-256 拒绝入库", False)
        except ATTCKKBError as exc:
            check("缺 SHA-256 拒绝入库（并点名缺项）", "sha256" in str(exc))
        try:
            kb.add_doc(**{**base, "object_status": "随便填"})
            check("对象状态三选一之外拒绝", False)
        except ATTCKKBError:
            check("对象状态三选一之外拒绝", True)
        try:
            kb.add_doc(**{**base, "tactic": "attack-ics"})
            check("工控战术标签拒绝入库", False)
        except ATTCKKBError:
            check("工控战术标签拒绝入库", True)
        doc = kb.add_doc(**base)
        check("完整文档入库成功", doc["document_id"] == "ATTCK-ENT-TA0001")
        try:
            kb.add_doc(**base)
            check("document_id 不复用", False)
        except ATTCKKBError:
            check("document_id 不复用", True)
        check("入库后可按战术查到",
              len(kb.list_docs("attack-initial")) == 1)
        check("关键词检索查到战术",
              any(h["ref"] == "TA0005" for h in kb.search("隐匿")))
        check("关键词检索查到文档",
              any(h["ref"] == "ATTCK-ENT-TA0001" for h in kb.search("初始访问")))
        check("查不到明确返回空（不冒充）", kb.search("工控系统 Modbus 细测法") == [])
        check("空查询返回空", kb.search("   ") == [])
        check("统计：15 战术，黄金问题 >=30",
              kb.stats()["tactics"] == 15 and kb.stats()["golden_questions"] >= 30)

    print(f"自检：{passed}/{passed + failed} 通过。")
    print("未覆盖：ATT&CK 全文与技术/子技术逐项入库（要等固定版本整包，"
          "走完清单十步）；移动域；工业控制域（暂缓）；OWASP（下一批）；"
          "向量检索；真实整包的哈希复算（自检用构造哈希）。")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 2 and sys.argv[1] == "selftest":
        raise SystemExit(cmd_selftest())
    print(__doc__)
