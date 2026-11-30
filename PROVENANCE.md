# 方法论知识库 · 取源记录（PROVENANCE）

取源日期：2026-11-30。只记已取到的固定版本原件；没取到的如实写没取到。
全文仍未入库 —— 三个库都还是骨架（阶段/战术/类别表 + 登记条目），
哈希现在指向真实的固定原件，但正文内容一件也没搬进来。

复核办法：按下面 URL 重新取回同名文件，算 SHA-256，对上即真。
取回的文件当时放在 /tmp/provenance（临时目录，不随仓库走）。

## MITRE ATT&CK Enterprise —— 已取，哈希已复算

- 固定版本：**v20.1**（2026-11-05 发布；MITRE 官方 collection index 确认当时最新）
- 官方来源：MITRE collection index
  `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json`
- 取回文件：`enterprise-attack-20.1.json`
  `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json`
- 大小：55,277,605 字节；对象 26,699 个（STIX 2.1 bundle）
- SHA-256：`539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`
- 登记条目：`ATTCK-ENT-T1040-001`，version 字段已改为 `v20.1`；
  包内已核对 T1040 Network Sniffing 存在；许可证为包内
  marking-definition 所载（Copyright 2015-2026, The MITRE Corporation）。
- 仍欠：技术/子技术、检测与缓解的逐项入库未做（清单十步未走完）。

## 补记 2026-11-30：15 战术表对 v20.1 整包逐项差分

- 复核文件：`/tmp/provenance/enterprise-attack-20.1.json`，SHA-256
  复算 `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`，
  与上文一致，方可使用。
- 方法：从整包抽取全部 `x-mitre-tactic` 对象（编号、名称、shortname、
  revoked / deprecated 标志），与 `attack_kb.py` 的 15 项逐项比对
  （编号、中文名对英文名、每战术黄金问题 >=2）。
- 结论：**15 项全对，无改动**。表与整包编号集合完全一致，无缺项、
  无多余项、无改名、无已废弃/已撤销战术；防御规避拆分与 v20.1
  一致（隐匿 TA0005 Stealth / 防御削弱 TA0112 Defense Impairment，
  旧单一防御规避战术不在 v20.1 中）；每战术黄金问题均为 2 个。
- 逐项 verdict：

| 编号 | 官方英文名（v20.1） | 表中中文名 |  verdict |
|---|---|---|---|
| TA0043 | Reconnaissance | 侦察 | 对，无废弃/撤销，黄金问题 2 |
| TA0042 | Resource Development | 资源准备 | 对，无废弃/撤销，黄金问题 2 |
| TA0001 | Initial Access | 初始访问 | 对，无废弃/撤销，黄金问题 2 |
| TA0002 | Execution | 执行 | 对，无废弃/撤销，黄金问题 2 |
| TA0003 | Persistence | 持久化 | 对，无废弃/撤销，黄金问题 2 |
| TA0004 | Privilege Escalation | 权限提升 | 对，无废弃/撤销，黄金问题 2 |
| TA0005 | Stealth | 隐匿 | 对，无废弃/撤销，黄金问题 2 |
| TA0112 | Defense Impairment | 防御削弱 | 对，无废弃/撤销，黄金问题 2 |
| TA0006 | Credential Access | 凭证访问 | 对，无废弃/撤销，黄金问题 2 |
| TA0007 | Discovery | 发现 | 对，无废弃/撤销，黄金问题 2 |
| TA0008 | Lateral Movement | 横向移动 | 对，无废弃/撤销，黄金问题 2 |
| TA0009 | Collection | 收集 | 对，无废弃/撤销，黄金问题 2 |
| TA0011 | Command and Control | 命令与控制 | 对，无废弃/撤销，黄金问题 2 |
| TA0010 | Exfiltration | 外传 | 对，无废弃/撤销，黄金问题 2 |
| TA0040 | Impact | 影响 | 对，无废弃/撤销，黄金问题 2 |

- 改动：战术表本身零改动。只把三处“逐项差分未做”的旧注记改成
  已复核记录（`attack_kb.py` 模块头注、`TACTIC_TABLE_SOURCE`、
  `ATTCKB` 类注；`attack_kb.json` 中 `ATTCK-ENT-T1040-001` 的
  `source_location` 同步改写）。自检仍 20/20；跨库检索 WPS 仍 3 条
  （PTES 阶段 ptes-2-intel + PTES-2-WIFI-001 + ATTCK-ENT-T1040-001）。

## OWASP WSTG —— 已取，哈希已复算

- 固定版本：**v4.2**（2020-12-03 发布，官方冻结发布）
- 官方来源：OWASP/wstg GitHub Release v4.2
  `https://github.com/OWASP/wstg/releases/tag/v4.2`
- 取回文件：`wstg-v4.2.pdf`
  `https://github.com/OWASP/wstg/releases/download/v4.2/wstg-v4.2.pdf`
- 大小：10,175,044 字节，与 release 资产标称大小一致；PDF 头 `%PDF-1.4`，
  创建时间 2020-12-03 15:17:40 UTC
- SHA-256：`0f1cd587e62539c9badd23699a99a351bf3468c3601980efa0a3b4a5b6ab6f6e`
- 登记条目：`WSTG-INPV-05-R1`；正文已核对 Testing for SQL Injection
  存在（§4.7.5，`WSTG-INPV-05`）；许可证为 PDF 原文所载
  （Copyright (c) 2020 The OWASP Foundation，Creative Commons 4.0）。
- 仍欠：逐项测试条目、框架与报告部分的逐项入库未做（清单十步未走完）；
  v5.0 开发版不入。

## PTES —— 未取，哈希仍为占位

- 固定版本：**无**。官方主站 `http://www.pentest-standard.org/`
  是未版本化的 wiki，站内“v1.0”仅为文字描述（“This version can be
  considered a v1.0”），没有任何带版本号的可下载冻结发布。
  ReadTheDocs 的 Release 1.1（2017-02-08 / 2022-04-12）明确自称
  unofficial fork（“the official PTES can be located at
  http://pentest-standard.org/”），不能当作官方原件。
- 2026-11-30 两次从本机直连主站均超时（HTTP 000）；浏览器抓取
  2026-04-24 快照仍为同一套七阶段文字。
- 登记条目：`PTES-2-WIFI-001` 的 SHA-256 **仍为占位**，未改；
  source_location 已写明无固定版本可哈希的原因。
- 仍欠：等官方出现固定版本发布再取源、复算；全文未入。
