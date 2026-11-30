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
- 仍欠：15 战术表是 2026 年 4 月版本核对的，与 v20.1 的逐项差分未做；
  技术/子技术、检测与缓解的逐项入库未做（清单十步未走完）。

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
