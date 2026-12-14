# web_sqli.py — SQL 注入检测（检测专用）

只做检测，不取数据、不写、不删、不 POST。

## 做法

- 先锁定一个目标（URL + 参数），快照不可改，快照哈希是 SHA-256（URL + "|" + 参数），64 位十六进制。
- 检测顺序：**sqlmap 先，手动兜底**。sqlmap 在场时先跑检测（`--batch --level 1 --risk 1 --technique BE`，不带 `--dbs` / `--tables` / `--dump` / `--os-shell`）；sqlmap 报可注入就直接报；sqlmap 报未发现、或 sqlmap 不在场，就再走手动探针——报错型（单引号 + 数据库报错短语）和布尔型（`1 AND 1=1` 与 `1 AND 1=2` 对照基线）。只有 sqlmap（在场时）和手动两边都说没有，才报未发现。
- 证据最多 120 字，不含响应全文。

## 拒绝什么

- 没登记会话（职业模式）、Kill Switch 锁定、目标不在锁定快照内、非 http(s) URL、URL 带用户名口令、参数名不合规、含破坏性关键字（DROP / DELETE / UPDATE / INSERT / ALTER / TRUNCATE / UNION / SLEEP / BENCHMARK / OUTFILE / xp_cmdshell / `--`）。
- 职业模式下 `reset_snapshot()` 拒绝；考试模式每次现读 `platform-data/exam_mode.json`，重启后全新对象自动重建 `exam-mode` 会话。
- 审计写到 `web_sqli_audit.log`，哈希链，不记口令、PIN、响应全文。

## 不做什么

不取数据、不写、不删、不 POST、不枚举库表、不做时间型探针、不测存储型。

## 自测

```
python3 web_sqli.py selftest
```

22/22 通过（本机假 HTTP 服务器，无外网；VM 没有 sqlmap，sqlmap 路径用假 sqlmap 覆盖）。

## 安装（Kali）

附件直接存到 `/media/data/aitools`，再跑：

```
bash /media/data/aitools/install-update.sh web_sqli.py top "web-sqli-v1"
```

复核 `grep -c "web-sqli-v1" /media/data/aitools/web_sqli.py`，应是 2。
