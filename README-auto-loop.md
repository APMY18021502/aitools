# Web 文件上传检测（web_upload.py）

Web 部分第三项，顺序 SQL 注入 / XSS / 文件上传。只做文件上传，
前两项不在本模块。

## 做什么

- `WebUpload.lock_target(url, param)`：锁定一个上传接口（URL + 参数名），
  生成不可变快照，快照哈希算法与共用核心完全相同（SHA-256）。
- `WebUpload.file_upload_scan(url, param)`：对已锁定的接口 POST 一个
  无害的 `.txt` 探针（内容 `web-upload-probe-<随机 hex>`，文件名
  `probe-<hex>.txt`，MIME `text/plain`），看服务器接不接受。
  返回 `{vulnerable, evidence, method, reason}`，证据最多 120 字，
  不含响应全文。
- 范围门、Kill Switch、审计哈希链、考试模式自动重建，与 WiFi 接入层
  同一套规则：急停锁定就拒绝；没登记会话就拒绝；目标不在快照内就
  拒绝；考试模式重启后全新对象不登记也能检测（2026-12-03 #65 的教训）。

## 不做什么

- 不传任何可执行/脚本扩展名（.php .jsp .asp .aspx .sh .exe .py .js
  .html .htm .phtml .cgi .war 等），不传任何含脚本/命令标记的内容，
  不用 text/plain 以外的 MIME。
- 绝不取回上传后的文件来执行：服务器回的地址只记一个截断后的位置
  字符串，不 GET、不打开、不下载。
- 不覆盖、不删除服务器上任何文件，不测存储型利用，不取数据。

## 自检

```
python3 web_upload.py selftest
```

只用本机假 HTTP 服务器，不上网。20/20 通过。

未覆盖：真实 Web 靶场；真实共用核心 SessionManager 的 login/消费流程。

## 安装（Kali）

附件先下到 `~/下載`，再跑：

```
bash /media/data/aitools/install-update.sh web_upload.py top "web-upload-v1"
```

验一下，应是 2：

```
grep -c "web-upload-v1" /media/data/aitools/web_upload.py
```

本文件只放顶层，vizcrack 嵌套安装不适用。
