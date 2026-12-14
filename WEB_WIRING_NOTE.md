# Web 接线说明（web-wiring-v1）

## 改了什么

只改了 `gui.py` 里的 Web 页（`_build_web_view` 及新增的 `_web_*`
方法），加 `_drain_queue` 里一个 `web_result` 分支。WiFi 全部
没动：WiFi-only 筛选、deauth 下拉（Combobox）、扫描、攻击链、
Kill Switch、审计、仪表盘都原样。

原来 Web 页是三张预留卡片（`web.stub` 的 `WEB_RESERVED_ITEMS`，
点开只弹“预留，待日后增补”）。现在每项是一张卡片：

- SQL注入：URL 输入框 + 参数输入框（默认 `id`）+ 锁定 + 检测 + 结果
- XSS：同上（默认参数 `q`）
- 文件上传：同上（默认参数 `file`）

每项调的是职业平台顶层已装好的模块：`web_sqli.py`（WebSqli /
sqli_scan）、`web_xss.py`（WebXss / xss_scan）、`web_upload.py`
（WebUpload / file_upload_scan）。本文件没有读、复制、运行这三
个模块的源码，只按接口调用：`lock_target(url, param)`、
`<scan>(url, param)` 返回 `{vulnerable, evidence, method, reason}`。

接线规则：

1. 检测只在 `lock_target` 对同一个 URL + 参数锁定成功后才跑；
   没锁定、目标或参数改了，都先显示“被拒：重新锁定”。
2. 模块导入失败时显示“被拒：模块未安装”，GUI 不崩。导入先走
   正常 `import`，再在职业平台根目录（`_base_dir/..`、
   `/media/data/aitools`）找文件。
3. 模块抛出的 Kill Switch / 范围拒绝显示为“被拒”，不崩。
   锁定和检测前先过 GUI 自己的 `_gate_active_action`（急停、
   授权、审计）。
4. 打开页面不自动跑，只在点“检测”时跑。检测在后台线程做，
   结果经 `_ui_queue` 的 `web_result` 由主线程 `_tick` 取回后
   才更新界面（Tk 只能主线程碰，线程里直接 `root.after` 会在
   非 mainloop 时报错，头一次自测就抓到了，已改成队列方式）。
5. GUI 日志只记模块名 + 结论（发现 / 未发现 / 被拒），不记
   URL、不记口令、证据最多显示 120 字、不含响应全文。

`_on_web_reserved` 留了一个空壳，只记一句“已接线”，不再弹
预留提示。

## 没改什么

- 三个 Web 模块本身（`web_sqli.py` / `web_xss.py` /
  `web_upload.py`）一个字没动。
- WiFi 视图、仪表盘、漏洞管理、验证队列、实验报告、防守页。
- 页签名仍是“Web（预留）”，没改名，避免别处按名取页签的代码
  断掉；页内标题已改为“Web 安全检测”。

## 自测（VM，2026-12-05）

- `python3 -m py_compile gui.py`：通过。
- 无头 Tk 自测（xvfb-run，用的现写假模块，不是真模块）：
  全部通过——三张卡片建成、默认参数 id/q/file、未锁定先检测
  被拒、锁定成功、SQL注入检测报“发现可利用”并带方法/原因/
  证据、XSS 检测报“未发现”、上传模块锁定抛异常报“被拒”不崩、
  锁定后改 URL 再检测被拒、模块缺失报“模块未安装”不崩。
- 未覆盖：Kali 真机 GUI、真实 Web 目标、真实三个模块的端到端
  检测（自测用的假模块只按接口返回固定结果）。

## 安装（Kali）

附件先下到 `~/下載`，再跑：

```bash
bash /media/data/aitools/install-update.sh gui.py vizcrack "web-wiring-v1"
```

复核，应是 **2**：

```bash
grep -c "web-wiring-v1" /media/data/aitools/visual-cracking-platform-v04-13/vizcrack/gui.py
```

装完重启平台：`cd /media/data/aitools && sudo python3 career-platform-gui.py`
原文件备份在工作区：`gui.py.bak`。
