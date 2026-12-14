# Web 左边栏接线说明（web-sidebar-v1）

## 改了什么

- 左边栏“安全作业”组里，WiFi 安全实验后面加了 **Web 安全检测**（第 12 个版块，原来 11 个不变）。
- 新版块是独立页面，标题“Web 安全检测”，不在 WiFi 安全实验里：
  三张卡 SQL注入 / XSS / 文件上传，每张有目标 URL 输入框、参数输入框
  （默认 id / q / file）、锁定按钮、检测按钮、结果行。
- 接线只按模块接口写：`lock_target(url, param)` + `sqli_scan` /
  `xss_scan` / `file_upload_scan`，返回 `{vulnerable, evidence, method, reason}`。
  每次锁定/检测都新建模块对象，不复用旧对象（考试模式重启后会话
  丢了也能重建，2026-12-03 #65 的教训）。
- 规则：没锁定就点检测 → “被拒：重新锁定”；锁定后改了 URL/参数
  再点检测 → 同样被拒；模块缺失 → 显示“模块未安装”，不崩界面；
  模块的 Kill Switch / 范围拒绝 → 显示为被拒；打开页面不自动跑，
  只在点检测时跑（子线程 + 主线程轮询，不冻界面）；界面日志只记
  模块名 + 结果，不记目标 URL、口令、PIN、证据全文，证据最多 120 字。
- 标记 `web-sidebar-v1` 在文件里出现 **2 次**（文件头说明 1 次，
  Web 版块注释 1 次）。

## 没改什么

- 其他 11 个版块、仪表盘、WiFi 安全实验、审检/Kill Switch/审计、
  知识库、AI 调用，全部没动。
- 三个 Web 模块（web_sqli.py / web_xss.py / web_upload.py）没动。
- vizcrack 的 gui.py 没动，它里面 Web（预留）页签原样留着。
- 深蓝样式、侧边栏/页面切换机制，和原来完全一样。

## 安装（Kali）

附件先直接下载到 `/media/data/aitools`（这个项目从来不走下载文件夹，
不要下到 `~/下載`），再跑：

```
bash /media/data/aitools/install-update.sh career-platform-gui.py top "web-sidebar-v1"
```

复核，应是 **2**：

```
grep -c "web-sidebar-v1" /media/data/aitools/career-platform-gui.py
```

再重启：

```
cd /media/data/aitools && sudo python3 career-platform-gui.py
```

## 自测

- `python3 -m py_compile career-platform-gui.py`：通过。
- Xvfb 无头 Tk 自测（假模块，未读/未跑真实 Web 模块）：18/18 通过——
  边栏有 Web 安全检测、顺序在 WiFi 之后、版块 12 个、切页正常、
  三张卡默认参数 id/q/file、初始“未锁定”、未锁定检测被拒、
  三项锁定成功、SQL注入/文件上传报“发现可利用”、XSS 报“未发现”、
  改 URL 后检测被拒、模块拒绝显示为被拒、缺模块显示“模块未安装”。
- 未覆盖：真实 Kali 界面、真实 Web 目标、真实三个模块的端到端检测。
