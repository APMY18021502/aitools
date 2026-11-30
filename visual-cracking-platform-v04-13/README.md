# 可视化自动破解平台 v0.4.13（导员样式 + 职业平台合并核）

**不是 2026-11-21 的考试项目。** 截止 2026 年 12 月初完成完整版。
仅约定目标，离线本地运行，Tkinter 单窗口。

## v0.4.13（2026-11-24：把晚上三处补丁封进版，不加新功能）

v0.4.12 当天晚上继续加强的三处，当时只发了替换文件；本版把它们封进来，
11 月 27 日老师实测直接用这个 zip。v0.4.12 的 zip 原样保留。

**1. 泄漏修复（gui.py）。** WPS 成功后 PIN 会写进 tasks.db 两处（连报告
HTML 里都会出现），现在改成只显示 `PIN: ***`，不落盘；密码只留在内存、
只在任务详情里看。

**2. 报告生成（report.py + state.py，3 个问题）。** 已关闭的“无法复现”
还留在待验证清单里；发现编号会撞号（任务 #1 和队列 Q-001 都成 F-001）；
真实失败的原因没写进数据库，报告里那一栏一直是空的。现在待验证清单
只留未终结项，队列发现编号改成 F-Q-001，失败时原因默认记失败备注。

**3. 握手→hashcat 接力 + PMKID 链（chains.py + gui.py，9 个问题）。**
旧的握手文件没删干净会拿错文件去算；破解成功密码没取出来；速度没显示；
PMKID 一直跑在监听口 wlan1mon 上（应走物理网卡 wlan1）；工具缺失时现在
会问要不要改走握手链。hashcat 步骤现在两条链共用一份。

诚实界限：147/157/189 只是测试层面通过，三处补丁都还没在真机 Kali 上
跑过，PMKID 的工具参数也没在 Kali 上验过；重新封包不等于真机验证过。
回归测试 189 个全过（147 → 157 → 189，三处补丁各加了测试）。

## v0.4.12（2026-11-24：把当天两个补丁封进版，不加新功能）

v0.4.11 当天在真机上暴露的两个问题，当时只发了 nic.py / gui.py
两个替换文件；本版把它们封进来，11 月 27 日老师实测直接用这个
zip，不用旧 zip 再手动换文件。

**1. 网卡 P2P-device（真机 13:02 崩过）。** v0.4.11 的启停分发只认
managed / 空模式，但本机 wlan1 在 `iw dev` 里报 `type P2P-device`
（rtw88 已知怪象），点 NIC 启动就 `ValueError: 未知网卡: wlan1`。
现在启停分发、自动选卡、角色判定一律认任意非 monitor 模式；同类
问题也修了：自动选卡以前会跳过 wlan1、改选没关联目标的 wlan0
（AX200）当攻击卡，信道检查会失败。

**2. 全部 27 个弹窗走 `_modal_dialog`（真机 13:22 卡过）。**
WPS -p 的掩码 PIN 对话框曾滑到主窗口后面、还抓着输入锁，界面
点不动、计时还在走。27 处 simpledialog / messagebox 现在都经
`_modal_dialog`（transient + topmost + grab + focus），关后释放
grab。诚实界限：沙箱 Xvfb 没有窗口管理器，topmost 读回是 0，
只凭返回值 + grab 释放验证过；真机 GNOME/Kali 桌面上的置顶行为
仍待确认。

范围没变：scope_list.txt 未动，授权头和哈希完好。待真机确认：
打补丁后点一次 wlan1 启动、完整跑一次 GUI 内 WPS -p。
回归测试 142 个全过（+版本一致性测试，见下）。

## v0.4.11（2026-11-24，用户已批准：WPS -p + 网卡硬件自动识别）

两件事。

**1. WPS -p（已知 PIN）——手动已证实，Pixie 走不通的路。**
2026-11-24 10:17，用户手动 `reaver -p <PIN>` 对 asus3000：
M1–M7 全交换、`Pin cracked in 33 seconds`、WPA PSK 出来了——同
一个 AP 上 Pixie-Dust 已经失败了四次（00:18、08:49、09:45、09:52，
每次 0 秒 80 毫秒左右）。现在平台里也有这个链：点“开始 WPS -p”，
在掩码对话框里输入已知的 8 位 PIN（只显示圆点），平台跑
`reaver -i <监听口> -b <BSSID> -c <信道> -p <PIN> -vv`（没有
-K 1，不走 Pixie），从 `WPA PSK:` 那行认成功，任务变已破解。
和 Pixie 链一样的范围门禁、信道检查、900 秒超时（v0.4.10 修好的
select 读循环）。
安全规则（硬性）：PIN 只经掩码对话框输入；reaver 会在
`Trying pin "..."` 那行把 PIN 打出来，所以所有 reaver 输出先过
`redact_reaver_line` 再进日志队列；PIN 和 PSK 绝不写进
tasks.db、audit.log、滚动日志——PSK 只留在内存里（`_cracked_psk`），
只在任务详情对话框里显示一次。PIN 只做 8 位数字格式校验，校验
和由 reaver 自己算。
AI 侧：`start_wps_pin_attack` 已声明并走 `validate_tool_call`，
和 start_wps_attack 一样的范围/授权/锁定校验；但**只是校验，
不执行**——GUI 里本来就没有 AI 攻击的执行器，而且 AI 提供的
PIN 会被直接拒绝（PIN 只能由人经掩码对话框输入）。这是留待以后
的开放项，不是本版的缺口。
回归测试 `tests/test_v04.py`（TestWpsPin，8 个测试全过，自检
0 失败；阴性对照：把日志脱敏分支和 PIN 格式校验分别在副本上
还原，未脱敏代码上测试抓到日志里明文 PIN
`'12345670' unexpectedly found in '[!] Trying pin "12345670"'`，
布尔版校验上 `test_pin_format_validation` 失败）。
已知遗留（不在本版范围）：Pixie 链成功时仍把 PIN 写进
tasks.db 的 `wps_status`/任务备注——那是 v0.4.11 之前的行为，
下版再统一处理。

**2. 网卡硬件自动识别——换台电脑不用再认名字。**
之前平台只认 wlan1 / wlan1mon 几个名字，RTL8812AU / AX200 的说
明也是写死在名字上的；换台电脑网卡名字一变，攻击链就找不到口。
现在每个无线口都实测：驱动（sysfs driver 链接，缺失时
`ethtool -i`）、USB/PCI 厂商:设备 ID（sysfs vendor/device，
缺失时按驱动分总线查 lsusb / lspci——USB 驱动只查 lsusb、PCI
驱动只查 lspci，驱动不明时不猜）、芯片名（已知 ID 表：
RTL8812AU 0bda:8812、RTL8814AU 0bda:8814、AX200 8086:2723、
MT7612U 0e8d:7612、AR9271 0cf3:9271；驱动名只在唯一对应时
才认，比如 rtw88_8812au，iwlwifi 带好几款芯片所以不认；都不
中就老实写“未知芯片”）、监听支持（`iw phy <phy> info` 的
Supported interface modes 里有没有 monitor）。注入能力**只报
实测过的**：RTL8812AU 是 2026-11-17 在真机上量的（5G 定向
30/30、2.4G 定向 0/30、广播只在 wlan1 连接时可用），别的芯片
一律“未测”——不跑现场注入探针，也不凭芯片名吹注入。
攻击卡/监听口按能力自动选：已有 monitor 口就用它，否则用
`<攻击卡>mon`；攻击卡优先已实测注入的芯片，其次支持监听的，
再其次任意 managed 口；什么都没测到时沿用 wlan1 / wlan1mon
（本机继续按老样子工作）。网卡面板每行两行：名字/模式/信道/
状态 + 驱动·芯片·角色·监听✓✗?·注入；换信道按钮只在监听口
那行可用；旧的写死说明只在没有检测结果时当兜底。
回归测试（TestNicHardwareDetection，15 个测试全过；阴性对照：
芯片表查询在副本上禁用后 `test_chipset_map_known_ids` 失败，
`'未知芯片' != 'RTL8812AU'`）。

**不是 2026-11-21 的考试项目。** 截止 2026 年 12 月初完成完整版。
仅约定目标，离线本地运行，Tkinter 单窗口。

## v0.4.10（2026-11-24，用户在 Kali 真机：握手任务一开始平台就卡死）

两件事，都是真机上暴露出来的。

**1. 界面冻死 + 内存爆掉（根因在日志没封顶）。**
握手任务 #2 跑起来后界面完全点不动，CPU 温度冲到 90 度。`top`
09:57：平台自己 python3 在 99.1% CPU、内存 6.9G，一个 airodump
也在 99.1% 空转；整机其实 93% 空闲，就是这两个进程在转圈。抓包
本身是成功的（/tmp/vizcrack-2-post-02.cap 里有 1 个 asus3000 握手，
aircrack 验过），冻在转换/hashcat 之前。根因不在抓包，在日志：
子进程 stdout 的每一行都会经过 ChainRunner 进界面日志队列、再逐
行插进 Tk Text 控件和内存列表，全程没封顶。沙箱复现：用假 airodump
以约 100k 行/秒往握手链里打，旧版 1.52M 行日志、内存 +585 MB，
主循环探针 155 秒只响了一次——_drain_queue 永远退不出来，界面
彻底冻住。修法三层：日志列表和 Text 控件都封顶 2000 行（超了按块
删旧的）；每轮 _tick 最多处理 200 行日志，超出的丢弃并记一行限流
提示，task_done / progress / scan 永远不丢；攻击线程往队列里放
日志时队列太深也直接丢。修完同一强度重测：内存 +9.7 MB、CPU
5.7 秒、日志 2000 行封顶、主循环探针 59 次、60 秒准时结束，任务
正常走完。airodump 自己空转是驱动/工具侧的表现，平台这边只能做
到：它再怎么刷屏也不会拖死界面。

**2. 900 秒超时对没输出的子进程根本不触发（根因在读循环）。**
v0.4.9 已在沙箱证实、这版修掉：旧的 run() 在两次 readline() 之间
才检查一次超时，子进程一声不吭就卡死在 readline 里——静默 10 秒
的子进程配 timeout_s=2，10 秒后才返回且 timed_out=False；09:15
的 reaver 活过 09:30 就是这个原因。同一段循环还有第二个毛病：
子进程关了 stdout 但还活着时，readline() 立即返回空串而 poll()
还是 None，循环无睡眠空转（实测 3 秒窗口烧了 2.99 秒 CPU），超
时触发后还先对活进程白等 5 秒。修法：select 等 fd + 截止时间，
EOF 后改为等进程退出（不转圈），超时到了直接杀，不再白等；返回
码也在 stop() 之前取到（旧版永远返回 rc=None）。回归测试在
`tests/test_v04.py`（TestChainRunnerSelectLoop、TestLogBound、
TestNewestCap，112 个测试全过，自检 0 失败；阴性对照：新加的
10 个测试在未修代码上 10 个全挂——5 失败 5 报错）。

另：握手链选 .cap 改成取最新的（newest_cap）。airodump 同一前缀
有旧文件就写 -02、-03，旧代码只认 -01.cap，同一任务第二次跑握手
就会读到 deauth 之前那次抓包、白白报“未抓到握手”（09:54 那次就
是 -post-02.cap）。

## v0.4.9（2026-11-24，用户在 Kali 真机：WPS 任务 13 分钟没动静）

两件事。

**1. reaver 堵在 stdin 上（根因）。**
reaver 1.6.6 启动时会问 `[?] Restore previous session? [n/Y]` 并读
stdin；平台之前把启动终端的 stdin 原样传给子进程，reaver 09:15
那次就在那儿等了 13 分钟以上（0 CPU，日志停在
`Switching wlan1mon to channel 6`），用户在启动终端里还输不进去。
修法：所有链路子进程（ChainRunner 跑的 reaver / airodump /
aireplay / hashcat / hcx、握手校验的 aircrack-ng / tshark）以及实时
扫描的 airodump，一律 `stdin=subprocess.DEVNULL`——读 stdin 的工
具立刻拿到 EOF、默认不恢复会话直接往下走；不读 stdin 的工具不受
影响。回归测试 TestChainStdinDevNull：用一个读 stdin 的假命令走
同一条启动路径，断言它立刻返回而不是挂住；阴性对照验过，未修代
码上这个测试挂住（8 秒 join 超时）才失败。

**2. 只停实时扫描的按钮（2026-11-24 09:07 答应用户的）。**
以前没有只停扫描的办法：`_scan_stop` 只有一键停止（杀攻击任务
+ 触发 Kill Switch 锁定）和关窗口两条路。WiFi 页“开始实时扫描”
旁边新加“停止实时扫描”：只设扫描停止标志、收掉扫描进程，攻击
任务不动、不锁平台。回归测试 TestStopLiveScanOnly：起一个假扫描
进程，点停止，断言扫描进程被收掉、攻击任务和 Kill Switch 都没碰。

另有一个未修的独立问题（见下个版本，不在这版里改）：900 秒 WPS
超时在子进程静默时打不出去。`ChainRunner.run` 的超时检查在
`readline()` 两次调用之间，子进程不输出新行时 `readline()` 一直
堵着，检查永远轮不到——沙箱验过，子进程只打一行然后静默 10 秒，
timeout_s=2 的调用 10 秒才返回、timed_out=False。09:15 的 reaver
过了 09:30 还活着，就是这个原因（直接诱因是 stdin 堵住，但超时
本身对任何静默子进程都失效）。修法要改读循环（select 轮询），是
另一处改动，留到下版。

## v0.4.8（2026-11-24 09:09，用户在 Kali 真机：握手任务 20 分钟没结果）

根因不在抓包，在数据库：攻击线程调 `update_progress(handshake_file=cap)`
时，SQLite 连接是主线程建的，跨线程用直接抛 ProgrammingError，
线程死了，任务永远停在 攻击中——.cap 明明已经抓到了，链路却没走到
hcxpcapngtool/hashcat。v0.4.7 修好 .cap 之前这行代码走不到，所以这个
潜伏 bug 一直没爆出来。修法：TaskStore 改 `check_same_thread=False`
+ 一把 RLock 串起所有读写（方法互相调，普通 Lock 会死锁）；攻击线程
再包一层，今后任何异常都报 失败、不再让任务无结果地挂着。阴性对照
验过：新加 3 个 TestStoreThreadSafety 在未修代码上 2 失败 1 报错、
修好后 97 测全过，自检 0 失败。另：那次已抓到的 .cap 还在
/tmp/vizcrack-*.cap，升级后直接重跑整条链最省事。

## v0.4.7（2026-11-24，握手链修好 + 关程序自动杀进程）

两件事，都是真机上暴露出来的。

**1. 握手+hashcat 从来没成功过（根因在代码里）。**
`_run_handshake()` 复用了实时扫描的 airodump 命令，那条只写
.csv、从不写 .cap，可代码随后却去读 `{prefix}-01.cap` 转
.hc22000——.cap 从来不存在，转换跳过、.hc22000 从来没生成，每次
都报「未抓到握手」，跟有没有客户端、deauth、信号都没关系。
同族问题：deauth 前后两次抓包共用一个前綴，第二次写 -02.cap，
代码只读 -01.cap（v0.4.3 实时扫描同款 bug）。修法：新加
`handshake_capture_command()`（--output-format pcap,csv），实时扫
描保持只写 csv；deauth 后用独立的 -post 前綴，优先读
-post-01.cap、回退 -01.cap；hcxpcapngtool 缺失时直说，不再误报
「未抓到握手」。诊断全文见 goals 目录的
handshake-failure-diagnosis-2026-11-24.md。注意：修好后抓握手仍
需要一台自己的设备连着 asus3000，用平台 deauth 逼它重连。

**2. 关程序后自动杀进程（用户要求）。**
窗口 X 按钮本来就会杀（`_on_close`），但从终端关、Ctrl+C、
kill 走的是信号，窗口关闭处理不跑——昨晚的实时扫描 airodump
因此活了一整夜（PID 488867，101.8% CPU，8 小时 27 分）。修法：
SIGINT/SIGTERM/SIGHUP 只设标志，`_tick` 在主线程里走 `_on_close`
真清理；atexit 再兜一层（只杀进程，不碰界面）；每次启动时清掉
上次残留的孤儿扫描（只认平台自己的 vizcrack-scan 前綴、且父进程
已死的；活着的另一个实例、手打的 airodump 都不动）。端到端验
过：xvfb 下起扫描，发 SIGTERM，假 airodump 被收掉。还有个竞态
是测试抓出来的：`_start_scan_proc` 的 2 秒存活检查结束前
`_scan_proc` 还是 None，那 2 秒内关程序同样杀不掉——现在 spawn
后立即登记，关程序时不再 pkexec 重试。诚实边界：kill -9 拦不住，
只能靠下次启动时的清理。
94 个测试全过，自检 0 失败。

## v0.4.6（2026-11-24 00:10，用户在 Kali 真机：WPS 点了 5 次全失败，0%，8 分钟没反应）

根因：任务开始前先换信道，wlan1mon 在这卡上永远不报信道
（-1 怪象），于是 5 个 WPS 任务都在起跑线被拦下，reaver 一次
都没跑起来。改动：换信道验证加第二条路——wlan1 自己关联后是
报信道的，wlan1 在目标信道上就说明收音机已定在那，直接放行；
wlan1 没关联时照旧失败。回归测试在 `test_v04.py`
（TestSwitchChannelWlan1Fallback，87 个测试全过，自检 0 失败）。

## v0.4.5（2026-11-23 23:50，用户在 Kali 真机：pkexec 建口成功、扫描已启动，列表还是空的）

根因不在扫描文件，在 airodump 本身：平台以普通用户启动时，
airodump-ng 没有 CAP_NET_ADMIN / CAP_NET_RAW，启动瞬间就死了，
只剩一个 `<defunct>` 僵尸进程，/tmp 里一个 CSV 都没写出来，界面
却还显示“实时扫描已在运行”。改动：启动后 2 秒内死了就改用
pkexec 重试一次（弹密码框）；两次都死就明说失败，不再假装在
跑；轮询时发现死了就停扫描；停扫描时杀整个进程组并 wait 回收，
不留僵尸。沙箱用“启动即死”的假 airodump + 假 pkexec 验过重试链，
用写 CSV 的假 airodump 验过成功路径没退化。回归测试在
`test_v04.py`（TestReapScanProc，85 个测试全过，自检 0 失败）。
今晚的捷径（不装新版也行）：`sudo setcap
cap_net_raw,cap_net_admin+eip $(which airodump-ng)`，之后普通用户
也能直接跑 airodump，重启平台再扫就行。

## v0.4.4（2026-11-23 16:50，用户问：脚本能不能加到平台里执行）

可以，而且本来就在平台里——网卡面板的 启动 就是调
`setup-wlan1mon-v2.sh`。之前失败只因为权限：平台以普通用户启动
时，脚本里的 iw/ip 步骤没 root 权限，第 3 步直接 rc=255 中断，
wlan1mon 没重建，预检 ✗。改动：需要 root 的命令（建监听口的脚本、
删监听口、直接 iw 切信道）在平台非 root 运行时走 pkexec，会弹
图形密码框输一次密码，不用改 sudoers、不用存凭证；平台本身已是
root 或没有 pkexec 时照旧直接跑。取消密码框就按旧办法终端 sudo 跑。
沙箱用假 pkexec 验过：网卡 启动 确实经 pkexec 调了脚本。回归测试
在 `test_v04.py`（TestPrivileged，82 个测试全过，自检 0 失败）。

## v0.4.3 修复（2026-11-21 17:30，用户在 Kali 真机模式：终端能看到 asus3000，界面一直没有）

终端 airodump（连回 asus3000 之后）1 分钟就看到 asus3000 -43dBm，
界面却一直停在 16:58 的旧数据。根因：airodump-ng 从不覆盖已有的
输出文件——固定前缀 `/tmp/vizcrack-scan` 时，第二次扫描它悄悄写到
-02.csv，而界面线程只读 -01.csv。修复：每次扫描用时间戳前缀
（`scan_prefix()`，如 `/tmp/vizcrack-scan-1763729200`），每轮都有
自己的新 -01.csv。沙箱用假 airodump（同样不覆盖、顺延编号）验过：
旧 -01.csv 摆在那，asus3000 照样进了界面 AP 列表。回归测试在
`test_v04.py`（TestScanPrefix，78 个测试全过，自检 0 失败）。

## v0.4.2 修复（2026-11-20 23:35，用户在 Kali 真机模式点实时扫描被拦）

airodump 已经在 wlan1mon 上抓包了，界面却说“wlan1mon 未 UP”，
拒绝启动实时扫描。根因：平台用 `ip link` 的 state 词判断，
要求 state == UP；但监听口没有载波，`ip link` 一律报 state UNKNOWN，
有 UP 标志也在抓包。修复：`nic.wlan1mon_ready()` 改为
`iw dev` 里是 type monitor + `ip link` 标志里有 UP，就算就绪；
预检、实时扫描、网卡切换三处都改用它。界面里点“启动”重建
wlan1mon 会失败（rc=255，需要 sudo），现在日志会明说请在终端跑
`sudo ~/setup-wlan1mon-v2.sh 6`。回归测试在 `test_v04.py`
（TestWlan1monReady，76 个测试全过，自检 0 失败）。

## v0.4.1 修复（2026-11-20 23:05，用户在 Kali 点 AP 列表死机）

点 AP 列表选 asus3000 后界面卡死。根因：仪表盘和 WiFi 两个 AP 列表
默认都把选中内容导出到 X 剪贴板（`exportselection=True`），一边选中
就清掉另一边的选中，另一边的 `<<ListboxSelect>>` 处理器又选回来，
无限来回。修复：三个 Listbox 全部加 `exportselection=False`，再加
`_syncing_ap_selection` 互斥保护；沙箱里用真实鼠标点击事件复现过，
修好后点选正常、两边同步、界面不卡（回归测试在 `test_v04.py`）。
**先杀掉卡死的旧进程再跑新版**：`pkill -f "python3 main.py"`。

## v0.4 合并（2026-11-20 20:01，用户决定：二作业合在一起做）

把可视化平台和职业自主攻防平台按职业平台的功能布局合起来，
**合并核先做**（这部分做完就能准备小考），其它功能按原计划执行。
合并核的五件全部来自职业平台的设计稿（设计稿本身不是已建代码，
这里是按设计稿的规则做的实现）：

| 职业平台来源 | v0.4 落点 | 位置 |
|---|---|---|
| P0-1 授权硬门禁 | scope_list.txt 加授权头（编号 / 生效 / 失效 / SHA-256）；缺头、过期、哈希对不上 = 整轮拒绝，不执行 | `vizcrack/authorization.py`、`vizcrack/scope.py` |
| P0-1 Kill Switch | 一键停止后平台**锁定**，重启也不绕过；解除要同时满足：明确解除 + 写明原因 + 授权重新校验有效 | `vizcrack/killswitch.py`（`audit/lock.json`） |
| P0-2 审计隔离 | 只追加审计日志 `audit/audit.log`，哈希链（序号 / prev_hash / entry_hash），校验工具可验；写不进就停主动动作 | `vizcrack/audit.py` |
| P0-3 报告模板 v1 | 报告改成十节模板（封面 / 摘要 / 范围与授权 / 方法论与局限 / 发现汇总 / 逐条发现 / 攻击链 / 修复路线图 / 复测 / 附录） | `vizcrack/report.py` |
| P0-4 误报队列 | 失败任务先进验证队列（待验证 → 验证中 → 已确认 / 误报 / 无法复现 / 需客户确认），未验证的不进报告；高严重度判误报 / 无法复现要第二人复核 | `vizcrack/state.py`（verification_queue 表） |
| PTES 对应表 + 工具链 | 每个任务带 PTES 阶段标签（WPS/握手/PMKID → ptes-5-exploit，实时扫描 → ptes-2-intel）；工具注册表（airodump-ng / aireplay-ng / reaver / hashcat / hcxdumptool / hcxpcapngtool），AI 调用也要过注册表 | `vizcrack/tools.py` |

**合并对照（这版能给小考看什么）：** 授权头 + 哈希校验、Kill Switch
锁定与解除、审计哈希链校验、十节报告、验证队列分流、PTES 标签。
防守自动拦截 / 锁定 / 追踪在职业平台也只有设计稿，未建成，
本平台只留一个防守页签的预留位，不实现、不自动处置。

**还没做的（仍是设计稿 / 预留）：** 审计的操作系统级隔离（独立写
入者账号、已封存段只追加保护、每日锚点到第二介质）——本版是单机
第一步：独立 audit 目录 + 唯一追加入口 + 哈希链校验；可逆防御
白名单、Web 漏洞三项（SQL注入 / XSS / 文件上传）、WPA3 专项、
hashcat 规则跑法。

### 授权文件怎么续（重要）

授权有效期到 **2026-12-31**（编号 `VIZ-AUTH-2026-1201`）。
**改白名单里的任何一条目标，都会让哈希对不上，整轮被拒绝**——
这是设计，不是 bug。加 1601 / 同学目标之后，必须重新授权：

`python3 -c "from vizcrack.authorization import write_authorization; write_authorization('scope_list.txt', 'VIZ-AUTH-2026-1201', '2026-12-31')"`

到期了也一样：换一个新失效日期再跑一次上面那行（编号不变也行，
换授权本身时换编号）。旧授权头会被替换，目标条目不动。

### 审计日志

`audit/audit.log`：每次运行一段，段首序号从 1 起，哈希链跨段连续；
一键停止时封段。校验：

`python3 -c "from vizcrack.audit import verify; print(verify('audit/audit.log'))"`

证据包导出时复制一份 `audit.log` 进去，原件不动。审计写不进时，
平台停主动动作（失败关闭），先修审计再动手。

### 验证队列怎么用

任务失败 → 自动进验证队列（状态 待验证，建议结论按失败原因给，
如 hashcat 穷举 0/1 建议 无法复现）。在“验证队列”页签双击条目，
选结论（已确认 / 误报 / 无法复现 / 需客户确认），填验证人、理由；
高严重度判误报 / 无法复现必须再填复核人 + 复核理由，否则不放行。
只有 已确认 的才进报告第 5、6 节；其余只进待验证清单。

## v0.3（导员样式，全部保留）

样式（导员给的，2026-11-20 19:23 确认采用）：
- 深蓝底 `#0f172a`、卡片 `#1e293b`、边框 `#334155`、正文浅灰白
  `#e2e8f0`、柔和绿 `#4ade80`（不用大面积纯 `#00ff00`，太刺眼）、
   muted `#94a3b8`、蓝色主按钮 `#0ea5e9`、红色一键停止 `#ff2222`，等宽字体。
- 顶栏页签：仪表盘 / WiFi安全实验 / 漏洞管理 / 验证队列 / 实验报告 /
  防守（预留） / Web（预留），右上角角标「仅约定目标」，一键停止常驻
  右上角，旁边是锁定状态（○ 未锁定 / ● 已锁定）与“解锁”按钮。
- 仪表盘三栏：左 AP 列表 + 范围白名单；中 任务状态分布条 + 最近任务；
  右 今日任务 + AI 诊断 + 蓝色「进入 WiFi 安全实验」按钮。
- 统计卡 4 张（已发现 / 攻击中 / 已破解 / 成功率），成功率卡带进度条。
- WiFi安全实验 = 原 v0.2 主界面（AP + 设备列表、攻击按钮、网卡面板、图表）；
  漏洞管理 = 完整任务表（双击看详情，含 PTES 阶段与验证队列状态）；
  实验报告 = 导出按钮 + 自检汇总。

v0.2 遗留修复（v0.3 已做）：
- eth0 按钮：灰底灰字、禁用状态，看着就知道不可用，另标「（仅显示，不可用）」。
- 设备列宽：MAC 150、首次/最后发现 170，其余列收窄，总宽 1000；
  列设 `stretch=False` + `minwidth=列宽`（Tk 不再挤压后面的列，溢出走横向滚动条）。
  1280 宽截图实测：完整 MAC `48:8F:4C:81:C0:FE` 和完整日期
  `2026-11-20 10:01:00` / `10:05:00` 都不截断。
  代价：设备表里的「连接AP」BSSID 尾部被截（完整 BSSID 在 AP 列表和白名单里可见），
  「标记」列默认要横向滚动才看全。
- wlan1 模式：原样显示 nic.py 上报的值（如 P2P-device），不伪造成 managed。
- AP 列表显示改为短格式 `SSID …BSSID后8位 CHx 信号dBm`，选中映射改用排序后的
  显示顺序（不再靠文本匹配全 BSSID）。

Web 预留位（2026-11-20 19:17 确认留着，日后增补）：
- Web 页签三项：SQL注入（sqli_scan）、XSS（xss_scan）、文件上传（file_upload_scan），
  均标「预留，待日后增补」，点开只弹窗说明，不实现、不启动子进程。
- `web/stub.py` 有这三个方法的空壳（调即 `NotImplementedError`）；
  `ai_bridge.RESERVED_TOOLS` 包含这三个名字，AI 调用即拒绝「未接线（Web 预留）」。
- 补进时不改 WiFi 结构，同样只打约定目标。

## v0.2 功能（全部保留）

- 网卡面板：每张网卡（wlan1 / wlan1mon / wlan0 / eth0）都有 切换 / 换信道 /
  停止 / 启动；换信道只对 wlan1mon；永不停止 NetworkManager，永不用
  `airmon-ng check kill`；停止前先杀掉用该网卡的任务。
- 开始攻击：选中 AP 后点「开始 WPS / 开始 握手+hashcat / 开始 PMKID」，先过
  Kill Switch 锁定、授权、审计三道门，再人工确认进队列，越界 = 日志记
  `越界拒绝`，不启动任何子进程；工作线程跑，进度经队列回传。
- 进度：任务表 进度 / 用时 列，reaver %、hashcat Progress/Speed/Recovered/ETA 实时解析。
- 实时扫描：airodump-ng 后台跑，CSV 每 5 秒重解析；wlan1mon 未 UP 时明确拒绝。
- 握手校验 + 按设备 deauth + PMKID 链（hcxdumptool + hcxpcapngtool）。
- 任务详情（双击）、AI 按任务诊断 + 工具调用循环、HTML 报告（十节）+ 证据包、
  历史归档 + 日志回放、多目标并行（最多 2）+ 自动换信道（PASS/FAIL，不盲跑）。

## 红线

- 范围写死在 `scope_list.txt`：只有白名单里的 SSID/BSSID 能进攻击队列。
  不在列表 = 日志记 `越界拒绝`，立即停止，不启动任何子进程。
- 授权过期 / 哈希对不上 = 整轮拒绝。没有有效授权，平台拒绝一切主动动作。
- 一键停止 = Kill Switch 锁定；锁定期间任何主动动作都被拒绝，重启也不绕过。
- **没有 8 分钟规则**（2026-11-20 13:53 更正）：没有 480 秒期限、没有自动停止、
  没有倒计时，顶栏只显示已用时。唯一的停止方式是**一键停止**。
- 不要把二维码移走 / 关共享让它扫不到——那是违规。本平台是攻击侧，只打约定目标。
- rockyou 已于 2026-11-13 穷举（0/1），**绝不重跑**。
- ATT&CK 技术编号不编造：任务的 ATT&CK 字段在方法论清单填入之前一直是“待填”；
  CVSS 向量人工注明，本版不内置 CVSS 计算器。

## 文件

| 文件 | 作用 |
|---|---|
| `main.py` | 入口：`python3 main.py` / `--demo` / `--self-test` |
| `vizcrack/gui.py` | Tkinter 仪表盘 v0.4（导员样式 + 合并核：锁定、审计、验证队列） |
| `vizcrack/authorization.py` | 授权头解析 / 校验 / 重新授权（SHA-256） |
| `vizcrack/audit.py` | 只追加审计日志 + 哈希链 + 校验 |
| `vizcrack/killswitch.py` | Kill Switch 持久锁定（`audit/lock.json`） |
| `vizcrack/tools.py` | 工具注册表 + PTES 阶段标签 |
| `vizcrack/scope.py` | 白名单加载 + 越界拒绝 + 授权门状态 |
| `vizcrack/state.py` | 任务状态机 + SQLite `tasks.db` + 验证队列 |
| `vizcrack/chains.py` | WPS、握手、PMKID 命令模板 + 进度解析器 + 排序 + ParallelRunner |
| `vizcrack/nic.py` | wlan1 / wlan1mon / wlan0 / eth0 状态与切换/停止/启动/换信道 |
| `vizcrack/ai_bridge.py` | 本地 AI：桥接 11436 → 备用 Ollama 11434；工具过注册表 + 锁定 + 授权 |
| `vizcrack/report.py` | 十节 HTML 报告 + 证据包导出（含审计副本、queue.json） |
| `web/stub.py` | Web 预留：SQL注入 / XSS / 文件上传空壳 + WEB_RESERVED_ITEMS |
| `scope_list.txt` | 约定目标 + 授权头（有效期至 2026-12-31）；1601 / 同学目标是 TO-FILL 占位符，填真实值之前不攻击 |
| `tests/` | `test_scope.py`、`test_parsers.py`、`test_v02.py`、`test_v03.py`、`test_v04.py` |

## 在 Kali 上跑

```bash
cp -r visual-cracking-platform ~/visual-cracking-platform/
cd ~/visual-cracking-platform
python3 main.py --self-test
python3 main.py --demo        # 先看演示界面，样例数据，不执行攻击
python3 main.py               # 真机界面
```

真机预检（先贴结果再动手）：
1. `python3 main.py --self-test` —— 全部 PASS？
2. 顶栏自检：授权校验（有效期+哈希） / Kill Switch 状态 / wlan1mon 就绪 /
   sage.policy.txt 存在 / hashcat 可用 / AI 已连接 / 白名单已加载 —— 哪项是 ✗？
3. `iw dev wlan1mon info` —— 有 channel 行吗？PASS 还是 FAIL？
4. `scope_list.txt` —— 1601 / 同学目标的真实 SSID/BSSID/信道填了吗？
   填了之后**必须重新授权**（见上面“授权文件怎么续”），否则哈希对不上、整轮被拒绝。
   没填之前不要点攻击。

## 网卡（已验证的布局）

- `wlan1` RTL8812AU（48:8f:4c:81:c0:fe）：保持 managed + 已连接，**不要**设 monitor（抓 0 包）。
  注意：v0.2 演示截图里 wlan1 曾显示为 P2P-device 而非 managed——界面现原样显示
  nic 上报的模式，不伪造；若真机上也是 P2P-device，请先查 `iw dev wlan1 info` 和
  它是否连着 asus3000（注入要靠 wlan1 连着才能调收音机）。
- `wlan1mon` 虚拟 monitor：抓包 / 注入用；换信道走 `setup-wlan1mon-v2.sh`，以
  `iw dev wlan1mon info` 的 PASS/FAIL 为准。已知怪象：头显 `fixed channel wlan1mon: -1`，
  aireplay 要加 `--ignore-negative-one`。
- `wlan0` AX200 板载：备用扫描。`eth0` 有线：主用上网，仅显示，不可停。

## 已验证的链（真机数据）

- WPS：reaver PIN 成功。
- 握手 + hashcat：`hashcat -m 22000 <文件>.hc22000 ~/sage.policy.txt -w 3`
  （不用 sudo；`-m 22000` 要 `.hc22000` 不是 `.cap`；sage 28.58M 条，1m38s，289.8 kH/s）。

## 还没做的

Web 功能目前只有预留位（SQL注入 / XSS / 文件上传），后期再填，填的时候不改 WiFi 结构。
WPA3 专项、规则跑法（hashcat rules）未做。防守自动拦截 / 锁定 / 追踪未做（预留位）。
