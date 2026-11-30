# v0.4.16 安装说明（跳频 + 平台内重建监听口）

v0.4.15 的全信道跳频 + v0.4.14 的平台内重建监听口，合在一起。
v0.4.14 原来会把扫描钉在当前信道，那部分没合进来——扫描还是跳频。

## 改了什么

- `chains.py`：和 v0.4.15 一样，没动（`airodump_hop_command` 不带 `--channel`）。
- `nic.py`：v0.4.13 原样 + v0.4.14 的 `current_scan_channel()`（先读监听口自己的信道，没有就读 wlan1 的关联信道，再没有默认 6）和带 `channel` 参数的 `start_interface_commands()`（重建时传要锁的信道，不再永远锁 6）。
- `gui.py`：v0.4.15 + v0.4.14 的重建部分——攻击按钮栏多了「重建监听口」按钮；点「开始实时扫描」时 wlan1mon 不在，会弹框问要不要现在重建，重建完再检查一次才开扫；扫描正在跑的时候点重建会被拒（重建会删监听口，把跑着的 airodump 孤儿掉，先停扫描再重建）。有 v2 脚本就用脚本，没有就走 `iw` 建口，不依赖外部文件。
- 版本号：标题、顶栏、启动日志三处都改成 v0.4.16。

## 怎么装（Kali 上，职业平台本地副本里）

先备份（各一行，行尾不要加句号）：

```bash
cd /media/data/aitools/visual-cracking-platform-v04-13
cp vizcrack/chains.py /tmp/chains.py.bak0415
cp vizcrack/gui.py /tmp/gui.py.bak0415
cp vizcrack/nic.py /tmp/nic.py.bak0415
```

把这三个文件拷进 `vizcrack/` 覆盖同名文件：

```bash
cp chains.py gui.py nic.py /media/data/aitools/visual-cracking-platform-v04-13/vizcrack/
```

不用重新授权：没碰 `scope_list.txt`。装完重启职业平台。

## 怎么验

1. 标题变成 v0.4.16 就是装上了。
2. 终端里删掉监听口再重建（行尾不要加句号）：

```bash
sudo iw dev wlan1mon del
```

然后在平台里点「重建监听口」，自检里 wlan1mon 应该变回 ✓。也可以直接点「开始实时扫描」，弹框问要不要重建时点是。
3. 点「开始实时扫描」，日志应该出现「实时扫描已启动（airodump-ng 全信道跳频……）」。

## 硬件提醒（和 v0.4.15 一样）

补丁去掉了软件上的信道钉死，但 wlan1 还连着 asus3000（CH6）时，收音机本身被关联锁在 CH6 上，真正的跳频要等 wlan1 断开、或者用第二块网卡。验证方法：扫的时候看 AP 列表里会不会出现 6 以外信道的目标；如果只有 CH6 的目标，先断开 wlan1 再扫。

## 还没在真机上验过的

- 重建 + 跳频一起在真机上跑（本机只过了编译和逻辑测试）。
- 没脚本的机器上走 `iw` 建口那条路。
- 其它信道没有可连 AP 时，收音机定不住仍可能 FAIL，这是卡的已知限制，日志会如实写信道和原因。

回滚：把 `/tmp/*.bak0415` 三个文件拷回去覆盖就行。
