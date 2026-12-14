#!/bin/bash
# install-update.sh — 一键安装职业平台更新文件（2026-12-02，2026-12-03 修）
#
# 解决下载不覆盖旧文件的问题：自动把旧文件挪开（.old/.old2…），
# 再把下载的新文件拷到位，并验证。
#
# 用法（在 Kali 上）：
#   bash /media/data/aitools/install-update.sh <文件名> [vizcrack|top] [验证标记]
#   例：bash /media/data/aitools/install-update.sh gui.py vizcrack "_exam_mode"
#   例：bash /media/data/aitools/install-update.sh nic.py vizcrack "nmcli"
#   例：bash /media/data/aitools/install-update.sh career-platform-gui.py top "sidebar"
#   不给验证标记时，只检查文件存在 + 大小。
#
# 文件名：只给名字（如 gui.py），脚本会在下面找下载好的文件：
#   $HOME/下載/<文件名>、$HOME/Downloads/<文件名>、当前目录、/media/data/aitools/<文件名>
# 目标：vizcrack → /media/data/aitools/visual-cracking-platform-v04-13/vizcrack/<文件名>
#       top      → /media/data/aitools/<文件名>
#
# 2026-12-03 修：顶层文件（top）的目标就是 /media/data/aitools/<文件名>，
# 下载默认也落在这里；旧版先搜这里，会把目标本身当成源文件，挪旧文件那步
# 就把刚下载的新文件挪走了（wifi_auto_loop.py 实测撞上），再拷就找不到了。
# 现改成：~/下载、~/Downloads、当前目录在前，/media/data/aitools 在最后；
# 源和目标是同一个文件时只验标记，不挪不拷。
set -u

AITOOLS="/media/data/aitools"
VIZ="$AITOOLS/visual-cracking-platform-v04-13/vizcrack"

name="${1:-}"
dest="${2:-vizcrack}"
marker="${3:-}"

if [ -z "$name" ]; then
    echo "用法：bash $0 <文件名> [vizcrack|top] [验证标记]"
    echo "例：bash $0 gui.py vizcrack \"_exam_mode\""
    exit 2
fi

# 1) 找下载好的新文件（~/下载、~/Downloads、当前目录在前，$AITOOLS 在最后）
src=""
for cand in "$HOME/下載/$name" "$HOME/Downloads/$name" "./$name" "$AITOOLS/$name"; do
    if [ -f "$cand" ]; then
        src="$cand"
        break
    fi
done
if [ -z "$src" ]; then
    echo "找不到下载好的 $name（找了 ~/下载、~/Downloads、当前目录、$AITOOLS）"
    echo "先在聊天里下载附件，再跑这条命令。"
    exit 1
fi

# 2) 定目标路径
if [ "$dest" = "top" ]; then
    dst="$AITOOLS/$name"
elif [ "$dest" = "vizcrack" ]; then
    dst="$VIZ/$name"
else
    echo "目标只能是 vizcrack 或 top，收到：$dest"
    exit 2
fi

# 2b) 源和目标是同一个文件（下载直接落在了目标位置上）：不动它，
# 只验标记——标记在就是新文件已到位；标记不在说明下载没覆盖掉旧文件，
# 得把附件下到 ~/下载 再跑一次。
if [ "$(readlink -f "$src")" = "$(readlink -f "$dst")" ]; then
    if [ -n "$marker" ]; then
        count=$(grep -c "$marker" "$dst" 2>/dev/null || echo 0)
        echo "文件已在目标位置：$dst，'$marker' 出现 $count 次"
        if [ "$count" = "0" ]; then
            echo "标记没找到：下载没覆盖旧文件。把附件下到 ~/下载 再跑一次。"
            exit 1
        fi
    else
        echo "文件已在目标位置：$dst，大小 $(stat -c%s "$dst") 字节"
    fi
    echo "完成。重启职业平台生效：cd $AITOOLS && sudo python3 career-platform-gui.py"
    exit 0
fi

# 3) 旧文件挪开（.old、.old2、.old3…，不覆盖已有的备份）
if [ -f "$dst" ]; then
    bak="$dst.old"
    n=2
    while [ -e "$bak" ]; do
        bak="$dst.old$n"
        n=$((n + 1))
    done
    mv "$dst" "$bak" || { echo "挪开旧文件失败：$dst"; exit 1; }
    echo "旧文件已挪到：$bak"
fi

# 4) 拷新文件到位
cp "$src" "$dst" || { echo "复制失败：$src → $dst"; exit 1; }
echo "已安装：$src → $dst"

# 5) 验证
if [ -n "$marker" ]; then
    count=$(grep -c "$marker" "$dst" 2>/dev/null || echo 0)
    echo "验证：'$marker' 出现 $count 次"
    if [ "$count" = "0" ]; then
        echo "警告：标记没找到，可能下错了文件或文件不对。"
        exit 1
    fi
else
    echo "验证：文件存在，大小 $(stat -c%s "$dst") 字节"
fi

echo "完成。重启职业平台生效：cd $AITOOLS && sudo python3 career-platform-gui.py"
