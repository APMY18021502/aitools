#!/usr/bin/env python3
"""evil-twin-prereq-v1 只读前置检查：不改网卡、不启动热点、不发帧。

查三件事，决定钓鱼热点能不能在真机上做：
1. hostapd / dnsmasq 是否已装
2. 每张无线卡的驱动是否支持 AP 模式（iw list 的 Supported interface modes）
3. 当前接口清单（哪张卡空闲、哪张在用）

用法（Kali 上，不需要 sudo）：
    python3 check_ap_prereq.py
把全部输出发回即可。输出里没有密码、PIN、PSK。
"""
import re
import shutil
import subprocess


def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:  # noqa: BLE001 - 检查脚本要报清楚，不崩
        return -1, f"{type(e).__name__}: {e}"


def main():
    print("== evil-twin-prereq-v1 只读检查 ==")
    for tool in ("hostapd", "dnsmasq", "iw"):
        path = shutil.which(tool) or shutil.which(tool, path="/usr/sbin:/sbin:/usr/bin:/bin")
        print(f"{tool}: {path or '未安装'}")
        if path and tool in ("hostapd", "dnsmasq"):
            _, out = run([path, "-v"] if tool == "hostapd" else [path, "--version"])
            first = out.strip().splitlines()[0] if out.strip() else ""
            if first:
                print(f"  {first}")

    print("\n== 接口清单 ==")
    rc, out = run(["iw", "dev"])
    print(out.strip() if rc == 0 and out.strip() else f"iw dev 失败 rc={rc}: {out.strip()}")

    print("\n== AP 模式支持（按 phy） ==")
    rc, out = run(["iw", "list"])
    if rc != 0 or not out.strip():
        print(f"iw list 失败 rc={rc}: {out.strip()}")
        return
    # 按 Wiphy 切块，逐块看 Supported interface modes 里有没有 AP
    blocks = re.split(r"(?=^Wiphy )", out, flags=re.M)
    found = False
    for block in blocks:
        m = re.match(r"Wiphy (\S+)", block)
        if not m:
            continue
        found = True
        modes = []
        in_modes = False
        for line in block.splitlines():
            if "Supported interface modes" in line:
                in_modes = True
                continue
            if in_modes:
                mm = re.match(r"\s*\*\s*(.+)", line)
                if mm:
                    modes.append(mm.group(1).strip())
                elif line.strip() and not line.startswith("\t\t"):
                    break
        ap = "AP" in modes
        print(f"{m.group(1)}: modes={modes} -> AP {'支持' if ap else '不支持'}")
    if not found:
        print("没解析到 Wiphy 块，把 iw list 原始输出发回")


if __name__ == "__main__":
    main()
