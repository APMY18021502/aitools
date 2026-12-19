"""platform-complete-v1 Network-card panel — per-interface mode / channel / state.

Interfaces (verified layout on the user's host Kali):
  wlan1    RTL8812AU USB, MAC 48:8f:4c:81:c0:fe — managed, connects to
           the target network. NEVER set wlan1 itself to monitor
           (captures 0); monitor goes via wlan1mon.
  wlan1mon virtual monitor interface — capture / injection only.
  wlan0    onboard AX200 — managed, backup / fallback scan.
  eth0     wired — primary internet, status display only.

Parsing is defensive: `iw` / `ip` may be missing in the sandbox,
and their output varies. Never stop NetworkManager, never run
`airmon-ng check kill` (it kills the wired link).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time

INTERFACES = ("wlan1", "wlan1mon", "wlan0", "eth0")
WLAN1_MAC = "48:8F:4C:81:C0:FE"

# --- hardware detection (v0.4.11) ---------------------------------------
# The panel used to only enumerate interfaces via `iw dev` / `ip
# link`, and the RTL8812AU / AX200 labels were hardcoded notes tied
# to interface names — attack flows assumed wlan1/wlan1mon by name,
# which breaks on another machine with different names. Detection
# reads the driver + USB/PCI IDs per interface and maps them to a
# chipset; unknown IDs are reported honestly as 未知芯片, never
# guessed. Injection is reported as 未测 unless the chipset is in
# INJECTION_PROVEN with its exact measured result — never claimed
# from the chipset name alone, and no live injection probe is run.
CHIPSET_MAP = {
    ("0bda", "8812"): "RTL8812AU",
    ("0bda", "8814"): "RTL8814AU",
    ("8086", "2723"): "AX200",
    ("0e8d", "7612"): "MT7612U",
    ("0cf3", "9271"): "AR9271",
}
# Drivers that name exactly one chip (used only when sysfs IDs are
# missing — never for a driver that covers a whole family, e.g.
# iwlwifi, which stays 未知芯片 without its PCI ID).
DRIVER_CHIPSET = {
    "rtw88_8812au": "RTL8812AU",
    "rtl8812au": "RTL8812AU",
}
UNKNOWN_CHIPSET = "未知芯片"
# Measured on the user's host Kali only — nothing else is "proven".
INJECTION_PROVEN = {
    # 2026-11-13: monitor+injection verified (2.4G CH6, 5G CH36 vs
    # asus3000-5G). 2026-11-17: 5G directed injection 30/30,
    # 2.4G directed 0/30, broadcast works only while wlan1 stays
    # connected to the target.
    "RTL8812AU": "已测：5G 定向 30/30；2.4G 定向 0/30；广播仅 wlan1 连接时可用（2026-11-17）",
}


def _norm_hex_id(text: str) -> str:
    return (text or "").strip().lower().removeprefix("0x")


def chipset_for(vendor: str, device: str, driver: str = "") -> str:
    """Chipset name from USB/PCI IDs, else from an unambiguous
    driver name, else 未知芯片 (never guessed)."""
    key = (_norm_hex_id(vendor), _norm_hex_id(device))
    if key in CHIPSET_MAP:
        return CHIPSET_MAP[key]
    if (driver or "") in DRIVER_CHIPSET:
        return DRIVER_CHIPSET[driver]
    return UNKNOWN_CHIPSET


def injection_note(chipset: str) -> str:
    """Injection status: exact measured result for proven chipsets,
    '未测' for everything else (never claimed from the name)."""
    return INJECTION_PROVEN.get(chipset, "未测")


def _run(cmd: list[str], timeout: int = 5) -> str:
    if shutil.which(cmd[0]) is None:
        return ""
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return out.stdout + out.stderr
    except (subprocess.TimeoutExpired, OSError):
        return ""


def run_commands(commands: list[list[str]], timeout: int = 10) -> list[dict]:
    """Run a list of commands, return [{'cmd', 'rc', 'out'}] (pure IO helper)."""
    results = []
    for cmd in commands:
        if not cmd or shutil.which(cmd[0]) is None:
            results.append({"cmd": cmd, "rc": None, "out": f"命令缺失：{cmd[0] if cmd else ''}"})
            continue
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            results.append({"cmd": cmd, "rc": out.returncode, "out": (out.stdout + out.stderr).strip()})
        except (subprocess.TimeoutExpired, OSError) as exc:
            results.append({"cmd": cmd, "rc": None, "out": str(exc)})
    return results


def privileged(cmd: list[str]) -> list[str]:
    """Prefix a root-only command with pkexec when needed (v0.4.4).

    The v2 script's iw/ip steps need root. The platform used to run
    the script directly, so launched as a normal user it aborted at
    step 3 with rc=255 (Kali 2026-11-23: script echoes stop after
    step 2, wlan1mon never rebuilt, pre-flight ✗). pkexec pops the
    normal graphical password prompt — no sudoers change, no stored
    credential. Already root or no pkexec: run direct as before.
    If the user cancels the prompt, the caller logs rc/out and the
    terminal fallback (sudo ~/setup-wlan1mon-v2.sh 6) still applies.
    """
    if os.geteuid() == 0:
        return cmd
    if shutil.which("pkexec"):
        return ["pkexec"] + cmd
    return cmd


def parse_iw_dev(text: str) -> dict[str, dict]:
    """Parse `iw dev` output into {iface: {type, channel, phy, ...}}.

    v0.4.11: also captures the phy#N line above each interface —
    hardware detection needs the phy for `iw phy <phy> info`.
    """
    result: dict[str, dict] = {}
    current: str | None = None
    phy = ""
    for line in text.splitlines():
        m = re.match(r"\s*phy#(\d+)", line)
        if m:
            phy = f"phy{m.group(1)}"
            continue
        m = re.match(r"\s*Interface\s+(\S+)", line)
        if m:
            current = m.group(1)
            result[current] = {"mode": "", "channel": "", "phy": phy}
            continue
        if current is None:
            continue
        m = re.search(r"\btype\s+(\S+)", line)
        if m:
            result[current]["mode"] = m.group(1)
        m = re.search(r"channel\s+(\d+)", line)
        if m:
            result[current]["channel"] = m.group(1)
    return result


def parse_ethtool_i(text: str) -> dict:
    """Parse `ethtool -i <iface>` — returns {'driver':.., 'bus-info':..}."""
    out: dict = {}
    m = re.search(r"^driver:\s*(\S+)", text, re.MULTILINE)
    if m:
        out["driver"] = m.group(1)
    m = re.search(r"^bus-info:\s*(\S+)", text, re.MULTILINE)
    if m:
        out["bus-info"] = m.group(1)
    return out


def parse_lsusb_ids(text: str) -> list[tuple[str, str]]:
    """Known chipset IDs in `lsusb` output: 'ID 0bda:8812 ...'."""
    found: list[tuple[str, str]] = []
    for m in re.finditer(r"\bID\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\b", text):
        key = (m.group(1).lower(), m.group(2).lower())
        if key in CHIPSET_MAP and key not in found:
            found.append(key)
    return found


def parse_lspci_n_ids(text: str) -> list[tuple[str, str]]:
    """Known chipset IDs in `lspci -n` output: '8086:2723 ...'."""
    found: list[tuple[str, str]] = []
    for m in re.finditer(r"\b([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\b", text):
        key = (m.group(1).lower(), m.group(2).lower())
        if key in CHIPSET_MAP and key not in found:
            found.append(key)
    return found


def parse_iw_phy_info_modes(text: str) -> set[str]:
    """Supported interface modes from `iw phy <phy> info`.

    Parses the block after 'Supported interface modes:' — each
    '* <mode>' line, until the first non-'*' line. Returns a set
    like {'managed', 'monitor', 'AP'}; empty when absent.
    """
    modes: set[str] = set()
    in_block = False
    for line in text.splitlines():
        if "Supported interface modes:" in line:
            in_block = True
            continue
        if not in_block:
            continue
        m = re.match(r"\s*\*\s*(.+?)\s*$", line)
        if m:
            modes.add(m.group(1))
        else:
            break
    return modes


def parse_iw_dev_info(text: str) -> dict:
    """Parse `iw dev wlan1mon info` — returns {'mode':..,'channel':..}.

    Known quirk: rtw88 reports 'fixed channel wlan1mon: -1' while
    capturing correctly, so a '-1' channel is NOT proof of failure;
    the caller must check the actual channel line, and the v2 script
    reports its own PASS/FAIL.
    """
    mode = ""
    channel = ""
    m = re.search(r"\btype\s+(\S+)", text)
    if m:
        mode = m.group(1)
    m = re.search(r"channel\s+(\d+)", text)
    if m:
        channel = m.group(1)
    return {"mode": mode, "channel": channel}


def parse_ip_link(text: str) -> dict[str, str]:
    """Parse `ip link` state lines into {iface: UP/DOWN/...}."""
    result: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"\d+:\s+(\S+):\s+<([^>]*)>\s+.*state\s+(\w+)", line)
        if m:
            result[m.group(1).rstrip(":")] = m.group(3)
    return result


def parse_ip_link_flags(text: str) -> dict[str, str]:
    """Parse `ip link` flag lists into {iface: 'BROADCAST,MULTICAST,UP,...'}."""
    result: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"\d+:\s+(\S+):\s+<([^>]*)>", line)
        if m:
            result[m.group(1).rstrip(":")] = m.group(2)
    return result


def _read_file(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _fallback_known_ids(driver: str) -> tuple[str, str] | None:
    """Single-device fallback when sysfs IDs are missing (v0.4.11).

    The bus is chosen from the driver name — USB drivers (rtw*,
    mt76*, ath9k_htc, 88XXau, rtl*) read lsusb, PCI drivers
    (iwlwifi, ath10k/ath11k, rtw89, ...) read `lspci -n`. Returns
    the one known chipset ID found, or None when the driver is
    unknown or there are zero or several matches — never guess
    which device belongs to the interface.
    """
    drv = driver or ""
    usbish = drv.startswith(("rtw", "mt76", "ath9k", "88", "rtl")) or "usb" in drv
    pcish = drv.startswith(("iwlwifi", "ath10k", "ath11k", "rtw89", "brcmfmac"))
    found: list[tuple[str, str]] = []
    if usbish:
        for key in parse_lsusb_ids(_run(["lsusb"])):
            if key not in found:
                found.append(key)
    if pcish:
        for key in parse_lspci_n_ids(_run(["lspci", "-n"])):
            if key not in found:
                found.append(key)
    if len(found) == 1:
        return found[0]
    return None


def detect_iface_hardware(iface: str,
                          sysfs_base: str = "/sys/class/net") -> dict:
    """Per-interface hardware detection (v0.4.11).

    Driver: sysfs driver symlink basename, else `ethtool -i`.
    USB/PCI IDs: /sys/class/net/<iface>/device/{vendor,device},
    else the single-device lsusb/lspci fallback. Chipset: mapped
    from the IDs (or an unambiguous driver name), else 未知芯片.
    Phy: phy80211/name, else the `iw dev` phy#N line. Missing
    tools/files yield '' / 未知芯片 — never guessed, never raised.
    """
    info: dict = {"name": iface, "driver": "", "vendor": "", "device": "",
                  "chipset": UNKNOWN_CHIPSET, "phy": ""}
    dev_dir = os.path.join(sysfs_base, iface, "device")
    try:
        target = os.readlink(os.path.join(dev_dir, "driver"))
        info["driver"] = os.path.basename(target.rstrip("/"))
    except OSError:
        pass
    info["phy"] = _read_file(os.path.join(sysfs_base, iface, "phy80211", "name"))
    info["vendor"] = _norm_hex_id(_read_file(os.path.join(dev_dir, "vendor")))
    info["device"] = _norm_hex_id(_read_file(os.path.join(dev_dir, "device")))
    if not info["driver"]:
        info["driver"] = parse_ethtool_i(_run(["ethtool", "-i", iface])).get("driver", "")
    if not info["vendor"] or not info["device"]:
        ids = _fallback_known_ids(info["driver"])
        if ids:
            info["vendor"], info["device"] = ids
    if not info["phy"]:
        info["phy"] = parse_iw_dev(_run(["iw", "dev"])).get(iface, {}).get("phy", "")
    info["chipset"] = chipset_for(info["vendor"], info["device"], info["driver"])
    return info


def monitor_supported(iface: str, phy: str = "") -> tuple[bool | None, set[str]]:
    """Monitor-mode support from `iw phy <phy> info` (v0.4.11).

    Returns (supported, modes): supported True/False, or None when
    the phy or `iw` is unavailable (unknown, not False).
    """
    if not phy:
        phy = detect_iface_hardware(iface).get("phy", "")
    if not phy:
        return None, set()
    modes = parse_iw_phy_info_modes(_run(["iw", "phy", phy, "info"]))
    if not modes:
        return None, modes
    return "monitor" in modes, modes


def detect_interfaces(sysfs_base: str = "/sys/class/net") -> list[dict]:
    """All interfaces with hardware + capability info (v0.4.11).

    Wireless interfaces come from `iw dev`, wired ones (not in
    `iw dev`, e.g. eth0) from `ip link`. Each row carries name,
    mode, channel, state, driver, chipset, vendor/device IDs, phy,
    monitor support (True/False/None=unknown), injection note, and
    role. Roles come from auto-selection; detection itself never
    invents an interface.
    """
    iw = parse_iw_dev(_run(["iw", "dev"]))
    ip = parse_ip_link(_run(["ip", "link"]))
    rows: list[dict] = []
    for name, entry in iw.items():
        hw = detect_iface_hardware(name, sysfs_base)
        mon, _modes = (None, set())
        if hw.get("phy"):
            mon, _modes = monitor_supported(name, hw["phy"])
        rows.append({
            "name": name, "wireless": True,
            "mode": entry.get("mode", ""), "channel": entry.get("channel", ""),
            "state": ip.get(name, ""), "phy": hw.get("phy", ""),
            "driver": hw.get("driver", ""), "chipset": hw.get("chipset", UNKNOWN_CHIPSET),
            "vendor": hw.get("vendor", ""), "device": hw.get("device", ""),
            "monitor": mon, "injection": injection_note(hw.get("chipset", UNKNOWN_CHIPSET)),
            "role": "", "note": "",
        })
    for name in ip:
        if name in iw:
            continue
        rows.append({
            "name": name, "wireless": False,
            "mode": "", "channel": "", "state": ip.get(name, ""),
            "phy": "", "driver": "", "chipset": "", "vendor": "",
            "device": "", "monitor": False, "injection": "",
            "role": "有线", "note": "",
        })
    attack, monitor, _reason = auto_select_interfaces(sysfs_base, _rows=rows)
    for row in rows:
        if not row["wireless"]:
            continue
        if row["name"] == monitor:
            row["role"] = "监听口"
        elif row["name"] == attack:
            row["role"] = "攻击卡"
        elif row.get("mode") != "monitor":
            # Any non-monitor wireless mode is a usable managed card
            # (same P2P-device quirk as auto_select_interfaces below:
            # this machine's wlan1 reports type P2P-device, not
            # managed, and must not be demoted to 管理口).
            row["role"] = "备用"
        else:
            row["role"] = "管理口"
    return rows


def auto_select_interfaces(sysfs_base: str = "/sys/class/net",
                           _rows: list[dict] | None = None) -> tuple[str, str, str]:
    """Pick attack + monitor interfaces by capability (v0.4.11).

    Monitor: an existing monitor-mode interface if one is up,
    else a virtual '<attack>mon' to be created. Attack: the best
    managed wireless interface — proven-injection chipset first,
    then monitor-capable, then any managed wireless. Returns
    (attack, monitor, reason). When no wireless interface is
    detected at all, falls back to the current names
    (wlan1 / wlan1mon) so existing setups keep working.

    v0.4.11 audit fix (Kali 2026-11-24 13:28, same class as the
    P2P-device crash): the candidate filter used to require mode
    in ("managed", ""), but this machine's wlan1 reports type
    P2P-device (rtw88 quirk) — so the auto-select skipped the card
    actually associated to the target and picked wlan0 (AX200) as
    the attack card instead. Any non-monitor wireless mode is a
    managed candidate as far as nmcli and the channel check are
    concerned.
    """
    rows = _rows if _rows is not None else detect_interfaces(sysfs_base)
    wireless = [r for r in rows if r.get("wireless")]
    if not wireless:
        return "wlan1", "wlan1mon", "未检测到无线网卡，沿用 wlan1 / wlan1mon"

    def _rank(row: dict) -> int:
        score = 0
        if row.get("chipset") in INJECTION_PROVEN:
            score += 4
        if row.get("monitor") is True:
            score += 2
        if row.get("driver"):
            score += 1
        # nic-autoselect-v1: an associated/up card is the one
        # pinning the radio to a channel; prefer it on ties.
        if str(row.get("channel", "")).isdigit():
            score += 1
        if row.get("state") == "UP":
            score += 1
        return score

    # nic-autoselect-v1: '<parent>mon' interfaces are the monitor
    # role by name, whatever type they currently report. Kali
    # 2026-12-18: wlan1mon existed as type managed with the same
    # RTL8812AU chipset/driver as wlan1, tied on rank and won as
    # "attack card"; the monitor then became wlan1monmon and the
    # whole chain rebuilt the wrong interface. Virtual monitor
    # names are never attack candidates.
    candidates = [r for r in wireless
                  if r.get("mode") != "monitor"
                  and not r["name"].endswith("mon")]
    attack = ""
    if candidates:
        attack = max(candidates, key=_rank)["name"]
    if not attack:
        # Only monitor-role interfaces seen: derive the parent.
        mon_names = [r["name"] for r in wireless
                     if r["name"].endswith("mon")]
        attack = mon_names[0][:-3] if mon_names else "wlan1"
    # nic-autoselect-v1: the monitor interface is the virtual
    # '<attack>mon' on the same phy, always. An existing stray
    # monitor on another name (wlan1monmon) is never adopted.
    monitor = f"{attack}mon"
    reason = (f"攻击卡 {attack}（{next((r.get('chipset', '') for r in wireless if r['name'] == attack), '')}），"
              f"监听口 {monitor}")
    return attack, monitor, reason


def wlan1mon_ready(monitor_iface: str = "wlan1mon") -> tuple[bool, str]:
    """Is the monitor interface really usable? (v0.4.2)

    `ip link` reports a monitor interface as ``state UNKNOWN`` (no
    carrier) even while it is administratively UP and capturing — the
    v0.4 gate required state == 'UP' and therefore refused a working
    wlan1mon (Kali 2026-11-20 23:32: airodump was capturing on it
    while the GUI said 'wlan1mon 未 UP'). Ready = present in `iw dev`
    as type monitor AND the UP flag set in `ip link`.
    v0.4.11: the monitor interface name comes from auto-detection
    (default wlan1mon keeps existing setups working).
    """
    iw = parse_iw_dev(_run(["iw", "dev"]))
    entry = iw.get(monitor_iface)
    if not entry:
        return False, f"{monitor_iface} 不存在"
    if entry.get("mode") != "monitor":
        return False, f"{monitor_iface} 不是 monitor（{entry.get('mode')}）"
    flags = parse_ip_link_flags(_run(["ip", "link"])).get(monitor_iface, "")
    if "UP" not in flags.split(","):
        return False, f"{monitor_iface} 未 UP（ip link 无 UP 标志）"
    return True, "monitor 且 UP（state UNKNOWN 是监听口的正常状态）"


def _live_mode(iface: str) -> str:
    """Current `iw dev` mode for one interface ('' when unknown)."""
    return parse_iw_dev(_run(["iw", "dev"])).get(iface, {}).get("mode", "")


def _known_iface(iface: str) -> bool:
    """Is this a real interface name (live data, or the known list)?"""
    if iface in INTERFACES:
        return True
    iw = parse_iw_dev(_run(["iw", "dev"]))
    if iface in iw:
        return True
    ip = parse_ip_link(_run(["ip", "link"]))
    return iface in ip


def is_wireless(iface: str) -> bool:
    """platform-complete-v1: wireless = has phy80211 or is in iw dev."""
    if os.path.exists(f"/sys/class/net/{iface}/phy80211"):
        return True
    return iface in parse_iw_dev(_run(["iw", "dev"]))


def is_virtual_iface(iface: str) -> bool:
    """Virtual monitor interface, by role name or by sysfs.

    nic-autoselect-v1: the device-symlink test alone is not
    reliable — cfg80211 virtual interfaces on this USB card can
    carry a device symlink, so wlan1monmon was treated as a
    physical card and "restored" to managed (Kali 2026-12-18,
    then `ip link up` failed 'Name not unique on network').
    A '<parent>mon' name whose parent interface exists is the
    virtual monitor by construction. A physical card left in
    monitor mode (PMKID, e.g. wlan1 itself) has no 'mon' suffix
    and keeps the device-symlink test — set back to managed,
    never `iw dev del`eted."""
    if iface.endswith("mon") and len(iface) > 3 and \
            os.path.exists(f"/sys/class/net/{iface[:-3]}"):
        return True
    return not os.path.exists(f"/sys/class/net/{iface}/device")


def restore_physical_commands(iface: str) -> list[list[str]]:
    """platform-complete-v1: physical card monitor -> managed."""
    return [privileged(["ip", "link", "set", iface, "down"]),
            privileged(["iw", "dev", iface, "set", "type", "managed"]),
            privileged(["ip", "link", "set", iface, "up"])]


def disconnect_commands(iface: str) -> list[list[str]]:
    """platform-complete-v1: disconnect without NetworkManager
    (managed no makes `nmcli device disconnect` refuse)."""
    return [privileged(["iw", "dev", iface, "disconnect"])]


def interface_status(sysfs_base: str = "/sys/class/net") -> list[dict]:
    """Live status for every interface (v0.4.11: detected, not hardcoded).

    Rows carry name, mode, channel, state plus detected driver,
    chipset, monitor/injection capability and role. When no tool
    yields anything (sandbox), falls back to the four known names
    with the hardcoded notes — the GUI never shows an empty panel.
    """
    rows = detect_interfaces(sysfs_base)
    if rows:
        for row in rows:
            # Role-based hint from detection — _note_for is only
            # the no-tools fallback below, never a hardware claim
            # for a detected interface (its MAC/chipset text is
            # tied to the user's own Kali names).
            if not row["wireless"]:
                row["note"] = "有线主用上网，仅显示状态，不可停"
            elif row.get("role") == "监听口":
                row["note"] = "抓包/注入用；停用时删除此接口"
            elif row.get("role") == "攻击卡":
                row["note"] = "保持 managed+已连接；不要设 monitor"
            elif row.get("role") == "备用":
                row["note"] = "备用扫描"
            else:
                row["note"] = ""
        return rows
    iw = parse_iw_dev(_run(["iw", "dev"]))
    ip = parse_ip_link(_run(["ip", "link"]))
    rows = []
    for name in INTERFACES:
        rows.append({
            "name": name, "wireless": name != "eth0",
            "mode": iw.get(name, {}).get("mode", "") or ("managed" if name != "wlan1mon" else "monitor"),
            "channel": iw.get(name, {}).get("channel", ""),
            "state": ip.get(name, ""),
            "driver": "", "chipset": UNKNOWN_CHIPSET,
            "vendor": "", "device": "", "phy": "",
            "monitor": None, "injection": "未测", "role": "",
            "note": _note_for(name),
        })
    return rows


def _note_for(name: str) -> str:
    return {
        "wlan1": "RTL8812AU 48:8f:4c:81:c0:fe，保持 managed+已连接；不要设 monitor",
        "wlan1mon": "虚拟 monitor，抓包/注入用；停用时删除此接口",
        "wlan0": "AX200 板载，备用扫描",
        "eth0": "有线主用上网，仅显示状态，不可停",
    }.get(name, "")


def set_channel_command(iface: str, channel: int) -> list[str]:
    """Channel change for a monitor interface (v0.4.11: any monitor
    iface, not only wlan1mon — the GUI only enables the button for
    monitor-mode interfaces)."""
    return ["iw", "dev", iface, "set", "channel", str(channel)]


def channel_recheck(channel: int, monitor_iface: str = "wlan1mon",
                    attack_iface: str = "wlan1") -> tuple[bool, str]:
    """attack-persist-v1: between retry rounds / after WPS
    association failure, verify the monitor interface is ready and
    still on the target channel; rebuild is the caller's job."""
    ready, reason = wlan1mon_ready(monitor_iface)
    if not ready:
        return False, f"监听口未就绪（{reason}），需要重建"
    return switch_channel(channel, monitor_iface, attack_iface)


def bounce_channel(channel: int) -> int:
    """nic-no-saved-net-v1: same-band neighbour for the rebuild
    TX bounce; bouncing 36->1 crosses bands and can fail on a
    5G-only association state."""
    ch = int(channel)
    if ch <= 14:
        return 1 if ch != 1 else 6
    if ch <= 64:
        return 44 if ch != 44 else 36
    return 149 if ch != 149 else 36


def switch_channel(channel: int, monitor_iface: str = "wlan1mon",
                   attack_iface: str = "wlan1") -> tuple[bool, str]:
    """Auto-switch the monitor interface to `channel` (v0.2), verified after.

    Direct `iw dev <mon> set channel`, no external script and no
    saved-network connection. Verification:
    `iw dev <mon> info` must show the requested channel. Returns
    (ok, reason); on failure the caller must NOT blind-run on the
    wrong channel. chan-free-radio-v1: under the -1 quirk, a free
    (unassociated) radio plus set-channel rc=0 verifies; an
    association on another channel is disconnected to free it.
    """
    try:
        ch = int(channel)
    except (TypeError, ValueError):
        return False, f"信道无效：{channel!r}"
    if ch < 1:
        return False, f"信道无效：{ch}"
    # platform-complete-v1: verify monitor ready before and after;
    # rc=None (missing tool/timeout) is a failure, never a pass.
    ready, ready_reason = wlan1mon_ready(monitor_iface)
    if not ready:
        return False, f"监听口未就绪：{ready_reason}"
    # nic-no-saved-net-v1: 不再优先走 ~/setup-wlan1mon-v2.sh，
    # 那脚本会连接保存的 asus3000 定信道，换机器不存在或定错。
    # 一律直接 iw set channel + 下面的关联释放验证。
    res = run_commands([privileged(set_channel_command(monitor_iface, ch))], timeout=10)
    if not res or res[0]["rc"] != 0:
        return False, f"换信道失败：{res[0]['out'] if res else '无结果'}"
    info = parse_iw_dev_info(_run(["iw", "dev", monitor_iface, "info"]))
    if info.get("channel") == str(ch):
        return True, f"{monitor_iface} 已切到信道 {ch}（iw dev 验证）"
    if info.get("channel") in ("", "-1"):
        # v0.4.6: rtw88 '-1' quirk — wlan1mon never reports a channel,
        # so this used to fail every attack before reaver even started
        # (Kali 2026-11-24 00:07: WPS task #5 sat 8 min with no reaver
        # process at all). Second verification: the attack interface's
        # own association — an associated station interface DOES
        # report its channel, and the radio is on that channel. If
        # the attack interface is on the target channel, the radio
        # is tuned there no matter what the monitor interface
        # claims. If it is not associated, the failure stands.
        atk_ch = parse_iw_dev(_run(["iw", "dev"])).get(attack_iface, {}).get("channel", "")
        if atk_ch == str(ch):
            return True, f"信道 {ch}（{attack_iface} 已关联在该信道，收音机已定住；监听口不报信道是 -1 怪象）"
        # chan-free-radio-v1 (Kali 2026-12-12, task #21): requiring
        # association on the target channel only works when a saved
        # network sits there (asus3000 CH6); CMCC-amca moved to CH1
        # and verification could never pass. What actually pins the
        # radio is an association on a DIFFERENT channel. Unasso-
        # ciated + set-channel rc=0 (checked above) means the
        # monitor channel sticks. Associated elsewhere: disconnect
        # the attack interface to free the radio, set the channel
        # again, and accept only if it is no longer pinned elsewhere
        # — never blind-run on a pinned radio. This replaces the
        # v0.4.17 auto-connect, which pulled the radio onto the
        # saved network's channel instead of freeing it.
        if atk_ch in ("", "-1"):
            return True, f"信道 {ch}（{attack_iface} 未关联，收音机自由，监听口已设到该信道；不报信道是 -1 怪象）"
        # platform-complete-v1: iw disconnect works even when the
        # card is managed-no; nmcli disconnect does not.
        if True:
            run_commands(disconnect_commands(attack_iface), timeout=10)
            if shutil.which("nmcli") is not None:
                _run(["nmcli", "device", "disconnect", attack_iface],
                     timeout=10)
            time.sleep(1)
            res = run_commands(
                [privileged(set_channel_command(monitor_iface, ch))],
                timeout=10)
            if not res or res[0]["rc"] != 0:
                return False, f"换信道失败：{res[0]['out'] if res else '无结果'}"
            atk_ch = parse_iw_dev(_run(["iw", "dev"])).get(attack_iface, {}).get("channel", "")
            if atk_ch == str(ch):
                return True, f"信道 {ch}（{attack_iface} 已关联在该信道，收音机已定住；监听口不报信道是 -1 怪象）"
            if atk_ch in ("", "-1"):
                return True, f"信道 {ch}（已断开 {attack_iface} 释放收音机，监听口已设到该信道；不报信道是 -1 怪象）"
        return False, f"换信道未验证：iw dev 未报告目标信道（-1 怪象），且 {attack_iface} 仍关联在信道 {atk_ch} 把收音机定住，不要盲跑"
    return False, f"换信道失败：{monitor_iface} 当前信道 {info.get('channel')}，目标 {ch}"


def current_scan_channel(monitor_iface: str = "wlan1mon",
                         attack_iface: str = "wlan1",
                         default: int = 6) -> tuple[int, str]:
    """Channel the live scan should run on (v0.4.14).

    v0.4.13 hardcoded channel 6 in the live-scan thread (gui.py
    `_scan_thread` called `airodump_command("6", ...)`), so after
    the user switched wlan1mon to another channel the scan still
    only saw CH6 APs (Kali 2026-11-25 19:37: only CH6 targets
    appeared). The scan must follow the monitor interface's
    current channel instead.

    Priority: the monitor interface's own reported channel when
    it is a real channel number (1-200), else `default` (6).
    nic-no-saved-net-v1: the attack interface's associated
    channel is NOT used — that is the saved network's channel,
    which pinned rebuilds to asus3000's channel on this machine
    and does not exist on a machine without that saved network.
    The caller prefers the selected target's channel over this.
    Never raises; unknown/missing data falls through to default.
    """
    try:
        iw = parse_iw_dev(_run(["iw", "dev"]))
        mon_ch = (iw.get(monitor_iface, {}).get("channel") or "").strip()
        if mon_ch.isdigit() and 1 <= int(mon_ch) <= 200:
            return int(mon_ch), f"{monitor_iface} 当前信道 {mon_ch}"
    except (ValueError, OSError):
        pass
    return default, f"未读到监听口信道，沿用默认信道 {default}"


def stop_interface_commands(iface: str, mode: str = "") -> list[list[str]]:
    """platform-complete-v1: stop safely, virtual vs physical.

    Non-wireless interfaces are never stoppable ([]). A virtual
    monitor interface is deleted; a PHYSICAL card in monitor mode
    (PMKID aftermath) is set back to managed — never deleted.
    Managed wireless: iw disconnect (works under managed-no).
    """
    if iface == "eth0" or not is_wireless(iface):
        return []
    mode = mode or _live_mode(iface)
    # nic-monitor-rebuild-v1: a virtual '<parent>mon' interface is
    # the monitor interface whatever type it currently reports.
    # Kali 2026-12-18: wlan1mon existed as type managed/DOWN, so
    # stop/start treated it as a station and ran nmcli against a
    # device NetworkManager does not know. Delete it instead.
    if iface.endswith("mon") and is_virtual_iface(iface):
        if os.path.exists(f"/sys/class/net/{iface}"):
            return [privileged(["iw", "dev", iface, "del"])]
        return []
    if mode == "monitor":
        return restore_physical_commands(iface)
    if _known_iface(iface):
        return disconnect_commands(iface)
    raise ValueError(f"未知网卡: {iface}")


def start_interface_commands(iface: str, mode: str = "",
                             parent: str = "wlan1",
                             channel: int = 6) -> list[list[str]]:
    """platform-complete-v1: start/reconnect, parent not hardcoded
    by caller default alone — a '<parent>mon' name derives its
    parent when the passed parent does not match."""
    if iface == "eth0" or not is_wireless(iface):
        # A not-yet-created virtual monitor is not in iw dev yet;
        # allow the '<parent>mon' shape through.
        if not (iface.endswith("mon") and len(iface) > 3):
            return []
    mode = mode or _live_mode(iface)
    # nic-monitor-rebuild-v1: '<parent>mon' names the virtual
    # monitor interface by role, not by its current type. An
    # existing wlan1mon reporting type managed (Kali 2026-12-18,
    # DOWN) must be rebuilt as monitor, never nmcli-connected.
    monitor_intent = iface.endswith("mon") and is_virtual_iface(iface)
    if mode == "monitor" or monitor_intent:
        if not is_virtual_iface(iface) and mode == "monitor":
            # Physical card in monitor mode: restore managed first.
            return restore_physical_commands(iface)
        # nic-fresh-monitor-v1 (Kali 2026-12-19): an existing
        # monitor interface is ALWAYS deleted and recreated,
        # even when it reports ready. Reusing the previous
        # session's wlan1mon left the rtw88 radio stuck on CH1:
        # set-channel rc=0, airodump header CH11, but only CH1
        # APs heard and the CH11 target invisible; manual
        # del + re-add restored full-channel hopping, and the
        # next platform restart reusing it stuck on CH1 again.
        # nic-no-saved-net-v1: 不走外部 setup 脚本（它连接保存
        # 网络定信道），一律 iw interface add 建监听口。
        real_parent = parent
        if iface.endswith("mon") and iface[:-3] and \
                not _known_iface(parent):
            real_parent = iface[:-3]
        exists = os.path.exists(f"/sys/class/net/{iface}")
        # nic-parent-down-v1 (Kali 2026-12-19, proven): the
        # managed parent interface left UP (idle, unmanaged,
        # not associated) pins the phy to CH1 — monitor
        # set-channel returns rc=0 but the radio never moves,
        # fixed-channel and hopping scans hear CH1 only.
        # Parent down first: set channel 11 then hears the
        # CH11 target at -49dBm. Hand-back brings it up again.
        cmds = [privileged(["ip", "link", "set", real_parent, "down"])]
        if exists:
            cmds.append(privileged(["iw", "dev", iface, "del"]))
        cmds += [privileged(["iw", "dev", real_parent, "interface",
                             "add", iface, "type", "monitor"]),
                 privileged(["ip", "link", "set", iface, "up"])]
        return cmds
    if _known_iface(iface):
        # nic-no-saved-net-v1: 物理卡启动只交回 NM 管理并 up，
        # 不连接保存的网络——连哪个网、定哪个信道不由启动决定。
        return [["nmcli", "dev", "set", iface, "managed", "yes"],
                privileged(["ip", "link", "set", iface, "up"])]
    raise ValueError(f"未知网卡: {iface}")

