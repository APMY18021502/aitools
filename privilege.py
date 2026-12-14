"""Polkit privilege helper — run only the platform's privileged
commands as root, instead of running the whole platform as root.

Ported pattern (Airgorah, 2026-12-02): Airgorah prompts through
polkit for privileged ops rather than requiring a full root run.
Our platform has run as root since 2026-11-30 (three pkexec
prompts at startup); this module is the additional path toward
running as a normal user with a single auth. It is NOT a
replacement yet: the root-run path stays the default until this
is live-verified on Kali (is mdk4 installed? does the policy
work there? does a pkexec'd deauth actually deauth a client?).

How it works:
  - One polkit action per tool (POLICY_TEXT), each annotated with
    org.freedesktop.policykit.exec.path = the tool's canonical
    path. allow_* = auth_admin_keep: one admin auth, cached
    briefly by polkit, instead of a prompt per command.
  - wrap_command() validates the command list (tool must be in
    ALLOWED_TOOLS, list form only — no shell, no metacharacters
    can be injected) and returns a pkexec invocation. It returns
    None when polkit is not usable here (no pkexec, or the policy
    file is not installed); callers then run the command directly
    (root run) or refuse with a clear reason — never silently
    escalate, never silently skip.
  - The policy file is a template: install it once on the machine
    (see install_instructions()), paths are the Kali/Debian
    canonical ones — adjust them to `which <tool>` if they differ.

Honesty notes:
  - A polkit policy authorizes the *action*; the real security
    boundary is this module's whitelist. pkexec without our
    policy falls back to the generic org.freedesktop.policykit.exec
    action, so an uninstalled policy must never be treated as
    "polkit is working" — polkit_available() checks both pkexec
    AND the installed policy file.
  - Airgorah itself later removed polkit as a mandatory install
    dependency; what is ported here is the pattern (privileged
    ops prompt via polkit), not Airgorah's packaging.
  - hashcat is deliberately NOT in the list: it runs as the user
    against the GPU. reaver IS in the list: it needs the monitor
    interface.

Stdlib only. Selftest: python3 privilege.py selftest.
"""
from __future__ import annotations

import glob
import os
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# tool -> (polkit action id, canonical path on Kali/Debian)
ALLOWED_TOOLS: dict[str, tuple[str, str]] = {
    "iw": ("com.apny.aitools.iw", "/usr/sbin/iw"),
    "ip": ("com.apny.aitools.ip", "/usr/sbin/ip"),
    "airodump-ng": ("com.apny.aitools.airodump-ng",
                    "/usr/sbin/airodump-ng"),
    "aireplay-ng": ("com.apny.aitools.aireplay-ng",
                    "/usr/sbin/aireplay-ng"),
    "hcxdumptool": ("com.apny.aitools.hcxdumptool",
                    "/usr/bin/hcxdumptool"),
    "hcxpcapngtool": ("com.apny.aitools.hcxpcapngtool",
                      "/usr/bin/hcxpcapngtool"),
    "mdk4": ("com.apny.aitools.mdk4", "/usr/sbin/mdk4"),
    "reaver": ("com.apny.aitools.reaver", "/usr/bin/reaver"),
}

POLICY_FILENAME = "com.apny.aitools.policy"
POLICY_DIRS = ("/usr/share/polkit-1/actions",
               "/etc/polkit-1/actions")


def policy_xml() -> str:
    """One action per tool. auth_admin_keep = one admin auth,
    cached briefly by polkit (the 'single auth' in the design)."""
    actions = []
    for tool, (action, path) in sorted(ALLOWED_TOOLS.items()):
        actions.append(f"""  <action id="{action}">
    <description>Run {tool} for the career WiFi platform</description>
    <message>Authentication is required to run {tool} (career platform WiFi attack chain)</message>
    <defaults>
      <allow_any>auth_admin_keep</allow_any>
      <allow_inactive>auth_admin_keep</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{path}</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>""")
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE policyconfig PUBLIC\n"
            " \"-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN\"\n"
            " \"http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">\n"
            "<policyconfig>\n"
            "  <vendor>Career platform (local AI security operations)</vendor>\n"
            + "\n".join(actions) + "\n</policyconfig>\n")


def _policy_installed() -> bool:
    for d in POLICY_DIRS:
        if Path(d, POLICY_FILENAME).exists():
            return True
        if glob.glob(str(Path(d, "com.apny.aitools.*.policy"))):
            return True
    return False


def polkit_available() -> bool:
    """pkexec present AND our policy installed. Either alone is
    not enough: pkexec without the policy falls back to the
    generic exec action, which is not the platform's action."""
    return bool(shutil.which("pkexec")) and _policy_installed()


def _resolve_tool(tool: str) -> str | None:
    """Absolute path of a whitelisted tool, or None if absent."""
    found = shutil.which(tool)
    if found:
        return found
    _, canonical = ALLOWED_TOOLS[tool]
    return canonical if Path(canonical).exists() else None


def wrap_command(cmd, *, available: bool | None = None) -> list[str] | None:
    """Wrap a whitelisted command for pkexec, or None when polkit
    is not usable here. Raises ValueError for anything outside
    the whitelist — the caller must not run it unprivileged as a
    silent fallback for a rejected command.

    available=True/False overrides the live check (selftest use);
    None computes it from this machine."""
    if not isinstance(cmd, (list, tuple)) or not cmd:
        raise ValueError("特权命令需要非空的命令列表")
    parts = list(cmd)
    if not all(isinstance(p, str) for p in parts):
        raise ValueError("特权命令的参数必须是字符串")
    if any("\x00" in p for p in parts):
        raise ValueError("特权命令的参数含 NUL，已拒绝")
    tool = os.path.basename(parts[0])
    if tool not in ALLOWED_TOOLS:
        raise ValueError(f"不在特权白名单：{tool}")
    if available is None:
        available = polkit_available()
    if not available:
        return None
    action, _ = ALLOWED_TOOLS[tool]
    abspath = _resolve_tool(tool)
    if abspath is None:
        raise ValueError(f"特权工具不在场：{tool}")
    return ["pkexec", "--action", action, abspath, *parts[1:]]


def status() -> dict:
    """Privilege state for the GUI status line. mode is one of
    'root' (whole process is root — current default), 'polkit'
    (normal user + policy usable), 'unprivileged' (normal user,
    polkit not usable — privileged ops will fail or fall back)."""
    root = os.geteuid() == 0
    pkexec = bool(shutil.which("pkexec"))
    policy = _policy_installed()
    if root:
        mode = "root"
    elif pkexec and policy:
        mode = "polkit"
    else:
        mode = "unprivileged"
    return {"running_as_root": root, "pkexec": pkexec,
            "policy_installed": policy, "mode": mode,
            "tools": {t: _resolve_tool(t) is not None
                      for t in ALLOWED_TOOLS}}


def install_instructions() -> str:
    """What the user runs once on Kali to install the policy."""
    return (
        "安装 polkit 策略（Kali 上跑一次，之后普通用户跑平台时"
        "特权命令只弹一次管理员认证）：\n"
        f"  sudo cp privilege.py 所在目录的 {POLICY_FILENAME} "
        f"/usr/share/polkit-1/actions/{POLICY_FILENAME}\n"
        "  pkaction --action-id com.apny.aitools.airodump-ng --verbose\n"
        "  （应列出 allow_any/allow_active 为 auth_admin_keep；"
        "没有 pkaction 时装 policykit-1）\n"
        "注意：策略文件里的路径是 Kali/Debian 规范路径，"
        "与 `which <工具>` 不符时先改路径再装；"
        "没装策略前 wrap_command() 返回 None，"
        "循环按 root 直跑，不会静默走 polkit。"
    )


# -- selftest ---------------------------------------------------------------
def cmd_selftest() -> int:
    passed = 0
    failed = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal passed, failed
        print(f"{'PASS' if cond else 'FAIL'}  {name}  {detail}")
        if cond:
            passed += 1
        else:
            failed += 1

    check("白名单含 8 个特权工具",
          set(ALLOWED_TOOLS) == {"iw", "ip", "airodump-ng", "aireplay-ng",
                                 "hcxdumptool", "hcxpcapngtool", "mdk4",
                                 "reaver"})
    try:
        root = ET.fromstring(policy_xml())
        actions = root.findall("action")
        check("策略 XML 可解析", True)
        check("策略含 8 个 action", len(actions) == 8)
        check("action id 与白名单一一对应",
              {a.get("id") for a in actions}
              == {v[0] for v in ALLOWED_TOOLS.values()})
        check("每个 action 都有 exec.path 标注",
              all(a.find("annotate[@key='org.freedesktop.policykit.exec.path']") is not None
                  for a in actions))
        check("每个 action 都是 auth_admin_keep",
              all((a.find("defaults/allow_active") is not None
                   and a.find("defaults/allow_active").text
                   == "auth_admin_keep") for a in actions))
    except ET.ParseError as exc:
        check("策略 XML 可解析", False, str(exc))
    check("规范路径全是绝对路径",
          all(os.path.isabs(v[1]) for v in ALLOWED_TOOLS.values()))

    for bad in ([], ["rm", "-rf", "/"], "airodump-ng",
                ["bash", "-c", "id"], ["../bin/evil"]):
        try:
            wrap_command(bad, available=True)
            check(f"拒绝非法命令 {bad!r}", False)
        except ValueError:
            check(f"拒绝非法命令 {bad!r}", True)
    try:
        wrap_command(["ip", "link\x00show"], available=True)
        check("拒绝含 NUL 的参数", False)
    except ValueError:
        check("拒绝含 NUL 的参数", True)
    wrapped = wrap_command(["ip", "link", "show"], available=True)
    check("wrap 返回 pkexec 形式",
          wrapped is not None and wrapped[0] == "pkexec"
          and wrapped[1] == "--action"
          and wrapped[2] == "com.apny.aitools.ip"
          and os.path.isabs(wrapped[3])
          and wrapped[4:] == ["link", "show"])
    check("不可用时返回 None 而不是拼一个假 pkexec",
          wrap_command(["ip", "link"], available=False) is None)
    check("polkit_available() 返回布尔值",
          isinstance(polkit_available(), bool))
    st = status()
    check("status() 有全部键",
          {"running_as_root", "pkexec", "policy_installed", "mode",
           "tools"} <= set(st))
    check("status() mode 在三种取值内",
          st["mode"] in ("root", "polkit", "unprivileged"))
    check("本机是 root 时 mode 是 root",
          (st["mode"] == "root") == (os.geteuid() == 0))
    check("安装说明提到策略路径和 pkaction",
          POLICY_FILENAME in install_instructions()
          and "pkaction" in install_instructions())

    print(f"自检：{passed}/{passed + failed} 通过。")
    print("未覆盖：Kali 上真实的 polkit 策略安装与认证弹窗；"
          "pkexec 起来的 deauth 是否真把客户端踢下线。")
    return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["selftest"]:
        return cmd_selftest()
    if args == ["policy"]:
        print(policy_xml(), end="")
        return 0
    print("用法：python3 privilege.py selftest | policy")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
