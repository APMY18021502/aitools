"""Scope gate — hardcoded whitelist, fail-closed.

Only agreed targets may enter the attack queue. Anything else is
logged as 越界拒绝 and the task stops at once (exit / refusal, no
subprocess is started).

Scope list format (scope_list.txt, one entry per line, '#' = comment):
    SSID|BSSID|CHANNEL
    asus3000|60:CF:84:66:DE:1D|6
BSSID matching is case-insensitive, normalised to upper-case with
colons. A target with an empty / TO-FILL BSSID is NOT in scope —
it is a placeholder, never an implicit pass.

v0.4: the file also carries an authorization header
(# authorization_id / # auth-not-before / # auth-expires /
# auth-sha256, see vizcrack/authorization.py). Missing header,
expired authorization, or hash mismatch => the whole run is
refused (fail-closed); see Scope.authorization_ok().
"""
from __future__ import annotations

import os
import re

from . import authorization

OUT_OF_SCOPE_LOG = "越界拒绝"

_BSSID_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def normalise_bssid(bssid: str) -> str:
    return (bssid or "").strip().upper()


def is_bssid_shape(bssid: str) -> bool:
    return bool(_BSSID_RE.match((bssid or "").strip()))


class ScopeEntry:
    def __init__(self, ssid: str, bssid: str, channel: str = "", note: str = ""):
        self.ssid = (ssid or "").strip()
        self.bssid = normalise_bssid(bssid)
        self.channel = (channel or "").strip()
        self.note = (note or "").strip()

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"ScopeEntry(ssid={self.ssid!r}, bssid={self.bssid!r}, channel={self.channel!r})"


class Scope:
    """Whitelist loaded from scope_list.txt.

    v0.4: the scope file also carries an authorization header
    (authorization_id / auth-expires / auth-sha256, see
    vizcrack/authorization.py). load() always loads the entries
    (so the GUI can show them), but authorization_ok() is False
    when the header is missing, expired, or the hash mismatches —
    and every active action must check authorization_ok() first
    (fail-closed). check_bssid()/check_ssid()/check() stay pure
    whitelist checks; the authorization gate is separate and
    checked by the caller (GUI + ai_bridge) before any action.
    """

    def __init__(self, path: str | None = None):
        self.path = path or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "scope_list.txt",
        )
        self.entries: list[ScopeEntry] = []
        self.auth_ok: bool = False
        self.auth_reason: str = "授权未校验"
        self.auth_info: dict = {}
        self.load()

    def load(self) -> list[ScopeEntry]:
        self.entries = []
        if not os.path.exists(self.path):
            self.auth_ok, self.auth_reason, self.auth_info = (
                authorization.check_authorization(self.path))
            return self.entries
        with open(self.path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = [p.strip() for p in line.split("|")]
                if len(parts) < 2:
                    continue
                ssid, bssid = parts[0], parts[1]
                # TO-FILL / empty placeholders are NOT in scope.
                if not ssid or ssid.upper().startswith("TO-FILL") or not is_bssid_shape(bssid):
                    continue
                channel = parts[2] if len(parts) > 2 else ""
                note = parts[3] if len(parts) > 3 else ""
                self.entries.append(ScopeEntry(ssid, bssid, channel, note))
        self.auth_ok, self.auth_reason, self.auth_info = (
            authorization.check_authorization(self.path))
        return self.entries

    def authorization_ok(self) -> bool:
        """Authorization gate: header present, hash matches, in date.
        False => the whole run is refused (fail-closed)."""
        return self.auth_ok

    @property
    def auth_id(self) -> str:
        return self.auth_info.get("auth_id", "") or "none"

    @property
    def auth_sha256(self) -> str:
        return self.auth_info.get("sha256", "")

    @property
    def bssids(self) -> set[str]:
        return {e.bssid for e in self.entries}

    @property
    def ssids(self) -> set[str]:
        return {e.ssid for e in self.entries}

    def check_bssid(self, bssid: str) -> tuple[bool, str]:
        """Return (allowed, reason). Fail-closed on unknown / malformed."""
        b = normalise_bssid(bssid)
        if not is_bssid_shape(b):
            return False, f"{OUT_OF_SCOPE_LOG}: BSSID 格式无效 {bssid!r}"
        if b in self.bssids:
            return True, "在白名单内"
        return False, f"{OUT_OF_SCOPE_LOG}: BSSID {b} 不在约定目标白名单"

    def check_ssid(self, ssid: str) -> tuple[bool, str]:
        if (ssid or "").strip() in self.ssids:
            return True, "在白名单内"
        return False, f"{OUT_OF_SCOPE_LOG}: SSID {ssid!r} 不在约定目标白名单"

    def check(self, ssid: str = "", bssid: str = "") -> tuple[bool, str]:
        """A target passes only if its BSSID passes; SSID alone is not enough."""
        if bssid:
            return self.check_bssid(bssid)
        if ssid:
            return self.check_ssid(ssid)
        return False, f"{OUT_OF_SCOPE_LOG}: 未提供 SSID/BSSID"
