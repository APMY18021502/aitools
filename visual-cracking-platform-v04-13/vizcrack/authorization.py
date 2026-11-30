"""Authorization file — machine-readable scope authorization (v0.4).

Adapted from the career platform's P0-1 design draft
(~/workspace/your_files/p0-authorization-kill-switch/):
no valid written authorization => the platform refuses every
active action (fail-closed). Only read-only viewing is allowed
without it.

Concretely for this platform the authorization lives as a header
block in scope_list.txt:

    # authorization_id: VIZ-AUTH-2026-1201
    # auth-not-before: 2026-11-20
    # auth-expires: 2026-12-31
    # auth-sha256: <hex of the entry lines>

The SHA-256 covers the whitelist entry lines only (non-comment,
non-empty lines, in order, one per line, trailing newline). Any
change to an entry — added / removed / edited target — changes
the hash, so a tampered scope file is refused. A missing header,
an expired authorization, or a hash mismatch all refuse the
whole run: no attack, no live scan, no deauth.

Renewal is re-authorization, not editing in place: call
write_authorization() with a new expiry (and a new auth id),
which recomputes the hash. The old header is replaced, the
entries are untouched.
"""
from __future__ import annotations

import datetime
import hashlib
import os

HEADER_PREFIX = "# auth-"
AUTH_ID_KEY = "authorization_id"


def compute_entries_hash(entry_lines: list[str]) -> str:
    """SHA-256 over the entry lines, one per line + trailing newline."""
    text = "".join(line.strip() + "\n" for line in entry_lines if line.strip())
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_header_line(line: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if not stripped.startswith("#"):
        return None
    body = stripped[1:].strip()
    if ":" not in body:
        return None
    key, value = body.split(":", 1)
    return key.strip(), value.strip()


def parse_authorization(path: str) -> dict:
    """Read the authorization header + entry lines of a scope file.

    Returns {'auth_id', 'not_before', 'expires', 'sha256',
             'entries', 'present'}; missing keys are ''.
    'present' is True only when auth id, expiry and sha256 are all
    present. Never raises on a missing/unreadable file.
    """
    info = {"auth_id": "", "not_before": "", "expires": "",
            "sha256": "", "entries": [], "present": False}
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return info
    for line in lines:
        parsed = _parse_header_line(line)
        if parsed is None:
            continue
        key, value = parsed
        if key == AUTH_ID_KEY:
            info["auth_id"] = value
        elif key == "auth-not-before":
            info["not_before"] = value
        elif key == "auth-expires":
            info["expires"] = value
        elif key == "auth-sha256":
            info["sha256"] = value.lower()
    info["entries"] = [ln.strip() for ln in lines
                       if ln.strip() and not ln.strip().startswith("#")]
    info["present"] = bool(info["auth_id"] and info["expires"] and info["sha256"])
    return info


def _parse_date(value: str) -> datetime.date | None:
    try:
        return datetime.date.fromisoformat(value.strip())
    except (ValueError, AttributeError):
        return None


def check_authorization(path: str,
                        today: datetime.date | None = None) -> tuple[bool, str, dict]:
    """Gate check, in the design draft's order. Returns (ok, reason, info).

    Fail-closed: missing file / missing header / bad hash / bad or
    missing expiry date / not yet in effect / expired => (False, ...).
    'today' is injectable for tests; defaults to the local date.
    """
    info = parse_authorization(path)
    if not os.path.exists(path):
        return False, "授权校验拒绝：scope 文件不存在", info
    if not info["present"]:
        return False, "授权校验拒绝：授权头缺失（需要 authorization_id / auth-expires / auth-sha256）", info
    expected = compute_entries_hash(info["entries"])
    if expected != info["sha256"]:
        return False, "授权校验拒绝：白名单哈希对不上（文件被改过），拒绝执行", info
    expires = _parse_date(info["expires"])
    if expires is None:
        return False, f"授权校验拒绝：失效日期无效 {info['expires']!r}", info
    now = today or datetime.date.today()
    if info["not_before"]:
        start = _parse_date(info["not_before"])
        if start is None:
            return False, f"授权校验拒绝：生效日期无效 {info['not_before']!r}", info
        if now < start:
            return False, f"授权校验拒绝：授权尚未生效（{info['not_before']} 起）", info
    if now > expires:
        return False, f"授权校验拒绝：授权已过期（{info['expires']} 止），需重新授权", info
    return True, f"授权有效：{info['auth_id']}，有效期至 {info['expires']}", info


def write_authorization(path: str, auth_id: str, expires_at: str,
                        not_before: str = "") -> str:
    """(Re-)authorize a scope file: rewrite the header block with a
    fresh SHA-256 over the current entry lines. Entries and other
    comments are preserved. Returns the new hash.

    This is the renewal step: a new expiry means a new header (and
    a new auth id when the authorization itself changes).
    """
    info = parse_authorization(path)
    digest = compute_entries_hash(info["entries"])
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    kept = []
    for line in lines:
        parsed = _parse_header_line(line)
        if parsed and parsed[0] in (AUTH_ID_KEY, "auth-not-before",
                                    "auth-expires", "auth-sha256"):
            continue  # drop the old header, it is replaced below
        kept.append(line)
    header = [f"# authorization_id: {auth_id}"]
    if not_before:
        header.append(f"# auth-not-before: {not_before}")
    header.append(f"# auth-expires: {expires_at}")
    header.append(f"# auth-sha256: {digest}")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(header + kept) + "\n")
    return digest
