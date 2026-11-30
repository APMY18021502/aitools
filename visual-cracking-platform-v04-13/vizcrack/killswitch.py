"""Kill Switch lock state (v0.4, from the P0-1 design draft).

One-click stop now LOCKS the platform, not just pauses it:
after a stop, no new attack / live scan / deauth can start
until the user explicitly unlocks it in the GUI, giving a
reason that is written to the audit log.

Lock state is persistent: it lives in audit/lock.json, so
restarting the platform (or the machine) does NOT clear it.
Recovery needs all three conditions from the draft:
  1. someone explicitly unlocks it,
  2. a reason is written down (audit 恢复 record),
  3. the authorization file is re-checked and still valid
     (not expired, hash still matches).
If any one is missing, the platform stays locked.
"""
from __future__ import annotations

import datetime
import json
import os

LOCK_FILENAME = "lock.json"


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


class KillSwitch:
    def __init__(self, base_dir: str, audit=None):
        self.dir = os.path.join(base_dir, "audit")
        os.makedirs(self.dir, exist_ok=True)
        self.path = os.path.join(self.dir, LOCK_FILENAME)
        self.audit = audit  # AuditWriter or None

    def _read(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write(self, data: dict) -> None:
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())

    def is_locked(self) -> bool:
        return bool(self._read().get("locked", False))

    def status(self) -> dict:
        """Current lock record ({} when never locked)."""
        return self._read()

    def lock(self, reason: str, actor: str = "user") -> bool:
        """Trigger the Kill Switch. Returns False if already locked
        (idempotent — no duplicate audit event)."""
        if self.is_locked():
            return False
        data = {"locked": True, "reason": reason, "locked_at_utc": _utc_now(),
                "locked_by": actor, "unlock_reason": "", "unlocked_at_utc": ""}
        self._write(data)
        if self.audit is not None:
            # Audit failure here must not raise: the lock file above
            # is the persistent state, and the caller (GUI) is the
            # one that handles audit fail-closed.
            try:
                self.audit.append("急停", actor=actor, action="Kill Switch 触发",
                                  detail_ref=reason, result="已锁定")
                self.audit.seal_segment(f"急停封段：{reason}")
            except Exception:
                pass
        return True

    def unlock(self, reason: str, actor: str = "user",
               authorization_ok: bool = False,
               authorization_id: str = "none",
               authorization_sha256: str = "") -> tuple[bool, str]:
        """Unlock. All three recovery conditions are enforced here:
        explicit unlock (this call), a non-empty reason, and a
        still-valid authorization. Returns (ok, message)."""
        if not self.is_locked():
            return True, "未锁定，无需解除"
        if not (reason or "").strip():
            return False, "解除锁定失败：必须写明解除原因"
        if not authorization_ok:
            return False, "解除锁定失败：授权校验未通过（过期 / 哈希对不上），需重新授权"
        data = self._read()
        data.update({"locked": False, "unlock_reason": reason.strip(),
                     "unlocked_at_utc": _utc_now(), "unlocked_by": actor})
        if self.audit is not None:
            try:
                self.audit.append(
                    "恢复", actor=actor, action="Kill Switch 解除锁定",
                    authorization_id=authorization_id,
                    authorization_sha256=authorization_sha256,
                    detail_ref=reason.strip(), result="已解除锁定")
            except Exception:
                pass
        self._write(data)
        return True, "已解除锁定（原因已记入审计）"
