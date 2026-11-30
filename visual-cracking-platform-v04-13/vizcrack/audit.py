"""Append-only audit log with hash chain (v0.4).

Adapted from the career platform's P0-2 design draft
(~/workspace/your_files/p0-audit-isolation/): the audit record
of what the platform did must live where the executing code
cannot rewrite it, and must be verifiable afterwards.

This single-machine first step implements the draft's four
rules as far as one process can:
  - append-only: AuditWriter only ever appends one JSON line at
    the end of audit/audit.log; it never edits, deletes or
    truncates. A wrong record is corrected by appending a new
    record, never by editing the old one.
  - execution side cannot write directly: callers only submit
    events to AuditWriter; the writer adds seq, timestamps and
    the hash chain. (On this single machine the isolation is
    by path + by this writer being the only append path, not by
    OS users — the draft's separate-OS-user step is noted in
    the README as still open.)
  - every record verifiable: each record carries seq,
    prev_hash and entry_hash (SHA-256 over the whole record
    except entry_hash itself, including prev_hash). verify()
    recomputes the chain and reports the first broken seq.
  - fail-closed: AuditWriter.append() raises AuditWriteError
    on any write failure; callers must then stop active
    actions (see Dashboard._audit_event / _audit_fail_closed).

Segments: one segment per run (segment_id = UTC start stamp).
seq restarts at 1 per segment; prev_hash links across segments,
so the chain is continuous over the whole file. Kill Switch
trigger seals the current segment (a 封存 record, then a new
segment starts on the next event).

Record fields follow the draft: seq, segment_id,
recorded_at_utc, recorded_at_local, actor, event_type,
authorization_id, authorization_sha256, target, action,
detail_ref, result, prev_hash, entry_hash.

Sensitive content never enters a record: no full credentials,
no full QR content — only desensitised summaries / hashes.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os

GENESIS_PREV = "GENESIS"
AUDIT_DIRNAME = "audit"
AUDIT_FILENAME = "audit.log"


class AuditWriteError(OSError):
    """Raised when an audit record cannot be written (fail-closed)."""


def _now() -> tuple[str, str]:
    utc_now = datetime.datetime.now(datetime.timezone.utc)
    local_now = datetime.datetime.now().astimezone()
    return (utc_now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            local_now.strftime("%Y-%m-%dT%H:%M:%S%z"))


def _entry_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "entry_hash"}
    text = json.dumps(body, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_records(path: str) -> list[dict]:
    """Read audit records (JSON lines). Bad lines are returned as
    {'_bad_line': ...} so verify() can report them, not skip them."""
    records: list[dict] = []
    if not os.path.exists(path):
        return records
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except (json.JSONDecodeError, ValueError):
                records.append({"_bad_line": line})
    return records


def verify(path: str) -> dict:
    """Verify the whole hash chain. Returns {'ok', 'count',
    'broken_at' (seq or None), 'reason'}.

    Checks, in order: every line parses as JSON, every record's
    entry_hash recomputes, prev_hash links to the previous
    record's entry_hash (first record: GENESIS), and seq is
    continuous within each segment (restarts at 1 on a new
    segment). Reports the first broken record.
    """
    records = read_records(path)
    if not records:
        return {"ok": True, "count": 0, "broken_at": None,
                "reason": "审计日志为空（无记录可验）"}
    prev_hash = GENESIS_PREV
    prev_segment: str | None = None
    expected_seq = 1
    for idx, rec in enumerate(records):
        if "_bad_line" in rec:
            return {"ok": False, "count": len(records), "broken_at": idx + 1,
                    "reason": f"第 {idx + 1} 条记录不是合法 JSON"}
        segment = rec.get("segment_id", "")
        if segment != prev_segment:
            expected_seq = 1
            prev_segment = segment
        seq = rec.get("seq")
        if seq != expected_seq:
            return {"ok": False, "count": len(records), "broken_at": seq,
                    "reason": f"序号断号：第 {idx + 1} 条 seq={seq}，应为 {expected_seq}（段 {segment}）"}
        if rec.get("prev_hash") != prev_hash:
            return {"ok": False, "count": len(records), "broken_at": seq,
                    "reason": f"哈希链断开：第 {idx + 1} 条（seq={seq}）prev_hash 对不上上一条"}
        if rec.get("entry_hash") != _entry_hash(rec):
            return {"ok": False, "count": len(records), "broken_at": seq,
                    "reason": f"记录被改过：第 {idx + 1} 条（seq={seq}）entry_hash 重算对不上"}
        prev_hash = rec["entry_hash"]
        expected_seq += 1
    return {"ok": True, "count": len(records), "broken_at": None,
            "reason": f"校验通过：{len(records)} 条记录，哈希链完整"}


class AuditWriter:
    """The only append path to audit/audit.log."""

    def __init__(self, base_dir: str, actor: str = "vizcrack"):
        self.dir = os.path.join(base_dir, AUDIT_DIRNAME)
        os.makedirs(self.dir, exist_ok=True)
        self.path = os.path.join(self.dir, AUDIT_FILENAME)
        self.actor = actor
        records = read_records(self.path)
        self._prev_hash = (records[-1].get("entry_hash") if records
                           and "_bad_line" not in records[-1]
                           and records[-1].get("entry_hash") else GENESIS_PREV)
        # Microsecond resolution: two segments sealed within the
        # same second must still get different ids, or verify()
        # would see a seq restart inside one segment.
        self._segment_id = datetime.datetime.now(
            datetime.timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
        self._seq = 0

    @property
    def segment_id(self) -> str:
        return self._segment_id

    def append(self, event_type: str, *, actor: str | None = None,
               authorization_id: str = "none", authorization_sha256: str = "",
               target: str = "none", action: str = "", detail_ref: str = "",
               result: str = "成功") -> dict:
        """Append one record. Raises AuditWriteError on any failure
        (caller must fail closed: stop active actions)."""
        utc_now, local_now = _now()
        self._seq += 1
        record = {
            "seq": self._seq,
            "segment_id": self._segment_id,
            "recorded_at_utc": utc_now,
            "recorded_at_local": local_now,
            "actor": actor or self.actor,
            "event_type": event_type,
            "authorization_id": authorization_id,
            "authorization_sha256": authorization_sha256,
            "target": target,
            "action": action,
            "detail_ref": detail_ref,
            "result": result,
            "prev_hash": self._prev_hash,
        }
        record["entry_hash"] = _entry_hash(record)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        try:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        except OSError as exc:
            self._seq -= 1
            raise AuditWriteError(f"审计写入失败：{exc}") from exc
        self._prev_hash = record["entry_hash"]
        return record

    def seal_segment(self, reason: str = "") -> dict:
        """Seal the current segment (Kill Switch trigger does this),
        then start a new segment id. The seal record itself is the
        last record of the old segment."""
        record = self.append("封存", action="封存当前审计段",
                             detail_ref=reason or "段封存", result="成功")
        self._segment_id = datetime.datetime.now(
            datetime.timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
        self._seq = 0
        return record

    def verify(self) -> dict:
        return verify(self.path)
