"""Task state machine + SQLite store.

States: 待扫描 -> 已发现 -> 攻击中 -> 已破解 / 失败 -> 归档
Every transition is timestamped.

NO 8-minute rule on this platform (correction 2026-11-20 13:53):
the 8-min rule (found-code -> sent-to-group within 8 min, over 8 min
= auto-stop) belongs to the local-ai-tools exam pipeline ONLY, not
here. There is no per-task 480 s deadline, no auto-stop, no
countdown. The only stop is the user's one-click stop, which kills
the subprocess and cleans the interface. Elapsed time is shown
instead of a countdown. If a per-task timeout is ever added, it
must be user-configurable with no 8-min default — nothing here
hardcodes 480.

The SQLite store lives in the platform directory (tasks.db),
same approach as the local-ai-tools KB.
"""
from __future__ import annotations

import functools
import os
import sqlite3
import threading
import time

STATES = ("待扫描", "已发现", "攻击中", "已破解", "失败", "归档")
ALLOWED = {
    "待扫描": {"已发现", "失败", "归档"},
    "已发现": {"攻击中", "失败", "归档"},
    "攻击中": {"已破解", "失败", "归档"},
    "已破解": {"归档"},
    "失败": {"归档", "已发现"},  # retry: back to 已发现 only, never straight to 攻击中
    "归档": set(),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ssid TEXT, bssid TEXT, channel TEXT,
    state TEXT NOT NULL DEFAULT '待扫描',
    method TEXT, result TEXT, fail_reason TEXT, next_step TEXT,
    created_at REAL, updated_at REAL, attack_started_at REAL,
    progress REAL DEFAULT 0, speed TEXT DEFAULT '',
    handshake_file TEXT DEFAULT '', wps_status TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS task_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER, ts REAL, old_state TEXT, new_state TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS signal_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER, ts REAL, power TEXT
);
-- Verification queue (v0.4, from the P0-4 false-positive design
-- draft): failed / candidate results wait here for human
-- verification. Nothing unverified enters the formal report.
-- Statuses: 待验证 -> 验证中 -> 已确认 / 误报 / 无法复现 /
-- 需客户确认. A closed item reopens only on new evidence.
CREATE TABLE IF NOT EXISTS verification_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    queue_no TEXT UNIQUE,
    task_id INTEGER, source TEXT, claimed_severity TEXT DEFAULT '中',
    title TEXT, asset TEXT, evidence_ref TEXT, audit_seq TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT '待验证',
    suggested_outcome TEXT DEFAULT '',
    verifier TEXT DEFAULT '', reviewer TEXT DEFAULT '',
    review_note TEXT DEFAULT '', reason TEXT DEFAULT '',
    cvss TEXT DEFAULT '', cwe TEXT DEFAULT '',
    created_at REAL, updated_at REAL
);
"""

# v0.2 columns added to pre-existing tasks.db files via migration.
_MIGRATIONS = [
    ("progress", "REAL DEFAULT 0"),
    ("speed", "TEXT DEFAULT ''"),
    ("handshake_file", "TEXT DEFAULT ''"),
    ("wps_status", "TEXT DEFAULT ''"),
    # v0.4: PTES stage tag per task (see vizcrack/tools.py) and the
    # ATT&CK field, which stays '待填' until filled from the
    # methodology lists — ATT&CK numbers are never invented here.
    ("ptes_stage", "TEXT DEFAULT ''"),
    ("attck", "TEXT DEFAULT '待填'"),
]

QUEUE_STATUSES = ("待验证", "验证中", "已确认", "误报", "无法复现", "需客户确认")
QUEUE_TERMINAL = ("已确认", "误报", "无法复现")
# High-severity items need a second-person review note before they
# may be closed as 误报 / 无法复现 (design draft's double-check
# gate). Single-user demo: record the reviewer + reason; do NOT
# fake a second person — the reviewer field holds a name, and an
# empty reviewer blocks the close.
HIGH_SEVERITIES = ("严重", "高")


def suggest_queue_outcome(fail_reason: str) -> str:
    """Suggested verification outcome from a failure reason.

    Hashcat Exhausted 0/1 ('密码不在 sage.policy.txt') and '未抓到
    握手' both suggest 无法复现 — never 'try rockyou' (rockyou was
    already exhausted 2026-11-13, 0/1). Anything else returns ''
    (leave it to the human verifier).
    """
    reason = (fail_reason or "")
    if "密码不在" in reason or "Exhausted" in reason or "未抓到握手" in reason:
        return "无法复现"
    return ""


def _locked(method):
    """Serialize all SQLite access (v0.4.8).

    The attack thread calls TaskStore methods (update_progress,
    transition) while the main thread owns the connection. A plain
    sqlite3 connection refuses cross-thread use (ProgrammingError) —
    Kali 2026-11-24 09:09: the handshake thread died at
    update_progress(handshake_file=cap) AFTER the .cap was captured,
    so the chain never reached hcxpcapngtool/hashcat and the task sat
    at 攻击中 for 20 min with no outcome. check_same_thread=False
    plus one RLock (methods call each other: transition -> _event /
    _enqueue_failed, update_progress -> get_task) makes the store
    safe from any thread.
    """
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


class TaskStore:
    def __init__(self, db_path: str | None = None):
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.db_path = db_path or os.path.join(base, "tasks.db")
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self._migrate()

    @_locked
    def _migrate(self) -> None:
        """Add v0.2 columns to a v0.1 tasks.db without deleting old tasks."""
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(tasks)")}
        for name, ddl in _MIGRATIONS:
            if name not in cols:
                self.conn.execute(f"ALTER TABLE tasks ADD COLUMN {name} {ddl}")
        self.conn.commit()

    @_locked
    def update_progress(self, task_id: int, progress: float | None = None,
                        speed: str = "", handshake_file: str = "",
                        wps_status: str = "", result: str = "") -> dict | None:
        """Live progress for the GUI (v0.2). Does not change state."""
        task = self.get_task(task_id)
        if task is None:
            return None
        sets, params = [], []
        if progress is not None:
            sets.append("progress=?")
            params.append(float(progress))
        if speed:
            sets.append("speed=?")
            params.append(speed)
        if handshake_file:
            sets.append("handshake_file=?")
            params.append(handshake_file)
        if wps_status:
            sets.append("wps_status=?")
            params.append(wps_status)
        if result:
            sets.append("result=?")
            params.append(result)
        if not sets:
            return task
        sets.append("updated_at=?")
        params.append(time.time())
        params.append(task_id)
        self.conn.execute(f"UPDATE tasks SET {', '.join(sets)} WHERE id=?", params)
        self.conn.commit()
        return self.get_task(task_id)

    @_locked
    def record_signal(self, task_id: int, power: str) -> None:
        self.conn.execute(
            "INSERT INTO signal_history (task_id, ts, power) VALUES (?,?,?)",
            (task_id, time.time(), str(power)))
        self.conn.commit()

    @_locked
    def get_signal_history(self, task_id: int, limit: int = 50) -> list[dict]:
        rows = self.conn.execute(
            "SELECT ts, power FROM signal_history WHERE task_id=? ORDER BY ts DESC LIMIT ?",
            (task_id, limit)).fetchall()
        return [{"ts": r[0], "power": r[1]} for r in rows]

    @_locked
    def get_events(self, task_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT ts, old_state, new_state, note FROM task_events "
            "WHERE task_id=? ORDER BY ts", (task_id,)).fetchall()
        return [{"ts": r[0], "old_state": r[1], "new_state": r[2], "note": r[3]} for r in rows]

    @_locked
    def filter_tasks(self, state: str | None = None, query: str = "",
                     date_from: float | None = None,
                     date_to: float | None = None) -> list[dict]:
        """History-archive filter (v0.2): by state, free text, date range.
        Never deletes anything; old tasks stay in the DB on startup."""
        sql = "SELECT * FROM tasks WHERE 1=1"
        params: list = []
        if state:
            sql += " AND state=?"
            params.append(state)
        if query:
            sql += " AND (ssid LIKE ? OR bssid LIKE ? OR method LIKE ? OR result LIKE ? OR fail_reason LIKE ?)"
            q = f"%{query}%"
            params.extend([q, q, q, q, q])
        if date_from is not None:
            sql += " AND created_at>=?"
            params.append(date_from)
        if date_to is not None:
            sql += " AND created_at<=?"
            params.append(date_to)
        sql += " ORDER BY updated_at DESC"
        rows = self.conn.execute(sql, params).fetchall()
        cols = [d[0] for d in self.conn.execute("SELECT * FROM tasks LIMIT 0").description]
        return [dict(zip(cols, r)) for r in rows]

    @_locked
    def close(self) -> None:
        self.conn.close()

    @_locked
    def create_task(self, ssid: str, bssid: str, channel: str = "",
                    method: str = "", ptes_stage: str | None = None) -> int:
        from .tools import ptes_stage_for_method  # local import: no cycle
        now = time.time()
        stage = ptes_stage if ptes_stage is not None else ptes_stage_for_method(method)
        cur = self.conn.execute(
            "INSERT INTO tasks (ssid,bssid,channel,state,method,ptes_stage,attck,created_at,updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (ssid, bssid, channel, "待扫描", method, stage, "待填", now, now),
        )
        self.conn.commit()
        self._event(cur.lastrowid, None, "待扫描", "创建任务", now)
        return cur.lastrowid

    @_locked
    def _event(self, task_id: int, old: str | None, new: str, note: str, ts: float) -> None:
        self.conn.execute(
            "INSERT INTO task_events (task_id,ts,old_state,new_state,note)"
            " VALUES (?,?,?,?,?)", (task_id, ts, old, new, note))
        self.conn.commit()

    @_locked
    def get_task(self, task_id: int) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            return None
        cols = [d[0] for d in self.conn.execute(
            "SELECT * FROM tasks LIMIT 0").description]
        return dict(zip(cols, row))

    @_locked
    def list_tasks(self, state: str | None = None) -> list[dict]:
        sql = "SELECT * FROM tasks ORDER BY updated_at DESC"
        params: tuple = ()
        if state:
            sql = "SELECT * FROM tasks WHERE state=? ORDER BY updated_at DESC"
            params = (state,)
        rows = self.conn.execute(sql, params).fetchall()
        cols = [d[0] for d in self.conn.execute("SELECT * FROM tasks LIMIT 0").description]
        return [dict(zip(cols, r)) for r in rows]

    @_locked
    def transition(self, task_id: int, new_state: str, note: str = "",
                   fail_reason: str = "", next_step: str = "") -> dict:
        task = self.get_task(task_id)
        if task is None:
            raise ValueError(f"任务不存在: {task_id}")
        if new_state not in STATES:
            raise ValueError(f"未知状态: {new_state}")
        if new_state not in ALLOWED.get(task["state"], set()):
            raise ValueError(f"非法流转: {task['state']} -> {new_state}")
        # A failure recorded with only a note (the normal
        # _drain_queue path) used to leave tasks.fail_reason empty,
        # so the report's 失败原因 column was blank and the
        # verification-queue suggestion (e.g. 无法复现 for a
        # hashcat Exhausted) never fired in real use. The note IS
        # the failure reason — keep it as the default unless the
        # caller passes an explicit fail_reason.
        if new_state == "失败" and not fail_reason and note:
            fail_reason = note
        now = time.time()
        self.conn.execute(
            "UPDATE tasks SET state=?, updated_at=?, fail_reason=?,"
            " next_step=?, attack_started_at=CASE WHEN ?='攻击中' THEN ? ELSE attack_started_at END"
            " WHERE id=?",
            (new_state, now, fail_reason, next_step,
             new_state, now if new_state == "攻击中" else task["attack_started_at"],
             task_id))
        self.conn.commit()
        self._event(task_id, task["state"], new_state, note or new_state, now)
        if new_state == "失败":
            # Failed tasks go to the verification queue, never
            # straight into the report (P0-4 draft).
            self._enqueue_failed(self.get_task(task_id), fail_reason)
        return self.get_task(task_id)

    # -- verification queue (v0.4) -----------------------------------------
    @_locked
    def _enqueue_failed(self, task: dict | None, fail_reason: str = "") -> dict | None:
        """One open queue entry per failed task (dedupe: an open
        entry — 待验证 / 验证中 / 需客户确认 — blocks a second one)."""
        if task is None:
            return None
        open_rows = self.conn.execute(
            "SELECT id FROM verification_queue WHERE task_id=? AND status IN ('待验证','验证中','需客户确认')",
            (task["id"],)).fetchall()
        if open_rows:
            return self.get_queue_item(open_rows[0][0])
        count = self.conn.execute(
            "SELECT COUNT(*) FROM verification_queue").fetchone()[0]
        now = time.time()
        title = (task.get("fail_reason") or fail_reason
                 or f"{task.get('method', '')} 未破解")
        cur = self.conn.execute(
            "INSERT INTO verification_queue (queue_no,task_id,source,"
            "claimed_severity,title,asset,evidence_ref,suggested_outcome,"
            "status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f"Q-{count + 1:03d}", task["id"], task.get("method", ""), "中",
             title, f"{task.get('ssid', '')} {task.get('bssid', '')}",
             task.get("handshake_file", "") or "",
             suggest_queue_outcome(fail_reason or task.get("fail_reason", "")),
             "待验证", now, now))
        self.conn.commit()
        return self.get_queue_item(cur.lastrowid)

    @_locked
    def get_queue_item(self, qid: int) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM verification_queue WHERE id=?", (qid,)).fetchone()
        if row is None:
            return None
        cols = [d[0] for d in self.conn.execute(
            "SELECT * FROM verification_queue LIMIT 0").description]
        return dict(zip(cols, row))

    @_locked
    def list_queue(self, status: str | None = None) -> list[dict]:
        sql = "SELECT * FROM verification_queue"
        params: tuple = ()
        if status:
            sql += " WHERE status=?"
            params = (status,)
        sql += " ORDER BY created_at"
        rows = self.conn.execute(sql, params).fetchall()
        cols = [d[0] for d in self.conn.execute(
            "SELECT * FROM verification_queue LIMIT 0").description]
        return [dict(zip(cols, r)) for r in rows]

    @_locked
    def queue_stats(self) -> dict:
        rows = self.conn.execute(
            "SELECT status, COUNT(*) FROM verification_queue GROUP BY status"
        ).fetchall()
        out = {s: 0 for s in QUEUE_STATUSES}
        for status, n in rows:
            out[status] = n
        return out

    @_locked
    def verify_queue_item(self, qid: int, outcome: str, verifier: str,
                          reason: str = "", reviewer: str = "",
                          review_note: str = "", cvss: str = "",
                          cwe: str = "") -> dict:
        """Close a queue item with a verification outcome.

        Hard check (design draft): a 高/严重 item may only be
        closed as 误报 / 无法复现 with a named reviewer + note —
        otherwise ValueError and the status does not change.
        """
        item = self.get_queue_item(qid)
        if item is None:
            raise ValueError(f"队列条目不存在: {qid}")
        if outcome not in QUEUE_TERMINAL and outcome != "需客户确认":
            raise ValueError(f"未知验证结论: {outcome}")
        if item["status"] in QUEUE_TERMINAL:
            raise ValueError(f"条目已关闭（{item['status']}），先重新打开再验证")
        if (outcome in ("误报", "无法复现")
                and item["claimed_severity"] in HIGH_SEVERITIES
                and not (reviewer or "").strip()):
            raise ValueError("高严重度判误报 / 无法复现需要第二人复核（复核人 + 理由），否则不放行")
        if not (verifier or "").strip():
            raise ValueError("验证人不能为空")
        if outcome in ("误报", "无法复现") and not (reason or "").strip():
            raise ValueError("判误报 / 无法复现必须附理由和证据，不许只写结论")
        now = time.time()
        self.conn.execute(
            "UPDATE verification_queue SET status=?, verifier=?, reviewer=?,"
            " review_note=?, reason=?, cvss=?, cwe=?, updated_at=? WHERE id=?",
            (outcome, verifier.strip(), reviewer.strip(), review_note.strip(),
             reason.strip(), cvss.strip(), cwe.strip(), now, qid))
        self.conn.commit()
        return self.get_queue_item(qid)

    @_locked
    def set_queue_verifying(self, qid: int, verifier: str = "") -> dict:
        """Move an item 待验证 -> 验证中 (verification started)."""
        item = self.get_queue_item(qid)
        if item is None:
            raise ValueError(f"队列条目不存在: {qid}")
        if item["status"] != "待验证":
            raise ValueError(f"只有待验证的条目能开始验证，当前：{item['status']}")
        self.conn.execute(
            "UPDATE verification_queue SET status='验证中', verifier=?, updated_at=? WHERE id=?",
            (verifier.strip(), time.time(), qid))
        self.conn.commit()
        return self.get_queue_item(qid)

    @_locked
    def reopen_queue_item(self, qid: int, reason: str = "") -> dict:
        """Reopen a closed item (new evidence / version change /
        suppression expired). Back to 待验证, old conclusion kept
        in `reason` history via the new reason text."""
        item = self.get_queue_item(qid)
        if item is None:
            raise ValueError(f"队列条目不存在: {qid}")
        if item["status"] not in QUEUE_TERMINAL:
            raise ValueError(f"只有已关闭的条目能重新打开，当前：{item['status']}")
        self.conn.execute(
            "UPDATE verification_queue SET status='待验证',"
            " reason=?, updated_at=? WHERE id=?",
            (f"重新打开：{reason.strip() or '出现新证据'}（原结论：{item['status']}）",
             time.time(), qid))
        self.conn.commit()
        return self.get_queue_item(qid)

    @_locked
    def elapsed_s(self, task_id: int) -> float | None:
        """Seconds since the task entered 攻击中 (None if never started).
        Shown as elapsed time in the UI; it is NOT a deadline."""
        task = self.get_task(task_id)
        if task is None or not task.get("attack_started_at"):
            return None
        return time.time() - task["attack_started_at"]

    @_locked
    def attacking_tasks(self) -> list[dict]:
        return self.list_tasks("攻击中")

    @_locked
    def stats(self) -> dict:
        rows = self.conn.execute(
            "SELECT state, COUNT(*) FROM tasks GROUP BY state").fetchall()
        out = {s: 0 for s in STATES}
        for state, n in rows:
            out[state] = n
        total = sum(out.values())
        cracked = out["已破解"]
        done = cracked + out["失败"]
        return {
            "total": total, "found": out["已发现"], "attacking": out["攻击中"],
            "cracked": cracked, "failed": out["失败"],
            "success_rate": (cracked / done * 100.0) if done else 0.0,
        }
