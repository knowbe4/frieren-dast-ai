"""
Durable, searchable traffic archive.

The live SessionStore is in-memory: a restart loses every request, so there is
no "session archaeology" across runs. This archives each completed entry to a
SQLite database (WAL) with an FTS5 index over URL, headers and decoded bodies,
searchable across past runs.

Design rules:
- **Never blocks the proxy.** complete_entry() only enqueues; one writer thread
  owns the connection and batches inserts.
- **Never silent.** A full queue drops the entry *and counts it*; the count is
  exposed through stats() and the API so a gap in the archive is visible.
- **Bounded.** Bodies are capped per entry and the table is pruned to a row cap
  (oldest first).
- **Private.** The file holds cookies and auth headers exactly like the live
  store does, so it is created 0600 next to the CA key. ``DAST_TRAFFIC_DB=0``
  disables archiving entirely.
"""

from __future__ import annotations

import json
import os
import queue
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, List, Optional

from dast.utils.logger import get_logger

if TYPE_CHECKING:
    from dast.proxy.session_store import ProxyEntry

logger = get_logger(__name__)

_BODY_CAP = 1_000_000          # bytes kept per body
_TEXT_CAP = 200_000            # chars of decoded body indexed per entry
_MAX_ROWS = 200_000            # archive row cap (oldest pruned first)
_QUEUE_MAX = 5_000
_BATCH = 200

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    ts REAL NOT NULL,
    method TEXT, url TEXT, host TEXT, path TEXT,
    status INTEGER, source TEXT, content_type TEXT, duration_ms REAL,
    req_headers TEXT, req_body BLOB, resp_headers TEXT, resp_body BLOB,
    UNIQUE(run_id, entry_id)
);
CREATE INDEX IF NOT EXISTS entries_host_ts ON entries(host, ts);
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY, started_at REAL NOT NULL
);
"""

# Contentless FTS (index only, no second copy of the text) needs SQLite >= 3.43
# for deletes; older builds fall back to a regular FTS table.
_FTS_CONTENTLESS = """
CREATE VIRTUAL TABLE IF NOT EXISTS entries_fts USING fts5(
    url, req_headers, req_body, resp_headers, resp_body,
    content='', contentless_delete=1, tokenize='unicode61 remove_diacritics 2'
);
"""
_FTS_REGULAR = """
CREATE VIRTUAL TABLE IF NOT EXISTS entries_fts USING fts5(
    url, req_headers, req_body, resp_headers, resp_body,
    tokenize='unicode61 remove_diacritics 2'
);
"""


def default_db_path() -> Path:
    return Path.home() / ".dast-ai" / "traffic.db"


def _headers_json(headers) -> str:
    return json.dumps(dict(headers or {}), default=str)


def _headers_text(headers) -> str:
    out = []
    for k, v in (headers or {}).items():
        for item in (v if isinstance(v, list) else [v]):
            out.append(f"{k}: {item}")
    return "\n".join(out)


def _body_text(raw: Optional[bytes], path: str) -> str:
    if not raw:
        return ""
    try:
        from dast.proxy.signalr import decode_body
        return (decode_body(raw[:_BODY_CAP], path) or "")[:_TEXT_CAP]
    except Exception:  # noqa: BLE001
        return raw[:_TEXT_CAP].decode("utf-8", errors="replace")


def _fts_query(q: str) -> str:
    """Quote every whitespace-separated term so user input is matched as
    literal text, never parsed as FTS5 syntax (AND/NEAR/column filters)."""
    terms = [t.replace('"', '""') for t in q.split() if t]
    return " ".join(f'"{t}"' for t in terms)


class TrafficStore:
    def __init__(self, path: Optional[Path] = None, *, max_rows: int = _MAX_ROWS,
                 start_writer: bool = True) -> None:
        self.path = Path(path or default_db_path())
        self.run_id = f"{time.strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:6]}"
        self.max_rows = max_rows
        self.dropped = 0
        self.written = 0
        self._queue: "queue.Queue[Optional[tuple]]" = queue.Queue(maxsize=_QUEUE_MAX)
        self._read_lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fresh = not self.path.exists()
        if fresh:
            # Create the file 0600 BEFORE SQLite touches it: SQLite gives the
            # -wal/-shm siblings the database file's mode at the moment it
            # creates them, so a chmod after connect() left those (which hold
            # the same cookies/bodies) at the umask default. fchmod (not the
            # O_CREAT mode, which umask masks) so an unusual umask cannot leave
            # the file 0400.
            fd = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        conn = self._connect()
        if fresh:
            os.chmod(self.path, 0o600)
        with conn:
            conn.executescript(_SCHEMA)
            try:
                conn.executescript(_FTS_CONTENTLESS)
            except sqlite3.OperationalError:
                conn.executescript(_FTS_REGULAR)
            conn.execute("INSERT OR IGNORE INTO runs(run_id, started_at) VALUES (?, ?)",
                         (self.run_id, time.time()))
        conn.close()
        self._writer: Optional[threading.Thread] = None
        if start_writer:
            self._writer = threading.Thread(target=self._write_loop, name="traffic-store",
                                            daemon=True)
            self._writer.start()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    # ── write path ────────────────────────────────────────────────────────

    def archive(self, entry: "ProxyEntry") -> bool:
        """Enqueue a completed entry. Never blocks; counts what it drops."""
        row = (
            self.run_id, entry.id, entry.ts, entry.method, entry.url, entry.host,
            entry.path, entry.response_status, entry.source, entry.content_type,
            entry.duration_ms,
            _headers_json(entry.request_headers), (entry.request_body or b"")[:_BODY_CAP],
            _headers_json(entry.response_headers), (entry.response_body or b"")[:_BODY_CAP],
            # FTS columns
            entry.url, _headers_text(entry.request_headers),
            _body_text(entry.request_body, entry.path),
            _headers_text(entry.response_headers),
            _body_text(entry.response_body, entry.path),
        )
        try:
            self._queue.put_nowait(row)
            return True
        except queue.Full:
            self.dropped += 1
            if self.dropped in (1, 100) or self.dropped % 1000 == 0:
                logger.warning("Traffic archive queue full — entries dropped", dropped=self.dropped)
            return False

    def _write_rows(self, conn: sqlite3.Connection, rows: List[tuple]) -> None:
        with conn:
            for r in rows:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO entries(run_id, entry_id, ts, method, url, host, path,"
                    " status, source, content_type, duration_ms, req_headers, req_body,"
                    " resp_headers, resp_body) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    r[:15],
                )
                if cur.rowcount:
                    conn.execute(
                        "INSERT INTO entries_fts(rowid, url, req_headers, req_body, resp_headers,"
                        " resp_body) VALUES (?,?,?,?,?,?)",
                        (cur.lastrowid, *r[15:]),
                    )
                    self.written += 1
            self._prune(conn)

    def _prune(self, conn: sqlite3.Connection) -> None:
        (count,) = conn.execute("SELECT COUNT(*) FROM entries").fetchone()
        excess = count - self.max_rows
        if excess > 0:
            old = [r[0] for r in conn.execute(
                "SELECT rowid FROM entries ORDER BY rowid LIMIT ?", (excess,))]
            conn.executemany("DELETE FROM entries_fts WHERE rowid = ?", [(i,) for i in old])
            conn.executemany("DELETE FROM entries WHERE rowid = ?", [(i,) for i in old])

    def _write_loop(self) -> None:
        conn = self._connect()
        try:
            while True:
                item = self._queue.get()
                if item is None:
                    self._queue.task_done()
                    return
                batch = [item]
                stop = False
                while len(batch) < _BATCH:
                    try:
                        nxt = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    if nxt is None:
                        self._queue.task_done()
                        stop = True
                        break
                    batch.append(nxt)
                try:
                    self._write_rows(conn, batch)
                except Exception as exc:  # noqa: BLE001
                    self.dropped += len(batch)
                    logger.warning("Traffic archive write failed", error=str(exc), dropped=len(batch))
                for _ in batch:
                    self._queue.task_done()
                if stop:
                    return
        finally:
            conn.close()

    def flush(self, timeout: float = 10.0) -> None:
        """Block until everything queued so far is written (tests, shutdown)."""
        deadline = time.time() + timeout
        while self._queue.unfinished_tasks and time.time() < deadline:
            time.sleep(0.02)

    def close(self) -> None:
        if self._writer is not None:
            self._queue.put(None)
            self._writer.join(timeout=10)
            self._writer = None

    # ── read path ─────────────────────────────────────────────────────────

    def search(self, q: str = "", *, host: str = "", run_id: str = "", status: Optional[int] = None,
               limit: int = 100) -> List[dict]:
        where, args = [], []
        if q.strip():
            where.append("e.rowid IN (SELECT rowid FROM entries_fts WHERE entries_fts MATCH ?)")
            args.append(_fts_query(q))
        if host:
            where.append("e.host = ?")
            args.append(host)
        if run_id:
            where.append("e.run_id = ?")
            args.append(run_id)
        if status is not None:
            where.append("e.status = ?")
            args.append(status)
        sql = ("SELECT e.rowid, e.run_id, e.entry_id, e.ts, e.method, e.url, e.host, e.status,"
               " e.source, e.content_type, length(e.resp_body) FROM entries e")
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY e.rowid DESC LIMIT ?"
        args.append(max(1, min(limit, 1000)))
        with self._read_lock:
            conn = self._connect()
            try:
                rows = conn.execute(sql, args).fetchall()
            finally:
                conn.close()
        keys = ("archive_id", "run_id", "entry_id", "ts", "method", "url", "host", "status",
                "source", "content_type", "response_size")
        return [dict(zip(keys, r)) for r in rows]

    def get(self, archive_id: int) -> Optional[dict]:
        with self._read_lock:
            conn = self._connect()
            try:
                r = conn.execute(
                    "SELECT rowid, run_id, entry_id, ts, method, url, host, path, status, source,"
                    " content_type, duration_ms, req_headers, req_body, resp_headers, resp_body"
                    " FROM entries WHERE rowid = ?", (archive_id,)).fetchone()
            finally:
                conn.close()
        if r is None:
            return None
        return {
            "archive_id": r[0], "run_id": r[1], "entry_id": r[2], "ts": r[3], "method": r[4],
            "url": r[5], "host": r[6], "path": r[7], "status": r[8], "source": r[9],
            "content_type": r[10], "duration_ms": r[11],
            "request_headers": json.loads(r[12] or "{}"),
            "request_body": (r[13] or b"").decode("utf-8", errors="replace"),
            "response_headers": json.loads(r[14] or "{}"),
            "response_body": (r[15] or b"").decode("utf-8", errors="replace"),
        }

    def runs(self) -> List[dict]:
        with self._read_lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT r.run_id, r.started_at, COUNT(e.rowid) FROM runs r"
                    " LEFT JOIN entries e ON e.run_id = r.run_id GROUP BY r.run_id"
                    " ORDER BY r.started_at DESC").fetchall()
            finally:
                conn.close()
        return [{"run_id": a, "started_at": b, "entries": c, "current": a == self.run_id}
                for a, b, c in rows]

    def stats(self) -> dict:
        return {"path": str(self.path), "run_id": self.run_id, "written": self.written,
                "dropped": self.dropped, "queued": self._queue.qsize(), "max_rows": self.max_rows}


def open_default() -> Optional[TrafficStore]:
    """The process archive, or None when disabled (DAST_TRAFFIC_DB=0) or broken
    — archiving is best-effort and must never stop the proxy from starting."""
    if os.environ.get("DAST_TRAFFIC_DB", "1").strip().lower() in ("0", "false", "off", "no"):
        return None
    try:
        return TrafficStore()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Traffic archive unavailable", error=str(exc))
        return None
