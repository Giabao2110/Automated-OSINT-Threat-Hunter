"""SQLite persistence for ingested events and their verdicts.

Added 2026-12-09 with AI assistance (Claude Code). Standard-library sqlite3
only; every query is parameterized (no string formatting of user input).
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint  TEXT    NOT NULL UNIQUE,
    source       TEXT    NOT NULL,
    query        TEXT    NOT NULL,
    raw_text     TEXT    NOT NULL,
    seen_count   INTEGER NOT NULL DEFAULT 1,
    created_at   TEXT    NOT NULL,
    last_seen_at TEXT    NOT NULL,
    is_threat    INTEGER NOT NULL,
    threat_type  TEXT    NOT NULL,
    severity     TEXT    NOT NULL,
    summary      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_threat ON events(is_threat);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class EventStore:
    """Small repository around one SQLite file (or ``:memory:``)."""

    def __init__(self, db_path: str | Path) -> None:
        # check_same_thread=False: FastAPI's TestClient/threadpool may call from
        # another thread. Writes are serialized by SQLite's own file lock.
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def get_by_fingerprint(self, fp: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM events WHERE fingerprint = ?", (fp,)
        ).fetchone()
        return self._row(row)

    def get(self, event_id: int) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        return self._row(row)

    def bump_seen(self, fp: str, times: int = 1) -> dict[str, Any]:
        """Record that an already-stored event was seen ``times`` more times."""
        with self._conn:
            self._conn.execute(
                "UPDATE events SET seen_count = seen_count + ?, last_seen_at = ? "
                "WHERE fingerprint = ?",
                (times, _utc_now(), fp),
            )
        stored = self.get_by_fingerprint(fp)
        assert stored is not None
        return stored

    def insert(
        self,
        *,
        fingerprint: str,
        source: str,
        query: str,
        raw_text: str,
        verdict: dict[str, Any],
        seen_count: int = 1,
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._conn:
            cursor = self._conn.execute(
                "INSERT INTO events (fingerprint, source, query, raw_text, seen_count, "
                "created_at, last_seen_at, is_threat, threat_type, severity, summary) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    fingerprint,
                    source,
                    query,
                    raw_text,
                    seen_count,
                    now,
                    now,
                    1 if verdict.get("is_threat") else 0,
                    str(verdict.get("threat_type", "Unknown")),
                    str(verdict.get("severity", "LOW")),
                    str(verdict.get("summary", "")),
                ),
            )
        stored = self.get(int(cursor.lastrowid))
        assert stored is not None
        return stored

    def threat_alerts(self) -> list[dict[str, Any]]:
        """All events whose verdict is a threat, in insertion order."""
        rows = self._conn.execute(
            "SELECT * FROM events WHERE is_threat = 1 ORDER BY id"
        ).fetchall()
        return [self._row(row) for row in rows]  # type: ignore[misc]

    def count(self) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    @staticmethod
    def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["is_threat"] = bool(data["is_threat"])
        return data
