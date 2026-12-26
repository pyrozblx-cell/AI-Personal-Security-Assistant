"""Thread-safe parameterized SQLite store for optional user accounts, sessions, and history.

Privacy guarantees:
- Passwords stored exclusively as salted ``scrypt`` hashes.
- Session tokens stored exclusively as SHA-256 digests.
- Analysis history stores ONLY metadata and a SHA-256 content digest — never raw URLs/messages.
- Every history query enforces ``WHERE user_id = ?`` isolation.
- Expired sessions and expired history records are automatically purged.
"""

import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path


@dataclass(frozen=True)
class UserRecord:
    user_id: str
    username: str
    password_hash: str
    created_at_utc: str


@dataclass(frozen=True)
class HistoryRecord:
    item_id: str
    user_id: str
    content_type: str
    content_sha256: str
    content_length: int
    risk_level: str
    score: int
    analysis_mode: str
    findings_count: int
    created_at_utc: str
    expires_at_utc: str


class AuthHistoryStore:
    """SQLite-backed store supporting file-based or in-memory operation."""

    def __init__(
        self,
        db_path: str | None = None,
        *,
        session_ttl_seconds: int = 3_600,
        history_retention_days: int = 30,
        history_max_per_user: int = 200,
    ) -> None:
        self._lock = threading.Lock()
        self._session_ttl = session_ttl_seconds
        self._retention_days = history_retention_days
        self._max_per_user = history_max_per_user

        target = db_path if db_path else ":memory:"
        if target != ":memory:":
            Path(target).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(target, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS analysis_history (
                    item_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    content_length INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    analysis_mode TEXT NOT NULL,
                    findings_count INTEGER NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    expires_at_utc TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_history_user_created ON analysis_history (user_id, created_at_utc DESC);"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _purge_expired_locked(self, now: float) -> None:
        self._conn.execute("DELETE FROM sessions WHERE expires_at <= ?;", (now,))
        self._conn.execute("DELETE FROM analysis_history WHERE expires_at <= ?;", (now,))

    def create_user(self, username: str, password_hash: str) -> UserRecord | None:
        user_id = str(uuid.uuid4())
        created = datetime.now(UTC).isoformat()
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO users (user_id, username, password_hash, created_at_utc) VALUES (?, ?, ?, ?);",
                    (user_id, username, password_hash, created),
                )
                self._conn.commit()
            except sqlite3.IntegrityError:
                return None
        return UserRecord(user_id=user_id, username=username, password_hash=password_hash, created_at_utc=created)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT user_id, username, password_hash, created_at_utc FROM users WHERE username = ?;",
                (username,),
            ).fetchone()
        if row is None:
            return None
        return UserRecord(**dict(row))

    def create_session(self, user_id: str, token_hash: str) -> float:
        now = time.time()
        expires_at = now + self._session_ttl
        with self._lock:
            self._purge_expired_locked(now)
            self._conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?);",
                (token_hash, user_id, now, expires_at),
            )
            self._conn.commit()
        return expires_at

    def get_user_for_session(self, token_hash: str) -> UserRecord | None:
        now = time.time()
        with self._lock:
            self._purge_expired_locked(now)
            row = self._conn.execute(
                """
                SELECT u.user_id, u.username, u.password_hash, u.created_at_utc
                FROM sessions s
                JOIN users u ON u.user_id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ?;
                """,
                (token_hash, now),
            ).fetchone()
            self._conn.commit()
        if row is None:
            return None
        return UserRecord(**dict(row))

    def delete_session(self, token_hash: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM sessions WHERE token_hash = ?;", (token_hash,))
            self._conn.commit()

    def record_history(
        self,
        *,
        user_id: str,
        content_type: str,
        content_sha256: str,
        content_length: int,
        risk_level: str,
        score: int,
        analysis_mode: str,
        findings_count: int,
    ) -> HistoryRecord:
        item_id = str(uuid.uuid4())
        now_dt = datetime.now(UTC)
        expires_dt = now_dt + timedelta(days=self._retention_days)
        now_ts = now_dt.timestamp()
        expires_ts = expires_dt.timestamp()
        created_iso = now_dt.isoformat()
        expires_iso = expires_dt.isoformat()

        with self._lock:
            self._purge_expired_locked(now_ts)
            self._conn.execute(
                """
                INSERT INTO analysis_history (
                    item_id, user_id, content_type, content_sha256, content_length,
                    risk_level, score, analysis_mode, findings_count,
                    created_at_utc, expires_at, expires_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    item_id,
                    user_id,
                    content_type,
                    content_sha256,
                    content_length,
                    risk_level,
                    score,
                    analysis_mode,
                    findings_count,
                    created_iso,
                    expires_ts,
                    expires_iso,
                ),
            )
            # Prune oldest records if user exceeds max_per_user.
            self._conn.execute(
                """
                DELETE FROM analysis_history
                WHERE user_id = ? AND item_id NOT IN (
                    SELECT item_id FROM analysis_history
                    WHERE user_id = ?
                    ORDER BY created_at_utc DESC
                    LIMIT ?
                );
                """,
                (user_id, user_id, self._max_per_user),
            )
            self._conn.commit()

        return HistoryRecord(
            item_id=item_id,
            user_id=user_id,
            content_type=content_type,
            content_sha256=content_sha256,
            content_length=content_length,
            risk_level=risk_level,
            score=score,
            analysis_mode=analysis_mode,
            findings_count=findings_count,
            created_at_utc=created_iso,
            expires_at_utc=expires_iso,
        )

    def list_history(self, user_id: str, limit: int = 50) -> list[HistoryRecord]:
        now = time.time()
        safe_limit = max(1, min(limit, self._max_per_user))
        with self._lock:
            self._purge_expired_locked(now)
            rows = self._conn.execute(
                """
                SELECT item_id, user_id, content_type, content_sha256, content_length,
                       risk_level, score, analysis_mode, findings_count,
                       created_at_utc, expires_at_utc
                FROM analysis_history
                WHERE user_id = ? AND expires_at > ?
                ORDER BY created_at_utc DESC
                LIMIT ?;
                """,
                (user_id, now, safe_limit),
            ).fetchall()
            self._conn.commit()
        return [HistoryRecord(**dict(r)) for r in rows]

    def delete_history_item(self, user_id: str, item_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM analysis_history WHERE user_id = ? AND item_id = ?;",
                (user_id, item_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def clear_history(self, user_id: str) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM analysis_history WHERE user_id = ?;", (user_id,))
            self._conn.commit()
            return cur.rowcount
