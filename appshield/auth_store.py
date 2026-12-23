"""
AppShield System AJ — SQLite Persistence, Migrations & Backup for Authorization Service.

Provides zero-external-dependency, restart-safe storage for server-side
entitlements, single-use replay-resistant challenges, key/license revocations,
and privacy-redacted operational audit events.

Security invariants:
- Never stores private signing keys or raw bearer secrets.
- Uses parameterized SQL queries exclusively (no string interpolation of values).
- Runs versioned, idempotent schema migrations (`schema_migrations`).
- Uses SQLite's online `backup()` API for consistent backups.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CURRENT_SCHEMA_VERSION = 1


class AuthStoreError(Exception):
    """Raised when SQLite authorization storage operations fail."""


_MIGRATIONS: list[tuple[int, str]] = [
    (
        1,
        """
        CREATE TABLE IF NOT EXISTS entitlements (
            entitlement_id TEXT PRIMARY KEY,
            package_name TEXT NOT NULL,
            cert_sha256 TEXT NOT NULL,
            features_json TEXT NOT NULL,
            expires_at_utc TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            revocation_reason TEXT,
            updated_at_utc TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS challenges (
            nonce TEXT PRIMARY KEY,
            package_name TEXT NOT NULL,
            expires_at_utc TEXT NOT NULL,
            consumed INTEGER NOT NULL DEFAULT 0,
            created_at_utc TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS revocations (
            subject_id TEXT PRIMARY KEY,
            subject_type TEXT NOT NULL,
            reason TEXT,
            revoked_at_utc TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            subject_prefix TEXT NOT NULL,
            outcome TEXT NOT NULL,
            reason_code TEXT NOT NULL,
            occurred_at_utc TEXT NOT NULL
        );
        """,
    ),
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class SQLiteAuthStore:
    """Thread-safe SQLite store supporting migrations, persistence, backup, and restore."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if str(db_path) != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL;")
        self.migrate()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SQLiteAuthStore:  # noqa: PYI034 - typing.Self needs 3.11+
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def schema_version(self) -> int:
        with self._lock:
            cur = self._conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations"
            )
            row = cur.fetchone()
            return int(row["v"]) if row is not None else 0

    def migrate(self) -> int:
        """Apply any pending versioned migrations idempotently."""
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at_utc TEXT NOT NULL
                )
                """
            )
            cur = self._conn.execute("SELECT version FROM schema_migrations")
            applied = {int(row["version"]) for row in cur.fetchall()}
            for version, sql_script in _MIGRATIONS:
                if version in applied:
                    continue
                self._conn.executescript(sql_script)
                self._conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?, ?)",
                    (version, _utc_now_iso()),
                )
            self._conn.commit()
            cur = self._conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations"
            )
            row = cur.fetchone()
            return int(row["v"]) if row is not None else 0

    def upsert_entitlement(
        self,
        *,
        entitlement_id: str,
        package_name: str,
        cert_sha256: str,
        features: list[str],
        expires_at_utc: str,
        revoked: bool = False,
        revocation_reason: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO entitlements (
                    entitlement_id, package_name, cert_sha256, features_json,
                    expires_at_utc, revoked, revocation_reason, updated_at_utc
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(entitlement_id) DO UPDATE SET
                    package_name = excluded.package_name,
                    cert_sha256 = excluded.cert_sha256,
                    features_json = excluded.features_json,
                    expires_at_utc = excluded.expires_at_utc,
                    revoked = excluded.revoked,
                    revocation_reason = excluded.revocation_reason,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    entitlement_id,
                    package_name,
                    cert_sha256.lower(),
                    json.dumps(sorted(set(features))),
                    expires_at_utc,
                    1 if revoked else 0,
                    revocation_reason,
                    _utc_now_iso(),
                ),
            )
            self._conn.commit()

    def get_entitlement(self, entitlement_id: str) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM entitlements WHERE entitlement_id = ?",
                (entitlement_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return {
                "entitlement_id": str(row["entitlement_id"]),
                "package_name": str(row["package_name"]),
                "cert_sha256": str(row["cert_sha256"]),
                "features": json.loads(str(row["features_json"])),
                "expires_at_utc": str(row["expires_at_utc"]),
                "revoked": bool(row["revoked"]),
                "revocation_reason": row["revocation_reason"],
                "updated_at_utc": str(row["updated_at_utc"]),
            }

    def list_entitlements(self) -> list[dict[str, Any]]:
        """Return all persisted entitlement records ordered by entitlement_id."""
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM entitlements ORDER BY entitlement_id ASC"
            )
            return [
                {
                    "entitlement_id": str(row["entitlement_id"]),
                    "package_name": str(row["package_name"]),
                    "cert_sha256": str(row["cert_sha256"]),
                    "features": json.loads(str(row["features_json"])),
                    "expires_at_utc": str(row["expires_at_utc"]),
                    "revoked": bool(row["revoked"]),
                    "revocation_reason": row["revocation_reason"],
                    "updated_at_utc": str(row["updated_at_utc"]),
                }
                for row in cur.fetchall()
            ]

    def set_entitlement_revoked(
        self,
        entitlement_id: str,
        *,
        revoked: bool,
        reason: str | None = None,
    ) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE entitlements
                SET revoked = ?, revocation_reason = ?, updated_at_utc = ?
                WHERE entitlement_id = ?
                """,
                (1 if revoked else 0, reason, _utc_now_iso(), entitlement_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def store_challenge(
        self, *, nonce: str, package_name: str, expires_at_utc: str
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO challenges (nonce, package_name, expires_at_utc, consumed, created_at_utc)
                VALUES (?, ?, ?, 0, ?)
                """,
                (nonce, package_name, expires_at_utc, _utc_now_iso()),
            )
            self._conn.commit()

    def consume_challenge(
        self, *, nonce: str, package_name: str, now_utc: datetime | None = None
    ) -> tuple[bool, str]:
        """Atomically consume a single-use nonce if unused, matching package, and unexpired."""
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        with self._lock:
            cur = self._conn.execute(
                "SELECT nonce, package_name, expires_at_utc, consumed FROM challenges WHERE nonce = ?",
                (nonce,),
            )
            row = cur.fetchone()
            if row is None:
                return False, "NONCE_UNKNOWN"
            if bool(row["consumed"]):
                return False, "NONCE_REPLAYED"
            if str(row["package_name"]) != package_name:
                return False, "NONCE_PACKAGE_MISMATCH"
            expires = datetime.fromisoformat(
                str(row["expires_at_utc"]).replace("Z", "+00:00")
            ).astimezone(timezone.utc)
            if now > expires:
                return False, "NONCE_EXPIRED"
            self._conn.execute(
                "UPDATE challenges SET consumed = 1 WHERE nonce = ?",
                (nonce,),
            )
            self._conn.commit()
            return True, "NONCE_CONSUMED"

    def record_revocation(
        self, *, subject_id: str, subject_type: str, reason: str | None = None
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO revocations (subject_id, subject_type, reason, revoked_at_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(subject_id) DO UPDATE SET
                    subject_type = excluded.subject_type,
                    reason = excluded.reason,
                    revoked_at_utc = excluded.revoked_at_utc
                """,
                (subject_id, subject_type, reason, _utc_now_iso()),
            )
            self._conn.commit()

    def is_revoked(self, subject_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "SELECT 1 FROM revocations WHERE subject_id = ?",
                (subject_id,),
            )
            return cur.fetchone() is not None

    def append_audit_event(
        self,
        *,
        event_type: str,
        subject_prefix: str,
        outcome: str,
        reason_code: str,
    ) -> None:
        redacted = (
            subject_prefix[:6] + "***" if len(subject_prefix) > 6 else subject_prefix
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_events (event_type, subject_prefix, outcome, reason_code, occurred_at_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (event_type, redacted, outcome, reason_code, _utc_now_iso()),
            )
            self._conn.commit()

    def list_audit_events(self, *, limit: int = 100) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        with self._lock:
            cur = self._conn.execute(
                "SELECT id, event_type, subject_prefix, outcome, reason_code, occurred_at_utc "
                "FROM audit_events ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            )
            return [dict(row) for row in cur.fetchall()]

    def verify_integrity(self) -> tuple[bool, str]:
        with self._lock:
            cur = self._conn.execute("PRAGMA integrity_check;")
            row = cur.fetchone()
            msg = str(row[0]) if row is not None else "unknown"
            return msg == "ok", msg

    def backup_to(self, dest_path: Path | str) -> Path:
        """Create a consistent SQLite backup using the online backup API."""
        target = Path(dest_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            dest_conn = sqlite3.connect(str(target))
            try:
                self._conn.backup(dest_conn)
            finally:
                dest_conn.close()
        return target

    @classmethod
    def restore_from(
        cls, backup_path: Path | str, dest_path: Path | str
    ) -> SQLiteAuthStore:
        """Restore a database from a verified SQLite backup file."""
        src = Path(backup_path)
        if not src.is_file():
            raise AuthStoreError(f"Backup file not found: '{src}'")
        dst = Path(dest_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        src_conn = sqlite3.connect(str(src))
        dst_conn = sqlite3.connect(str(dst))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        store = cls(dst)
        ok, msg = store.verify_integrity()
        if not ok:
            store.close()
            raise AuthStoreError(f"Restored database failed integrity check: {msg}")
        return store
