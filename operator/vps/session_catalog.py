"""Maintain a private SQLite snapshot of managed session metadata."""

from contextlib import closing
from datetime import datetime as catalog_datetime
import os
import stat


def catalog_timestamp(value):
    if not isinstance(value, str) or len(value) > 35:
        return None
    try:
        parsed = catalog_datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.isoformat() if parsed.tzinfo is not None else None
    except ValueError:
        return None


def refresh_session_catalog(directory, statuses, check_path):
    try:
        import sqlite3
    except ImportError:
        return False
    path = os.path.join(directory, 'operator-session-catalog.sqlite3')
    try:
        for suffix in ('', '-journal', '-wal', '-shm'):
            check_path(path + suffix)
        fd = os.open(path, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                return False
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        rows = []
        for item in statuses:
            verification = item.get('verification') or {}
            state = item.get('cookie_state')
            scope = verification.get('scope')
            rows.append((
                item['network'], item['index'],
                state if state in ('valid', 'expired', 'missing') else 'invalid',
                catalog_timestamp(item.get('captured_at')),
                scope if scope in ('browser_storage', 'vps_identity') else None,
                catalog_timestamp(verification.get('checked_at')),
            ))
        with closing(sqlite3.connect(path, timeout=2)) as db, db:
            db.execute('''
                CREATE TABLE IF NOT EXISTS managed_sessions (
                    network TEXT NOT NULL,
                    slot INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    captured_at TEXT,
                    verification_scope TEXT,
                    verified_at TEXT,
                    PRIMARY KEY (network, slot)
                )
            ''')
            db.execute('DELETE FROM managed_sessions')
            db.executemany('INSERT INTO managed_sessions VALUES (?, ?, ?, ?, ?, ?)', rows)
        return True
    except (OSError, ValueError, sqlite3.Error):
        return False
