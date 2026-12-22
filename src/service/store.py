"""The database. Every value goes in as a parameter and never as a part of the SQL, and everything
that belongs to a user is asked for together with that user."""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, List, Optional, Tuple

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, password TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'admin')), created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, user TEXT NOT NULL REFERENCES users ON DELETE CASCADE, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    hash TEXT PRIMARY KEY, session TEXT NOT NULL REFERENCES sessions ON DELETE CASCADE,
    ends INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS resources (
    number INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
    owner TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
    name TEXT NOT NULL, description TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS resources_of ON resources (owner, number);
"""


@dataclass(frozen=True)
class User:
    id: str
    name: str
    role: str
    created: int


@dataclass(frozen=True)
class Resource:
    id: str
    name: str
    description: str
    created: int


def _new_id() -> str:
    return secrets.token_urlsafe(16)


def _hash(token: str) -> str:
    # the token is 256 random bits, so a plain hash is enough: there is nothing to guess
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, path: str) -> None:
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.RLock()
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)

    def _rows(self, sql: str, *values: Any) -> List[Tuple[Any, ...]]:
        with self.lock:
            return self.db.execute(sql, values).fetchall()

    def _change(self, sql: str, *values: Any) -> int:
        with self.lock:
            return self.db.execute(sql, values).rowcount

    @contextmanager
    def _together(self) -> Iterator[None]:
        """Several steps as one. The lock keeps out the other threads, and the transaction the
        other processes that have the same file open."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    # ---- users

    def add_user(self, name: str, password: str, role: str, now: float) -> User:
        user = User(_new_id(), name, role, int(now))
        self._change("INSERT INTO users VALUES (?, ?, ?, ?, ?)", user.id, name, password, role, user.created)
        return user

    def user_by_name(self, name: str) -> Optional[Tuple[User, str]]:
        rows = self._rows("SELECT id, name, role, created, password FROM users WHERE name = ?", name)
        return (User(*rows[0][:4]), rows[0][4]) if rows else None

    def users(self) -> List[User]:
        return [User(*r) for r in self._rows("SELECT id, name, role, created FROM users ORDER BY name")]

    # ---- sessions

    def open_session(self, user: str, seconds: int, now: float) -> Tuple[str, str]:
        with self._together():
            session = _new_id()
            self._change("DELETE FROM refresh_tokens WHERE ends <= ?", int(now))
            self._change("DELETE FROM sessions WHERE id NOT IN (SELECT session FROM refresh_tokens)")
            self._change("INSERT INTO sessions VALUES (?, ?, ?)", session, user, int(now))
            return session, self._add_token(session, int(now) + seconds)

    def _add_token(self, session: str, ends: int) -> str:
        token = secrets.token_urlsafe(32)
        self._change("INSERT INTO refresh_tokens VALUES (?, ?, ?, 0)", _hash(token), session, ends)
        return token

    def user_of_session(self, session: str, user: str) -> Optional[User]:
        rows = self._rows(
            "SELECT u.id, u.name, u.role, u.created FROM sessions s JOIN users u ON u.id = s.user"
            " WHERE s.id = ? AND u.id = ?",
            session,
            user,
        )
        return User(*rows[0]) if rows else None

    def renew(self, token: str, seconds: int, longest: int, now: float) -> Tuple[str, str, str, str]:
        """Trade a refresh token for the next one, which ends with the session at the latest. Gives
        "ok" with the user, the session and the new token, "reused" with the session that was
        closed for it, or "unknown"."""
        with self._together():
            rows = self._rows(
                "SELECT s.user, s.id, s.created, t.ends, t.used FROM refresh_tokens t"
                " JOIN sessions s ON s.id = t.session WHERE t.hash = ?",
                _hash(token),
            )
            if not rows or rows[0][3] <= now:
                return "unknown", "", "", ""
            user, session, created, _, used = rows[0]
            if used:
                # Somebody has a copy. It is not known who came first, so both have to sign in again.
                self.close_session(session)
                return "reused", user, session, ""
            self._change("UPDATE refresh_tokens SET used = 1 WHERE hash = ?", _hash(token))
            return "ok", user, session, self._add_token(session, min(int(now) + seconds, created + longest))

    def close_session(self, session: str) -> None:
        self._change("DELETE FROM sessions WHERE id = ?", session)

    # ---- resources, always together with their owner

    def add_resource(self, owner: str, name: str, description: str, most: int, now: float) -> Optional[Resource]:
        with self._together():
            if self._rows("SELECT count(*) FROM resources WHERE owner = ?", owner)[0][0] >= most:
                return None
            made = Resource(_new_id(), name, description, int(now))
            self._change(
                "INSERT INTO resources (id, owner, name, description, created) VALUES (?, ?, ?, ?, ?)",
                made.id,
                owner,
                name,
                description,
                made.created,
            )
            return made

    def resources(self, owner: str, after: str, count: int) -> List[Resource]:
        rows = self._rows(
            "SELECT id, name, description, created FROM resources WHERE owner = ? AND number >"
            " coalesce((SELECT number FROM resources WHERE id = ? AND owner = ?), 0) ORDER BY number LIMIT ?",
            owner,
            after,
            owner,
            count,
        )
        return [Resource(*r) for r in rows]

    def resource(self, owner: str, id: str) -> Optional[Resource]:
        rows = self._rows("SELECT id, name, description, created FROM resources WHERE id = ? AND owner = ?", id, owner)
        return Resource(*rows[0]) if rows else None

    def delete_resource(self, owner: str, id: str) -> bool:
        return self._change("DELETE FROM resources WHERE id = ? AND owner = ?", id, owner) == 1
