"""What's kept, in one SQLite file: PhishTank's list as hashes, and what people decided."""

import hashlib
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

FRESH = 7 * 86_400  # Past this, a list is too old to accuse anyone with.
MAX_REVIEWS = 5_000  # Per scope.


def mark(text):
    return hashlib.sha256(text.encode()).digest()[:16]


class Store:
    """Safe to use from several threads. `prefix` keeps the tables apart in a database that has others."""

    def __init__(self, path, *, prefix="", clock=time.time):
        if prefix and not prefix.isidentifier():
            raise ValueError("A prefix is letters, numbers and underscores.")
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.p, self.clock, self.lock = prefix, clock, threading.RLock()
        self.db = sqlite3.connect(path, timeout=10, check_same_thread=False, isolation_level=None)
        for statement in (
            "CREATE TABLE IF NOT EXISTS {p}phish(mark BLOB PRIMARY KEY, id INTEGER NOT NULL, target TEXT) WITHOUT ROWID",
            "CREATE TABLE IF NOT EXISTS {p}feed(name TEXT PRIMARY KEY, etag TEXT, fetched REAL, tried REAL, problem TEXT, "
            "entries INTEGER)",
            "CREATE TABLE IF NOT EXISTS {p}reviews(scope TEXT, kind TEXT, value TEXT, scam INTEGER, made REAL, "
            "PRIMARY KEY(scope, kind, value)) WITHOUT ROWID",
        ):
            self.db.execute(statement.format(p=self.p))

    def close(self):
        with self.lock:
            self.db.close()

    @contextmanager
    def changing(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    def run(self, sql, *values, many=None):
        sql = sql.format(p=self.p)
        return self.db.execute(sql, values) if many is None else self.db.executemany(sql, many)

    def one(self, sql, *values):
        with self.lock:
            return self.run(sql, *values).fetchone()

    # PhishTank

    def feed(self):
        row = self.one("SELECT etag, fetched, tried, problem, entries FROM {p}feed WHERE name='phishtank'")
        return dict(zip(("etag", "fetched", "tried", "problem", "entries"), row or (None, None, None, None, 0), strict=True))

    def note(self, **changes):
        state = self.feed() | changes
        with self.changing():
            self.run("INSERT OR REPLACE INTO {p}feed VALUES ('phishtank', ?, ?, ?, ?, ?)",
                     *(state[name] for name in ("etag", "fetched", "tried", "problem", "entries")))

    def replace_phish(self, pages):
        """Swap the whole list in at once, so a check never sees half of it."""
        with self.changing():
            self.run("DELETE FROM {p}phish")
            self.run("INSERT OR IGNORE INTO {p}phish VALUES (?,?,?)", many=((mark(key), *rest) for key, *rest in pages))

    def fresh(self):
        fetched = self.feed()["fetched"]
        return fetched is not None and self.clock() - fetched < FRESH

    def phish(self, key):
        """(PhishTank's id, who it imitates) for a page on the list."""
        return self.one("SELECT id, target FROM {p}phish WHERE mark=?", mark(key))

    # Decisions

    def review(self, scope, kind, value, scam):
        with self.changing():
            known = self.one("SELECT 1 FROM {p}reviews WHERE scope=? AND kind=? AND value=?", scope, kind, value)
            if not known and self.one("SELECT COUNT(*) FROM {p}reviews WHERE scope=?", scope)[0] >= MAX_REVIEWS:
                raise ValueError(f"A scope can keep {MAX_REVIEWS:,} decisions.")
            self.run("INSERT OR REPLACE INTO {p}reviews VALUES (?,?,?,?,?)", scope, kind, value, bool(scam), self.clock())

    def decided(self, scope, key, sites):
        """True for scam, False for fine, None when nobody has said. The exact page wins, then the closest site."""
        for kind, value in (("page", key), *(("site", name) for name in sites)):
            if row := self.one("SELECT scam FROM {p}reviews WHERE scope=? AND kind=? AND value=?", scope, kind, value):
                return bool(row[0])
        return None

    def undo(self, scope, kind, value):
        with self.changing():
            return self.run("DELETE FROM {p}reviews WHERE scope=? AND kind=? AND value=?", scope, kind, value).rowcount > 0

    def forget(self, scope):
        with self.changing():
            return self.run("DELETE FROM {p}reviews WHERE scope=?", scope).rowcount
