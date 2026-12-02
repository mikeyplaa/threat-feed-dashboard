"""Tests for db.py's SQLite persistence layer.

TestConcurrentWrites is a regression test for the "database is locked" bug:
refresh_all() fans out one save_snapshot() per feed via asyncio.gather, each
on its own connection. Without PRAGMA busy_timeout, two writers finishing at
the same instant raised SQLITE_BUSY instead of one simply waiting its turn —
harmless with a handful of feeds, but near-guaranteed with a dozen-plus.
"""
import asyncio
import importlib
from datetime import datetime, timedelta, timezone

import pytest


def _ts(offset_seconds: float = 0.0) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)).isoformat()


@pytest.fixture
async def db_module(tmp_path, monkeypatch):
    """Fresh db module per test, pointed at a throwaway SQLite file.

    db.py reads DB_PATH at import time, so the env var must be set before
    the module is (re)imported.
    """
    monkeypatch.setenv("DB_PATH", str(tmp_path / "test_feeds.db"))
    import db as _db
    importlib.reload(_db)
    await _db.init_db()
    return _db


class TestConcurrentWrites:
    async def test_concurrent_save_snapshot_does_not_raise_database_locked(self, db_module):
        feed_keys = [f"feed_{i}" for i in range(20)]
        ts = _ts()
        await asyncio.gather(*(
            db_module.save_snapshot(key, [{"id": "1", "title": "x"}], ts)
            for key in feed_keys
        ))
        for key in feed_keys:
            snapshot = await db_module.load_latest_snapshot(key)
            assert snapshot is not None
            assert snapshot["items"] == [{"id": "1", "title": "x"}]

    async def test_many_concurrent_writes_to_the_same_feed(self, db_module):
        """All 20 writers target the same row set -- the maximum possible
        write contention on a single feed key -- and all must land.
        """
        await asyncio.gather(*(
            db_module.save_snapshot("busy_feed", [{"id": str(i)}], _ts(offset_seconds=-i))
            for i in range(20)
        ))
        snapshot = await db_module.load_latest_snapshot("busy_feed")
        assert snapshot is not None
        assert snapshot["items"] == [{"id": "0"}]  # offset 0 -> most recent fetched_at


class TestSnapshotRoundtrip:
    async def test_load_latest_snapshot_returns_none_when_empty(self, db_module):
        assert await db_module.load_latest_snapshot("never_saved") is None

    async def test_save_then_load_roundtrips_items(self, db_module):
        items = [{"id": "a", "title": "Example"}]
        ts = _ts()
        await db_module.save_snapshot("my_feed", items, ts)
        snapshot = await db_module.load_latest_snapshot("my_feed")
        assert snapshot == {"items": items, "updated": ts}

    async def test_load_latest_returns_the_most_recent_of_several_snapshots(self, db_module):
        await db_module.save_snapshot("my_feed", [{"id": "old"}], _ts(offset_seconds=-3600))
        await db_module.save_snapshot("my_feed", [{"id": "new"}], _ts())
        snapshot = await db_module.load_latest_snapshot("my_feed")
        assert snapshot["items"] == [{"id": "new"}]

    async def test_get_daily_counts_aggregates_same_day_snapshots(self, db_module):
        await db_module.save_snapshot("my_feed", [{"id": "1"}, {"id": "2"}], _ts(offset_seconds=-2))
        await db_module.save_snapshot("my_feed", [{"id": "1"}], _ts(offset_seconds=-1))
        counts = await db_module.get_daily_counts("my_feed", days=7)
        assert len(counts) == 1
        assert counts[0]["snapshots"] == 2
        assert counts[0]["max_items"] == 2

    async def test_get_daily_counts_empty_for_unknown_feed(self, db_module):
        assert await db_module.get_daily_counts("never_saved", days=7) == []
