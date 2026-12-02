"""Tests for critical.py's pure cross-feed ranking logic — no network, no I/O."""
from datetime import datetime, timedelta, timezone

from critical import build_critical, freshness_penalty, level_for, parse_timestamp


def _item(id_, title, score, indicator=None, timestamp=None, category="other"):
    risk = {"score": score, "category": category, "reason": "test"}
    if indicator:
        risk["indicator"] = indicator
    return {
        "id": id_,
        "title": title,
        "detail": "",
        "source_url": None,
        "timestamp": timestamp,
        "risk": risk,
    }


def _cache(**feeds):
    """feeds: key -> list[item], each wrapped into the CACHE shape from app.py."""
    return {
        key: {"name": key, "updated": None, "items": items, "error": None}
        for key, items in feeds.items()
    }


class TestLevelFor:
    def test_thresholds(self):
        assert level_for(100) == "critical"
        assert level_for(85) == "critical"
        assert level_for(84) == "high"
        assert level_for(70) == "high"
        assert level_for(69) == "medium"
        assert level_for(50) == "medium"
        assert level_for(49) == "low"
        assert level_for(0) == "low"


class TestParseTimestamp:
    def test_none_and_non_string(self):
        assert parse_timestamp(None) is None
        assert parse_timestamp(123) is None
        assert parse_timestamp("") is None

    def test_iso_with_offset(self):
        dt = parse_timestamp("2026-01-01T12:00:00+00:00")
        assert dt == datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    def test_z_suffix(self):
        dt = parse_timestamp("2026-01-01T12:00:00Z")
        assert dt == datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    def test_abusech_space_separated_utc_suffix(self):
        dt = parse_timestamp("2026-01-01 12:00:00 UTC")
        assert dt == datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    def test_naive_assumed_utc(self):
        dt = parse_timestamp("2026-01-01T12:00:00")
        assert dt == datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    def test_malformed_returns_none(self):
        assert parse_timestamp("not a date") is None


class TestFreshnessPenalty:
    def test_no_timestamp_no_penalty(self):
        now = datetime.now(timezone.utc)
        penalty, age = freshness_penalty(None, now)
        assert penalty == 0
        assert age is None

    def test_within_first_24h_no_penalty(self):
        now = datetime.now(timezone.utc)
        ts = now - timedelta(hours=1)
        penalty, age = freshness_penalty(ts, now)
        assert penalty == 0
        assert age == 1.0

    def test_penalty_accrues_after_24h_grace_period(self):
        now = datetime.now(timezone.utc)
        ts = now - timedelta(days=3)  # 2 full days past the first-24h grace period
        penalty, _ = freshness_penalty(ts, now)
        assert penalty == 4  # 2 days * 2 points/day

    def test_penalty_caps_at_max(self):
        now = datetime.now(timezone.utc)
        ts = now - timedelta(days=365)
        penalty, _ = freshness_penalty(ts, now)
        assert penalty == 30


class TestBuildCritical:
    def test_ranks_by_score_descending(self):
        cache = _cache(feed_a=[_item("1", "low", 40), _item("2", "high", 90)])
        result = build_critical(cache)
        assert [e["id"] for e in result["items"]] == ["2", "1"]
        assert result["items"][0]["level"] == "critical"
        assert result["considered"] == 2

    def test_items_without_risk_are_skipped_and_feed_marked_unscored(self):
        cache = _cache(feed_a=[{"id": "1", "title": "no risk", "timestamp": None}])
        result = build_critical(cache)
        assert result["considered"] == 0
        assert result["items"] == []
        status = {f["key"]: f for f in result["feeds"]}
        assert status["feed_a"]["unscored"] is True

    def test_corroboration_merges_shared_indicator_across_feeds(self):
        now = datetime.now(timezone.utc)
        ts = now.isoformat()
        cache = _cache(
            kev=[_item("kev-1", "CVE in KEV", 80, indicator="CVE-2026-1", timestamp=ts)],
            nvd=[_item("nvd-1", "CVE in NVD", 75, indicator="CVE-2026-1", timestamp=ts)],
        )
        result = build_critical(cache, now=now)
        assert result["unique"] == 1
        entry = result["items"][0]
        # Higher base score (80, from KEV) wins as the representative entry,
        # plus a corroboration bonus for the second feed sharing the indicator.
        assert entry["base_score"] == 80
        assert entry["corroboration_bonus"] == 5
        assert entry["score"] == 85
        assert {s["key"] for s in entry["sources"]} == {"kev", "nvd"}

    def test_corroboration_bonus_caps_at_max(self):
        now = datetime.now(timezone.utc)
        ts = now.isoformat()
        cache = _cache(**{
            f"feed_{i}": [_item(f"id-{i}", "shared", 50, indicator="shared-ioc", timestamp=ts)]
            for i in range(5)  # 5 feeds -> 4 extra corroborations, bonus caps at 10
        })
        result = build_critical(cache, now=now)
        assert result["items"][0]["corroboration_bonus"] == 10

    def test_max_per_source_caps_diversity(self):
        cache = _cache(noisy=[_item(str(i), f"item {i}", 90 - i) for i in range(5)])
        result = build_critical(cache, limit=25, max_per_source=2)
        assert len(result["items"]) == 2
        assert [e["id"] for e in result["items"]] == ["0", "1"]

    def test_limit_caps_total_results(self):
        cache = _cache(a=[_item(str(i), f"item {i}", 90 - i) for i in range(10)])
        result = build_critical(cache, limit=3, max_per_source=10)
        assert len(result["items"]) == 3

    def test_feed_error_surfaces_in_feed_status(self):
        cache = {"broken": {"name": "Broken Feed", "updated": None, "items": [], "error": "boom"}}
        result = build_critical(cache)
        assert result["feeds"][0]["error"] == "boom"
        assert result["feeds"][0]["items"] == 0
