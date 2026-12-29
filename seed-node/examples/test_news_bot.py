#!/usr/bin/env python3
"""Unit tests for seed-node/examples/news_bot.py."""

from datetime import datetime, timedelta, timezone
import io
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import news_bot  # noqa: E402


class DummyResponse:
    def __init__(self, body: bytes) -> None:
        self._buf = io.BytesIO(body)

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)

    def __enter__(self) -> "DummyResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


class NewsBotTests(unittest.TestCase):
    def test_parse_delphi_articles_filters_promos_and_future_dates(self) -> None:
        now = datetime(2026, 12, 29, 1, 0, 0, tzinfo=timezone.utc)
        raw_articles = [
            {
                "id": "future-1",
                "title": "Scheduled future release",
                "source": "Wire",
                "category": "world",
                "summary": "Too far ahead",
                "published_at": (now + timedelta(hours=2)).isoformat(),
                "source_count": 3,
            },
            {
                "id": "promo-1",
                "title": "[VIRTUAL EVENT] Know Your Attack Surface",
                "source": "Dark Reading",
                "category": "security",
                "summary": "",
                "published_at": now.isoformat(),
            },
            {
                "id": "promo-2",
                "title": "[webinar] Cloud Security 101",
                "source": "Example",
                "category": "security",
                "summary": "",
                "published_at": now.isoformat(),
            },
            {
                "id": "filing-1",
                "title": "Rigetti Computing, Inc. — 8-K filing",
                "source": "SEC EDGAR",
                "category": "filings",
                "summary": "Filed: 2026-12-29 AccNo: 0001104659-26-141165",
                "published_at": now.isoformat(),
            },
            {
                "id": "filing-2",
                "title": "Example Corp Form 10-K",
                "source": "EDGAR",
                "category": "markets",
                "summary": "Annual report",
                "published_at": now.isoformat(),
            },
            {
                "id": "valid-sec-news",
                "title": "SEC approves new market disclosure rule",
                "source": "Reuters",
                "category": "markets",
                "summary": "Regulators finalized the rule on Tuesday.",
                "published_at": (now - timedelta(minutes=10)).isoformat(),
                "source_count": 2,
            },
            {
                "id": "valid-1",
                "title": "Fresh global story",
                "source": "France 24",
                "category": "east-asia",
                "summary": "Details here.",
                "cluster_id": "cls_abc",
                "published_at": (now - timedelta(minutes=15)).isoformat(),
                "source_count": 4,
            },
        ]

        parsed = news_bot.parse_delphi_articles(raw_articles, now=now)
        self.assertEqual(len(parsed), 2)
        self.assertEqual([p["source"] for p in parsed], ["Reuters", "France 24"])
        item = parsed[1]
        self.assertEqual(item["source"], "France 24")
        self.assertEqual(item["category"], "East Asia")
        self.assertEqual(item["source_count"], 4)
        self.assertIn("id:valid-1", item["dedupe_keys"])
        self.assertIn("cluster:cls_abc", item["dedupe_keys"])
        self.assertIn("title:fresh global story", item["dedupe_keys"])

    def test_format_post_strips_links_domains_ips_and_caps_length(self) -> None:
        post = news_bot.format_post(
            source="Tech.com <script>x</script>",
            title="Update at https://example.com/path and 192.168.1.10",
            summary="Visit www.foo.org or bar.news for more\x00 info. " + ("word " * 120),
            category="ai",
        )
        self.assertTrue(post.startswith("[AI |"))
        self.assertNotIn("http://", post)
        self.assertNotIn("https://", post)
        self.assertNotIn("www.", post)
        self.assertNotIn("example.com", post)
        self.assertNotIn("Tech.com", post)
        self.assertNotIn("bar.news", post)
        self.assertNotIn("192.168.1.10", post)
        self.assertNotIn("<script>", post)
        self.assertNotIn("\x00", post)
        self.assertLessEqual(len(post), news_bot.MAX_CHARS)
        self.assertTrue(post.endswith("…"))

    def test_format_post_without_category_or_duplicate_summary(self) -> None:
        post = news_bot.format_post(
            source="BBC World",
            title="Headline only",
            summary="headline only",
            category="",
        )
        self.assertEqual(post, "[BBC World] Headline only")

    def test_persistent_seen_state_roundtrip_and_bound(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = os.path.join(tmpdir, "news_bot_seen.json")
            seen: list[str] = []
            seen = news_bot.record_seen_keys(seen, ["id:a", "cluster:c1", "title:one"], max_entries=4)
            seen = news_bot.record_seen_keys(seen, ["id:b", "title:two"], max_entries=4)
            news_bot.save_seen_state(state_path, seen, max_entries=4)

            loaded = news_bot.load_seen_state(state_path, max_entries=4)
            self.assertEqual(len(loaded), 4)
            self.assertEqual(loaded, ["cluster:c1", "title:one", "id:b", "title:two"])

    def test_select_unseen_prioritizes_multi_source_and_does_not_recycle(self) -> None:
        headlines = [
            {
                "dedupe_keys": ["id:1", "title:single source"],
                "title": "Single source",
                "source_count": 1,
            },
            {
                "dedupe_keys": ["id:2", "cluster:c2", "title:multi source"],
                "title": "Multi source",
                "source_count": 3,
            },
            {
                "dedupe_keys": ["id:3", "cluster:c3", "title:seen by cluster"],
                "title": "Seen by cluster",
                "source_count": 5,
            },
        ]
        seen = ["cluster:c3"]
        unseen = news_bot.select_unseen_headlines(headlines, seen)
        self.assertEqual([h["title"] for h in unseen], ["Multi source", "Single source"])

        all_seen = ["id:1", "cluster:c2", "cluster:c3"]
        self.assertEqual(news_bot.select_unseen_headlines(headlines, all_seen), [])

    def test_fetch_delphi_headlines_sends_user_agent_and_optional_auth(self) -> None:
        captured: dict = {}

        def fake_urlopen(req, timeout=15, context=None):
            captured["url"] = req.full_url
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            captured["body"] = json.loads(req.data.decode("utf-8"))
            response_obj = {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "structuredContent": {
                        "articles": [
                            {
                                "id": "art-42",
                                "title": "Chipmakers expand fab capacity",
                                "source": "Reuters",
                                "category": "markets",
                                "summary": "Expansion planned through next year.",
                                "published_at": "2026-12-29T00:00:00Z",
                                "source_count": 2,
                                "cluster_id": "cls_42",
                            }
                        ]
                    }
                },
            }
            return DummyResponse(json.dumps(response_obj).encode("utf-8"))

        now = datetime(2026, 12, 29, 0, 30, 0, tzinfo=timezone.utc)
        with patch("news_bot.urllib.request.urlopen", side_effect=fake_urlopen):
            items = news_bot.fetch_delphi_headlines(
                mcp_url="https://delphi.playlithium.com/mcp",
                api_key="test-key-value",
                beats=["markets", "ai"],
                since="6h",
                limit=12,
                now=now,
            )

        self.assertEqual(captured["url"], "https://delphi.playlithium.com/mcp")
        self.assertTrue(captured["headers"]["user-agent"].startswith("ZirpNewsBot/"))
        self.assertEqual(captured["headers"]["authorization"], "Bearer test-key-value")
        args = captured["body"]["params"]["arguments"]
        self.assertEqual(args["beats"], ["markets", "ai"])
        self.assertEqual(args["since"], "6h")
        self.assertEqual(args["limit"], 12)
        self.assertTrue(args["deduplicate"])
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["category"], "Markets")

    def test_parse_beats_defaults_and_overrides(self) -> None:
        self.assertEqual(
            news_bot.parse_beats(None),
            ["world", "markets", "ai", "policy", "security", "sports"],
        )
        self.assertEqual(
            news_bot.parse_beats(""),
            ["world", "markets", "ai", "policy", "security", "sports"],
        )
        self.assertEqual(news_bot.parse_beats("all"), [])
        self.assertEqual(news_bot.parse_beats("world, sports "), ["world", "sports"])


if __name__ == "__main__":
    unittest.main()
