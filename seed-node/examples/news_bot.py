#!/usr/bin/env python3
"""Zero-dependency Delphi News MCP (+ RSS fallback) bot for ZIRP Seed Node.

Fetches fresh, deduplicated headlines from Delphi News MCP
(https://delphi.playlithium.com/mcp), falls back to public RSS feeds if Delphi
is unreachable, strips links/domains/IPs to comply with ZIRP P2P's strict
plain-text sanitizer, persists seen story keys across restarts, and publishes
one headline per interval via the local Seed Node API (127.0.0.1:8787).

Environment variables (all optional except SEED_API_TOKEN for live posting):
  SEED_API_TOKEN       Bearer token for local Seed Node API
  SEED_HOST            127.0.0.1:8787 or localhost:8787
  DELPHI_MCP_URL       MCP endpoint (default: https://delphi.playlithium.com/mcp)
  DELPHI_API_KEY       Optional Bearer API key for Delphi MCP
  DELPHI_BEATS         Comma-separated beat slugs (default: world,markets,ai,policy,security,sports; use "all" for unfiltered)
  DELPHI_SINCE         Lookback window for get_latest_news (default: 12h)
  NEWS_BOT_STATE_FILE  Path to persistent dedupe JSON (default: news_bot_seen.json)

Usage:
  export SEED_API_TOKEN="your-local-token"
  python3 seed-node/examples/news_bot.py --dry-run --once  # preview next post
  python3 seed-node/examples/news_bot.py --once            # publish 1 headline now
  python3 seed-node/examples/news_bot.py --interval 600    # loop every 10 minutes
"""

import argparse
from datetime import datetime, timedelta, timezone
import html
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

DEFAULT_HOST = "127.0.0.1:8787"
DEFAULT_DELPHI_MCP_URL = "https://delphi.playlithium.com/mcp"
DEFAULT_DELPHI_BEATS = ("world", "markets", "ai", "policy", "security", "sports")
DEFAULT_DELPHI_SINCE = "12h"
DEFAULT_STATE_FILE = "news_bot_seen.json"
DELPHI_USER_AGENT = "ZirpNewsBot/0.2 (+plain-text-mcp)"
MAX_RESPONSE_BYTES = 512 * 1024
MAX_SEEN_ENTRIES = 500
DEFAULT_DELPHI_LIMIT = 30
MAX_FUTURE_SKEW = timedelta(hours=1)

DEFAULT_FEEDS = [
    ("BBC World", "https://feeds.bbci.co.uk/news/world/rss.xml"),
    ("NPR News", "https://feeds.npr.org/1001/rss.xml"),
]
MAX_CHARS = 480

URL_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|net|io|co|gov|edu|uk|news|tv|ai|app|dev|xyz|info)\b",
    re.IGNORECASE,
)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TAG_RE = re.compile(r"<[^>]+>")
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
CTRL_LOG_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
PROMO_PREFIX_RE = re.compile(r"^\[(?:virtual event|webinar|sponsored|event)\]\s*", re.IGNORECASE)
EXCLUDED_CATEGORIES = frozenset({"filings", "sec-filings"})
EXCLUDED_SOURCE_RE = re.compile(r"^(?:sec(?:\s+edgar)?|edgar)$", re.IGNORECASE)
CATEGORY_ACRONYMS = {"ai": "AI", "sec": "SEC", "ipo": "IPO", "us": "US", "eu": "EU", "uk": "UK"}


def sanitize_err(text: str) -> str:
    return CTRL_LOG_RE.sub(" ", text or "").strip()[:300]


def clean_plain_text(text: str) -> str:
    s = html.unescape(text or "")
    s = TAG_RE.sub(" ", s)
    s = URL_RE.sub("", s)
    s = DOMAIN_RE.sub("", s)
    s = IPV4_RE.sub("", s)
    s = CTRL_RE.sub("", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def normalize_title(title: str) -> str:
    return re.sub(r"\s+", " ", (title or "").lower()).strip()


def format_category(category: str) -> str:
    cleaned = clean_plain_text(category)
    if not cleaned:
        return ""
    parts = re.split(r"[-_\s]+", cleaned)
    formatted: list[str] = []
    for part in parts:
        if not part:
            continue
        low = part.lower()
        formatted.append(CATEGORY_ACRONYMS.get(low, part.capitalize()))
    return " ".join(formatted)


def get_ssl_context() -> ssl.SSLContext:
    for ca_path in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
        if os.path.exists(ca_path):
            return ssl.create_default_context(cafile=ca_path)
    return ssl.create_default_context()


def parse_iso_timestamp(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def build_dedupe_keys(
    title: str,
    article_id: str | None = None,
    cluster_id: str | None = None,
) -> list[str]:
    keys: list[str] = []
    if article_id and str(article_id).strip():
        keys.append(f"id:{str(article_id).strip()}")
    if cluster_id and str(cluster_id).strip():
        keys.append(f"cluster:{str(cluster_id).strip()}")
    norm = normalize_title(title)
    if norm:
        keys.append(f"title:{norm}")
    return keys


def parse_delphi_articles(
    articles: list[dict],
    now: datetime | None = None,
) -> list[dict]:
    """Filter, sanitize, and normalize raw Delphi MCP article dicts."""
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    cutoff = ref_now + MAX_FUTURE_SKEW
    results: list[dict] = []

    for article in articles:
        if not isinstance(article, dict):
            continue
        title = clean_plain_text(str(article.get("title") or ""))
        if not title:
            continue
        if PROMO_PREFIX_RE.match(title):
            continue
        published_dt = parse_iso_timestamp(article.get("published_at"))
        if published_dt is not None and published_dt > cutoff:
            continue

        raw_source = clean_plain_text(str(article.get("source") or ""))
        raw_category = clean_plain_text(str(article.get("category") or ""))
        if raw_category.lower() in EXCLUDED_CATEGORIES or EXCLUDED_SOURCE_RE.match(raw_source):
            continue

        source = raw_source or "Delphi"
        category = format_category(raw_category)
        summary = clean_plain_text(str(article.get("summary") or ""))
        try:
            source_count = int(article.get("source_count") or 1)
        except (TypeError, ValueError):
            source_count = 1
        if source_count < 1:
            source_count = 1

        article_id = str(article.get("id") or "").strip() or None
        cluster_id = str(article.get("cluster_id") or "").strip() or None

        results.append(
            {
                "dedupe_keys": build_dedupe_keys(title, article_id=article_id, cluster_id=cluster_id),
                "source": source,
                "category": category,
                "title": title,
                "summary": summary,
                "source_count": source_count,
                "published_at": str(article.get("published_at") or ""),
            }
        )
    return results


def parse_beats(raw_beats: str | None) -> list[str]:
    if raw_beats is None or not raw_beats.strip():
        return list(DEFAULT_DELPHI_BEATS)
    if raw_beats.strip().lower() == "all":
        return []
    return [b.strip() for b in raw_beats.split(",") if b.strip()]


def fetch_delphi_headlines(
    mcp_url: str = DEFAULT_DELPHI_MCP_URL,
    api_key: str = "",
    beats: list[str] | None = None,
    since: str = DEFAULT_DELPHI_SINCE,
    limit: int = DEFAULT_DELPHI_LIMIT,
    now: datetime | None = None,
) -> list[dict]:
    """Fetch and normalize fresh headlines from Delphi News MCP."""
    arguments: dict = {
        "since": since or DEFAULT_DELPHI_SINCE,
        "limit": limit,
        "deduplicate": True,
    }
    if beats:
        arguments["beats"] = list(beats)

    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_latest_news",
                "arguments": arguments,
            },
        }
    ).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": DELPHI_USER_AGENT,
    }
    if api_key and api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"

    req = urllib.request.Request(mcp_url, data=payload, headers=headers, method="POST")
    ssl_ctx = get_ssl_context()
    with urllib.request.urlopen(req, timeout=15, context=ssl_ctx) as resp:
        raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
    if len(raw_bytes) > MAX_RESPONSE_BYTES:
        raise ValueError(f"Delphi MCP payload exceeds {MAX_RESPONSE_BYTES} bytes")

    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Delphi MCP response is not a JSON object")
    if data.get("error"):
        err_msg = sanitize_err(str(data["error"]))
        raise ValueError(f"Delphi MCP RPC error: {err_msg}")

    result = data.get("result") or {}
    structured = result.get("structuredContent") or {}
    articles = structured.get("articles")
    if not isinstance(articles, list):
        raise ValueError("Delphi MCP response missing result.structuredContent.articles list")

    return parse_delphi_articles(articles, now=now)


def fetch_rss_headlines(limit: int = 10) -> list[dict]:
    """Fallback: fetch up to `limit` items from public RSS feeds."""
    ssl_ctx = get_ssl_context()
    for source, url in DEFAULT_FEEDS:
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "ZirpNewsBot/0.2 (+plain-text-rss)"},
            )
            with urllib.request.urlopen(req, timeout=15, context=ssl_ctx) as resp:
                xml_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(xml_bytes) > MAX_RESPONSE_BYTES:
                raise ValueError(f"Feed payload exceeds {MAX_RESPONSE_BYTES} bytes")
            head_lower = xml_bytes[:4096].lower()
            if b"<!doctype" in head_lower or b"<!entity" in head_lower:
                raise ValueError("Rejected XML feed containing DOCTYPE/ENTITY declarations")
            root = ET.fromstring(xml_bytes)
            items = root.findall(".//item")
            results: list[dict] = []
            for item in items[:limit]:
                title = clean_plain_text(item.findtext("title") or "")
                desc = clean_plain_text(item.findtext("description") or "")
                if title:
                    results.append(
                        {
                            "dedupe_keys": build_dedupe_keys(title),
                            "source": clean_plain_text(source) or "RSS",
                            "category": "",
                            "title": title,
                            "summary": desc,
                            "source_count": 1,
                            "published_at": "",
                        }
                    )
            if results:
                return results
        except Exception as err:
            sys.stderr.write(f"[news_bot] Feed {source} failed: {sanitize_err(str(err))}\n")
    return []


def fetch_headlines(
    source_mode: str = "auto",
    mcp_url: str = DEFAULT_DELPHI_MCP_URL,
    api_key: str = "",
    beats: list[str] | None = None,
    since: str = DEFAULT_DELPHI_SINCE,
) -> tuple[str, list[dict]]:
    """Fetch normalized headlines according to source_mode ('auto', 'delphi', 'rss')."""
    if source_mode in ("auto", "delphi"):
        try:
            items = fetch_delphi_headlines(
                mcp_url=mcp_url,
                api_key=api_key,
                beats=beats,
                since=since,
            )
            if items:
                return "delphi", items
            sys.stderr.write("[news_bot] Delphi MCP returned 0 usable headlines.\n")
        except urllib.error.HTTPError as err:
            sys.stderr.write(f"[news_bot] Delphi MCP HTTP {err.code}: {sanitize_err(str(err.reason))}\n")
        except Exception as err:
            sys.stderr.write(f"[news_bot] Delphi MCP failed: {sanitize_err(str(err))}\n")
        if source_mode == "delphi":
            return "delphi", []

    if source_mode in ("auto", "rss"):
        if source_mode == "auto":
            sys.stderr.write("[news_bot] Falling back to RSS feeds.\n")
        return "rss", fetch_rss_headlines(limit=10)

    return source_mode, []


def load_seen_state(path: str, max_entries: int = MAX_SEEN_ENTRIES) -> list[str]:
    """Load bounded FIFO list of seen dedupe keys from JSON file."""
    if not path or not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        raw = data.get("seen") if isinstance(data, dict) else None
        if not isinstance(raw, list):
            return []
        deduped: list[str] = []
        seen_set: set[str] = set()
        for entry in raw:
            if isinstance(entry, str) and entry and entry not in seen_set:
                seen_set.add(entry)
                deduped.append(entry)
        return deduped[-max_entries:]
    except Exception as err:
        sys.stderr.write(f"[news_bot] Failed to read state file {path}: {sanitize_err(str(err))}\n")
        return []


def record_seen_keys(
    seen_list: list[str],
    new_keys: list[str],
    max_entries: int = MAX_SEEN_ENTRIES,
) -> list[str]:
    """Append unseen keys and bound list length to the most recent `max_entries`."""
    existing = set(seen_list)
    updated = list(seen_list)
    for key in new_keys:
        if key and key not in existing:
            existing.add(key)
            updated.append(key)
    if len(updated) > max_entries:
        updated = updated[-max_entries:]
    return updated


def save_seen_state(path: str, seen_list: list[str], max_entries: int = MAX_SEEN_ENTRIES) -> None:
    """Atomically write bounded FIFO list of seen dedupe keys to JSON file."""
    if not path:
        return
    trimmed = seen_list[-max_entries:]
    parent = os.path.dirname(os.path.abspath(path))
    tmp_path = f"{path}.tmp"
    try:
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump({"seen": trimmed}, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp_path, path)
    except Exception as err:
        sys.stderr.write(f"[news_bot] Failed to write state file {path}: {sanitize_err(str(err))}\n")
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def select_unseen_headlines(headlines: list[dict], seen_keys: list[str] | set[str]) -> list[dict]:
    """Return unseen headlines with multi-source stories prioritized first."""
    seen_set = set(seen_keys)
    indexed_unseen: list[tuple[int, dict]] = []
    for idx, item in enumerate(headlines):
        keys = item.get("dedupe_keys") or []
        if any(k in seen_set for k in keys):
            continue
        indexed_unseen.append((idx, item))
    indexed_unseen.sort(key=lambda pair: (0 if (pair[1].get("source_count") or 1) >= 2 else 1, pair[0]))
    return [item for _, item in indexed_unseen]


def format_post(source: str, title: str, summary: str, category: str = "") -> str:
    clean_source = clean_plain_text(source) or "News"
    clean_title = clean_plain_text(title)
    clean_summary = clean_plain_text(summary)
    clean_cat = format_category(category)

    label = f"{clean_cat} | {clean_source}" if clean_cat else clean_source
    prefix = f"[{label}] {clean_title}"
    if clean_summary and clean_summary.lower() != clean_title.lower():
        combined = f"{prefix} — {clean_summary}"
    else:
        combined = prefix
    if len(combined) > MAX_CHARS:
        combined = combined[: MAX_CHARS - 1].rstrip() + "…"
    return combined


def publish_to_seed(host: str, token: str, content: str) -> dict:
    url = f"http://{host}/post"
    data = json.dumps({"content": content}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Host": host,
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Delphi News MCP (+ RSS fallback) bot for ZIRP P2P.")
    parser.add_argument("--interval", type=int, default=600, help="Seconds between posts (default: 600).")
    parser.add_argument("--once", action="store_true", help="Run a single cycle and exit.")
    parser.add_argument("--host", default=os.environ.get("SEED_HOST", DEFAULT_HOST), help="Localhost seed host:port.")
    parser.add_argument(
        "--source",
        choices=("auto", "delphi", "rss"),
        default="auto",
        help="Headline source mode (default: auto = Delphi MCP with RSS fallback).",
    )
    parser.add_argument(
        "--mcp-url",
        default=os.environ.get("DELPHI_MCP_URL", DEFAULT_DELPHI_MCP_URL),
        help="Delphi MCP endpoint URL.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch, format, and print the next headline without posting or updating state.",
    )
    args = parser.parse_args()

    if not args.dry_run and args.host not in ("127.0.0.1:8787", "localhost:8787"):
        sys.stderr.write("Error: SEED_HOST must be 127.0.0.1:8787 or localhost:8787.\n")
        sys.exit(2)

    token = os.environ.get("SEED_API_TOKEN", "").strip()
    if not args.dry_run and not token:
        sys.stderr.write("Error: SEED_API_TOKEN environment variable is required.\n")
        sys.exit(2)

    api_key = os.environ.get("DELPHI_API_KEY", "").strip()
    beats = parse_beats(os.environ.get("DELPHI_BEATS", ""))
    since = os.environ.get("DELPHI_SINCE", DEFAULT_DELPHI_SINCE).strip() or DEFAULT_DELPHI_SINCE
    state_file = os.environ.get("NEWS_BOT_STATE_FILE", DEFAULT_STATE_FILE).strip() or DEFAULT_STATE_FILE

    seen_list = load_seen_state(state_file)

    while True:
        active_source, headlines = fetch_headlines(
            source_mode=args.source,
            mcp_url=args.mcp_url,
            api_key=api_key,
            beats=beats,
            since=since,
        )
        unseen = select_unseen_headlines(headlines, seen_list)

        if unseen:
            if args.dry_run:
                item = unseen[0]
                post_text = format_post(
                    item["source"],
                    item["title"],
                    item["summary"],
                    category=item.get("category", ""),
                )
                print(
                    f"[news_bot] DRY RUN ({active_source}, {len(post_text)} chars, sc={item.get('source_count', 1)}): {post_text}",
                    flush=True,
                )
                if args.once:
                    return
                time.sleep(max(30, args.interval))
                continue

            published = False
            for item in unseen:
                post_text = format_post(
                    item["source"],
                    item["title"],
                    item["summary"],
                    category=item.get("category", ""),
                )
                try:
                    res = publish_to_seed(args.host, token, post_text)
                    ev = res["event"]
                    seen_list = record_seen_keys(seen_list, item["dedupe_keys"])
                    save_seen_state(state_file, seen_list)
                    published = True
                    print(
                        f"[news_bot] Published ({active_source}) {ev['id'][:12]}… ({len(post_text)} chars): {post_text}",
                        flush=True,
                    )
                    break
                except urllib.error.HTTPError as err:
                    body = sanitize_err(err.read().decode("utf-8", errors="replace"))
                    sys.stderr.write(f"[news_bot] HTTP {err.code}: {body}\n")
                    if 400 <= err.code < 500 and err.code != 429:
                        seen_list = record_seen_keys(seen_list, item["dedupe_keys"])
                        save_seen_state(state_file, seen_list)
                        continue
                    break
                except Exception as err:
                    sys.stderr.write(f"[news_bot] Publish failed: {sanitize_err(str(err))}\n")
                    break
            if not published:
                sys.stderr.write("[news_bot] No headline accepted this cycle.\n")
        elif headlines:
            print(
                "[news_bot] All fetched headlines already published; waiting for fresh news.",
                flush=True,
            )
        else:
            sys.stderr.write("[news_bot] No headlines fetched this cycle.\n")

        if args.once:
            return
        time.sleep(max(30, args.interval))


if __name__ == "__main__":
    main()
