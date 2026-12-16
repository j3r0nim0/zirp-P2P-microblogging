#!/usr/bin/env python3
"""Zero-dependency RSS Headline News Bot for ZIRP Seed Node.

Fetches the top 10 headlines from public RSS feeds, strips links/domains to
comply with ZIRP P2P's strict plain-text sanitizer, and publishes one
headline every 10 minutes via the local Seed Node API (127.0.0.1:8787).

Usage:
  export SEED_API_TOKEN="your-local-token"
  python3 seed-node/examples/news_bot.py --once          # publish 1 headline now
  python3 seed-node/examples/news_bot.py --interval 600  # loop every 10 minutes
"""

import argparse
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
MAX_XML_BYTES = 512 * 1024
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


def get_ssl_context() -> ssl.SSLContext:
    for ca_path in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
        if os.path.exists(ca_path):
            return ssl.create_default_context(cafile=ca_path)
    return ssl.create_default_context()


def fetch_top_headlines(limit: int = 10) -> list[tuple[str, str, str]]:
    """Returns up to `limit` tuples of (source, title, summary) from public RSS."""
    ssl_ctx = get_ssl_context()
    for source, url in DEFAULT_FEEDS:
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "ZirpNewsBot/0.1 (+plain-text-rss)"},
            )
            with urllib.request.urlopen(req, timeout=15, context=ssl_ctx) as resp:
                xml_bytes = resp.read(MAX_XML_BYTES + 1)
            if len(xml_bytes) > MAX_XML_BYTES:
                raise ValueError(f"Feed payload exceeds {MAX_XML_BYTES} bytes")
            head_lower = xml_bytes[:4096].lower()
            if b"<!doctype" in head_lower or b"<!entity" in head_lower:
                raise ValueError("Rejected XML feed containing DOCTYPE/ENTITY declarations")
            root = ET.fromstring(xml_bytes)
            items = root.findall(".//item")
            results: list[tuple[str, str, str]] = []
            for item in items[:limit]:
                title = clean_plain_text(item.findtext("title") or "")
                desc = clean_plain_text(item.findtext("description") or "")
                if title:
                    results.append((source, title, desc))
            if results:
                return results
        except Exception as err:
            sys.stderr.write(f"[news_bot] Feed {source} failed: {err}\n")
    return []


def format_post(source: str, title: str, summary: str) -> str:
    prefix = f"[{source}] {title}"
    if summary and summary.lower() != title.lower():
        combined = f"{prefix} — {summary}"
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
    parser = argparse.ArgumentParser(description="RSS Headline News Bot for ZIRP P2P.")
    parser.add_argument("--interval", type=int, default=600, help="Seconds between posts (default: 600).")
    parser.add_argument("--once", action="store_true", help="Publish one headline and exit.")
    parser.add_argument("--host", default=os.environ.get("SEED_HOST", DEFAULT_HOST), help="Localhost seed host:port.")
    args = parser.parse_args()

    if args.host not in ("127.0.0.1:8787", "localhost:8787"):
        sys.stderr.write("Error: SEED_HOST must be 127.0.0.1:8787 or localhost:8787.\n")
        sys.exit(2)

    token = os.environ.get("SEED_API_TOKEN", "").strip()
    if not token:
        sys.stderr.write("Error: SEED_API_TOKEN environment variable is required.\n")
        sys.exit(2)

    seen_titles: set[str] = set()

    while True:
        headlines = fetch_top_headlines(limit=10)
        unseen = [(s, t, d) for (s, t, d) in headlines if t not in seen_titles]
        if not unseen and headlines:
            seen_titles.clear()
            unseen = list(headlines)

        if unseen:
            published = False
            for source, title, summary in unseen:
                post_text = format_post(source, title, summary)
                try:
                    res = publish_to_seed(args.host, token, post_text)
                    ev = res["event"]
                    seen_titles.add(title)
                    published = True
                    print(
                        f"[news_bot] Published {ev['id'][:12]}… ({len(post_text)} chars): {post_text}",
                        flush=True,
                    )
                    break
                except urllib.error.HTTPError as err:
                    body = sanitize_err(err.read().decode("utf-8", errors="replace"))
                    sys.stderr.write(f"[news_bot] HTTP {err.code}: {body}\n")
                    if 400 <= err.code < 500 and err.code != 429:
                        seen_titles.add(title)  # skip sanitized/rejected headline and try next
                        continue
                    break
                except Exception as err:
                    sys.stderr.write(f"[news_bot] Publish failed: {err}\n")
                    break
            if not published:
                sys.stderr.write("[news_bot] No headline accepted this cycle.\n")
        else:
            sys.stderr.write("[news_bot] No headlines fetched this cycle.\n")

        if args.once:
            return
        time.sleep(max(30, args.interval))


if __name__ == "__main__":
    main()
