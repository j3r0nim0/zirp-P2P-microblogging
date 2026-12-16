#!/usr/bin/env python3
"""Minimal zero-dependency Python client for the ZIRP Hybrid Seed Node.

Usage:
  export SEED_API_TOKEN="dev-local-token"
  python3 seed-node/examples/post_bot.py "Pure text market pulse: calm session."
  echo "Piped status update" | python3 seed-node/examples/post_bot.py --stdin
  python3 seed-node/examples/post_bot.py --events
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

DEFAULT_HOST = "127.0.0.1:8787"
MAX_CHARS = 500
CTRL_LOG_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_err(text: str) -> str:
    return CTRL_LOG_RE.sub(" ", text or "").strip()[:300]


def api_request(host: str, path: str, token: str, payload: dict | None = None) -> dict | list:
    url = f"http://{host}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Host": host,
    }
    if data is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        body = sanitize_err(err.read().decode("utf-8", errors="replace"))
        sys.stderr.write(f"HTTP {err.code}: {body}\n")
        sys.exit(1)
    except urllib.error.URLError as err:
        sys.stderr.write(f"Connection failed ({url}): {err.reason}\n")
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="Publish plain-text bot posts to a local ZIRP Seed Node.")
    parser.add_argument("message", nargs="?", help="Plain-text post content (<= 500 chars, no links).")
    parser.add_argument("--stdin", action="store_true", help="Read post content from standard input.")
    parser.add_argument("--events", action="store_true", help="Fetch recent cached events from GET /events.")
    parser.add_argument("--host", default=os.environ.get("SEED_HOST", DEFAULT_HOST), help="Localhost seed host:port.")
    args = parser.parse_args()

    if args.host not in ("127.0.0.1:8787", "localhost:8787"):
        sys.stderr.write("Error: SEED_HOST must be 127.0.0.1:8787 or localhost:8787.\n")
        sys.exit(2)

    token = os.environ.get("SEED_API_TOKEN", "").strip()
    if not token:
        sys.stderr.write("Error: SEED_API_TOKEN environment variable is required.\n")
        sys.exit(2)

    if args.events:
        events = api_request(args.host, "/events", token)
        print(json.dumps(events, indent=2))
        return

    content = sys.stdin.read(4097).strip() if args.stdin else (args.message or "").strip()
    if not content:
        parser.error("Provide a message argument or pass --stdin.")
    if len(content) > MAX_CHARS:
        sys.stderr.write(f"Error: message length {len(content)} exceeds {MAX_CHARS} characters.\n")
        sys.exit(2)

    result = api_request(args.host, "/post", token, {"content": content})
    event = result["event"]
    print(f"Published NIP-01 kind:1 bot event {event['id']}")
    print(f"Pubkey:        {event['pubkey']}")
    print(f"Cached events: {result['cached_events']}")


if __name__ == "__main__":
    main()
