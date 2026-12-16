#!/usr/bin/env python3
"""Zero-dependency NIP-32 Moderator CLI for ZIRP Seed Node.

Publishes signed NIP-32 (kind: 1985) label events via POST /label on the
local Seed Node (127.0.0.1:8787) so subscribers to this node's pubkey
automatically quarantine labeled accounts.

Usage:
  export SEED_API_TOKEN="your-local-token"
  python3 seed-node/examples/moderator_bot.py <64-hex-pubkey> --label spam
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

DEFAULT_HOST = "127.0.0.1:8787"
CTRL_LOG_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_err(text: str) -> str:
    return CTRL_LOG_RE.sub(" ", text or "").strip()[:300]


def main() -> None:
    parser = argparse.ArgumentParser(description="Publish NIP-32 kind:1985 moderator labels via Seed Node.")
    parser.add_argument("target_pubkey", help="64-character hex pubkey to label.")
    parser.add_argument("--label", default="spam", help="NIP-32 label value (default: spam).")
    parser.add_argument("--namespace", default="moderation", help="NIP-32 namespace (default: moderation).")
    parser.add_argument("--reason", default="", help="Optional plain-text reason (no links).")
    parser.add_argument("--host", default=os.environ.get("SEED_HOST", DEFAULT_HOST), help="Localhost seed host:port.")
    args = parser.parse_args()

    if args.host not in ("127.0.0.1:8787", "localhost:8787"):
        sys.stderr.write("Error: SEED_HOST must be 127.0.0.1:8787 or localhost:8787.\n")
        sys.exit(2)

    token = os.environ.get("SEED_API_TOKEN", "").strip()
    if not token:
        sys.stderr.write("Error: SEED_API_TOKEN environment variable is required.\n")
        sys.exit(2)

    payload = {
        "target_pubkey": args.target_pubkey.strip().lower(),
        "label": args.label.strip(),
        "namespace": args.namespace.strip(),
        "reason": args.reason.strip(),
    }
    url = f"http://{args.host}/label"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Host": args.host,
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            res = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        body = sanitize_err(err.read().decode("utf-8", errors="replace"))
        sys.stderr.write(f"HTTP {err.code}: {body}\n")
        sys.exit(1)
    except urllib.error.URLError as err:
        sys.stderr.write(f"Connection failed ({url}): {err.reason}\n")
        sys.exit(1)

    ev = res["event"]
    print(f"Published NIP-32 kind:1985 label event {ev['id']}")
    print(f"Moderator Pubkey: {ev['pubkey']}")
    print(f"Target Pubkey:    {payload['target_pubkey']}")
    print(f"Label:            {payload['namespace']}/{payload['label']}")
    print(f"Cached events:    {res['cached_events']}")


if __name__ == "__main__":
    main()
