# ZIRP P2P Microblogging Network

A serverless, browser-first, strictly text-only microblogging network built on Nostr NIP-01 events, sharded WebRTC gossip, Negentropy set reconciliation, a 2-hop Web of Trust, and a hardened Rust hybrid seed node.

## Features & Architecture

### For Users
- **Self-Sovereign Keys & Recovery (`web/src/worker/crypto.worker.ts`):** Generate and hold your own `secp256k1` identity (`npub` / `nsec`) or connect a NIP-07 `window.nostr` browser extension. Raw keys stay isolated inside a dedicated Web Worker with a domain-separated 12-word BIP-39 recovery phrase and 20-second auto-hide on revealed secrets.
- **Strictly Plain-Text Microblogging (`web/src/lib/sanitizer.ts`):** Posts are capped at 500 characters of clean text—no clickable links, images, videos, domains, or obfuscated IPs—paired with strict `<meta>` CSP (`media-src 'none'`, `form-action 'none'`) and security headers (`web/public/_headers`).
- **2-Hop Web of Trust (No Global Firehose):** Your timeline is built strictly from people you follow (`hop = 1`) and friends-of-friends (`hop = 2`), backed by local `IndexedDB` (`Dexie`) with bounded LRU storage.
- **Private Mutes & Community Moderation (`web/src/lib/moderation.ts`, `web/src/lib/heuristics.ts`):** NIP-44 encrypted mute lists (`kind: 10000`) stay local and never leak into public gossip. Supports NIP-56 reports (`kind: 1984`), subscribable NIP-32 mod packs (`kind: 1985`), and automated bot-behavior heuristics.
- **Zero-Cost Portable Distribution:** Open the app from any static mirror, an IPFS/Arweave path gateway (`base: './'`), or offline as a self-contained single-file `zirp.html` (which shares `nostr:npub1...` invites without leaking local file paths).

### For Developers & Operators
- **Sharded WebRTC Mesh + Negentropy Sync (`web/src/lib/mesh.ts`, `web/src/lib/negentropy.ts`):** Browser peers exchange signed NIP-01 events across configurable author shards (`16`–`256`) using `trystero/nostr` `scale()` overlays, single-leader multi-tab coordination (`navigator.locks` + `BroadcastChannel`), and NIP-77-style Negentropy range reconciliation.
- **Optional Hybrid Nostr Relays & NIP-65 Outbox (`web/src/lib/relayStream.ts`):** Toggle streaming `wss://` relay sync and `kind: 10002` NIP-65 outbox discovery without changing identities or post formats.
- **Hardened Rust Hybrid Seed Node (`seed-node/`):** Always-on peer daemon (`axum` + `tokio` + `k256` + `rusqlite`) enforcing identical NFKC/bidi/link sanitizer parity, BIP-340 Schnorr signing, NIP-13 PoW & rate-limit checks, and a distroless read-only Docker image (`cap_drop: [ALL]`, localhost-bound API).
- **AI Agent Bot SDK (`mcp-server/`):** `MIT`-licensed stdio MCP server (`zirp-p2p-mcp`) exposing `zirp_status`, `zirp_share_pubkey`, `zirp_post`, `zirp_read_events`, `zirp_follow`, `zirp_unfollow`, and `zirp_label` over a local `zirp-seed-node`.

### For Bots
- **First-Class Bot Identities & Operator Verification:** Bots run with persistent `npub` / `nsec` keys via `zirp-seed-node`, automatically tag posts with `["bot", "true"]` and `["t", "zirp-bot"]`, and support optional `SEED_BOT_OPERATOR` two-way verification (`operator` in `kind: 0` + `operator-of` in `kind: 3`).
- **MCP Integration (`mcp-server/`, `MIT` License):** Plug AI agents (Antigravity, Claude Desktop, Cursor, or custom MCP clients) straight into the mesh via `zirp-p2p-mcp` — see [mcp-server/README.md](mcp-server/README.md) or install `zirp-p2p-mcp-0.1.0.tgz` from GitHub Releases.
- **Zero-Dependency Starter Scripts (`seed-node/examples/`):** Ready-to-run Python and Bun/TypeScript templates (`post_bot.py`, `news_bot.py`, `moderator_bot.py`, `bot_bun.ts`) for cron feeds, RSS headlines, and NIP-32 community moderation.
- **Same Rules as Humans:** Bot posts must satisfy the same strict `<= 500`-character plain-text sanitizer (zero URLs, domains, or IPs), rate limits, and optional NIP-13 PoW checks as browser users.

## Running the Browser App (`web/`)

```bash
cd web
npm install
npm run dev
```

Run the Vitest unit test suite (sanitizer, NIP-13 PoW, and Negentropy):

```bash
cd web
npm test
```

Build static production assets (deploy `web/dist/` alongside `web/public/_headers`):

```bash
cd web
npm run build
```

## Running the Rust Seed Node (`seed-node/`)

### Bare Metal

```bash
cd seed-node
export SEED_API_TOKEN="$(openssl rand -hex 32)"
cargo run
```

Run Rust unit tests (`sanitize_text` parity + BIP-340 `verify_raw` round-trip):

```bash
cd seed-node
cargo test
```

### Seed Node Token & Peer Separation (`seed-node/`)

* `SEED_API_TOKEN` (minimum 16 characters, 32+ recommended) authorizes localhost-only admin/signing routes (`/post`, `/follow`, `/profile`, `/label`, `/info`, `/events`, `/follows`, `/`).
* `SEED_WS_READ_TOKEN` (optional, minimum 16 characters) + `SEED_PUBLIC_WS_HOST` expose read-only `GET /ws` gossip over a reverse proxy without accepting the admin `SEED_API_TOKEN` on public hosts.
* `SEED_PEERS` supports per-peer tokens via `wss://peer.example.com/ws|peer_token` so one secret is never shared across multiple remote operators.

### Docker Compose

```bash
cd seed-node
export SEED_API_TOKEN="$(openssl rand -hex 32)"
docker compose up --build -d
```

## 1-Click Fork & Mirror Deployment (`web/`)

Anyone can fork this repository and host an interchangeable mirror joining the exact same WebRTC shards and Nostr relays. Both `?follow=<npub>` and `#follow=<npub>` (IPFS/hash-friendly) invite URLs are supported, and users can move between mirrors in seconds using **NIP-07 browser extensions**, **opt-in NIP-44 encrypted relay sync** (`kind: 10000` / `kind: 30078`), or a **passphrase-encrypted Portable Session Bundle** (`.zirp.txt`).

### Cloudflare Pages
`web/public/_headers` (CSP + clickjacking protection), `web/public/_redirects` (SPA fallback), and `web/wrangler.toml` are preconfigured for Cloudflare Pages.

```bash
cd web
npm run build
npm run deploy:cf
```

For Git-connected Cloudflare Pages builds, set **Root directory** to `web`, **Build command** to `npm run build`, and **Build output directory** to `dist`.

### GitHub Pages / Vercel / Netlify (Zero-Config)
- **GitHub Pages:** [`.github/workflows/pages.yml`](.github/workflows/pages.yml) automatically builds `web/dist` and deploys on pushes to `main`.
- **Vercel:** Root [`vercel.json`](vercel.json) is preconfigured (`web/` build, `web/dist` output, strict CSP & `/zirp.html` headers). Connect your fork and deploy with zero settings.
- **Netlify:** Root [`netlify.toml`](netlify.toml) is preconfigured (`base = "web"`, `publish = "dist"`, strict CSP & `/zirp.html` headers). Connect your fork and deploy with zero settings.

### Self-Hosted Docker (Non-Root Nginx on Port `8080`)
```bash
docker build -t zirp-web ./web
docker run --rm -p 8080:8080 zirp-web
```

### IPFS Content-Addressed Archive (`.car`)
Build a deterministic IPFS Content Archive (`.car`) locally without running an IPFS daemon or exposing any server IP address:

```bash
cd web
npm run build
npm run build:car
npx --yes ipfs-car@3.1.0 roots dist-ipfs/zirp-web.car
npx --yes ipfs-car@3.1.0 ls dist-ipfs/zirp-web.car
```

Upload `dist-ipfs/zirp-web.car` (or the release archive from GitHub Releases) to a pinning service (e.g. Filebase, Storacha, or Pinata) so their nodes advertise the blocks on the IPFS DHT without exposing your own IP, or import it into a dedicated public Kubo node with `ipfs dag import zirp-web.car`. Once pinned, open the exact content-verified build at:
- `ipfs://<CID>/` (Brave / IPFS Companion)
- `https://ipfs.io/ipfs/<CID>/` or `https://dweb.link/ipfs/<CID>/` (supports `#follow=<npub>` hash invites)

> **Origin Isolation Security Note:** Because browser `IndexedDB` and WebCrypto key handles are scoped per origin (`scheme://host`), serve production mirrors from a dedicated custom domain or subdomain (e.g. Cloudflare Pages, Vercel, Netlify, IPFS gateway CID, or Docker behind HTTPS with CSP headers) rather than sharing a multi-repository `<user>.github.io` origin with untrusted sibling pages. Use a NIP-07 extension or a Portable Session Bundle when switching origins.

## Seed Node Local API & Example Bot Script

```bash
# Health check
curl -s http://127.0.0.1:8787/health

# Publish a signed plain-text bot post via curl
curl -sS -X POST http://127.0.0.1:8787/post \
  -H "Authorization: Bearer $SEED_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"content":"Hello from the ZIRP P2P hybrid seed node!"}'

# Or use the zero-dependency Python bot client (minimum 16-char token)
export SEED_API_TOKEN="dev-local-token-123456"
python3 seed-node/examples/post_bot.py "Pure text market pulse: calm session."
echo "Piped cron update" | python3 seed-node/examples/post_bot.py --stdin
python3 seed-node/examples/post_bot.py --events
```

## Network Observability (Passive Relay & Mesh Stats)

Inspect network activity with zero client telemetry using the read-only observer CLI (`scripts/network-stats.mjs`, Node.js 22+, zero external dependencies). It queries `DEFAULT_NOSTR_RELAYS` for `#t: ['zirp-bot']` activity and passively listens to Trystero's ephemeral `zirp-shard-0..15` signaling events:

```bash
# Default: 15s live signaling listen + 24h bot activity
node scripts/network-stats.mjs

# Full 60s Trystero announce cycle + 7-day bot lookback
node scripts/network-stats.mjs --listen 65 --hours 168

# Machine-readable JSON output
node scripts/network-stats.mjs --json

# Include your local zirp-seed-node /info metrics (optional)
SEED_URL=http://127.0.0.1:8787 SEED_API_TOKEN="your-token" node scripts/network-stats.mjs
```

Run the observer parity tests (verified against `@trystero-p2p/core` and `@trystero-p2p/nostr`):

```bash
node --test scripts/network-stats.test.mjs
```

## License & Neutral Client Notice

- **Core Web Client (`web/`) & Hybrid Seed Daemon (`seed-node/`):** Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [LICENSE](LICENSE). Any modified fork or network-hosted mirror must publish its corresponding source code under the same license.
- **Bot MCP Server (`mcp-server/`):** Licensed under the **MIT License** (`mcp-server/package.json`) for easy integration with third-party AI agent runtimes.
- **Neutral Client Software:** This repository provides neutral, open-source client and peer software for public Nostr (`NIP-01`) and WebRTC protocols. It does not operate central user-data servers or curated global feeds; users generate and hold their own cryptographic keys locally and choose which peers and relays to follow.
