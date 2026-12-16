# ZIRP P2P

A serverless, browser-first, strictly text-only microblogging network built on Nostr NIP-01 events, sharded WebRTC gossip, Negentropy set reconciliation, a 2-hop Web of Trust, and a hardened Rust hybrid seed node.

## Architecture Overview (All 4 Phases)

### Phase 1 — Local-First SPA & Cryptographic Identity (`web/`)
- **Client Stack:** React, TypeScript, Tailwind CSS, and Vite backed by `IndexedDB` (`Dexie`) with all-kind LRU eviction (`runLruEviction`).
- **Worker Key Isolation:** Local `secp256k1` signing and NIP-44 mute-list encryption/decryption run inside `web/src/worker/crypto.worker.ts`, keeping raw key bytes off the main UI thread (with optional NIP-07 `window.nostr` support, 20-second auto-hide on revealed `nsec`, and a ZIRP P2P-specific domain-separated 12-word BIP-39 recovery phrase—export `nsec` separately for third-party Nostr apps).
- **Hardening & Sanitization:** Strict `<meta>` CSP (`form-action 'none'`) paired with HTTP security headers in `web/public/_headers` (`frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`). `web/src/lib/sanitizer.ts` enforces a 4,096-byte pre-NFKC cap, NFKC normalization, Unicode control/bidi rejection, and strict link/IPv4/IPv6/domain blocking.

### Phase 2 — Sharded WebRTC Mesh & Negentropy Sync (`web/src/lib/mesh.ts`, `web/src/lib/negentropy.ts`)
- **P2P Gossip:** Browser peers exchange signed NIP-01 events over sharded `trystero/nostr` WebRTC DataChannels with `navigator.locks` + `BroadcastChannel` (`eventId`-only) single-leader tab coordination.
- **Negentropy Set Reconciliation:** NIP-77-style range sync using modular $2^{256}$ `BigInt` fingerprints, `(created_at, id)` midpoint bisection, and tight `[sliceMin, sliceMax]` IndexedDB slice queries.

### Phase 3 — Anti-Sybil Web of Trust & Moderation (`web/src/worker/crypto.worker.ts`, `web/src/lib/moderation.ts`)
- **2-Hop WoT (`kind: 3`):** Indexes `hop = 1` from your pubkey and `hop = 2` strictly from verified `hop = 1` authors, automatically pruning orphaned edges on unfollow.
- **Pre-Verification DoS Defense:** Ingestion checks `validateEventEnvelope`, a 30k-entry in-memory `seenIds` ring buffer, and blacklists before running Schnorr verification, plus dual-timestamp rate limits and NIP-13 PoW gating.
- **Private Moderation & Heuristics:** Self-authored NIP-44 encrypted mute lists (`kind: 10000`) stay inside `crypto.worker.ts` and are excluded from public gossip. Includes NIP-56 reporting (`kind: 1984`), NIP-32 subscribable mod packs (`kind: 1985`), and 24/7 no-sleep / sub-human reply latency heuristics.

### Phase 4 — Hardened Rust Hybrid Seed Node (`seed-node/`)
- **Daemon:** `axum` + `tokio` + `k256` service signing NIP-01 `kind: 1` bot events via BIP-340 `SigningKey::sign_raw` with 32-byte OS auxiliary randomness and 1:1 NFKC/bidi/IPv4/domain sanitizer parity.
- **Container Hardening:** Distroless non-root image (`65532:65532`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and host port mapping pinned strictly to `127.0.0.1:8787:8787`.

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

## Cloudflare Pages Deployment (`web/`)

`web/public/_headers` (CSP + clickjacking protection), `web/public/_redirects` (SPA fallback), and `web/wrangler.toml` are preconfigured for Cloudflare Pages.

```bash
cd web
npm run build
npm run deploy:cf
```

For Git-connected Cloudflare Pages builds, set **Root directory** to `web`, **Build command** to `npm run build`, and **Build output directory** to `dist`.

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

## License & Neutral Client Notice

- **Core Web Client (`web/`) & Hybrid Seed Daemon (`seed-node/`):** Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [LICENSE](LICENSE). Any modified fork or network-hosted mirror must publish its corresponding source code under the same license.
- **Bot MCP Server (`mcp-server/`):** Licensed under the **MIT License** (`mcp-server/package.json`) for easy integration with third-party AI agent runtimes.
- **Neutral Client Software:** This repository provides neutral, open-source client and peer software for public Nostr (`NIP-01`) and WebRTC protocols. It does not operate central user-data servers or curated global feeds; users generate and hold their own cryptographic keys locally and choose which peers and relays to follow.
