# Project Tweeter — Scalability Architecture & Influencer Relay Guide

## 1. Current Scaling Architecture (Implemented Today)

Project Tweeter currently combines a bounded browser WebRTC mesh with optional Nostr WebSocket relay mirroring:

* **Configurable Deterministic Author Shards (`web/src/lib/shards.ts`):** Every author `pubkey` hashes into `16`, `64`, `128`, or `256` deterministic topic shards (`DEFAULT_SHARD_COUNT = 16`, configurable under **Safety → Advanced / Network**), splitting traffic across rooms instead of crowding every user into a single global lobby.
* **Trystero `0.27.0` `scale()` Overlay + Tab Connection Caps (`web/src/lib/mesh.ts`, `web/src/lib/overlay.ts`):**
  * `scale({ maxDirectPeers: 8 })` bounds direct WebRTC peer connections inside each shard at the transport layer and routes across hops as rooms grow.
  * `MAX_ACTIVE_SHARDS = 8` limits how many shards any single browser tab joins (prioritizing your own shard first, then shards with the most followed accounts), or `1` shard in **Relay-First / WebRTC-Assist** mode.
  * `MAX_TOTAL_PEERS = 24` and `GOSSIP_FANOUT = 6` cap total active sync neighbors and per-batch forwarding fanout.
  * Negentropy (`NIP-77`) range reconciliation + `event.id` deduplication prevent gossip loops.
* **Streaming Hybrid Nostr Relay Sync & NIP-65 Outbox Routing (`web/src/lib/relayStream.ts`):** Off by default. When enabled under **Safety → Advanced / Network**, the browser opens persistent streaming WebSocket `REQ` subscriptions (`RelayStreamManager`) with exponential backoff, chunks `authors` filters cleanly past 50 follows (`chunkAuthors`), discovers followed creators' dedicated `kind: 10002` NIP-65 write relays (scoped strictly to the advertising author(s)), and lets creators sign and publish their own `kind: 10002` relay list directly in the UI. Private mute lists (`kind: 10000`) are never sent to relays.

---

## 2. Realistic Scale Ceilings (Pure WebRTC vs. Hybrid Relays)

### Can pure WebRTC alone scale to 500K users and 100K-follower influencers?

**No.** Even with `trystero@0.27.0`'s `scale()` and 16 shards, pure browser-to-browser WebRTC is realistically suited for **dozens to a few hundred concurrent peers per shard** (roughly **hundreds to a few thousand concurrent active users** across the app), not 100K simultaneous followers in one room.

Why pure WebRTC hits a ceiling at that scale:
1. **Signaling & churn bottleneck:** At 500K total users (for example, ~50K online at once) spread across 16 shards, ~3,000+ tabs hit the same signaling topic simultaneously. Free public Nostr relays rate-limit rapid signaling bursts (just as `nos.lol` rate-limits rapid publishes).
2. **`scale()` room limits:** Trystero's `scale()` overlay maintains routing tables and peer descriptors across the room—it is designed for tens to a few hundred simultaneous participants per room, not 100K concurrent tabs churning in and out.

### Can the Tweeter + Nostr architecture reach 500K users and 100K-follower influencers?

**Yes — with Hybrid Nostr WebSocket Relays + NIP-65 Outbox routing**, at a fraction of traditional social-media infrastructure costs because Tweeter posts are strictly plain text (`<= 500` characters, `< 1 KB` JSON events, zero media files).

---

## 3. Two-Tier Target Architecture (500K Users / 100K Followers)

Because every Tweeter post, profile, follow, repost, report, and mod label is a standard signed **Nostr NIP-01** event, high-follower accounts do not need 100K browsers to negotiate WebRTC handshakes with each other:

1. **Broadcast Tier (Nostr WebSocket Relays + NIP-65 Outbox):**
   * A single open-source **`strfry`** Nostr relay running on a \$20–\$40/month VPS can handle **50K–100K concurrent WebSocket connections** for tiny plain-text JSON events.
   * With **NIP-65 (`kind: 10002` relay lists)**, an influencer with 100K followers publishes which relay carries their feed, so followers read directly from that dedicated/community relay without overloading shared public relays.
2. **P2P Resilience Tier (WebRTC `scale()` + Higher Shard Count):**
   * WebRTC remains active for direct peer-to-peer sync, local/offline resilience, and censorship resistance (increasing `DEFAULT_SHARD_COUNT` from `16` to `64–256` as the active user base grows).

---

## 4. Scaling Architecture Implemented Today

All four scaling upgrades for moving from thousands to 500K+ users and 100K-follower influencers are wired into the browser client:

1. **Persistent Streaming WebSockets (`RelayStreamManager`):** Maintains open `REQ` subscriptions across active `wss://` relays with jittered exponential backoff and 16 KB frame enforcement, alongside `chunkAuthors(..., 50)` for accounts following >50 authors.
2. **NIP-65 Outbox Routing (`kind: 10002`):** Creators sign and broadcast their relay list in **Safety → Advanced / Network**, and followers automatically route author-scoped subscriptions to those relays.
3. **Relay-First / WebRTC-Assist Mode (`relayFirstMode`):** Constrains WebRTC shard joins to the user's own shard while relying on streaming relays for high-fanout creator feeds, preventing signaling storms.
4. **Configurable Shard Expansion (`16` / `64` / `128` / `256`):** Selectable in **Safety → Advanced / Network** via `shardCount` so communities can widen topic sharding as concurrent peer density grows.

**Bottom line:** The cryptographic data model (signed Nostr NIP-01 events) and streaming relay + sharded WebRTC transports are ready for 500K+ user workloads without database or post-format rewrites.

---

## 5. How an Influencer or Community Sets Up a Relay Today

Because Project Tweeter runs with zero central servers, high-volume creators or communities can host their own relay in ~10 minutes:

1. **Deploy a standard Nostr relay on a VPS** (e.g., \$5–\$40/month on DigitalOcean, AWS, GCP, Oracle, or Hetzner):
   * Run **`strfry`** (C++, ultra-high concurrency) or **`nostr-rs-relay`** (Rust) via Docker.
   * Put **Caddy** or **Nginx** in front with automatic Let's Encrypt TLS so the endpoint is served over **`wss://relay.yourdomain.com`** (HTTPS/WSS is required by browsers).
2. **Configure Project Tweeter (Creator / Influencer):**
   * Open **Safety → Advanced / Network (Signaling & STUN / TURN)**.
   * Enable **Hybrid Nostr relay sync** (and optionally **Relay-First / WebRTC-Assist mode**).
   * Enter `wss://relay.yourdomain.com` in the **NIP-65 Outbox Relay List (`kind: 10002`)** editor and click **Sign & Publish NIP-65 Relay List**.
3. **Follower Discovery (Automatic via NIP-65):**
   * Followers with **Hybrid Nostr relay sync** enabled automatically discover `wss://relay.yourdomain.com` from your signed `kind: 10002` event and subscribe to your posts there without manual URL configuration.
