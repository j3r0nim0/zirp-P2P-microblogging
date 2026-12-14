# Project Tweeter — Scalability Architecture & Influencer Relay Guide

## 1. Current Scaling Architecture (Implemented Today)

Project Tweeter currently combines a bounded browser WebRTC mesh with optional Nostr WebSocket relay mirroring:

* **16 Deterministic Author Shards (`web/src/lib/shards.ts`):** Every author `pubkey` hashes into one of 16 topic shards (`tweeter-shard-0` through `tweeter-shard-15`, `DEFAULT_SHARD_COUNT = 16`), splitting traffic across rooms instead of crowding every user into a single global lobby.
* **Trystero `0.27.0` `scale()` Overlay + Tab Connection Caps (`web/src/lib/mesh.ts`, `web/src/lib/overlay.ts`):**
  * `scale({ maxDirectPeers: 8 })` bounds direct WebRTC peer connections inside each shard at the transport layer and routes across hops as rooms grow.
  * `MAX_ACTIVE_SHARDS = 8` limits how many shards any single browser tab joins (prioritizing your own shard first, then shards with the most followed accounts).
  * `MAX_TOTAL_PEERS = 24` and `GOSSIP_FANOUT = 6` cap total active sync neighbors and per-batch forwarding fanout.
  * Negentropy (`NIP-77`) range reconciliation + `event.id` deduplication prevent gossip loops.
* **Optional Hybrid Nostr Relay Sync (`enableHybridRelaySync`):** Off by default. When enabled under **Safety → Advanced / Network**, the browser also mirrors signed public events (`kind: 0`, `1`, `3`, `6`) to active `wss://` Nostr relays and polls up to 50 followed human authors alongside `#t: ['tweeter-bot']` feeds and subscribed NIP-32 mod packs (`kind: 1985`). Private mute lists (`kind: 10000`) are never sent to relays.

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

## 4. Engineering Roadmap: From Thousands to 500K Users

Right now, Hybrid Nostr Relay Sync polls relays roughly every 60–85 seconds and queries up to 50 follows per filter. Graduating to 500K users and 100K-follower influencers requires four targeted upgrades (with zero database or post-format rewrite):

1. **Persistent Streaming WebSockets:** Keep open `REQ` subscriptions on active relays for live push delivery instead of opening/closing connections every ~60–85 seconds, and chunk `authors` filters cleanly past 50 follows.
2. **NIP-65 Outbox Routing (`kind: 10002`):** Let users and influencers sign a relay list event (`kind: 10002`) declaring their write relays so followers' clients discover and subscribe to them automatically.
3. **Relay-First / WebRTC-Assist Mode:** Route high-fanout creator timelines primarily over relays while keeping WebRTC for small-group and local-mesh propagation, preventing signaling storms.
4. **Shard Expansion:** Raise `DEFAULT_SHARD_COUNT` (`16` → `64–256`) and adjust `MAX_ACTIVE_SHARDS` as concurrent room sizes grow.

**Bottom line:** The cryptographic data model (signed Nostr NIP-01 events) already scales to 500K+ users; scaling up is a transport upgrade from polling + WebRTC to streaming Nostr relays + NIP-65.

---

## 5. How an Influencer or Community Sets Up a Relay Today

Because Project Tweeter runs with zero central servers, high-volume creators or communities can host their own relay in ~10 minutes:

1. **Deploy a standard Nostr relay on a VPS** (e.g., \$5–\$40/month on DigitalOcean, AWS, GCP, Oracle, or Hetzner):
   * Run **`strfry`** (C++, ultra-high concurrency) or **`nostr-rs-relay`** (Rust) via Docker.
   * Put **Caddy** or **Nginx** in front with automatic Let's Encrypt TLS so the endpoint is served over **`wss://relay.yourdomain.com`** (HTTPS/WSS is required by browsers).
2. **Configure Project Tweeter (Creator / Influencer):**
   * Open **Safety → Advanced / Network (Signaling & STUN / TURN)**.
   * Enable **Hybrid Nostr relay sync (mirror & fetch followed posts via WebSocket relays)** so public posts are written to relays in addition to WebRTC shards.
   * Enable **Use self-hosted WebSocket signaling fallback**, enter `wss://relay.yourdomain.com`, click **Save URL**, and reload the tab.
3. **Share with Followers (Current UX vs. Future NIP-65):**
   * *Today:* Followers who want the influencer's dedicated relay enable **Hybrid Nostr relay sync** and point **Use self-hosted WebSocket signaling fallback** to `wss://relay.yourdomain.com` (or use the shared default public relays).
   * *Planned (NIP-65):* Once `kind: 10002` outbox routing is wired, followers will only need to follow the influencer's `npub`—the app will automatically discover and fetch from the influencer's relay with zero manual settings.
