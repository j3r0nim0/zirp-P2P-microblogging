# Technical Specification: Serverless P2P Text-Only Microblogging Network (Hybrid Seed + WebRTC Architecture)

## 1. System Overview & Core Invariants

A browser-first, X/Twitter-style microblogging web application powered by a **hybrid P2P gossip mesh**—combining **WebRTC** for zero-install browser clients with an **Iroh (QUIC/UDP)** backbone for always-on headless seed peers and bots—and **Nostr-compatible signed JSON events**. Users follow profiles 1-way, cache signed text locally in their browsers, and forward posts to mutual peers so content stays available even when authors go offline.

### Non-Negotiable Invariants
* **Strictly Text-Only (Zero Media Liability):** Maximum 500 UTF-8 characters per post. Zero image/video/file uploads, zero media embeds, and zero clickable hyperlinks.
* **Zero Central Content Database:** No central server owns or stores user posts, profiles, or social graphs. Content lives in users' local browser storage (`IndexedDB`) and community-run seed caches, propagating peer-to-peer over end-to-end encrypted channels.
* **Cryptographic Authorship:** Every post, repost, reply, mute list, and report is signed locally with the author's keypair (`secp256k1` / Schnorr, Nostr NIP-01 compatible) so peers can verify authenticity across multi-hop forwards.
* **Client-Enforced Inbound Moderation:** Every peer (browser or seed node) acts as a local firewall—refusing to store, render, or relay content from blacklisted keys, flagged spam, or malformed payloads.

---

## 2. Hybrid Network & Transport Layer

Browsers cannot open raw UDP sockets from inside the sandbox, making WebRTC the only browser API capable of direct UDP hole-punching. Meanwhile, native/server environments can leverage QUIC/UDP directly via Iroh. This architecture pairs both transports cleanly:

### 2.1 Browser Layer (WebRTC via Trystero)
* **Signaling & Peer Discovery:** Use **Trystero** (`trystero` / `@trystero-p2p/nostr`) to decouple WebRTC signaling from the application layer:
  * **Default (Zero-Backend) Mode:** Peers discover each other via public Nostr relays (default redundancy: 5 relays). Relays only see SHA-256 hashed shard topics and AES-256-GCM encrypted SDP/ICE handshakes—never plaintext posts or social graphs.
  * **Fallback / Production Mode:** Swap to a self-hosted stateless WebSocket relay (`@trystero-p2p/ws-relay`) via a single import change if public Nostr relays rate-limit signaling bursts.
* **Sharded Gossip Rings (Avoiding Room Explosion):** Instead of opening one room per followed author (which triggers Nostr relay subscription caps and exhausts browser sockets), hash author `pubkey`s into a fixed set of **4–8 deterministic topic shards** (plus optional community lobby shards) and filter/sync specific followed `pubkey`s inside those shared `RTCDataChannel`s.
* **Bounded Mesh Overlay:** Use Trystero's `scale()` multi-ring gossip plugin to cap direct `RTCPeerConnection` sockets per browser tab at ~6–10 peers.

### 2.2 Seed-Peer & Bot Backbone (Iroh over QUIC/UDP)
* **Server-to-Server Gossip:** Always-on headless seed nodes and bots connect to each other over **Iroh (`iroh-gossip` over QUIC/UDP)**—providing ~90% direct UDP hole-punching, 0-RTT reconnects, automatic relay fallback, and resilient epidemic broadcast without SDP/ICE overhead.
* **Dual-Stack NAT Bridge:** Each hybrid seed node also runs a WebRTC stack (`str0m` or `webrtc-rs`), joining the same sharded WebRTC rooms as browsers. Because seed nodes have public IPs, browsers behind symmetric NATs or strict corporate/mobile firewalls can dial them directly without a TURN server.
* **Transport vs. Content Key Separation:** Iroh mandates **Ed25519** endpoint IDs for QUIC transport, while Nostr NIP-01 uses **secp256k1** (Schnorr) for content. Seed nodes keep these cleanly separated: Ed25519 for peer-to-peer transport identity, and `secp256k1` for signing/verifying Nostr events.

### 2.3 Privacy Note on WebRTC IPs
Direct browser-to-browser WebRTC exposes peers' public IP addresses via ICE candidates. This is an inherent trade-off of serverless browser P2P and should be documented clearly in the UI; users requiring IP anonymity can route through a VPN or connect strictly via seed/relay bridges.

---

## 3. Identity, Data Model & Hardened Sanitization

### 3.1 Identity & Key Management
* Generated client-side on first launch (exportable as a 12-word mnemonic or `nsec` key). No emails, phone numbers, or OAuth logins.
* **No `localStorage`:** Never store private keys in `localStorage`. Store keys in `IndexedDB` encrypted with a non-extractable Web Crypto `CryptoKey` (or passkey/PRF-derived key where supported).
* **NIP-07 Support:** Support optional `window.nostr` browser extensions (e.g., Alby, nos2x) so power users can sign events without exposing their raw `nsec` to the web app.

### 3.2 Event Schema (Nostr NIP-01 Compatible)
All messages transmitted over `RTCDataChannel` and `iroh-gossip` follow standard signed JSON event structures:

| Event `kind` | NIP | Purpose |
| :--- | :--- | :--- |
| `0` | NIP-01 | Profile metadata (display name, short text bio, optional `"bot": true` & `"operator"` — no avatar URLs) |
| `1` | NIP-01 | Short text post / reply (uses `e` and `p` tags for threading; optional `["bot", "true"]` fast-path tag) |
| `3` | NIP-02 | 1-way Follow List (`p` tags of followed `pubkey`s; optional `"operator-of"` marker for claimed bots) |
| `6` | NIP-18 | Repost / Quote-post referencing an existing `kind: 1` event ID |
| `1984` | NIP-56 | Decentralized Report signal (`p`/`e` tag + report category) |
| `1985` | NIP-32 | Community Moderator Label (`L` namespace + `l` label) |
| `10000` | NIP-51 | Personal Inbound Mute/Blacklist (private entries NIP-44 self-encrypted) |

* **Replaceable Event Conflict Resolution:** For replaceable events (`kind: 0`, `3`, `10000`), clients only overwrite locally stored state when `incoming.created_at > stored.created_at` (tie-breaking on lowest lexical `id`). This prevents malicious peers from replaying outdated follow or mute lists.

### 3.3 Hardened Text Sanitizer (Enforced on Send & Receive)
Before signing *or* accepting any `kind: 0` or `kind: 1` event from a peer, the worker executes a deterministic validation pipeline:
1. **Unicode Normalization & Control Filtering:** Apply **Unicode NFKC normalization** first. Reject any event containing bidirectional override characters (`U+202E`, etc.), control characters, or non-emoji zero-width obfuscation characters.
2. **Length Check:** Reject if UTF-8 byte/char length exceeds 500 characters.
3. **Link & Pointer Stripping:** Reject any event containing `http://`, `https://`, `magnet:`, `ipfs://`, `.onion`, `www.`, or common obfuscated URL patterns (e.g., `[dot]`, `(dot)`).
4. **Inert Rendering Defense-in-Depth:** Always render post bodies strictly as plain text nodes (`textContent`, never `innerHTML`) so any obfuscated string that slips past pattern matching remains completely non-clickable and inert.
5. **Clock Skew & Signature Check:** Reject events with `created_at` more than **+5 minutes** in the future. Verify the Schnorr signature matches `id` and `pubkey`.

---

## 4. Gossip Replication, Sync & Offline Caching Protocol

### 4.1 Web Worker & Multi-Tab Coordination
* **Off-Main-Thread Pipeline:** Run `trystero`, `nostr-tools` signature verification, NIP-13 PoW mining, sanitizer checks, and `dexie` writes inside a **Dedicated Web Worker** so burst syncs never freeze UI scrolling.
* **Single Leader Tab:** Use `BroadcastChannel` + the Web Locks API (`navigator.locks`) to elect one leader tab per browser profile to hold active WebRTC sockets and run sync; secondary tabs passively read reactive updates from `IndexedDB`.

### 4.2 Local Storage
* **Browsers (`IndexedDB` via `dexie`):**
  * `events`: Verified signed events, indexed by `(pubkey, created_at)` and `id`, storing local `received_at`.
  * `follows`: 1-hop and 2-hop social graph edges.
  * `blacklist`: Local inbound blocklist (`pubkey`s, event IDs, keywords).
  * `peer_scores`: Local reputation table tracking connected WebRTC peers.
* **Hybrid Seed Nodes (`SQLite` / `LMDB`):** Same schema with configurable disk caps (default 250 MB–1 GB).

### 4.3 Sync Handshake (Negentropy / NIP-77)
When two peers establish a connection (WebRTC `RTCDataChannel` or Iroh stream):
1. **Set Reconciliation:** Run **Negentropy (NIP-77)** range-based set reconciliation over `(created_at, id)` tuples for the active shard/window. This reconciles thousands of 1-hop, 2-hop, and reply events in 1–2 round trips with logarithmic bandwidth, fitting cleanly inside WebRTC's 16 KB message chunk limit.
2. **Validate & Forward:** Incoming events pass through the full sanitizer, rate-limit, signature, and inbound blacklist pipeline before being written to storage and gossipped to other connected peers.

### 4.4 Storage & Retention Bounds
* **2-Hop Cache Rule:** Browser clients cache and forward posts from **1-hop** (direct follows) and **2-hop** (friends-of-friends) authors.
* **LRU Eviction:** Configurable local cap (default **50 MB** or **30 days** of text, ~100,000 posts). Oldest 2-hop posts are evicted first.

---

## 5. Moderation, Inbound Blacklisting & Reporting Engine

### Layer 1: Personal Inbound Blacklisting (100% Local)
Managed via a replaceable `kind: 10000` (NIP-51) list:
* **Gossip Drop:** Silently drop any incoming event signed by a blacklisted `pubkey`, referencing a muted thread (`e`), or matching a muted keyword (`word`)—never store or forward.
* **Privacy:** Personal blocks are stored inside the `kind: 10000` `content` field using **NIP-44 self-encryption** so users can sync their blocklist across devices without publicly exposing who they muted.

### Layer 2: Web of Trust (WoT) Consensus Filtering
Clients consume `kind: 1984` (NIP-56) reports and public mute tags from their follow graph:
* **Report Categories:** `spam`, `illegal`, `nudity`, `profanity`, `impersonation`, `malware`, `unlabeled-bot`, `other`.
* **Local Threshold Rule (User-Configurable):** e.g., *"If 3+ direct follows (or 10+ 2-hop peers) report a `pubkey` or event, automatically hide it and stop relaying its packets."*
* Sybil botnets have zero effect because unfollowed keys carry `0` weight in the local trust graph.

### Layer 3: Subscribable Community Mod Packs (NIP-32)
* Users can subscribe to 1–3 trusted volunteer moderator `pubkey`s.
* Moderators publish signed `kind: 1985` label events targeting abusive `pubkey`s or posts.
* Subscribers' clients automatically quarantine labeled content in real time; unfollowing a moderator instantly reverses their labels.

### Layer 4: Peer Scoring & Auto-Disconnect
* Every active WebRTC/Iroh peer starts with a neutral score.
* Sending invalid signatures, link-spam, future-dated timestamps, or repeatedly pushing locally blacklisted `pubkey`s deducts points. Peers dropping below threshold are disconnected and temporarily rate-limited.

---

## 6. Opt-In Bot Layer & Hybrid Seed Node Architecture

This layer keeps the main timeline human-first while letting headless bots and community hosts double as always-on hybrid seed peers.

### 6.1 Identity, Metadata & Cryptographic Claiming
* **Bot Profile (`kind: 0`):**
  ```json
  {
    "name": "MarketPulseBot",
    "about": "Hourly macro & crypto text summaries. Automated.",
    "bot": true,
    "operator": "<optional_human_pubkey_hex>"
  }
  ```
* **Fast-Path Post Tagging (`kind: 1`):** Bots append a `["bot", "true"]` tag to every `kind: 1` event so receiving peers can filter or route bot posts immediately at the gossip layer without waiting to fetch `kind: 0`.
* **Two-Way Operator Claim (Zero Central Verification):** To prove a bot is run by a specific human, the human's `kind: 3` follow list (or a dedicated `kind: 30000` list) includes the bot's `pubkey` with an `"operator-of"` marker, and the bot's `kind: 0` points back to the human's `pubkey`. Clients display a verified `Operated by @Human` badge only when both signatures match.

### 6.2 Bot Admission & Rate-Limiting Rules

| Condition | Admission & Relaying Rule |
| :--- | :--- |
| **Followed Bot (1-Hop)** | Accepted and relayed normally with zero PoW friction. |
| **Vouched Bot (2-Hop)** | Accepted if the bot's `operator` is in your 1-hop follow graph, subject to a per-pubkey rate cap (e.g., max 10 posts/hour). |
| **Unfollowed / Unvouched Bot** | Requires elevated **NIP-13 Proof-of-Work** (20–22 leading zero bits) AND is dropped by default unless the user explicitly enables bot discovery. |
| **Strict Sanitizer** | Identical non-negotiable rules as humans: max 500 UTF-8 chars, zero links, zero obfuscated URLs. |

### 6.3 Hybrid Seed Daemon & Local Bot Interface
Headless bots do **not** use a browser frontend. Instead, a single reusable **Hybrid Seed Daemon** (Rust binary / Docker image) serves both community seed hosts and bot builders:
* **Dual-Stack Networking:** Joins the **Iroh (`iroh-gossip` over QUIC/UDP)** backbone to sync rapidly with other seed nodes and bridges into browser **WebRTC** shards to serve tabs and assist NAT traversal.
* **Local Bot API (`127.0.0.1:8787`):** Exposes a localhost-only HTTP/WebSocket API (e.g., `POST /post`, `WS /events`) so developers can write bots in any language (Python LLM agents, Bun/Node cron jobs, CLI scripts) without implementing P2P networking or signing.
* **Optional Operator Dashboard:** Optionally serves a minimal, read-only localhost status page showing connected Iroh peers, bridged WebRTC browsers, cache usage, and rate-limit drops.
* **Who Runs Seed Peers:** (1) Bot operators running AI/utility feeds, (2) community hosts/creators on \$4–\$5/mo VPSs or home boxes, (3) 1–3 lightweight project bootstrap seeds on Day 1 (untrusted, removable once community seeds exist), and (4) optional volunteer desktop tray peers.

### 6.4 Frontend UI & Inbound Bot Controls
* **Human-First Default:** **"Hide unfollowed bots"** is **ON by default**; unfollowed bots never appear in the Home timeline or replies.
* **Visual Distinction:** Every bot post renders a clear `[BOT]` badge next to the handle (plus the verified operator handle if claimed).
* **Opt-In Discovery:** A separate **Bots** tab lets users browse bots followed by their 1-hop/2-hop trust graph and follow them in one click.
* **1-Click Blacklist:** Blocking a bot adds its `pubkey` to `kind: 10000` (with an optional **"Mute all bots by this operator"** action).

---

## 7. Anti-Sybil, Rate Limiting & Deceptive-Bot Detection

Because account creation is permissionless (local `secp256k1` keypair generation with zero PII), defense focuses on **gossip admission, rate limiting, and post-onboarding behavioral detection**.

### 7.1 Two-Layer Rate Limiting (Gossip Sanitizer Pipeline)
Enforced deterministically on every receiving client. Exceeding any cap results in silent packet drops—never written to storage and never forwarded.

* **Per-Pubkey Token Bucket (Human Accounts):**
  * **Hourly Cap:** Max `5` `kind: 1` posts per rolling 60-minute window.
  * **Daily Cap:** Max `30` `kind: 1` posts per rolling 24-hour window.
  * **Burst Tolerance:** Max `2` posts within any 60-second window.
  * **Dual-Timestamp Check:** Enforced against **both** event `created_at` and local `received_at` so spammers cannot bypass caps by backdating timestamps.
* **Per-Connection Gossip Cap (Sybil Flood Defense):**
  * **Socket Throughput Cap:** Max `60 events/min` per active connection during normal gossip (higher quota allowed during Negentropy initial sync).
  * **NIP-13 Proof-of-Work Gate:** Any event from an unfollowed `pubkey` (outside 1-hop/2-hop WoT) must carry a valid NIP-13 PoW nonce (`16–20` leading zero bits for humans; `20–22` bits for bots).
  * *Note on IP Scoring:* IP-based colocation penalties are intentionally **omitted** to avoid false-positive throttling of legitimate users behind carrier-grade NAT (CGNAT), corporate/campus Wi-Fi, and VPNs.

### 7.2 Post-Onboarding Deceptive-Bot Detection
1. **Multi-Path Trust Scoring (Web of Trust):** Weight accounts by how many **independent paths** in the 1-hop/2-hop graph point to them rather than a single stray follow. Optional strict mode supports limited vouch quotas (e.g., `3/month`) with trust-score decay if a vouched account is quarantined.
2. **Client-Side Velocity & Behavioral Heuristics:** Passive checks over cached timestamps in `IndexedDB`:
   * **No-Sleep / 24/7 Cadence:** Flag accounts active across >= 22 distinct hourly buckets in 48 hours.
   * **Sub-Human Reply Latency:** Flag accounts repeatedly replying to new posts in under `3–5 seconds` with long-form text (> 150 chars).
   * **Automated Action:** Locally downgrade flagged accounts (collapsed in UI with `Automated activity suspected` notice and excluded from outbound gossip forwarding).
3. **Human Flagging & Community Labeling (`kind: 1984` / `1985`):** Once a `pubkey` hits local consensus (e.g., `3+` trusted 1-hop peers OR `1` subscribed moderator with `L: "bot-detection"`, `l: "unlabeled-bot"`), the client reclassifies it locally as `"bot": true` and stops relaying its events.

### 7.3 Incoming `kind: 1` Enforcement Flow
1. **Format, Clock & Signature Check:** NFKC valid? <= 500 chars? Zero links/obfuscated URLs/bidi overrides? `created_at <= now + 5m`? Valid Schnorr sig? *(Fail -> Drop + penalize peer score)*
2. **Inbound Blacklist Check:** Author in local `kind: 10000` mute list? *(Match -> Drop immediately)*
3. **Rate-Limit Check:** Within per-connection cap AND per-pubkey token bucket (`5/hr`, `30/day`, checked on `created_at` + `received_at`)? *(Fail -> Drop)*
4. **Trust & PoW Check:** In 1-hop/2-hop WoT with sufficient multi-path score, OR carries valid NIP-13 PoW? *(Fail -> Drop)*
5. **Heuristics & Label Check:** Tripped 24/7 velocity heuristic OR flagged `unlabeled-bot` by WoT/mod pack? *(Match -> Quarantine / hide from human feed, do not relay)*
6. **Accept:** Write to local storage, render as inert plain text, and gossip to connected peers.

---

## 8. Frontend Architecture & Phased Build Plan

### 8.1 Tech Stack
* **Browser SPA:** Vite + TypeScript + React (or Svelte) + Tailwind CSS, deployed as static assets (Cloudflare Pages / GitHub Pages / IPFS).
* **Browser Worker & Storage:** Dedicated Web Worker running `trystero`, `nostr-tools`, Negentropy sync, and `dexie` (`IndexedDB`), coordinated across tabs via `BroadcastChannel` + Web Locks.
* **Hybrid Seed Daemon:** Rust (`iroh`, `iroh-gossip`, `str0m` or `webrtc-rs`, `nostr` crate, `sqlx`/SQLite) packaged as a single-binary Docker image with a localhost HTTP/WS Bot API.

### 8.2 Phased Build Plan

| Phase | Deliverable | Exit Criteria |
| :--- | :--- | :--- |
| **Phase 1: Core Mesh, Worker & Bootstrap Seed** | Web Crypto encrypted keypair (+ NIP-07), Web Worker + multi-tab lock, Trystero sharded WebRTC rooms, hardened text sanitizer, `kind: 1` posting, `IndexedDB` cache, X-style timeline, and a minimal Day-1 Hybrid Seed prototype. | Two browsers on different networks (including behind symmetric NAT via the bootstrap seed) sync text posts P2P; a third browser receives Peer 1's post after Peer 1 closes its tab. |
| **Phase 2: Social Graph, Negentropy & Bot UI** | 1-way follow lists (`kind: 3`), profiles (`kind: 0`) with replaceable-event rules, threaded replies, reposts (`kind: 6`), Negentropy (NIP-77) sync, bounded `scale()` overlay, `"bot": true` parsing, `[BOT]` badge, and `"Hide unfollowed bots"` default. | Users follow `pubkey`s via link/QR, reconcile 1-hop + 2-hop feeds efficiently over WebRTC chunks, and see human-first timelines by default. |
| **Phase 3: Moderation, PoW & Anti-Sybil** | Private NIP-44 mute lists (`kind: 10000`), dual-timestamp rate limiting, NIP-13 PoW gate (16–20 bits human / 20–22 bits bot), NIP-56 reporting (`kind: 1984`), WoT auto-quarantine, behavioral velocity heuristics, and subscribable NIP-32 mod packs (`kind: 1985`). | Blacklisted keys and rate-limit violators are dropped in the worker; accounts flagged by 3+ followed peers auto-hide and stop propagating. |
| **Phase 4: Full Hybrid Seed & Bot SDK** | Production Rust Hybrid Seed Daemon (`iroh-gossip` QUIC/UDP backbone + WebRTC bridge + localhost Bot HTTP/WS API + optional status UI), `@trystero-p2p/ws-relay` fallback toggle, and starter Python/Bun bot templates. | Multiple community seed nodes sync over Iroh/UDP, keep browser meshes warm 24/7, and let any developer launch a custom text bot in minutes. |
