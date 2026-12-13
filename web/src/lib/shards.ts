export const DEFAULT_SHARD_COUNT = 4;

export const DEFAULT_NOSTR_RELAYS = [
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.nostr.band',
  'wss://relay.snort.social',
  'wss://nostr.wine',
];

export const DEFAULT_ICE_SERVERS: RTCIceServer[] = [
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:stun.miwifi.com:3478' },
  { urls: 'stun:stun.qq.com:3478' },
  { urls: 'stun:stun.nextcloud.com:443' },
  { urls: 'stun:stun.l.google.com:19302' },
];

const ICE_URL_RE = /^(?:stuns?|turns?):[^\s|]+$/i;

/**
 * Parses newline-delimited STUN/TURN entries:
 *   stun:host:port
 *   turns:host:443 | username | credential
 * Returns DEFAULT_ICE_SERVERS when no valid entries are provided.
 */
export function parseIceServersInput(raw: string): RTCIceServer[] {
  const parsed: RTCIceServer[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const parts = line.split('|').map((p) => p.trim());
    const url = parts[0];
    if (!url || !ICE_URL_RE.test(url)) continue;

    const entry: RTCIceServer = { urls: url };
    if (parts[1]) entry.username = parts[1];
    if (parts[2]) entry.credential = parts[2];
    parsed.push(entry);
  }
  return parsed.length > 0 ? parsed : DEFAULT_ICE_SERVERS;
}

/**
 * Deterministic shard index for an author pubkey to prevent room explosion.
 * Phase 1 joins the primary lobby shard ('shard-0') by default so early peers
 * discover each other immediately; Phase 2 expands across shards 0..K-1.
 */
export function getAuthorShard(pubkey: string, shardCount = DEFAULT_SHARD_COUNT): string {
  let hash = 0;
  for (let i = 0; i < pubkey.length; i++) {
    hash = (hash * 31 + pubkey.charCodeAt(i)) >>> 0;
  }
  return `tweeter-shard-${hash % shardCount}`;
}

export const GLOBAL_LOBBY_SHARD = 'tweeter-lobby-v1';
