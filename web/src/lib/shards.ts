import { chunkAuthors } from './relayStream';

export const DEFAULT_SHARD_COUNT = 16;
export const ALLOWED_SHARD_COUNTS = [16, 64, 128, 256] as const;

export function normalizeShardCount(raw?: number): number {
  if (typeof raw === 'number' && (ALLOWED_SHARD_COUNTS as readonly number[]).includes(raw)) {
    return raw;
  }
  return DEFAULT_SHARD_COUNT;
}

export const DEFAULT_NOSTR_RELAYS = [
  'wss://relay.primal.net',
  'wss://relay.damus.io',
  'wss://relay.snort.social',
  'wss://yabu.me',
  'wss://nostr.bitcoiner.social',
];

export const DEFAULT_ICE_SERVERS: RTCIceServer[] = [
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:stun.nextcloud.com:443' },
  { urls: 'stun:stun.l.google.com:19302' },
];

export const APAC_BACKUP_ICE_SERVERS_TEXT = [
  '# APAC / China backup STUN servers (for regions where Google STUN is blocked)',
  'stun:stun.cloudflare.com:3478',
  'stun:stun.nextcloud.com:443',
  'stun:stun.miwifi.com:3478',
  'stun:stun.qq.com:3478',
].join('\n');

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
 * Maps authors into 16 deterministic shards (`zirp-shard-0..15`), while the
 * bounded-degree overlay limits how many shards and peers each tab connects to.
 */
export function getAuthorShard(pubkey: string, shardCount = DEFAULT_SHARD_COUNT): string {
  let hash = 0;
  for (let i = 0; i < pubkey.length; i++) {
    hash = (hash * 31 + pubkey.charCodeAt(i)) >>> 0;
  }
  return `zirp-shard-${hash % shardCount}`;
}

export const GLOBAL_LOBBY_SHARD = 'zirp-lobby-v1';

export interface RelaySyncFilterParams {
  since: number;
  botProfileSince?: number;
  modPackPubkeys: string[];
  hybridEnabled: boolean;
  myPubkey?: string;
  followedPubkeys?: string[];
  excludePubkeys?: string[];
}

/**
 * Builds Nostr REQ filter objects for relay polling and streaming. Separates
 * replaceable bot directory profiles (`kind: 0`, `#t: ['zirp-bot']`) from
 * high-volume bot posts (`kind: 1`) so frequent posts cannot crowd profiles
 * out of relay limits, always includes subscribed NIP-32 mod packs, and
 * optionally adds chunked batches of <=50 followed human authors when Hybrid
 * Nostr Relay Sync is enabled (including NIP-65 `kind: 10002` relay lists).
 */
export function buildRelaySyncFilters({
  since,
  botProfileSince,
  modPackPubkeys,
  hybridEnabled,
  myPubkey,
  followedPubkeys = [],
  excludePubkeys = [],
}: RelaySyncFilterParams): Record<string, unknown>[] {
  const botProfileFilter: Record<string, unknown> = {
    kinds: [0],
    '#t': ['zirp-bot'],
    limit: 100,
  };
  if (typeof botProfileSince === 'number') {
    botProfileFilter.since = botProfileSince;
  }

  const filters: Record<string, unknown>[] = [
    botProfileFilter,
    { kinds: [1], '#t': ['zirp-bot'], since, limit: 100 },
  ];

  if (modPackPubkeys.length > 0) {
    filters.push({
      kinds: [1985],
      authors: modPackPubkeys.slice(0, 50),
      since,
      limit: 100,
    });
  }

  if (hybridEnabled) {
    const excluded = new Set(excludePubkeys);
    const seen = new Set<string>();
    const authors: string[] = [];

    const addAuthor = (pk?: string) => {
      if (!pk || excluded.has(pk) || seen.has(pk)) return;
      seen.add(pk);
      authors.push(pk);
    };

    addAuthor(myPubkey);
    for (const pk of followedPubkeys) {
      addAuthor(pk);
    }

    for (const authorChunk of chunkAuthors(authors, 50)) {
      filters.push({
        kinds: [0, 1, 3, 6, 10002],
        authors: authorChunk,
        since,
        limit: 150,
      });
    }
  }

  return filters;
}
