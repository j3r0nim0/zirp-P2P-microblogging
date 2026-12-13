export const DEFAULT_SHARD_COUNT = 4;

export const DEFAULT_NOSTR_RELAYS = [
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.nostr.band',
  'wss://relay.snort.social',
  'wss://nostr.wine',
];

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
