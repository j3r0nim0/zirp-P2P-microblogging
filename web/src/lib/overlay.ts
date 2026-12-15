import { DEFAULT_SHARD_COUNT, getAuthorShard } from './shards';

export const MAX_PEERS_PER_SHARD = 8;
export const MAX_TOTAL_PEERS = 24;
export const GOSSIP_FANOUT = 6;
export const MAX_ACTIVE_SHARDS = 8;
export const PEER_SHED_COOLDOWN_MS = 60_000;

/**
 * Selects up to `maxShards` unique shards to join, always prioritizing the
 * local user's own shard followed by shards containing the most followed authors.
 */
export function selectPriorityShards(
  myPubkey: string | undefined,
  followedPubkeys: Iterable<string>,
  maxShards = MAX_ACTIVE_SHARDS,
  shardCount = DEFAULT_SHARD_COUNT
): string[] {
  if (maxShards <= 0) return [];

  const result: string[] = [];
  const myShard = myPubkey ? getAuthorShard(myPubkey, shardCount) : undefined;
  if (myShard) {
    result.push(myShard);
  }

  const counts = new Map<string, number>();
  for (const pubkey of followedPubkeys) {
    const shard = getAuthorShard(pubkey, shardCount);
    if (shard === myShard) continue;
    counts.set(shard, (counts.get(shard) ?? 0) + 1);
  }

  const ranked = Array.from(counts.entries()).sort((a, b) => {
    if (b[1] !== a[1]) return b[1] - a[1];
    return a[0].localeCompare(b[0]);
  });

  for (const [shard] of ranked) {
    if (result.length >= maxShards) break;
    result.push(shard);
  }

  return result;
}

/**
 * Enforces hard per-shard and total WebRTC peer caps so a browser tab never
 * opens an unbounded full-mesh of connections in busy influencer shards.
 */
export function shouldAcceptPeer(
  shardPeerCount: number,
  totalPeerCount: number,
  maxPerShard = MAX_PEERS_PER_SHARD,
  maxTotal = MAX_TOTAL_PEERS
): boolean {
  return shardPeerCount < maxPerShard && totalPeerCount < maxTotal;
}

/**
 * Selects up to `fanout` unique, unbanned peers inside a shard via partial
 * Fisher-Yates shuffle for bounded-degree epidemic gossip propagation.
 */
export function selectGossipTargets(
  peersInShard: Iterable<string>,
  fanout = GOSSIP_FANOUT,
  excludePeerId?: string,
  isBanned?: (peerId: string) => boolean,
  rng: () => number = Math.random
): string[] {
  if (fanout <= 0) return [];

  const seen = new Set<string>();
  const candidates: string[] = [];

  for (const peerId of peersInShard) {
    if (seen.has(peerId)) continue;
    seen.add(peerId);
    if (peerId === excludePeerId) continue;
    if (isBanned?.(peerId)) continue;
    candidates.push(peerId);
  }

  if (candidates.length <= fanout) {
    return candidates;
  }

  for (let i = 0; i < fanout; i++) {
    const j = i + Math.floor(rng() * (candidates.length - i));
    const tmp = candidates[i];
    candidates[i] = candidates[j];
    candidates[j] = tmp;
  }

  return candidates.slice(0, fanout);
}
