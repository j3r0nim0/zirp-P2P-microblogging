import type { NegentropyRange } from '../types/nostr';

export interface ReconcileItem {
  id: string;
  created_at: number;
}

const MAX_LEAF_ITEMS = 12;
const MOD_256 = 1n << 256n;
const MASK_128 = (1n << 128n) - 1n;

function compareItems(a: ReconcileItem, b: ReconcileItem): number {
  if (a.created_at !== b.created_at) return a.created_at - b.created_at;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Collision-resistant Negentropy-style accumulator:
 * sums 256-bit event IDs modulo 2^256 (avoiding linear GF(2) XOR cancellation),
 * then mixes with the item count via SplitMix-style avalanche into a 128-bit hex digest.
 */
export function computeFingerprint(ids: string[]): string {
  let sum = 0n;
  for (const id of ids) {
    if (!/^[0-9a-f]{64}$/.test(id)) continue;
    sum = (sum + BigInt(`0x${id}`)) % MOD_256;
  }

  // Non-linear fold of upper + lower 128-bit halves mixed with item count
  let mixed = (sum ^ (sum >> 128n) ^ (BigInt(ids.length) * 0x9e3779b97f4a7c15n)) & MASK_128;
  mixed = ((mixed ^ (mixed >> 64n)) * 0xbf58476d1ce4e5b9n) & MASK_128;
  mixed = ((mixed ^ (mixed >> 32n)) * 0x94d049bb133111ebn) & MASK_128;
  return mixed.toString(16).padStart(32, '0');
}

function inBounds(item: ReconcileItem, range: { minTime: number; maxTime: number; minId?: string; maxId?: string }): boolean {
  if (item.created_at < range.minTime || item.created_at > range.maxTime) return false;
  if (range.minId && item.created_at === range.minTime && item.id < range.minId) return false;
  if (range.maxId && item.created_at === range.maxTime && item.id > range.maxId) return false;
  return true;
}

/**
 * Splits a sorted list of (created_at, id) items into bounded Negentropy ranges.
 * Bisects by index midpoint (including (created_at, id) tie-break bounds) so 1-second clusters never dump unbounded IDs.
 */
export function buildRanges(
  items: ReconcileItem[],
  minTime: number,
  maxTime: number,
  bucketCount = 4
): NegentropyRange[] {
  const sorted = items
    .filter((it) => it.created_at >= minTime && it.created_at <= maxTime)
    .sort(compareItems);

  if (sorted.length === 0) {
    return [{ minTime, maxTime, fingerprint: computeFingerprint([]), count: 0 }];
  }

  if (sorted.length <= MAX_LEAF_ITEMS || bucketCount <= 1) {
    return [
      {
        minTime,
        maxTime,
        fingerprint: computeFingerprint(sorted.map((i) => i.id)),
        count: sorted.length,
      },
    ];
  }

  const buckets = Math.min(bucketCount, Math.ceil(sorted.length / MAX_LEAF_ITEMS));
  const chunkSize = Math.ceil(sorted.length / buckets);
  const ranges: NegentropyRange[] = [];

  for (let i = 0; i < sorted.length; i += chunkSize) {
    const slice = sorted.slice(i, i + chunkSize);
    if (slice.length === 0) continue;
    const first = slice[0];
    const last = slice[slice.length - 1];
    ranges.push({
      minTime: first.created_at,
      maxTime: last.created_at,
      minId: first.id,
      maxId: last.id,
      fingerprint: computeFingerprint(slice.map((s) => s.id)),
      count: slice.length,
    });
  }

  return ranges;
}

/**
 * Verifies that incoming Negentropy ranges are strictly sorted and non-overlapping
 * so peers cannot trigger repeated full-window Dexie scans or duplicate ID emissions.
 */
export function areRangesDisjointAndSorted(ranges: NegentropyRange[]): boolean {
  for (let i = 1; i < ranges.length; i++) {
    const prev = ranges[i - 1];
    const curr = ranges[i];
    if (prev.maxTime < curr.minTime) continue;
    if (
      prev.maxTime === curr.minTime &&
      prev.maxId &&
      curr.minId &&
      prev.maxId < curr.minId
    ) {
      continue;
    }
    return false;
  }
  return true;
}

/**
 * Compares remote ranges against local items, capping emitted sub-ranges and IDs
 * to prevent amplification and range-cap mismatch.
 */
export function diffRanges(
  localItems: ReconcileItem[],
  remoteRanges: NegentropyRange[],
  maxSubRanges = 16,
  maxIds = 64
): { subRanges: NegentropyRange[]; localIdsToSend: string[] } {
  const subRanges: NegentropyRange[] = [];
  const localIdsToSend: string[] = [];
  const emittedIdSet = new Set<string>();

  for (const remote of remoteRanges) {
    const localSlice = localItems.filter((it) => inBounds(it, remote)).sort(compareItems);
    const localFp = computeFingerprint(localSlice.map((s) => s.id));

    if (localFp === remote.fingerprint && localSlice.length === remote.count) {
      continue;
    }

    if (localSlice.length <= MAX_LEAF_ITEMS && remote.count <= MAX_LEAF_ITEMS) {
      for (const item of localSlice) {
        if (localIdsToSend.length >= maxIds) break;
        if (emittedIdSet.has(item.id)) continue;
        emittedIdSet.add(item.id);
        localIdsToSend.push(item.id);
      }
    } else if (subRanges.length < maxSubRanges) {
      const remainingSlots = Math.max(1, maxSubRanges - subRanges.length);
      const split = buildRanges(
        localSlice,
        remote.minTime,
        remote.maxTime,
        Math.min(4, remainingSlots)
      );
      subRanges.push(...split.slice(0, remainingSlots));
    }
  }

  return { subRanges, localIdsToSend };
}
