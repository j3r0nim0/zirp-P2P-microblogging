import Dexie, { type EntityTable } from 'dexie';
import { DEFAULT_SETTINGS, type AppSettings, type ProfileMetadata, type StoredEvent } from '../types/nostr';

export interface FollowEdge {
  id: string; // `${follower}:${target}`
  follower: string;
  target: string;
  hop: 1 | 2;
  marker?: string; // e.g. 'operator-of'
  added_at: number;
}

export interface BlacklistEntry {
  key: string; // pubkey, event id, or lowercase keyword
  type: 'pubkey' | 'event' | 'word';
  added_at: number;
}

export interface PeerScore {
  peerId: string;
  score: number;
  lastSeen: number;
  bannedUntil?: number;
}

export interface KeystoreRecord {
  id: string;
  wrappingKey: CryptoKey;
  iv: Uint8Array;
  ciphertext: ArrayBuffer;
  pubkey: string;
  createdAt: number;
}

export interface ReportRecord {
  id: string; // event id of kind: 1984
  reporter: string;
  targetPubkey: string;
  targetEventId?: string;
  category: string;
  created_at: number;
}

export interface ModLabelRecord {
  id: string; // event id of kind: 1985
  moderator: string;
  targetPubkey: string;
  targetEventId?: string;
  namespace: string; // L tag
  label: string; // l tag
  created_at: number;
}

export interface ModPackSubscription {
  pubkey: string;
  name: string;
  subscribed_at: number;
}

export class ZirpDB extends Dexie {
  events!: EntityTable<StoredEvent, 'id'>;
  profiles!: EntityTable<ProfileMetadata, 'pubkey'>;
  follows!: EntityTable<FollowEdge, 'id'>;
  blacklist!: EntityTable<BlacklistEntry, 'key'>;
  peer_scores!: EntityTable<PeerScore, 'peerId'>;
  keystore!: EntityTable<KeystoreRecord, 'id'>;
  reports!: EntityTable<ReportRecord, 'id'>;
  mod_labels!: EntityTable<ModLabelRecord, 'id'>;
  mod_packs!: EntityTable<ModPackSubscription, 'pubkey'>;
  settings!: EntityTable<AppSettings, 'id'>;

  constructor() {
    super('zirp-p2p-db-v2');
    this.version(1).stores({
      events: 'id, pubkey, kind, created_at, received_at, [pubkey+created_at], is_bot, reply_to, repost_of',
      profiles: 'pubkey, bot, operator, updated_at',
      follows: 'id, follower, target, hop, marker',
      blacklist: 'key, type',
      peer_scores: 'peerId, score, lastSeen',
      keystore: 'id',
      reports: 'id, reporter, targetPubkey, targetEventId, category',
      mod_labels: 'id, moderator, targetPubkey, namespace, label',
      mod_packs: 'pubkey',
      settings: 'id',
    });
    this.version(2).stores({
      events:
        'id, pubkey, kind, created_at, received_at, [pubkey+created_at], [pubkey+received_at], is_bot, reply_to, repost_of',
      profiles: 'pubkey, bot, operator, updated_at',
      follows: 'id, follower, target, hop, marker',
      blacklist: 'key, type',
      peer_scores: 'peerId, score, lastSeen',
      keystore: 'id',
      reports: 'id, reporter, targetPubkey, targetEventId, category',
      mod_labels: 'id, moderator, targetPubkey, namespace, label',
      mod_packs: 'pubkey',
      settings: 'id',
    });
    this.version(3).stores({
      events:
        'id, pubkey, kind, created_at, received_at, [pubkey+created_at], [pubkey+received_at], is_bot, reply_to, repost_of',
      profiles: 'pubkey, bot, operator, updated_at',
      follows: 'id, follower, target, hop, marker',
      blacklist: 'key, type',
      peer_scores: 'peerId, score, lastSeen',
      keystore: 'id',
      reports: 'id, reporter, targetPubkey, targetEventId, category',
      mod_labels: 'id, moderator, targetPubkey, targetEventId, namespace, label',
      mod_packs: 'pubkey',
      settings: 'id',
    });
  }
}

export const db = new ZirpDB();

export async function getSettings(): Promise<AppSettings> {
  const existing = await db.settings.get(DEFAULT_SETTINGS.id);
  if (existing) return { ...DEFAULT_SETTINGS, ...existing };
  await db.settings.put(DEFAULT_SETTINGS);
  return DEFAULT_SETTINGS;
}

export async function updateSettings(patch: Partial<AppSettings>): Promise<AppSettings> {
  const current = await getSettings();
  const next = { ...current, ...patch, id: DEFAULT_SETTINGS.id };
  await db.settings.put(next);
  return next;
}

/**
 * Enforce replaceable-event conflict resolution (kind: 0, 3, 10000, 10002):
 * only overwrite when incoming.created_at > existing.created_at (tie-break: lowest lexical id).
 */
export async function putEventWithReplaceableRules(ev: StoredEvent): Promise<boolean> {
  const isReplaceable =
    ev.kind === 0 ||
    ev.kind === 3 ||
    ev.kind === 10000 ||
    ev.kind === 10002 ||
    ev.kind === 30078;

  if (!isReplaceable) {
    const existing = await db.events.get(ev.id);
    if (existing) return false;
    await db.events.put(ev);
    return true;
  }

  const getDTag = (row: { kind: number; tags: string[][] }) =>
    row.kind === 30078 ? (row.tags.find((t) => t[0] === 'd')?.[1] ?? '') : '';
  const targetDTag = getDTag(ev);

  const existingList = await db.events
    .where('[pubkey+created_at]')
    .between([ev.pubkey, Dexie.minKey], [ev.pubkey, Dexie.maxKey])
    .filter((row) => row.kind === ev.kind && getDTag(row) === targetDTag)
    .toArray();

  for (const old of existingList) {
    if (old.created_at > ev.created_at) return false;
    if (old.created_at === ev.created_at && old.id <= ev.id) return false;
  }

  await db.transaction('rw', db.events, async () => {
    for (const old of existingList) {
      await db.events.delete(old.id);
    }
    await db.events.put(ev);
  });

  return true;
}

/**
 * LRU Eviction enforcing retention bounds across ALL event kinds.
 * Pins myPubkey and verified hop=1 metadata (kind 0, 3) while evicting oldest unpinned rows first.
 */
export async function runLruEviction(myPubkey?: string): Promise<number> {
  const settings = await getSettings();
  const cutoffSec = Math.floor(Date.now() / 1000) - settings.maxCacheDays * 86400;

  const pinnedPubkeys = new Set<string>();
  if (myPubkey) {
    pinnedPubkeys.add(myPubkey);
    const edges = await db.follows.where('follower').equals(myPubkey).toArray();
    for (const e of edges) pinnedPubkeys.add(e.target);
  }

  const isPinned = (ev: StoredEvent) =>
    ((ev.kind === 10000 || ev.kind === 30078) && ev.pubkey === myPubkey) ||
    ((ev.kind === 0 || ev.kind === 3 || ev.kind === 10002) && pinnedPubkeys.has(ev.pubkey));

  let evicted = 0;

  // 1. Time-based eviction for expired unpinned events (including kind 0, 3, 1984, 1985)
  const expired = await db.events
    .where('created_at')
    .below(cutoffSec)
    .filter((e) => !isPinned(e))
    .primaryKeys();

  if (expired.length > 0) {
    await db.events.bulkDelete(expired);
    evicted += expired.length;
  }

  // 2. Count-based LRU eviction prioritizing unpinned non-1-hop events
  const total = await db.events.count();
  if (total > settings.maxCacheEvents) {
    const overflow = total - settings.maxCacheEvents;
    const oldest = await db.events.orderBy('created_at').limit(overflow * 2).toArray();
    const toDelete: string[] = [];

    for (const ev of oldest) {
      if (toDelete.length >= overflow) break;
      if (!isPinned(ev) && !pinnedPubkeys.has(ev.pubkey)) {
        toDelete.push(ev.id);
      }
    }

    if (toDelete.length < overflow) {
      for (const ev of oldest) {
        if (toDelete.length >= overflow) break;
        if (!isPinned(ev) && !toDelete.includes(ev.id)) {
          toDelete.push(ev.id);
        }
      }
    }

    if (toDelete.length > 0) {
      await db.events.bulkDelete(toDelete);
      evicted += toDelete.length;
    }
  }

  // 2b. Byte-size LRU eviction (default 50 MB) prioritizing unpinned non-1-hop events
  const maxBytes = Math.max(1, settings.maxCacheMb ?? 50) * 1024 * 1024;
  const remainingCount = await db.events.count();
  if (remainingCount > 0) {
    const ordered = await db.events.orderBy('created_at').toArray();
    const estimateBytes = (ev: StoredEvent) =>
      ev.content.length * 2 + ev.tags.length * 96 + 320;
    let totalBytes = 0;
    for (const ev of ordered) {
      totalBytes += estimateBytes(ev);
    }
    if (totalBytes > maxBytes) {
      const byteDeletes: string[] = [];
      const byteDeleteSet = new Set<string>();
      for (const ev of ordered) {
        if (totalBytes <= maxBytes) break;
        if (!isPinned(ev) && !pinnedPubkeys.has(ev.pubkey)) {
          byteDeletes.push(ev.id);
          byteDeleteSet.add(ev.id);
          totalBytes -= estimateBytes(ev);
        }
      }
      if (totalBytes > maxBytes) {
        for (const ev of ordered) {
          if (totalBytes <= maxBytes) break;
          if (!isPinned(ev) && !byteDeleteSet.has(ev.id)) {
            byteDeletes.push(ev.id);
            byteDeleteSet.add(ev.id);
            totalBytes -= estimateBytes(ev);
          }
        }
      }
      if (byteDeletes.length > 0) {
        await db.events.bulkDelete(byteDeletes);
        evicted += byteDeletes.length;
      }
    }
  }

  // 3. Prune stale peer scores, old reports/mod_labels, and unreferenced profiles
  const stalePeerMs = Date.now() - 7 * 86400 * 1000;
  const stalePeers = await db.peer_scores.where('lastSeen').below(stalePeerMs).primaryKeys();
  if (stalePeers.length > 0) {
    await db.peer_scores.bulkDelete(stalePeers);
  }

  const allModPacks = new Set((await db.mod_packs.toArray()).map((m) => m.pubkey));
  const staleLabels = await db.mod_labels
    .filter((l) => !allModPacks.has(l.moderator) && l.created_at < cutoffSec)
    .primaryKeys();
  if (staleLabels.length > 0) {
    await db.mod_labels.bulkDelete(staleLabels);
  }

  const staleReports = await db.reports
    .filter((r) => r.created_at < cutoffSec && !pinnedPubkeys.has(r.reporter))
    .primaryKeys();
  if (staleReports.length > 0) {
    await db.reports.bulkDelete(staleReports);
  }

  const profileCount = await db.profiles.count();
  if (profileCount > 2000) {
    const allFollowTargets = new Set((await db.follows.toArray()).map((f) => f.target));
    const oldestProfiles = await db.profiles.orderBy('updated_at').toArray();
    const toDeleteProfiles: string[] = [];
    let remaining = profileCount;
    for (const p of oldestProfiles) {
      if (remaining <= 2000) break;
      if (!pinnedPubkeys.has(p.pubkey) && !allFollowTargets.has(p.pubkey)) {
        toDeleteProfiles.push(p.pubkey);
        remaining--;
      }
    }
    if (toDeleteProfiles.length > 0) {
      await db.profiles.bulkDelete(toDeleteProfiles);
    }
  }

  return evicted;
}
