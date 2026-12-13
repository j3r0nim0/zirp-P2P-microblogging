import { db } from './db';
import type { ReportCategory } from '../types/nostr';

/**
 * Adds a pubkey, event ID, or keyword to the local inbound blacklist
 * and immediately purges matching cached posts from IndexedDB.
 * Note: NIP-44 encryption/decryption of kind: 10000 runs exclusively in crypto.worker.ts.
 */
export async function addToLocalBlacklist(
  key: string,
  type: 'pubkey' | 'event' | 'word'
): Promise<void> {
  const normalizedKey = type === 'word' ? key.trim().toLowerCase() : key.trim();
  if (!normalizedKey) return;

  await db.blacklist.put({
    key: normalizedKey,
    type,
    added_at: Math.floor(Date.now() / 1000),
  });

  if (type === 'pubkey') {
    await db.events.where('pubkey').equals(normalizedKey).delete();
  } else if (type === 'event') {
    await db.events.delete(normalizedKey);
    await db.events.where('reply_to').equals(normalizedKey).delete();
  }
}

export async function removeFromLocalBlacklist(key: string): Promise<void> {
  await db.blacklist.delete(key);
}

/**
 * Mutes all bots whose kind: 0 `operator` field points to the given operator pubkey.
 */
export async function muteAllBotsByOperator(operatorPubkey: string): Promise<number> {
  const bots = await db.profiles
    .where('operator')
    .equals(operatorPubkey)
    .filter((p) => p.bot)
    .toArray();

  for (const bot of bots) {
    await addToLocalBlacklist(bot.pubkey, 'pubkey');
  }
  return bots.length;
}

export function buildReportTemplate(
  targetPubkey: string,
  category: ReportCategory,
  targetEventId?: string,
  note = ''
): { kind: 1984; created_at: number; tags: string[][]; content: string } {
  const tags: string[][] = [['p', targetPubkey, category]];
  if (targetEventId) {
    tags.push(['e', targetEventId, category]);
  }
  return {
    kind: 1984,
    created_at: Math.floor(Date.now() / 1000),
    tags,
    content: note.slice(0, 200),
  };
}

export async function subscribeModPack(pubkey: string, name: string): Promise<void> {
  await db.mod_packs.put({
    pubkey: pubkey.trim().toLowerCase(),
    name: name.trim() || `${pubkey.slice(0, 8)}…`,
    subscribed_at: Math.floor(Date.now() / 1000),
  });
}

export async function unsubscribeModPack(pubkey: string): Promise<void> {
  await db.mod_packs.delete(pubkey);
}
