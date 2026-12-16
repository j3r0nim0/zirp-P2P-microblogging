import { db, type BlacklistEntry } from './db';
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
    await db.events
      .where('kind')
      .equals(6)
      .filter((ev) => {
        if (ev.tags.some((t) => t[0] === 'p' && t[1] === normalizedKey)) return true;
        if (!ev.content) return false;
        try {
          const parsed = JSON.parse(ev.content) as { pubkey?: string };
          return parsed?.pubkey === normalizedKey;
        } catch {
          return false;
        }
      })
      .delete();
  } else if (type === 'event') {
    await db.events.delete(normalizedKey);
    await db.events.where('reply_to').equals(normalizedKey).delete();
    await db.events.where('repost_of').equals(normalizedKey).delete();
  } else if (type === 'word') {
    await db.events
      .where('kind')
      .equals(1)
      .filter((ev) => ev.content.toLowerCase().includes(normalizedKey))
      .delete();
    await db.events
      .where('kind')
      .equals(6)
      .filter((ev) => {
        if (!ev.content) return false;
        try {
          const parsed = JSON.parse(ev.content) as { content?: string };
          return (
            typeof parsed?.content === 'string' &&
            parsed.content.toLowerCase().includes(normalizedKey)
          );
        } catch {
          return false;
        }
      })
      .delete();
  }
}

export function isEventMuted(
  ev: { id: string; pubkey: string; content: string; reply_to?: string },
  entries: BlacklistEntry[]
): boolean {
  if (entries.length === 0) return false;
  const lowerContent = ev.content ? ev.content.toLowerCase() : '';
  for (const entry of entries) {
    if (entry.type === 'pubkey' && ev.pubkey === entry.key) return true;
    if (entry.type === 'event' && (ev.id === entry.key || ev.reply_to === entry.key)) return true;
    if (entry.type === 'word' && lowerContent && lowerContent.includes(entry.key)) return true;
  }
  return false;
}

export async function removeFromLocalBlacklist(key: string): Promise<void> {
  await db.blacklist.delete(key);
}

/**
 * Mutes all bots whose kind: 0 `operator` field points to the given operator pubkey
 * AND where the operator has cryptographically signed an `"operator-of"` edge for the bot.
 */
export async function muteAllBotsByOperator(operatorPubkey: string): Promise<number> {
  const bots = await db.profiles
    .where('operator')
    .equals(operatorPubkey)
    .filter((p) => p.bot)
    .toArray();

  let mutedCount = 0;
  for (const bot of bots) {
    const claimEdge = await db.follows.get(`${operatorPubkey}:${bot.pubkey}`);
    if (claimEdge && claimEdge.marker === 'operator-of') {
      await addToLocalBlacklist(bot.pubkey, 'pubkey');
      mutedCount++;
    }
  }
  return mutedCount;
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
